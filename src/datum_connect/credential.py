# Copyright 2026 Datum Cloud, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Credentials and the sources a client takes them from.

A client asks its source for a credential on every connection attempt, so
a source can hand over a rotated one. Each source is backed by the C
library's own source; only :class:`CallbackSource` runs Python code.
"""

from __future__ import annotations

import asyncio
import ctypes as C
import inspect
import threading
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from os import PathLike, fspath
from typing import TypeVar

from . import _ffi
from .errors import check


@dataclass(frozen=True)
class Credential:
    """A bearer token. Two credentials are equal when their tokens are.

    Its ``repr`` never shows the token.
    """

    token: str = field(repr=False)

    def __post_init__(self) -> None:
        if not self.token:
            raise ValueError("a credential must not be empty")

    def __repr__(self) -> str:
        return "Credential(token=<redacted>)"


_S = TypeVar("_S", bound="CredentialSource")


class CredentialSource:
    """Where a client gets its credential.

    Create one of the subclasses. A source may be shared by several clients;
    each keeps it alive while it needs it.
    """

    _h: _ffi.Handle

    def __init__(self, *_args: object, **_kwargs: object) -> None:
        # Only the library's own handles may be freed, so a caller can't
        # hand one in. Raise before any handle is adopted.
        raise TypeError(
            f"{type(self).__name__} can't be created directly: use StaticSource, "
            "FileSource, EnvSource, GrantSource.file, GrantSource.env or CallbackSource"
        )

    def _adopt(self, handle: int) -> None:
        """Takes ownership of a handle the library just returned."""
        self._h = _ffi.Handle(
            handle, _ffi.lib().datum_connect_credential_source_free, "credential source"
        )

    @classmethod
    def _from_handle(cls: type[_S], handle: int) -> _S:
        src = cls.__new__(cls)
        src._adopt(handle)
        return src

    def close(self) -> None:
        """Releases this object's reference to the library's source.

        Clients created from it keep their own.
        """
        self._h.close()

    def __del__(self) -> None:
        # A failed constructor leaves no handle to free.
        h: _ffi.Handle | None = getattr(self, "_h", None)
        if h is None:
            return
        try:
            h.close()
        except Exception:  # pragma: no cover - interpreter shutdown
            pass


def _new(fn: Callable[..., int], value: str | bytes) -> int:
    b = _ffi.utf8(value)
    h = _ffi.handle()
    check(fn(b, len(b), C.byref(h)))
    assert h.value is not None
    return h.value


class StaticSource(CredentialSource):
    """Always returns the same token. An empty token is an
    :class:`~datum_connect.InvalidConfigError`."""

    def __init__(self, token: str | Credential) -> None:
        t = token.token if isinstance(token, Credential) else token
        self._adopt(_new(_ffi.lib().datum_connect_credential_static, t))


class FileSource(CredentialSource):
    """Reads a bare token from a file on every attempt, so a rotated file is
    picked up."""

    def __init__(self, path: str | PathLike[str]) -> None:
        self._adopt(_new(_ffi.lib().datum_connect_credential_file, fspath(path)))


class EnvSource(CredentialSource):
    """Reads a bare token from an environment variable on every attempt."""

    def __init__(self, name: str) -> None:
        self._adopt(_new(_ffi.lib().datum_connect_credential_env, name))


class GrantSource(CredentialSource):
    """Reads a grant, or a bare token, on every attempt.

    A grant is a JSON object with ``credential`` and ``vpc`` fields; text
    that isn't a JSON object is a bare token. Create one with
    :meth:`file` or :meth:`env`.
    """

    @classmethod
    def file(cls, path: str | PathLike[str]) -> GrantSource:
        """A grant read from a file."""
        return cls._from_handle(_new(_ffi.lib().datum_connect_credential_grant_file, fspath(path)))

    @classmethod
    def env(cls, name: str) -> GrantSource:
        """A grant read from an environment variable."""
        return cls._from_handle(_new(_ffi.lib().datum_connect_credential_grant_env, name))


def grant_vpc(path: str | PathLike[str]) -> str | None:
    """The VPC the grant in a file names, or ``None`` when it names none, as
    a bare token doesn't."""
    b = _ffi.utf8(fspath(path))
    s, vpc = _ffi.copy_string(_ffi.lib().datum_connect_grant_file_vpc, b, len(b))
    if s == _ffi.DATUM_CONNECT_ERR_NOT_FOUND:
        return None
    check(s)
    return vpc


CredentialResult = str | Credential | None
CredentialCallback = Callable[[], CredentialResult | Awaitable[CredentialResult]]


class CallbackSource(CredentialSource):
    """Asks application code for a token on every attempt.

    ``callback`` takes no arguments and returns a token, a
    :class:`Credential`, or an awaitable of either. It runs on a thread of
    its own, so it may block. An awaitable runs on ``loop`` when one is
    given, and otherwise on a new event loop.

    Returning ``None`` or an empty token, raising, or cancelling an awaitable
    causes a generic credential source failure. The client retries with backoff.
    """

    def __init__(
        self,
        callback: CredentialCallback,
        *,
        loop: asyncio.AbstractEventLoop | None = None,
    ) -> None:
        self._callback = callback
        self._loop = loop
        # The library calls this for every attempt, on one of its threads,
        # until every client using the source is freed: keep it alive.
        self._cfn = _ffi.CREDENTIAL_FN(self._on_request)
        h = _ffi.handle()
        check(_ffi.lib().datum_connect_credential_callback(self._cfn, None, C.byref(h)))
        assert h.value is not None
        self._adopt(h.value)

    def _on_request(self, _user_data: int | None, request: int | None) -> None:
        # Never block the library's thread: answer from our own.
        try:
            threading.Thread(
                target=self._answer,
                args=(request,),
                name="datum-connect-credential",
                daemon=True,
            ).start()
        except Exception:
            _fail_request(request)

    def _resolve(self) -> CredentialResult:
        result = self._callback()
        if inspect.isawaitable(result):
            if self._loop is not None:
                coro = _await(result)
                try:
                    future = asyncio.run_coroutine_threadsafe(coro, self._loop)
                except Exception:
                    coro.close()
                    if inspect.iscoroutine(result):
                        result.close()
                    raise
                return future.result()
            return asyncio.run(_await(result))
        return result

    def _answer(self, request: int | None) -> None:
        try:
            result = self._resolve()
            token = result.token if isinstance(result, Credential) else result
            encoded = _ffi.utf8(token) if token else b""
        except BaseException:
            # Every request must be answered, including when an awaitable is cancelled.
            encoded = b""
        if not encoded:
            _fail_request(request)
            return
        # The native library consumes the request even for malformed tokens.
        _ffi.lib().datum_connect_credential_request_reply(request, encoded, len(encoded))


def _fail_request(request: int | None) -> None:
    # Callback exceptions may contain secrets. The native diagnostic must be generic.
    message = b"credential source failed"
    _ffi.lib().datum_connect_credential_request_fail(request, message, len(message))


async def _await(a: Awaitable[CredentialResult]) -> CredentialResult:
    return await a
