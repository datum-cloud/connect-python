# Copyright 2026 Datum Cloud, Inc.
# SPDX-License-Identifier: Apache-2.0
"""The SDK's errors.

Every error is a :class:`ConnectError`. Its :attr:`~ConnectError.kind` names
the contract's error kind, and each kind has its own subclass, so callers
can catch the ones they handle.
"""

from __future__ import annotations

import enum

from . import _ffi


class ErrorKind(enum.Enum):
    """The contract's error kinds, plus the binding's own call errors."""

    # The contract's kinds.
    CREDENTIAL_REFUSED = "CredentialRefused"
    REVOKED = "Revoked"
    REPLACED = "Replaced"
    INCOMPATIBLE_CONTRACT = "IncompatibleContract"
    NETWORK_CHANGED = "NetworkChanged"
    NO_ASSIGNMENT = "NoAssignment"
    PROVIDER_STATUS = "ProviderStatus"
    INVALID_CONFIG = "InvalidConfig"
    # Failures the client retries with backoff.
    DEVICE = "Device"
    TRANSIENT = "Transient"
    # Errors from using the API.
    UNSUPPORTED = "Unsupported"
    ALREADY_RUNNING = "AlreadyRunning"
    NOT_RUNNING = "NotRunning"
    QUEUE_FULL = "QueueFull"
    INVALID_ARGUMENT = "InvalidArgument"
    IN_CALLBACK = "InCallback"
    INTERNAL = "Internal"


class ConnectError(Exception):
    """An error from the SDK.

    Attributes:
        kind: Which kind of error this is.
        status: The C library's status code.
        message: The library's description of what happened.
    """

    kind: ErrorKind = ErrorKind.INTERNAL

    def __init__(self, message: str, *, status: int = 0) -> None:
        super().__init__(message)
        self.message = message
        self.status = status

    @property
    def terminal(self) -> bool:
        """Whether this error ends a run."""
        return self.kind in (
            ErrorKind.REVOKED,
            ErrorKind.REPLACED,
            ErrorKind.INCOMPATIBLE_CONTRACT,
        )


class InvalidConfigError(ConnectError, ValueError):
    """The configuration is incomplete or malformed."""

    kind = ErrorKind.INVALID_CONFIG


class CredentialRefusedError(ConnectError):
    """The provider refused the credential."""

    kind = ErrorKind.CREDENTIAL_REFUSED


class RevokedError(ConnectError):
    """The credential stays refused. Terminal."""

    kind = ErrorKind.REVOKED


class ReplacedError(ConnectError):
    """Another session took over this client's identity. Terminal."""

    kind = ErrorKind.REPLACED


class IncompatibleContractError(ConnectError):
    """The provider doesn't support the SDK's contract version. Terminal.

    Attributes:
        supported_versions: The contract versions the provider supports,
            when it said.
    """

    kind = ErrorKind.INCOMPATIBLE_CONTRACT

    def __init__(
        self,
        message: str,
        *,
        status: int = _ffi.DATUM_CONNECT_ERR_INCOMPATIBLE_CONTRACT,
        supported_versions: tuple[str, ...] = (),
    ) -> None:
        super().__init__(message, status=status)
        self.supported_versions = supported_versions


class NetworkChangedError(ConnectError):
    """The client ended a tunnel because the host network changed."""

    kind = ErrorKind.NETWORK_CHANGED


class NoAssignmentError(ConnectError):
    """The provider admitted the request but assigned no address."""

    kind = ErrorKind.NO_ASSIGNMENT


class ProviderStatusError(ConnectError):
    """The provider refused the request with an HTTP status.

    Attributes:
        http_status: The HTTP status, or 0 when the library didn't say.
    """

    kind = ErrorKind.PROVIDER_STATUS

    def __init__(
        self,
        message: str,
        *,
        status: int = _ffi.DATUM_CONNECT_ERR_PROVIDER_STATUS,
        http_status: int = 0,
    ) -> None:
        super().__init__(message, status=status)
        self.http_status = http_status


class DeviceError(ConnectError, OSError):
    """The device failed, or needs privileges the process lacks."""

    kind = ErrorKind.DEVICE


class TransientError(ConnectError):
    """A failure the client retries."""

    kind = ErrorKind.TRANSIENT


class UnsupportedError(ConnectError):
    """Not supported on this platform or library build."""

    kind = ErrorKind.UNSUPPORTED


class AlreadyRunningError(ConnectError):
    """The client is already running."""

    kind = ErrorKind.ALREADY_RUNNING


class NotRunningError(ConnectError):
    """The client was never started."""

    kind = ErrorKind.NOT_RUNNING


class QueueFullError(ConnectError):
    """A packet device's queue is full; the packet was not queued."""

    kind = ErrorKind.QUEUE_FULL


class InvalidArgumentError(ConnectError, ValueError):
    """An argument is out of range or malformed."""

    kind = ErrorKind.INVALID_ARGUMENT


class InCallbackError(ConnectError, RuntimeError):
    """A call that waits was made from a library callback, which would
    deadlock; the library refused it."""

    kind = ErrorKind.IN_CALLBACK


class InternalError(ConnectError):
    """The library failed in a way the binding didn't expect."""

    kind = ErrorKind.INTERNAL


_BY_STATUS: dict[int, type[ConnectError]] = {
    _ffi.DATUM_CONNECT_ERR_INVALID_CONFIG: InvalidConfigError,
    _ffi.DATUM_CONNECT_ERR_CREDENTIAL_REFUSED: CredentialRefusedError,
    _ffi.DATUM_CONNECT_ERR_REVOKED: RevokedError,
    _ffi.DATUM_CONNECT_ERR_REPLACED: ReplacedError,
    _ffi.DATUM_CONNECT_ERR_INCOMPATIBLE_CONTRACT: IncompatibleContractError,
    _ffi.DATUM_CONNECT_ERR_NETWORK_CHANGED: NetworkChangedError,
    _ffi.DATUM_CONNECT_ERR_NO_ASSIGNMENT: NoAssignmentError,
    _ffi.DATUM_CONNECT_ERR_PROVIDER_STATUS: ProviderStatusError,
    _ffi.DATUM_CONNECT_ERR_DEVICE: DeviceError,
    _ffi.DATUM_CONNECT_ERR_TRANSIENT: TransientError,
    _ffi.DATUM_CONNECT_ERR_UNSUPPORTED: UnsupportedError,
    _ffi.DATUM_CONNECT_ERR_ALREADY_RUNNING: AlreadyRunningError,
    _ffi.DATUM_CONNECT_ERR_NOT_RUNNING: NotRunningError,
    # The client reads this one itself: no run is in progress to wait on.
    _ffi.DATUM_CONNECT_ERR_STOPPED: NotRunningError,
    _ffi.DATUM_CONNECT_ERR_IN_CALLBACK: InCallbackError,
    _ffi.DATUM_CONNECT_ERR_FULL: QueueFullError,
    _ffi.DATUM_CONNECT_ERR_INVALID_ARGUMENT: InvalidArgumentError,
    _ffi.DATUM_CONNECT_ERR_UTF8: InvalidArgumentError,
}


def error_for(status: int, message: str, **extra: object) -> ConnectError:
    """The error for a library status."""
    cls = _BY_STATUS.get(status, InternalError)
    if cls is IncompatibleContractError:
        versions = extra.get("supported_versions", ())
        return IncompatibleContractError(
            message,
            status=status,
            supported_versions=tuple(versions),  # type: ignore[arg-type]
        )
    if cls is ProviderStatusError:
        http = extra.get("http_status", 0)
        return ProviderStatusError(message, status=status, http_status=int(http))  # type: ignore[call-overload]
    return cls(message, status=status)


def check(status: int) -> None:
    """Raises the error for a failed library call on this thread."""
    if status != _ffi.DATUM_CONNECT_OK:
        raise error_for(status, _ffi.last_error_message())
