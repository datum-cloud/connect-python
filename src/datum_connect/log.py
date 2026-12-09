# Copyright 2026 Datum Cloud, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Forwarding the library's logs to Python's :mod:`logging`.

The library never logs credentials, grants or authorization headers, at
any level.
"""

from __future__ import annotations

import atexit
import ctypes as C
import logging
import threading

from . import _ffi
from .errors import error_for

#: Below DEBUG, for the library's trace records.
TRACE = 5
logging.addLevelName(TRACE, "TRACE")

# datum_connect_log_level to logging level.
_TO_PY = {1: logging.ERROR, 2: logging.WARNING, 3: logging.INFO, 4: logging.DEBUG, 5: TRACE}

_lock = threading.Lock()
# The callback the library holds, or None. Holding it keeps its ctypes
# thunk alive while the library may call it.
_current: object | None = None
# Callbacks the library may still call although they are no longer
# current. Replacing or stopping a callback waits for its calls in progress
# to return, except from inside a log callback: there the library returns
# at once and gives no point after which the old callback is done, so it
# stays here for the life of the process. A failed call that may have left
# the library holding the new callback adds it here too.
_retired: list[object] = []
# How many log callbacks are running on this thread.
_delivering = threading.local()
# A failed call with one of these statuses left the library's callback as
# it was.
_UNCHANGED = (_ffi.DATUM_CONNECT_ERR_INVALID_ARGUMENT, _ffi.DATUM_CONNECT_ERR_UNSUPPORTED)


def _dc_level(level: int) -> int:
    """The most detailed datum_connect_log_level a Python level lets
    through."""
    if level <= TRACE:
        return 5
    if level <= logging.DEBUG:
        return 4
    if level <= logging.INFO:
        return 3
    if level <= logging.WARNING:
        return 2
    return 1


def set_logger(logger: logging.Logger | None = None, level: int = logging.INFO) -> None:
    """Sends the library's records at ``level`` and above to ``logger``.

    ``logger`` defaults to ``logging.getLogger("datum_connect")``. Each
    record goes to a child logger named for the library module that wrote
    it, such as ``datum_connect.lib.datum_connect.client``. It applies to
    the whole process. Call :func:`disable_logging` to stop.

    Raises :class:`~datum_connect.UnsupportedError` when another logger in
    the same copy of the library got there first.

    A replaced callback is freed once the library stops calling it. When a
    handler replaces or stops the logger while it handles a library record,
    the library may still be running the old callback on other threads, so
    the binding keeps it for the life of the process.
    """
    base = (logger or logging.getLogger("datum_connect")).getChild("lib")

    def forward(
        _ud: int | None,
        lvl: int,
        target: C._Pointer[C.c_char],
        tlen: int,
        message: C._Pointer[C.c_char],
        mlen: int,
    ) -> None:
        # A record can come from inside another callback, on the thread
        # that runs it: keep that callback's guard when this one returns.
        outer = getattr(_ffi.in_callback, "active", False)
        _ffi.in_callback.active = True
        _delivering.depth = getattr(_delivering, "depth", 0) + 1
        try:
            name = C.string_at(target, tlen).decode("utf-8", "replace").replace("::", ".")
            text = C.string_at(message, mlen).decode("utf-8", "replace")
            base.getChild(name).log(_TO_PY.get(lvl, logging.DEBUG), "%s", text)
        except Exception:  # pragma: no cover - nothing may unwind into C
            pass
        finally:
            _delivering.depth -= 1
            _ffi.in_callback.active = outer

    _install(_dc_level(level), _ffi.LOG_FN(forward))


def disable_logging() -> None:
    """Stops sending the library's records to Python."""
    with _lock:
        if _current is None:
            return
    _install(0, None)


def _install(level: int, fn: object | None) -> None:
    """Makes ``fn`` the library's log callback, or stops logging when it is
    None, and keeps every callback the library may still call."""
    global _current
    # Only on a thread running a log callback does the library return
    # without waiting for the old callback's calls in progress.
    inside = getattr(_delivering, "depth", 0) > 0
    lib = _ffi.lib()
    with _lock:
        try:
            s = lib.datum_connect_set_log_callback(
                level, fn if fn is not None else _ffi.LOG_FN(), None
            )
        except BaseException:
            # The library may have taken it before the exception.
            if fn is not None:
                _retired.append(fn)
            raise
        if s != _ffi.DATUM_CONNECT_OK:
            if fn is not None and s not in _UNCHANGED:
                _retired.append(fn)
            raise error_for(s, _ffi.last_error_message())
        old, _current = _current, fn
        if old is not None and inside:
            _retired.append(old)


# No library thread may log into a finalized interpreter.
atexit.register(disable_logging)
