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

# Guards this module's state only. It is never held across the library
# call, which may wait for log callbacks that themselves take it.
_lock = threading.Lock()
# The callback the library holds, or None. Holding it keeps its ctypes
# thunk alive while the library may call it.
_current: object | None = None
# Callbacks the library may still call although they are no longer
# current. Replacing or stopping a callback waits for its calls in progress
# to return, except from inside a log callback: there the library returns
# at once and gives no point after which the old callback is done, so it
# stays here for the life of the process. A failed call that may have left
# the library holding the new callback adds it here too, and so do calls
# that overlap, as below.
_retired: list[object] = []
# Library calls in progress, and how many have started. A call that ran
# while no other did knows which callback it replaced. When calls overlap,
# the library orders them in a way this module can't see, so every callback
# they touched is kept for the life of the process.
_calls = 0
_started = 0
# Overlapping calls left it unknown which callback the library holds.
_unsure = False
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
    the binding keeps it for the life of the process. A handler may do this
    while another thread replaces or stops the logger too; the callbacks
    those two calls touch are also kept for the life of the process.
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
        if _current is None and not _unsure and _calls == 0:
            return
    _install(0, None)


def _keep(fn: object) -> None:
    """Keeps ``fn`` for the life of the process. Call with ``_lock`` held."""
    if not any(f is fn for f in _retired):
        _retired.append(fn)


def _install(level: int, fn: object | None) -> None:
    """Makes ``fn`` the library's log callback, or stops logging when it is
    None, and keeps every callback the library may still call."""
    global _current, _calls, _started, _unsure
    # Only on a thread running a log callback does the library return
    # without waiting for the old callback's calls in progress.
    inside = getattr(_delivering, "depth", 0) > 0
    lib = _ffi.lib()
    with _lock:
        alone = _calls == 0
        _calls += 1
        _started += 1
        ticket = _started
        old = _current
    # Not a status: what an exception from the call leaves.
    s = -1
    try:
        s = lib.datum_connect_set_log_callback(level, fn if fn is not None else _ffi.LOG_FN(), None)
    finally:
        with _lock:
            _calls -= 1
            # No other call started while this one ran, so the library
            # swapped ``old`` for ``fn``.
            alone = alone and _started == ticket
            ok = s == _ffi.DATUM_CONNECT_OK
            # A failure with an unchanged status, and only that, left the
            # library's callback as it was. An exception may have come after
            # the library took ``fn``, so it counts as any other failure.
            unchanged = s in _UNCHANGED
            if not ok and not unchanged and fn is not None:
                _keep(fn)
            if alone:
                if ok:
                    if old is not None and inside:
                        _keep(old)
                    _current, _unsure = fn, False
            elif not unchanged:
                # The library holds one of these callbacks and may still be
                # running the others: keep them all.
                for f in (old, _current, fn):
                    if f is not None:
                        _keep(f)
                _unsure = True
                if ok:
                    _current = fn
    if s != _ffi.DATUM_CONNECT_OK:
        raise error_for(s, _ffi.last_error_message())


# No library thread may log into a finalized interpreter.
atexit.register(disable_logging)
