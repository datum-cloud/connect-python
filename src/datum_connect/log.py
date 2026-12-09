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
from .errors import check

#: Below DEBUG, for the library's trace records.
TRACE = 5
logging.addLevelName(TRACE, "TRACE")

# datum_connect_log_level to logging level.
_TO_PY = {1: logging.ERROR, 2: logging.WARNING, 3: logging.INFO, 4: logging.DEBUG, 5: TRACE}

_lock = threading.Lock()
# Whether a callback is installed.
_installed = False
# Every callback ever installed. The library copies its sink before calling
# it, so a replaced callback may still run: none is ever freed.
_keep: list[object] = []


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
    """
    global _installed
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
        try:
            name = C.string_at(target, tlen).decode("utf-8", "replace").replace("::", ".")
            text = C.string_at(message, mlen).decode("utf-8", "replace")
            base.getChild(name).log(_TO_PY.get(lvl, logging.DEBUG), "%s", text)
        except Exception:  # pragma: no cover - nothing may unwind into C
            pass
        finally:
            _ffi.in_callback.active = outer

    fn = _ffi.LOG_FN(forward)
    with _lock:
        _keep.append(fn)
        check(_ffi.lib().datum_connect_set_log_callback(_dc_level(level), fn, None))
        _installed = True


def disable_logging() -> None:
    """Stops sending the library's records to Python."""
    global _installed
    with _lock:
        if not _installed:
            return
        check(_ffi.lib().datum_connect_set_log_callback(0, _ffi.LOG_FN(), None))
        _installed = False


# No library thread may log into a finalized interpreter.
atexit.register(disable_logging)
