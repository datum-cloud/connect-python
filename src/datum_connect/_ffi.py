# Copyright 2026 Datum Cloud, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Loading libdatum_connect and declaring its functions.

Everything that touches ctypes lives here or next to the handle that owns
it. The rest of the package works with Python values.
"""

from __future__ import annotations

import contextlib
import ctypes as C
import ctypes.util
import os
import sys
import threading
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

#: The C ABI this package is written against: ``DATUM_CONNECT_ABI_VERSION``
#: in ``datum_connect.h``.
ABI_VERSION = 2

# datum_connect_status values. They mirror the header; errors.py maps them
# to classes.
DATUM_CONNECT_OK = 0
DATUM_CONNECT_ERR_INVALID_CONFIG = 1
DATUM_CONNECT_ERR_CREDENTIAL_REFUSED = 2
DATUM_CONNECT_ERR_REVOKED = 3
DATUM_CONNECT_ERR_REPLACED = 4
DATUM_CONNECT_ERR_INCOMPATIBLE_CONTRACT = 5
DATUM_CONNECT_ERR_NETWORK_CHANGED = 6
DATUM_CONNECT_ERR_NO_ASSIGNMENT = 7
DATUM_CONNECT_ERR_PROVIDER_STATUS = 8
DATUM_CONNECT_ERR_DEVICE = 9
DATUM_CONNECT_ERR_TRANSIENT = 10
DATUM_CONNECT_ERR_UNSUPPORTED = 11
DATUM_CONNECT_ERR_ALREADY_RUNNING = 12
DATUM_CONNECT_ERR_NULL = 100
DATUM_CONNECT_ERR_UTF8 = 101
DATUM_CONNECT_ERR_BUFFER_TOO_SMALL = 102
DATUM_CONNECT_ERR_TIMEOUT = 103
DATUM_CONNECT_ERR_FULL = 104
DATUM_CONNECT_ERR_INVALID_ARGUMENT = 105
DATUM_CONNECT_ERR_NOT_RUNNING = 106
DATUM_CONNECT_ERR_NOT_FOUND = 107
DATUM_CONNECT_ERR_STOPPED = 108
DATUM_CONNECT_ERR_IN_CALLBACK = 109
DATUM_CONNECT_ERR_PANIC = 199

# Opaque handles are plain pointers on this side.
handle = C.c_void_p
status = C.c_int32
size_p = C.POINTER(C.c_size_t)


class Ip6Prefix(C.Structure):
    """``datum_connect_ip6_prefix``."""

    _fields_ = [("addr", C.c_uint8 * 16), ("len", C.c_uint8)]


class StatsStruct(C.Structure):
    """``datum_connect_stats``. Build it with :func:`new_stats`, which sets
    ``size`` as the library requires."""

    _fields_ = [
        ("size", C.c_size_t),
        ("packets_out", C.c_uint64),
        ("bytes_out", C.c_uint64),
        ("packets_in", C.c_uint64),
        ("bytes_in", C.c_uint64),
        ("reconnects", C.c_uint64),
        ("dropped", C.c_uint64),
        ("transport", C.c_uint32),
        ("fallback", C.c_bool),
    ]


def new_stats() -> StatsStruct:
    """An empty ``datum_connect_stats`` with its ``size`` set."""
    return StatsStruct(size=C.sizeof(StatsStruct))


class InitOptions(C.Structure):
    """``datum_connect_init_options``. ``size`` must be
    ``sizeof(datum_connect_init_options)``."""

    _fields_ = [("size", C.c_size_t), ("worker_threads", C.c_uint32)]


# Callback types. Each is called on a library thread; ctypes takes the GIL
# for the call.
EVENT_FN = C.CFUNCTYPE(None, C.c_void_p, C.c_void_p)
CREDENTIAL_FN = C.CFUNCTYPE(None, C.c_void_p, C.c_void_p)
PACKET_FN = C.CFUNCTYPE(None, C.c_void_p, C.POINTER(C.c_uint8), C.c_size_t)
LOG_FN = C.CFUNCTYPE(
    None,
    C.c_void_p,
    C.c_uint32,
    C.POINTER(C.c_char),
    C.c_size_t,
    C.POINTER(C.c_char),
    C.c_size_t,
)

# name: (argtypes, restype). A restype of `status` means the function
# returns a datum_connect_status.
_PROTOTYPES: dict[str, tuple[list[object], object]] = {
    "datum_connect_init": ([C.POINTER(InitOptions)], status),
    "datum_connect_last_error_message": ([C.c_char_p, C.c_size_t, size_p], status),
    "datum_connect_status_name": ([C.c_int32], C.c_char_p),
    "datum_connect_contract_version": ([], C.c_char_p),
    "datum_connect_sdk_version": ([], C.c_char_p),
    # Client.
    "datum_connect_client_new": ([handle, handle, C.POINTER(handle)], status),
    "datum_connect_client_start": ([handle, handle], status),
    "datum_connect_client_stop": ([handle], status),
    "datum_connect_client_wait": ([handle, C.c_int64, C.POINTER(status)], status),
    "datum_connect_client_next_event": ([handle, C.c_int64, C.POINTER(handle)], status),
    "datum_connect_client_events_missed": ([handle, C.POINTER(C.c_uint64)], status),
    "datum_connect_client_set_event_callback": ([handle, EVENT_FN, C.c_void_p], status),
    "datum_connect_client_network_changed": ([handle], status),
    "datum_connect_client_state": ([handle, C.POINTER(C.c_uint32)], status),
    "datum_connect_client_network": ([handle, C.POINTER(handle)], status),
    "datum_connect_client_stats": ([handle, C.POINTER(StatsStruct)], status),
    "datum_connect_client_free": ([handle], status),
    # Configuration.
    "datum_connect_config_new": ([C.POINTER(handle)], status),
    "datum_connect_config_free": ([handle], None),
    "datum_connect_config_set_authority": ([handle, C.c_char_p, C.c_size_t], status),
    "datum_connect_config_set_vpc": ([handle, C.c_char_p, C.c_size_t], status),
    "datum_connect_config_set_endpoint": ([handle, C.c_char_p, C.c_size_t], status),
    "datum_connect_config_set_server_name": ([handle, C.c_char_p, C.c_size_t], status),
    "datum_connect_config_set_root_ca_pem": ([handle, C.c_char_p, C.c_size_t], status),
    "datum_connect_config_set_http": ([handle, C.c_uint32], status),
    "datum_connect_config_set_h3_retry_ms": ([handle, C.c_uint64], status),
    "datum_connect_config_set_dial_timeout_ms": ([handle, C.c_uint64], status),
    "datum_connect_config_set_backoff_ms": ([handle, C.c_uint64, C.c_uint64], status),
    # Credentials.
    "datum_connect_credential_static": ([C.c_char_p, C.c_size_t, C.POINTER(handle)], status),
    "datum_connect_credential_file": ([C.c_char_p, C.c_size_t, C.POINTER(handle)], status),
    "datum_connect_credential_env": ([C.c_char_p, C.c_size_t, C.POINTER(handle)], status),
    "datum_connect_credential_grant_file": ([C.c_char_p, C.c_size_t, C.POINTER(handle)], status),
    "datum_connect_credential_grant_env": ([C.c_char_p, C.c_size_t, C.POINTER(handle)], status),
    "datum_connect_grant_file_vpc": (
        [C.c_char_p, C.c_size_t, C.c_char_p, C.c_size_t, size_p],
        status,
    ),
    "datum_connect_credential_callback": ([CREDENTIAL_FN, C.c_void_p, C.POINTER(handle)], status),
    "datum_connect_credential_request_reply": ([handle, C.c_char_p, C.c_size_t], status),
    "datum_connect_credential_request_fail": ([handle, C.c_char_p, C.c_size_t], status),
    "datum_connect_credential_source_free": ([handle], None),
    # Devices.
    "datum_connect_device_tun_create": (
        [C.c_char_p, C.c_size_t, C.c_uint16, C.POINTER(handle)],
        status,
    ),
    "datum_connect_device_name": ([handle, C.c_char_p, C.c_size_t, size_p], status),
    "datum_connect_device_from_fd": ([C.c_int, C.POINTER(handle)], status),
    "datum_connect_device_packets_new": (
        [PACKET_FN, C.c_void_p, C.c_size_t, C.POINTER(handle)],
        status,
    ),
    "datum_connect_device_packets_send": ([handle, C.c_char_p, C.c_size_t], status),
    "datum_connect_device_free": ([handle], None),
    # Events.
    "datum_connect_event_state": ([handle, C.POINTER(C.c_uint32)], status),
    "datum_connect_event_state_name": ([handle], C.c_char_p),
    "datum_connect_event_error": ([handle, C.POINTER(status), C.POINTER(C.c_uint16)], status),
    "datum_connect_event_error_message": ([handle, C.c_char_p, C.c_size_t, size_p], status),
    "datum_connect_event_supported_versions": ([handle, C.c_char_p, C.c_size_t, size_p], status),
    "datum_connect_event_network": ([handle, C.POINTER(handle)], status),
    "datum_connect_event_path": ([handle, C.POINTER(C.c_uint32), C.POINTER(C.c_bool)], status),
    "datum_connect_event_free": ([handle], None),
    # Networks.
    "datum_connect_network_prefix": ([handle, C.POINTER(Ip6Prefix)], status),
    "datum_connect_network_address": ([handle, C.POINTER(C.c_uint8 * 16)], status),
    "datum_connect_network_mtu": ([handle, C.POINTER(C.c_uint16)], status),
    "datum_connect_network_route_count": ([handle, size_p], status),
    "datum_connect_network_route": ([handle, C.c_size_t, C.POINTER(Ip6Prefix)], status),
    "datum_connect_network_format": ([handle, C.c_char_p, C.c_size_t, size_p], status),
    "datum_connect_network_free": ([handle], None),
    "datum_connect_ip6_prefix_format": (
        [C.POINTER(Ip6Prefix), C.c_char_p, C.c_size_t, size_p],
        status,
    ),
    "datum_connect_network_apply": ([C.c_char_p, C.c_size_t, handle], status),
    # Logs.
    "datum_connect_set_log_callback": ([C.c_uint32, LOG_FN, C.c_void_p], status),
}


def _shared_names() -> list[str]:
    if sys.platform == "darwin":
        return ["libdatum_connect.dylib"]
    if sys.platform == "win32":
        return ["datum_connect.dll"]
    # The library's soname carries the ABI version; an installed copy may
    # have only that name.
    return [f"libdatum_connect.so.{ABI_VERSION}", "libdatum_connect.so"]


def _candidates() -> list[str]:
    """Where to look for the library, most specific first."""
    found: list[str] = []
    env = os.environ.get("DATUM_CONNECT_LIBRARY")
    if env:
        # An explicit choice: use it or fail, never fall through.
        return [env]
    bundled = Path(__file__).parent / "_lib"
    found += [str(bundled / n) for n in _shared_names() if (bundled / n).exists()]
    system = ctypes.util.find_library("datum_connect")
    if system:
        found.append(system)
    return found


class LibraryNotFoundError(ImportError):
    """libdatum_connect could not be loaded."""


def _load() -> C.CDLL:
    tried: list[str] = []
    for path in _candidates():
        try:
            lib = C.CDLL(path)
        except OSError as e:
            tried.append(f"{path}: {e}")
            continue
        get_abi_version = _symbol(lib, path, "datum_connect_abi_version")
        get_abi_version.argtypes = []
        get_abi_version.restype = C.c_uint32
        abi = get_abi_version()
        if abi != ABI_VERSION:
            raise LibraryNotFoundError(
                f"{path} has C ABI version {abi}; this package needs {ABI_VERSION}"
            )
        for name, (args, res) in _PROTOTYPES.items():
            f = _symbol(lib, path, name)
            f.argtypes = args
            f.restype = res
        return lib
    detail = "; ".join(tried) if tried else "no candidate found"
    raise LibraryNotFoundError(
        "cannot load libdatum_connect "
        f"({detail}). Set DATUM_CONNECT_LIBRARY to its path, install a wheel "
        "that bundles it, or put it on the system library path."
    )


def _symbol(lib: C.CDLL, path: str, name: str) -> Any:
    try:
        return getattr(lib, name)
    except AttributeError as e:
        raise LibraryNotFoundError(f"{path} is missing the required symbol {name}") from e


class Handle:
    """An owned library handle, freed once no call is using it.

    Calls borrow the pointer with :meth:`use`. :meth:`close` marks the
    handle closed at once, so new calls fail, then waits for calls in
    flight to return before freeing it. Library calls that wait are made of
    short slices, so that wait is short. Other closes wait for it too.
    """

    def __init__(self, ptr: int, free: Callable[[int], object], what: str) -> None:
        self._ptr: int | None = ptr
        self._free = free
        self._what = what
        self._users = 0
        # Whether a close is freeing the handle. New calls fail meanwhile,
        # and other closes wait for it.
        self._closing = False
        self._cond = threading.Condition()

    @contextlib.contextmanager
    def use(self) -> Iterator[int]:
        with self._cond:
            ptr = self._ptr
            if ptr is None:
                from .errors import NotRunningError

                raise NotRunningError(f"the {self._what} is closed")
            self._users += 1
        try:
            yield ptr
        finally:
            with self._cond:
                self._users -= 1
                self._cond.notify_all()

    @property
    def closed(self) -> bool:
        return self._ptr is None

    def close(self, before_wait: Callable[[int], object] | None = None) -> bool:
        """Frees the handle once unused. Returns False if it was closed
        already. ``before_wait`` runs on the pointer first, such as to stop a
        client so its waiters return.

        A close while another is in progress waits for that one to finish,
        so every caller returns only once the object is freed; the library
        frees it once.

        If the free function returns a status other than
        ``DATUM_CONNECT_OK``, the library kept the object: the handle stays
        open, so a later close can free it, and the error is raised.
        """
        with self._cond:
            self._cond.wait_for(lambda: not self._closing)
            ptr, self._ptr = self._ptr, None
            if ptr is None:
                return False
            self._closing = True
        try:
            if before_wait is not None:
                before_wait(ptr)
            with self._cond:
                self._cond.wait_for(lambda: self._users == 0)
            s = self._free(ptr)
        except BaseException:
            self._end_close(ptr)
            raise
        if isinstance(s, int) and s != DATUM_CONNECT_OK:
            message = last_error_message()
            self._end_close(ptr)
            from .errors import error_for

            raise error_for(s, message)
        self._end_close(None)
        return True

    def _end_close(self, ptr: int | None) -> None:
        """Ends a close: ``ptr`` puts back a pointer the library kept."""
        with self._cond:
            self._ptr = ptr
            self._closing = False
            self._cond.notify_all()


#: Set while this thread runs a callback from the library. Calls that wait
#: on the library must not happen then.
in_callback = threading.local()


_lib: C.CDLL | None = None
_lib_lock = threading.Lock()


def lib() -> C.CDLL:
    """The loaded library, loaded on first use."""
    global _lib
    if _lib is None:
        with _lib_lock:
            if _lib is None:
                _lib = _load()
    return _lib


def last_error_message() -> str:
    """The calling thread's most recent error message from the library."""
    needed = C.c_size_t(0)
    buf = C.create_string_buffer(512)
    s = lib().datum_connect_last_error_message(buf, len(buf), C.byref(needed))
    if s == DATUM_CONNECT_ERR_BUFFER_TOO_SMALL:
        buf = C.create_string_buffer(needed.value)
        lib().datum_connect_last_error_message(buf, len(buf), None)
    return buf.value.decode("utf-8", errors="replace")


def status_name(code: int) -> str:
    name = lib().datum_connect_status_name(code)
    return name.decode() if name else f"status {code}"


def copy_string(fn: object, *args: object) -> tuple[int, str]:
    """Calls a function that copies a string out into a caller buffer.

    Retries once with the size the library asks for. Returns the status and
    the string, empty unless the status is DATUM_CONNECT_OK.
    """
    needed = C.c_size_t(0)
    buf = C.create_string_buffer(256)
    s = fn(*args, buf, len(buf), C.byref(needed))  # type: ignore[operator]
    if s == DATUM_CONNECT_ERR_BUFFER_TOO_SMALL:
        buf = C.create_string_buffer(needed.value)
        s = fn(*args, buf, len(buf), C.byref(needed))  # type: ignore[operator]
    ok = s == DATUM_CONNECT_OK
    return s, (buf.value.decode("utf-8", errors="replace") if ok else "")


def utf8(value: str | bytes) -> bytes:
    return value if isinstance(value, bytes) else value.encode("utf-8")
