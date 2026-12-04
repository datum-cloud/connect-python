# Copyright 2026 Datum Cloud, Inc.
# SPDX-License-Identifier: Apache-2.0
"""The Datum Connect SDK for Python.

It connects an application or a device outside Datum's platform to a
Galactic VPC (gVPC) through a MASQUE CONNECT-IP tunnel, over HTTP/3 with
fallback to HTTP/2. It keeps the tunnel up, reports its state, and hands
the caller the network to apply.

It is a binding to ``libdatum_connect``, the SDK's C library, which it
loads on first use from ``DATUM_CONNECT_LIBRARY``, from a copy bundled in
the package, or from the system library path.

Example::

    from datum_connect import Client, Config, Device, GrantSource

    config = Config(authority="masque.example.net", vpc="tenant-ns/vpc")
    with Client(config, GrantSource.file("/etc/datum/grant.json")) as client:
        client.subscribe(print)
        with Device.tun() as tun:
            client.run(tun)
"""

from __future__ import annotations

import ctypes as _C

from . import _ffi
from ._ffi import LibraryNotFoundError
from .client import Client, EventHandler
from .credential import (
    CallbackSource,
    Credential,
    CredentialSource,
    EnvSource,
    FileSource,
    GrantSource,
    StaticSource,
    grant_vpc,
)
from .device import INNER_MTU, Device, PacketDevice
from .errors import (
    AlreadyRunningError,
    ConnectError,
    CredentialRefusedError,
    DeviceError,
    ErrorKind,
    InCallbackError,
    IncompatibleContractError,
    InternalError,
    InvalidArgumentError,
    InvalidConfigError,
    NetworkChangedError,
    NoAssignmentError,
    NotRunningError,
    ProviderStatusError,
    QueueFullError,
    ReplacedError,
    RevokedError,
    TransientError,
    UnsupportedError,
)
from .log import TRACE, disable_logging, set_logger
from .model import (
    Backoff,
    Config,
    Event,
    Network,
    Path,
    State,
    Stats,
    Transport,
    TransportMode,
)

#: This package's version.
__version__ = "0.1.0"


def contract_version() -> str:
    """The contract version the SDK meets, such as ``"0.1"``. The client
    sends it with every request."""
    v = _ffi.lib().datum_connect_contract_version()
    return v.decode() if v else ""


def sdk_version() -> str:
    """The C library's build version, which the client sends to the
    provider for diagnostics."""
    v = _ffi.lib().datum_connect_sdk_version()
    return v.decode() if v else ""


def init(*, worker_threads: int = 0) -> None:
    """Sets the library's options. Call it before anything else, or not at
    all; 0 worker threads means the library's default, 2, and the most is
    256.

    Raises :class:`AlreadyRunningError` once the library has started, and
    :class:`InvalidArgumentError` outside the range 0 to 256.
    """
    from .errors import check

    if not 0 <= worker_threads <= 256:
        raise InvalidArgumentError(
            "worker_threads must be between 0 and 256",
            status=_ffi.DATUM_CONNECT_ERR_INVALID_ARGUMENT,
        )
    opts = _ffi.InitOptions(size=_C.sizeof(_ffi.InitOptions), worker_threads=worker_threads)
    check(_ffi.lib().datum_connect_init(_C.byref(opts)))


__all__ = [
    "INNER_MTU",
    "TRACE",
    "AlreadyRunningError",
    "Backoff",
    "CallbackSource",
    "Client",
    "Config",
    "ConnectError",
    "Credential",
    "CredentialRefusedError",
    "CredentialSource",
    "Device",
    "DeviceError",
    "EnvSource",
    "ErrorKind",
    "Event",
    "EventHandler",
    "FileSource",
    "GrantSource",
    "InCallbackError",
    "IncompatibleContractError",
    "InternalError",
    "InvalidArgumentError",
    "InvalidConfigError",
    "LibraryNotFoundError",
    "Network",
    "NetworkChangedError",
    "NoAssignmentError",
    "NotRunningError",
    "PacketDevice",
    "Path",
    "ProviderStatusError",
    "QueueFullError",
    "ReplacedError",
    "RevokedError",
    "State",
    "StaticSource",
    "Stats",
    "TransientError",
    "Transport",
    "TransportMode",
    "UnsupportedError",
    "__version__",
    "contract_version",
    "disable_logging",
    "grant_vpc",
    "init",
    "sdk_version",
    "set_logger",
]
