# Copyright 2026 Datum Cloud, Inc.
# SPDX-License-Identifier: Apache-2.0
"""The contract's value objects: states, configuration, network, path,
stats and events."""

from __future__ import annotations

import ctypes as C
import enum
import ipaddress
import weakref
from dataclasses import dataclass, field
from os import PathLike

from . import _ffi
from .errors import ConnectError, InvalidConfigError, check, error_for


class State(str, enum.Enum):
    """The client's states, with the contract's names as values."""

    DOWN = "down"
    CONNECTING = "connecting"
    UP = "up"
    FALLBACK = "fallback"
    REVOKED = "revoked"
    REPLACED = "replaced"
    INCOMPATIBLE = "incompatible"

    @property
    def terminal(self) -> bool:
        """Whether the state ends the run and stays after it."""
        return self in (State.REVOKED, State.REPLACED, State.INCOMPATIBLE)

    @property
    def forwarding(self) -> bool:
        """Whether a tunnel is up, so the client has a network."""
        return self in (State.UP, State.FALLBACK)

    def __str__(self) -> str:
        return self.value


# datum_connect_state values, in order.
_STATES = [
    State.DOWN,
    State.CONNECTING,
    State.UP,
    State.FALLBACK,
    State.REVOKED,
    State.REPLACED,
    State.INCOMPATIBLE,
]


def state_of(code: int) -> State:
    return _STATES[code] if 0 <= code < len(_STATES) else State.DOWN


class Transport(str, enum.Enum):
    """How a tunnel reached the provider."""

    H3 = "h3"
    H2 = "h2"

    def __str__(self) -> str:
        return self.value


class HttpMode(str, enum.Enum):
    """Which HTTP versions the client may use."""

    #: HTTP/3, falling back to HTTP/2. The default.
    AUTO = "auto"
    #: HTTP/3 only.
    H3 = "h3"
    #: HTTP/2 only.
    H2 = "h2"


_MODE_CODES = {HttpMode.AUTO: 0, HttpMode.H3: 1, HttpMode.H2: 2}


def _transport_of(code: int) -> Transport | None:
    return {1: Transport.H3, 2: Transport.H2}.get(code)


@dataclass(frozen=True)
class Backoff:
    """The wait between reconnect attempts, in seconds.

    It grows exponentially from ``initial`` to ``max``. A tunnel that stays
    up for more than a minute resets it.
    """

    initial: float = 1.0
    max: float = 30.0


@dataclass(frozen=True)
class Config:
    """A client's tunnel configuration.

    Attributes:
        authority: Required. The provider's authority, ``host`` or
            ``host:port``, sent exactly as the provider expects it.
        vpc: Required. The VPC to join, as ``namespace/name``.
        endpoint: Where to connect, ``host:port``, when it differs from
            ``authority``.
        server_name: The TLS server name to verify, when it differs from the
            authority's host.
        root_cas_pem: PEM certificates that verify the provider, instead of
            the system's trust store. ``None`` uses the system's trust store;
            an empty value is an error.
        http: Which HTTP versions to use, as an :class:`HttpMode` or its
            value. Any other value is an error.
        h3_retry: Seconds a tunnel on HTTP/2 waits before trying to move back
            to HTTP/3. ``None`` or ``0`` never moves back.
        dial_timeout: Seconds one connection attempt may take.
        backoff: The reconnect backoff.
    """

    authority: str
    vpc: str
    endpoint: str | None = None
    server_name: str | None = None
    root_cas_pem: str | bytes | None = None
    http: HttpMode = HttpMode.AUTO
    h3_retry: float | None = 30.0
    dial_timeout: float = 15.0
    backoff: Backoff = field(default_factory=Backoff)

    @classmethod
    def with_root_cas_file(
        cls, path: str | PathLike[str], /, authority: str, vpc: str, **kwargs: object
    ) -> Config:
        """A configuration that verifies the provider with the PEM file at
        ``path``. An empty file is an error when the client is created."""
        with open(path, "rb") as f:
            pem = f.read()
        return cls(authority=authority, vpc=vpc, root_cas_pem=pem, **kwargs)  # type: ignore[arg-type]

    def _build(self) -> int:
        """A new datum_connect_config handle holding this configuration. The caller
        frees it."""
        lib = _ffi.lib()
        cfg = _ffi.handle()
        check(lib.datum_connect_config_new(C.byref(cfg)))
        try:
            _set_str(lib.datum_connect_config_set_authority, cfg, self.authority)
            _set_str(lib.datum_connect_config_set_vpc, cfg, self.vpc)
            if self.endpoint:
                _set_str(lib.datum_connect_config_set_endpoint, cfg, self.endpoint)
            if self.server_name:
                _set_str(lib.datum_connect_config_set_server_name, cfg, self.server_name)
            if self.root_cas_pem is not None:
                if len(self.root_cas_pem) == 0:
                    raise InvalidConfigError(
                        "root_cas_pem is empty; omit it to use the system's trust store"
                    )
                _set_str(lib.datum_connect_config_set_root_ca_pem, cfg, self.root_cas_pem)
            try:
                mode = HttpMode(self.http)
            except ValueError:
                modes = ", ".join(repr(m.value) for m in HttpMode)
                raise InvalidConfigError(
                    f"http must be an HttpMode or one of {modes}, not {self.http!r}"
                ) from None
            check(lib.datum_connect_config_set_http(cfg, _MODE_CODES[mode]))
            check(
                lib.datum_connect_config_set_h3_retry_ms(cfg, _ms(self.h3_retry or 0, "h3_retry"))
            )
            check(
                lib.datum_connect_config_set_dial_timeout_ms(
                    cfg, _ms(self.dial_timeout, "dial_timeout")
                )
            )
            check(
                lib.datum_connect_config_set_backoff_ms(
                    cfg,
                    _ms(self.backoff.initial, "backoff.initial"),
                    _ms(self.backoff.max, "backoff.max"),
                )
            )
        except BaseException:
            lib.datum_connect_config_free(cfg)
            raise
        assert cfg.value is not None
        return cfg.value


def _set_str(setter: object, cfg: object, value: str | bytes) -> None:
    b = _ffi.utf8(value)
    check(setter(cfg, b, len(b)))  # type: ignore[operator]


def _ms(seconds: float, name: str) -> int:
    if seconds < 0:
        raise InvalidConfigError(f"{name} must not be negative")
    try:
        milliseconds = round(seconds * 1000)
    except (OverflowError, ValueError) as e:
        raise InvalidConfigError(f"{name} must be finite") from e
    if milliseconds >= 2**64:
        raise InvalidConfigError(f"{name} exceeds the maximum supported duration")
    return milliseconds


def _prefix(p: _ffi.Ip6Prefix) -> ipaddress.IPv6Network:
    return ipaddress.IPv6Network((bytes(p.addr), p.len), strict=False)


@dataclass(frozen=True)
class Network:
    """What the provider assigned.

    Attributes:
        prefix: The connector's delegated IPv6 prefix, such as a /96.
        address: The IPv6 address the client sends from.
        routes: The IPv6 destinations the client may reach.
        mtu: The inner packet size to configure on the device.
    """

    prefix: ipaddress.IPv6Network
    address: ipaddress.IPv6Address
    routes: tuple[ipaddress.IPv6Network, ...]
    mtu: int
    # The library's network, for apply(). None for one built by hand.
    _handle: _ffi.Handle | None = field(default=None, repr=False, compare=False)

    def __str__(self) -> str:
        routes = ", ".join(str(r) for r in self.routes) or "none"
        return f"{self.address} in {self.prefix}, routes {routes}, mtu {self.mtu}"

    def apply(self, ifname: str) -> None:
        """Applies this network to the interface named ``ifname``.

        It sets the interface's MTU, assigns the address, brings it up and
        routes each of the network's routes through it, removing what an
        earlier network added that this one doesn't have. Applying the same
        network again changes nothing. The client never does this itself.

        Needs ``CAP_NET_ADMIN`` on Linux; without it, or when no interface
        has that name, it raises :class:`~datum_connect.DeviceError`. Other
        platforms raise :class:`~datum_connect.UnsupportedError` before
        changing anything. A malformed name raises
        :class:`~datum_connect.InvalidArgumentError`. It waits for the
        system, so it must not be called from a library callback. Only a
        network the client reported can be applied.
        """
        if self._handle is None:
            raise ValueError("only a network the client reported can be applied")
        if getattr(_ffi.in_callback, "active", False):
            raise RuntimeError("apply must not be called from a library callback")
        b = _ffi.utf8(ifname)
        with self._handle.use() as p:
            check(_ffi.lib().datum_connect_network_apply(b, len(b), p))

    @classmethod
    def _take(cls, h: int) -> Network:
        """Reads a datum_connect_network handle and takes ownership of it:
        it is freed when the returned network is collected."""
        lib = _ffi.lib()
        try:
            prefix = _ffi.Ip6Prefix()
            check(lib.datum_connect_network_prefix(h, C.byref(prefix)))
            addr = (C.c_uint8 * 16)()
            check(lib.datum_connect_network_address(h, C.byref(addr)))
            mtu = C.c_uint16()
            check(lib.datum_connect_network_mtu(h, C.byref(mtu)))
            count = C.c_size_t()
            check(lib.datum_connect_network_route_count(h, C.byref(count)))
            routes = []
            for i in range(count.value):
                r = _ffi.Ip6Prefix()
                check(lib.datum_connect_network_route(h, i, C.byref(r)))
                routes.append(_prefix(r))
        except BaseException:
            lib.datum_connect_network_free(h)
            raise
        handle = _ffi.Handle(h, lib.datum_connect_network_free, "network")
        n = cls(
            prefix=_prefix(prefix),
            address=ipaddress.IPv6Address(bytes(addr)),
            routes=tuple(routes),
            mtu=mtu.value,
            _handle=handle,
        )
        weakref.finalize(n, handle.close)
        return n


@dataclass(frozen=True)
class Path:
    """How the tunnel reached the provider.

    Attributes:
        transport: HTTP/3 or HTTP/2.
        fallback: True when the preferred path failed, or was skipped, and
            this one was used instead.
    """

    transport: Transport
    fallback: bool


@dataclass(frozen=True)
class Stats:
    """Counters of what the client forwarded. They never reset while the
    client exists.

    Attributes:
        packets_out: Packets sent into the tunnel.
        bytes_out: Bytes sent into the tunnel.
        packets_in: Packets delivered to the device.
        bytes_in: Bytes delivered to the device.
        reconnects: Tunnels that came up and later went down.
        dropped: Device packets the client did not send.
        path: The current tunnel's path, ``None`` while down.
    """

    packets_out: int
    bytes_out: int
    packets_in: int
    bytes_in: int
    reconnects: int
    dropped: int
    path: Path | None

    @classmethod
    def _of(cls, s: _ffi.StatsStruct) -> Stats:
        t = _transport_of(s.transport)
        return cls(
            packets_out=s.packets_out,
            bytes_out=s.bytes_out,
            packets_in=s.packets_in,
            bytes_in=s.bytes_in,
            reconnects=s.reconnects,
            dropped=s.dropped,
            path=Path(t, bool(s.fallback)) if t else None,
        )


@dataclass(frozen=True)
class Event:
    """One state change.

    Attributes:
        state: The state the client entered.
        network: The network, for ``up`` and ``fallback``.
        path: The path, for ``up`` and ``fallback``.
        error: Why, for ``down`` and the terminal states. A ``down`` with no
            error is the client stopping.
    """

    state: State
    network: Network | None = None
    path: Path | None = None
    error: ConnectError | None = None

    def __str__(self) -> str:
        if self.network is not None and self.path is not None:
            return f"{self.state} ({self.path.transport}): {self.network}"
        if self.error is not None:
            return f"{self.state}: {self.error}"
        return str(self.state)

    @classmethod
    def _read(cls, h: int) -> Event:
        """Reads a datum_connect_event handle. It doesn't free it."""
        lib = _ffi.lib()
        st = C.c_uint32()
        check(lib.datum_connect_event_state(h, C.byref(st)))
        state = state_of(st.value)

        network = None
        nh = _ffi.handle()
        if lib.datum_connect_event_network(h, C.byref(nh)) == _ffi.DATUM_CONNECT_OK and nh.value:
            network = Network._take(nh.value)

        path = None
        t, fb = C.c_uint32(), C.c_bool()
        if lib.datum_connect_event_path(h, C.byref(t), C.byref(fb)) == _ffi.DATUM_CONNECT_OK:
            tr = _transport_of(t.value)
            if tr is not None:
                path = Path(tr, bool(fb.value))

        error = None
        es, http = _ffi.status(), C.c_uint16()
        if lib.datum_connect_event_error(h, C.byref(es), C.byref(http)) == _ffi.DATUM_CONNECT_OK:
            _, message = _ffi.copy_string(lib.datum_connect_event_error_message, h)
            s, versions = _ffi.copy_string(lib.datum_connect_event_supported_versions, h)
            error = error_for(
                es.value,
                message,
                http_status=http.value,
                supported_versions=tuple(v for v in versions.split(",") if v)
                if s == _ffi.DATUM_CONNECT_OK
                else (),
            )
        return cls(state=state, network=network, path=path, error=error)
