# Copyright 2026 Datum Cloud, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Tests that need the C library but no provider.

Scenario IDs refer to the Datum Connect SDK contract.
"""

from __future__ import annotations

import gc
import ipaddress
import json
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import datum_connect as dc
from datum_connect import _ffi


def test_versions() -> None:
    assert dc.contract_version() == "0.2"
    assert dc.sdk_version()
    assert _ffi.lib().datum_connect_abi_version() == _ffi.ABI_VERSION


@pytest.mark.parametrize(
    "abi, message",
    [
        (None, "is missing the required symbol datum_connect_abi_version"),
        (_ffi.ABI_VERSION + 1, f"has C ABI version {_ffi.ABI_VERSION + 1}"),
        (_ffi.ABI_VERSION, "is missing the required symbol datum_connect_init"),
    ],
)
def test_library_load_reports_incompatible_abi_and_missing_symbols(
    abi: int | None, message: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    lib = SimpleNamespace()
    if abi is not None:
        lib.datum_connect_abi_version = lambda: abi
    monkeypatch.setattr(_ffi, "_candidates", lambda: ["chosen-library"])
    monkeypatch.setattr(_ffi.C, "CDLL", lambda _path: lib)
    with pytest.raises(dc.LibraryNotFoundError, match=f"chosen-library {message}"):
        _ffi._load()


@pytest.mark.parametrize("threads", [-1, 257, 2**32])
def test_init_rejects_out_of_range_worker_threads(threads: int) -> None:
    with pytest.raises(dc.InvalidArgumentError, match="worker_threads"):
        dc.init(worker_threads=threads)


def test_state_names_are_the_contracts() -> None:
    assert [s.value for s in dc.State] == [
        "down",
        "connecting",
        "up",
        "fallback",
        "revoked",
        "replaced",
        "incompatible",
    ]
    assert {s for s in dc.State if s.terminal} == {
        dc.State.REVOKED,
        dc.State.REPLACED,
        dc.State.INCOMPATIBLE,
    }


@pytest.mark.parametrize(
    "authority, vpc",
    [("", "ns/vpc"), ("masque.example.net", ""), ("bad authority", "ns/vpc")],
)
def test_core01_masque01_invalid_config(authority: str, vpc: str) -> None:
    with pytest.raises(dc.InvalidConfigError):
        dc.Client(dc.Config(authority=authority, vpc=vpc), dc.StaticSource("t"))


def test_core01_negative_durations() -> None:
    cfg = dc.Config(authority="a.example", vpc="ns/vpc", backoff=dc.Backoff(-1, 1))
    with pytest.raises(dc.InvalidConfigError):
        dc.Client(cfg, dc.StaticSource("t"))


@pytest.mark.parametrize("timeout", [float("inf"), float("nan"), 2**64])
def test_core01_dial_timeout_must_fit_native_duration(timeout: float) -> None:
    cfg = dc.Config(authority="a.example", vpc="ns/vpc", dial_timeout=timeout)
    with pytest.raises(dc.InvalidConfigError, match="dial_timeout"):
        dc.Client(cfg, dc.StaticSource("t"))


@pytest.mark.parametrize("mode", ["quic", "H3", "", None, 3])
def test_core01_invalid_http_mode(mode: object) -> None:
    cfg = dc.Config(authority="a.example", vpc="ns/vpc", http=mode)  # type: ignore[arg-type]
    with pytest.raises(dc.InvalidConfigError, match="http"):
        dc.Client(cfg, dc.StaticSource("t"))


@pytest.mark.parametrize("mode", [*dc.HttpMode, "auto", "h3", "h2"])
def test_core01_supported_http_modes(mode: dc.HttpMode | str) -> None:
    cfg = dc.Config(authority="a.example", vpc="ns/vpc", http=mode)  # type: ignore[arg-type]
    with dc.Client(cfg, dc.StaticSource("t")) as c:
        assert c.state == dc.State.DOWN


@pytest.mark.parametrize("pem", [b"", ""])
def test_core01_empty_root_cas_are_invalid(pem: str | bytes) -> None:
    cfg = dc.Config(authority="a.example", vpc="ns/vpc", root_cas_pem=pem)
    with pytest.raises(dc.InvalidConfigError, match="root_cas_pem"):
        dc.Client(cfg, dc.StaticSource("t"))


def test_core01_empty_root_cas_file_is_invalid(tmp_path: Path) -> None:
    empty = tmp_path / "empty.pem"
    empty.write_bytes(b"")
    cfg = dc.Config.with_root_cas_file(empty, authority="a.example", vpc="ns/vpc")
    with pytest.raises(dc.InvalidConfigError, match="root_cas_pem"):
        dc.Client(cfg, dc.StaticSource("t"))


@pytest.mark.parametrize("pem", [b"\n", "  \n"])
def test_core01_root_cas_without_certificates_are_invalid(pem: str | bytes) -> None:
    cfg = dc.Config(authority="a.example", vpc="ns/vpc", root_cas_pem=pem)
    with pytest.raises(dc.InvalidConfigError):
        dc.Client(cfg, dc.StaticSource("t"))


def test_core01_omitted_root_cas_are_accepted() -> None:
    cfg = dc.Config(authority="a.example", vpc="ns/vpc")
    assert cfg.root_cas_pem is None
    with dc.Client(cfg, dc.StaticSource("t")) as c:
        assert c.state == dc.State.DOWN


def test_cred01_equality_and_redaction() -> None:
    assert dc.Credential("a") == dc.Credential("a")
    assert dc.Credential("a") != dc.Credential("b")
    assert "s3cret-token" not in repr(dc.Credential("s3cret-token"))


def test_cred03_empty_credential() -> None:
    with pytest.raises(dc.InvalidConfigError):
        dc.StaticSource("")
    with pytest.raises(ValueError):
        dc.Credential("")


def test_cred05_cred06_grant_vpc(tmp_path: Path) -> None:
    grant = tmp_path / "grant.json"
    grant.write_text(json.dumps({"credential": "tok", "vpc": "ns/vpc", "extra": 1}))
    assert dc.grant_vpc(grant) == "ns/vpc"
    bare = tmp_path / "bare"
    bare.write_text("just-a-token\n")
    assert dc.grant_vpc(bare) is None
    # Both are usable sources.
    dc.GrantSource.file(grant).close()
    dc.GrantSource.file(bare).close()


def test_client_before_start() -> None:
    with dc.Client(dc.Config(authority="a.example", vpc="ns/vpc"), dc.StaticSource("t")) as c:
        assert c.state == dc.State.DOWN
        assert c.network is None
        s = c.stats
        assert (s.packets_out, s.reconnects, s.dropped, s.path) == (0, 0, 0, None)
        assert c.next_event(0) is None
        # Before a start the library answers at once; the binding still
        # waits out the timeout, so a start from another thread is seen.
        t0 = time.monotonic()
        assert c.next_event(0.3) is None
        assert time.monotonic() - t0 >= 0.25
        assert c.events_missed == 0
        # CORE-21: a network change while not running does nothing.
        c.network_changed()
        assert c.state == dc.State.DOWN
        with pytest.raises(dc.NotRunningError):
            c.wait(0)


class EndedRun:
    """The library calls of a client whose run ended with ``status``, with
    ``events`` still in its queue. The event callback never comes, as when
    its delivery lags behind the end of the run. Other calls are real."""

    def __init__(self, status: int, events: list[dc.Event]) -> None:
        self.real = _ffi.lib()
        self.status = status
        self.events = events
        self.taken: dc.Event | None = None

    def __getattr__(self, name: str) -> Any:
        return getattr(self.real, name)

    def datum_connect_client_wait(self, _client: int, _timeout_ms: int, out: Any) -> int:
        out._obj.value = self.status
        return _ffi.DATUM_CONNECT_OK

    def datum_connect_client_next_event(self, _client: int, _timeout_ms: int, out: Any) -> int:
        if not self.events:
            return _ffi.DATUM_CONNECT_ERR_STOPPED
        self.taken = self.events.pop(0)
        out._obj.value = 1
        return _ffi.DATUM_CONNECT_OK

    def datum_connect_event_free(self, _event: Any) -> None:
        pass


def ended_run(monkeypatch: pytest.MonkeyPatch, status: int, events: list[dc.Event]) -> None:
    run = EndedRun(status, events)
    monkeypatch.setattr(_ffi, "lib", lambda: run)
    monkeypatch.setattr(dc.Event, "_read", classmethod(lambda _cls, _h: run.taken))


def test_wait_keeps_terminal_details_when_the_callback_lags(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from datum_connect.errors import error_for

    status = _ffi.DATUM_CONNECT_ERR_INCOMPATIBLE_CONTRACT
    error = error_for(status, "too old", supported_versions=("0.3", "0.4"))
    connecting = dc.Event(state=dc.State.CONNECTING)
    final = dc.Event(state=dc.State.INCOMPATIBLE, error=error)
    with dc.Client(dc.Config(authority="a.example", vpc="ns/vpc"), dc.StaticSource("t")) as c:
        ended_run(monkeypatch, status, [connecting, final])
        for _ in range(2):  # a second poll of the ended run, too
            t0 = time.monotonic()
            with pytest.raises(dc.IncompatibleContractError) as info:
                c.wait(0)
            assert time.monotonic() - t0 < 0.5
            assert info.value.supported_versions == ("0.3", "0.4")
        # The queue readers still get the events wait() took, in order.
        assert c.next_event(0) is connecting
        assert c.next_event(0) is final


def test_wait_on_an_ended_run_does_not_wait_for_the_callback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with dc.Client(dc.Config(authority="a.example", vpc="ns/vpc"), dc.StaticSource("t")) as c:
        ended_run(monkeypatch, _ffi.DATUM_CONNECT_ERR_REVOKED, [])
        t0 = time.monotonic()
        with pytest.raises(dc.RevokedError):
            c.wait(0)
        assert time.monotonic() - t0 < 0.5


def test_close_is_idempotent() -> None:
    c = dc.Client(dc.Config(authority="a.example", vpc="ns/vpc"), dc.StaticSource("t"))
    c.close()
    c.close()
    assert c.closed
    with pytest.raises(dc.NotRunningError):
        _ = c.state


def test_refused_free_keeps_the_handle_open() -> None:
    statuses = [_ffi.DATUM_CONNECT_ERR_IN_CALLBACK, _ffi.DATUM_CONNECT_OK]
    freed: list[int] = []

    def free(ptr: int) -> int:
        freed.append(ptr)
        return statuses.pop(0)

    h = _ffi.Handle(42, free, "client")
    with pytest.raises(dc.InCallbackError):
        h.close()
    assert not h.closed
    with h.use() as p:
        assert p == 42
    assert h.close()
    assert h.closed
    assert freed == [42, 42]
    assert not h.close()


def test_concurrent_closes_wait_for_the_free() -> None:
    freeing = threading.Event()
    release = threading.Event()
    freed: list[int] = []

    def free(ptr: int) -> int:
        freeing.set()
        assert release.wait(10)
        freed.append(ptr)
        return _ffi.DATUM_CONNECT_OK

    h = _ffi.Handle(42, free, "client")
    returned: dict[str, tuple[bool, list[int]]] = {}

    def closer(name: str) -> None:
        ok = h.close()
        returned[name] = (ok, list(freed))

    first = threading.Thread(target=closer, args=("first",))
    first.start()
    assert freeing.wait(10)
    second = threading.Thread(target=closer, args=("second",))
    second.start()
    second.join(0.3)
    assert second.is_alive(), "a second close returned while the first was freeing"
    with pytest.raises(dc.NotRunningError), h.use():
        pass
    release.set()
    first.join(10)
    second.join(10)
    assert returned == {"first": (True, [42]), "second": (False, [42])}


def test_refused_close_keeps_event_subscribers(monkeypatch: pytest.MonkeyPatch) -> None:
    c = dc.Client(dc.Config(authority="a.example", vpc="ns/vpc"), dc.StaticSource("t"))
    up = dc.Event(state=dc.State.UP)
    monkeypatch.setattr(dc.Event, "_read", classmethod(lambda _cls, _h: up))
    freed: list[bool] = []
    seen: list[tuple[dc.Event, bool]] = []
    real_free = c._h._free
    statuses = [_ffi.DATUM_CONNECT_ERR_IN_CALLBACK]

    def free(ptr: int) -> object:
        # An event the library delivers while the client is being freed.
        c._dispatch(None, 1)
        if statuses:
            return statuses.pop(0)
        s = real_free(ptr)
        freed.append(True)
        return s

    c._h._free = free
    c.subscribe(lambda e: seen.append((e, bool(freed))))
    with pytest.raises(dc.InCallbackError):
        c.close()
    assert not c.closed
    assert seen == []
    # The refused close kept the handler: it gets the next event.
    c._dispatch(None, 1)
    assert seen == [(up, False)]
    c.close()
    assert c.closed
    assert freed == [True]
    # A late event after the free reaches no handler.
    c._dispatch(None, 1)
    assert seen == [(up, False)]
    c.close()
    assert freed == [True]


def test_packet_device() -> None:
    with dc.PacketDevice(lambda p: None, queue=1) as d:
        assert d.name is None
        d.send(b"\x60" + bytes(39))
        with pytest.raises(dc.QueueFullError):
            d.send(b"\x60" + bytes(39))
    assert d.closed


def test_packet_device_queue_must_be_positive() -> None:
    with pytest.raises(dc.InvalidArgumentError):
        dc.PacketDevice(lambda p: None, queue=0)


def test_device_arguments_must_fit_ffi_types() -> None:
    with pytest.raises(dc.InvalidArgumentError, match="mtu"):
        dc.Device.tun(mtu=2**16 + dc.INNER_MTU)
    with pytest.raises(dc.InvalidArgumentError, match="fd"):
        dc.Device.from_fd(2**100)
    with pytest.raises(dc.InvalidArgumentError, match="queue"):
        dc.PacketDevice(lambda p: None, queue=2**100 + 1)


def test_tun_without_privileges_is_a_device_error() -> None:
    try:
        d = dc.Device.tun()
    except (dc.DeviceError, dc.UnsupportedError):
        return
    d.close()  # pragma: no cover - running with privileges


def _spy_free(monkeypatch: pytest.MonkeyPatch, name: str) -> list[int]:
    """Records each call to a native free function, then frees for real."""
    lib = _ffi.lib()
    real = getattr(lib, name)
    calls: list[int] = []

    def free(ptr: int) -> object:
        calls.append(ptr)
        return real(ptr)

    monkeypatch.setattr(lib, name, free)
    return calls


@pytest.mark.parametrize(
    "cls, free",
    [
        (dc.Device, "datum_connect_device_free"),
        (dc.CredentialSource, "datum_connect_credential_source_free"),
        (dc.GrantSource, "datum_connect_credential_source_free"),
    ],
)
def test_integer_handles_are_refused_before_native_cleanup(
    cls: Any, free: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _spy_free(monkeypatch, free)
    with pytest.raises(TypeError):
        cls(0xDEAD0)
    # The half-built object's finalizer must not free the integer either.
    gc.collect()
    assert calls == []


def test_device_factories_own_their_handle(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _spy_free(monkeypatch, "datum_connect_device_free")
    d = dc.PacketDevice(lambda p: None)
    with d._h.use() as ptr:
        pass
    d.close()
    d.close()
    assert calls == [ptr]

    d = dc.PacketDevice(lambda p: None)
    with d._h.use() as ptr:
        pass
    del d
    gc.collect()
    assert calls[1:] == [ptr]


@pytest.mark.parametrize(
    "make",
    [
        lambda: dc.StaticSource("t"),
        lambda: dc.EnvSource("DATUM_CONNECT_TEST_TOKEN"),
        lambda: dc.GrantSource.env("DATUM_CONNECT_TEST_GRANT"),
        lambda: dc.CallbackSource(lambda: "t"),
    ],
)
def test_credential_factories_own_their_handle(make: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _spy_free(monkeypatch, "datum_connect_credential_source_free")
    src = make()
    with src._h.use() as ptr:
        pass
    src.close()
    src.close()
    assert calls == [ptr]


def test_grant_source_factories_return_grant_sources() -> None:
    src = dc.GrantSource.env("DATUM_CONNECT_TEST_GRANT")
    assert type(src) is dc.GrantSource
    src.close()


def test_network_parsing() -> None:
    n = dc.Network(
        prefix=ipaddress.IPv6Network("2001:db8:1::/96"),
        address=ipaddress.IPv6Address("2001:db8:1::1"),
        routes=(ipaddress.IPv6Network("2001:db8:ff::/48"),),
        mtu=1280,
    )
    assert "2001:db8:1::1" in str(n)
    with pytest.raises(ValueError):
        n.apply("tun0")


def test_sized_structs() -> None:
    import ctypes

    s = _ffi.new_stats()
    assert s.size == ctypes.sizeof(_ffi.StatsStruct)


def test_status_names_match_the_header() -> None:
    for name in dir(_ffi):
        if name.startswith("DATUM_CONNECT_") and name != "DATUM_CONNECT_ABI_VERSION":
            assert _ffi.status_name(getattr(_ffi, name)) == name


def test_error_kinds() -> None:
    from datum_connect.errors import error_for

    e = error_for(_ffi.DATUM_CONNECT_ERR_PROVIDER_STATUS, "nope", http_status=404)
    assert isinstance(e, dc.ProviderStatusError) and e.http_status == 404
    e = error_for(_ffi.DATUM_CONNECT_ERR_INCOMPATIBLE_CONTRACT, "old", supported_versions=("0.2",))
    assert isinstance(e, dc.IncompatibleContractError)
    assert e.supported_versions == ("0.2",) and e.terminal
    assert error_for(_ffi.DATUM_CONNECT_ERR_REVOKED, "r").kind is dc.ErrorKind.REVOKED
    assert isinstance(error_for(9999, "?"), dc.InternalError)
    assert isinstance(error_for(_ffi.DATUM_CONNECT_ERR_IN_CALLBACK, "cb"), dc.InCallbackError)
    assert isinstance(error_for(_ffi.DATUM_CONNECT_ERR_STOPPED, "s"), dc.NotRunningError)
