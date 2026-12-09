# Copyright 2026 Datum Cloud, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Tests against connect-rust's test provider.

The C library proves the contract with connect-rust's conformance suite.
These tests prove the Python binding carries that behavior through: states,
networks, errors, credentials and packets as Python sees them. Scenario IDs
refer to the Datum Connect SDK contract.
"""

from __future__ import annotations

import asyncio
import gc
import ipaddress
import json
import logging
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path

import pytest

import datum_connect as dc
from datum_connect import log as dc_log

from .conftest import Echoes, Provider, Recorder, udp6

Rec = Callable[[dc.Client], Recorder]


def connect(
    provider: Provider, recorder: Rec, source: dc.CredentialSource | None = None, **kw: object
) -> tuple[dc.Client, Recorder, dc.PacketDevice, Echoes]:
    client = dc.Client(provider.config(**kw), source or dc.StaticSource(provider.token))
    rec = recorder(client)
    echoes = Echoes()
    dev = dc.PacketDevice(echoes)
    client.start(dev)
    return client, rec, dev, echoes


def test_masque02_core25_up_over_h3_and_forwarding(provider: Provider, recorder: Rec) -> None:
    client, rec, dev, echoes = connect(provider, recorder)
    with client, dev:
        up, _ = rec.wait_state(dc.State.UP)
        assert up.path == dc.Path(dc.Transport.H3, False)
        # MASQUE-19: the network is built from the assignment and routes.
        n = up.network
        assert n is not None
        assert n.prefix == ipaddress.IPv6Network("2001:db8:1::/96")
        assert n.address == ipaddress.IPv6Address("2001:db8:1::1")
        assert n.routes == (ipaddress.IPv6Network("2001:db8:ff::/48"),)
        assert n.mtu == dc.INNER_MTU
        assert client.state == dc.State.UP
        assert client.network == n

        dst = ipaddress.IPv6Address("2001:db8:ff::9").packed
        pkt = udp6(n.address.packed, dst)
        dev.send(pkt)
        (echo,) = echoes.wait(1)
        assert echo[8:24] == dst and echo[24:40] == n.address.packed

        # The native callback wakes Echoes before the receive counters are updated.
        deadline = time.monotonic() + 5
        s = client.stats
        while s.bytes_in < len(pkt) and time.monotonic() < deadline:
            time.sleep(0.02)
            s = client.stats
        assert s.packets_out == 1 and s.bytes_out == len(pkt)
        assert s.packets_in == 1 and s.bytes_in == len(pkt)
        assert s.path == dc.Path(dc.Transport.H3, False)

        # MASQUE-17 / MASQUE-22: wrong source or destination is dropped.
        dev.send(udp6(ipaddress.IPv6Address("2001:db8:99::1").packed, dst))
        dev.send(udp6(n.address.packed, ipaddress.IPv6Address("2001:db8:99::9").packed))
        deadline = time.monotonic() + 5
        while client.stats.dropped < 2 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert client.stats.dropped == 2


def test_network_apply_checks_the_interface_name(provider: Provider, recorder: Rec) -> None:
    client, rec, dev, _ = connect(provider, recorder)
    with client, dev:
        up, _ = rec.wait_state(dc.State.UP)
        n = up.network
        assert n is not None
        # A malformed name is refused before the system is touched, on every
        # platform; a well-formed one needs privileges this test lacks.
        with pytest.raises((dc.InvalidArgumentError, dc.UnsupportedError)):
            n.apply("bad/name")


def test_masque03_h2_only(provider: Provider, recorder: Rec) -> None:
    client, rec, dev, _ = connect(provider, recorder, http=dc.HttpMode.H2)
    with client, dev:
        up, _ = rec.wait_for(lambda e: e.state.forwarding)
        assert up.path is not None and up.path.transport == dc.Transport.H2
    assert provider.cmd(cmd="admitted")["admitted"] == ["h2"]


def test_masque05_core26_fallback(provider: Provider, recorder: Rec) -> None:
    provider.cmd(cmd="h3", mode=503)
    client, rec, dev, _ = connect(provider, recorder, h3_retry=None)
    with client, dev:
        fb, _ = rec.wait_state(dc.State.FALLBACK)
        assert fb.path == dc.Path(dc.Transport.H2, True)
        assert fb.network is not None
        assert client.state == dc.State.FALLBACK
        assert client.stats.path == dc.Path(dc.Transport.H2, True)
        assert not any(e.state == dc.State.UP for e in rec.events)


def test_masque04_refusal_reports_provider_status(provider: Provider, recorder: Rec) -> None:
    provider.cmd(cmd="refuse", status=500)
    client, rec, dev, _ = connect(provider, recorder)
    with client, dev:
        down, _ = rec.wait_for(lambda e: e.state == dc.State.DOWN and e.error is not None)
        assert isinstance(down.error, dc.ProviderStatusError)
        assert down.error.http_status == 500
        # CORE-03: a transient failure reconnects. HTTP/3 failed, so the
        # client skips it for a while (MASQUE-06) and comes back on HTTP/2.
        provider.cmd(cmd="refuse")
        fb, _ = rec.wait_state(dc.State.FALLBACK)
        assert fb.path == dc.Path(dc.Transport.H2, True)


def test_core11_core13_revoked(provider: Provider, recorder: Rec) -> None:
    client, rec, dev, _ = connect(provider, recorder)
    with client, dev:
        _, seen = rec.wait_state(dc.State.UP)
        provider.cmd(cmd="rotate_token", token="someone-else")
        provider.cmd(cmd="end_session")
        ev, _ = rec.wait_state(dc.State.REVOKED, seen)
        assert isinstance(ev.error, dc.RevokedError)
        with pytest.raises(dc.RevokedError) as info:
            client.wait(10)
        assert info.value.terminal
        # The terminal state stays after the run ends.
        assert client.state == dc.State.REVOKED
        assert client.network is None


def test_cred02_core08_file_source_rotation(
    provider: Provider, recorder: Rec, tmp_path: Path
) -> None:
    token = tmp_path / "token"
    token.write_text(provider.token)
    client, rec, dev, _ = connect(provider, recorder, dc.FileSource(token))
    with client, dev:
        _, seen = rec.wait_state(dc.State.UP)
        provider.cmd(cmd="rotate_token", token="rotated")
        token.write_text("rotated\n")
        provider.cmd(cmd="end_session")
        rec.wait_state(dc.State.UP, seen)
        assert client.stats.reconnects == 1


def test_cred04_env_source(
    provider: Provider, recorder: Rec, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DATUM_CONNECT_TEST_TOKEN", provider.token)
    client, rec, dev, _ = connect(provider, recorder, dc.EnvSource("DATUM_CONNECT_TEST_TOKEN"))
    with client, dev:
        rec.wait_state(dc.State.UP)


def test_cred04_cred05_grant_env_source(
    provider: Provider, recorder: Rec, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json

    grant = json.dumps({"credential": provider.token, "vpc": provider.vpc})
    monkeypatch.setenv("DATUM_CONNECT_TEST_GRANT", grant)
    client, rec, dev, _ = connect(
        provider, recorder, dc.GrantSource.env("DATUM_CONNECT_TEST_GRANT")
    )
    with client, dev:
        rec.wait_state(dc.State.UP)


def test_cred04_callback_answers_later_from_another_thread(
    provider: Provider, recorder: Rec
) -> None:
    calls: list[float] = []

    def fetch() -> dc.Credential:
        calls.append(time.monotonic())
        time.sleep(0.05)  # it may block: it runs on its own thread
        return dc.Credential(provider.token)

    client, rec, dev, _ = connect(provider, recorder, dc.CallbackSource(fetch))
    with client, dev:
        rec.wait_state(dc.State.UP)
        assert len(calls) == 1


def test_cred04_async_callback_on_a_given_loop(provider: Provider, recorder: Rec) -> None:
    loop = asyncio.new_event_loop()
    t = threading.Thread(target=loop.run_forever, daemon=True)
    t.start()
    on_loop: list[bool] = []

    async def fetch() -> str:
        on_loop.append(asyncio.get_running_loop() is loop)
        await asyncio.sleep(0.01)
        return provider.token

    try:
        client, rec, dev, _ = connect(provider, recorder, dc.CallbackSource(fetch, loop=loop))
        with client, dev:
            rec.wait_state(dc.State.UP)
        assert on_loop == [True]
    finally:
        loop.call_soon_threadsafe(loop.stop)
        t.join(5)
        loop.close()


def test_core14_core15_failing_callback_is_retried(
    provider: Provider, recorder: Rec, caplog: pytest.LogCaptureFixture
) -> None:
    secret = "synthetic-credential-in-exception"
    answers = iter((RuntimeError(secret), asyncio.CancelledError(), "\ud800", None, provider.token))

    async def fetch() -> str | None:
        a = next(answers)
        if isinstance(a, BaseException):
            raise a
        return a

    caplog.set_level(dc.TRACE, logger="datum_connect")
    dc.set_logger(level=dc.TRACE)
    try:
        client, rec, dev, _ = connect(provider, recorder, dc.CallbackSource(fetch))
        with client, dev:
            rec.wait_state(dc.State.UP)
            failures = [e.error for e in rec.events if e.state == dc.State.DOWN and e.error]
    finally:
        dc.disable_logging()
    assert len(failures) == 4
    assert all(isinstance(error, dc.TransientError) for error in failures)
    assert all("credential source failed" in str(error) for error in failures)
    assert all(secret not in str(error) for error in failures)
    assert any("credential source failed" in record.getMessage() for record in caplog.records)
    assert secret not in caplog.text


def test_callback_worker_start_failure_is_retried(
    provider: Provider, recorder: Rec, monkeypatch: pytest.MonkeyPatch
) -> None:
    start = threading.Thread.start
    failed = False

    def fail_once(thread: threading.Thread) -> None:
        nonlocal failed
        if thread.name == "datum-connect-credential" and not failed:
            failed = True
            raise RuntimeError("could not start worker")
        start(thread)

    monkeypatch.setattr(threading.Thread, "start", fail_once)
    client, rec, dev, _ = connect(provider, recorder, dc.CallbackSource(lambda: provider.token))
    with client, dev:
        rec.wait_state(dc.State.UP)
        assert failed
        assert any(isinstance(e.error, dc.TransientError) for e in rec.events)


def test_core18_dev03_stop_while_up(provider: Provider, recorder: Rec) -> None:
    client, rec, dev, _ = connect(provider, recorder)
    with client, dev:
        rec.wait_state(dc.State.UP)
        client.stop()
        client.wait(10)  # no error
        assert client.state == dc.State.DOWN
        assert client.network is None
        # The device stays open, and the client can run again on it.
        assert not dev.closed
        _, seen = rec.wait_state(dc.State.DOWN)
        client.start(dev)
        rec.wait_state(dc.State.UP, seen)


def test_already_running(provider: Provider, recorder: Rec) -> None:
    client, _rec, dev, _ = connect(provider, recorder)
    with client, dev, pytest.raises(dc.AlreadyRunningError):
        client.start(dev)


def test_core19_network_change_reconnects(provider: Provider, recorder: Rec) -> None:
    client, rec, dev, _ = connect(provider, recorder)
    with client, dev:
        _, seen = rec.wait_state(dc.State.UP)
        client.network_changed()
        down, seen = rec.wait_state(dc.State.DOWN, seen)
        assert isinstance(down.error, dc.NetworkChangedError)
        rec.wait_state(dc.State.UP, seen)


def test_masque20_masque21_network_updates(provider: Provider, recorder: Rec) -> None:
    client, rec, dev, _ = connect(provider, recorder)
    with client, dev:
        _, seen = rec.wait_state(dc.State.UP)
        provider.cmd(cmd="advertise", routes=["2001:db8:40::/48", "2001:db8:41::/48"])
        up, seen = rec.wait_state(dc.State.UP, seen)
        assert up.network is not None
        assert up.network.routes == (
            ipaddress.IPv6Network("2001:db8:40::/48"),
            ipaddress.IPv6Network("2001:db8:41::/48"),
        )
        provider.cmd(cmd="assign", prefix="2001:db8:2::/96")
        up, _ = rec.wait_state(dc.State.UP, seen)
        assert up.network is not None
        assert up.network.address == ipaddress.IPv6Address("2001:db8:2::1")
        assert client.network == up.network
        assert client.stats.reconnects == 0  # no reconnect for either


def test_pull_events_end_with_the_run(provider: Provider) -> None:
    client = dc.Client(provider.config(), dc.StaticSource(provider.token))
    with client, dc.PacketDevice(lambda p: None) as dev:
        client.start(dev)
        states = []
        for e in client.events():
            states.append(e.state)
            if e.state == dc.State.UP:
                client.stop()
        assert states[:2] == [dc.State.CONNECTING, dc.State.UP]
        assert states[-1] == dc.State.DOWN


def test_pull_events_wait_for_the_first_start(provider: Provider) -> None:
    client = dc.Client(provider.config(), dc.StaticSource(provider.token))
    with client, dc.PacketDevice(lambda p: None) as dev:
        # The reader starts first; another thread starts the client later.
        starter = threading.Timer(0.5, client.start, args=(dev,))
        starter.start()
        states = []
        for e in client.events():
            states.append(e.state)
            if e.state == dc.State.UP:
                client.stop()
        starter.join()
        assert states[:2] == [dc.State.CONNECTING, dc.State.UP]
        assert states[-1] == dc.State.DOWN


def test_run_async_cancellation_stops_the_client(provider: Provider) -> None:
    async def main() -> None:
        client = dc.Client(provider.config(), dc.StaticSource(provider.token))
        with client, dc.PacketDevice(lambda p: None) as dev:
            task = asyncio.create_task(client.run_async(dev))
            async for e in client.aevents():
                if e.state == dc.State.UP:
                    break
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert client.state == dc.State.DOWN

    asyncio.run(main())


def test_logs_never_carry_credentials(provider: Provider, recorder: Rec) -> None:
    records: list[logging.LogRecord] = []

    class Keep(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record)

    logger = logging.getLogger("datum_connect.test")
    logger.addHandler(Keep())
    logger.setLevel(dc.TRACE)
    dc.set_logger(logger, dc.TRACE)
    try:
        client, rec, dev, _ = connect(provider, recorder)
        with client, dev:
            _, seen = rec.wait_state(dc.State.UP)
            provider.cmd(cmd="rotate_token", token="rotated-secret")
            provider.cmd(cmd="end_session")
            rec.wait_state(dc.State.REVOKED, seen)
    finally:
        dc.disable_logging()
    assert len(records) >= 10
    assert all(r.name.startswith("datum_connect.test.lib.") for r in records)
    for r in records:
        text = r.getMessage()
        assert provider.token not in text and "Bearer " not in text


def test_close_while_other_threads_use_the_client(provider: Provider, recorder: Rec) -> None:
    client, rec, dev, _ = connect(provider, recorder)
    rec.wait_state(dc.State.UP)
    outcomes: list[str] = []

    def waiter() -> None:
        try:
            client.wait()
            outcomes.append("returned")
        except dc.NotRunningError:
            outcomes.append("closed")

    def reader() -> None:
        try:
            while True:
                _ = client.stats, client.state, client.network
        except dc.NotRunningError:
            outcomes.append("closed")

    threads = [threading.Thread(target=f) for f in (waiter, reader, reader)]
    for t in threads:
        t.start()
    time.sleep(0.3)
    client.close()
    for t in threads:
        t.join(10)
    assert len(outcomes) == 3
    dev.close()
    with pytest.raises(dc.NotRunningError):
        dev.send(b"\x60")


@pytest.mark.parametrize("form", ["str", "bytes", "file"])
def test_custom_root_cas_verify_the_provider(
    provider: Provider, recorder: Rec, tmp_path: Path, form: str
) -> None:
    endpoint = f"127.0.0.1:{provider.port}"
    backoff = dc.Backoff(0.05, 0.4)
    if form == "file":
        ca = tmp_path / "ca.pem"
        ca.write_text(provider.ca_pem)
        cfg = dc.Config.with_root_cas_file(
            ca, provider.authority, provider.vpc, endpoint=endpoint, backoff=backoff
        )
    else:
        pem: str | bytes = provider.ca_pem.encode() if form == "bytes" else provider.ca_pem
        cfg = dc.Config(
            provider.authority, provider.vpc, endpoint=endpoint, root_cas_pem=pem, backoff=backoff
        )
    client = dc.Client(cfg, dc.StaticSource(provider.token))
    rec = recorder(client)
    dev = dc.PacketDevice(Echoes())
    client.start(dev)
    with client, dev:
        rec.wait_state(dc.State.UP)


class CloseOnce(logging.Handler):
    """Closes a client from the first library log record it gets on a
    library thread, and keeps what that close raised."""

    def __init__(self, client: dc.Client) -> None:
        super().__init__()
        self.client = client
        self.raised: list[Exception] = []
        self.done = threading.Event()

    def emit(self, record: logging.LogRecord) -> None:
        if self.done.is_set() or threading.current_thread() is threading.main_thread():
            return
        try:
            self.client.close()
        except Exception as e:
            self.raised.append(e)
        finally:
            self.done.set()


def close_from_a_log_callback(provider: Provider, recorder: Rec, name: str) -> list[Exception]:
    """Brings a client up, then closes it from a log callback on a library
    thread. Checks that the close was refused, the client is still open,
    and closing it from this thread frees it. Returns what the refused
    close raised."""
    client, rec, dev, _ = connect(provider, recorder)
    rec.wait_state(dc.State.UP)
    logger = logging.getLogger(f"datum_connect.test.{name}")
    logger.propagate = False
    logger.setLevel(dc.TRACE)
    closer = CloseOnce(client)
    logger.addHandler(closer)
    dc.set_logger(logger, dc.TRACE)
    try:
        # A reconnect logs on library threads.
        client.network_changed()
        assert closer.done.wait(20), "no library log record arrived"
    finally:
        dc.disable_logging()
        logger.removeHandler(closer)
    assert len(closer.raised) == 1
    # The refused close kept the client: it still answers, and closing it
    # from an application thread frees it.
    assert not client.closed
    _ = client.state
    client.close()
    assert client.closed
    with pytest.raises(dc.NotRunningError):
        _ = client.state
    dev.close()
    return closer.raised


def test_close_from_a_log_callback_is_refused(provider: Provider, recorder: Rec) -> None:
    raised = close_from_a_log_callback(provider, recorder, "close_guard")
    assert isinstance(raised[0], RuntimeError)
    assert "library callback" in str(raised[0])


def test_close_refused_by_the_library_keeps_the_client(
    provider: Provider, recorder: Rec, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Without the binding's guard, the library refuses the free itself.
    monkeypatch.setattr("datum_connect.client._forbid_in_callback", lambda _what: None)
    raised = close_from_a_log_callback(provider, recorder, "close_native")
    assert isinstance(raised[0], dc.InCallbackError)


def test_concurrent_closes_wait_for_teardown(
    provider: Provider, recorder: Rec, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, rec, dev, _ = connect(provider, recorder)
    rec.wait_state(dc.State.UP)

    # An event callback that stays in flight until released. The library's
    # free waits for it, so teardown can't finish before then.
    armed = threading.Event()
    in_callback = threading.Event()
    release = threading.Event()

    def hold(_e: dc.Event) -> None:
        if armed.is_set() and not in_callback.is_set():
            in_callback.set()
            release.wait(20)

    client.subscribe(hold)
    armed.set()
    client.network_changed()
    assert in_callback.wait(20), "no event was delivered"

    frees: list[int] = []
    freed = threading.Event()
    native_free = client._h._free

    def free(ptr: int) -> object:
        frees.append(ptr)
        s = native_free(ptr)
        freed.set()
        return s

    monkeypatch.setattr(client._h, "_free", free)
    returned: dict[str, bool] = {}

    def closer(name: str) -> None:
        client.close()
        returned[name] = freed.is_set()

    try:
        first = threading.Thread(target=closer, args=("first",))
        first.start()
        deadline = time.monotonic() + 10
        while not frees and time.monotonic() < deadline:
            time.sleep(0.01)
        assert frees, "the first close never reached the native free"
        second = threading.Thread(target=closer, args=("second",))
        second.start()
        second.join(0.3)
        assert first.is_alive() and second.is_alive(), "a close returned before teardown finished"
    finally:
        release.set()
    first.join(20)
    second.join(20)
    assert returned == {"first": True, "second": True}
    assert len(frees) == 1
    assert client.closed
    dev.close()


def test_logger_replaced_while_library_threads_log(provider: Provider, recorder: Rec) -> None:
    """Replaces and stops the logger, freeing each old callback, while the
    library logs on its own threads. Freeing a callback the library could
    still call would crash the process."""
    records: list[str] = []
    taken = threading.Lock()
    swapped = threading.Event()

    class Count(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record.name)

    class SwapOnce(logging.Handler):
        """Replaces the logger from inside a library-thread log callback."""

        def emit(self, record: logging.LogRecord) -> None:
            if threading.current_thread() is threading.main_thread():
                return
            if not taken.acquire(blocking=False):
                return
            try:
                dc.set_logger(logger, dc.TRACE)
            finally:
                swapped.set()

    logger = logging.getLogger("datum_connect.test.swap")
    logger.propagate = False
    logger.setLevel(dc.TRACE)
    logger.addHandler(Count())
    first = logging.getLogger("datum_connect.test.swap_first")
    first.propagate = False
    first.setLevel(dc.TRACE)
    first.addHandler(SwapOnce())
    retired = len(dc_log._retired)
    client, rec, dev, _ = connect(provider, recorder)
    try:
        rec.wait_state(dc.State.UP)
        # A callback replaced from inside a log callback is kept: the
        # library doesn't wait for its other calls in progress.
        dc.set_logger(first, dc.TRACE)
        client.network_changed()
        assert swapped.wait(20), "no library log record arrived"
        assert len(dc_log._retired) == retired + 1
        stop = threading.Event()

        def churn() -> None:
            while not stop.is_set():
                client.network_changed()
                time.sleep(0.01)

        t = threading.Thread(target=churn)
        t.start()
        try:
            for i in range(200):
                if i % 10 == 9:
                    dc.disable_logging()
                else:
                    dc.set_logger(logger, dc.TRACE)
                gc.collect()
        finally:
            stop.set()
            t.join(10)
        assert records, "no library log record arrived"
        # Replacements outside a log callback keep nothing more.
        assert len(dc_log._retired) == retired + 1
    finally:
        dc.disable_logging()
        client.close()
        dev.close()


# Run by test_logger_reconfigured_from_a_handler_and_a_thread_at_once in a
# child process, so that a deadlock is killed at a timeout instead of
# hanging the suite.
_RECONFIGURE_RACE = """
import json, logging, os, sys, threading
import datum_connect as dc

p, action = json.loads(sys.argv[1]), sys.argv[2]
cfg = dc.Config(
    authority=p["authority"], vpc=p["vpc"], endpoint=p["endpoint"],
    root_cas_pem=p["ca_pem"], backoff=dc.Backoff(0.05, 0.4),
)
client = dc.Client(cfg, dc.StaticSource(p["token"]))
up = threading.Event()
client.subscribe(lambda e: up.set() if e.state == dc.State.UP else None)
dev = dc.PacketDevice(lambda _p: None)
client.start(dev)
assert up.wait(20), "client never came up"

entered, started = threading.Event(), threading.Event()
handler_done, app_done = threading.Event(), threading.Event()
taken = threading.Lock()
app_ident = []

def quiet(name):
    logger = logging.getLogger(name)
    logger.propagate = False
    logger.setLevel(dc.TRACE)
    return logger

second, third = quiet("race.second"), quiet("race.third")

class Reconfigure(logging.Handler):
    # On the first record from a library thread, waits for the application
    # thread to be inside its own call, then reconfigures logging.
    def emit(self, record):
        me = threading.get_ident()
        if me == threading.main_thread().ident or me in app_ident:
            return
        if not taken.acquire(blocking=False):
            return
        entered.set()
        started.wait(10)
        # Gives the application thread time to reach the library's wait
        # for this very callback.
        threading.Event().wait(0.3)
        if action == "disable":
            dc.disable_logging()
        else:
            dc.set_logger(third, dc.TRACE)
        handler_done.set()

first = quiet("race.first")
first.addHandler(Reconfigure())

def app():
    app_ident.append(threading.get_ident())
    entered.wait(20)
    started.set()
    dc.set_logger(second, dc.TRACE)
    app_done.set()

t = threading.Thread(target=app, daemon=True)
t.start()
dc.set_logger(first, dc.TRACE)
client.network_changed()
assert entered.wait(20), "no library log record arrived"
if not (app_done.wait(15) and handler_done.wait(15)):
    print("deadlock", flush=True)
    os._exit(3)
dc.disable_logging()
client.close()
dev.close()
print("ok", flush=True)
"""


@pytest.mark.parametrize("action", ["set", "disable"])
def test_logger_reconfigured_from_a_handler_and_a_thread_at_once(
    provider: Provider, action: str
) -> None:
    """An application thread replaces the logger while a log handler on a
    library thread replaces or stops it. Both calls must return."""
    details = {
        "authority": provider.authority,
        "vpc": provider.vpc,
        "endpoint": f"127.0.0.1:{provider.port}",
        "ca_pem": provider.ca_pem,
        "token": provider.token,
    }
    try:
        done = subprocess.run(
            [sys.executable, "-c", _RECONFIGURE_RACE, json.dumps(details), action],
            capture_output=True,
            text=True,
            timeout=90,
        )
    except subprocess.TimeoutExpired as e:
        pytest.fail(f"the child process hung: {e.stdout!r} {e.stderr!r}")
    assert done.returncode == 0, (done.stdout, done.stderr)
    assert done.stdout.strip() == "ok"
