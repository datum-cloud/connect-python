# Copyright 2026 Datum Cloud, Inc.
# SPDX-License-Identifier: Apache-2.0
"""The client: one tunnel to one VPC, reconnecting until stopped."""

from __future__ import annotations

import asyncio
import atexit
import contextlib
import ctypes as C
import logging
import threading
import time
import weakref
from collections import deque
from collections.abc import AsyncIterator, Callable, Iterator

from . import _ffi
from .credential import CredentialSource
from .device import Device
from .errors import ConnectError, NotRunningError, check, error_for
from .model import Config, Event, Network, State, Stats, state_of

_log = logging.getLogger("datum_connect")

# How long one blocking library call may hold the calling thread. Waits
# longer than this are made of slices, so KeyboardInterrupt and asyncio
# cancellation get through.
_SLICE_MS = 200

EventHandler = Callable[[Event], None]

# What _next_event_ms returns when the queue is empty and no run is in
# progress. The library answers that at once, whatever the timeout.
_STOPPED = object()


def _ms(timeout: float | None) -> int:
    return -1 if timeout is None else max(0, round(timeout * 1000))


def _forbid_in_callback(what: str) -> None:
    if getattr(_ffi.in_callback, "active", False):
        raise RuntimeError(f"{what} must not be called from a library callback")


class Client:
    """Keeps one tunnel to one VPC up, until stopped or a terminal error.

    Create it from a :class:`Config` and a credential source. A missing or
    malformed field raises :class:`~datum_connect.InvalidConfigError`.

    Start it on a device with :meth:`start`, or run it to the end with
    :meth:`run` or :meth:`run_async`. Watch it with :meth:`events`,
    :meth:`aevents` or :meth:`subscribe`, and read its :attr:`state`,
    :attr:`network` and :attr:`stats` at any time, from any thread.

    Close it with :meth:`close`, or use it as a context manager. Closing
    stops it and waits for the run to end; the device stays open.
    """

    def __init__(self, config: Config, credential: CredentialSource) -> None:
        lib = _ffi.lib()
        cfg = config._build()
        h = _ffi.handle()
        try:
            with credential._h.use() as src:
                check(lib.datum_connect_client_new(cfg, src, C.byref(h)))
        finally:
            lib.datum_connect_config_free(cfg)
        assert h.value is not None
        self._h = _ffi.Handle(h.value, lib.datum_connect_client_free, "client")
        self.config = config
        # The client holds its own reference to the source's library object,
        # but a callback source's Python function must outlive it too.
        self._credential = credential
        self._device: Device | None = None
        self._lock = threading.Lock()
        self._subscribers: list[EventHandler] = []
        # How many closes are in progress. Handlers don't run meanwhile, and
        # keep their subscription until the library frees the client.
        self._closing = 0
        # The last terminal event seen, by the callback or by a queue reader.
        self._terminal: Event | None = None
        # Events taken from the library's queue for wait(), still owed to
        # next_event() and events(), and how many reads are in the library.
        self._queued: deque[Event] = deque()
        self._reads = threading.Condition()
        self._readers = 0
        # Whether start() has ever succeeded. Before it has, event readers
        # wait for the first run instead of ending.
        self._started = False
        # One library callback for this object; subscribe() fans out.
        self._efn = _ffi.EVENT_FN(self._dispatch)
        check(lib.datum_connect_client_set_event_callback(h.value, self._efn, None))
        _live.add(self)

    # Lifecycle.

    def start(self, device: Device) -> None:
        """Starts the client on ``device`` and returns at once.

        The run goes on until :meth:`stop` or a terminal error; :meth:`wait`
        gives its outcome. Raises :class:`~datum_connect.AlreadyRunningError`
        while a run is going on. The device must stay open for the run.
        """
        with self._lock:
            with self._h.use() as p, device._h.use() as d:
                check(_ffi.lib().datum_connect_client_start(p, d))
            self._device = device
            self._terminal = None
            self._started = True

    def stop(self) -> None:
        """Asks the run to end and returns at once. The device stays open."""
        with self._h.use() as p:
            check(_ffi.lib().datum_connect_client_stop(p))

    def wait(self, timeout: float | None = None) -> None:
        """Waits for the run to end.

        Returns after :meth:`stop`, and raises the terminal error
        (:class:`~datum_connect.RevokedError`,
        :class:`~datum_connect.ReplacedError` or
        :class:`~datum_connect.IncompatibleContractError`) when the run ended
        with one. Raises :class:`TimeoutError` if the run goes on past
        ``timeout`` seconds, and :class:`~datum_connect.NotRunningError` if
        the client never started.
        """
        _forbid_in_callback("wait")
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            slice_ms = _SLICE_MS
            if deadline is not None:
                slice_ms = min(slice_ms, max(0, round((deadline - time.monotonic()) * 1000)))
            done, error = self._poll(slice_ms)
            if done:
                if error is not None:
                    raise error
                return
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError("the client is still running")

    def _poll(self, timeout_ms: int) -> tuple[bool, ConnectError | None]:
        """Whether the run has ended, and its error. Waits up to
        ``timeout_ms``."""
        result = _ffi.status()
        with self._h.use() as p:
            s = _ffi.lib().datum_connect_client_wait(p, timeout_ms, C.byref(result))
        if s == _ffi.DATUM_CONNECT_ERR_TIMEOUT:
            return False, None
        if s == _ffi.DATUM_CONNECT_ERR_NOT_RUNNING:
            raise NotRunningError("the client never started", status=s)
        check(s)
        if result.value == _ffi.DATUM_CONNECT_OK:
            return True, None
        message = _ffi.last_error_message()
        error = error_for(result.value, message)
        if not error.terminal:
            return True, error
        # The event that reported the terminal state carries the details the
        # status doesn't, such as the provider's contract versions. The
        # callback may not have delivered it yet, but the library queues it
        # before the run ends, so it is in the event queue or a reader has it.
        self._drain_events()
        t = self._terminal
        if t is not None and t.error is not None and t.error.status == result.value:
            return True, t.error
        return True, error

    def _drain_events(self) -> None:
        """Moves the events queued in the library to ``_queued``, noting a
        terminal one. Call it only once the run has ended."""
        with self._reads:
            # A reader may hold the run's last event. Its read ends at once
            # now the run has ended, and lasts one slice at most.
            self._reads.wait_for(lambda: self._readers == 0, timeout=_SLICE_MS / 1000)
            while isinstance(e := self._take_event(0), Event):
                self._queued.append(e)

    def run(self, device: Device) -> None:
        """Starts the client on ``device`` and waits for the run to end.

        Returns after :meth:`stop` from another thread, and raises the
        terminal error otherwise. KeyboardInterrupt stops the client, waits
        for it, and propagates.
        """
        self.start(device)
        try:
            self.wait()
        except BaseException as e:
            if isinstance(e, ConnectError):
                raise
            self.stop()
            self.wait()
            raise

    async def run_async(self, device: Device) -> None:
        """:meth:`run` for asyncio. Cancelling it stops the client and waits
        for the run to end, then propagates the cancellation."""
        self.start(device)
        try:
            while True:
                done, error = await asyncio.to_thread(self._poll, _SLICE_MS)
                if done:
                    if error is not None:
                        raise error
                    return
        except asyncio.CancelledError:
            self.stop()
            await asyncio.to_thread(self._wait_quietly)
            raise

    def _wait_quietly(self) -> None:
        with contextlib.suppress(ConnectError):
            self.wait()

    def network_changed(self) -> None:
        """Tells the client the host's network changed, such as Wi-Fi to
        cellular.

        It ends the tunnel, or any backoff wait, and reconnects at once.
        Never blocks, and is safe from any thread. Several calls before the
        client acts count as one; while it isn't running, it does nothing.
        """
        with self._h.use() as p:
            check(_ffi.lib().datum_connect_client_network_changed(p))

    # Snapshots.

    @property
    def state(self) -> State:
        """The current state: always the state of the most recent event."""
        st = C.c_uint32()
        with self._h.use() as p:
            check(_ffi.lib().datum_connect_client_state(p, C.byref(st)))
        return state_of(st.value)

    @property
    def network(self) -> Network | None:
        """The current network while ``up`` or ``fallback``, else ``None``."""
        h = _ffi.handle()
        with self._h.use() as p:
            s = _ffi.lib().datum_connect_client_network(p, C.byref(h))
        if s == _ffi.DATUM_CONNECT_ERR_NOT_FOUND:
            return None
        check(s)
        assert h.value is not None
        return Network._take(h.value)

    @property
    def stats(self) -> Stats:
        """The client's counters."""
        s = _ffi.new_stats()
        with self._h.use() as p:
            check(_ffi.lib().datum_connect_client_stats(p, C.byref(s)))
        return Stats._of(s)

    # Events.

    def next_event(self, timeout: float | None = None) -> Event | None:
        """Takes the next event from the client's queue.

        Waits up to ``timeout`` seconds (``None``: until one comes; 0: not
        at all), and returns ``None`` if none came. A slow reader loses the
        oldest events, never the newest; :attr:`events_missed` counts them.
        """
        _forbid_in_callback("next_event")
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            slice_ms = _SLICE_MS
            if deadline is not None:
                slice_ms = min(slice_ms, max(0, round((deadline - time.monotonic()) * 1000)))
            e = self._next_event_ms(slice_ms)
            if e is _STOPPED:
                # Nothing queued and no run in progress. The library answers
                # at once, so wait out the slice here; a run started from
                # another thread brings the next event.
                time.sleep(slice_ms / 1000)
                e = None
            if e is not None:
                return e  # type: ignore[return-value]
            if deadline is not None and time.monotonic() >= deadline:
                return None

    def _next_event_ms(self, timeout_ms: int) -> object:
        """The next event, ``None`` after ``timeout_ms`` without one, or
        ``_STOPPED`` when the queue is empty and no run is in progress."""
        with self._reads:
            if self._queued:
                return self._queued.popleft()
            self._readers += 1
        try:
            return self._take_event(timeout_ms)
        finally:
            with self._reads:
                self._readers -= 1
                self._reads.notify_all()

    def _take_event(self, timeout_ms: int) -> object:
        """:meth:`_next_event_ms` from the library's queue alone."""
        lib = _ffi.lib()
        h = _ffi.handle()
        with self._h.use() as p:
            s = lib.datum_connect_client_next_event(p, timeout_ms, C.byref(h))
        if s == _ffi.DATUM_CONNECT_ERR_TIMEOUT:
            return None
        if s == _ffi.DATUM_CONNECT_ERR_STOPPED:
            return _STOPPED
        check(s)
        try:
            e = Event._read(h.value)  # type: ignore[arg-type]
        finally:
            lib.datum_connect_event_free(h)
        if e.state.terminal:
            self._terminal = e
        return e

    def events(self) -> Iterator[Event]:
        """Iterates over the client's events until the run ends.

        It shares one queue with :meth:`next_event`. Before the client
        starts, it waits for the first event.
        """
        while True:
            e = self._next_event_ms(_SLICE_MS)
            if e is _STOPPED:
                if self._started:
                    return  # the run is over and its events are read
                time.sleep(_SLICE_MS / 1000)
                continue
            if isinstance(e, Event):
                yield e
                if e.state.terminal:
                    return
                continue
            if self._h.closed:
                return

    async def aevents(self) -> AsyncIterator[Event]:
        """:meth:`events` for asyncio."""
        while True:
            e = await asyncio.to_thread(self._next_event_ms, _SLICE_MS)
            if e is _STOPPED:
                if self._started:
                    return
                await asyncio.sleep(_SLICE_MS / 1000)
                continue
            if isinstance(e, Event):
                yield e
                if e.state.terminal:
                    return
                continue
            if self._h.closed:
                return

    @property
    def events_missed(self) -> int:
        """How many events :meth:`events` and :meth:`next_event` lost to a
        slow reader."""
        n = C.c_uint64()
        with self._h.use() as p:
            check(_ffi.lib().datum_connect_client_events_missed(p, C.byref(n)))
        return n.value

    def subscribe(self, handler: EventHandler) -> Callable[[], None]:
        """Calls ``handler`` with each event from now on, and returns a
        function that unsubscribes it.

        Handlers run in order on one library thread, apart from the queue
        :meth:`events` reads. They must return quickly, and must not close
        the client or wait on it.
        """
        with self._lock:
            self._subscribers.append(handler)

        def unsubscribe() -> None:
            with self._lock:
                if handler in self._subscribers:
                    self._subscribers.remove(handler)

        return unsubscribe

    def _dispatch(self, _user_data: int | None, event: int | None) -> None:
        _ffi.in_callback.active = True
        try:
            e = Event._read(event)  # type: ignore[arg-type]
            if e.state.terminal:
                self._terminal = e
            with self._lock:
                handlers = [] if self._closing else list(self._subscribers)
            for h in handlers:
                try:
                    h(e)
                except Exception:
                    _log.exception("event handler failed")
        except Exception:  # nothing may unwind into the library
            _log.exception("reading an event failed")
        finally:
            _ffi.in_callback.active = False

    # Closing.

    @property
    def closed(self) -> bool:
        return self._h.closed

    def close(self) -> None:
        """Stops the client, waits for the run to end, and frees it. The
        device stays open. Closing twice does nothing.

        It must not be called from a library callback: that raises
        :class:`RuntimeError`. If the library refuses to free the client,
        the error is raised and the client stays open, so a later close can
        free it, and the event handlers stay subscribed. They get no events
        while a close is in progress."""
        _forbid_in_callback("close")
        with self._lock:
            self._closing += 1
        try:
            # Stopping first ends the run, so calls in flight return soon.
            if self._h.close(before_wait=_ffi.lib().datum_connect_client_stop):
                _live.discard(self)
        except BaseException:
            with self._lock:
                self._closing -= 1
            raise
        # The client is freed, so no more events come.
        with self._lock:
            self._closing -= 1
            self._subscribers.clear()
        # Keep the device until the run is over: the library may still be
        # delivering its packets until then.
        self._device = None

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def __del__(self) -> None:
        if getattr(_ffi.in_callback, "active", False):
            return  # pragma: no cover - leak rather than deadlock
        try:
            self.close()
        except Exception:  # pragma: no cover - interpreter shutdown
            pass

    def __repr__(self) -> str:
        if self._h.closed:
            return "<Client closed>"
        return f"<Client {self.config.vpc} via {self.config.authority}: {self.state}>"


# Clients still open at exit are closed before the interpreter goes away,
# so no library thread calls into a finalized interpreter.
_live: weakref.WeakSet[Client] = weakref.WeakSet()


@atexit.register
def _close_all() -> None:
    for c in list(_live):
        try:
            c.close()
        except Exception:  # pragma: no cover
            pass
