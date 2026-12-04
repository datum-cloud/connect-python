# Copyright 2026 Datum Cloud, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Fixtures: the C library, and connect-rust's test provider as a process.

DATUM_CONNECT_LIBRARY names libdatum_connect, and DATUM_CONNECT_TESTPROVIDER
the `testprovider` binary from connect-rust's conformance crate. Tests that
need the provider are skipped when it is unset, unless
DATUM_CONNECT_REQUIRE_TESTPROVIDER=1. `task test` sets both paths.
"""

from __future__ import annotations

import json
import os
import subprocess
import threading
from collections.abc import Callable, Iterator
from typing import Any

import pytest

import datum_connect as dc


class Provider:
    """The test provider: a MASQUE server on localhost that echoes packets."""

    def __init__(self, binary: str) -> None:
        self.proc = subprocess.Popen(
            [binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
        )
        assert self.proc.stdout is not None
        hello = json.loads(self.proc.stdout.readline())
        self.port: int = hello["port"]
        self.authority: str = hello["authority"]
        self.vpc: str = hello["vpc"]
        self.token: str = hello["token"]
        self.ca_pem: str = hello["ca_pem"]
        self._lock = threading.Lock()

    def cmd(self, **c: Any) -> dict[str, Any]:
        assert self.proc.stdin is not None and self.proc.stdout is not None
        with self._lock:
            self.proc.stdin.write(json.dumps(c) + "\n")
            self.proc.stdin.flush()
            reply: dict[str, Any] = json.loads(self.proc.stdout.readline())
        assert reply["ok"], reply
        return reply

    def config(self, **kw: Any) -> dc.Config:
        kw.setdefault("backoff", dc.Backoff(0.05, 0.4))
        return dc.Config(
            authority=self.authority,
            vpc=self.vpc,
            endpoint=f"127.0.0.1:{self.port}",
            root_cas_pem=self.ca_pem,
            **kw,
        )

    def close(self) -> None:
        if self.proc.stdin:
            self.proc.stdin.close()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()


@pytest.fixture
def provider() -> Iterator[Provider]:
    binary = os.environ.get("DATUM_CONNECT_TESTPROVIDER")
    if not binary:
        message = "set DATUM_CONNECT_TESTPROVIDER to connect-rust's testprovider"
        if os.environ.get("DATUM_CONNECT_REQUIRE_TESTPROVIDER") == "1":
            pytest.fail(message, pytrace=False)
        pytest.skip(message)
    if not os.path.isfile(binary) or not os.access(binary, os.X_OK):
        pytest.fail(f"testprovider is not an executable file: {binary}", pytrace=False)
    p = Provider(binary)
    yield p
    p.close()


class Recorder:
    """Collects a client's events from a subscription."""

    def __init__(self, client: dc.Client) -> None:
        self.events: list[dc.Event] = []
        self._cond = threading.Condition()
        client.subscribe(self._on)

    def _on(self, e: dc.Event) -> None:
        with self._cond:
            self.events.append(e)
            self._cond.notify_all()

    def wait_for(
        self, pred: Callable[[dc.Event], bool], after: int = 0, timeout: float = 20
    ) -> tuple[dc.Event, int]:
        """The first event from index `after` that matches, and the index
        after it."""

        def find() -> int | None:
            for i in range(after, len(self.events)):
                if pred(self.events[i]):
                    return i
            return None

        with self._cond:
            ok = self._cond.wait_for(lambda: find() is not None, timeout=timeout)
            assert ok, f"no matching event; saw {[str(e) for e in self.events[after:]]}"
            i = find()
            assert i is not None
            return self.events[i], i + 1

    def wait_state(self, state: dc.State, after: int = 0) -> tuple[dc.Event, int]:
        return self.wait_for(lambda e: e.state == state, after)


@pytest.fixture
def recorder() -> Callable[[dc.Client], Recorder]:
    return Recorder


class Echoes:
    """A packet handler that keeps what the tunnel delivers."""

    def __init__(self) -> None:
        self.packets: list[bytes] = []
        self._cond = threading.Condition()

    def __call__(self, p: bytes) -> None:
        with self._cond:
            self.packets.append(p)
            self._cond.notify_all()

    def wait(self, n: int = 1, timeout: float = 10) -> list[bytes]:
        with self._cond:
            ok = self._cond.wait_for(lambda: len(self.packets) >= n, timeout=timeout)
        assert ok, f"{len(self.packets)} packets, wanted {n}"
        return self.packets


def udp6(src: bytes, dst: bytes, payload: bytes = b"x" * 52, hop_limit: int = 64) -> bytes:
    """An IPv6 UDP packet. The provider echoes it with the addresses
    swapped."""
    header = bytearray(40)
    header[0] = 0x60
    header[4:6] = (8 + len(payload)).to_bytes(2, "big")
    header[6] = 17
    header[7] = hop_limit
    header[8:24] = src
    header[24:40] = dst
    udp = (1234).to_bytes(2, "big") + (5678).to_bytes(2, "big")
    udp += (8 + len(payload)).to_bytes(2, "big") + b"\0\0"
    return bytes(header) + udp + payload
