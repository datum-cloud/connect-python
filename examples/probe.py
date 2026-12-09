# Copyright 2026 Datum Cloud, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Probe pings a gVPC address through the tunnel, without a TUN interface
or privileges: the quickest check of a provider and a credential.

It runs a client on a packet I/O device (PacketDevice), once per transport:
HTTP/3, then HTTP/2, or only the one --transport names. Each time it waits
for the tunnel, prints what the provider assigned, sends ICMPv6 echo
requests in with PacketDevice.send and counts the Echo Replies (type 129,
code 0) that come out through its packet handler. A packet that only
reflects a request back, with the addresses swapped, is not a reply.

The provider refuses a connector's new session with a 503 until it has
released the previous one, so the second transport can take up to a minute
to come up; the client retries, for up to --connect-within seconds.

It exits 0 when every transport it tried got at least one reply, 1 when one
got none or never came up, and 2 for bad flags or configuration.

    python examples/probe.py --authority masque.example.net --to 2001:db8:ff::1
"""

from __future__ import annotations

import argparse
import dataclasses
import ipaddress
import logging
import math
import os
import struct
import sys
import threading
import time

import datum_connect as dc
from common import EXIT_CONFIG, UsageError, add_flags, init_logging, settings

log = logging.getLogger("probe")

ICMPV6 = 58
ECHO_REQUEST = 128
ECHO_REPLY = 129


def checksum(src: bytes, dst: bytes, body: bytes) -> int:
    """The ICMPv6 checksum of ``body`` from ``src`` to ``dst``."""
    pseudo = src + dst + struct.pack("!I3xB", len(body), ICMPV6)
    data = pseudo + body + (b"\0" if len(body) % 2 else b"")
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s > 0xFFFF:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def echo_request(src: bytes, dst: bytes, ident: int, seq: int) -> bytes:
    """An IPv6 packet holding an ICMPv6 echo request."""
    body = struct.pack("!BBHHH", ECHO_REQUEST, 0, 0, ident, seq) + b"datum-connect probe"
    body = body[:2] + struct.pack("!H", checksum(src, dst, body)) + body[4:]
    header = struct.pack("!IHBB", 6 << 28, len(body), ICMPV6, 64) + src + dst
    return header + body


def echo_reply_seq(pkt: bytes, target: bytes, ident: int) -> int | None:
    """The sequence number of ``pkt`` if it is an ICMPv6 Echo Reply from
    ``target`` that carries ``ident``, or None."""
    if len(pkt) < 48 or pkt[6] != ICMPV6 or pkt[8:24] != target:
        return None
    if pkt[40] != ECHO_REPLY or pkt[41] != 0:
        return None
    got_ident, seq = struct.unpack("!HH", pkt[44:48])
    return seq if got_ident == ident else None


class Replies:
    """A packet handler that counts the echo requests, numbered from 0 up
    to ``count``, that got an Echo Reply from ``target``."""

    def __init__(self, target: bytes, ident: int, count: int) -> None:
        self.target = target
        self.ident = ident
        self.count = count
        self._seqs: set[int] = set()
        self._cond = threading.Condition()

    def __call__(self, pkt: bytes) -> None:
        seq = echo_reply_seq(pkt, self.target, self.ident)
        if seq is not None and seq < self.count:
            with self._cond:
                self._seqs.add(seq)
                self._cond.notify_all()

    def __len__(self) -> int:
        with self._cond:
            return len(self._seqs)

    def wait(self, timeout: float) -> int:
        """Waits up to ``timeout`` seconds for every request to get a reply,
        and returns how many did."""
        with self._cond:
            self._cond.wait_for(lambda: len(self._seqs) == self.count, timeout=timeout)
            return len(self._seqs)


def main() -> int:
    p = argparse.ArgumentParser(
        description="Ping a gVPC address through the tunnel, once per transport."
    )
    add_flags(p)
    p.add_argument("--to", default=os.environ.get("MASQUE_PROBE_TO"), help="IPv6 address to ping")
    p.add_argument("--count", type=int, default=5, help="echo requests per transport")
    p.add_argument("--interval", type=float, default=0.2, help="seconds between requests")
    p.add_argument(
        "--connect-within", type=float, default=90, help="seconds to wait for each tunnel"
    )
    args = p.parse_args()
    init_logging(args)

    try:
        if not 1 <= args.count <= 65_536:
            raise UsageError("--count must be between 1 and 65536")
        if not math.isfinite(args.interval) or args.interval < 0:
            raise UsageError("--interval must be a finite, nonnegative number")
        if not math.isfinite(args.connect_within) or args.connect_within <= 0:
            raise UsageError("--connect-within must be a finite, positive number")
        if not args.to:
            raise UsageError("no address to ping: set --to ($MASQUE_PROBE_TO)")
        try:
            to = ipaddress.IPv6Address(args.to)
        except ValueError as e:
            raise UsageError(f"--to: {e}") from e
        s = settings(args)
        # Fail on a bad configuration before connecting at all.
        dc.Client(s.config, s.credential).close()
    except (UsageError, dc.InvalidConfigError) as e:
        print(f"probe: {e}", file=sys.stderr)
        return EXIT_CONFIG

    if args.transport == dc.HttpMode.AUTO.value:
        modes = [dc.HttpMode.H3, dc.HttpMode.H2]
    else:
        modes = [dc.HttpMode(args.transport)]

    ok = True
    for mode in modes:
        config = dataclasses.replace(s.config, http=mode)
        got = probe(config, s.credential, to, args)
        print(f"{mode.value}: {got}/{args.count} replies from {to}", flush=True)
        ok = ok and got > 0
    return 0 if ok else 1


def probe(
    config: dc.Config,
    credential: dc.CredentialSource,
    to: ipaddress.IPv6Address,
    args: argparse.Namespace,
) -> int:
    """Runs one client on ``config``'s transport and returns how many echo
    requests got an Echo Reply."""
    dst = to.packed
    ident = os.getpid() & 0xFFFF
    replies = Replies(dst, ident, args.count)

    with dc.PacketDevice(replies) as dev, dc.Client(config, credential) as client:
        deadline = time.monotonic() + args.connect_within
        client.start(dev)
        # Wait for the tunnel. A down event carries why, and the client
        # retries it with backoff.
        while True:
            remaining = deadline - time.monotonic()
            ev = client.next_event(timeout=remaining) if remaining > 0 else None
            if ev is None or ev.state.terminal:
                log.error("%s: not up within %ss: %s", config.http.value, args.connect_within, ev)
                return 0
            if ev.error is not None:
                log.info("%s: %s", config.http.value, ev)
            if ev.state.forwarding:
                break
        print(ev, flush=True)
        net = ev.network
        assert net is not None

        for seq in range(args.count):
            dev.send(echo_request(net.address.packed, dst, ident, seq))
            time.sleep(args.interval)
        # Give the last replies a moment.
        got = replies.wait(timeout=2)
        log.info("%s: %s", config.http.value, client.stats)
        return got


if __name__ == "__main__":
    sys.exit(main())
