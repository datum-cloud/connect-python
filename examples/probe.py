# Copyright 2026 Datum Cloud, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Probe pings a gVPC address through the tunnel, without a TUN interface
or privileges: the quickest check of a provider and a credential.

It runs a client on a packet I/O device (PacketDevice), once per transport:
HTTP/3, then HTTP/2, or only the one --transport names. Each time it waits
for the tunnel, prints what the provider assigned, sends ICMPv6 echo
requests in with PacketDevice.send and counts the replies that come out
through its packet handler.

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
    body = struct.pack("!BBHHH", 128, 0, 0, ident, seq) + b"datum-connect probe"
    body = body[:2] + struct.pack("!H", checksum(src, dst, body)) + body[4:]
    header = struct.pack("!IHBB", 6 << 28, len(body), ICMPV6, 64) + src + dst
    return header + body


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

    if args.transport == dc.TransportMode.AUTO.value:
        modes = [dc.TransportMode.H3, dc.TransportMode.H2]
    else:
        modes = [dc.TransportMode(args.transport)]

    ok = True
    for mode in modes:
        config = dataclasses.replace(s.config, transport=mode)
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
    requests got a reply."""
    dst = to.packed
    ident = os.getpid() & 0xFFFF
    replies: set[int] = set()
    replied = threading.Condition()

    def on_packet(pkt: bytes) -> None:
        # An ICMPv6 packet from the target that carries our identifier.
        if len(pkt) >= 48 and pkt[6] == ICMPV6 and pkt[8:24] == dst:
            got_ident, seq = struct.unpack("!HH", pkt[44:48])
            if got_ident == ident and seq < args.count:
                with replied:
                    replies.add(seq)
                    replied.notify_all()

    with dc.PacketDevice(on_packet) as dev, dc.Client(config, credential) as client:
        deadline = time.monotonic() + args.connect_within
        client.start(dev)
        # Wait for the tunnel. A down event carries why, and the client
        # retries it with backoff.
        while True:
            remaining = deadline - time.monotonic()
            ev = client.next_event(timeout=remaining) if remaining > 0 else None
            if ev is None or ev.state.terminal:
                log.error(
                    "%s: not up within %ss: %s", config.transport.value, args.connect_within, ev
                )
                return 0
            if ev.error is not None:
                log.info("%s: %s", config.transport.value, ev)
            if ev.state.forwarding:
                break
        print(ev, flush=True)
        net = ev.network
        assert net is not None

        for seq in range(args.count):
            dev.send(echo_request(net.address.packed, dst, ident, seq))
            time.sleep(args.interval)
        # Give the last replies a moment.
        with replied:
            replied.wait_for(lambda: len(replies) == args.count, timeout=2)
        log.info("%s: %s", config.transport.value, client.stats)
        return len(replies)


if __name__ == "__main__":
    sys.exit(main())
