# Copyright 2026 Datum Cloud, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Tunnel is an example of a VPN-style client built on the SDK, the shape
datum-connect takes.

It joins a Datum gVPC through the MASQUE provider: it creates a TUN
interface, keeps a tunnel up with a Client, and applies the assigned address
and the VPC's routes to the interface with Network.apply, so any process on
the host reaches gVPC workloads directly.

It shows the pieces an application wires together: Client with the MASQUE
configuration, Device.tun for the device, the events loop that applies each
network, and the errors that end the run.

It needs Linux, root (or CAP_NET_ADMIN) and /dev/net/tun. With a command
after ``--``, it waits for the tunnel, runs the command, and exits with the
command's status:

    sudo -E python examples/tunnel.py --authority 192.0.2.10 -- curl -sS http://[2001:db8:ff::1]/
"""

from __future__ import annotations

import argparse
import logging
import os
import signal
import subprocess
import sys
import threading

import datum_connect as dc
from common import EXIT_CONFIG, UsageError, add_flags, init_logging, settings

log = logging.getLogger("tunnel")

# Exit codes besides 0 and the command's own status.
EXIT_SETUP = 1  # the TUN or network setup failed
# EXIT_CONFIG = 2: bad flags or configuration
EXIT_REVOKED = 3  # the credential stays refused
EXIT_REPLACED = 4  # another session took over the connector
EXIT_INCOMPATIBLE = 5  # the provider refused the contract version

# How long a command has to exit after SIGTERM before it is killed.
STOP_GRACE = 5.0


def main() -> int:
    p = argparse.ArgumentParser(
        description="Join a gVPC through a TUN interface, optionally running one command "
        "once the tunnel is up."
    )
    add_flags(p)
    p.add_argument(
        "--tun", default=os.environ.get("MASQUE_TUN", "masque0"), help="TUN interface name"
    )
    p.add_argument("command", nargs=argparse.REMAINDER, help="-- command to run once up")
    args = p.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    init_logging(args)

    try:
        s = settings(args)
        client = dc.Client(s.config, s.credential)
    except (UsageError, dc.InvalidConfigError) as e:
        print(f"tunnel: {e}", file=sys.stderr)
        return EXIT_CONFIG

    try:
        tun = dc.Device.tun(args.tun)
    except (dc.DeviceError, dc.UnsupportedError) as e:
        log.error(
            "create TUN: %s; a container needs --cap-add NET_ADMIN and --device /dev/net/tun", e
        )
        client.close()
        return EXIT_SETUP

    with tun, client:
        return run(client, tun, command)


def run(client: dc.Client, tun: dc.Device, command: list[str], grace: float = STOP_GRACE) -> int:
    name = tun.name or ""
    exit_code = 0
    child: Command | None = None

    # A signal stops the client; the loop below then sees the run end.
    def on_signal(_sig: int, _frame: object) -> None:
        client.stop()

    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)

    client.start(tun)
    # events() ends when the run does: after stop(), or a terminal state.
    for ev in client.events():
        if not ev.state.forwarding or ev.network is None:
            # The library logs a down with its error, and reconnects.
            continue
        try:
            ev.network.apply(name)
        except dc.ConnectError as e:
            log.error("apply network: %s", e)
            exit_code = EXIT_SETUP
            client.stop()
            continue
        transport = ev.path.transport if ev.path else "?"
        log.info(
            "network applied: interface=%s state=%s transport=%s address=%s routes=%s",
            name,
            ev.state,
            transport,
            ev.network.address,
            ", ".join(str(r) for r in ev.network.routes),
        )
        if command and child is None:
            child = Command(command, client)

    # The command's status is the exit code when it ended the run. When a
    # signal or the tunnel ended it instead, the command is stopped, and the
    # tunnel's own status stands.
    if child is not None and child.stop(grace) and exit_code == 0:
        exit_code = child.status if child.status is not None else EXIT_SETUP

    try:
        client.wait()
    except dc.RevokedError as e:
        log.error("stopped: %s", e)
        return EXIT_REVOKED
    except dc.ReplacedError as e:
        log.error("stopped: %s", e)
        return EXIT_REPLACED
    except dc.IncompatibleContractError as e:
        log.error("stopped: %s", e)
        return EXIT_INCOMPATIBLE
    except dc.ConnectError as e:
        log.error("stopped: %s", e)
        return EXIT_SETUP
    return exit_code


class Command:
    """Runs a command with the example's stdio, and stops the client when
    it exits, so the example exits with its status."""

    def __init__(self, argv: list[str], client: dc.Client) -> None:
        self.status: int | None = None
        self._proc: subprocess.Popen[bytes] | None = None
        self._argv0 = argv[0]
        try:
            self._proc = subprocess.Popen(argv)
        except OSError as e:
            print(f"tunnel: {argv[0]}: {e.strerror}", file=sys.stderr)
            self.status = 127
            client.stop()
            return
        self._thread = threading.Thread(target=self._wait, args=(client,), daemon=True)
        self._thread.start()

    def _wait(self, client: dc.Client) -> None:
        assert self._proc is not None
        rc = self._proc.wait()
        # 128 plus the signal when a signal ended it, as a shell reports.
        self.status = 128 - rc if rc < 0 else rc
        client.stop()

    def stop(self, grace: float = STOP_GRACE) -> bool:
        """Ends the command if it is still running, and waits for it to be
        reaped: SIGTERM first, then SIGKILL when it outlives ``grace``
        seconds. Returns whether it had finished on its own."""
        if self._proc is None:
            return True  # it never started; status is 127
        finished = self._proc.poll() is not None
        if not finished:
            self._proc.terminate()
            self._thread.join(grace)
            if self._thread.is_alive():
                log.warning("%s ignored SIGTERM for %.1fs; killing it", self._argv0, grace)
                self._proc.kill()
        # The waiter reaps the command and sets its status; SIGKILL can't
        # be ignored, so this returns.
        self._thread.join()
        return finished


if __name__ == "__main__":
    sys.exit(main())
