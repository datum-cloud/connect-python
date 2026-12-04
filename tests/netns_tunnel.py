# Copyright 2026 Datum Cloud, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Runs examples/tunnel.py against the test provider, both inside the
current network namespace. test_examples.py runs it under ``unshare -Urn``,
where it may create a TUN interface and change routes without root.

    python tests/netns_tunnel.py TESTPROVIDER WORKDIR -- COMMAND...

It brings up loopback, starts the provider, writes the grant and the CA to
WORKDIR, runs the tunnel example with COMMAND after ``--``, and exits with
the example's status.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def main() -> int:
    provider_bin, workdir, sep, *command = sys.argv[1:]
    assert sep == "--", "usage: netns_tunnel.py TESTPROVIDER WORKDIR -- COMMAND..."
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)

    provider = subprocess.Popen(
        [provider_bin], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
    )
    assert provider.stdout is not None and provider.stdin is not None
    hello = json.loads(provider.stdout.readline())
    work = Path(workdir)
    grant = work / "grant.json"
    grant.write_text(json.dumps({"credential": hello["token"], "vpc": hello["vpc"]}))
    ca = work / "ca.pem"
    ca.write_text(hello["ca_pem"])

    env = dict(
        os.environ,
        MASQUE_AUTHORITY=hello["authority"],
        MASQUE_ENDPOINT=f"127.0.0.1:{hello['port']}",
        MASQUE_CA_FILE=str(ca),
        MASQUE_CREDENTIAL_FILE=str(grant),
        MASQUE_LOG_LEVEL="warn",
    )
    try:
        r = subprocess.run(
            [sys.executable, str(EXAMPLES / "tunnel.py"), "--tun", "masque0", "--", *command],
            env=env,
            timeout=60,
        )
        return r.returncode
    finally:
        provider.stdin.close()
        try:
            provider.wait(timeout=10)
        except subprocess.TimeoutExpired:
            provider.kill()


if __name__ == "__main__":
    sys.exit(main())
