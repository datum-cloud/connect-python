# Copyright 2026 Datum Cloud, Inc.
# SPDX-License-Identifier: Apache-2.0
"""The example programs, run as a user would run them, against
connect-rust's test provider.

The tunnel example needs a TUN interface and the right to change routes.
The tests give it both without root in a user and network namespace
(``unshare -Urn``), and are skipped where the system doesn't allow one.
"""

from __future__ import annotations

import importlib
import ipaddress
import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path
from types import ModuleType

import pytest

from .conftest import Provider

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
# Inside the provider's routes, so the client forwards it; the provider
# echoes every packet back with the addresses swapped.
TARGET = "2001:db8:ff::9"
# The address the provider assigns the client.
ASSIGNED = "2001:db8:1::1"


def run_example(name: str, *args: str, env: dict[str, str] | None = None, timeout: float = 120):
    return subprocess.run(
        [sys.executable, str(EXAMPLES / name), *args],
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def provider_env(provider: Provider, tmp_path: Path) -> dict[str, str]:
    """The MASQUE_* settings of the provider, as a .env file would give
    them, with the grant and the CA written to files."""
    grant = tmp_path / "grant.json"
    grant.write_text(json.dumps({"credential": provider.token, "vpc": provider.vpc}))
    ca = tmp_path / "ca.pem"
    ca.write_text(provider.ca_pem)
    env = {k: v for k, v in os.environ.items() if not k.startswith("MASQUE_")}
    env.update(
        MASQUE_AUTHORITY=provider.authority,
        MASQUE_ENDPOINT=f"127.0.0.1:{provider.port}",
        MASQUE_CA_FILE=str(ca),
        MASQUE_CREDENTIAL_FILE=str(grant),
        MASQUE_LOG_LEVEL="warn",
    )
    return env


def clean_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if not k.startswith("MASQUE_")}


def load_probe(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    """The probe example as a module. It loads no native library."""
    monkeypatch.syspath_prepend(str(EXAMPLES))
    return importlib.import_module("probe")


def echo_packets(probe: ModuleType, ident: int, seq: int) -> tuple[bytes, bytes]:
    """The request the probe sends the target, as the provider reflects it
    back with the addresses swapped, and the target's Echo Reply to it."""
    target = ipaddress.IPv6Address(TARGET).packed
    assigned = ipaddress.IPv6Address(ASSIGNED).packed
    reflected = probe.echo_request(target, assigned, ident, seq)
    body = bytearray(reflected[40:])
    body[0] = probe.ECHO_REPLY
    body[2:4] = b"\0\0"
    body[2:4] = probe.checksum(target, assigned, bytes(body)).to_bytes(2, "big")
    return reflected, reflected[:40] + bytes(body)


def test_probe_counts_only_echo_replies(monkeypatch: pytest.MonkeyPatch) -> None:
    probe = load_probe(monkeypatch)
    target = ipaddress.IPv6Address(TARGET).packed
    reflected, reply = echo_packets(probe, 0x1234, 1)
    assert reflected[40] == probe.ECHO_REQUEST and reply[40] == probe.ECHO_REPLY

    replies = probe.Replies(target, 0x1234, 3)
    replies(reflected)
    assert len(replies) == 0
    replies(reply)
    assert len(replies) == 1
    # A duplicate reply to the same request counts once.
    replies(reply)
    assert len(replies) == 1


def test_probe_rejects_other_icmpv6(monkeypatch: pytest.MonkeyPatch) -> None:
    probe = load_probe(monkeypatch)
    target = ipaddress.IPv6Address(TARGET).packed
    _, reply = echo_packets(probe, 0x1234, 1)
    assert probe.echo_reply_seq(reply, target, 0x1234) == 1
    assert probe.echo_reply_seq(reply, target, 0x1235) is None
    assert probe.echo_reply_seq(reply, ipaddress.IPv6Address(ASSIGNED).packed, 0x1234) is None
    assert probe.echo_reply_seq(reply[:47], target, 0x1234) is None
    nonzero_code = bytearray(reply)
    nonzero_code[41] = 1
    assert probe.echo_reply_seq(bytes(nonzero_code), target, 0x1234) is None


def test_probe_ignores_reflected_requests(provider: Provider, tmp_path: Path) -> None:
    # The test provider reflects each request with the addresses swapped and
    # never answers with an Echo Reply, so the probe reaches the provider on
    # both transports and counts no replies.
    r = run_example(
        "probe.py",
        "--to",
        TARGET,
        "--count",
        "3",
        "--interval",
        "0.05",
        env=provider_env(provider, tmp_path),
    )
    assert r.returncode == 1, r.stdout + r.stderr
    assert f"h3: 0/3 replies from {TARGET}" in r.stdout
    assert f"h2: 0/3 replies from {TARGET}" in r.stdout
    assert f"{ASSIGNED} in 2001:db8:1::/96" in r.stdout
    assert "not up within" not in r.stderr
    assert provider.cmd(cmd="admitted")["admitted"] == ["h3", "h2"]
    assert provider.cmd(cmd="received")["received"] == 6


def test_probe_one_transport(provider: Provider, tmp_path: Path) -> None:
    env = provider_env(provider, tmp_path)
    r = run_example("probe.py", "--to", TARGET, "--count", "1", "--transport", "h2", env=env)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "h2: 0/1" in r.stdout and "h3:" not in r.stdout
    assert provider.cmd(cmd="admitted")["admitted"] == ["h2"]
    assert provider.cmd(cmd="received")["received"] == 1


def test_probe_connection_deadline_survives_retries(provider: Provider, tmp_path: Path) -> None:
    provider.cmd(cmd="refuse", status=503)
    env = provider_env(provider, tmp_path) | {"MASQUE_LOG_LEVEL": "info"}
    r = run_example(
        "probe.py",
        "--to",
        TARGET,
        "--transport",
        "h2",
        "--connect-within",
        "2.5",
        env=env,
        timeout=4.5,
    )
    assert r.returncode == 1, r.stdout + r.stderr
    assert r.stderr.count("h2: down") >= 2, r.stderr
    assert "not up within 2.5s" in r.stderr


@pytest.mark.parametrize(
    "flag, value", [("--count", "65537"), ("--interval", "-1"), ("--connect-within", "nan")]
)
def test_probe_rejects_invalid_limits(flag: str, value: str) -> None:
    r = run_example("probe.py", "--to", TARGET, flag, value, env=clean_env(), timeout=30)
    assert r.returncode == 2, r.stdout + r.stderr
    assert flag in r.stderr


def test_probe_credential_from_the_environment(provider: Provider, tmp_path: Path) -> None:
    env = provider_env(provider, tmp_path)
    grant = Path(env.pop("MASQUE_CREDENTIAL_FILE")).read_text()
    env["MASQUE_CREDENTIAL"] = grant
    r = run_example("probe.py", "--to", TARGET, "--count", "1", "--transport", "h3", env=env)
    # The provider admitted the credential; it reflects the request, which
    # is not a reply.
    assert r.returncode == 1, r.stdout + r.stderr
    assert "h3: 0/1" in r.stdout
    assert provider.cmd(cmd="admitted")["admitted"] == ["h3"]


@pytest.mark.parametrize("example", ["probe.py", "tunnel.py"])
@pytest.mark.parametrize(
    "args, message",
    [
        ([], "no authority"),
        (["--authority", "a.example"], "no credential"),
        (["--authority", "a.example", "--credential-env", "X_TOKEN"], "no VPC"),
        (
            [
                "--authority",
                "a.example",
                "--vpc",
                "ns/vpc",
                "--credential-env",
                "X_TOKEN",
                "--h3-retry",
                "soon",
            ],
            "not a duration",
        ),
        (
            ["--authority", "bad authority", "--vpc", "ns/vpc", "--credential-env", "X_TOKEN"],
            "authority",
        ),
    ],
)
def test_bad_configuration_exits_2(example: str, args: list[str], message: str) -> None:
    env = clean_env() | {"X_TOKEN": "bare-token"}
    extra = ["--to", TARGET] if example == "probe.py" else []
    r = run_example(example, *args, *extra, env=env, timeout=30)
    assert r.returncode == 2, r.stdout + r.stderr
    assert message in r.stderr


@pytest.mark.skipif(
    sys.platform != "linux" or os.geteuid() == 0, reason="needs an unprivileged Linux user"
)
def test_tunnel_without_privileges_exits_1(provider: Provider, tmp_path: Path) -> None:
    r = run_example("tunnel.py", env=provider_env(provider, tmp_path), timeout=30)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "create TUN" in r.stderr


def _netns_available() -> bool:
    if sys.platform != "linux":
        return False
    try:
        r = subprocess.run(
            ["unshare", "-Urn", "sh", "-c", "test -c /dev/net/tun"],
            capture_output=True,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0


_NETNS_REASON = "TUN tests need unshare -Urn and /dev/net/tun"
_HAS_NETNS = _netns_available()
if os.environ.get("DATUM_CONNECT_REQUIRE_TUN") == "1" and not _HAS_NETNS:
    raise pytest.UsageError(_NETNS_REASON)
netns = pytest.mark.skipif(not _HAS_NETNS, reason=_NETNS_REASON)

# Runs once the tunnel is up: the network is on masque0, and a datagram to
# TARGET goes through the tunnel and comes back.
CHECK_TUNNEL = textwrap.dedent(
    f"""
    import socket, subprocess, sys, time
    addr = subprocess.run(["ip", "-6", "addr", "show", "dev", "masque0"],
                          capture_output=True, text=True, check=True).stdout
    routes = subprocess.run(["ip", "-6", "route", "show", "dev", "masque0"],
                            capture_output=True, text=True, check=True).stdout
    link = subprocess.run(["ip", "link", "show", "dev", "masque0"],
                          capture_output=True, text=True, check=True).stdout
    assert "2001:db8:1::1/" in addr, addr
    assert "2001:db8:ff::/48" in routes, routes
    assert "mtu 1280" in link and "UP" in link, link
    # The provider swaps the addresses and keeps the ports, so the echo of
    # a datagram from port 1234 to port 5678 arrives on port 5678.
    rx = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    rx.bind(("2001:db8:1::1", 5678))
    rx.settimeout(5)
    tx = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    tx.bind(("2001:db8:1::1", 1234))
    tx.sendto(b"through the tunnel", ("{TARGET}", 5678))
    data, src = rx.recvfrom(2048)
    assert data == b"through the tunnel" and src[0] == "{TARGET}", (data, src)
    print("tunnel ok:", src[0])
    """
)


def run_tunnel_in_netns(tmp_path: Path, *command: str) -> subprocess.CompletedProcess[str]:
    provider = os.environ["DATUM_CONNECT_TESTPROVIDER"]
    return subprocess.run(
        [
            "unshare",
            "-Urn",
            sys.executable,
            str(ROOT / "tests" / "netns_tunnel.py"),
            provider,
            str(tmp_path),
            "--",
            *command,
        ],
        env=clean_env(),
        capture_output=True,
        text=True,
        timeout=90,
    )


@netns
def test_tunnel_applies_the_network_and_forwards(provider: Provider, tmp_path: Path) -> None:
    # The fixture checks the provider binary exists; the namespace starts its own.
    r = run_tunnel_in_netns(tmp_path, sys.executable, "-c", CHECK_TUNNEL)
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"tunnel ok: {TARGET}" in r.stdout


@netns
def test_tunnel_exits_with_the_commands_status(provider: Provider, tmp_path: Path) -> None:
    r = run_tunnel_in_netns(tmp_path, "sh", "-c", "exit 7")
    assert r.returncode == 7, r.stdout + r.stderr


@netns
def test_tunnel_command_not_found_exits_127(provider: Provider, tmp_path: Path) -> None:
    r = run_tunnel_in_netns(tmp_path, "no-such-command-datum-connect")
    assert r.returncode == 127, r.stdout + r.stderr
