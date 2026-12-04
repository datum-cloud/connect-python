# Copyright 2026 Datum Cloud, Inc.
# SPDX-License-Identifier: Apache-2.0
"""The flags the examples share: how to reach the MASQUE provider and which
credential to use.

Every flag can also come from an environment variable, so the examples run
from a ``.env`` file without arguments. It is example code, not part of the
SDK's API.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
from dataclasses import dataclass

import datum_connect as dc

# Exit code for bad flags or configuration, the same in every example.
EXIT_CONFIG = 2


class UsageError(Exception):
    """A flag or the configuration it names is wrong: exit EXIT_CONFIG."""


def add_flags(p: argparse.ArgumentParser) -> None:
    """Adds the shared flags to ``p``."""
    env = os.environ.get
    p.add_argument(
        "--authority",
        default=env("MASQUE_AUTHORITY"),
        help="the :authority the provider expects, exactly as configured there",
    )
    p.add_argument(
        "--endpoint",
        default=env("MASQUE_ENDPOINT"),
        help="host:port to dial; default the authority on port 443",
    )
    p.add_argument(
        "--server-name",
        default=env("MASQUE_SERVER_NAME"),
        help="TLS server name to verify; default the authority's host",
    )
    p.add_argument(
        "--ca",
        "--ca-file",
        dest="ca_file",
        default=env("MASQUE_CA_FILE"),
        help="PEM file of the CA that signs the provider's certificate; default the system's",
    )
    p.add_argument(
        "--vpc",
        default=env("MASQUE_VPC"),
        help="Galactic-VPC selector, namespace/name; default the grant JSON's vpc",
    )
    p.add_argument(
        "--credential-file",
        default=env("MASQUE_CREDENTIAL_FILE"),
        help="file holding the credential or the grant JSON, reread on every connect",
    )
    p.add_argument(
        "--credential-env",
        default="MASQUE_CREDENTIAL",
        help="variable holding the credential or the grant JSON, when no file is given",
    )
    p.add_argument(
        "--transport",
        default=env("MASQUE_TRANSPORT", "auto"),
        choices=[m.value for m in dc.TransportMode],
    )
    p.add_argument(
        "--h3-retry",
        default=env("MASQUE_H3_RETRY"),
        help="after falling back to HTTP/2, wait this long before moving back to HTTP/3, "
        "such as 30s or 2m; negative turns it off (default 30s)",
    )
    p.add_argument(
        "--log-level",
        default=env("MASQUE_LOG_LEVEL", "info"),
        choices=["error", "warn", "info", "debug", "trace"],
    )


@dataclass
class Settings:
    """What the flags build: the configuration and the credential source."""

    config: dc.Config
    credential: dc.CredentialSource


def init_logging(args: argparse.Namespace) -> None:
    """Sends the SDK's logs, and the example's, to stderr at --log-level."""
    levels = {"error": 40, "warn": 30, "info": 20, "debug": 10, "trace": dc.TRACE}
    level = levels[args.log_level]
    logging.basicConfig(level=level, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    dc.set_logger(level=level)


def settings(args: argparse.Namespace) -> Settings:
    """Builds the configuration and credential source. The VPC comes from
    --vpc, or else from the grant. Raises UsageError for anything wrong."""
    if not args.authority:
        raise UsageError("no authority: set --authority ($MASQUE_AUTHORITY)")

    credential: dc.CredentialSource
    if args.credential_file:
        credential = dc.GrantSource.file(args.credential_file)
        grant_vpc = _file_vpc(args.credential_file)
    elif os.environ.get(args.credential_env):
        credential = dc.GrantSource.env(args.credential_env)
        grant_vpc = _grant_vpc(os.environ[args.credential_env])
    else:
        raise UsageError(
            "no credential: set --credential-file ($MASQUE_CREDENTIAL_FILE) "
            f"or ${args.credential_env}"
        )

    # The grant names its VPC, so --vpc is needed only to override it or
    # when the credential is bare.
    vpc = args.vpc or grant_vpc
    if not vpc:
        raise UsageError("no VPC: set --vpc ($MASQUE_VPC), or use the grant JSON as the credential")

    pem = None
    if args.ca_file:
        try:
            with open(args.ca_file, "rb") as f:
                pem = f.read()
        except OSError as e:
            raise UsageError(f"--ca {args.ca_file}: {e.strerror}") from e

    config = dc.Config(
        authority=args.authority,
        vpc=vpc,
        endpoint=args.endpoint,
        server_name=args.server_name,
        root_cas_pem=pem,
        transport=dc.TransportMode(args.transport),
        h3_retry=_h3_retry(args.h3_retry),
    )
    return Settings(config, credential)


def _file_vpc(path: str) -> str | None:
    try:
        return dc.grant_vpc(path)
    except dc.ConnectError as e:
        raise UsageError(f"--credential-file {path}: {e}") from e


def _grant_vpc(text: str) -> str | None:
    """The vpc field of a grant, or None for a bare credential."""
    try:
        grant = json.loads(text)
    except ValueError:
        return None
    vpc = grant.get("vpc") if isinstance(grant, dict) else None
    return vpc if isinstance(vpc, str) and vpc else None


def _h3_retry(value: str | None) -> float | None:
    """--h3-retry in seconds: the default 30 when unset, None when negative."""
    if not value:
        return 30.0
    if value.startswith("-"):
        return None
    seconds = parse_duration(value)
    if seconds == 0:
        raise UsageError("--h3-retry must be more than zero, or negative to turn it off")
    return seconds


def parse_duration(s: str) -> float:
    """Parses a duration such as 200ms, 30s, 1.5m or 2h, into seconds."""
    m = re.fullmatch(r"(\d+(?:\.\d+)?)(ms|s|m|h)", s)
    if not m:
        raise UsageError(f"{s!r} is not a duration such as 200ms, 30s, 2m or 1h")
    n, unit = float(m[1]), m[2]
    return n * {"ms": 0.001, "s": 1, "m": 60, "h": 3600}[unit]
