# Copyright 2026 Datum Cloud, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Marks the wheel platform-specific when it bundles libdatum_connect."""

from __future__ import annotations

import os
import subprocess
import sys
import sysconfig
from pathlib import Path
from typing import Any

from hatchling.builders.hooks.plugin.interface import BuildHookInterface
from packaging.tags import mac_platforms


class CustomBuildHook(BuildHookInterface):  # type: ignore[type-arg]
    def initialize(self, version: str, build_data: dict[str, Any]) -> None:
        library = os.environ.get("DATUM_CONNECT_WHEEL_LIBRARY")
        notice = os.environ.get("DATUM_CONNECT_WHEEL_NOTICE")
        if not library and not notice:
            return
        if not library or not notice:
            raise ValueError("a native wheel needs both libdatum_connect and its NOTICE")

        for path, name in [(Path(library), Path(library).name), (Path(notice), "NOTICE")]:
            if not path.is_file() or path.stat().st_size == 0:
                raise ValueError(f"missing or empty native wheel input: {path}")
            build_data["force_include"][str(path.resolve())] = f"datum_connect/_lib/{name}"

        build_data["pure_python"] = False
        # ctypes loads the library without a CPython extension ABI.
        build_data["tag"] = f"py3-none-{_platform_tag(Path(library))}"


def _platform_tag(library: Path) -> str:
    if sys.platform == "darwin":
        # The Python interpreter may be universal2. Tag the Rust binary's
        # architecture and use the build host's macOS version as the floor.
        arch = subprocess.check_output(["lipo", "-archs", str(library)], text=True).strip()
        if arch not in {"arm64", "x86_64"}:
            raise ValueError(f"expected a single native macOS architecture, got {arch!r}")
        return next(mac_platforms(arch=arch))
    return sysconfig.get_platform().replace("-", "_").replace(".", "_")
