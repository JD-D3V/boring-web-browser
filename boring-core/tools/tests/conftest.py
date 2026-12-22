"""Pytest session hooks for boring-core/tools/tests.

On Windows runners that pair newer Visual Studio STL headers (for example
VS 2026 / MSVC 14.52+) with an older preinstalled LLVM clang-cl (Clang 20),
standalone `clang-cl /Zs` checks hit Microsoft STL's STL1000 compiler version
static_assert in `yvals_core.h`. Both `clang-cl` and `cl.exe` honor the `_CL_`
environment variable, so appending `/D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH`
here keeps local and CI test runs green without modifying individual tests.
"""

from __future__ import annotations

import os
import re
import sys
from collections.abc import MutableMapping

STL_VERSION_MISMATCH_FLAG = "/D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH"
_STL_VERSION_MISMATCH_RE = re.compile(
    r"(?:^|\s)[/-]D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH(?:=\S+)?(?:\s|$)"
)


def ensure_stl_version_mismatch_env(
    env: MutableMapping[str, str] | None = None,
    *,
    platform: str | None = None,
) -> str | None:
    """Ensure `_CL_` defines `_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH` on Windows."""
    active_platform = sys.platform if platform is None else platform
    if active_platform != "win32":
        return None

    target_env: MutableMapping[str, str] = os.environ if env is None else env
    current = target_env.get("_CL_", "")
    if _STL_VERSION_MISMATCH_RE.search(current):
        return current

    stripped = current.strip()
    updated = (
        f"{stripped} {STL_VERSION_MISMATCH_FLAG}"
        if stripped
        else STL_VERSION_MISMATCH_FLAG
    )
    target_env["_CL_"] = updated
    return updated


def pytest_configure(config: object) -> None:
    """Configure Windows compiler env before test collection and workers import."""
    del config
    ensure_stl_version_mismatch_env()
