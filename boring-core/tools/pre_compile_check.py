#!/usr/bin/env python3
r"""Fast (<5s) read-only pre-compile flight check for Boring Browser Chromium trees.

Runs before spending hours compiling Chromium so misconfigured trees, disk
shortages, ninja log version clashes, active build locks, invalid args.gn /
PGO profiles, regressed repo gates, or stale non-CFG boring_adblock.dll
binaries are caught in seconds.

Strictly read-only against the Chromium build tree and repository:
  - Never runs ninja builds or `gn gen` (only `ninja --version` via ninja_guard).
  - Never downloads PGO profiles or touches the network.
  - Never creates, modifies, or deletes files in the build tree.
  - Never launches any browser window.

Usage:
  python boring-core/tools/pre_compile_check.py --tree E:\ung-159-112
  python boring-core/tools/pre_compile_check.py --tree E:\ung-159-112 --pgo --markdown
  python boring-core/tools/pre_compile_check.py --tree E:\ung-159-112 --arch arm64 --json
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import shutil
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
CORE = HERE.parent
DEFAULT_REPO = CORE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import build_config  # noqa: E402
import check_connections  # noqa: E402
import joblock  # noqa: E402
import ninja_guard  # noqa: E402
import patch_budget  # noqa: E402
import security_audit  # noqa: E402
import stage_upstream  # noqa: E402

SCHEMA_VERSION = 1
DEFAULT_MIN_FREE_GB = 80.0
DEFAULT_MAX_PATCHES = patch_budget.DEFAULT_MAX_PATCHES

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_CONFIG_ERROR = 2

PE_MACHINE_BY_ARCH: dict[str, int] = {
    "x64": 0x8664,
    "arm64": 0xAA64,
}
WIN_DRIVE_PREFIX_RE = re.compile(r"^([A-Za-z]:)")
TARGET_CPU_X64_RE = re.compile(r'^\s*target_cpu\s*=\s*"x64"\s*(?:#.*)?$', re.MULTILINE)


class FlightConfigError(ValueError):
    """Raised when CLI options or paths cannot be resolved."""


@dataclass(frozen=True)
class FlightCheck:
    """One atomic pre-compile flight check result."""

    id: str
    group: str
    name: str
    status: str  # "pass" | "warn" | "fail" | "info"
    detail: str
    remediation: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "id": self.id,
            "group": self.group,
            "name": self.name,
            "status": self.status,
            "detail": self.detail,
            "remediation": self.remediation,
        }


def _aggregate_status(checks: Sequence[FlightCheck]) -> str:
    statuses = {chk.status for chk in checks}
    if "fail" in statuses:
        return "fail"
    if "warn" in statuses:
        return "warn"
    return "pass"


def _windows_drive(raw_path: str) -> str | None:
    match = WIN_DRIVE_PREFIX_RE.match(raw_path.strip())
    return match.group(1).upper() if match else None


def _format_size(num_bytes: int) -> str:
    if num_bytes >= 1024**2:
        return f"{num_bytes / (1024**2):.1f} MB"
    if num_bytes >= 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes} B"


def _read_chromium_version(src_dir: Path) -> str | None:
    version_file = src_dir / "chrome" / "VERSION"
    if not version_file.is_file():
        return None
    parts: dict[str, str] = {}
    try:
        lines = version_file.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    for line in lines:
        if "=" in line:
            key, val = line.split("=", 1)
            parts[key.strip()] = val.strip()
    keys = ("MAJOR", "MINOR", "BUILD", "PATCH")
    if all(parts.get(k, "").isdigit() for k in keys):
        return ".".join(parts[k] for k in keys)
    return None


def resolve_out_dir(
    tree: Path,
    out_dir: str | Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
    use_env_out: bool = False,
) -> Path:
    """Resolve the Chromium output directory for `tree`.

    Accepts:
      - None: `<tree>/build/src/out/Default` (or `BORING_OUT` when `use_env_out=True`)
      - Absolute path: used directly
      - Relative path with separator or starting with `out`: `<tree>/build/src/<out_dir>`
      - Bare subdir name such as `Default` or `Dev`: `<tree>/build/src/out/<out_dir>`
    """
    src_dir = tree / "build" / "src"
    chosen_raw = str(out_dir).strip() if out_dir is not None else ""
    if not chosen_raw and use_env_out:
        active_env = os.environ if env is None else env
        chosen_raw = (active_env.get("BORING_OUT") or "").strip()
    if not chosen_raw:
        return src_dir / "out" / "Default"

    candidate = Path(chosen_raw)
    if candidate.is_absolute() or _windows_drive(chosen_raw) is not None:
        return candidate

    norm = chosen_raw.replace("\\", "/").strip("/")
    parts = [p for p in norm.split("/") if p]
    if len(parts) == 1 and parts[0].lower() != "out":
        direct = src_dir / parts[0]
        if direct.is_dir():
            return direct
        return src_dir / "out" / parts[0]
    return src_dir / candidate


# ---------------------------------------------------------------------------
# 1. Disk headroom & TMP/TEMP location
# ---------------------------------------------------------------------------


def check_disk_headroom(
    tree: Path,
    *,
    min_free_gb: float = DEFAULT_MIN_FREE_GB,
    disk_usage: Callable[[str | os.PathLike[str]], Any] = shutil.disk_usage,
) -> FlightCheck:
    """Verify the drive holding `tree` has >= `min_free_gb` GB free."""
    probe = tree
    while not probe.exists() and probe.parent != probe:
        probe = probe.parent
    drive_label = probe.anchor or str(probe)
    try:
        usage = disk_usage(str(probe))
    except OSError as exc:
        return FlightCheck(
            id="env.disk_headroom",
            group="environment",
            name=f"Build drive headroom (>= {min_free_gb:.0f} GB)",
            status="fail",
            detail=f"Cannot read disk usage for {probe}: {exc}",
            remediation="Check that the target build drive is mounted and accessible.",
        )

    free_gb = usage.free / (1024**3)
    total_gb = usage.total / (1024**3)
    if free_gb >= min_free_gb:
        return FlightCheck(
            id="env.disk_headroom",
            group="environment",
            name=f"Build drive headroom (>= {min_free_gb:.0f} GB)",
            status="pass",
            detail=(
                f"{free_gb:.1f} GB free on {drive_label} "
                f"(>= {min_free_gb:.0f} GB required; {total_gb:.1f} GB total)"
            ),
        )
    return FlightCheck(
        id="env.disk_headroom",
        group="environment",
        name=f"Build drive headroom (>= {min_free_gb:.0f} GB)",
        status="fail",
        detail=(
            f"{free_gb:.1f} GB free on {drive_label} "
            f"(< {min_free_gb:.0f} GB required; {total_gb:.1f} GB total)"
        ),
        remediation=(
            f"Free at least {min_free_gb - free_gb:.1f} GB on {drive_label} "
            "or remove old build trees before starting a full Chromium compile."
        ),
    )


def check_temp_env(
    *,
    env: Mapping[str, str] | None = None,
    disk_usage: Callable[[str | os.PathLike[str]], Any] = shutil.disk_usage,
    is_windows: bool | None = None,
) -> FlightCheck:
    """Warn if TMP or TEMP points to tight C: (or is unset on Windows)."""
    active_env = os.environ if env is None else env
    tmp_val = (active_env.get("TMP") or "").strip()
    temp_val = (active_env.get("TEMP") or "").strip()
    win_mode = (os.name == "nt") if is_windows is None else is_windows

    c_vars: list[str] = []
    missing_vars: list[str] = []
    non_existing: list[str] = []
    drives: set[str] = set()

    for key, val in (("TMP", tmp_val), ("TEMP", temp_val)):
        if not val:
            missing_vars.append(key)
            continue
        drv = _windows_drive(val)
        if drv is not None:
            drives.add(drv)
            if drv == "C:":
                c_vars.append(f"{key}={val}")
        if not Path(val).is_dir():
            non_existing.append(f"{key}={val}")

    if c_vars:
        c_free_note = ""
        with contextlib.suppress(OSError):
            c_free_gb = disk_usage("C:\\").free / (1024**3)
            c_free_note = f" (C:\\ has {c_free_gb:.1f} GB free)"
        return FlightCheck(
            id="env.temp_dir",
            group="environment",
            name="TMP/TEMP off C: drive",
            status="warn",
            detail=f"Temp path is on C: ({', '.join(c_vars)}){c_free_note}",
            remediation=(
                r"Set TMP=E:\tmp and TEMP=E:\tmp before compiling so multi-GB "
                "clang/lld temporary files stay off C:."
            ),
        )

    if win_mode and missing_vars:
        return FlightCheck(
            id="env.temp_dir",
            group="environment",
            name="TMP/TEMP off C: drive",
            status="warn",
            detail=(
                f"{', '.join(missing_vars)} unset "
                "(Windows defaults to C:\\Users\\...\\AppData\\Local\\Temp)"
            ),
            remediation=r"Set TMP=E:\tmp and TEMP=E:\tmp before compiling.",
        )

    if not tmp_val and not temp_val:
        return FlightCheck(
            id="env.temp_dir",
            group="environment",
            name="TMP/TEMP off C: drive",
            status="info",
            detail="TMP and TEMP are unset on non-Windows host",
        )

    if non_existing:
        return FlightCheck(
            id="env.temp_dir",
            group="environment",
            name="TMP/TEMP off C: drive",
            status="warn",
            detail=f"Configured temp directory does not exist: {', '.join(non_existing)}",
            remediation="Create the target temp directory (e.g. mkdir E:\\tmp) before compiling.",
        )

    summary_parts: list[str] = []
    if tmp_val:
        summary_parts.append(f"TMP={tmp_val}")
    if temp_val:
        summary_parts.append(f"TEMP={temp_val}")
    return FlightCheck(
        id="env.temp_dir",
        group="environment",
        name="TMP/TEMP off C: drive",
        status="pass",
        detail=", ".join(summary_parts),
    )


# ---------------------------------------------------------------------------
# 2. Build tree structure & ninja_guard compatibility
# ---------------------------------------------------------------------------


def _find_in_tree_ninja(src_dir: Path, out_dir: Path) -> Path | None:
    """Locate the build tree's own third_party/ninja executable (never PATH)."""
    own = ninja_guard.tree_ninja(out_dir)
    if own is not None:
        return own
    names = ("ninja.exe", "ninja.bat") if sys.platform == "win32" else ("ninja",)
    folder = src_dir / "third_party" / "ninja"
    for name in names:
        candidate = folder / name
        if candidate.is_file():
            return candidate
    return None


def check_tree_structure(
    tree: Path,
    out_dir: Path,
    *,
    ninja_version_fn: Callable[[Path], tuple[int, int]] | None = None,
) -> list[FlightCheck]:
    """Verify build/src/BUILD.gn, build.ninja, args.gn, and in-tree ninja + log."""
    src_dir = tree / "build" / "src"
    checks: list[FlightCheck] = []

    # 2a. build/src/BUILD.gn
    build_gn = src_dir / "BUILD.gn"
    if build_gn.is_file():
        chromium_ver = _read_chromium_version(src_dir)
        ver_note = f" (Chromium {chromium_ver})" if chromium_ver else ""
        checks.append(
            FlightCheck(
                id="tree.build_gn",
                group="tree",
                name="Source tree build/src/BUILD.gn",
                status="pass",
                detail=f"Present at {build_gn}{ver_note}",
            )
        )
    else:
        checks.append(
            FlightCheck(
                id="tree.build_gn",
                group="tree",
                name="Source tree build/src/BUILD.gn",
                status="fail",
                detail=f"Missing {build_gn}",
                remediation="Stage the Chromium source tree via stage_upstream.py or bump.py first.",
            )
        )

    # 2b. out/<dir>/build.ninja
    build_ninja = out_dir / "build.ninja"
    if build_ninja.is_file() and build_ninja.stat().st_size > 0:
        checks.append(
            FlightCheck(
                id="tree.build_ninja",
                group="tree",
                name="Ninja manifest out/<dir>/build.ninja",
                status="pass",
                detail=f"Present ({_format_size(build_ninja.stat().st_size)})",
            )
        )
    elif build_ninja.is_file():
        checks.append(
            FlightCheck(
                id="tree.build_ninja",
                group="tree",
                name="Ninja manifest out/<dir>/build.ninja",
                status="fail",
                detail=f"{build_ninja} is empty (0 bytes)",
                remediation="Re-run `gn gen` via bump.py --redo gn --until gn before compiling.",
            )
        )
    else:
        checks.append(
            FlightCheck(
                id="tree.build_ninja",
                group="tree",
                name="Ninja manifest out/<dir>/build.ninja",
                status="fail",
                detail=f"Missing {build_ninja}",
                remediation="Run `gn gen` (e.g. bump.py --until gn) before compiling.",
            )
        )

    # 2c. out/<dir>/args.gn
    args_gn = out_dir / "args.gn"
    if args_gn.is_file() and args_gn.stat().st_size > 0:
        line_count = len(
            args_gn.read_text(encoding="utf-8", errors="replace").splitlines()
        )
        checks.append(
            FlightCheck(
                id="tree.args_gn",
                group="tree",
                name="GN config out/<dir>/args.gn",
                status="pass",
                detail=f"Present ({line_count} lines)",
            )
        )
    elif args_gn.is_file():
        checks.append(
            FlightCheck(
                id="tree.args_gn",
                group="tree",
                name="GN config out/<dir>/args.gn",
                status="fail",
                detail=f"{args_gn} is empty (0 bytes)",
                remediation="Regenerate args.gn via bump.py --redo args --until gn.",
            )
        )
    else:
        checks.append(
            FlightCheck(
                id="tree.args_gn",
                group="tree",
                name="GN config out/<dir>/args.gn",
                status="fail",
                detail=f"Missing {args_gn}",
                remediation="Generate args.gn via bump.py --until args before running gn gen.",
            )
        )

    # 2d. In-tree third_party/ninja/ninja.exe & .ninja_log version via ninja_guard.py
    in_tree_ninja = _find_in_tree_ninja(src_dir, out_dir)
    if in_tree_ninja is None:
        expected_ninja = (
            src_dir
            / "third_party"
            / "ninja"
            / ("ninja.exe" if sys.platform == "win32" else "ninja")
        )
        checks.append(
            FlightCheck(
                id="tree.ninja_guard",
                group="tree",
                name="In-tree ninja & .ninja_log version (ninja_guard)",
                status="fail",
                detail=f"Missing in-tree ninja at {expected_ninja}",
                remediation=(
                    "Restore third_party/ninja/ninja.exe in the source tree; "
                    "never rely on PATH ninja 1.13 which deletes v6 .ninja_log files."
                ),
            )
        )
    else:
        version_reader = ninja_version_fn or ninja_guard.ninja_version
        log_path = out_dir / ".ninja_log"
        try:
            ver = version_reader(in_tree_ninja)
            wants = ninja_guard.log_version_for(ver)
            have = ninja_guard.read_log_version(log_path)
            if have is not None and ninja_guard.log_clash(have, wants):
                raise ninja_guard.GuardError(
                    f"refusing to run: {in_tree_ninja} (ninja {ver[0]}.{ver[1]}) writes "
                    f"log version {wants} but {log_path} is version {have}, "
                    "and it would delete the log and force a full rebuild"
                )
            if ninja_version_fn is None and have is not None:
                ninja_guard.check(in_tree_ninja, out_dir)
            if have is None:
                detail = (
                    f"{in_tree_ninja.name} v{ver[0]}.{ver[1]} (log v{wants}); "
                    "no .ninja_log yet (clean build)"
                )
            else:
                detail = (
                    f"{in_tree_ninja.name} v{ver[0]}.{ver[1]} matches "
                    f".ninja_log v{have} (writes v{wants})"
                )
            checks.append(
                FlightCheck(
                    id="tree.ninja_guard",
                    group="tree",
                    name="In-tree ninja & .ninja_log version (ninja_guard)",
                    status="pass",
                    detail=detail,
                )
            )
        except ninja_guard.GuardError as exc:
            checks.append(
                FlightCheck(
                    id="tree.ninja_guard",
                    group="tree",
                    name="In-tree ninja & .ninja_log version (ninja_guard)",
                    status="fail",
                    detail=str(exc),
                    remediation=(
                        "Do NOT run ninja until the binary and .ninja_log versions match. "
                        "Always invoke builds through build_chrome.bat, bump.py, or joblock.py."
                    ),
                )
            )

    return checks


# ---------------------------------------------------------------------------
# 3. Active joblock.py lock check (read-only)
# ---------------------------------------------------------------------------


def probe_joblock(lock_path: Path) -> tuple[bool, bool, dict[str, Any] | None]:
    """Inspect a joblock.py lock file without creating or mutating it.

    Returns (os_locked, lease_live, holder_dict).
    """
    holder = joblock.read_holder(lock_path)
    live_lease = joblock.lease_is_live(holder)
    os_locked = False
    if lock_path.is_file():
        fd: int | None = None
        try:
            fd = os.open(lock_path, os.O_RDWR)
            os_locked = not joblock._take(fd)
            if not os_locked:
                joblock._drop(fd)
        except PermissionError:
            os_locked = True
        except OSError:
            os_locked = False
        finally:
            if fd is not None:
                os.close(fd)
    return os_locked, live_lease, holder


def check_joblock(
    lock_path: Path,
    *,
    probe_fn: Callable[
        [Path], tuple[bool, bool, dict[str, Any] | None]
    ] = probe_joblock,
) -> FlightCheck:
    """Verify no live process or active lease currently holds `lock_path`."""
    try:
        os_locked, live_lease, holder = probe_fn(lock_path)
    except OSError as exc:
        return FlightCheck(
            id="lock.joblock",
            group="lock",
            name="Build tree lock (joblock.py)",
            status="fail",
            detail=f"Cannot inspect lock {lock_path}: {exc}",
            remediation=f"Check permissions on {lock_path}.",
        )

    if os_locked or live_lease:
        reasons: list[str] = []
        if os_locked:
            reasons.append(f"OS lock held by {joblock.describe(holder)}")
        if live_lease:
            expires = (holder or {}).get("expires", "?")
            reasons.append(
                f"active lease until {expires} by {joblock.describe(holder)}"
            )
        return FlightCheck(
            id="lock.joblock",
            group="lock",
            name="Build tree lock (joblock.py)",
            status="fail",
            detail="; ".join(reasons),
            remediation=(
                "Wait for the active build/job to finish before compiling. "
                f"Inspect with: python boring-core/tools/joblock.py --lock-file {lock_path} --status"
            ),
        )

    stale_note = ""
    if holder is not None:
        stale_note = " (ignored expired/stale holder note)"
    return FlightCheck(
        id="lock.joblock",
        group="lock",
        name="Build tree lock (joblock.py)",
        status="pass",
        detail=f"Build tree free ({lock_path}){stale_note}",
    )


# ---------------------------------------------------------------------------
# 4. args.gn security audit + arch match + optional PGO validation
# ---------------------------------------------------------------------------


def _resolve_gn_pgo_path(raw_value: str, src_dir: Path) -> Path:
    cleaned = raw_value.strip()
    if cleaned.startswith("//"):
        return src_dir / cleaned[2:]
    return Path(cleaned)


def check_args_gn(
    args_gn_path: Path,
    src_dir: Path,
    *,
    arch: str = "x64",
    pgo: bool = False,
    pgo_profile: Path | str | None = None,
) -> list[FlightCheck]:
    """Validate args.gn via security_audit.py, arch match, and PGO profile rules."""
    expected_arch = stage_upstream.normalize_arch(arch)
    require_pgo = bool(pgo or pgo_profile is not None)

    if not args_gn_path.is_file() or args_gn_path.stat().st_size == 0:
        reason = f"args.gn missing or empty at {args_gn_path}"
        return [
            FlightCheck(
                id="args_gn.security",
                group="args_gn",
                name="args.gn hardening (security_audit.py)",
                status="fail",
                detail=reason,
                remediation="Generate args.gn via bump.py --until args before running gn gen.",
            ),
            FlightCheck(
                id="args_gn.target_cpu",
                group="args_gn",
                name=f"args.gn target_cpu matches --arch {expected_arch}",
                status="fail",
                detail=reason,
            ),
            FlightCheck(
                id="args_gn.pgo",
                group="args_gn",
                name="args.gn PGO config & .profdata",
                status="fail" if require_pgo else "info",
                detail=reason,
            ),
        ]

    raw_text = args_gn_path.read_text(encoding="utf-8", errors="replace")
    args_section, sa_checks = security_audit.audit_args_gn(args_gn_path)
    effective: dict[str, Any] = args_section["effective_args"]
    override_by_key = {o["key"]: o["assignments"] for o in args_section["overrides"]}
    checks: list[FlightCheck] = []

    # 4a. security_audit.py args.gn hardening checks (is_debug=false, is_official_build=true, etc.)
    sec_fails: list[str] = []
    sec_warns: list[str] = []

    if effective.get("is_debug") is not False:
        sec_fails.append(f"is_debug={effective.get('is_debug')!r} (must be false)")
    if effective.get("is_official_build") is not True:
        sec_fails.append(
            f"is_official_build={effective.get('is_official_build')!r} (must be true)"
        )

    for chk in sa_checks:
        if chk.id in ("args_gn.is_debug", "args_gn.is_official_build"):
            continue
        if chk.id in ("args_gn.chrome_pgo_phase", "args_gn.target_cpu"):
            continue
        if chk.status == "fail":
            sec_fails.append(f"{chk.id}: {chk.detail}")
        elif chk.status == "warn":
            sec_warns.append(f"{chk.id}: {chk.detail}")

    if sec_fails:
        checks.append(
            FlightCheck(
                id="args_gn.security",
                group="args_gn",
                name="args.gn hardening (security_audit.py)",
                status="fail",
                detail="; ".join(sec_fails + sec_warns),
                remediation=(
                    "Fix args.gn so is_debug=false, is_official_build=true, and "
                    "no dev/unsafe flags are set, then re-run `gn gen`."
                ),
            )
        )
    elif sec_warns:
        checks.append(
            FlightCheck(
                id="args_gn.security",
                group="args_gn",
                name="args.gn hardening (security_audit.py)",
                status="warn",
                detail="; ".join(sec_warns),
                remediation="Review non-standard args.gn flags before starting a release compile.",
            )
        )
    else:
        checks.append(
            FlightCheck(
                id="args_gn.security",
                group="args_gn",
                name="args.gn hardening (security_audit.py)",
                status="pass",
                detail="is_debug=false, is_official_build=true, enable_nacl off, 0 weak dev flags",
            )
        )

    # 4b. target_cpu matches --arch
    actual_cpu = effective.get("target_cpu")
    if actual_cpu == expected_arch:
        if expected_arch == "arm64" and TARGET_CPU_X64_RE.search(raw_text):
            checks.append(
                FlightCheck(
                    id="args_gn.target_cpu",
                    group="args_gn",
                    name=f"args.gn target_cpu matches --arch {expected_arch}",
                    status="warn",
                    detail=(
                        'Effective target_cpu="arm64", but an earlier target_cpu="x64" '
                        "line remains in args.gn (breaks ungoogled package.py arch detection)"
                    ),
                    remediation=(
                        'Remove stale target_cpu="x64" lines via '
                        "bump.py --redo args --arch arm64 --until gn."
                    ),
                )
            )
        else:
            checks.append(
                FlightCheck(
                    id="args_gn.target_cpu",
                    group="args_gn",
                    name=f"args.gn target_cpu matches --arch {expected_arch}",
                    status="pass",
                    detail=f'target_cpu="{actual_cpu}" matches --arch {expected_arch}',
                )
            )
    else:
        checks.append(
            FlightCheck(
                id="args_gn.target_cpu",
                group="args_gn",
                name=f"args.gn target_cpu matches --arch {expected_arch}",
                status="fail",
                detail=(
                    f"target_cpu={actual_cpu!r} does not match --arch {expected_arch}"
                ),
                remediation=(
                    f'Set target_cpu="{expected_arch}" in args.gn '
                    f"(or re-run bump.py --redo args --arch {expected_arch} --until gn)."
                ),
            )
        )

    # 4c. PGO phase & .profdata validation via stage_upstream.py (strictly read-only)
    pgo_phase = effective.get("chrome_pgo_phase")
    pgo_data_raw = effective.get("pgo_data_path")
    override_note = ""
    if "chrome_pgo_phase" in override_by_key:
        chain = " -> ".join(
            f"L{a['line']}={a['value']}" for a in override_by_key["chrome_pgo_phase"]
        )
        override_note = f" (overridden: {chain})"

    def _validate_profdata() -> tuple[bool, str, str]:
        target_label = stage_upstream.pgo_target_for_arch(expected_arch)
        try:
            if pgo_profile is not None:
                validated = stage_upstream.validate_pgo_profile(pgo_profile)
                if isinstance(pgo_data_raw, str) and pgo_data_raw.strip():
                    gn_path = _resolve_gn_pgo_path(pgo_data_raw, src_dir).resolve()
                    if gn_path != validated:
                        return (
                            False,
                            (
                                f"args.gn pgo_data_path={pgo_data_raw!r} differs from "
                                f"--pgo-profile {validated}"
                            ),
                            "Re-run bump.py --redo args --pgo-profile <path> --until gn.",
                        )
                return (
                    True,
                    f"{validated.name} ({_format_size(validated.stat().st_size)})",
                    "",
                )
            if isinstance(pgo_data_raw, str) and pgo_data_raw.strip():
                candidate = _resolve_gn_pgo_path(pgo_data_raw, src_dir)
                validated = stage_upstream.validate_pgo_profile(candidate)
                return (
                    True,
                    f"pgo_data_path={validated.name} ({_format_size(validated.stat().st_size)})",
                    "",
                )
            validated = stage_upstream.resolve_pgo_profile(
                src_dir,
                arch=expected_arch,
                pgo=True,
                fetch=False,
            )
            assert validated is not None
            return (
                True,
                f"{validated.name} ({_format_size(validated.stat().st_size)})",
                "",
            )
        except stage_upstream.PgoProfileError as exc:
            return (
                False,
                str(exc),
                (
                    f"Fetch the pinned {target_label} profile with "
                    f"`python tools/update_pgo_profiles.py --target={target_label} update "
                    f"--gs-url-base={stage_upstream.PGO_GS_URL_BASE}` (or run "
                    "bump.py --redo args --pgo --accept-args --until gn)."
                ),
            )

    if require_pgo:
        pgo_issues: list[str] = []
        pgo_fixes: list[str] = []
        if pgo_phase != 2:
            pgo_issues.append(
                f"chrome_pgo_phase={pgo_phase!r}{override_note} (expected 2 for --pgo)"
            )
        prof_ok, prof_msg, prof_fix = _validate_profdata()
        if not prof_ok:
            pgo_issues.append(prof_msg)
            if prof_fix:
                pgo_fixes.append(prof_fix)
        elif pgo_phase != 2:
            pgo_fixes.append(
                "Run bump.py --redo args --pgo --accept-args --until gn to enable chrome_pgo_phase=2."
            )

        if pgo_issues:
            unique_fixes = list(dict.fromkeys(pgo_fixes))
            checks.append(
                FlightCheck(
                    id="args_gn.pgo",
                    group="args_gn",
                    name="args.gn PGO phase=2 & .profdata (stage_upstream)",
                    status="fail",
                    detail="; ".join(pgo_issues),
                    remediation=" ".join(unique_fixes),
                )
            )
        else:
            checks.append(
                FlightCheck(
                    id="args_gn.pgo",
                    group="args_gn",
                    name="args.gn PGO phase=2 & .profdata (stage_upstream)",
                    status="pass",
                    detail=f"chrome_pgo_phase=2{override_note}; valid .profdata: {prof_msg}",
                )
            )
    else:
        if pgo_phase == 1:
            checks.append(
                FlightCheck(
                    id="args_gn.pgo",
                    group="args_gn",
                    name="args.gn PGO config",
                    status="fail",
                    detail=f"chrome_pgo_phase=1 (PGO instrumentation build must not ship){override_note}",
                    remediation="Set chrome_pgo_phase=0 (non-PGO) or chrome_pgo_phase=2 (with valid .profdata).",
                )
            )
        elif pgo_phase not in (None, 0, 2):
            checks.append(
                FlightCheck(
                    id="args_gn.pgo",
                    group="args_gn",
                    name="args.gn PGO config",
                    status="fail",
                    detail=f"Invalid chrome_pgo_phase={pgo_phase!r}{override_note}",
                    remediation="Set chrome_pgo_phase=0 or chrome_pgo_phase=2 in args.gn.",
                )
            )
        elif pgo_phase == 2:
            prof_ok, prof_msg, prof_fix = _validate_profdata()
            if prof_ok:
                checks.append(
                    FlightCheck(
                        id="args_gn.pgo",
                        group="args_gn",
                        name="args.gn PGO config",
                        status="pass",
                        detail=f"chrome_pgo_phase=2{override_note}; valid .profdata: {prof_msg}",
                    )
                )
            else:
                checks.append(
                    FlightCheck(
                        id="args_gn.pgo",
                        group="args_gn",
                        name="args.gn PGO config",
                        status="fail",
                        detail=(
                            f"args.gn enables chrome_pgo_phase=2{override_note}, "
                            f"but .profdata validation failed: {prof_msg}"
                        ),
                        remediation=prof_fix,
                    )
                )
        else:
            phase_text = (
                f"chrome_pgo_phase={pgo_phase}"
                if pgo_phase is not None
                else "chrome_pgo_phase unset"
            )
            checks.append(
                FlightCheck(
                    id="args_gn.pgo",
                    group="args_gn",
                    name="args.gn PGO config",
                    status="info",
                    detail=(
                        f"{phase_text}{override_note} "
                        "(non-PGO build; pass --pgo to require phase 2 + .profdata)"
                    ),
                )
            )

    return checks


# ---------------------------------------------------------------------------
# 5. Repository gates (patch_budget, security_audit --strict, check_connections)
# ---------------------------------------------------------------------------


def check_repo_gates(
    repo: Path,
    *,
    max_patches: int = DEFAULT_MAX_PATCHES,
    patch_set: str | None = None,
) -> list[FlightCheck]:
    """Run patch_budget --check, security_audit --repo . --strict, and check_connections."""
    checks: list[FlightCheck] = []
    try:
        boring_core = security_audit.resolve_boring_core(repo.resolve())
    except security_audit.AuditConfigError as exc:
        msg = str(exc)
        return [
            FlightCheck(
                id="repo.patch_budget",
                group="repo_gates",
                name=f"Patch budget (<= {max_patches} patches)",
                status="fail",
                detail=msg,
            ),
            FlightCheck(
                id="repo.security_audit",
                group="repo_gates",
                name="Source security audit (--strict)",
                status="fail",
                detail=msg,
            ),
            FlightCheck(
                id="repo.connections",
                group="repo_gates",
                name="Connections manifest (check_connections.py)",
                status="fail",
                detail=msg,
            ),
        ]

    # 5a. patch_budget.py --check
    try:
        pb = patch_budget.analyze_patch_tree(
            patches_dir=boring_core / "patches",
            patch_set=patch_set,
            upstream_version=boring_core / "UPSTREAM_VERSION",
            max_patches=max_patches,
        )
        summary = pb["summary"]
        passed = bool(pb["check"]["passed"])
        violations = pb["check"]["violations"]
        if passed:
            checks.append(
                FlightCheck(
                    id="repo.patch_budget",
                    group="repo_gates",
                    name=f"Patch budget (<= {max_patches} patches)",
                    status="pass",
                    detail=(
                        f"{summary['active_patches']}/{summary['max_patches']} patches, "
                        f"{summary['total_hunks']}/{summary['max_total_hunks']} hunks "
                        f"(Chromium {pb['patch_set']}), 0 violations"
                    ),
                )
            )
        else:
            sample = "; ".join(v["message"] for v in violations[:4])
            extra = f" (+{len(violations) - 4} more)" if len(violations) > 4 else ""
            checks.append(
                FlightCheck(
                    id="repo.patch_budget",
                    group="repo_gates",
                    name=f"Patch budget (<= {max_patches} patches)",
                    status="fail",
                    detail=f"{len(violations)} violation(s): {sample}{extra}",
                    remediation="Run `python boring-core/tools/patch_budget.py --check` and resolve violations.",
                )
            )
    except (patch_budget.BudgetConfigError, OSError) as exc:
        checks.append(
            FlightCheck(
                id="repo.patch_budget",
                group="repo_gates",
                name=f"Patch budget (<= {max_patches} patches)",
                status="fail",
                detail=str(exc),
                remediation="Verify boring-core/patches/series and boring-core/UPSTREAM_VERSION.",
            )
        )

    # 5b. security_audit.py --repo <repo> --strict
    try:
        sa_report = security_audit.run_audit(repo=repo, strict=True)
        sa_summary = sa_report["summary"]
        if sa_summary["overall_ok"]:
            checks.append(
                FlightCheck(
                    id="repo.security_audit",
                    group="repo_gates",
                    name="Source security audit (--strict)",
                    status="pass",
                    detail=(
                        f"{sa_summary['passed']}/{sa_summary['total']} strict source checks passed "
                        "(0 warned, 0 failed)"
                    ),
                )
            )
        else:
            bad = [
                f"{c['id']} ({c['status']})"
                for c in sa_report["checks"]
                if c["status"] in ("fail", "warn")
            ]
            sample = ", ".join(bad[:4])
            extra = f" (+{len(bad) - 4} more)" if len(bad) > 4 else ""
            checks.append(
                FlightCheck(
                    id="repo.security_audit",
                    group="repo_gates",
                    name="Source security audit (--strict)",
                    status="fail",
                    detail=(
                        f"{sa_summary['passed']}/{sa_summary['total']} passed, "
                        f"{sa_summary['warned']} warned, {sa_summary['failed']} failed: "
                        f"{sample}{extra}"
                    ),
                    remediation="Run `python boring-core/tools/security_audit.py --repo . --strict` and fix findings.",
                )
            )
    except (security_audit.AuditConfigError, OSError) as exc:
        checks.append(
            FlightCheck(
                id="repo.security_audit",
                group="repo_gates",
                name="Source security audit (--strict)",
                status="fail",
                detail=str(exc),
            )
        )

    # 5c. check_connections.py
    try:
        conn_errors = check_connections.check(core=boring_core)
        if not conn_errors:
            checks.append(
                FlightCheck(
                    id="repo.connections",
                    group="repo_gates",
                    name="Connections manifest (check_connections.py)",
                    status="pass",
                    detail="connections.json and connections_data.h in sync (0 errors)",
                )
            )
        else:
            sample = "; ".join(conn_errors[:4])
            extra = f" (+{len(conn_errors) - 4} more)" if len(conn_errors) > 4 else ""
            checks.append(
                FlightCheck(
                    id="repo.connections",
                    group="repo_gates",
                    name="Connections manifest (check_connections.py)",
                    status="fail",
                    detail=f"{len(conn_errors)} error(s): {sample}{extra}",
                    remediation=(
                        "Run `python boring-core/tools/check_connections.py --write` "
                        "or declare new network endpoints in connections.json."
                    ),
                )
            )
    except OSError as exc:
        checks.append(
            FlightCheck(
                id="repo.connections",
                group="repo_gates",
                name="Connections manifest (check_connections.py)",
                status="fail",
                detail=str(exc),
            )
        )

    return checks


# ---------------------------------------------------------------------------
# 6. boring_adblock.dll GUARD_CF + CET_COMPAT hardening check
# ---------------------------------------------------------------------------


def _evaluate_adblock_dll(
    dll_path: Path, arch: str
) -> tuple[str, list[str], dict[str, Any] | None]:
    """Parse and inspect one boring_adblock.dll for CFG, CET, ASLR, DEP, and arch.

    Returns (verdict, issues, evaluated_pe_dict).
    verdict is "pass" | "warn" | "fail".
    """
    try:
        pe_info = security_audit.parse_pe_file(dll_path)
    except (security_audit.PEFormatError, OSError) as exc:
        return "fail", [f"unreadable/invalid PE binary ({exc})"], None

    evaluated = security_audit.evaluate_pe_info(pe_info)
    mit = evaluated["mitigations"]
    lc = evaluated["load_config"]
    checks_by_id = {c["id"]: c for c in evaluated["checks"]}
    cfg_check = checks_by_id.get("pe.boring_adblock_dll.guard_cf")

    issues: list[str] = []
    expected_machine = PE_MACHINE_BY_ARCH[arch]
    if pe_info["machine_raw"] != expected_machine:
        issues.append(f"PE arch {pe_info['machine']} does not match --arch {arch}")

    if not mit["dynamic_base"]:
        issues.append("DYNAMIC_BASE (ASLR) missing")
    if pe_info["is_pe64"] and not mit["high_entropy_va"]:
        issues.append("HIGH_ENTROPY_VA missing")
    if not mit["nx_compat"]:
        issues.append("NX_COMPAT (DEP) missing")

    cfg_status = (
        cfg_check["status"] if cfg_check else ("pass" if mit["guard_cf"] else "fail")
    )
    if cfg_status != "pass":
        if not mit["guard_cf"]:
            issues.append("GUARD_CF missing")
        elif lc.get("malformed"):
            issues.append("GUARD_CF Load Config malformed")
        else:
            issues.append(
                "GUARD_CF header set but Load Config lacks IMAGE_GUARD_CF_INSTRUMENTED"
            )

    if arch == "x64" and not mit["cet_compat"]:
        issues.append("CET_COMPAT missing")

    verdict = "warn" if issues else "pass"
    return verdict, issues, evaluated


def _format_dll_hardening_summary(evaluated: Mapping[str, Any], arch: str) -> str:
    mit = evaluated["mitigations"]
    lc = evaluated["load_config"]
    if mit["guard_cf"]:
        fn_count = lc.get("guard_cf_function_count")
        if (
            lc.get("present")
            and lc.get("guard_cf_function_table_present")
            and fn_count is not None
        ):
            cfg_str = f"PASS ({fn_count:,} fns)"
        else:
            cfg_str = "PASS"
    else:
        cfg_str = "NO"

    if arch == "x64":
        cet_str = "PASS" if mit["cet_compat"] else "NO"
    else:
        cet_str = "N/A (arm64)"

    aslr_dep = (
        "PASS"
        if (
            mit["dynamic_base"]
            and mit["nx_compat"]
            and (not evaluated["is_pe64"] or mit["high_entropy_va"])
        )
        else "FAIL"
    )
    return (
        f"arch={evaluated['machine']}, GUARD_CF={cfg_str}, "
        f"CET_COMPAT={cet_str}, ASLR/DEP={aslr_dep}"
    )


def check_adblock_dll(
    out_dir: Path,
    src_dir: Path,
    *,
    arch: str = "x64",
) -> FlightCheck:
    """Check boring_adblock.dll in out/<dir> (and staged lib/ fallback) for CFG + CET."""
    expected_arch = stage_upstream.normalize_arch(arch)
    out_dll = out_dir / "boring_adblock.dll"
    staged_dll = (
        src_dir / "components" / "boring" / "adblock" / "lib" / "boring_adblock.dll"
    )
    rebuild_cmd = (
        f"Run `python boring-core/tools/apply.py --src {src_dir} "
        "--no-patches --force-rust` before compiling/packaging so boring_adblock.dll "
        "is rebuilt with CFG (+ CET on x64) from boring-core/rust/.cargo/config.toml."
    )

    if out_dll.is_file():
        verdict, issues, evaluated = _evaluate_adblock_dll(out_dll, expected_arch)
        if verdict == "fail":
            return FlightCheck(
                id="adblock.dll_hardening",
                group="adblock_dll",
                name="boring_adblock.dll GUARD_CF + CET_COMPAT",
                status="fail",
                detail=f"{out_dll}: {'; '.join(issues)}",
                remediation=rebuild_cmd,
            )
        assert evaluated is not None
        summary = _format_dll_hardening_summary(evaluated, expected_arch)
        if verdict == "warn":
            return FlightCheck(
                id="adblock.dll_hardening",
                group="adblock_dll",
                name="boring_adblock.dll GUARD_CF + CET_COMPAT",
                status="warn",
                detail=(
                    f"out/<dir>/boring_adblock.dll is stale ({', '.join(issues)}; {summary})"
                ),
                remediation=rebuild_cmd,
            )
        # Also verify the staged copy ninja will recopy from is not stale.
        if staged_dll.is_file():
            s_verdict, s_issues, _s_eval = _evaluate_adblock_dll(
                staged_dll, expected_arch
            )
            if s_verdict != "pass":
                return FlightCheck(
                    id="adblock.dll_hardening",
                    group="adblock_dll",
                    name="boring_adblock.dll GUARD_CF + CET_COMPAT",
                    status="warn",
                    detail=(
                        f"out/<dir>/boring_adblock.dll is hardened ({summary}), "
                        "but staged components/boring/adblock/lib/boring_adblock.dll "
                        f"is stale ({', '.join(s_issues)}) and ninja would overwrite it"
                    ),
                    remediation=rebuild_cmd,
                )
        return FlightCheck(
            id="adblock.dll_hardening",
            group="adblock_dll",
            name="boring_adblock.dll GUARD_CF + CET_COMPAT",
            status="pass",
            detail=f"out/<dir>/boring_adblock.dll present and hardened ({summary})",
        )

    # out/<dir>/boring_adblock.dll not yet copied: inspect staged lib/ input if present.
    if staged_dll.is_file():
        s_verdict, s_issues, s_eval = _evaluate_adblock_dll(staged_dll, expected_arch)
        if s_verdict == "fail":
            return FlightCheck(
                id="adblock.dll_hardening",
                group="adblock_dll",
                name="boring_adblock.dll GUARD_CF + CET_COMPAT",
                status="fail",
                detail=(
                    "out/<dir>/boring_adblock.dll not yet copied; "
                    f"staged {staged_dll} is invalid ({'; '.join(s_issues)})"
                ),
                remediation=rebuild_cmd,
            )
        assert s_eval is not None
        summary = _format_dll_hardening_summary(s_eval, expected_arch)
        if s_verdict == "warn":
            return FlightCheck(
                id="adblock.dll_hardening",
                group="adblock_dll",
                name="boring_adblock.dll GUARD_CF + CET_COMPAT",
                status="warn",
                detail=(
                    "out/<dir>/boring_adblock.dll not yet copied (pre-compile), "
                    "but staged components/boring/adblock/lib/boring_adblock.dll is stale "
                    f"({', '.join(s_issues)}; {summary})"
                ),
                remediation=rebuild_cmd,
            )
        return FlightCheck(
            id="adblock.dll_hardening",
            group="adblock_dll",
            name="boring_adblock.dll GUARD_CF + CET_COMPAT",
            status="pass",
            detail=(
                "out/<dir>/boring_adblock.dll not yet copied (pre-compile); "
                f"staged components/boring/adblock/lib/boring_adblock.dll hardened ({summary})"
            ),
        )

    return FlightCheck(
        id="adblock.dll_hardening",
        group="adblock_dll",
        name="boring_adblock.dll GUARD_CF + CET_COMPAT",
        status="info",
        detail=(
            "boring_adblock.dll not yet present in out/<dir> or staged lib/ "
            "(will be built by apply.py and copied by ninja)"
        ),
        remediation=(
            f"Before compiling/packaging, stage a hardened Rust DLL with: "
            f"python boring-core/tools/apply.py --src {src_dir} --no-patches --force-rust"
        ),
    )


# ---------------------------------------------------------------------------
# Orchestration & report rendering
# ---------------------------------------------------------------------------


def run_pre_compile_check(
    *,
    tree: Path | None = None,
    out_dir: str | Path | None = None,
    arch: str = "x64",
    pgo: bool = False,
    pgo_profile: Path | str | None = None,
    repo: Path = DEFAULT_REPO,
    min_free_gb: float = DEFAULT_MIN_FREE_GB,
    max_patches: int = DEFAULT_MAX_PATCHES,
    patch_set: str | None = None,
    lock_file: Path | None = None,
    strict: bool = False,
    env: Mapping[str, str] | None = None,
    disk_usage: Callable[[str | os.PathLike[str]], Any] = shutil.disk_usage,
    ninja_version_fn: Callable[[Path], tuple[int, int]] | None = None,
    lock_probe_fn: Callable[
        [Path], tuple[bool, bool, dict[str, Any] | None]
    ] = probe_joblock,
    is_windows: bool | None = None,
) -> dict[str, Any]:
    """Run all 6 pre-compile flight checks and return a structured report."""
    started = time.perf_counter()

    try:
        normalized_arch = stage_upstream.normalize_arch(arch)
    except ValueError as exc:
        raise FlightConfigError(str(exc)) from exc
    if min_free_gb < 0:
        raise FlightConfigError(f"--min-free-gb must be >= 0, got {min_free_gb}")
    if max_patches < 0:
        raise FlightConfigError(f"--max-patches must be >= 0, got {max_patches}")

    repo_resolved = Path(repo).resolve()
    if not repo_resolved.is_dir():
        raise FlightConfigError(f"--repo directory does not exist: {repo}")

    tree_explicit = tree is not None
    if tree is not None:
        tree_resolved = Path(tree).resolve()
    else:
        tree_resolved = build_config.tree_root(
            upstream_version=repo_resolved / "boring-core" / "UPSTREAM_VERSION",
            env=env,
        ).resolve()

    src_dir = tree_resolved / "build" / "src"
    out_resolved = resolve_out_dir(
        tree_resolved,
        out_dir,
        env=env,
        use_env_out=not tree_explicit,
    ).resolve()
    lock_resolved = (
        Path(lock_file).resolve()
        if lock_file is not None
        else (tree_resolved / "boring-build.lock")
    )

    checks: list[FlightCheck] = []
    # 1. Disk headroom + TMP/TEMP
    checks.append(
        check_disk_headroom(
            tree_resolved,
            min_free_gb=min_free_gb,
            disk_usage=disk_usage,
        )
    )
    checks.append(
        check_temp_env(
            env=env,
            disk_usage=disk_usage,
            is_windows=is_windows,
        )
    )
    # 2. Build tree structure + ninja_guard
    checks.extend(
        check_tree_structure(
            tree_resolved,
            out_resolved,
            ninja_version_fn=ninja_version_fn,
        )
    )
    # 3. Active joblock.py lock
    checks.append(check_joblock(lock_resolved, probe_fn=lock_probe_fn))
    # 4. args.gn security audit + arch + PGO
    checks.extend(
        check_args_gn(
            out_resolved / "args.gn",
            src_dir,
            arch=normalized_arch,
            pgo=pgo,
            pgo_profile=pgo_profile,
        )
    )
    # 5. Repo gates (patch_budget, security_audit --strict, check_connections)
    checks.extend(
        check_repo_gates(
            repo_resolved,
            max_patches=max_patches,
            patch_set=patch_set,
        )
    )
    # 6. boring_adblock.dll GUARD_CF + CET_COMPAT
    checks.append(
        check_adblock_dll(
            out_resolved,
            src_dir,
            arch=normalized_arch,
        )
    )

    duration = round(time.perf_counter() - started, 3)
    passed = sum(1 for c in checks if c.status == "pass")
    warned = sum(1 for c in checks if c.status == "warn")
    failed = sum(1 for c in checks if c.status == "fail")
    info = sum(1 for c in checks if c.status == "info")
    overall_status = _aggregate_status(checks)
    ready = (failed == 0 and warned == 0) if strict else (failed == 0)

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "duration_seconds": duration,
        "targets": {
            "tree": str(tree_resolved),
            "src_dir": str(src_dir),
            "out_dir": str(out_resolved),
            "repo": str(repo_resolved),
            "lock_file": str(lock_resolved),
            "arch": normalized_arch,
            "pgo": bool(pgo or pgo_profile is not None),
            "min_free_gb": float(min_free_gb),
            "max_patches": int(max_patches),
        },
        "summary": {
            "overall_status": overall_status,
            "ready": ready,
            "strict": bool(strict),
            "passed": passed,
            "warned": warned,
            "failed": failed,
            "info": info,
            "total": len(checks),
        },
        "checks": [c.to_dict() for c in checks],
    }


def _verdict_label(summary: Mapping[str, Any]) -> str:
    if not summary["ready"]:
        return "BLOCKED"
    if summary["warned"] > 0:
        return "READY WITH WARNINGS"
    return "READY"


def _badge(status: str) -> str:
    return {
        "pass": "PASS",
        "warn": "WARN",
        "fail": "FAIL",
        "info": "INFO",
    }.get(status, status.upper())


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown(report: Mapping[str, Any]) -> str:
    """Render the pre-compile flight check report as GitHub-Flavored Markdown."""
    summary = report["summary"]
    targets = report["targets"]
    verdict = _verdict_label(summary)
    strict_note = ", strict" if summary["strict"] else ""
    pgo_label = "enabled (phase 2 required)" if targets["pgo"] else "off (non-PGO)"

    lines: list[str] = [
        "# Boring Browser Pre-Compile Flight Check",
        "",
        f"- **Verdict:** `{verdict}` ({summary['passed']} pass, {summary['warned']} warn, "
        f"{summary['failed']} fail, {summary['info']} info; {summary['total']} checks in "
        f"{report['duration_seconds']:.2f}s{strict_note})",
        f"- **Tree:** `{targets['tree']}`",
        f"- **Out Dir:** `{targets['out_dir']}`",
        f"- **Target:** `arch={targets['arch']}`, `pgo={pgo_label}`",
        "",
        "| Check | Status | Details |",
        "| --- | --- | --- |",
    ]
    actions: list[tuple[str, str, str]] = []
    for chk in report["checks"]:
        badge = _badge(chk["status"])
        lines.append(
            f"| {_md_escape(chk['name'])} | **{badge}** | {_md_escape(chk['detail'])} |"
        )
        if chk["status"] in ("fail", "warn") and chk.get("remediation"):
            actions.append((badge, chk["name"], chk["remediation"]))

    if actions:
        lines.extend(["", "## Recommended Actions", ""])
        for badge, name, fix in actions:
            lines.append(f"- **[{badge}] {name}:** {fix}")

    return "\n".join(lines).rstrip() + "\n"


def render_text(report: Mapping[str, Any]) -> str:
    """Render a compact terminal-friendly pre-compile flight check report."""
    summary = report["summary"]
    targets = report["targets"]
    verdict = _verdict_label(summary)
    lines: list[str] = [
        f"Pre-Compile Flight Check: {verdict} ({report['duration_seconds']:.2f}s)",
        f"  tree:    {targets['tree']}",
        f"  out_dir: {targets['out_dir']}",
        f"  target:  arch={targets['arch']} pgo={'on' if targets['pgo'] else 'off'}",
        f"  checks:  {summary['passed']} pass, {summary['warned']} warn, "
        f"{summary['failed']} fail, {summary['info']} info ({summary['total']} total)",
        "",
    ]
    actions: list[tuple[str, str, str]] = []
    for chk in report["checks"]:
        badge = _badge(chk["status"])
        lines.append(f"  [{badge:<4}] {chk['name']}: {chk['detail']}")
        if chk["status"] in ("fail", "warn") and chk.get("remediation"):
            actions.append((badge, chk["name"], chk["remediation"]))

    if actions:
        lines.append("")
        lines.append("Recommended actions:")
        for badge, name, fix in actions:
            lines.append(f"  - [{badge}] {name}: {fix}")

    return "\n".join(lines) + "\n"


def _write_or_print(content: str, target: str) -> None:
    if target == "-":
        sys.stdout.write(content)
    else:
        out_path = Path(target)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(content, encoding="utf-8", newline="\n")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Fast (<5s) read-only pre-compile flight check for a Boring Browser "
            "Chromium build tree."
        )
    )
    parser.add_argument(
        "--tree",
        type=Path,
        default=None,
        help="Chromium build tree root (defaults to '# tree' in UPSTREAM_VERSION)",
    )
    parser.add_argument(
        "--out-dir",
        default=None,
        help="Build output dir (e.g. Default, out\\Default, or absolute path)",
    )
    parser.add_argument(
        "--arch",
        choices=stage_upstream.SUPPORTED_ARCHES,
        default=stage_upstream.DEFAULT_ARCH,
        help="Expected target_cpu architecture: x64 (default) or arm64",
    )
    parser.add_argument(
        "--pgo",
        action="store_true",
        help="Require chrome_pgo_phase=2 and a valid LLVM indexed .profdata file",
    )
    parser.add_argument(
        "--pgo-profile",
        type=Path,
        default=None,
        metavar="FILE",
        help="Optional local .profdata path to validate (implies --pgo)",
    )
    parser.add_argument(
        "--repo",
        type=Path,
        default=DEFAULT_REPO,
        help="Boring Browser repository root (default: auto-detected)",
    )
    parser.add_argument(
        "--min-free-gb",
        type=float,
        default=DEFAULT_MIN_FREE_GB,
        help=f"Minimum free GB required on the build drive (default: {DEFAULT_MIN_FREE_GB:.0f})",
    )
    parser.add_argument(
        "--max-patches",
        type=int,
        default=DEFAULT_MAX_PATCHES,
        help=f"Patch budget ceiling passed to patch_budget.py (default: {DEFAULT_MAX_PATCHES})",
    )
    parser.add_argument(
        "--lock-file",
        type=Path,
        default=None,
        help="Override joblock.py lock file path (default: <tree>\\boring-build.lock)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit 1 on warnings (such as TMP on C: or stale non-CFG boring_adblock.dll)",
    )
    parser.add_argument(
        "--json",
        nargs="?",
        const="-",
        default=None,
        dest="json_out",
        metavar="PATH",
        help="Emit JSON report to stdout (if no PATH given) or write to PATH",
    )
    parser.add_argument(
        "--markdown",
        nargs="?",
        const="-",
        default=None,
        dest="markdown_out",
        metavar="PATH",
        help="Emit Markdown report to stdout (if no PATH given) or write to PATH",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(sys.argv[1:] if argv is None else list(argv))
    try:
        report = run_pre_compile_check(
            tree=args.tree,
            out_dir=args.out_dir,
            arch=args.arch,
            pgo=args.pgo,
            pgo_profile=args.pgo_profile,
            repo=args.repo,
            min_free_gb=args.min_free_gb,
            max_patches=args.max_patches,
            lock_file=args.lock_file,
            strict=args.strict,
        )
    except (FlightConfigError, OSError) as exc:
        print(f"pre_compile_check: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR

    if args.json_out is not None:
        _write_or_print(json.dumps(report, indent=2) + "\n", args.json_out)
    if args.markdown_out is not None:
        _write_or_print(render_markdown(report), args.markdown_out)
    if args.json_out is None and args.markdown_out is None:
        sys.stdout.write(render_text(report))

    return EXIT_OK if report["summary"]["ready"] else EXIT_FAILED


if __name__ == "__main__":
    sys.exit(main())
