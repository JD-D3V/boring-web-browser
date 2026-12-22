#!/usr/bin/env python3
"""Offline unit tests for boring-core/tools/pre_compile_check.py and RELEASE_6_CHECKLIST.md.

Uses synthetic temp Chromium trees, synthetic PE32+ binaries, synthetic LLVM
indexed .profdata headers, and real offline joblock/ninja_guard integration.
Never touches E:\\ung*, never runs ninja builds or gn gen, never touches the
network, and never launches any browser window.

Usage:
  pytest -n auto boring-core/tools/tests/test_pre_compile_check.py
"""

from __future__ import annotations

import contextlib
import io
import json
import re
import socket
import struct
import subprocess
import sys
import time
from collections import namedtuple
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parents[1]
REPO = Path(__file__).resolve().parents[3]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import check_connections  # noqa: E402
import patch_budget  # noqa: E402
import pre_compile_check as pcc  # noqa: E402
import security_audit as sa  # noqa: E402
import stage_upstream  # noqa: E402

DiskUsage = namedtuple("DiskUsage", ["total", "used", "free"])

# Build regex without embedding literal em-dash tokens in this test file.
EM_DASH_RE = re.compile(
    "(?:"
    + "|".join((chr(0x2014), "&" + "mdash;", "&#" + "8212;", "&#x" + "2014;"))
    + ")",
    re.IGNORECASE,
)

HARDENED_DLL_CHARS = (
    sa.IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA
    | sa.IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
    | sa.IMAGE_DLLCHARACTERISTICS_NX_COMPAT
    | sa.IMAGE_DLLCHARACTERISTICS_GUARD_CF
)

DEFAULT_ARGS_GN = (
    "is_debug=false\n"
    "is_official_build=true\n"
    'target_cpu="x64"\n'
    "is_component_build=false\n"
    "dcheck_always_on=false\n"
    "pdf_enable_xfa=false\n"
    "enable_reporting=false\n"
    "enable_mdns=false\n"
    "enable_remoting=false\n"
    "chrome_pgo_phase=0\n"
)


def make_profdata_bytes(*, version: int = 14, big_endian: bool = False) -> bytes:
    """Build minimal valid LLVM indexed .profdata bytes."""
    magic = (
        stage_upstream.PROFDATA_MAGIC_BE
        if big_endian
        else stage_upstream.PROFDATA_MAGIC_LE
    )
    word = version | (1 << 56)
    ver_bytes = word.to_bytes(8, byteorder="big" if big_endian else "little")
    return magic + ver_bytes + (b"\x00" * 32)


def build_synthetic_pe(
    *,
    machine: int = 0x8664,
    dll_characteristics: int = HARDENED_DLL_CHARS,
    include_load_config: bool = True,
    guard_flags: int = (
        sa.IMAGE_GUARD_CF_INSTRUMENTED
        | sa.IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT
        | sa.IMAGE_GUARD_CF_LONGJUMP_TABLE_PRESENT
    ),
    guard_cf_function_count: int = 512,
    cet_compat: bool = True,
) -> bytes:
    """Build a minimal valid PE32+ binary for offline security_audit parsing."""
    e_lfanew = 0x80
    opt_size = 112 + 16 * 8
    sec_raw_ptr = 0x400
    sec_vaddr = 0x1000
    rdata = bytearray(0x400)

    lc_rva = 0
    lc_size = 0
    if include_load_config:
        lc_rva = sec_vaddr
        lc_size = 320
        struct.pack_into("<I", rdata, 0x000, lc_size)
        struct.pack_into("<Q", rdata, 0x58, 0x140010000)
        struct.pack_into("<Q", rdata, 0x88, guard_cf_function_count)
        struct.pack_into("<I", rdata, 0x90, guard_flags)

    dbg_rva = sec_vaddr + 0x200
    dbg_entries = bytearray()
    dbg_entries += struct.pack("<IIHHIIII", 0, 0, 0, 0, 2, 16, 0, 0)
    if cet_compat:
        ex_off = 0x300
        struct.pack_into("<I", rdata, ex_off, sa.IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT)
        dbg_entries += struct.pack(
            "<IIHHIIII",
            0,
            0,
            0,
            0,
            sa.IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS,
            4,
            sec_vaddr + ex_off,
            sec_raw_ptr + ex_off,
        )
    rdata[0x200 : 0x200 + len(dbg_entries)] = dbg_entries
    dbg_size = len(dbg_entries)

    buf = bytearray(sec_raw_ptr + len(rdata))
    buf[0:2] = sa.DOS_MAGIC
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    buf[e_lfanew : e_lfanew + 4] = sa.PE_SIGNATURE
    struct.pack_into("<HHIIIHH", buf, e_lfanew + 4, machine, 1, 0, 0, 0, opt_size, 0x22)

    opt_off = e_lfanew + 24
    struct.pack_into("<H", buf, opt_off, sa.PE32PLUS_MAGIC)
    struct.pack_into("<H", buf, opt_off + 70, dll_characteristics)
    struct.pack_into("<I", buf, opt_off + 108, 16)
    dd_off = opt_off + 112
    struct.pack_into(
        "<II", buf, dd_off + sa.IMAGE_DIRECTORY_ENTRY_DEBUG * 8, dbg_rva, dbg_size
    )
    struct.pack_into(
        "<II", buf, dd_off + sa.IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG * 8, lc_rva, lc_size
    )

    sec_hdr = opt_off + opt_size
    buf[sec_hdr : sec_hdr + 8] = b".rdata\x00\x00"
    struct.pack_into(
        "<IIII", buf, sec_hdr + 8, len(rdata), sec_vaddr, len(rdata), sec_raw_ptr
    )
    buf[sec_raw_ptr : sec_raw_ptr + len(rdata)] = rdata
    return bytes(buf)


def create_clean_repo(root: Path) -> Path:
    """Create a minimal synthetic repo passing patch_budget, security_audit, and connections."""
    core = root / "boring-core"
    comp = core / "components" / "boring"
    for sub in (
        "protection",
        "scam",
        "folder_copy",
        "ai",
        "translate",
        "drm_handoff",
        "core",
    ):
        (comp / sub).mkdir(parents=True, exist_ok=True)
    (core / "tools").mkdir(parents=True, exist_ok=True)
    (core / "patches" / "159").mkdir(parents=True, exist_ok=True)

    (core / "UPSTREAM_VERSION").write_text(
        "159.0.8154.112-1.1\n# tree E:\\ung-159-112\n", encoding="utf-8"
    )
    (core / "patches" / "series").write_text("tiny.patch\n", encoding="utf-8")
    (core / "patches" / "159" / "tiny.patch").write_text(
        "diff --git a/chrome/foo.cc b/chrome/foo.cc\n"
        "--- a/chrome/foo.cc\n"
        "+++ b/chrome/foo.cc\n"
        "@@ -1,2 +1,3 @@\n"
        " int x = 1;\n"
        "+int y = 2;\n"
        " int z = 3;\n",
        encoding="utf-8",
    )

    connections = {
        "connections": [
            {
                "id": "secure_dns",
                "label": "Secure DNS",
                "hosts": ["dns.quad9.net"],
                "why": "Private DNS.",
                "switch": {"kind": "local_state", "pref": "dns_over_https.mode"},
                "scenario": "idle",
                "code": ["components/boring/scam/quad9_block_checker.cc"],
            }
        ],
        "user_connections": [],
    }
    (comp / "protection" / "connections.json").write_text(
        json.dumps(connections, indent=2) + "\n", encoding="utf-8"
    )
    (comp / "protection" / "connections_data.h").write_text(
        check_connections.header_text(core), encoding="utf-8"
    )
    (core / "tools" / "net_audit.py").write_text(
        'SCENARIOS = {"idle": None, "all-off": None}\n', encoding="utf-8"
    )
    (comp / "core" / "boring_prefs.h").write_text(
        'inline constexpr char kPref[] = "boring.example";\n', encoding="utf-8"
    )
    (comp / "scam" / "quad9_block_checker.cc").write_text(
        'const char* kDns = "https://dns.quad9.net/dns-query";\n', encoding="utf-8"
    )
    (comp / "folder_copy" / "folder_sync_crypto.cc").write_text(
        "void scrub(void* p, size_t n) { OPENSSL_cleanse(p, n); }\n", encoding="utf-8"
    )
    (comp / "folder_copy" / "folder_sync_service.cc").write_text(
        "void scrub2(void* p, size_t n) { OPENSSL_cleanse(p, n); }\n", encoding="utf-8"
    )
    (comp / "protection" / "site_rules_handler.cc").write_text(
        "void scrub3(void* p, size_t n) { OPENSSL_cleanse(p, n); }\n", encoding="utf-8"
    )
    (comp / "ai" / "ai_prefs.cc").write_text(
        "void protect(void* p, size_t n) { CryptProtectData(0,0,0,0,0,0,0); SecureZeroMemory(p, n); }\n",
        encoding="utf-8",
    )
    (comp / "translate" / "model_store.h").write_text(
        "inline constexpr bool kAllowAutomaticModelDownloads = false;\n",
        encoding="utf-8",
    )
    (comp / "drm_handoff" / "drm_handoff.h").write_text(
        "struct DrmPolicy { bool auto_launch_allowed = false; };\n", encoding="utf-8"
    )
    return root


def create_clean_tree(
    root: Path,
    *,
    out_subdir: str = "Default",
    args_gn: str = DEFAULT_ARGS_GN,
    ninja_log_version: int | None = None,
    with_out_dll: bool = True,
    with_staged_dll: bool = False,
    dll_bytes: bytes | None = None,
    with_win64_pgo: bool = False,
    with_arm64_pgo: bool = False,
) -> tuple[Path, Path]:
    """Create a minimal synthetic Chromium build tree for offline pre-compile tests."""
    tree = root / "ung-159-test"
    src = tree / "build" / "src"
    out = src / "out" / out_subdir
    out.mkdir(parents=True, exist_ok=True)

    (src / "BUILD.gn").write_text('group("all") {}\n', encoding="utf-8")
    (src / "chrome").mkdir(parents=True, exist_ok=True)
    (src / "chrome" / "VERSION").write_text(
        "MAJOR=159\nMINOR=0\nBUILD=8154\nPATCH=112\n", encoding="utf-8"
    )
    (out / "build.ninja").write_text("rule cc\n  command = echo ok\n", encoding="utf-8")
    (out / "args.gn").write_text(args_gn, encoding="utf-8")

    ninja_dir = src / "third_party" / "ninja"
    ninja_dir.mkdir(parents=True, exist_ok=True)
    ninja_name = "ninja.exe" if sys.platform == "win32" else "ninja"
    (ninja_dir / ninja_name).write_bytes(b"stub-ninja")

    if ninja_log_version is not None:
        (out / ".ninja_log").write_text(
            f"# ninja log v{ninja_log_version}\n", encoding="utf-8"
        )

    pgo_dir = src / "chrome" / "build" / "pgo_profiles"
    pgo_dir.mkdir(parents=True, exist_ok=True)
    (src / "chrome" / "build" / "win64.pgo.txt").write_text(
        "chrome-win64-8154-test.profdata\n", encoding="utf-8"
    )
    (src / "chrome" / "build" / "win-arm64.pgo.txt").write_text(
        "chrome-win-arm64-8154-test.profdata\n", encoding="utf-8"
    )
    if with_win64_pgo:
        (pgo_dir / "chrome-win64-8154-test.profdata").write_bytes(make_profdata_bytes())
    if with_arm64_pgo:
        (pgo_dir / "chrome-win-arm64-8154-test.profdata").write_bytes(
            make_profdata_bytes()
        )

    payload = dll_bytes if dll_bytes is not None else build_synthetic_pe()
    if with_out_dll:
        (out / "boring_adblock.dll").write_bytes(payload)
    if with_staged_dll:
        staged = src / "components" / "boring" / "adblock" / "lib"
        staged.mkdir(parents=True, exist_ok=True)
        (staged / "boring_adblock.dll").write_bytes(payload)

    return tree, out


def _gb(n: float) -> int:
    return int(n * (1024**3))


def _check_map(report: dict) -> dict[str, dict]:
    return {chk["id"]: chk for chk in report["checks"]}


# ---------------------------------------------------------------------------
# 1. Disk headroom & TMP/TEMP
# ---------------------------------------------------------------------------


def test_disk_headroom_pass_fail_and_oserror(tmp_path):
    ok_usage = lambda _p: DiskUsage(_gb(1000), _gb(700), _gb(120))  # noqa: E731
    chk_pass = pcc.check_disk_headroom(tmp_path, min_free_gb=80.0, disk_usage=ok_usage)
    assert chk_pass.status == "pass"
    assert "120.0 GB free" in chk_pass.detail

    low_usage = lambda _p: DiskUsage(_gb(500), _gb(450), _gb(45.5))  # noqa: E731
    chk_fail = pcc.check_disk_headroom(tmp_path, min_free_gb=80.0, disk_usage=low_usage)
    assert chk_fail.status == "fail"
    assert "45.5 GB free" in chk_fail.detail
    assert chk_fail.remediation

    def boom(_p):
        raise OSError("drive offline")

    chk_err = pcc.check_disk_headroom(tmp_path, disk_usage=boom)
    assert chk_err.status == "fail"
    assert "drive offline" in chk_err.detail


def test_temp_env_warns_on_c_drive_and_passes_on_non_c_drive(tmp_path):
    good_dir = tmp_path / "tmp_ok"
    good_dir.mkdir()
    fake_usage = lambda _p: DiskUsage(_gb(500), _gb(400), _gb(50))  # noqa: E731

    warn_c = pcc.check_temp_env(
        env={"TMP": r"C:\Users\dev\Temp", "TEMP": str(good_dir)},
        disk_usage=fake_usage,
        is_windows=True,
    )
    assert warn_c.status == "warn"
    assert "C:" in warn_c.detail
    assert "TMP=" in warn_c.detail

    warn_unset = pcc.check_temp_env(env={}, disk_usage=fake_usage, is_windows=True)
    assert warn_unset.status == "warn"
    assert "TMP, TEMP unset" in warn_unset.detail

    # Non-C: path pointing to a missing dir warns.
    warn_missing = pcc.check_temp_env(
        env={"TMP": r"Z:\does-not-exist-tmp", "TEMP": r"Z:\does-not-exist-tmp"},
        disk_usage=fake_usage,
        is_windows=True,
    )
    assert warn_missing.status == "warn"
    assert "does not exist" in warn_missing.detail

    # Clean non-C: existing dir passes (use POSIX-like or real non-C dir).
    if not str(good_dir).upper().startswith("C:"):
        ok_env = pcc.check_temp_env(
            env={"TMP": str(good_dir), "TEMP": str(good_dir)},
            disk_usage=fake_usage,
            is_windows=True,
        )
        assert ok_env.status == "pass"
    else:
        ok_env = pcc.check_temp_env(
            env={"TMP": "/var/tmp-fake", "TEMP": "/var/tmp-fake"},
            disk_usage=fake_usage,
            is_windows=False,
        )
        assert ok_env.status in ("pass", "warn")


# ---------------------------------------------------------------------------
# 2. Build tree structure & ninja_guard compatibility
# ---------------------------------------------------------------------------


def test_tree_structure_checks_files_and_ninja_log_match_or_clash(tmp_path):
    tree, out = create_clean_tree(tmp_path, ninja_log_version=6)

    # Matching ninja 1.12 -> log v6 passes.
    checks_ok = {
        c.id: c
        for c in pcc.check_tree_structure(
            tree, out, ninja_version_fn=lambda _p: (1, 12)
        )
    }
    assert checks_ok["tree.build_gn"].status == "pass"
    assert "159.0.8154.112" in checks_ok["tree.build_gn"].detail
    assert checks_ok["tree.build_ninja"].status == "pass"
    assert checks_ok["tree.args_gn"].status == "pass"
    assert checks_ok["tree.ninja_guard"].status == "pass"
    assert "matches .ninja_log v6" in checks_ok["tree.ninja_guard"].detail

    # Clashing ninja 1.13 (log v7) against existing v6 log FAILS!
    checks_clash = {
        c.id: c
        for c in pcc.check_tree_structure(
            tree, out, ninja_version_fn=lambda _p: (1, 13)
        )
    }
    assert checks_clash["tree.ninja_guard"].status == "fail"
    assert "version 7" in checks_clash["tree.ninja_guard"].detail
    assert "version 6" in checks_clash["tree.ninja_guard"].detail

    # Corrupt .ninja_log header FAILS cleanly.
    (out / ".ninja_log").write_text("corrupt header\n", encoding="utf-8")
    checks_corrupt = {
        c.id: c
        for c in pcc.check_tree_structure(
            tree, out, ninja_version_fn=lambda _p: (1, 12)
        )
    }
    assert checks_corrupt["tree.ninja_guard"].status == "fail"

    # Missing build.ninja, 0-byte args.gn, missing BUILD.gn, missing ninja.exe all FAIL.
    (out / "build.ninja").unlink()
    (out / "args.gn").write_text("", encoding="utf-8")
    (tree / "build" / "src" / "BUILD.gn").unlink()
    for p in (tree / "build" / "src" / "third_party" / "ninja").iterdir():
        p.unlink()
    checks_missing = {
        c.id: c
        for c in pcc.check_tree_structure(
            tree, out, ninja_version_fn=lambda _p: (1, 12)
        )
    }
    assert checks_missing["tree.build_gn"].status == "fail"
    assert checks_missing["tree.build_ninja"].status == "fail"
    assert checks_missing["tree.args_gn"].status == "fail"
    assert checks_missing["tree.ninja_guard"].status == "fail"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows .bat ninja stub test")
def test_tree_structure_runs_real_ninja_guard_version_on_bat_stub(tmp_path):
    tree, out = create_clean_tree(tmp_path, ninja_log_version=7)
    ninja_dir = tree / "build" / "src" / "third_party" / "ninja"
    (ninja_dir / "ninja.exe").unlink()
    (ninja_dir / "ninja.bat").write_text("@echo 1.13.1\r\n", encoding="utf-8")

    # End-to-end call through ninja_guard.ninja_version & ninja_guard.check (version only!).
    checks_ok = {c.id: c for c in pcc.check_tree_structure(tree, out)}
    assert checks_ok["tree.ninja_guard"].status == "pass"
    assert "v1.13" in checks_ok["tree.ninja_guard"].detail

    # Downgrade log to v6 -> real ninja_guard.check rejects it!
    (out / ".ninja_log").write_text("# ninja log v6\n", encoding="utf-8")
    checks_clash = {c.id: c for c in pcc.check_tree_structure(tree, out)}
    assert checks_clash["tree.ninja_guard"].status == "fail"
    assert "delete the log" in checks_clash["tree.ninja_guard"].detail


# ---------------------------------------------------------------------------
# 3. Active joblock.py lock checks
# ---------------------------------------------------------------------------


def test_joblock_check_missing_expired_live_lease_and_real_os_lock(tmp_path):
    lock_path = tmp_path / "boring-build.lock"

    # Missing lock file passes and MUST NOT create the file (strictly read-only).
    chk_missing = pcc.check_joblock(lock_path)
    assert chk_missing.status == "pass"
    assert not lock_path.exists()

    # Live multi-step lease in holder.json FAILS.
    holder_path = lock_path.with_name(lock_path.name + ".holder.json")
    future = time.time() + 3600
    holder_path.write_text(
        json.dumps(
            {
                "owner": "gh-release-99",
                "job": "release build",
                "pid": 4242,
                "host": socket.gethostname(),
                "started": "2026-12-21T20:00:00+00:00",
                "expires": "2026-12-21T22:00:00+00:00",
                "expires_epoch": future,
            }
        ),
        encoding="utf-8",
    )
    chk_lease = pcc.check_joblock(lock_path)
    assert chk_lease.status == "fail"
    assert "gh-release-99" in chk_lease.detail

    # Expired lease passes (stale note ignored).
    holder_path.write_text(
        json.dumps(
            {
                "owner": "old-job",
                "job": "old compile",
                "pid": 1111,
                "host": socket.gethostname(),
                "started": "2026-12-20T10:00:00+00:00",
                "expires": "2026-12-20T11:00:00+00:00",
                "expires_epoch": time.time() - 60,
            }
        ),
        encoding="utf-8",
    )
    chk_expired = pcc.check_joblock(lock_path)
    assert chk_expired.status == "pass"
    assert "stale" in chk_expired.detail

    # Real OS lock held by another live process FAILS until released.
    ready_file = tmp_path / "lock-held.flag"
    release_file = tmp_path / "lock-release.flag"
    child_code = "\n".join(
        [
            "import sys, time",
            "from pathlib import Path",
            f"sys.path.insert(0, {str(TOOLS)!r})",
            "import joblock",
            f"lock = joblock.JobLock('test-child', path={str(lock_path)!r}, owner='child-1')",
            "lock.acquire()",
            f"Path({str(ready_file)!r}).write_text('ready', encoding='utf-8')",
            "deadline = time.monotonic() + 15",
            f"while not Path({str(release_file)!r}).exists() and time.monotonic() < deadline:",
            "    time.sleep(0.05)",
            "lock.release()",
        ]
    )
    proc = subprocess.Popen([sys.executable, "-c", child_code])
    try:
        deadline = time.monotonic() + 10
        while not ready_file.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert ready_file.exists(), "child process did not acquire JobLock in time"

        chk_held = pcc.check_joblock(lock_path)
        assert chk_held.status == "fail"
        assert "child-1" in chk_held.detail
    finally:
        release_file.write_text("go", encoding="utf-8")
        proc.wait(timeout=10)

    chk_free = pcc.check_joblock(lock_path)
    assert chk_free.status == "pass"


# ---------------------------------------------------------------------------
# 4. args.gn hardening + arch + PGO validation
# ---------------------------------------------------------------------------


def test_args_gn_hardening_arch_and_pgo_modes(tmp_path):
    tree, out = create_clean_tree(
        tmp_path,
        args_gn=DEFAULT_ARGS_GN,
        with_win64_pgo=True,
        with_arm64_pgo=True,
    )
    src = tree / "build" / "src"
    args_path = out / "args.gn"

    # Non-PGO clean x64 passes (pgo is info).
    res = {c.id: c for c in pcc.check_args_gn(args_path, src, arch="x64", pgo=False)}
    assert res["args_gn.security"].status == "pass"
    assert res["args_gn.target_cpu"].status == "pass"
    assert res["args_gn.pgo"].status == "info"

    # Same args.gn under --pgo fails (phase=0, not 2).
    res_pgo_fail = {
        c.id: c for c in pcc.check_args_gn(args_path, src, arch="x64", pgo=True)
    }
    assert res_pgo_fail["args_gn.pgo"].status == "fail"
    assert "expected 2" in res_pgo_fail["args_gn.pgo"].detail

    # Same args.gn under --arch arm64 fails target_cpu match.
    res_arm_fail = {
        c.id: c for c in pcc.check_args_gn(args_path, src, arch="arm64", pgo=False)
    }
    assert res_arm_fail["args_gn.target_cpu"].status == "fail"

    # Enable PGO phase=2 + valid win64 .profdata -> passes!
    args_path.write_text(
        DEFAULT_ARGS_GN.replace("chrome_pgo_phase=0", "chrome_pgo_phase=2"),
        encoding="utf-8",
    )
    res_pgo_ok = {
        c.id: c for c in pcc.check_args_gn(args_path, src, arch="x64", pgo=True)
    }
    assert res_pgo_ok["args_gn.pgo"].status == "pass"
    assert "chrome-win64-8154-test.profdata" in res_pgo_ok["args_gn.pgo"].detail

    # Corrupt .profdata fails BOTH with --pgo and when args.gn itself sets phase=2!
    win64_prof = (
        src / "chrome" / "build" / "pgo_profiles" / "chrome-win64-8154-test.profdata"
    )
    win64_prof.write_bytes(b"not-valid-profdata")
    res_corrupt_pgo = {
        c.id: c for c in pcc.check_args_gn(args_path, src, arch="x64", pgo=True)
    }
    assert res_corrupt_pgo["args_gn.pgo"].status == "fail"
    assert "valid LLVM indexed" in res_corrupt_pgo["args_gn.pgo"].detail

    res_corrupt_implicit = {
        c.id: c for c in pcc.check_args_gn(args_path, src, arch="x64", pgo=False)
    }
    assert res_corrupt_implicit["args_gn.pgo"].status == "fail"

    # Explicit pgo_data_path with valid local profile passes.
    local_prof = tmp_path / "custom.profdata"
    local_prof.write_bytes(make_profdata_bytes(big_endian=True))
    args_path.write_text(
        DEFAULT_ARGS_GN.replace("chrome_pgo_phase=0", "chrome_pgo_phase=2")
        + f'pgo_data_path="{local_prof.resolve().as_posix()}"\n',
        encoding="utf-8",
    )
    res_explicit = {
        c.id: c
        for c in pcc.check_args_gn(
            args_path, src, arch="x64", pgo=True, pgo_profile=local_prof
        )
    }
    assert res_explicit["args_gn.pgo"].status == "pass"

    # Mismatched --pgo-profile vs args.gn pgo_data_path fails.
    other_prof = tmp_path / "other.profdata"
    other_prof.write_bytes(make_profdata_bytes())
    res_mismatch = {
        c.id: c
        for c in pcc.check_args_gn(
            args_path, src, arch="x64", pgo=True, pgo_profile=other_prof
        )
    }
    assert res_mismatch["args_gn.pgo"].status == "fail"
    assert "differs" in res_mismatch["args_gn.pgo"].detail


def test_args_gn_rejects_debug_non_official_dev_flags_and_warns_arm64_stale_x64(
    tmp_path,
):
    tree, out = create_clean_tree(tmp_path, with_arm64_pgo=True)
    src = tree / "build" / "src"
    args_path = out / "args.gn"

    # is_debug=true, is_official_build=false, dcheck_always_on=true, chrome_pgo_phase=1 -> FAIL.
    args_path.write_text(
        "is_debug=true\n"
        "is_official_build=false\n"
        'target_cpu="x64"\n'
        "dcheck_always_on=true\n"
        "chrome_pgo_phase=1\n",
        encoding="utf-8",
    )
    res_bad = {
        c.id: c for c in pcc.check_args_gn(args_path, src, arch="x64", pgo=False)
    }
    assert res_bad["args_gn.security"].status == "fail"
    assert "is_debug=True" in res_bad["args_gn.security"].detail
    assert "is_official_build=False" in res_bad["args_gn.security"].detail
    assert "dcheck_always_on" in res_bad["args_gn.security"].detail
    assert res_bad["args_gn.pgo"].status == "fail"

    # ARM64 with earlier stale target_cpu="x64" triggers package.py footgun warning.
    args_path.write_text(
        "is_debug=false\n"
        "is_official_build=true\n"
        'target_cpu="x64"\n'
        'target_cpu="arm64"\n'
        "chrome_pgo_phase=2\n",
        encoding="utf-8",
    )
    res_arm_stale = {
        c.id: c for c in pcc.check_args_gn(args_path, src, arch="arm64", pgo=True)
    }
    assert res_arm_stale["args_gn.target_cpu"].status == "warn"
    assert "package.py" in res_arm_stale["args_gn.target_cpu"].detail
    assert res_arm_stale["args_gn.pgo"].status == "pass"


# ---------------------------------------------------------------------------
# 5. Repository gates (patch_budget, security_audit --strict, check_connections)
# ---------------------------------------------------------------------------


def test_repo_gates_pass_and_detect_each_regression(tmp_path):
    repo = create_clean_repo(tmp_path / "repo")
    clean = {c.id: c for c in pcc.check_repo_gates(repo, max_patches=110)}
    assert clean["repo.patch_budget"].status == "pass"
    assert clean["repo.security_audit"].status == "pass"
    assert clean["repo.connections"].status == "pass"

    # Exceed max_patches ceiling -> patch_budget fails.
    over_budget = {c.id: c for c in pcc.check_repo_gates(repo, max_patches=0)}
    assert over_budget["repo.patch_budget"].status == "fail"

    # Orphan patch file -> patch_budget fails.
    (repo / "boring-core" / "patches" / "orphan.patch").write_text("", encoding="utf-8")
    orphan = {c.id: c for c in pcc.check_repo_gates(repo, max_patches=110)}
    assert orphan["repo.patch_budget"].status == "fail"
    (repo / "boring-core" / "patches" / "orphan.patch").unlink()

    # Stale connections_data.h -> check_connections fails.
    hdr = (
        repo
        / "boring-core"
        / "components"
        / "boring"
        / "protection"
        / "connections_data.h"
    )
    orig_hdr = hdr.read_text(encoding="utf-8")
    hdr.write_text("// stale\n", encoding="utf-8")
    stale_conn = {c.id: c for c in pcc.check_repo_gates(repo)}
    assert stale_conn["repo.connections"].status == "fail"
    hdr.write_text(orig_hdr, encoding="utf-8")

    # Forbidden sandbox-weakening flag -> security_audit --strict fails.
    bad_cc = repo / "boring-core" / "components" / "boring" / "core" / "bad.cc"
    bad_cc.write_text('const char* flag = "--no-sandbox";\n', encoding="utf-8")
    bad_sec = {c.id: c for c in pcc.check_repo_gates(repo)}
    assert bad_sec["repo.security_audit"].status == "fail"


# ---------------------------------------------------------------------------
# 6. boring_adblock.dll GUARD_CF + CET_COMPAT hardening checks
# ---------------------------------------------------------------------------


def test_adblock_dll_hardening_cases(tmp_path):
    tree, out = create_clean_tree(tmp_path, with_out_dll=False, with_staged_dll=False)
    src = tree / "build" / "src"

    # Neither out/<dir> nor staged DLL present -> info.
    chk_absent = pcc.check_adblock_dll(out, src, arch="x64")
    assert chk_absent.status == "info"

    # Hardened x64 DLL in out/<dir> -> pass.
    (out / "boring_adblock.dll").write_bytes(
        build_synthetic_pe(
            machine=0x8664, dll_characteristics=HARDENED_DLL_CHARS, cet_compat=True
        )
    )
    chk_ok = pcc.check_adblock_dll(out, src, arch="x64")
    assert chk_ok.status == "pass"
    assert "GUARD_CF=PASS" in chk_ok.detail
    assert "CET_COMPAT=PASS" in chk_ok.detail

    # Missing GUARD_CF in out/<dir> -> warn with --force-rust hint.
    no_cfg = HARDENED_DLL_CHARS & ~sa.IMAGE_DLLCHARACTERISTICS_GUARD_CF
    (out / "boring_adblock.dll").write_bytes(
        build_synthetic_pe(machine=0x8664, dll_characteristics=no_cfg, cet_compat=False)
    )
    chk_nocfg = pcc.check_adblock_dll(out, src, arch="x64")
    assert chk_nocfg.status == "warn"
    assert "GUARD_CF missing" in chk_nocfg.detail
    assert "CET_COMPAT missing" in chk_nocfg.detail
    assert "--force-rust" in chk_nocfg.remediation

    # GUARD_CF present but CET_COMPAT missing on x64 -> warn.
    (out / "boring_adblock.dll").write_bytes(
        build_synthetic_pe(
            machine=0x8664, dll_characteristics=HARDENED_DLL_CHARS, cet_compat=False
        )
    )
    chk_nocet = pcc.check_adblock_dll(out, src, arch="x64")
    assert chk_nocet.status == "warn"
    assert "CET_COMPAT missing" in chk_nocet.detail

    # ARM64 hardened DLL (CFG set, no CET) -> pass for --arch arm64, warn for --arch x64.
    (out / "boring_adblock.dll").write_bytes(
        build_synthetic_pe(
            machine=0xAA64, dll_characteristics=HARDENED_DLL_CHARS, cet_compat=False
        )
    )
    chk_arm = pcc.check_adblock_dll(out, src, arch="arm64")
    assert chk_arm.status == "pass"
    assert "N/A (arm64)" in chk_arm.detail

    chk_wrong_arch = pcc.check_adblock_dll(out, src, arch="x64")
    assert chk_wrong_arch.status == "warn"
    assert "does not match --arch x64" in chk_wrong_arch.detail

    # Hardened out/<dir> DLL + stale staged lib/ DLL -> warn (ninja overwrite hazard).
    (out / "boring_adblock.dll").write_bytes(
        build_synthetic_pe(
            machine=0x8664, dll_characteristics=HARDENED_DLL_CHARS, cet_compat=True
        )
    )
    staged_dir = src / "components" / "boring" / "adblock" / "lib"
    staged_dir.mkdir(parents=True, exist_ok=True)
    (staged_dir / "boring_adblock.dll").write_bytes(
        build_synthetic_pe(machine=0x8664, dll_characteristics=no_cfg, cet_compat=False)
    )
    chk_overwrite = pcc.check_adblock_dll(out, src, arch="x64")
    assert chk_overwrite.status == "warn"
    assert "overwrite" in chk_overwrite.detail

    # Pre-compile tree (out/<dir> DLL absent) + stale staged lib/ DLL -> warn!
    (out / "boring_adblock.dll").unlink()
    chk_staged_stale = pcc.check_adblock_dll(out, src, arch="x64")
    assert chk_staged_stale.status == "warn"
    assert (
        "staged components/boring/adblock/lib/boring_adblock.dll is stale"
        in chk_staged_stale.detail
    )

    # Corrupt PE binary -> fail.
    (out / "boring_adblock.dll").write_bytes(b"not-a-pe-file")
    chk_corrupt = pcc.check_adblock_dll(out, src, arch="x64")
    assert chk_corrupt.status == "fail"


# ---------------------------------------------------------------------------
# 7. End-to-end orchestration, --out-dir resolution, CLI & doc checks
# ---------------------------------------------------------------------------


def test_resolve_out_dir_variants(tmp_path):
    tree = tmp_path / "ung"
    src = tree / "build" / "src"
    assert pcc.resolve_out_dir(tree) == src / "out" / "Default"
    assert pcc.resolve_out_dir(tree, "Default") == src / "out" / "Default"
    assert pcc.resolve_out_dir(tree, "Dev") == src / "out" / "Dev"
    assert pcc.resolve_out_dir(tree, "out/Release") == src / "out" / "Release"
    abs_out = (tmp_path / "custom_out").resolve()
    assert pcc.resolve_out_dir(tree, str(abs_out)) == abs_out
    assert (
        pcc.resolve_out_dir(tree, None, env={"BORING_OUT": "out/Alt"}, use_env_out=True)
        == src / "out" / "Alt"
    )


def test_full_run_and_cli_json_markdown_and_strict_exit_codes(tmp_path):
    repo = create_clean_repo(tmp_path / "repo")
    tree, out = create_clean_tree(
        tmp_path,
        args_gn=DEFAULT_ARGS_GN.replace("chrome_pgo_phase=0", "chrome_pgo_phase=2"),
        with_win64_pgo=True,
        with_out_dll=True,
    )
    ok_disk = lambda _p: DiskUsage(_gb(1000), _gb(700), _gb(250))  # noqa: E731
    ok_tmp = tmp_path / "fast_tmp"
    ok_tmp.mkdir()

    # Pass a fake non-C: env path if tmp_path happens to live on C:, testing warning vs pass.
    on_c = str(ok_tmp).upper().startswith("C:")
    report = pcc.run_pre_compile_check(
        tree=tree,
        out_dir="out/Default",
        arch="x64",
        pgo=True,
        repo=repo,
        env={"TMP": str(ok_tmp), "TEMP": str(ok_tmp)},
        disk_usage=ok_disk,
        ninja_version_fn=lambda _p: (1, 13),
        is_windows=not on_c,
    )
    assert report["schema_version"] == 1
    assert report["summary"]["failed"] == 0
    assert report["summary"]["ready"] is True
    assert report["duration_seconds"] < 5.0

    md = pcc.render_markdown(report)
    assert "# Boring Browser Pre-Compile Flight Check" in md
    assert "| Check | Status | Details |" in md
    assert not EM_DASH_RE.search(md)

    txt = pcc.render_text(report)
    assert "Pre-Compile Flight Check:" in txt
    assert not EM_DASH_RE.search(txt)

    # CLI JSON & Markdown file outputs + strict mode with warning -> exit 1.
    json_out = tmp_path / "out" / "flight.json"
    md_out = tmp_path / "out" / "flight.md"
    no_cfg = HARDENED_DLL_CHARS & ~sa.IMAGE_DLLCHARACTERISTICS_GUARD_CF
    (out / "boring_adblock.dll").write_bytes(
        build_synthetic_pe(machine=0x8664, dll_characteristics=no_cfg, cet_compat=False)
    )
    # Use a real ninja.bat on Windows or monkeypatch? Test main() config error & JSON/MD flags.
    orig_version = pcc.ninja_guard.ninja_version
    pcc.ninja_guard.ninja_version = lambda _p: (1, 13)
    try:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            rc_warn = pcc.main(
                [
                    "--tree",
                    str(tree),
                    "--out-dir",
                    "Default",
                    "--arch",
                    "x64",
                    "--pgo",
                    "--repo",
                    str(repo),
                    "--min-free-gb",
                    "0",
                    "--json",
                    str(json_out),
                    "--markdown",
                    str(md_out),
                ]
            )
        assert rc_warn == pcc.EXIT_OK
        parsed = json.loads(json_out.read_text(encoding="utf-8"))
        assert parsed["summary"]["warned"] >= 1
        assert parsed["summary"]["failed"] == 0
        assert md_out.is_file()
        assert "boring_adblock.dll" in md_out.read_text(encoding="utf-8")

        with contextlib.redirect_stdout(io.StringIO()):
            rc_strict = pcc.main(
                [
                    "--tree",
                    str(tree),
                    "--repo",
                    str(repo),
                    "--pgo",
                    "--min-free-gb",
                    "0",
                    "--strict",
                    "--json",
                ]
            )
        assert rc_strict == pcc.EXIT_FAILED
    finally:
        pcc.ninja_guard.ninja_version = orig_version

    # Config errors exit 2.
    with contextlib.redirect_stderr(io.StringIO()):
        assert (
            pcc.main(["--repo", str(tmp_path / "no-such-repo")])
            == pcc.EXIT_CONFIG_ERROR
        )
        assert (
            pcc.main(["--min-free-gb", "-5", "--repo", str(repo)])
            == pcc.EXIT_CONFIG_ERROR
        )


def test_live_repo_gates_fast_and_clean():
    """Verify the real repository passes all 3 repo gates in well under 5 seconds."""
    t0 = time.perf_counter()
    checks = {c.id: c for c in pcc.check_repo_gates(REPO)}
    elapsed = time.perf_counter() - t0
    assert elapsed < 5.0, f"repo gates took {elapsed:.2f}s (expected <5s)"
    assert checks["repo.patch_budget"].status == "pass", checks[
        "repo.patch_budget"
    ].detail
    assert checks["repo.security_audit"].status == "pass", checks[
        "repo.security_audit"
    ].detail
    assert checks["repo.connections"].status == "pass", checks[
        "repo.connections"
    ].detail


def test_release_6_checklist_and_tool_files_have_zero_em_dashes_and_exact_candidates():
    checklist = REPO / "docs" / "portfolio" / "RELEASE_6_CHECKLIST.md"
    assert checklist.is_file()
    text = checklist.read_text(encoding="utf-8")
    assert len(text) > 1000

    # Zero em dashes across all owned files.
    for path in (
        checklist,
        TOOLS / "pre_compile_check.py",
        Path(__file__).resolve(),
    ):
        content = path.read_text(encoding="utf-8")
        assert not EM_DASH_RE.search(content), f"em dash found in {path}"

    # Checklist covers the required sequence and exact patch_budget.py consolidation candidates.
    for required_term in (
        "pre_compile_check.py",
        "--with-installer",
        "--pgo",
        "--jobs 8",
        "release_gate.py",
        "159.0.8154.58.1 -> 159.0.8154.112.1",
        "SignPath",
        "appcast.xml",
        "make_winget.py",
        "make_scoop.py",
    ):
        assert required_term in text, (
            f"missing {required_term!r} in RELEASE_6_CHECKLIST.md"
        )

    pb = patch_budget.analyze_patch_tree()
    for cand in pb["consolidation_candidates"]:
        for patch_name in cand["patches"]:
            assert patch_name in text, (
                f"patch_budget consolidation candidate {patch_name!r} "
                "missing from RELEASE_6_CHECKLIST.md"
            )

    # Confirm .githooks/pre-commit allows docs/portfolio/RELEASE_6_CHECKLIST.md.
    from importlib.machinery import SourceFileLoader
    from importlib.util import module_from_spec, spec_from_loader

    loader = SourceFileLoader(
        "boring_pre_commit_check", str(REPO / ".githooks" / "pre-commit")
    )
    spec = spec_from_loader("boring_pre_commit_check", loader)
    assert spec is not None
    hook = module_from_spec(spec)
    loader.exec_module(hook)
    assert (
        hook.check_blocked_paths(
            [("100644", "1" * 40, "docs/portfolio/RELEASE_6_CHECKLIST.md")]
        )
        == []
    )
