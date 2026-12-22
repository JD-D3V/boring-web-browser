#!/usr/bin/env python3
"""Offline tests for opt-in official Chromium PGO and Windows ARM64 tooling.

Covers:
  - stage_upstream.py: PGO profile validation (magic/size/ext/path safety),
    official win64/win-arm64 profile resolution & fetching via
    tools/update_pgo_profiles.py, clone -p target selection, CLI forwarding.
  - bump.py: --pgo / --no-pgo / --pgo-profile / --arch arm64 args.gn rewriting,
    state.json persistence & resume precedence, do_stage/do_args behavior,
    corrupt/missing profile rejection, and zero regression on default x64.
  - build_config.py: --arch x64|arm64 resolution, CLI outputs, bad-arch refusal.
  - rename_release.py: _arm64 installer/zip naming, zip internal folder rename,
    multi-arch SHA256SUMS.txt alongside _x64, and mismatch/tamper refusals.
  - check_package.py: PE COFF Machine header validation (0x8664 x64 vs
    0xAA64 arm64) across --zip, --dir, and --installer, plus zero regression
    when --arch is omitted.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import struct
import subprocess
import sys
import types
import zipfile
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parents[1]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import build_config  # noqa: E402
import bump  # noqa: E402
import check_package  # noqa: E402
import rename_release  # noqa: E402
import stage_upstream  # noqa: E402

BUILD_PY_SAMPLE = """
import importlib.util
import sys
from pathlib import Path

def main():
    if not args.ci or not (source_tree / 'out/Default').exists():
        (source_tree / 'out/Default').mkdir(parents=True)
        gn_flags = (_ROOT_DIR / 'ungoogled-chromium' / 'flags.gn').read_text(encoding=ENCODING)
        gn_flags += '\\n'
        windows_flags = (_ROOT_DIR / 'flags.windows.gn').read_text(encoding=ENCODING)
        if args.x86:
            windows_flags = windows_flags.replace('x64', 'x86')
            windows_flags += '\\nv8_enable_drumbrake=false\\n'
        elif args.arm:
            windows_flags = windows_flags.replace('x64', 'arm64')
        if args.tarball:
            windows_flags += '\\nchrome_pgo_phase=0\\n'
        clang_spec = importlib.util.find_spec('clang')
        if clang_spec is None or not clang_spec.submodule_search_locations:
            get_logger().error('Python clang bindings not found.')
            sys.exit(1)
        libclang_so = source_tree / 'third_party' / 'llvm-build' / 'Release+Asserts' / 'bin' / 'libclang.dll'
        libclang_bindings_dir = Path(list(clang_spec.submodule_search_locations)[0]).parent
        windows_flags += f'\\nv8_metagen_libclang_so="{libclang_so.resolve().as_posix()}"\\n'
        windows_flags += f'v8_metagen_libclang_bindings_dir="{libclang_bindings_dir.resolve().as_posix()}"\\n'
        gn_flags += windows_flags
        (source_tree / 'out/Default/args.gn').write_text(gn_flags, encoding=ENCODING)

    _run_build_process(
        sys.executable, 'tools\\\\gn\\\\bootstrap\\\\bootstrap.py', '-o', 'out\\\\Default\\\\gn.exe',
        '--skip-generate-buildfiles')
    _run_build_process('out\\\\Default\\\\gn.exe', 'gen', 'out\\\\Default', '--fail-on-unused-args')
    _run_build_process(sys.executable, 'tools\\\\rust\\\\build_bindgen.py', '--skip-test')
    _run_build_process(*ninja_commandline)
"""

REAL_TREE_SRC = Path(r"E:\ung-159-112\build\src")


def make_profdata_bytes(
    *,
    version: int = 14,
    ir_variant: bool = True,
    big_endian: bool = False,
    payload: bytes = b"\x00" * 32,
) -> bytes:
    """Build minimal synthetic LLVM indexed .profdata bytes."""
    magic = (
        stage_upstream.PROFDATA_MAGIC_BE
        if big_endian
        else stage_upstream.PROFDATA_MAGIC_LE
    )
    word = version | ((1 << 56) if ir_variant else 0)
    header_ver = word.to_bytes(8, byteorder="big" if big_endian else "little")
    return magic + header_ver + payload


def make_pe_bytes(machine: int, *, pe_offset: int = 0x80) -> bytes:
    """Build minimal valid Windows PE binary bytes with the given COFF Machine."""
    dos = bytearray(pe_offset)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, pe_offset)
    coff = b"PE\x00\x00" + struct.pack("<H", machine) + (b"\x00" * 18)
    return bytes(dos) + coff


def make_minimal_bdic() -> bytes:
    body = b"affix-and-dict-data"
    header = struct.pack("<IHHII", 0x63694442, 2, 0, 32, 36)
    return header + hashlib.md5(body).digest() + body


def make_valid_package_files(pe_machine: int) -> dict[str, bytes]:
    """Return a minimal complete Boring Browser file map for check_package tests."""
    pe = make_pe_bytes(pe_machine)
    files: dict[str, bytes] = {}
    for rel in check_package.REQUIRED:
        if rel.lower().endswith((".exe", ".dll")):
            files[rel] = pe
        else:
            files[rel] = b"data"
    for rel in check_package.REQUIRED_PROTECTION:
        if rel.lower().endswith((".exe", ".dll")):
            files[rel] = pe
        elif rel == "boring/scamlist.txt":
            files[rel] = b"0.0.0.0 bad-phish.example\n"
        elif rel == "boring/sources.json":
            files[rel] = b"{}"
        else:
            files[rel] = b"list-body\n"
    for rel in check_package.REQUIRED_NOTICES:
        if rel == "LICENSE-BoringBrowser.txt":
            files[rel] = (" ".join(check_package.DEBOUNCE_CREDIT) + "\n").encode(
                "utf-8"
            )
        else:
            files[rel] = b"notice\n"
    files["NOTICES-rust.html"] = b"<html>rust</html>"
    files["Dictionaries/en-US-10-2.bdic"] = make_minimal_bdic()

    ws_version, ws_files = check_package.web_store_expected()
    for rel in ws_files:
        if rel.lower().endswith("/manifest.json"):
            files[rel] = json.dumps({"version": ws_version or "1.0"}).encode("utf-8")
        else:
            files[rel] = b"ws"

    # Build valid boring/sources.json matching every updatable list.
    today = check_package.datetime.datetime.now(check_package.datetime.UTC).date()
    fetched = today.isoformat()
    day_ver = check_package.version_for(today)
    entries = {}
    for rel, content in files.items():
        if check_package.is_updatable_list(rel.lower()):
            key = rel.removeprefix("boring/")
            entries[key] = {
                "version": day_ver,
                "fetched": fetched,
                "sha256": hashlib.sha256(content).hexdigest(),
            }
    files["boring/sources.json"] = json.dumps({"lists": entries}).encode("utf-8")
    return files


@pytest.fixture
def fake_ung(tmp_path):
    """Minimal ungoogled-chromium-windows checkout for args.gn / bump tests."""
    root = tmp_path / "ung-159"
    (root / "ungoogled-chromium").mkdir(parents=True)
    (root / "ungoogled-chromium" / "flags.gn").write_text(
        "chrome_pgo_phase=0\nis_official_build=true\n", encoding="utf-8"
    )
    (root / "flags.windows.gn").write_text(
        'chrome_pgo_phase=2\ntarget_cpu="x64"\n', encoding="utf-8"
    )
    (root / "build.py").write_text(BUILD_PY_SAMPLE, encoding="utf-8")
    src = root / "build" / "src"
    (src / "chrome" / "build" / "pgo_profiles").mkdir(parents=True)
    (src / "tools").mkdir(parents=True)
    (src / "chrome" / "build" / "win64.pgo.txt").write_text(
        "chrome-win64-8154-test.profdata\n", encoding="utf-8"
    )
    (src / "chrome" / "build" / "win-arm64.pgo.txt").write_text(
        "chrome-win-arm64-8154-test.profdata\n", encoding="utf-8"
    )
    (src / "tools" / "update_pgo_profiles.py").write_text("# stub\n", encoding="utf-8")
    site = tmp_path / "site" / "clang"
    spec = types.SimpleNamespace(submodule_search_locations=[str(site)])
    return root, src, (lambda name: spec if name == "clang" else None)


# ------------------------------------------------ stage_upstream PGO & arch


def test_validate_pgo_profile_accepts_valid_le_and_be_indexed_profdata(tmp_path):
    le = tmp_path / "win64.profdata"
    le.write_bytes(make_profdata_bytes(version=14, big_endian=False))
    assert stage_upstream.validate_pgo_profile(le) == le.resolve()

    be = tmp_path / "win64-be.profdata"
    be.write_bytes(make_profdata_bytes(version=12, big_endian=True))
    assert stage_upstream.validate_pgo_profile(be) == be.resolve()


@pytest.mark.parametrize(
    ("name", "content", "match"),
    [
        ("empty.profdata", b"", "empty"),
        ("short.profdata", b"\xfflprofi\x81\x0e", "truncated"),
        (
            "raw.profdata",
            b"\xfflprofr\x81" + b"\x0e" + b"\x00" * 16,
            "llvm-profdata merge",
        ),
        (
            "html.profdata",
            b"<!DOCTYPE html><html>404 Not Found</html>",
            "valid LLVM indexed",
        ),
        ("zero_ver.profdata", b"\xfflprofi\x81" + b"\x00" * 16, "zero LLVM profile"),
        ("wrong_ext.txt", make_profdata_bytes(), r"\.profdata extension"),
    ],
)
def test_validate_pgo_profile_rejects_corrupt_and_wrong_files(
    tmp_path, name, content, match
):
    candidate = tmp_path / name
    candidate.write_bytes(content)
    with pytest.raises(stage_upstream.PgoProfileError, match=match):
        stage_upstream.validate_pgo_profile(candidate)


def test_validate_pgo_profile_rejects_missing_dir_traversal_and_unsafe_chars(tmp_path):
    with pytest.raises(stage_upstream.PgoProfileError, match="not found"):
        stage_upstream.validate_pgo_profile(tmp_path / "missing.profdata")

    folder = tmp_path / "dir.profdata"
    folder.mkdir()
    with pytest.raises(stage_upstream.PgoProfileError, match="not a regular file"):
        stage_upstream.validate_pgo_profile(folder)

    with pytest.raises(stage_upstream.PgoProfileError, match="empty"):
        stage_upstream.validate_pgo_profile("   ")

    with pytest.raises(stage_upstream.PgoProfileError, match=r"\.\."):
        stage_upstream.validate_pgo_profile(r"..\escape.profdata")

    for bad in (
        'C:\\bad"quote.profdata',
        "C:\\bad\nline.profdata",
        "C:\\bad$var.profdata",
        "C:\\bad&cmd.profdata",
        "C:\\bad;cmd.profdata",
        "C:\\bad|cmd.profdata",
    ):
        with pytest.raises(stage_upstream.PgoProfileError, match="unsafe characters"):
            stage_upstream.validate_pgo_profile(bad)


def test_pgo_target_mapping_and_pin_file_validation(fake_ung):
    _root, src, _spec = fake_ung
    assert stage_upstream.pgo_target_for_arch("x64") == "win64"
    assert stage_upstream.pgo_target_for_arch("arm64") == "win-arm64"
    with pytest.raises(ValueError, match="unsupported arch"):
        stage_upstream.pgo_target_for_arch("x86")

    assert (
        stage_upstream.read_expected_pgo_profile_name(src, "x64")
        == "chrome-win64-8154-test.profdata"
    )
    assert (
        stage_upstream.read_expected_pgo_profile_name(src, "arm64")
        == "chrome-win-arm64-8154-test.profdata"
    )

    # Reject path traversal or bogus filename in .pgo.txt.
    (src / "chrome" / "build" / "win64.pgo.txt").write_text(
        "../../evil.profdata\n", encoding="utf-8"
    )
    with pytest.raises(
        stage_upstream.PgoProfileError, match="invalid PGO profile filename"
    ):
        stage_upstream.read_expected_pgo_profile_name(src, "x64")

    (src / "chrome" / "build" / "win64.pgo.txt").unlink()
    with pytest.raises(stage_upstream.PgoProfileError, match="pin file not found"):
        stage_upstream.read_expected_pgo_profile_name(src, "x64")


def test_fetch_pgo_profile_invokes_chromium_updater_for_x64_and_arm64(fake_ung):
    _root, src, _spec = fake_ung
    calls: list[list[str]] = []

    def fake_runner(cmd, cwd=None, **_kw):
        calls.append([str(c) for c in cmd])
        assert Path(cwd) == src
        target_arg = next(c for c in cmd if str(c).startswith("--target="))
        target = target_arg.split("=", 1)[1]
        pin = (
            (src / "chrome" / "build" / f"{target}.pgo.txt")
            .read_text(encoding="utf-8")
            .strip()
        )
        dest = src / "chrome" / "build" / "pgo_profiles" / pin
        dest.write_bytes(make_profdata_bytes())
        return subprocess.CompletedProcess(cmd, 0, "", "")

    got_x64 = stage_upstream.fetch_pgo_profile(src, arch="x64", runner=fake_runner)
    assert got_x64.name == "chrome-win64-8154-test.profdata"
    assert "--target=win64" in calls[0]
    assert "update" in calls[0]
    assert f"--gs-url-base={stage_upstream.PGO_GS_URL_BASE}" in calls[0]

    # Second call reuses valid cached profile without invoking updater again.
    got_cached = stage_upstream.fetch_pgo_profile(src, arch="x64", runner=fake_runner)
    assert got_cached == got_x64
    assert len(calls) == 1

    # ARM64 fetches win-arm64 profile separately.
    got_arm = stage_upstream.fetch_pgo_profile(src, arch="arm64", runner=fake_runner)
    assert got_arm.name == "chrome-win-arm64-8154-test.profdata"
    assert "--target=win-arm64" in calls[1]


def test_fetch_pgo_profile_reports_actionable_errors_on_failure_or_corruption(fake_ung):
    _root, src, _spec = fake_ung

    def failing_runner(cmd, **_kw):
        return subprocess.CompletedProcess(cmd, 1, "", "gsutil: network unreachable")

    with pytest.raises(stage_upstream.PgoProfileError) as exc_info:
        stage_upstream.fetch_pgo_profile(src, arch="x64", runner=failing_runner)
    msg = str(exc_info.value)
    assert "gsutil: network unreachable" in msg
    assert "storage.googleapis.com" in msg
    assert "--pgo-profile" in msg

    # Updater returns 0 but writes a corrupt profile -> rejected cleanly.
    def corrupt_runner(cmd, **_kw):
        dest = (
            src
            / "chrome"
            / "build"
            / "pgo_profiles"
            / "chrome-win-arm64-8154-test.profdata"
        )
        dest.write_bytes(b"corrupt-payload-not-profdata")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    with pytest.raises(stage_upstream.PgoProfileError, match="valid LLVM indexed"):
        stage_upstream.fetch_pgo_profile(src, arch="arm64", runner=corrupt_runner)

    # Pre-existing corrupt cached profile is rejected rather than silently used.
    with pytest.raises(stage_upstream.PgoProfileError, match="valid LLVM indexed"):
        stage_upstream.fetch_pgo_profile(src, arch="arm64", runner=failing_runner)

    # Missing updater script raises actionable error.
    (
        src
        / "chrome"
        / "build"
        / "pgo_profiles"
        / "chrome-win-arm64-8154-test.profdata"
    ).unlink()
    (src / "tools" / "update_pgo_profiles.py").unlink()
    with pytest.raises(
        stage_upstream.PgoProfileError, match="updater script not found"
    ):
        stage_upstream.fetch_pgo_profile(src, arch="arm64", runner=failing_runner)

    # resolve_pgo_profile with fetch=False checks presence without calling updater.
    assert stage_upstream.resolve_pgo_profile(src, pgo=False) is None
    with pytest.raises(stage_upstream.PgoProfileError, match="not found"):
        stage_upstream.resolve_pgo_profile(src, arch="arm64", pgo=True, fetch=False)
    valid_local = src / "local.profdata"
    valid_local.write_bytes(make_profdata_bytes())
    assert (
        stage_upstream.resolve_pgo_profile(src, pgo_profile=valid_local, fetch=False)
        == valid_local.resolve()
    )


def test_stage_upstream_fetch_source_passes_arch_pgo_target_to_clone_py(
    tmp_path, monkeypatch
):
    root = tmp_path / "ung"
    clone_py = root / "ungoogled-chromium" / "utils" / "clone.py"
    clone_py.parent.mkdir(parents=True)
    clone_py.write_text(stage_upstream._GCLIENT_WRITE_FIXED + "\n", encoding="utf-8")
    (root / "build").mkdir()

    seen_cmds: list[list[str]] = []
    monkeypatch.setattr(
        stage_upstream,
        "run",
        lambda args, **kw: seen_cmds.append([str(a) for a in args]),
    )

    stage_upstream.fetch_source(root, "clone", arch="arm64")
    assert seen_cmds[0][-2:] == ["-p", "win-arm64"]

    (root / "build" / ".boring-clone-done").unlink()
    stage_upstream.fetch_source(root, "clone")
    assert seen_cmds[1][-2:] == ["-p", "win64"]


def test_stage_upstream_cli_forwards_pgo_and_arm64_and_rejects_bad_profile(
    tmp_path, monkeypatch
):
    dest = tmp_path / "ung-stage"
    prof = tmp_path / "local.profdata"
    prof.write_bytes(make_profdata_bytes())
    seen: dict = {}

    monkeypatch.setattr(stage_upstream, "clone", lambda tag, d, sha: "a" * 40)
    monkeypatch.setattr(
        stage_upstream,
        "prepare",
        lambda d, ssl_off, source, **kw: seen.update(
            {"dest": d, "source": source, **kw}
        ),
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "stage_upstream.py",
            "--tag",
            "159.0.8154.112-1.1",
            "--dir",
            str(dest),
            "--arch",
            "arm64",
            "--pgo-profile",
            str(prof),
        ],
    )
    stage_upstream.main()
    assert seen["arch"] == "arm64"
    assert seen["pgo"] is True
    assert seen["pgo_profile"] == prof

    # Missing/corrupt --pgo-profile fails fast before clone() runs.
    bad = tmp_path / "bad.profdata"
    bad.write_bytes(b"not-a-valid-profdata-payload")
    monkeypatch.setattr(
        stage_upstream,
        "clone",
        lambda *_a: pytest.fail("clone must not run on invalid --pgo-profile"),
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "stage_upstream.py",
            "--tag",
            "159.0.8154.112-1.1",
            "--dir",
            str(dest),
            "--pgo-profile",
            str(bad),
        ],
    )
    with pytest.raises(SystemExit, match="valid LLVM indexed"):
        stage_upstream.main()


@pytest.mark.skipif(
    not (REAL_TREE_SRC / "chrome" / "build" / "win64.pgo.txt").is_file(),
    reason="read-only Chromium 159 tree not present on this machine",
)
def test_real_chromium_159_pgo_pins_and_sample_profdata_read_only():
    win64 = stage_upstream.read_expected_pgo_profile_name(REAL_TREE_SRC, "x64")
    assert win64.startswith("chrome-win64-") and win64.endswith(".profdata")
    arm64 = stage_upstream.read_expected_pgo_profile_name(REAL_TREE_SRC, "arm64")
    assert arm64.startswith("chrome-win-arm64-") and arm64.endswith(".profdata")

    # Validate any existing real .profdata in the read-only Chromium tree.
    profiles_dir = REAL_TREE_SRC / "chrome" / "build" / "pgo_profiles"
    real_files = sorted(profiles_dir.glob("*.profdata"))
    if real_files:
        assert (
            stage_upstream.validate_pgo_profile(real_files[0])
            == real_files[0].resolve()
        )


# -------------------------------------------------------- bump.py PGO & ARM64


def test_bump_args_gn_default_x64_and_arm64_and_pgo_rewriting(fake_ung, tmp_path):
    root, _src, find_spec = fake_ung
    text = (root / "build.py").read_text(encoding="utf-8")

    # Default x64 tarball keeps chrome_pgo_phase=0 and target_cpu="x64".
    default_gn = bump.append_bloat_trim_args(
        bump.args_gn_from_build_py(text, root, True, find_spec)
    )
    unchanged = bump.apply_pgo_and_arch_args(default_gn)
    assert unchanged == default_gn
    default_vals = bump.args_gn_values(unchanged)
    assert default_vals["target_cpu"] == '"x64"'
    assert default_vals["chrome_pgo_phase"] == "0"
    assert "pgo_data_path" not in default_vals

    # Opt-in --pgo rewrites chrome_pgo_phase=2 with no stale phase=0 and is idempotent.
    pgo_gn = bump.apply_pgo_and_arch_args(default_gn, pgo=True)
    pgo_vals = bump.args_gn_values(pgo_gn)
    assert pgo_vals["chrome_pgo_phase"] == "2"
    assert "chrome_pgo_phase=0" not in pgo_gn
    assert "pgo_data_path" not in pgo_vals
    assert bump.apply_pgo_and_arch_args(pgo_gn, pgo=True) == pgo_gn

    # Explicit --pgo-profile sets chrome_pgo_phase=2 and forward-slash pgo_data_path.
    local_prof = tmp_path / "custom.profdata"
    local_prof.write_bytes(make_profdata_bytes())
    prof_gn = bump.apply_pgo_and_arch_args(default_gn, pgo=True, pgo_profile=local_prof)
    prof_vals = bump.args_gn_values(prof_gn)
    assert prof_vals["chrome_pgo_phase"] == "2"
    assert prof_vals["pgo_data_path"] == f'"{local_prof.resolve().as_posix()}"'
    assert "\\" not in prof_vals["pgo_data_path"]

    # --no-pgo forces chrome_pgo_phase=0 and removes pgo_data_path.
    no_pgo_gn = bump.apply_pgo_and_arch_args(prof_gn, disable_pgo=True)
    no_pgo_vals = bump.args_gn_values(no_pgo_gn)
    assert no_pgo_vals["chrome_pgo_phase"] == "0"
    assert "pgo_data_path" not in no_pgo_vals

    # --arch arm64 rewrites target_cpu="arm64" with zero leftover target_cpu="x64"
    # (critical because ungoogled's package.py scans for target_cpu="x64" first).
    arm_from_build = bump.args_gn_from_build_py(
        text, root, True, find_spec, arch="arm64"
    )
    arm_gn = bump.apply_pgo_and_arch_args(
        bump.append_bloat_trim_args(arm_from_build), arch="arm64", pgo=True
    )
    assert 'target_cpu="arm64"' in arm_gn
    assert 'target_cpu="x64"' not in arm_gn
    arm_vals = bump.args_gn_values(arm_gn)
    assert arm_vals["target_cpu"] == '"arm64"'
    assert arm_vals["chrome_pgo_phase"] == "2"

    # Also rewrites spaced `target_cpu = "x64"` and appends when absent.
    spaced = bump.apply_pgo_and_arch_args('target_cpu = "x64"\n', arch="arm64")
    assert spaced.strip() == 'target_cpu="arm64"'
    appended = bump.apply_pgo_and_arch_args("is_official_build=true\n", arch="arm64")
    assert bump.args_gn_values(appended)["target_cpu"] == '"arm64"'


def test_bump_state_persistence_and_do_stage_and_do_args_integration(
    fake_ung, tmp_path, monkeypatch
):
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", "")
    root, src, find_spec = fake_ung
    (root / bump.STATE_DIR).mkdir()
    prev = tmp_path / "ung-prev"
    (prev / "build" / "src" / "out" / "Default").mkdir(parents=True)
    (prev / "build" / "src" / "out" / "Default" / "args.gn").write_text(
        "is_official_build=true\n", encoding="utf-8"
    )
    (src / "chrome" / "VERSION").write_text(
        "MAJOR=159\nMINOR=0\nBUILD=8154\nPATCH=112\n", encoding="utf-8"
    )

    # Seed valid arm64 PGO profile in the tree.
    arm_prof = (
        src
        / "chrome"
        / "build"
        / "pgo_profiles"
        / "chrome-win-arm64-8154-test.profdata"
    )
    arm_prof.write_bytes(make_profdata_bytes())

    state = bump.new_state(
        "159.0.8154.112-1.1",
        root,
        prev,
        "wave6/test",
        "tarball",
        arch="arm64",
        pgo=True,
    )
    state_path = root / bump.STATE_DIR / "state.json"
    bump.save_state(state_path, state)
    loaded = bump.load_state(state_path)
    assert loaded["arch"] == "arm64"
    assert loaded["pgo"] is True
    assert loaded["pgo_profile"] is None

    # do_stage forwards --arch arm64 and --pgo to stage_upstream.py.
    captured_cmds: list[list[str]] = []
    monkeypatch.setattr(stage_upstream, "add_rustc_dev", lambda _s: None)
    monkeypatch.setattr(stage_upstream, "write_minibranch", lambda _s: None)
    ns = types.SimpleNamespace(
        accept_args=True,
        seed_cache=None,
        no_seed_cache=True,
        arch=None,
        pgo=False,
        no_pgo=False,
        pgo_profile=None,
    )
    b = bump.Bump(root, loaded, ns)
    monkeypatch.setattr(
        b,
        "call",
        lambda cmd, _log, **_kw: captured_cmds.append([str(c) for c in cmd]) or 0,
    )
    b.do_stage()
    assert "--arch" in captured_cmds[0]
    assert captured_cmds[0][captured_cmds[0].index("--arch") + 1] == "arm64"
    assert "--pgo" in captured_cmds[0]

    # do_args writes target_cpu="arm64" and chrome_pgo_phase=2.
    orig_args_fn = bump.args_gn_from_build_py
    monkeypatch.setattr(
        bump,
        "args_gn_from_build_py",
        lambda text, r, tarball, arch=bump.DEFAULT_ARCH: orig_args_fn(
            text, r, tarball, find_spec, arch=arch
        ),
    )
    b.do_args()
    written = (src / "out" / "Default" / "args.gn").read_text(encoding="utf-8")
    vals = bump.args_gn_values(written)
    assert vals["target_cpu"] == '"arm64"'
    assert vals["chrome_pgo_phase"] == "2"
    assert "pgo_data_path" not in vals
    assert loaded["pgo_resolved_profile"] == str(arm_prof.resolve())

    # Corrupt profile fails do_args cleanly with NeedsHuman and does not write args.gn.
    (src / "out" / "Default" / "args.gn").unlink()
    arm_prof.write_bytes(b"corrupt")
    with pytest.raises(bump.NeedsHuman, match="PGO profile check failed"):
        b.do_args()
    assert not (src / "out" / "Default" / "args.gn").exists()

    # Explicit --pgo-profile passes --pgo-profile in do_stage and writes pgo_data_path.
    custom_prof = tmp_path / "explicit.profdata"
    custom_prof.write_bytes(make_profdata_bytes())
    ns_prof = types.SimpleNamespace(
        accept_args=True,
        seed_cache=None,
        no_seed_cache=True,
        arch=None,
        pgo=False,
        no_pgo=False,
        pgo_profile=str(custom_prof),
    )
    b_prof = bump.Bump(root, loaded, ns_prof)
    monkeypatch.setattr(
        b_prof,
        "call",
        lambda cmd, _log, **_kw: captured_cmds.append([str(c) for c in cmd]) or 0,
    )
    b_prof.do_stage()
    assert "--pgo-profile" in captured_cmds[-1]
    assert "--pgo" not in captured_cmds[-1]
    b_prof.do_args()
    prof_written = (src / "out" / "Default" / "args.gn").read_text(encoding="utf-8")
    prof_vals = bump.args_gn_values(prof_written)
    assert prof_vals["chrome_pgo_phase"] == "2"
    assert prof_vals["pgo_data_path"] == f'"{custom_prof.resolve().as_posix()}"'
    assert prof_vals["target_cpu"] == '"arm64"'


def test_bump_resolve_pgo_precedence_and_status_output(tmp_path, capsys):
    prof_a = tmp_path / "a.profdata"
    prof_b = tmp_path / "b.profdata"
    st = bump.new_state(
        "159.0.8154.112-1.1",
        tmp_path,
        tmp_path / "prev",
        "b",
        "tarball",
        arch="arm64",
        pgo=True,
        pgo_profile=prof_a,
    )
    assert bump.resolve_arch(types.SimpleNamespace(), st) == "arm64"
    assert bump.resolve_pgo_config(types.SimpleNamespace(), st) == (
        True,
        str(prof_a.resolve()),
    )
    assert bump.resolve_pgo_config(types.SimpleNamespace(no_pgo=True), st) == (
        False,
        None,
    )
    assert bump.resolve_pgo_config(
        types.SimpleNamespace(pgo_profile=str(prof_b)), st
    ) == (True, str(prof_b.resolve()))
    assert bump.resolve_pgo_config(types.SimpleNamespace(), None) == (False, None)

    bump.print_status(st, tmp_path)
    printed = capsys.readouterr().out
    assert "arch=arm64" in printed
    assert "pgo=on" in printed


def test_bump_cli_validation_for_pgo_and_arch(tmp_path):
    with pytest.raises(SystemExit) as exc1:
        bump.main(["--dir", str(tmp_path), "--pgo", "--no-pgo"])
    assert exc1.value.code == 2

    bad_prof = tmp_path / "corrupt.profdata"
    bad_prof.write_bytes(b"not-a-valid-profdata-payload")
    with pytest.raises(SystemExit, match="valid LLVM indexed"):
        bump.main(["--dir", str(tmp_path), "--pgo-profile", str(bad_prof)])

    with pytest.raises(SystemExit) as exc2:
        bump.main(["--dir", str(tmp_path), "--arch", "x86"])
    assert exc2.value.code == 2

    # Resuming an x64 bump with --arch arm64 is refused.
    root = tmp_path / "ung-existing"
    (root / bump.STATE_DIR).mkdir(parents=True)
    st = bump.new_state(
        "159.0.8154.112-1.1", root, tmp_path / "prev", "b", "tarball", arch="x64"
    )
    bump.save_state(root / bump.STATE_DIR / "state.json", st)
    with pytest.raises(SystemExit, match="configured for arch x64, not arm64"):
        bump.main(["--dir", str(root), "--branch", "b", "--arch", "arm64"])


# --------------------------------------------------- build_config.py ARM64


def test_build_config_resolves_x64_default_and_arm64_and_rejects_bad_arch(tmp_path):
    uv = tmp_path / "UPSTREAM_VERSION"
    uv.write_text("159.0.8154.112-1.1\n# tree E:\\ung-159-112\n", encoding="utf-8")
    header = tmp_path / "boring_release.h"
    header.write_text("inline constexpr int kBoringRelease = 6;\n", encoding="utf-8")

    x64 = build_config.resolve_config(
        uv, release_header=header, include_release_version=True
    )
    assert x64["TARGET_CPU"] == "x64"
    assert x64["BORING_ARCH"] == "x64"
    assert x64["PGO_TARGET"] == "win64"
    assert x64["PACKAGE_CPU_ARCH"] == "64bit"
    assert x64["RUST_TARGET"] == "x86_64-pc-windows-msvc"

    arm = build_config.resolve_config(
        uv, arch="arm64", release_header=header, include_release_version=True
    )
    assert arm["TARGET_CPU"] == "arm64"
    assert arm["BORING_ARCH"] == "arm64"
    assert arm["PGO_TARGET"] == "win-arm64"
    assert arm["PACKAGE_CPU_ARCH"] == "arm"
    assert arm["RUST_TARGET"] == "aarch64-pc-windows-msvc"

    # CLI JSON + GITHUB_ENV + GITHUB_OUTPUT emission for arm64.
    env_out = tmp_path / "env"
    gh_out = tmp_path / "gh_out"
    stdout = io.StringIO()
    with contextlib.redirect_stdout(stdout):
        rc = build_config.main(
            [
                "--upstream-version",
                str(uv),
                "--release-header",
                str(header),
                "--arch",
                "arm64",
                "--env-out",
                str(env_out),
                "--github-output",
                str(gh_out),
                "--json",
            ]
        )
    assert rc == 0
    parsed = json.loads(stdout.getvalue())
    assert parsed["TARGET_CPU"] == "arm64"
    assert parsed["PGO_TARGET"] == "win-arm64"
    assert "TARGET_CPU=arm64\n" in env_out.read_text(encoding="utf-8")
    assert "pgo_target=win-arm64\n" in gh_out.read_text(encoding="utf-8")

    # Unsafe / unsupported arch rejected cleanly.
    for bad in ("x86", "arm64 & calc", "../arm64"):
        with pytest.raises(build_config.ConfigError, match="unsupported arch"):
            build_config.resolve_config(uv, arch=bad)


# ------------------------------------------------ rename_release.py ARM64


def _make_pair(
    build_dir: Path, chromium: str, rev: str, arch: str
) -> tuple[Path, Path]:
    stem = f"ungoogled-chromium_{chromium}-{rev}"
    installer = build_dir / f"{stem}_installer_{arch}.exe"
    installer.write_bytes(f"installer-{arch}".encode("ascii"))
    zip_path = build_dir / f"{stem}_windows_{arch}.zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            f"{stem}_windows_{arch}/chrome.exe", f"chrome-{arch}".encode("ascii")
        )
        zf.writestr(f"{stem}_windows_{arch}/boring/easylist.txt", b"rules\n")
    return installer, zip_path


def test_rename_release_arm64_and_multi_arch_sums(tmp_path):
    build = tmp_path / "build"
    build.mkdir()
    out = tmp_path / "dist"
    ver = tmp_path / "VERSION"
    ver.write_text("MAJOR=159\nMINOR=0\nBUILD=8154\nPATCH=112\n", encoding="utf-8")
    hdr = tmp_path / "boring_release.h"
    hdr.write_text("inline constexpr int kBoringRelease = 6;\n", encoding="utf-8")

    assert rename_release.release_names("159.0.8154.112", 6, arch="arm64") == (
        "BoringBrowser_159.0.8154.112.6_installer_arm64.exe",
        "BoringBrowser_159.0.8154.112.6_windows_arm64.zip",
    )

    inst_x64, zip_x64 = _make_pair(build, "159.0.8154.112", "1.1", "x64")
    inst_arm, zip_arm = _make_pair(build, "159.0.8154.112", "1.1", "arm64")

    # Stage x64 first, then arm64 into the same release folder alongside _x64.
    env_file = tmp_path / "env"
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        rc_x64 = rename_release.main(
            [
                "--installer",
                str(inst_x64),
                "--zip",
                str(zip_x64),
                "--version-file",
                str(ver),
                "--release-header",
                str(hdr),
                "--out",
                str(out),
            ]
        )
        rc_arm = rename_release.main(
            [
                "--installer",
                str(inst_arm),
                "--zip",
                str(zip_arm),
                "--version-file",
                str(ver),
                "--release-header",
                str(hdr),
                "--out",
                str(out),
                "--arch",
                "arm64",
                "--env-out",
                str(env_file),
            ]
        )
    assert rc_x64 == 0
    assert rc_arm == 0

    arm_inst_out = out / "BoringBrowser_159.0.8154.112.6_installer_arm64.exe"
    arm_zip_out = out / "BoringBrowser_159.0.8154.112.6_windows_arm64.zip"
    assert arm_inst_out.read_bytes() == b"installer-arm64"
    with zipfile.ZipFile(arm_zip_out) as zf:
        expected_root = arm_zip_out.stem
        assert sorted(zf.namelist()) == [
            f"{expected_root}/boring/easylist.txt",
            f"{expected_root}/chrome.exe",
        ]
        assert zf.read(f"{expected_root}/chrome.exe") == b"chrome-arm64"

    # SHA256SUMS.txt covers all 4 files (x64 + arm64) accurately in sorted order.
    sums_lines = (out / "SHA256SUMS.txt").read_text(encoding="ascii").splitlines()
    assert len(sums_lines) == 4
    names_in_sums = []
    for line in sums_lines:
        digest, name = line.split("  ", 1)
        names_in_sums.append(name)
        assert rename_release.sha256_of(out / name) == digest
    assert names_in_sums == sorted(
        [
            "BoringBrowser_159.0.8154.112.6_installer_arm64.exe",
            "BoringBrowser_159.0.8154.112.6_installer_x64.exe",
            "BoringBrowser_159.0.8154.112.6_windows_arm64.zip",
            "BoringBrowser_159.0.8154.112.6_windows_x64.zip",
        ]
    )
    assert "RELEASE_ARCH=arm64\n" in env_file.read_text(encoding="ascii")

    # Re-running arm64 into the same folder is refused (no overwrite).
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        rc_dup = rename_release.main(
            [
                "--installer",
                str(inst_arm),
                "--zip",
                str(zip_arm),
                "--version-file",
                str(ver),
                "--release-header",
                str(hdr),
                "--out",
                str(out),
                "--arch",
                "arm64",
            ]
        )
    assert rc_dup == rename_release.CONFIG_ERROR
    assert "already there" in err.getvalue()

    # Clean single-arch arm64 folder writes only the 2 arm64 entries.
    solo = tmp_path / "dist-arm64-only"
    with contextlib.redirect_stdout(io.StringIO()):
        rc_solo = rename_release.main(
            [
                "--installer",
                str(inst_arm),
                "--zip",
                str(zip_arm),
                "--version-file",
                str(ver),
                "--release-header",
                str(hdr),
                "--out",
                str(solo),
                "--arch",
                "arm64",
            ]
        )
    assert rc_solo == 0
    solo_sums = (solo / "SHA256SUMS.txt").read_text(encoding="ascii").splitlines()
    assert len(solo_sums) == 2
    assert all("_arm64." in line for line in solo_sums)

    # Tampering an existing companion file prevents merging another arch into that folder.
    (solo / "BoringBrowser_159.0.8154.112.6_installer_arm64.exe").write_bytes(
        b"tampered"
    )
    err_tamper = io.StringIO()
    with contextlib.redirect_stderr(err_tamper):
        rc_tamper = rename_release.main(
            [
                "--installer",
                str(inst_x64),
                "--zip",
                str(zip_x64),
                "--version-file",
                str(ver),
                "--release-header",
                str(hdr),
                "--out",
                str(solo),
                "--arch",
                "x64",
            ]
        )
    assert rc_tamper == rename_release.CONFIG_ERROR
    assert "already there" in err_tamper.getvalue()

    # Mixing a different release version into an existing release folder is refused.
    hdr_other = tmp_path / "boring_release_other.h"
    hdr_other.write_text("inline constexpr int kBoringRelease = 7;\n", encoding="utf-8")
    err_ver = io.StringIO()
    with contextlib.redirect_stderr(err_ver):
        rc_ver = rename_release.main(
            [
                "--installer",
                str(inst_arm),
                "--zip",
                str(zip_arm),
                "--version-file",
                str(ver),
                "--release-header",
                str(hdr_other),
                "--out",
                str(out),
                "--arch",
                "arm64",
            ]
        )
    assert rc_ver == rename_release.CONFIG_ERROR
    assert "already there" in err_ver.getvalue()


def test_rename_release_rejects_arch_mismatch_and_mixed_pairs(tmp_path):
    build = tmp_path / "build"
    build.mkdir()
    ver = tmp_path / "VERSION"
    ver.write_text("MAJOR=159\nMINOR=0\nBUILD=8154\nPATCH=112\n", encoding="utf-8")
    hdr = tmp_path / "boring_release.h"
    hdr.write_text("inline constexpr int kBoringRelease = 6;\n", encoding="utf-8")

    inst_x64, zip_x64 = _make_pair(build, "159.0.8154.112", "1.1", "x64")
    inst_arm, zip_arm = _make_pair(build, "159.0.8154.112", "1.1", "arm64")

    # Passing arm64 files without --arch arm64 (default x64) is refused.
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        rc = rename_release.main(
            [
                "--installer",
                str(inst_arm),
                "--zip",
                str(zip_arm),
                "--version-file",
                str(ver),
                "--release-header",
                str(hdr),
                "--out",
                str(tmp_path / "out1"),
            ]
        )
    assert rc == rename_release.CONFIG_ERROR
    assert "--arch x64" in err.getvalue()

    # Mixing x64 installer with arm64 zip is refused.
    err2 = io.StringIO()
    with contextlib.redirect_stderr(err2):
        rc2 = rename_release.main(
            [
                "--installer",
                str(inst_x64),
                "--zip",
                str(zip_arm),
                "--version-file",
                str(ver),
                "--release-header",
                str(hdr),
                "--out",
                str(tmp_path / "out2"),
                "--arch",
                "arm64",
            ]
        )
    assert rc2 == rename_release.CONFIG_ERROR
    assert "is for x64" in err2.getvalue()


# ------------------------------------------ check_package.py PE machine check


def test_pe_machine_header_parsing_and_validation(tmp_path):
    x64_pe = make_pe_bytes(check_package.PE_MACHINE_AMD64)
    arm64_pe = make_pe_bytes(check_package.PE_MACHINE_ARM64)
    x86_pe = make_pe_bytes(0x014C)

    assert check_package.read_pe_machine_bytes(x64_pe) == (0x8664, None)
    assert check_package.read_pe_machine_bytes(arm64_pe) == (0xAA64, None)
    assert check_package.read_pe_machine_bytes(x86_pe) == (0x014C, None)

    assert check_package.pe_machine_problem(0x8664, None, "x64") is None
    assert check_package.pe_machine_problem(0xAA64, None, "arm64") is None
    assert "0x8664 (x64), expected 0xAA64 (arm64)" in (
        check_package.pe_machine_problem(0x8664, None, "arm64") or ""
    )
    assert "0xAA64 (arm64), expected 0x8664 (x64)" in (
        check_package.pe_machine_problem(0xAA64, None, "x64") or ""
    )

    # Non-seekable stream path works as well as seekable files.
    class NonSeekable(io.RawIOBase):
        def __init__(self, data: bytes):
            self._buf = io.BytesIO(data)

        def seekable(self) -> bool:
            return False

        def read(self, n: int = -1) -> bytes:
            return self._buf.read(n)

    assert check_package.read_pe_machine_stream(NonSeekable(arm64_pe)) == (0xAA64, None)

    # Corrupt PE headers are rejected cleanly.
    assert check_package.read_pe_machine_bytes(b"short")[0] is None
    assert check_package.read_pe_machine_bytes(b"NO" + b"\x00" * 128)[0] is None
    bad_pe_sig = bytearray(x64_pe)
    bad_pe_sig[0x80:0x84] = b"NOPE"
    assert check_package.read_pe_machine_bytes(bytes(bad_pe_sig))[0] is None
    huge_off = bytearray(0x40)
    huge_off[0:2] = b"MZ"
    struct.pack_into("<I", huge_off, 0x3C, 0xFFFFFFFF)
    assert check_package.read_pe_machine_stream(io.BytesIO(bytes(huge_off)))[0] is None

    # Real Windows Python binary parses cleanly when on Windows.
    if os.name == "nt":
        m, err = check_package.read_pe_machine_file(sys.executable)
        assert err is None
        assert m in (
            check_package.PE_MACHINE_AMD64,
            check_package.PE_MACHINE_ARM64,
            0x014C,
        )


def _write_pkg_zip(path: Path, top_folder: str, files: dict[str, bytes]) -> None:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for rel, content in files.items():
            zf.writestr(f"{top_folder}/{rel}", content)


def test_check_package_zip_and_dir_enforce_pe_machine_when_arch_given(tmp_path):
    # Complete ARM64 zip passes --arch arm64 and fails --arch x64.
    arm_files = make_valid_package_files(check_package.PE_MACHINE_ARM64)
    arm_zip = tmp_path / "BoringBrowser_159.0.8154.112.6_windows_arm64.zip"
    _write_pkg_zip(arm_zip, arm_zip.stem, arm_files)

    rep_ok = check_package.Report()
    check_package.check_contents_zip(str(arm_zip), rep_ok, arch="arm64")
    assert rep_ok.problems == [], rep_ok.problems
    assert any("0xAA64 (arm64) OK" in note for note in rep_ok.notes)

    rep_wrong = check_package.Report()
    check_package.check_contents_zip(str(arm_zip), rep_wrong, arch="x64")
    assert any("0xAA64 (arm64), expected 0x8664 (x64)" in p for p in rep_wrong.problems)
    assert any("file name says arm64" in p for p in rep_wrong.problems)

    # Stray x64 WinSparkle.dll inside an ARM64 package is caught immediately!
    mixed_files = dict(arm_files)
    mixed_files["WinSparkle.dll"] = make_pe_bytes(check_package.PE_MACHINE_AMD64)
    mixed_zip = tmp_path / "BoringBrowser_159.0.8154.112.6_windows_arm64_mixed.zip"
    _write_pkg_zip(mixed_zip, mixed_zip.stem, mixed_files)
    rep_mixed = check_package.Report()
    check_package.check_contents_zip(str(mixed_zip), rep_mixed, arch="arm64")
    assert len(rep_mixed.problems) == 1
    assert "WinSparkle.dll" in rep_mixed.problems[0]
    assert "0x8664 (x64), expected 0xAA64 (arm64)" in rep_mixed.problems[0]

    # Raw build directory check enforces PE machine when arch is given,
    # and skips PE check when arch is omitted (zero regression on dummy files).
    out_dir = tmp_path / "Default"
    for rel, content in arm_files.items():
        full = out_dir / rel
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_bytes(content)

    # Avoid slow PowerShell authenticode calls in offline unit test.
    orig_auth = check_package.authenticode_status
    check_package.authenticode_status = lambda _p: ("NotSigned", None)
    try:
        dir_ok = check_package.Report()
        check_package.check_dir(str(out_dir), dir_ok, arch="arm64")
        assert dir_ok.problems == [], dir_ok.problems

        dir_bad = check_package.Report()
        check_package.check_dir(str(out_dir), dir_bad, arch="x64")
        assert any(
            "chrome.exe" in p and "0xAA64 (arm64)" in p for p in dir_bad.problems
        )

        # Without --arch, non-PE stub bytes in chrome.exe do not trigger PE errors.
        (out_dir / "chrome.exe").write_bytes(b"stub-exe")
        dir_no_arch = check_package.Report()
        check_package.check_dir(str(out_dir), dir_no_arch)
        assert dir_no_arch.problems == [], dir_no_arch.problems
    finally:
        check_package.authenticode_status = orig_auth


def test_check_package_installer_and_cli_arch_flag(tmp_path, monkeypatch):
    # Installer PE header check runs directly on the installer executable.
    inst = tmp_path / "BoringBrowser_159.0.8154.112.6_installer_arm64.exe"
    inst.write_bytes(make_pe_bytes(check_package.PE_MACHINE_AMD64))
    monkeypatch.setattr(check_package, "file_version", lambda _p: "159.0.8154.112")
    monkeypatch.setattr(
        check_package, "authenticode_status", lambda _p: ("NotSigned", None)
    )
    monkeypatch.setattr(
        check_package, "find_installer_payload", lambda _p, _d: (None, "stubbed")
    )

    rep = check_package.Report()
    check_package.check_installer(str(inst), "159.0.8154.112", rep, arch="arm64")
    assert any("0x8664 (x64), expected 0xAA64 (arm64)" in p for p in rep.problems)

    # Matching ARM64 installer PE header passes the PE check (only stubbed payload fails).
    inst.write_bytes(make_pe_bytes(check_package.PE_MACHINE_ARM64))
    rep_arm_ok = check_package.Report()
    check_package.check_installer(str(inst), "159.0.8154.112", rep_arm_ok, arch="arm64")
    assert any("0xAA64 (arm64) OK" in note for note in rep_arm_ok.notes)
    assert not any("PE machine" in p for p in rep_arm_ok.problems)

    # CLI end-to-end check on valid x64 zip vs --arch x64, --arch arm64, and invalid arch.
    x64_zip = tmp_path / "BoringBrowser_159.0.8154.112.6_windows_x64.zip"
    _write_pkg_zip(
        x64_zip, x64_zip.stem, make_valid_package_files(check_package.PE_MACHINE_AMD64)
    )
    with contextlib.redirect_stdout(io.StringIO()):
        assert check_package.main(["--zip", str(x64_zip), "--arch", "x64"]) == 0
        assert check_package.main(["--zip", str(x64_zip), "--arch", "arm64"]) == 1
    with (
        pytest.raises(SystemExit) as bad_arch_exc,
        contextlib.redirect_stderr(io.StringIO()),
    ):
        check_package.main(["--zip", str(x64_zip), "--arch", "mips"])
    assert bad_arch_exc.value.code == 2
