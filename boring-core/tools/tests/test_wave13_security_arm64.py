#!/usr/bin/env python3
"""Offline tests for Wave 13 Track 13D: Fuzzing CI, SignPath two-pass, & ARM64.

Covers:
  - Go fuzz targets (sync-server/server/fuzz_test.go, sync-server/store/fuzz_test.go)
  - Rust FFI fuzz smoke suite (boring-core/rust/tests/ffi_fuzz_smoke.rs)
  - C++ standalone fuzz harnesses & runner (boring-core/tools/fuzz/**)
  - .github/workflows/fuzz.yml schema, safety, and target coverage
  - .github/workflows/release.yml SignPath two-pass gating + ARM64 arch support
  - docs/portfolio/SIGNING.md honest checklist & no pre-approval attribution
  - get_winsparkle.py --arch x64|arm64 extraction and missing-ARM64 failure
  - apply.py --arch x64|arm64 Rust cross-target & WinSparkle DLL staging
  - make_appcast.py --arch x64|arm64 sparkle:os + boring:sha256 attribute
  - make_winget.py --arm64-installer / --arm64-sha256 multi-arch manifests
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ElementTree
import zipfile
from pathlib import Path
from unittest import mock

import pytest
import yaml

TOOLS = Path(__file__).resolve().parents[1]
CORE = TOOLS.parent
REPO = CORE.parent
FUZZ_DIR = TOOLS / "fuzz"

for path in (str(TOOLS), str(FUZZ_DIR)):
    if path not in sys.path:
        sys.path.insert(0, path)

import apply  # noqa: E402
import get_winsparkle  # noqa: E402
import make_appcast  # noqa: E402
import make_winget  # noqa: E402
import run_fuzz  # noqa: E402

SPARKLE_NS = "{http://www.andymatuschak.org/xml-namespaces/sparkle}"
BORING_NS = f"{{{make_appcast.BORING_NS}}}"
EM_DASH_RE = re.compile(r"(?:\u2014|&mdash;|&#8212;|&#x2014;)", re.IGNORECASE)


def _make_winsparkle_zip(*, include_arm64: bool = True) -> bytes:
    buf = io.BytesIO()
    root = f"WinSparkle-{get_winsparkle.VERSION}/"
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(root + "x64/Release/WinSparkle.dll", b"MZ-X64-WINSPARKLE")
        if include_arm64:
            zf.writestr(root + "ARM64/Release/WinSparkle.dll", b"MZ-ARM64-WINSPARKLE")
        zf.writestr(root + "bin/winsparkle-tool.exe", b"MZ-WINSPARKLE-TOOL")
        zf.writestr(root + "COPYING", "MIT License\n")
        zf.writestr(root + "COPYING.expat", "Expat License\n")
    return buf.getvalue()


# ---------------------------------------------- 1. Go & Rust fuzz file contracts


def test_go_and_rust_fuzz_targets_exist_and_cover_required_entrypoints():
    server_fuzz = (REPO / "sync-server" / "server" / "fuzz_test.go").read_text(
        encoding="utf-8"
    )
    for fn in (
        "func FuzzParseBearerToken(",
        "func FuzzHandleCommandProtobuf(",
        "func FuzzChainIDValidation(",
    ):
        assert fn in server_fuzz

    store_fuzz = (REPO / "sync-server" / "store" / "fuzz_test.go").read_text(
        encoding="utf-8"
    )
    assert "func FuzzStorePutGetApply(" in store_fuzz

    rust_fuzz = (CORE / "rust" / "tests" / "ffi_fuzz_smoke.rs").read_text(
        encoding="utf-8"
    )
    for sym in (
        "boring_adblock_new",
        "boring_adblock_deserialize",
        "boring_adblock_check_rules",
        "boring_resources_new",
        "boring_adblock_check_request",
        "boring_adblock_url_cosmetic_resources",
        "boring_scamlist_new",
        "boring_scamlist_contains",
    ):
        assert sym in rust_fuzz


# ----------------------------------------- 2. C++ fuzz harnesses, runner & CI


def test_cpp_fuzz_harnesses_layout_and_no_markdown_files():
    assert FUZZ_DIR.is_dir()
    md_files = list(FUZZ_DIR.rglob("*.md"))
    assert md_files == [], f"pre-commit forbids non-allowlisted .md files: {md_files}"

    assert (FUZZ_DIR / "standalone_driver.h").is_file()
    expected_targets = {
        "archive_inspector": "InspectZipBytes",
        "folder_sync_crypto": "DecryptSnapshot",
        "startup_cache": "DeserializeScamHostIndex",
        "model_registry": "LoadCatalogJson",
        "session_snapshot": "ParseSessionSnapshot",
        "delta_patch": "ApplyDeltaBuffer",
        "container_proxy": "ParseContainerProxySpec",
        "binary_inspector": "InspectBinaryBytes",
        "profile_backup": "PreviewProfileBackup",
        "bookmarks_html": "ParseBookmarksHtml",
        "bitb_oauth": "AnalyzeOAuthAuthorizationUrl",
        "search_bangs": "ExpandBangInput",
        "workspace_export": "ImportWorkspaceJson",
        "link_unwrapper": "UnwrapUrl",
        "bookmark_hygiene": "CleanBookmarkTrackingParams",
        "named_sessions": "ParseNamedSessionsJson",
        "article_archiver": "SanitizeArticleHtml",
        "wallet_seed_guard": "AnalyzeWalletSeedSignal",
        "clickfix_v2": "ClassifyClickFixPage",
        "fingerprint_audit": "EvaluateFingerprintAudit",
        "panic_lockdown": "PlanPanicLockdown",
    }
    assert set(run_fuzz.TARGETS_BY_NAME) == set(expected_targets)

    for name, symbol in expected_targets.items():
        target = run_fuzz.TARGETS_BY_NAME[name]
        harness_path = CORE / target.harness
        assert harness_path.is_file(), f"missing {harness_path}"
        text = harness_path.read_text(encoding="utf-8")
        assert "LLVMFuzzerTestOneInput" in text
        assert "FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION" in text
        assert symbol in text
        assert not EM_DASH_RE.search(text)
        for src in target.sources:
            assert (CORE / src).is_file(), f"missing source {src}"


def test_run_fuzz_command_builders_and_cli_list(tmp_path):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = run_fuzz.main(["--list"])
    assert rc == 0
    listed = out.getvalue().strip().splitlines()
    assert listed == [t.name for t in run_fuzz.TARGETS]

    with pytest.raises(ValueError, match="unknown fuzz target"):
        run_fuzz.select_targets(["does_not_exist"])

    crypto = run_fuzz.TARGETS_BY_NAME["folder_sync_crypto"]
    out_bin = tmp_path / "fuzz_folder_sync_crypto"

    win_cmd = run_fuzz.build_compile_command(
        crypto, mode="standalone", compiler="clang-cl.exe", out_binary=out_bin
    )
    assert "/std:c++20" in win_cmd
    assert "/EHsc" in win_cmd
    assert "/D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH" in win_cmd
    assert "/DBORING_FOLDER_SYNC_STANDALONE" in win_cmd
    assert "bcrypt.lib" in win_cmd

    linux_cmd = run_fuzz.build_compile_command(
        crypto, mode="libfuzzer", compiler="clang++", out_binary=out_bin
    )
    assert "-std=c++20" in linux_cmd
    assert "-DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION" in linux_cmd
    assert "-fsanitize=fuzzer,address,undefined" in linux_cmd
    assert f"-I{run_fuzz.SHIMS_DIR}" in linux_cmd
    assert "-lcrypto" in linux_cmd

    run_libfuzzer = run_fuzz.build_run_command(
        out_bin, mode="libfuzzer", iters=100, max_total_time=30, max_len=65536
    )
    assert "-max_total_time=30" in run_libfuzzer
    assert "-max_len=65536" in run_libfuzzer

    run_standalone = run_fuzz.build_run_command(
        out_bin, mode="standalone", iters=250, max_total_time=30, max_len=65536
    )
    assert run_standalone == [str(out_bin), "--iters=250"]


def test_fuzz_workflow_yaml_triggers_permissions_and_runner_env_safety():
    wf_path = REPO / ".github" / "workflows" / "fuzz.yml"
    assert wf_path.is_file()
    raw = wf_path.read_text(encoding="utf-8")
    assert not EM_DASH_RE.search(raw)

    parsed = yaml.safe_load(raw)
    assert isinstance(parsed, dict)
    assert parsed.get("permissions") == {"contents": "read"}

    triggers = parsed.get(True) or parsed.get("on")
    assert isinstance(triggers, dict)
    assert "schedule" in triggers
    assert "workflow_dispatch" in triggers
    assert "pull_request" in triggers
    pr_paths = triggers["pull_request"]["paths"]
    assert "sync-server/**" in pr_paths
    assert "boring-core/rust/**" in pr_paths
    assert "boring-core/tools/fuzz/**" in pr_paths

    jobs = parsed["jobs"]
    assert {"cpp-libfuzzer", "go-fuzz", "rust-ffi-fuzz"}.issubset(jobs)
    for job_name, job in jobs.items():
        assert job["runs-on"] == "ubuntu-latest"
        job_env = job.get("env") or {}
        for key, val in job_env.items():
            assert "runner." not in str(val), (
                f"{job_name}.env.{key} must not reference runner.* context"
            )
        for step in job.get("steps", []):
            run_body = step.get("run")
            if isinstance(run_body, str):
                assert not re.search(r"\$\{\{\s*inputs\.", run_body), (
                    f"{job_name} run block must pass inputs via env:"
                )

    go_runs = "\n".join(
        step.get("run", "") for step in jobs["go-fuzz"]["steps"] if step.get("run")
    )
    for target in (
        "FuzzParseBearerToken",
        "FuzzHandleCommandProtobuf",
        "FuzzChainIDValidation",
        "FuzzStorePutGetApply",
    ):
        assert f"-fuzz=^{target}$" in go_runs

    cpp_runs = "\n".join(
        step.get("run", "")
        for step in jobs["cpp-libfuzzer"]["steps"]
        if step.get("run")
    )
    assert "boring-core/tools/fuzz/run_fuzz.py" in cpp_runs
    assert "--mode libfuzzer" in cpp_runs

    rust_runs = "\n".join(
        step.get("run", "")
        for step in jobs["rust-ffi-fuzz"]["steps"]
        if step.get("run")
    )
    assert "cargo test --locked --test ffi_fuzz_smoke" in rust_runs


# --------------------------------- 3. SignPath two-pass + ARM64 in release.yml


def test_release_workflow_signpath_two_pass_gating_and_arm64_support():
    wf_path = REPO / ".github" / "workflows" / "release.yml"
    raw = wf_path.read_text(encoding="utf-8")
    assert not EM_DASH_RE.search(raw)

    parsed = yaml.safe_load(raw)
    assert isinstance(parsed, dict)
    triggers = parsed.get(True) or parsed.get("on")
    inputs = triggers["workflow_dispatch"]["inputs"]
    assert "arch" in inputs
    assert inputs["arch"]["default"] == "x64"
    assert inputs["arch"]["options"] == ["x64", "arm64"]

    job = parsed["jobs"]["windows"]
    job_env = job.get("env") or {}
    for key, val in job_env.items():
        assert "runner." not in str(val), f"release.yml env.{key} must not use runner.*"
    assert (
        job_env.get("SIGNPATH_ORGANIZATION_ID")
        == "${{ vars.SIGNPATH_ORGANIZATION_ID }}"
    )
    assert job_env.get("SIGNPATH_API_TOKEN") == "${{ secrets.SIGNPATH_API_TOKEN }}"
    assert (
        job_env.get("BORING_SIGN_THUMBPRINT") == "${{ secrets.BORING_SIGN_THUMBPRINT }}"
    )

    steps = job["steps"]
    by_name = {s["name"]: s for s in steps if "name" in s}

    # ARM64 forwarding across build_config, get_winsparkle, apply, package,
    # rename_release, check_package, make_appcast, and vcvars selection.
    assert "INPUT_ARCH: ${{ inputs.arch }}" in raw
    assert "vcvarsamd64_arm64.bat" in raw
    assert "vcvars64.bat" in raw
    assert '--arch "%TARGET_CPU%"' in raw
    assert "--arch $env:TARGET_CPU" in raw
    assert '--cpu-arch "%PACKAGE_CPU_ARCH%"' in raw
    assert "check_package.py" in raw
    assert "target_cpu = $env:TARGET_CPU" in raw
    assert "target_cpu = 'x64'" not in raw
    assert 'target_cpu\\s*=\\s*"x64"' not in raw
    assert "Attest SLSA build provenance (ARM64)" in by_name

    # SignPath two-pass steps strictly gated & mutually exclusive with local thumbprint.
    sp_inner = by_name["Sign inner binaries with SignPath"]
    sp_outer = by_name["Sign installer with SignPath"]
    for step, expected_slug in (
        (sp_inner, "boring-inner-binaries"),
        (sp_outer, "boring-installer"),
    ):
        assert re.fullmatch(
            r"signpath/github-action-submit-signing-request@[0-9a-f]{40}",
            step["uses"],
        ), f"SignPath action must be pinned to 40-hex commit SHA: {step['uses']}"
        cond = step["if"]
        assert "vars.SIGNPATH_ORGANIZATION_ID != ''" in cond
        assert "env.SIGNPATH_API_TOKEN != ''" in cond
        assert "env.BORING_SIGN_THUMBPRINT == ''" in cond
        with_cfg = step["with"]
        assert with_cfg["artifact-configuration-slug"] == expected_slug
        assert with_cfg["signing-policy-slug"] == "release-signing"
        assert with_cfg["wait-for-completion"] is True

    # Local cert path remains mutually exclusive and intact.
    local_inner = by_name["Sign the browser files"]
    local_outer = by_name["Sign the installer"]
    for step in (local_inner, local_outer):
        assert "env.BORING_SIGN_THUMBPRINT != ''" in step["if"]
        assert "vars.SIGNPATH_ORGANIZATION_ID" in step["if"]

    # Strict ordering: Pass 1 -> verify -> repack -> package -> Pass 2 -> verify -> rename -> check_package -> appcast -> attest.
    order = [
        "Stage inner binaries archive for SignPath",
        "Sign inner binaries with SignPath",
        "Extract and verify SignPath inner binaries",
        "Repack the installer around the signed files",
        "Package",
        "Sign installer with SignPath",
        "Replace installer with SignPath signed output",
        "Check the signatures",
        "Name the release files and write the checksums",
        "Check the packaged release artifacts",
        "Sign the update and write the feed",
        "Attest SLSA build provenance",
        "Make the draft release",
    ]
    indices = [steps.index(by_name[name]) for name in order]
    assert indices == sorted(indices), f"unexpected release.yml step ordering: {order}"

    # Ensure no run block interpolates ${{ inputs.* }} directly.
    for step in steps:
        run_body = step.get("run")
        if isinstance(run_body, str):
            assert not re.search(r"\$\{\{\s*inputs\.", run_body), (
                f"Step {step.get('name')!r} must pass inputs via env:"
            )


def test_signing_doc_updates_checklist_without_premature_attribution():
    signing_md = (REPO / "docs" / "portfolio" / "SIGNING.md").read_text(
        encoding="utf-8"
    )
    assert not EM_DASH_RE.search(signing_md)
    assert "Status: **Not yet code signed.**" in signing_md
    assert "- [x] **Build provenance & CI traceability:**" in signing_md
    assert "- [x] **SignPath two-pass signing workflow integration" in signing_md
    assert "boring-inner-binaries" in signing_md
    assert "boring-installer" in signing_md
    # Must NOT publish pre-approval SignPath Foundation attribution anywhere.
    assert "Free code signing provided by SignPath.io" not in signing_md
    assert "certificate by SignPath Foundation" not in signing_md


# ------------------------------------------- 4. get_winsparkle.py ARM64 tests


def test_get_winsparkle_extracts_x64_and_arm64_and_refuses_missing_arm64(tmp_path):
    full_zip = _make_winsparkle_zip(include_arm64=True)

    x64_out = get_winsparkle.extract_winsparkle(
        full_zip, out_dir=str(tmp_path), arch="x64"
    )
    assert Path(x64_out["dll"]) == tmp_path / "x64" / "WinSparkle.dll"
    assert (tmp_path / "x64" / "WinSparkle.dll").read_bytes() == b"MZ-X64-WINSPARKLE"
    assert (tmp_path / "WinSparkle.dll").read_bytes() == b"MZ-X64-WINSPARKLE"
    assert (tmp_path / "winsparkle-tool.exe").read_bytes() == b"MZ-WINSPARKLE-TOOL"
    assert "WinSparkle" in (tmp_path / "NOTICES-WinSparkle.txt").read_text(
        encoding="utf-8"
    )

    arm_out = get_winsparkle.extract_winsparkle(
        full_zip, out_dir=str(tmp_path), arch="arm64"
    )
    assert Path(arm_out["dll"]) == tmp_path / "arm64" / "WinSparkle.dll"
    assert (
        tmp_path / "arm64" / "WinSparkle.dll"
    ).read_bytes() == b"MZ-ARM64-WINSPARKLE"
    # Extracting arm64 must never clobber the legacy flat x64 WinSparkle.dll.
    assert (tmp_path / "WinSparkle.dll").read_bytes() == b"MZ-X64-WINSPARKLE"

    # Missing ARM64 DLL in zip must raise a clear error instead of falling back to x64.
    no_arm_zip = _make_winsparkle_zip(include_arm64=False)
    with pytest.raises(
        get_winsparkle.WinSparkleError, match="ARM64/Release/WinSparkle.dll"
    ):
        get_winsparkle.extract_winsparkle(
            no_arm_zip, out_dir=str(tmp_path / "no_arm"), arch="arm64"
        )

    # Unsupported arch rejected.
    with pytest.raises(get_winsparkle.WinSparkleError, match="unsupported arch"):
        get_winsparkle.normalize_arch("x86")


# ---------------------------------------------------- 5. apply.py ARM64 tests


def test_apply_arm64_rust_target_and_winsparkle_staging(tmp_path, monkeypatch):
    rust_dir = tmp_path / "rust"
    (rust_dir / "src").mkdir(parents=True)
    (rust_dir / "Cargo.toml").write_text(
        "[package]\nname='adblock'\n", encoding="utf-8"
    )
    (rust_dir / "Cargo.lock").write_text("# lock\n", encoding="utf-8")
    (rust_dir / "src" / "lib.rs").write_text("pub fn x() {}\n", encoding="utf-8")

    monkeypatch.delenv("CARGO_TARGET_DIR", raising=False)
    assert apply.rust_release_dir(str(rust_dir), arch="x64") == os.path.join(
        str(rust_dir), "target", "release"
    )
    assert apply.rust_release_dir(str(rust_dir), arch="arm64") == os.path.join(
        str(rust_dir), "target", "aarch64-pc-windows-msvc", "release"
    )

    recorded_cmds: list[list[str]] = []

    def fake_cargo(cmd, cwd=None):
        recorded_cmds.append(list(cmd))
        arch_arg = "arm64" if "aarch64-pc-windows-msvc" in cmd else "x64"
        out_dir = Path(apply.rust_release_dir(cwd, arch=arch_arg))
        out_dir.mkdir(parents=True, exist_ok=True)
        for rel in apply.RUST_ARTIFACTS:
            (out_dir / os.path.basename(rel)).write_bytes(
                f"RUST-{arch_arg}".encode("ascii")
            )
        return subprocess.CompletedProcess(cmd, 0)

    with (
        mock.patch.object(apply.subprocess, "run", side_effect=fake_cargo),
        contextlib.redirect_stdout(io.StringIO()),
    ):
        assert apply.build_rust(str(tmp_path), rust_dir=str(rust_dir), arch="arm64")
        assert recorded_cmds[-1] == [
            "cargo",
            "build",
            "--release",
            "--target",
            "aarch64-pc-windows-msvc",
        ]
        # Second arm64 build with unchanged inputs is skipped.
        assert not apply.build_rust(str(tmp_path), rust_dir=str(rust_dir), arch="arm64")
        assert len(recorded_cmds) == 1

        # x64 build uses host target independently and is not confused by arm64 stamp.
        assert apply.build_rust(str(tmp_path), rust_dir=str(rust_dir), arch="x64")
        assert recorded_cmds[-1] == ["cargo", "build", "--release"]

    # WinSparkle DLL resolution: arm64 never falls back to x64; x64 accepts arch or flat.
    ws_dir = tmp_path / "winsparkle"
    ws_dir.mkdir()
    (ws_dir / "WinSparkle.dll").write_bytes(b"FLAT-X64")
    assert apply.winsparkle_dll_source("x64", str(ws_dir)) == str(
        ws_dir / "WinSparkle.dll"
    )
    assert apply.winsparkle_dll_source("arm64", str(ws_dir)) == str(
        ws_dir / "arm64" / "WinSparkle.dll"
    )
    (ws_dir / "x64").mkdir()
    (ws_dir / "x64" / "WinSparkle.dll").write_bytes(b"SUB-X64")
    (ws_dir / "arm64").mkdir()
    (ws_dir / "arm64" / "WinSparkle.dll").write_bytes(b"SUB-ARM64")
    assert apply.winsparkle_dll_source("x64", str(ws_dir)) == str(
        ws_dir / "x64" / "WinSparkle.dll"
    )
    assert apply.winsparkle_dll_source("arm64", str(ws_dir)) == str(
        ws_dir / "arm64" / "WinSparkle.dll"
    )


def test_apply_main_arm64_stages_arm64_winsparkle_and_rust_into_tree(
    tmp_path, monkeypatch
):
    fake_repo = tmp_path / "repo"
    fake_repo.mkdir()
    fake_core = fake_repo / "boring-core"
    (fake_repo / "LICENSE").write_bytes(b"MIT")
    (fake_core / "components" / "boring" / "core").mkdir(parents=True)
    (fake_core / "components" / "boring" / "core" / "marker.h").write_text(
        "// ok\n", encoding="utf-8"
    )
    ws_dir = fake_core / "third_party" / "winsparkle"
    (ws_dir / "x64").mkdir(parents=True)
    (ws_dir / "arm64").mkdir(parents=True)
    (ws_dir / "x64" / "WinSparkle.dll").write_bytes(b"X64-WS")
    (ws_dir / "arm64" / "WinSparkle.dll").write_bytes(b"ARM64-WS")
    (ws_dir / "NOTICES-WinSparkle.txt").write_bytes(b"NOTICES")

    arm_rust_out = fake_core / "rust" / "target" / "aarch64-pc-windows-msvc" / "release"
    arm_rust_out.mkdir(parents=True)
    (arm_rust_out / "boring_adblock.dll").write_bytes(b"ARM64-ADBLOCK-DLL")
    (arm_rust_out / "boring_adblock.dll.lib").write_bytes(b"ARM64-ADBLOCK-LIB")

    fake_src = tmp_path / "tree" / "build" / "src"
    (fake_src / "out" / "Default").mkdir(parents=True)

    monkeypatch.delenv("CARGO_TARGET_DIR", raising=False)
    monkeypatch.setattr(apply, "CORE", str(fake_core))
    monkeypatch.setattr(apply, "WINSPARKLE", str(ws_dir))
    monkeypatch.setattr(
        apply,
        "GENERATED",
        {
            os.path.join("notices", "LICENSE-BoringBrowser.txt"): str(
                fake_repo / "LICENSE"
            ),
            apply.WINSPARKLE_DLL_REL: str(ws_dir / "WinSparkle.dll"),
            os.path.join("update", "lib", "NOTICES-WinSparkle.txt"): str(
                ws_dir / "NOTICES-WinSparkle.txt"
            ),
            **{
                rel: str(
                    fake_core / "rust" / "target" / "release" / os.path.basename(rel)
                )
                for rel in apply.RUST_ARTIFACTS
            },
        },
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "apply.py",
            "--src",
            str(fake_src),
            "--arch",
            "arm64",
            "--no-rust",
            "--no-patches",
        ],
    )
    with contextlib.redirect_stdout(io.StringIO()):
        apply.main()

    assert (
        fake_src / "components" / "boring" / "update" / "lib" / "WinSparkle.dll"
    ).read_bytes() == b"ARM64-WS"
    assert (
        fake_src / "components" / "boring" / "adblock" / "lib" / "boring_adblock.dll"
    ).read_bytes() == b"ARM64-ADBLOCK-DLL"
    assert (
        fake_src
        / "components"
        / "boring"
        / "adblock"
        / "lib"
        / "boring_adblock.dll.lib"
    ).read_bytes() == b"ARM64-ADBLOCK-LIB"

    # Missing arm64/WinSparkle.dll fails clearly instead of falling back to x64.
    (ws_dir / "arm64" / "WinSparkle.dll").unlink()
    with (
        pytest.raises(SystemExit, match="get_winsparkle.py --arch arm64"),
        contextlib.redirect_stdout(io.StringIO()),
    ):
        apply.main()


# --------------------------------------------- 6. make_appcast.py ARM64+SHA256


@pytest.mark.parametrize(
    ("arch_args", "expected_os"),
    [
        ([], "windows"),
        (["--arch", "x64"], "windows-x64"),
        (["--arch", "arm64"], "windows-arm64"),
    ],
)
def test_make_appcast_emits_arch_os_and_boring_sha256(tmp_path, arch_args, expected_os):
    payload = b"signed-installer-bytes-wave13d"
    installer = tmp_path / "BoringBrowser_159.0.8154.112.1_installer.exe"
    installer.write_bytes(payload)
    expected_sha = hashlib.sha256(payload).hexdigest()
    out_xml = tmp_path / "appcast.xml"

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        rc = make_appcast.main(
            [
                "--installer",
                str(installer),
                "--version",
                "159.0.8154.112",
                "--release",
                "1",
                "--base-url",
                "https://github.com/JD-D3V/boring-web-browser/releases/download/v159.0.8154.112.1",
                "--feed-url",
                "https://jd-d3v.github.io/boring-web-browser/appcast.xml",
                "--out",
                str(out_xml),
                *arch_args,
            ]
        )
    assert rc == 0, buf.getvalue()
    raw = out_xml.read_text(encoding="utf-8")
    assert f'boring:sha256="{expected_sha}"' in raw
    assert f'sparkle:os="{expected_os}"' in raw

    root = ElementTree.fromstring(raw)
    enclosure = root.find("./channel/item/enclosure")
    assert enclosure is not None
    assert enclosure.get(SPARKLE_NS + "os") == expected_os
    assert enclosure.get(BORING_NS + "sha256") == expected_sha
    assert enclosure.get(SPARKLE_NS + "version") == "159.0.8154.112.1"


# ----------------------------------------------- 7. make_winget.py multi-arch


def test_make_winget_emits_dual_x64_and_arm64_installers_and_validates(tmp_path):
    manifests = tmp_path / "manifests"
    package = manifests / "j" / "JD-D3V" / "BoringBrowser"
    template = make_winget.newest_manifest_dir(
        REPO / "packaging" / "winget" / "manifests" / "j" / "JD-D3V" / "BoringBrowser"
    )
    shutil.copytree(template, package / template.name)

    ver = "160.0.8200.10.1"
    release = tmp_path / "release"
    release.mkdir()
    x64_name = f"BoringBrowser_{ver}_installer_x64.exe"
    arm64_name = f"BoringBrowser_{ver}_installer_arm64.exe"
    x64_bytes = b"fake-x64-installer"
    arm64_bytes = b"fake-arm64-installer"
    x64_sha = hashlib.sha256(x64_bytes).hexdigest()
    arm64_sha = hashlib.sha256(arm64_bytes).hexdigest()
    (release / x64_name).write_bytes(x64_bytes)
    (release / arm64_name).write_bytes(arm64_bytes)
    (release / "SHA256SUMS.txt").write_text(
        f"{x64_sha}  {x64_name}\n{arm64_sha}  {arm64_name}\n",
        encoding="utf-8",
    )

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        rc = make_winget.main(
            [
                "--manifests",
                str(manifests),
                "--release-dir",
                str(release),
                "--arm64-installer",
                str(release / arm64_name),
                "--release-date",
                "2026-12-22",
            ]
        )
    assert rc == 0, buf.getvalue()

    inst_path = package / ver / "JD-D3V.BoringBrowser.installer.yaml"
    inst_text = inst_path.read_text(encoding="utf-8")
    assert "# Per-user install" in inst_text
    doc = yaml.safe_load(inst_text)
    assert doc["PackageVersion"] == ver
    installers = doc["Installers"]
    assert len(installers) == 2
    assert installers[0]["Architecture"] == "x64"
    assert installers[0]["InstallerUrl"].endswith(f"/v{ver}/{x64_name}")
    assert installers[0]["InstallerSha256"] == x64_sha.upper()
    assert installers[1]["Architecture"] == "arm64"
    assert installers[1]["InstallerUrl"].endswith(f"/v{ver}/{arm64_name}")
    assert installers[1]["InstallerSha256"] == arm64_sha.upper()

    # Idempotent when re-run against the already dual-arch manifest directory.
    buf2 = io.StringIO()
    with contextlib.redirect_stdout(buf2), contextlib.redirect_stderr(buf2):
        rc2 = make_winget.main(
            [
                "--manifests",
                str(manifests),
                "--release-dir",
                str(release),
                "--arm64-installer",
                str(release / arm64_name),
                "--release-date",
                "2026-12-22",
            ]
        )
    assert rc2 == 0, buf2.getvalue()
    assert inst_path.read_text(encoding="utf-8") == inst_text

    # Tampered SHA256SUMS.txt for arm64 is rejected cleanly.
    (release / "SHA256SUMS.txt").write_text(
        f"{x64_sha}  {x64_name}\n{'0' * 64}  {arm64_name}\n",
        encoding="utf-8",
    )
    buf3 = io.StringIO()
    with contextlib.redirect_stdout(buf3), contextlib.redirect_stderr(buf3):
        rc3 = make_winget.main(
            [
                "--manifests",
                str(manifests),
                "--release-dir",
                str(release),
                "--arm64-installer",
                str(release / arm64_name),
            ]
        )
    assert rc3 != 0

    # Wrong version in --arm64-installer is rejected cleanly.
    wrong_arm = tmp_path / "BoringBrowser_160.0.8200.99.1_installer_arm64.exe"
    wrong_arm.write_bytes(b"wrong-ver")
    buf4 = io.StringIO()
    with contextlib.redirect_stdout(buf4), contextlib.redirect_stderr(buf4):
        rc4 = make_winget.main(
            [
                "--manifests",
                str(manifests),
                "--version",
                ver,
                "--sha256",
                x64_sha,
                "--arm64-installer",
                str(wrong_arm),
            ]
        )
    assert rc4 != 0

    # Explicit --arm64-sha256 works, and conflicting --arm64-installer + --arm64-sha256 fails.
    buf5 = io.StringIO()
    with contextlib.redirect_stdout(buf5), contextlib.redirect_stderr(buf5):
        rc5 = make_winget.main(
            [
                "--manifests",
                str(manifests),
                "--version",
                ver,
                "--sha256",
                x64_sha,
                "--arm64-sha256",
                arm64_sha,
            ]
        )
    assert rc5 == 0, buf5.getvalue()
    doc5 = yaml.safe_load(inst_path.read_text(encoding="utf-8"))
    assert [entry["Architecture"] for entry in doc5["Installers"]] == ["x64", "arm64"]
    assert doc5["Installers"][1]["InstallerSha256"] == arm64_sha.upper()

    (release / "SHA256SUMS.txt").write_text(
        f"{x64_sha}  {x64_name}\n{arm64_sha}  {arm64_name}\n",
        encoding="utf-8",
    )
    buf6 = io.StringIO()
    with contextlib.redirect_stdout(buf6), contextlib.redirect_stderr(buf6):
        rc6 = make_winget.main(
            [
                "--manifests",
                str(manifests),
                "--release-dir",
                str(release),
                "--arm64-installer",
                str(release / arm64_name),
                "--arm64-sha256",
                "f" * 64,
            ]
        )
    assert rc6 != 0
