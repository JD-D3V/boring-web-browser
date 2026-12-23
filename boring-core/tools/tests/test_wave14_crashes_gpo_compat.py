#!/usr/bin/env python3
"""Offline unit, C++20 runtime probe, ADMX, DOM, and Chromium-159 compile tests
for Wave 14 Track 14D:
  - Local privacy-safe crash inspector (chrome://boring-crashes)
  - Enforced Windows Enterprise GPO/ADMX templates + BoringPolicyPrefStore
  - Headless WebRTC loopback & GPU video-decode compat verification

100% offline: never opens visible browser windows, never makes external network
calls, and accesses E:\\ung-159-112 strictly read-only when present.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
REPO = CORE.parent
BORING = CORE / "components" / "boring"
PATCHES = CORE / "patches"
PATCHES_159 = PATCHES / "159"

if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import check_compile  # noqa: E402
import check_connections  # noqa: E402
import patch_budget  # noqa: E402
import validate_admx  # noqa: E402

CRASHES_DIR = BORING / "crashes"
MINIDUMP_H = CRASHES_DIR / "minidump_inspector.h"
MINIDUMP_CC = CRASHES_DIR / "minidump_inspector.cc"
CRASHES_UI_H = CRASHES_DIR / "crashes_ui.h"
CRASHES_UI_CC = CRASHES_DIR / "crashes_ui.cc"
CRASHES_GN = CRASHES_DIR / "BUILD.gn"

POLICY_DIR = BORING / "policy"
POLICY_MAP_H = POLICY_DIR / "policy_mapping.h"
POLICY_MAP_CC = POLICY_DIR / "policy_mapping.cc"
POLICY_STORE_H = POLICY_DIR / "boring_policy_pref_store.h"
POLICY_STORE_CC = POLICY_DIR / "boring_policy_pref_store.cc"
POLICY_GN = POLICY_DIR / "BUILD.gn"

SESSION_GUARD_DIR = BORING / "session_guard"
ADMX_PATH = REPO / "packaging" / "enterprise" / "boring-browser.admx"
ADML_PATH = REPO / "packaging" / "enterprise" / "en-US" / "boring-browser.adml"

AI_WEBUI_PATCH = PATCHES_159 / "ai-webui-config.patch"
PREFS_PATCH = PATCHES_159 / "chrome-browser-prefs.patch"
BRANDING_PATCH = PATCHES / "branding-resources.patch"

OWNED_FILES = (
    MINIDUMP_H,
    MINIDUMP_CC,
    CRASHES_UI_H,
    CRASHES_UI_CC,
    CRASHES_GN,
    POLICY_MAP_H,
    POLICY_MAP_CC,
    POLICY_STORE_H,
    POLICY_STORE_CC,
    POLICY_GN,
    ADMX_PATH,
    ADML_PATH,
    TOOLS / "validate_admx.py",
    TOOLS / "compat_matrix.py",
    AI_WEBUI_PATCH,
    PREFS_PATCH,
    BRANDING_PATCH,
)

CHROMIUM_159_SRC = Path(r"E:\ung-159-112\build\src")
CHROMIUM_159_OUT = CHROMIUM_159_SRC / "out" / "Default"
CHROMIUM_159_FALLBACK_GEN = Path(r"E:\ung-159-58\build\src\out\Default\gen")
CHROMIUM_159_CLANG_CL = (
    CHROMIUM_159_SRC
    / "third_party"
    / "llvm-build"
    / "Release+Asserts"
    / "bin"
    / "clang-cl.exe"
)
CHROMIUM_159_CLANGPP = (
    CHROMIUM_159_SRC
    / "third_party"
    / "llvm-build"
    / "Release+Asserts"
    / "bin"
    / "clang++.exe"
)

EM_DASH_RE = re.compile(r"(?:\u2014|&mdash;|&#8212;|&#x2014;|\\u2014)", re.IGNORECASE)
FORBIDDEN_WORD_RE = re.compile(r"\bsenior\b", re.IGNORECASE)


def make_temp_dir(prefix: str = "boring-w14d-") -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix=prefix, dir=base)


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def find_standalone_cpp_compiler() -> tuple[str, Path] | None:
    if CHROMIUM_159_CLANG_CL.is_file():
        return ("clang-cl", CHROMIUM_159_CLANG_CL)
    for name in ("clang-cl", "clang++", "g++"):
        found = shutil.which(name)
        if found:
            return (name, Path(found))
    if CHROMIUM_159_CLANGPP.is_file():
        return ("clang++", CHROMIUM_159_CLANGPP)
    return None


def find_chromium_159_gen_dir() -> Path | None:
    primary = CHROMIUM_159_OUT / "gen"
    if (primary / "base" / "debug" / "debugging_buildflags.h").is_file():
        return None
    if (
        CHROMIUM_159_FALLBACK_GEN / "base" / "debug" / "debugging_buildflags.h"
    ).is_file():
        return CHROMIUM_159_FALLBACK_GEN
    return None


def compile_with_chromium_159(
    src: Path, like_obj: str
) -> subprocess.CompletedProcess[str]:
    ninja_file = CHROMIUM_159_OUT / "build.ninja"
    if not ninja_file.is_file() or not CHROMIUM_159_CLANG_CL.is_file():
        raise unittest.SkipTest("Read-only Chromium 159 build tree not present")

    base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, like_obj)
    cmd = check_compile.retarget(base_cmd, src.resolve(), None)
    if (
        cmd[0].lower().endswith(("ninja", "ninja.exe")) or cmd[1:3] == ["-t", "msvc"]
    ) and "--" in cmd:
        cmd = cmd[cmd.index("--") + 1 :]
    cmd[0] = str(CHROMIUM_159_CLANG_CL)

    gen_dir = find_chromium_159_gen_dir()
    if gen_dir is not None:
        remapped: list[str] = []
        for arg in cmd:
            if arg in ("-Igen", "/Igen"):
                remapped.append(f"-I{gen_dir.as_posix()}")
            elif arg.startswith(("-Igen/", "/Igen/")):
                remapped.append(f"-I{(gen_dir / arg[6:]).as_posix()}")
            else:
                remapped.append(arg)
        cmd = remapped

    overlay_flags = [
        f"-I{(CORE / 'chromium_src').as_posix()}",
        f"-I{CORE.as_posix()}",
        "/Zs",
        "/WX",
    ]
    cmd = [cmd[0], *overlay_flags, *cmd[1:]]
    return subprocess.run(
        cmd,
        cwd=CHROMIUM_159_OUT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )


def build_and_run_cpp20_probe(
    probe_source: str, extra_sources: list[Path], exe_stem: str
) -> subprocess.CompletedProcess[str]:
    comp = find_standalone_cpp_compiler()
    if comp is None:
        raise unittest.SkipTest("No C++20 compiler available for standalone probe")
    kind, compiler_path = comp

    with make_temp_dir(f"boring-{exe_stem}-") as tmp:
        tmp_path = Path(tmp)
        probe_cc = tmp_path / f"{exe_stem}.cc"
        probe_cc.write_text(probe_source, encoding="utf-8")
        exe_path = tmp_path / (f"{exe_stem}.exe" if os.name == "nt" else exe_stem)

        srcs = [str(probe_cc), *(str(s) for s in extra_sources)]
        if kind == "clang-cl":
            # Pull MSVC/WinSDK include + lib paths from Chromium's build.ninja
            # toolchain environment if clang-cl is invoked directly without vcvars.
            cmd = [
                str(compiler_path),
                "/std:c++20",
                "/EHsc",
                "/W4",
                "/WX",
                f"/I{CORE}",
                *srcs,
                f"/Fe:{exe_path}",
            ]
            # Locate MSVC + Windows SDK dirs on Windows when not in a VS prompt.
            env = os.environ.copy()
            env_file = CHROMIUM_159_OUT / "environment.x64"
            if env_file.is_file():
                for chunk in env_file.read_bytes().split(b"\x00"):
                    if b"=" in chunk:
                        k_b, v_b = chunk.split(b"=", 1)
                        k = k_b.decode("utf-8", errors="ignore")
                        v = v_b.decode("utf-8", errors="ignore")
                        if k.upper() in ("INCLUDE", "LIB", "LIBPATH", "PATH"):
                            env[k] = v
            res = subprocess.run(
                cmd,
                cwd=tmp_path,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
        else:
            cmd = [
                str(compiler_path),
                "-std=c++20",
                "-Wall",
                "-Wextra",
                "-Werror",
                f"-I{CORE}",
                *srcs,
                "-o",
                str(exe_path),
            ]
            res = subprocess.run(
                cmd,
                cwd=tmp_path,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )

        if res.returncode != 0:
            raise AssertionError(
                f"Standalone C++20 probe compile failed ({exe_stem}):\n"
                f"CMD: {cmd}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
            )

        return subprocess.run(
            [str(exe_path)],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )


class Wave14DHygieneAndBudgetTest(unittest.TestCase):
    def test_owned_files_exist_nonempty_clean_hygiene(self) -> None:
        for path in OWNED_FILES:
            with self.subTest(path=path.name):
                self.assertTrue(path.is_file(), f"Missing owned file: {path}")
                self.assertGreater(path.stat().st_size, 0, f"Zero-byte file: {path}")
                text = read(path)
                if path.suffix == ".py":
                    self.assertNotIn("\u2014", text, f"Em dash found in {path}")
                else:
                    self.assertIsNone(
                        EM_DASH_RE.search(text), f"Em dash found in {path}"
                    )
                    self.assertIsNone(
                        FORBIDDEN_WORD_RE.search(text), f"Forbidden word in {path}"
                    )

        # Zero .md files in packaging/enterprise/.
        self.assertEqual(list((REPO / "packaging" / "enterprise").rglob("*.md")), [])

    def test_owned_patches_lf_only_and_budget_within_limits(self) -> None:
        for patch_path in (AI_WEBUI_PATCH, PREFS_PATCH, BRANDING_PATCH):
            with self.subTest(patch=patch_path.name):
                self.assertNotIn(b"\r", patch_path.read_bytes())

        report = patch_budget.analyze_patch_tree(PATCHES)
        self.assertTrue(report["check"]["passed"], report["check"]["violations"])
        self.assertLessEqual(report["summary"]["active_patches"], 87)
        self.assertLessEqual(report["summary"]["total_hunks"], 1085)
        self.assertEqual(report["integrity"]["orphan_patches"], [])
        self.assertEqual(report["integrity"]["missing_patches"], [])

    def test_crashes_and_policy_boundaries_and_zero_network(self) -> None:
        self.assertEqual(check_connections.check(), [])

        # Pure C++20 cores must stay free of content/ and chrome/ includes.
        for pure_path in (MINIDUMP_H, MINIDUMP_CC, POLICY_MAP_H, POLICY_MAP_CC):
            non_comments = "\n".join(
                ln
                for ln in read(pure_path).splitlines()
                if not ln.lstrip().startswith(("//", "/*", "*"))
            )
            self.assertNotIn("content/", non_comments, pure_path.name)
            self.assertNotIn("chrome/", non_comments, pure_path.name)

        # Crashes inspector must be 100% local-only with strict CSP.
        ui_text = read(CRASHES_UI_CC)
        for forbidden in (
            "SimpleURLLoader",
            "fetch(",
            "XMLHttpRequest",
            "sendBeacon",
            "https://",
            "http://",
        ):
            self.assertNotIn(
                forbidden, ui_text, f"Network token in crashes_ui.cc: {forbidden}"
            )
        self.assertIn("connect-src 'none';", ui_text)
        self.assertIn("default-src 'none';", ui_text)
        self.assertIn('L"explore"', ui_text)

        # Patches wire chrome://boring-crashes + B favicon + BoringPolicyPrefStore.
        self.assertIn(
            '+#include "components/boring/crashes/crashes_ui.h"', read(AI_WEBUI_PATCH)
        )
        self.assertIn("BoringCrashesUIConfig", read(AI_WEBUI_PATCH))
        self.assertIn('"//components/boring/crashes"', read(AI_WEBUI_PATCH))
        self.assertEqual(read(BRANDING_PATCH).count('"boring-crashes"'), 2)
        self.assertIn("BoringPolicyPrefStore", read(PREFS_PATCH))
        self.assertIn('"//components/boring/policy"', read(PREFS_PATCH))

        if CHROMIUM_159_SRC.is_dir():
            for gn_path in (CRASHES_GN, POLICY_GN):
                for dep in re.findall(r'"(//[^"]+)"', read(gn_path)):
                    rel = dep[2:].split(":", 1)[0]
                    if rel.startswith("components/boring/"):
                        self.assertTrue((CORE / rel / "BUILD.gn").is_file(), dep)
                    else:
                        self.assertTrue(
                            (CHROMIUM_159_SRC / rel / "BUILD.gn").is_file(), dep
                        )


class ValidateAdmxToolTest(unittest.TestCase):
    def test_live_admx_adml_and_cpp_parity_pass(self) -> None:
        result = validate_admx.validate_all()
        self.assertTrue(result["ok"], result["errors"])
        self.assertEqual(len(result["chromium_policies"]), 10)
        self.assertEqual(len(result["boring_policies"]), 15)
        self.assertEqual(set(result["boring_policies"]), set(result["cpp_policies"]))

    def test_validate_admx_catches_drift_and_bad_registry_paths(self) -> None:
        with make_temp_dir("boring-admx-neg-") as tmp:
            t = Path(tmp)
            ent = t / "enterprise"
            (ent / "en-US").mkdir(parents=True)
            admx = ent / "boring-browser.admx"
            adml = ent / "en-US" / "boring-browser.adml"
            map_cc = t / "policy_mapping.cc"
            map_h = t / "policy_mapping.h"
            prefs_h = t / "boring_prefs.h"

            shutil.copyfile(ADMX_PATH, admx)
            shutil.copyfile(ADML_PATH, adml)
            shutil.copyfile(POLICY_MAP_CC, map_cc)
            shutil.copyfile(POLICY_MAP_H, map_h)
            shutil.copyfile(BORING / "core" / "boring_prefs.h", prefs_h)

            # 1. Orphan ADML string must fail.
            adml_orig = adml.read_text(encoding="utf-8")
            adml.write_text(
                adml_orig.replace(
                    "</stringTable>",
                    '  <string id="OrphanString">Unused</string>\n    </stringTable>',
                ),
                encoding="utf-8",
            )
            r1 = validate_admx.validate_all(
                admx_path=admx,
                adml_path=adml,
                policy_mapping_cc=map_cc,
                policy_mapping_h=map_h,
                boring_prefs_h=prefs_h,
            )
            self.assertFalse(r1["ok"])
            self.assertTrue(any("orphan string" in e.lower() for e in r1["errors"]))
            adml.write_text(adml_orig, encoding="utf-8")

            # 2. Wrong registry path on a Boring policy must fail.
            admx_orig = admx.read_text(encoding="utf-8")
            admx.write_text(
                admx_orig.replace(
                    'name="BoringStopTakeovers"\n            class="Both"\n'
                    '            displayName="$(string.BoringStopTakeovers)"\n'
                    '            explainText="$(string.BoringStopTakeovers_Explain)"\n'
                    '            presentation="$(presentation.BoringStopTakeovers)"\n'
                    r'            key="Software\Policies\BoringBrowser"',
                    'name="BoringStopTakeovers"\n            class="Both"\n'
                    '            displayName="$(string.BoringStopTakeovers)"\n'
                    '            explainText="$(string.BoringStopTakeovers_Explain)"\n'
                    '            presentation="$(presentation.BoringStopTakeovers)"\n'
                    r'            key="Software\Policies\WrongKey"',
                ),
                encoding="utf-8",
            )
            r2 = validate_admx.validate_all(
                admx_path=admx,
                adml_path=adml,
                policy_mapping_cc=map_cc,
                policy_mapping_h=map_h,
                boring_prefs_h=prefs_h,
            )
            self.assertFalse(r2["ok"])
            self.assertTrue(any("WrongKey" in e for e in r2["errors"]))
            admx.write_text(admx_orig, encoding="utf-8")

            # 3. Any .md file in packaging/enterprise/ must fail.
            (ent / "README.md").write_text("# forbidden\n", encoding="utf-8")
            r3 = validate_admx.validate_all(
                admx_path=admx,
                adml_path=adml,
                policy_mapping_cc=map_cc,
                policy_mapping_h=map_h,
                boring_prefs_h=prefs_h,
            )
            self.assertFalse(r3["ok"])
            self.assertTrue(any("markdown" in e.lower() for e in r3["errors"]))


class Cpp20RuntimeProbesTest(unittest.TestCase):
    def test_minidump_inspector_bounded_read_zero_pii_and_traversal_safety(
        self,
    ) -> None:
        probe = r"""
#include <cassert>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "components/boring/crashes/minidump_inspector.h"
#include "components/boring/session_guard/session_recovery_store.h"

namespace fs = std::filesystem;
using namespace boring::crashes;

void PutLe16(std::vector<uint8_t>& buf, size_t off, uint16_t v) {
  buf[off] = static_cast<uint8_t>(v & 0xFFu);
  buf[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

void PutLe32(std::vector<uint8_t>& buf, size_t off, uint32_t v) {
  buf[off] = static_cast<uint8_t>(v & 0xFFu);
  buf[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
  buf[off + 2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
  buf[off + 3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

std::vector<uint8_t> MakeSyntheticDump(uint32_t timestamp,
                                       uint32_t exc_code,
                                       uint32_t thread_id,
                                       size_t total_size) {
  std::vector<uint8_t> buf(total_size, 0);
  // Header at 0..31
  PutLe32(buf, 0, kMinidumpMagic);
  PutLe16(buf, 4, 0xA793u);
  PutLe16(buf, 6, 1u);
  PutLe32(buf, 8, 2u);    // 2 streams: ExceptionStream (6) + MemoryListStream (5)
  PutLe32(buf, 12, 32u);  // StreamDirectoryRva = 32
  PutLe32(buf, 20, timestamp);

  // Directory entry 0: MemoryListStream (5) pointing past 64 KiB with decoy PII.
  const uint32_t mem_rva = static_cast<uint32_t>(total_size > 100000 ? 90000 : 128);
  PutLe32(buf, 32, 5u);
  PutLe32(buf, 36, 128u);
  PutLe32(buf, 40, mem_rva);

  // Directory entry 1: ExceptionStream (6) at offset 64.
  PutLe32(buf, 44, kMinidumpStreamTypeException);
  PutLe32(buf, 48, 168u);
  PutLe32(buf, 52, 64u);

  // ExceptionStream header at 64.
  PutLe32(buf, 64, thread_id);
  PutLe32(buf, 68, 0u);
  PutLe32(buf, 72, exc_code);
  PutLe32(buf, 76, 0u);

  // Plant decoy secret PII in the memory stream region.
  const std::string decoy = "C:\\Users\\AliceSecret\\secret.txt https://bank.example/tok";
  if (mem_rva + decoy.size() < buf.size()) {
    std::memcpy(buf.data() + mem_rva, decoy.data(), decoy.size());
  }
  return buf;
}

int main() {
  // 1. ParseMinidumpBytes: large 150 KiB buffer bounded strictly < 64 KiB.
  auto big_dump = MakeSyntheticDump(1766400000u, 0xC0000005u, 4242u, 150000u);
  MinidumpMetadata m1 = ParseMinidumpBytes(big_dump);
  assert(m1.valid);
  assert(m1.bytes_read < 65536u);
  assert(m1.format_version == 0xA793u);
  assert(m1.stream_count == 2u);
  assert(m1.has_exception);
  assert(m1.exception_code == 0xC0000005u);
  assert(m1.exception_code_hex == "0xC0000005");
  assert(m1.exception_name == "EXCEPTION_ACCESS_VIOLATION");
  assert(m1.exception_thread_id == 4242u);
  assert(m1.timestamp_utc == "2025-12-22T10:40:00Z");

  // 2. Reject invalid magic, truncated header, and excessive stream count.
  std::vector<uint8_t> bad_magic(64, 0x41);
  assert(!ParseMinidumpBytes(bad_magic).valid);
  std::vector<uint8_t> tiny(10, 0);
  assert(!ParseMinidumpBytes(tiny).valid);
  auto huge_streams = MakeSyntheticDump(1766400000u, 0xC0000005u, 1u, 1024u);
  PutLe32(huge_streams, 8, 99999u);
  assert(!ParseMinidumpBytes(huge_streams).valid);

  // 3. Disk scan, Crashpad deletion, path-traversal defense, & SessionRecoveryStore merge.
  const fs::path root = fs::current_path() / "crash_probe_root";
  const fs::path crashpad = root / "Crashpad";
  const fs::path reports = crashpad / "reports";
  const fs::path profile = root / "Default";
  const fs::path outside = root / "outside.dmp";
  fs::create_directories(reports);
  fs::create_directories(profile);

  {
    std::ofstream f(reports / "crash-newer.dmp", std::ios::binary);
    f.write(reinterpret_cast<const char*>(big_dump.data()),
            static_cast<std::streamsize>(big_dump.size()));
  }
  {
    auto older = MakeSyntheticDump(1766300000u, 0xC00000FDu, 77u, 512u);
    std::ofstream f(crashpad / "crash-older.dmp", std::ios::binary);
    f.write(reinterpret_cast<const char*>(older.data()),
            static_cast<std::streamsize>(older.size()));
  }
  {
    std::ofstream f(outside, std::ios::binary);
    f << "DO_NOT_DELETE";
  }

  auto scanned = ScanCrashpadDirectory(crashpad);
  assert(scanned.size() == 2u);
  assert(scanned[0].id == "reports/crash-newer.dmp");
  assert(scanned[0].metadata.valid);
  assert(scanned[0].metadata.bytes_read < 65536u);
  assert(scanned[1].id == "crash-older.dmp");
  assert(scanned[1].metadata.exception_name == "EXCEPTION_STACK_OVERFLOW");

  // Path traversal & invalid ID attacks MUST be rejected!
  assert(!IsValidCrashDumpId("../outside.dmp"));
  assert(!IsValidCrashDumpId("reports/../../outside.dmp"));
  assert(!IsValidCrashDumpId("reports\\crash-newer.dmp"));
  assert(!IsValidCrashDumpId("C:/outside.dmp"));
  assert(!IsValidCrashDumpId("evilbucket/crash.dmp"));
  assert(!IsValidCrashDumpId("reports/not_a_dump.txt"));
  assert(!DeleteLocalCrashDump(crashpad, "../outside.dmp"));
  assert(!DeleteLocalCrashDump(crashpad, "reports/../../outside.dmp"));
  assert(fs::exists(outside));

  // Valid local delete succeeds.
  assert(DeleteLocalCrashDump(crashpad, "crash-older.dmp"));
  assert(!fs::exists(crashpad / "crash-older.dmp"));
  assert(fs::exists(outside));

  // SessionRecoveryStore crash-loop history merge (read-only).
  boring::session_guard::CrashLoopTracker tracker;
  const int64_t t0 = 1766400000000LL;
  tracker.RecordUncleanStartup(t0 - 15000);
  tracker.RecordUncleanStartup(t0 - 8000);
  tracker.RecordUncleanStartup(t0 - 2000);
  assert(boring::session_guard::SaveCrashStateFile(profile.string(), tracker) ==
         boring::session_guard::RecoveryIoStatus::kOk);

  SessionCrashHistory hist = LoadSessionCrashHistory(profile.string(), t0);
  assert(hist.available);
  assert(hist.crash_loop_detected);
  assert(hist.recent_crash_count == 3u);

  // Zero-PII bug report redaction check.
  BugReportContext ctx;
  ctx.boring_version = "159.0.8154.112.1";
  ctx.chromium_version = "159.0.8154.112";
  ctx.os_version = "Windows 11 C:\\Users\\AliceSecret\\AppData";
  ctx.architecture = "x64";
  ctx.enabled_switches = {"stop_takeovers", "https://secret.example/x?k=1", "alice@corp.example"};
  ctx.dumps = {scanned[0]};
  ctx.session_history = hist;
  ctx.redact_username = "AliceSecret";

  const std::string report = FormatPrivacySafeBugReport(ctx);
  assert(report.find("0xC0000005") != std::string::npos);
  assert(report.find("EXCEPTION_ACCESS_VIOLATION") != std::string::npos);
  assert(report.find("crash_loop_detected: yes") != std::string::npos);
  assert(report.find("AliceSecret") == std::string::npos);
  assert(report.find("secret.example") == std::string::npos);
  assert(report.find("alice@corp.example") == std::string::npos);
  assert(report.find("bank.example") == std::string::npos);
  assert(report.find("Uploads: disabled") != std::string::npos);

  std::cout << "MINIDUMP_PROBE_OK\n";
  return 0;
}
"""
        proc = build_and_run_cpp20_probe(
            probe,
            [
                MINIDUMP_CC,
                SESSION_GUARD_DIR / "session_recovery_store.cc",
                SESSION_GUARD_DIR / "session_snapshot.cc",
            ],
            "minidump_probe",
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"minidump_probe failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )
        self.assertIn("MINIDUMP_PROBE_OK", proc.stdout)

    def test_policy_mapping_validation_and_hklm_over_hkcu_precedence(self) -> None:
        probe = r"""
#include <cassert>
#include <iostream>
#include <vector>

#include "components/boring/policy/policy_mapping.h"

using namespace boring::policy;

int main() {
  auto specs = GetBoringPolicySpecs();
  assert(specs.size() == 15u);

  const BoringPolicySpec* pwa = FindBoringPolicyByName("BoringWebAppInstallApis");
  assert(pwa != nullptr);
  assert(pwa->scope == PolicyScope::kLocalState);
  assert(pwa->pref_path == "boring.features.web_app_install_apis");

  const BoringPolicySpec* level = FindBoringPolicyByName("BoringAdblockLevel");
  assert(level != nullptr);
  assert(level->type == PolicyValueType::kInteger);
  assert(level->min_value == 0 && level->max_value == 1);

  // Boolean rejects out-of-range DWORDs (must be strictly 0 or 1).
  const BoringPolicySpec* takeovers = FindBoringPolicyByName("BoringStopTakeovers");
  assert(takeovers != nullptr);
  assert(ValidatePolicyDword(*takeovers, 0u, true).has_value());
  assert(ValidatePolicyDword(*takeovers, 1u, false).has_value());
  assert(!ValidatePolicyDword(*takeovers, 2u, true).has_value());
  assert(!ValidatePolicyDword(*takeovers, 0xFFFFFFFFu, true).has_value());

  // Integer enum enforces [0, 1].
  assert(ValidatePolicyDword(*level, 0u, true)->int_value == 0);
  assert(ValidatePolicyDword(*level, 1u, true)->int_value == 1);
  assert(!ValidatePolicyDword(*level, 2u, true).has_value());

  // HKLM > HKCU precedence, invalid type & unknown key filtering.
  std::vector<RawRegistryDwordEntry> hklm = {
      {"BoringStopTakeovers", 0u, true},         // HKLM locks OFF
      {"BoringAdblockLevel", 1u, true},          // HKLM locks Aggressive (1)
      {"BoringUnknownPolicy", 1u, true},         // unknown -> ignored
      {"BoringListUpdates", 99u, true},          // out of range -> ignored
      {"BoringFingerprintNoise", 1u, false},     // non-DWORD -> ignored
  };
  std::vector<RawRegistryDwordEntry> hkcu = {
      {"BoringStopTakeovers", 1u, true},         // must lose to HKLM!
      {"BoringWarnScamTricks", 0u, true},        // HKCU applies
      {"BoringListUpdates", 0u, true},           // HKCU valid applies when HKLM invalid
      {"BoringWebAppInstallApis", 1u, true},     // Local State policy
  };

  auto merged = MergeMachineAndUserPolicies(hklm, hkcu);
  assert(merged.size() == 5u);

  bool saw_takeovers = false;
  bool saw_warn = false;
  bool saw_level = false;
  bool saw_lists = false;
  bool saw_pwa = false;
  for (const auto& entry : merged) {
    if (entry.policy_name == "BoringStopTakeovers") {
      saw_takeovers = true;
      assert(entry.bool_value == false);
      assert(entry.from_machine == true);
    } else if (entry.policy_name == "BoringWarnScamTricks") {
      saw_warn = true;
      assert(entry.bool_value == false);
      assert(entry.from_machine == false);
    } else if (entry.policy_name == "BoringAdblockLevel") {
      saw_level = true;
      assert(entry.int_value == 1);
      assert(entry.from_machine == true);
    } else if (entry.policy_name == "BoringListUpdates") {
      saw_lists = true;
      assert(entry.bool_value == false);
      assert(entry.from_machine == false);
    } else if (entry.policy_name == "BoringWebAppInstallApis") {
      saw_pwa = true;
      assert(entry.bool_value == true);
      assert(entry.scope == PolicyScope::kLocalState);
    }
  }
  assert(saw_takeovers && saw_warn && saw_level && saw_lists && saw_pwa);

  std::cout << "POLICY_PROBE_OK\n";
  return 0;
}
"""
        proc = build_and_run_cpp20_probe(probe, [POLICY_MAP_CC], "policy_probe")
        self.assertEqual(
            proc.returncode,
            0,
            f"policy_probe failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )
        self.assertIn("POLICY_PROBE_OK", proc.stdout)


class CrashesWebUIDomHarnessTest(unittest.TestCase):
    def test_crashes_ui_js_renders_safely_and_never_uploads(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")

        src = read(CRASHES_UI_CC)
        script = src.split('constexpr char kScript[] = R"SCRIPT(', 1)[1].split(
            ')SCRIPT";', 1
        )[0]

        harness = """
const assert = require('assert');
const byId = new Map();
const sent = [];
let copiedText = '';

function makeEl(tag, id) {
  const el = {
    tagName: tag.toUpperCase(),
    id: id || '',
    className: '',
    textContent: '',
    value: '',
    style: {},
    children: [],
    listeners: {},
    attrs: {},
    appendChild(child) { this.children.push(child); child.parentNode = this; return child; },
    removeChild(child) { this.children = this.children.filter(c => c !== child); },
    addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); },
    setAttribute(k, v) { this.attrs[k] = v; },
    select() {},
    click() { (this.listeners.click || []).forEach(fn => fn()); },
  };
  if (id) byId.set(id, el);
  return el;
}

['copy-report', 'open-folder', 'refresh', 'status', 'session-summary',
 'dump-count', 'dump-empty', 'dump-list', 'report-preview'].forEach(id => makeEl('div', id));

global.window = {};
global.document = {
  getElementById: (id) => byId.get(id),
  createElement: (tag) => makeEl(tag, ''),
  querySelector: () => null,
  querySelectorAll: () => [],
  body: makeEl('body', 'body'),
  execCommand: () => true,
};
Object.defineProperty(global, 'navigator', {
  value: {
    clipboard: {
      writeText: (t) => { copiedText = t; return Promise.resolve(); },
    },
  },
  configurable: true,
});
global.chrome = {
  send: (name, args) => sent.push([name, args || []]),
};

__SCRIPT__

assert.strictEqual(sent.length, 1);
assert.strictEqual(sent[0][0], 'getCrashes');

window.loadCrashes({
  dumps: [{
    id: 'reports/abc-123.dmp',
    bucket: 'reports',
    fileName: 'abc-123.dmp',
    fileSizeBytes: 8192,
    valid: true,
    error: '',
    streamCount: 2,
    timestampUtc: '2026-12-22T10:00:00Z',
    hasException: true,
    exceptionCodeHex: '0xC0000005',
    exceptionName: 'EXCEPTION_ACCESS_VIOLATION',
    exceptionThreadId: 99,
  }],
  sessionHistory: {
    available: true,
    crashLoopDetected: true,
    recentCrashCount: 3,
    lastStartupUtc: '2026-12-22T10:00:00Z',
    lastCleanShutdownUtc: 'unknown',
  },
  bugReport: 'Boring Browser Local Crash Report\\n0xC0000005',
  statusMessage: '',
});

assert.strictEqual(byId.get('dump-count').textContent, '1');
assert.strictEqual(byId.get('dump-list').children.length, 1);
assert(byId.get('report-preview').textContent.includes('0xC0000005'));

// Click Delete local dump button -> sends deleteCrashDump with exact id.
const row = byId.get('dump-list').children[0];
const delBtn = row.children.find(c => c.tagName === 'BUTTON');
assert(delBtn && delBtn.textContent === 'Delete local dump');
delBtn.click();
assert.strictEqual(sent[sent.length - 1][0], 'deleteCrashDump');
assert.deepStrictEqual(sent[sent.length - 1][1], ['reports/abc-123.dmp']);

// Click Open Crashpad folder -> sends openCrashpadFolder.
byId.get('open-folder').click();
assert.strictEqual(sent[sent.length - 1][0], 'openCrashpadFolder');

// Click Copy privacy-safe bug report -> copies report with zero chrome.send upload.
const beforeCopy = sent.length;
byId.get('copy-report').click();
assert.strictEqual(sent.length, beforeCopy);
assert(copiedText.includes('0xC0000005'));

console.log('CRASHES_DOM_OK');
""".replace("__SCRIPT__", script)

        proc = subprocess.run(
            [node, "-"],
            input=harness,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"Crashes DOM harness failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )
        self.assertIn("CRASHES_DOM_OK", proc.stdout)


class Chromium159CompileCheckTest(unittest.TestCase):
    def _assert_compiles(self, src: Path, like_obj: str) -> None:
        proc = compile_with_chromium_159(src, like_obj)
        self.assertEqual(
            proc.returncode,
            0,
            f"clang-cl /Zs /WX failed for {src.name}:\n{proc.stdout}\n{proc.stderr}",
        )

    def test_clang_cl_minidump_inspector(self) -> None:
        self._assert_compiles(
            MINIDUMP_CC, "obj/components/boring/welcome/welcome/welcome_ui.obj"
        )

    def test_clang_cl_crashes_ui(self) -> None:
        self._assert_compiles(
            CRASHES_UI_CC, "obj/components/boring/welcome/welcome/welcome_ui.obj"
        )

    def test_clang_cl_policy_mapping(self) -> None:
        self._assert_compiles(
            POLICY_MAP_CC, "obj/components/boring/core/core/boring_prefs.obj"
        )

    def test_clang_cl_boring_policy_pref_store(self) -> None:
        self._assert_compiles(
            POLICY_STORE_CC, "obj/components/boring/core/core/boring_prefs.obj"
        )


if __name__ == "__main__":
    unittest.main()
