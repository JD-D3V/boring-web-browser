#!/usr/bin/env python3
"""Offline tests for Bundled Web Store & Extension Update Hardening.

Compiles and executes the real production C++20 module directly:
  - components/boring/webstore/webstore_integrity.cc

Verifies:
  - Zero em dashes, zero forbidden mode wording, zero network calls, zero
    Chromium patches touched, untouched connections.json, clean webstore/BUILD.gn
    (`source_set("webstore_integrity")` in `public_deps` of `webstore`), and
    `security_audit.py --repo . --strict` green
  - Warning-free clang-cl /Zs /WX (-Wall -Wextra -Wexit-time-destructors -Werror)
    standalone AND against real Chromium 159 headers (including BoringSSL
    `SHA256`, `CRYPTO_memcmp`, `OPENSSL_cleanse`, plus `bundled_web_store.cc`)
  - Constant-time SHA-256 verification (`VerifyFileSha256`, `VerifyBytesSha256`,
    `ComputeSha256Hex`) matching Python `hashlib.sha256` across block boundaries,
    real bundled helper files on disk, tampered bytes, symlink/directory/oversized
    rejections, and malformed expected digests
  - Bundled Helper Integrity & Manifest Audit (`AuditBundledHelperManifest`):
      * Live audit against the REAL committed `chromium-web-store/manifest.json`,
        `scripts/util.js`, and SHA-256 digests of critical helper files
      * Rejects `update_url` (plain, uppercase, and `\\u0075pdate_url` unicode
        escaped), duplicate JSON keys, version mismatch, public key / derived ID
        mismatch, check interval < 5 hours (e.g. upstream 60 min), missing check
        interval, broad host permissions (`<all_urls>`, `*://*/*`, `https://*/*`),
        unexpected permissions (`nativeMessaging`, `debugger`, `cookies`, etc.),
        broad `content_scripts` / `externally_connectable` matches, oversized
        manifests (> 256 KiB), deep JSON nesting, and tampered helper files
  - CRX3 Extension ID, Version, Update URL Pinning & Exponential Backoff
    (`ValidateExtensionUpdateRequest`, `ValidateCwsUpdateUrl`,
    `ComputeUpdateBackoff`):
      * Strict `[a-p]{32}` Chrome extension ID validation and key-to-ID derivation
      * HTTPS-only pinning to `clients2.google.com/service/update2/crx` and
        `clients2.googleusercontent.com` rejecting HTTP, embedded credentials,
        backslashes, path traversal (raw, percent-encoded, double-encoded),
        arbitrary hosts, suffix spoofing, non-443 ports, fragments, query
        redirect smuggling, ID mismatch in query, and disallowed redirect chains
      * Strict monotonic 1-4 component version progression (`1.2.3 -> 1.2.4`,
        `1.9 -> 1.10`) rejecting downgrades, replays (`1.2 -> 1.2.0`), zero
        versions, leading zeros, and > 65535 components
      * Overflow-safe exponential backoff progression, max capping, degraded
        threshold diagnostics, clock-rollback safety, deterministic jitter, and
        active-backoff gating inside `ValidateExtensionUpdateRequest`
  - Extension Update Permission-Escalation Detector (`AnalyzePermissionEscalation`):
      * Flags every newly added high-risk capability (`<all_urls>`, `*://*/*`,
        `cookies`, `webRequest`, `webRequestBlocking`, `clipboardRead`,
        `clipboardWrite`, `nativeMessaging`, `debugger`, `proxy`, `downloads`,
        `history`, `management`, `tabs`, `privacy`, plus `https://*/*`,
        `http://*/*`, `file:///*`, broad TLD wildcards) with plain-language user
        warning reasons (zero em dashes!) and sets `block_silent_update = true`
      * Does NOT false-positive on unchanged permissions, privilege reductions,
        MV2->MV3 migrations of already-granted host permissions, or benign
        additions (`storage`, `alarms`, `contextMenus`)

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_webstore_integrity.py
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

TESTS = Path(__file__).resolve().parent
CORE = TESTS.parents[1]
REPO = CORE.parent
TOOLS = CORE / "tools"
WEBSTORE_DIR = CORE / "components" / "boring" / "webstore"
INTEGRITY_H = WEBSTORE_DIR / "webstore_integrity.h"
INTEGRITY_CC = WEBSTORE_DIR / "webstore_integrity.cc"
BUNDLED_H = WEBSTORE_DIR / "bundled_web_store.h"
BUNDLED_CC = WEBSTORE_DIR / "bundled_web_store.cc"
VERSION_H = WEBSTORE_DIR / "chromium_web_store_version.h"
WEBSTORE_GN = WEBSTORE_DIR / "BUILD.gn"
EXTENSION_DIR = WEBSTORE_DIR / "chromium-web-store"
MANIFEST_JSON = EXTENSION_DIR / "manifest.json"
UTIL_JS = EXTENSION_DIR / "scripts" / "util.js"
PROBE_CC = TESTS / "webstore_integrity_probe.cc"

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
LIKE_WEBSTORE_OBJ = "obj/components/boring/webstore/webstore/bundled_web_store.obj"
LIKE_BORINGSSL_OBJ = "obj/components/boring/translate/translate_core/model_store.obj"

BUNDLED_ID = "ocaahdebbfolfmndjeplogmgcagdmblk"
BUNDLED_VERSION = "1.5.5.4"
VALID_EXT_ID = "abcdefghijklmnopabcdefghijklmnop"

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import check_connections  # noqa: E402


def to_hex(data: str | bytes) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return raw.hex() if raw else "-"


def from_hex(text: str) -> str:
    return "" if text == "-" else bytes.fromhex(text).decode("utf-8")


def make_temp_dir() -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(
        prefix="boring-webstore-integrity-test-", dir=base
    )


def find_clang_cl() -> Path | None:
    if CHROMIUM_159_CLANG_CL.is_file():
        return CHROMIUM_159_CLANG_CL
    found = shutil.which("clang-cl")
    return Path(found) if found else None


def find_chromium_159_gen_dir() -> Path | None:
    primary = CHROMIUM_159_OUT / "gen"
    if (primary / "base" / "debug" / "debugging_buildflags.h").is_file():
        return None
    if (
        CHROMIUM_159_FALLBACK_GEN / "base" / "debug" / "debugging_buildflags.h"
    ).is_file():
        return CHROMIUM_159_FALLBACK_GEN
    return None


def strip_c_comments(text: str) -> str:
    return "\n".join(
        ln for ln in text.splitlines() if not ln.lstrip().startswith(("//", "/*", "*"))
    )


def _resolve_chromium_cmd(
    base_cmd: list[str],
    src: Path,
    gen_include: Path | None,
) -> list[str]:
    cmd = check_compile.retarget(base_cmd, src.resolve(), None)
    if (
        cmd[0].lower().endswith(("ninja", "ninja.exe")) or cmd[1:3] == ["-t", "msvc"]
    ) and "--" in cmd:
        cmd = cmd[cmd.index("--") + 1 :]
    if "/" in cmd[0] or "\\" in cmd[0]:
        cmd[0] = str((CHROMIUM_159_OUT / cmd[0]).resolve())
    if gen_include is not None:
        remapped: list[str] = []
        for arg in cmd:
            if arg in ("-Igen", "/Igen"):
                remapped.append(f"-I{gen_include.as_posix()}")
            elif arg.startswith(("-Igen/", "/Igen/")):
                remapped.append(f"-I{(gen_include / arg[6:]).as_posix()}")
            else:
                remapped.append(arg)
        cmd = remapped
    return cmd


class WebstoreIntegrityContractTest(unittest.TestCase):
    def test_zero_em_dashes_no_forbidden_words_and_no_network_calls(self) -> None:
        files = (
            INTEGRITY_H,
            INTEGRITY_CC,
            BUNDLED_H,
            BUNDLED_CC,
            WEBSTORE_GN,
            PROBE_CC,
        )
        for path in files:
            self.assertTrue(path.is_file(), f"Missing file: {path}")
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, path.name)
            self.assertNotIn("&mdash;", text.lower(), path.name)
            self.assertNotIn("&#8212;", text, path.name)
            self.assertNotIn("&#x2014;", text.lower(), path.name)
        self.assertNotIn("\u2014", Path(__file__).read_text(encoding="utf-8"))

        for path in (INTEGRITY_H, INTEGRITY_CC, BUNDLED_H, BUNDLED_CC, WEBSTORE_GN):
            self.assertNotRegex(
                path.read_text(encoding="utf-8"), r"(?i)senior", path.name
            )

        # webstore_integrity.{h,cc} must stay pure C++20 (no Chromium base/net,
        # no network clients, no logging, no hardcoded https:// host literals).
        https_re = re.compile(r"https://[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}")
        for path in (INTEGRITY_H, INTEGRITY_CC):
            code = strip_c_comments(path.read_text(encoding="utf-8"))
            self.assertIsNone(
                https_re.search(code),
                f"Unexpected hardcoded https:// URL in {path.name}",
            )
            for forbidden in (
                '#include "base/',
                '#include "net/',
                '#include "services/network/',
                '#include "content/',
                '#include "chrome/',
                '#include "url/',
                "SimpleURLLoader",
                "URLLoaderFactory",
                "WinHttp",
                "InternetOpen",
                "XMLHttpRequest",
                "WebSocket",
                "fetch(",
                "LOG(",
                "DLOG(",
                "VLOG(",
                "printf(",
                "fprintf(",
                "std::cout",
                "std::cerr",
            ):
                self.assertNotIn(forbidden, code, f"{forbidden!r} in {path.name}")

    def test_build_gn_wiring_and_boringssl_usage(self) -> None:
        gn = WEBSTORE_GN.read_text(encoding="utf-8")
        self.assertIn('source_set("webstore_integrity")', gn)
        self.assertIn('"webstore_integrity.cc"', gn)
        self.assertIn('"webstore_integrity.h"', gn)
        self.assertIn('"chromium_web_store_version.h"', gn)
        self.assertIn('public_deps = [ ":webstore_integrity" ]', gn)
        self.assertIn('"//third_party/boringssl"', gn)

        integrity_block = gn.split('source_set("webstore_integrity")', 1)[1].split(
            "static_library(", 1
        )[0]
        for forbidden_dep in (
            "//base",
            "//content/",
            "//chrome/",
            "//net",
            "//extensions/",
        ):
            self.assertNotIn(forbidden_dep, integrity_block)

        cc_code = strip_c_comments(INTEGRITY_CC.read_text(encoding="utf-8"))
        self.assertIn("third_party/boringssl/src/include/openssl/sha2.h", cc_code)
        self.assertIn("third_party/boringssl/src/include/openssl/mem.h", cc_code)
        self.assertIn("SHA256(", cc_code)
        self.assertIn("CRYPTO_memcmp(", cc_code)
        self.assertIn("OPENSSL_cleanse(", cc_code)

        bundled_code = strip_c_comments(BUNDLED_CC.read_text(encoding="utf-8"))
        self.assertIn("AuditBundledHelperManifest(", bundled_code)

        if CHROMIUM_159_SRC.is_dir():
            for dep in re.findall(r'"(//[^"]+)"', integrity_block):
                rel = dep[2:].split(":", 1)[0]
                self.assertTrue(
                    (CHROMIUM_159_SRC / rel / "BUILD.gn").is_file(),
                    f"GN dep target missing in Chromium 159: {dep}",
                )

    def test_security_audit_and_connections_stay_strictly_green(self) -> None:
        self.assertEqual(check_connections.check(CORE), [])

        audit_script = TOOLS / "security_audit.py"
        done = subprocess.run(
            [sys.executable, str(audit_script), "--repo", str(REPO), "--strict"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=180,
        )
        self.assertEqual(
            done.returncode,
            0,
            f"security_audit.py --strict failed:\n{done.stdout}\n{done.stderr}",
        )

    def test_clang_cl_strict_standalone_syntax_check(self) -> None:
        clang_cl = find_clang_cl()
        if not clang_cl:
            self.skipTest("clang-cl is not installed here")
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("Visual Studio 2022 headers are not installed here")

        env, _cl = _probe_cache._vcvars_env(vcvars)
        for src in (INTEGRITY_CC, PROBE_CC):
            with self.subTest(source=src.name):
                cmd = [
                    str(clang_cl),
                    "/nologo",
                    "/Zs",
                    "/std:c++20",
                    "/EHsc",
                    "/W4",
                    "/WX",
                    "/clang:-Wall",
                    "/clang:-Wextra",
                    "/clang:-Wexit-time-destructors",
                    "/clang:-Wshadow",
                    "/clang:-Werror",
                    f"/I{CORE}",
                    str(src),
                ]
                done = subprocess.run(
                    cmd,
                    env=env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=120,
                )
                self.assertEqual(
                    done.returncode,
                    0,
                    f"clang-cl /Zs /WX failed on {src.name}:\n"
                    f"STDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
                )

    def test_clang_cl_strict_chromium_159_headers_syntax_check(self) -> None:
        if not (CHROMIUM_159_OUT / "build.ninja").is_file():
            self.skipTest(f"Chromium 159 build.ninja not found in {CHROMIUM_159_OUT}")
        gen_include = find_chromium_159_gen_dir()
        if (
            gen_include is None
            and not (
                CHROMIUM_159_OUT / "gen" / "base" / "debug" / "debugging_buildflags.h"
            ).is_file()
        ):
            self.skipTest("Chromium 159 generated buildflags headers not present")

        # 1. Compile webstore_integrity.cc against Chromium 159 + BoringSSL headers
        #    (forcing real BoringSSL SHA256 / CRYPTO_memcmp / OPENSSL_cleanse).
        base_bssl_cmd = check_compile.ninja_command(
            CHROMIUM_159_OUT, LIKE_BORINGSSL_OBJ
        )
        cmd_int = _resolve_chromium_cmd(base_bssl_cmd, INTEGRITY_CC, gen_include)
        cmd_int.extend(
            [
                f"-I{CORE.as_posix()}",
                "/DBORING_WEBSTORE_INTEGRITY_REQUIRE_BORINGSSL",
                "/WX",
                "/clang:-Wall",
                "/clang:-Wextra",
                "/clang:-Wno-unused-parameter",
                "/clang:-Wexit-time-destructors",
                "/clang:-Wshadow",
                "/clang:-Werror",
            ]
        )
        done_int = subprocess.run(
            cmd_int,
            cwd=CHROMIUM_159_OUT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )
        self.assertEqual(
            done_int.returncode,
            0,
            f"Chromium 159 clang-cl /Zs /WX failed on webstore_integrity.cc:\n"
            f"STDOUT:\n{done_int.stdout}\nSTDERR:\n{done_int.stderr}",
        )

        # 2. Also compile bundled_web_store.cc against real Chromium 159 headers
        #    to verify its pre-install AuditBundledHelperManifest integration.
        base_ws_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, LIKE_WEBSTORE_OBJ)
        cmd_ws = _resolve_chromium_cmd(base_ws_cmd, BUNDLED_CC, gen_include)
        cmd_ws.extend(
            [
                f"-I{CORE.as_posix()}",
                "/WX",
                "/clang:-Wall",
                "/clang:-Wextra",
                "/clang:-Wno-unused-parameter",
                "/clang:-Wexit-time-destructors",
                "/clang:-Wshadow",
                "/clang:-Werror",
            ]
        )
        done_ws = subprocess.run(
            cmd_ws,
            cwd=CHROMIUM_159_OUT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )
        self.assertEqual(
            done_ws.returncode,
            0,
            f"Chromium 159 clang-cl /Zs /WX failed on bundled_web_store.cc:\n"
            f"STDOUT:\n{done_ws.stdout}\nSTDERR:\n{done_ws.stderr}",
        )


class WebstoreIntegrityProbeBase(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.exe = _probe_cache.build_probe(
            "webstore_integrity_probe",
            [PROBE_CC, INTEGRITY_CC],
            include_dirs=[CORE],
        )

    def run_session(self, *commands: str) -> list[str]:
        assert self.exe is not None
        done = subprocess.run(
            [self.exe],
            input="\n".join(commands) + "\n",
            capture_output=True,
            text=True,
            timeout=90,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        lines = done.stdout.splitlines()
        self.assertEqual(len(lines), len(commands), lines)
        return lines

    def run_json(self, *commands: str) -> list[dict[str, Any]]:
        return [json.loads(from_hex(line)) for line in self.run_session(*commands)]


class Sha256AndFileIntegrityTest(WebstoreIntegrityProbeBase):
    def test_sha256_matches_hashlib_across_block_boundaries(self) -> None:
        samples = [
            b"",
            b"abc",
            b"a" * 55,
            b"a" * 56,
            b"a" * 63,
            b"a" * 64,
            b"a" * 65,
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            bytes(range(256)) * 5,
            b"\x00\xff\x00\xfehello\x00world",
        ]
        lines = self.run_session(*(f"SHA256 {to_hex(s)}" for s in samples))
        for sample, got in zip(samples, lines, strict=True):
            self.assertEqual(got, hashlib.sha256(sample).hexdigest())

    def test_constant_time_equals_and_verify_bytes(self) -> None:
        payload = b"bundled-helper-critical-script-v1"
        good_hex = hashlib.sha256(payload).hexdigest()
        bad_hex = ("0" if good_hex[0] != "0" else "1") + good_hex[1:]

        eq_lines = self.run_session(
            f"CONST_EQ {to_hex('abcdef')} {to_hex('abcdef')}",
            f"CONST_EQ {to_hex('abcdef')} {to_hex('abcdeg')}",
            f"CONST_EQ {to_hex('abcdef')} {to_hex('abcde')}",
            f"CONST_EQ {to_hex('')} {to_hex('')}",
        )
        self.assertEqual(eq_lines, ["1", "0", "0", "1"])

        res = self.run_json(
            f"VERIFY_BYTES {to_hex(payload)} {to_hex(good_hex)}",
            f"VERIFY_BYTES {to_hex(payload)} {to_hex(good_hex.upper())}",
            f"VERIFY_BYTES {to_hex(payload)} {to_hex(bad_hex)}",
            f"VERIFY_BYTES {to_hex(payload)} {to_hex('not-a-sha256')}",
            f"VERIFY_BYTES {to_hex(payload)} {to_hex('0x' + good_hex)}",
        )
        self.assertTrue(res[0]["ok"])
        self.assertEqual(res[0]["status"], "ok")
        self.assertEqual(res[0]["actual_sha256_hex"], good_hex)
        self.assertEqual(res[0]["bytes_read"], len(payload))
        self.assertTrue(res[1]["ok"])
        self.assertFalse(res[2]["ok"])
        self.assertEqual(res[2]["status"], "hash_mismatch")
        self.assertEqual(res[3]["status"], "invalid_expected_hash")
        self.assertEqual(res[4]["status"], "invalid_expected_hash")

    def test_verify_file_sha256_on_disk_and_boundary_errors(self) -> None:
        with make_temp_dir() as tmp:
            root = Path(tmp)
            good_file = root / "background.js"
            # Multi-chunk file (> 16 KiB) to exercise streaming SHA-256 loop.
            data = (b"chrome.management.getAll();\n" * 1200) + b"\x00\x01\x02"
            good_file.write_bytes(data)
            expected = hashlib.sha256(data).hexdigest()
            wrong = ("f" if expected[0] != "f" else "e") + expected[1:]
            missing_file = root / "does_not_exist.js"
            sub_dir = root / "folder"
            sub_dir.mkdir()

            res = self.run_json(
                f"VERIFY_FILE {to_hex(str(good_file))} {to_hex(expected)} 8388608",
                f"VERIFY_FILE {to_hex(str(good_file))} {to_hex(expected.upper())} 8388608",
                f"VERIFY_FILE {to_hex(str(good_file))} {to_hex(wrong)} 8388608",
                f"VERIFY_FILE {to_hex(str(good_file))} {to_hex(expected)} 1024",
                f"VERIFY_FILE {to_hex(str(missing_file))} {to_hex(expected)} 8388608",
                f"VERIFY_FILE {to_hex(str(sub_dir))} {to_hex(expected)} 8388608",
                f"VERIFY_FILE {to_hex('')} {to_hex(expected)} 8388608",
                f"VERIFY_FILE {to_hex(str(good_file))} {to_hex('abcd')} 8388608",
            )
            self.assertTrue(res[0]["ok"])
            self.assertEqual(res[0]["status"], "ok")
            self.assertEqual(res[0]["bytes_read"], len(data))
            self.assertEqual(res[0]["actual_sha256_hex"], expected)
            self.assertTrue(res[1]["ok"])
            self.assertFalse(res[2]["ok"])
            self.assertEqual(res[2]["status"], "hash_mismatch")
            self.assertFalse(res[3]["ok"])
            self.assertEqual(res[3]["status"], "file_too_large")
            self.assertFalse(res[4]["ok"])
            self.assertEqual(res[4]["status"], "open_failed")
            self.assertFalse(res[5]["ok"])
            self.assertEqual(res[5]["status"], "invalid_path")
            self.assertFalse(res[6]["ok"])
            self.assertEqual(res[6]["status"], "invalid_path")
            self.assertFalse(res[7]["ok"])
            self.assertEqual(res[7]["status"], "invalid_expected_hash")


class BundledHelperManifestAuditTest(WebstoreIntegrityProbeBase):
    def _audit(
        self,
        manifest_text: str,
        *,
        util_js: str = "",
        interval: int | None = None,
        root_dir: str = "",
        expected_version: str = "DEFAULT",
        expected_key: str = "DEFAULT",
        expected_id: str = "DEFAULT",
        min_interval: int = 300,
        require_interval: bool = True,
        verify_key: bool = True,
        file_hashes: list[tuple[str, str]] | None = None,
        mem_files: list[tuple[str, bytes | str]] | None = None,
    ) -> dict[str, Any]:
        hashes = file_hashes or []
        mems = mem_files or []
        parts = [
            "AUDIT_HELPER",
            to_hex(manifest_text),
            to_hex(util_js),
            "none" if interval is None else str(interval),
            to_hex(root_dir),
            "DEFAULT" if expected_version == "DEFAULT" else to_hex(expected_version),
            "DEFAULT" if expected_key == "DEFAULT" else to_hex(expected_key),
            "DEFAULT" if expected_id == "DEFAULT" else to_hex(expected_id),
            str(min_interval),
            "1" if require_interval else "0",
            "1" if verify_key else "0",
            str(len(hashes)),
        ]
        for rel, sha in hashes:
            parts.extend([to_hex(rel), to_hex(sha)])
        parts.append(str(len(mems)))
        for rel, body in mems:
            parts.extend([to_hex(rel), to_hex(body)])
        (res,) = self.run_json(" ".join(parts))
        self.assertNotIn("\u2014", res["summary"])
        for f in res["findings"]:
            self.assertNotIn("\u2014", f["detail"])
        return res

    def test_live_audit_against_real_bundled_chromium_web_store_files(self) -> None:
        self.assertTrue(MANIFEST_JSON.is_file(), "Real bundled manifest.json missing")
        self.assertTrue(UTIL_JS.is_file(), "Real bundled scripts/util.js missing")

        manifest_raw = MANIFEST_JSON.read_text(encoding="utf-8")
        util_js_raw = UTIL_JS.read_text(encoding="utf-8")

        critical_rel_paths = [
            "manifest.json",
            "scripts/background.js",
            "scripts/util.js",
            "scripts/inject.js",
            "scripts/chromeApi.js",
            "scripts/options.js",
            "managed_storage.json",
        ]
        expected_hashes = [
            (rel, hashlib.sha256((EXTENSION_DIR / rel).read_bytes()).hexdigest())
            for rel in critical_rel_paths
        ]

        res = self._audit(
            manifest_raw,
            util_js=util_js_raw,
            root_dir=str(EXTENSION_DIR),
            file_hashes=expected_hashes,
        )
        self.assertTrue(res["ok"], f"Real bundled helper audit failed: {res}")
        self.assertEqual(res["observed_version"], BUNDLED_VERSION)
        self.assertEqual(res["derived_extension_id"], BUNDLED_ID)
        self.assertEqual(res["observed_check_interval_minutes"], 300)
        self.assertEqual(res["verified_file_count"], len(critical_rel_paths))
        self.assertEqual(res["findings"], [])

    def test_extract_interval_ignores_comments_and_strings(self) -> None:
        cases = [
            ("const O = { update_period_in_minutes: 300 };", "300"),
            (
                "// update_period_in_minutes: 999\nconst O = { update_period_in_minutes: 60 };",
                "60",
            ),
            (
                "/* update_period_in_minutes: 500 */\nconst O = { update_period_in_minutes: 360 };",
                "360",
            ),
            (
                'const s = "update_period_in_minutes: 999";\nconst O = { update_period_in_minutes: 120 };',
                "120",
            ),
            (
                "const O = { a: 1, update_period_in_minutes: 600, b: { update_period_in_minutes: 30 } };",
                "30",
            ),
            ("const O = { update_period_in_minutes: -5 };", "-5"),
            ("const O = { other_key: 300 };", "none"),
            ("const O = { update_period_in_minutes: '300' };", "none"),
        ]
        out = self.run_session(*(f"EXTRACT_INTERVAL {to_hex(src)}" for src, _ in cases))
        for (src, want), got in zip(cases, out, strict=True):
            self.assertEqual(got, want, src)

    def test_rejects_update_url_unicode_escape_and_duplicate_keys(self) -> None:
        base_doc = json.loads(MANIFEST_JSON.read_text(encoding="utf-8"))

        # 1. Plain update_url added back
        with_update = dict(base_doc)
        with_update["update_url"] = (
            "https://raw.githubusercontent.com/attacker/updates.xml"
        )
        r1 = self._audit(json.dumps(with_update), interval=300)
        self.assertFalse(r1["ok"])
        self.assertIn("update_url_present", [f["code"] for f in r1["findings"]])

        # 2. Case-variant UPDATE_URL
        with_upper = dict(base_doc)
        with_upper["UPDATE_URL"] = "https://evil.invalid/u.xml"
        r2 = self._audit(json.dumps(with_upper), interval=300)
        self.assertFalse(r2["ok"])
        self.assertIn("update_url_present", [f["code"] for f in r2["findings"]])

        # 3. JSON unicode-escaped "\u0075pdate_url" smuggling attempt
        raw = json.dumps(base_doc)
        escaped = raw[:-1] + ', "\\u0075pdate_url": "https://evil.invalid/u.xml"}'
        r3 = self._audit(escaped, interval=300)
        self.assertFalse(r3["ok"])
        self.assertIn("update_url_present", [f["code"] for f in r3["findings"]])

        # 4. Duplicate JSON key smuggling
        dup = raw[:-1] + ', "version": "9.9.9.9"}'
        r4 = self._audit(dup, interval=300)
        self.assertFalse(r4["ok"])
        self.assertIn("duplicate_json_key", [f["code"] for f in r4["findings"]])

        # 5. NUL-byte key smuggling ("\u0075pdate_url\u0000")
        nul_key = (
            raw[:-1] + ', "\\u0075pdate_url\\u0000": "https://evil.invalid/u.xml"}'
        )
        r5 = self._audit(nul_key, interval=300)
        self.assertFalse(r5["ok"])
        self.assertIn("manifest_parse_error", [f["code"] for f in r5["findings"]])

    def test_rejects_version_key_interval_permission_and_hash_tampering(self) -> None:
        base_doc = json.loads(MANIFEST_JSON.read_text(encoding="utf-8"))

        # Wrong version
        bad_ver = dict(base_doc, version="1.5.5.3")
        r_ver = self._audit(json.dumps(bad_ver), interval=300)
        self.assertFalse(r_ver["ok"])
        self.assertIn(
            "version_missing_or_mismatch", [f["code"] for f in r_ver["findings"]]
        )

        # Wrong public key / derived ID
        bad_key = dict(base_doc, key="AAAA")
        r_key = self._audit(json.dumps(bad_key), interval=300)
        self.assertFalse(r_key["ok"])
        codes_key = [f["code"] for f in r_key["findings"]]
        self.assertIn("public_key_missing_or_mismatch", codes_key)
        self.assertIn("derived_extension_id_mismatch", codes_key)

        # Too-frequent check interval (upstream 60 min < 300 min = 5h)
        r_int = self._audit(
            json.dumps(base_doc),
            util_js="const DEFAULT_MANAGEMENT_OPTIONS = { update_period_in_minutes: 60 };",
        )
        self.assertFalse(r_int["ok"])
        self.assertIn(
            "check_interval_too_frequent", [f["code"] for f in r_int["findings"]]
        )

        # Missing check interval fails closed when require_check_interval=True
        r_miss = self._audit(json.dumps(base_doc), interval=None, util_js="")
        self.assertFalse(r_miss["ok"])
        self.assertIn("check_interval_missing", [f["code"] for f in r_miss["findings"]])

        # Unexpected high-risk API permissions
        for bad_perm in (
            "nativeMessaging",
            "debugger",
            "cookies",
            "webRequest",
            "proxy",
        ):
            doc = dict(base_doc, permissions=[*base_doc["permissions"], bad_perm])
            r_p = self._audit(json.dumps(doc), interval=300)
            self.assertFalse(r_p["ok"], bad_perm)
            self.assertIn(
                "unexpected_permission", [f["code"] for f in r_p["findings"]], bad_perm
            )

        # Privileged optional_permissions smuggling
        opt_bad = dict(base_doc, optional_permissions=["debugger"])
        r_opt = self._audit(json.dumps(opt_bad), interval=300)
        self.assertFalse(r_opt["ok"])
        self.assertIn("unexpected_permission", [f["code"] for f in r_opt["findings"]])

        # Broad host_permissions
        for broad in (
            "<all_urls>",
            "*://*/*",
            "https://*/*",
            "http://*/*",
            "file:///*",
        ):
            doc = dict(base_doc, host_permissions=[broad])
            r_h = self._audit(json.dumps(doc), interval=300)
            self.assertFalse(r_h["ok"], broad)
            self.assertIn(
                "broad_host_permission", [f["code"] for f in r_h["findings"]], broad
            )

        # Non-CWS required host_permissions
        doc_host = dict(base_doc, host_permissions=["https://evil.invalid/*"])
        r_unexp = self._audit(json.dumps(doc_host), interval=300)
        self.assertFalse(r_unexp["ok"])
        self.assertIn(
            "unexpected_host_permission", [f["code"] for f in r_unexp["findings"]]
        )

        # Broad content_scripts match
        bad_cs = dict(
            base_doc,
            content_scripts=[{"matches": ["<all_urls>"], "js": ["scripts/inject.js"]}],
        )
        r_cs = self._audit(json.dumps(bad_cs), interval=300)
        self.assertFalse(r_cs["ok"])
        self.assertIn(
            "broad_content_script_match", [f["code"] for f in r_cs["findings"]]
        )

        # Broad externally_connectable
        bad_ec = dict(base_doc, externally_connectable={"matches": ["https://*/*"]})
        r_ec = self._audit(json.dumps(bad_ec), interval=300)
        self.assertFalse(r_ec["ok"])
        self.assertIn(
            "broad_externally_connectable", [f["code"] for f in r_ec["findings"]]
        )

        # Critical file SHA-256 tamper + traversal path rejection
        tampered = self._audit(
            json.dumps(base_doc),
            interval=300,
            file_hashes=[
                ("scripts/background.js", "0" * 64),
                ("../escape.js", "0" * 64),
            ],
            mem_files=[("scripts/background.js", b"tampered-bytes")],
        )
        self.assertFalse(tampered["ok"])
        t_codes = [f["code"] for f in tampered["findings"]]
        self.assertIn("critical_file_hash_mismatch", t_codes)
        self.assertIn("invalid_critical_file_path", t_codes)

        # Oversized (> 256 KiB) and deep nesting (> 32)
        bounds = self.run_json("AUDIT_OVERSIZED 300000", "AUDIT_DEEP_JSON 64")
        self.assertFalse(bounds[0]["ok"])
        self.assertEqual(bounds[0]["findings"][0]["code"], "manifest_too_large")
        self.assertFalse(bounds[1]["ok"])
        self.assertEqual(bounds[1]["findings"][0]["code"], "manifest_parse_error")


class CrxUpdateValidationAndBackoffTest(WebstoreIntegrityProbeBase):
    def test_extension_id_validation_and_key_derivation(self) -> None:
        manifest = json.loads(MANIFEST_JSON.read_text(encoding="utf-8"))
        cmds = [
            f"IS_VALID_ID {to_hex(BUNDLED_ID)}",
            f"IS_VALID_ID {to_hex('a' * 32)}",
            f"IS_VALID_ID {to_hex('p' * 32)}",
            f"IS_VALID_ID {to_hex('A' * 32)}",  # uppercase rejected
            f"IS_VALID_ID {to_hex('q' + 'a' * 31)}",  # > 'p' rejected
            f"IS_VALID_ID {to_hex('0' + 'a' * 31)}",  # digit rejected
            f"IS_VALID_ID {to_hex('a' * 31)}",  # too short
            f"IS_VALID_ID {to_hex('a' * 33)}",  # too long
            f"IS_VALID_ID {to_hex('')}",
            f"DERIVE_ID {to_hex(manifest['key'])}",
            f"DERIVE_ID {to_hex('not!valid!base64')}",
        ]
        out = self.run_session(*cmds)
        self.assertEqual(out[:9], ["1", "1", "1", "0", "0", "0", "0", "0", "0"])
        self.assertEqual(out[9], BUNDLED_ID)
        self.assertEqual(out[10], "-")

    def test_version_parsing_and_monotonic_comparison(self) -> None:
        valid_versions = [
            ("1", "1 1 0 0 0 1"),
            ("1.2", "1 1 2 0 0 2"),
            ("1.2.3", "1 1 2 3 0 3"),
            ("1.5.5.4", "1 1 5 5 4 4"),
            ("0.0.0.1", "1 0 0 0 1 4"),
            ("65535.0.65535.1", "1 65535 0 65535 1 4"),
        ]
        invalid_versions = [
            "",
            ".1",
            "1.",
            "1..2",
            "1.2.3.4.5",
            "01.2",
            "1.02",
            "65536.0",
            "1.2.3-beta",
            "v1.2.3",
            "1.2.3 ",
            "-1.0",
        ]
        cmds = [f"PARSE_VER {to_hex(v)}" for v, _ in valid_versions] + [
            f"PARSE_VER {to_hex(v)}" for v in invalid_versions
        ]
        out = self.run_session(*cmds)
        for idx, (ver, want) in enumerate(valid_versions):
            self.assertEqual(out[idx], want, ver)
        for idx, ver in enumerate(invalid_versions, start=len(valid_versions)):
            self.assertEqual(out[idx], "0", f"Should reject version {ver!r}")

        cmp_cases = [
            ("1.2.3", "1.2.4", "-1 1"),
            ("1.9", "1.10", "-1 1"),
            ("1.2", "1.2.0.1", "-1 1"),
            ("1.2", "1.2.0", "0 0"),
            ("1.2.3", "1.2.3", "0 0"),
            ("1.2.4", "1.2.3", "1 0"),
            ("2.0", "1.999.999.999", "1 0"),
            ("bad", "1.2.4", "invalid 0"),
        ]
        cmp_out = self.run_session(
            *(f"CMP_VER {to_hex(a)} {to_hex(b)}" for a, b, _ in cmp_cases)
        )
        for (a, b, want), got in zip(cmp_cases, cmp_out, strict=True):
            self.assertEqual(got, want, f"{a} vs {b}")

    def test_update_url_pinning_accepts_cws_and_rejects_attacks(self) -> None:
        good_urls = [
            "https://clients2.google.com/service/update2/crx",
            (
                "https://clients2.google.com/service/update2/crx"
                f"?response=updatecheck&acceptformat=crx3&prodversion=159.0.0.0"
                f"&x=id%3D{VALID_EXT_ID}%26uc"
            ),
            (
                "https://CLIENTS2.GOOGLE.COM:443/service/update2/crx"
                f"?response=redirect&acceptformat=crx3&x=id%3D{VALID_EXT_ID}%26uc"
            ),
            "https://clients2.googleusercontent.com/crx/blobs/AbCdEf123/ext_1_2_4_0.crx",
            "https://clients2.googleusercontent.com/crx/download/payload.crx?e=123",
        ]
        bad_urls = [
            ("", "empty_or_too_long"),
            (
                "https://clients2.google.com/service/update2/crx?" + ("a" * 4100),
                "empty_or_too_long",
            ),
            ("http://clients2.google.com/service/update2/crx", "insecure_scheme"),
            ("HTTP://clients2.googleusercontent.com/crx/a.crx", "insecure_scheme"),
            ("ftp://clients2.google.com/service/update2/crx", "unsupported_scheme"),
            ("file:///C:/ext.crx", "unsupported_scheme"),
            ("javascript:alert(1)", "malformed_url"),
            ("//clients2.google.com/service/update2/crx", "malformed_url"),
            (
                "https://user:pass@clients2.google.com/service/update2/crx",
                "embedded_credentials",
            ),
            (
                "https://clients2.google.com@evil.invalid/service/update2/crx",
                "embedded_credentials",
            ),
            (
                "https://clients2.google.com\\@evil.invalid/service/update2/crx",
                "backslash_not_allowed",
            ),
            (
                "https://clients2.google.com/service/update2/crx#frag",
                "fragment_not_allowed",
            ),
            (
                "https://clients2.google.com/service/update2/crx\r\nX: 1",
                "control_or_whitespace_char",
            ),
            ("https://clients2.google.com:8443/service/update2/crx", "disallowed_port"),
            ("https://clients2.google.com:80/service/update2/crx", "disallowed_port"),
            (
                "https://clients2.google.com.evil.invalid/service/update2/crx",
                "disallowed_host",
            ),
            ("https://evil-clients2.google.com/service/update2/crx", "disallowed_host"),
            ("https://sub.clients2.google.com/service/update2/crx", "disallowed_host"),
            ("https://clients2.google.com./service/update2/crx", "disallowed_host"),
            ("https://raw.githubusercontent.com/attacker/ext.crx", "disallowed_host"),
            ("https://[::1]/service/update2/crx", "disallowed_host"),
            (
                "https://clients2.google.com/service/update2/crx/extra",
                "disallowed_path",
            ),
            ("https://clients2.google.com/other", "disallowed_path"),
            ("https://clients2.googleusercontent.com/", "disallowed_path"),
            (
                "https://clients2.google.com/service/update2/crx/../evil",
                "path_traversal",
            ),
            (
                "https://clients2.googleusercontent.com/crx/../secret.crx",
                "path_traversal",
            ),
            (
                "https://clients2.googleusercontent.com/crx/%2e%2e/secret.crx",
                "path_traversal",
            ),
            (
                "https://clients2.googleusercontent.com/crx/%252e%252e/secret.crx",
                "path_traversal",
            ),
            (
                "https://clients2.googleusercontent.com/crx/%2fsecret.crx",
                "path_traversal",
            ),
            (
                "https://clients2.googleusercontent.com/crx//double.crx",
                "path_traversal",
            ),
            (
                "https://clients2.google.com/service/update2/crx?url=https://evil.invalid/p.crx",
                "disallowed_query_redirect",
            ),
            (
                "https://clients2.google.com/service/update2/crx?url=https%253A%252F%252Fevil.invalid%252Fp.crx",
                "disallowed_query_redirect",
            ),
            (
                "https://clients2.google.com/service/update2/crx?x=id%3D"
                + ("b" * 32)
                + "%26uc",
                "extension_id_mismatch_in_url",
            ),
            (
                "https://clients2.google.com/service/update2/crx?x=id%3Dnotvalidid%26uc",
                "extension_id_mismatch_in_url",
            ),
        ]

        cmds = [f"VALIDATE_URL {to_hex(u)} {to_hex(VALID_EXT_ID)}" for u in good_urls]
        cmds.extend(
            f"VALIDATE_URL {to_hex(u)} {to_hex(VALID_EXT_ID)}" for u, _ in bad_urls
        )
        res = self.run_json(*cmds)
        for idx, u in enumerate(good_urls):
            self.assertTrue(res[idx]["valid"], f"Should accept {u}: {res[idx]}")
            self.assertEqual(res[idx]["reason"], "ok", u)
        for idx, (u, want_reason) in enumerate(bad_urls, start=len(good_urls)):
            self.assertFalse(res[idx]["valid"], f"MUST reject {u}: {res[idx]}")
            self.assertEqual(res[idx]["reason"], want_reason, f"{u}: {res[idx]}")

    def test_validate_extension_update_request_redirects_versions_and_backoff(
        self,
    ) -> None:
        cws_url = (
            "https://clients2.google.com/service/update2/crx"
            f"?response=redirect&acceptformat=crx3&x=id%3D{VALID_EXT_ID}%26uc"
        )
        cdn_url = "https://clients2.googleusercontent.com/crx/blobs/blob1/ext.crx"

        def req_cmd(
            *,
            ext_id: str = VALID_EXT_ID,
            url: str = cws_url,
            cur_ver: str = "1.2.3",
            cand_ver: str = "1.2.4",
            allow_init: bool = False,
            failures: int = 0,
            last_ts: int = 0,
            now_ts: int = 10000,
            redirects: list[str] | None = None,
        ) -> str:
            hops = redirects or []
            parts = [
                "VALIDATE_UPDATE",
                to_hex(ext_id),
                to_hex(url),
                to_hex(cur_ver),
                to_hex(cand_ver),
                "1" if allow_init else "0",
                str(failures),
                str(last_ts),
                str(now_ts),
                str(len(hops)),
                *(to_hex(h) for h in hops),
            ]
            return " ".join(parts)

        cmds = [
            # 0. Clean monotonic update with pinned CDN redirect
            req_cmd(redirects=[cdn_url]),
            # 1. Invalid extension ID
            req_cmd(ext_id="bad_extension_id"),
            # 2. HTTP update URL
            req_cmd(url="http://clients2.google.com/service/update2/crx"),
            # 3. Arbitrary redirect host rejected
            req_cmd(redirects=[cdn_url, "https://attacker.invalid/evil.crx"]),
            # 4. Redirect HTTP downgrade rejected
            req_cmd(redirects=["http://clients2.googleusercontent.com/crx/a.crx"]),
            # 5. Too many redirect hops (> 5)
            req_cmd(redirects=[cdn_url] * 6),
            # 6. Version downgrade rejected
            req_cmd(cur_ver="1.2.4", cand_ver="1.2.3"),
            # 7. Version replay rejected (1.2 == 1.2.0)
            req_cmd(cur_ver="1.2", cand_ver="1.2.0"),
            # 8. Candidate version 0.0.0.0 rejected
            req_cmd(cur_ver="", cand_ver="0.0.0.0", allow_init=True),
            # 9. Initial install allowed when flag set
            req_cmd(cur_ver="", cand_ver="1.0.0", allow_init=True),
            # 10. Active backoff blocks premature retry (failure 2 -> 600s wait)
            req_cmd(failures=2, last_ts=10000, now_ts=10200),
            # 11. Elapsed backoff allows retry
            req_cmd(failures=2, last_ts=10000, now_ts=10600),
            # 12. Redirect hop swapping x=id=... to another extension ID rejected
            req_cmd(
                redirects=[
                    "https://clients2.google.com/service/update2/crx"
                    f"?response=redirect&x=id%3D{'b' * 32}%26uc"
                ]
            ),
            # 13. CDN redirect hop swapping id=... query param rejected
            req_cmd(redirects=[cdn_url, f"{cdn_url}?id={'c' * 32}"]),
            # 14. Redirect hop keeping matching extension ID allowed
            req_cmd(
                redirects=[
                    "https://clients2.google.com/service/update2/crx"
                    f"?response=redirect&x=id%3D{VALID_EXT_ID}%26uc",
                    cdn_url,
                ]
            ),
        ]
        res = self.run_json(*cmds)
        self.assertTrue(res[0]["allowed"])
        self.assertEqual(res[0]["reason"], "allowed")
        self.assertFalse(res[1]["allowed"])
        self.assertEqual(res[1]["reason"], "invalid_extension_id")
        self.assertFalse(res[2]["allowed"])
        self.assertEqual(res[2]["reason"], "insecure_update_scheme")
        self.assertFalse(res[3]["allowed"])
        self.assertEqual(res[3]["reason"], "disallowed_redirect_url")
        self.assertEqual(res[3]["rejected_redirect_index"], 1)
        self.assertFalse(res[4]["allowed"])
        self.assertEqual(res[4]["reason"], "disallowed_redirect_url")
        self.assertEqual(res[4]["rejected_redirect_index"], 0)
        self.assertFalse(res[5]["allowed"])
        self.assertEqual(res[5]["reason"], "too_many_redirects")
        self.assertFalse(res[6]["allowed"])
        self.assertEqual(res[6]["reason"], "version_downgrade")
        self.assertFalse(res[7]["allowed"])
        self.assertEqual(res[7]["reason"], "version_replay_or_same")
        self.assertFalse(res[8]["allowed"])
        self.assertEqual(res[8]["reason"], "invalid_candidate_version")
        self.assertTrue(res[9]["allowed"])
        self.assertFalse(res[10]["allowed"])
        self.assertEqual(res[10]["reason"], "backoff_active")
        self.assertEqual(res[10]["backoff"]["next_retry_delay_seconds"], 600)
        self.assertEqual(res[10]["backoff"]["remaining_wait_seconds"], 400)
        self.assertTrue(res[11]["allowed"])
        self.assertTrue(res[11]["backoff"]["retry_allowed_now"])
        self.assertFalse(res[12]["allowed"])
        self.assertEqual(res[12]["reason"], "disallowed_redirect_url")
        self.assertEqual(res[12]["rejected_redirect_index"], 0)
        self.assertFalse(res[13]["allowed"])
        self.assertEqual(res[13]["reason"], "disallowed_redirect_url")
        self.assertEqual(res[13]["rejected_redirect_index"], 1)
        self.assertTrue(res[14]["allowed"])
        self.assertEqual(res[14]["reason"], "allowed")

    def test_exponential_backoff_progression_cap_clock_rollback_and_jitter(
        self,
    ) -> None:
        cmds = [
            f"BACKOFF 0 1000 1000 300 86400 10 6 0 {to_hex(VALID_EXT_ID)}",
            f"BACKOFF 1 1000 1100 300 86400 10 6 0 {to_hex(VALID_EXT_ID)}",
            f"BACKOFF 2 1000 1100 300 86400 10 6 0 {to_hex(VALID_EXT_ID)}",
            f"BACKOFF 3 1000 1100 300 86400 10 6 0 {to_hex(VALID_EXT_ID)}",
            f"BACKOFF 6 1000 1100 300 86400 10 6 0 {to_hex(VALID_EXT_ID)}",
            f"BACKOFF 1000 1000 1100 300 86400 10 6 0 {to_hex(VALID_EXT_ID)}",
            # Clock rollback (now < last_failure): bounded wait, no underflow!
            f"BACKOFF 2 5000 1000 300 86400 10 6 0 {to_hex(VALID_EXT_ID)}",
            # Deterministic 10% jitter stays within [540, 660] for base 600s
            f"BACKOFF 2 1000 1100 300 86400 10 6 10 {to_hex(VALID_EXT_ID)}",
            f"BACKOFF 2 1000 1100 300 86400 10 6 10 {to_hex(VALID_EXT_ID)}",
            # Extreme INT64_MAX delay with 25% jitter must never overflow signed int64
            f"BACKOFF 1 1000 1100 {(1 << 63) - 1} {(1 << 63) - 1} 10 6 25 {to_hex('seed-pos')}",
            f"BACKOFF 10 1000 1100 {(1 << 62)} {(1 << 63) - 1} 10 6 25 {to_hex('seed-neg')}",
            f"BACKOFF 10 1000 1100 {(1 << 62)} {(1 << 63) - 1} 10 6 25 {to_hex('seed-alt')}",
        ]
        res = self.run_json(*cmds)
        for r in res:
            self.assertNotIn("\u2014", r["diagnostic_summary"])

        self.assertEqual(res[0]["state"], "ready")
        self.assertEqual(res[0]["next_retry_delay_seconds"], 0)
        self.assertTrue(res[0]["retry_allowed_now"])

        self.assertEqual(res[1]["state"], "retry_scheduled")
        self.assertEqual(res[1]["next_retry_delay_seconds"], 300)
        self.assertEqual(res[1]["remaining_wait_seconds"], 200)
        self.assertFalse(res[1]["retry_allowed_now"])

        self.assertEqual(res[2]["next_retry_delay_seconds"], 600)
        self.assertEqual(res[3]["next_retry_delay_seconds"], 1200)

        self.assertEqual(res[4]["state"], "degraded_paused")
        self.assertEqual(res[4]["next_retry_delay_seconds"], 9600)

        self.assertEqual(res[5]["state"], "degraded_paused")
        self.assertEqual(res[5]["next_retry_delay_seconds"], 86400)
        self.assertTrue(res[5]["capped_at_max"])

        self.assertFalse(res[6]["retry_allowed_now"])
        self.assertEqual(res[6]["remaining_wait_seconds"], 600)

        self.assertGreaterEqual(res[7]["next_retry_delay_seconds"], 540)
        self.assertLessEqual(res[7]["next_retry_delay_seconds"], 660)
        self.assertEqual(
            res[7]["next_retry_delay_seconds"], res[8]["next_retry_delay_seconds"]
        )

        i64_max = (1 << 63) - 1
        self.assertEqual(res[9]["next_retry_delay_seconds"], i64_max)
        for idx in (10, 11):
            self.assertGreaterEqual(res[idx]["next_retry_delay_seconds"], 1 << 62)
            self.assertLessEqual(res[idx]["next_retry_delay_seconds"], i64_max)
            self.assertTrue(res[idx]["capped_at_max"])


class PermissionEscalationDetectorTest(WebstoreIntegrityProbeBase):
    def _analyze(
        self,
        old_perms: list[str],
        old_hosts: list[str],
        new_perms: list[str],
        new_hosts: list[str],
        *,
        ext_id: str = VALID_EXT_ID,
        ext_name: str = "Color Picker",
    ) -> dict[str, Any]:
        parts = [
            "ESCALATION",
            to_hex(ext_id),
            to_hex(ext_name),
            str(len(old_perms)),
            *(to_hex(p) for p in old_perms),
            str(len(old_hosts)),
            *(to_hex(h) for h in old_hosts),
            str(len(new_perms)),
            *(to_hex(p) for p in new_perms),
            str(len(new_hosts)),
            *(to_hex(h) for h in new_hosts),
        ]
        (rep,) = self.run_json(" ".join(parts))
        self.assertNotIn("\u2014", rep["user_summary"])
        for f in rep["findings"]:
            self.assertNotIn("\u2014", f["user_warning"])
            self.assertTrue(f["user_warning"].strip())
        return rep

    def test_flags_all_fifteen_required_high_risk_capabilities(self) -> None:
        required_api = [
            "cookies",
            "webRequest",
            "webRequestBlocking",
            "clipboardRead",
            "clipboardWrite",
            "nativeMessaging",
            "debugger",
            "proxy",
            "downloads",
            "history",
            "management",
            "tabs",
            "privacy",
        ]
        for cap in required_api:
            with self.subTest(capability=cap):
                rep = self._analyze(["storage"], [], ["storage", cap], [])
                self.assertTrue(rep["has_high_risk_escalation"], cap)
                self.assertTrue(rep["block_silent_update"], cap)
                self.assertIn(rep["max_risk"], ("high", "critical"), cap)
                self.assertEqual([f["capability"] for f in rep["findings"]], [cap], cap)
                self.assertEqual(rep["findings"][0]["category"], "api_permission")

        # Broad host capabilities (<all_urls>, *://*/*, https://*/*, http://*/*,
        # file:///*, and TLD wildcard) in either host_permissions or permissions.
        for host_cap in (
            "<all_urls>",
            "*://*/*",
            "https://*/*",
            "http://*/*",
            "file:///*",
            "https://*.com/*",
        ):
            with self.subTest(host_capability=host_cap):
                rep = self._analyze(
                    ["storage"],
                    ["https://docs.example.invalid/*"],
                    ["storage"],
                    ["https://docs.example.invalid/*", host_cap],
                )
                self.assertTrue(rep["has_high_risk_escalation"], host_cap)
                self.assertTrue(rep["block_silent_update"], host_cap)
                self.assertEqual(rep["max_risk"], "critical", host_cap)
                self.assertEqual([f["capability"] for f in rep["findings"]], [host_cap])
                self.assertEqual(rep["findings"][0]["category"], "host_permission")

    def test_compromised_extension_multi_escalation_ordering_and_sanitization(
        self,
    ) -> None:
        rep = self._analyze(
            ["storage"],
            ["https://notes.example.invalid/*"],
            ["storage", "cookies", "nativeMessaging", "debugger", "cookies"],
            ["https://notes.example.invalid/*", "<ALL_URLS>"],
            ext_name="Sold Extension \u2014 Now Malicious\n",
        )
        self.assertTrue(rep["has_high_risk_escalation"])
        self.assertTrue(rep["block_silent_update"])
        self.assertEqual(rep["max_risk"], "critical")
        self.assertNotIn("\u2014", rep["user_summary"])
        self.assertNotIn("\n", rep["user_summary"])
        # Critical findings sorted alphabetically before high findings.
        self.assertEqual(
            [f["capability"] for f in rep["findings"]],
            ["<all_urls>", "debugger", "nativeMessaging", "cookies"],
        )

    def test_no_false_positives_on_unchanged_reduced_mv2_to_mv3_or_benign(
        self,
    ) -> None:
        # 1. Already-granted high-risk permissions unchanged
        r1 = self._analyze(
            ["storage", "cookies", "tabs"],
            ["<all_urls>"],
            ["storage", "cookies", "tabs", "alarms"],
            ["<all_urls>"],
        )
        self.assertFalse(r1["has_high_risk_escalation"])
        self.assertFalse(r1["block_silent_update"])
        self.assertEqual(r1["findings"], [])
        self.assertEqual(r1["newly_added_permissions"], ["alarms"])

        # 2. Privilege reduction (removing cookies & <all_urls>)
        r2 = self._analyze(
            ["storage", "cookies"],
            ["<all_urls>"],
            ["storage"],
            ["https://docs.example.invalid/*"],
        )
        self.assertFalse(r2["has_high_risk_escalation"])
        self.assertFalse(r2["block_silent_update"])
        self.assertEqual(r2["removed_permissions"], ["cookies"])
        self.assertEqual(r2["removed_host_permissions"], ["<all_urls>"])

        # 3. MV2 -> MV3 move of already-granted host pattern from permissions to
        #    host_permissions must NOT false-positive.
        r3 = self._analyze(
            ["storage", "<all_urls>"],
            [],
            ["storage"],
            ["<all_urls>"],
        )
        self.assertFalse(r3["has_high_risk_escalation"])
        self.assertFalse(r3["block_silent_update"])

        # 4. Narrow single-site host addition is moderate, not high-risk block
        r4 = self._analyze(
            ["storage"],
            ["https://a.example.invalid/*"],
            ["storage"],
            ["https://a.example.invalid/*", "https://b.example.invalid/*"],
        )
        self.assertFalse(r4["has_high_risk_escalation"])
        self.assertFalse(r4["block_silent_update"])
        self.assertEqual(r4["max_risk"], "moderate")
        self.assertEqual(
            r4["newly_added_host_permissions"], ["https://b.example.invalid/*"]
        )

        # 5. Escalation from *://*/* to <all_urls> (adds file:// & ftp://) MUST flag
        r5 = self._analyze(
            ["storage"],
            ["*://*/*"],
            ["storage"],
            ["*://*/*", "<all_urls>"],
        )
        self.assertTrue(r5["has_high_risk_escalation"])
        self.assertTrue(r5["block_silent_update"])
        self.assertEqual([f["capability"] for f in r5["findings"]], ["<all_urls>"])


if __name__ == "__main__":
    unittest.main()
