#!/usr/bin/env python3
"""Offline tests for update verification, downgrade protection, and recovery.

Exercises:
  1. Real production C++20 policy code (`components/boring/update/update_policy.cc`)
     compiled directly into a standalone probe (`update_recovery_probe.cc`).
  2. Strict clang-cl /Zs /WX checks (standalone C++20 + real Chromium 159 headers
     on both `update_policy.cc` and `browser_updater.cc`).
  3. Existing `browser_updater.{h,cc}`, `update/BUILD.gn`, and `connections.json`
     contracts preserved 100%, zero em dashes, zero Chromium patches touched.
  4. Pure-Python RFC 8032 Ed25519 vectors and every offline loopback recovery
     scenario in `boring-core/tools/verify_update_recovery.py`.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_update_recovery.py
"""

from __future__ import annotations

import base64
import contextlib
import io
import json
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
CORE = TESTS.parents[1]
TOOLS = CORE / "tools"
UPDATE_DIR = CORE / "components" / "boring" / "update"
POLICY_H = UPDATE_DIR / "update_policy.h"
POLICY_CC = UPDATE_DIR / "update_policy.cc"
UPDATER_H = UPDATE_DIR / "browser_updater.h"
UPDATER_CC = UPDATE_DIR / "browser_updater.cc"
UPDATE_GN = UPDATE_DIR / "BUILD.gn"
HARNESS_PY = TOOLS / "verify_update_recovery.py"
PROBE_CC = TESTS / "update_recovery_probe.cc"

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
LIKE_UPDATER_OBJ = "obj/components/boring/update/update/browser_updater.obj"

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import check_connections  # noqa: E402
import make_appcast  # noqa: E402
import verify_update_recovery as recovery_harness  # noqa: E402


def to_hex(text: str | bytes) -> str:
    raw = text.encode("utf-8") if isinstance(text, str) else text
    return raw.hex() if raw else "-"


def from_hex(text: str) -> str:
    return "" if text == "-" else bytes.fromhex(text).decode("utf-8")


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


def _resolve_ninja_compiler_cmd(
    base_cmd: list[str],
    src: Path,
    gen_include: Path | None,
) -> list[str]:
    cmd = check_compile.retarget(base_cmd, src.resolve(), None)
    # Handle ninja -t msvc wrapper if present.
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


class UpdateRecoveryContractTest(unittest.TestCase):
    def test_no_em_dashes_across_update_files(self) -> None:
        files = (
            POLICY_H,
            POLICY_CC,
            UPDATER_H,
            UPDATER_CC,
            UPDATE_GN,
            HARNESS_PY,
            PROBE_CC,
        )
        for path in files:
            self.assertTrue(path.is_file(), f"Missing update file: {path}")
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, path.name)
            self.assertNotIn("&mdash;", text.lower(), path.name)
            self.assertNotIn("&#8212;", text, path.name)
            self.assertNotIn("&#x2014;", text.lower(), path.name)

    def test_update_policy_is_pure_cpp20_without_network_or_chromium_deps(self) -> None:
        for path in (POLICY_H, POLICY_CC):
            raw = path.read_text(encoding="utf-8")
            code = "\n".join(
                ln
                for ln in raw.splitlines()
                if not ln.lstrip().startswith(("//", "/*", "*"))
            )
            for forbidden in (
                '#include "base/',
                '#include "chrome/',
                '#include "content/',
                '#include "net/',
                '#include "services/network/',
                '#include "url/',
                "SimpleURLLoader",
                "URLLoaderFactory",
                "WinHttp",
                "InternetOpen",
                "set_appcast_url",
                "http://",
                "https://",
            ):
                self.assertNotIn(forbidden, code, f"{forbidden!r} in {path.name}")

    def test_build_gn_targets_and_dependencies(self) -> None:
        gn = UPDATE_GN.read_text(encoding="utf-8")
        self.assertIn('source_set("update_policy")', gn)
        self.assertIn('static_library("update")', gn)
        for token in (
            '"update_policy.cc"',
            '"update_policy.h"',
            '"browser_updater.cc"',
            '"browser_updater.h"',
            '":update_policy"',
            '":winsparkle_dll"',
            '":winsparkle_notices"',
        ):
            self.assertIn(token, gn)

        policy_block = gn.split('source_set("update_policy")', 1)[1].split(
            'static_library("update")', 1
        )[0]
        for forbidden_dep in ("//base", "//content/", "//chrome/", "//net", "//url"):
            self.assertNotIn(forbidden_dep, policy_block)

        if CHROMIUM_159_SRC.is_dir():
            for dep in re.findall(r'"(//[^"]+)"', gn):
                rel = dep[2:].split(":", 1)[0]
                if rel.startswith("components/boring/"):
                    self.assertTrue(
                        (CORE / rel / "BUILD.gn").is_file(),
                        f"Boring GN dep missing: {dep}",
                    )
                else:
                    self.assertTrue(
                        (CHROMIUM_159_SRC / rel / "BUILD.gn").is_file(),
                        f"Chromium 159 GN dep missing: {dep}",
                    )

    def test_browser_updater_contracts_and_connections_manifest_preserved(self) -> None:
        h_text = UPDATER_H.read_text(encoding="utf-8")
        for symbol in (
            "class BrowserUpdater",
            "kStarting",
            "kReady",
            "kNoKey",
            "kNotInstalled",
            "kNoLibrary",
            "kDisabled",
            "static void StartOnce(base::RepeatingClosure request_exit);",
            "static State GetState();",
            "static bool IsAutomatic();",
            "static void SetAutomatic(bool automatic);",
            "static void CheckNow();",
            "static std::string BuildVersion();",
        ):
            self.assertIn(symbol, h_text)

        # make_appcast.read_update_key must still parse kUpdateKey from browser_updater.cc.
        key = make_appcast.read_update_key(str(UPDATER_CC))
        self.assertTrue(recovery_harness.is_valid_ed25519_public_key_b64(key))

        # connections.json integrity check must stay 100% clean.
        self.assertEqual(check_connections.check(CORE), [])

    def test_harness_is_offline_loopback_only_with_zero_browser_launch(self) -> None:
        src = HARNESS_PY.read_text(encoding="utf-8")
        code = "\n".join(
            ln for ln in src.splitlines() if not ln.lstrip().startswith("#")
        )
        for forbidden in ("subprocess", "Popen(", '"0.0.0.0"', "'0.0.0.0'", "urlopen("):
            self.assertNotIn(
                forbidden, code, f"{forbidden!r} in verify_update_recovery.py"
            )

    def test_clang_cl_strict_standalone_syntax_check(self) -> None:
        clang_cl = find_clang_cl()
        if not clang_cl:
            self.skipTest("clang-cl is not installed here")
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("Visual Studio 2022 headers are not installed here")

        env, _cl = _probe_cache._vcvars_env(vcvars)
        for src in (POLICY_CC, PROBE_CC):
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
                    f"clang-cl /Zs /WX failed on {src.name}:\n{done.stdout}\n{done.stderr}",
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

        base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, LIKE_UPDATER_OBJ)
        for src in (POLICY_CC, UPDATER_CC):
            with self.subTest(source=src.name):
                cmd = _resolve_ninja_compiler_cmd(base_cmd, src, gen_include)
                cmd.extend(
                    [
                        "/WX",
                        "/clang:-Wall",
                        "/clang:-Wextra",
                        "/clang:-Wno-unused-parameter",
                        "/clang:-Wexit-time-destructors",
                        "/clang:-Wshadow",
                        "/clang:-Werror",
                    ]
                )
                done = subprocess.run(
                    cmd,
                    cwd=CHROMIUM_159_OUT,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=120,
                )
                self.assertEqual(
                    done.returncode,
                    0,
                    f"Chromium 159 clang-cl /Zs /WX failed on {src.name}:\n"
                    f"STDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
                )


class UpdatePolicyCppProbeTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.exe = _probe_cache.build_probe(
            "update_recovery_probe",
            [PROBE_CC, POLICY_CC],
            include_dirs=[CORE],
        )

    def run_session(self, *commands: str) -> list[str]:
        assert self.exe is not None
        done = subprocess.run(
            [self.exe],
            input="\n".join(commands) + "\n",
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        lines = done.stdout.splitlines()
        self.assertEqual(len(lines), len(commands), lines)
        return lines

    def test_strict_five_part_version_parsing(self) -> None:
        valid = [
            ("159.0.8154.58.1", "159.0.8154.58", "1"),
            ("159.0.8154.112.1", "159.0.8154.112", "1"),
            ("160.0.8200.0.1", "160.0.8200.0", "1"),
            ("1.0.0.0.1", "1.0.0.0", "1"),
            ("4294967295.0.0.0.1", "4294967295.0.0.0", "1"),
        ]
        invalid = [
            "",
            "159.0.8154.112",
            "159.0.8154.112.1.0",
            "0.0.8154.112.1",
            "159.0.8154.112.0",
            "0159.0.8154.112.1",
            "159.00.8154.112.1",
            "159.0.8154.058.1",
            "159.0.8154.112.01",
            "v159.0.8154.112.1",
            " 159.0.8154.112.1",
            "159.0.8154.112.1 ",
            "159.0.8154.112.1-beta",
            "159.0.8154.112.1+meta",
            "+159.0.8154.112.1",
            "-1.0.8154.112.1",
            "159..8154.112.1",
            ".159.0.8154.112.1",
            "159.0.8154.112.1.",
            "4294967296.0.0.0.1",
        ]
        cmds = [f"PARSE_VERSION {to_hex(v)}" for v, _, _ in valid] + [
            f"PARSE_VERSION {to_hex(v)}" for v in invalid
        ]
        out = self.run_session(*cmds)
        for idx, (ver, cr, rel) in enumerate(valid):
            self.assertEqual(out[idx], f"OK {ver} {cr} {rel}", ver)
        for offset, bad in enumerate(invalid):
            self.assertEqual(out[len(valid) + offset], "INVALID", repr(bad))

    def test_strict_monotonic_upgrade_and_same_chromium_rejection(self) -> None:
        cases = [
            ("159.0.8154.58.1", "159.0.8154.112.1", "allow"),
            ("159.0.8154.112.9", "160.0.8200.0.1", "allow"),
            ("159.0.8154.112.1", "159.1.0.0.1", "allow"),
            ("159.0.8154.112.1", "159.0.8154.58.1", "reject_downgrade"),
            ("159.0.8154.58.2", "159.0.8154.58.1", "reject_downgrade"),
            ("160.0.0.0.1", "159.9.9999.999.9", "reject_downgrade"),
            ("159.0.8154.58.1", "159.0.8154.58.2", "reject_same_chromium_version"),
            ("159.0.8154.58.1", "159.0.8154.58.1", "reject_same_chromium_version"),
            ("bad", "159.0.8154.112.1", "reject_invalid_current_version"),
            ("159.0.8154.58.1", "159.0.8154.112", "reject_invalid_candidate_version"),
        ]
        cmds = [f"UPGRADE {to_hex(a)} {to_hex(b)}" for a, b, _ in cases]
        out = self.run_session(*cmds)
        for idx, (cur, cand, expected) in enumerate(cases):
            self.assertEqual(out[idx], expected, f"{cur} -> {cand}")
            # Cross-check exact Python parity.
            self.assertEqual(
                recovery_harness.evaluate_version_upgrade(cur, cand),
                expected,
                f"parity {cur} -> {cand}",
            )

    def test_pinned_feed_and_enclosure_url_validation(self) -> None:
        feed_cases = [
            (
                "https://jd-d3v.github.io/boring-web-browser/appcast.xml",
                0,
                "allow",
            ),
            (
                "https://JD-D3V.GITHUB.IO:443/boring-web-browser/appcast.xml",
                0,
                "allow",
            ),
            (
                "http://jd-d3v.github.io/boring-web-browser/appcast.xml",
                0,
                "reject_insecure_scheme",
            ),
            (
                "HTTP://jd-d3v.github.io/boring-web-browser/appcast.xml",
                0,
                "reject_insecure_scheme",
            ),
            (
                "ftp://jd-d3v.github.io/boring-web-browser/appcast.xml",
                0,
                "reject_insecure_scheme",
            ),
            (
                "file:///C:/appcast.xml",
                0,
                "reject_insecure_scheme",
            ),
            (
                "https://user:pass@jd-d3v.github.io/boring-web-browser/appcast.xml",
                0,
                "reject_url_credentials",
            ),
            (
                "https://jd-d3v.github.io@evil.invalid/appcast.xml",
                0,
                "reject_url_credentials",
            ),
            (
                "https://github.com/JD-D3V/boring-web-browser/appcast.xml",
                0,
                "reject_untrusted_host",
            ),
            (
                "https://jd-d3v.github.io.evil.invalid/boring-web-browser/appcast.xml",
                0,
                "reject_untrusted_host",
            ),
            (
                "https://evil-jd-d3v.github.io/boring-web-browser/appcast.xml",
                0,
                "reject_untrusted_host",
            ),
            (
                "https://jd-d3v.github.io:8443/boring-web-browser/appcast.xml",
                0,
                "reject_disallowed_port",
            ),
            (
                "https://jd-d3v.github.io/boring-web-browser/../appcast.xml",
                0,
                "reject_path_traversal",
            ),
            (
                "https://jd-d3v.github.io/boring-web-browser/./appcast.xml",
                0,
                "reject_path_traversal",
            ),
            (
                "https://jd-d3v.github.io/boring-web-browser/%2e%2e/appcast.xml",
                0,
                "reject_path_traversal",
            ),
            (
                "https://jd-d3v.github.io/boring-web-browser/%252e%252e/appcast.xml",
                0,
                "reject_path_traversal",
            ),
            (
                "https://jd-d3v.github.io/boring-web-browser/%25252e%25252e/appcast.xml",
                0,
                "reject_path_traversal",
            ),
            (
                "https://jd-d3v.github.io/boring-web-browser/..%2fappcast.xml",
                0,
                "reject_path_traversal",
            ),
            (
                "https://jd-d3v.github.io/boring-web-browser/..;/appcast.xml",
                0,
                "reject_path_traversal",
            ),
            (
                "https://jd-d3v.github.io//boring-web-browser/appcast.xml",
                0,
                "reject_path_traversal",
            ),
            (
                "https://jd-d3v.github.io/boring-web-browser\\appcast.xml",
                0,
                "reject_path_traversal",
            ),
            (
                "https://jd-d3v.github.io/boring-web-browser/appcast.xml%00",
                0,
                "reject_path_traversal",
            ),
            (
                "https://jd-d3v.github.io/boring-web-browser/appcast.xml?x=../y",
                0,
                "reject_path_traversal",
            ),
            (
                "https://jd-d3v.github.io/",
                0,
                "reject_malformed_url",
            ),
            (
                "https://jd-d3v.github.io/boring-web-browser/appcast.xml#frag",
                0,
                "reject_malformed_url",
            ),
            (
                "https://jd-d3v.github.io/boring-web-browser/%ZZ",
                0,
                "reject_malformed_url",
            ),
            (
                "https://jd-d3v.github.io/boring-web-browser/appcast.xml ",
                0,
                "reject_malformed_url",
            ),
            (
                "http://127.0.0.1:8080/appcast.xml",
                0,
                "reject_insecure_scheme",
            ),
            (
                "http://127.0.0.1:8080/appcast.xml",
                1,
                "allow",
            ),
            (
                "http://localhost:8080/appcast.xml",
                1,
                "allow",
            ),
            (
                "http://[::1]:8080/appcast.xml",
                1,
                "allow",
            ),
            (
                "http://example.invalid:8080/appcast.xml",
                1,
                "reject_insecure_scheme",
            ),
            (
                "http://user:pass@127.0.0.1:8080/appcast.xml",
                1,
                "reject_url_credentials",
            ),
            (
                "http://127.0.0.1:8080/../secret.xml",
                1,
                "reject_path_traversal",
            ),
        ]

        enclosure_cases = [
            (
                "https://github.com/JD-D3V/boring-web-browser/releases/download/v6/BoringBrowser_159.0.8154.112.1_installer_x64.exe",
                0,
                "allow",
            ),
            (
                "https://objects.githubusercontent.com/github-production-release-asset/123?sig=abc&exp=456",
                0,
                "allow",
            ),
            (
                "https://release-assets.githubusercontent.com/asset/installer.exe",
                0,
                "allow",
            ),
            (
                "https://untrusted-cdn.invalid/installer.exe",
                0,
                "reject_untrusted_host",
            ),
        ]

        cmds = [f"FEED_URL {to_hex(u)} {loc}" for u, loc, _ in feed_cases] + [
            f"ENCLOSURE_URL {to_hex(u)} {loc}" for u, loc, _ in enclosure_cases
        ]
        out = self.run_session(*cmds)
        for idx, (url, loc, expected) in enumerate(feed_cases):
            self.assertEqual(out[idx], expected, f"feed {url} (local={loc})")
            self.assertEqual(
                recovery_harness.validate_pinned_url(
                    url,
                    recovery_harness.DEFAULT_ALLOWED_FEED_HOSTS,
                    allow_localhost_http=bool(loc),
                ),
                expected,
                f"parity feed {url}",
            )
        offset = len(feed_cases)
        for idx, (url, loc, expected) in enumerate(enclosure_cases):
            self.assertEqual(out[offset + idx], expected, f"enc {url}")
            self.assertEqual(
                recovery_harness.validate_pinned_url(
                    url,
                    recovery_harness.DEFAULT_ALLOWED_ENCLOSURE_HOSTS,
                    allow_localhost_http=bool(loc),
                ),
                expected,
                f"parity enc {url}",
            )

    def test_ed25519_and_sha256_format_validators(self) -> None:
        real_key = make_appcast.read_update_key(str(UPDATER_CC))
        valid_sig = base64.b64encode(bytes(range(64))).decode("ascii")
        # Non-canonical base64 padding bits (valid_sig ends in "==`; flip low bit of idx 85).
        bad_pad_sig = valid_sig[:85] + ("B" if valid_sig[85] == "A" else "f") + "=="
        bad_pad_key = real_key[:42] + ("p" if real_key[42] == "o" else "B") + "="
        sha_lower = "a" * 64
        sha_upper = "A" * 64
        sha_diff = ("a" * 63) + "b"

        out = self.run_session(
            f"PUBKEY {to_hex(real_key)}",
            f"PUBKEY {to_hex(bad_pad_key)}",
            f"PUBKEY {to_hex('')}",
            f"PUBKEY {to_hex(valid_sig)}",
            f"SIG {to_hex(valid_sig)}",
            f"SIG {to_hex(bad_pad_sig)}",
            f"SIG {to_hex(' ' + valid_sig)}",
            f"SIG {to_hex(real_key)}",
            f"SHA256 {to_hex(sha_lower)}",
            f"SHA256 {to_hex(sha_upper)}",
            f"SHA256 {to_hex('0x' + sha_lower)}",
            f"SHA256 {to_hex('a' * 63)}",
            f"SHA256 {to_hex('g' * 64)}",
            f"SHA256_EQ {to_hex(sha_lower)} {to_hex(sha_upper)}",
            f"SHA256_EQ {to_hex(sha_lower)} {to_hex(sha_diff)}",
            f"SHA256_EQ {to_hex('short')} {to_hex('short')}",
        )
        self.assertEqual(
            out,
            [
                "1",
                "0",
                "0",
                "0",
                "1",
                "0",
                "0",
                "0",
                "1",
                "1",
                "0",
                "0",
                "0",
                "1",
                "0",
                "0",
            ],
        )

    def test_validate_update_offer_all_branches(self) -> None:
        sig = base64.b64encode(bytes(range(64))).decode("ascii")
        sha = "0123456789abcdef" * 4
        feed = "https://jd-d3v.github.io/boring-web-browser/appcast.xml"
        enc = "https://github.com/JD-D3V/boring-web-browser/releases/download/v6/BoringBrowser_159.0.8154.112.1_installer_x64.exe"
        now = 1798000000
        fresh_pub = now - 3600

        def offer_cmd(
            *,
            cur="159.0.8154.58.1",
            cand="159.0.8154.112.1",
            f=feed,
            e=enc,
            s=sig,
            h=sha,
            length=1048576,
            pub=fresh_pub,
            now_ts=now,
            allow_local=0,
        ) -> str:
            return (
                f"OFFER {to_hex(cur)} {to_hex(cand)} {to_hex(f)} {to_hex(e)} "
                f"{to_hex(s)} {to_hex(h)} {length} {pub} {now_ts} {allow_local}"
            )

        out = self.run_session(
            offer_cmd(),
            offer_cmd(cur="159.0.8154.112.1", cand="159.0.8154.58.1"),
            offer_cmd(cur="159.0.8154.58.1", cand="159.0.8154.58.2"),
            offer_cmd(f="http://jd-d3v.github.io/boring-web-browser/appcast.xml"),
            offer_cmd(e="https://evil.invalid/installer.exe"),
            offer_cmd(length=0),
            offer_cmd(length=600 * 1024 * 1024),
            offer_cmd(s=""),
            offer_cmd(s="not-base64"),
            offer_cmd(h=""),
            offer_cmd(h="deadbeef"),
            offer_cmd(pub=now - (31 * 86400)),
            offer_cmd(pub=now + (2 * 86400)),
        )
        expected = [
            ("1", "allow"),
            ("0", "reject_downgrade"),
            ("0", "reject_same_chromium_version"),
            ("0", "reject_insecure_scheme"),
            ("0", "reject_untrusted_host"),
            ("0", "reject_invalid_payload_length"),
            ("0", "reject_invalid_payload_length"),
            ("0", "reject_missing_signature"),
            ("0", "reject_malformed_signature"),
            ("0", "reject_missing_sha256"),
            ("0", "reject_malformed_sha256"),
            ("0", "reject_stale_feed"),
            ("0", "reject_stale_feed"),
        ]
        for idx, (allowed_flag, decision) in enumerate(expected):
            parts = out[idx].split(" ")
            self.assertEqual((parts[0], parts[1]), (allowed_flag, decision), out[idx])
            detail = from_hex(parts[2])
            self.assertTrue(detail)
            self.assertNotIn("\u2014", detail)

    def test_recovery_state_backoff_security_hold_and_rollback(self) -> None:
        now = 1798000000
        backoff_out = self.run_session(
            "BACKOFF 0",
            "BACKOFF 1",
            "BACKOFF 2",
            "BACKOFF 3",
            "BACKOFF 4",
            "BACKOFF 9",
            "BACKOFF 10",
            "BACKOFF 100",
            "BACKOFF_MAX_U32",
            f"STALE 0 {now}",
            f"STALE {now - 30 * 86400} {now}",
            f"STALE {now - 30 * 86400 - 1} {now}",
            f"STALE {now + 86400} {now}",
            f"STALE {now + 86400 + 1} {now}",
        )
        self.assertEqual(
            backoff_out,
            [
                "0",
                "300",
                "600",
                "1200",
                "2400",
                "76800",
                "86400",
                "86400",
                "86400",
                "1",
                "0",
                "1",
                "0",
                "1",
            ],
        )

        # Cross-check C++ vs Python backoff parity.
        for failures, expected in ((0, 0), (1, 300), (2, 600), (3, 1200), (10, 86400)):
            self.assertEqual(
                recovery_harness.compute_backoff_seconds(failures), expected
            )

        # Partial download -> backoff -> clean recovery -> repeated failures -> rollback.
        flow = self.run_session(
            f"REC_RESET {to_hex('159.0.8154.58.1')}",
            f"REC_FAIL partial_download {now} {to_hex('159.0.8154.112.1')}",
            f"REC_CAN_RETRY {now + 100}",
            f"REC_CAN_RETRY {now + 300}",
            f"REC_SUCCESS {to_hex('159.0.8154.112.1')} {now - 60} {now + 300}",
            f"REC_FAIL downgrade_blocked {now + 400} {to_hex('159.0.8154.58.1')}",
            f"REC_RESET {to_hex('159.0.8154.112.1')}",
            f"REC_FAIL stale_feed {now + 500} {to_hex('159.0.8154.120.1')}",
            f"REC_FAIL installer_failed {now + 800} {to_hex('159.0.8154.120.1')}",
            f"REC_FAIL installer_failed {now + 1400} {to_hex('159.0.8154.120.1')}",
            f"REC_CAN_RETRY {now + 999999}",
        )

        # Line 1: partial_download -> retrying_with_backoff
        f1 = flow[1].split(" ")
        self.assertEqual(
            f1[:5],
            ["retrying_with_backoff", "partial_download", "1", str(now + 300), "1"],
        )
        self.assertEqual(flow[2], "0")
        self.assertEqual(flow[3], "1")

        # Line 4: success resets failures and marks healthy
        s1 = flow[4].split(" ")
        self.assertEqual(s1[:3], ["healthy", "0", str(now + 300 + 86400)])
        self.assertEqual(from_hex(s1[3]), "159.0.8154.112.1")

        # Line 5: downgrade -> security_hold
        sec = flow[5].split(" ")
        self.assertEqual(sec[0], "security_hold")
        self.assertEqual(sec[1], "downgrade_blocked")

        # Line 7: stale feed -> stale_feed_warning
        stale = flow[7].split(" ")
        self.assertEqual(stale[0], "stale_feed_warning")

        # Line 9: 3rd failure -> rollback_recommended + auto-retry paused
        rb = flow[9].split(" ")
        self.assertEqual(rb[0], "rollback_recommended")
        self.assertEqual(rb[2], "3")
        rb_status = from_hex(rb[5])
        rb_guidance = from_hex(rb[6])
        self.assertIn("159.0.8154.112.1", rb_guidance)
        self.assertIn("SHA256SUMS.txt", rb_guidance)
        self.assertIn("bookmarks", rb_guidance.lower())
        self.assertNotIn("\u2014", rb_status)
        self.assertNotIn("\u2014", rb_guidance)
        self.assertEqual(flow[10], "0")


class VerifyUpdateRecoveryHarnessTest(unittest.TestCase):
    def test_rfc8032_ed25519_official_test_vectors(self) -> None:
        # RFC 8032 Section 7.1 TEST 1 (empty), TEST 2 (0x72), TEST 3 (0xaf82).
        vectors = [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                "",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                "72",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            (
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                "af82",
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
                "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
        ]
        for seed_hex, pub_hex, msg_hex, sig_hex in vectors:
            seed = bytes.fromhex(seed_hex)
            expected_pub = bytes.fromhex(pub_hex)
            msg = bytes.fromhex(msg_hex)
            expected_sig = bytes.fromhex(sig_hex)

            pub = recovery_harness.ed25519_public_key(seed)
            self.assertEqual(pub, expected_pub)
            sig = recovery_harness.ed25519_sign(seed, msg)
            self.assertEqual(sig, expected_sig)
            self.assertTrue(recovery_harness.ed25519_verify(pub, msg, sig))

            # Flip 1 bit in message -> must fail.
            tampered_msg = b"\x00" if not msg else bytes([msg[0] ^ 0x01]) + msg[1:]
            self.assertFalse(recovery_harness.ed25519_verify(pub, tampered_msg, sig))

            # Flip 1 bit in signature -> must fail.
            tampered_sig = bytearray(sig)
            tampered_sig[-1] ^= 0x01
            self.assertFalse(
                recovery_harness.ed25519_verify(pub, msg, bytes(tampered_sig))
            )

            # Malleated S = S + L (non-canonical S >= L) -> must fail.
            s_val = int.from_bytes(sig[32:], "little")
            if s_val + recovery_harness._ED_L < (1 << 256):
                malleated = sig[:32] + (s_val + recovery_harness._ED_L).to_bytes(
                    32, "little"
                )
                self.assertFalse(recovery_harness.ed25519_verify(pub, msg, malleated))

    def test_all_offline_recovery_scenarios_pass(self) -> None:
        report = recovery_harness.run_all_scenarios()
        self.assertTrue(report["offline_loopback_only"])
        self.assertTrue(report["all_passed"], json.dumps(report, indent=2))
        self.assertEqual(report["failed"], 0)

        by_name = {item["name"]: item for item in report["scenarios"]}
        required = (
            "valid_signed_upgrade",
            "tampered_installer_byte_flip",
            "wrong_signing_key",
            "downgrade_attack",
            "same_chromium_version_offer",
            "partial_download_retry_recovery",
            "stale_feed_rejected",
            "repeated_failures_rollback_guidance",
            "pinned_url_policy_hardening",
        )
        for name in required:
            self.assertIn(name, by_name)
            self.assertTrue(by_name[name]["passed"], by_name[name])

        # Explicitly check core assertions from the key scenarios.
        valid = by_name["valid_signed_upgrade"]["details"]
        self.assertEqual(valid["final_version"], "159.0.8154.112.1")
        self.assertTrue(valid["profile_intact"])
        self.assertEqual(valid["staging_leftovers"], [])

        tamper = by_name["tampered_installer_byte_flip"]["details"]
        self.assertFalse(tamper["outcome"]["sha256_ok"])
        self.assertFalse(tamper["outcome"]["ed25519_ok"])
        self.assertEqual(tamper["final_version"], "159.0.8154.58.1")
        self.assertTrue(tamper["profile_intact"])

        wrong_key = by_name["wrong_signing_key"]["details"]
        self.assertTrue(wrong_key["outcome"]["sha256_ok"])
        self.assertFalse(wrong_key["outcome"]["ed25519_ok"])
        self.assertEqual(wrong_key["final_version"], "159.0.8154.58.1")
        self.assertTrue(wrong_key["profile_intact"])

        downgrade = by_name["downgrade_attack"]["details"]
        self.assertEqual(downgrade["download_requests"], 0)
        self.assertEqual(downgrade["final_version"], "159.0.8154.112.1")
        self.assertTrue(downgrade["profile_intact"])

        same_cr = by_name["same_chromium_version_offer"]["details"]
        self.assertEqual(same_cr["download_requests"], 0)
        self.assertEqual(same_cr["final_version"], "159.0.8154.58.1")
        self.assertTrue(same_cr["profile_intact"])

        partial = by_name["partial_download_retry_recovery"]["details"]
        self.assertFalse(partial["attempt1"]["applied"])
        self.assertTrue(partial["after_fail_profile_intact"])
        self.assertEqual(partial["after_fail_staging_leftovers"], [])
        self.assertTrue(partial["retry_blocked_early"])
        self.assertTrue(partial["retry_ready_after_backoff"])
        self.assertTrue(partial["attempt2"]["applied"])
        self.assertEqual(partial["final_version"], "159.0.8154.112.1")
        self.assertTrue(partial["final_profile_intact"])
        self.assertEqual(partial["final_staging_leftovers"], [])

    def test_cli_modes_list_json_markdown_and_bad_scenario(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = recovery_harness.main(["--list"])
        self.assertEqual(rc, 0)
        self.assertIn("valid_signed_upgrade", buf.getvalue())
        self.assertIn("partial_download_retry_recovery", buf.getvalue())

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = recovery_harness.main(["--json", "--scenario", "valid_signed_upgrade"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertTrue(parsed["all_passed"])
        self.assertEqual(parsed["total"], 1)

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = recovery_harness.main(
                ["--markdown", "--scenario", "partial_download_retry_recovery"]
            )
        self.assertEqual(rc, 0)
        self.assertIn("| `partial_download_retry_recovery` | PASS |", buf.getvalue())

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = recovery_harness.main(["--scenario", "no_such_scenario"])
        self.assertEqual(rc, recovery_harness.EXIT_CONFIG_ERROR)
        self.assertIn("unknown scenario", err.getvalue())

    def test_loopback_fetcher_refuses_non_loopback_urls(self) -> None:
        for url in (
            "https://jd-d3v.github.io/boring-web-browser/appcast.xml",
            "http://example.invalid/appcast.xml",
            "http://127.0.0.2:8080/appcast.xml",
        ):
            with self.assertRaises(ValueError):
                recovery_harness._fetch_loopback_bytes(url)


if __name__ == "__main__":
    unittest.main()
