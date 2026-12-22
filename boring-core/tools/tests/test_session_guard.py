#!/usr/bin/env python3
"""Offline tests for Crash-Safe Session Recovery & Crash-Loop Guard.

Compiles and executes the real production C++20 files directly:
  - components/boring/session_guard/session_snapshot.cc
  - components/boring/session_guard/session_recovery_store.cc

Exercises:
  - Strict URL sanitization (HTTP/HTTPS only, userinfo credential stripping,
    rejection of chrome://settings/passwords, data:, javascript:, file:,
    blob:, about:, devtools:, view-source:, CRLF/NUL injection, backslash
    authority confusion, invalid ports/hosts, IPv6 validation, length caps)
  - Unconditional incognito/OTR window exclusion (in-memory, serializer
    defense-in-depth, and untrusted JSON parsing)
  - Bounded session model (kMaxSnapshotBytes = 4 MiB, kMaxTabs = 2048,
    kMaxWindows = 128), deterministic byte-for-byte JSON serialization,
    partial-corruption salvage, and kNewerSchemaVersion read-only guard
  - Rolling atomic persistence (<profile>/boring_session_backup.json +
    boring_session_backup.prev.json) with automatic fallback on primary
    truncation, binary corruption, oversize, or deletion
  - Crash-loop detector (CrashLoopTracker) transitioning from kAutoRestore
    to kOfferSafeRestorePicker after >= 3 rapid crashes inside configurable
    window (default 60s), boundary expiry, clock-rollback safety, and clean
    shutdown / stable-session streak reset
  - Forget-This-Session privacy guarantee (PurgeForForgetSession)
    unconditionally zero-overwriting and deleting primary, .prev.json,
    .corrupt.bak, crash-state/marker, read-only, and orphaned .tmp.* files
    while preserving unrelated profile files and reporting locked-file errors
    honestly
  - Zero em dashes, zero network calls, zero new Chromium patches, GN target
    integrity, security_audit.py --strict, and clang-cl /Zs /WX checks both
    standalone and against real Chromium 159 headers

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_session_guard.py
"""

from __future__ import annotations

import ctypes
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
CORE = TESTS.parents[1]
REPO = CORE.parent
TOOLS = CORE / "tools"
SESSION_DIR = CORE / "components" / "boring" / "session_guard"
SNAPSHOT_H = SESSION_DIR / "session_snapshot.h"
SNAPSHOT_CC = SESSION_DIR / "session_snapshot.cc"
STORE_H = SESSION_DIR / "session_recovery_store.h"
STORE_CC = SESSION_DIR / "session_recovery_store.cc"
SESSION_GN = SESSION_DIR / "BUILD.gn"
PROBE_CC = TESTS / "session_guard_probe.cc"
PATCHES_DIR = CORE / "patches"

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
LIKE_READER_OBJ = "obj/components/boring/reader/reader/reader_scroll_keeper.obj"

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402


def to_hex(data: str | bytes) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return raw.hex() if raw else "-"


def from_hex(text: str) -> str:
    return "" if text == "-" else bytes.fromhex(text).decode("utf-8")


def make_temp_dir() -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix="boring-session-guard-test-", dir=base)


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


class SessionGuardSourceAndContractTest(unittest.TestCase):
    def test_no_em_dashes_in_component_and_test_files(self) -> None:
        files = (
            SNAPSHOT_H,
            SNAPSHOT_CC,
            STORE_H,
            STORE_CC,
            SESSION_GN,
            PROBE_CC,
        )
        for path in files:
            self.assertTrue(path.is_file(), f"Missing file: {path}")
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, path.name)
            self.assertNotIn("&mdash;", text.lower(), path.name)
            self.assertNotIn("&#8212;", text, path.name)
            self.assertNotIn("&#x2014;", text.lower(), path.name)
        self.assertNotIn("\u2014", Path(__file__).resolve().read_text(encoding="utf-8"))

    def test_zero_chromium_patches_for_session_guard(self) -> None:
        if not PATCHES_DIR.is_dir():
            return
        for patch in PATCHES_DIR.rglob("*.patch"):
            self.assertNotIn(
                "session_guard",
                patch.name.lower(),
                f"Unexpected session_guard patch: {patch}",
            )

    def test_zero_network_calls_or_external_urls(self) -> None:
        url_re = re.compile(r"['\"]https?://[A-Za-z0-9.-]+")
        forbidden_tokens = (
            '#include "net/',
            '#include "services/network/',
            '#include "base/',
            '#include "chrome/',
            '#include "content/',
            "URLLoader",
            "SimpleURLLoader",
            "URLLoaderFactory",
            "winhttp",
            "wininet",
            "winsock",
            "XMLHttpRequest",
            "WebSocket(",
            "fetch(",
        )
        for path in (SNAPSHOT_H, SNAPSHOT_CC, STORE_H, STORE_CC):
            raw = path.read_text(encoding="utf-8")
            code = "\n".join(
                ln
                for ln in raw.splitlines()
                if not ln.lstrip().startswith(("//", "/*", "*"))
            )
            for token in forbidden_tokens:
                self.assertNotIn(token, code, f"{token!r} found in {path.name}")
            self.assertEqual(
                url_re.findall(code),
                [],
                f"Unexpected hardcoded remote URL in {path.name}",
            )

    def test_build_gn_targets_and_pure_cpp20_core(self) -> None:
        gn = SESSION_GN.read_text(encoding="utf-8")
        self.assertIn('source_set("session_guard_core")', gn)
        self.assertIn('source_set("session_guard")', gn)
        for src in (
            '"session_snapshot.cc"',
            '"session_snapshot.h"',
            '"session_recovery_store.cc"',
            '"session_recovery_store.h"',
        ):
            self.assertIn(src, gn)

        core_block = gn.split('source_set("session_guard_core")', 1)[1].split(
            'source_set("session_guard")', 1
        )[0]
        for forbidden_dep in ("//base", "//chrome/", "//content/", "//net", "//url"):
            self.assertNotIn(forbidden_dep, core_block)

        guard_block = gn.split('source_set("session_guard")', 1)[1]
        self.assertIn('":session_guard_core"', guard_block)

    def test_clang_cl_strict_standalone_syntax_check(self) -> None:
        clang_cl = find_clang_cl()
        if not clang_cl:
            self.skipTest("clang-cl is not installed here")
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("Visual Studio 2022 headers are not installed here")

        env, _cl = _probe_cache._vcvars_env(vcvars)
        for src in (SNAPSHOT_CC, STORE_CC, PROBE_CC):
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

        base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, LIKE_READER_OBJ)
        for src in (SNAPSHOT_CC, STORE_CC):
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


class SessionGuardProbeTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.exe = _probe_cache.build_probe(
            "session_guard_probe",
            [PROBE_CC, SNAPSHOT_CC, STORE_CC],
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

    def test_url_sanitization_allows_http_https_and_strips_credentials(self) -> None:
        cases = [
            (
                "https://Example.ORG/Path/Case?Key=Val#Frag",
                "0",
                "https://example.org/Path/Case?Key=Val#Frag",
            ),
            (
                "HTTPS://docs.example.org:443/guide",
                "0",
                "https://docs.example.org/guide",
            ),
            (
                "HTTP://local.test:80/index.html",
                "0",
                "http://local.test/index.html",
            ),
            (
                "http://localhost:8080/api?a=1",
                "0",
                "http://localhost:8080/api?a=1",
            ),
            (
                "https://example.org",
                "0",
                "https://example.org/",
            ),
            (
                "https://example.org?q=hello world",
                "0",
                "https://example.org/?q=hello%20world",
            ),
            (
                "https://alice:SuperSecret99@bank.example/account",
                "1",
                "https://bank.example/account",
            ),
            (
                "http://admin@192.168.1.1:8443/status",
                "1",
                "http://192.168.1.1:8443/status",
            ),
            (
                "https://:onlypass@vault.example/items",
                "1",
                "https://vault.example/items",
            ),
            (
                "https://a@b:c@nested.example/ok",
                "1",
                "https://nested.example/ok",
            ),
            (
                "https://user:pass@[2001:DB8::1]:443/ipv6",
                "1",
                "https://[2001:db8::1]/ipv6",
            ),
            (
                "http://[::1]:3000/dev",
                "0",
                "http://[::1]:3000/dev",
            ),
            (
                "http://[1:2:3:4:5:6:7:8]/full",
                "0",
                "http://[1:2:3:4:5:6:7:8]/full",
            ),
            (
                "http://[1:2:3:4:5:6:127.0.0.1]/full-v4",
                "0",
                "http://[1:2:3:4:5:6:127.0.0.1]/full-v4",
            ),
            (
                "http://[::ffff:127.0.0.1]:8080/mapped",
                "0",
                "http://[::ffff:127.0.0.1]:8080/mapped",
            ),
            (
                "https://xn--bcher-kva.example./books",
                "0",
                "https://xn--bcher-kva.example/books",
            ),
        ]
        cmds = [f"SANITIZE_URL {to_hex(raw)}" for raw, _, _ in cases]
        out = self.run_session(*cmds)
        for (raw, want_creds, want_url), line in zip(cases, out, strict=True):
            status, creds, url_hex = line.split(" ")
            self.assertEqual(status, "valid", raw)
            self.assertEqual(creds, want_creds, raw)
            self.assertEqual(from_hex(url_hex), want_url, raw)

    def test_url_sanitization_rejects_forbidden_schemes_and_attacks(self) -> None:
        rejected = [
            "",
            "   ",
            "chrome://settings/passwords",
            "CHROME://SETTINGS/PASSWORDS",
            "chrome://settings/",
            "chrome://flags",
            "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/popup.html",
            "chrome-untrusted://terminal/",
            "devtools://devtools/bundled/inspector.html",
            "boring://protection",
            "about:blank",
            "about:srcdoc",
            "data:text/html,<script>alert(1)</script>",
            "DATA:text/plain;base64,SGVsbG8=",
            "javascript:alert(1)",
            "JAVASCRIPT:void(0)",
            "vbscript:msgbox(1)",
            "file:///C:/Users/Alice/secrets.txt",
            "file://server/share/private.pdf",
            "blob:https://example.org/1234-5678",
            "filesystem:https://example.org/temporary/a.txt",
            "view-source:https://example.org/",
            "ftp://files.example.org/pub",
            "ws://example.org/socket",
            "wss://example.org/socket",
            "mailto:alice@example.org",
            "http:example.org/no-slashes",
            "//example.org/protocol-relative",
            "https://",
            "https:///",
            "https://@/",
            "https://user:pass@/",
            "https://:443/",
            "https://user:pass\\@example.org/",
            "https://user:1234\\@example.org/",
            "https://\\example.org/",
            "https://example.org/a\r\nSet-Cookie: pwn=1",
            "https://example.org/a\nb",
            "https://example.org/a\x00b",
            "https://example.org/\tpath",
            "https://example.org:0/",
            "https://example.org:65536/",
            "https://example.org:abc/",
            "https://-leading-dash.example/",
            "https://trailing-dash-.example/",
            "https://double..dot.example/",
            "https://has space.example/",
            "https://999.999.999.999/",
            "http://2130706433/",
            "https://[::1::2]/",
            "https://[::ffff:abc.0.0.1]/",
            "https://[::ffff:999.999.999.999]/",
            "https://[::ffff:256.0.0.1]/",
            "https://[::ffff:01.0.0.1]/",
            "https://[::ffff:127.0.0.1.2]/",
            "https://[1:2:3:4:5:6:7:8:9]/",
            "https://[1:2:3]/",
            "https://[1:2:3:4:5:6:7:8::]/",
            "https://[::1:2:3:4:5:6:7:8]/",
            "https://[1:2:3:4:5:6::127.0.0.1]/",
            "https://[127.0.0.1::1]/",
            "https://[not-ipv6]/",
            "https://example.org/" + ("x" * 9000),
        ]
        cmds = [f"SANITIZE_URL {to_hex(raw)}" for raw in rejected]
        out = self.run_session(*cmds)
        for raw, line in zip(rejected, out, strict=True):
            status = line.split(" ")[0]
            self.assertEqual(status, "invalid", f"Should reject: {raw!r}")

    def test_snapshot_metadata_deterministic_roundtrip_and_otr_exclusion(self) -> None:
        lines = self.run_session(
            "SNAP_RESET 7 1700000100000 2",
            # Window 0: incognito (MUST be dropped completely)
            f"SNAP_ADD_WIN 10 1 {to_hex('private_ws')} 0",
            (
                f"SNAP_ADD_TAB 0 {to_hex('https://secret-otr.example/hidden')} "
                f"{to_hex('Secret OTR')} 0 - {to_hex('private_ws')} - 1700000001000"
            ),
            # Window 1: normal window with forbidden URLs, credentials, and full metadata
            f"SNAP_ADD_WIN 20 0 {to_hex('work')} 3",
            (
                f"SNAP_ADD_TAB 1 {to_hex('chrome://settings/passwords')} "
                f"{to_hex('Passwords')} 0 - - - 100"
            ),
            (
                f"SNAP_ADD_TAB 1 {to_hex('https://bob:MyPass123@mail.example/inbox')} "
                f"{to_hex('Inbox\t\nNew')} 1 {to_hex('grp_mail')} {to_hex('work')} "
                f"{to_hex('work_ctr')} 1700000050000"
            ),
            (
                f"SNAP_ADD_TAB 1 {to_hex('javascript:alert(1)')} "
                f"{to_hex('XSS')} 0 - - - 200"
            ),
            (
                f"SNAP_ADD_TAB 1 {to_hex('https://docs.example.org/spec#s2')} "
                f"{to_hex('Spec Doc')} 0 {to_hex('grp_docs')} {to_hex('work')} "
                f"{to_hex('default')} 1700000090000"
            ),
            # Window 2 (active): normal window
            f"SNAP_ADD_WIN 30 0 {to_hex('personal')} 0",
            (
                f"SNAP_ADD_TAB 2 {to_hex('https://news.example.org/')} "
                f"{to_hex('News')} 0 - {to_hex('personal')} - 1700000099000"
            ),
            "SNAP_SERIALIZE",
        )
        ser_len_s, ser_hex = lines[-1].split(" ")
        raw_json = from_hex(ser_hex)
        self.assertEqual(int(ser_len_s), len(raw_json.encode("utf-8")))

        # Privacy assertions directly on raw serialized bytes:
        for forbidden in (
            "secret-otr.example",
            "Secret OTR",
            "MyPass123",
            "bob:",
            "chrome://settings/passwords",
            "javascript:",
            "is_incognito",
        ):
            self.assertNotIn(forbidden, raw_json)

        doc = json.loads(raw_json)
        self.assertEqual(doc["schema_version"], 1)
        self.assertEqual(doc["snapshot_seq"], 7)
        self.assertEqual(doc["captured_at_ms"], 1700000100000)
        # Window 0 (incognito) was dropped, so old active_window_index=2 remapped to 1.
        self.assertEqual(doc["active_window_index"], 1)
        self.assertEqual(len(doc["windows"]), 2)

        w0 = doc["windows"][0]
        self.assertEqual(w0["window_id"], 20)
        self.assertEqual(w0["workspace_id"], "work")
        # Tabs 0 (chrome://) and 2 (javascript:) dropped; old active_tab_index=3 remapped to 1.
        self.assertEqual(w0["active_tab_index"], 1)
        self.assertEqual(len(w0["tabs"]), 2)
        self.assertEqual(w0["tabs"][0]["url"], "https://mail.example/inbox")
        self.assertEqual(w0["tabs"][0]["title"], "Inbox New")
        self.assertTrue(w0["tabs"][0]["pinned"])
        self.assertEqual(w0["tabs"][0]["tab_group_id"], "grp_mail")
        self.assertEqual(w0["tabs"][0]["workspace_id"], "work")
        self.assertEqual(w0["tabs"][0]["container_id"], "work_ctr")
        self.assertEqual(w0["tabs"][1]["url"], "https://docs.example.org/spec#s2")

        # Deterministic round-trip: parsing and re-serializing produces identical bytes.
        rt = self.run_session(f"SNAP_PARSE {to_hex(raw_json)}")[0].split(" ")
        self.assertEqual(rt[0], "ok")
        self.assertEqual(rt[2], "0")  # repaired_entries
        self.assertEqual(rt[3], "0")  # dropped_entries
        self.assertEqual(rt[7], "1")  # can_safely_overwrite
        self.assertEqual(rt[8], "1")  # invariants ok
        self.assertEqual(from_hex(rt[9]), raw_json)

    def test_bounds_kMaxTabs_kMaxWindows_and_kMaxSnapshotBytes(self) -> None:
        # 1. Exceed kMaxTabs (2048): 2100 tabs -> capped cleanly at 2048.
        lines = self.run_session(
            "SNAP_RESET 1 100 0",
            "SNAP_ADD_WIN 1 0 - 0",
            "SNAP_ADD_MANY_TABS 0 2100 10",
            "SNAP_SANITIZE",
        )
        parts = lines[-1].split(" ")
        self.assertEqual(parts[0], "1")  # CheckInvariants OK
        self.assertEqual(parts[1], "1")  # 1 window
        self.assertEqual(parts[2], "2048")  # capped at kMaxTabs
        self.assertEqual(parts[8], "52")  # dropped_over_limit

        # 2. Exceed kMaxWindows (128): 140 windows -> capped cleanly at 128.
        w_lines = self.run_session(
            "SNAP_RESET 2 200 0",
            "SNAP_ADD_MANY_WINS 140",
            "SNAP_SANITIZE",
        )
        w_parts = w_lines[-1].split(" ")
        self.assertEqual(w_parts[0], "1")
        self.assertEqual(w_parts[1], "128")
        self.assertEqual(w_parts[8], "12")

        # 3. Huge per-tab URLs whose combined JSON would exceed 4 MiB -> capped <= 4 MiB
        #    and still parses back cleanly with status == ok!
        b_lines = self.run_session(
            "SNAP_RESET 3 300 0",
            "SNAP_ADD_WIN 1 0 - 0",
            "SNAP_ADD_MANY_TABS 0 1000 6000",
            "SNAP_SERIALIZE_LEN",
        )
        byte_len_s, parse_st, win_cnt, tab_cnt = b_lines[-1].split(" ")
        self.assertLessEqual(int(byte_len_s), 4 * 1024 * 1024)
        self.assertEqual(parse_st, "ok")
        self.assertEqual(int(win_cnt), 1)
        self.assertGreater(int(tab_cnt), 500)
        self.assertLess(int(tab_cnt), 1000)

        # 4. Parser strictly rejects > 4 MiB payloads and deep nesting (> 16).
        guard_lines = self.run_session(
            f"SNAP_PARSE_OVERSIZED {4 * 1024 * 1024 + 1}",
            "SNAP_PARSE_DEEP 32",
        )
        self.assertEqual(guard_lines[0], "corrupt 0")
        self.assertEqual(guard_lines[1], "corrupt")

    def test_partial_corruption_salvage_and_newer_schema_guard(self) -> None:
        mixed_payload = json.dumps(
            {
                "schema_version": 1,
                "snapshot_seq": 11,
                "captured_at_ms": 5000,
                "active_window_index": 99,
                "windows": [
                    "not-an-object",
                    {
                        "window_id": 1,
                        "is_off_the_record": True,
                        "tabs": [{"url": "https://otr-leak.example/secret"}],
                    },
                    {
                        "window_id": 2,
                        "is_incognito": "yes",
                        "tabs": [{"url": "https://otr-string.example/secret"}],
                    },
                    {
                        "window_id": 5,
                        "workspace_id": "bad space!",
                        "active_tab_index": 500,
                        "tabs": [
                            12345,
                            {"url": "chrome://settings/passwords", "title": "PW"},
                            {"url": "file:///C:/secret.txt", "title": "File"},
                            {
                                "url": "https://u:p@good.example/page",
                                "title": "Good Tab",
                                "pinned": "not-a-bool",
                                "tab_group_id": "bad group!",
                                "workspace_id": "ws1",
                                "container_id": "banking",
                                "last_active_ms": 4200,
                            },
                        ],
                    },
                    {
                        # Duplicate window_id=5 should be auto-repaired to unique ID.
                        "window_id": 5,
                        "workspace_id": "ws2",
                        "active_tab_index": 0,
                        "tabs": [
                            {
                                "url": "https://second.example/ok",
                                "title": "Second",
                                "pinned": True,
                                "tab_group_id": "",
                                "workspace_id": "ws2",
                                "container_id": "",
                                "last_active_ms": 4300,
                            }
                        ],
                    },
                ],
            }
        )
        newer_payload = json.dumps(
            {
                "schema_version": 99,
                "snapshot_seq": 12,
                "captured_at_ms": 6000,
                "active_window_index": 0,
                "windows": [
                    {
                        "window_id": 1,
                        "workspace_id": "",
                        "active_tab_index": 0,
                        "tabs": [
                            {
                                "url": "https://future.example/page",
                                "title": "Future",
                                "pinned": False,
                                "tab_group_id": "",
                                "workspace_id": "",
                                "container_id": "",
                                "last_active_ms": 6000,
                            }
                        ],
                    }
                ],
            }
        )
        newer_unknown_layout = json.dumps({"schema_version": 42, "future_blob": {}})
        truncated = mixed_payload[: len(mixed_payload) // 2]

        out = self.run_session(
            f"SNAP_PARSE {to_hex(mixed_payload)}",
            f"SNAP_PARSE {to_hex(newer_payload)}",
            f"SNAP_PARSE {to_hex(newer_unknown_layout)}",
            f"SNAP_PARSE {to_hex(truncated)}",
            f"SNAP_PARSE {to_hex('not json at all')}",
        )

        p0 = out[0].split(" ")
        self.assertEqual(p0[0], "recovered_partial")
        self.assertEqual(p0[1], "1")
        self.assertGreater(int(p0[2]), 0)  # repaired
        self.assertGreater(int(p0[3]), 0)  # dropped
        self.assertEqual(int(p0[4]), 2)  # 2 OTR windows dropped
        self.assertEqual(int(p0[5]), 2)  # 2 forbidden URLs dropped
        self.assertEqual(int(p0[6]), 1)  # 1 credential stripped
        self.assertEqual(p0[7], "1")  # can_safely_overwrite
        self.assertEqual(p0[8], "1")  # invariants ok
        salvaged = json.loads(from_hex(p0[9]))
        self.assertEqual(len(salvaged["windows"]), 2)
        self.assertNotEqual(
            salvaged["windows"][0]["window_id"],
            salvaged["windows"][1]["window_id"],
        )
        self.assertEqual(
            salvaged["windows"][0]["tabs"][0]["url"], "https://good.example/page"
        )
        self.assertEqual(salvaged["windows"][0]["tabs"][0]["container_id"], "banking")
        self.assertEqual(salvaged["windows"][0]["tabs"][0]["tab_group_id"], "")
        self.assertEqual(
            salvaged["windows"][1]["tabs"][0]["url"], "https://second.example/ok"
        )

        p1 = out[1].split(" ")
        self.assertEqual(p1[0], "newer_schema_version")
        self.assertEqual(p1[1], "99")
        self.assertEqual(p1[7], "0")  # read-only guard!

        p2 = out[2].split(" ")
        self.assertEqual(p2[0], "newer_schema_version")
        self.assertEqual(p2[1], "42")
        self.assertEqual(p2[7], "0")  # read-only guard!

        self.assertEqual(out[3].split(" ")[0], "corrupt")
        self.assertEqual(out[4].split(" ")[0], "corrupt")

        # Regression: UINT64_MAX window_id followed by 0 or duplicate UINT64_MAX
        # must NEVER wrap next_window_id to 0 or break CheckInvariants().
        u64_max = (1 << 64) - 1
        wrap_payload = json.dumps(
            {
                "schema_version": 1,
                "snapshot_seq": 13,
                "captured_at_ms": 7000,
                "active_window_index": 0,
                "windows": [
                    {
                        "window_id": u64_max,
                        "workspace_id": "",
                        "active_tab_index": 0,
                        "tabs": [
                            {
                                "url": "https://max-id.example/1",
                                "title": "Max",
                                "pinned": False,
                                "tab_group_id": "",
                                "workspace_id": "",
                                "container_id": "",
                                "last_active_ms": 7000,
                            }
                        ],
                    },
                    {
                        "window_id": 0,
                        "workspace_id": "",
                        "active_tab_index": 0,
                        "tabs": [
                            {
                                "url": "https://zero-id.example/2",
                                "title": "Zero",
                                "pinned": False,
                                "tab_group_id": "",
                                "workspace_id": "",
                                "container_id": "",
                                "last_active_ms": 7001,
                            }
                        ],
                    },
                    {
                        "window_id": u64_max,
                        "workspace_id": "",
                        "active_tab_index": 0,
                        "tabs": [
                            {
                                "url": "https://dup-max.example/3",
                                "title": "DupMax",
                                "pinned": False,
                                "tab_group_id": "",
                                "workspace_id": "",
                                "container_id": "",
                                "last_active_ms": 7002,
                            }
                        ],
                    },
                ],
            }
        )
        wrap_out = self.run_session(f"SNAP_PARSE {to_hex(wrap_payload)}")[0].split(" ")
        self.assertEqual(wrap_out[0], "recovered_partial")
        self.assertEqual(wrap_out[8], "1")  # CheckInvariants() MUST be true!
        wrap_doc = json.loads(from_hex(wrap_out[9]))
        wids = [w["window_id"] for w in wrap_doc["windows"]]
        self.assertEqual(len(wids), 3)
        self.assertEqual(len(set(wids)), 3)
        self.assertTrue(all(wid > 0 for wid in wids))
        self.assertEqual(wids[0], u64_max)
        self.assertEqual(wids[1], 1)
        self.assertEqual(wids[2], 2)

    def test_rolling_atomic_persistence_and_prev_fallback_after_power_loss(
        self,
    ) -> None:
        with make_temp_dir() as tmp:
            prof = Path(tmp) / "Default"
            prof_hex = to_hex(str(prof))
            primary = prof / "boring_session_backup.json"
            prev = prof / "boring_session_backup.prev.json"

            # Save snapshot 1 -> creates primary, no .prev.json yet, no leftover .tmp.*
            out1 = self.run_session(
                "SNAP_RESET 1 1000 0",
                "SNAP_ADD_WIN 1 0 - 0",
                f"SNAP_ADD_TAB 0 {to_hex('https://v1.example/a')} {to_hex('V1')} 0 - - - 1000",
                f"SAVE_FILE {prof_hex} 1",
            )
            self.assertEqual(out1[-1], "ok")
            self.assertTrue(primary.is_file())
            self.assertFalse(prev.exists())
            self.assertEqual(list(prof.glob("*.tmp.*")), [])

            # Save snapshot 2 -> promotes V1 to .prev.json before writing V2 to primary.
            out2 = self.run_session(
                "SNAP_RESET 2 2000 0",
                "SNAP_ADD_WIN 1 0 - 0",
                f"SNAP_ADD_TAB 0 {to_hex('https://v2.example/b')} {to_hex('V2')} 1 - - - 2000",
                f"SAVE_FILE {prof_hex} 1",
            )
            self.assertEqual(out2[-1], "ok")
            self.assertTrue(primary.is_file())
            self.assertTrue(prev.is_file())
            self.assertIn("v2.example/b", primary.read_text(encoding="utf-8"))
            self.assertIn("v1.example/a", prev.read_text(encoding="utf-8"))

            # Simulate power loss / BSOD truncating primary mid-JSON!
            raw_v2 = primary.read_bytes()
            primary.write_bytes(raw_v2[: len(raw_v2) // 2])

            loaded = self.run_session(f"LOAD_FILE {prof_hex} 1")[0].split(" ")
            self.assertEqual(loaded[0], "recovered_from_previous")
            self.assertEqual(loaded[1], "previous_backup")
            self.assertEqual(loaded[5], "1")  # used_previous_backup
            self.assertEqual(loaded[6], "1")  # can_safely_overwrite
            self.assertEqual(loaded[7], "1")  # invariants ok
            quarantined = Path(from_hex(loaded[8]))
            self.assertTrue(quarantined.is_file())
            self.assertEqual(quarantined.name, "boring_session_backup.json.corrupt.bak")
            recovered_doc = json.loads(from_hex(loaded[9]))
            self.assertEqual(recovered_doc["snapshot_seq"], 1)
            self.assertEqual(
                recovered_doc["windows"][0]["tabs"][0]["url"], "https://v1.example/a"
            )

            # Saving V3 while primary is still corrupt MUST NOT overwrite good .prev.json
            # with the corrupt bytes from primary!
            out3 = self.run_session(
                "SNAP_RESET 3 3000 0",
                "SNAP_ADD_WIN 1 0 - 0",
                f"SNAP_ADD_TAB 0 {to_hex('https://v3.example/c')} {to_hex('V3')} 0 - - - 3000",
                f"SAVE_FILE {prof_hex} 1",
            )
            self.assertEqual(out3[-1], "ok")
            self.assertIn("v3.example/c", primary.read_text(encoding="utf-8"))
            # .prev.json kept valid V1 rather than getting corrupted!
            self.assertIn("v1.example/a", prev.read_text(encoding="utf-8"))

            # Simulate primary filled with NUL bytes -> automatic fallback to .prev.json.
            primary.write_bytes(b"\x00" * 512)
            loaded_nul = self.run_session(f"LOAD_FILE {prof_hex} 1")[0].split(" ")
            self.assertEqual(loaded_nul[0], "recovered_from_previous")
            self.assertEqual(
                json.loads(from_hex(loaded_nul[9]))["windows"][0]["tabs"][0]["url"],
                "https://v1.example/a",
            )

            # Simulate primary missing while .prev.json exists -> fallback to .prev.json.
            primary.unlink()
            loaded_missing = self.run_session(f"LOAD_FILE {prof_hex} 1")[0].split(" ")
            self.assertEqual(loaded_missing[0], "recovered_from_previous")

            # Both primary and .prev.json corrupt -> returns corrupt cleanly.
            primary.write_bytes(b"{broken")
            prev.write_bytes(b"<<<not json>>>")
            loaded_both = self.run_session(f"LOAD_FILE {prof_hex} 1")[0].split(" ")
            self.assertEqual(loaded_both[0], "corrupt")
            self.assertEqual(loaded_both[1], "none")

            # Primary with partial corruption (valid + forbidden tab) salvages primary.
            primary.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "snapshot_seq": 5,
                        "captured_at_ms": 5000,
                        "active_window_index": 0,
                        "windows": [
                            {
                                "window_id": 1,
                                "workspace_id": "",
                                "active_tab_index": 0,
                                "tabs": [
                                    {"url": "chrome://settings/passwords"},
                                    {"url": "https://salvaged.example/ok"},
                                ],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            loaded_partial = self.run_session(f"LOAD_FILE {prof_hex} 1")[0].split(" ")
            self.assertEqual(loaded_partial[0], "recovered_partial")
            self.assertEqual(loaded_partial[1], "primary")
            self.assertEqual(
                json.loads(from_hex(loaded_partial[9]))["windows"][0]["tabs"][0]["url"],
                "https://salvaged.example/ok",
            )

            # Corrupt primary + partially corrupt .prev.json -> recovered_partial_from_previous.
            primary.write_bytes(b"{truncated")
            prev.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "snapshot_seq": 4,
                        "captured_at_ms": 4000,
                        "active_window_index": 0,
                        "windows": [
                            {
                                "window_id": 1,
                                "workspace_id": "",
                                "active_tab_index": 0,
                                "tabs": [
                                    {"url": "javascript:alert(1)"},
                                    {"url": "https://prev-salvaged.example/ok"},
                                ],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            loaded_prev_partial = self.run_session(f"LOAD_FILE {prof_hex} 1")[0].split(
                " "
            )
            self.assertEqual(loaded_prev_partial[0], "recovered_partial_from_previous")
            self.assertEqual(loaded_prev_partial[1], "previous_backup")
            self.assertEqual(loaded_prev_partial[5], "1")
            self.assertEqual(
                json.loads(from_hex(loaded_prev_partial[9]))["windows"][0]["tabs"][0][
                    "url"
                ],
                "https://prev-salvaged.example/ok",
            )

    def test_newer_schema_on_disk_is_preserved_read_only(self) -> None:
        with make_temp_dir() as tmp:
            prof = Path(tmp) / "FutureProfile"
            prof.mkdir(parents=True)
            prof_hex = to_hex(str(prof))
            primary = prof / "boring_session_backup.json"
            future_bytes = json.dumps(
                {"schema_version": 77, "windows": [], "future_feature": True}
            ).encode("utf-8")
            primary.write_bytes(future_bytes)

            loaded = self.run_session(f"LOAD_FILE {prof_hex} 1")[0].split(" ")
            self.assertEqual(loaded[0], "newer_schema_version")
            self.assertEqual(loaded[2], "77")
            self.assertEqual(loaded[6], "0")  # can_safely_overwrite == false
            self.assertEqual(loaded[8], "-")  # NOT quarantined as corrupt!

            # Attempt to save even if caller passes can_overwrite=1 -> on-disk guard blocks!
            saved = self.run_session(
                "SNAP_RESET 1 100 0",
                "SNAP_ADD_WIN 1 0 - 0",
                f"SNAP_ADD_TAB 0 {to_hex('https://old.example/')} {to_hex('Old')} 0 - - - 100",
                f"SAVE_FILE {prof_hex} 0",
                f"SAVE_FILE {prof_hex} 1",
            )
            self.assertEqual(saved[-2], "newer_schema_version")
            self.assertEqual(saved[-1], "newer_schema_version")
            self.assertEqual(primary.read_bytes(), future_bytes)

            # Future crash-state schema is also preserved read-only across BeginSession.
            crash_state = prof / "boring_session_crash_state.json"
            future_crash = json.dumps(
                {
                    "schema_version": 88,
                    "session_active": False,
                    "last_startup_ms": 0,
                    "last_clean_shutdown_ms": 0,
                    "unclean_timestamps_ms": [],
                }
            ).encode("utf-8")
            crash_state.write_bytes(future_crash)
            beg = self.run_session(
                f"STORE_INIT {prof_hex} 3 60000",
                "STORE_BEGIN 9000 1",
                "STORE_SHUTDOWN 9500",
            )
            beg_parts = beg[1].split(" ")
            self.assertEqual(beg_parts[7], "0")  # can_safely_overwrite_snapshot
            self.assertEqual(beg_parts[8], "0")  # can_safely_overwrite_crash_state
            self.assertEqual(beg[2], "newer_schema_version")
            self.assertEqual(crash_state.read_bytes(), future_crash)

    def test_crash_loop_tracker_window_threshold_and_reset(self) -> None:
        # Default config: 3 rapid crashes within 60,000 ms -> kOfferSafeRestorePicker.
        out = self.run_session(
            "TRACKER_INIT 3 60000",
            "TRACKER_STARTUP 1000 1",  # First clean launch
            "TRACKER_STARTUP 5000 1",  # Crash #1 (unclean) -> kAutoRestore
            "TRACKER_STARTUP 20000 1",  # Crash #2 (unclean) -> kAutoRestore
            "TRACKER_STARTUP 45000 1",  # Crash #3 within 60s -> kOfferSafeRestorePicker!
            "TRACKER_STARTUP 50000 1",  # Crash #4 -> still kOfferSafeRestorePicker
            "TRACKER_SHUTDOWN 55000",  # Clean exit clears streak & active marker
            "TRACKER_STARTUP 60000 1",  # Next launch is clean!
            "TRACKER_STARTUP 65000 1",  # Single crash after clean run -> kAutoRestore (count=1)
        )
        self.assertEqual(out[0], "ok 3 60000")
        self.assertEqual(out[1], "clean_start 0 0 0")
        self.assertEqual(out[2], "auto_restore 1 0 1")
        self.assertEqual(out[3], "auto_restore 1 0 2")
        self.assertEqual(out[4], "offer_safe_restore_picker 1 1 3")
        self.assertEqual(out[5], "offer_safe_restore_picker 1 1 4")
        self.assertEqual(out[6], "ok 0 0")
        self.assertEqual(out[7], "clean_start 0 0 0")
        self.assertEqual(out[8], "auto_restore 1 0 1")

        # Exact window boundary: 60000ms inclusive vs 60001ms expired!
        boundary = self.run_session(
            "TRACKER_INIT 3 60000",
            "TRACKER_UNCLEAN 1000 1",  # t=1000 (count=1)
            "TRACKER_UNCLEAN 30000 1",  # t=30000 (count=2)
            "TRACKER_UNCLEAN 61001 1",  # 61001-1000=60001 > 60000 -> t=1000 expired! count=2
            "TRACKER_UNCLEAN 90000 1",  # 90000-30000=60000 <= 60000 -> [30000,61001,90000] count=3!
        )
        self.assertEqual(boundary[1], "auto_restore 1 0 1")
        self.assertEqual(boundary[2], "auto_restore 1 0 2")
        self.assertEqual(boundary[3], "auto_restore 1 0 2")
        self.assertEqual(boundary[4], "offer_safe_restore_picker 1 1 3")

        # Configurable threshold/window + MarkSessionStable + clock rollback safety.
        custom = self.run_session(
            "TRACKER_INIT 2 10000",
            "TRACKER_UNCLEAN 50000 1",
            "TRACKER_STABLE 55000",  # Clears streak, keeps session_active=1
            "TRACKER_STARTUP 56000 1",  # Unclean after stable -> count=1 (not loop!)
            "TRACKER_STARTUP 52000 1",  # Clock rolled back -> future ts pruned -> count=1
            "TRACKER_STARTUP 58000 1",  # Within 10s of 52000 -> count=2 >= 2 -> picker!
            "TRACKER_STARTUP 59000 0",  # No recoverable tabs -> clean_start (loop flag still 1)
        )
        self.assertEqual(custom[0], "ok 2 10000")
        self.assertEqual(custom[1], "auto_restore 1 0 1")
        self.assertEqual(custom[2], "ok 1 0")
        self.assertEqual(custom[3], "auto_restore 1 0 1")
        self.assertEqual(custom[4], "auto_restore 1 0 1")
        self.assertEqual(custom[5], "offer_safe_restore_picker 1 1 2")
        self.assertEqual(custom[6], "clean_start 1 1 3")

    def test_end_to_end_session_recovery_store_crash_loop_and_prev_fallback(
        self,
    ) -> None:
        with make_temp_dir() as tmp:
            prof = Path(tmp) / "ProfileCrashLoop"
            prof_hex = to_hex(str(prof))
            primary = prof / "boring_session_backup.json"

            # Run 0: clean launch, save V1 then V2, then process crashes (no shutdown).
            r0 = self.run_session(
                f"STORE_INIT {prof_hex} 3 60000",
                "STORE_BEGIN 10000 1",
                "SNAP_RESET 1 10100 0",
                "SNAP_ADD_WIN 1 0 - 0",
                f"SNAP_ADD_TAB 0 {to_hex('https://tab-v1.example/1')} {to_hex('T1')} 1 - - - 10100",
                "STORE_SAVE",
                "SNAP_RESET 2 10200 0",
                "SNAP_ADD_WIN 1 0 - 0",
                f"SNAP_ADD_TAB 0 {to_hex('https://tab-v2.example/2')} {to_hex('T2')} 0 - - - 10200",
                "STORE_SAVE",
            )
            self.assertTrue(r0[1].startswith("clean_start 0 0 0"))
            self.assertEqual(r0[5], "ok")
            self.assertEqual(r0[9], "ok")

            # Crash #1 (t=15000): fresh store instance sees unclean exit -> kAutoRestore V2.
            r1 = self.run_session(
                f"STORE_INIT {prof_hex} 3 60000",
                "STORE_BEGIN 15000 1",
            )[1].split(" ")
            self.assertEqual(r1[0], "auto_restore")
            self.assertEqual(r1[1], "1")  # previous_exit_was_unclean
            self.assertEqual(r1[2], "0")  # crash_loop_detected
            self.assertEqual(r1[3], "1")  # recent_crash_count
            self.assertEqual(r1[4], "ok")
            self.assertEqual(r1[5], "primary")
            self.assertEqual(r1[9], "1")  # 1 tab

            # Crash #2 (t=25000): still kAutoRestore (count=2).
            r2 = self.run_session(
                f"STORE_INIT {prof_hex} 3 60000",
                "STORE_BEGIN 25000 1",
            )[1].split(" ")
            self.assertEqual(r2[0], "auto_restore")
            self.assertEqual(r2[3], "2")

            # Crash #3 (t=35000) ALSO truncates primary on disk!
            # Must BOTH fall back to .prev.json (V1) AND offer Safe Restore Picker!
            primary.write_bytes(b'{"schema_version":1,"windows":[')
            r3 = self.run_session(
                f"STORE_INIT {prof_hex} 3 60000",
                "STORE_BEGIN 35000 1",
                "STORE_SHUTDOWN 40000",
            )
            p3 = r3[1].split(" ")
            self.assertEqual(p3[0], "offer_safe_restore_picker")
            self.assertEqual(p3[1], "1")
            self.assertEqual(p3[2], "1")  # crash_loop_detected!
            self.assertEqual(p3[3], "3")
            self.assertEqual(p3[4], "recovered_from_previous")
            self.assertEqual(p3[5], "previous_backup")
            self.assertEqual(p3[6], "1")  # used_previous_backup
            recovered = json.loads(from_hex(p3[10]))
            self.assertEqual(
                recovered["windows"][0]["tabs"][0]["url"], "https://tab-v1.example/1"
            )
            self.assertEqual(r3[2], "ok")

            # Run 4 (t=45000) after clean shutdown -> kCleanStart!
            r4 = self.run_session(
                f"STORE_INIT {prof_hex} 3 60000",
                "STORE_BEGIN 45000 1",
            )[1].split(" ")
            self.assertEqual(r4[0], "clean_start")
            self.assertEqual(r4[1], "0")
            self.assertEqual(r4[3], "0")
            self.assertEqual(r4[9], "0")  # empty snapshot returned on clean start

    def test_purge_for_forget_session_wipes_all_remnants_and_keeps_other_files(
        self,
    ) -> None:
        with make_temp_dir() as tmp:
            prof = Path(tmp) / "ForgetProfile"
            prof.mkdir(parents=True)
            prof_hex = to_hex(str(prof))

            # Seed realistic backups + crash state + quarantine + orphan temp + marker
            # plus unrelated profile files that MUST survive.
            self.run_session(
                f"STORE_INIT {prof_hex} 3 60000",
                "STORE_BEGIN 1000 1",
                "SNAP_RESET 1 1100 0",
                "SNAP_ADD_WIN 1 0 - 0",
                f"SNAP_ADD_TAB 0 {to_hex('https://secret1.example/tab')} {to_hex('Secret1')} 0 - - - 1100",
                "STORE_SAVE",
                "SNAP_RESET 2 1200 0",
                "SNAP_ADD_WIN 1 0 - 0",
                f"SNAP_ADD_TAB 0 {to_hex('https://secret2.example/tab')} {to_hex('Secret2')} 0 - - - 1200",
                "STORE_SAVE",
            )
            extra_artifacts = [
                prof / "boring_session_backup.json.corrupt.bak",
                prof / "boring_session_backup.prev.json.corrupt.bak",
                prof / "boring_session_crash_state.json.corrupt.bak",
                prof / "boring_session_backup.json.tmp.4242.0",
                prof / "boring_session_crash.marker",
            ]
            for artifact in extra_artifacts:
                artifact.write_text("FORGET_ME_SESSION_REMNANT", encoding="utf-8")

            # Mark .prev.json read-only to confirm unconditional wipe still succeeds.
            prev = prof / "boring_session_backup.prev.json"
            os.chmod(prev, stat.S_IREAD)

            unrelated_prefs = prof / "Preferences"
            unrelated_containers = prof / "boring_containers.json"
            unrelated_prefs.write_text('{"keep":true}\n', encoding="utf-8")
            unrelated_containers.write_text('{"schema_version":1}\n', encoding="utf-8")

            purge_out = self.run_session(f"PURGE {prof_hex}")[0].split(" ")
            self.assertEqual(purge_out[0], "1")  # ok == true
            self.assertEqual(int(purge_out[1]), 8)  # all 8 overwritten with zeros
            self.assertEqual(int(purge_out[2]), 8)  # all 8 deleted
            self.assertEqual(purge_out[4], "-")  # zero failed paths

            remaining = sorted(p.name for p in prof.iterdir())
            self.assertEqual(remaining, ["Preferences", "boring_containers.json"])
            self.assertEqual(
                unrelated_prefs.read_text(encoding="utf-8"), '{"keep":true}\n'
            )

            # Subsequent load & begin MUST see clean slate (no remnants, no crash loop).
            after = self.run_session(
                f"LOAD_FILE {prof_hex} 1",
                f"STORE_INIT {prof_hex} 3 60000",
                "STORE_BEGIN 2000 1",
            )
            self.assertEqual(after[0].split(" ")[0], "not_found")
            self.assertTrue(after[2].startswith("clean_start 0 0 0"))

            # Idempotent on an already clean directory.
            again = self.run_session(
                f"STORE_INIT {prof_hex} 3 60000",
                "STORE_PURGE",
                "STORE_PURGE",
            )
            self.assertEqual(again[1], "1 1 1 0")  # wiped crash state created by BEGIN
            self.assertEqual(again[2], "1 0 0 0")  # second purge is clean no-op

            # Privacy override: Forget-This-Session ALSO wipes newer-schema files!
            (prof / "boring_session_backup.json").write_text(
                '{"schema_version":99,"windows":[]}', encoding="utf-8"
            )
            future_purge = self.run_session(f"PURGE {prof_hex}")[0].split(" ")
            self.assertEqual(future_purge[0], "1")
            self.assertFalse((prof / "boring_session_backup.json").exists())

    @unittest.skipUnless(sys.platform == "win32", "Windows CreateFileW share-lock test")
    def test_purge_reports_failure_honestly_when_file_is_locked(self) -> None:
        with make_temp_dir() as tmp:
            prof = Path(tmp) / "LockedProfile"
            prof.mkdir(parents=True)
            prof_hex = to_hex(str(prof))
            primary = prof / "boring_session_backup.json"
            prev = prof / "boring_session_backup.prev.json"
            primary.write_text('{"schema_version":1,"windows":[]}', encoding="utf-8")
            prev.write_text('{"schema_version":1,"windows":[]}', encoding="utf-8")

            create_file = ctypes.WinDLL("kernel32", use_last_error=True).CreateFileW
            create_file.restype = ctypes.c_void_p
            # Exclusive lock (share mode 0) prevents overwrite/deletion.
            handle = create_file(str(primary), 0x40000000, 0, None, 3, 0, None)
            self.assertNotEqual(handle, ctypes.c_void_p(-1).value)
            try:
                res = self.run_session(f"PURGE {prof_hex}")[0].split(" ")
            finally:
                ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(handle))

            self.assertEqual(res[0], "0")  # MUST NOT claim success!
            self.assertEqual(int(res[2]), 1)  # unlocked .prev.json was deleted
            self.assertFalse(prev.exists())
            self.assertTrue(primary.exists())
            failed = [from_hex(tok) for tok in res[4].split(",") if tok != "-"]
            self.assertEqual(failed, [str(primary)])

            # Once unlocked, retry succeeds cleanly.
            retry = self.run_session(f"PURGE {prof_hex}")[0].split(" ")
            self.assertEqual(retry[0], "1")
            self.assertFalse(primary.exists())


if __name__ == "__main__":
    unittest.main()
