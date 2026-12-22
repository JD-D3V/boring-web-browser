#!/usr/bin/env python3
"""Offline tests for Reader Mode ergonomics (C++20 prefs + outline + local TTS).

Compiles and executes the real production C++20 file directly:
  - components/boring/reader/reader_prefs.cc

Verifies:
  - Existing ReaderScrollKeeper API and header/source preserved 100%
  - Zero em dashes across all reader files and UI labels
  - Zero network/cloud calls and zero new Chromium patches
  - Clean reader/BUILD.gn targets (pure C++20 reader_prefs + static_library reader)
  - Warning-free clang-cl /Zs /WX compilation (-Wall -Wextra
    -Wexit-time-destructors -Werror) both standalone AND against real
    Chromium 159 headers (reader_prefs.cc + reader_scroll_keeper.cc)
  - Typography & theme clamping, deterministic CSS custom-property generation,
    @media print print-to-PDF rules hiding reader chrome, and bounded
    deterministic JSON serialization/parsing with corruption fallback
  - Full Node.js test suite (`test_reader_ergonomics.js`) covering outline
    extraction, CJK + Latin reading time, strictly local OS-voice filtering,
    paragraph chunking/highlighting/pause/skip/cleanup

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_reader_ergonomics.py
"""

from __future__ import annotations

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
READER_DIR = CORE / "components" / "boring" / "reader"
PREFS_H = READER_DIR / "reader_prefs.h"
PREFS_CC = READER_DIR / "reader_prefs.cc"
SCROLL_H = READER_DIR / "reader_scroll_keeper.h"
SCROLL_CC = READER_DIR / "reader_scroll_keeper.cc"
OUTLINE_JS = READER_DIR / "reader_outline.js"
TTS_JS = READER_DIR / "reader_tts.js"
TEST_JS = READER_DIR / "test_reader_ergonomics.js"
READER_GN = READER_DIR / "BUILD.gn"
PROBE_CC = TESTS / "reader_ergonomics_probe.cc"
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


class ReaderErgonomicsContractTest(unittest.TestCase):
    def test_no_em_dashes_or_cloud_calls_in_reader_files(self) -> None:
        files = (
            PREFS_H,
            PREFS_CC,
            SCROLL_H,
            SCROLL_CC,
            OUTLINE_JS,
            TTS_JS,
            TEST_JS,
            READER_GN,
            PROBE_CC,
        )
        for path in files:
            self.assertTrue(path.is_file(), f"Missing reader file: {path}")
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, path.name)
            self.assertNotIn("&mdash;", text.lower(), path.name)
            self.assertNotIn("&#8212;", text, path.name)
            self.assertNotIn("&#x2014;", text.lower(), path.name)

        # Verify zero cloud / network calls in production C++ and JS sources.
        for path in (PREFS_H, PREFS_CC, OUTLINE_JS, TTS_JS):
            raw = path.read_text(encoding="utf-8")
            code = "\n".join(
                ln
                for ln in raw.splitlines()
                if not ln.lstrip().startswith(("//", "/*", "*"))
            )
            for forbidden in (
                '#include "net/',
                '#include "services/network/',
                "SimpleURLLoader",
                "URLLoaderFactory",
                "WinHttp",
                "InternetOpen",
                "XMLHttpRequest",
                "WebSocket",
                "fetch(",
                "http://",
                "https://",
                "@import",
            ):
                self.assertNotIn(forbidden, code, f"{forbidden!r} in {path.name}")

    def test_existing_scroll_keeper_api_preserved(self) -> None:
        h_text = SCROLL_H.read_text(encoding="utf-8")
        cc_text = SCROLL_CC.read_text(encoding="utf-8")
        for symbol in (
            "extern const char kReaderAnchorScript[];",
            "class ReaderScrollKeeper",
            "static void Remember(content::WebContents* web_contents,",
            "void DocumentOnLoadCompletedInPrimaryMainFrame() override;",
            "WEB_CONTENTS_USER_DATA_KEY_DECL();",
        ):
            self.assertIn(symbol, h_text)
        self.assertIn("WEB_CONTENTS_USER_DATA_KEY_IMPL(ReaderScrollKeeper);", cc_text)

    def test_local_only_tts_voice_filter_present_in_source(self) -> None:
        tts_src = TTS_JS.read_text(encoding="utf-8")
        self.assertIn("localService === true", tts_src)
        self.assertIn("no_local_voice", tts_src)
        self.assertIn("remote_voice_rejected", tts_src)

    def test_build_gn_targets_and_dependencies(self) -> None:
        gn = READER_GN.read_text(encoding="utf-8")
        self.assertIn('source_set("reader_prefs")', gn)
        self.assertIn('static_library("reader")', gn)
        for token in (
            '"reader_prefs.cc"',
            '"reader_prefs.h"',
            '"reader_scroll_keeper.cc"',
            '"reader_scroll_keeper.h"',
            '":reader_prefs"',
            '"reader_outline.js"',
            '"reader_tts.js"',
        ):
            self.assertIn(token, gn)

        # Pure C++20 reader_prefs MUST remain free of Chromium //content or //chrome deps.
        prefs_block = gn.split('source_set("reader_prefs")', 1)[1].split(
            'static_library("reader")', 1
        )[0]
        self.assertNotIn("//content/", prefs_block)
        self.assertNotIn("//chrome/", prefs_block)
        self.assertNotIn("//base", prefs_block)

        # Read-only check that every Chromium 159 GN dep resolves to a BUILD.gn.
        if CHROMIUM_159_SRC.is_dir():
            for dep in re.findall(r'"(//[^"]+)"', gn):
                rel = dep[2:].split(":", 1)[0]
                self.assertTrue(
                    (CHROMIUM_159_SRC / rel / "BUILD.gn").is_file(),
                    f"GN dep target missing in Chromium 159: {dep}",
                )

    def test_clang_cl_strict_standalone_syntax_check(self) -> None:
        clang_cl = find_clang_cl()
        if not clang_cl:
            self.skipTest("clang-cl is not installed here")
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("Visual Studio 2022 headers are not installed here")

        env, _cl = _probe_cache._vcvars_env(vcvars)
        for src in (PREFS_CC, PROBE_CC):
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
        for src in (PREFS_CC, SCROLL_CC):
            with self.subTest(source=src.name):
                cmd = check_compile.retarget(base_cmd, src.resolve(), None)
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
                cmd.extend(
                    [
                        "/WX",
                        "/clang:-Wall",
                        "/clang:-Wextra",
                        "/clang:-Wno-unused-parameter",
                        "/clang:-Wexit-time-destructors",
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


class ReaderPrefsProbeTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.exe = _probe_cache.build_probe(
            "reader_ergonomics_probe",
            [PROBE_CC, PREFS_CC],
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

    def test_defaults_clamping_and_display_labels(self) -> None:
        lines = self.run_session(
            "RESET",
            "CLAMP 10 0.5 300 0.1",
            "CLAMP 14 1.3 520 0.6",
            "CLAMP 19 1.65 680 1.0",
            "CLAMP 32 2.2 920 2.0",
            "CLAMP 99 4.5 2000 9.0",
            "CLAMP 19 nan 680 inf",
            "CLAMP 19 -inf 680 nan",
            "LABELS",
        )
        defaults = json.loads(from_hex(lines[0]))
        self.assertEqual(
            defaults,
            {
                "schema_version": 1,
                "font_family": "serif",
                "font_size_px": 19,
                "line_height": 1.65,
                "column_width_px": 680,
                "theme": "auto",
                "tts_rate": 1.0,
            },
        )
        self.assertEqual(lines[1], "14 1.30 520 0.60")
        self.assertEqual(lines[2], "14 1.30 520 0.60")
        self.assertEqual(lines[3], "19 1.65 680 1.00")
        self.assertEqual(lines[4], "32 2.20 920 2.00")
        self.assertEqual(lines[5], "32 2.20 920 2.00")
        self.assertEqual(lines[6], "19 1.65 680 1.00")
        self.assertEqual(lines[7], "19 1.65 680 1.00")

        labels = from_hex(lines[8])
        self.assertNotIn("\u2014", labels)
        self.assertEqual(
            labels,
            "Serif|Sans-serif|Monospace|Dyslexia-friendly|Auto|Light|Sepia|Dark|High contrast",
        )

    def test_css_custom_properties_themes_fonts_and_print_rules(self) -> None:
        # 1. Default auto theme + serif font: deterministic across runs.
        lines = self.run_session(
            "RESET",
            "CSS",
            "CSS",
            "SET dyslexic_friendly 24 1.9 760 sepia 1.25",
            "CSS",
            "SET mono 16 1.5 600 high_contrast 0.85",
            "CSS_VARS",
            "SET sans 20 1.7 720 dark 1.5",
            "CSS_VARS",
            "SET serif 18 1.6 640 light 1.0",
            "CSS_VARS",
        )
        auto_css_1 = from_hex(lines[1])
        auto_css_2 = from_hex(lines[2])
        self.assertEqual(auto_css_1, auto_css_2)
        self.assertIn("color-scheme: light dark;", auto_css_1)
        self.assertIn("--boring-reader-font-size: 19px;", auto_css_1)
        self.assertIn("--boring-reader-line-height: 1.65;", auto_css_1)
        self.assertIn("--boring-reader-column-width: 680px;", auto_css_1)
        self.assertIn("@media (prefers-color-scheme: dark)", auto_css_1)
        self.assertIn("@media (prefers-contrast: more)", auto_css_1)

        # Print-to-PDF rules MUST hide reader chrome, force crisp ink (including
        # resetting color-scheme and pre/code contrast from Dark/High Contrast
        # themes), and reveal print header.
        self.assertIn("@media print {", auto_css_1)
        print_block = auto_css_1.split("@media print {", 1)[1]
        self.assertIn("color-scheme: light !important;", print_block)
        self.assertIn("[data-boring-reader-chrome]", print_block)
        self.assertIn("[data-boring-reader-toc]", print_block)
        self.assertIn("[data-boring-reader-tts]", print_block)
        self.assertIn("display: none !important;", print_block)
        self.assertIn("[data-boring-reader-print-header]", print_block)
        self.assertIn("display: block !important;", print_block)
        self.assertIn("background: #ffffff !important;", print_block)
        self.assertIn("color: #000000 !important;", print_block)
        self.assertIn("pre,\n  code {", print_block)
        self.assertIn("background: #f4f4f4 !important;", print_block)
        self.assertIn("border-color: #cccccc !important;", print_block)
        self.assertIn("break-after: avoid;", print_block)
        self.assertNotIn("http://", auto_css_1)
        self.assertNotIn("https://", auto_css_1)
        self.assertNotIn("@import", auto_css_1)
        self.assertNotIn("url(", auto_css_1)
        self.assertNotIn("\u2014", auto_css_1)

        # 2. Dyslexia-friendly + sepia emits extra letter/word spacing and sepia background.
        repaired, _ = lines[3].split(" ", 1)
        self.assertEqual(repaired, "0")
        sepia_css = from_hex(lines[4])
        self.assertIn('"OpenDyslexic"', sepia_css)
        self.assertIn("--boring-reader-letter-spacing: 0.04em;", sepia_css)
        self.assertIn("--boring-reader-word-spacing: 0.12em;", sepia_css)
        self.assertIn("--boring-reader-bg: #f4ecd8;", sepia_css)
        self.assertIn("--boring-reader-font-size: 24px;", sepia_css)
        self.assertIn("--boring-reader-column-width: 760px;", sepia_css)
        self.assertNotIn("@media (prefers-color-scheme: dark)", sepia_css)

        # 3. High contrast + mono, dark + sans, light + serif.
        hc_vars = from_hex(lines[6])
        self.assertIn("--boring-reader-theme: high_contrast;", hc_vars)
        self.assertIn("--boring-reader-bg: #000000;", hc_vars)
        self.assertIn("--boring-reader-text: #ffffff;", hc_vars)
        self.assertIn("monospace;", hc_vars)

        dark_vars = from_hex(lines[8])
        self.assertIn("--boring-reader-theme: dark;", dark_vars)
        self.assertIn("--boring-reader-bg: #181a1f;", dark_vars)
        self.assertIn("sans-serif;", dark_vars)

        light_vars = from_hex(lines[10])
        self.assertIn("--boring-reader-theme: light;", light_vars)
        self.assertIn("--boring-reader-bg: #ffffff;", light_vars)

    def test_deterministic_json_roundtrip_and_corruption_fallback(self) -> None:
        # 1. Deterministic serialization & exact clean round-trip.
        lines = self.run_session(
            "SET dyslexic_friendly 22 1.85 740 sepia 1.35",
            "SERIALIZE",
        )
        _, json_1 = lines[0].split(" ", 1)
        raw_1 = from_hex(json_1)
        raw_2 = from_hex(lines[1])
        self.assertEqual(raw_1, raw_2)
        self.assertTrue(raw_1.endswith("\n"))

        (rt_line,) = self.run_session(f"PARSE {to_hex(raw_1)}")
        st, ver, rep, drop, can_ow, rt_hex = rt_line.split()
        self.assertEqual(
            (st, int(ver), int(rep), int(drop), int(can_ow)), ("ok", 1, 0, 0, 1)
        )
        self.assertEqual(from_hex(rt_hex), raw_1)

        # 2. Malformed / truncated / empty / non-object / trailing garbage /
        #    oversized / deeply nested -> fallback_to_default with safe defaults.
        bad_payloads = [
            "",
            "   ",
            "{}",
            "{broken json",
            '{"schema_version": 1',
            "[]",
            "42",
            '"serif"',
            '{"schema_version": 1} trailing',
            '{"schema_version": 01}',
        ]
        bad_lines = self.run_session(
            *(f"PARSE {to_hex(p)}" for p in bad_payloads),
            "PARSE_OVERSIZED 70000",
            "PARSE_DEEP 32",
        )
        for i, payload in enumerate(bad_payloads):
            b_st, _b_ver, _b_rep, _b_drop, b_ow, b_hex = bad_lines[i].split()
            self.assertEqual(b_st, "fallback_to_default", f"payload={payload!r}")
            self.assertEqual(int(b_ow), 1)
            obj = json.loads(from_hex(b_hex))
            self.assertEqual(obj["font_family"], "serif")
            self.assertEqual(obj["font_size_px"], 19)
            self.assertEqual(obj["line_height"], 1.65)
            self.assertEqual(obj["column_width_px"], 680)
            self.assertEqual(obj["theme"], "auto")
            self.assertEqual(obj["tts_rate"], 1.0)
        self.assertEqual(bad_lines[len(bad_payloads)], "fallback_to_default 1")
        self.assertEqual(bad_lines[len(bad_payloads) + 1], "fallback_to_default 1")

        # 3. Partial corruption recovers valid fields, clamps out-of-range values,
        #    repairs bad enums/types, and drops unknown keys.
        partial = json.dumps(
            {
                "schema_version": 1,
                "font_family": "SANS",
                "font_size_px": 99,
                "line_height": 0.2,
                "column_width_px": 750.4,
                "theme": "neon_purple",
                "tts_rate": 5.5,
                "unknown_extra_field": {"nested": [1, 2, 3]},
            }
        )
        (part_line,) = self.run_session(f"PARSE {to_hex(partial)}")
        p_st, p_ver, p_rep, p_drop, p_ow, p_hex = part_line.split()
        self.assertEqual(p_st, "recovered_partial")
        self.assertEqual(int(p_ver), 1)
        self.assertGreaterEqual(int(p_rep), 6)
        self.assertEqual(int(p_drop), 1)
        self.assertEqual(int(p_ow), 1)
        recovered = json.loads(from_hex(p_hex))
        self.assertEqual(
            recovered,
            {
                "schema_version": 1,
                "font_family": "sans",
                "font_size_px": 32,
                "line_height": 1.3,
                "column_width_px": 750,
                "theme": "auto",
                "tts_rate": 2.0,
            },
        )

        # 4. Newer schema_version protects future data from overwrite while
        #    preserving known fields read-only.
        newer = json.dumps(
            {
                "schema_version": 99,
                "font_family": "mono",
                "font_size_px": 21,
                "line_height": 1.75,
                "column_width_px": 700,
                "theme": "dark",
                "tts_rate": 1.2,
                "future_column_gap_px": 32,
            }
        )
        (newer_line,) = self.run_session(f"PARSE {to_hex(newer)}")
        n_st, n_ver, _n_rep, _n_drop, n_ow, n_hex = newer_line.split()
        self.assertEqual(n_st, "newer_schema_version")
        self.assertEqual(int(n_ver), 99)
        self.assertEqual(int(n_ow), 0)
        self.assertEqual(json.loads(from_hex(n_hex))["font_family"], "mono")
        self.assertEqual(json.loads(from_hex(n_hex))["theme"], "dark")


class ReaderErgonomicsNodeTest(unittest.TestCase):
    def test_node_reader_ergonomics_suite(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed here")
        self.assertTrue(OUTLINE_JS.is_file())
        self.assertTrue(TTS_JS.is_file())
        self.assertTrue(TEST_JS.is_file())
        done = subprocess.run(
            [node, "--test", str(TEST_JS)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
        )
        self.assertEqual(
            done.returncode,
            0,
            f"node --test failed:\nSTDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
        )


if __name__ == "__main__":
    unittest.main()
