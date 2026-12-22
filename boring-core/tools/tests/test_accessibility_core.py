#!/usr/bin/env python3
"""Offline tests for Accessibility, Comfort Presets, and Keyboard Ergonomics.

Compiles and executes the real production C++20 file directly:
  - components/boring/accessibility/a11y_prefs.cc

Verifies:
  - Zero forbidden retired mode naming in components/boring/accessibility/
  - Zero em dashes across all owned files and UI strings
  - Zero network calls, zero remote URLs / @import in CSS, and zero Chromium
    patches
  - Clean Chromium 159 source_set("accessibility") BUILD.gn with data helper
  - Warning-free clang-cl /Zs /WX compilation (-Wall -Wextra
    -Wexit-time-destructors -Werror) both standalone AND against real
    Chromium 159 headers
  - Zoom (50..300) and min font size (0..24) clamping, one-click reversible
    ComfortPresets (Standard, Large Print, Calm Motion, High-Contrast Focus)
  - Dot-boundary host normalization, most-specific subdomain zoom resolution,
    and kMaxSiteZoomRules = 512 cap
  - Deterministic CSS injection generator, bounded JSON serialization/parsing
    with partial-corruption repair & kNewerSchemaVersion read-only guard, and
    atomic disk save/load with .corrupt.bak quarantine
  - Full Node.js isolated-world test suite (`test_high_contrast_helper.js`)

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_accessibility_core.py
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
CORE = TESTS.parents[1]
TOOLS = CORE / "tools"
A11Y_DIR = CORE / "components" / "boring" / "accessibility"
PREFS_H = A11Y_DIR / "a11y_prefs.h"
PREFS_CC = A11Y_DIR / "a11y_prefs.cc"
HELPER_JS = A11Y_DIR / "high_contrast_helper.js"
TEST_JS = A11Y_DIR / "test_high_contrast_helper.js"
A11Y_GN = A11Y_DIR / "BUILD.gn"
PROBE_CC = TESTS / "accessibility_probe.cc"
THIS_TEST = Path(__file__).resolve()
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
LIKE_COMPONENT_OBJ = (
    "obj/components/boring/workspaces/workspaces/workspace_controller.obj"
)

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


class AccessibilityContractTest(unittest.TestCase):
    OWNED_FILES = (
        A11Y_GN,
        PREFS_H,
        PREFS_CC,
        HELPER_JS,
        TEST_JS,
        PROBE_CC,
        THIS_TEST,
    )

    def test_no_em_dashes_retired_words_or_network_calls(self) -> None:
        retired_word = "sen" + "ior"
        for path in self.OWNED_FILES:
            self.assertTrue(path.is_file(), f"Missing file: {path}")
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, path.name)
            if path != THIS_TEST:
                self.assertNotIn("&mdash;", text.lower(), path.name)
                self.assertNotIn("&#8212;", text, path.name)
                self.assertNotIn("&#x2014;", text.lower(), path.name)
                self.assertNotRegex(text, rf"(?i){retired_word}", path.name)

        # Verify zero network / remote CSS calls in production C++ and JS sources.
        for path in (PREFS_H, PREFS_CC, HELPER_JS):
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
                "url(",
            ):
                self.assertNotIn(forbidden, code, f"{forbidden!r} in {path.name}")

        # Verify zero accessibility Chromium patches exist.
        if PATCHES_DIR.is_dir():
            for patch in PATCHES_DIR.rglob("*.patch"):
                low = patch.name.lower()
                self.assertNotIn("accessibility", low, str(patch))
                self.assertNotIn("a11y", low, str(patch))

    def test_build_gn_target_and_pure_cpp_isolation(self) -> None:
        gn = A11Y_GN.read_text(encoding="utf-8")
        self.assertIn('source_set("accessibility")', gn)
        a11y_block = gn.split('source_set("accessibility")', 1)[1].split("}", 1)[0]
        for token in (
            '"a11y_prefs.cc"',
            '"a11y_prefs.h"',
            '"high_contrast_helper.js"',
            "data =",
        ):
            self.assertIn(token, a11y_block)

        for forbidden_dep in ("//base", "//chrome/", "//content/", "//net/", "//ui/"):
            self.assertNotIn(forbidden_dep, a11y_block)

        for path in (PREFS_H, PREFS_CC):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn('#include "base/', text)
            self.assertNotIn('#include "chrome/', text)
            self.assertNotIn('#include "content/', text)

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

        base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, LIKE_COMPONENT_OBJ)
        cmd = check_compile.retarget(base_cmd, PREFS_CC.resolve(), None)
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
            f"Chromium 159 clang-cl /Zs /WX failed on {PREFS_CC.name}:\n"
            f"STDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
        )


class AccessibilityPrefsProbeTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.exe = _probe_cache.build_probe(
            "accessibility_probe",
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

    def test_defaults_clamping_presets_and_reversibility(self) -> None:
        lines = self.run_session(
            "RESET",
            "CLAMP 10 -5",
            "CLAMP 50 0",
            "CLAMP 125 16",
            "CLAMP 300 24",
            "CLAMP 999 48",
            f"SET_SITE_ZOOM {to_hex('docs.example.org')} 140",
            "APPLY_PRESET large_print",
            "APPLY_PRESET calm_motion",
            "APPLY_PRESET high_contrast_focus",
            "RESET_STANDARD 0",
            "APPLY_PRESET large-print",
            "RESET_STANDARD 1",
            "LABELS",
        )

        defaults = json.loads(from_hex(lines[0]))
        self.assertEqual(
            defaults,
            {
                "schema_version": 1,
                "default_zoom_pct": 100,
                "min_font_size_px": 0,
                "always_show_focus_ring": False,
                "force_reduced_motion": False,
                "high_legibility_font": False,
                "underline_all_links": False,
                "site_zoom_overrides": {},
            },
        )
        self.assertEqual(lines[1], "50 0")
        self.assertEqual(lines[2], "50 0")
        self.assertEqual(lines[3], "125 16")
        self.assertEqual(lines[4], "300 24")
        self.assertEqual(lines[5], "300 24")
        self.assertEqual(lines[6], "ok 1")

        # Large Print: 125% zoom, 16px min font, focus ring, underline links; preserves site overrides.
        p_name, lp_hex = lines[7].split()
        self.assertEqual(p_name, "large_print")
        lp = json.loads(from_hex(lp_hex))
        self.assertEqual(lp["default_zoom_pct"], 125)
        self.assertEqual(lp["min_font_size_px"], 16)
        self.assertTrue(lp["always_show_focus_ring"])
        self.assertFalse(lp["force_reduced_motion"])
        self.assertTrue(lp["underline_all_links"])
        self.assertEqual(lp["site_zoom_overrides"], {"docs.example.org": 140})

        # Calm Motion: reduced motion + focus ring.
        p_name, cm_hex = lines[8].split()
        self.assertEqual(p_name, "calm_motion")
        cm = json.loads(from_hex(cm_hex))
        self.assertEqual(cm["default_zoom_pct"], 100)
        self.assertEqual(cm["min_font_size_px"], 0)
        self.assertTrue(cm["always_show_focus_ring"])
        self.assertTrue(cm["force_reduced_motion"])
        self.assertFalse(cm["underline_all_links"])
        self.assertEqual(cm["site_zoom_overrides"], {"docs.example.org": 140})

        # High-Contrast Focus: 125% zoom, focus ring, underline links, reduced motion.
        p_name, hcf_hex = lines[9].split()
        self.assertEqual(p_name, "high_contrast_focus")
        hcf = json.loads(from_hex(hcf_hex))
        self.assertEqual(hcf["default_zoom_pct"], 125)
        self.assertEqual(hcf["min_font_size_px"], 0)
        self.assertTrue(hcf["always_show_focus_ring"])
        self.assertTrue(hcf["force_reduced_motion"])
        self.assertTrue(hcf["underline_all_links"])
        self.assertEqual(hcf["site_zoom_overrides"], {"docs.example.org": 140})

        # ResetToStandard(false) restores Standard defaults while preserving site zoom rules.
        r_name, r_count, r_hex = lines[10].split()
        self.assertEqual((r_name, int(r_count)), ("standard", 1))
        self.assertEqual(json.loads(from_hex(r_hex))["default_zoom_pct"], 100)
        self.assertFalse(json.loads(from_hex(r_hex))["always_show_focus_ring"])

        # Hyphenated preset alias works too, and ResetToStandard(true) clears site rules.
        self.assertEqual(lines[11].split()[0], "large_print")
        r2_name, r2_count, r2_hex = lines[12].split()
        self.assertEqual((r2_name, int(r2_count)), ("standard", 0))
        self.assertEqual(json.loads(from_hex(r2_hex))["site_zoom_overrides"], {})

        labels = from_hex(lines[13])
        self.assertNotIn("\u2014", labels)
        self.assertIn("Standard:", labels)
        self.assertIn("Large Print:", labels)
        self.assertIn("Calm Motion:", labels)
        self.assertIn("High-Contrast Focus:", labels)

    def test_host_normalization_dot_boundary_resolution_and_512_cap(self) -> None:
        valid_cases = [
            ("Docs.Example.ORG", "docs.example.org"),
            ("  https://Sub.Example.COM:8443/path?q=1#frag  ", "sub.example.com"),
            ("http://example.org.", "example.org"),
            ("127.0.0.1:8080", "127.0.0.1"),
            ("LOCALHOST:3000", "localhost"),
        ]
        invalid_cases = [
            "",
            "javascript:alert(1)",
            "file:///C:/secret.txt",
            "data:text/html,hi",
            "https://user:pass@example.com/login",
            "example.com/path-without-scheme",
            "example.com..",
            "example.com:0",
            "example.com:99999",
            "0177.0.0.1",
            "999.1.1.1",
            "com",
            "-bad.example.com",
            "bad label.example.com",
        ]

        cmds = [f"NORMALIZE_HOST {to_hex(raw)}" for raw, _ in valid_cases]
        cmds.extend(f"NORMALIZE_HOST {to_hex(raw)}" for raw in invalid_cases)
        cmds.extend(
            [
                f"HOST_MATCH {to_hex('sub.example.com')} {to_hex('example.com')}",
                f"HOST_MATCH {to_hex('evil-example.com')} {to_hex('example.com')}",
                f"HOST_MATCH {to_hex('notexample.com')} {to_hex('example.com')}",
                f"HOST_MATCH {to_hex('sub.localhost')} {to_hex('localhost')}",
                f"HOST_MATCH {to_hex('10.0.0.1')} {to_hex('0.0.1')}",
                "RESET",
                "SET_GLOBAL 110 0 0 0 0 0",
                f"SET_SITE_ZOOM {to_hex('example.com')} 125",
                f"SET_SITE_ZOOM {to_hex('docs.example.com')} 150",
                f"SET_SITE_ZOOM {to_hex('127.0.0.1')} 175",
                f"RESOLVE_ZOOM {to_hex('https://DOCS.EXAMPLE.COM:443/guide')}",
                f"RESOLVE_ZOOM {to_hex('api.docs.example.com')}",
                f"RESOLVE_ZOOM {to_hex('blog.example.com')}",
                f"RESOLVE_ZOOM {to_hex('evil-example.com')}",
                f"RESOLVE_ZOOM {to_hex('127.0.0.1:8000')}",
                f"RESOLVE_ZOOM {to_hex('javascript:alert(1)')}",
                f"CLEAR_SITE_ZOOM {to_hex('docs.example.com')}",
                f"RESOLVE_ZOOM {to_hex('api.docs.example.com')}",
                "CLEAR_ALL_SITES",
                "FILL_SITE_ZOOM 515",
                f"SET_SITE_ZOOM {to_hex('site-0.example.org')} 200",
                f"SET_SITE_ZOOM {to_hex('overflow.example.org')} 150",
                f"CLEAR_SITE_ZOOM {to_hex('site-0.example.org')}",
                f"SET_SITE_ZOOM {to_hex('overflow.example.org')} 150",
            ]
        )

        lines = self.run_session(*cmds)
        idx = 0
        for raw, expected in valid_cases:
            self.assertEqual(from_hex(lines[idx]), expected, raw)
            idx += 1
        for raw in invalid_cases:
            self.assertEqual(from_hex(lines[idx]), "", raw)
            idx += 1

        # Dot-boundary match checks.
        self.assertEqual(lines[idx], "1")  # sub.example.com matches example.com
        self.assertEqual(lines[idx + 1], "0")  # evil-example.com does NOT match
        self.assertEqual(lines[idx + 2], "0")  # notexample.com does NOT match
        self.assertEqual(lines[idx + 3], "0")  # sub.localhost does NOT match localhost
        self.assertEqual(lines[idx + 4], "0")  # IPv4 suffix rejected
        idx += 5

        idx += 5  # RESET, SET_GLOBAL, 3 SET_SITE_ZOOM

        # Exact match wins over parent rule (docs.example.com -> 150).
        self.assertEqual(lines[idx], f"150 150 1 1 {to_hex('docs.example.com')}")
        # Most-specific subdomain match (api.docs.example.com -> docs.example.com 150).
        self.assertEqual(lines[idx + 1], f"150 150 1 0 {to_hex('docs.example.com')}")
        # Parent subdomain match (blog.example.com -> example.com 125).
        self.assertEqual(lines[idx + 2], f"125 125 1 0 {to_hex('example.com')}")
        # Non-dot-boundary sibling falls back to default (110).
        self.assertEqual(lines[idx + 3], "110 110 0 0 -")
        # Exact IPv4 match (175).
        self.assertEqual(lines[idx + 4], f"175 175 1 1 {to_hex('127.0.0.1')}")
        # Invalid host falls back safely to default (110).
        self.assertEqual(lines[idx + 5], "110 110 0 0 -")
        # After clearing docs.example.com, api.docs.example.com falls back to example.com (125).
        self.assertEqual(lines[idx + 6], "ok 2")
        self.assertEqual(lines[idx + 7], f"125 125 1 0 {to_hex('example.com')}")
        self.assertEqual(lines[idx + 8], "2 0")

        # kMaxSiteZoomRules = 512 bound: 512 accepted, 3 rejected with kLimitReached.
        self.assertEqual(lines[idx + 9], "512 3 512")
        # Updating an existing rule while at 512 MUST succeed.
        self.assertEqual(lines[idx + 10], "ok 512")
        # Inserting a brand-new host at 512 returns limit_reached.
        self.assertEqual(lines[idx + 11], "limit_reached 512")
        # Clearing one frees a slot for a new host.
        self.assertEqual(lines[idx + 12], "ok 511")
        self.assertEqual(lines[idx + 13], "ok 512")

    def test_deterministic_css_generation(self) -> None:
        lines = self.run_session(
            "RESET",
            "CSS",
            "APPLY_PRESET large_print",
            "CSS",
            "CSS",
            "APPLY_PRESET calm_motion",
            "CSS",
            "SET_GLOBAL 125 18 1 1 1 1",
            "CSS",
        )
        # Standard emits empty CSS (zero overhead when all toggles off).
        self.assertEqual(from_hex(lines[1]), "")

        lp_css_1 = from_hex(lines[3])
        lp_css_2 = from_hex(lines[4])
        self.assertEqual(lp_css_1, lp_css_2)
        self.assertIn(":focus-visible", lp_css_1)
        self.assertIn(
            "outline: 3px solid var(--boring-a11y-focus-ring) !important;", lp_css_1
        )
        self.assertIn("text-decoration-line: underline !important;", lp_css_1)
        self.assertIn("--boring-a11y-min-font-size: 16px;", lp_css_1)
        self.assertNotIn("animation-duration", lp_css_1)

        cm_css = from_hex(lines[6])
        self.assertIn(":focus-visible", cm_css)
        self.assertIn("animation-duration: 0.001ms !important;", cm_css)
        self.assertIn("scroll-behavior: auto !important;", cm_css)
        self.assertNotIn("text-decoration-line: underline", cm_css)

        full_css = from_hex(lines[8])
        self.assertIn('"Atkinson Hyperlegible"', full_css)
        self.assertIn("--boring-a11y-min-font-size: 18px;", full_css)
        self.assertIn("animation-duration: 0.001ms !important;", full_css)
        self.assertIn("text-decoration-line: underline !important;", full_css)
        for css in (lp_css_1, cm_css, full_css):
            self.assertNotIn("http://", css)
            self.assertNotIn("https://", css)
            self.assertNotIn("@import", css)
            self.assertNotIn("url(", css)
            self.assertNotIn("\u2014", css)

    def test_json_roundtrip_partial_corruption_and_newer_schema_guard(self) -> None:
        lines = self.run_session(
            "RESET",
            "APPLY_PRESET large_print",
            f"SET_SITE_ZOOM {to_hex('z.example.org')} 150",
            f"SET_SITE_ZOOM {to_hex('a.example.org')} 90",
            "SERIALIZE",
        )
        raw = from_hex(lines[4])
        self.assertTrue(raw.endswith("\n"))
        # Site overrides sorted deterministically (a.example.org before z.example.org).
        self.assertLess(raw.index('"a.example.org"'), raw.index('"z.example.org"'))

        (rt_line,) = self.run_session(f"PARSE {to_hex(raw)}")
        st, ver, rep, drop, can_ow, rt_hex = rt_line.split()
        self.assertEqual(
            (st, int(ver), int(rep), int(drop), int(can_ow)), ("ok", 1, 0, 0, 1)
        )
        self.assertEqual(from_hex(rt_hex), raw)

        # Malformed, truncated, oversized, and deeply nested payloads fall back safely.
        bad_payloads = [
            "",
            "   ",
            "{}",
            "{broken",
            '{"schema_version": 1',
            "[]",
            "123",
            '{"schema_version": 1} extra',
        ]
        bad_lines = self.run_session(
            *(f"PARSE {to_hex(p)}" for p in bad_payloads),
            "PARSE_OVERSIZED 600000",
            "PARSE_DEEP 32",
        )
        for i, payload in enumerate(bad_payloads):
            b_st, _ver, _rep, _drop, b_ow, b_hex = bad_lines[i].split()
            self.assertEqual(b_st, "fallback_to_default", f"payload={payload!r}")
            self.assertEqual(int(b_ow), 1)
            self.assertEqual(json.loads(from_hex(b_hex))["default_zoom_pct"], 100)
        self.assertEqual(bad_lines[len(bad_payloads)], "fallback_to_default 1")
        self.assertEqual(bad_lines[len(bad_payloads) + 1], "fallback_to_default 1")

        # Partial corruption recovers valid fields, clamps out-of-range values,
        # normalizes hosts, drops bad host rules & unknown top-level keys.
        partial = json.dumps(
            {
                "schema_version": 1,
                "default_zoom_pct": 999,
                "min_font_size_px": -10,
                "always_show_focus_ring": True,
                "force_reduced_motion": "not-a-bool",
                "high_legibility_font": True,
                "underline_all_links": False,
                "site_zoom_overrides": {
                    "DOCS.EXAMPLE.ORG.": 420,
                    "javascript:alert(1)": 150,
                    "bad-value.example.org": "big",
                },
                "extra_unknown_key": [1, 2, 3],
            }
        )
        (part_line,) = self.run_session(f"PARSE {to_hex(partial)}")
        p_st, p_ver, p_rep, p_drop, p_ow, p_hex = part_line.split()
        self.assertEqual(p_st, "recovered_partial")
        self.assertEqual(int(p_ver), 1)
        self.assertGreaterEqual(int(p_rep), 4)
        self.assertEqual(int(p_drop), 3)
        self.assertEqual(int(p_ow), 1)
        rec = json.loads(from_hex(p_hex))
        self.assertEqual(rec["default_zoom_pct"], 300)
        self.assertEqual(rec["min_font_size_px"], 0)
        self.assertTrue(rec["always_show_focus_ring"])
        self.assertFalse(rec["force_reduced_motion"])
        self.assertTrue(rec["high_legibility_font"])
        self.assertEqual(rec["site_zoom_overrides"], {"docs.example.org": 300})

        # Newer schema version protects future data from overwrite while keeping
        # known fields readable.
        newer = json.dumps(
            {
                "schema_version": 99,
                "default_zoom_pct": 150,
                "min_font_size_px": 18,
                "always_show_focus_ring": True,
                "force_reduced_motion": True,
                "high_legibility_font": False,
                "underline_all_links": True,
                "site_zoom_overrides": {"news.example.org": 175},
                "future_feature_flag": True,
            }
        )
        (newer_line,) = self.run_session(f"PARSE {to_hex(newer)}")
        n_st, n_ver, _rep, _drop, n_ow, n_hex = newer_line.split()
        self.assertEqual(n_st, "newer_schema_version")
        self.assertEqual(int(n_ver), 99)
        self.assertEqual(int(n_ow), 0)
        n_obj = json.loads(from_hex(n_hex))
        self.assertEqual(n_obj["default_zoom_pct"], 150)
        self.assertEqual(n_obj["site_zoom_overrides"], {"news.example.org": 175})

        # 5. More than kMaxSiteZoomRules (512) site overrides in JSON deterministically
        #    keeps 512 sorted hosts and drops the overflow as recovered_partial.
        many_sites = {f"host-{i:03d}.example.org": 120 for i in range(520)}
        overflow_json = json.dumps(
            {
                "schema_version": 1,
                "default_zoom_pct": 100,
                "min_font_size_px": 0,
                "always_show_focus_ring": False,
                "force_reduced_motion": False,
                "high_legibility_font": False,
                "underline_all_links": False,
                "site_zoom_overrides": many_sites,
            }
        )
        (ov_line,) = self.run_session(f"PARSE {to_hex(overflow_json)}")
        ov_st, _ov_ver, _ov_rep, ov_drop, ov_ow, ov_hex = ov_line.split()
        self.assertEqual((ov_st, int(ov_drop), int(ov_ow)), ("recovered_partial", 8, 1))
        ov_obj = json.loads(from_hex(ov_hex))
        self.assertEqual(len(ov_obj["site_zoom_overrides"]), 512)
        self.assertIn("host-000.example.org", ov_obj["site_zoom_overrides"])
        self.assertNotIn("host-519.example.org", ov_obj["site_zoom_overrides"])

    def test_atomic_disk_save_load_and_corrupt_bak_quarantine(self) -> None:
        with tempfile.TemporaryDirectory(prefix="boring_a11y_") as tmpdir:
            store = Path(tmpdir) / "profile" / "Boring Accessibility"
            store_hex = to_hex(str(store))

            # 1. Missing file returns not_found with default prefs.
            (missing_line,) = self.run_session(f"LOAD {store_hex} 1")
            m_st, _ver, _rep, _drop, m_ow, m_bak, _m_json = missing_line.split()
            self.assertEqual((m_st, int(m_ow), m_bak), ("not_found", 1, "-"))

            # 2. Save cleanly, verify no leftover .tmp files, and reload exact match.
            save_lines = self.run_session(
                "APPLY_PRESET high_contrast_focus",
                f"SET_SITE_ZOOM {to_hex('reading.example.org')} 150",
                f"SAVE {store_hex}",
                "RESET",
                f"LOAD {store_hex} 1",
            )
            self.assertEqual(save_lines[2], "ok")
            self.assertTrue(store.is_file())
            leftover_tmps = list(store.parent.glob("*.tmp.*"))
            self.assertEqual(leftover_tmps, [])

            l_st, l_ver, l_rep, l_drop, l_ow, l_bak, l_hex = save_lines[4].split()
            self.assertEqual(
                (l_st, int(l_ver), int(l_rep), int(l_drop), int(l_ow), l_bak),
                ("ok", 1, 0, 0, 1, "-"),
            )
            loaded = json.loads(from_hex(l_hex))
            self.assertEqual(loaded["default_zoom_pct"], 125)
            self.assertTrue(loaded["always_show_focus_ring"])
            self.assertTrue(loaded["force_reduced_motion"])
            self.assertTrue(loaded["underline_all_links"])
            self.assertEqual(
                loaded["site_zoom_overrides"], {"reading.example.org": 150}
            )

            # 2b. Atomic overwrite replaces existing file with zero leftover .tmp files.
            overwrite_lines = self.run_session(
                f"LOAD {store_hex} 1",
                "APPLY_PRESET calm_motion",
                f"SAVE {store_hex}",
                "RESET",
                f"LOAD {store_hex} 1",
            )
            self.assertEqual(overwrite_lines[2], "ok")
            self.assertEqual(list(store.parent.glob("*.tmp.*")), [])
            ow_loaded = json.loads(from_hex(overwrite_lines[4].split()[-1]))
            self.assertEqual(ow_loaded["default_zoom_pct"], 100)
            self.assertTrue(ow_loaded["force_reduced_motion"])
            self.assertEqual(
                ow_loaded["site_zoom_overrides"], {"reading.example.org": 150}
            )

            # 3. Corrupt file -> fallback_to_default + .corrupt.bak quarantine preserving bytes.
            corrupt_bytes = b'{"schema_version": 1, BROKEN'
            store.write_bytes(corrupt_bytes)
            (c_line,) = self.run_session(f"LOAD {store_hex} 1")
            c_st, _c_ver, _c_rep, _c_drop, c_ow, c_bak_hex, c_hex = c_line.split()
            self.assertEqual((c_st, int(c_ow)), ("fallback_to_default", 1))
            bak_path = Path(from_hex(c_bak_hex))
            self.assertTrue(bak_path.name.endswith(".corrupt.bak"))
            self.assertTrue(bak_path.is_file())
            self.assertEqual(bak_path.read_bytes(), corrupt_bytes)
            self.assertEqual(json.loads(from_hex(c_hex))["default_zoom_pct"], 100)
            bak_path.unlink()

            # 4. Partial-corruption file -> recovered_partial + .corrupt.bak quarantine.
            partial_bytes = json.dumps(
                {
                    "schema_version": 1,
                    "default_zoom_pct": 150,
                    "min_font_size_px": 999,
                    "always_show_focus_ring": True,
                    "force_reduced_motion": False,
                    "high_legibility_font": False,
                    "underline_all_links": True,
                    "site_zoom_overrides": {},
                }
            ).encode("utf-8")
            store.write_bytes(partial_bytes)
            (p_line,) = self.run_session(f"LOAD {store_hex} 1")
            p_st, _p_ver, _p_rep, _p_drop, p_ow, p_bak_hex, p_hex = p_line.split()
            self.assertEqual((p_st, int(p_ow)), ("recovered_partial", 1))
            p_bak = Path(from_hex(p_bak_hex))
            self.assertTrue(p_bak.is_file())
            self.assertEqual(p_bak.read_bytes(), partial_bytes)
            self.assertEqual(json.loads(from_hex(p_hex))["min_font_size_px"], 24)
            p_bak.unlink()

            # 5. Oversized file on disk (> 512 KB) -> fallback_to_default + .corrupt.bak.
            oversized_bytes = b'{"schema_version":1,"pad":"' + (b"x" * 530000) + b'"}'
            store.write_bytes(oversized_bytes)
            (o_line,) = self.run_session(f"LOAD {store_hex} 1")
            o_st, _o_ver, _o_rep, _o_drop, o_ow, o_bak_hex, o_hex = o_line.split()
            self.assertEqual((o_st, int(o_ow)), ("fallback_to_default", 1))
            o_bak = Path(from_hex(o_bak_hex))
            self.assertTrue(o_bak.is_file())
            self.assertEqual(o_bak.stat().st_size, len(oversized_bytes))
            self.assertEqual(json.loads(from_hex(o_hex))["default_zoom_pct"], 100)
            o_bak.unlink()

            # 6. Newer schema file -> newer_schema_version, can_safely_overwrite=0,
            #    and NO .corrupt.bak quarantine.
            newer_bytes = json.dumps(
                {
                    "schema_version": 42,
                    "default_zoom_pct": 175,
                    "min_font_size_px": 14,
                    "always_show_focus_ring": True,
                    "force_reduced_motion": False,
                    "high_legibility_font": True,
                    "underline_all_links": False,
                    "site_zoom_overrides": {},
                }
            ).encode("utf-8")
            store.write_bytes(newer_bytes)
            (n_line,) = self.run_session(f"LOAD {store_hex} 1")
            n_st, n_ver, _n_rep, _n_drop, n_ow, n_bak_hex, n_hex = n_line.split()
            self.assertEqual(
                (n_st, int(n_ver), int(n_ow), n_bak_hex),
                ("newer_schema_version", 42, 0, "-"),
            )
            self.assertFalse((store.parent / (store.name + ".corrupt.bak")).exists())
            self.assertEqual(json.loads(from_hex(n_hex))["default_zoom_pct"], 175)


class AccessibilityHelperNodeTest(unittest.TestCase):
    def test_node_high_contrast_helper_suite(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed here")
        self.assertTrue(HELPER_JS.is_file())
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
