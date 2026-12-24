#!/usr/bin/env python3
"""Offline verification for Wave 24C:
  1. Modular protection_ui.cc split (10,186L -> ~4,030L) into standalone
     protection_page.{html,css,js} + embed_protection_assets.py + GN action
     with >=25 KB build-time safe stripping and zero identifier mangling.
  2. All 11 OTR pref-write leak fixes + IsOffTheRecord() helper in
     protection_ui.cc + OTR UI disabling in protection_page.js.
  3. Missing data-i18n wiring on the 3 Wave 21-23 section headings across
     protection_page.html, all 6 locale JSON catalogs, and catalog_data.inc.
  4. Native Node test_protection_page.js suite on BOTH raw and stripped JS.
  5. check_compile.py auto-generation of protection_assets.h + read-only
     Chromium 159 clang-cl /Zs /WX on protection_ui.cc.
  6. page_checks compatibility helpers, gn format --dry-run, hygiene,
     check_connections, and patch_budget.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave24_protection_split_and_otr.py
"""

from __future__ import annotations

import importlib.util
import os
import re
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
PROT_DIR = BORING / "protection"
I18N_DIR = BORING / "i18n"
LOCALES_DIR = I18N_DIR / "locales"
PATCHES_DIR = CORE / "patches"

PROTECTION_CC = PROT_DIR / "protection_ui.cc"
PROTECTION_H = PROT_DIR / "protection_ui.h"
PROTECTION_GN = PROT_DIR / "BUILD.gn"
PROTECTION_HTML = PROT_DIR / "protection_page.html"
PROTECTION_CSS = PROT_DIR / "protection_page.css"
PROTECTION_JS = PROT_DIR / "protection_page.js"
EMBED_PY = PROT_DIR / "embed_protection_assets.py"
TEST_JS = PROT_DIR / "test_protection_page.js"

if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import check_compile  # noqa: E402
import check_connections  # noqa: E402
import gen_i18n_catalog  # noqa: E402
import page_checks  # noqa: E402
import patch_budget  # noqa: E402

CHROMIUM_159_SRC = Path(r"E:\ung-159-112\build\src")
CHROMIUM_159_OUT = CHROMIUM_159_SRC / "out" / "Default"
CHROMIUM_159_FALLBACK_GEN = Path(r"E:\ung-159-58\build\src\out\Default\gen")
CHROMIUM_159_GN = CHROMIUM_159_OUT / "gn.exe"
CHROMIUM_159_CLANG_CL = (
    CHROMIUM_159_SRC
    / "third_party"
    / "llvm-build"
    / "Release+Asserts"
    / "bin"
    / "clang-cl.exe"
)

EM_DASH_RE = re.compile(r"(?:\u2014|&mdash;|&#8212;|&#x2014;|\\u2014)", re.IGNORECASE)
FORBIDDEN_WORD_RE = re.compile(r"\bsenior\b", re.IGNORECASE)


def _make_temp_dir(prefix: str) -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix=prefix, dir=base)


def _load_embed_module():
    spec = importlib.util.spec_from_file_location("_test_embed_prot", EMBED_PY)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _cpp_method_body(src: str, signature: str) -> str:
    idx = src.index(signature)
    brace = src.index("{", idx)
    depth = 0
    for pos in range(brace, len(src)):
        ch = src[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[idx : pos + 1]
    raise AssertionError(f"Unbalanced braces for {signature}")


class ModularSplitAndEmbedAssetsTest(unittest.TestCase):
    def test_protection_ui_cc_line_reduction_and_header_include(self) -> None:
        cc = PROTECTION_CC.read_text(encoding="utf-8")
        lines = cc.splitlines()
        self.assertLessEqual(
            len(lines),
            4200,
            f"protection_ui.cc should stay modular (~4,030L), got {len(lines)}L",
        )
        self.assertIn('#include "components/boring/protection/protection_assets.h"', cc)
        self.assertNotIn('constexpr char kPage[] = R"PAGE(', cc)
        self.assertNotIn('constexpr char kScript[] = R"SCRIPT(', cc)

    def test_embed_protection_assets_strips_payload_and_validates_delimiters(
        self,
    ) -> None:
        epa = _load_embed_module()
        raw_html = PROTECTION_HTML.read_text(encoding="utf-8")
        raw_css = PROTECTION_CSS.read_text(encoding="utf-8")
        raw_js = PROTECTION_JS.read_text(encoding="utf-8")
        raw_total = (
            len(raw_html.encode("utf-8"))
            + len(raw_css.encode("utf-8"))
            + len(raw_js.encode("utf-8"))
        )

        with _make_temp_dir("boring-w24c-embed-") as td:
            out_h = Path(td) / "protection_assets.h"
            res = subprocess.run(
                [
                    sys.executable,
                    str(EMBED_PY),
                    str(out_h),
                    str(PROTECTION_HTML),
                    str(PROTECTION_CSS),
                    str(PROTECTION_JS),
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            header = out_h.read_text(encoding="utf-8")

        self.assertIn('inline constexpr char kPage[] = R"BORINGPROT(', header)
        self.assertIn('inline constexpr char kScript[] = R"BORINGPROT(', header)
        page_m = re.search(
            r'inline constexpr char kPage\[\] = R"BORINGPROT\((.*?)\)BORINGPROT";',
            header,
            re.DOTALL,
        )
        script_m = re.search(
            r'inline constexpr char kScript\[\] = R"BORINGPROT\((.*?)\)BORINGPROT";',
            header,
            re.DOTALL,
        )
        self.assertIsNotNone(page_m)
        self.assertIsNotNone(script_m)
        assert page_m is not None and script_m is not None

        stripped_page = page_m.group(1)
        stripped_js = script_m.group(1)
        stripped_total = len(stripped_page.encode("utf-8")) + len(
            stripped_js.encode("utf-8")
        )
        savings = raw_total - stripped_total
        self.assertGreaterEqual(
            savings,
            25000,
            f"Expected >= 25 KB payload reduction, got {savings} B",
        )
        self.assertNotIn("/* BORING_INLINE_CSS */", stripped_page)
        self.assertIn("<style>", stripped_page)
        self.assertIn("</style>", stripped_page)
        self.assertIn("--surface:", stripped_page)

        if page_checks.have_node():
            self.assertIsNone(page_checks.js_syntax_error(raw_js))
            self.assertIsNone(page_checks.js_syntax_error(stripped_js))

        # Negative checks: reject delimiter collisions and missing placeholder.
        with self.assertRaises(ValueError):
            epa.render_header(
                raw_html, raw_css, raw_js + "\n// )BORINGPROT\nvar x=')BORINGPROT';"
            )
        with self.assertRaises(ValueError):
            epa.render_header("<!DOCTYPE html><html></html>", raw_css, raw_js)
        with self.assertRaises(ValueError):
            epa.render_header(
                "<style>/* BORING_INLINE_CSS *//* BORING_INLINE_CSS */</style>",
                raw_css,
                raw_js,
            )

        # String-aware CSS comment stripper preserves /* inside quoted strings.
        css_with_string = '/* remove */ .a::after { content: "keep /* this */"; }\n'
        stripped_css = epa.strip_css(css_with_string)
        self.assertNotIn("remove", stripped_css)
        self.assertIn('content: "keep /* this */";', stripped_css)

    def test_build_gn_wires_protection_assets_action_and_passes_gn_format(
        self,
    ) -> None:
        gn = PROTECTION_GN.read_text(encoding="utf-8")
        self.assertIn('action("protection_assets")', gn)
        self.assertIn('script = "embed_protection_assets.py"', gn)
        self.assertIn('"$target_gen_dir/protection_assets.h"', gn)
        self.assertIn('":protection_assets"', gn)
        for asset in (
            '"protection_page.css"',
            '"protection_page.html"',
            '"protection_page.js"',
        ):
            self.assertIn(asset, gn)
        if CHROMIUM_159_GN.is_file():
            res = subprocess.run(
                [str(CHROMIUM_159_GN), "format", "--dry-run", str(PROTECTION_GN)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


class OtrPrefWriteLeakClosureAndI18nTest(unittest.TestCase):
    def test_all_eleven_otr_pref_write_leaks_and_state_getters_are_guarded(
        self,
    ) -> None:
        cc = PROTECTION_CC.read_text(encoding="utf-8")

        # Helper exists and handles null web_ui/contents/context safely.
        helper = _cpp_method_body(cc, "bool IsOffTheRecord()")
        self.assertIn("IsOffTheRecord()", helper)
        self.assertIn("return true;", helper)

        # All 8 Reading Comfort mutators + 3 Apps/Hosts/AI mutators + RemoveApp.
        mutators = (
            "void HandleApplyReadingComfortPreset(",
            "void HandleResetReadingComfort(",
            "void HandleSetReadingComfortZoom(",
            "void HandleSetReadingComfortMinFontSize(",
            "void HandleSetReadingComfortFocusRing(",
            "void HandleSetReadingComfortReduceMotion(",
            "void HandleSetReadingComfortLegibleFont(",
            "void HandleSetReadingComfortUnderlineLinks(",
            "void HandleSetNativeHost(",
            "void HandleSetAiOff(",
            "void HandleSetApp(",
            "void HandleRemoveApp(",
            "void HandleSetStopSavingPasswords(",
        )
        for sig in mutators:
            body = _cpp_method_body(cc, sig)
            self.assertIn(
                "IsOffTheRecord()",
                body,
                f"Missing IsOffTheRecord() guard in {sig}",
            )

        # UI capability getters return false in OTR.
        rc_val = _cpp_method_body(cc, "base::DictValue ReadingComfortValue()")
        self.assertIn("IsOffTheRecord()", rc_val)
        self.assertIn('"isOffTheRecord"', rc_val)
        self.assertIn('"canChange"', rc_val)

        ai_val = _cpp_method_body(cc, "base::DictValue AiRowValue()")
        self.assertIn("!IsOffTheRecord()", ai_val)
        self.assertIn('"canTurnOff"', ai_val)

        for getter in (
            "bool CanSwitchHosts()",
            "bool CanSwitchAddon(",
            "bool CanRemoveAddon(",
        ):
            body = _cpp_method_body(cc, getter)
            self.assertIn("IsOffTheRecord()", body, getter)

    def test_wave21_to_23_headings_have_data_i18n_and_catalog_zero_drift(
        self,
    ) -> None:
        html = PROTECTION_HTML.read_text(encoding="utf-8")
        expected_keys = (
            ("permissions-audit-title", "protection.permissions_audit_heading"),
            ("storage-footprint-title", "protection.storage_footprint_heading"),
            ("backup-sync-title", "protection.backup_sync_heading"),
        )
        for elem_id, key in expected_keys:
            self.assertIn(f'data-i18n="{key}" id="{elem_id}"', html)

        catalogs, errors = gen_i18n_catalog.validate_catalog(LOCALES_DIR)
        self.assertEqual(errors, [], errors)
        for tag, table in catalogs.items():
            for _elem_id, key in expected_keys:
                self.assertIn(key, table, f"Missing {key} in {tag}.json")
                self.assertTrue(table[key].strip(), f"Empty {key} in {tag}.json")

        done = subprocess.run(
            [sys.executable, str(TOOLS / "gen_i18n_catalog.py"), "--check"],
            cwd=REPO,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)


class NativeNodeAndCompatLayerTest(unittest.TestCase):
    @unittest.skipUnless(page_checks.have_node(), "node is not on PATH")
    def test_native_node_protection_page_suite_passes_raw_and_stripped(self) -> None:
        # 1. Raw protection_page.js
        res_raw = subprocess.run(
            ["node", "--test", str(TEST_JS)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
        )
        self.assertEqual(res_raw.returncode, 0, res_raw.stdout + res_raw.stderr)

        # 2. Stripped JS emitted by embed_protection_assets.py
        epa = _load_embed_module()
        with _make_temp_dir("boring-w24c-stripped-js-") as td:
            stripped_path = Path(td) / "protection_page.stripped.js"
            stripped_path.write_text(
                epa.strip_js(PROTECTION_JS.read_text(encoding="utf-8")),
                encoding="utf-8",
                newline="\n",
            )
            env = dict(os.environ)
            env["BORING_PROTECTION_JS"] = str(stripped_path)
            res_stripped = subprocess.run(
                ["node", "--test", str(TEST_JS)],
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=60,
            )
            self.assertEqual(
                res_stripped.returncode,
                0,
                res_stripped.stdout + res_stripped.stderr,
            )

    def test_page_checks_helpers_and_raw_string_fallback(self) -> None:
        cc = PROTECTION_CC.read_text(encoding="utf-8")
        self.assertEqual(
            page_checks.raw_string(cc, "kScript"), page_checks.protection_js()
        )
        kpage = page_checks.raw_string(cc, "kPage")
        self.assertIsNotNone(kpage)
        assert kpage is not None
        self.assertIn("<style>", kpage)
        self.assertIn("--surface:", kpage)
        self.assertIn('id="permissions-audit-title"', kpage)
        bundle = page_checks.protection_page_bundle()
        self.assertIn("function showReadingComfort(c)", bundle)
        self.assertIn("bool IsOffTheRecord()", bundle)
        self.assertIn("--glass-mesh:", bundle)
        # Unrelated source never triggers fallback.
        self.assertIsNone(page_checks.raw_string("int main() {}", "kScript"))
        self.assertIsNone(page_checks.raw_string("int main() {}", "kPage"))

    def test_hygiene_connections_and_patch_budget(self) -> None:
        owned = (
            PROTECTION_CC,
            PROTECTION_GN,
            PROTECTION_HTML,
            PROTECTION_CSS,
            PROTECTION_JS,
            EMBED_PY,
            TEST_JS,
            TOOLS / "check_compile.py",
            TOOLS / "page_checks.py",
        )
        for path in owned:
            with self.subTest(file=path.name):
                raw = path.read_bytes()
                self.assertGreater(len(raw), 0, f"Zero-byte file: {path}")
                self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"BOM in {path}")
                text = raw.decode("utf-8")
                if path.suffix != ".py":
                    self.assertIsNone(EM_DASH_RE.search(text), f"Em dash in {path}")
                    self.assertIsNone(
                        FORBIDDEN_WORD_RE.search(text), f"Forbidden word in {path}"
                    )
                else:
                    self.assertNotIn("\u2014", text, f"Em dash in {path}")

        self.assertEqual(check_connections.check(CORE), [])
        report = patch_budget.analyze_patch_tree(PATCHES_DIR)
        self.assertTrue(report["check"]["passed"], report["check"]["violations"])


class Chromium159CheckCompileAutoGenTest(unittest.TestCase):
    def test_check_compile_retarget_auto_generates_assets_and_compiles_clang_cl(
        self,
    ) -> None:
        if (
            not (CHROMIUM_159_OUT / "build.ninja").is_file()
            or not CHROMIUM_159_CLANG_CL.is_file()
        ):
            self.skipTest("Read-only Chromium 159 build tree not present")

        base_cmd = check_compile.ninja_command(
            CHROMIUM_159_OUT,
            "obj/components/boring/protection/protection/protection_ui.obj",
        )
        cmd = check_compile.retarget(base_cmd, PROTECTION_CC.resolve(), None)

        expected_gen_dir = Path(tempfile.gettempdir()) / "boring-check-compile-gen"
        expected_header = (
            expected_gen_dir
            / "components"
            / "boring"
            / "protection"
            / "protection_assets.h"
        )
        self.assertTrue(expected_header.is_file())
        self.assertTrue(
            any(arg.endswith("boring-check-compile-gen") for arg in cmd),
            f"auto-gen include dir missing from cmd: {cmd[:15]}",
        )

        if (
            cmd[0].lower().endswith(("ninja", "ninja.exe"))
            or cmd[1:3] == ["-t", "msvc"]
        ) and "--" in cmd:
            cmd = cmd[cmd.index("--") + 1 :]
        cmd[0] = str(CHROMIUM_159_CLANG_CL)

        fallback_gen = None
        if (
            not (
                CHROMIUM_159_OUT / "gen" / "base" / "debug" / "debugging_buildflags.h"
            ).is_file()
            and (
                CHROMIUM_159_FALLBACK_GEN / "base" / "debug" / "debugging_buildflags.h"
            ).is_file()
        ):
            fallback_gen = CHROMIUM_159_FALLBACK_GEN

        if fallback_gen is not None:
            remapped: list[str] = []
            for arg in cmd:
                if arg in ("-Igen", "/Igen"):
                    remapped.append(f"-I{fallback_gen.as_posix()}")
                elif arg.startswith(("-Igen/", "/Igen/")):
                    remapped.append(f"-I{(fallback_gen / arg[6:]).as_posix()}")
                else:
                    remapped.append(arg)
            cmd = remapped

        cmd.extend(["/WX"])
        res = subprocess.run(
            cmd,
            cwd=CHROMIUM_159_OUT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=180,
        )
        self.assertEqual(
            res.returncode,
            0,
            f"clang-cl /Zs /WX failed on protection_ui.cc:\n{res.stdout}\n{res.stderr}",
        )


if __name__ == "__main__":
    unittest.main()
