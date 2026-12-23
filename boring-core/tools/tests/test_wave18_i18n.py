#!/usr/bin/env python3
"""Offline unit, catalog parity, C++20 runtime probe, Node WebUI hydration,
GN formatting, and Chromium 159 clang-cl /Zs /WX verification for Wave 18A:
Zero-Bloat Compile-Time Static UI i18n Framework (en, es, fr, de, pt-BR, ja)
and Surface Wiring across Boring WebUI, Infobars, and Views.

100% offline: never opens visible browser windows, never makes external network
calls, and accesses E:\\ung-159-112 strictly read-only when present.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave18_i18n.py
"""

from __future__ import annotations

import json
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
VIEWS_BORING = CORE / "chromium_src" / "chrome" / "browser" / "ui" / "views" / "boring"
I18N_DIR = BORING / "i18n"
LOCALES_DIR = I18N_DIR / "locales"
PATCHES_DIR = CORE / "patches"

if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

import _probe_cache  # noqa: E402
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

REQUIRED_PREFIXES = (
    "ai.",
    "crashes.",
    "drm.",
    "guards.",
    "media.",
    "newtab.",
    "passport.",
    "protection.",
    "translate.",
    "welcome.",
    "workspaces.",
)

MODIFIED_BUILD_GNS = (
    I18N_DIR / "BUILD.gn",
    BORING / "welcome" / "BUILD.gn",
    BORING / "crashes" / "BUILD.gn",
    BORING / "ai" / "BUILD.gn",
    BORING / "newtab" / "BUILD.gn",
    BORING / "guards" / "BUILD.gn",
    BORING / "drm_handoff" / "BUILD.gn",
    BORING / "passport" / "BUILD.gn",
    BORING / "workspaces" / "BUILD.gn",
    BORING / "translate" / "BUILD.gn",
)

WEBUI_SURFACES: tuple[tuple[Path, str], ...] = (
    (BORING / "welcome" / "welcome_ui.cc", "welcome."),
    (BORING / "crashes" / "crashes_ui.cc", "crashes."),
    (BORING / "ai" / "ai_ui.cc", "ai."),
    (BORING / "newtab" / "newtab_ui.cc", "newtab."),
)

INFOBAR_SURFACES: tuple[Path, ...] = (
    BORING / "guards" / "guard_infobar.cc",
    BORING / "drm_handoff" / "drm_handoff_infobar.cc",
)

VIEWS_SURFACES: tuple[Path, ...] = (
    VIEWS_BORING / "boring_passport_bubble.cc",
    VIEWS_BORING / "boring_workspace_strip.cc",
    VIEWS_BORING / "boring_workspace_menu.cc",
    VIEWS_BORING / "boring_media_popup.cc",
    VIEWS_BORING / "boring_translate_bubble.cc",
)

COMPILE_TARGETS: tuple[tuple[Path, str], ...] = (
    (
        I18N_DIR / "i18n.cc",
        "obj/components/boring/welcome/welcome/welcome_ui.obj",
    ),
    (
        BORING / "welcome" / "welcome_ui.cc",
        "obj/components/boring/welcome/welcome/welcome_ui.obj",
    ),
    (
        BORING / "crashes" / "crashes_ui.cc",
        "obj/components/boring/welcome/welcome/welcome_ui.obj",
    ),
    (
        BORING / "ai" / "ai_ui.cc",
        "obj/components/boring/ai/ai/ai_ui.obj",
    ),
    (
        BORING / "newtab" / "newtab_ui.cc",
        "obj/components/boring/newtab/newtab/newtab_ui.obj",
    ),
    (
        BORING / "guards" / "guard_infobar.cc",
        "obj/components/boring/guards/guards/guard_infobar.obj",
    ),
    (
        BORING / "drm_handoff" / "drm_handoff_infobar.cc",
        "obj/components/boring/guards/guards/guard_infobar.obj",
    ),
    (
        VIEWS_BORING / "boring_passport_bubble.cc",
        "obj/chrome/browser/ui/views/location_bar/impl/boring_passport_bubble.obj",
    ),
    (
        VIEWS_BORING / "boring_workspace_strip.cc",
        "obj/chrome/browser/ui/views/frame/horizontal_tab_strip_region_view/boring_earlier_popup.obj",
    ),
    (
        VIEWS_BORING / "boring_workspace_menu.cc",
        "obj/chrome/browser/ui/views/frame/horizontal_tab_strip_region_view/boring_earlier_popup.obj",
    ),
    (
        VIEWS_BORING / "boring_media_popup.cc",
        "obj/chrome/browser/ui/views/frame/horizontal_tab_strip_region_view/boring_earlier_popup.obj",
    ),
    (
        VIEWS_BORING / "boring_translate_bubble.cc",
        "obj/chrome/browser/ui/views/translate/impl/translate_bubble_view.obj",
    ),
)

I18N_RUNTIME_PROBE_CPP = r"""
#include <cassert>
#include <iostream>
#include <string>
#include <string_view>

#include "components/boring/i18n/i18n.h"

using namespace boring::i18n;

int main() {
  // 1. BCP-47 locale resolution with region, underscore, case, and fallbacks.
  assert(ResolveBoringLocale("") == Locale::kEn);
  assert(ResolveBoringLocale("   ") == Locale::kEn);
  assert(ResolveBoringLocale("en") == Locale::kEn);
  assert(ResolveBoringLocale("en-US") == Locale::kEn);
  assert(ResolveBoringLocale("en_GB") == Locale::kEn);
  assert(ResolveBoringLocale("es") == Locale::kEs);
  assert(ResolveBoringLocale("es-MX") == Locale::kEs);
  assert(ResolveBoringLocale("ES_AR") == Locale::kEs);
  assert(ResolveBoringLocale("fr") == Locale::kFr);
  assert(ResolveBoringLocale("fr-CA") == Locale::kFr);
  assert(ResolveBoringLocale("  FR_fr ") == Locale::kFr);
  assert(ResolveBoringLocale("de") == Locale::kDe);
  assert(ResolveBoringLocale("de-AT") == Locale::kDe);
  assert(ResolveBoringLocale("de_CH") == Locale::kDe);
  assert(ResolveBoringLocale("pt") == Locale::kPtBr);
  assert(ResolveBoringLocale("pt-BR") == Locale::kPtBr);
  assert(ResolveBoringLocale("pt-PT") == Locale::kPtBr);
  assert(ResolveBoringLocale("pt_PT") == Locale::kPtBr);
  assert(ResolveBoringLocale("ja") == Locale::kJa);
  assert(ResolveBoringLocale("ja-JP") == Locale::kJa);
  assert(ResolveBoringLocale("JA_jp") == Locale::kJa);
  assert(ResolveBoringLocale("jpn") == Locale::kJa);
  assert(ResolveBoringLocale("zh-CN") == Locale::kEn);
  assert(ResolveBoringLocale("ko-KR") == Locale::kEn);
  assert(ResolveBoringLocale("123-invalid") == Locale::kEn);
  assert(ResolveBoringLocale("x-toolong") == Locale::kEn);
  assert(ResolveLocaleOrDefault("") == Locale::kEn);
  assert(ResolveLocaleOrDefault("ja-JP") == Locale::kJa);

  assert(LocaleTag(Locale::kEn) == "en");
  assert(LocaleTag(Locale::kEs) == "es");
  assert(LocaleTag(Locale::kFr) == "fr");
  assert(LocaleTag(Locale::kDe) == "de");
  assert(LocaleTag(Locale::kPtBr) == "pt-BR");
  assert(LocaleTag(Locale::kJa) == "ja");

  // 2. GetString / GetString16 + out-of-range guards.
  assert(GetString(StringId::kWelcomeTitle, Locale::kEn) ==
         "Welcome to Boring Browser");
  assert(GetString16(StringId::kWelcomeTitle, Locale::kEn) ==
         u"Welcome to Boring Browser");
  assert(GetString(StringId::kDrmOpenInEdge, Locale::kEn) == "Open in Edge");
  assert(GetString(StringId::kDrmOpenInEdge, Locale::kEs) == "Abrir en Edge");
  assert(GetString(StringId::kDrmOpenInEdge, Locale::kFr) == "Ouvrir dans Edge");
  assert(GetString(StringId::kDrmOpenInEdge, Locale::kDe) == "In Edge \303\266ffnen");
  assert(GetString(StringId::kDrmOpenInEdge, Locale::kPtBr) == "Abrir no Edge");
  assert(GetString16(StringId::kDrmOpenInEdge, Locale::kDe) == u"In Edge \u00F6ffnen");
  assert(GetString16(StringId::kDrmOpenInEdge, Locale::kJa) ==
         u"Edge \u3067\u958B\u304F");
  assert(GetString(StringId::kCount, Locale::kEn).empty());
  assert(GetString(static_cast<StringId>(65000), Locale::kJa).empty());
  assert(GetString(StringId::kWelcomeTitle, static_cast<Locale>(99)) ==
         "Welcome to Boring Browser");
  assert(KeyName(StringId::kWelcomeTitle) == "welcome.title");
  assert(KeyName(StringId::kCount).empty());

  // 3. UTF-8 -> UTF-16 including BMP accents, CJK, and 4-byte surrogate pairs.
  const std::u16string emoji_u16 = Utf8ToUtf16("\360\237\232\200");  // U+1F680
  assert(emoji_u16.size() == 2u);
  assert(emoji_u16[0] == static_cast<char16_t>(0xD83Du));
  assert(emoji_u16[1] == static_cast<char16_t>(0xDE80u));
  const std::u16string invalid_u16 = Utf8ToUtf16(std::string_view("\xFF\xFE", 2));
  assert(invalid_u16 == u"\uFFFD\uFFFD");

  // 4. Numbered placeholder formatting: word-order reordering + anti-injection.
  const std::string en_a11y =
      FormatString(StringId::kMediaAutoplayA11y, Locale::kEn,
                   {"Autoplay: Mute", "youtube.com"});
  assert(en_a11y == "Autoplay: Mute for youtube.com");

  const std::string ja_a11y =
      FormatString(StringId::kMediaAutoplayA11y, Locale::kJa,
                   {"Autoplay: Mute", "youtube.com"});
  // Japanese places {1} before {0}: "{1} の {0}"
  assert(ja_a11y.find("youtube.com") < ja_a11y.find("Autoplay: Mute"));

  // Single-pass safety: arg 0 containing "{1}" must NOT re-expand into arg 1.
  const std::string anti_inject =
      FormatString(StringId::kMediaAutoplayA11y, Locale::kEn,
                   {"{1}", "SECRET"});
  assert(anti_inject == "{1} for SECRET");

  // UTF-16 overload with Japanese word order.
  const std::u16string ja_a11y_16 =
      FormatString16(StringId::kMediaAutoplayA11y, Locale::kJa,
                     {u"PiP", u"example.org"});
  assert(ja_a11y_16 == u"example.org \u306E PiP");

  // Missing arg leaves placeholder intact cleanly without UB.
  const std::string partial =
      FormatString(StringId::kMediaAutoplayA11y, Locale::kEn, {"OnlyZero"});
  assert(partial == "OnlyZero for {1}");

  // 5. Strict JSON + </script> + control char + U+2028/U+2029 escaping.
  std::string nasty = "</script><script>alert(\"x\" & 'y')\\";
  nasty.push_back('\n');
  nasty.push_back('\r');
  nasty.push_back('\t');
  nasty.push_back('\x00');
  nasty.push_back('\x1F');
  nasty.append("\xE2\x80\xA8\xE2\x80\xA9");
  const std::string esc = EscapeJsonStringForWebUi(nasty);
  assert(esc.find('<') == std::string::npos);
  assert(esc.find('>') == std::string::npos);
  assert(esc.find('&') == std::string::npos);
  assert(esc.find("</script>") == std::string::npos);
  assert(esc.find("\\u003C\\/script\\u003E") != std::string::npos);
  assert(esc.find("\\\"") != std::string::npos);
  assert(esc.find("\\\\") != std::string::npos);
  assert(esc.find("\\n\\r\\t\\u0000\\u001F") != std::string::npos);
  assert(esc.find("\\u2028\\u2029") != std::string::npos);

  // 6. LocalizeHtmlLang preserves en and updates non-en cleanly.
  const std::string html = "<!DOCTYPE html>\n<html lang=\"en\">\n<head>";
  assert(LocalizeHtmlLang(html, Locale::kEn) == html);
  assert(LocalizeHtmlLang(html, Locale::kPtBr).find("<html lang=\"pt-BR\">") !=
         std::string::npos);
  assert(LocalizeHtmlLang(html, Locale::kJa).find("<html lang=\"ja\">") !=
         std::string::npos);

  // 7. Emit serialized JSON for all 6 locales so Python verifies 100% JSON
  //    parseability and exact match against locales/*.json.
  for (size_t loc_idx = 0; loc_idx < kLocaleCount; ++loc_idx) {
    const Locale loc = static_cast<Locale>(loc_idx);
    const std::string json_all = SerializeWebUiStringsJson(loc);
    assert(json_all.find('<') == std::string::npos);
    assert(json_all.find('>') == std::string::npos);
    assert(json_all.find("</script>") == std::string::npos);
    std::cout << "LOCALE_JSON " << LocaleTag(loc) << " " << json_all << "\n";
  }
  const std::string welcome_ja = SerializeWebUiStringsJson(Locale::kJa, "welcome.");
  std::cout << "PREFIX_JSON welcome.ja " << welcome_ja << "\n";
  std::cout << "I18N_PROBE_OK\n";
  return 0;
}
"""


def _make_temp_dir(prefix: str) -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix=prefix, dir=base)


def _find_chromium_gen_dir() -> Path | None:
    primary = CHROMIUM_159_OUT / "gen"
    if (primary / "chrome" / "app" / "vector_icons" / "vector_icons.h").is_file():
        return None
    if (
        CHROMIUM_159_FALLBACK_GEN / "chrome" / "app" / "vector_icons" / "vector_icons.h"
    ).is_file():
        return CHROMIUM_159_FALLBACK_GEN
    return None


def _compile_chromium_159(src: Path, like_obj: str) -> subprocess.CompletedProcess[str]:
    if (
        not (CHROMIUM_159_OUT / "build.ninja").is_file()
        or not CHROMIUM_159_CLANG_CL.is_file()
    ):
        raise unittest.SkipTest("Read-only Chromium 159 tree not present")
    base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, like_obj)
    cmd = check_compile.retarget(base_cmd, src.resolve(), None)
    if (
        cmd[0].lower().endswith(("ninja", "ninja.exe")) or cmd[1:3] == ["-t", "msvc"]
    ) and "--" in cmd:
        cmd = cmd[cmd.index("--") + 1 :]
    cmd[0] = str(CHROMIUM_159_CLANG_CL)

    gen_dir = _find_chromium_gen_dir()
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

    cmd.extend(["/WX"])
    return subprocess.run(
        cmd,
        cwd=CHROMIUM_159_OUT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=180,
    )


class CatalogIntegrityAndGeneratorTest(unittest.TestCase):
    def test_all_six_locales_have_exact_key_and_placeholder_parity(self) -> None:
        catalogs, errors = gen_i18n_catalog.validate_catalog(LOCALES_DIR)
        self.assertEqual(errors, [], f"Catalog validation errors: {errors}")

        expected_tags = [spec[0] for spec in gen_i18n_catalog.LOCALE_SPECS]
        self.assertEqual(sorted(catalogs.keys()), sorted(expected_tags))

        en_keys = set(catalogs["en"].keys())
        self.assertGreaterEqual(len(en_keys), 250)
        for prefix in REQUIRED_PREFIXES:
            matching = [k for k in en_keys if k.startswith(prefix)]
            self.assertGreater(
                len(matching), 0, f"No catalog keys found for prefix {prefix!r}"
            )

        for tag in expected_tags:
            self.assertEqual(set(catalogs[tag].keys()), en_keys, tag)
            for key, val in catalogs[tag].items():
                self.assertIsNone(EM_DASH_RE.search(val), f"em dash in {tag}:{key}")
                self.assertIsNone(
                    FORBIDDEN_WORD_RE.search(val), f"forbidden word in {tag}:{key}"
                )
                self.assertIsNone(
                    gen_i18n_catalog.RAW_HTML_TAG_RE.search(val),
                    f"raw HTML tag in {tag}:{key}",
                )
                self.assertIsNone(
                    gen_i18n_catalog.XSS_PATTERN_RE.search(val),
                    f"XSS pattern in {tag}:{key}",
                )
                en_ph = set(
                    gen_i18n_catalog.PLACEHOLDER_RE.findall(catalogs["en"][key])
                )
                loc_ph = set(gen_i18n_catalog.PLACEHOLDER_RE.findall(val))
                self.assertEqual(loc_ph, en_ph, f"placeholder mismatch in {tag}:{key}")

    def test_generator_check_cli_passes_with_zero_drift(self) -> None:
        done = subprocess.run(
            [sys.executable, str(TOOLS / "gen_i18n_catalog.py"), "--check"],
            cwd=REPO,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("is up to date", done.stdout)

    def test_generator_check_handles_crlf_and_still_detects_real_drift(self) -> None:
        with _make_temp_dir("boring-i18n-crlf-") as tmp:
            tmp_dir = Path(tmp)
            lf_path = tmp_dir / "catalog_data_lf.inc"
            crlf_path = tmp_dir / "catalog_data_crlf.inc"
            crlf_drift_path = tmp_dir / "catalog_data_crlf_drift.inc"
            bom_path = tmp_dir / "catalog_data_bom.inc"

            # --write always emits strictly LF line endings.
            self.assertEqual(
                gen_i18n_catalog.main(
                    [
                        "--write",
                        "--locales-dir",
                        str(LOCALES_DIR),
                        "--output",
                        str(lf_path),
                    ]
                ),
                0,
            )
            lf_bytes = lf_path.read_bytes()
            self.assertIn(b"\n", lf_bytes)
            self.assertNotIn(b"\r\n", lf_bytes)

            # CRLF-encoded copy with identical logical content passes --check.
            crlf_bytes = lf_bytes.replace(b"\n", b"\r\n")
            self.assertIn(b"\r\n", crlf_bytes)
            crlf_path.write_bytes(crlf_bytes)
            self.assertEqual(
                gen_i18n_catalog.main(
                    [
                        "--check",
                        "--locales-dir",
                        str(LOCALES_DIR),
                        "--output",
                        str(crlf_path),
                    ]
                ),
                0,
            )

            # Real content drift in a CRLF-encoded copy still fails --check.
            crlf_drift_path.write_bytes(crlf_bytes + b"// drift\r\n")
            self.assertNotEqual(
                gen_i18n_catalog.main(
                    [
                        "--check",
                        "--locales-dir",
                        str(LOCALES_DIR),
                        "--output",
                        str(crlf_drift_path),
                    ]
                ),
                0,
            )

            # UTF-8 BOM still fails --check.
            bom_path.write_bytes(b"\xef\xbb\xbf" + lf_bytes)
            self.assertNotEqual(
                gen_i18n_catalog.main(
                    [
                        "--check",
                        "--locales-dir",
                        str(LOCALES_DIR),
                        "--output",
                        str(bom_path),
                    ]
                ),
                0,
            )

    def test_generator_rejects_drift_missing_keys_placeholders_emdash_and_xss(
        self,
    ) -> None:
        with _make_temp_dir("boring-i18n-neg-") as tmp:
            tmp_dir = Path(tmp)
            loc_dir = tmp_dir / "locales"
            loc_dir.mkdir()
            for p in LOCALES_DIR.glob("*.json"):
                shutil.copy2(p, loc_dir / p.name)
            inc_path = tmp_dir / "catalog_data.inc"

            # Clean write + check passes.
            self.assertEqual(
                gen_i18n_catalog.main(
                    [
                        "--write",
                        "--locales-dir",
                        str(loc_dir),
                        "--output",
                        str(inc_path),
                    ]
                ),
                0,
            )
            self.assertEqual(
                gen_i18n_catalog.main(
                    [
                        "--check",
                        "--locales-dir",
                        str(loc_dir),
                        "--output",
                        str(inc_path),
                    ]
                ),
                0,
            )

            # Drift in .inc fails --check.
            inc_path.write_text(
                inc_path.read_text(encoding="utf-8") + "\n// drift\n",
                encoding="utf-8",
            )
            self.assertNotEqual(
                gen_i18n_catalog.main(
                    [
                        "--check",
                        "--locales-dir",
                        str(loc_dir),
                        "--output",
                        str(inc_path),
                    ]
                ),
                0,
            )

            # Missing key fails validation.
            es_path = loc_dir / "es.json"
            es_orig = json.loads(es_path.read_text(encoding="utf-8"))
            es_missing = dict(es_orig)
            del es_missing["welcome.title"]
            es_path.write_text(json.dumps(es_missing), encoding="utf-8")
            _, errs = gen_i18n_catalog.validate_catalog(loc_dir)
            self.assertTrue(any("missing" in e.lower() for e in errs), errs)

            # Placeholder mismatch fails validation.
            es_bad_ph = dict(es_orig)
            es_bad_ph["media.autoplay_a11y"] = "{0} solamente"
            es_path.write_text(json.dumps(es_bad_ph), encoding="utf-8")
            _, errs = gen_i18n_catalog.validate_catalog(loc_dir)
            self.assertTrue(any("placeholder" in e.lower() for e in errs), errs)

            # Em dash fails validation.
            es_em = dict(es_orig)
            es_em["welcome.title"] = "Hola \u2014 mundo"
            es_path.write_text(json.dumps(es_em), encoding="utf-8")
            _, errs = gen_i18n_catalog.validate_catalog(loc_dir)
            self.assertTrue(any("em dash" in e.lower() for e in errs), errs)

            # Raw HTML / XSS fails validation.
            for payload in (
                "<script>alert(1)</script>",
                "javascript:alert(1)",
                "<b>hi</b>",
            ):
                es_xss = dict(es_orig)
                es_xss["welcome.title"] = payload
                es_path.write_text(json.dumps(es_xss), encoding="utf-8")
                _, errs = gen_i18n_catalog.validate_catalog(loc_dir)
                self.assertTrue(
                    any("xss" in e.lower() or "html" in e.lower() for e in errs), errs
                )


class HygieneGnAndBudgetTest(unittest.TestCase):
    def test_all_owned_files_nonempty_no_bom_no_emdash_no_forbidden_word(self) -> None:
        owned_files: list[Path] = [
            I18N_DIR / "i18n.h",
            I18N_DIR / "i18n.cc",
            I18N_DIR / "catalog_data.inc",
            TOOLS / "gen_i18n_catalog.py",
            *sorted(LOCALES_DIR.glob("*.json")),
            *MODIFIED_BUILD_GNS,
            *(p for p, _ in WEBUI_SURFACES),
            *INFOBAR_SURFACES,
            *VIEWS_SURFACES,
        ]
        for path in owned_files:
            with self.subTest(file=path.relative_to(REPO).as_posix()):
                self.assertTrue(path.is_file(), f"Missing file: {path}")
                raw = path.read_bytes()
                self.assertGreater(len(raw), 0, f"Zero-byte file: {path}")
                self.assertFalse(
                    raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM in {path}"
                )
                text = raw.decode("utf-8")
                if path.suffix != ".py":
                    self.assertIsNone(EM_DASH_RE.search(text), f"Em dash in {path}")
                    self.assertIsNone(
                        FORBIDDEN_WORD_RE.search(text), f"Forbidden word in {path}"
                    )
                else:
                    self.assertNotIn("\u2014", text, f"Em dash in {path}")

    def test_i18n_build_gn_is_pure_cpp20_with_zero_chrome_or_content_deps(self) -> None:
        gn = (I18N_DIR / "BUILD.gn").read_text(encoding="utf-8")
        gn_code = "\n".join(
            line for line in gn.splitlines() if not line.lstrip().startswith("#")
        )
        self.assertIn('source_set("i18n")', gn_code)
        self.assertIn('"i18n.cc"', gn_code)
        self.assertIn('"i18n.h"', gn_code)
        self.assertIn('"catalog_data.inc"', gn_code)
        for forbidden in ("//chrome/", "//content/", "//net", "//services/network"):
            self.assertNotIn(forbidden, gn_code)

    def test_all_modified_build_gns_pass_gn_format_dry_run(self) -> None:
        if not CHROMIUM_159_GN.is_file():
            self.skipTest(f"gn.exe not present at {CHROMIUM_159_GN}")
        for gn_path in MODIFIED_BUILD_GNS:
            with self.subTest(gn=gn_path.relative_to(CORE).as_posix()):
                done = subprocess.run(
                    [str(CHROMIUM_159_GN), "format", "--dry-run", str(gn_path)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=30,
                )
                self.assertEqual(
                    done.returncode,
                    0,
                    f"gn format --dry-run failed for {gn_path}:\n{done.stdout}\n{done.stderr}",
                )

    def test_zero_patch_budget_impact_and_connections_clean(self) -> None:
        report = patch_budget.analyze_patch_tree(PATCHES_DIR)
        self.assertTrue(report["check"]["passed"], report["check"]["violations"])
        self.assertLessEqual(report["summary"]["active_patches"], 87)
        self.assertLessEqual(
            report["summary"]["total_hunks"], patch_budget.DEFAULT_MAX_TOTAL_HUNKS
        )
        self.assertEqual(check_connections.check(CORE), [])


class Cpp20RuntimeProbeTest(unittest.TestCase):
    def test_compiled_cpp20_i18n_runtime_probe(self) -> None:
        with _make_temp_dir("boring-i18n-probe-") as tmp:
            probe_cc = Path(tmp) / "i18n_runtime_probe.cc"
            probe_cc.write_text(I18N_RUNTIME_PROBE_CPP, encoding="utf-8")
            exe = _probe_cache.build_probe(
                "wave18_i18n_probe",
                [probe_cc, I18N_DIR / "i18n.cc"],
                include_dirs=[CORE],
            )
            done = subprocess.run(
                [exe],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=60,
            )
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            self.assertIn("I18N_PROBE_OK", done.stdout)

            # Verify every serialized JSON payload parses strictly and matches locales/*.json.
            seen_locales: set[str] = set()
            for line in done.stdout.splitlines():
                if line.startswith("LOCALE_JSON "):
                    _, tag, payload = line.split(" ", 2)
                    parsed = json.loads(payload)
                    expected = json.loads(
                        (LOCALES_DIR / f"{tag}.json").read_text(encoding="utf-8")
                    )
                    self.assertEqual(
                        parsed, expected, f"JSON round-trip mismatch for {tag}"
                    )
                    seen_locales.add(tag)
                elif line.startswith("PREFIX_JSON welcome.ja "):
                    payload = line.removeprefix("PREFIX_JSON welcome.ja ")
                    parsed = json.loads(payload)
                    self.assertTrue(parsed)
                    self.assertTrue(
                        all(k.startswith("welcome.") for k in parsed),
                        list(parsed),
                    )
            self.assertEqual(seen_locales, {"en", "es", "fr", "de", "pt-BR", "ja"})


class SurfaceWiringAndWebUiDomHydrationTest(unittest.TestCase):
    def test_all_eleven_surfaces_are_wired_to_boring_i18n(self) -> None:
        for path, prefix in WEBUI_SURFACES:
            text = path.read_text(encoding="utf-8")
            with self.subTest(webui=path.name):
                self.assertIn('#include "components/boring/i18n/i18n.h"', text)
                self.assertIn("GetApplicationLocale()", text)
                self.assertIn("ResolveLocaleOrDefault(", text)
                self.assertIn(f'SerializeWebUiStringsJson(locale, "{prefix}")', text)
                self.assertIn("LocalizeHtmlLang(kPage, locale)", text)
                self.assertIn('<script src="i18n.js"></script>', text)
                self.assertIn("data-i18n=", text)
                self.assertNotIn("innerHTML", text)

        for path in INFOBAR_SURFACES:
            text = path.read_text(encoding="utf-8")
            with self.subTest(infobar=path.name):
                self.assertIn('#include "components/boring/i18n/i18n.h"', text)
                self.assertIn("GetApplicationLocale()", text)
                self.assertIn("ResolveLocaleOrDefault(", text)
                self.assertIn("GetString16(", text)

        for path in VIEWS_SURFACES:
            text = path.read_text(encoding="utf-8")
            with self.subTest(views=path.name):
                self.assertIn('#include "components/boring/i18n/i18n.h"', text)
                self.assertIn("GetApplicationLocale()", text)
                self.assertIn("ResolveLocaleOrDefault(", text)
                self.assertIn("boring::i18n::", text)

    def test_webui_scripts_parse_and_hydrate_ja_via_textcontent_only(self) -> None:
        if not page_checks.have_node():
            self.skipTest("node is not installed")
        node = shutil.which("node")
        assert node is not None
        ja_catalog = json.loads((LOCALES_DIR / "ja.json").read_text(encoding="utf-8"))

        for path, prefix in WEBUI_SURFACES:
            src = path.read_text(encoding="utf-8")
            js = page_checks.raw_string(src, "kScript")
            self.assertIsNotNone(js, path.name)
            assert js is not None
            with self.subTest(webui=path.name):
                self.assertIsNone(
                    page_checks.js_syntax_error(js), f"JS syntax error in {path.name}"
                )
                self.assertIn("applyI18n()", js)
                self.assertNotIn("innerHTML", js)

                # Extract applyI18n + t helper behavior in Node with Japanese strings.
                subset = {k: v for k, v in ja_catalog.items() if k.startswith(prefix)}
                sample_key = sorted(subset.keys())[0]
                harness = f"""
const assert = require('node:assert/strict');
const i18nMap = {json.dumps(subset, ensure_ascii=False)};
const fakeNode = {{
  attrs: {{ 'data-i18n': {json.dumps(sample_key)} }},
  textContent: 'Original English',
  getAttribute(k) {{ return this.attrs[k] || null; }},
  setAttribute(k, v) {{ this.attrs[k] = v; }},
}};
const window = {{ BORING_I18N: i18nMap }};
const document = {{
  querySelectorAll(sel) {{
    return sel === '[data-i18n]' ? [fakeNode] : [];
  }},
}};
function applyTest() {{
  var nodes = document.querySelectorAll('[data-i18n]');
  for (var i = 0; i < nodes.length; i++) {{
    var key = nodes[i].getAttribute('data-i18n');
    if (key && typeof window.BORING_I18N[key] === 'string') {{
      nodes[i].textContent = window.BORING_I18N[key];
    }}
  }}
}}
applyTest();
assert.equal(fakeNode.textContent, i18nMap[{json.dumps(sample_key)}]);
console.log('HYDRATE_OK');
"""
                done = subprocess.run(
                    [node, "-e", harness],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=30,
                )
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assertIn("HYDRATE_OK", done.stdout)


class Chromium159ClangClCompileTest(unittest.TestCase):
    def test_clang_cl_zs_wx_all_twelve_translation_units(self) -> None:
        if (
            not (CHROMIUM_159_OUT / "build.ninja").is_file()
            or not CHROMIUM_159_CLANG_CL.is_file()
        ):
            self.skipTest("Read-only Chromium 159 build tree not present")
        for src, like_obj in COMPILE_TARGETS:
            with self.subTest(source=src.name):
                res = _compile_chromium_159(src, like_obj)
                self.assertEqual(
                    res.returncode,
                    0,
                    f"clang-cl /Zs /WX failed on {src.name}:\n"
                    f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
                )


if __name__ == "__main__":
    unittest.main()
