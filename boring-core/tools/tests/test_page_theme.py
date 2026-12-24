#!/usr/bin/env python3
"""Our pages take their colours from the compiled design.

The new tab page reads its surfaces, lines, text and accent from the
window (chrome://theme/colors.css, set by boring_color_mixer.cc), so it
follows the Look and the accent; the TOKENS rows of the design (light and
dark) are the fallbacks and the colours no Look changes.

Usage:
  python -m unittest boring-core/tools/tests/test_page_theme.py -v
"""

import re
import sys
import unittest
from pathlib import Path

from newest_set import NEWEST

TOOLS = Path(__file__).resolve().parents[1]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import page_checks  # noqa: E402

CORE = Path(__file__).resolve().parents[2]
BORING = CORE / "components" / "boring"
PAGE = BORING / "newtab" / "newtab_ui.cc"
GLASS_PAGES = (
    BORING / "newtab" / "newtab_ui.cc",
    BORING / "welcome" / "welcome_ui.cc",
    BORING / "protection" / "protection_ui.cc",
    BORING / "ai" / "ai_ui.cc",
)
LIVE_COLOR_PAGES = GLASS_PAGES + (BORING / "scam" / "takeover" / "takeover_ui.cc",)
PAGE_CONTEXT_JS = BORING / "assistance" / "page_context.js"
MIXER = (
    CORE
    / "chromium_src"
    / "chrome"
    / "browser"
    / "ui"
    / "color"
    / "boring_color_mixer.cc"
)

# Colours no Look changes: the TOKENS rows of the compiled design, light
# and dark, written into the page.
PALETTE = ("hover", "ok", "bad", "bad-tint", "solid", "solid-ink")
# The window's colours the page reads, with the TOKENS rows as fallbacks:
# token -> (CSS variable, colour id, what the mixer sets it from).
TOKENS = {
    "--page": ("--color-new-tab-page-background", "kColorNewTabPageBackground", "page"),
    "--surface": ("--color-toolbar", "kColorToolbar", "p.toolbar"),
    "--field": (
        "--color-location-bar-background",
        "kColorLocationBarBackground",
        "p.field",
    ),
    "--line": ("--color-toolbar-separator", "kColorToolbarSeparator", "p.line"),
    "--edge": ("--color-boring-edge", "kColorBoringEdge", "p.edge"),
    "--ink": ("--color-toolbar-text", "kColorToolbarText", "p.ink"),
    # Not the inactive icon's colour: in private windows that is a disabled
    # grey, 2.6 to 1 on the page.
    "--ink2": (
        "--color-omnibox-text-dimmed",
        "kColorOmniboxTextDimmed",
        "p.muted",
    ),
    "--accent": ("--color-sys-primary", "kColorSysPrimary", "p.accent"),
}


def page_css():
    text = PAGE.read_text(encoding="utf-8")
    return re.search(r"<style>(.*?)</style>", text, re.S).group(1)


class PageThemeTest(unittest.TestCase):
    def test_page_loads_the_theme_stylesheet_before_its_own(self):
        text = PAGE.read_text(encoding="utf-8")
        link = text.index('href="chrome://theme/colors.css?sets=ui,chrome"')
        self.assertLess(link, text.index("<style>"))

    def test_the_palette_is_the_design_tokens_light_and_dark(self):
        css = page_css()
        for name in PALETTE:
            self.assertRegex(
                css,
                rf"--{re.escape(name)}:\s*light-dark\(#[0-9a-f]{{6}},\s*#[0-9a-f]{{6}}\);",
                name,
            )

    def test_the_look_and_accent_are_the_windows_with_fallbacks(self):
        css = page_css()
        for token, (var, _, _) in TOKENS.items():
            self.assertRegex(
                css,
                rf"{re.escape(token)}:\s*var\({re.escape(var)},\s*light-dark\(#[0-9a-f]{{6}},\s*#[0-9a-f]{{6}}\)\);",
                token,
            )

    def test_the_mixer_sets_every_colour_the_page_reads(self):
        src = MIXER.read_text(encoding="utf-8")
        for token, (_, color_id, field) in TOKENS.items():
            self.assertRegex(
                src,
                rf"mixer\[(ui::)?{color_id}\]\s*=\s*\{{{re.escape(field)}\}}",
                token,
            )

    def test_settings_always_loads_the_theme_stylesheet(self):
        # Upstream only adds colors.css when a webui-refresh flag is on, which
        # it is not here, so --boring-* silently stayed on their fallbacks.
        for sub in ("", "153/", "154/", NEWEST):
            text = (CORE / "patches" / sub / "settings-restyle.patch").read_text(
                encoding="utf-8"
            )
            self.assertIn("-    const enableThemedColors =", text, sub)
            self.assertIn("+    this.addThemedColors_();", text, sub)
            self.assertNotIn("+    if (enableThemedColors)", text, sub)

    def test_newtab_accent_chips_have_no_hardcoded_indigo_or_green(self):
        css = page_css()
        for stale in (
            "#4338ca",
            "#c9c7ff",
            "rgba(79, 70, 229",
            "rgba(155, 152, 255",
            "rgba(26, 127, 85",
            "rgba(76, 195, 138",
        ):
            self.assertNotIn(stale, css)
        self.assertIn("color: var(--color-link-foreground, var(--accent));", css)
        self.assertIn("color-mix(in srgb, var(--accent) 12%, transparent)", css)
        self.assertIn("color-mix(in srgb, var(--bad) 34%, transparent)", css)

    def test_all_glass_pages_wire_dynamic_mesh_variables(self):
        for path in GLASS_PAGES:
            text = (
                page_checks.protection_page_bundle()
                if path.name == "protection_ui.cc"
                else path.read_text(encoding="utf-8")
            )
            self.assertGreaterEqual(
                text.count("var(--boring-glass-mesh-a,"), 4, path.name
            )
            self.assertGreaterEqual(
                text.count("var(--boring-glass-mesh-b,"), 4, path.name
            )
            self.assertNotIn("\u2014", text, path.name)

    def test_boring_pages_use_ntp_surface_and_drop_release2_green(self):
        for path in GLASS_PAGES[1:]:
            text = (
                page_checks.protection_page_bundle()
                if path.name == "protection_ui.cc"
                else path.read_text(encoding="utf-8")
            )
            self.assertIn(
                "--surface: var(--color-new-tab-page-background,", text, path.name
            )
            self.assertNotIn("--color-location-bar-background", text, path.name)
            for stale in ("#176b5b", "#92d4bb"):
                self.assertNotIn(stale, text, path.name)
        js = PAGE_CONTEXT_JS.read_text(encoding="utf-8")
        self.assertNotIn("#176b5b", js)
        self.assertIn("#4f46e5", js)

    def test_protection_page_links_back_to_protection_settings(self):
        text = page_checks.protection_html()
        self.assertIn(
            '<header class="page-head">',
            text,
        )
        self.assertIn(
            'href="chrome://settings/protection">Open Protection settings</a>',
            text,
        )

    def test_all_boring_webui_pages_auto_refresh_theme_colors(self):
        for path in LIVE_COLOR_PAGES:
            text = path.read_text(encoding="utf-8")
            self.assertIn(
                '#include "content/public/browser/web_contents_observer.h"',
                text,
                path.name,
            )
            self.assertIn("public content::WebContentsObserver", text, path.name)
            self.assertIn("void OnColorProviderChanged() override", text, path.name)
            self.assertIn(
                'CallJavascriptFunction("refreshThemeColors")', text, path.name
            )
            js = page_checks.raw_string(text, "kScript")
            self.assertIsNotNone(js, path.name)
            self.assertIn("function refreshThemeColors()", js, path.name)
            self.assertNotIn("\u2014", text, path.name)
            self.assertNotIn("\u2014", js, path.name)
            if page_checks.have_node():
                self.assertIsNone(page_checks.js_syntax_error(js), path.name)


if __name__ == "__main__":
    unittest.main()
