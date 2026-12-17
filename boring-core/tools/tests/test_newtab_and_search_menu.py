#!/usr/bin/env python3
"""New tab wording, the Colours link, and the search engine popup's look.

Usage:
  python -m unittest boring-core/tools/tests/test_newtab_and_search_menu.py -v
"""

import re
import unittest
from pathlib import Path

CORE = Path(__file__).resolve().parents[2]
NEWTAB = CORE / "components" / "boring" / "newtab" / "newtab_ui.cc"
BRIDGE_H = CORE / "components" / "boring" / "newtab" / "search_engine_menu.h"
MENU = (
    CORE
    / "chromium_src"
    / "chrome"
    / "browser"
    / "ui"
    / "views"
    / "boring"
    / "boring_search_engine_menu.cc"
)
MIXER = (
    CORE
    / "chromium_src"
    / "chrome"
    / "browser"
    / "ui"
    / "color"
    / "boring_color_mixer.cc"
)
SMOKE = CORE / "tools" / "smoke_newtab.py"


def read(p):
    return p.read_text(encoding="utf-8")


class NewTabPageTest(unittest.TestCase):
    """The redesigned offline new tab page: hero search, wallpapers, shortcuts."""

    WALLPAPERS = CORE / "components" / "boring" / "newtab" / "newtab_wallpapers.h"

    def test_the_drawn_sections_and_words_are_there(self):
        text = read(NEWTAB)
        for words in (
            "Pinned sites",
            "Pick up where you left off",
            'id="accounts"',
            'id="ntp-dock"',
            'id="recent-btn"',
            'id="recent-panel"',
            'id="protection"',
            "Protected",
            "Needs attention",
            "chrome://boring-ai",
            "chrome://boring-protection",
            "chrome://settings/appearance",
            "AI Mode",
            "https://gemini.google.com/app",
            "https://www.google.com/search?udm=50&q=",
            'id="ntp-search"',
            'id="customize-btn"',
            'id="customize-panel"',
            "wallpapers/twilight-forest.webp",
            "wallpapers/glacier-dusk.webp",
            "wallpapers/alpine-dawn.webp",
        ):
            self.assertIn(words, text)

    def test_the_old_page_is_gone(self):
        text = read(NEWTAB)
        for gone in (
            'type="search"',
            'id="engine"',
            'id="colours"',
            'id="actions"',
            'id="action-ai"',
            'id="action-protection"',
            'class="recent-card"',
            "Just a Browser",
            "openColours",
            "showEngineMenu",
            "Find what you",
            "chrome://settings/protection",
            "<span>Ask AI</span>",
            "Summarize any page or ask AI",
            "Summarize any page with your AI key",
        ):
            self.assertNotIn(gone, text)

    def test_a_title_only_ever_goes_in_as_text(self):
        text = read(NEWTAB)
        self.assertNotIn("innerHTML", text)
        self.assertIn("node('span', 'title', item.title || item.host)", text)

    def test_offline_wallpapers_csp_and_search_backend_are_wired(self):
        text = read(NEWTAB)
        self.assertTrue(self.WALLPAPERS.exists())
        self.assertNotIn("\u2014", text)
        self.assertNotIn("\u2014", read(self.WALLPAPERS))
        self.assertIn('return "image/webp";', text)
        self.assertIn(
            "img-src 'self' data: chrome://favicon2 chrome://favicon;", text
        )
        self.assertIn("font-src 'self' data:;", text)
        self.assertIn('"search"', text)
        self.assertIn("GetSearchEngines(", text)
        self.assertIn("searchEngineName", text)
        self.assertIn("searchEngineUrl", text)
        self.assertIn('id="ntp-search-icon"', text)
        for engine in (
            "'google'",
            "'duckduckgo'",
            "'kagi'",
            "'startpage'",
            "'brave'",
            "'ecosia'",
            "'bing'",
            "'yahoo'",
        ):
            self.assertIn(engine, text)

    def test_dock_auto_sites_and_offline_local_favicons_are_wired(self):
        text = read(NEWTAB)
        for marker in (
            "BuildAutoSiteCandidates(",
            "IsSearchResultsUrl(",
            "OnVisibilityChanged(",
            "allowGoogleServerFallback=0",
            "forceEmptyDefaultFavicon=1",
            "chrome://favicon2/",
            "chrome://favicon/size/32@2x/",
            "boring.newtab.dismissedAutoSites",
            "buildBuiltinSiteSvg(",
            "populateSiteMark(",
            "site-favicon",
            "chrome://settings/reading",
            "wikipedia.org",
        ):
            self.assertIn(marker, text)
        self.assertNotIn("google.com/s2/favicons", text)
        self.assertNotIn("icons.duckduckgo.com", text)

    def test_pill_omnibox_and_bare_offline_search_logos_are_wired(self):
        colours = (CORE / "patches" / "158" / "cui-colours.patch").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("LocationBarView::ComputeBorderRadius", colours)
        native = (CORE / "patches" / "158" / "cui-glass-native.patch").read_text(
            encoding="utf-8"
        )
        self.assertIn("views::InstallPillHighlightPathGenerator(this);", native)
        self.assertIn("kBoringOmniboxCornerRadius = 18;", native)
        self.assertIn("SetBackgroundColor(SK_ColorTRANSPARENT);", native)
        self.assertIn("GetBoringSearchEngineIcon(", native)
        self.assertNotIn("\u2014", native)
        self.assertNotIn("\u2014", colours)

    def test_the_two_bridges_nothing_calls_are_gone(self):
        for path in (BRIDGE_H, MENU):
            text = read(path)
            self.assertNotIn("OpenColourPickerForPage", text)
            self.assertNotIn("ShowSearchEngineMenuForPage", text)

    def test_the_smoke_test_checks_the_new_page(self):
        text = read(SMOKE)
        for marker in (
            "ntp-search",
            "ntp-dock",
            "recent-panel",
            "twilight-forest.webp",
            "customize-panel",
            "Pick up where you left off",
        ):
            self.assertIn(marker, text)


class WelcomePageTest(unittest.TestCase):
    WELCOME = CORE / "components" / "boring" / "welcome" / "welcome_ui.cc"

    def test_switch_rows_explain_themselves_without_em_dash(self):
        text = read(self.WELCOME)
        self.assertIn("Takes away the continue anyway link on a scam", text)
        self.assertNotIn("—", text)
        self.assertNotIn("&mdash;", text)

    def test_logo_and_heading_are_centred(self):
        text = read(self.WELCOME)
        self.assertRegex(text, r"\.brand \{[^}]*margin: 0 auto 24px")
        self.assertRegex(text, r"h1 \{[^}]*text-align: center")


class SearchMenuLookTest(unittest.TestCase):
    def test_make_default_and_done_are_quiet_text_links_not_pills(self):
        text = read(MENU)
        self.assertNotIn("MdTextButton", text)
        self.assertEqual(text.count("std::make_unique<views::LabelButton>("), 2)
        self.assertGreaterEqual(
            text.count("SetEnabledTextColors(ui::kColorLinkForeground)"), 2
        )

    def test_rows_and_links_hover_with_rounded_corners_like_the_main_menu(self):
        text = read(MENU)
        self.assertIn(
            "views::InstallRoundRectHighlightPathGenerator(pick, gfx::Insets(), 10);",
            text,
        )
        self.assertRegex(
            text,
            r"views::InstallRoundRectHighlightPathGenerator\(\s*make_default,\s*gfx::Insets\(\),\s*14\);",
        )

    def test_row_hover_is_a_see_through_accent_wash_so_the_text_stays_visible(self):
        self.assertRegex(
            read(MIXER),
            r"mixer\[kColorHoverButtonBackgroundHovered\]\s*=\s*\{SkColorSetA\(p\.accent,\s*0x[0-9a-fA-F]+\)\}",
        )

    def test_the_bubble_corners_match_the_main_menu(self):
        self.assertIn(
            "delegate_->set_corner_radius(boring_ui::kPopupCornerRadius);",
            read(MENU),
        )
        self.assertIn(
            "+  corner_radius = 16;",
            read(CORE / "patches" / "158" / "ui-polish.patch"),
        )

    def test_the_default_rows_highlight_is_the_whole_row(self):
        # The word used to stand beside the button, so the bar stopped short.
        text = read(MENU)
        row = text[text.index("    if (row.is_default) {\n      // The button") :]
        row = row[: row.index("    } else {")]
        self.assertIn("std::make_unique<views::FillLayout>()", row)
        self.assertIn("label->SetCanProcessEventsWithinSubtree(false);", row)
        self.assertIn("label->SetHorizontalAlignment(gfx::ALIGN_RIGHT);", row)

    def test_everything_keeps_18_to_the_panels_edges(self):
        text = read(MENU)
        inset = {
            name: int(re.search(rf"constexpr int {name} = (\d+);", text).group(1))
            for name in ("kContentsInset", "kRowInset", "kButtonInset")
        }
        # As the other pop-ups: Accounts, Earlier and the Passport.
        self.assertEqual(sum(inset.values()), 18)
        self.assertIn("delegate_->SetShowTitle(false);", text)
        self.assertIn("heading_font.DeriveWithSizeDelta(14 -", text)
        # One size of text, as in the other pop-ups.
        self.assertIn("kTextStyle = views::style::STYLE_BODY_3;", text)
        self.assertEqual(text.count("SetLabelStyle(kTextStyle)"), 3)

    def test_the_redundant_tooltip_is_gone(self):
        self.assertNotIn('SetTooltipText(u"Search with "', read(MENU))


if __name__ == "__main__":
    unittest.main()
