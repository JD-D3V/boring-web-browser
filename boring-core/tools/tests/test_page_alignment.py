#!/usr/bin/env python3
"""What keeps our pages straight: rows in the middle, icons in their boxes,
switches in one column. The sizes as drawn are measured by the page smokes
(smoke_newtab, smoke_ai_ui, smoke_protection, smoke_warning_page,
smoke_reader, smoke_welcome); this holds the rules they come from.

Usage:
  python -m unittest boring-core/tools/tests/test_page_alignment.py -v
"""

import re
import unittest
from pathlib import Path

CORE = Path(__file__).resolve().parents[2]
BORING = CORE / "components" / "boring"
READER = (
    CORE / "chromium_src/components/web_distiller/core/css/distilledpage_desktop.css"
)


def read(path):
    return path.read_text(encoding="utf-8")


def rule(css, selector, which=0):
    """The body of the rule whose selector is written exactly so; the last
    one wins on a page, so which=-1 is what the reader shows."""
    found = re.findall(rf"(?m)^\s*{re.escape(selector)}\s*\{{([^}}]*)\}}", css)
    if not found:
        raise AssertionError(f"no rule for {selector}")
    return " ".join(found[which].split())


class NewTabPage(unittest.TestCase):
    def setUp(self):
        self.page = read(BORING / "newtab" / "newtab_ui.cc")

    def test_hero_search_and_floating_dock_layout(self):
        self.assertIn("width: 560px", rule(self.page, ".home"))
        bar = rule(self.page, ".search-bar")
        self.assertIn("max-width: 560px", bar)
        self.assertIn("height: 48px", bar)
        self.assertIn("border-radius: 999px", bar)
        self.assertNotIn(".actions {", self.page)
        dock = rule(self.page, ".ntp-dock")
        self.assertIn("position: fixed", dock)
        self.assertIn("bottom: 24px", dock)
        self.assertIn("border-radius: 28px", dock)
        self.assertIn("backdrop-filter: var(--dock-blur)", dock)

    def test_shortcut_dock_badges_are_compact_squircles(self):
        strip = rule(self.page, ".shortcuts")
        self.assertIn("display: flex", strip)
        self.assertIn("align-items: flex-start", strip)
        li = rule(self.page, ".shortcuts li")
        self.assertIn("width: 82px", li)
        mark = rule(self.page, ".shortcut-mark")
        self.assertIn("width: 28px", mark)
        self.assertIn("height: 28px", mark)
        fav = rule(self.page, ".shortcut-mark .site-favicon")
        self.assertIn("width: 18px", fav)
        self.assertIn("height: 18px", fav)
        self.assertIn("border-radius: 4px", fav)
        rfav = rule(self.page, ".recent-mark .site-favicon")
        self.assertIn("width: 20px", rfav)
        self.assertIn("height: 20px", rfav)
        self.assertIn("node('li', 'add-cell')", self.page)
        self.assertIn("Add shortcut", self.page)

    def test_popovers_and_dialogs_are_solid_opaque(self):
        for selector in (".recent-panel", ".customize-panel", ".editor"):
            body = rule(self.page, selector)
            self.assertIn("border-radius: 18px", body, selector)
            self.assertIn(
                "background-color: var(--color-bubble-background, var(--paper))",
                body,
                selector,
            )
            self.assertIn(
                "border: 1px solid var(--color-bubble-border, var(--line))",
                body,
                selector,
            )
            self.assertNotIn("backdrop-filter", body, selector)
        self.assertIn("border-radius: 999px", rule(self.page, ".wp-btn"))
        self.assertIn("border-radius: 999px", rule(self.page, ".primary, .secondary"))

    def test_account_chips_wrap_and_keep_their_size(self):
        self.assertIn("flex-wrap: wrap", rule(self.page, ".top"))
        self.assertIn("flex: none", rule(self.page, ".chip"))
        self.assertIn("max-width: 100%", rule(self.page, ".chip"))

    def test_the_cross_and_the_plus_are_line_icons(self):
        self.assertIn("remove.append(glyph(CROSS_ICON, 12));", self.page)
        self.assertIn("mark.append(glyph(PLUS_ICON, 14));", self.page)
        self.assertNotIn("×", self.page)
        self.assertNotIn("'+')", self.page)


class PageSummaries(unittest.TestCase):
    def setUp(self):
        self.page = read(BORING / "ai" / "ai_ui.cc")

    def test_the_settings_button_stands_in_the_row_of_buttons(self):
        self.assertIn("buttons.append(summarySettings);", self.page)
        # It has no margin of its own, and it is kept when the row is redrawn.
        self.assertNotIn("#summary-settings {", self.page)
        self.assertIn("var summarySettings = el('summary-settings');", self.page)
        self.assertEqual(self.page.count("el('summary-settings')"), 1)

    def test_the_note_starts_where_the_panels_words_do(self):
        body = int(re.search(r"body \{ font: (\d+)px", self.page).group(1))
        panel = rule(self.page, ".panel")
        side = float(re.search(r"padding: [\d.]+em ([\d.]+)em", panel).group(1))
        edge = int(re.search(r"border: (\d+)px", panel).group(1))
        self.assertIn(
            f"padding: 16px {side * body + edge:g}px", rule(self.page, ".information")
        )

    def test_the_service_rows_match_the_protection_page(self):
        protection = read(BORING / "protection" / "protection_page.css")
        for ours, theirs in (
            (".radio", ".check-row"),
            (".radio input", ".check-row input"),
        ):
            a, b = rule(self.page, ours), rule(protection, theirs)
            for name in ("align-items", "gap", "font-size", "width", "height", "flex"):
                want = re.search(rf"(?:^| ){name}: ([^;]+);", b)
                if want:
                    self.assertIn(f"{name}: {want.group(1)};", a, ours)


class ScrollBarRoom(unittest.TestCase):
    def test_pages_that_change_length_keep_room_for_the_scroll_bar(self):
        for name in ("ai/ai_ui.cc", "welcome/welcome_ui.cc"):
            self.assertIn(
                "html { scrollbar-gutter: stable both-edges; }", read(BORING / name)
            )


class ProtectionPage(unittest.TestCase):
    def setUp(self):
        prot = BORING / "protection"
        self.page = (
            read(prot / "protection_page.css")
            + "\n"
            + read(prot / "protection_page.js")
        )

    def test_nothing_stands_after_a_rows_switch(self):
        self.assertIn("built.controls.prepend(remove);", self.page)
        self.assertIn(
            "aiBuilt.controls.prepend(appLink('chrome://boring-ai',", self.page
        )

    def test_an_empty_line_takes_no_room_but_stays_in_the_page(self):
        # Status lines must be there before they speak, so never display: none.
        self.assertIn(".setting-row p:empty", self.page)
        for body in re.findall(r"p:empty \{([^}]*)\}", self.page):
            self.assertIn("margin: 0", body)
            self.assertNotIn("display", body)

    def test_check_rows_end_with_the_space_every_row_has(self):
        row = int(
            re.search(r"padding: (\d+)px 0", rule(self.page, ".check-row")).group(1)
        )
        self.assertIn(
            f".regional, .choice {{ padding-bottom: {16 - row}px; }}", self.page
        )


class WarningPage(unittest.TestCase):
    def test_report_a_mistake_is_one_line_at_the_end(self):
        link = rule(read(BORING / "scam" / "warning_page.cc"), ".footer .link")
        for words in (
            "flex: none",
            "margin-inline-start: auto",
            "white-space: nowrap",
        ):
            self.assertIn(words, link)

    def test_no_word_is_left_over(self):
        page = read(BORING / "scam" / "warning_page.cc")
        self.assertIn(".calm { text-wrap: balance; }", page)


class Reader(unittest.TestCase):
    def setUp(self):
        self.css = re.sub(r"/\*.*?\*/", "", read(READER), flags=re.S)

    def test_the_text_has_no_side_margin_of_its_own(self):
        self.assertIn("margin-inline: 0", rule(self.css, "#content"))

    def test_the_aa_box_is_as_high_as_what_is_in_it(self):
        box = rule(self.css, "#settings-dialog", -2)
        self.assertIn("height: fit-content", box)
        self.assertIn("bottom: auto", box)

    def test_the_aa_box_ends_where_its_button_does(self):
        # The column gets wider with the text, so no sum in the stylesheet can
        # say where that is.
        box = rule(self.css, "#settings-dialog", -2)
        self.assertIn("margin-inline: auto var(--boring-box-end, 12px)", box)
        script = read(READER.parents[1] / "javascript" / "web_distiller_viewer_main.js")
        self.assertIn("style.setProperty('--boring-box-end', end + 'px');", script)
        # In the capture phase: before the listener that opens the box.
        self.assertIn(
            "$('settings-toggle').addEventListener('click', boringPlaceSettings, true);",
            script,
        )

    def test_the_old_green_is_gone(self):
        for colour in ("#1c2422", "#252e2b", "#176b5b", "#92d4bb", "26, 115, 232"):
            self.assertNotIn(colour, self.css)
        self.assertIn("color-scheme: dark", rule(self.css, ":root:has(body.dark)"))


if __name__ == "__main__":
    unittest.main()
