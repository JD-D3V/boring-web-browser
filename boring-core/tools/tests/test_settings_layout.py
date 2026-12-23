#!/usr/bin/env python3
"""Where things stand in Settings: the numbers smoke_settings_layout.py
refuses, and the parts of the patches that hold the layout together."""

import sys
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
CORE = TOOLS.parent
PATCHES = CORE / "patches"
sys.path.insert(0, str(TOOLS))

import smoke_settings_layout as layout  # noqa: E402
from newest_set import patch as patch_file  # noqa: E402


def patch(name):
    return patch_file(name).read_text(encoding="utf-8")


def added(name, path):
    """The lines a patch adds to, or leaves around its changes in, one file."""
    for part in patch(name).split("diff --git ")[1:]:
        if part.split("\n", 1)[0].endswith("b/" + path):
            rows = part.split("\n")
            return "\n".join(
                r[1:] for r in rows if r[:1] in "+ " and not r.startswith("+++")
            )
    raise AssertionError(f"{name} does not change {path}")


def failed(results):
    return [what for what, ok, _ in results if not ok]


SETTINGS = "chrome/browser/resources/settings/"


class FrameTest(unittest.TestCase):
    def wide(self, **over):
        got = {
            "sidebar": [0, 223, 56, 800],
            "column": [354, 1134],
            "end": 1265,
            "heading": 402,
            "field": 402,
            "over": [0, 0],
            "chosen": {"l": 20, "r": 203},
            "menu": {"l": 20, "r": 203},
            "entries": [[20, 203, 144, 180], [20, 203, 185, 221]],
        }
        got.update(over)
        return got

    def narrow(self, **over):
        got = {
            "sidebar": [0, 760, 56, 120],
            "column": [0, 760],
            "end": 760,
            "heading": 24,
            "field": 704,
            "over": [0, 0],
            "chosen": {"l": 593, "r": 748},
            "menu": {"l": 8, "r": 752},
            "entries": [[12, 97, 70, 106], [105, 199, 70, 106]],
        }
        got.update(over)
        return got

    def test_the_drawn_page_passes(self):
        self.assertEqual(failed(layout.judge_frame(1280, self.wide(), True)), [])
        self.assertEqual(failed(layout.judge_frame(760, self.narrow(), True)), [])

    def test_a_column_against_the_sidebar_fails(self):
        got = self.wide(column=[224, 1004], heading=272, field=274)
        self.assertEqual(
            failed(layout.judge_frame(1280, got, True)),
            [
                "the column is in the middle of the space beside the sidebar",
                "the search field starts where the heading does",
            ],
        )

    def test_an_entry_pushed_by_the_scroll_bar_fails(self):
        got = self.wide(chosen={"l": 20, "r": 193})
        self.assertEqual(
            failed(layout.judge_frame(1280, got, True)),
            ["the chosen entry is as far from both edges of the sidebar"],
        )

    def test_a_short_page_that_scrolls_fails_only_where_it_is_short(self):
        got = self.wide(over=[0, 8])
        self.assertEqual(
            failed(layout.judge_frame(1280, got, True)),
            ["a short page has nothing to scroll"],
        )
        self.assertEqual(failed(layout.judge_frame(1280, got, False)), [])

    def test_a_strip_that_hides_the_chosen_entry_fails(self):
        got = self.narrow(chosen={"l": 1934, "r": 2080})
        self.assertEqual(
            failed(layout.judge_frame(760, got, True)), ["the chosen entry is in view"]
        )

    def test_a_strip_with_its_words_high_fails(self):
        got = self.narrow(sidebar=[0, 745, 56, 151])
        self.assertEqual(
            failed(layout.judge_frame(760, got, True)),
            [
                "the entries are in the middle of the strip",
                "the strip runs as far as the page",
            ],
        )


class PagesTest(unittest.TestCase):
    def test_every_page_has_a_judge(self):
        for page in layout.PAGES:
            with self.assertRaises((KeyError, IndexError, TypeError), msg=page):
                layout.judge(page, {})

    def test_lines_must_all_be_there_and_as_long(self):
        a = {"y": 1, "l": 402, "r": 1086}
        self.assertTrue(layout.same_lines([a, dict(a, y=80)]))
        self.assertFalse(layout.same_lines([a, None]))
        self.assertFalse(layout.same_lines([a, {"y": 80, "l": 382, "r": 1106}]))

    def test_a_part_heading_as_big_as_the_title_fails(self):
        self.assertTrue(layout.parts_ok([{"type": layout.PART_HEADING, "above": 28}]))
        self.assertFalse(layout.parts_ok([{"type": ["32px", "550"], "above": 0}]))
        self.assertFalse(layout.parts_ok([]))


class PatchTest(unittest.TestCase):
    def test_the_new_patch_is_in_the_series_before_the_pieces_with_a_fixed_tail(self):
        names = (PATCHES / "series").read_text(encoding="utf-8").split()
        for retired in (
            "cui-settings.patch",
            "settings-page-dividers.patch",
            "settings-saved-info.patch",
            "ui-align-settings.patch",
            "cui-glass-webui.patch",
            "settings-drop-google.patch",
            "cui-old-colours.patch",
        ):
            self.assertNotIn(retired, names)
        self.assertEqual(names.count("settings-restyle.patch"), 1)
        self.assertEqual(names[-1], "settings-restyle.patch")

    def test_column_and_search_field_share_one_sum(self):
        css = added("settings-restyle.patch", SETTINGS + "settings_ui/settings_ui.css")
        self.assertIn("--settings-column-start: round(down, max(0px,", css)
        self.assertIn("margin-inline-start: var(--settings-column-start);", css)
        self.assertIn(
            "var(--settings-menu-width) + var(--settings-column-start) + 48px);", css
        )
        # 100% is the same width in both only while both keep the same room.
        self.assertEqual(css.count("scrollbar-gutter: stable;"), 3)
        self.assertNotIn("content-width-estimate", css)

    def test_other_pages_keep_their_sizes(self):
        shared = added(
            "settings-restyle.patch",
            "ui/webui/resources/cr_elements/cr_shared_style_lit.css",
        )
        self.assertIn("min-width: var(--cr-centered-card-min-width, 550px);", shared)
        self.assertIn(
            "padding-inline-start: max(0px, 16px - var(--cr-row-gap, 0px));", shared
        )
        select = added(
            "settings-restyle.patch", "ui/webui/resources/cr_elements/md_select_lit.css"
        )
        self.assertIn("font-size: var(--cr-md-select-font-size, 12px);", select)
        self.assertIn("font-weight: var(--cr-md-select-font-weight, 400);", select)
        self.assertIn("height: var(--cr-md-select-height, 36px);", select)

    def test_later_parts_are_marked_on_every_page_that_splits_them(self):
        flag = "--boring-later-part: 1;"
        css = added(
            "settings-restyle.patch", SETTINGS + "settings_page/settings_section.css"
        )
        self.assertIn("@container style(--boring-later-part: 1)", css)
        self.assertIn(
            flag,
            added(
                "settings-restyle.patch",
                SETTINGS + "autofill_page/autofill_page.css",
            ),
        )
        for name in (
            "performance_page/performance_page_index.css",
            "languages_page/languages_page_index.css",
        ):
            self.assertIn(flag, added("settings-restyle.patch", SETTINGS + name))

    def test_rows_carry_their_own_line(self):
        self.assertIn(
            'id="listUpdatesToggle" class="hr"', patch("settings-boring-pages.patch")
        )
        self.assertIn(
            'id="earlierTabsToggle" class="hr"', patch("settings-restyle.patch")
        )
        page = added(
            "settings-restyle.patch", SETTINGS + "system_page/system_page.html.ts"
        )
        self.assertIn('id="hardwareAcceleration" class="hr"', page)
        self.assertIn('id="isolationState" class="hr"', page)

    def test_the_chosen_entry_is_scrolled_to_without_the_page(self):
        menu = added(
            "settings-restyle.patch", SETTINGS + "settings_menu/settings_menu.ts"
        )
        self.assertIn(
            "{block: 'nearest', inline: 'center', container: 'nearest'}", menu
        )


if __name__ == "__main__":
    unittest.main()
