#!/usr/bin/env python3
"""The right icon at the right size, where Chromium's code picks it: the
Reading list rows (ui-align-icons.patch), the address field on a
Do row of the Bar (bar.patch), and the logo of the list pages in dark.

Offline. Which drawing a name stands for is test_icon_map.py's, and how it is
drawn test_icon_geometry.py's.
"""

import re
import sys
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
CORE = TOOLS.parent
sys.path.insert(0, str(TOOLS))

from newest_set import patch as patch_file  # noqa: E402

PATCH = patch_file("ui-polish.patch")
BAR = patch_file("bar.patch")
LOGO = CORE / "chromium_src/ui/webui/resources/images/chrome_logo_dark.svg"
MASTER = CORE / "branding/master/b-tile.svg"


def sections(path):
    """{file: the lines its section of a patch adds}"""
    out = {}
    for part in path.read_text(encoding="utf-8").split("diff --git ")[1:]:
        added = [
            ln[1:]
            for ln in part.splitlines()
            if ln.startswith("+") and not ln.startswith("+++")
        ]
        out[part.split(" b/", 1)[1].splitlines()[0]] = "\n".join(added)
    return out


class ReadingListTest(unittest.TestCase):
    def test_both_rows_name_the_size_of_the_other_rows(self):
        files = sections(PATCH)
        expected = (
            "chrome/browser/ui/toolbar/bookmark_sub_menu_model.cc",
            "chrome/browser/ui/toolbar/reading_list_sub_menu_model.cc",
        )
        for name in expected:
            self.assertIn(name, files)
            added = files[name]
            self.assertIn("// boring: 16 like", added, name)
            self.assertIn("kReadingListOldIcon,\n", added + "\n", name)
            self.assertIn("ui::kColorMenuIcon, 16));", added, name)

    def test_in_the_series(self):
        series = (CORE / "patches" / "series").read_text().split()
        self.assertNotIn("ui-align-icons.patch", series)
        self.assertIn("ui-polish.patch", series)

    def test_the_smoke_tells_the_old_menu_from_the_new(self):
        try:
            import smoke_app_menu as smoke
        except (ImportError, AttributeError, OSError) as e:
            raise unittest.SkipTest(f"smoke_app_menu does not import here: {e}") from e

        def problems(**rows):
            return smoke.check_rows({"submenus": {"M": []}, "rows": rows})

        # Release 3, 100%, 150% and 200%, then a row that only has an arrow.
        self.assertTrue(problems(M={"Import": 32, "Reading list": 34}))
        self.assertTrue(problems(M={"Import": 48 / 1.5, "Reading list": 51 / 1.5}))
        self.assertTrue(problems(M={"Import": 64 / 2, "Reading list": 68 / 2}))
        self.assertEqual(problems(M={"Import": 32, "Reading list": 33}), [])
        self.assertEqual(problems(M={"a": 40 / 1.25, "b": 42 / 1.25}), [])
        self.assertTrue(problems())
        # Headings are small, and alike.
        self.assertEqual(problems(M={"Cast": 30, "Save": 30, "Copy link": 32}), [])
        self.assertTrue(problems(M={"Cast": 36, "Save": 36, "Copy link": 32}))
        self.assertTrue(problems(M={"Cast": 30, "Save": 31, "Copy link": 32}))


class BarFieldIconTest(unittest.TestCase):
    def test_a_do_row_keeps_the_magnifier_in_the_field(self):
        added = sections(BAR)["components/omnibox/browser/autocomplete_match.cc"]
        self.assertRegex(
            added,
            re.compile(
                r"if \(type == Type::kNavsuggest && provider &&\s+"
                r"provider->type\(\) == AutocompleteProvider::Type::kBoringBar\) \{\s+"
                r"return features::IsRoundedIconsEnabled\(\)\s+"
                r"\? vector_icons::kSearchIcon\s+"
                r": vector_icons::kSearchChromeRefreshOldIcon;",
            ),
        )


class DarkLogoTest(unittest.TestCase):
    def test_it_is_the_mark_at_the_size_the_file_had(self):
        master = MASTER.read_text(encoding="utf-8")
        logo = LOGO.read_text(encoding="utf-8")
        self.assertIn('width="24" height="24" viewBox="0 0 64 64"', logo)
        self.assertEqual(
            logo.replace('width="24" height="24"', 'width="64" height="64"'), master
        )


if __name__ == "__main__":
    unittest.main()
