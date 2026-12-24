"""Protection page rows share one vertical rhythm; the empty bookmarks
bar hint patch is in the series."""

import pathlib
import re
import unittest

CORE = pathlib.Path(__file__).resolve().parents[2]


class ProtectionRows(unittest.TestCase):
    def test_rows_use_one_padding(self):
        css = (CORE / "components/boring/protection/protection_page.css").read_text(
            encoding="utf-8"
        )
        rows = re.findall(
            r"\.(?:state-row|setting-row|regional|choice)\s*\{[^}]*?"
            r"padding:\s*([^;]+);",
            css,
        )
        self.assertGreaterEqual(len(rows), 4)
        self.assertEqual({"16px 0"}, set(rows))


class BookmarkBarHint(unittest.TestCase):
    def test_patch_listed_after_bookmark_bar(self):
        series = (CORE / "patches/series").read_text().split()
        self.assertNotIn("bookmark-bar.patch", series)
        self.assertNotIn("bookmark-bar-hint.patch", series)
        self.assertIn("cui-toolbar.patch", series)
        toolbar = (CORE / "patches/159/cui-toolbar.patch").read_text(encoding="utf-8")
        self.assertIn("bookmark_bar_controller.cc", toolbar)
        self.assertIn("bookmark_bar_view.cc", toolbar)


if __name__ == "__main__":
    unittest.main()
