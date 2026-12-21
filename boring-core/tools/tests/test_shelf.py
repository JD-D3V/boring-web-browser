"""The Shelf (ledger item 15): the pure parts of smoke_shelf.py, and checks on
the patch and overlay files that need no browser."""

import re
import sys
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
CORE = TOOLS.parent
sys.path.insert(0, str(TOOLS))

import smoke_shelf  # noqa: E402
from newest_set import SET  # noqa: E402

PATCHES = SET
SHELF_PATCH = PATCHES / "shelf.patch"
OVERLAY = [
    *(CORE / "chromium_src/chrome/browser/ui/views/side_panel/boring_shelf").glob(
        "*.*"
    ),
    CORE / "chromium_src/chrome/browser/ui/views/frame/boring_shelf_toggle.cc",
    CORE / "chromium_src/chrome/browser/ui/views/frame/boring_shelf_toggle.h",
]


def series():
    return [
        ln.strip()
        for ln in (CORE / "patches/series").read_text().splitlines()
        if ln.strip()
    ]


class ShelfStateTests(unittest.TestCase):
    NAMES = [
        smoke_shelf.TOGGLE,
        smoke_shelf.PANE,
        "Pinned",
        "Local Library",
        "Local News",
        "Saved and downloaded",
        smoke_shelf.FILE_NAME,
    ]

    def test_everything_present(self):
        state = smoke_shelf.shelf_state(
            self.NAMES, ["Local Library", "Local News"], smoke_shelf.FILE_NAME
        )
        self.assertTrue(
            all(
                [
                    state["toggle"],
                    state["pane"],
                    state["pinned_heading"],
                    state["saved_heading"],
                    state["file"],
                ]
            )
        )
        self.assertEqual(state["tiles"], ["Local Library", "Local News"])
        self.assertFalse(state["earlier_heading"])

    def test_missing_tile_is_missing(self):
        state = smoke_shelf.shelf_state(
            ["Pinned", "Local News"], ["Local Library", "Local News"]
        )
        self.assertEqual(state["tiles"], ["Local News"])
        self.assertFalse(state["toggle"])
        self.assertFalse(state["file"])

    def test_no_file_asked_means_no_file(self):
        self.assertFalse(smoke_shelf.shelf_state(self.NAMES, [])["file"])

    def test_seed_profile_disables_glass_by_default(self):
        import json
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp) / "profile"
            downloads = Path(tmp) / "downloads"
            smoke_shelf.seed_profile(profile, downloads)
            prefs = json.loads(
                (profile / "Default" / "Preferences").read_text(encoding="utf-8")
            )
        self.assertEqual(prefs["download"]["default_directory"], str(downloads))
        self.assertIs(prefs["boring"]["appearance"]["glass"], False)


class MeetingTests(unittest.TestCase):
    """Where the Shelf meets the page: smoke_shelf.meeting on a drawing."""

    W, H = 600, 400
    BAR, LINE = (255, 255, 255), (0xE2, 0xDF, 0xD9)
    OWN, PAGE = (0xF8, 0xF7, 0xF4), (255, 0, 255)

    def picture(self, rounded=False, shadow=False, line=True, edge=1):
        px = bytearray(bytes((*self.BAR[::-1], 255)) * (self.W * self.H))

        def fill(box, rgb):
            row = bytes((*rgb[::-1], 255)) * (box[2] - box[0])
            for y in range(box[1], box[3]):
                at = (y * self.W + box[0]) * 4
                px[at : at + len(row)] = row

        top = 123
        if line:
            fill((0, top - 1, self.W, top), self.LINE)
        fill((0, top if line else top - 1, 248, self.H), self.OWN)
        fill((248 - edge, top, 248, self.H), self.LINE)
        fill((248, top, self.W, self.H), self.PAGE)
        if shadow:
            fill((244, top, 247, self.H), (0xEB, 0xEA, 0xE8))
        if rounded:
            fill((248, top, 252, top + 4), self.BAR)
            fill((248, self.H - 4, 252, self.H), self.BAR)
        return smoke_shelf.meeting(
            self.W, bytes(px), (248, top, self.W, self.H), self.PAGE, 1.0
        )

    def test_one_square_edge(self):
        m = self.picture()
        self.assertEqual((m["square"], m["shadow"], m["line"]), (True, 0, True), m)
        self.assertEqual(m["edge"], 1, m)
        self.assertEqual(self.picture(edge=2)["edge"], 2)

    def test_the_old_box_is_caught(self):
        self.assertFalse(self.picture(rounded=True)["square"])
        self.assertGreater(self.picture(shadow=True)["shadow"], 0)
        self.assertFalse(self.picture(line=False)["line"])

    def test_no_border_with_only_one_side(self):
        # At 125% views::CreateSolidSidedBorder() also colours a strip on a
        # side that was not asked for: here a faint line along the Shelf's foot.
        for path in (CORE / "chromium_src").rglob("*.cc"):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("CreateSolidSidedBorder(", text, str(path))

    def test_no_box_round_the_page_while_the_shelf_shows(self):
        text = SHELF_PATCH.read_text(encoding="utf-8")
        at = text.index("has_side_panel && views().side_panel->IsBoringShelf()")
        rule = text[at : at + 500]
        for line in (
            "info.shadow_box = false;",
            "info.adjust_for_missing_separator = false;",
            "info.multi_contents_separator = false;",
            "info.top_container_separator = true;",
        ):
            self.assertIn(line, rule)


class PatchTests(unittest.TestCase):
    def test_shelf_patch_follows_passport_and_precedes_side_tabs(self):
        names = series()
        # Side tabs (item 14) go right after the Shelf; Earlier tabs (item 16)
        # come after them.
        at = names.index("shelf.patch")
        self.assertEqual(
            names[at : at + 3], ["shelf.patch", "sidetabs.patch", "earlier.patch"]
        )
        self.assertLess(names.index("passport.patch"), names.index("shelf.patch"))
        self.assertTrue(SHELF_PATCH.exists())

    def test_command_id_is_in_the_shelf_block(self):
        text = SHELF_PATCH.read_text()
        added = "\n".join(ln for ln in text.splitlines() if ln.startswith("+"))
        ids = re.findall(r"#define IDC_BORING_\w+ (\d+)", added)
        self.assertEqual(ids, ["40320"])
        self.assertTrue(40320 <= int(ids[0]) <= 40329)

    def test_every_color_id_is_declared_defined_and_used(self):
        patch = SHELF_PATCH.read_text()
        declared = set(re.findall(r"E_CPONLY\((kColorBoringShelf\w+)\)", patch))
        mixer = (
            CORE / "chromium_src/chrome/browser/ui/color/boring_color_mixer.cc"
        ).read_text()
        for name in declared:
            self.assertGreaterEqual(
                mixer.count(f"[{name}]"),
                2,
                f"{name}: mixer sets it under any theme and ours",
            )
        self.assertEqual(len(declared), 8)

    def test_every_chromium_hunk_is_marked(self):
        added = [
            ln[1:]
            for ln in SHELF_PATCH.read_text().splitlines()
            if ln.startswith("+") and not ln.startswith("+++")
        ]
        self.assertTrue(any("boring:" in ln for ln in added))
        # Each changed file's added block carries the marker.
        for chunk in SHELF_PATCH.read_text().split("diff --git ")[1:]:
            plus = "\n".join(
                ln
                for ln in chunk.splitlines()
                if ln.startswith("+") and not ln.startswith("+++")
            )
            self.assertIn("boring", plus, chunk.splitlines()[0])


class WordsTests(unittest.TestCase):
    def test_no_em_dash_and_no_browser_name_in_what_people_see(self):
        for path in OVERLAY:
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("—", text, path.name)
            for literal in re.findall(r'u"([^"]*)"', text):
                self.assertNotRegex(
                    literal, r"(?i)chrom(e|ium)", f"{path.name}: {literal}"
                )

    def test_the_words_match_the_design(self):
        text = "".join(
            p.read_text(encoding="utf-8") for p in OVERLAY if p.suffix == ".cc"
        )
        for words in (
            "Show or hide the Shelf",
            "The Shelf",
            "Pinned",
            "Groups",
            "Earlier",
            "kept 30 days",
            "Saved and downloaded",
            "Read later",
            "Today",
            "Show all ",
        ):
            self.assertIn(f'u"{words}', text)


if __name__ == "__main__":
    unittest.main()
