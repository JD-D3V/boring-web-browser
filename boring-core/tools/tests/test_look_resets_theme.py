#!/usr/bin/env python3
"""Picking a Look puts the browser back on our own colours (ledger item 46).

Settings has no Theme row, so a store theme would otherwise stay on for
good. The reset happens browser side, where the Look pref is watched
(ThemeService, cui-colours.patch), not in the page's script.
smoke_settings_appearance.py (check_theme_reset) runs it in the browser.

Usage:
  python -m unittest boring-core/tools/tests/test_look_resets_theme.py -v
"""

import unittest
from pathlib import Path

from newest_set import patch as patch_file

CORE = Path(__file__).resolve().parents[2]
PATCH = patch_file("cui-colours.patch")


def look_observer():
    """The added lines that register the Look pref's observer."""
    text = PATCH.read_text(encoding="utf-8")
    start = text.index(
        "+  // boring: a new Look in Settings, Appearance repaints at once"
    )
    end = text.index("+  // boring: so does a new accent.", start)
    return text[start:end]


class LookResetsThemeTest(unittest.TestCase):
    def test_the_look_observer_resets_a_theme_that_is_not_ours(self):
        block = look_observer()
        self.assertIn("kBoringLookPref", block)
        self.assertIn("!service->UsingDefaultTheme()", block)
        self.assertIn("service->UseDefaultTheme();", block)

    def test_a_policy_theme_is_left_alone_and_the_look_still_repaints(self):
        block = look_observer()
        self.assertIn("!service->UsingPolicyTheme()", block)
        self.assertIn("service->NotifyThemeChanged();", block)

    def test_a_colour_picked_in_customize_profile_gives_way_to_the_look(self):
        # A swatch, the eyedropper, grey or device theme has no theme supplier,
        # so it passes UsingDefaultTheme(); the observer resets it all the same.
        block = look_observer()
        self.assertIn(
            "const bool picked_colour =\n"
            "+                IsBoringPickedColour(service->GetUserColor()) ||\n"
            "+                service->GetIsGrayscale() || service->UsingDeviceTheme();",
            block,
        )
        self.assertIn(
            "if ((!service->UsingDefaultTheme() || picked_colour) &&", block
        )

    def test_it_is_in_theme_service(self):
        text = PATCH.read_text(encoding="utf-8")
        hunk = text[text.index("+++ b/chrome/browser/themes/theme_service.cc") :]
        self.assertIn("UseDefaultTheme", hunk[: hunk.index("diff --git")])

    def test_picking_the_look_already_chosen_resets_too(self):
        # Ledger 49 (S-B2): an unchanged pref notifies no observer, so the
        # page's click handler resets the theme itself in that case.
        text = (PATCH.parent / "cui-settings.patch").read_text(encoding="utf-8")
        start = text.index("+  protected onBoringLookClick_(e: Event): void {")
        click = text[start : text.index("\n   }\n", start)]
        self.assertIn("if (value === this.boringLookPref_?.value) {", click)
        self.assertIn("this.appearanceBrowserProxy_.useDefaultTheme();", click)
        self.assertLess(click.index("useDefaultTheme"), click.index("setPrefValue"))


if __name__ == "__main__":
    unittest.main()
