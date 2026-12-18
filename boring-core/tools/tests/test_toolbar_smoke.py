"""Offline unit tests for smoke_toolbar.py pill focus glow and opaque profile
seeding."""

import math
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

import smoke_toolbar  # noqa: E402

BAR = (255, 255, 255)
FIELD = (244, 243, 239)
GLOW = (237, 236, 252)


def draw_field_glow(w, h, box, radius, halo, glow_rgb=GLOW):
    """Render an RGB grid with a rounded-rect field and an outer `halo` px ring."""
    left, top, right, bottom = box
    rows = [[BAR] * w for _ in range(h)]
    ix0, iy0 = left + radius, top + radius
    ix1, iy1 = right - radius, bottom - radius
    for y in range(h):
        py = y + 0.5
        for x in range(w):
            px = x + 0.5
            dx = max(ix0 - px, 0.0, px - ix1)
            dy = max(iy0 - py, 0.0, py - iy1)
            dist = math.hypot(dx, dy)
            if dist <= radius:
                rows[y][x] = FIELD
            elif halo > 0 and dist <= radius + halo:
                rows[y][x] = glow_rgb
    return rows


class GlowTests(unittest.TestCase):
    def _run_glow(self, rows, box, scale=1.0):
        results = []

        def checks(what, ok, note=""):
            results.append((what, ok, note))

        smoke_toolbar.check_glow(checks, ([], rows, scale), box)
        self.assertEqual(len(results), 1)
        return results[0]

    def test_pill_glow_passes_at_100_and_125(self):
        for scale in (1.0, 1.25):
            with self.subTest(scale=scale):
                box = (
                    round(100 * scale),
                    round(47 * scale),
                    round(500 * scale),
                    round(83 * scale),
                )
                radius = (box[3] - box[1]) / 2
                rows = draw_field_glow(
                    round(600 * scale),
                    round(120 * scale),
                    box,
                    radius=radius,
                    halo=3.0 * scale,
                )
                _, ok, note = self._run_glow(rows, box, scale=scale)
                self.assertTrue(ok, note)

    def test_old_9_dip_corners_fail(self):
        box = (100, 47, 500, 83)
        rows = draw_field_glow(600, 120, box, radius=9.0, halo=3.0)
        _, ok, note = self._run_glow(rows, box, scale=1.0)
        self.assertFalse(ok, note)

    def test_missing_glow_fails(self):
        box = (100, 47, 500, 83)
        rows = draw_field_glow(600, 120, box, radius=18.0, halo=0.0)
        _, ok, note = self._run_glow(rows, box, scale=1.0)
        self.assertFalse(ok, note)


class OpaquePrefsTests(unittest.TestCase):
    def test_seeds_glass_false_for_empty_prefs(self):
        self.assertEqual(
            smoke_toolbar.opaque_prefs(),
            {"boring": {"appearance": {"glass": False}}},
        )

    def test_preserves_existing_boring_subkeys_without_mutating(self):
        original = {
            "toolbar": {"pinned_actions": ["kActionShowDownloads"]},
            "boring": {"toolbar": {"forget_pinned_once": True}},
        }
        got = smoke_toolbar.opaque_prefs(original)
        self.assertEqual(got["boring"]["toolbar"]["forget_pinned_once"], True)
        self.assertEqual(got["boring"]["appearance"]["glass"], False)
        self.assertNotIn("appearance", original["boring"])

    def test_explicit_glass_true_is_preserved(self):
        got = smoke_toolbar.opaque_prefs({"boring": {"appearance": {"glass": True}}})
        self.assertIs(got["boring"]["appearance"]["glass"], True)

    def test_measure_does_not_raise_when_bar_rgb_absent(self):
        try:
            from PIL import Image
        except ImportError:
            self.skipTest("PIL not installed")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "translucent.png"
            Image.new("RGB", (400, 100), (200, 210, 220)).save(path)
            got = smoke_toolbar.measure(path, "light")
        self.assertEqual(got["toolbar"], -1)
        self.assertEqual(got["bars"], -1)


if __name__ == "__main__":
    unittest.main()
