#!/usr/bin/env python3
"""Unit tests for the continuous multi-stop frosted glass gradient top bar.

Verifies:
- All 3 built-in presets (Iridescent, Quartz Aurora, Twilight Sunset) in Light
  and Dark modes meet >= 7.0:1 primary ink contrast and >= 3.5:1 disabled
  toolbar icon contrast on every stop, both frame and toolbar-veiled, and at
  interpolated points between stops.
- Extreme custom 2-stop and 3-stop user inputs (#000000, #ffffff, #ff0000,
  #00ff00, #0000ff, #ffff00, etc.) normalize cleanly in HSL so every light and
  dark stop reaches >= 7.0:1 primary ink and >= 3.5:1 disabled arrow contrast.
- Pref registration, Settings allowlist, ThemeService live observers, native
  chrome paint wiring, Appearance page UI, and zero em dashes across all files.

Usage:
  pytest boring-core/tools/tests/test_glass_gradient.py
"""

import colorsys
import math
import unittest
from pathlib import Path

from newest_set import patch as patch_file

CORE = Path(__file__).resolve().parents[2]
PREFS_H = CORE / "components" / "boring" / "core" / "boring_prefs.h"
PREFS_CC = CORE / "components" / "boring" / "core" / "boring_prefs.cc"
GLASS_H = (
    CORE
    / "chromium_src"
    / "chrome"
    / "browser"
    / "ui"
    / "views"
    / "boring"
    / "boring_glass.h"
)
SHELF_CC = (
    CORE
    / "chromium_src"
    / "chrome"
    / "browser"
    / "ui"
    / "views"
    / "side_panel"
    / "boring_shelf"
    / "boring_shelf_view.cc"
)
COLOURS_PATCH = patch_file("cui-colours.patch")
NATIVE_PATCH = patch_file("cui-glass-native.patch")
WEBUI_PATCH = patch_file("settings-restyle.patch")

INK_LIGHT = (0x1F, 0x1E, 0x1C)
INK_DARK = (0xEC, 0xEB, 0xE7)
WHITE = (255, 255, 255)
DARK_FROST = (0x88, 0x8C, 0x99)

PRESETS = {
    "iridescent": {
        False: ["#9CE8F7", "#F9C4DE", "#FCE39D", "#CFC4FA"],
        True: ["#134A5E", "#592246", "#5A4414", "#2F2763"],
    },
    "quartz": {
        False: ["#A5EEFA", "#BAC8FD", "#D4C2FC"],
        True: ["#0E4D5C", "#24296B", "#3B2466"],
    },
    "sunset": {
        False: ["#A8D8D8", "#FBC5A3", "#C7C2EC"],
        True: ["#143B47", "#633128", "#262854"],
    },
}

EXTREME_CUSTOM_SETS = [
    ["#000000", "#ffffff"],
    ["#ff0000", "#00ff00", "#0000ff"],
    ["#ffff00", "#00ffff", "#ff00ff"],
    ["#000000", "#ffff00"],
    ["#ffffff", "#0000ff", "#ff0000"],
    ["#38bdf8", "#f472b6", "#fbbf24"],
    ["#808080", "#1e1b4b", "#f59e0b"],
]


def hex_to_rgb(hx):
    hx = hx.lstrip("#")
    return tuple(int(hx[i : i + 2], 16) for i in (0, 2, 4))


def lum(c):
    def lin(v):
        v /= 255.0
        return v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4

    r, g, b = (lin(v) for v in c)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(a, b):
    la, lb = sorted((lum(a), lum(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def blend(fg, bg, alpha):
    return tuple(
        math.floor(f * alpha + b * (1.0 - alpha) + 0.5)
        for f, b in zip(fg, bg, strict=True)
    )


def to_hsl(c):
    h, lit, s = colorsys.rgb_to_hls(*(v / 255.0 for v in c))
    return h, s, lit


def from_hsl(h, s, lit):
    return tuple(math.floor(v * 255.0 + 0.5) for v in colorsys.hls_to_rgb(h, lit, s))


def toolbar_veil(stop, dark):
    """Mirrors boring_ui::GlassGradientToolbarVeil in boring_glass.h."""
    if not dark:
        return blend(WHITE, stop, 0.14)
    alpha = 0.10
    lifted = blend(DARK_FROST, stop, alpha)
    while alpha > 0.02 and contrast(INK_DARK, lifted) < 7.0:
        alpha -= 0.02
        lifted = blend(DARK_FROST, stop, alpha)
    return lifted


def normalize_custom_stop(raw, dark):
    """Mirrors boring_ui::NormalizeCustomGradientStop in boring_glass.h."""
    h, s, base_lit = to_hsl(raw)
    if not dark:
        sat = s if s < 0.10 else min(max(s, 0.52), 0.84)
        lit = 0.84 if s >= 0.10 else min(max(base_lit, 0.82), 0.92)
        c = from_hsl(h, sat, lit)
        while lit < 0.96 and (
            contrast(INK_LIGHT, c) < 9.5
            or contrast(blend(INK_LIGHT, c, 0x99 / 255.0), c) < 3.55
        ):
            lit = min(0.96, lit + 0.02)
            c = from_hsl(h, sat, lit)
        return c
    sat = s if s < 0.10 else min(max(s, 0.45), 0.78)
    lit = 0.24 if s >= 0.10 else min(max(base_lit, 0.14), 0.22)
    c = from_hsl(h, sat, lit)
    while lit > 0.08 and (
        contrast(INK_DARK, c) < 7.8
        or contrast(blend(INK_DARK, c, 0xA6 / 255.0), c) < 4.2
    ):
        lit = max(0.08, lit - 0.02)
        c = from_hsl(h, sat, lit)
    return c


def check_gradient_stops(case, label, stops, dark):
    ink = INK_DARK if dark else INK_LIGHT
    disabled_alpha = (0xA6 if dark else 0x99) / 255.0
    for surface, mapped in (
        ("frame", stops),
        ("toolbar", [toolbar_veil(s, dark) for s in stops]),
    ):
        for i, bg in enumerate(mapped):
            case.assertGreaterEqual(
                contrast(ink, bg), 7.0, f"{label} {surface} stop {i} ink"
            )
            disabled = blend(ink, bg, disabled_alpha)
            case.assertGreaterEqual(
                contrast(disabled, bg), 3.5, f"{label} {surface} stop {i} disabled"
            )
        # Also verify midpoints between consecutive stops along the gradient.
        for i in range(len(mapped) - 1):
            mid = blend(mapped[i], mapped[i + 1], 0.5)
            case.assertGreaterEqual(
                contrast(ink, mid), 7.0, f"{label} {surface} mid {i} ink"
            )
            disabled = blend(ink, mid, disabled_alpha)
            case.assertGreaterEqual(
                contrast(disabled, mid), 3.5, f"{label} {surface} mid {i} disabled"
            )


class GlassGradientContrastTest(unittest.TestCase):
    def test_builtin_presets_meet_wcag_ink_and_disabled_arrow_contrast(self):
        for name, modes in PRESETS.items():
            for dark, hex_stops in modes.items():
                stops = [hex_to_rgb(h) for h in hex_stops]
                mode = "dark" if dark else "light"
                check_gradient_stops(self, f"{name} {mode}", stops, dark)

    def test_extreme_custom_2_and_3_stop_inputs_meet_contrast(self):
        for raw_hexes in EXTREME_CUSTOM_SETS:
            raw_rgbs = [hex_to_rgb(h) for h in raw_hexes]
            for dark in (False, True):
                stops = [normalize_custom_stop(c, dark) for c in raw_rgbs]
                mode = "dark" if dark else "light"
                check_gradient_stops(
                    self, f"custom {','.join(raw_hexes)} {mode}", stops, dark
                )


class GlassGradientWiringTest(unittest.TestCase):
    def test_prefs_registered_and_allowlisted(self):
        prefs_h = PREFS_H.read_text(encoding="utf-8")
        prefs_cc = PREFS_CC.read_text(encoding="utf-8")
        self.assertIn('kAppearanceGradient[] = "boring.appearance.gradient"', prefs_h)
        self.assertIn('kAppearanceGradientDefault[] = "none"', prefs_h)
        self.assertIn(
            'kAppearanceGradientColors[] = "boring.appearance.gradient_colors"',
            " ".join(prefs_h.split()),
        )
        self.assertIn("#38bdf8,#f472b6,#fbbf24", prefs_h)
        self.assertIn("RegisterStringPref(prefs::kAppearanceGradient,", prefs_cc)
        self.assertIn("RegisterStringPref(prefs::kAppearanceGradientColors,", prefs_cc)

        webui = WEBUI_PATCH.read_text(encoding="utf-8")
        self.assertIn('(*s_allowlist)["boring.appearance.gradient"]', webui)
        self.assertIn('(*s_allowlist)["boring.appearance.gradient_colors"]', webui)

    def test_theme_service_observes_gradient_prefs_without_key_change(self):
        colours = COLOURS_PATCH.read_text(encoding="utf-8")
        self.assertIn('kBoringGradientPref[] = "boring.appearance.gradient"', colours)
        self.assertIn('"boring.appearance.gradient_colors"', colours)
        self.assertIn("kBoringGradientPref,", colours)
        self.assertIn("kBoringGradientColorsPref,", colours)
        # color_provider_key.h chunk must never mention gradient.
        key_chunk = colours.split(
            "diff --git a/chrome/browser/themes/theme_service.cc"
        )[0]
        self.assertNotIn("gradient", key_chunk.lower())

    def test_native_paint_sites_and_header_helpers_wired(self):
        glass_h = GLASS_H.read_text(encoding="utf-8")
        for needle in (
            "struct GlassGradientSpec",
            "BuildGlassGradientSpec",
            "NormalizeCustomGradientStop",
            "GlassGradientToolbarVeil",
            "SetWidgetGlassGradient",
            "GetWidgetGlassGradient",
            "ClearWidgetGlassGradient",
            "HasWidgetGlassGradient",
            "PaintGlassGradient",
            "SkColorSetRGB(0x9C, 0xE8, 0xF7)",
            "SkColorSetRGB(0x13, 0x4A, 0x5E)",
            "SkColorSetRGB(0xA5, 0xEE, 0xFA)",
            "SkColorSetRGB(0x0E, 0x4D, 0x5C)",
            "SkColorSetRGB(0xA8, 0xD8, 0xD8)",
            "SkColorSetRGB(0x14, 0x3B, 0x47)",
        ):
            self.assertIn(needle, glass_h)

        native = NATIVE_PATCH.read_text(encoding="utf-8")
        for needle in (
            "SyncBoringGlassGradient",
            "boring_ui::ClearWidgetGlassGradient(this)",
            "boring_ui::PaintGlassGradient(",
            "boring_ui::HasWidgetGlassGradient(",
            "canvas->Restore();",
        ):
            self.assertIn(needle, native)

        shelf = SHELF_CC.read_text(encoding="utf-8")
        self.assertIn("boring_ui::HasWidgetGlassGradient(widget)", shelf)
        self.assertIn("boring_ui::PaintGlassGradient(", shelf)

    def test_appearance_ui_and_zero_em_dashes(self):
        webui = WEBUI_PATCH.read_text(encoding="utf-8")
        for needle in (
            'id="boringGradientRow"',
            "Top bar gradient",
            "Quartz Aurora",
            "Twilight Sunset",
            'id="boringGradientCustomStops"',
            'id="boringGradientToggleThird"',
            "'boring.appearance.gradient': 'boringGradientPref_'",
            "'boring.appearance.gradient_colors': 'boringGradientColorsPref_'",
        ):
            self.assertIn(needle, webui)

        for path in (
            PREFS_H,
            PREFS_CC,
            GLASS_H,
            SHELF_CC,
            COLOURS_PATCH,
            NATIVE_PATCH,
            WEBUI_PATCH,
        ):
            self.assertNotIn("\u2014", path.read_text(encoding="utf-8"), path.name)


if __name__ == "__main__":
    unittest.main()
