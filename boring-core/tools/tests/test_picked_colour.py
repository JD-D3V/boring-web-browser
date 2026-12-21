#!/usr/bin/env python3
"""A colour picked in Customize profile, Pick a theme color tints the window.

theme_service.cc keys a swatch or eyedropper colour as itself
(cui-colours.patch, test_color_picker.py D1), boring_color_mixer.cc works a
palette out of it (PickedPalette), and boring_glass.h gives the frame, the
toolbar, the open tab and the Shelf a richer coloured glass for it. These
tests mirror PickedPalette in Python and check every swatch of Chromium's
picker (customize_chrome_colors.cc), light and dark, plus eyedropper
extremes, for contrast; and pin the glass alphas and the chroma test that
keeps every Look on its old glass.

Usage:
  python -m unittest boring-core/tools/tests/test_picked_colour.py -v
"""

import colorsys
import math
import re
import unittest
from pathlib import Path

import newest_set
from test_palettes import PALETTES

CORE = Path(__file__).resolve().parents[2]
MIXER = (
    CORE
    / "chromium_src"
    / "chrome"
    / "browser"
    / "ui"
    / "color"
    / "boring_color_mixer.cc"
)
GLASS = (
    CORE
    / "chromium_src"
    / "chrome"
    / "browser"
    / "ui"
    / "views"
    / "boring"
    / "boring_glass.h"
)

WHITE, BLACK = (255, 255, 255), (0, 0, 0)
INK_LIGHT, INK_DARK = (0x1F, 0x1E, 0x1C), (0xEC, 0xEB, 0xE7)
PAPER_DARK_GREY = (0x20, 0x20, 0x1E)
PAPER_DARK_BASE = (0x17, 0x18, 0x1C)
FOOTER_LIGHT_NEUTRAL = (0xF6, 0xF5, 0xF1)
FOOTER_DARK_NEUTRAL = (0x27, 0x27, 0x25)
SURFACES = ("frame", "window", "toolbar", "field", "paper")

# Chromium's picker (theme_color_picker/customize_chrome_colors.cc): seed and
# whether its variant is kNeutral. Then eyedropper extremes.
SWATCHES = {
    "blue": ((140, 171, 228), False),
    "blue, neutral": ((140, 171, 228), True),
    "grey, neutral": ((136, 136, 136), True),
    "grayscale": ((0x80, 0x80, 0x80), True),
    "teal": ((38, 166, 154), False),
    "green": ((0, 255, 0), False),
    "sage, neutral": ((135, 186, 129), True),
    "yellow": ((250, 223, 115), False),
    "orange": ((255, 128, 0), False),
    "peach, neutral": ((252, 219, 201), True),
    "pink": ((243, 178, 190), False),
    "pink, neutral": ((243, 178, 190), True),
    "magenta": ((255, 0, 255), False),
    "lavender": ((229, 213, 252), False),
    "eyedropper navy": ((16, 32, 80), False),
    "eyedropper forest": ((10, 60, 30), False),
    "eyedropper red": ((255, 0, 0), False),
    "eyedropper near grey": ((128, 124, 120), False),
    "eyedropper black": ((0, 0, 0), False),
    "eyedropper white": ((255, 255, 255), False),
}


def lum(c):
    # ui/gfx/color_utils.cc Linearize uses 0.04045.
    def lin(v):
        v /= 255
        return v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4

    r, g, b = (lin(v) for v in c)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(a, b):
    la, lb = sorted((lum(a), lum(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def blend(fg, bg, alpha):
    return tuple(
        math.floor(f * alpha + b * (1 - alpha) + 0.5)
        for f, b in zip(fg, bg, strict=True)
    )


def from_hsl(h, s, lightness):
    return tuple(
        math.floor(v * 255 + 0.5) for v in colorsys.hls_to_rgb(h, lightness, s)
    )


def to_hsl(c):
    h, lightness, s = colorsys.rgb_to_hls(*(v / 255 for v in c))
    return h, s, lightness


def legible_on(p, c, ratio):
    for step in range(21):
        t = blend(p["ink"], c, step / 20)
        if all(contrast(t, p[s]) >= ratio for s in SURFACES):
            return t
    return p["ink"]


def tint_for(hue, base, ink, alpha, floor, min_contrast=7.0):
    c = blend(hue, base, alpha)
    while alpha > floor and contrast(ink, c) < min_contrast:
        alpha -= 0.02
        c = blend(hue, base, alpha)
    return c


def picked_palette(seed, dark, neutral):
    """boring_color_mixer.cc PickedPalette, in Python."""
    h, s, _ = to_hsl(seed)
    grey = s < 0.12
    if grey:
        sat = s
    elif dark:
        sat = min(max(s, 0.35), 0.55) if neutral else min(max(s, 0.55), 0.90)
    else:
        sat = min(max(s, 0.42), 0.58) if neutral else min(max(s, 0.72), 0.92)
    hue = from_hsl(h, sat, 0.46 if dark else 0.56)
    p = {}
    if not dark:
        p["ink"] = INK_LIGHT
        p["paper"] = WHITE if grey else tint_for(hue, WHITE, p["ink"], 0.16, 0.06, 11.0)
        p["frame"] = tint_for(hue, WHITE, p["ink"], 0.66, 0.20)
        p["window"] = tint_for(hue, WHITE, p["ink"], 0.50, 0.14)
        p["toolbar"] = tint_for(hue, WHITE, p["ink"], 0.45, 0.10)
        p["field"] = blend(hue, WHITE, 0.18)
        p["line"] = blend(p["ink"], p["toolbar"], 0.16)
        p["accent"] = (
            PALETTES["kSoftWhiteLight"]["accent"]
            if grey
            else from_hsl(h, max(sat, 0.65), 0.36)
        )
        p["muted"] = legible_on(p, (0x5D, 0x5A, 0x54), 4.5)
        p["edge"] = legible_on(p, (0x8A, 0x86, 0x7D), 3.0)
        p["tint"] = tint_for(p["accent"], p["paper"], p["ink"], 0.14, 0.06)
    else:
        p["ink"] = INK_DARK
        paper_hue = from_hsl(h, sat, 0.30)
        p["paper"] = (
            PAPER_DARK_GREY
            if grey
            else tint_for(paper_hue, PAPER_DARK_BASE, p["ink"], 0.22, 0.08, 10.0)
        )
        p["frame"] = tint_for(hue, (0x0F, 0x10, 0x13), p["ink"], 0.38, 0.18)
        p["window"] = tint_for(hue, (0x0B, 0x0C, 0x0E), p["ink"], 0.26, 0.12)
        p["toolbar"] = tint_for(hue, (0x1A, 0x1B, 0x20), p["ink"], 0.28, 0.12)
        p["field"] = tint_for(hue, (0x12, 0x13, 0x17), p["ink"], 0.18, 0.08)
        p["line"] = blend(hue, (0x34, 0x35, 0x3A), 0.30)
        p["accent"] = (
            PALETTES["kSoftWhiteDark"]["accent"]
            if grey
            else from_hsl(h, max(sat, 0.60), 0.72)
        )
        p["muted"] = legible_on(p, (0xA9, 0xA7, 0x9F), 4.5)
        p["edge"] = legible_on(p, (0x77, 0x75, 0x6D), 3.0)
        p["tint"] = tint_for(p["accent"], p["paper"], p["ink"], 0.18, 0.06)
    p["grey"] = grey
    if grey:
        p["footer"] = FOOTER_DARK_NEUTRAL if dark else FOOTER_LIGHT_NEUTRAL
    else:
        p["footer"] = blend(p["toolbar"], p["paper"], 0.45)
    hover_alpha = 0x33 if dark else 0x24
    while (
        hover_alpha > 0x18
        and contrast(p["ink"], blend(p["accent"], p["footer"], hover_alpha / 255)) < 7.0
    ):
        hover_alpha -= 0x04
    p["card_hover"] = blend(p["accent"], p["footer"], hover_alpha / 255)
    return p


def chroma(c):
    return max(c) - min(c)


def disabled_alpha(p, dark):
    """The mixer's kColorToolbarButtonIconDisabled alpha for a picked colour."""
    a = 0xA6 if dark else 0x99
    while (
        a < 0xE0
        and contrast(blend(p["ink"], p["toolbar"], a / 255), p["toolbar"]) < 3.5
    ):
        a += 0x08
    return a


def every_palette():
    for name, (seed, neutral) in SWATCHES.items():
        for dark in (False, True):
            yield (
                f"{name} {'dark' if dark else 'light'}",
                dark,
                picked_palette(seed, dark, neutral),
            )


class PickedPaletteTest(unittest.TestCase):
    def test_ink_reads_at_7_to_1_on_the_whole_top_bar(self):
        for tag, _, p in every_palette():
            for s in ("frame", "window", "toolbar", "field"):
                self.assertGreaterEqual(contrast(p["ink"], p[s]), 7.0, f"{tag} {s}")

    def test_muted_edge_and_accent_reach_their_ratios_everywhere(self):
        for tag, _, p in every_palette():
            ring = legible_on(p, p["accent"], 3.0)
            text = legible_on(p, p["accent"], 4.5)
            for s in SURFACES:
                self.assertGreaterEqual(
                    contrast(p["muted"], p[s]), 4.5, f"{tag} muted {s}"
                )
                self.assertGreaterEqual(
                    contrast(p["edge"], p[s]), 3.0, f"{tag} edge {s}"
                )
                self.assertGreaterEqual(contrast(ring, p[s]), 3.0, f"{tag} ring {s}")
                self.assertGreaterEqual(contrast(text, p[s]), 4.5, f"{tag} link {s}")
            on = WHITE if contrast(WHITE, p["accent"]) >= 4.5 else BLACK
            self.assertGreaterEqual(contrast(on, p["accent"]), 4.5, f"{tag} on accent")

    def test_back_and_forward_stay_readable_inactive_and_disabled(self):
        # kColorToolbarButtonIconInactive (ink at 0xBF light / 0xC8 dark) and
        # kColorToolbarButtonIconDisabled (from 0x99 / 0xA6, stepped up until
        # it reads at 3.5 to 1) over the toolbar.
        for tag, dark, p in every_palette():
            inactive = blend(p["ink"], p["toolbar"], (0xC8 if dark else 0xBF) / 255)
            a = disabled_alpha(p, dark)
            self.assertLess(
                a, 0xBF if not dark else 0xC8, f"{tag} disabled softer than inactive"
            )
            disabled = blend(p["ink"], p["toolbar"], a / 255)
            self.assertGreaterEqual(
                contrast(inactive, p["toolbar"]), 3.5, f"{tag} inactive"
            )
            self.assertGreaterEqual(
                contrast(disabled, p["toolbar"]), 3.5, f"{tag} disabled"
            )
        src = MIXER.read_text(encoding="utf-8")
        self.assertIn("int disabled_alpha = dark ? 0xA6 : 0x99;", src)
        self.assertIn("disabled_alpha += 0x08;", src)

    def test_orange_light_is_genuinely_orange(self):
        p = picked_palette((255, 128, 0), False, False)
        self.assertEqual(p["frame"], (249, 181, 113))
        self.assertEqual(p["toolbar"], (251, 205, 158))
        self.assertGreaterEqual(chroma(p["frame"]), 120)
        self.assertGreaterEqual(chroma(p["toolbar"]), 90)

    def test_popups_stay_solid_and_theme_tinted_with_high_contrast(self):
        for tag, dark, p in every_palette():
            if p["grey"]:
                self.assertEqual(p["paper"], PAPER_DARK_GREY if dark else WHITE, tag)
            else:
                self.assertGreater(chroma(p["paper"]), 0, tag)
            self.assertGreaterEqual(
                contrast(p["ink"], p["paper"]),
                10.0 if dark else 11.0,
                f"{tag} ink/paper",
            )
            self.assertGreaterEqual(
                contrast(p["muted"], p["paper"]),
                4.8 if dark else 5.0,
                f"{tag} muted/paper",
            )
            self.assertGreaterEqual(
                contrast(p["ink"], p["footer"]), 8.0, f"{tag} ink/footer"
            )
            self.assertGreaterEqual(
                contrast(p["ink"], p["tint"]), 7.0, f"{tag} ink/tint"
            )
            self.assertGreaterEqual(
                contrast(p["ink"], p["card_hover"]), 7.0, f"{tag} ink/card_hover"
            )
        # Pin flagship cohesive popup tones (100% solid opaque).
        orange_l = picked_palette((255, 128, 0), False, False)
        orange_d = picked_palette((255, 128, 0), True, False)
        teal_d = picked_palette((38, 166, 154), True, False)
        self.assertEqual(orange_l["paper"], (0xFE, 0xED, 0xDD))
        self.assertEqual(orange_l["footer"], (0xFD, 0xDF, 0xC1))
        self.assertEqual(orange_d["paper"], (0x32, 0x24, 0x18))
        self.assertEqual(orange_d["footer"], (0x40, 0x2B, 0x19))
        self.assertEqual(teal_d["paper"], (0x18, 0x2E, 0x2F))
        self.assertEqual(teal_d["footer"], (0x1B, 0x3A, 0x3B))
        # All solid popup tokens in the mixer stay SK_AlphaOPAQUE (never alpha-tinted).
        src = MIXER.read_text(encoding="utf-8")
        for line in (
            "mixer[ui::kColorBubbleBackground] = {p.paper};",
            "mixer[ui::kColorBubbleBorder] = {bubble_border};",
            "mixer[ui::kColorBubbleFooterBackground] = {popup_footer};",
            "mixer[ui::kColorBubbleFooterBorder] = {bubble_footer_border};",
            "mixer[ui::kColorDialogBackground] = {p.paper};",
            "mixer[ui::kColorMenuBackground] = {p.paper};",
            "mixer[kColorAppMenuToolsAndActionsBackground] = {popup_footer};",
            "mixer[kColorExtensionsMenuContainerBackground] = {popup_footer};",
        ):
            self.assertIn(line, src)
        self.assertIn("{hsl.h, saturation, 0.30}, SK_AlphaOPAQUE", src)

    def test_the_bar_is_coloured_and_the_band_deeper_than_the_toolbar(self):
        for tag, dark, p in every_palette():
            if p["grey"]:
                continue
            self.assertGreaterEqual(chroma(p["frame"]), 22, tag)
            if not dark:
                self.assertGreaterEqual(chroma(p["frame"]), chroma(p["toolbar"]), tag)
                self.assertLess(lum(p["frame"]), lum(p["toolbar"]), tag)

    def test_grey_stays_neutral_with_soft_whites_accent(self):
        for tag, dark, p in every_palette():
            if not p["grey"]:
                continue
            self.assertLess(chroma(p["frame"]), 22, tag)
            look = PALETTES["kSoftWhiteDark" if dark else "kSoftWhiteLight"]
            self.assertEqual(p["accent"], look["accent"], tag)

    def test_grayscale_seed_is_clean_monochrome_in_light_and_dark(self):
        # theme_service.cc keys Grayscale (2nd circle) as #808080 at kNeutral.
        for dark in (False, True):
            p = picked_palette((0x80, 0x80, 0x80), dark, True)
            self.assertTrue(p["grey"])
            self.assertLess(chroma(p["frame"]), 22)
            for s in ("frame", "window", "toolbar", "field"):
                self.assertGreaterEqual(contrast(p["ink"], p[s]), 7.0)
            for s in SURFACES:
                self.assertGreaterEqual(contrast(p["muted"], p[s]), 4.5)
                self.assertGreaterEqual(contrast(p["edge"], p[s]), 3.0)
            a = disabled_alpha(p, dark)
            disabled = blend(p["ink"], p["toolbar"], a / 255)
            self.assertGreaterEqual(contrast(disabled, p["toolbar"]), 3.5)

    def test_dusk_does_not_force_dark_on_picked_or_grey(self):
        src = MIXER.read_text(encoding="utf-8")
        self.assertLess(
            src.index("const bool picked = UsingPickedColour(key);"),
            src.index("const bool dark ="),
        )
        self.assertIn(
            "(!picked && GetLook(key) == ui::ColorProviderKey::BoringLook::kDusk)",
            src,
        )

    def test_the_mixer_says_what_this_mirrors(self):
        src = MIXER.read_text(encoding="utf-8")
        body = re.search(r"Palette PickedPalette\(.*?\n\}", src, re.S).group(0)
        for needle in (
            "const bool grey = hsl.s < 0.12;",
            "std::clamp(hsl.s, 0.35, 0.55)",
            "std::clamp(hsl.s, 0.55, 0.90)",
            "std::clamp(hsl.s, 0.42, 0.58)",
            "std::clamp(hsl.s, 0.72, 0.92)",
            "dark ? 0.46 : 0.56",
            "TintFor(hue, SK_ColorWHITE, p.ink, 0.66f, 0.20f)",
            "TintFor(hue, SK_ColorWHITE, p.ink, 0.50f, 0.14f)",
            "TintFor(hue, SK_ColorWHITE, p.ink, 0.45f, 0.10f)",
            "AlphaBlend(hue, SK_ColorWHITE, 0.18f)",
            "AlphaBlend(p.ink, p.toolbar, 0.16f)",
            "SkColorSetRGB(0x0f, 0x10, 0x13), p.ink, 0.38f, 0.18f)",
            "SkColorSetRGB(0x0b, 0x0c, 0x0e), p.ink, 0.26f, 0.12f)",
            "SkColorSetRGB(0x1a, 0x1b, 0x20), p.ink, 0.28f, 0.12f)",
            "SkColorSetRGB(0x12, 0x13, 0x17), p.ink, 0.18f, 0.08f)",
            "AlphaBlend(hue, SkColorSetRGB(0x34, 0x35, 0x3a), 0.30f)",
            "{hsl.h, std::max(saturation, 0.65), 0.36}",
            "{hsl.h, std::max(saturation, 0.60), 0.72}",
            "TintFor(hue, SK_ColorWHITE, p.ink, 0.16f, 0.06f, 11.0f)",
            "TintFor(paper_hue, SkColorSetRGB(0x17, 0x18, 0x1c), p.ink,",
            "0.22f, 0.08f, 10.0f)",
            "TintFor(p.accent, p.paper, p.ink, 0.14f, 0.06f)",
            "TintFor(p.accent, p.paper, p.ink, 0.18f, 0.06f)",
        ):
            self.assertIn(needle, body)
        self.assertIn("color_utils::GetContrastRatio(ink, c) < min_contrast", src)
        self.assertIn("float min_contrast = 7.0f", src)


class ColouredGlassTest(unittest.TestCase):
    def test_every_look_keeps_its_old_glass(self):
        # IsChromaticGlassColor's line (22) sits above every Look's band.
        for name, p in PALETTES.items():
            self.assertLess(chroma(p["frame"]), 22, name)

    def test_the_chroma_line_and_the_alphas(self):
        src = GLASS.read_text(encoding="utf-8")
        self.assertIn("return std::max({r, g, b}) - std::min({r, g, b}) >= 22;", src)
        frame = re.search(r"inline uint8_t GlassFrameAlpha\(.*?\n\}", src, re.S).group(
            0
        )
        self.assertIn("return dark ? 0x70 : 0x94;", frame)
        self.assertIn("return dark ? 0x42 : 0x38;", frame)
        toolbar = re.search(
            r"inline uint8_t GlassToolbarAlpha\(.*?\n\}", src, re.S
        ).group(0)
        self.assertIn("return dark ? 0x82 : 0x9E;", toolbar)
        self.assertIn("return dark ? 0x6E : 0x66;", toolbar)
        shelf = re.search(r"inline SkColor GlassShelfColor\(.*?\n\}", src, re.S).group(
            0
        )
        self.assertIn("dark ? 0x6E : 0x90", shelf)
        self.assertIn("dark ? 0x52 : 0x4A", shelf)
        # The Omnibox dropdown scrim is untouched.
        self.assertIn("return SkColorSetA(base, 0xE0);", src)

    def test_the_toolbar_and_the_open_tab_take_the_same_glass(self):
        # The layout's toolbar opacity and the tab's GlassToolbarColor both
        # read GlassToolbarAlpha from the window's colours.
        src = GLASS.read_text(encoding="utf-8")
        opacity = re.search(
            r"inline float GlassToolbarOpacity\(const ui::ColorProvider\* color_provider\) \{.*?\n\}",
            src,
            re.S,
        ).group(0)
        self.assertIn("IsChromaticGlassSurface(color_provider)", opacity)
        colour = re.search(
            r"inline SkColor GlassToolbarColor\(.*?\n\}", src, re.S
        ).group(0)
        self.assertIn(
            "GlassToolbarAlpha(dark, IsChromaticGlassSurface(color_provider))", colour
        )
        patch = newest_set.patch("cui-glass-native.patch").read_text(encoding="utf-8")
        self.assertEqual(patch.count("boring_ui::GlassFrameOpacity(boring_colors)"), 2)
        self.assertEqual(
            patch.count("boring_ui::GlassToolbarOpacity(boring_colors)"), 2
        )
        self.assertNotIn("boring_dark", patch)


if __name__ == "__main__":
    unittest.main()
