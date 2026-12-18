// Copyright 2026 boring. BSD style license.

#include "chrome/browser/ui/color/boring_color_mixer.h"

#include <algorithm>
#include <string>

#include "base/command_line.h"
#include "chrome/browser/ui/color/chrome_color_id.h"
#include "ui/color/color_id.h"
#include "ui/color/color_mixer.h"
#include "ui/color/color_recipe.h"
#include "ui/gfx/color_utils.h"

namespace {

// A scheme is a palette for light and one for dark, following the system
// light/dark setting. The Look in Settings, Appearance picks Soft white
// (the default), Slate or Dusk. Slate is the Cool palette we shipped
// before. The Beige and Green schemes of release 2 are retired (ledger
// 61), and no stored colour of theirs picks a palette. A colour picked in
// Customize profile, Pick a theme color (a swatch or the eyedropper) tints
// the window with a palette worked out from it (PickedPalette below).
//
// The top of the window is built from three tones: the frame band behind
// the tabs, the toolbar, and the open tab, which is the toolbar's own
// colour so the two read as one piece (the tab is a folder tab joined to
// the bar). The address bar is a field a little off that surface.
struct Palette {
  SkColor window;   // A window that is not the one in front.
  SkColor frame;    // The band behind the tabs.
  SkColor toolbar;  // The toolbar and the open tab, one surface.
  SkColor field;    // The address bar.
  SkColor paper;    // Popovers, dialogs and result lists.
  SkColor ink;      // Text and icons.
  SkColor muted;    // Text and icons that are not the point.
  SkColor line;     // Edges and separators.
  SkColor accent;   // The one colour with a job: focus and selection.
  SkColor tint;     // A wash of the accent, behind accented things.
  SkColor edge;     // Fields, outline buttons and off switches: 3 to 1.
};

// Soft white, the default Look, and its neutral charcoal for dark: the
// two TOKENS rows in design/v12-compiled/canvas-source/Window.dc.html,
// value for value. frame is the design's frame, toolbar its bar, field
// its field, paper its pop, ink its ink, muted its ink2, line its line,
// edge its edge, and the accent its default accent. The design washes
// nothing in the accent (selection is its neutral sel), so tint is sel.
// It draws no window that is not in front, so window is the frame.
constexpr Palette kSoftWhiteLight = {
    SkColorSetRGB(0xec, 0xea, 0xe6), SkColorSetRGB(0xec, 0xea, 0xe6),
    SK_ColorWHITE,                   SkColorSetRGB(0xf4, 0xf3, 0xef),
    SK_ColorWHITE,                   SkColorSetRGB(0x1f, 0x1e, 0x1c),
    SkColorSetRGB(0x5d, 0x5a, 0x54), SkColorSetRGB(0xe2, 0xdf, 0xd9),
    SkColorSetRGB(0x4f, 0x46, 0xe5), SkColorSetRGB(0xf0, 0xee, 0xea),
    SkColorSetRGB(0x8a, 0x86, 0x7d)};

constexpr Palette kSoftWhiteDark = {
    SkColorSetRGB(0x11, 0x11, 0x10), SkColorSetRGB(0x11, 0x11, 0x10),
    SkColorSetRGB(0x1c, 0x1c, 0x1a), SkColorSetRGB(0x12, 0x12, 0x11),
    SkColorSetRGB(0x20, 0x20, 0x1e), SkColorSetRGB(0xec, 0xeb, 0xe7),
    SkColorSetRGB(0xa9, 0xa7, 0x9f), SkColorSetRGB(0x2d, 0x2d, 0x2a),
    SkColorSetRGB(0x9b, 0x98, 0xff), SkColorSetRGB(0x29, 0x29, 0x27),
    SkColorSetRGB(0x77, 0x75, 0x6d)};

// The palettes below had no edge colour of their own; their edge is
// their line, so they look as they did.

constexpr Palette kCoolLight = {
    SkColorSetRGB(0xdc, 0xde, 0xe8), SkColorSetRGB(0xd3, 0xd6, 0xe3),
    SK_ColorWHITE,                   SkColorSetRGB(0xee, 0xf0, 0xf6),
    SK_ColorWHITE,                   SkColorSetRGB(0x23, 0x24, 0x2e),
    SkColorSetRGB(0x50, 0x52, 0x65), SkColorSetRGB(0xd9, 0xdb, 0xe6),
    SkColorSetRGB(0x4f, 0x46, 0xe5), SkColorSetRGB(0xe6, 0xe5, 0xfb),
    SkColorSetRGB(0xd9, 0xdb, 0xe6)};

constexpr Palette kCoolDark = {
    SkColorSetRGB(0x07, 0x08, 0x0b), SkColorSetRGB(0x0a, 0x0b, 0x0f),
    SkColorSetRGB(0x1d, 0x1e, 0x28), SkColorSetRGB(0x0f, 0x10, 0x15),
    SkColorSetRGB(0x1d, 0x1e, 0x28), SkColorSetRGB(0xdc, 0xdd, 0xe6),
    SkColorSetRGB(0xa0, 0xa2, 0xb4), SkColorSetRGB(0x2c, 0x2d, 0x3a),
    SkColorSetRGB(0x9d, 0x9a, 0xff), SkColorSetRGB(0x2a, 0x29, 0x50),
    SkColorSetRGB(0x2c, 0x2d, 0x3a)};

// Dusk, the deep blue grey Look, and always dark. The design gives Dusk
// only its swatch in Settings (canvas-source/PageSettings.dc.html): the
// frame band, the bar and the field are those. The rest is a token row in
// the charcoal row's shape, worked out to sit with them (ink, ink2 as
// muted, line, edge, pop as paper, sel as tint, the design's dark accent):
// every text pair at 4.5 to 1 and the edge at 3 to 1 or better (the table
// is in .workflow/scratch/compiled/fix-look/progress.md). As in Soft white,
// window is the frame and nothing washes in the accent.
constexpr Palette kDuskDark = {
    SkColorSetRGB(0x0f, 0x10, 0x17), SkColorSetRGB(0x0f, 0x10, 0x17),
    SkColorSetRGB(0x1b, 0x1d, 0x2b), SkColorSetRGB(0x26, 0x28, 0x38),
    SkColorSetRGB(0x1f, 0x22, 0x32), SkColorSetRGB(0xe6, 0xe7, 0xf0),
    SkColorSetRGB(0xa7, 0xaa, 0xc2), SkColorSetRGB(0x30, 0x33, 0x47),
    SkColorSetRGB(0x9b, 0x98, 0xff), SkColorSetRGB(0x28, 0x2b, 0x3c),
    SkColorSetRGB(0x7c, 0x80, 0x9c)};

// Our seed, the registered default of Chromium's user colour
// (frame-color.patch). theme_service.cc keys every window of a profile
// with no store theme and no picked colour with it (cui-colours.patch,
// ledger 61), so this check holds for every such window. It fails for a
// store, autogenerated or policy theme, which keep their own colours, for
// incognito and windows with no profile, which keep Chromium's, and for a
// picked colour (UsingPickedColour below).
constexpr SkColor kCoolSeed = SkColorSetRGB(0x4f, 0x46, 0xe5);

bool UsingOurTheme(const ui::ColorProviderKey& key) {
  return !key.custom_theme &&
         key.user_color_source ==
             ui::ColorProviderKey::UserColorSource::kAccent &&
         key.user_color == kCoolSeed;
}

// A colour picked in Customize profile, Pick a theme color (a swatch or the
// eyedropper): theme_service.cc keys it in place of our seed when the
// profile has no store, autogenerated or policy theme (cui-colours.patch).
// A store theme, incognito (grey) and a window with no profile fail this as
// they fail UsingOurTheme, and keep their own colours.
bool UsingPickedColour(const ui::ColorProviderKey& key) {
  return !key.custom_theme &&
         key.user_color_source ==
             ui::ColorProviderKey::UserColorSource::kAccent &&
         key.user_color.has_value() && !UsingOurTheme(key);
}

// Moves `c` toward the ink in 5% steps until it reaches `ratio` on every
// surface the chrome draws it on. The ink is past 7 to 1 on all of them
// (PickedPalette makes sure), so this always ends.
SkColor LegibleOn(const Palette& p, SkColor c, float ratio) {
  for (int step = 0; step <= 20; ++step) {
    const SkColor t = color_utils::AlphaBlend(p.ink, c, step / 20.0f);
    if (color_utils::GetContrastRatio(t, p.frame) >= ratio &&
        color_utils::GetContrastRatio(t, p.window) >= ratio &&
        color_utils::GetContrastRatio(t, p.toolbar) >= ratio &&
        color_utils::GetContrastRatio(t, p.field) >= ratio &&
        color_utils::GetContrastRatio(t, p.paper) >= ratio) {
      return t;
    }
  }
  return p.ink;
}

// `alpha` of `hue` over `base`, stepped back toward the base 2% at a time
// until the ink reads at `min_contrast` to 1 on it (no further than `floor`).
SkColor TintFor(SkColor hue,
                SkColor base,
                SkColor ink,
                float alpha,
                float floor,
                float min_contrast = 7.0f) {
  SkColor c = color_utils::AlphaBlend(hue, base, alpha);
  while (alpha > floor &&
         color_utils::GetContrastRatio(ink, c) < min_contrast) {
    alpha -= 0.02f;
    c = color_utils::AlphaBlend(hue, base, alpha);
  }
  return c;
}

// The palette for a picked colour, in the shape of Soft white's. The seed's
// hue is held at a steady saturation and lightness, so a deep navy and a
// pale peach both give a clear, clean tint and never mud: in light 72 to
// 92% saturation (42 to 58% for the picker's neutral variants) at 56%
// lightness, in dark 55 to 90% (35 to 55%) at 46%. A seed with almost no
// colour (under 12%, grey from the eyedropper) stays grey and takes Soft
// white's accent.
//
// Light, over white, rich enough to read as the colour through the glass:
// the band behind the tabs 66% of the hue, a window not in front 50%, the
// toolbar, open tab and bookmarks bar 45%, the address bar 18%; the
// hairline is 16% of the ink over the toolbar; paper for chromatic seeds is
// 16% of the hue over white (100% solid opaque, stepped back if needed for
// 11 to 1 ink contrast), while grey stays pure white; the ink is Soft
// white's.
// Dark: the band 38% over #0f1013, a window not in front 26% over #0b0c0e,
// the toolbar 28% over #1a1b20, the address bar 18% over #121317, the
// hairline 30% over #34353a; paper for chromatic seeds is 22% of a deeper
// 30%-lightness hue over #17181c (100% solid opaque, stepped back if needed
// for 10 to 1 ink contrast), while grey stays solid #20201e; the ink is
// Soft white's.
// Each top-bar surface steps back toward its base until the ink reads at
// 7 to 1. The accent is the hue, saturated, at 36% lightness in light and
// lifted to 72% in dark; its hover/selection wash is 14% (light) or 18%
// (dark) over paper, stepped back if needed for 7 to 1 ink contrast. Muted
// text and the edge start at Soft white's and move toward the ink until
// they reach 4.5 and 3 to 1 on every surface. The worked table for every
// swatch is in test_picked_colour.py.
Palette PickedPalette(const ui::ColorProviderKey& key, bool dark) {
  color_utils::HSL hsl;
  color_utils::SkColorToHSL(*key.user_color, &hsl);
  const bool grey = hsl.s < 0.12;
  const bool neutral =
      key.scheme_variant == ui::ColorProviderKey::SchemeVariant::kNeutral;
  double saturation = hsl.s;
  if (!grey && dark) {
    saturation = neutral ? std::clamp(hsl.s, 0.35, 0.55)
                         : std::clamp(hsl.s, 0.55, 0.90);
  } else if (!grey) {
    saturation = neutral ? std::clamp(hsl.s, 0.42, 0.58)
                         : std::clamp(hsl.s, 0.72, 0.92);
  }
  const SkColor hue = color_utils::HSLToSkColor(
      {hsl.h, saturation, dark ? 0.46 : 0.56}, SK_AlphaOPAQUE);
  Palette p = {};
  if (!dark) {
    p.ink = SkColorSetRGB(0x1f, 0x1e, 0x1c);
    p.paper = grey ? SK_ColorWHITE
                   : TintFor(hue, SK_ColorWHITE, p.ink, 0.16f, 0.06f, 11.0f);
    p.frame = TintFor(hue, SK_ColorWHITE, p.ink, 0.66f, 0.20f);
    p.window = TintFor(hue, SK_ColorWHITE, p.ink, 0.50f, 0.14f);
    p.toolbar = TintFor(hue, SK_ColorWHITE, p.ink, 0.45f, 0.10f);
    p.field = color_utils::AlphaBlend(hue, SK_ColorWHITE, 0.18f);
    p.line = color_utils::AlphaBlend(p.ink, p.toolbar, 0.16f);
    p.accent = grey ? kSoftWhiteLight.accent
                    : color_utils::HSLToSkColor(
                          {hsl.h, std::max(saturation, 0.65), 0.36},
                          SK_AlphaOPAQUE);
    p.muted = LegibleOn(p, SkColorSetRGB(0x5d, 0x5a, 0x54), 4.5f);
    p.edge = LegibleOn(p, SkColorSetRGB(0x8a, 0x86, 0x7d), 3.0f);
    p.tint = TintFor(p.accent, p.paper, p.ink, 0.14f, 0.06f);
    return p;
  }
  p.ink = SkColorSetRGB(0xec, 0xeb, 0xe7);
  const SkColor paper_hue = color_utils::HSLToSkColor(
      {hsl.h, saturation, 0.30}, SK_AlphaOPAQUE);
  p.paper = grey ? SkColorSetRGB(0x20, 0x20, 0x1e)
                 : TintFor(paper_hue, SkColorSetRGB(0x17, 0x18, 0x1c), p.ink,
                           0.22f, 0.08f, 10.0f);
  p.frame = TintFor(hue, SkColorSetRGB(0x0f, 0x10, 0x13), p.ink, 0.38f, 0.18f);
  p.window = TintFor(hue, SkColorSetRGB(0x0b, 0x0c, 0x0e), p.ink, 0.26f, 0.12f);
  p.toolbar =
      TintFor(hue, SkColorSetRGB(0x1a, 0x1b, 0x20), p.ink, 0.28f, 0.12f);
  p.field = TintFor(hue, SkColorSetRGB(0x12, 0x13, 0x17), p.ink, 0.18f, 0.08f);
  p.line = color_utils::AlphaBlend(hue, SkColorSetRGB(0x34, 0x35, 0x3a), 0.30f);
  p.accent = grey ? kSoftWhiteDark.accent
                  : color_utils::HSLToSkColor(
                        {hsl.h, std::max(saturation, 0.60), 0.72},
                        SK_AlphaOPAQUE);
  p.muted = LegibleOn(p, SkColorSetRGB(0xa9, 0xa7, 0x9f), 4.5f);
  p.edge = LegibleOn(p, SkColorSetRGB(0x77, 0x75, 0x6d), 3.0f);
  p.tint = TintFor(p.accent, p.paper, p.ink, 0.18f, 0.06f);
  return p;
}

// The Look picked in Settings, Appearance: the profile pref
// boring.appearance.look, which theme_service.cc puts in the key
// (patches/157/cui-colours.patch), so a new Look repaints at once. Or
// --boring-scheme=soft_white, slate or dusk, for the smokes and capture
// tools: a launch switch, never stored, so no profile reaches it.
ui::ColorProviderKey::BoringLook GetLook(const ui::ColorProviderKey& key) {
  using Look = ui::ColorProviderKey::BoringLook;
  const std::string scheme =
      base::CommandLine::ForCurrentProcess()->GetSwitchValueASCII(
          "boring-scheme");
  if (scheme == "soft_white") {
    return Look::kSoftWhite;
  }
  if (scheme == "slate") {
    return Look::kSlate;
  }
  if (scheme == "dusk") {
    return Look::kDusk;
  }
  return key.boring_look;
}

const Palette& LookPalette(const ui::ColorProviderKey& key, bool dark) {
  switch (GetLook(key)) {
    case ui::ColorProviderKey::BoringLook::kSlate:
      return dark ? kCoolDark : kCoolLight;
    case ui::ColorProviderKey::BoringLook::kDusk:
      return kDuskDark;
    case ui::ColorProviderKey::BoringLook::kSoftWhite:
      break;
  }
  return dark ? kSoftWhiteDark : kSoftWhiteLight;
}

// The accent picked in Settings, Appearance: the profile pref
// boring.appearance.accent, which theme_service.cc checks and puts in the
// key (patches/157/cui-colours.patch), so a new accent repaints at once.
// The default is the indigo Soft white and Slate are drawn with; it, or no
// valid value at all, leaves every palette exactly as it is, the Look's
// own accent lifted in dark. Any other colour replaces the accent and its
// wash under every Look; the surfaces, ink, line and edge stay the Look's.
constexpr SkColor kDefaultAccent = SkColorSetRGB(0x4f, 0x46, 0xe5);

bool HasCustomAccent(const ui::ColorProviderKey& key) {
  return key.boring_accent && *key.boring_accent != kDefaultAccent;
}

// The Look's palette with a custom accent in place. Soft white and Dusk
// wash nothing in the accent (their tint is the neutral sel); the other
// palettes wash it about 11% over the toolbar in light and 18% in dark,
// as Slate's own tint is made.
Palette WithAccent(const Palette& look,
                   const ui::ColorProviderKey& key,
                   bool dark) {
  Palette p = look;
  if (!HasCustomAccent(key)) {
    return p;
  }
  p.accent = *key.boring_accent;
  if (&look != &kSoftWhiteLight && &look != &kSoftWhiteDark &&
      &look != &kDuskDark) {
    p.tint = color_utils::AlphaBlend(p.accent, p.toolbar, dark ? 0.18f : 0.11f);
  }
  return p;
}

// Text and icons drawn on the accent: buttons, selected text. The palettes'
// own pairs are as drawn. On a custom accent or a picked colour's, white
// when it reaches 4.5 to 1; when it does not, the accent is light enough
// (relative luminance past 0.18) that black reaches more than 4.6 to 1.
SkColor OnAccent(const Palette& p, const ui::ColorProviderKey& key, bool dark) {
  if (!HasCustomAccent(key) && !UsingPickedColour(key)) {
    return dark ? p.window : SK_ColorWHITE;
  }
  return color_utils::GetContrastRatio(SK_ColorWHITE, p.accent) >= 4.5f
             ? SK_ColorWHITE
             : SK_ColorBLACK;
}

// The accent where it is drawn on a surface rather than filled: focus
// rings and accented icons need 3 to 1, links 4.5 to 1, on the frame,
// toolbar, field and paper. A custom accent (or a picked colour's) that
// falls short is moved toward the ink in 5% steps until it gets there; the
// person's own colour still fills buttons, switches that are on and
// selections. The ink is past 4.5 to 1 on every surface (test_palettes.py),
// so this always ends.
SkColor AccentOnSurfaces(const Palette& p,
                         const ui::ColorProviderKey& key,
                         float ratio) {
  if (!HasCustomAccent(key) && !UsingPickedColour(key)) {
    return p.accent;
  }
  for (int step = 0; step < 20; ++step) {
    const SkColor c = color_utils::AlphaBlend(p.ink, p.accent, step / 20.0f);
    if (color_utils::GetContrastRatio(c, p.frame) >= ratio &&
        color_utils::GetContrastRatio(c, p.toolbar) >= ratio &&
        color_utils::GetContrastRatio(c, p.field) >= ratio &&
        color_utils::GetContrastRatio(c, p.paper) >= ratio) {
      return c;
    }
  }
  return p.ink;
}

}  // namespace

void AddBoringColorMixer(ui::ColorProvider* provider,
                         const ui::ColorProviderKey& key) {
  // The edge id has a colour under every theme: with Chromium's own
  // colours it is their neutral outline. The outline button's border is a
  // tone of the theme's colour, a blue in private windows, which are grey.
  // The ok id is the accent there, as the shield was before.
  ui::ColorMixer& ids = provider->AddMixer();
  ids[kColorBoringEdge] = {ui::kColorSysOutline};
  ids[kColorBoringOk] = {ui::kColorSysPrimary};
  // boring: cui-passport
  // The Passport's chip and pop-up (screens C04, C05, C12): the warn and
  // bad tones and the solid button from the TOKENS rows, the same in every
  // Look and under any theme, since they say something. Its lines and
  // footer follow whatever the separators and bubble footers are.
  {
    const bool passport_dark =
        key.color_mode == ui::ColorProviderKey::ColorMode::kDark;
    auto tone = [passport_dark](SkColor light, SkColor dark) {
      return passport_dark ? dark : light;
    };
    ids[kColorBoringPassportWarnText] = {
        tone(SkColorSetRGB(0x7a, 0x4a, 0x00), SkColorSetRGB(0xf0, 0xc3, 0x6a))};
    ids[kColorBoringPassportWarnTint] = {
        tone(SkColorSetRGB(0xfb, 0xef, 0xd2), SkColorSetRGB(0x37, 0x2d, 0x14))};
    ids[kColorBoringPassportWarnLine] = {
        tone(SkColorSetRGB(0xec, 0xd9, 0xa8), SkColorSetRGB(0x5a, 0x4a, 0x1e))};
    ids[kColorBoringPassportWarnDot] = {
        tone(SkColorSetRGB(0xc7, 0x77, 0x00), SkColorSetRGB(0xe0, 0xa0, 0x30))};
    ids[kColorBoringPassportBad] = {
        tone(SkColorSetRGB(0xa3, 0x27, 0x1c), SkColorSetRGB(0xff, 0x9a, 0x8f))};
    ids[kColorBoringPassportBadTint] = {
        tone(SkColorSetRGB(0xfb, 0xe6, 0xe3), SkColorSetRGB(0x3b, 0x1c, 0x1a))};
    ids[kColorBoringPassportSolid] = {
        tone(SkColorSetRGB(0x1a, 0x1c, 0x22), SkColorSetRGB(0xe8, 0xe9, 0xed))};
    ids[kColorBoringPassportSolidText] = {
        tone(SkColorSetRGB(0xff, 0xff, 0xff), SkColorSetRGB(0x14, 0x15, 0x1a))};
    ids[kColorBoringPassportLine] = {ui::kColorSeparator};
    ids[kColorBoringPassportFooter] = {ui::kColorBubbleFooterBackground};
  }
  // boring: end cui-passport
  // boring: cui-shelf
  // The Shelf's colours under any theme: Chromium's own side panel tones.
  // Under our theme they are the TOKENS rows (below).
  ids[kColorBoringShelfBackground] = {kColorSidePanelBackground};
  ids[kColorBoringShelfEdge] = {ui::kColorSeparator};
  ids[kColorBoringShelfHeading] = {ui::kColorSecondaryForeground};
  ids[kColorBoringShelfText] = {ui::kColorPrimaryForeground};
  ids[kColorBoringShelfTile] = {kColorSidePanelContentBackground};
  ids[kColorBoringShelfTileRing] = {ui::kColorSeparator};
  ids[kColorBoringShelfRowHover] = {ui::kColorMenuItemBackgroundHighlighted};
  ids[kColorBoringShelfToggleOn] = {ui::kColorSeparator};
  // boring: end cui-shelf
  // boring: cui-sidetabs
  // The ring of the New tab row in the side tabs list, under any theme.
  ids[kColorBoringSideNewTabRing] = {ui::kColorSeparator};
  // boring: end cui-sidetabs
  if (!UsingOurTheme(key) && !UsingPickedColour(key)) {
    return;
  }
  // A colour picked in Customize profile (or grey) draws its own palette in
  // place of the Look's; it is none of the Look palettes below, so the pieces
  // that take a Look's own values (the page, the Shelf) work theirs out from
  // it.
  const bool picked = UsingPickedColour(key);
  // Dusk is always dark when it is the active Look. With the Look picked in
  // Settings, theme_service.cc already puts dark in the key
  // (cui-colours.patch); this covers --boring-scheme=dusk too, while letting
  // a picked colour or grey follow Light or dark.
  const bool dark =
      key.color_mode == ui::ColorProviderKey::ColorMode::kDark ||
      (!picked && GetLook(key) == ui::ColorProviderKey::BoringLook::kDusk);
  const Palette picked_palette = picked ? PickedPalette(key, dark) : Palette{};
  const Palette& look = picked ? picked_palette : LookPalette(key, dark);
  // The accent from Settings, Appearance, over the Look's palette.
  const Palette p = WithAccent(look, key, dark);
  const SkColor on_accent = OnAccent(p, key, dark);
  const SkColor accent_ring = AccentOnSurfaces(p, key, 3.0f);
  const SkColor accent_text = AccentOnSurfaces(p, key, 4.5f);
  ui::ColorMixer& mixer = provider->AddMixer();
  // The mock's hover wash: 7% of the ink in light, 9% in dark.
  const float hover_wash = dark ? 0.09f : 0.07f;

  // The band behind the tabs is its own tone. The toolbar and the open
  // tab are one surface below it, so the open tab reads as joined to the
  // bar. A window that is not in front steps back a little.
  mixer[ui::kColorFrameActive] = {p.frame};
  mixer[ui::kColorFrameInactive] = {p.window};
  mixer[kColorToolbar] = {p.toolbar};
  mixer[kColorToolbarContentAreaSeparator] = {p.line};
  mixer[kColorToolbarTopSeparatorFrameActive] = {SK_ColorTRANSPARENT};
  mixer[kColorToolbarTopSeparatorFrameInactive] = {SK_ColorTRANSPARENT};

  // Tabs. The open tab is the toolbar's own colour, with an accent line
  // along its bottom edge painted by the tab itself. The rest have no
  // background of their own and sit on the band as just their titles.
  mixer[kColorTabBackgroundActiveFrameActive] = {p.toolbar};
  mixer[kColorTabBackgroundActiveFrameInactive] = {p.toolbar};
  mixer[kColorTabBackgroundInactiveFrameActive] = {p.frame};
  mixer[kColorTabBackgroundInactiveFrameInactive] = {p.window};
  mixer[kColorTabForegroundActiveFrameActive] = {p.ink};
  mixer[kColorTabForegroundActiveFrameInactive] = {p.muted};
  mixer[kColorTabForegroundInactiveFrameActive] = {p.muted};
  mixer[kColorTabForegroundInactiveFrameInactive] = {p.muted};
  // A tab you hover is a soft neutral wash of the ink on the band, as in the
  // approved mock, not the tinted colour Chromium derives from the seed.
  // Tabs picked together (ctrl-click) take a wash of the accent.
  mixer[kColorTabBackgroundInactiveHoverFrameActive] = {
      color_utils::AlphaBlend(p.ink, p.frame, hover_wash)};
  mixer[kColorTabBackgroundInactiveHoverFrameInactive] = {
      color_utils::AlphaBlend(p.ink, p.window, hover_wash)};
  mixer[kColorTabBackgroundSelectedFrameActive] = {
      color_utils::AlphaBlend(p.accent, p.frame, 0.22f)};
  mixer[kColorTabBackgroundSelectedFrameInactive] = {
      color_utils::AlphaBlend(p.accent, p.window, 0.22f)};
  mixer[kColorTabBackgroundSelectedHoverFrameActive] = {
      color_utils::AlphaBlend(p.accent, p.frame, 0.33f)};
  mixer[kColorTabBackgroundSelectedHoverFrameInactive] = {
      color_utils::AlphaBlend(p.accent, p.window, 0.33f)};
  mixer[kColorTabStrokeFrameActive] = {p.line};
  mixer[kColorTabStrokeFrameInactive] = {p.line};
  mixer[kColorTabDividerFrameActive] = {p.line};
  mixer[kColorTabDividerFrameInactive] = {p.line};
  // The side tab strip's buttons (new tab, tab search) are filled from
  // Chromium's header container, which comes from the seed colour and so
  // stays indigo under another accent. A wash of the accent instead. The
  // narrow list's plus is in the quiet ink, as the wide list's New tab row.
  // Soft translucent ink wash keeps the top-tabs "+" circle subtle and
  // glass-native instead of a heavy opaque disk over Desktop Acrylic.
  mixer[kColorNewTabButtonCRBackgroundFrameActive] = {
      SkColorSetA(p.ink, dark ? 0x16 : 0x0F)};
  mixer[kColorNewTabButtonCRBackgroundFrameInactive] = {
      SkColorSetA(p.ink, dark ? 0x10 : 0x0A)};
  mixer[kColorTabSearchButtonCRForegroundFrameActive] = {p.muted};
  mixer[kColorTabSearchButtonCRForegroundFrameInactive] = {p.muted};

  // Toolbar controls.
  mixer[kColorToolbarText] = {p.ink};
  mixer[kColorToolbarButtonIcon] = {p.ink};
  // Translucent ink (78% dark, 75% light) keeps inactive icons and labels
  // clearly legible over live Desktop Acrylic without flattening into muddy
  // mid-grey.
  mixer[kColorToolbarButtonIconInactive] = {
      SkColorSetA(p.ink, dark ? 0xC8 : 0xBF)};
  // As in the mock, a button you hover or press gets a wash of the ink
  // behind it and its icon turns accent; pressing deepens the wash to
  // the accent's own.
  mixer[kColorToolbarButtonIconHovered] = {accent_ring};
  mixer[kColorToolbarButtonIconPressed] = {accent_ring};
  mixer[kColorToolbarInkDrop] = {p.ink};
  mixer[kColorToolbarInkDropHover] = {
      SkColorSetA(p.ink, dark ? 0x17 : 0x12)};
  mixer[kColorToolbarInkDropRipple] = {
      SkColorSetA(p.accent, dark ? 0x38 : 0x29)};
  mixer[kColorToolbarSeparator] = {p.line};
  // A button whose thing is going on: Downloads after a download, the split
  // view button while two pages are open. Chromium picks the nearest of
  // Google's own colours to the accent for these.
  mixer[kColorDownloadToolbarButtonActive] = {accent_ring};
  mixer[kColorToolbarActionItemEngaged] = {accent_ring};
  mixer[kColorNewTabButtonForegroundFrameActive] = {p.ink};
  mixer[kColorNewTabButtonForegroundFrameInactive] = {p.muted};

  // The bookmarks bar is one surface with the toolbar above it (Chromium's
  // Material mixer gives it the page base colour instead). Its buttons
  // are made with the toolbar's ink drop, so they already take the same
  // hover and press wash.
  mixer[kColorBookmarkBarBackground] = {p.toolbar};
  mixer[kColorBookmarkBarForeground] = {p.ink};
  mixer[kColorBookmarkBarForegroundDisabled] = {p.muted};
  mixer[kColorBookmarkButtonIcon] = {p.ink};
  mixer[kColorBookmarkFolderIcon] = {p.ink};
  mixer[kColorBookmarkBarSeparatorChromeRefresh] = {p.line};

  // The address bar reads as a field you can type in, like the boxes on
  // our own pages. The location bar reads its own two ids, not the
  // subtle-emphasis pair, so both have to be set.
  mixer[kColorLocationBarBackground] = {p.field};
  mixer[kColorLocationBarBackgroundHovered] = {p.field};
  mixer[kColorToolbarBackgroundSubtleEmphasis] = {p.field};
  mixer[kColorToolbarBackgroundSubtleEmphasisHovered] = {p.field};
  mixer[kColorOmniboxText] = {p.ink};
  mixer[kColorOmniboxTextDimmed] = {p.muted};
  // Its edge is the design's 3 to 1 edge, as on every field.
  mixer[kColorLocationBarBorder] = {p.edge};
  mixer[kColorLocationBarBorderOpaque] = {p.edge};
  // The focus glow around the address bar: the mock's soft accent, 10% in
  // light and 14% in dark. LocationBarView reads this id for its focus
  // ring (see location-bar-focus-glow.patch).
  mixer[kColorLocationBarBorderOnMismatch] = {
      SkColorSetA(p.accent, dark ? 0x24 : 0x1A)};
  mixer[kColorOmniboxResultsBackground] = {p.paper};

  // One accent, used where something is focused or selected.
  mixer[ui::kColorFocusableBorderFocused] = {accent_ring};
  mixer[kColorOmniboxResultsIconSelected] = {accent_ring};
  // Selected text, in the address bar and on Chromium's own pages. Its
  // default is a tone of the seed colour, which stays indigo under
  // another accent. Filled with the accent, as a button is, so the text on it
  // reads at the same contrast.
  mixer[ui::kColorSysStateTextHighlight] = {p.accent};
  mixer[ui::kColorSysStateOnTextHighlight] = {on_accent};

  // Chromium's own pages are painted from this same colour provider.
  // Without these, settings and history keep Chromium's blue and the
  // browser reads as two products stuck together.
  mixer[ui::kColorSysPrimary] = {p.accent};
  mixer[ui::kColorSysOnPrimary] = {on_accent};
  mixer[ui::kColorSysPrimaryContainer] = {p.tint};
  mixer[ui::kColorSysOnPrimaryContainer] = {p.ink};
  mixer[ui::kColorSysStateFocusRing] = {accent_ring};
  // The keyboard ring of the New tab and Shelf buttons in the tab strips.
  mixer[kColorNewTabButtonFocusRing] = {accent_ring};
  mixer[ui::kColorLinkForegroundDefault] = {accent_text};
  mixer[ui::kColorCheckboxForegroundChecked] = {p.accent};

  // Solid layered surface for bubble footers, app menu section cards, and
  // extensions menu containers: visually stepped against `p.paper`, 100%
  // opaque, and harmonized with the active theme. Soft white and grayscale
  // keep the compiled design's neutral card token; chromatic picked colours,
  // Slate, and Dusk derive a matching tinted step from their palette.
  SkColor popup_footer;
  if ((!picked && &look == &kSoftWhiteLight) ||
      (picked && !dark && p.paper == SK_ColorWHITE)) {
    popup_footer = SkColorSetRGB(0xf6, 0xf5, 0xf1);
  } else if ((!picked && &look == &kSoftWhiteDark) ||
             (picked && dark &&
              p.paper == SkColorSetRGB(0x20, 0x20, 0x1e))) {
    popup_footer = SkColorSetRGB(0x27, 0x27, 0x25);
  } else if (picked) {
    popup_footer = color_utils::AlphaBlend(p.toolbar, p.paper, 0.45f);
  } else if (p.toolbar != p.paper) {
    popup_footer =
        color_utils::AlphaBlend(p.toolbar, p.paper, dark ? 0.70f : 0.75f);
  } else {
    popup_footer = color_utils::AlphaBlend(p.ink, p.paper, 0.058f);
  }

  // Popovers: page info, downloads, the star, profile menu, and the rest of
  // the bubbles read as the same solid theme-tinted paper panel with softened
  // whisper-light borders. Links in native text read kColorLinkForeground, not
  // the Default id above.
  const SkColor bubble_border =
      color_utils::AlphaBlend(p.ink, p.paper, dark ? 0.14f : 0.10f);
  const SkColor bubble_footer_border =
      color_utils::AlphaBlend(p.ink, p.paper, dark ? 0.12f : 0.08f);
  mixer[ui::kColorBubbleBackground] = {p.paper};
  mixer[ui::kColorBubbleBorder] = {bubble_border};
  mixer[ui::kColorBubbleFooterBackground] = {popup_footer};
  mixer[ui::kColorBubbleFooterBorder] = {bubble_footer_border};
  mixer[ui::kColorLinkForegroundOnBubbleFooter] = {accent_text};
  mixer[ui::kColorLinkForegroundPressedOnBubbleFooter] = {accent_text};
  mixer[ui::kColorDialogBackground] = {p.paper};
  mixer[ui::kColorDialogForeground] = {p.ink};
  mixer[kColorExtensionDialogBackground] = {p.paper};
  mixer[kColorWebuiDialogBackground] = {p.paper};
  mixer[kColorProfileMenuBackground] = {p.paper};
  mixer[kColorProfileMenuIdentityInfoBackground] = {popup_footer};
  mixer[kColorProfileMenuIdentityInfoTitle] = {p.ink};
  mixer[kColorProfileMenuIdentityInfoSubtitle] = {p.muted};
  mixer[kColorProfileMenuPromoButtonsBackground] = {popup_footer};
  mixer[kColorPageInfoForeground] = {p.ink};
  mixer[kColorPageInfoSubtitleForeground] = {p.muted};
  mixer[kColorDownloadBubbleInfoBackground] = {popup_footer};
  mixer[kColorDownloadBubbleRowHover] = {
      SkColorSetA(p.accent, dark ? 0x33 : 0x24)};
  mixer[kColorTabHoverCardBackground] = {p.paper};
  mixer[kColorTabHoverCardForeground] = {p.ink};
  mixer[kColorTabHoverCardSecondaryText] = {p.muted};
  mixer[kColorStatusBubbleBackgroundFrameActive] = {p.paper};
  mixer[kColorStatusBubbleBackgroundFrameInactive] = {p.paper};
  mixer[kColorStatusBubbleForegroundFrameActive] = {p.ink};
  mixer[kColorStatusBubbleForegroundFrameInactive] = {p.muted};
  mixer[ui::kColorThemeColorPickerHueSliderDialogBackground] = {p.paper};
  mixer[ui::kColorThemeColorPickerHueSliderDialogForeground] = {p.ink};
  mixer[ui::kColorThemeColorPickerHueSliderDialogIcon] = {p.muted};
  mixer[ui::kColorLabelForeground] = {p.ink};
  mixer[ui::kColorLabelForegroundSecondary] = {p.muted};
  mixer[ui::kColorLinkForeground] = {accent_text};
  // The find bar is one of them. Its own surface comes from the seed colour
  // and was bluish under the toolbar.
  mixer[kColorFindBarBackground] = {p.paper};
  mixer[kColorFindBarForeground] = {p.ink};
  mixer[kColorFindBarMatchCount] = {p.muted};
  // So did the inside of a text field and of a drop-down: a pink box on the
  // paper of the find bar and of the bookmark pop-up.
  mixer[ui::kColorTextfieldBackground] = {p.paper};
  mixer[ui::kColorComboboxBackground] = {p.paper};
  mixer[ui::kColorComboboxInkDropHovered] = {
      SkColorSetA(p.accent, dark ? 0x29 : 0x1F)};
  mixer[ui::kColorComboboxInkDropRipple] = {
      SkColorSetA(p.accent, dark ? 0x38 : 0x29)};
  mixer[ui::kColorSidePanelComboboxBackground] = {p.paper};
  mixer[ui::kColorSidePanelComboboxBorder] = {p.edge};
  mixer[ui::kColorDropdownBackground] = {p.paper};
  mixer[ui::kColorDropdownBackgroundSelected] = {p.tint};
  mixer[ui::kColorDropdownForeground] = {p.ink};
  mixer[ui::kColorDropdownForegroundSelected] = {p.ink};

  // Text fields, outline buttons and switches that are off take the same
  // edge as the address bar. A palette with no edge of its own (its edge
  // is its line) keeps Chromium's colours for them, as before.
  mixer[kColorBoringEdge] = {p.edge};
  // The design's ok green, the same in every Look (TOKENS rows): 5 to 1 on
  // the light toolbar, 7.7 to 1 on the dark one.
  mixer[kColorBoringOk] = {dark ? SkColorSetRGB(0x4c, 0xc3, 0x8a)
                                : SkColorSetRGB(0x1a, 0x7f, 0x55)};
  // On a picked colour's bar (a green one, say) the ok green moves toward
  // the ink until it reads at 4.5 to 1 again.
  if (picked) {
    const SkColor ok = dark ? SkColorSetRGB(0x4c, 0xc3, 0x8a)
                            : SkColorSetRGB(0x1a, 0x7f, 0x55);
    mixer[kColorBoringOk] = {LegibleOn(p, ok, 4.5f)};
  }
  if (p.edge != p.line) {
    mixer[ui::kColorTextfieldOutline] = {p.edge};
    mixer[ui::kColorComboboxContainerOutline] = {p.edge};
    mixer[ui::kColorButtonBorder] = {p.edge};
    mixer[ui::kColorToggleButtonTrackOff] = {p.edge};
    // A white knob on it, as on our pages: Chromium's own is a tone of the
    // edge and all but disappears (1.2 to 1).
    mixer[ui::kColorToggleButtonThumbOff] = {SK_ColorWHITE};
  }

  // Rows in our own popups (the search engine list) hover the same way as
  // the menus below. It is painted over the row, so it has to be
  // see-through or it covers the text: a light wash of the accent.
  mixer[kColorHoverButtonBackgroundHovered] = {SkColorSetA(p.accent, 0x24)};

  // The compiled UI's other pieces add their colour ids in their own
  // block below, from the palette `p` (tokens to fields: see the Soft
  // white comment above), so their merges stay apart. These come before
  // the high contrast return; a piece that must leave high contrast alone
  // puts its lines after it.
  // boring: cui-icons
  // boring: end cui-icons
  // boring: cui-tabgroups
  // The nine group colours, quieter than Chromium's Google tones. Each is
  // the solid label, the line under the group and, washed out, the band
  // behind its tabs (TabGroupStyle::GetTabTint). Light ones are dark enough
  // for white label text and dark ones light enough for Chromium's
  // near-black label text, both at least 5.3 to 1; the tab titles on the
  // wash stay above 5.3 to 1 too. Cyan is the compiled design's teal.
  struct GroupColour {
    ui::ColorId active;
    ui::ColorId inactive;
    SkColor light;
    SkColor dark;
  };
  const GroupColour group_colours[] = {
      {kColorTabGroupTabStripFrameActiveGrey,
       kColorTabGroupTabStripFrameInactiveGrey, SkColorSetRGB(0x5c, 0x5f, 0x66),
       SkColorSetRGB(0xb9, 0xbc, 0xc2)},
      {kColorTabGroupTabStripFrameActiveBlue,
       kColorTabGroupTabStripFrameInactiveBlue, SkColorSetRGB(0x2f, 0x5f, 0xb3),
       SkColorSetRGB(0x8a, 0xb4, 0xf8)},
      {kColorTabGroupTabStripFrameActiveRed,
       kColorTabGroupTabStripFrameInactiveRed, SkColorSetRGB(0xb3, 0x26, 0x1e),
       SkColorSetRGB(0xf2, 0x8b, 0x82)},
      {kColorTabGroupTabStripFrameActiveYellow,
       kColorTabGroupTabStripFrameInactiveYellow,
       SkColorSetRGB(0x83, 0x5c, 0x00), SkColorSetRGB(0xf2, 0xc3, 0x5b)},
      {kColorTabGroupTabStripFrameActiveGreen,
       kColorTabGroupTabStripFrameInactiveGreen,
       SkColorSetRGB(0x1e, 0x7a, 0x3c), SkColorSetRGB(0x7f, 0xcf, 0x96)},
      {kColorTabGroupTabStripFrameActivePink,
       kColorTabGroupTabStripFrameInactivePink, SkColorSetRGB(0xad, 0x2f, 0x69),
       SkColorSetRGB(0xf4, 0x8f, 0xb9)},
      {kColorTabGroupTabStripFrameActivePurple,
       kColorTabGroupTabStripFrameInactivePurple,
       SkColorSetRGB(0x6b, 0x45, 0xb8), SkColorSetRGB(0xc3, 0xa6, 0xf5)},
      {kColorTabGroupTabStripFrameActiveCyan,
       kColorTabGroupTabStripFrameInactiveCyan, SkColorSetRGB(0x0f, 0x6f, 0x66),
       SkColorSetRGB(0x6f, 0xcf, 0xc4)},
      {kColorTabGroupTabStripFrameActiveOrange,
       kColorTabGroupTabStripFrameInactiveOrange,
       SkColorSetRGB(0x9c, 0x47, 0x00), SkColorSetRGB(0xf5, 0xa3, 0x5c)},
  };
  for (const GroupColour& group : group_colours) {
    mixer[group.active] = {dark ? group.dark : group.light};
    mixer[group.inactive] = {dark ? group.dark : group.light};
  }
  // boring: end cui-tabgroups
  // boring: cui-toolbar
  // The hairline ahead of the menu button is a ToolbarDivider, which
  // paints in this id: the line token, as drawn.
  mixer[kColorToolbarExtensionSeparatorEnabled] = {p.line};
  // A disabled toolbar button (back or forward with nowhere to go) uses
  // translucent ink (65% dark, 60% light) so it stays clearly legible over
  // live Windows 11 Desktop Acrylic while remaining distinctly softer than
  // enabled 100% ink icons. toolbar_button.cc reads this id for a disabled
  // button (cui-toolbar.patch).
  mixer[kColorToolbarButtonIconDisabled] = {
      SkColorSetA(p.ink, dark ? 0xA6 : 0x99)};
  // On a picked colour's richer bar the disabled ink steps up 8 at a time
  // until it reads at 3.5 to 1 on the toolbar, still softer than the rest.
  if (picked) {
    int disabled_alpha = dark ? 0xA6 : 0x99;
    while (disabled_alpha < 0xE0 &&
           color_utils::GetContrastRatio(
               color_utils::AlphaBlend(p.ink, p.toolbar,
                                       static_cast<SkAlpha>(disabled_alpha)),
               p.toolbar) < 3.5f) {
      disabled_alpha += 0x08;
    }
    mixer[kColorToolbarButtonIconDisabled] = {
        SkColorSetA(p.ink, static_cast<SkAlpha>(disabled_alpha))};
  }
  // boring: end cui-toolbar
  // boring: cui-menu
  // The Customize toolbar panel (screen C11) and every other side panel
  // sit on the toolbar's own surface, as drawn, not on the tonal container
  // Chromium derives from the seed colour (lavender in light, indigo in
  // dark). The button of an open panel takes the toolbar's hover wash.
  mixer[kColorSidePanelBackground] = {p.toolbar};
  mixer[kColorSidePanelContentBackground] = {p.toolbar};
  mixer[kColorSidePanelScrollbarThumb] = {
      p.edge != p.line ? p.edge
                       : color_utils::AlphaBlend(p.ink, p.toolbar, 0.4f)};
  mixer[kColorToolbarButtonBackgroundHighlightedDefault] = {
      SkColorSetA(p.ink, dark ? 0x17 : 0x12)};
  // boring: end cui-menu
  // boring: cui-pages
  // The page token (Window.dc.html TOKENS, and the Look previews in
  // PageSettings.dc.html): the ground under Settings and our own pages,
  // which read it as --color-new-tab-page-background, so it follows the
  // Look. A Look the design gives no page for takes its field halfway to
  // the bar.
  SkColor page = color_utils::AlphaBlend(p.field, p.toolbar, 0.5f);
  if (&look == &kSoftWhiteLight) {
    page = SkColorSetRGB(0xf8, 0xf7, 0xf4);
  } else if (&look == &kSoftWhiteDark) {
    page = SkColorSetRGB(0x15, 0x15, 0x14);
  } else if (&look == &kCoolLight) {
    page = SkColorSetRGB(0xf5, 0xf6, 0xf8);
  } else if (&look == &kDuskDark) {
    page = SkColorSetRGB(0x14, 0x15, 0x20);
  }
  mixer[kColorNewTabPageBackground] = {page};
  // boring: end cui-pages
  // boring: cui-bar
  // The Bar's results (screen C06): hovered and selected rows on the sel
  // token (tint is sel, see the Soft white comment above), titles in ink,
  // and group headers, metas and key hints in the quiet ink. The WebUI
  // popup reads these through omnibox_popup_shared_style.css.
  mixer[kColorOmniboxResultsBackgroundHovered] = {p.tint};
  mixer[kColorOmniboxResultsBackgroundHoverOverlay] = {
      SkColorSetA(p.accent, dark ? 0x2E : 0x1F)};
  mixer[kColorOmniboxResultsBackgroundSelected] = {p.tint};
  mixer[kColorOmniboxResultsBackgroundIph] = {popup_footer};
  mixer[kColorOmniboxResultsTextSelected] = {p.ink};
  mixer[kColorOmniboxResultsTextDimmed] = {p.muted};
  mixer[kColorOmniboxResultsTextDimmedSelected] = {p.muted};
  // boring: end cui-bar
  // boring: cui-shelf
  // The Shelf (screen C03) and its toggle, from the TOKENS rows: the page
  // token behind it, the line on its edge, ink2 for headings and metas, the
  // surface for the Pinned tiles, the row hover wash, and line2 behind the
  // toggle when the Shelf is open. Soft white takes the design's values;
  // another Look takes the page and a wash of its ink.
  mixer[kColorBoringShelfBackground] = {page};
  mixer[kColorBoringShelfEdge] = {p.line};
  mixer[kColorBoringShelfHeading] = {p.muted};
  mixer[kColorBoringShelfText] = {p.ink};
  mixer[kColorBoringShelfTile] = {p.toolbar};
  mixer[kColorBoringShelfTileRing] = {p.line};
  mixer[kColorBoringShelfRowHover] = {
      &look == &kSoftWhiteLight  ? SkColorSetRGB(0xeb, 0xe9, 0xe4)
      : &look == &kSoftWhiteDark ? SkColorSetRGB(0x33, 0x33, 0x30)
                                 : color_utils::AlphaBlend(p.ink, page,
                                                           hover_wash)};
  mixer[kColorBoringShelfToggleOn] = {
      &look == &kSoftWhiteLight  ? SkColorSetRGB(0xd0, 0xcc, 0xc4)
      : &look == &kSoftWhiteDark ? SkColorSetRGB(0x3b, 0x3b, 0x37)
                                 : color_utils::AlphaBlend(p.ink, page, 0.18f)};
  // boring: end cui-shelf
  // boring: cui-sidetabs
  // The New tab row's ring is the TOKENS edge (screen C09).
  mixer[kColorBoringSideNewTabRing] = {p.edge};
  // boring: end cui-sidetabs
  // boring: cui-look-3
  // The Passport's hairlines are the line token and its footer sits on the
  // theme-harmonized solid popup footer (screens C04, C05), not Chromium's
  // lavender separator.
  mixer[kColorBoringPassportLine] = {p.line};
  mixer[kColorBoringPassportFooter] = {popup_footer};
  // Infobars under the toolbar (the automation bar, a flag warning) on the
  // bar surface with the ink and the hairline, not Chromium's tonal base
  // (lavender in light, purple in dark).
  mixer[kColorInfoBarBackground] = {p.toolbar};
  mixer[kColorInfoBarForeground] = {p.ink};
  mixer[kColorInfoBarButtonIcon] = {p.ink};
  mixer[kColorInfoBarButtonIconHovered] = {p.ink};
  mixer[kColorInfoBarButtonIconDisabled] = {p.muted};
  mixer[kColorInfoBarContentAreaSeparator] = {p.line};
  mixer[ui::kColorInfoBarIcon] = {p.ink};
  // boring: end cui-look-3

  // Windows high contrast: menus keep the system colours Chromium maps
  // them to (ui/color/win/native_color_mixers_win.cc), as the stock menu
  // does: the main menu's cards take the menu's own background, a row or
  // tile you hover the system highlight. Known limit: the rest of the
  // window, and the accent (kColorSysPrimary) on the menu's icons, keep
  // the palette.
  if (key.contrast_mode == ui::ColorProviderKey::ContrastMode::kHigh) {
    return;
  }

  // Menus: the main menu and context menus read as the same solid paper
  // panel as our popovers. A row you hover takes a wash of the accent, the
  // shortcut beside it is quiet, and the separators are the same hairline
  // as everywhere else.
  mixer[ui::kColorMenuBackground] = {p.paper};
  mixer[ui::kColorMenuBorder] = {p.line};
  mixer[ui::kColorMenuItemForeground] = {p.ink};
  mixer[ui::kColorMenuItemForegroundSecondary] = {p.muted};
  mixer[ui::kColorMenuItemForegroundHighlighted] = {p.ink};
  mixer[ui::kColorMenuItemForegroundSelected] = {p.ink};
  mixer[ui::kColorMenuSeparator] = {p.line};
  mixer[ui::kColorMenuSelectionBackground] = {p.tint};
  // Tooltips and the Extensions menu cards stay 100% solid opaque on the
  // Boring palette (never translucent over separate Win32 HWNDs).
  mixer[ui::kColorTooltipBackground] = {p.paper};
  mixer[ui::kColorTooltipForeground] = {p.ink};
  mixer[kColorExtensionsMenuContainerBackground] = {popup_footer};
  mixer[kColorExtensionsMenuText] = {p.ink};
  mixer[kColorExtensionsMenuSecondaryText] = {p.muted};
  // The lines in dialogs and pop-ups, in the find bar and in the side panels
  // too, which Chromium takes from the seed colour (lavender). Here, after the
  // return above, so high contrast keeps the system's.
  mixer[ui::kColorSeparator] = {p.line};
  mixer[kColorSidePanelDivider] = {p.line};
  mixer[ui::kColorMenuIcon] = {p.ink};
  mixer[ui::kColorMenuItemBackgroundHighlighted] = {p.tint};
  mixer[ui::kColorMenuItemBackgroundSelected] = {p.tint};

  // The main menu's cards and tiles (views/boring/boring_app_menu.cc) use
  // the solid layered popup footer surface: Soft white's compiled design
  // card token (#f6f5f1 / #272725) for Soft white and grayscale, and a
  // harmonious tinted step over `p.paper` for picked colours, Slate, and
  // Dusk. The top buttons' outline is kColorBoringEdge (cui-colours).
  mixer[kColorAppMenuToolsAndActionsBackground] = {popup_footer};
  // A row or tile you hover in the main menu takes the mock's wash of the
  // accent, 14% in light and 20% in dark, stepped back on bright dark picked
  // accents so the ink over the card stays at 7 to 1.
  SkColor menu_card_hover = SkColorSetA(p.accent, dark ? 0x33 : 0x24);
  if (picked) {
    int hover_alpha = dark ? 0x33 : 0x24;
    while (hover_alpha > 0x18 &&
           color_utils::GetContrastRatio(
               p.ink,
               color_utils::AlphaBlend(p.accent, popup_footer,
                                       static_cast<SkAlpha>(hover_alpha))) <
               7.0f) {
      hover_alpha -= 0x04;
    }
    menu_card_hover = SkColorSetA(p.accent, static_cast<SkAlpha>(hover_alpha));
  }
  mixer[ui::kColorAppMenuRowBackgroundHovered] = {menu_card_hover};
  // The zoom row's round buttons sit on a card: paper in light, a faint
  // ink in dark.
  mixer[ui::kColorMenuButtonBackground] = {dark ? SkColorSetA(p.ink, 0x1A)
                                                : p.paper};
  mixer[ui::kColorMenuButtonBackgroundSelected] = {menu_card_hover};
}
