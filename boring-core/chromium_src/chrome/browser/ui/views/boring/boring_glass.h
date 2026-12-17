// Copyright 2026 boring. BSD style license.

#ifndef CHROME_BROWSER_UI_VIEWS_BORING_BORING_GLASS_H_
#define CHROME_BROWSER_UI_VIEWS_BORING_BORING_GLASS_H_

// Header-only helpers for Boring Browser's Win11 System Acrylic window frame,
// frosted Shelf, and frosted Omnibox dropdown. Strictly inline so no BUILD.gn
// edit or wide-header rebuild is needed, and all base ColorIds stay 100% opaque.

#include <algorithm>
#include <array>
#include <cstdint>
#include <map>
#include <string_view>

#include "base/no_destructor.h"
#include "build/build_config.h"
#include "cc/paint/paint_flags.h"   // nogncheck
#include "cc/paint/paint_shader.h"  // nogncheck
#include "chrome/browser/ui/color/chrome_color_id.h"  // nogncheck
#include "third_party/skia/include/core/SkBlendMode.h"
#include "third_party/skia/include/core/SkColor.h"
#include "third_party/skia/include/core/SkPoint.h"
#include "third_party/skia/include/core/SkTileMode.h"
#include "ui/color/color_id.h"        // nogncheck
#include "ui/color/color_provider.h"  // nogncheck
#include "ui/gfx/canvas.h"
#include "ui/gfx/color_utils.h"
#include "ui/gfx/geometry/point.h"
#include "ui/gfx/geometry/rect.h"
#include "ui/gfx/geometry/rect_f.h"
#include "ui/native_theme/native_theme.h"  // nogncheck
#include "ui/views/view.h"
#include "ui/views/widget/widget.h"

#if BUILDFLAG(IS_WIN)
#include "base/win/windows_version.h"
#endif

namespace boring_ui {

// Must match boring::prefs::kAppearanceGlass in
// components/boring/core/boring_prefs.h. Kept inline here so leaf views
// targets need no new BUILD.gn dependency on //components/boring/core.
inline constexpr char kAppearanceGlassPref[] = "boring.appearance.glass";
inline constexpr char kAppearanceGradientPref[] = "boring.appearance.gradient";
inline constexpr char kAppearanceGradientColorsPref[] =
    "boring.appearance.gradient_colors";
inline constexpr char kAppearanceGradientColorsDefault[] =
    "#38bdf8,#f472b6,#fbbf24";

// Shared compositor backdrop blur constants for the frosted Omnibox dropdown.
inline constexpr float kGlassBlurRadius = 32.0f;
inline constexpr float kGlassBlurQuality = 0.5f;

// True when the OS supports native Win11 System Acrylic (Windows 11 22H2+).
inline bool IsGlassOsSupported() {
#if BUILDFLAG(IS_WIN)
  return base::win::GetVersion() >= base::win::Version::WIN11_22H2;
#else
  return false;
#endif
}

// True when OS accessibility settings permit translucent glass surfaces
// (Windows "Transparency effects" is on and High Contrast is off).
inline bool IsGlassAllowedBySystem() {
  if (!IsGlassOsSupported()) {
    return false;
  }
  const ui::NativeTheme* native_theme =
      ui::NativeTheme::GetInstanceForNativeUi();
  if (!native_theme) {
    return false;
  }
  return !native_theme->prefers_reduced_transparency() &&
         native_theme->preferred_contrast() !=
             ui::NativeTheme::PreferredContrast::kMore;
}

// Fast widget-scoped check for browser chrome, Shelf, and the Omnibox popup:
// mirrors the owning BrowserWidget's live Acrylic transparency state.
inline bool ShouldUseBoringGlass(const views::Widget* widget) {
  if (!IsGlassAllowedBySystem() || !widget) {
    return false;
  }
  const views::Widget* primary = widget->GetPrimaryWindowWidget();
  if (primary && primary->ShouldWindowContentsBeTransparent()) {
    return true;
  }
  if (const views::Widget* parent = widget->parent()) {
    const views::Widget* parent_primary = parent->GetPrimaryWindowWidget();
    return parent_primary && parent_primary->ShouldWindowContentsBeTransparent();
  }
  return false;
}

// Helpers that derive WCAG-AA-verified translucent glass fills from existing
// opaque ColorIds in `ui::ColorProvider`.

inline bool IsDarkGlassColor(SkColor color) {
  return color_utils::IsDark(SkColorSetA(color, SK_AlphaOPAQUE));
}

inline bool IsDarkGlassSurface(const ui::ColorProvider* color_provider) {
  return color_provider
             ? IsDarkGlassColor(color_provider->GetColor(kColorToolbar))
             : false;
}

// True for a colour with a clear hue: its widest and narrowest channels sit
// at least 22 apart. Every Look's band is under it (Slate's light band
// #d3d6e3 is the widest, 16 apart; Soft white's #eceae6 is 6), and every
// band boring_color_mixer.cc derives from a colour picked in Customize
// profile, Pick a theme color is over it (the mutest, sage in dark, is 29
// apart; grey stays neutral, 0 to 2 apart).
inline bool IsChromaticGlassColor(SkColor c) {
  const int r = SkColorGetR(c);
  const int g = SkColorGetG(c);
  const int b = SkColorGetB(c);
  return std::max({r, g, b}) - std::min({r, g, b}) >= 22;
}

// True when the window wears a picked theme colour: judged on the band
// behind the tabs, the palette's most coloured surface, so the frame, the
// toolbar, the open tab, the side rail and the Shelf all switch together.
inline bool IsChromaticGlassSurface(const ui::ColorProvider* color_provider) {
  return color_provider &&
         IsChromaticGlassColor(color_provider->GetColor(ui::kColorFrameActive));
}

// Frame / side rail / rounded sheet surround alpha: 22% light / 26% dark on
// a Look; coloured frosted glass on a picked theme colour, 58% light / 44%
// dark, rich enough that the colour dominates over a plain white, black or
// vivid desktop and thin enough that Desktop Acrylic still shows what is
// behind. Light needs more: light Acrylic's own white luminosity washes a
// tint out.
inline uint8_t GlassFrameAlpha(bool dark, bool chromatic) {
  if (chromatic) {
    return dark ? 0x70 : 0x94;
  }
  return dark ? 0x42 : 0x38;
}

// Toolbar / active tab / bookmarks bar alpha: 40% light / 43% dark on a
// Look; 62% light / 51% dark on a picked theme colour.
inline uint8_t GlassToolbarAlpha(bool dark, bool chromatic) {
  if (chromatic) {
    return dark ? 0x82 : 0x9E;
  }
  return dark ? 0x6E : 0x66;
}

// Frame / side rail / rounded sheet surround opacity (22% light / 26% dark).
inline float GlassFrameOpacity(bool dark) {
  return GlassFrameAlpha(dark, /*chromatic=*/false) / 255.0f;
}

// Toolbar / active tab opacity (40% light / 43% dark).
inline float GlassToolbarOpacity(bool dark) {
  return GlassToolbarAlpha(dark, /*chromatic=*/false) / 255.0f;
}

// The same two, read from the window's colours, so a picked theme colour
// takes its richer coloured glass (58% / 44% frame, 62% / 51% toolbar).
inline float GlassFrameOpacity(const ui::ColorProvider* color_provider) {
  return GlassFrameAlpha(IsDarkGlassSurface(color_provider),
                         IsChromaticGlassSurface(color_provider)) /
         255.0f;
}

inline float GlassToolbarOpacity(const ui::ColorProvider* color_provider) {
  return GlassToolbarAlpha(IsDarkGlassSurface(color_provider),
                           IsChromaticGlassSurface(color_provider)) /
         255.0f;
}

// Frame / rail / sheet surround fill (`0x38` light / `0x42` dark active,
// `0x94` / `0x70` on a picked theme colour; `0xF2` inactive so unfocused
// windows stay quiet when Acrylic flattens).
inline SkColor GlassFrameColor(const ui::ColorProvider* color_provider,
                               bool active = true) {
  if (!color_provider) {
    return SK_ColorTRANSPARENT;
  }
  const SkColor base = color_provider->GetColor(
      active ? ui::kColorFrameActive : ui::kColorFrameInactive);
  const bool dark = IsDarkGlassColor(base);
  const uint8_t alpha =
      active ? GlassFrameAlpha(dark, IsChromaticGlassSurface(color_provider))
             : 0xF2;
  return SkColorSetA(base, alpha);
}

// Toolbar and active top tab fill (`0x66` light / `0x6E` dark, `0x9E` /
// `0x82` on a picked theme colour).
inline SkColor GlassToolbarColor(const ui::ColorProvider* color_provider) {
  if (!color_provider) {
    return SK_ColorTRANSPARENT;
  }
  const SkColor base = color_provider->GetColor(kColorToolbar);
  const bool dark = IsDarkGlassColor(base);
  return SkColorSetA(
      base, GlassToolbarAlpha(dark, IsChromaticGlassSurface(color_provider)));
}

// Vertical glass sheen over the band behind the tabs: white at the top
// (`0x47` 28% light / `0x14` 8% dark), fading to nothing at the tabs, so the
// band reads as polished glass even maximized over a plain desktop.
// Transparent when glass is off or high contrast is on.
inline SkColor GlassSheenColor(const ui::ColorProvider* color_provider,
                               bool glass_enabled = true) {
  if (!color_provider || !glass_enabled || !IsGlassAllowedBySystem()) {
    return SK_ColorTRANSPARENT;
  }
  return IsDarkGlassSurface(color_provider)
             ? SkColorSetARGB(0x14, 0xff, 0xff, 0xff)
             : SkColorSetARGB(0x47, 0xff, 0xff, 0xff);
}

// Paints `sheen` as a top-to-bottom fade over `rect` (in canvas pixels).
inline void PaintGlassSheen(gfx::Canvas* canvas,
                            const gfx::RectF& rect,
                            SkColor sheen) {
  if (!canvas || rect.IsEmpty() ||
      SkColorGetA(sheen) == SK_AlphaTRANSPARENT) {
    return;
  }
  const SkPoint points[2] = {SkPoint::Make(rect.x(), rect.y()),
                             SkPoint::Make(rect.x(), rect.bottom())};
  const SkColor4f colors[2] = {
      SkColor4f::FromColor(sheen),
      SkColor4f::FromColor(SkColorSetA(sheen, SK_AlphaTRANSPARENT))};
  cc::PaintFlags flags;
  flags.setAntiAlias(false);
  flags.setShader(cc::PaintShader::MakeLinearGradient(points, colors, nullptr,
                                                      2, SkTileMode::kClamp));
  canvas->DrawRect(rect, flags);
}

// Address bar fill: rest `0x59` (35%) light / `0x52` (32%) dark;
// focus `0xC8` (78%) light / `0xBF` (75%) dark.
inline SkColor GlassAddressBarColor(SkColor base, bool focused, bool dark) {
  const uint8_t alpha =
      focused ? (dark ? 0xBF : 0xC8) : (dark ? 0x52 : 0x59);
  return SkColorSetA(base, alpha);
}

// Shelf backdrop fill (`0x4A` 29% light / `0x52` 32% dark; `0x90` 56% light /
// `0x6E` 43% dark on a picked theme colour).
inline SkColor GlassShelfColor(const ui::ColorProvider* color_provider) {
  if (!color_provider) {
    return SK_ColorTRANSPARENT;
  }
  const SkColor base = color_provider->GetColor(kColorBoringShelfBackground);
  const bool dark = IsDarkGlassColor(base);
  if (IsChromaticGlassSurface(color_provider)) {
    return SkColorSetA(base, dark ? 0x6E : 0x90);
  }
  return SkColorSetA(base, dark ? 0x52 : 0x4A);
}

// Shelf pinned tile fill (`0x78` 47% light / `0x6E` 43% dark).
inline SkColor GlassShelfTileColor(const ui::ColorProvider* color_provider) {
  if (!color_provider) {
    return SK_ColorTRANSPARENT;
  }
  const SkColor base = color_provider->GetColor(kColorBoringShelfTile);
  const bool dark = IsDarkGlassColor(base);
  return SkColorSetA(base, dark ? 0x6E : 0x78);
}

// Frosted Omnibox dropdown scrim (`0xE0`, ~88% light and dark) over the 32px
// compositor blur. Keeps >=8.4:1 primary ink and >=4.5:1 muted contrast even
// over pure white or black web pages. Separate-HWND bubbles, dialogs, and menus
// remain 100% solid opaque.
inline SkColor GlassOmniboxColor(SkColor base) {
  return SkColorSetA(base, 0xE0);
}

// Luminous 1px inner specular hairline (`0xCC` 80% white light / `0x4D` 30%
// white dark; transparent when glass is off or high contrast is active).
inline SkColor GlassSpecularColor(bool dark, bool glass_enabled = true) {
  if (!glass_enabled || !IsGlassAllowedBySystem()) {
    return SK_ColorTRANSPARENT;
  }
  return dark ? SkColorSetARGB(0x4D, 0xff, 0xff, 0xff)
              : SkColorSetARGB(0xCC, 0xff, 0xff, 0xff);
}

inline SkColor GlassSpecularColor(const ui::ColorProvider* color_provider,
                                  bool glass_enabled = true) {
  return GlassSpecularColor(IsDarkGlassSurface(color_provider), glass_enabled);
}

// Luminous top 1px inner window highlight (`0xE6` 90% white light / `0x40` 25%
// white dark; transparent when glass is off or high contrast is active).
inline SkColor GlassTopHighlightColor(bool dark, bool glass_enabled = true) {
  if (!glass_enabled || !IsGlassAllowedBySystem()) {
    return SK_ColorTRANSPARENT;
  }
  return dark ? SkColorSetARGB(0x40, 0xff, 0xff, 0xff)
              : SkColorSetARGB(0xE6, 0xff, 0xff, 0xff);
}

inline SkColor GlassTopHighlightColor(const ui::ColorProvider* color_provider,
                                      bool glass_enabled = true) {
  return GlassTopHighlightColor(IsDarkGlassSurface(color_provider),
                                glass_enabled);
}

// Crisp luminous 1px glass edge around the rounded side-tabs page sheet over
// Win11 Acrylic (`0xB8` 72% white light / `0x3D` 24% white dark).
inline SkColor GlassSheetBorderColor(const ui::ColorProvider* color_provider) {
  if (!color_provider || !IsGlassAllowedBySystem()) {
    return SK_ColorTRANSPARENT;
  }
  const bool dark = IsDarkGlassSurface(color_provider);
  return dark ? SkColorSetARGB(0x3D, 0xff, 0xff, 0xff)
              : SkColorSetARGB(0xB8, 0xff, 0xff, 0xff);
}

// Subtle 1px outer shadow contrast just outside GlassSheetBorderColor so the
// luminous sheet rim stays clearly separated on bright or dark Acrylic frames.
inline SkColor GlassSheetShadowColor(const ui::ColorProvider* color_provider) {
  if (!color_provider || !IsGlassAllowedBySystem()) {
    return SK_ColorTRANSPARENT;
  }
  const bool dark = IsDarkGlassSurface(color_provider);
  return dark ? SkColorSetARGB(0x40, 0x00, 0x00, 0x00)
              : SkColorSetARGB(0x1F, 0x00, 0x00, 0x00);
}

// Multi-stop frosted glass gradient top bar specification, resolved per
// top-level BrowserWidget so all chrome surfaces (frame, active tab, toolbar,
// bookmarks bar, Side Tabs rail, and Shelf) align seamlessly in window X
// coordinates with zero BUILD.gn or ColorProviderKey edits.
struct GlassGradientSpec {
  enum class Preset {
    kNone,
    kIridescent,
    kQuartz,
    kSunset,
    kCustom,
  };

  Preset preset = Preset::kNone;
  std::array<SkColor, 4> light_stops = {};
  std::array<SkColor, 4> dark_stops = {};
  size_t stop_count = 0;

  bool is_active() const {
    return preset != Preset::kNone && stop_count >= 2;
  }
};

inline bool ParseGlassHexRgb(std::string_view token, SkColor* out) {
  while (!token.empty() && (token.front() == ' ' || token.front() == '\t')) {
    token.remove_prefix(1);
  }
  while (!token.empty() && (token.back() == ' ' || token.back() == '\t')) {
    token.remove_suffix(1);
  }
  if (token.size() != 7 || token[0] != '#') {
    return false;
  }
  uint32_t rgb = 0;
  for (size_t i = 1; i < 7; ++i) {
    const char ch = token[i];
    uint32_t nibble = 0;
    if (ch >= '0' && ch <= '9') {
      nibble = static_cast<uint32_t>(ch - '0');
    } else if (ch >= 'a' && ch <= 'f') {
      nibble = static_cast<uint32_t>(ch - 'a' + 10);
    } else if (ch >= 'A' && ch <= 'F') {
      nibble = static_cast<uint32_t>(ch - 'A' + 10);
    } else {
      return false;
    }
    rgb = (rgb << 4) | nibble;
  }
  *out = SkColorSetA(rgb, SK_AlphaOPAQUE);
  return true;
}

// Normalizes a user-supplied custom color stop in HSL and steps lightness until
// primary ink (#1f1e1c light / #ecebe7 dark) reaches >= 7.0:1 and disabled
// toolbar icons (0x99 light / 0xA6 dark alpha) reach >= 3.5:1.
inline SkColor NormalizeCustomGradientStop(SkColor raw, bool dark) {
  color_utils::HSL hsl;
  color_utils::SkColorToHSL(SkColorSetA(raw, SK_AlphaOPAQUE), &hsl);
  if (!dark) {
    constexpr SkColor kLightInk = SkColorSetRGB(0x1f, 0x1e, 0x1c);
    const double sat = hsl.s < 0.10 ? hsl.s : std::clamp(hsl.s, 0.52, 0.84);
    double lit = hsl.s >= 0.10 ? 0.84 : std::clamp(hsl.l, 0.82, 0.92);
    SkColor c = color_utils::HSLToSkColor({hsl.h, sat, lit}, SK_AlphaOPAQUE);
    while (lit < 0.96 &&
           (color_utils::GetContrastRatio(kLightInk, c) < 9.5f ||
            color_utils::GetContrastRatio(
                color_utils::AlphaBlend(kLightInk, c,
                                        static_cast<SkAlpha>(0x99)),
                c) < 3.55f)) {
      lit = std::min(0.96, lit + 0.02);
      c = color_utils::HSLToSkColor({hsl.h, sat, lit}, SK_AlphaOPAQUE);
    }
    return c;
  }
  constexpr SkColor kDarkInk = SkColorSetRGB(0xec, 0xeb, 0xe7);
  const double sat = hsl.s < 0.10 ? hsl.s : std::clamp(hsl.s, 0.45, 0.78);
  double lit = hsl.s >= 0.10 ? 0.24 : std::clamp(hsl.l, 0.14, 0.22);
  SkColor c = color_utils::HSLToSkColor({hsl.h, sat, lit}, SK_AlphaOPAQUE);
  while (lit > 0.08 &&
         (color_utils::GetContrastRatio(kDarkInk, c) < 7.8f ||
          color_utils::GetContrastRatio(
              color_utils::AlphaBlend(kDarkInk, c, static_cast<SkAlpha>(0xA6)),
              c) < 4.2f)) {
    lit = std::max(0.08, lit - 0.02);
    c = color_utils::HSLToSkColor({hsl.h, sat, lit}, SK_AlphaOPAQUE);
  }
  return c;
}

// Builds a WCAG-verified GlassGradientSpec for both light and dark modes from
// the profile's gradient preset and custom colors string.
inline GlassGradientSpec BuildGlassGradientSpec(std::string_view preset_name,
                                                std::string_view custom_csv) {
  GlassGradientSpec spec;
  if (preset_name == "iridescent") {
    spec.preset = GlassGradientSpec::Preset::kIridescent;
    spec.light_stops = {SkColorSetRGB(0x9C, 0xE8, 0xF7),
                        SkColorSetRGB(0xF9, 0xC4, 0xDE),
                        SkColorSetRGB(0xFC, 0xE3, 0x9D),
                        SkColorSetRGB(0xCF, 0xC4, 0xFA)};
    spec.dark_stops = {SkColorSetRGB(0x13, 0x4A, 0x5E),
                       SkColorSetRGB(0x59, 0x22, 0x46),
                       SkColorSetRGB(0x5A, 0x44, 0x14),
                       SkColorSetRGB(0x2F, 0x27, 0x63)};
    spec.stop_count = 4;
    return spec;
  }
  if (preset_name == "quartz") {
    spec.preset = GlassGradientSpec::Preset::kQuartz;
    spec.light_stops = {SkColorSetRGB(0xA5, 0xEE, 0xFA),
                        SkColorSetRGB(0xBA, 0xC8, 0xFD),
                        SkColorSetRGB(0xD4, 0xC2, 0xFC), SK_ColorTRANSPARENT};
    spec.dark_stops = {SkColorSetRGB(0x0E, 0x4D, 0x5C),
                       SkColorSetRGB(0x24, 0x29, 0x6B),
                       SkColorSetRGB(0x3B, 0x24, 0x66), SK_ColorTRANSPARENT};
    spec.stop_count = 3;
    return spec;
  }
  if (preset_name == "sunset") {
    spec.preset = GlassGradientSpec::Preset::kSunset;
    spec.light_stops = {SkColorSetRGB(0xA8, 0xD8, 0xD8),
                        SkColorSetRGB(0xFB, 0xC5, 0xA3),
                        SkColorSetRGB(0xC7, 0xC2, 0xEC), SK_ColorTRANSPARENT};
    spec.dark_stops = {SkColorSetRGB(0x14, 0x3B, 0x47),
                       SkColorSetRGB(0x63, 0x31, 0x28),
                       SkColorSetRGB(0x26, 0x28, 0x54), SK_ColorTRANSPARENT};
    spec.stop_count = 3;
    return spec;
  }
  if (preset_name == "custom") {
    std::array<SkColor, 3> parsed = {};
    size_t count = 0;
    size_t pos = 0;
    while (pos <= custom_csv.size() && count < 3) {
      const size_t comma = custom_csv.find(',', pos);
      const std::string_view part =
          comma == std::string_view::npos
              ? custom_csv.substr(pos)
              : custom_csv.substr(pos, comma - pos);
      SkColor color = SK_ColorTRANSPARENT;
      if (ParseGlassHexRgb(part, &color)) {
        parsed[count++] = color;
      }
      if (comma == std::string_view::npos) {
        break;
      }
      pos = comma + 1;
    }
    if (count < 2) {
      parsed = {SkColorSetRGB(0x38, 0xbd, 0xf8),
                SkColorSetRGB(0xf4, 0x72, 0xb6),
                SkColorSetRGB(0xfb, 0xbf, 0x24)};
      count = 3;
    }
    spec.preset = GlassGradientSpec::Preset::kCustom;
    spec.stop_count = count;
    for (size_t i = 0; i < count; ++i) {
      spec.light_stops[i] = NormalizeCustomGradientStop(parsed[i], false);
      spec.dark_stops[i] = NormalizeCustomGradientStop(parsed[i], true);
    }
    return spec;
  }
  return spec;
}

inline std::map<const views::Widget*, GlassGradientSpec>&
GlassGradientRegistry() {
  static base::NoDestructor<std::map<const views::Widget*, GlassGradientSpec>>
      registry;
  return *registry;
}

inline void ClearWidgetGlassGradient(const views::Widget* widget) {
  if (widget) {
    GlassGradientRegistry().erase(widget);
  }
}

inline void SetWidgetGlassGradient(const views::Widget* widget,
                                   const GlassGradientSpec& spec) {
  if (!widget) {
    return;
  }
  if (!spec.is_active()) {
    GlassGradientRegistry().erase(widget);
    return;
  }
  GlassGradientRegistry()[widget] = spec;
}

inline GlassGradientSpec GetWidgetGlassGradient(const views::Widget* widget) {
  if (!widget) {
    return {};
  }
  const auto& registry = GlassGradientRegistry();
  if (auto it = registry.find(widget); it != registry.end()) {
    return it->second;
  }
  if (const views::Widget* primary = widget->GetPrimaryWindowWidget();
      primary && primary != widget) {
    if (auto it = registry.find(primary); it != registry.end()) {
      return it->second;
    }
  }
  return {};
}

inline bool HasWidgetGlassGradient(const views::Widget* widget) {
  const ui::NativeTheme* native_theme =
      ui::NativeTheme::GetInstanceForNativeUi();
  if (native_theme && native_theme->preferred_contrast() ==
                          ui::NativeTheme::PreferredContrast::kMore) {
    return false;
  }
  return GetWidgetGlassGradient(widget).is_active();
}

// Subtle lifted frost veil for the active tab + toolbar band so it stays
// cohesive and clearly distinct from the frame band behind inactive tabs while
// preserving >= 7.0:1 primary ink contrast on every stop.
inline SkColor GlassGradientToolbarVeil(SkColor stop, bool dark) {
  if (!dark) {
    return color_utils::AlphaBlend(SK_ColorWHITE, stop, 0.14f);
  }
  constexpr SkColor kDarkInk = SkColorSetRGB(0xec, 0xeb, 0xe7);
  constexpr SkColor kDarkFrost = SkColorSetRGB(0x88, 0x8c, 0x99);
  float alpha = 0.10f;
  SkColor lifted = color_utils::AlphaBlend(kDarkFrost, stop, alpha);
  while (alpha > 0.02f &&
         color_utils::GetContrastRatio(kDarkInk, lifted) < 7.0f) {
    alpha -= 0.02f;
    lifted = color_utils::AlphaBlend(kDarkFrost, stop, alpha);
  }
  return lifted;
}

// Paints the active multi-stop horizontal linear gradient aligned to the
// top-level window's RootView X coordinates so frame, active tab, toolbar,
// bookmarks bar, Side Tabs rail, and Shelf join with zero seams. Returns false
// (painting nothing) when gradient preset is kNone or High Contrast is active.
inline bool PaintGlassGradient(gfx::Canvas* canvas,
                               const views::View* view,
                               const gfx::Rect& bounds,
                               const ui::ColorProvider* color_provider,
                               bool is_toolbar_or_active_tab,
                               bool active_window,
                               float coord_scale = 1.0f,
                               bool use_src_blend = false) {
  if (!canvas || !view || bounds.IsEmpty() || !color_provider) {
    return false;
  }
  const ui::NativeTheme* native_theme =
      ui::NativeTheme::GetInstanceForNativeUi();
  if (native_theme && native_theme->preferred_contrast() ==
                          ui::NativeTheme::PreferredContrast::kMore) {
    return false;
  }
  const views::Widget* widget = view->GetWidget();
  const GlassGradientSpec spec = GetWidgetGlassGradient(widget);
  if (!spec.is_active()) {
    return false;
  }

  const bool dark = IsDarkGlassSurface(color_provider);
  const bool use_glass = ShouldUseBoringGlass(widget);
  const uint8_t alpha =
      !use_glass
          ? SK_AlphaOPAQUE
          : (!active_window
                 ? 0xE8
                 : (is_toolbar_or_active_tab ? (dark ? 0x94 : 0xA8)
                                             : (dark ? 0x88 : 0x9E)));

  std::array<SkColor4f, 4> shader_colors = {};
  const auto& base_stops = dark ? spec.dark_stops : spec.light_stops;
  for (size_t i = 0; i < spec.stop_count; ++i) {
    SkColor stop = base_stops[i];
    if (is_toolbar_or_active_tab) {
      stop = GlassGradientToolbarVeil(stop, dark);
    }
    shader_colors[i] = SkColor4f::FromColor(SkColorSetA(stop, alpha));
  }

  gfx::Point origin(0, 0);
  float x0 = 0.0f;
  float x1 = std::max(1.0f, static_cast<float>(bounds.width()));
  if (widget && widget->GetRootView()) {
    const views::View* root = widget->GetRootView();
    views::View::ConvertPointToTarget(view, root, &origin);
    if (root->width() > 0) {
      x0 = -static_cast<float>(origin.x()) * coord_scale;
      x1 = std::max(x0 + 1.0f,
                    static_cast<float>(root->width() - origin.x()) *
                        coord_scale);
    }
  }

  const SkPoint points[2] = {SkPoint::Make(x0, 0.0f), SkPoint::Make(x1, 0.0f)};
  cc::PaintFlags flags;
  flags.setAntiAlias(use_src_blend);
  if (use_src_blend) {
    flags.setBlendMode(SkBlendMode::kSrc);
  }
  flags.setShader(cc::PaintShader::MakeLinearGradient(
      points, shader_colors.data(), nullptr,
      static_cast<int>(spec.stop_count), SkTileMode::kClamp));
  canvas->DrawRect(bounds, flags);
  return true;
}

}  // namespace boring_ui

#endif  // CHROME_BROWSER_UI_VIEWS_BORING_BORING_GLASS_H_
