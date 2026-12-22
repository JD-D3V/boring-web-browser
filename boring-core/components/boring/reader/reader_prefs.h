// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_READER_READER_PREFS_H_
#define COMPONENTS_BORING_READER_READER_PREFS_H_

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace boring::reader {

// Pure C++20 Reader Mode typography, theme, print-to-PDF CSS, and TTS speed
// preferences model. Kept free of Chromium headers so standalone C++20 unit
// probes and Chromium 159 builds compile and exercise the exact same
// production code with zero cloud calls and zero Chromium patches.

inline constexpr uint32_t kReaderPrefsSchemaVersion = 1;

inline constexpr int kMinFontSizePx = 14;
inline constexpr int kMaxFontSizePx = 32;
inline constexpr int kDefaultFontSizePx = 19;

inline constexpr double kMinLineHeight = 1.3;
inline constexpr double kMaxLineHeight = 2.2;
inline constexpr double kDefaultLineHeight = 1.65;

inline constexpr int kMinColumnWidthPx = 520;
inline constexpr int kMaxColumnWidthPx = 920;
inline constexpr int kDefaultColumnWidthPx = 680;

inline constexpr double kMinTtsRate = 0.6;
inline constexpr double kMaxTtsRate = 2.0;
inline constexpr double kDefaultTtsRate = 1.0;

inline constexpr size_t kMaxJsonPayloadBytes = 64 * 1024;
inline constexpr size_t kMaxJsonDepth = 8;

enum class ReaderFontFamily {
  kSerif = 0,
  kSans,
  kMono,
  kDyslexicFriendly,
};

enum class ReaderTheme {
  kAuto = 0,
  kLight,
  kSepia,
  kDark,
  kHighContrast,
};

struct ReaderPrefs {
  ReaderFontFamily font_family = ReaderFontFamily::kSerif;
  int font_size_px = kDefaultFontSizePx;
  double line_height = kDefaultLineHeight;
  int column_width_px = kDefaultColumnWidthPx;
  ReaderTheme theme = ReaderTheme::kAuto;
  double tts_rate = kDefaultTtsRate;

  bool operator==(const ReaderPrefs& other) const = default;
};

struct ReaderThemePalette {
  std::string_view color_scheme;
  std::string_view background;
  std::string_view surface;
  std::string_view text;
  std::string_view muted_text;
  std::string_view link;
  std::string_view border;
  std::string_view code_bg;
  std::string_view tts_highlight_bg;
  std::string_view tts_highlight_border;
  std::string_view focus_ring;
};

enum class ReaderPrefsParseStatus {
  kOk = 0,
  kRecoveredPartial,
  kNewerSchemaVersion,
  kFallbackToDefault,
};

struct ReaderPrefsParseResult {
  ReaderPrefs prefs;
  ReaderPrefsParseStatus status = ReaderPrefsParseStatus::kOk;
  uint32_t parsed_schema_version = kReaderPrefsSchemaVersion;
  size_t repaired_fields = 0;
  size_t dropped_fields = 0;

  bool can_safely_overwrite() const {
    return status != ReaderPrefsParseStatus::kNewerSchemaVersion;
  }
};

// Enum string serialization, case-insensitive parsing, display labels (zero
// em dashes), and strictly local OS font stacks (zero remote webfonts).
std::string_view FontFamilyToString(ReaderFontFamily family);
std::optional<ReaderFontFamily> FontFamilyFromString(std::string_view value);
std::string_view FontFamilyDisplayLabel(ReaderFontFamily family);
std::string_view FontFamilyCssStack(ReaderFontFamily family);

std::string_view ThemeToString(ReaderTheme theme);
std::optional<ReaderTheme> ThemeFromString(std::string_view value);
std::string_view ThemeDisplayLabel(ReaderTheme theme);

// Resolves a WCAG-checked static color palette for a theme. When `theme` is
// `kAuto`, `prefer_high_contrast` and `prefer_dark` pick the matching palette.
ReaderThemePalette ResolveThemePalette(ReaderTheme theme,
                                       bool prefer_dark = false,
                                       bool prefer_high_contrast = false);

// Numeric clamping helpers (NaN/Inf safe, deterministic two-decimal rounding
// for floating-point preferences).
int ClampFontSizePx(int px);
double ClampLineHeight(double line_height);
int ClampColumnWidthPx(int px);
double ClampTtsRate(double rate);

// Returns a sanitized copy of `prefs` with all fields guaranteed in range.
ReaderPrefs SanitizeReaderPrefs(ReaderPrefs prefs,
                                bool* was_repaired = nullptr);

// Deterministic CSS custom-property block for screen rendering. Always
// sanitizes `prefs` first and emits strictly local CSS with zero remote URLs.
std::string GenerateReaderCssVariables(const ReaderPrefs& prefs);

// Deterministic `@media print` stylesheet hiding reader chrome/controls and
// normalizing ink, margins, and print-header typography for clean PDF export.
std::string GenerateReaderPrintCss();

// Complete deterministic reader stylesheet combining custom properties,
// screen typography/TTS-highlight rules, and `@media print` print-to-PDF rules.
std::string GenerateReaderStylesheet(const ReaderPrefs& prefs);

// Deterministic canonical JSON serialization (sorted/fixed key order, trailing
// newline, locale-independent numeric formatting).
std::string SerializeReaderPrefs(const ReaderPrefs& prefs);

// Bounded, exception-free JSON parser with partial-corruption recovery,
// newer-schema read-only guard, and safe fallback to defaults.
ReaderPrefsParseResult ParseReaderPrefs(std::string_view json_text);

}  // namespace boring::reader

#endif  // COMPONENTS_BORING_READER_READER_PREFS_H_
