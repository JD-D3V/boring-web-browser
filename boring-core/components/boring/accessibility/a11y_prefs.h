// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_ACCESSIBILITY_A11Y_PREFS_H_
#define COMPONENTS_BORING_ACCESSIBILITY_A11Y_PREFS_H_

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>

namespace boring::accessibility {

// Pure C++20 Accessibility, Comfort Presets, and per-site zoom preferences
// engine for everyday users. Kept free of Chromium headers so standalone C++20
// unit probes and Chromium 159 builds compile and exercise the exact same
// production code with zero network calls and zero Chromium patches.

inline constexpr uint32_t kA11yPrefsSchemaVersion = 1;
inline constexpr std::string_view kStoreFileName = "Boring Accessibility";

inline constexpr int kMinZoomPct = 50;
inline constexpr int kMaxZoomPct = 300;
inline constexpr int kDefaultZoomPct = 100;

inline constexpr int kMinFontSizePxMin = 0;
inline constexpr int kMinFontSizePxMax = 24;
inline constexpr int kDefaultMinFontSizePx = 0;

inline constexpr size_t kMaxSiteZoomRules = 512;
inline constexpr size_t kMaxHostLength = 253;
inline constexpr size_t kMaxOriginLength = 512;

inline constexpr size_t kMaxJsonPayloadBytes = 512 * 1024;
inline constexpr size_t kMaxJsonDepth = 16;

enum class ComfortPreset {
  kStandard = 0,
  kLargePrint,
  kCalmMotion,
  kHighContrastFocus,
};

enum class A11yStatus {
  kOk = 0,
  kInvalidHost,
  kNotFound,
  kLimitReached,
};

enum class A11yPrefsParseStatus {
  kOk = 0,
  kRecoveredPartial,
  kNewerSchemaVersion,
  kFallbackToDefault,
};

enum class A11yIoStatus {
  kOk = 0,
  kNotFound,
  kRecoveredPartial,
  kNewerSchemaVersion,
  kFallbackToDefault,
  kIoError,
};

struct A11yPrefs {
  int default_zoom_pct = kDefaultZoomPct;
  int min_font_size_px = kDefaultMinFontSizePx;
  bool always_show_focus_ring = false;
  bool force_reduced_motion = false;
  bool high_legibility_font = false;
  bool underline_all_links = false;
  std::map<std::string, int> site_zoom_overrides;

  bool operator==(const A11yPrefs& other) const = default;
};

struct SiteZoomResolution {
  int zoom_pct = kDefaultZoomPct;
  bool matched_site_override = false;
  bool exact_match = false;
  std::string matched_rule_host;

  bool operator==(const SiteZoomResolution& other) const = default;
};

struct A11yPrefsParseResult {
  A11yPrefs prefs;
  A11yPrefsParseStatus status = A11yPrefsParseStatus::kOk;
  uint32_t parsed_schema_version = kA11yPrefsSchemaVersion;
  size_t repaired_fields = 0;
  size_t dropped_fields = 0;

  bool can_safely_overwrite() const {
    return status != A11yPrefsParseStatus::kNewerSchemaVersion;
  }
};

struct A11yLoadOptions {
  bool quarantine_corrupt_file = true;
};

struct A11yLoadResult {
  A11yIoStatus status = A11yIoStatus::kOk;
  A11yPrefs prefs;
  uint32_t parsed_schema_version = kA11yPrefsSchemaVersion;
  size_t repaired_fields = 0;
  size_t dropped_fields = 0;
  std::string backup_path;

  bool can_safely_overwrite() const {
    return status != A11yIoStatus::kNewerSchemaVersion &&
           status != A11yIoStatus::kIoError;
  }
};

// Numeric clamping helpers.
int ClampZoomPct(int zoom_pct);
int ClampMinFontSizePx(int px);

// Preset string serialization, case-insensitive parsing, and plain-language
// display strings (zero em dashes).
std::string_view PresetToString(ComfortPreset preset);
std::optional<ComfortPreset> PresetFromString(std::string_view value);
std::string_view PresetDisplayLabel(ComfortPreset preset);
std::string_view PresetDescription(ComfortPreset preset);

// One-click reversible ComfortPreset helpers.
// ApplyPreset updates global comfort fields to the preset values while
// preserving existing per-site zoom overrides. ResetToStandard restores
// kStandard defaults (optionally clearing per-site zoom overrides).
A11yPrefs MakePresetPrefs(ComfortPreset preset);
void ApplyPreset(A11yPrefs* prefs, ComfortPreset preset);
void ResetToStandard(A11yPrefs* prefs, bool clear_site_zoom_overrides = false);
std::optional<ComfortPreset> DetectComfortPreset(const A11yPrefs& prefs);

// Host normalization & dot-boundary rule matching for per-site zoom overrides.
// Accepts bare DNS/IPv4 hosts or http(s):// URLs, strips validated :port and a
// single trailing FQDN dot, lowercases ASCII, and rejects credentials, control
// bytes, invalid schemes, and malformed labels.
std::string NormalizeA11yHost(std::string_view raw_host_or_url);
bool HostMatchesZoomRule(std::string_view normalized_host,
                         std::string_view normalized_rule_host);

// Per-site zoom rule mutations (bounded to kMaxSiteZoomRules = 512).
A11yStatus SetSiteZoomOverride(A11yPrefs* prefs,
                               std::string_view raw_host_or_url,
                               int zoom_pct);
A11yStatus ClearSiteZoomOverride(A11yPrefs* prefs,
                                 std::string_view raw_host_or_url);
size_t ClearAllSiteZoomOverrides(A11yPrefs* prefs);

// Resolves the effective zoom percentage for `raw_host_or_url`:
// exact host match > longest dot-boundary parent rule > default_zoom_pct.
int ResolveZoomForHost(const A11yPrefs& prefs,
                       std::string_view raw_host_or_url);
SiteZoomResolution ResolveZoomDetailsForHost(const A11yPrefs& prefs,
                                             std::string_view raw_host_or_url);

// Returns a sanitized copy of `prefs` with all values clamped, host keys
// normalized, invalid host keys dropped, and site rules capped at
// kMaxSiteZoomRules.
A11yPrefs SanitizeA11yPrefs(A11yPrefs prefs, bool* was_repaired = nullptr);

// Deterministic local-only CSS injection generator (high-visibility 3px
// :focus-visible outlines, optional reduced-motion freeze, optional link
// underlines, optional local high-legibility font stack, optional min font
// size). Always emits zero remote URLs and zero @import directives.
std::string GenerateA11yStylesheet(const A11yPrefs& prefs);

// Deterministic canonical JSON serialization (fixed key order, sorted site
// zoom overrides, trailing newline).
std::string SerializeA11yPrefs(const A11yPrefs& prefs);

// Bounded, exception-free JSON parser with partial-corruption repair,
// kNewerSchemaVersion read-only guard, and safe fallback to defaults.
A11yPrefsParseResult ParseA11yPrefs(std::string_view json_text);

// Atomic disk persistence and corruption-quarantine (.corrupt.bak) loader.
A11yIoStatus SaveA11yPrefsFile(std::string_view file_path_utf8,
                               const A11yPrefs& prefs);
A11yLoadResult LoadA11yPrefsFile(std::string_view file_path_utf8,
                                 const A11yLoadOptions& options = {});

}  // namespace boring::accessibility

#endif  // COMPONENTS_BORING_ACCESSIBILITY_A11Y_PREFS_H_
