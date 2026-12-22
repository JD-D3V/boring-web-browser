// Copyright 2026 boring. BSD style license.
// Standalone C++20 probe exercising the real production Accessibility, Comfort
// Presets, per-site zoom override, CSS generator, JSON serializer/parser, and
// atomic disk persistence engine (`components/boring/accessibility/a11y_prefs.cc`).
// See boring-core/tools/tests/test_accessibility_core.py.

#include <cstdint>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>

#include "components/boring/accessibility/a11y_prefs.h"

namespace a11y = boring::accessibility;

namespace {

int HexVal(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}

std::string FromHexStr(std::string_view hex) {
  if (hex == "-") {
    return {};
  }
  std::string out;
  out.reserve(hex.size() / 2);
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    const int hi = HexVal(hex[i]);
    const int lo = HexVal(hex[i + 1]);
    if (hi < 0 || lo < 0) {
      break;
    }
    out.push_back(static_cast<char>((hi << 4) | lo));
  }
  return out;
}

std::string ToHexStr(std::string_view s) {
  if (s.empty()) {
    return "-";
  }
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(s.size() * 2);
  for (unsigned char c : s) {
    out.push_back(kHex[(c >> 4) & 0x0F]);
    out.push_back(kHex[c & 0x0F]);
  }
  return out;
}

const char* StatusName(a11y::A11yStatus status) {
  switch (status) {
    case a11y::A11yStatus::kOk:
      return "ok";
    case a11y::A11yStatus::kInvalidHost:
      return "invalid_host";
    case a11y::A11yStatus::kNotFound:
      return "not_found";
    case a11y::A11yStatus::kLimitReached:
      return "limit_reached";
  }
  return "unknown";
}

const char* ParseStatusName(a11y::A11yPrefsParseStatus status) {
  switch (status) {
    case a11y::A11yPrefsParseStatus::kOk:
      return "ok";
    case a11y::A11yPrefsParseStatus::kRecoveredPartial:
      return "recovered_partial";
    case a11y::A11yPrefsParseStatus::kNewerSchemaVersion:
      return "newer_schema_version";
    case a11y::A11yPrefsParseStatus::kFallbackToDefault:
      return "fallback_to_default";
  }
  return "unknown";
}

const char* IoStatusName(a11y::A11yIoStatus status) {
  switch (status) {
    case a11y::A11yIoStatus::kOk:
      return "ok";
    case a11y::A11yIoStatus::kNotFound:
      return "not_found";
    case a11y::A11yIoStatus::kRecoveredPartial:
      return "recovered_partial";
    case a11y::A11yIoStatus::kNewerSchemaVersion:
      return "newer_schema_version";
    case a11y::A11yIoStatus::kFallbackToDefault:
      return "fallback_to_default";
    case a11y::A11yIoStatus::kIoError:
      return "io_error";
  }
  return "unknown";
}

std::string DetectedPresetName(const a11y::A11yPrefs& prefs) {
  const auto detected = a11y::DetectComfortPreset(prefs);
  return detected.has_value() ? std::string(a11y::PresetToString(*detected))
                              : std::string("custom");
}

}  // namespace

int main() {
  a11y::A11yPrefs prefs;
  std::string line;
  while (std::getline(std::cin, line)) {
    if (!line.empty() && line.back() == '\r') {
      line.pop_back();
    }
    if (line.empty()) {
      continue;
    }
    std::istringstream in(line);
    std::string op;
    in >> op;

    if (op == "RESET") {
      prefs = a11y::A11yPrefs{};
      std::cout << ToHexStr(a11y::SerializeA11yPrefs(prefs)) << "\n";
    } else if (op == "CLAMP") {
      int zoom = 0;
      int min_font = 0;
      in >> zoom >> min_font;
      std::cout << a11y::ClampZoomPct(zoom) << " "
                << a11y::ClampMinFontSizePx(min_font) << "\n";
    } else if (op == "NORMALIZE_HOST") {
      std::string raw_hex;
      in >> raw_hex;
      std::cout << ToHexStr(a11y::NormalizeA11yHost(FromHexStr(raw_hex)))
                << "\n";
    } else if (op == "HOST_MATCH") {
      std::string host_hex;
      std::string rule_hex;
      in >> host_hex >> rule_hex;
      const bool ok =
          a11y::HostMatchesZoomRule(FromHexStr(host_hex), FromHexStr(rule_hex));
      std::cout << (ok ? 1 : 0) << "\n";
    } else if (op == "SET_GLOBAL") {
      int zoom = 100;
      int min_font = 0;
      int focus_ring = 0;
      int reduced_motion = 0;
      int high_legibility = 0;
      int underline_links = 0;
      in >> zoom >> min_font >> focus_ring >> reduced_motion >>
          high_legibility >> underline_links;

      a11y::A11yPrefs candidate = prefs;
      candidate.default_zoom_pct = zoom;
      candidate.min_font_size_px = min_font;
      candidate.always_show_focus_ring = (focus_ring != 0);
      candidate.force_reduced_motion = (reduced_motion != 0);
      candidate.high_legibility_font = (high_legibility != 0);
      candidate.underline_all_links = (underline_links != 0);

      bool was_repaired = false;
      prefs = a11y::SanitizeA11yPrefs(std::move(candidate), &was_repaired);
      std::cout << (was_repaired ? 1 : 0) << " " << DetectedPresetName(prefs)
                << " " << ToHexStr(a11y::SerializeA11yPrefs(prefs)) << "\n";
    } else if (op == "APPLY_PRESET") {
      std::string name;
      in >> name;
      const auto preset = a11y::PresetFromString(name);
      if (!preset.has_value()) {
        std::cout << "invalid_preset -\n";
      } else {
        a11y::ApplyPreset(&prefs, *preset);
        std::cout << DetectedPresetName(prefs) << " "
                  << ToHexStr(a11y::SerializeA11yPrefs(prefs)) << "\n";
      }
    } else if (op == "RESET_STANDARD") {
      int clear_sites = 0;
      in >> clear_sites;
      a11y::ResetToStandard(&prefs, clear_sites != 0);
      std::cout << DetectedPresetName(prefs) << " "
                << prefs.site_zoom_overrides.size() << " "
                << ToHexStr(a11y::SerializeA11yPrefs(prefs)) << "\n";
    } else if (op == "SET_SITE_ZOOM") {
      std::string host_hex;
      int zoom = 100;
      in >> host_hex >> zoom;
      const auto st =
          a11y::SetSiteZoomOverride(&prefs, FromHexStr(host_hex), zoom);
      std::cout << StatusName(st) << " " << prefs.site_zoom_overrides.size()
                << "\n";
    } else if (op == "CLEAR_SITE_ZOOM") {
      std::string host_hex;
      in >> host_hex;
      const auto st = a11y::ClearSiteZoomOverride(&prefs, FromHexStr(host_hex));
      std::cout << StatusName(st) << " " << prefs.site_zoom_overrides.size()
                << "\n";
    } else if (op == "CLEAR_ALL_SITES") {
      const size_t cleared = a11y::ClearAllSiteZoomOverrides(&prefs);
      std::cout << cleared << " " << prefs.site_zoom_overrides.size() << "\n";
    } else if (op == "FILL_SITE_ZOOM") {
      size_t count = 0;
      in >> count;
      size_t ok_count = 0;
      size_t limit_count = 0;
      for (size_t i = 0; i < count; ++i) {
        const std::string host = "site-" + std::to_string(i) + ".example.org";
        const auto st = a11y::SetSiteZoomOverride(&prefs, host, 110);
        if (st == a11y::A11yStatus::kOk) {
          ++ok_count;
        } else if (st == a11y::A11yStatus::kLimitReached) {
          ++limit_count;
        }
      }
      std::cout << ok_count << " " << limit_count << " "
                << prefs.site_zoom_overrides.size() << "\n";
    } else if (op == "RESOLVE_ZOOM") {
      std::string host_hex;
      in >> host_hex;
      const std::string raw = FromHexStr(host_hex);
      const int simple_zoom = a11y::ResolveZoomForHost(prefs, raw);
      const auto detail = a11y::ResolveZoomDetailsForHost(prefs, raw);
      std::cout << simple_zoom << " " << detail.zoom_pct << " "
                << (detail.matched_site_override ? 1 : 0) << " "
                << (detail.exact_match ? 1 : 0) << " "
                << ToHexStr(detail.matched_rule_host) << "\n";
    } else if (op == "CSS") {
      std::cout << ToHexStr(a11y::GenerateA11yStylesheet(prefs)) << "\n";
    } else if (op == "SERIALIZE") {
      std::cout << ToHexStr(a11y::SerializeA11yPrefs(prefs)) << "\n";
    } else if (op == "PARSE") {
      std::string json_hex;
      in >> json_hex;
      const auto res = a11y::ParseA11yPrefs(FromHexStr(json_hex));
      prefs = res.prefs;
      std::cout << ParseStatusName(res.status) << " "
                << res.parsed_schema_version << " " << res.repaired_fields
                << " " << res.dropped_fields << " "
                << (res.can_safely_overwrite() ? 1 : 0) << " "
                << ToHexStr(a11y::SerializeA11yPrefs(prefs)) << "\n";
    } else if (op == "PARSE_OVERSIZED") {
      size_t size_bytes = 0;
      in >> size_bytes;
      std::string huge = "{\"schema_version\":1,\"pad\":\"";
      if (size_bytes > huge.size() + 2) {
        huge.append(size_bytes - huge.size() - 2, 'a');
      }
      huge.append("\"}");
      const auto res = a11y::ParseA11yPrefs(huge);
      std::cout << ParseStatusName(res.status) << " "
                << (res.can_safely_overwrite() ? 1 : 0) << "\n";
    } else if (op == "PARSE_DEEP") {
      size_t depth = 0;
      in >> depth;
      std::string deep = "{\"schema_version\":1,\"nested\":";
      deep.append(depth, '[');
      deep.append(depth, ']');
      deep.push_back('}');
      const auto res = a11y::ParseA11yPrefs(deep);
      std::cout << ParseStatusName(res.status) << " "
                << (res.can_safely_overwrite() ? 1 : 0) << "\n";
    } else if (op == "SAVE") {
      std::string path_hex;
      in >> path_hex;
      const auto st = a11y::SaveA11yPrefsFile(FromHexStr(path_hex), prefs);
      std::cout << IoStatusName(st) << "\n";
    } else if (op == "LOAD") {
      std::string path_hex;
      int quarantine = 1;
      in >> path_hex >> quarantine;
      a11y::A11yLoadOptions opts;
      opts.quarantine_corrupt_file = (quarantine != 0);
      const auto res = a11y::LoadA11yPrefsFile(FromHexStr(path_hex), opts);
      prefs = res.prefs;
      std::cout << IoStatusName(res.status) << " " << res.parsed_schema_version
                << " " << res.repaired_fields << " " << res.dropped_fields
                << " " << (res.can_safely_overwrite() ? 1 : 0) << " "
                << ToHexStr(res.backup_path) << " "
                << ToHexStr(a11y::SerializeA11yPrefs(prefs)) << "\n";
    } else if (op == "LABELS") {
      std::string all;
      for (auto p :
           {a11y::ComfortPreset::kStandard, a11y::ComfortPreset::kLargePrint,
            a11y::ComfortPreset::kCalmMotion,
            a11y::ComfortPreset::kHighContrastFocus}) {
        if (!all.empty()) {
          all.push_back('|');
        }
        all.append(a11y::PresetDisplayLabel(p));
        all.push_back(':');
        all.append(a11y::PresetDescription(p));
      }
      std::cout << ToHexStr(all) << "\n";
    } else {
      std::cout << "UNKNOWN\n";
    }
  }
  return 0;
}
