// Copyright 2026 boring. BSD style license.
// Standalone C++20 probe exercising the real production Reader Mode
// preferences model, CSS custom-property / @media print generator, and
// bounded JSON serializer/parser (`components/boring/reader/reader_prefs.cc`).
// See boring-core/tools/tests/test_reader_ergonomics.py.

#include <cmath>
#include <cstdio>
#include <iostream>
#include <limits>
#include <sstream>
#include <string>
#include <string_view>

#include "components/boring/reader/reader_prefs.h"

namespace rdr = boring::reader;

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

double ParseDoubleToken(const std::string& token) {
  if (token == "nan") {
    return std::numeric_limits<double>::quiet_NaN();
  }
  if (token == "inf") {
    return std::numeric_limits<double>::infinity();
  }
  if (token == "-inf") {
    return -std::numeric_limits<double>::infinity();
  }
  return std::stod(token);
}

const char* ParseStatusName(rdr::ReaderPrefsParseStatus status) {
  switch (status) {
    case rdr::ReaderPrefsParseStatus::kOk:
      return "ok";
    case rdr::ReaderPrefsParseStatus::kRecoveredPartial:
      return "recovered_partial";
    case rdr::ReaderPrefsParseStatus::kNewerSchemaVersion:
      return "newer_schema_version";
    case rdr::ReaderPrefsParseStatus::kFallbackToDefault:
      return "fallback_to_default";
  }
  return "unknown";
}

}  // namespace

int main() {
  rdr::ReaderPrefs prefs;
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
      prefs = rdr::ReaderPrefs{};
      std::cout << ToHexStr(rdr::SerializeReaderPrefs(prefs)) << "\n";
    } else if (op == "CLAMP") {
      int font_size = 0;
      int col_width = 0;
      std::string lh_tok;
      std::string rate_tok;
      in >> font_size >> lh_tok >> col_width >> rate_tok;
      const int c_font = rdr::ClampFontSizePx(font_size);
      const double c_lh = rdr::ClampLineHeight(ParseDoubleToken(lh_tok));
      const int c_col = rdr::ClampColumnWidthPx(col_width);
      const double c_rate = rdr::ClampTtsRate(ParseDoubleToken(rate_tok));
      char buf[96];
      std::snprintf(buf, sizeof(buf), "%d %.2f %d %.2f", c_font, c_lh, c_col,
                    c_rate);
      std::cout << buf << "\n";
    } else if (op == "SET") {
      std::string family_str;
      std::string theme_str;
      std::string lh_tok;
      std::string rate_tok;
      int font_size = 0;
      int col_width = 0;
      in >> family_str >> font_size >> lh_tok >> col_width >> theme_str >>
          rate_tok;

      rdr::ReaderPrefs candidate;
      if (const auto fam = rdr::FontFamilyFromString(family_str);
          fam.has_value()) {
        candidate.font_family = *fam;
      } else {
        candidate.font_family = static_cast<rdr::ReaderFontFamily>(99);
      }
      candidate.font_size_px = font_size;
      candidate.line_height = ParseDoubleToken(lh_tok);
      candidate.column_width_px = col_width;
      if (const auto th = rdr::ThemeFromString(theme_str); th.has_value()) {
        candidate.theme = *th;
      } else {
        candidate.theme = static_cast<rdr::ReaderTheme>(99);
      }
      candidate.tts_rate = ParseDoubleToken(rate_tok);

      bool was_repaired = false;
      prefs = rdr::SanitizeReaderPrefs(candidate, &was_repaired);
      std::cout << (was_repaired ? 1 : 0) << " "
                << ToHexStr(rdr::SerializeReaderPrefs(prefs)) << "\n";
    } else if (op == "SERIALIZE") {
      std::cout << ToHexStr(rdr::SerializeReaderPrefs(prefs)) << "\n";
    } else if (op == "CSS") {
      std::cout << ToHexStr(rdr::GenerateReaderStylesheet(prefs)) << "\n";
    } else if (op == "CSS_VARS") {
      std::cout << ToHexStr(rdr::GenerateReaderCssVariables(prefs)) << "\n";
    } else if (op == "PRINT_CSS") {
      std::cout << ToHexStr(rdr::GenerateReaderPrintCss()) << "\n";
    } else if (op == "PARSE") {
      std::string json_hex;
      in >> json_hex;
      const auto res = rdr::ParseReaderPrefs(FromHexStr(json_hex));
      prefs = res.prefs;
      std::cout << ParseStatusName(res.status) << " "
                << res.parsed_schema_version << " " << res.repaired_fields
                << " " << res.dropped_fields << " "
                << (res.can_safely_overwrite() ? 1 : 0) << " "
                << ToHexStr(rdr::SerializeReaderPrefs(prefs)) << "\n";
    } else if (op == "PARSE_OVERSIZED") {
      size_t size_bytes = 0;
      in >> size_bytes;
      std::string huge = "{\"schema_version\":1,\"pad\":\"";
      if (size_bytes > huge.size() + 2) {
        huge.append(size_bytes - huge.size() - 2, 'a');
      }
      huge.append("\"}");
      const auto res = rdr::ParseReaderPrefs(huge);
      std::cout << ParseStatusName(res.status) << " "
                << (res.can_safely_overwrite() ? 1 : 0) << "\n";
    } else if (op == "PARSE_DEEP") {
      size_t depth = 0;
      in >> depth;
      std::string deep = "{\"schema_version\":1,\"nested\":";
      deep.append(depth, '[');
      deep.append(depth, ']');
      deep.push_back('}');
      const auto res = rdr::ParseReaderPrefs(deep);
      std::cout << ParseStatusName(res.status) << " "
                << (res.can_safely_overwrite() ? 1 : 0) << "\n";
    } else if (op == "LABELS") {
      std::string all;
      for (auto f : {rdr::ReaderFontFamily::kSerif,
                     rdr::ReaderFontFamily::kSans,
                     rdr::ReaderFontFamily::kMono,
                     rdr::ReaderFontFamily::kDyslexicFriendly}) {
        if (!all.empty()) {
          all.push_back('|');
        }
        all.append(rdr::FontFamilyDisplayLabel(f));
      }
      for (auto t : {rdr::ReaderTheme::kAuto, rdr::ReaderTheme::kLight,
                     rdr::ReaderTheme::kSepia, rdr::ReaderTheme::kDark,
                     rdr::ReaderTheme::kHighContrast}) {
        all.push_back('|');
        all.append(rdr::ThemeDisplayLabel(t));
      }
      std::cout << ToHexStr(all) << "\n";
    } else {
      std::cout << "UNKNOWN\n";
    }
  }
  return 0;
}
