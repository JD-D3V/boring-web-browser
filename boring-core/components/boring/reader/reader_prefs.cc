// Copyright 2026 boring. BSD style license.

#include "components/boring/reader/reader_prefs.h"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <limits>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace boring::reader {

namespace {

constexpr ReaderThemePalette kLightPalette = {
    /*color_scheme=*/"light",
    /*background=*/"#ffffff",
    /*surface=*/"#f6f7f9",
    /*text=*/"#1c1e21",
    /*muted_text=*/"#525860",
    /*link=*/"#1a56db",
    /*border=*/"#d8dde6",
    /*code_bg=*/"#f1f3f6",
    /*tts_highlight_bg=*/"#fff3bf",
    /*tts_highlight_border=*/"#d97706",
    /*focus_ring=*/"#1d4ed8",
};

constexpr ReaderThemePalette kSepiaPalette = {
    /*color_scheme=*/"light",
    /*background=*/"#f4ecd8",
    /*surface=*/"#ebe0c5",
    /*text=*/"#3b2f21",
    /*muted_text=*/"#665540",
    /*link=*/"#8b4513",
    /*border=*/"#d5c5a3",
    /*code_bg=*/"#e8dcbe",
    /*tts_highlight_bg=*/"#f6df96",
    /*tts_highlight_border=*/"#a16207",
    /*focus_ring=*/"#9a3412",
};

constexpr ReaderThemePalette kDarkPalette = {
    /*color_scheme=*/"dark",
    /*background=*/"#181a1f",
    /*surface=*/"#22252c",
    /*text=*/"#e6e8ec",
    /*muted_text=*/"#a2a8b4",
    /*link=*/"#7cb3ff",
    /*border=*/"#353a45",
    /*code_bg=*/"#262a33",
    /*tts_highlight_bg=*/"#3b3419",
    /*tts_highlight_border=*/"#eab308",
    /*focus_ring=*/"#93c5fd",
};

constexpr ReaderThemePalette kHighContrastPalette = {
    /*color_scheme=*/"dark",
    /*background=*/"#000000",
    /*surface=*/"#121212",
    /*text=*/"#ffffff",
    /*muted_text=*/"#e5e5e5",
    /*link=*/"#ffea00",
    /*border=*/"#ffffff",
    /*code_bg=*/"#1a1a1a",
    /*tts_highlight_bg=*/"#003366",
    /*tts_highlight_border=*/"#ffea00",
    /*focus_ring=*/"#00ffff",
};

bool IsAsciiSpace(char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

std::string NormalizeAsciiToken(std::string_view raw) {
  size_t begin = 0;
  size_t end = raw.size();
  while (begin < end && IsAsciiSpace(raw[begin])) {
    ++begin;
  }
  while (end > begin && IsAsciiSpace(raw[end - 1])) {
    --end;
  }
  std::string out;
  out.reserve(end - begin);
  for (size_t i = begin; i < end; ++i) {
    const unsigned char c = static_cast<unsigned char>(raw[i]);
    if (c >= 'A' && c <= 'Z') {
      out.push_back(static_cast<char>(c - 'A' + 'a'));
    } else {
      out.push_back(static_cast<char>(c));
    }
  }
  return out;
}

bool IsValidFontFamilyEnum(ReaderFontFamily family) {
  switch (family) {
    case ReaderFontFamily::kSerif:
    case ReaderFontFamily::kSans:
    case ReaderFontFamily::kMono:
    case ReaderFontFamily::kDyslexicFriendly:
      return true;
  }
  return false;
}

bool IsValidThemeEnum(ReaderTheme theme) {
  switch (theme) {
    case ReaderTheme::kAuto:
    case ReaderTheme::kLight:
    case ReaderTheme::kSepia:
    case ReaderTheme::kDark:
    case ReaderTheme::kHighContrast:
      return true;
  }
  return false;
}

double RoundTwoDecimals(double value) {
  const double rounded = std::round(value * 100.0) / 100.0;
  return rounded == 0.0 ? 0.0 : rounded;
}

// Locale-independent formatter for positive numbers rounded to two decimal
// places (e.g. 1.0 -> "1.0", 1.65 -> "1.65", 0.6 -> "0.6").
std::string FormatHundredths(double value) {
  const double safe = std::isfinite(value) ? value : 0.0;
  const bool negative = safe < 0.0;
  const long long hundredths =
      static_cast<long long>(std::llround(std::fabs(safe) * 100.0));
  const long long whole = hundredths / 100;
  const long long frac = hundredths % 100;

  std::string out;
  if (negative && hundredths != 0) {
    out.push_back('-');
  }
  out.append(std::to_string(whole));
  out.push_back('.');
  if (frac % 10 == 0) {
    out.push_back(static_cast<char>('0' + (frac / 10)));
  } else {
    out.push_back(static_cast<char>('0' + (frac / 10)));
    out.push_back(static_cast<char>('0' + (frac % 10)));
  }
  return out;
}

void AppendPaletteVars(const ReaderThemePalette& palette,
                       std::string_view indent,
                       std::string* out) {
  out->append(indent);
  out->append("--boring-reader-bg: ");
  out->append(palette.background);
  out->append(";\n");

  out->append(indent);
  out->append("--boring-reader-surface: ");
  out->append(palette.surface);
  out->append(";\n");

  out->append(indent);
  out->append("--boring-reader-text: ");
  out->append(palette.text);
  out->append(";\n");

  out->append(indent);
  out->append("--boring-reader-muted: ");
  out->append(palette.muted_text);
  out->append(";\n");

  out->append(indent);
  out->append("--boring-reader-link: ");
  out->append(palette.link);
  out->append(";\n");

  out->append(indent);
  out->append("--boring-reader-border: ");
  out->append(palette.border);
  out->append(";\n");

  out->append(indent);
  out->append("--boring-reader-code-bg: ");
  out->append(palette.code_bg);
  out->append(";\n");

  out->append(indent);
  out->append("--boring-reader-tts-highlight-bg: ");
  out->append(palette.tts_highlight_bg);
  out->append(";\n");

  out->append(indent);
  out->append("--boring-reader-tts-highlight-border: ");
  out->append(palette.tts_highlight_border);
  out->append(";\n");

  out->append(indent);
  out->append("--boring-reader-focus-ring: ");
  out->append(palette.focus_ring);
  out->append(";\n");
}

// --- Zero-dependency, exception-free bounded JSON parser -------------------

struct JsonValue {
  enum class Type { kNull, kBool, kNumber, kString, kArray, kObject };

  Type type = Type::kNull;
  bool bool_val = false;
  bool is_integer = false;
  int64_t int_val = 0;
  double num_val = 0.0;
  std::string str_val;
  std::vector<JsonValue> array_val;
  std::map<std::string, JsonValue> obj_val;
};

class JsonReader {
 public:
  explicit JsonReader(std::string_view input) : input_(input) {}

  bool ParseDocument(JsonValue* out) {
    SkipWs();
    if (!ParseValue(out, 0)) {
      return false;
    }
    SkipWs();
    return pos_ == input_.size();
  }

 private:
  static constexpr size_t kMaxElementsPerContainer = 256;

  void SkipWs() {
    while (pos_ < input_.size() && IsAsciiSpace(input_[pos_])) {
      ++pos_;
    }
  }

  bool ParseValue(JsonValue* out, size_t depth) {
    if (depth > kMaxJsonDepth || pos_ >= input_.size()) {
      return false;
    }
    const char c = input_[pos_];
    if (c == '{') {
      return ParseObject(out, depth + 1);
    }
    if (c == '[') {
      return ParseArray(out, depth + 1);
    }
    if (c == '"') {
      out->type = JsonValue::Type::kString;
      return ParseString(&out->str_val);
    }
    if (c == 't') {
      if (input_.substr(pos_, 4) != "true") {
        return false;
      }
      pos_ += 4;
      out->type = JsonValue::Type::kBool;
      out->bool_val = true;
      return true;
    }
    if (c == 'f') {
      if (input_.substr(pos_, 5) != "false") {
        return false;
      }
      pos_ += 5;
      out->type = JsonValue::Type::kBool;
      out->bool_val = false;
      return true;
    }
    if (c == 'n') {
      if (input_.substr(pos_, 4) != "null") {
        return false;
      }
      pos_ += 4;
      out->type = JsonValue::Type::kNull;
      return true;
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
      return ParseNumber(out);
    }
    return false;
  }

  static void AppendUtf8(uint32_t cp, std::string* out) {
    if (cp <= 0x7F) {
      out->push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FF) {
      out->push_back(static_cast<char>(0xC0 | ((cp >> 6) & 0x1F)));
      out->push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0xFFFF) {
      out->push_back(static_cast<char>(0xE0 | ((cp >> 12) & 0x0F)));
      out->push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
      out->push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0x10FFFF) {
      out->push_back(static_cast<char>(0xF0 | ((cp >> 18) & 0x07)));
      out->push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
      out->push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
      out->push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
  }

  bool ParseHex4(uint16_t* out) {
    if (pos_ + 4 > input_.size()) {
      return false;
    }
    uint16_t val = 0;
    for (size_t i = 0; i < 4; ++i) {
      const char c = input_[pos_++];
      int d = -1;
      if (c >= '0' && c <= '9') {
        d = c - '0';
      } else if (c >= 'a' && c <= 'f') {
        d = c - 'a' + 10;
      } else if (c >= 'A' && c <= 'F') {
        d = c - 'A' + 10;
      }
      if (d < 0) {
        return false;
      }
      val = static_cast<uint16_t>((val << 4) | d);
    }
    *out = val;
    return true;
  }

  bool ParseString(std::string* out) {
    if (pos_ >= input_.size() || input_[pos_] != '"') {
      return false;
    }
    ++pos_;
    out->clear();
    while (pos_ < input_.size()) {
      const unsigned char c = static_cast<unsigned char>(input_[pos_++]);
      if (c == '"') {
        return true;
      }
      if (c < 0x20) {
        return false;
      }
      if (c != '\\') {
        out->push_back(static_cast<char>(c));
        continue;
      }
      if (pos_ >= input_.size()) {
        return false;
      }
      const char esc = input_[pos_++];
      switch (esc) {
        case '"':
        case '\\':
        case '/':
          out->push_back(esc);
          break;
        case 'b':
          out->push_back('\b');
          break;
        case 'f':
          out->push_back('\f');
          break;
        case 'n':
          out->push_back('\n');
          break;
        case 'r':
          out->push_back('\r');
          break;
        case 't':
          out->push_back('\t');
          break;
        case 'u': {
          uint16_t u1 = 0;
          if (!ParseHex4(&u1)) {
            return false;
          }
          uint32_t cp = u1;
          if (u1 >= 0xD800 && u1 <= 0xDBFF) {
            if (pos_ + 2 > input_.size() || input_[pos_] != '\\' ||
                input_[pos_ + 1] != 'u') {
              return false;
            }
            pos_ += 2;
            uint16_t u2 = 0;
            if (!ParseHex4(&u2) || u2 < 0xDC00 || u2 > 0xDFFF) {
              return false;
            }
            cp = 0x10000 + ((static_cast<uint32_t>(u1 - 0xD800) << 10) |
                            static_cast<uint32_t>(u2 - 0xDC00));
          } else if (u1 >= 0xDC00 && u1 <= 0xDFFF) {
            return false;
          }
          AppendUtf8(cp, out);
          break;
        }
        default:
          return false;
      }
    }
    return false;
  }

  bool ParseNumber(JsonValue* out) {
    bool negative = false;
    if (pos_ < input_.size() && input_[pos_] == '-') {
      negative = true;
      ++pos_;
    }
    if (pos_ >= input_.size() || input_[pos_] < '0' || input_[pos_] > '9') {
      return false;
    }

    uint64_t int_acc = 0;
    bool int_overflow = false;
    double value = 0.0;

    if (input_[pos_] == '0') {
      ++pos_;
      if (pos_ < input_.size() && input_[pos_] >= '0' && input_[pos_] <= '9') {
        return false;  // Leading zeros are invalid JSON.
      }
    } else {
      while (pos_ < input_.size() && input_[pos_] >= '0' &&
             input_[pos_] <= '9') {
        const uint64_t digit = static_cast<uint64_t>(input_[pos_++] - '0');
        value = value * 10.0 + static_cast<double>(digit);
        if (!int_overflow) {
          if (int_acc > (std::numeric_limits<uint64_t>::max() - digit) / 10) {
            int_overflow = true;
          } else {
            int_acc = int_acc * 10 + digit;
          }
        }
      }
    }

    bool has_frac = false;
    if (pos_ < input_.size() && input_[pos_] == '.') {
      has_frac = true;
      ++pos_;
      if (pos_ >= input_.size() || input_[pos_] < '0' || input_[pos_] > '9') {
        return false;
      }
      double frac_div = 10.0;
      while (pos_ < input_.size() && input_[pos_] >= '0' &&
             input_[pos_] <= '9') {
        const int digit = input_[pos_++] - '0';
        if (frac_div <= 1e18) {
          value += static_cast<double>(digit) / frac_div;
          frac_div *= 10.0;
        }
      }
    }

    bool has_exp = false;
    if (pos_ < input_.size() && (input_[pos_] == 'e' || input_[pos_] == 'E')) {
      has_exp = true;
      ++pos_;
      bool exp_neg = false;
      if (pos_ < input_.size() &&
          (input_[pos_] == '+' || input_[pos_] == '-')) {
        exp_neg = (input_[pos_] == '-');
        ++pos_;
      }
      if (pos_ >= input_.size() || input_[pos_] < '0' || input_[pos_] > '9') {
        return false;
      }
      int exp_val = 0;
      while (pos_ < input_.size() && input_[pos_] >= '0' &&
             input_[pos_] <= '9') {
        const int digit = input_[pos_++] - '0';
        if (exp_val < 10000) {
          exp_val = exp_val * 10 + digit;
        }
      }
      const int signed_exp = exp_neg ? -exp_val : exp_val;
      if (signed_exp > 308) {
        return false;
      }
      if (signed_exp < -324) {
        value = 0.0;
      } else {
        value *= std::pow(10.0, static_cast<double>(signed_exp));
      }
    }

    if (!std::isfinite(value)) {
      return false;
    }

    out->type = JsonValue::Type::kNumber;
    out->num_val = negative ? -value : value;
    if (out->num_val == 0.0) {
      out->num_val = 0.0;
    }

    out->is_integer = false;
    out->int_val = 0;
    if (!has_frac && !has_exp && !int_overflow) {
      if (negative) {
        constexpr uint64_t kMaxAbsNeg =
            static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) + 1ULL;
        if (int_acc < kMaxAbsNeg) {
          out->is_integer = true;
          out->int_val = -static_cast<int64_t>(int_acc);
        } else if (int_acc == kMaxAbsNeg) {
          out->is_integer = true;
          out->int_val = std::numeric_limits<int64_t>::min();
        }
      } else if (int_acc <=
                 static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
        out->is_integer = true;
        out->int_val = static_cast<int64_t>(int_acc);
      }
    }
    return true;
  }

  bool ParseArray(JsonValue* out, size_t depth) {
    if (depth > kMaxJsonDepth || pos_ >= input_.size() || input_[pos_] != '[') {
      return false;
    }
    ++pos_;
    out->type = JsonValue::Type::kArray;
    out->array_val.clear();
    SkipWs();
    if (pos_ < input_.size() && input_[pos_] == ']') {
      ++pos_;
      return true;
    }
    while (pos_ < input_.size()) {
      if (out->array_val.size() >= kMaxElementsPerContainer) {
        return false;
      }
      JsonValue elem;
      if (!ParseValue(&elem, depth)) {
        return false;
      }
      out->array_val.push_back(std::move(elem));
      SkipWs();
      if (pos_ >= input_.size()) {
        return false;
      }
      if (input_[pos_] == ']') {
        ++pos_;
        return true;
      }
      if (input_[pos_] != ',') {
        return false;
      }
      ++pos_;
      SkipWs();
    }
    return false;
  }

  bool ParseObject(JsonValue* out, size_t depth) {
    if (depth > kMaxJsonDepth || pos_ >= input_.size() || input_[pos_] != '{') {
      return false;
    }
    ++pos_;
    out->type = JsonValue::Type::kObject;
    out->obj_val.clear();
    SkipWs();
    if (pos_ < input_.size() && input_[pos_] == '}') {
      ++pos_;
      return true;
    }
    while (pos_ < input_.size()) {
      if (out->obj_val.size() >= kMaxElementsPerContainer) {
        return false;
      }
      std::string key;
      if (!ParseString(&key)) {
        return false;
      }
      SkipWs();
      if (pos_ >= input_.size() || input_[pos_] != ':') {
        return false;
      }
      ++pos_;
      SkipWs();
      JsonValue val;
      if (!ParseValue(&val, depth)) {
        return false;
      }
      out->obj_val[std::move(key)] = std::move(val);
      SkipWs();
      if (pos_ >= input_.size()) {
        return false;
      }
      if (input_[pos_] == '}') {
        ++pos_;
        return true;
      }
      if (input_[pos_] != ',') {
        return false;
      }
      ++pos_;
      SkipWs();
    }
    return false;
  }

  std::string_view input_;
  size_t pos_ = 0;
};

int ClampDoubleToIntRange(double value, int min_val, int max_val, int def_val) {
  if (!std::isfinite(value)) {
    return def_val;
  }
  if (value < static_cast<double>(min_val)) {
    return min_val;
  }
  if (value > static_cast<double>(max_val)) {
    return max_val;
  }
  return static_cast<int>(std::llround(value));
}

}  // namespace

std::string_view FontFamilyToString(ReaderFontFamily family) {
  switch (family) {
    case ReaderFontFamily::kSerif:
      return "serif";
    case ReaderFontFamily::kSans:
      return "sans";
    case ReaderFontFamily::kMono:
      return "mono";
    case ReaderFontFamily::kDyslexicFriendly:
      return "dyslexic_friendly";
  }
  return "serif";
}

std::optional<ReaderFontFamily> FontFamilyFromString(std::string_view value) {
  const std::string norm = NormalizeAsciiToken(value);
  if (norm == "serif") {
    return ReaderFontFamily::kSerif;
  }
  if (norm == "sans") {
    return ReaderFontFamily::kSans;
  }
  if (norm == "mono") {
    return ReaderFontFamily::kMono;
  }
  if (norm == "dyslexic_friendly") {
    return ReaderFontFamily::kDyslexicFriendly;
  }
  return std::nullopt;
}

std::string_view FontFamilyDisplayLabel(ReaderFontFamily family) {
  switch (family) {
    case ReaderFontFamily::kSerif:
      return "Serif";
    case ReaderFontFamily::kSans:
      return "Sans-serif";
    case ReaderFontFamily::kMono:
      return "Monospace";
    case ReaderFontFamily::kDyslexicFriendly:
      return "Dyslexia-friendly";
  }
  return "Serif";
}

std::string_view FontFamilyCssStack(ReaderFontFamily family) {
  switch (family) {
    case ReaderFontFamily::kSerif:
      return "Georgia, \"Iowan Old Style\", \"Palatino Linotype\", "
             "\"Book Antiqua\", Cambria, \"Times New Roman\", serif";
    case ReaderFontFamily::kSans:
      return "system-ui, -apple-system, \"Segoe UI\", Roboto, "
             "\"Helvetica Neue\", Arial, sans-serif";
    case ReaderFontFamily::kMono:
      return "\"Cascadia Mono\", \"SFMono-Regular\", Consolas, "
             "\"Liberation Mono\", Menlo, monospace";
    case ReaderFontFamily::kDyslexicFriendly:
      return "\"OpenDyslexic\", \"Atkinson Hyperlegible\", Verdana, Tahoma, "
             "\"Segoe UI\", sans-serif";
  }
  return "Georgia, serif";
}

std::string_view ThemeToString(ReaderTheme theme) {
  switch (theme) {
    case ReaderTheme::kAuto:
      return "auto";
    case ReaderTheme::kLight:
      return "light";
    case ReaderTheme::kSepia:
      return "sepia";
    case ReaderTheme::kDark:
      return "dark";
    case ReaderTheme::kHighContrast:
      return "high_contrast";
  }
  return "auto";
}

std::optional<ReaderTheme> ThemeFromString(std::string_view value) {
  const std::string norm = NormalizeAsciiToken(value);
  if (norm == "auto") {
    return ReaderTheme::kAuto;
  }
  if (norm == "light") {
    return ReaderTheme::kLight;
  }
  if (norm == "sepia") {
    return ReaderTheme::kSepia;
  }
  if (norm == "dark") {
    return ReaderTheme::kDark;
  }
  if (norm == "high_contrast") {
    return ReaderTheme::kHighContrast;
  }
  return std::nullopt;
}

std::string_view ThemeDisplayLabel(ReaderTheme theme) {
  switch (theme) {
    case ReaderTheme::kAuto:
      return "Auto";
    case ReaderTheme::kLight:
      return "Light";
    case ReaderTheme::kSepia:
      return "Sepia";
    case ReaderTheme::kDark:
      return "Dark";
    case ReaderTheme::kHighContrast:
      return "High contrast";
  }
  return "Auto";
}

ReaderThemePalette ResolveThemePalette(ReaderTheme theme,
                                       bool prefer_dark,
                                       bool prefer_high_contrast) {
  switch (theme) {
    case ReaderTheme::kLight:
      return kLightPalette;
    case ReaderTheme::kSepia:
      return kSepiaPalette;
    case ReaderTheme::kDark:
      return kDarkPalette;
    case ReaderTheme::kHighContrast:
      return kHighContrastPalette;
    case ReaderTheme::kAuto:
      if (prefer_high_contrast) {
        return kHighContrastPalette;
      }
      return prefer_dark ? kDarkPalette : kLightPalette;
  }
  return kLightPalette;
}

int ClampFontSizePx(int px) {
  return std::clamp(px, kMinFontSizePx, kMaxFontSizePx);
}

double ClampLineHeight(double line_height) {
  if (!std::isfinite(line_height)) {
    return kDefaultLineHeight;
  }
  const double clamped =
      std::clamp(line_height, kMinLineHeight, kMaxLineHeight);
  return RoundTwoDecimals(clamped);
}

int ClampColumnWidthPx(int px) {
  return std::clamp(px, kMinColumnWidthPx, kMaxColumnWidthPx);
}

double ClampTtsRate(double rate) {
  if (!std::isfinite(rate)) {
    return kDefaultTtsRate;
  }
  const double clamped = std::clamp(rate, kMinTtsRate, kMaxTtsRate);
  return RoundTwoDecimals(clamped);
}

ReaderPrefs SanitizeReaderPrefs(ReaderPrefs prefs, bool* was_repaired) {
  bool repaired = false;

  if (!IsValidFontFamilyEnum(prefs.font_family)) {
    prefs.font_family = ReaderFontFamily::kSerif;
    repaired = true;
  }

  const int clamped_font_size = ClampFontSizePx(prefs.font_size_px);
  if (clamped_font_size != prefs.font_size_px) {
    prefs.font_size_px = clamped_font_size;
    repaired = true;
  }

  const double clamped_line_height = ClampLineHeight(prefs.line_height);
  if (!std::isfinite(prefs.line_height) ||
      std::fabs(clamped_line_height - prefs.line_height) > 1e-9) {
    prefs.line_height = clamped_line_height;
    repaired = true;
  }

  const int clamped_column_width = ClampColumnWidthPx(prefs.column_width_px);
  if (clamped_column_width != prefs.column_width_px) {
    prefs.column_width_px = clamped_column_width;
    repaired = true;
  }

  if (!IsValidThemeEnum(prefs.theme)) {
    prefs.theme = ReaderTheme::kAuto;
    repaired = true;
  }

  const double clamped_tts_rate = ClampTtsRate(prefs.tts_rate);
  if (!std::isfinite(prefs.tts_rate) ||
      std::fabs(clamped_tts_rate - prefs.tts_rate) > 1e-9) {
    prefs.tts_rate = clamped_tts_rate;
    repaired = true;
  }

  if (was_repaired != nullptr) {
    *was_repaired = repaired;
  }
  return prefs;
}

std::string GenerateReaderCssVariables(const ReaderPrefs& prefs) {
  const ReaderPrefs safe = SanitizeReaderPrefs(prefs);
  const bool dyslexic =
      safe.font_family == ReaderFontFamily::kDyslexicFriendly;
  const ReaderThemePalette base_palette =
      ResolveThemePalette(safe.theme, /*prefer_dark=*/false,
                          /*prefer_high_contrast=*/false);

  std::string css;
  css.reserve(1024);
  css.append(":root {\n");
  css.append("  color-scheme: ");
  css.append(safe.theme == ReaderTheme::kAuto ? "light dark"
                                              : base_palette.color_scheme);
  css.append(";\n");
  css.append("  --boring-reader-theme: ");
  css.append(ThemeToString(safe.theme));
  css.append(";\n");
  css.append("  --boring-reader-font-family: ");
  css.append(FontFamilyCssStack(safe.font_family));
  css.append(";\n");
  css.append("  --boring-reader-font-size: ");
  css.append(std::to_string(safe.font_size_px));
  css.append("px;\n");
  css.append("  --boring-reader-line-height: ");
  css.append(FormatHundredths(safe.line_height));
  css.append(";\n");
  css.append("  --boring-reader-column-width: ");
  css.append(std::to_string(safe.column_width_px));
  css.append("px;\n");
  css.append("  --boring-reader-letter-spacing: ");
  css.append(dyslexic ? "0.04em" : "normal");
  css.append(";\n");
  css.append("  --boring-reader-word-spacing: ");
  css.append(dyslexic ? "0.12em" : "normal");
  css.append(";\n");
  css.append("  --boring-reader-tts-rate: ");
  css.append(FormatHundredths(safe.tts_rate));
  css.append(";\n");
  AppendPaletteVars(base_palette, "  ", &css);
  css.append("}\n");

  if (safe.theme == ReaderTheme::kAuto) {
    css.append("\n@media (prefers-color-scheme: dark) {\n");
    css.append("  :root {\n");
    AppendPaletteVars(kDarkPalette, "    ", &css);
    css.append("  }\n");
    css.append("}\n");

    css.append("\n@media (prefers-contrast: more) {\n");
    css.append("  :root {\n");
    AppendPaletteVars(kHighContrastPalette, "    ", &css);
    css.append("  }\n");
    css.append("}\n");
  }

  return css;
}

std::string GenerateReaderPrintCss() {
  return "@media print {\n"
         "  @page {\n"
         "    margin: 18mm 16mm;\n"
         "  }\n"
         "  :root {\n"
         "    color-scheme: light !important;\n"
         "  }\n"
         "  [data-boring-reader-chrome],\n"
         "  [data-boring-reader-toc],\n"
         "  [data-boring-reader-tts],\n"
         "  .boring-reader-chrome,\n"
         "  .boring-reader-toolbar,\n"
         "  .boring-reader-outline,\n"
         "  .boring-reader-tts-bar,\n"
         "  #reader-mode-toolbar,\n"
         "  #distiller-toolbar,\n"
         "  nav[data-boring-reader-outline],\n"
         "  button,\n"
         "  dialog {\n"
         "    display: none !important;\n"
         "    visibility: hidden !important;\n"
         "  }\n"
         "  [data-boring-reader-print-header] {\n"
         "    display: block !important;\n"
         "    margin: 0 0 14pt 0 !important;\n"
         "    padding: 0 0 8pt 0 !important;\n"
         "    border-bottom: 1pt solid #444444 !important;\n"
         "    color: #000000 !important;\n"
         "    background: transparent !important;\n"
         "  }\n"
         "  html,\n"
         "  body {\n"
         "    background: #ffffff !important;\n"
         "    color: #000000 !important;\n"
         "    margin: 0 !important;\n"
         "    padding: 0 !important;\n"
         "    font-family: var(--boring-reader-font-family) !important;\n"
         "    line-height: 1.5 !important;\n"
         "    box-shadow: none !important;\n"
         "  }\n"
         "  main,\n"
         "  article,\n"
         "  #main-content,\n"
         "  .boring-reader-article {\n"
         "    max-width: 100% !important;\n"
         "    width: auto !important;\n"
         "    margin: 0 !important;\n"
         "    padding: 0 !important;\n"
         "    background: #ffffff !important;\n"
         "    color: #000000 !important;\n"
         "  }\n"
         "  pre,\n"
         "  code {\n"
         "    background: #f4f4f4 !important;\n"
         "    color: #000000 !important;\n"
         "    border-color: #cccccc !important;\n"
         "  }\n"
         "  a {\n"
         "    color: #000000 !important;\n"
         "    text-decoration: underline !important;\n"
         "    overflow-wrap: anywhere;\n"
         "  }\n"
         "  h1,\n"
         "  h2,\n"
         "  h3,\n"
         "  h4 {\n"
         "    break-after: avoid;\n"
         "    page-break-after: avoid;\n"
         "  }\n"
         "  p,\n"
         "  blockquote,\n"
         "  pre,\n"
         "  figure,\n"
         "  table {\n"
         "    orphans: 3;\n"
         "    widows: 3;\n"
         "  }\n"
         "  pre,\n"
         "  blockquote,\n"
         "  figure,\n"
         "  img {\n"
         "    break-inside: avoid;\n"
         "    page-break-inside: avoid;\n"
         "  }\n"
         "  [data-boring-reader-tts-active=\"true\"],\n"
         "  .boring-reader-tts-active {\n"
         "    background: transparent !important;\n"
         "    outline: none !important;\n"
         "    box-shadow: none !important;\n"
         "  }\n"
         "}\n";
}

std::string GenerateReaderStylesheet(const ReaderPrefs& prefs) {
  std::string css = GenerateReaderCssVariables(prefs);
  css.append(
      "\n"
      "html,\n"
      "body {\n"
      "  background-color: var(--boring-reader-bg);\n"
      "  color: var(--boring-reader-text);\n"
      "  font-family: var(--boring-reader-font-family);\n"
      "  font-size: var(--boring-reader-font-size);\n"
      "  line-height: var(--boring-reader-line-height);\n"
      "  letter-spacing: var(--boring-reader-letter-spacing);\n"
      "  word-spacing: var(--boring-reader-word-spacing);\n"
      "}\n"
      "\n"
      "main,\n"
      "article,\n"
      "#main-content,\n"
      ".boring-reader-article {\n"
      "  max-width: var(--boring-reader-column-width);\n"
      "  margin-inline: auto;\n"
      "}\n"
      "\n"
      "a {\n"
      "  color: var(--boring-reader-link);\n"
      "}\n"
      "\n"
      "pre,\n"
      "code {\n"
      "  background-color: var(--boring-reader-code-bg);\n"
      "  border-color: var(--boring-reader-border);\n"
      "}\n"
      "\n"
      "[data-boring-reader-print-header] {\n"
      "  display: none;\n"
      "}\n"
      "\n"
      "[data-boring-reader-tts-active=\"true\"],\n"
      ".boring-reader-tts-active {\n"
      "  background-color: var(--boring-reader-tts-highlight-bg);\n"
      "  outline: 2px solid var(--boring-reader-tts-highlight-border);\n"
      "  outline-offset: 4px;\n"
      "  border-radius: 4px;\n"
      "}\n"
      "\n"
      ":focus-visible {\n"
      "  outline: 2px solid var(--boring-reader-focus-ring);\n"
      "  outline-offset: 2px;\n"
      "}\n"
      "\n"
      "@media (prefers-reduced-motion: reduce) {\n"
      "  * {\n"
      "    scroll-behavior: auto !important;\n"
      "    transition: none !important;\n"
      "  }\n"
      "}\n"
      "\n");
  css.append(GenerateReaderPrintCss());
  return css;
}

std::string SerializeReaderPrefs(const ReaderPrefs& prefs) {
  const ReaderPrefs safe = SanitizeReaderPrefs(prefs);
  std::string out;
  out.reserve(256);
  out.append("{\n");
  out.append("  \"schema_version\": ");
  out.append(std::to_string(kReaderPrefsSchemaVersion));
  out.append(",\n");
  out.append("  \"font_family\": \"");
  out.append(FontFamilyToString(safe.font_family));
  out.append("\",\n");
  out.append("  \"font_size_px\": ");
  out.append(std::to_string(safe.font_size_px));
  out.append(",\n");
  out.append("  \"line_height\": ");
  out.append(FormatHundredths(safe.line_height));
  out.append(",\n");
  out.append("  \"column_width_px\": ");
  out.append(std::to_string(safe.column_width_px));
  out.append(",\n");
  out.append("  \"theme\": \"");
  out.append(ThemeToString(safe.theme));
  out.append("\",\n");
  out.append("  \"tts_rate\": ");
  out.append(FormatHundredths(safe.tts_rate));
  out.append("\n}\n");
  return out;
}

ReaderPrefsParseResult ParseReaderPrefs(std::string_view json_text) {
  ReaderPrefsParseResult result;
  result.prefs = ReaderPrefs{};

  if (json_text.empty() || json_text.size() > kMaxJsonPayloadBytes) {
    result.status = ReaderPrefsParseStatus::kFallbackToDefault;
    return result;
  }

  JsonValue root;
  JsonReader reader(json_text);
  if (!reader.ParseDocument(&root) || root.type != JsonValue::Type::kObject) {
    result.status = ReaderPrefsParseStatus::kFallbackToDefault;
    return result;
  }

  bool newer_schema = false;
  size_t valid_known_fields = 0;

  // Check schema_version first.
  const auto schema_it = root.obj_val.find("schema_version");
  if (schema_it == root.obj_val.end() ||
      schema_it->second.type != JsonValue::Type::kNumber ||
      !schema_it->second.is_integer || schema_it->second.int_val <= 0 ||
      schema_it->second.int_val >
          static_cast<int64_t>(std::numeric_limits<uint32_t>::max())) {
    ++result.repaired_fields;
  } else {
    result.parsed_schema_version =
        static_cast<uint32_t>(schema_it->second.int_val);
    if (result.parsed_schema_version > kReaderPrefsSchemaVersion) {
      newer_schema = true;
    } else {
      ++valid_known_fields;
    }
  }

  // Count unknown top-level keys as dropped fields.
  for (const auto& [key, _val] : root.obj_val) {
    if (key != "schema_version" && key != "font_family" &&
        key != "font_size_px" && key != "line_height" &&
        key != "column_width_px" && key != "theme" && key != "tts_rate") {
      ++result.dropped_fields;
    }
  }

  // font_family
  if (const auto it = root.obj_val.find("font_family");
      it != root.obj_val.end() && it->second.type == JsonValue::Type::kString) {
    if (const auto parsed = FontFamilyFromString(it->second.str_val);
        parsed.has_value()) {
      result.prefs.font_family = *parsed;
      ++valid_known_fields;
      if (it->second.str_val != FontFamilyToString(*parsed)) {
        ++result.repaired_fields;
      }
    } else {
      ++result.repaired_fields;
    }
  } else {
    ++result.repaired_fields;
  }

  // font_size_px
  if (const auto it = root.obj_val.find("font_size_px");
      it != root.obj_val.end() && it->second.type == JsonValue::Type::kNumber) {
    const int clamped = ClampDoubleToIntRange(
        it->second.num_val, kMinFontSizePx, kMaxFontSizePx, kDefaultFontSizePx);
    result.prefs.font_size_px = clamped;
    ++valid_known_fields;
    if (!it->second.is_integer ||
        it->second.int_val != static_cast<int64_t>(clamped)) {
      ++result.repaired_fields;
    }
  } else {
    ++result.repaired_fields;
  }

  // line_height
  if (const auto it = root.obj_val.find("line_height");
      it != root.obj_val.end() && it->second.type == JsonValue::Type::kNumber) {
    const double clamped = ClampLineHeight(it->second.num_val);
    result.prefs.line_height = clamped;
    ++valid_known_fields;
    if (std::fabs(clamped - it->second.num_val) > 1e-9) {
      ++result.repaired_fields;
    }
  } else {
    ++result.repaired_fields;
  }

  // column_width_px
  if (const auto it = root.obj_val.find("column_width_px");
      it != root.obj_val.end() && it->second.type == JsonValue::Type::kNumber) {
    const int clamped = ClampDoubleToIntRange(
        it->second.num_val, kMinColumnWidthPx, kMaxColumnWidthPx,
        kDefaultColumnWidthPx);
    result.prefs.column_width_px = clamped;
    ++valid_known_fields;
    if (!it->second.is_integer ||
        it->second.int_val != static_cast<int64_t>(clamped)) {
      ++result.repaired_fields;
    }
  } else {
    ++result.repaired_fields;
  }

  // theme
  if (const auto it = root.obj_val.find("theme");
      it != root.obj_val.end() && it->second.type == JsonValue::Type::kString) {
    if (const auto parsed = ThemeFromString(it->second.str_val);
        parsed.has_value()) {
      result.prefs.theme = *parsed;
      ++valid_known_fields;
      if (it->second.str_val != ThemeToString(*parsed)) {
        ++result.repaired_fields;
      }
    } else {
      ++result.repaired_fields;
    }
  } else {
    ++result.repaired_fields;
  }

  // tts_rate
  if (const auto it = root.obj_val.find("tts_rate");
      it != root.obj_val.end() && it->second.type == JsonValue::Type::kNumber) {
    const double clamped = ClampTtsRate(it->second.num_val);
    result.prefs.tts_rate = clamped;
    ++valid_known_fields;
    if (std::fabs(clamped - it->second.num_val) > 1e-9) {
      ++result.repaired_fields;
    }
  } else {
    ++result.repaired_fields;
  }

  result.prefs = SanitizeReaderPrefs(result.prefs);

  if (newer_schema) {
    result.status = ReaderPrefsParseStatus::kNewerSchemaVersion;
  } else if (valid_known_fields == 0) {
    result.status = ReaderPrefsParseStatus::kFallbackToDefault;
  } else if (result.repaired_fields > 0 || result.dropped_fields > 0) {
    result.status = ReaderPrefsParseStatus::kRecoveredPartial;
  } else {
    result.status = ReaderPrefsParseStatus::kOk;
  }

  return result;
}

}  // namespace boring::reader
