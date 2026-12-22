// Copyright 2026 boring. BSD style license.

#include "components/boring/accessibility/a11y_prefs.h"

#include <algorithm>
#include <atomic>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <limits>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace boring::accessibility {

namespace {

constexpr size_t kMaxJsonNodes = 4096;
constexpr size_t kMaxJsonStringLength = 4096;
constexpr size_t kMaxElementsPerContainer = 2048;

char ToLowerAsciiChar(char c) {
  if (c >= 'A' && c <= 'Z') {
    return static_cast<char>(c - 'A' + 'a');
  }
  return c;
}

bool IsAsciiSpace(char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

std::string_view TrimAscii(std::string_view s) {
  size_t begin = 0;
  while (begin < s.size() && IsAsciiSpace(s[begin])) {
    ++begin;
  }
  size_t end = s.size();
  while (end > begin && IsAsciiSpace(s[end - 1])) {
    --end;
  }
  return s.substr(begin, end - begin);
}

std::string NormalizeAsciiToken(std::string_view raw) {
  const std::string_view trimmed = TrimAscii(raw);
  std::string out;
  out.reserve(trimmed.size());
  for (char c : trimmed) {
    out.push_back(ToLowerAsciiChar(c));
  }
  return out;
}

bool EqualsIgnoreCaseAscii(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) {
    return false;
  }
  for (size_t i = 0; i < a.size(); ++i) {
    if (ToLowerAsciiChar(a[i]) != ToLowerAsciiChar(b[i])) {
      return false;
    }
  }
  return true;
}

bool IsAllDigitsOrDots(std::string_view host) {
  if (host.empty()) {
    return false;
  }
  for (char c : host) {
    if (!((c >= '0' && c <= '9') || c == '.')) {
      return false;
    }
  }
  return true;
}

bool ValidatePort(std::string_view port_str) {
  if (port_str.empty() || port_str.size() > 5) {
    return false;
  }
  for (char c : port_str) {
    if (c < '0' || c > '9') {
      return false;
    }
  }
  uint32_t port = 0;
  const auto res =
      std::from_chars(port_str.data(), port_str.data() + port_str.size(), port);
  return res.ec == std::errc{} &&
         res.ptr == port_str.data() + port_str.size() && port >= 1 &&
         port <= 65535;
}

bool IsValidNormalizedDnsOrIpv4Host(std::string_view host) {
  if (host.empty() || host.size() > kMaxHostLength) {
    return false;
  }
  if (host.front() == '.' || host.back() == '.') {
    return false;
  }

  size_t label_start = 0;
  size_t label_count = 0;
  bool all_labels_numeric = true;

  while (label_start < host.size()) {
    const size_t dot = host.find('.', label_start);
    const size_t label_end = dot == std::string_view::npos ? host.size() : dot;
    const size_t label_len = label_end - label_start;
    if (label_len == 0 || label_len > 63) {
      return false;
    }

    const std::string_view label = host.substr(label_start, label_len);
    if (label.front() == '-' || label.back() == '-') {
      return false;
    }

    bool label_numeric = true;
    for (char c : label) {
      const bool is_digit = c >= '0' && c <= '9';
      const bool is_lower = c >= 'a' && c <= 'z';
      if (!is_digit && !is_lower && c != '-') {
        return false;
      }
      if (!is_digit) {
        label_numeric = false;
      }
    }
    if (!label_numeric) {
      all_labels_numeric = false;
    }

    ++label_count;
    if (dot == std::string_view::npos) {
      break;
    }
    label_start = dot + 1;
  }

  if (all_labels_numeric) {
    // Allow strictly valid dotted-quad IPv4 literals (4 octets in 0..255,
    // rejecting leading zeros to prevent octal ambiguity).
    if (label_count != 4) {
      return false;
    }
    size_t pos = 0;
    for (int i = 0; i < 4; ++i) {
      const size_t dot = host.find('.', pos);
      const std::string_view octet =
          dot == std::string_view::npos ? host.substr(pos)
                                        : host.substr(pos, dot - pos);
      if (octet.empty() || octet.size() > 3) {
        return false;
      }
      if (octet.size() > 1 && octet.front() == '0') {
        return false;
      }
      unsigned val = 0;
      const auto res =
          std::from_chars(octet.data(), octet.data() + octet.size(), val);
      if (res.ec != std::errc{} || res.ptr != octet.data() + octet.size() ||
          val > 255) {
        return false;
      }
      pos = dot + 1;
    }
    return true;
  }

  if (label_count == 1) {
    return host == "localhost";
  }

  // Final label (TLD) must contain at least one ASCII letter.
  const size_t last_dot = host.rfind('.');
  const std::string_view tld = host.substr(last_dot + 1);
  for (char c : tld) {
    if (c >= 'a' && c <= 'z') {
      return true;
    }
  }
  return false;
}

bool GlobalFieldsEqual(const A11yPrefs& a, const A11yPrefs& b) {
  return a.default_zoom_pct == b.default_zoom_pct &&
         a.min_font_size_px == b.min_font_size_px &&
         a.always_show_focus_ring == b.always_show_focus_ring &&
         a.force_reduced_motion == b.force_reduced_motion &&
         a.high_legibility_font == b.high_legibility_font &&
         a.underline_all_links == b.underline_all_links;
}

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

void AppendJsonEscapedString(std::string_view s, std::string* out) {
  out->push_back('"');
  static constexpr char kHex[] = "0123456789abcdef";
  for (unsigned char c : s) {
    switch (c) {
      case '"':
        out->append("\\\"");
        break;
      case '\\':
        out->append("\\\\");
        break;
      case '\b':
        out->append("\\b");
        break;
      case '\f':
        out->append("\\f");
        break;
      case '\n':
        out->append("\\n");
        break;
      case '\r':
        out->append("\\r");
        break;
      case '\t':
        out->append("\\t");
        break;
      default:
        if (c < 0x20) {
          out->append("\\u00");
          out->push_back(kHex[(c >> 4) & 0x0F]);
          out->push_back(kHex[c & 0x0F]);
        } else {
          out->push_back(static_cast<char>(c));
        }
        break;
    }
  }
  out->push_back('"');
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
  void SkipWs() {
    while (pos_ < input_.size() && IsAsciiSpace(input_[pos_])) {
      ++pos_;
    }
  }

  bool ParseValue(JsonValue* out, size_t depth) {
    if (depth > kMaxJsonDepth || pos_ >= input_.size()) {
      return false;
    }
    if (++node_count_ > kMaxJsonNodes) {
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
      if (out->size() >= kMaxJsonStringLength) {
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
  size_t node_count_ = 0;
};

// --- Filesystem helpers (UTF-8 paths, atomic replace, quarantine) ----------

std::filesystem::path Utf8ToPath(std::string_view utf8) {
  return std::filesystem::path(
      std::u8string_view(reinterpret_cast<const char8_t*>(utf8.data()),
                         utf8.size()));
}

std::string PathToUtf8(const std::filesystem::path& path) {
  const std::u8string u8 = path.u8string();
  return std::string(reinterpret_cast<const char*>(u8.data()), u8.size());
}

uint64_t NextTempCounter() {
  static std::atomic<uint64_t> counter{0};
  return counter.fetch_add(1, std::memory_order_relaxed);
}

bool WriteAtomically(const std::filesystem::path& target,
                     std::string_view data) {
  std::error_code ec;
  const std::filesystem::path parent = target.parent_path();
  if (!parent.empty()) {
    std::filesystem::create_directories(parent, ec);
    if (ec) {
      return false;
    }
  }

#if defined(_WIN32)
  const unsigned long pid = GetCurrentProcessId();
#else
  const unsigned long pid = static_cast<unsigned long>(getpid());
#endif
  const std::filesystem::path tmp =
      target.parent_path() /
      (target.filename().native() +
#if defined(_WIN32)
       L".tmp." + std::to_wstring(pid) + L"." +
       std::to_wstring(NextTempCounter()));
#else
       ".tmp." + std::to_string(pid) + "." +
       std::to_string(NextTempCounter()));
#endif

  {
    std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) {
      return false;
    }
    if (!data.empty()) {
      out.write(data.data(), static_cast<std::streamsize>(data.size()));
    }
    out.flush();
    if (!out.good()) {
      out.close();
      std::filesystem::remove(tmp, ec);
      return false;
    }
  }

#if defined(_WIN32)
  const BOOL moved = MoveFileExW(
      tmp.c_str(), target.c_str(),
      MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
  if (!moved) {
    std::filesystem::remove(tmp, ec);
    return false;
  }
#else
  std::filesystem::rename(tmp, target, ec);
  if (ec) {
    std::filesystem::remove(tmp, ec);
    return false;
  }
#endif
  return true;
}

bool QuarantineCorruptFile(const std::filesystem::path& source,
                           std::string* out_backup_path) {
  std::error_code ec;
  const std::filesystem::path backup =
      source.parent_path() /
      (source.filename().native() +
#if defined(_WIN32)
       L".corrupt.bak");
#else
       ".corrupt.bak");
#endif
  std::filesystem::copy_file(
      source, backup, std::filesystem::copy_options::overwrite_existing, ec);
  if (ec) {
    return false;
  }
  if (out_backup_path) {
    *out_backup_path = PathToUtf8(backup);
  }
  return true;
}

}  // namespace

int ClampZoomPct(int zoom_pct) {
  return std::clamp(zoom_pct, kMinZoomPct, kMaxZoomPct);
}

int ClampMinFontSizePx(int px) {
  return std::clamp(px, kMinFontSizePxMin, kMinFontSizePxMax);
}

std::string_view PresetToString(ComfortPreset preset) {
  switch (preset) {
    case ComfortPreset::kStandard:
      return "standard";
    case ComfortPreset::kLargePrint:
      return "large_print";
    case ComfortPreset::kCalmMotion:
      return "calm_motion";
    case ComfortPreset::kHighContrastFocus:
      return "high_contrast_focus";
  }
  return "standard";
}

std::optional<ComfortPreset> PresetFromString(std::string_view value) {
  const std::string norm = NormalizeAsciiToken(value);
  if (norm == "standard") {
    return ComfortPreset::kStandard;
  }
  if (norm == "large_print" || norm == "large-print") {
    return ComfortPreset::kLargePrint;
  }
  if (norm == "calm_motion" || norm == "calm-motion") {
    return ComfortPreset::kCalmMotion;
  }
  if (norm == "high_contrast_focus" || norm == "high-contrast-focus") {
    return ComfortPreset::kHighContrastFocus;
  }
  return std::nullopt;
}

std::string_view PresetDisplayLabel(ComfortPreset preset) {
  switch (preset) {
    case ComfortPreset::kStandard:
      return "Standard";
    case ComfortPreset::kLargePrint:
      return "Large Print";
    case ComfortPreset::kCalmMotion:
      return "Calm Motion";
    case ComfortPreset::kHighContrastFocus:
      return "High-Contrast Focus";
  }
  return "Standard";
}

std::string_view PresetDescription(ComfortPreset preset) {
  switch (preset) {
    case ComfortPreset::kStandard:
      return "Default zoom, font size, motion, and page styling.";
    case ComfortPreset::kLargePrint:
      return "125% zoom, 16px minimum text size, always-visible focus rings, "
             "and underlined links.";
    case ComfortPreset::kCalmMotion:
      return "Reduces page animations and keeps keyboard focus rings clearly "
             "visible.";
    case ComfortPreset::kHighContrastFocus:
      return "125% zoom, high-visibility focus rings, underlined links, and "
             "reduced motion.";
  }
  return "Default zoom, font size, motion, and page styling.";
}

A11yPrefs MakePresetPrefs(ComfortPreset preset) {
  A11yPrefs prefs;
  switch (preset) {
    case ComfortPreset::kStandard:
      break;
    case ComfortPreset::kLargePrint:
      prefs.default_zoom_pct = 125;
      prefs.min_font_size_px = 16;
      prefs.always_show_focus_ring = true;
      prefs.force_reduced_motion = false;
      prefs.high_legibility_font = false;
      prefs.underline_all_links = true;
      break;
    case ComfortPreset::kCalmMotion:
      prefs.default_zoom_pct = 100;
      prefs.min_font_size_px = 0;
      prefs.always_show_focus_ring = true;
      prefs.force_reduced_motion = true;
      prefs.high_legibility_font = false;
      prefs.underline_all_links = false;
      break;
    case ComfortPreset::kHighContrastFocus:
      prefs.default_zoom_pct = 125;
      prefs.min_font_size_px = 0;
      prefs.always_show_focus_ring = true;
      prefs.force_reduced_motion = true;
      prefs.high_legibility_font = false;
      prefs.underline_all_links = true;
      break;
  }
  return prefs;
}

void ApplyPreset(A11yPrefs* prefs, ComfortPreset preset) {
  if (!prefs) {
    return;
  }
  const A11yPrefs target = MakePresetPrefs(preset);
  prefs->default_zoom_pct = target.default_zoom_pct;
  prefs->min_font_size_px = target.min_font_size_px;
  prefs->always_show_focus_ring = target.always_show_focus_ring;
  prefs->force_reduced_motion = target.force_reduced_motion;
  prefs->high_legibility_font = target.high_legibility_font;
  prefs->underline_all_links = target.underline_all_links;
}

void ResetToStandard(A11yPrefs* prefs, bool clear_site_zoom_overrides) {
  if (!prefs) {
    return;
  }
  ApplyPreset(prefs, ComfortPreset::kStandard);
  if (clear_site_zoom_overrides) {
    prefs->site_zoom_overrides.clear();
  }
}

std::optional<ComfortPreset> DetectComfortPreset(const A11yPrefs& prefs) {
  const A11yPrefs safe = SanitizeA11yPrefs(prefs);
  for (ComfortPreset preset :
       {ComfortPreset::kStandard, ComfortPreset::kLargePrint,
        ComfortPreset::kCalmMotion, ComfortPreset::kHighContrastFocus}) {
    if (GlobalFieldsEqual(safe, MakePresetPrefs(preset))) {
      return preset;
    }
  }
  return std::nullopt;
}

std::string NormalizeA11yHost(std::string_view raw_host_or_url) {
  std::string_view s = TrimAscii(raw_host_or_url);
  if (s.empty() || s.size() > kMaxOriginLength) {
    return {};
  }

  for (unsigned char c : s) {
    if (c <= 0x20 || c >= 0x7F || c == '\\' || c == '"' || c == '\'' ||
        c == '<' || c == '>' || c == '`') {
      return {};
    }
  }

  const size_t scheme_sep = s.find("://");
  if (scheme_sep != std::string_view::npos) {
    const std::string_view scheme = s.substr(0, scheme_sep);
    if (!EqualsIgnoreCaseAscii(scheme, "http") &&
        !EqualsIgnoreCaseAscii(scheme, "https")) {
      return {};
    }
    s = s.substr(scheme_sep + 3);
    const size_t path_pos = s.find_first_of("/?#");
    if (path_pos != std::string_view::npos) {
      s = s.substr(0, path_pos);
    }
  } else {
    if (s.find_first_of("/?#") != std::string_view::npos) {
      return {};
    }
    const size_t colon = s.find(':');
    if (colon != std::string_view::npos) {
      const std::string_view after_colon = s.substr(colon + 1);
      if (!ValidatePort(after_colon)) {
        return {};
      }
      s = s.substr(0, colon);
    }
  }

  // Reject userinfo/credentials in authority ("user:pass@host").
  if (s.find('@') != std::string_view::npos) {
    return {};
  }

  // Strip validated :port if still present (from http(s)://host:port/...).
  const size_t port_colon = s.find(':');
  if (port_colon != std::string_view::npos) {
    const std::string_view port_str = s.substr(port_colon + 1);
    if (!ValidatePort(port_str)) {
      return {};
    }
    s = s.substr(0, port_colon);
  }

  // Strip a single trailing FQDN dot ("docs.example.org." -> "docs.example.org").
  if (!s.empty() && s.back() == '.') {
    s.remove_suffix(1);
  }
  if (s.empty() || s.size() > kMaxHostLength) {
    return {};
  }

  std::string lowered;
  lowered.reserve(s.size());
  for (char c : s) {
    lowered.push_back(ToLowerAsciiChar(c));
  }

  if (!IsValidNormalizedDnsOrIpv4Host(lowered)) {
    return {};
  }
  return lowered;
}

bool HostMatchesZoomRule(std::string_view normalized_host,
                         std::string_view normalized_rule_host) {
  if (normalized_host.empty() || normalized_rule_host.empty()) {
    return false;
  }
  if (!IsValidNormalizedDnsOrIpv4Host(normalized_host) ||
      !IsValidNormalizedDnsOrIpv4Host(normalized_rule_host)) {
    return false;
  }
  if (normalized_host == normalized_rule_host) {
    return true;
  }
  // Never allow suffix matching against IPv4 literals or localhost.
  if (IsAllDigitsOrDots(normalized_rule_host) ||
      normalized_rule_host == "localhost") {
    return false;
  }
  if (normalized_host.size() <= normalized_rule_host.size()) {
    return false;
  }
  const size_t prefix_len =
      normalized_host.size() - normalized_rule_host.size();
  return normalized_host[prefix_len - 1] == '.' &&
         normalized_host.substr(prefix_len) == normalized_rule_host;
}

A11yStatus SetSiteZoomOverride(A11yPrefs* prefs,
                               std::string_view raw_host_or_url,
                               int zoom_pct) {
  if (!prefs) {
    return A11yStatus::kInvalidHost;
  }
  const std::string normalized = NormalizeA11yHost(raw_host_or_url);
  if (normalized.empty()) {
    return A11yStatus::kInvalidHost;
  }
  const int clamped = ClampZoomPct(zoom_pct);
  const auto existing = prefs->site_zoom_overrides.find(normalized);
  if (existing != prefs->site_zoom_overrides.end()) {
    existing->second = clamped;
    return A11yStatus::kOk;
  }
  if (prefs->site_zoom_overrides.size() >= kMaxSiteZoomRules) {
    return A11yStatus::kLimitReached;
  }
  prefs->site_zoom_overrides.emplace(normalized, clamped);
  return A11yStatus::kOk;
}

A11yStatus ClearSiteZoomOverride(A11yPrefs* prefs,
                                 std::string_view raw_host_or_url) {
  if (!prefs) {
    return A11yStatus::kInvalidHost;
  }
  const std::string normalized = NormalizeA11yHost(raw_host_or_url);
  if (normalized.empty()) {
    return A11yStatus::kInvalidHost;
  }
  const auto it = prefs->site_zoom_overrides.find(normalized);
  if (it == prefs->site_zoom_overrides.end()) {
    return A11yStatus::kNotFound;
  }
  prefs->site_zoom_overrides.erase(it);
  return A11yStatus::kOk;
}

size_t ClearAllSiteZoomOverrides(A11yPrefs* prefs) {
  if (!prefs) {
    return 0;
  }
  const size_t cleared = prefs->site_zoom_overrides.size();
  prefs->site_zoom_overrides.clear();
  return cleared;
}

SiteZoomResolution ResolveZoomDetailsForHost(const A11yPrefs& prefs,
                                             std::string_view raw_host_or_url) {
  SiteZoomResolution result;
  result.zoom_pct = ClampZoomPct(prefs.default_zoom_pct);

  const std::string normalized = NormalizeA11yHost(raw_host_or_url);
  if (normalized.empty()) {
    return result;
  }

  // 1. Exact normalized host match wins first.
  const auto exact_it = prefs.site_zoom_overrides.find(normalized);
  if (exact_it != prefs.site_zoom_overrides.end()) {
    result.zoom_pct = ClampZoomPct(exact_it->second);
    result.matched_site_override = true;
    result.exact_match = true;
    result.matched_rule_host = exact_it->first;
    return result;
  }

  // 2. Walk dot-boundary parent suffixes from longest (most specific) to
  //    shortest. Skip IPv4 literals and localhost.
  if (!IsAllDigitsOrDots(normalized) && normalized != "localhost") {
    size_t pos = 0;
    while (true) {
      const size_t dot = normalized.find('.', pos);
      if (dot == std::string::npos || dot + 1 >= normalized.size()) {
        break;
      }
      const std::string suffix = normalized.substr(dot + 1);
      const auto it = prefs.site_zoom_overrides.find(suffix);
      if (it != prefs.site_zoom_overrides.end() &&
          HostMatchesZoomRule(normalized, it->first)) {
        result.zoom_pct = ClampZoomPct(it->second);
        result.matched_site_override = true;
        result.exact_match = false;
        result.matched_rule_host = it->first;
        return result;
      }
      pos = dot + 1;
    }
  }

  return result;
}

int ResolveZoomForHost(const A11yPrefs& prefs,
                       std::string_view raw_host_or_url) {
  return ResolveZoomDetailsForHost(prefs, raw_host_or_url).zoom_pct;
}

A11yPrefs SanitizeA11yPrefs(A11yPrefs prefs, bool* was_repaired) {
  bool repaired = false;

  const int clamped_zoom = ClampZoomPct(prefs.default_zoom_pct);
  if (clamped_zoom != prefs.default_zoom_pct) {
    prefs.default_zoom_pct = clamped_zoom;
    repaired = true;
  }

  const int clamped_font = ClampMinFontSizePx(prefs.min_font_size_px);
  if (clamped_font != prefs.min_font_size_px) {
    prefs.min_font_size_px = clamped_font;
    repaired = true;
  }

  std::map<std::string, int> clean_rules;
  for (const auto& [raw_host, raw_zoom] : prefs.site_zoom_overrides) {
    const std::string normalized = NormalizeA11yHost(raw_host);
    if (normalized.empty()) {
      repaired = true;
      continue;
    }
    if (normalized != raw_host) {
      repaired = true;
    }
    const int safe_zoom = ClampZoomPct(raw_zoom);
    if (safe_zoom != raw_zoom) {
      repaired = true;
    }
    const auto existing = clean_rules.find(normalized);
    if (existing != clean_rules.end()) {
      existing->second = safe_zoom;
      repaired = true;
      continue;
    }
    if (clean_rules.size() >= kMaxSiteZoomRules) {
      repaired = true;
      continue;
    }
    clean_rules.emplace(normalized, safe_zoom);
  }
  prefs.site_zoom_overrides = std::move(clean_rules);

  if (was_repaired != nullptr) {
    *was_repaired = repaired;
  }
  return prefs;
}

std::string GenerateA11yStylesheet(const A11yPrefs& prefs) {
  const A11yPrefs safe = SanitizeA11yPrefs(prefs);
  if (!safe.always_show_focus_ring && !safe.force_reduced_motion &&
      !safe.high_legibility_font && !safe.underline_all_links &&
      safe.min_font_size_px <= 0) {
    return {};
  }

  std::string css;
  css.reserve(1536);

  css.append(":root {\n");
  css.append("  --boring-a11y-focus-ring: #005fcc;\n");
  css.append("  --boring-a11y-focus-halo: #ffffff;\n");
  if (safe.min_font_size_px > 0) {
    css.append("  --boring-a11y-min-font-size: ");
    css.append(std::to_string(safe.min_font_size_px));
    css.append("px;\n");
  }
  css.append("}\n");

  if (safe.always_show_focus_ring) {
    css.append(
        "\n"
        "@media (prefers-color-scheme: dark) {\n"
        "  :root {\n"
        "    --boring-a11y-focus-ring: #66b2ff;\n"
        "    --boring-a11y-focus-halo: #000000;\n"
        "  }\n"
        "}\n"
        "\n"
        "@media (prefers-contrast: more) {\n"
        "  :root {\n"
        "    --boring-a11y-focus-ring: #ffea00;\n"
        "    --boring-a11y-focus-halo: #000000;\n"
        "  }\n"
        "}\n"
        "\n"
        ":focus-visible,\n"
        "a:focus,\n"
        "button:focus,\n"
        "input:focus,\n"
        "select:focus,\n"
        "textarea:focus,\n"
        "summary:focus,\n"
        "[tabindex]:focus {\n"
        "  outline: 3px solid var(--boring-a11y-focus-ring) !important;\n"
        "  outline-offset: 2px !important;\n"
        "  box-shadow: 0 0 0 5px var(--boring-a11y-focus-halo) !important;\n"
        "}\n");
  }

  if (safe.force_reduced_motion) {
    css.append(
        "\n"
        "*,\n"
        "*::before,\n"
        "*::after {\n"
        "  animation-duration: 0.001ms !important;\n"
        "  animation-iteration-count: 1 !important;\n"
        "  transition-duration: 0.001ms !important;\n"
        "  transition-delay: 0ms !important;\n"
        "  scroll-behavior: auto !important;\n"
        "}\n");
  }

  if (safe.underline_all_links) {
    css.append(
        "\n"
        "a[href],\n"
        "a[href] *,\n"
        "[role=\"link\"] {\n"
        "  text-decoration-line: underline !important;\n"
        "  text-decoration-thickness: max(0.08em, 1.5px) !important;\n"
        "  text-underline-offset: 0.16em !important;\n"
        "  text-decoration-skip-ink: auto !important;\n"
        "}\n");
  }

  if (safe.high_legibility_font) {
    css.append(
        "\n"
        "body,\n"
        "p,\n"
        "li,\n"
        "dd,\n"
        "dt,\n"
        "blockquote,\n"
        "td,\n"
        "th,\n"
        "label,\n"
        "input,\n"
        "textarea,\n"
        "button,\n"
        "select {\n"
        "  font-family: \"Atkinson Hyperlegible\", Verdana, Tahoma, \"Segoe UI\", "
        "system-ui, -apple-system, sans-serif !important;\n"
        "  letter-spacing: 0.02em !important;\n"
        "  word-spacing: 0.08em !important;\n"
        "}\n");
  }

  if (safe.min_font_size_px > 0) {
    css.append(
        "\n"
        "body,\n"
        "p,\n"
        "li,\n"
        "dd,\n"
        "dt,\n"
        "blockquote,\n"
        "td,\n"
        "th,\n"
        "label,\n"
        "input,\n"
        "textarea,\n"
        "button,\n"
        "select {\n"
        "  font-size: max(1em, var(--boring-a11y-min-font-size));\n"
        "}\n");
  }

  return css;
}

std::string SerializeA11yPrefs(const A11yPrefs& prefs) {
  const A11yPrefs safe = SanitizeA11yPrefs(prefs);
  std::string out;
  out.reserve(320 + safe.site_zoom_overrides.size() * 40);
  out.append("{\n");
  out.append("  \"schema_version\": ");
  out.append(std::to_string(kA11yPrefsSchemaVersion));
  out.append(",\n");
  out.append("  \"default_zoom_pct\": ");
  out.append(std::to_string(safe.default_zoom_pct));
  out.append(",\n");
  out.append("  \"min_font_size_px\": ");
  out.append(std::to_string(safe.min_font_size_px));
  out.append(",\n");
  out.append("  \"always_show_focus_ring\": ");
  out.append(safe.always_show_focus_ring ? "true" : "false");
  out.append(",\n");
  out.append("  \"force_reduced_motion\": ");
  out.append(safe.force_reduced_motion ? "true" : "false");
  out.append(",\n");
  out.append("  \"high_legibility_font\": ");
  out.append(safe.high_legibility_font ? "true" : "false");
  out.append(",\n");
  out.append("  \"underline_all_links\": ");
  out.append(safe.underline_all_links ? "true" : "false");
  out.append(",\n");
  out.append("  \"site_zoom_overrides\": ");
  if (safe.site_zoom_overrides.empty()) {
    out.append("{}\n");
  } else {
    out.append("{\n");
    size_t idx = 0;
    const size_t total = safe.site_zoom_overrides.size();
    for (const auto& [host, zoom] : safe.site_zoom_overrides) {
      out.append("    ");
      AppendJsonEscapedString(host, &out);
      out.append(": ");
      out.append(std::to_string(zoom));
      if (++idx < total) {
        out.push_back(',');
      }
      out.push_back('\n');
    }
    out.append("  }\n");
  }
  out.append("}\n");
  return out;
}

A11yPrefsParseResult ParseA11yPrefs(std::string_view json_text) {
  A11yPrefsParseResult result;
  result.prefs = A11yPrefs{};

  if (json_text.empty() || json_text.size() > kMaxJsonPayloadBytes) {
    result.status = A11yPrefsParseStatus::kFallbackToDefault;
    return result;
  }

  JsonValue root;
  JsonReader reader(json_text);
  if (!reader.ParseDocument(&root) || root.type != JsonValue::Type::kObject) {
    result.status = A11yPrefsParseStatus::kFallbackToDefault;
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
    if (result.parsed_schema_version > kA11yPrefsSchemaVersion) {
      newer_schema = true;
    } else {
      ++valid_known_fields;
    }
  }

  // Count unknown top-level keys as dropped fields.
  for (const auto& [key, _val] : root.obj_val) {
    if (key != "schema_version" && key != "default_zoom_pct" &&
        key != "min_font_size_px" && key != "always_show_focus_ring" &&
        key != "force_reduced_motion" && key != "high_legibility_font" &&
        key != "underline_all_links" && key != "site_zoom_overrides") {
      ++result.dropped_fields;
    }
  }

  // default_zoom_pct
  if (const auto it = root.obj_val.find("default_zoom_pct");
      it != root.obj_val.end() && it->second.type == JsonValue::Type::kNumber) {
    const int clamped = ClampDoubleToIntRange(it->second.num_val, kMinZoomPct,
                                              kMaxZoomPct, kDefaultZoomPct);
    result.prefs.default_zoom_pct = clamped;
    ++valid_known_fields;
    if (!it->second.is_integer ||
        it->second.int_val != static_cast<int64_t>(clamped)) {
      ++result.repaired_fields;
    }
  } else {
    ++result.repaired_fields;
  }

  // min_font_size_px
  if (const auto it = root.obj_val.find("min_font_size_px");
      it != root.obj_val.end() && it->second.type == JsonValue::Type::kNumber) {
    const int clamped =
        ClampDoubleToIntRange(it->second.num_val, kMinFontSizePxMin,
                              kMinFontSizePxMax, kDefaultMinFontSizePx);
    result.prefs.min_font_size_px = clamped;
    ++valid_known_fields;
    if (!it->second.is_integer ||
        it->second.int_val != static_cast<int64_t>(clamped)) {
      ++result.repaired_fields;
    }
  } else {
    ++result.repaired_fields;
  }

  // Boolean comfort toggles.
  auto parse_bool_field = [&](const char* key, bool* out_field) {
    const auto it = root.obj_val.find(key);
    if (it != root.obj_val.end() && it->second.type == JsonValue::Type::kBool) {
      *out_field = it->second.bool_val;
      ++valid_known_fields;
    } else {
      ++result.repaired_fields;
    }
  };
  parse_bool_field("always_show_focus_ring",
                   &result.prefs.always_show_focus_ring);
  parse_bool_field("force_reduced_motion", &result.prefs.force_reduced_motion);
  parse_bool_field("high_legibility_font", &result.prefs.high_legibility_font);
  parse_bool_field("underline_all_links", &result.prefs.underline_all_links);

  // site_zoom_overrides
  if (const auto it = root.obj_val.find("site_zoom_overrides");
      it != root.obj_val.end()) {
    if (it->second.type == JsonValue::Type::kObject) {
      ++valid_known_fields;
      for (const auto& [raw_host, val] : it->second.obj_val) {
        if (val.type != JsonValue::Type::kNumber) {
          ++result.dropped_fields;
          continue;
        }
        const std::string normalized = NormalizeA11yHost(raw_host);
        if (normalized.empty()) {
          ++result.dropped_fields;
          continue;
        }
        if (normalized != raw_host) {
          ++result.repaired_fields;
        }
        const int clamped = ClampDoubleToIntRange(val.num_val, kMinZoomPct,
                                                  kMaxZoomPct, kDefaultZoomPct);
        if (!val.is_integer || val.int_val != static_cast<int64_t>(clamped)) {
          ++result.repaired_fields;
        }
        const auto existing = result.prefs.site_zoom_overrides.find(normalized);
        if (existing != result.prefs.site_zoom_overrides.end()) {
          existing->second = clamped;
          ++result.repaired_fields;
          continue;
        }
        if (result.prefs.site_zoom_overrides.size() >= kMaxSiteZoomRules) {
          ++result.dropped_fields;
          continue;
        }
        result.prefs.site_zoom_overrides.emplace(normalized, clamped);
      }
    } else {
      ++result.repaired_fields;
    }
  } else {
    ++result.repaired_fields;
  }

  result.prefs = SanitizeA11yPrefs(std::move(result.prefs));

  if (newer_schema) {
    result.status = A11yPrefsParseStatus::kNewerSchemaVersion;
  } else if (valid_known_fields == 0) {
    result.status = A11yPrefsParseStatus::kFallbackToDefault;
  } else if (result.repaired_fields > 0 || result.dropped_fields > 0) {
    result.status = A11yPrefsParseStatus::kRecoveredPartial;
  } else {
    result.status = A11yPrefsParseStatus::kOk;
  }

  return result;
}

A11yIoStatus SaveA11yPrefsFile(std::string_view file_path_utf8,
                               const A11yPrefs& prefs) {
  if (file_path_utf8.empty()) {
    return A11yIoStatus::kIoError;
  }
  const std::filesystem::path target = Utf8ToPath(file_path_utf8);
  std::error_code ec;
  if (std::filesystem::is_directory(target, ec)) {
    return A11yIoStatus::kIoError;
  }
  const std::string payload = SerializeA11yPrefs(prefs);
  return WriteAtomically(target, payload) ? A11yIoStatus::kOk
                                          : A11yIoStatus::kIoError;
}

A11yLoadResult LoadA11yPrefsFile(std::string_view file_path_utf8,
                                 const A11yLoadOptions& options) {
  A11yLoadResult out;
  if (file_path_utf8.empty()) {
    out.status = A11yIoStatus::kIoError;
    return out;
  }

  const std::filesystem::path path = Utf8ToPath(file_path_utf8);
  std::error_code ec;
  if (!std::filesystem::exists(path, ec)) {
    out.status = ec ? A11yIoStatus::kIoError : A11yIoStatus::kNotFound;
    out.prefs = A11yPrefs{};
    return out;
  }
  if (std::filesystem::is_directory(path, ec)) {
    out.status = A11yIoStatus::kIoError;
    out.prefs = A11yPrefs{};
    return out;
  }

  const uintmax_t size = std::filesystem::file_size(path, ec);
  if (ec) {
    out.status = A11yIoStatus::kIoError;
    out.prefs = A11yPrefs{};
    return out;
  }
  if (size > kMaxJsonPayloadBytes) {
    out.status = A11yIoStatus::kFallbackToDefault;
    out.prefs = A11yPrefs{};
    if (options.quarantine_corrupt_file) {
      QuarantineCorruptFile(path, &out.backup_path);
    }
    return out;
  }

  std::ifstream in(path, std::ios::binary);
  if (!in.is_open()) {
    out.status = A11yIoStatus::kIoError;
    out.prefs = A11yPrefs{};
    return out;
  }
  std::string payload(static_cast<size_t>(size), '\0');
  if (size > 0) {
    in.read(payload.data(), static_cast<std::streamsize>(size));
    if (!in) {
      out.status = A11yIoStatus::kIoError;
      out.prefs = A11yPrefs{};
      return out;
    }
  }

  A11yPrefsParseResult parsed = ParseA11yPrefs(payload);
  out.prefs = std::move(parsed.prefs);
  out.parsed_schema_version = parsed.parsed_schema_version;
  out.repaired_fields = parsed.repaired_fields;
  out.dropped_fields = parsed.dropped_fields;

  switch (parsed.status) {
    case A11yPrefsParseStatus::kOk:
      out.status = A11yIoStatus::kOk;
      break;
    case A11yPrefsParseStatus::kRecoveredPartial:
      out.status = A11yIoStatus::kRecoveredPartial;
      if (options.quarantine_corrupt_file) {
        QuarantineCorruptFile(path, &out.backup_path);
      }
      break;
    case A11yPrefsParseStatus::kNewerSchemaVersion:
      out.status = A11yIoStatus::kNewerSchemaVersion;
      break;
    case A11yPrefsParseStatus::kFallbackToDefault:
      out.status = A11yIoStatus::kFallbackToDefault;
      if (options.quarantine_corrupt_file) {
        QuarantineCorruptFile(path, &out.backup_path);
      }
      break;
  }
  return out;
}

}  // namespace boring::accessibility
