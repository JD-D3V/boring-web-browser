// Copyright 2026 boring. BSD style license.

#include "components/boring/media/media_hub_model.h"

#include <algorithm>
#include <atomic>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstdio>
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
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace boring::media {

namespace {

constexpr size_t kMaxJsonNodes = 4096;
constexpr size_t kMaxJsonStringLength = 4096;

char ToLowerAsciiChar(char c) {
  if (c >= 'A' && c <= 'Z') {
    return static_cast<char>(c - 'A' + 'a');
  }
  return c;
}

bool IsAsciiWhitespace(char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

std::string_view TrimAscii(std::string_view s) {
  size_t start = 0;
  while (start < s.size() && IsAsciiWhitespace(s[start])) {
    ++start;
  }
  size_t end = s.size();
  while (end > start && IsAsciiWhitespace(s[end - 1])) {
    --end;
  }
  return s.substr(start, end - start);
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
    // Allow strictly valid dotted-quad IPv4 literals (4 octets in 0..255).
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

  // Reject single-label non-localhost hosts? Allow "localhost" explicitly,
  // and require valid TLD/label characters for multi-label DNS hostnames.
  if (label_count == 1) {
    return host == "localhost";
  }

  // Final label (TLD) must not be purely numeric.
  const size_t last_dot = host.rfind('.');
  const std::string_view tld = host.substr(last_dot + 1);
  bool tld_has_alpha = false;
  for (char c : tld) {
    if (c >= 'a' && c <= 'z') {
      tld_has_alpha = true;
      break;
    }
  }
  return tld_has_alpha;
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
  return res.ec == std::errc{} && res.ptr == port_str.data() + port_str.size() &&
         port >= 1 && port <= 65535;
}

int PrimaryTabPriorityTier(const MediaTabSession& tab) {
  if (tab.in_pip && tab.is_playing()) {
    return tab.is_audible_unmuted() ? 6 : 5;
  }
  if (tab.is_playing() && tab.is_audible_unmuted()) {
    return 4;
  }
  if (tab.in_pip) {
    return 3;
  }
  if (tab.is_playing() && !tab.muted) {
    return 2;
  }
  if (tab.is_playing() || tab.is_audible_unmuted()) {
    return 1;
  }
  if (tab.is_paused()) {
    return 0;
  }
  return -1;
}

bool IsHigherPriorityTab(const MediaTabSession& a, const MediaTabSession& b) {
  const int tier_a = PrimaryTabPriorityTier(a);
  const int tier_b = PrimaryTabPriorityTier(b);
  if (tier_a != tier_b) {
    return tier_a > tier_b;
  }
  if (a.last_updated_ms != b.last_updated_ms) {
    return a.last_updated_ms > b.last_updated_ms;
  }
  if (a.is_active_tab != b.is_active_tab) {
    return a.is_active_tab;
  }
  return a.tab_id < b.tab_id;
}

std::string FormatFixedTwoDecimalsTrimmed(double val) {
  // Format finite values rounded to hundredths cleanly without locale issues.
  const long long hundredths = std::llround(val * 100.0);
  const bool neg = hundredths < 0;
  const unsigned long long abs_h =
      static_cast<unsigned long long>(neg ? -hundredths : hundredths);
  const unsigned long long whole = abs_h / 100;
  const unsigned long long frac = abs_h % 100;

  std::string out;
  if (neg && abs_h > 0) {
    out.push_back('-');
  }
  out.append(std::to_string(whole));
  if (frac == 0) {
    return out;
  }
  out.push_back('.');
  if (frac % 10 == 0) {
    out.push_back(static_cast<char>('0' + (frac / 10)));
  } else {
    out.push_back(static_cast<char>('0' + (frac / 10)));
    out.push_back(static_cast<char>('0' + (frac % 10)));
  }
  return out;
}

// --- Canonical JSON encoder -----------------------------------------------

void AppendJsonString(std::string_view s, std::string* out) {
  out->push_back('"');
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
          char esc[7];
          std::snprintf(esc, sizeof(esc), "\\u%04x", static_cast<unsigned>(c));
          out->append(esc);
        } else {
          out->push_back(static_cast<char>(c));
        }
        break;
    }
  }
  out->push_back('"');
}

void AppendBool(bool v, std::string* out) {
  out->append(v ? "true" : "false");
}

// --- Zero-dependency, exception-free bounded JSON reader ------------------

struct JsonValue {
  enum class Type { kNull, kBool, kInt, kUint, kDouble, kString, kArray, kObject };
  Type type = Type::kNull;
  bool bool_val = false;
  int64_t int_val = 0;
  uint64_t uint_val = 0;
  double double_val = 0.0;
  std::string str_val;
  std::vector<JsonValue> array_val;
  std::map<std::string, JsonValue> obj_val;

  const JsonValue* Find(std::string_view key) const {
    if (type != Type::kObject) {
      return nullptr;
    }
    auto it = obj_val.find(std::string(key));
    return it == obj_val.end() ? nullptr : &it->second;
  }

  std::optional<int64_t> AsInt64() const {
    if (type == Type::kInt) {
      return int_val;
    }
    if (type == Type::kUint &&
        uint_val <= static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
      return static_cast<int64_t>(uint_val);
    }
    return std::nullopt;
  }

  std::optional<uint64_t> AsUint64() const {
    if (type == Type::kUint) {
      return uint_val;
    }
    if (type == Type::kInt && int_val >= 0) {
      return static_cast<uint64_t>(int_val);
    }
    return std::nullopt;
  }

  std::optional<double> AsDouble() const {
    if (type == Type::kDouble) {
      return std::isfinite(double_val) ? std::optional<double>(double_val)
                                       : std::nullopt;
    }
    if (type == Type::kInt) {
      return static_cast<double>(int_val);
    }
    if (type == Type::kUint) {
      return static_cast<double>(uint_val);
    }
    return std::nullopt;
  }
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
    while (pos_ < input_.size() && IsAsciiWhitespace(input_[pos_])) {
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
          out->push_back('"');
          break;
        case '\\':
          out->push_back('\\');
          break;
        case '/':
          out->push_back('/');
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
            const uint32_t cp =
                0x10000u +
                ((static_cast<uint32_t>(u1 - 0xD800u) << 10) |
                 static_cast<uint32_t>(u2 - 0xDC00u));
            AppendUtf8(cp, out);
          } else if (u1 >= 0xDC00 && u1 <= 0xDFFF) {
            return false;
          } else {
            AppendUtf8(u1, out);
          }
          break;
        }
        default:
          return false;
      }
    }
    return false;
  }

  bool ParseNumber(JsonValue* out) {
    const size_t start = pos_;
    bool negative = false;
    if (pos_ < input_.size() && input_[pos_] == '-') {
      negative = true;
      ++pos_;
    }
    if (pos_ >= input_.size()) {
      return false;
    }
    if (input_[pos_] == '0') {
      ++pos_;
      if (pos_ < input_.size() && input_[pos_] >= '0' && input_[pos_] <= '9') {
        return false;  // Leading zero forbidden by RFC 8259.
      }
    } else if (input_[pos_] >= '1' && input_[pos_] <= '9') {
      while (pos_ < input_.size() && input_[pos_] >= '0' &&
             input_[pos_] <= '9') {
        ++pos_;
      }
    } else {
      return false;
    }

    bool is_float = false;
    if (pos_ < input_.size() && input_[pos_] == '.') {
      is_float = true;
      ++pos_;
      if (pos_ >= input_.size() || input_[pos_] < '0' || input_[pos_] > '9') {
        return false;
      }
      while (pos_ < input_.size() && input_[pos_] >= '0' &&
             input_[pos_] <= '9') {
        ++pos_;
      }
    }
    if (pos_ < input_.size() && (input_[pos_] == 'e' || input_[pos_] == 'E')) {
      is_float = true;
      ++pos_;
      if (pos_ < input_.size() &&
          (input_[pos_] == '+' || input_[pos_] == '-')) {
        ++pos_;
      }
      if (pos_ >= input_.size() || input_[pos_] < '0' || input_[pos_] > '9') {
        return false;
      }
      while (pos_ < input_.size() && input_[pos_] >= '0' &&
             input_[pos_] <= '9') {
        ++pos_;
      }
    }

    const std::string_view token = input_.substr(start, pos_ - start);
    if (is_float) {
      double d = 0.0;
      const auto res =
          std::from_chars(token.data(), token.data() + token.size(), d);
      if (res.ec != std::errc{} || res.ptr != token.data() + token.size() ||
          !std::isfinite(d)) {
        return false;
      }
      out->type = JsonValue::Type::kDouble;
      out->double_val = d;
      return true;
    }

    if (negative) {
      int64_t v = 0;
      const auto res =
          std::from_chars(token.data(), token.data() + token.size(), v);
      if (res.ec != std::errc{} || res.ptr != token.data() + token.size()) {
        return false;
      }
      out->type = JsonValue::Type::kInt;
      out->int_val = v;
      return true;
    }

    uint64_t u = 0;
    const auto res =
        std::from_chars(token.data(), token.data() + token.size(), u);
    if (res.ec != std::errc{} || res.ptr != token.data() + token.size()) {
      return false;
    }
    out->type = JsonValue::Type::kUint;
    out->uint_val = u;
    return true;
  }

  bool ParseArray(JsonValue* out, size_t depth) {
    if (pos_ >= input_.size() || input_[pos_] != '[') {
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
    if (pos_ >= input_.size() || input_[pos_] != '{') {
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
      if (input_[pos_] != '"') {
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

// --- Filesystem helpers (UTF-8 paths, atomic replace, quarantine) ---------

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

// --- Free helpers ---------------------------------------------------------

std::string_view AutoplayPolicyToString(AutoplayPolicy policy) {
  switch (policy) {
    case AutoplayPolicy::kAllow:
      return "allow";
    case AutoplayPolicy::kMuteAutoplay:
      return "mute_autoplay";
    case AutoplayPolicy::kBlockAutoplay:
      return "block_autoplay";
  }
  return "allow";
}

std::optional<AutoplayPolicy> AutoplayPolicyFromString(std::string_view value) {
  if (value == "allow") {
    return AutoplayPolicy::kAllow;
  }
  if (value == "mute_autoplay") {
    return AutoplayPolicy::kMuteAutoplay;
  }
  if (value == "block_autoplay") {
    return AutoplayPolicy::kBlockAutoplay;
  }
  return std::nullopt;
}

std::string_view PlaybackStateToString(PlaybackState state) {
  switch (state) {
    case PlaybackState::kStopped:
      return "stopped";
    case PlaybackState::kPaused:
      return "paused";
    case PlaybackState::kPlaying:
      return "playing";
  }
  return "stopped";
}

std::string NormalizeMediaHost(std::string_view raw_host_or_url) {
  std::string_view s = TrimAscii(raw_host_or_url);
  if (s.empty() || s.size() > kMaxOriginLength) {
    return {};
  }

  // Reject any control bytes, spaces, backslashes, or quotes anywhere.
  for (unsigned char c : s) {
    if (c <= 0x20 || c >= 0x7F || c == '\\' || c == '"' || c == '\'' ||
        c == '<' || c == '>' || c == '`') {
      return {};
    }
  }

  // Extract authority if a scheme is present; only http:// and https:// are
  // accepted for URL inputs.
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
    // Reject non-authority schemes such as "javascript:...", "data:...",
    // "file:...", or paths/queries when no scheme was given.
    if (s.find_first_of("/?#") != std::string_view::npos) {
      return {};
    }
    const size_t colon = s.find(':');
    if (colon != std::string_view::npos) {
      // Only allow host:port where the remainder is a valid numeric port.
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

  // Strip a single trailing FQDN dot ("youtube.com." -> "youtube.com"), while
  // rejecting multiple trailing dots ("youtube.com..").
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

bool HostMatchesRule(std::string_view normalized_host,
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

static void TrimIncompleteTrailingUtf8(std::string* s) {
  if (!s || s->empty()) {
    return;
  }
  size_t i = s->size();
  while (i > 0 &&
         (static_cast<unsigned char>((*s)[i - 1]) & 0xC0u) == 0x80u) {
    --i;
  }
  if (i == 0) {
    s->clear();
    return;
  }
  const unsigned char lead = static_cast<unsigned char>((*s)[i - 1]);
  size_t expected = 1;
  if ((lead & 0x80u) == 0x00u) {
    expected = 1;
  } else if ((lead & 0xE0u) == 0xC0u) {
    expected = 2;
  } else if ((lead & 0xF0u) == 0xE0u) {
    expected = 3;
  } else if ((lead & 0xF8u) == 0xF0u) {
    expected = 4;
  } else {
    s->erase(i - 1);
    return;
  }
  const size_t actual = s->size() - (i - 1);
  if (actual < expected) {
    s->erase(i - 1);
  }
}

std::string SanitizeMediaText(std::string_view raw, size_t max_len) {
  std::string out;
  out.reserve(std::min(raw.size(), max_len));
  bool prev_space = true;
  for (unsigned char c : raw) {
    if (c < 0x20 || c == 0x7F) {
      if (!prev_space && out.size() < max_len) {
        out.push_back(' ');
        prev_space = true;
      }
      continue;
    }
    if (c == ' ') {
      if (!prev_space && out.size() < max_len) {
        out.push_back(' ');
        prev_space = true;
      }
      continue;
    }
    if (out.size() >= max_len) {
      break;
    }
    out.push_back(static_cast<char>(c));
    prev_space = false;
  }
  TrimIncompleteTrailingUtf8(&out);
  while (!out.empty() && out.back() == ' ') {
    out.pop_back();
  }
  return out;
}

std::string SanitizeMediaOrigin(std::string_view raw, size_t max_len) {
  std::string_view trimmed = TrimAscii(raw);
  std::string out;
  out.reserve(std::min(trimmed.size(), max_len));
  for (unsigned char c : trimmed) {
    if (c < 0x20 || c == 0x7F) {
      continue;
    }
    if (out.size() >= max_len) {
      break;
    }
    out.push_back(static_cast<char>(c));
  }
  TrimIncompleteTrailingUtf8(&out);
  return out;
}

int ClampPipSeekStepSeconds(int seconds) {
  return std::clamp(seconds, kMinPipSeekStepSeconds, kMaxPipSeekStepSeconds);
}

double ClampPipPlaybackRateStep(double step) {
  if (!std::isfinite(step)) {
    return kDefaultPipPlaybackRateStep;
  }
  const double clamped =
      std::clamp(step, kMinPipPlaybackRateStep, kMaxPipPlaybackRateStep);
  return std::round(clamped * 100.0) / 100.0;
}

double ClampPlaybackRate(double rate) {
  if (!std::isfinite(rate)) {
    return kDefaultPlaybackRate;
  }
  const double clamped = std::clamp(rate, kMinPlaybackRate, kMaxPlaybackRate);
  return std::round(clamped * 100.0) / 100.0;
}

PipPreferences SanitizePipPreferences(PipPreferences prefs,
                                      bool* was_repaired) {
  bool repaired = false;
  const int clamped_seek = ClampPipSeekStepSeconds(prefs.seek_step_seconds);
  if (clamped_seek != prefs.seek_step_seconds) {
    repaired = true;
  }
  prefs.seek_step_seconds = clamped_seek;

  const double clamped_step = ClampPipPlaybackRateStep(prefs.playback_rate_step);
  if (!std::isfinite(prefs.playback_rate_step) ||
      std::fabs(clamped_step - prefs.playback_rate_step) > 1e-9) {
    repaired = true;
  }
  prefs.playback_rate_step = clamped_step;

  if (was_repaired) {
    *was_repaired = repaired;
  }
  return prefs;
}

// --- MediaHubModel --------------------------------------------------------

MediaHubModel::MediaHubModel() = default;
MediaHubModel::~MediaHubModel() = default;

bool MediaHubModel::PersistentSettingsEqual(const MediaHubModel& other) const {
  return default_autoplay_policy_ == other.default_autoplay_policy_ &&
         default_background_video_keep_alive_ ==
             other.default_background_video_keep_alive_ &&
         site_autoplay_policies_ == other.site_autoplay_policies_ &&
         site_background_video_rules_ == other.site_background_video_rules_ &&
         pip_preferences_ == other.pip_preferences_;
}

MediaHubStatus MediaHubModel::UpsertMediaTab(MediaTabSession session) {
  if (session.tab_id == kInvalidTabId) {
    return MediaHubStatus::kInvalidTabId;
  }
  const bool exists = tabs_.find(session.tab_id) != tabs_.end();
  if (!exists && tabs_.size() >= kMaxTrackedTabs) {
    return MediaHubStatus::kLimitReached;
  }

  session.title = SanitizeMediaText(session.title, kMaxTitleLength);
  session.artist = SanitizeMediaText(session.artist, kMaxArtistLength);
  session.origin = SanitizeMediaOrigin(session.origin, kMaxOriginLength);
  if (!session.host.empty()) {
    session.host = NormalizeMediaHost(session.host);
  }
  if (session.host.empty() && !session.origin.empty()) {
    session.host = NormalizeMediaHost(session.origin);
  }
  if (session.last_updated_ms < 0) {
    session.last_updated_ms = 0;
  }

  tabs_[session.tab_id] = std::move(session);
  return MediaHubStatus::kOk;
}

MediaHubStatus MediaHubModel::RemoveMediaTab(TabId tab_id) {
  if (tab_id == kInvalidTabId) {
    return MediaHubStatus::kInvalidTabId;
  }
  auto it = tabs_.find(tab_id);
  if (it == tabs_.end()) {
    return MediaHubStatus::kNotFound;
  }
  tabs_.erase(it);
  return MediaHubStatus::kOk;
}

void MediaHubModel::ClearMediaTabs() {
  tabs_.clear();
  previous_mute_state_.clear();
  has_previous_mute_state_ = false;
}

const MediaTabSession* MediaHubModel::FindMediaTab(TabId tab_id) const {
  auto it = tabs_.find(tab_id);
  return it == tabs_.end() ? nullptr : &it->second;
}

MediaTabSession* MediaHubModel::FindMediaTabMutable(TabId tab_id) {
  auto it = tabs_.find(tab_id);
  return it == tabs_.end() ? nullptr : &it->second;
}

std::vector<MediaTabSession> MediaHubModel::OrderedMediaTabs() const {
  std::vector<MediaTabSession> ordered;
  ordered.reserve(tabs_.size());
  for (const auto& [id, session] : tabs_) {
    ordered.push_back(session);
  }
  std::sort(ordered.begin(), ordered.end(), IsHigherPriorityTab);
  return ordered;
}

MediaHubStatus MediaHubModel::SetTabPlaybackState(TabId tab_id,
                                                  PlaybackState state,
                                                  int64_t updated_ms) {
  if (tab_id == kInvalidTabId) {
    return MediaHubStatus::kInvalidTabId;
  }
  MediaTabSession* tab = FindMediaTabMutable(tab_id);
  if (!tab) {
    return MediaHubStatus::kNotFound;
  }
  tab->playback_state = state;
  if (updated_ms >= 0) {
    tab->last_updated_ms = updated_ms;
  }
  return MediaHubStatus::kOk;
}

MediaHubStatus MediaHubModel::SetTabAudible(TabId tab_id,
                                            bool audible,
                                            int64_t updated_ms) {
  if (tab_id == kInvalidTabId) {
    return MediaHubStatus::kInvalidTabId;
  }
  MediaTabSession* tab = FindMediaTabMutable(tab_id);
  if (!tab) {
    return MediaHubStatus::kNotFound;
  }
  tab->audible = audible;
  if (updated_ms >= 0) {
    tab->last_updated_ms = updated_ms;
  }
  return MediaHubStatus::kOk;
}

MediaHubStatus MediaHubModel::SetTabMuted(TabId tab_id, bool muted) {
  if (tab_id == kInvalidTabId) {
    return MediaHubStatus::kInvalidTabId;
  }
  MediaTabSession* tab = FindMediaTabMutable(tab_id);
  if (!tab) {
    return MediaHubStatus::kNotFound;
  }
  tab->muted = muted;
  return MediaHubStatus::kOk;
}

MediaHubStatus MediaHubModel::SetTabInPip(TabId tab_id, bool in_pip) {
  if (tab_id == kInvalidTabId) {
    return MediaHubStatus::kInvalidTabId;
  }
  MediaTabSession* tab = FindMediaTabMutable(tab_id);
  if (!tab) {
    return MediaHubStatus::kNotFound;
  }
  tab->in_pip = in_pip;
  return MediaHubStatus::kOk;
}

MediaHubStatus MediaHubModel::SetTabBackgroundVideoKeepAlive(TabId tab_id,
                                                             bool keep_alive) {
  if (tab_id == kInvalidTabId) {
    return MediaHubStatus::kInvalidTabId;
  }
  MediaTabSession* tab = FindMediaTabMutable(tab_id);
  if (!tab) {
    return MediaHubStatus::kNotFound;
  }
  tab->background_video_keep_alive = keep_alive;
  return MediaHubStatus::kOk;
}

size_t MediaHubModel::ActiveMediaTabCount() const {
  size_t count = 0;
  for (const auto& [id, tab] : tabs_) {
    if (tab.is_playing() || tab.is_paused() || tab.in_pip || tab.audible) {
      ++count;
    }
  }
  return count;
}

size_t MediaHubModel::PlayingTabCount() const {
  size_t count = 0;
  for (const auto& [id, tab] : tabs_) {
    if (tab.is_playing()) {
      ++count;
    }
  }
  return count;
}

size_t MediaHubModel::AudibleTabCount() const {
  size_t count = 0;
  for (const auto& [id, tab] : tabs_) {
    if (tab.is_audible_unmuted()) {
      ++count;
    }
  }
  return count;
}

MuteActionResult MediaHubModel::MuteAll() {
  MuteActionResult result;
  result.total_tabs = tabs_.size();
  if (tabs_.empty()) {
    return result;
  }

  size_t will_change = 0;
  for (const auto& [id, tab] : tabs_) {
    if (!tab.muted) {
      ++will_change;
    }
  }

  // Preserve an existing undo snapshot if a repeated MuteAll() is a no-op.
  if (will_change > 0 || !has_previous_mute_state_) {
    previous_mute_state_.clear();
    for (const auto& [id, tab] : tabs_) {
      previous_mute_state_[id] = tab.muted;
    }
    has_previous_mute_state_ = true;
  }

  for (auto& [id, tab] : tabs_) {
    if (!tab.muted) {
      tab.muted = true;
      ++result.affected_tabs;
    }
  }
  return result;
}

MuteActionResult MediaHubModel::MuteAllExcept(TabId tab_id) {
  MuteActionResult result;
  result.total_tabs = tabs_.size();
  if (tab_id == kInvalidTabId) {
    result.status = MediaHubStatus::kInvalidTabId;
    return result;
  }
  if (tabs_.find(tab_id) == tabs_.end()) {
    result.status = MediaHubStatus::kNotFound;
    return result;
  }

  size_t will_change = 0;
  for (const auto& [id, tab] : tabs_) {
    const bool desired_muted = (id != tab_id);
    if (tab.muted != desired_muted) {
      ++will_change;
    }
  }

  if (will_change > 0 || !has_previous_mute_state_) {
    previous_mute_state_.clear();
    for (const auto& [id, tab] : tabs_) {
      previous_mute_state_[id] = tab.muted;
    }
    has_previous_mute_state_ = true;
  }

  for (auto& [id, tab] : tabs_) {
    const bool desired_muted = (id != tab_id);
    if (tab.muted != desired_muted) {
      tab.muted = desired_muted;
      ++result.affected_tabs;
    }
  }
  return result;
}

MuteActionResult MediaHubModel::RestorePreviousMuteState() {
  MuteActionResult result;
  result.total_tabs = tabs_.size();
  if (!has_previous_mute_state_) {
    result.status = MediaHubStatus::kNoPreviousMuteState;
    return result;
  }

  for (const auto& [id, prev_muted] : previous_mute_state_) {
    auto it = tabs_.find(id);
    if (it == tabs_.end()) {
      continue;
    }
    if (it->second.muted != prev_muted) {
      it->second.muted = prev_muted;
      ++result.affected_tabs;
    }
  }

  previous_mute_state_.clear();
  has_previous_mute_state_ = false;
  return result;
}

TabId MediaHubModel::SelectPrimaryMediaTab() const {
  if (tabs_.empty()) {
    return kInvalidTabId;
  }
  const MediaTabSession* best = nullptr;
  for (const auto& [id, session] : tabs_) {
    if (!best || IsHigherPriorityTab(session, *best)) {
      best = &session;
    }
  }
  return best ? best->tab_id : kInvalidTabId;
}

void MediaHubModel::SetDefaultAutoplayPolicy(AutoplayPolicy policy) {
  default_autoplay_policy_ = policy;
}

MediaHubStatus MediaHubModel::SetSiteAutoplayPolicy(
    std::string_view host_or_url,
    AutoplayPolicy policy) {
  const std::string host = NormalizeMediaHost(host_or_url);
  if (host.empty()) {
    return MediaHubStatus::kInvalidHost;
  }
  if (site_autoplay_policies_.find(host) == site_autoplay_policies_.end() &&
      site_autoplay_policies_.size() >= kMaxAutoplayRules) {
    return MediaHubStatus::kLimitReached;
  }
  site_autoplay_policies_[host] = policy;
  return MediaHubStatus::kOk;
}

MediaHubStatus MediaHubModel::RemoveSiteAutoplayPolicy(
    std::string_view host_or_url) {
  const std::string host = NormalizeMediaHost(host_or_url);
  if (host.empty()) {
    return MediaHubStatus::kInvalidHost;
  }
  auto it = site_autoplay_policies_.find(host);
  if (it == site_autoplay_policies_.end()) {
    return MediaHubStatus::kNotFound;
  }
  site_autoplay_policies_.erase(it);
  return MediaHubStatus::kOk;
}

std::optional<AutoplayPolicy> MediaHubModel::GetExplicitSiteAutoplayPolicy(
    std::string_view host_or_url) const {
  const std::string host = NormalizeMediaHost(host_or_url);
  if (host.empty()) {
    return std::nullopt;
  }
  auto it = site_autoplay_policies_.find(host);
  if (it == site_autoplay_policies_.end()) {
    return std::nullopt;
  }
  return it->second;
}

AutoplayPolicy MediaHubModel::ResolveAutoplayPolicy(
    std::string_view host_or_url) const {
  const std::string host = NormalizeMediaHost(host_or_url);
  if (host.empty()) {
    return default_autoplay_policy_;
  }
  size_t best_len = 0;
  AutoplayPolicy matched = default_autoplay_policy_;
  for (const auto& [rule_host, policy] : site_autoplay_policies_) {
    if (rule_host.size() > best_len && HostMatchesRule(host, rule_host)) {
      best_len = rule_host.size();
      matched = policy;
    }
  }
  return matched;
}

void MediaHubModel::SetDefaultBackgroundVideoKeepAlive(bool enabled) {
  default_background_video_keep_alive_ = enabled;
}

MediaHubStatus MediaHubModel::SetSiteBackgroundVideoKeepAlive(
    std::string_view host_or_url,
    bool enabled) {
  const std::string host = NormalizeMediaHost(host_or_url);
  if (host.empty()) {
    return MediaHubStatus::kInvalidHost;
  }
  if (site_background_video_rules_.find(host) ==
          site_background_video_rules_.end() &&
      site_background_video_rules_.size() >= kMaxBackgroundVideoRules) {
    return MediaHubStatus::kLimitReached;
  }
  site_background_video_rules_[host] = enabled;
  return MediaHubStatus::kOk;
}

MediaHubStatus MediaHubModel::RemoveSiteBackgroundVideoKeepAlive(
    std::string_view host_or_url) {
  const std::string host = NormalizeMediaHost(host_or_url);
  if (host.empty()) {
    return MediaHubStatus::kInvalidHost;
  }
  auto it = site_background_video_rules_.find(host);
  if (it == site_background_video_rules_.end()) {
    return MediaHubStatus::kNotFound;
  }
  site_background_video_rules_.erase(it);
  return MediaHubStatus::kOk;
}

std::optional<bool> MediaHubModel::GetExplicitSiteBackgroundVideoKeepAlive(
    std::string_view host_or_url) const {
  const std::string host = NormalizeMediaHost(host_or_url);
  if (host.empty()) {
    return std::nullopt;
  }
  auto it = site_background_video_rules_.find(host);
  if (it == site_background_video_rules_.end()) {
    return std::nullopt;
  }
  return it->second;
}

bool MediaHubModel::ResolveBackgroundVideoKeepAlive(
    std::string_view host_or_url) const {
  const std::string host = NormalizeMediaHost(host_or_url);
  if (host.empty()) {
    return default_background_video_keep_alive_;
  }
  size_t best_len = 0;
  bool matched = default_background_video_keep_alive_;
  for (const auto& [rule_host, enabled] : site_background_video_rules_) {
    if (rule_host.size() > best_len && HostMatchesRule(host, rule_host)) {
      best_len = rule_host.size();
      matched = enabled;
    }
  }
  return matched;
}

bool MediaHubModel::EffectiveBackgroundVideoKeepAlive(TabId tab_id) const {
  const MediaTabSession* tab = FindMediaTab(tab_id);
  if (!tab) {
    return false;
  }
  if (tab->background_video_keep_alive) {
    return true;
  }
  if (!tab->host.empty()) {
    return ResolveBackgroundVideoKeepAlive(tab->host);
  }
  return default_background_video_keep_alive_;
}

void MediaHubModel::SetPipPreferences(PipPreferences prefs) {
  pip_preferences_ = SanitizePipPreferences(prefs);
}

void MediaHubModel::SetPipSeekStepSeconds(int seconds) {
  pip_preferences_.seek_step_seconds = ClampPipSeekStepSeconds(seconds);
}

void MediaHubModel::SetPipPlaybackRateStep(double step) {
  pip_preferences_.playback_rate_step = ClampPipPlaybackRateStep(step);
}

void MediaHubModel::SetDefaultCaptionsEnabled(bool enabled) {
  pip_preferences_.default_captions_enabled = enabled;
}

void MediaHubModel::SetAutoPipOnTabSwitch(bool enabled) {
  pip_preferences_.auto_pip_on_tab_switch = enabled;
}

bool MediaHubModel::ShouldAutoEnterPipOnTabSwitch(TabId tab_id) const {
  if (!pip_preferences_.auto_pip_on_tab_switch) {
    return false;
  }
  const MediaTabSession* tab = FindMediaTab(tab_id);
  if (!tab) {
    return false;
  }
  return tab->is_playing() && tab->has_video && !tab->in_pip;
}

bool MediaHubModel::CheckInvariants(std::string* error_out) const {
  if (tabs_.size() > kMaxTrackedTabs) {
    if (error_out) *error_out = "tracked tabs exceeded kMaxTrackedTabs";
    return false;
  }
  for (const auto& [id, tab] : tabs_) {
    if (id == kInvalidTabId || tab.tab_id != id) {
      if (error_out) *error_out = "tab key/id mismatch or invalid tab_id";
      return false;
    }
    if (!tab.host.empty() && NormalizeMediaHost(tab.host) != tab.host) {
      if (error_out) *error_out = "unnormalized tab host: " + tab.host;
      return false;
    }
    if (tab.last_updated_ms < 0) {
      if (error_out) *error_out = "negative last_updated_ms on tab";
      return false;
    }
  }
  if (site_autoplay_policies_.size() > kMaxAutoplayRules) {
    if (error_out) *error_out = "autoplay rules exceeded kMaxAutoplayRules";
    return false;
  }
  for (const auto& [host, policy] : site_autoplay_policies_) {
    (void)policy;
    if (host.empty() || NormalizeMediaHost(host) != host) {
      if (error_out) *error_out = "unnormalized autoplay rule host: " + host;
      return false;
    }
  }
  if (site_background_video_rules_.size() > kMaxBackgroundVideoRules) {
    if (error_out) {
      *error_out = "background video rules exceeded kMaxBackgroundVideoRules";
    }
    return false;
  }
  for (const auto& [host, enabled] : site_background_video_rules_) {
    (void)enabled;
    if (host.empty() || NormalizeMediaHost(host) != host) {
      if (error_out) {
        *error_out = "unnormalized background video rule host: " + host;
      }
      return false;
    }
  }
  if (pip_preferences_.seek_step_seconds < kMinPipSeekStepSeconds ||
      pip_preferences_.seek_step_seconds > kMaxPipSeekStepSeconds) {
    if (error_out) *error_out = "pip seek_step_seconds out of range";
    return false;
  }
  if (!std::isfinite(pip_preferences_.playback_rate_step) ||
      pip_preferences_.playback_rate_step < kMinPipPlaybackRateStep - 1e-9 ||
      pip_preferences_.playback_rate_step > kMaxPipPlaybackRateStep + 1e-9) {
    if (error_out) *error_out = "pip playback_rate_step out of range";
    return false;
  }
  return true;
}

// --- Deterministic JSON persistence & corrupt-payload recovery ------------

std::string SerializeMediaHubState(const MediaHubModel& model) {
  std::string out;
  out.reserve(256 + model.site_autoplay_policies().size() * 48 +
              model.site_background_video_rules().size() * 40);

  out.append("{\"schema_version\":");
  out.append(std::to_string(kMediaHubSchemaVersion));

  out.append(",\"default_autoplay_policy\":");
  AppendJsonString(AutoplayPolicyToString(model.default_autoplay_policy()),
                   &out);

  out.append(",\"default_background_video_keep_alive\":");
  AppendBool(model.default_background_video_keep_alive(), &out);

  const PipPreferences& pip = model.pip_preferences();
  out.append(",\"pip_preferences\":{\"seek_step_seconds\":");
  out.append(std::to_string(ClampPipSeekStepSeconds(pip.seek_step_seconds)));
  out.append(",\"playback_rate_step\":");
  out.append(
      FormatFixedTwoDecimalsTrimmed(ClampPipPlaybackRateStep(pip.playback_rate_step)));
  out.append(",\"default_captions_enabled\":");
  AppendBool(pip.default_captions_enabled, &out);
  out.append(",\"auto_pip_on_tab_switch\":");
  AppendBool(pip.auto_pip_on_tab_switch, &out);
  out.push_back('}');

  out.append(",\"site_autoplay_policies\":{");
  bool first = true;
  for (const auto& [host, policy] : model.site_autoplay_policies()) {
    if (!first) {
      out.push_back(',');
    }
    first = false;
    AppendJsonString(host, &out);
    out.push_back(':');
    AppendJsonString(AutoplayPolicyToString(policy), &out);
  }
  out.push_back('}');

  out.append(",\"site_background_video_rules\":{");
  first = true;
  for (const auto& [host, enabled] : model.site_background_video_rules()) {
    if (!first) {
      out.push_back(',');
    }
    first = false;
    AppendJsonString(host, &out);
    out.push_back(':');
    AppendBool(enabled, &out);
  }
  out.append("}}");
  return out;
}

MediaHubParseResult ParseMediaHubState(std::string_view json) {
  MediaHubParseResult result;
  if (json.empty() || json.size() > kMaxJsonPayloadBytes) {
    result.status = MediaHubParseStatus::kFallbackToDefault;
    result.model = MediaHubModel();
    return result;
  }

  JsonValue root;
  JsonReader reader(json);
  if (!reader.ParseDocument(&root) || root.type != JsonValue::Type::kObject) {
    result.status = MediaHubParseStatus::kFallbackToDefault;
    result.model = MediaHubModel();
    return result;
  }

  bool newer_schema = false;
  size_t repaired = 0;
  size_t dropped = 0;

  if (const JsonValue* ver = root.Find("schema_version")) {
    const auto v = ver->AsUint64();
    if (!v.has_value() || *v == 0) {
      ++repaired;
    } else if (*v > kMediaHubSchemaVersion) {
      newer_schema = true;
    }
  } else {
    ++repaired;
  }

  MediaHubModel model;

  if (const JsonValue* def_ap = root.Find("default_autoplay_policy")) {
    if (def_ap->type == JsonValue::Type::kString) {
      const auto parsed = AutoplayPolicyFromString(def_ap->str_val);
      if (parsed.has_value()) {
        model.SetDefaultAutoplayPolicy(*parsed);
      } else {
        ++repaired;
      }
    } else {
      ++repaired;
    }
  }

  if (const JsonValue* def_bg =
          root.Find("default_background_video_keep_alive")) {
    if (def_bg->type == JsonValue::Type::kBool) {
      model.SetDefaultBackgroundVideoKeepAlive(def_bg->bool_val);
    } else {
      ++repaired;
    }
  }

  if (const JsonValue* pip_val = root.Find("pip_preferences")) {
    if (pip_val->type == JsonValue::Type::kObject) {
      PipPreferences pip;
      if (const JsonValue* seek_val = pip_val->Find("seek_step_seconds")) {
        const auto s = seek_val->AsInt64();
        if (s.has_value()) {
          const int bounded_input =
              *s < std::numeric_limits<int>::min()
                  ? std::numeric_limits<int>::min()
                  : (*s > std::numeric_limits<int>::max()
                         ? std::numeric_limits<int>::max()
                         : static_cast<int>(*s));
          const int clamped = ClampPipSeekStepSeconds(bounded_input);
          if (static_cast<int64_t>(clamped) != *s) {
            ++repaired;
          }
          pip.seek_step_seconds = clamped;
        } else {
          ++repaired;
        }
      }

      if (const JsonValue* rate_step_val =
              pip_val->Find("playback_rate_step")) {
        const auto step = rate_step_val->AsDouble();
        if (step.has_value()) {
          const double clamped = ClampPipPlaybackRateStep(*step);
          if (std::fabs(clamped - *step) > 1e-9) {
            ++repaired;
          }
          pip.playback_rate_step = clamped;
        } else {
          ++repaired;
        }
      }

      if (const JsonValue* cap_val =
              pip_val->Find("default_captions_enabled")) {
        if (cap_val->type == JsonValue::Type::kBool) {
          pip.default_captions_enabled = cap_val->bool_val;
        } else {
          ++repaired;
        }
      }

      if (const JsonValue* auto_pip_val =
              pip_val->Find("auto_pip_on_tab_switch")) {
        if (auto_pip_val->type == JsonValue::Type::kBool) {
          pip.auto_pip_on_tab_switch = auto_pip_val->bool_val;
        } else {
          ++repaired;
        }
      }

      model.SetPipPreferences(pip);
    } else {
      ++repaired;
    }
  }

  if (const JsonValue* ap_map = root.Find("site_autoplay_policies")) {
    if (ap_map->type == JsonValue::Type::kObject) {
      for (const auto& [raw_host, val] : ap_map->obj_val) {
        if (val.type != JsonValue::Type::kString) {
          ++dropped;
          continue;
        }
        const auto policy = AutoplayPolicyFromString(val.str_val);
        if (!policy.has_value()) {
          ++dropped;
          continue;
        }
        const std::string normalized = NormalizeMediaHost(raw_host);
        if (normalized.empty()) {
          ++dropped;
          continue;
        }
        if (normalized != raw_host) {
          ++repaired;
        }
        if (model.SetSiteAutoplayPolicy(normalized, *policy) !=
            MediaHubStatus::kOk) {
          ++dropped;
        }
      }
    } else {
      ++repaired;
    }
  }

  if (const JsonValue* bg_map = root.Find("site_background_video_rules")) {
    if (bg_map->type == JsonValue::Type::kObject) {
      for (const auto& [raw_host, val] : bg_map->obj_val) {
        if (val.type != JsonValue::Type::kBool) {
          ++dropped;
          continue;
        }
        const std::string normalized = NormalizeMediaHost(raw_host);
        if (normalized.empty()) {
          ++dropped;
          continue;
        }
        if (normalized != raw_host) {
          ++repaired;
        }
        if (model.SetSiteBackgroundVideoKeepAlive(normalized, val.bool_val) !=
            MediaHubStatus::kOk) {
          ++dropped;
        }
      }
    } else {
      ++repaired;
    }
  }

  result.model = std::move(model);
  result.repaired_entries = repaired;
  result.dropped_entries = dropped;

  if (newer_schema) {
    result.status = MediaHubParseStatus::kNewerSchemaVersion;
  } else if (repaired > 0 || dropped > 0) {
    result.status = MediaHubParseStatus::kRecoveredPartial;
  } else {
    result.status = MediaHubParseStatus::kOk;
  }
  return result;
}

MediaHubIoStatus SaveMediaHubFile(std::string_view file_path_utf8,
                                  const MediaHubModel& model) {
  if (file_path_utf8.empty()) {
    return MediaHubIoStatus::kIoError;
  }
  const std::string payload = SerializeMediaHubState(model);
  return WriteAtomically(Utf8ToPath(file_path_utf8), payload)
             ? MediaHubIoStatus::kOk
             : MediaHubIoStatus::kIoError;
}

MediaHubLoadResult LoadMediaHubFile(std::string_view file_path_utf8,
                                    const MediaHubLoadOptions& options) {
  MediaHubLoadResult out;
  if (file_path_utf8.empty()) {
    out.status = MediaHubIoStatus::kIoError;
    return out;
  }

  const std::filesystem::path path = Utf8ToPath(file_path_utf8);
  std::error_code ec;
  if (!std::filesystem::exists(path, ec)) {
    out.status = ec ? MediaHubIoStatus::kIoError : MediaHubIoStatus::kNotFound;
    out.model = MediaHubModel();
    return out;
  }

  const uintmax_t size = std::filesystem::file_size(path, ec);
  if (ec) {
    out.status = MediaHubIoStatus::kIoError;
    out.model = MediaHubModel();
    return out;
  }
  if (size > kMaxJsonPayloadBytes) {
    out.status = MediaHubIoStatus::kFallbackToDefault;
    out.model = MediaHubModel();
    if (options.quarantine_corrupt_file) {
      QuarantineCorruptFile(path, &out.backup_path);
    }
    return out;
  }

  std::ifstream in(path, std::ios::binary);
  if (!in.is_open()) {
    out.status = MediaHubIoStatus::kIoError;
    out.model = MediaHubModel();
    return out;
  }
  std::string payload(static_cast<size_t>(size), '\0');
  if (size > 0) {
    in.read(payload.data(), static_cast<std::streamsize>(size));
    if (!in) {
      out.status = MediaHubIoStatus::kIoError;
      out.model = MediaHubModel();
      return out;
    }
  }

  MediaHubParseResult parsed = ParseMediaHubState(payload);
  out.model = std::move(parsed.model);
  out.repaired_entries = parsed.repaired_entries;
  out.dropped_entries = parsed.dropped_entries;

  switch (parsed.status) {
    case MediaHubParseStatus::kOk:
      out.status = MediaHubIoStatus::kOk;
      break;
    case MediaHubParseStatus::kRecoveredPartial:
      out.status = MediaHubIoStatus::kRecoveredPartial;
      if (options.quarantine_corrupt_file) {
        QuarantineCorruptFile(path, &out.backup_path);
      }
      break;
    case MediaHubParseStatus::kNewerSchemaVersion:
      out.status = MediaHubIoStatus::kNewerSchemaVersion;
      break;
    case MediaHubParseStatus::kFallbackToDefault:
      out.status = MediaHubIoStatus::kFallbackToDefault;
      if (options.quarantine_corrupt_file) {
        QuarantineCorruptFile(path, &out.backup_path);
      }
      break;
  }
  return out;
}

}  // namespace boring::media
