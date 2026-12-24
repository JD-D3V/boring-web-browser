// Copyright 2026 boring. BSD style license.

#include "components/boring/folder_copy/profile_backup.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#if defined(BORING_FOLDER_SYNC_STANDALONE)
#if !defined(WIN32_LEAN_AND_MEAN)
#define WIN32_LEAN_AND_MEAN
#endif
#if !defined(NOMINMAX)
#define NOMINMAX
#endif
#include <windows.h>
#else
#include "third_party/boringssl/src/include/openssl/mem.h"
#endif

namespace boring::folder_copy {

namespace {

void CleanseBuffer(void* ptr, size_t len) {
  if (!ptr || len == 0) {
    return;
  }
#if defined(BORING_FOLDER_SYNC_STANDALONE)
  ::SecureZeroMemory(ptr, len);
#else
  OPENSSL_cleanse(ptr, len);
#endif
}

struct ScopedCleanseString {
  std::string value;
  ScopedCleanseString() = default;
  explicit ScopedCleanseString(std::string v) : value(std::move(v)) {}
  ~ScopedCleanseString() { Scrub(); }
  ScopedCleanseString(const ScopedCleanseString&) = delete;
  ScopedCleanseString& operator=(const ScopedCleanseString&) = delete;

  void Scrub() {
    if (!value.empty()) {
      CleanseBuffer(value.data(), value.size());
    }
    value.clear();
    value.shrink_to_fit();
  }
};

uint16_t ReadU16BE(std::span<const uint8_t> buf, size_t off) {
  return static_cast<uint16_t>((static_cast<uint16_t>(buf[off]) << 8) |
                               static_cast<uint16_t>(buf[off + 1]));
}

uint32_t ReadU32BE(std::span<const uint8_t> buf, size_t off) {
  return (static_cast<uint32_t>(buf[off]) << 24) |
         (static_cast<uint32_t>(buf[off + 1]) << 16) |
         (static_cast<uint32_t>(buf[off + 2]) << 8) |
         static_cast<uint32_t>(buf[off + 3]);
}

void AppendU16BE(std::vector<uint8_t>* out, uint16_t v) {
  out->push_back(static_cast<uint8_t>((v >> 8) & 0xffu));
  out->push_back(static_cast<uint8_t>(v & 0xffu));
}

void AppendU32BE(std::vector<uint8_t>* out, uint32_t v) {
  out->push_back(static_cast<uint8_t>((v >> 24) & 0xffu));
  out->push_back(static_cast<uint8_t>((v >> 16) & 0xffu));
  out->push_back(static_cast<uint8_t>((v >> 8) & 0xffu));
  out->push_back(static_cast<uint8_t>(v & 0xffu));
}

bool HasControlChars(std::string_view s) {
  for (unsigned char c : s) {
    if (c < 0x20u || c == 0x7fu) {
      return true;
    }
  }
  return false;
}

std::string ToLowerAscii(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    if (c >= 'A' && c <= 'Z') {
      out.push_back(static_cast<char>(c - 'A' + 'a'));
    } else {
      out.push_back(c);
    }
  }
  return out;
}

bool StartsWithCaseInsensitive(std::string_view s, std::string_view prefix) {
  if (s.size() < prefix.size()) {
    return false;
  }
  for (size_t i = 0; i < prefix.size(); ++i) {
    char a = s[i];
    char b = prefix[i];
    if (a >= 'A' && a <= 'Z') {
      a = static_cast<char>(a - 'A' + 'a');
    }
    if (b >= 'A' && b <= 'Z') {
      b = static_cast<char>(b - 'A' + 'a');
    }
    if (a != b) {
      return false;
    }
  }
  return true;
}

bool IsHttpOrHttpsUrl(std::string_view url) {
  if (url.empty() || url.size() > 4096 || HasControlChars(url)) {
    return false;
  }
  const bool is_http = StartsWithCaseInsensitive(url, "http://");
  const bool is_https = StartsWithCaseInsensitive(url, "https://");
  if (!is_http && !is_https) {
    return false;
  }
  const size_t prefix_len = is_https ? 8u : 7u;
  if (url.size() <= prefix_len) {
    return false;
  }
  // Reject spaces inside URL.
  for (size_t i = prefix_len; i < url.size(); ++i) {
    if (url[i] == ' ' || url[i] == '\t') {
      return false;
    }
  }
  return true;
}

bool IsHttpsOnlyUrl(std::string_view url) {
  if (!IsHttpOrHttpsUrl(url)) {
    return false;
  }
  if (!StartsWithCaseInsensitive(url, "https://")) {
    return false;
  }
  // Reject embedded credentials in user list URLs.
  const size_t host_start = 8u;
  const size_t slash = url.find('/', host_start);
  const std::string_view authority =
      slash == std::string_view::npos
          ? url.substr(host_start)
          : url.substr(host_start, slash - host_start);
  return !authority.empty() && authority.find('@') == std::string_view::npos;
}

bool IsSafeSiteOrRuleToken(std::string_view s, size_t max_len) {
  if (s.empty() || s.size() > max_len || HasControlChars(s)) {
    return false;
  }
  return true;
}

bool IsAllowedProxyMode(std::string_view mode) {
  return mode.empty() || mode == "inherit" || mode == "direct" ||
         mode == "http" || mode == "https" || mode == "socks4" ||
         mode == "socks5";
}

bool IsAllowedReaderFontFamily(std::string_view f) {
  return f == "serif" || f == "sans" || f == "mono" ||
         f == "dyslexic_friendly";
}

bool IsAllowedReaderTheme(std::string_view t) {
  return t == "auto" || t == "light" || t == "sepia" || t == "dark" ||
         t == "high_contrast";
}

bool ContainsSensitiveKeyToken(std::string_view key) {
  const std::string lower = ToLowerAscii(key);
  static constexpr std::string_view kForbiddenTokens[] = {
      "cookie",      "password",   "passphrase", "token",
      "secret",      "history",    "credential", "session",
      "private_key", "master_key", "vault_key",  "sync_key",
      "derived_key", "bearer",     "login",      "autofill",
      "credit_card", "auth",       "plaintext",
  };
  for (std::string_view tok : kForbiddenTokens) {
    if (lower.find(tok) != std::string::npos) {
      return true;
    }
  }
  return false;
}

bool IsAllowedStoreSchemaKey(std::string_view canonical_filename,
                             std::string_view parent_key,
                             size_t depth,
                             std::string_view key,
                             bool value_is_number) {
  // Named Sessions store top-level array key ("sessions") holds portable
  // non-OTR HTTP(S) tab snapshots, never auth/cookie session tokens.
  if (canonical_filename == "boring_named_sessions.json" && depth == 0 &&
      key == "sessions") {
    return true;
  }
  // Custom Shortcuts built-in remappable action ID ("forget_session").
  if (canonical_filename == "boring_shortcuts.json" && depth == 1 &&
      parent_key == "overrides" && key == "forget_session") {
    return true;
  }
  // Per-site zoom overrides map hostnames (e.g. "history.com", "auth.org")
  // directly to integer zoom percentages.
  if (canonical_filename == "Boring Accessibility" && depth == 1 &&
      parent_key == "site_zoom_overrides" && value_is_number) {
    return true;
  }
  return false;
}

std::string ChunkContextAad(uint16_t chunk_index, uint16_t chunk_count) {
  return std::string(kProfileBackupContextAad) + ":chunk=" +
         std::to_string(chunk_index) + "/" + std::to_string(chunk_count);
}

// ---------------------------------------------------------------------------
// Minimal deterministic JSON serializer & strict bounded recursive parser
// ---------------------------------------------------------------------------

void AppendEscapedJson(std::string_view s, std::string* out) {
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
        if (c < 0x20u) {
          char buf[7];
          std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
          out->append(buf);
        } else {
          out->push_back(static_cast<char>(c));
        }
        break;
    }
  }
  out->push_back('"');
}

void AppendDoubleJson(double v, std::string* out) {
  // Locale-independent fixed two-decimal formatting (never emits ',').
  const long long scaled = static_cast<long long>(std::llround(v * 100.0));
  const bool neg = scaled < 0;
  const unsigned long long mag =
      neg ? static_cast<unsigned long long>(-(scaled + 1)) + 1ULL
          : static_cast<unsigned long long>(scaled);
  if (neg) {
    out->push_back('-');
  }
  out->append(std::to_string(mag / 100ULL));
  out->push_back('.');
  const unsigned long long frac = mag % 100ULL;
  if (frac < 10ULL) {
    out->push_back('0');
  }
  out->append(std::to_string(frac));
}

void AppendStringArrayJson(const std::vector<std::string>& items,
                           std::string* out) {
  out->push_back('[');
  for (size_t i = 0; i < items.size(); ++i) {
    if (i > 0) {
      out->push_back(',');
    }
    AppendEscapedJson(items[i], out);
  }
  out->push_back(']');
}

struct JsonValue {
  enum class Type {
    kNull,
    kBool,
    kInt,
    kDouble,
    kString,
    kArray,
    kObject,
  };
  Type type = Type::kNull;
  bool bool_val = false;
  int64_t int_val = 0;
  double double_val = 0.0;
  std::string str_val;
  std::vector<JsonValue> array_val;
  std::vector<std::pair<std::string, JsonValue>> object_val;
  // Raw source slice preserved without heap copy for allowlisted setting JSON.
  std::string_view raw_slice;
};

class StrictJsonParser {
 public:
  explicit StrictJsonParser(std::string_view input) : input_(input) {}

  bool ParseRootObject(JsonValue* out) {
    SkipWs();
    if (!ParseObject(out, 0)) {
      return false;
    }
    SkipWs();
    return pos_ == input_.size();
  }

  bool ValidateAnyValue(size_t max_depth,
                        bool reject_sensitive_keys,
                        bool* hit_sensitive_key = nullptr,
                        std::string_view canonical_filename = {}) {
    SkipWs();
    if (!ScanValue(0, max_depth, reject_sensitive_keys, hit_sensitive_key,
                   canonical_filename, /*parent_key=*/{})) {
      return false;
    }
    SkipWs();
    return pos_ == input_.size();
  }

 private:
  void SkipWs() {
    while (pos_ < input_.size()) {
      const char c = input_[pos_];
      if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
        ++pos_;
      } else {
        break;
      }
    }
  }

  static void AppendUtf8Codepoint(uint32_t cp, std::string* out) {
    if (cp <= 0x7Fu) {
      out->push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFu) {
      out->push_back(static_cast<char>(0xC0u | ((cp >> 6) & 0x1Fu)));
      out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
      out->push_back(static_cast<char>(0xE0u | ((cp >> 12) & 0x0Fu)));
      out->push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
      out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0x10FFFFu) {
      out->push_back(static_cast<char>(0xF0u | ((cp >> 18) & 0x07u)));
      out->push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
      out->push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
      out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
  }

  bool ParseHex4(uint32_t* out) {
    if (input_.size() - pos_ < 4u) {
      return false;
    }
    uint32_t v = 0;
    for (size_t i = 0; i < 4u; ++i) {
      const char c = input_[pos_++];
      uint32_t d = 0;
      if (c >= '0' && c <= '9') {
        d = static_cast<uint32_t>(c - '0');
      } else if (c >= 'a' && c <= 'f') {
        d = static_cast<uint32_t>(10 + (c - 'a'));
      } else if (c >= 'A' && c <= 'F') {
        d = static_cast<uint32_t>(10 + (c - 'A'));
      } else {
        return false;
      }
      v = (v << 4) | d;
    }
    *out = v;
    return true;
  }

  bool ParseString(std::string* out) {
    out->clear();
    if (pos_ >= input_.size() || input_[pos_] != '"') {
      return false;
    }
    ++pos_;
    while (pos_ < input_.size()) {
      const unsigned char uc = static_cast<unsigned char>(input_[pos_++]);
      if (uc == '"') {
        return true;
      }
      if (uc < 0x20u) {
        return false;
      }
      if (uc == '\\') {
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
            uint32_t cp = 0;
            if (!ParseHex4(&cp)) {
              return false;
            }
            if (cp >= 0xD800u && cp <= 0xDBFFu) {
              if (input_.size() - pos_ < 2u || input_[pos_] != '\\' ||
                  input_[pos_ + 1] != 'u') {
                return false;
              }
              pos_ += 2u;
              uint32_t low = 0;
              if (!ParseHex4(&low) || low < 0xDC00u || low > 0xDFFFu) {
                return false;
              }
              cp = 0x10000u + (((cp - 0xD800u) << 10) | (low - 0xDC00u));
            } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
              return false;
            }
            AppendUtf8Codepoint(cp, out);
            break;
          }
          default:
            return false;
        }
      } else {
        out->push_back(static_cast<char>(uc));
      }
      if (out->size() > kMaxBackupLocalFileBytes) {
        return false;
      }
    }
    return false;
  }

  bool ParseNumber(JsonValue* out) {
    const size_t start = pos_;
    if (pos_ < input_.size() && input_[pos_] == '-') {
      ++pos_;
    }
    if (pos_ >= input_.size()) {
      return false;
    }
    if (input_[pos_] == '0') {
      ++pos_;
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
    const std::string_view tok = input_.substr(start, pos_ - start);
    if (out) {
      out->raw_slice = tok;
      if (!is_float) {
        int64_t iv = 0;
        auto res = std::from_chars(tok.data(), tok.data() + tok.size(), iv);
        if (res.ec == std::errc{} && res.ptr == tok.data() + tok.size()) {
          out->type = JsonValue::Type::kInt;
          out->int_val = iv;
          out->double_val = static_cast<double>(iv);
          return true;
        }
      }
      double dv = 0.0;
      auto res = std::from_chars(tok.data(), tok.data() + tok.size(), dv);
      if (res.ec != std::errc{} || res.ptr != tok.data() + tok.size() ||
          !std::isfinite(dv)) {
        return false;
      }
      out->type = JsonValue::Type::kDouble;
      out->double_val = dv;
    }
    return true;
  }

  bool ParseValue(JsonValue* out, size_t depth) {
    if (depth > kMaxBackupJsonDepth) {
      return false;
    }
    SkipWs();
    if (pos_ >= input_.size()) {
      return false;
    }
    const size_t start = pos_;
    const char c = input_[pos_];
    if (c == '{') {
      if (!ParseObject(out, depth + 1)) {
        return false;
      }
      out->raw_slice = input_.substr(start, pos_ - start);
      return true;
    }
    if (c == '[') {
      if (!ParseArray(out, depth + 1)) {
        return false;
      }
      out->raw_slice = input_.substr(start, pos_ - start);
      return true;
    }
    if (c == '"') {
      out->type = JsonValue::Type::kString;
      if (!ParseString(&out->str_val)) {
        return false;
      }
      out->raw_slice = input_.substr(start, pos_ - start);
      return true;
    }
    if (c == 't' && input_.substr(pos_, 4) == "true") {
      pos_ += 4;
      out->type = JsonValue::Type::kBool;
      out->bool_val = true;
      out->raw_slice = "true";
      return true;
    }
    if (c == 'f' && input_.substr(pos_, 5) == "false") {
      pos_ += 5;
      out->type = JsonValue::Type::kBool;
      out->bool_val = false;
      out->raw_slice = "false";
      return true;
    }
    if (c == 'n' && input_.substr(pos_, 4) == "null") {
      pos_ += 4;
      out->type = JsonValue::Type::kNull;
      out->raw_slice = "null";
      return true;
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
      return ParseNumber(out);
    }
    return false;
  }

  bool ParseArray(JsonValue* out, size_t depth) {
    if (depth > kMaxBackupJsonDepth || pos_ >= input_.size() ||
        input_[pos_] != '[') {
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
      if (!ParseValue(&elem, depth + 1)) {
        return false;
      }
      out->array_val.push_back(std::move(elem));
      if (out->array_val.size() > kMaxBackupBookmarks + 64) {
        return false;
      }
      SkipWs();
      if (pos_ >= input_.size()) {
        return false;
      }
      if (input_[pos_] == ',') {
        ++pos_;
        continue;
      }
      if (input_[pos_] == ']') {
        ++pos_;
        return true;
      }
      return false;
    }
    return false;
  }

  bool ParseObject(JsonValue* out, size_t depth) {
    if (depth > kMaxBackupJsonDepth || pos_ >= input_.size() ||
        input_[pos_] != '{') {
      return false;
    }
    ++pos_;
    out->type = JsonValue::Type::kObject;
    out->object_val.clear();
    SkipWs();
    if (pos_ < input_.size() && input_[pos_] == '}') {
      ++pos_;
      return true;
    }
    std::set<std::string> seen_keys;
    while (pos_ < input_.size()) {
      SkipWs();
      std::string key;
      if (!ParseString(&key)) {
        return false;
      }
      // Reject duplicate keys to prevent parser-differential smuggling.
      if (!seen_keys.insert(key).second) {
        return false;
      }
      SkipWs();
      if (pos_ >= input_.size() || input_[pos_] != ':') {
        return false;
      }
      ++pos_;
      JsonValue val;
      if (!ParseValue(&val, depth + 1)) {
        return false;
      }
      out->object_val.emplace_back(std::move(key), std::move(val));
      SkipWs();
      if (pos_ >= input_.size()) {
        return false;
      }
      if (input_[pos_] == ',') {
        ++pos_;
        continue;
      }
      if (input_[pos_] == '}') {
        ++pos_;
        return true;
      }
      return false;
    }
    return false;
  }

  bool ScanValue(size_t depth,
                 size_t max_depth,
                 bool reject_sensitive_keys,
                 bool* hit_sensitive_key,
                 std::string_view canonical_filename,
                 std::string_view parent_key) {
    if (depth > max_depth) {
      return false;
    }
    SkipWs();
    if (pos_ >= input_.size()) {
      return false;
    }
    const char c = input_[pos_];
    if (c == '{') {
      ++pos_;
      SkipWs();
      if (pos_ < input_.size() && input_[pos_] == '}') {
        ++pos_;
        return true;
      }
      while (pos_ < input_.size()) {
        SkipWs();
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
        const bool value_is_number =
            pos_ < input_.size() &&
            (input_[pos_] == '-' ||
             (input_[pos_] >= '0' && input_[pos_] <= '9'));
        if (reject_sensitive_keys && ContainsSensitiveKeyToken(key) &&
            !IsAllowedStoreSchemaKey(canonical_filename, parent_key, depth, key,
                                     value_is_number)) {
          if (hit_sensitive_key) {
            *hit_sensitive_key = true;
          }
          return false;
        }
        if (!ScanValue(depth + 1, max_depth, reject_sensitive_keys,
                       hit_sensitive_key, canonical_filename, key)) {
          return false;
        }
        SkipWs();
        if (pos_ >= input_.size()) {
          return false;
        }
        if (input_[pos_] == ',') {
          ++pos_;
          continue;
        }
        if (input_[pos_] == '}') {
          ++pos_;
          return true;
        }
        return false;
      }
      return false;
    }
    if (c == '[') {
      ++pos_;
      SkipWs();
      if (pos_ < input_.size() && input_[pos_] == ']') {
        ++pos_;
        return true;
      }
      while (pos_ < input_.size()) {
        if (!ScanValue(depth + 1, max_depth, reject_sensitive_keys,
                       hit_sensitive_key, canonical_filename, parent_key)) {
          return false;
        }
        SkipWs();
        if (pos_ >= input_.size()) {
          return false;
        }
        if (input_[pos_] == ',') {
          ++pos_;
          continue;
        }
        if (input_[pos_] == ']') {
          ++pos_;
          return true;
        }
        return false;
      }
      return false;
    }
    if (c == '"') {
      std::string ignored;
      return ParseString(&ignored);
    }
    if (c == 't' && input_.substr(pos_, 4) == "true") {
      pos_ += 4;
      return true;
    }
    if (c == 'f' && input_.substr(pos_, 5) == "false") {
      pos_ += 5;
      return true;
    }
    if (c == 'n' && input_.substr(pos_, 4) == "null") {
      pos_ += 4;
      return true;
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
      return ParseNumber(nullptr);
    }
    return false;
  }

  std::string_view input_;
  size_t pos_ = 0;
};

bool ValidateJsonObjectText(std::string_view text,
                            bool reject_sensitive_keys,
                            bool* hit_sensitive_key = nullptr,
                            std::string_view canonical_filename = {}) {
  if (text.empty() || text.size() > kMaxBackupLocalFileBytes) {
    return false;
  }
  size_t first = 0;
  while (first < text.size() &&
         (text[first] == ' ' || text[first] == '\t' || text[first] == '\r' ||
          text[first] == '\n')) {
    ++first;
  }
  if (first >= text.size() || text[first] != '{') {
    return false;
  }
  StrictJsonParser parser(text);
  return parser.ValidateAnyValue(kMaxBackupJsonDepth, reject_sensitive_keys,
                                 hit_sensitive_key, canonical_filename);
}

bool ValidateJsonValueText(std::string_view text) {
  if (text.empty() || text.size() > kMaxBackupStringBytes) {
    return false;
  }
  StrictJsonParser parser(text);
  return parser.ValidateAnyValue(6, /*reject_sensitive_keys=*/false);
}

BackupError ValidateManifestData(const ProfileBackupManifest& manifest,
                                 std::string* message_out) {
  auto fail = [&](BackupError err, std::string msg) -> BackupError {
    if (message_out) {
      *message_out = std::move(msg);
    }
    return err;
  };

  if (manifest.schema_version != kProfileBackupSchemaVersion) {
    return fail(BackupError::kUnsupportedSchemaVersion,
                "Unsupported profile backup schema version.");
  }
  if (manifest.browser_version.size() > 64 ||
      HasControlChars(manifest.browser_version)) {
    return fail(BackupError::kInvalidSectionData,
                "Invalid browser version metadata in backup manifest.");
  }

  // 1. Bookmarks
  if (manifest.bookmarks.size() > kMaxBackupBookmarks) {
    return fail(BackupError::kInvalidSectionData,
                "Backup exceeds maximum bookmark count.");
  }
  for (const BackupBookmark& bm : manifest.bookmarks) {
    if (bm.id.empty() || bm.id.size() > 256 || HasControlChars(bm.id) ||
        !IsHttpOrHttpsUrl(bm.url) || bm.title.size() > kMaxBackupStringBytes ||
        bm.folder_path.size() > 1024 ||
        !IsSafeBackupRelativePath(bm.folder_path)) {
      return fail(BackupError::kInvalidSectionData,
                  "Backup contains an invalid bookmark entry.");
    }
  }

  // 2. Allowlisted settings
  if (manifest.settings.size() > kMaxBackupSettings) {
    return fail(BackupError::kInvalidSectionData,
                "Backup exceeds maximum settings count.");
  }
  for (const auto& [key, val_json] : manifest.settings) {
    if (!IsAllowedBackupSettingKey(key)) {
      return fail(BackupError::kForbiddenOrUnknownKey,
                  "Backup contains a non-allowlisted or sensitive setting key.");
    }
    if (!ValidateJsonValueText(val_json)) {
      return fail(BackupError::kInvalidSectionData,
                  "Backup contains a malformed setting value.");
    }
  }

  // 3. Cookie Containers (metadata + proxy config only, zero cookies)
  if (manifest.containers.size() > kMaxBackupContainers) {
    return fail(BackupError::kInvalidSectionData,
                "Backup exceeds maximum Cookie Container count.");
  }
  for (const BackupContainer& c : manifest.containers) {
    if (c.id.empty() || c.id.size() > 128 || HasControlChars(c.id) ||
        c.name.empty() || c.name.size() > 128 || HasControlChars(c.name) ||
        c.color.size() > 32 || HasControlChars(c.color) ||
        c.icon.size() > 32 || HasControlChars(c.icon) ||
        !IsAllowedProxyMode(c.proxy_mode) || c.proxy_host.size() > 256 ||
        HasControlChars(c.proxy_host) ||
        c.proxy_host.find('@') != std::string::npos ||
        c.proxy_bypass_rules.size() > 128 || c.site_rules.size() > 512) {
      return fail(BackupError::kInvalidSectionData,
                  "Backup contains an invalid Cookie Container entry.");
    }
    for (const std::string& rule : c.proxy_bypass_rules) {
      if (!IsSafeSiteOrRuleToken(rule, 256)) {
        return fail(BackupError::kInvalidSectionData,
                    "Backup contains an invalid container proxy bypass rule.");
      }
    }
    for (const std::string& site : c.site_rules) {
      if (!IsSafeSiteOrRuleToken(site, 256)) {
        return fail(BackupError::kInvalidSectionData,
                    "Backup contains an invalid container site rule.");
      }
    }
  }

  // 4. Workspaces
  if (manifest.workspaces.size() > kMaxBackupWorkspaces) {
    return fail(BackupError::kInvalidSectionData,
                "Backup exceeds maximum workspace count.");
  }
  for (const BackupWorkspace& ws : manifest.workspaces) {
    if (ws.id.empty() || ws.id.size() > 128 || HasControlChars(ws.id) ||
        ws.name.empty() || ws.name.size() > 128 || HasControlChars(ws.name) ||
        ws.color.size() > 32 || HasControlChars(ws.color) ||
        ws.icon.size() > 32 || HasControlChars(ws.icon)) {
      return fail(BackupError::kInvalidSectionData,
                  "Backup contains an invalid workspace entry.");
    }
  }

  // 5. Custom Shortcuts
  if (manifest.shortcuts.size() > kMaxBackupShortcuts) {
    return fail(BackupError::kInvalidSectionData,
                "Backup exceeds maximum custom shortcut count.");
  }
  for (const BackupShortcut& sc : manifest.shortcuts) {
    if (sc.command_id.empty() || sc.command_id.size() > 128 ||
        HasControlChars(sc.command_id) || sc.accelerator.empty() ||
        sc.accelerator.size() > 64 || HasControlChars(sc.accelerator)) {
      return fail(BackupError::kInvalidSectionData,
                  "Backup contains an invalid custom shortcut entry.");
    }
  }

  // 6. Reader Prefs
  if (manifest.reader_prefs.present) {
    const BackupReaderPrefs& rp = manifest.reader_prefs;
    if (!IsAllowedReaderFontFamily(rp.font_family) ||
        !IsAllowedReaderTheme(rp.theme) || rp.font_size_px < 10 ||
        rp.font_size_px > 64 || !std::isfinite(rp.line_height) ||
        rp.line_height < 1.0 || rp.line_height > 3.0 ||
        rp.column_width_px < 360 || rp.column_width_px > 1400 ||
        !std::isfinite(rp.tts_rate) || rp.tts_rate < 0.25 ||
        rp.tts_rate > 4.0) {
      return fail(BackupError::kInvalidSectionData,
                  "Backup contains invalid reader preferences.");
    }
  }

  // 7. Custom Cosmetic/Filter Rules + User List URLs
  if (manifest.filters.custom_rules.size() > kMaxBackupCustomRules ||
      manifest.filters.user_list_urls.size() > kMaxBackupUserListUrls) {
    return fail(BackupError::kInvalidSectionData,
                "Backup exceeds filter rules or user list URL limits.");
  }
  for (const std::string& rule : manifest.filters.custom_rules) {
    if (rule.empty() || rule.size() > 4096 || HasControlChars(rule)) {
      return fail(BackupError::kInvalidSectionData,
                  "Backup contains an invalid custom filter rule.");
    }
  }
  for (const std::string& list_url : manifest.filters.user_list_urls) {
    if (!IsHttpsOnlyUrl(list_url)) {
      return fail(BackupError::kInvalidSectionData,
                  "Backup contains a non-HTTPS or invalid user filter list URL.");
    }
  }

  // 8. Per-Site Lists
  auto validate_site_list = [&](const std::vector<std::string>& list) -> bool {
    if (list.size() > kMaxBackupPerSiteEntriesPerList) {
      return false;
    }
    for (const std::string& site : list) {
      if (!IsSafeSiteOrRuleToken(site, 256)) {
        return false;
      }
    }
    return true;
  };
  if (!validate_site_list(manifest.per_site_lists.blocking_off_sites) ||
      !validate_site_list(manifest.per_site_lists.fingerprint_allowlist) ||
      !validate_site_list(manifest.per_site_lists.lna_allowlist) ||
      !validate_site_list(manifest.per_site_lists.ephemeral_sites) ||
      !validate_site_list(manifest.per_site_lists.ephemeral_keep_sites) ||
      !validate_site_list(manifest.per_site_lists.never_sleep_sites)) {
    return fail(BackupError::kInvalidSectionData,
                "Backup contains an invalid per-site list entry.");
  }

  // 9. Optional allowlisted local JSON files
  if (manifest.local_files.size() > kMaxBackupLocalFiles) {
    return fail(BackupError::kInvalidSectionData,
                "Backup exceeds maximum local file count.");
  }
  std::set<std::string> seen_files;
  for (const BackupLocalFile& lf : manifest.local_files) {
    if (!IsAllowedBackupLocalFilename(lf.filename)) {
      return fail(BackupError::kPathTraversalRejected,
                  "Backup attempted to write a disallowed or traversal path.");
    }
    const std::string_view canonical_name =
        ResolveBackupRestoreFilename(lf.filename);
    if (!seen_files.insert(std::string(canonical_name)).second) {
      return fail(BackupError::kInvalidSectionData,
                  "Backup contains duplicate local file entries.");
    }
    bool hit_sensitive = false;
    if (!ValidateJsonObjectText(lf.content_json,
                                /*reject_sensitive_keys=*/true, &hit_sensitive,
                                canonical_name)) {
      if (hit_sensitive) {
        return fail(BackupError::kForbiddenOrUnknownKey,
                    "Backup local file contains a forbidden sensitive key.");
      }
      return fail(BackupError::kInvalidSectionData,
                  "Backup local file is not a valid bounded JSON object.");
    }
  }

  return BackupError::kOk;
}

bool DecryptArchiveToManifestJson(std::span<const uint8_t> archive_bytes,
                                  std::string_view passphrase,
                                  ScopedCleanseString* manifest_out,
                                  BackupError* error_out,
                                  std::string* message_out) {
  auto fail = [&](BackupError err, std::string msg) -> bool {
    if (manifest_out) {
      manifest_out->Scrub();
    }
    if (error_out) {
      *error_out = err;
    }
    if (message_out) {
      *message_out = std::move(msg);
    }
    return false;
  };

  std::string pass_err;
  const BackupError pass_status =
      ValidateBackupPassphrase(passphrase, &pass_err);
  if (pass_status != BackupError::kOk) {
    return fail(pass_status, std::move(pass_err));
  }

  BackupError frame_err = BackupError::kOk;
  std::string frame_msg;
  std::optional<BackupFramingInfo> framing =
      ParseProfileBackupFraming(archive_bytes, &frame_err, &frame_msg);
  if (!framing) {
    return fail(frame_err, std::move(frame_msg));
  }

  manifest_out->Scrub();
  if (!framing->is_chunked) {
    DecryptResult dec = DecryptSnapshot(framing->envelope_chunks[0], passphrase,
                                        kProfileBackupContextAad);
    if (!dec.ok()) {
      CleanseBuffer(dec.plaintext.data(), dec.plaintext.size());
      dec.plaintext.clear();
      if (dec.error == CryptoError::kAuthFailed) {
        return fail(BackupError::kWrongPassphraseOrTampered,
                    "Wrong backup passphrase or modified backup archive.");
      }
      return fail(BackupError::kCryptoFailed,
                  "Could not decrypt the backup archive.");
    }
    if (dec.plaintext.size() > kMaxBackupManifestBytes) {
      CleanseBuffer(dec.plaintext.data(), dec.plaintext.size());
      dec.plaintext.clear();
      return fail(BackupError::kManifestTooLarge,
                  "Decrypted backup manifest exceeds the 32 MiB safety cap.");
    }
    manifest_out->value = std::move(dec.plaintext);
    return true;
  }

  // Multi-chunk BBKP01 container.
  std::string assembled;
  assembled.reserve(framing->declared_plaintext_bytes);
  for (uint16_t i = 0; i < framing->chunk_count; ++i) {
    const std::string aad = ChunkContextAad(i, framing->chunk_count);
    DecryptResult dec =
        DecryptSnapshot(framing->envelope_chunks[i], passphrase, aad);
    if (!dec.ok()) {
      CleanseBuffer(dec.plaintext.data(), dec.plaintext.size());
      CleanseBuffer(assembled.data(), assembled.size());
      if (dec.error == CryptoError::kAuthFailed) {
        return fail(BackupError::kWrongPassphraseOrTampered,
                    "Wrong backup passphrase or modified backup archive.");
      }
      return fail(BackupError::kCryptoFailed,
                  "Could not decrypt backup archive chunk.");
    }
    if (assembled.size() + dec.plaintext.size() > kMaxBackupManifestBytes) {
      CleanseBuffer(dec.plaintext.data(), dec.plaintext.size());
      CleanseBuffer(assembled.data(), assembled.size());
      return fail(BackupError::kManifestTooLarge,
                  "Decrypted backup manifest exceeds the 32 MiB safety cap.");
    }
    assembled.append(dec.plaintext);
    CleanseBuffer(dec.plaintext.data(), dec.plaintext.size());
  }

  if (assembled.size() != framing->declared_plaintext_bytes) {
    CleanseBuffer(assembled.data(), assembled.size());
    return fail(BackupError::kInvalidFraming,
                "Backup manifest size does not match archive header.");
  }
  manifest_out->value = std::move(assembled);
  return true;
}

bool ParseStringArray(const JsonValue& arr,
                      size_t max_entries,
                      std::vector<std::string>* out) {
  if (arr.type != JsonValue::Type::kArray ||
      arr.array_val.size() > max_entries) {
    return false;
  }
  out->clear();
  out->reserve(arr.array_val.size());
  for (const JsonValue& item : arr.array_val) {
    if (item.type != JsonValue::Type::kString) {
      return false;
    }
    out->push_back(item.str_val);
  }
  return true;
}

std::filesystem::path Utf8ToPath(std::string_view utf8) {
  const std::u8string u8(reinterpret_cast<const char8_t*>(utf8.data()),
                         utf8.size());
  return std::filesystem::path(u8);
}

std::string PathToUtf8(const std::filesystem::path& path) {
  const std::u8string u8 = path.u8string();
  return std::string(reinterpret_cast<const char*>(u8.data()), u8.size());
}

}  // namespace

const char* BackupErrorToString(BackupError err) {
  switch (err) {
    case BackupError::kOk:
      return "ok";
    case BackupError::kOffTheRecordRefused:
      return "off_the_record_refused";
    case BackupError::kWeakPassphrase:
      return "weak_passphrase";
    case BackupError::kPassphraseTooLong:
      return "passphrase_too_long";
    case BackupError::kArchiveTooLarge:
      return "archive_too_large";
    case BackupError::kManifestTooLarge:
      return "manifest_too_large";
    case BackupError::kInvalidFraming:
      return "invalid_framing";
    case BackupError::kUnsupportedSchemaVersion:
      return "unsupported_schema_version";
    case BackupError::kWrongPassphraseOrTampered:
      return "wrong_passphrase_or_tampered";
    case BackupError::kCryptoFailed:
      return "crypto_failed";
    case BackupError::kMalformedManifest:
      return "malformed_manifest";
    case BackupError::kForbiddenOrUnknownKey:
      return "forbidden_or_unknown_key";
    case BackupError::kPathTraversalRejected:
      return "path_traversal_rejected";
    case BackupError::kInvalidSectionData:
      return "invalid_section_data";
    case BackupError::kInvalidProfileDir:
      return "invalid_profile_dir";
    case BackupError::kIoFailed:
      return "io_failed";
    case BackupError::kRestoreRolledBack:
      return "restore_rolled_back";
  }
  return "io_failed";
}

EncryptOptions DefaultProfileBackupEncryptOptions() {
  EncryptOptions opts;
  opts.kdf = KdfAlgorithm::kScrypt;
  opts.cipher = AeadAlgorithm::kAes256Gcm;
  opts.scrypt_log2_n = kDefaultScryptLog2N;
  opts.scrypt_r = kDefaultScryptR;
  opts.scrypt_p = kDefaultScryptP;
  return opts;
}

BackupError ValidateBackupPassphrase(std::string_view passphrase,
                                     std::string* reason_out) {
  if (passphrase.size() < kMinBackupPassphraseBytes) {
    if (reason_out) {
      *reason_out = "Backup passphrase must be at least 10 characters long.";
    }
    return BackupError::kWeakPassphrase;
  }
  if (passphrase.size() > kMaxPassphraseBytes) {
    if (reason_out) {
      *reason_out = "Backup passphrase exceeds maximum allowed length.";
    }
    return BackupError::kPassphraseTooLong;
  }
  if (passphrase.find('\0') != std::string_view::npos) {
    if (reason_out) {
      *reason_out = "Backup passphrase contains an invalid character.";
    }
    return BackupError::kWeakPassphrase;
  }
  return BackupError::kOk;
}

bool IsAllowedBackupSettingKey(std::string_view key) {
  if (key.empty() || key.size() > 256 || HasControlChars(key) ||
      ContainsSensitiveKeyToken(key)) {
    return false;
  }
  static constexpr std::string_view kAllowedKeys[] = {
      "boring.protection.stop_takeovers",
      "boring.protection.warn_scam_tricks",
      "boring.protection.no_scam_bypass",
      "boring.earlier.enabled",
      "boring.hide_sponsored_results",
      "boring.list_updates",
      "boring.fingerprint_noise",
      "boring.strip_tracking_params",
      "boring.privacy.skip_redirects",
      "boring.privacy.block_cookie_banners",
      "boring.privacy.doh_captive_portal_banner",
      "boring.privacy.ephemeral_global",
      "boring.adblock.regional_lists",
      "boring.adblock.level",
      "boring.lists.scriptlet_hot_updates",
      "boring.appearance.look",
      "boring.appearance.accent",
      "boring.appearance.glass",
      "boring.appearance.gradient",
      "boring.appearance.gradient_colors",
      "boring.accessibility.default_zoom_pct",
      "boring.accessibility.min_font_size_px",
      "boring.accessibility.always_show_focus_ring",
      "boring.accessibility.force_reduced_motion",
      "boring.accessibility.high_legibility_font",
      "boring.accessibility.underline_all_links",
      "boring.ai.provider",
  };
  for (std::string_view allowed : kAllowedKeys) {
    if (key == allowed) {
      return true;
    }
  }
  return false;
}

bool IsAllowedBackupLocalFilename(std::string_view filename) {
  if (filename.empty() || filename.size() > 64 || HasControlChars(filename)) {
    return false;
  }
  if (filename.find('/') != std::string_view::npos ||
      filename.find('\\') != std::string_view::npos ||
      filename.find(':') != std::string_view::npos ||
      filename.find("..") != std::string_view::npos) {
    return false;
  }
  static constexpr std::string_view kAllowedFiles[] = {
      "boring_containers.json",
      "boring_shortcuts.json",
      "boring_workspaces.json",
      "Boring Reader Prefs",
      "Boring Notes",
      "Boring Search Bangs",
      "boring_named_sessions.json",
      "boring_family_safe_mode.json",
      "boring_translate_prefs.json",
      "Boring Accessibility",
      // Legacy filename from earlier .bbackup archives, mapped transparently
      // to "Boring Reader Prefs" on restore.
      "boring_reader_prefs.json",
  };
  for (std::string_view allowed : kAllowedFiles) {
    if (filename == allowed) {
      return true;
    }
  }
  return false;
}

std::string_view ResolveBackupRestoreFilename(std::string_view filename) {
  if (filename == "boring_reader_prefs.json") {
    return "Boring Reader Prefs";
  }
  return filename;
}

bool IsSafeBackupRelativePath(std::string_view path) {
  if (HasControlChars(path) || path.find('\\') != std::string_view::npos ||
      path.find(':') != std::string_view::npos) {
    return false;
  }
  if (!path.empty() && path.front() == '/') {
    return false;
  }
  size_t pos = 0;
  while (pos < path.size()) {
    const size_t slash = path.find('/', pos);
    const std::string_view seg = slash == std::string_view::npos
                                     ? path.substr(pos)
                                     : path.substr(pos, slash - pos);
    if (seg == "." || seg == "..") {
      return false;
    }
    if (slash == std::string_view::npos) {
      break;
    }
    pos = slash + 1;
  }
  return true;
}

BackupSectionCounts ComputeBackupSectionCounts(
    const ProfileBackupManifest& manifest) {
  BackupSectionCounts c;
  c.bookmarks = manifest.bookmarks.size();
  c.settings = manifest.settings.size();
  c.containers = manifest.containers.size();
  for (const BackupContainer& ctr : manifest.containers) {
    c.container_site_rules += ctr.site_rules.size();
  }
  c.workspaces = manifest.workspaces.size();
  c.shortcuts = manifest.shortcuts.size();
  c.has_reader_prefs = manifest.reader_prefs.present;
  c.custom_rules = manifest.filters.custom_rules.size();
  c.user_list_urls = manifest.filters.user_list_urls.size();
  c.per_site_blocking_off = manifest.per_site_lists.blocking_off_sites.size();
  c.per_site_fingerprint_allowlist =
      manifest.per_site_lists.fingerprint_allowlist.size();
  c.per_site_lna_allowlist = manifest.per_site_lists.lna_allowlist.size();
  c.per_site_ephemeral = manifest.per_site_lists.ephemeral_sites.size();
  c.per_site_ephemeral_keep =
      manifest.per_site_lists.ephemeral_keep_sites.size();
  c.per_site_never_sleep = manifest.per_site_lists.never_sleep_sites.size();
  c.local_files = manifest.local_files.size();
  return c;
}

std::optional<BackupFramingInfo> ParseProfileBackupFraming(
    std::span<const uint8_t> archive_bytes,
    BackupError* error_out,
    std::string* message_out) {
  auto fail = [&](BackupError err,
                  std::string msg) -> std::optional<BackupFramingInfo> {
    if (error_out) {
      *error_out = err;
    }
    if (message_out) {
      *message_out = std::move(msg);
    }
    return std::nullopt;
  };

  if (archive_bytes.size() > kMaxBackupArchiveBytes) {
    return fail(BackupError::kArchiveTooLarge,
                "Backup archive exceeds the maximum allowed file size.");
  }
  if (archive_bytes.size() < kBackupChunkHeaderSize) {
    return fail(BackupError::kInvalidFraming,
                "Backup archive is truncated or too small.");
  }

  // Case 1: Single direct BSYNC01 envelope (<= 16 MiB plaintext).
  if (std::equal(kEnvelopeMagic.begin(), kEnvelopeMagic.end(),
                 archive_bytes.begin())) {
    if (archive_bytes.size() < kMinEnvelopeSize) {
      return fail(BackupError::kInvalidFraming,
                  "Backup archive envelope is truncated.");
    }
    CryptoError hdr_err = CryptoError::kOk;
    std::optional<EnvelopeHeader> hdr =
        ParseEnvelopeHeader(archive_bytes, &hdr_err);
    if (!hdr) {
      return fail(hdr_err == CryptoError::kTooLarge
                      ? BackupError::kArchiveTooLarge
                      : BackupError::kInvalidFraming,
                  "Backup archive has an invalid BSYNC01 header.");
    }
    const size_t plain_len = archive_bytes.size() - kMinEnvelopeSize;
    if (plain_len > kMaxBackupManifestBytes) {
      return fail(BackupError::kManifestTooLarge,
                  "Backup manifest exceeds the 32 MiB cap.");
    }
    BackupFramingInfo info;
    info.is_chunked = false;
    info.chunk_count = 1;
    info.declared_plaintext_bytes = static_cast<uint32_t>(plain_len);
    info.envelope_chunks.push_back(archive_bytes);
    info.envelope_headers.push_back(*hdr);
    if (error_out) {
      *error_out = BackupError::kOk;
    }
    return info;
  }

  // Case 2: Bounded multi-chunk BBKP01 container (up to 32 MiB plaintext).
  if (!std::equal(kBackupChunkMagic.begin(), kBackupChunkMagic.end(),
                  archive_bytes.begin())) {
    return fail(BackupError::kInvalidFraming,
                "File is not a recognized Boring profile backup (.bbackup).");
  }
  const uint16_t fmt_version = ReadU16BE(archive_bytes, 8);
  const uint16_t chunk_count = ReadU16BE(archive_bytes, 10);
  const uint32_t total_plain = ReadU32BE(archive_bytes, 12);
  if (fmt_version != kBackupChunkFormatVersion) {
    return fail(BackupError::kUnsupportedSchemaVersion,
                "Unsupported backup archive framing version.");
  }
  if (chunk_count == 0 || chunk_count > kMaxBackupChunks) {
    return fail(BackupError::kInvalidFraming,
                "Backup archive declares an invalid chunk count.");
  }
  if (total_plain > kMaxBackupManifestBytes) {
    return fail(BackupError::kManifestTooLarge,
                "Backup manifest exceeds the 32 MiB safety cap.");
  }

  BackupFramingInfo info;
  info.is_chunked = true;
  info.chunk_count = chunk_count;
  info.declared_plaintext_bytes = total_plain;
  size_t pos = kBackupChunkHeaderSize;
  uint64_t sum_plain = 0;

  for (uint16_t i = 0; i < chunk_count; ++i) {
    if (archive_bytes.size() - pos < 4u) {
      return fail(BackupError::kInvalidFraming,
                  "Backup archive is truncated before chunk length.");
    }
    const uint32_t chunk_len = ReadU32BE(archive_bytes, pos);
    pos += 4u;
    if (chunk_len < kMinEnvelopeSize || chunk_len > kMaxEnvelopeBytes ||
        chunk_len > archive_bytes.size() - pos) {
      return fail(BackupError::kInvalidFraming,
                  "Backup archive chunk length is out of bounds.");
    }
    const std::span<const uint8_t> chunk = archive_bytes.subspan(pos, chunk_len);
    pos += chunk_len;
    CryptoError hdr_err = CryptoError::kOk;
    std::optional<EnvelopeHeader> hdr = ParseEnvelopeHeader(chunk, &hdr_err);
    if (!hdr) {
      return fail(BackupError::kInvalidFraming,
                  "Backup archive chunk has an invalid BSYNC01 header.");
    }
    sum_plain += static_cast<uint64_t>(chunk_len - kMinEnvelopeSize);
    if (sum_plain > kMaxBackupManifestBytes) {
      return fail(BackupError::kManifestTooLarge,
                  "Backup chunks exceed the 32 MiB manifest cap.");
    }
    info.envelope_chunks.push_back(chunk);
    info.envelope_headers.push_back(*hdr);
  }

  if (pos != archive_bytes.size() || sum_plain != total_plain) {
    return fail(BackupError::kInvalidFraming,
                "Backup archive has trailing bytes or mismatched chunk sizes.");
  }
  if (error_out) {
    *error_out = BackupError::kOk;
  }
  return info;
}

BackupError SerializeProfileBackupManifest(const ProfileBackupManifest& manifest,
                                           std::string* json_out,
                                           std::string* message_out) {
  if (!json_out) {
    return BackupError::kInvalidSectionData;
  }
  json_out->clear();
  const BackupError valid = ValidateManifestData(manifest, message_out);
  if (valid != BackupError::kOk) {
    return valid;
  }

  std::string out;
  out.reserve(4096);
  out.append("{\"schema_version\":");
  out.append(std::to_string(manifest.schema_version));
  out.append(",\"created_at_ms\":");
  out.append(std::to_string(manifest.created_at_ms));
  out.append(",\"browser_version\":");
  AppendEscapedJson(manifest.browser_version, &out);

  // 1. bookmarks
  out.append(",\"bookmarks\":[");
  for (size_t i = 0; i < manifest.bookmarks.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    const BackupBookmark& bm = manifest.bookmarks[i];
    out.append("{\"id\":");
    AppendEscapedJson(bm.id, &out);
    out.append(",\"url\":");
    AppendEscapedJson(bm.url, &out);
    out.append(",\"title\":");
    AppendEscapedJson(bm.title, &out);
    out.append(",\"folder_path\":");
    AppendEscapedJson(bm.folder_path, &out);
    out.append(",\"position\":");
    out.append(std::to_string(bm.position));
    out.push_back('}');
  }
  out.push_back(']');

  // 2. settings (sorted deterministically by std::map)
  out.append(",\"settings\":{");
  bool first_setting = true;
  for (const auto& [key, val_json] : manifest.settings) {
    if (!first_setting) {
      out.push_back(',');
    }
    first_setting = false;
    AppendEscapedJson(key, &out);
    out.push_back(':');
    out.append(val_json);
  }
  out.push_back('}');

  // 3. containers
  out.append(",\"containers\":[");
  for (size_t i = 0; i < manifest.containers.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    const BackupContainer& c = manifest.containers[i];
    out.append("{\"id\":");
    AppendEscapedJson(c.id, &out);
    out.append(",\"name\":");
    AppendEscapedJson(c.name, &out);
    out.append(",\"color\":");
    AppendEscapedJson(c.color, &out);
    out.append(",\"icon\":");
    AppendEscapedJson(c.icon, &out);
    out.append(",\"proxy_mode\":");
    AppendEscapedJson(c.proxy_mode, &out);
    out.append(",\"proxy_host\":");
    AppendEscapedJson(c.proxy_host, &out);
    out.append(",\"proxy_port\":");
    out.append(std::to_string(c.proxy_port));
    out.append(",\"proxy_bypass_rules\":");
    AppendStringArrayJson(c.proxy_bypass_rules, &out);
    out.append(",\"site_rules\":");
    AppendStringArrayJson(c.site_rules, &out);
    out.push_back('}');
  }
  out.push_back(']');

  // 4. workspaces
  out.append(",\"workspaces\":[");
  for (size_t i = 0; i < manifest.workspaces.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    const BackupWorkspace& ws = manifest.workspaces[i];
    out.append("{\"id\":");
    AppendEscapedJson(ws.id, &out);
    out.append(",\"name\":");
    AppendEscapedJson(ws.name, &out);
    out.append(",\"color\":");
    AppendEscapedJson(ws.color, &out);
    out.append(",\"icon\":");
    AppendEscapedJson(ws.icon, &out);
    out.append(",\"is_default\":");
    out.append(ws.is_default ? "true" : "false");
    out.push_back('}');
  }
  out.push_back(']');

  // 5. shortcuts
  out.append(",\"shortcuts\":[");
  for (size_t i = 0; i < manifest.shortcuts.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    const BackupShortcut& sc = manifest.shortcuts[i];
    out.append("{\"command_id\":");
    AppendEscapedJson(sc.command_id, &out);
    out.append(",\"accelerator\":");
    AppendEscapedJson(sc.accelerator, &out);
    out.push_back('}');
  }
  out.push_back(']');

  // 6. reader_prefs
  if (manifest.reader_prefs.present) {
    const BackupReaderPrefs& rp = manifest.reader_prefs;
    out.append(",\"reader_prefs\":{\"font_family\":");
    AppendEscapedJson(rp.font_family, &out);
    out.append(",\"font_size_px\":");
    out.append(std::to_string(rp.font_size_px));
    out.append(",\"line_height\":");
    AppendDoubleJson(rp.line_height, &out);
    out.append(",\"column_width_px\":");
    out.append(std::to_string(rp.column_width_px));
    out.append(",\"theme\":");
    AppendEscapedJson(rp.theme, &out);
    out.append(",\"tts_rate\":");
    AppendDoubleJson(rp.tts_rate, &out);
    out.push_back('}');
  } else {
    out.append(",\"reader_prefs\":null");
  }

  // 7. filters
  out.append(",\"filters\":{\"custom_rules\":");
  AppendStringArrayJson(manifest.filters.custom_rules, &out);
  out.append(",\"user_list_urls\":");
  AppendStringArrayJson(manifest.filters.user_list_urls, &out);
  out.push_back('}');

  // 8. per_site_lists
  out.append(",\"per_site_lists\":{\"blocking_off_sites\":");
  AppendStringArrayJson(manifest.per_site_lists.blocking_off_sites, &out);
  out.append(",\"fingerprint_allowlist\":");
  AppendStringArrayJson(manifest.per_site_lists.fingerprint_allowlist, &out);
  out.append(",\"lna_allowlist\":");
  AppendStringArrayJson(manifest.per_site_lists.lna_allowlist, &out);
  out.append(",\"ephemeral_sites\":");
  AppendStringArrayJson(manifest.per_site_lists.ephemeral_sites, &out);
  out.append(",\"ephemeral_keep_sites\":");
  AppendStringArrayJson(manifest.per_site_lists.ephemeral_keep_sites, &out);
  out.append(",\"never_sleep_sites\":");
  AppendStringArrayJson(manifest.per_site_lists.never_sleep_sites, &out);
  out.push_back('}');

  // 9. local_files
  out.append(",\"local_files\":[");
  for (size_t i = 0; i < manifest.local_files.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    const BackupLocalFile& lf = manifest.local_files[i];
    out.append("{\"filename\":");
    AppendEscapedJson(lf.filename, &out);
    out.append(",\"content_json\":");
    AppendEscapedJson(lf.content_json, &out);
    out.push_back('}');
  }
  out.append("]}");

  if (out.size() > kMaxBackupManifestBytes) {
    CleanseBuffer(out.data(), out.size());
    if (message_out) {
      *message_out = "Serialized backup manifest exceeds the 32 MiB cap.";
    }
    return BackupError::kManifestTooLarge;
  }

  *json_out = std::move(out);
  return BackupError::kOk;
}

BackupManifestParseResult ParseProfileBackupManifest(
    std::string_view manifest_json) {
  BackupManifestParseResult result;
  auto fail = [&](BackupError err, std::string msg) -> BackupManifestParseResult {
    result.error = err;
    result.message = std::move(msg);
    result.manifest = {};
    result.counts = {};
    return result;
  };

  if (manifest_json.empty()) {
    return fail(BackupError::kMalformedManifest, "Backup manifest is empty.");
  }
  if (manifest_json.size() > kMaxBackupManifestBytes) {
    return fail(BackupError::kManifestTooLarge,
                "Backup manifest exceeds the 32 MiB safety cap.");
  }

  StrictJsonParser parser(manifest_json);
  JsonValue root;
  if (!parser.ParseRootObject(&root)) {
    return fail(BackupError::kMalformedManifest,
                "Backup manifest is not valid bounded JSON.");
  }

  ProfileBackupManifest m;
  bool has_schema_version = false;

  for (const auto& [key, val] : root.object_val) {
    if (key == "schema_version") {
      if (val.type != JsonValue::Type::kInt || val.int_val < 0 ||
          val.int_val > 0xFFFF) {
        return fail(BackupError::kUnsupportedSchemaVersion,
                    "Invalid schema_version field in backup manifest.");
      }
      has_schema_version = true;
      m.schema_version = static_cast<uint32_t>(val.int_val);
      if (m.schema_version != kProfileBackupSchemaVersion) {
        return fail(BackupError::kUnsupportedSchemaVersion,
                    "Unsupported backup schema version.");
      }
    } else if (key == "created_at_ms") {
      if (val.type != JsonValue::Type::kInt) {
        return fail(BackupError::kMalformedManifest,
                    "Invalid created_at_ms field.");
      }
      m.created_at_ms = val.int_val;
    } else if (key == "browser_version") {
      if (val.type != JsonValue::Type::kString) {
        return fail(BackupError::kMalformedManifest,
                    "Invalid browser_version field.");
      }
      m.browser_version = val.str_val;
    } else if (key == "bookmarks") {
      if (val.type != JsonValue::Type::kArray ||
          val.array_val.size() > kMaxBackupBookmarks) {
        return fail(BackupError::kInvalidSectionData,
                    "Invalid bookmarks section in backup manifest.");
      }
      m.bookmarks.reserve(val.array_val.size());
      for (const JsonValue& item : val.array_val) {
        if (item.type != JsonValue::Type::kObject) {
          return fail(BackupError::kMalformedManifest,
                      "Bookmark entry must be a JSON object.");
        }
        BackupBookmark bm;
        for (const auto& [bk, bv] : item.object_val) {
          if (bk == "id" && bv.type == JsonValue::Type::kString) {
            bm.id = bv.str_val;
          } else if (bk == "url" && bv.type == JsonValue::Type::kString) {
            bm.url = bv.str_val;
          } else if (bk == "title" && bv.type == JsonValue::Type::kString) {
            bm.title = bv.str_val;
          } else if (bk == "folder_path" &&
                     bv.type == JsonValue::Type::kString) {
            bm.folder_path = bv.str_val;
          } else if (bk == "position" && bv.type == JsonValue::Type::kInt) {
            bm.position = bv.int_val;
          } else {
            return fail(BackupError::kForbiddenOrUnknownKey,
                        "Unknown or invalid key inside bookmarks section.");
          }
        }
        if (!IsSafeBackupRelativePath(bm.folder_path)) {
          return fail(BackupError::kPathTraversalRejected,
                      "Bookmark folder path contains path traversal.");
        }
        m.bookmarks.push_back(std::move(bm));
      }
    } else if (key == "settings") {
      if (val.type != JsonValue::Type::kObject ||
          val.object_val.size() > kMaxBackupSettings) {
        return fail(BackupError::kInvalidSectionData,
                    "Invalid settings section in backup manifest.");
      }
      for (const auto& [sk, sv] : val.object_val) {
        if (!IsAllowedBackupSettingKey(sk)) {
          return fail(BackupError::kForbiddenOrUnknownKey,
                      "Backup contains a disallowed or sensitive setting key.");
        }
        m.settings[sk] = std::string(sv.raw_slice);
      }
    } else if (key == "containers") {
      if (val.type != JsonValue::Type::kArray ||
          val.array_val.size() > kMaxBackupContainers) {
        return fail(BackupError::kInvalidSectionData,
                    "Invalid containers section in backup manifest.");
      }
      m.containers.reserve(val.array_val.size());
      for (const JsonValue& item : val.array_val) {
        if (item.type != JsonValue::Type::kObject) {
          return fail(BackupError::kMalformedManifest,
                      "Container entry must be a JSON object.");
        }
        BackupContainer c;
        for (const auto& [ck, cv] : item.object_val) {
          if (ck == "id" && cv.type == JsonValue::Type::kString) {
            c.id = cv.str_val;
          } else if (ck == "name" && cv.type == JsonValue::Type::kString) {
            c.name = cv.str_val;
          } else if (ck == "color" && cv.type == JsonValue::Type::kString) {
            c.color = cv.str_val;
          } else if (ck == "icon" && cv.type == JsonValue::Type::kString) {
            c.icon = cv.str_val;
          } else if (ck == "proxy_mode" &&
                     cv.type == JsonValue::Type::kString) {
            c.proxy_mode = cv.str_val;
          } else if (ck == "proxy_host" &&
                     cv.type == JsonValue::Type::kString) {
            c.proxy_host = cv.str_val;
          } else if (ck == "proxy_port" && cv.type == JsonValue::Type::kInt &&
                     cv.int_val >= 0 && cv.int_val <= 65535) {
            c.proxy_port = static_cast<uint16_t>(cv.int_val);
          } else if (ck == "proxy_bypass_rules" &&
                     ParseStringArray(cv, 128, &c.proxy_bypass_rules)) {
          } else if (ck == "site_rules" &&
                     ParseStringArray(cv, 512, &c.site_rules)) {
          } else {
            return fail(BackupError::kForbiddenOrUnknownKey,
                        "Unknown or sensitive key inside containers section.");
          }
        }
        m.containers.push_back(std::move(c));
      }
    } else if (key == "workspaces") {
      if (val.type != JsonValue::Type::kArray ||
          val.array_val.size() > kMaxBackupWorkspaces) {
        return fail(BackupError::kInvalidSectionData,
                    "Invalid workspaces section in backup manifest.");
      }
      m.workspaces.reserve(val.array_val.size());
      for (const JsonValue& item : val.array_val) {
        if (item.type != JsonValue::Type::kObject) {
          return fail(BackupError::kMalformedManifest,
                      "Workspace entry must be a JSON object.");
        }
        BackupWorkspace ws;
        for (const auto& [wk, wv] : item.object_val) {
          if (wk == "id" && wv.type == JsonValue::Type::kString) {
            ws.id = wv.str_val;
          } else if (wk == "name" && wv.type == JsonValue::Type::kString) {
            ws.name = wv.str_val;
          } else if (wk == "color" && wv.type == JsonValue::Type::kString) {
            ws.color = wv.str_val;
          } else if (wk == "icon" && wv.type == JsonValue::Type::kString) {
            ws.icon = wv.str_val;
          } else if (wk == "is_default" && wv.type == JsonValue::Type::kBool) {
            ws.is_default = wv.bool_val;
          } else {
            return fail(BackupError::kForbiddenOrUnknownKey,
                        "Unknown or invalid key inside workspaces section.");
          }
        }
        m.workspaces.push_back(std::move(ws));
      }
    } else if (key == "shortcuts") {
      if (val.type != JsonValue::Type::kArray ||
          val.array_val.size() > kMaxBackupShortcuts) {
        return fail(BackupError::kInvalidSectionData,
                    "Invalid shortcuts section in backup manifest.");
      }
      m.shortcuts.reserve(val.array_val.size());
      for (const JsonValue& item : val.array_val) {
        if (item.type != JsonValue::Type::kObject) {
          return fail(BackupError::kMalformedManifest,
                      "Shortcut entry must be a JSON object.");
        }
        BackupShortcut sc;
        for (const auto& [sk, sv] : item.object_val) {
          if (sk == "command_id" && sv.type == JsonValue::Type::kString) {
            sc.command_id = sv.str_val;
          } else if (sk == "accelerator" &&
                     sv.type == JsonValue::Type::kString) {
            sc.accelerator = sv.str_val;
          } else {
            return fail(BackupError::kForbiddenOrUnknownKey,
                        "Unknown or invalid key inside shortcuts section.");
          }
        }
        m.shortcuts.push_back(std::move(sc));
      }
    } else if (key == "reader_prefs") {
      if (val.type == JsonValue::Type::kNull) {
        m.reader_prefs = {};
      } else if (val.type == JsonValue::Type::kObject) {
        BackupReaderPrefs rp;
        rp.present = true;
        for (const auto& [rk, rv] : val.object_val) {
          if (rk == "font_family" && rv.type == JsonValue::Type::kString) {
            rp.font_family = rv.str_val;
          } else if (rk == "font_size_px" && rv.type == JsonValue::Type::kInt &&
                     rv.int_val >= 10 && rv.int_val <= 64) {
            rp.font_size_px = static_cast<int>(rv.int_val);
          } else if (rk == "line_height" &&
                     (rv.type == JsonValue::Type::kDouble ||
                      rv.type == JsonValue::Type::kInt)) {
            rp.line_height = rv.double_val;
          } else if (rk == "column_width_px" &&
                     rv.type == JsonValue::Type::kInt && rv.int_val >= 360 &&
                     rv.int_val <= 1400) {
            rp.column_width_px = static_cast<int>(rv.int_val);
          } else if (rk == "theme" && rv.type == JsonValue::Type::kString) {
            rp.theme = rv.str_val;
          } else if (rk == "tts_rate" &&
                     (rv.type == JsonValue::Type::kDouble ||
                      rv.type == JsonValue::Type::kInt)) {
            rp.tts_rate = rv.double_val;
          } else {
            return fail(BackupError::kForbiddenOrUnknownKey,
                        "Unknown or invalid key inside reader_prefs section.");
          }
        }
        m.reader_prefs = std::move(rp);
      } else {
        return fail(BackupError::kMalformedManifest,
                    "reader_prefs must be an object or null.");
      }
    } else if (key == "filters") {
      if (val.type != JsonValue::Type::kObject) {
        return fail(BackupError::kMalformedManifest,
                    "filters section must be a JSON object.");
      }
      for (const auto& [fk, fv] : val.object_val) {
        if (fk == "custom_rules" &&
            ParseStringArray(fv, kMaxBackupCustomRules,
                             &m.filters.custom_rules)) {
        } else if (fk == "user_list_urls" &&
                   ParseStringArray(fv, kMaxBackupUserListUrls,
                                    &m.filters.user_list_urls)) {
        } else {
          return fail(BackupError::kForbiddenOrUnknownKey,
                      "Unknown or invalid key inside filters section.");
        }
      }
    } else if (key == "per_site_lists") {
      if (val.type != JsonValue::Type::kObject) {
        return fail(BackupError::kMalformedManifest,
                    "per_site_lists section must be a JSON object.");
      }
      for (const auto& [pk, pv] : val.object_val) {
        if (pk == "blocking_off_sites" &&
            ParseStringArray(pv, kMaxBackupPerSiteEntriesPerList,
                             &m.per_site_lists.blocking_off_sites)) {
        } else if (pk == "fingerprint_allowlist" &&
                   ParseStringArray(pv, kMaxBackupPerSiteEntriesPerList,
                                    &m.per_site_lists.fingerprint_allowlist)) {
        } else if (pk == "lna_allowlist" &&
                   ParseStringArray(pv, kMaxBackupPerSiteEntriesPerList,
                                    &m.per_site_lists.lna_allowlist)) {
        } else if (pk == "ephemeral_sites" &&
                   ParseStringArray(pv, kMaxBackupPerSiteEntriesPerList,
                                    &m.per_site_lists.ephemeral_sites)) {
        } else if (pk == "ephemeral_keep_sites" &&
                   ParseStringArray(pv, kMaxBackupPerSiteEntriesPerList,
                                    &m.per_site_lists.ephemeral_keep_sites)) {
        } else if (pk == "never_sleep_sites" &&
                   ParseStringArray(pv, kMaxBackupPerSiteEntriesPerList,
                                    &m.per_site_lists.never_sleep_sites)) {
        } else {
          return fail(BackupError::kForbiddenOrUnknownKey,
                      "Unknown or invalid key inside per_site_lists section.");
        }
      }
    } else if (key == "local_files") {
      if (val.type != JsonValue::Type::kArray ||
          val.array_val.size() > kMaxBackupLocalFiles) {
        return fail(BackupError::kInvalidSectionData,
                    "Invalid local_files section in backup manifest.");
      }
      for (const JsonValue& item : val.array_val) {
        if (item.type != JsonValue::Type::kObject) {
          return fail(BackupError::kMalformedManifest,
                      "local_files entry must be a JSON object.");
        }
        BackupLocalFile lf;
        for (const auto& [lk, lv] : item.object_val) {
          if (lk == "filename" && lv.type == JsonValue::Type::kString) {
            lf.filename = lv.str_val;
          } else if (lk == "content_json" &&
                     lv.type == JsonValue::Type::kString) {
            lf.content_json = lv.str_val;
          } else {
            return fail(BackupError::kForbiddenOrUnknownKey,
                        "Unknown or invalid key inside local_files section.");
          }
        }
        if (!IsAllowedBackupLocalFilename(lf.filename)) {
          return fail(BackupError::kPathTraversalRejected,
                      "Backup contains a disallowed or traversal filename.");
        }
        m.local_files.push_back(std::move(lf));
      }
    } else {
      return fail(BackupError::kForbiddenOrUnknownKey,
                  "Backup manifest contains an unknown or dangerous key.");
    }
  }

  if (!has_schema_version) {
    return fail(BackupError::kUnsupportedSchemaVersion,
                "Backup manifest is missing schema_version.");
  }

  std::string validation_msg;
  const BackupError valid_err = ValidateManifestData(m, &validation_msg);
  if (valid_err != BackupError::kOk) {
    return fail(valid_err, std::move(validation_msg));
  }

  result.counts = ComputeBackupSectionCounts(m);
  result.manifest = std::move(m);
  result.error = BackupError::kOk;
  result.message = "Backup manifest verified.";
  return result;
}

BackupCreateResult CreateProfileBackup(const ProfileBackupManifest& manifest,
                                       std::string_view passphrase,
                                       const EncryptOptions& encrypt_options,
                                       bool is_off_the_record) {
  BackupCreateResult result;
  if (is_off_the_record) {
    result.error = BackupError::kOffTheRecordRefused;
    result.message = "Profile backup is not available in private windows.";
    return result;
  }

  std::string pass_err;
  const BackupError pass_status =
      ValidateBackupPassphrase(passphrase, &pass_err);
  if (pass_status != BackupError::kOk) {
    result.error = pass_status;
    result.message = std::move(pass_err);
    return result;
  }

  ScopedCleanseString serialized;
  std::string ser_err;
  const BackupError ser_status =
      SerializeProfileBackupManifest(manifest, &serialized.value, &ser_err);
  if (ser_status != BackupError::kOk) {
    result.error = ser_status;
    result.message = std::move(ser_err);
    return result;
  }

  if (serialized.value.size() <= kMaxSnapshotPlaintextBytes) {
    EncryptResult enc =
        EncryptSnapshot(serialized.value, passphrase, encrypt_options,
                        kProfileBackupContextAad);
    serialized.Scrub();
    if (!enc.ok()) {
      result.error = BackupError::kCryptoFailed;
      result.message = "Could not encrypt profile backup archive.";
      return result;
    }
    result.archive_bytes = std::move(enc.envelope);
  } else {
    // Split manifests in (16 MiB, 32 MiB] into bounded BSYNC01 chunks with
    // per-chunk index/total bound into AEAD AAD.
    const size_t total_len = serialized.value.size();
    const size_t chunk_plain_cap = kMaxSnapshotPlaintextBytes;
    const uint16_t chunk_count = static_cast<uint16_t>(
        (total_len + chunk_plain_cap - 1u) / chunk_plain_cap);
    if (chunk_count == 0 || chunk_count > kMaxBackupChunks) {
      serialized.Scrub();
      result.error = BackupError::kManifestTooLarge;
      result.message = "Backup manifest exceeds the 32 MiB safety cap.";
      return result;
    }

    std::vector<uint8_t> framed;
    framed.reserve(total_len + kBackupChunkHeaderSize +
                   static_cast<size_t>(chunk_count) * (kMinEnvelopeSize + 4u));
    framed.insert(framed.end(), kBackupChunkMagic.begin(),
                  kBackupChunkMagic.end());
    AppendU16BE(&framed, kBackupChunkFormatVersion);
    AppendU16BE(&framed, chunk_count);
    AppendU32BE(&framed, static_cast<uint32_t>(total_len));

    size_t offset = 0;
    for (uint16_t i = 0; i < chunk_count; ++i) {
      const size_t slice_len =
          std::min<size_t>(chunk_plain_cap, total_len - offset);
      const std::string_view slice(serialized.value.data() + offset, slice_len);
      offset += slice_len;
      const std::string aad = ChunkContextAad(i, chunk_count);
      EncryptResult enc =
          EncryptSnapshot(slice, passphrase, encrypt_options, aad);
      if (!enc.ok()) {
        serialized.Scrub();
        result.error = BackupError::kCryptoFailed;
        result.message = "Could not encrypt profile backup chunk.";
        return result;
      }
      AppendU32BE(&framed, static_cast<uint32_t>(enc.envelope.size()));
      framed.insert(framed.end(), enc.envelope.begin(), enc.envelope.end());
    }
    serialized.Scrub();
    result.archive_bytes = std::move(framed);
  }

  result.counts = ComputeBackupSectionCounts(manifest);
  result.error = BackupError::kOk;
  result.message = "Encrypted profile backup created.";
  return result;
}

BackupCreateResult ExportProfileBackupFile(
    std::string_view output_path_utf8,
    const ProfileBackupManifest& manifest,
    std::string_view passphrase,
    const EncryptOptions& encrypt_options,
    bool is_off_the_record) {
  BackupCreateResult created = CreateProfileBackup(
      manifest, passphrase, encrypt_options, is_off_the_record);
  if (!created.ok()) {
    return created;
  }
  if (output_path_utf8.empty() ||
      output_path_utf8.find('\0') != std::string_view::npos ||
      !WriteFileAtomicallyUtf8(output_path_utf8, created.archive_bytes)) {
    created.error = BackupError::kIoFailed;
    created.message = "Could not write the encrypted backup file to disk.";
    created.archive_bytes.clear();
    return created;
  }
  return created;
}

BackupPreviewResult PreviewProfileBackup(std::span<const uint8_t> archive_bytes,
                                         std::string_view passphrase) {
  BackupPreviewResult preview;
  ScopedCleanseString manifest_json;
  BackupError dec_err = BackupError::kOk;
  std::string dec_msg;
  if (!DecryptArchiveToManifestJson(archive_bytes, passphrase, &manifest_json,
                                    &dec_err, &dec_msg)) {
    preview.error = dec_err;
    preview.message = std::move(dec_msg);
    return preview;
  }

  const size_t decrypted_size = manifest_json.value.size();
  BackupManifestParseResult parsed =
      ParseProfileBackupManifest(manifest_json.value);
  manifest_json.Scrub();
  if (!parsed.ok()) {
    preview.error = parsed.error;
    preview.message = std::move(parsed.message);
    return preview;
  }

  preview.error = BackupError::kOk;
  preview.schema_version = parsed.manifest.schema_version;
  preview.created_at_ms = parsed.manifest.created_at_ms;
  preview.browser_version = parsed.manifest.browser_version;
  preview.decrypted_bytes = decrypted_size;
  preview.counts = parsed.counts;
  for (const BackupLocalFile& lf : parsed.manifest.local_files) {
    preview.local_file_names.emplace_back(
        ResolveBackupRestoreFilename(lf.filename));
  }
  preview.message = "Preview ready. No local files were modified.";
  return preview;
}

BackupPreviewResult PreviewProfileBackupFile(std::string_view archive_path_utf8,
                                             std::string_view passphrase) {
  BackupPreviewResult preview;
  std::vector<uint8_t> raw;
  if (!ReadFileBoundedUtf8(archive_path_utf8, kMaxBackupArchiveBytes, &raw)) {
    preview.error = BackupError::kIoFailed;
    preview.message = "Could not read backup archive file.";
    return preview;
  }
  return PreviewProfileBackup(raw, passphrase);
}

BackupRestoreResult RestoreProfileBackup(std::span<const uint8_t> archive_bytes,
                                         std::string_view passphrase,
                                         const RestoreProfileOptions& options) {
  BackupRestoreResult result;
  if (options.is_off_the_record) {
    result.error = BackupError::kOffTheRecordRefused;
    result.message = "Profile restore is not available in private windows.";
    return result;
  }

  if (options.profile_dir_utf8.empty() ||
      options.profile_dir_utf8.find('\0') != std::string_view::npos) {
    result.error = BackupError::kInvalidProfileDir;
    result.message = "Target profile directory is invalid.";
    return result;
  }

  const std::filesystem::path profile_dir = Utf8ToPath(options.profile_dir_utf8);
  std::error_code dir_ec;
  if (!std::filesystem::exists(profile_dir, dir_ec) ||
      !std::filesystem::is_directory(profile_dir, dir_ec) || dir_ec) {
    result.error = BackupError::kInvalidProfileDir;
    result.message = "Target profile directory does not exist.";
    return result;
  }

  // Decrypt and strictly validate the entire manifest BEFORE touching any file.
  ScopedCleanseString manifest_json;
  BackupError dec_err = BackupError::kOk;
  std::string dec_msg;
  if (!DecryptArchiveToManifestJson(archive_bytes, passphrase, &manifest_json,
                                    &dec_err, &dec_msg)) {
    result.error = dec_err;
    result.message = std::move(dec_msg);
    return result;
  }

  BackupManifestParseResult parsed =
      ParseProfileBackupManifest(manifest_json.value);
  manifest_json.Scrub();
  if (!parsed.ok()) {
    result.error = parsed.error;
    result.message = std::move(parsed.message);
    return result;
  }

  struct StagedFileBackup {
    std::filesystem::path target_path;
    std::string target_utf8;
    std::filesystem::path backup_path;
    std::string backup_utf8;
    bool existed_before = false;
    bool written = false;
  };

  static std::atomic<uint64_t> g_rollback_seq{0};
  const uint64_t batch_seq =
      g_rollback_seq.fetch_add(1, std::memory_order_relaxed);
  std::vector<StagedFileBackup> staged;
  staged.reserve(parsed.manifest.local_files.size());

  auto cleanup_stage_backups = [&]() {
    for (const StagedFileBackup& entry : staged) {
      if (!entry.backup_path.empty()) {
        std::error_code ec;
        std::filesystem::remove(entry.backup_path, ec);
      }
    }
  };

  // Phase 1: Stage backup copies of every pre-existing local target file.
  for (size_t i = 0; i < parsed.manifest.local_files.size(); ++i) {
    const BackupLocalFile& lf = parsed.manifest.local_files[i];
    if (!IsAllowedBackupLocalFilename(lf.filename)) {
      cleanup_stage_backups();
      result.error = BackupError::kPathTraversalRejected;
      result.message = "Rejected disallowed target filename during restore.";
      return result;
    }

    const std::string_view target_name =
        ResolveBackupRestoreFilename(lf.filename);
    StagedFileBackup entry;
    entry.target_path = profile_dir / Utf8ToPath(target_name);
    entry.target_utf8 = PathToUtf8(entry.target_path);

    std::error_code exists_ec;
    if (std::filesystem::exists(entry.target_path, exists_ec)) {
      if (exists_ec || !std::filesystem::is_regular_file(entry.target_path, exists_ec) ||
          exists_ec) {
        cleanup_stage_backups();
        result.error = BackupError::kIoFailed;
        result.message = "Existing profile target is not a regular file.";
        return result;
      }
      entry.existed_before = true;
      std::vector<uint8_t> existing_bytes;
      if (!ReadFileBoundedUtf8(entry.target_utf8, kMaxBackupLocalFileBytes,
                               &existing_bytes)) {
        cleanup_stage_backups();
        result.error = BackupError::kIoFailed;
        result.message =
            "Could not stage a rollback copy of an existing profile file.";
        return result;
      }
      const std::string bak_name = std::string(target_name) +
                                   ".bbackup-rollback." +
                                   std::to_string(batch_seq) + "." +
                                   std::to_string(i);
      entry.backup_path = profile_dir / Utf8ToPath(bak_name);
      entry.backup_utf8 = PathToUtf8(entry.backup_path);
      if (!WriteFileAtomicallyUtf8(entry.backup_utf8, existing_bytes)) {
        cleanup_stage_backups();
        result.error = BackupError::kIoFailed;
        result.message =
            "Could not write staged rollback backup before restore.";
        return result;
      }
    }
    staged.push_back(std::move(entry));
  }

  auto rollback_all = [&]() -> bool {
    bool all_ok = true;
    for (size_t rev = staged.size(); rev > 0; --rev) {
      const StagedFileBackup& entry = staged[rev - 1];
      if (!entry.written) {
        if (!entry.backup_path.empty()) {
          std::error_code ec;
          std::filesystem::remove(entry.backup_path, ec);
        }
        continue;
      }
      if (entry.existed_before) {
        std::vector<uint8_t> orig_bytes;
        if (!ReadFileBoundedUtf8(entry.backup_utf8, kMaxBackupLocalFileBytes,
                                 &orig_bytes) ||
            !WriteFileAtomicallyUtf8(entry.target_utf8, orig_bytes)) {
          all_ok = false;
        }
        std::error_code ec;
        std::filesystem::remove(entry.backup_path, ec);
      } else {
        std::error_code ec;
        std::filesystem::remove(entry.target_path, ec);
        if (ec) {
          all_ok = false;
        }
      }
    }
    return all_ok;
  };

  // Phase 2: Atomically write each restored local file.
  size_t written_count = 0;
  for (size_t i = 0; i < parsed.manifest.local_files.size(); ++i) {
    const BackupLocalFile& lf = parsed.manifest.local_files[i];
    if (options.before_write_hook_for_testing &&
        !options.before_write_hook_for_testing(i, lf.filename)) {
      result.rolled_back = true;
      result.rollback_succeeded = rollback_all();
      result.error = BackupError::kRestoreRolledBack;
      result.message = result.rollback_succeeded
                           ? "Restore write failed; all local files were "
                             "rolled back cleanly."
                           : "Restore write failed and rollback was incomplete.";
      return result;
    }

    const std::span<const uint8_t> bytes(
        reinterpret_cast<const uint8_t*>(lf.content_json.data()),
        lf.content_json.size());
    if (!WriteFileAtomicallyUtf8(staged[i].target_utf8, bytes)) {
      result.rolled_back = true;
      result.rollback_succeeded = rollback_all();
      result.error = BackupError::kRestoreRolledBack;
      result.message = result.rollback_succeeded
                           ? "Restore write failed; all local files were "
                             "rolled back cleanly."
                           : "Restore write failed and rollback was incomplete.";
      return result;
    }
    staged[i].written = true;
    ++written_count;
  }

  // Phase 3: Optional transactional live-profile apply hook.
  if (options.apply_profile_hook &&
      !options.apply_profile_hook(parsed.manifest)) {
    result.rolled_back = true;
    result.rollback_succeeded = rollback_all();
    result.error = BackupError::kRestoreRolledBack;
    result.message = result.rollback_succeeded
                         ? "Applying restored profile state failed; all local "
                           "files were rolled back cleanly."
                         : "Applying restored profile state failed and "
                           "rollback was incomplete.";
    return result;
  }

  // Commit complete: remove temporary staged rollback backups.
  cleanup_stage_backups();
  result.error = BackupError::kOk;
  result.files_written = written_count;
  result.counts = parsed.counts;
  result.manifest = std::move(parsed.manifest);
  result.message = "Profile backup restored cleanly.";
  return result;
}

BackupRestoreResult RestoreProfileBackupFile(
    std::string_view archive_path_utf8,
    std::string_view passphrase,
    const RestoreProfileOptions& options) {
  BackupRestoreResult result;
  if (options.is_off_the_record) {
    result.error = BackupError::kOffTheRecordRefused;
    result.message = "Profile restore is not available in private windows.";
    return result;
  }
  std::vector<uint8_t> raw;
  if (!ReadFileBoundedUtf8(archive_path_utf8, kMaxBackupArchiveBytes, &raw)) {
    result.error = BackupError::kIoFailed;
    result.message = "Could not read backup archive file.";
    return result;
  }
  return RestoreProfileBackup(raw, passphrase, options);
}

}  // namespace boring::folder_copy
