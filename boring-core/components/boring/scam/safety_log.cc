// Copyright 2026 boring. BSD style license.

#include "components/boring/scam/safety_log.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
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

namespace boring {

namespace {

constexpr size_t kMaxJsonDepth = 16;
constexpr size_t kMaxRawUrlInputBytes = 4096;
constexpr size_t kMaxHostBytes = 253;
constexpr int64_t kMaxEpochSec = 4102444800LL;  // 2100-01-01T00:00:00Z

constexpr std::array<SafetyEventCategory, 9> kAllCategories = {{
    SafetyEventCategory::kScamPage,
    SafetyEventCategory::kLookalike,
    SafetyEventCategory::kPhoneScam,
    SafetyEventCategory::kFakeUpdate,
    SafetyEventCategory::kLoginImpersonation,
    SafetyEventCategory::kDownloadBlock,
    SafetyEventCategory::kClipboardGuard,
    SafetyEventCategory::kNotifTrap,
    SafetyEventCategory::kQrBlock,
}};

int64_t CurrentUtcEpochSec() {
  const auto now = std::chrono::system_clock::now();
  const auto secs =
      std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch())
          .count();
  return std::clamp<int64_t>(secs, 0, kMaxEpochSec);
}

int64_t ClampEpochSec(int64_t epoch_sec) {
  return std::clamp<int64_t>(epoch_sec, 0, kMaxEpochSec);
}

char AsciiLower(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

bool IsAsciiAlpha(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

bool IsAsciiDigit(char c) {
  return c >= '0' && c <= '9';
}

bool IsAsciiAlnum(char c) {
  return IsAsciiAlpha(c) || IsAsciiDigit(c);
}

bool IsAsciiHex(char c) {
  return IsAsciiDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

bool AsciiEqualsIgnoreCase(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) {
    return false;
  }
  for (size_t i = 0; i < a.size(); ++i) {
    if (AsciiLower(a[i]) != AsciiLower(b[i])) {
      return false;
    }
  }
  return true;
}

std::string_view TrimAsciiWhitespace(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t' ||
                        s.front() == '\r' || s.front() == '\n')) {
    s.remove_prefix(1);
  }
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t' ||
                        s.back() == '\r' || s.back() == '\n')) {
    s.remove_suffix(1);
  }
  return s;
}

bool IsBlockedNonHostScheme(std::string_view scheme) {
  static constexpr std::string_view kBlocked[] = {
      "file",   "data",       "javascript", "vbscript", "blob",
      "mailto", "filesystem", "about",      "chrome",   "view-source",
      "tel",    "sms",
  };
  for (std::string_view bad : kBlocked) {
    if (AsciiEqualsIgnoreCase(scheme, bad)) {
      return true;
    }
  }
  return false;
}

bool IsValidSafeDnsOrIpv4Host(std::string_view host) {
  if (host.empty() || host.size() > kMaxHostBytes) {
    return false;
  }
  if (host.front() == '.' || host.back() == '.') {
    return false;
  }
  size_t label_len = 0;
  char prev = '\0';
  for (char c : host) {
    if (c == '.') {
      if (label_len == 0 || prev == '-') {
        return false;
      }
      label_len = 0;
      prev = c;
      continue;
    }
    if (!IsAsciiAlnum(c) && c != '-') {
      return false;
    }
    if (label_len == 0 && c == '-') {
      return false;
    }
    ++label_len;
    if (label_len > 63) {
      return false;
    }
    prev = c;
  }
  return label_len > 0 && prev != '-';
}

bool IsValidSafeIpv6Literal(std::string_view inner) {
  if (inner.size() < 2 || inner.size() > 45) {
    return false;
  }
  bool saw_colon = false;
  for (char c : inner) {
    if (c == ':') {
      saw_colon = true;
    } else if (!IsAsciiHex(c) && c != '.') {
      return false;
    }
  }
  return saw_colon;
}

void AppendJsonString(std::string_view s, std::string* out, bool escape_html) {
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
      case '<':
        out->append(escape_html ? "\\u003c" : "<");
        break;
      case '>':
        out->append(escape_html ? "\\u003e" : ">");
        break;
      case '&':
        out->append(escape_html ? "\\u0026" : "&");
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

std::string EscapeMarkdownCell(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (size_t i = 0; i < s.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(s[i]);
    // Strip UTF-8 em dash (E2 80 94) if ever encountered.
    if (c == 0xE2 && i + 2 < s.size() &&
        static_cast<unsigned char>(s[i + 1]) == 0x80 &&
        static_cast<unsigned char>(s[i + 2]) == 0x94) {
      out.push_back('-');
      i += 2;
      continue;
    }
    if (c < 0x20 || c == 0x7F) {
      out.push_back(' ');
      continue;
    }
    switch (c) {
      case '|':
      case '\\':
      case '`':
      case '[':
      case ']':
      case '*':
      case '_':
        out.push_back('\\');
        out.push_back(static_cast<char>(c));
        break;
      case '<':
        out.append("&lt;");
        break;
      case '>':
        out.append("&gt;");
        break;
      case '&':
        out.append("&amp;");
        break;
      default:
        out.push_back(static_cast<char>(c));
        break;
    }
  }
  return out;
}

// --- Zero-dependency, exception-free bounded JSON reader --------------------

struct JsonValue {
  enum class Type { kNull, kBool, kInt, kUint, kString, kArray, kObject };
  Type type = Type::kNull;
  bool bool_val = false;
  int64_t int_val = 0;
  uint64_t uint_val = 0;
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
        uint_val <=
            static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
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
    while (pos_ < input_.size()) {
      const char c = input_[pos_];
      if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
        ++pos_;
      } else {
        break;
      }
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
                0x10000U + ((static_cast<uint32_t>(u1 - 0xD800) << 10) |
                            static_cast<uint32_t>(u2 - 0xDC00));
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
    if (input_[pos_] == '-') {
      negative = true;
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
    if (is_float) {
      out->type = JsonValue::Type::kNull;
      return true;
    }

    const std::string_view num = input_.substr(start, pos_ - start);
    if (negative) {
      int64_t val = 0;
      const auto res =
          std::from_chars(num.data(), num.data() + num.size(), val);
      if (res.ec != std::errc{} || res.ptr != num.data() + num.size()) {
        return false;
      }
      out->type = JsonValue::Type::kInt;
      out->int_val = val;
      return true;
    }
    uint64_t val = 0;
    const auto res = std::from_chars(num.data(), num.data() + num.size(), val);
    if (res.ec != std::errc{} || res.ptr != num.data() + num.size()) {
      return false;
    }
    out->type = JsonValue::Type::kUint;
    out->uint_val = val;
    return true;
  }

  bool ParseArray(JsonValue* out, size_t depth) {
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
    ++pos_;
    out->type = JsonValue::Type::kObject;
    out->obj_val.clear();
    SkipWs();
    if (pos_ < input_.size() && input_[pos_] == '}') {
      ++pos_;
      return true;
    }
    while (pos_ < input_.size()) {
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

// --- Filesystem helpers (UTF-8 paths, atomic replace, quarantine) ----------

std::filesystem::path Utf8ToPath(std::string_view utf8) {
  return std::filesystem::path(std::u8string_view(
      reinterpret_cast<const char8_t*>(utf8.data()), utf8.size()));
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

// Re-sanitizes and bounds |raw_entries| to <= kMaxSafetyLogEntries (newest
// entries preserved).
std::vector<SafetyLogEntry> SanitizeAndBoundEntries(
    const std::vector<SafetyLogEntry>& raw_entries,
    uint64_t* out_next_id) {
  std::vector<SafetyLogEntry> clean;
  clean.reserve(std::min(raw_entries.size(), kMaxSafetyLogEntries));

  const size_t start = raw_entries.size() > kMaxSafetyLogEntries
                           ? raw_entries.size() - kMaxSafetyLogEntries
                           : 0;
  uint64_t max_id = 0;
  for (size_t i = start; i < raw_entries.size(); ++i) {
    const SafetyLogEntry& src = raw_entries[i];
    std::string host = SanitizeSafetyLogHost(src.origin_host);
    if (host.empty() && src.origin_host == "local") {
      host = "local";
    }
    if (host.empty()) {
      continue;
    }
    std::string action = SanitizeSafetyLogAction(src.action);
    if (action.empty()) {
      action = "blocked";
    }
    SafetyLogEntry item;
    item.id = src.id > 0 ? src.id : (max_id + 1);
    if (item.id > max_id) {
      max_id = item.id;
    }
    item.category = src.category;
    item.origin_host = std::move(host);
    item.action = std::move(action);
    item.timestamp_utc_sec = ClampEpochSec(src.timestamp_utc_sec);
    clean.push_back(std::move(item));
  }
  if (out_next_id) {
    *out_next_id = std::max<uint64_t>(*out_next_id, max_id + 1);
  }
  return clean;
}

}  // namespace

const char* SafetyEventCategoryToString(SafetyEventCategory category) {
  switch (category) {
    case SafetyEventCategory::kScamPage:
      return "scam_page";
    case SafetyEventCategory::kLookalike:
      return "lookalike";
    case SafetyEventCategory::kPhoneScam:
      return "phone_scam";
    case SafetyEventCategory::kFakeUpdate:
      return "fake_update";
    case SafetyEventCategory::kLoginImpersonation:
      return "login_impersonation";
    case SafetyEventCategory::kDownloadBlock:
      return "download_block";
    case SafetyEventCategory::kClipboardGuard:
      return "clipboard_guard";
    case SafetyEventCategory::kNotifTrap:
      return "notif_trap";
    case SafetyEventCategory::kQrBlock:
      return "qr_block";
  }
  return "scam_page";
}

std::optional<SafetyEventCategory> SafetyEventCategoryFromString(
    std::string_view text) {
  for (SafetyEventCategory cat : kAllCategories) {
    if (text == SafetyEventCategoryToString(cat)) {
      return cat;
    }
  }
  return std::nullopt;
}

const char* SafetyEventCategoryDisplayLabel(SafetyEventCategory category) {
  switch (category) {
    case SafetyEventCategory::kScamPage:
      return "Scam page";
    case SafetyEventCategory::kLookalike:
      return "Lookalike site";
    case SafetyEventCategory::kPhoneScam:
      return "Tech support phone scam";
    case SafetyEventCategory::kFakeUpdate:
      return "Fake browser update";
    case SafetyEventCategory::kLoginImpersonation:
      return "Login impersonation";
    case SafetyEventCategory::kDownloadBlock:
      return "Blocked download";
    case SafetyEventCategory::kClipboardGuard:
      return "Clipboard command guard";
    case SafetyEventCategory::kNotifTrap:
      return "Notification trap";
    case SafetyEventCategory::kQrBlock:
      return "Risky QR destination";
  }
  return "Safety event";
}

const char* SafetyLogStatusToString(SafetyLogStatus status) {
  switch (status) {
    case SafetyLogStatus::kOk:
      return "ok";
    case SafetyLogStatus::kNotFound:
      return "not_found";
    case SafetyLogStatus::kRecoveredPartial:
      return "recovered_partial";
    case SafetyLogStatus::kNewerSchemaVersion:
      return "newer_schema_version";
    case SafetyLogStatus::kFallbackToDefault:
      return "fallback_to_default";
    case SafetyLogStatus::kReadOnlyOtr:
      return "read_only_otr";
    case SafetyLogStatus::kInvalidInput:
      return "invalid_input";
    case SafetyLogStatus::kIoError:
      return "io_error";
  }
  return "io_error";
}

std::string SanitizeSafetyLogHost(std::string_view raw_url_or_host) {
  if (raw_url_or_host.empty() ||
      raw_url_or_host.size() > kMaxRawUrlInputBytes) {
    return "";
  }
  std::string_view s = TrimAsciiWhitespace(raw_url_or_host);
  if (s.empty()) {
    return "";
  }

  // Reject any embedded control characters immediately.
  for (unsigned char c : s) {
    if (c < 0x20 || c == 0x7F) {
      return "";
    }
  }

  // Check for explicit scheme prefix ("scheme:..." or "scheme://...").
  const size_t scheme_delim = s.find("://");
  const size_t first_colon = s.find(':');
  const size_t first_slash = s.find_first_of("/?#\\");
  if (scheme_delim != std::string_view::npos &&
      (first_slash == std::string_view::npos || scheme_delim < first_slash)) {
    const std::string_view scheme = s.substr(0, scheme_delim);
    if (scheme.empty() || !IsAsciiAlpha(scheme.front()) ||
        IsBlockedNonHostScheme(scheme)) {
      return "";
    }
    for (char c : scheme) {
      if (!IsAsciiAlnum(c) && c != '+' && c != '-' && c != '.') {
        return "";
      }
    }
    s.remove_prefix(scheme_delim + 3);
  } else if (first_colon != std::string_view::npos &&
             (first_slash == std::string_view::npos ||
              first_colon < first_slash) &&
             s.front() != '[') {
    const std::string_view prefix = s.substr(0, first_colon);
    if (IsBlockedNonHostScheme(prefix)) {
      return "";
    }
    // Reject opaque non-HTTP schemes like "foo:bar" unless followed by a
    // numeric port ("host:8080") or userinfo ("user:pass@host").
    const std::string_view after = s.substr(first_colon + 1);
    const size_t at_pos = s.find('@');
    const bool has_userinfo =
        at_pos != std::string_view::npos &&
        (first_slash == std::string_view::npos || at_pos < first_slash);
    const bool looks_like_port =
        !after.empty() && IsAsciiDigit(after.front());
    if (!has_userinfo && !looks_like_port) {
      return "";
    }
  }

  // Strip path, query string, fragment, and backslashes BEFORE parsing host.
  const size_t authority_end = s.find_first_of("/?#\\");
  std::string_view authority =
      authority_end == std::string_view::npos ? s : s.substr(0, authority_end);
  if (authority.empty()) {
    return "";
  }

  // Strip any userinfo/credentials prefix up to the last '@' in authority.
  const size_t last_at = authority.rfind('@');
  if (last_at != std::string_view::npos) {
    authority.remove_prefix(last_at + 1);
  }
  if (authority.empty()) {
    return "";
  }

  // Handle bracketed IPv6 literal with optional :port.
  if (authority.front() == '[') {
    const size_t close = authority.find(']');
    if (close == std::string_view::npos) {
      return "";
    }
    const std::string_view inner = authority.substr(1, close - 1);
    const std::string_view rest = authority.substr(close + 1);
    if (!rest.empty()) {
      if (rest.front() != ':' || rest.size() == 1) {
        return "";
      }
      for (size_t i = 1; i < rest.size(); ++i) {
        if (!IsAsciiDigit(rest[i])) {
          return "";
        }
      }
    }
    if (!IsValidSafeIpv6Literal(inner)) {
      return "";
    }
    std::string out;
    out.reserve(inner.size() + 2);
    out.push_back('[');
    for (char c : inner) {
      out.push_back(AsciiLower(c));
    }
    out.push_back(']');
    return out;
  }

  // Strip optional :port on hostname / IPv4.
  const size_t colon = authority.rfind(':');
  std::string_view host = authority;
  if (colon != std::string_view::npos) {
    const std::string_view port = authority.substr(colon + 1);
    if (port.empty() || port.size() > 5) {
      return "";
    }
    for (char c : port) {
      if (!IsAsciiDigit(c)) {
        return "";
      }
    }
    host = authority.substr(0, colon);
  }

  // Strip trailing DNS root dot(s).
  while (!host.empty() && host.back() == '.') {
    host.remove_suffix(1);
  }
  if (!IsValidSafeDnsOrIpv4Host(host)) {
    return "";
  }

  std::string normalized;
  normalized.reserve(host.size());
  for (char c : host) {
    normalized.push_back(AsciiLower(c));
  }
  return normalized;
}

std::string SanitizeSafetyLogAction(std::string_view raw_action) {
  std::string out;
  out.reserve(std::min(raw_action.size(), kMaxSafetyLogActionBytes));
  bool prev_space = true;
  for (size_t i = 0; i < raw_action.size() && out.size() < kMaxSafetyLogActionBytes;
       ++i) {
    const unsigned char c = static_cast<unsigned char>(raw_action[i]);
    // Replace UTF-8 em dash with ASCII hyphen.
    if (c == 0xE2 && i + 2 < raw_action.size() &&
        static_cast<unsigned char>(raw_action[i + 1]) == 0x80 &&
        static_cast<unsigned char>(raw_action[i + 2]) == 0x94) {
      out.push_back('-');
      prev_space = false;
      i += 2;
      continue;
    }
    // Allow only safe plain ASCII subset (no HTML/script/markdown metachars).
    if (IsAsciiAlnum(static_cast<char>(c)) || c == '_' || c == '-' ||
        c == '.' || c == '(' || c == ')') {
      out.push_back(static_cast<char>(c));
      prev_space = false;
    } else if (c == ' ' || c == '\t') {
      if (!prev_space) {
        out.push_back(' ');
        prev_space = true;
      }
    }
  }
  while (!out.empty() && out.back() == ' ') {
    out.pop_back();
  }
  return out;
}

std::string FormatUtcTimestampIso8601(int64_t epoch_sec) {
  const int64_t clamped = ClampEpochSec(epoch_sec);
  const int64_t days = clamped / 86400;
  const int64_t rem = clamped % 86400;
  const int hour = static_cast<int>(rem / 3600);
  const int minute = static_cast<int>((rem % 3600) / 60);
  const int second = static_cast<int>(rem % 60);

  // Howard Hinnant civil-from-days algorithm (UTC Gregorian calendar).
  const int64_t z = days + 719468;
  const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
  const uint64_t doe = static_cast<uint64_t>(z - era * 146097);
  const uint64_t yoe =
      (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  int64_t y = static_cast<int64_t>(yoe) + era * 400;
  const uint64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  const uint64_t mp = (5 * doy + 2) / 153;
  const unsigned d = static_cast<unsigned>(doy - (153 * mp + 2) / 5 + 1);
  const unsigned m = static_cast<unsigned>(mp < 10 ? mp + 3 : mp - 9);
  y += (m <= 2 ? 1 : 0);

  char buf[32];
  std::snprintf(buf, sizeof(buf), "%04lld-%02u-%02uT%02d:%02d:%02dZ",
                static_cast<long long>(y), m, d, hour, minute, second);
  return std::string(buf);
}

std::string SerializeSafetyLog(const std::vector<SafetyLogEntry>& entries,
                               uint64_t next_id) {
  uint64_t resolved_next_id = next_id > 0 ? next_id : 1;
  const std::vector<SafetyLogEntry> clean =
      SanitizeAndBoundEntries(entries, &resolved_next_id);

  std::string out;
  out.reserve(128 + clean.size() * 112);
  out.append("{\"schema_version\":");
  out.append(std::to_string(kSafetyLogSchemaVersion));
  out.append(",\"next_id\":");
  out.append(std::to_string(resolved_next_id));
  out.append(",\"entries\":[");
  for (size_t i = 0; i < clean.size(); ++i) {
    const SafetyLogEntry& e = clean[i];
    if (i > 0) {
      out.push_back(',');
    }
    out.append("{\"id\":");
    out.append(std::to_string(e.id));
    out.append(",\"category\":");
    AppendJsonString(SafetyEventCategoryToString(e.category), &out,
                     /*escape_html=*/false);
    out.append(",\"origin_host\":");
    AppendJsonString(e.origin_host, &out, /*escape_html=*/false);
    out.append(",\"action\":");
    AppendJsonString(e.action, &out, /*escape_html=*/false);
    out.append(",\"timestamp_utc_sec\":");
    out.append(std::to_string(e.timestamp_utc_sec));
    out.push_back('}');
  }
  out.append("]}\n");
  return out;
}

SafetyLogParseResult ParseSafetyLog(std::string_view json) {
  SafetyLogParseResult result;
  if (json.empty() || json.size() > kMaxSafetyLogPayloadBytes) {
    result.status = SafetyLogStatus::kFallbackToDefault;
    return result;
  }

  JsonValue root;
  JsonReader reader(json);
  if (!reader.ParseDocument(&root) || root.type != JsonValue::Type::kObject) {
    result.status = SafetyLogStatus::kFallbackToDefault;
    return result;
  }

  const JsonValue* version_val = root.Find("schema_version");
  const auto version =
      version_val ? version_val->AsInt64() : std::optional<int64_t>{};
  if (!version.has_value() || *version < 1) {
    result.status = SafetyLogStatus::kFallbackToDefault;
    return result;
  }
  const bool newer_schema = *version > kSafetyLogSchemaVersion;

  const JsonValue* entries_val = root.Find("entries");
  if (!entries_val || entries_val->type != JsonValue::Type::kArray) {
    result.status = SafetyLogStatus::kFallbackToDefault;
    return result;
  }

  uint64_t next_id = 1;
  if (const JsonValue* next_val = root.Find("next_id")) {
    if (const auto parsed_next = next_val->AsUint64()) {
      next_id = std::max<uint64_t>(1, *parsed_next);
    }
  }

  std::vector<SafetyLogEntry> parsed_entries;
  parsed_entries.reserve(
      std::min(entries_val->array_val.size(), kMaxSafetyLogEntries));

  for (const JsonValue& item : entries_val->array_val) {
    if (item.type != JsonValue::Type::kObject) {
      ++result.dropped_entries;
      continue;
    }
    const JsonValue* cat_val = item.Find("category");
    const JsonValue* host_val = item.Find("origin_host");
    const JsonValue* action_val = item.Find("action");
    const JsonValue* ts_val = item.Find("timestamp_utc_sec");
    if (!cat_val || cat_val->type != JsonValue::Type::kString || !host_val ||
        host_val->type != JsonValue::Type::kString || !action_val ||
        action_val->type != JsonValue::Type::kString || !ts_val ||
        !ts_val->AsInt64().has_value()) {
      ++result.dropped_entries;
      continue;
    }
    const auto category = SafetyEventCategoryFromString(cat_val->str_val);
    if (!category.has_value()) {
      ++result.dropped_entries;
      continue;
    }
    std::string host = SanitizeSafetyLogHost(host_val->str_val);
    if (host.empty() && host_val->str_val == "local") {
      host = "local";
    }
    if (host.empty()) {
      ++result.dropped_entries;
      continue;
    }
    std::string action = SanitizeSafetyLogAction(action_val->str_val);
    if (action.empty()) {
      ++result.dropped_entries;
      continue;
    }

    SafetyLogEntry entry;
    if (const JsonValue* id_val = item.Find("id")) {
      if (const auto id = id_val->AsUint64()) {
        entry.id = *id;
      }
    }
    entry.category = *category;
    entry.origin_host = std::move(host);
    entry.action = std::move(action);
    entry.timestamp_utc_sec = ClampEpochSec(*ts_val->AsInt64());
    parsed_entries.push_back(std::move(entry));
  }

  if (parsed_entries.size() > kMaxSafetyLogEntries) {
    result.dropped_entries += parsed_entries.size() - kMaxSafetyLogEntries;
  }
  result.entries = SanitizeAndBoundEntries(parsed_entries, &next_id);
  result.next_id = next_id;

  if (newer_schema) {
    result.status = SafetyLogStatus::kNewerSchemaVersion;
  } else if (result.dropped_entries > 0) {
    result.status = SafetyLogStatus::kRecoveredPartial;
  } else {
    result.status = SafetyLogStatus::kOk;
  }
  return result;
}

std::string ExportSafetyLogJson(const std::vector<SafetyLogEntry>& entries,
                                int64_t exported_at_utc_sec) {
  uint64_t unused_next = 1;
  const std::vector<SafetyLogEntry> clean =
      SanitizeAndBoundEntries(entries, &unused_next);
  const int64_t export_ts = exported_at_utc_sec > 0
                                ? ClampEpochSec(exported_at_utc_sec)
                                : CurrentUtcEpochSec();

  std::string out;
  out.reserve(320 + clean.size() * 140);
  out.append("{\n  \"schema_version\": ");
  out.append(std::to_string(kSafetyLogSchemaVersion));
  out.append(",\n  \"exported_at_utc\": ");
  AppendJsonString(FormatUtcTimestampIso8601(export_ts), &out,
                   /*escape_html=*/true);
  out.append(",\n  \"privacy_note\": ");
  AppendJsonString(
      "Contains only sanitized origin hostnames, threat categories, actions, "
      "and UTC timestamps. No full URLs, query parameters, credentials, "
      "form/clipboard contents, or personal data.",
      &out, /*escape_html=*/true);
  out.append(",\n  \"entry_count\": ");
  out.append(std::to_string(clean.size()));
  out.append(",\n  \"entries\": [");

  // Emit newest-first for readable review.
  for (size_t i = 0; i < clean.size(); ++i) {
    const SafetyLogEntry& e = clean[clean.size() - 1 - i];
    out.append(i == 0 ? "\n" : ",\n");
    out.append("    {\n      \"id\": ");
    out.append(std::to_string(e.id));
    out.append(",\n      \"timestamp_utc\": ");
    AppendJsonString(FormatUtcTimestampIso8601(e.timestamp_utc_sec), &out,
                     /*escape_html=*/true);
    out.append(",\n      \"category\": ");
    AppendJsonString(SafetyEventCategoryToString(e.category), &out,
                     /*escape_html=*/true);
    out.append(",\n      \"origin_host\": ");
    AppendJsonString(e.origin_host, &out, /*escape_html=*/true);
    out.append(",\n      \"action\": ");
    AppendJsonString(e.action, &out, /*escape_html=*/true);
    out.append("\n    }");
  }
  out.append(clean.empty() ? "]\n}\n" : "\n  ]\n}\n");
  return out;
}

std::string ExportSafetyLogMarkdown(const std::vector<SafetyLogEntry>& entries,
                                    int64_t exported_at_utc_sec) {
  uint64_t unused_next = 1;
  const std::vector<SafetyLogEntry> clean =
      SanitizeAndBoundEntries(entries, &unused_next);
  const int64_t export_ts = exported_at_utc_sec > 0
                                ? ClampEpochSec(exported_at_utc_sec)
                                : CurrentUtcEpochSec();

  std::string out;
  out.reserve(384 + clean.size() * 96);
  out.append("# Boring Browser Local Safety Log\n\n");
  out.append("- Exported (UTC): ");
  out.append(FormatUtcTimestampIso8601(export_ts));
  out.append("\n- Events recorded: ");
  out.append(std::to_string(clean.size()));
  out.append(" (maximum ");
  out.append(std::to_string(kMaxSafetyLogEntries));
  out.append(")\n");
  out.append(
      "- Privacy: Sanitized hostnames only. No full URLs, query parameters, "
      "credentials, form/clipboard contents, or private window events.\n\n");

  if (clean.empty()) {
    out.append("No safety events recorded.\n");
    return out;
  }

  out.append("| Time (UTC) | Category | Site | Action |\n");
  out.append("| --- | --- | --- | --- |\n");
  for (size_t i = 0; i < clean.size(); ++i) {
    const SafetyLogEntry& e = clean[clean.size() - 1 - i];
    out.append("| ");
    out.append(FormatUtcTimestampIso8601(e.timestamp_utc_sec));
    out.append(" | ");
    out.append(EscapeMarkdownCell(SafetyEventCategoryDisplayLabel(e.category)));
    out.append(" | ");
    out.append(EscapeMarkdownCell(e.origin_host));
    out.append(" | ");
    out.append(EscapeMarkdownCell(e.action));
    out.append(" |\n");
  }
  return out;
}

SafetyLogStore::SafetyLogStore(std::string profile_dir_utf8,
                               bool is_off_the_record)
    : profile_dir_utf8_(std::move(profile_dir_utf8)),
      is_off_the_record_(is_off_the_record) {}

std::string SafetyLogStore::file_path_utf8() const {
  if (profile_dir_utf8_.empty()) {
    return "";
  }
  const std::filesystem::path full =
      Utf8ToPath(profile_dir_utf8_) / kSafetyLogFileName;
  return PathToUtf8(full);
}

SafetyLogLoadResult SafetyLogStore::Load() const {
  SafetyLogLoadResult out;
  if (is_off_the_record_) {
    out.status = SafetyLogStatus::kReadOnlyOtr;
    return out;
  }
  if (profile_dir_utf8_.empty()) {
    out.status = SafetyLogStatus::kIoError;
    return out;
  }

  const std::filesystem::path path =
      Utf8ToPath(profile_dir_utf8_) / kSafetyLogFileName;
  std::error_code ec;
  if (!std::filesystem::exists(path, ec)) {
    out.status = ec ? SafetyLogStatus::kIoError : SafetyLogStatus::kNotFound;
    return out;
  }

  const uintmax_t size = std::filesystem::file_size(path, ec);
  if (ec) {
    out.status = SafetyLogStatus::kIoError;
    return out;
  }
  if (size > kMaxSafetyLogPayloadBytes) {
    out.status = SafetyLogStatus::kFallbackToDefault;
    QuarantineCorruptFile(path, &out.backup_path);
    return out;
  }

  std::ifstream in(path, std::ios::binary);
  if (!in.is_open()) {
    out.status = SafetyLogStatus::kIoError;
    return out;
  }
  std::string payload(static_cast<size_t>(size), '\0');
  if (size > 0) {
    in.read(payload.data(), static_cast<std::streamsize>(size));
    if (!in) {
      out.status = SafetyLogStatus::kIoError;
      return out;
    }
  }

  SafetyLogParseResult parsed = ParseSafetyLog(payload);
  out.status = parsed.status;
  out.entries = std::move(parsed.entries);
  out.next_id = parsed.next_id;
  out.dropped_entries = parsed.dropped_entries;

  if (out.status == SafetyLogStatus::kFallbackToDefault) {
    QuarantineCorruptFile(path, &out.backup_path);
  }
  return out;
}

SafetyLogMutationResult SafetyLogStore::RecordEvent(
    SafetyEventCategory category,
    std::string_view raw_url_or_host,
    std::string_view raw_action,
    int64_t timestamp_utc_sec) const {
  SafetyLogMutationResult out;
  if (is_off_the_record_) {
    out.status = SafetyLogStatus::kReadOnlyOtr;
    return out;
  }
  if (profile_dir_utf8_.empty()) {
    out.status = SafetyLogStatus::kIoError;
    return out;
  }

  std::string host = SanitizeSafetyLogHost(raw_url_or_host);
  if (host.empty()) {
    if (raw_url_or_host.empty() &&
        (category == SafetyEventCategory::kClipboardGuard ||
         category == SafetyEventCategory::kDownloadBlock)) {
      host = "local";
    } else {
      out.status = SafetyLogStatus::kInvalidInput;
      return out;
    }
  }
  std::string action = SanitizeSafetyLogAction(raw_action);
  if (action.empty()) {
    action = "blocked";
  }

  SafetyLogLoadResult loaded = Load();
  if (!loaded.can_safely_overwrite()) {
    out.status = SafetyLogStatus::kNewerSchemaVersion;
    out.total_entries = loaded.entries.size();
    return out;
  }

  SafetyLogEntry entry;
  entry.id = loaded.next_id > 0 ? loaded.next_id : 1;
  entry.category = category;
  entry.origin_host = std::move(host);
  entry.action = std::move(action);
  entry.timestamp_utc_sec = timestamp_utc_sec > 0
                                ? ClampEpochSec(timestamp_utc_sec)
                                : CurrentUtcEpochSec();

  loaded.entries.push_back(entry);
  if (loaded.entries.size() > kMaxSafetyLogEntries) {
    loaded.entries.erase(
        loaded.entries.begin(),
        loaded.entries.begin() +
            static_cast<std::ptrdiff_t>(loaded.entries.size() -
                                        kMaxSafetyLogEntries));
  }
  const uint64_t next_id = entry.id + 1;

  const SafetyLogStatus saved = Save(loaded.entries, next_id);
  out.status = saved;
  if (saved == SafetyLogStatus::kOk) {
    out.recorded_entry = std::move(entry);
    out.total_entries = loaded.entries.size();
  }
  return out;
}

SafetyLogStatus SafetyLogStore::Save(const std::vector<SafetyLogEntry>& entries,
                                     uint64_t next_id) const {
  if (is_off_the_record_) {
    return SafetyLogStatus::kReadOnlyOtr;
  }
  if (profile_dir_utf8_.empty()) {
    return SafetyLogStatus::kIoError;
  }
  const std::filesystem::path path =
      Utf8ToPath(profile_dir_utf8_) / kSafetyLogFileName;
  const std::string payload = SerializeSafetyLog(entries, next_id);
  return WriteAtomically(path, payload) ? SafetyLogStatus::kOk
                                        : SafetyLogStatus::kIoError;
}

SafetyLogStatus SafetyLogStore::Clear() const {
  if (is_off_the_record_) {
    return SafetyLogStatus::kReadOnlyOtr;
  }
  if (profile_dir_utf8_.empty()) {
    return SafetyLogStatus::kIoError;
  }
  const SafetyLogLoadResult loaded = Load();
  if (!loaded.can_safely_overwrite()) {
    return SafetyLogStatus::kNewerSchemaVersion;
  }
  return Save({}, loaded.next_id > 0 ? loaded.next_id : 1);
}

}  // namespace boring
