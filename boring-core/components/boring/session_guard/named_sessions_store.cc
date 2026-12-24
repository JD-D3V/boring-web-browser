// Copyright 2026 boring. BSD style license.

#include "components/boring/session_guard/named_sessions_store.h"

#include <algorithm>
#include <atomic>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <limits>
#include <map>
#include <mutex>
#include <optional>
#include <set>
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
#include <fcntl.h>
#include <unistd.h>
#endif

namespace boring::session_guard {

namespace {

constexpr size_t kMaxNamedJsonDepth = 20;
constexpr size_t kFileClosingHeadroom = 256;

char ToLowerAsciiChar(char c) {
  if (c >= 'A' && c <= 'Z') {
    return static_cast<char>(c - 'A' + 'a');
  }
  return c;
}

bool IsAsciiAlpha(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

bool IsAsciiDigit(char c) {
  return c >= '0' && c <= '9';
}

bool IsSchemeChar(char c) {
  return IsAsciiAlpha(c) || IsAsciiDigit(c) || c == '+' || c == '-' || c == '.';
}

bool IsAsciiWhitespace(char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' ||
         c == '\v';
}

std::string ToLowerAscii(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (char c : input) {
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

bool HasControlChars(std::string_view s) {
  for (unsigned char c : s) {
    if (c < 0x20 || c == 0x7F) {
      return true;
    }
  }
  return false;
}

bool ContainsCredentialedUrl(std::string_view text) {
  size_t pos = 0;
  while (pos < text.size()) {
    const size_t sep = text.find("://", pos);
    if (sep == std::string_view::npos) {
      return false;
    }
    size_t scheme_start = sep;
    while (scheme_start > pos && IsSchemeChar(text[scheme_start - 1])) {
      --scheme_start;
    }
    if (scheme_start < sep && IsAsciiAlpha(text[scheme_start])) {
      const size_t auth_start = sep + 3;
      size_t auth_end = auth_start;
      while (auth_end < text.size() && text[auth_end] != '/' &&
             text[auth_end] != '?' && text[auth_end] != '#' &&
             text[auth_end] != '\\' && !IsAsciiWhitespace(text[auth_end])) {
        ++auth_end;
      }
      if (text.substr(auth_start, auth_end - auth_start).find('@') !=
          std::string_view::npos) {
        return true;
      }
      pos = auth_end;
    } else {
      pos = sep + 3;
    }
  }
  return false;
}

std::string RedactCredentialedUrls(std::string_view text) {
  std::string out;
  out.reserve(text.size());
  size_t pos = 0;
  while (pos < text.size()) {
    const size_t sep = text.find("://", pos);
    if (sep == std::string_view::npos) {
      out.append(text.substr(pos));
      break;
    }
    size_t scheme_start = sep;
    while (scheme_start > pos && IsSchemeChar(text[scheme_start - 1])) {
      --scheme_start;
    }
    const bool valid_scheme =
        scheme_start < sep && IsAsciiAlpha(text[scheme_start]);
    if (!valid_scheme) {
      out.append(text.substr(pos, (sep + 3) - pos));
      pos = sep + 3;
      continue;
    }
    const size_t auth_start = sep + 3;
    size_t auth_end = auth_start;
    while (auth_end < text.size() && text[auth_end] != '/' &&
           text[auth_end] != '?' && text[auth_end] != '#' &&
           text[auth_end] != '\\' && !IsAsciiWhitespace(text[auth_end])) {
      ++auth_end;
    }
    const std::string_view authority =
        text.substr(auth_start, auth_end - auth_start);
    const size_t at = authority.rfind('@');
    if (at == std::string_view::npos) {
      out.append(text.substr(pos, auth_end - pos));
      pos = auth_end;
      continue;
    }
    const std::string_view host_after_at = authority.substr(at + 1);
    if (host_after_at.empty()) {
      out.append(text.substr(pos, scheme_start - pos));
    } else {
      out.append(text.substr(pos, auth_start - pos));
      out.append(host_after_at);
    }
    size_t url_end = auth_end;
    while (url_end < text.size() && !IsAsciiWhitespace(text[url_end])) {
      ++url_end;
    }
    pos = url_end;
  }
  return out;
}

std::string Fnv1a64Hex(std::string_view input) {
  uint64_t hash = 14695981039346656037ULL;
  for (unsigned char byte : input) {
    hash ^= static_cast<uint64_t>(byte);
    hash *= 1099511628211ULL;
  }
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out(16, '0');
  for (size_t i = 0; i < 16; ++i) {
    out[15 - i] = kHex[hash & 0xFu];
    hash >>= 4;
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

void AppendSnapshotJsonObject(const SessionSnapshot& clean, std::string* out) {
  out->append("{\"schema_version\":");
  out->append(std::to_string(kSnapshotSchemaVersion));
  out->append(",\"snapshot_seq\":");
  out->append(std::to_string(clean.snapshot_seq));
  out->append(",\"captured_at_ms\":");
  out->append(std::to_string(clean.captured_at_ms));
  out->append(",\"active_window_index\":");
  out->append(std::to_string(clean.active_window_index));
  out->append(",\"windows\":[");

  for (size_t wi = 0; wi < clean.windows.size(); ++wi) {
    if (wi > 0) {
      out->push_back(',');
    }
    const SessionWindow& win = clean.windows[wi];
    out->append("{\"window_id\":");
    out->append(std::to_string(win.window_id));
    out->append(",\"workspace_id\":");
    AppendJsonString(win.workspace_id, out);
    out->append(",\"active_tab_index\":");
    out->append(std::to_string(win.active_tab_index));
    out->append(",\"tabs\":[");

    for (size_t ti = 0; ti < win.tabs.size(); ++ti) {
      if (ti > 0) {
        out->push_back(',');
      }
      const SessionTab& tab = win.tabs[ti];
      out->append("{\"url\":");
      AppendJsonString(tab.url, out);
      out->append(",\"title\":");
      AppendJsonString(tab.title, out);
      out->append(",\"pinned\":");
      AppendBool(tab.pinned, out);
      out->append(",\"tab_group_id\":");
      AppendJsonString(tab.tab_group_id, out);
      out->append(",\"workspace_id\":");
      AppendJsonString(tab.workspace_id, out);
      out->append(",\"container_id\":");
      AppendJsonString(tab.container_id, out);
      out->append(",\"last_active_ms\":");
      out->append(std::to_string(tab.last_active_ms));
      out->push_back('}');
    }
    out->append("]}");
  }
  out->append("]}");
}

// --- Zero-dependency, exception-free bounded JSON reader ------------------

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
    const auto it = obj_val.find(std::string(key));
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

class NamedJsonReader {
 public:
  explicit NamedJsonReader(std::string_view input) : input_(input) {}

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
    if (depth > kMaxNamedJsonDepth || pos_ >= input_.size()) {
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

bool ReadStringField(const JsonValue& obj,
                     std::string_view key,
                     std::string* out) {
  const JsonValue* v = obj.Find(key);
  if (!v || v->type != JsonValue::Type::kString) {
    return false;
  }
  *out = v->str_val;
  return true;
}

bool ReadBoolField(const JsonValue& obj, std::string_view key, bool* out) {
  const JsonValue* v = obj.Find(key);
  if (!v || v->type != JsonValue::Type::kBool) {
    return false;
  }
  *out = v->bool_val;
  return true;
}

bool ReadInt64Field(const JsonValue& obj, std::string_view key, int64_t* out) {
  const JsonValue* v = obj.Find(key);
  if (!v) {
    return false;
  }
  const auto parsed = v->AsInt64();
  if (!parsed.has_value()) {
    return false;
  }
  *out = *parsed;
  return true;
}

bool ReadUint64Field(const JsonValue& obj,
                     std::string_view key,
                     uint64_t* out) {
  const JsonValue* v = obj.Find(key);
  if (!v) {
    return false;
  }
  const auto parsed = v->AsUint64();
  if (!parsed.has_value()) {
    return false;
  }
  *out = *parsed;
  return true;
}

// Fail-closed privacy check for OTR/incognito flags in untrusted JSON.
bool JsonObjectIndicatesOtr(const JsonValue& obj) {
  constexpr std::string_view kOtrKeys[] = {
      "is_incognito",
      "is_off_the_record",
      "off_the_record",
      "incognito",
      "otr",
  };
  for (std::string_view key : kOtrKeys) {
    const JsonValue* v = obj.Find(key);
    if (!v) {
      continue;
    }
    if (v->type == JsonValue::Type::kNull) {
      continue;
    }
    if (v->type == JsonValue::Type::kBool && !v->bool_val) {
      continue;
    }
    if (v->type == JsonValue::Type::kUint && v->uint_val == 0) {
      continue;
    }
    if (v->type == JsonValue::Type::kInt && v->int_val == 0) {
      continue;
    }
    return true;
  }
  return false;
}

// --- Filesystem & atomic durability helpers -------------------------------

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

// Process-wide mutex serializing atomic read-modify-write helpers on
// boring_named_sessions.json. Allocated intentionally without exit-time
// destruction (-Wexit-time-destructors).
std::mutex& NamedSessionsDiskMutex() {
  static std::mutex* mu = new std::mutex();
  return *mu;
}

bool IsPathSymlinkOrReparsePoint(const std::filesystem::path& path,
                                 bool* exists_out = nullptr) {
  if (exists_out) {
    *exists_out = false;
  }
  std::error_code ec;
  const std::filesystem::file_status st =
      std::filesystem::symlink_status(path, ec);
  if (st.type() == std::filesystem::file_type::not_found) {
    return false;
  }
  if (exists_out) {
    *exists_out = true;
  }
  if (ec || std::filesystem::is_symlink(st)) {
    return true;
  }
#if defined(_WIN32)
  const DWORD attrs = GetFileAttributesW(path.c_str());
  if (attrs != INVALID_FILE_ATTRIBUTES &&
      (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    return true;
  }
#endif
  return false;
}

enum class ReadFileStatus {
  kOk = 0,
  kNotFound,
  kTooLarge,
  kIoError,
};

ReadFileStatus ReadBoundedFile(const std::filesystem::path& path,
                               size_t max_bytes,
                               std::string* out_data) {
  out_data->clear();
  bool exists = false;
  if (IsPathSymlinkOrReparsePoint(path, &exists)) {
    return ReadFileStatus::kIoError;
  }
  if (!exists) {
    return ReadFileStatus::kNotFound;
  }
  std::error_code ec;
  const std::filesystem::file_status st =
      std::filesystem::symlink_status(path, ec);
  if (ec || !std::filesystem::is_regular_file(st)) {
    return ReadFileStatus::kIoError;
  }

  const uintmax_t size = std::filesystem::file_size(path, ec);
  if (ec) {
    return ReadFileStatus::kIoError;
  }
  if (size > max_bytes) {
    return ReadFileStatus::kTooLarge;
  }

#if defined(_WIN32)
  HANDLE handle = CreateFileW(
      path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (handle == INVALID_HANDLE_VALUE) {
    return ReadFileStatus::kIoError;
  }
  BY_HANDLE_FILE_INFORMATION info{};
  if (!GetFileInformationByHandle(handle, &info) ||
      (info.dwFileAttributes &
       (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0) {
    CloseHandle(handle);
    return ReadFileStatus::kIoError;
  }
  const uint64_t handle_size =
      (static_cast<uint64_t>(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
  if (handle_size > max_bytes) {
    CloseHandle(handle);
    return ReadFileStatus::kTooLarge;
  }
  std::string buf(static_cast<size_t>(handle_size), '\0');
  size_t offset = 0;
  while (offset < buf.size()) {
    const DWORD chunk = static_cast<DWORD>(
        std::min<size_t>(buf.size() - offset, 1024U * 1024U));
    DWORD got = 0;
    if (!ReadFile(handle, buf.data() + offset, chunk, &got, nullptr) ||
        got == 0) {
      CloseHandle(handle);
      return ReadFileStatus::kIoError;
    }
    offset += got;
  }
  CloseHandle(handle);
  *out_data = std::move(buf);
  return ReadFileStatus::kOk;
#else
  const int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW);
  if (fd < 0) {
    return ReadFileStatus::kIoError;
  }
  std::string buf;
  buf.reserve(static_cast<size_t>(size));
  char tmp_buf[4096];
  while (true) {
    const ssize_t n = ::read(fd, tmp_buf, sizeof(tmp_buf));
    if (n < 0) {
      ::close(fd);
      return ReadFileStatus::kIoError;
    }
    if (n == 0) {
      break;
    }
    if (buf.size() + static_cast<size_t>(n) > max_bytes) {
      ::close(fd);
      return ReadFileStatus::kTooLarge;
    }
    buf.append(tmp_buf, static_cast<size_t>(n));
  }
  ::close(fd);
  *out_data = std::move(buf);
  return ReadFileStatus::kOk;
#endif
}

bool WriteFileAtomically(const std::filesystem::path& target,
                         std::string_view data) {
  // Strictly refuse symlink / reparse-point or non-regular target paths.
  bool target_exists = false;
  if (IsPathSymlinkOrReparsePoint(target, &target_exists)) {
    return false;
  }
  std::error_code ec;
  if (target_exists) {
    const std::filesystem::file_status st =
        std::filesystem::symlink_status(target, ec);
    if (ec || !std::filesystem::is_regular_file(st)) {
      return false;
    }
  }

  const std::filesystem::path parent = target.parent_path();
  if (!parent.empty()) {
    std::filesystem::create_directories(parent, ec);
    if (ec) {
      return false;
    }
  }

#if defined(_WIN32)
  const unsigned long pid = GetCurrentProcessId();
  std::filesystem::path tmp;
  HANDLE handle = INVALID_HANDLE_VALUE;
  for (int attempt = 0; attempt < 8; ++attempt) {
    tmp = parent / (target.filename().native() + L".tmp." +
                    std::to_wstring(pid) + L"." +
                    std::to_wstring(NextTempCounter()));
    handle = CreateFileW(
        tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH |
            FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (handle != INVALID_HANDLE_VALUE) {
      break;
    }
    if (GetLastError() != ERROR_FILE_EXISTS) {
      return false;
    }
  }
  if (handle == INVALID_HANDLE_VALUE) {
    return false;
  }

  bool write_ok = true;
  size_t offset = 0;
  while (offset < data.size()) {
    const size_t remaining = data.size() - offset;
    const DWORD chunk =
        static_cast<DWORD>(std::min<size_t>(remaining, 1024U * 1024U));
    DWORD written = 0;
    if (!WriteFile(handle, data.data() + offset, chunk, &written, nullptr) ||
        written != chunk) {
      write_ok = false;
      break;
    }
    offset += written;
  }

  if (write_ok && !FlushFileBuffers(handle)) {
    write_ok = false;
  }
  CloseHandle(handle);

  if (!write_ok) {
    DeleteFileW(tmp.c_str());
    return false;
  }

  // Re-verify target is not a symlink / reparse point before atomic replace.
  if (IsPathSymlinkOrReparsePoint(target)) {
    DeleteFileW(tmp.c_str());
    return false;
  }

  const DWORD target_attrs = GetFileAttributesW(target.c_str());
  if (target_attrs != INVALID_FILE_ATTRIBUTES &&
      (target_attrs & FILE_ATTRIBUTE_READONLY) != 0) {
    SetFileAttributesW(target.c_str(), target_attrs & ~FILE_ATTRIBUTE_READONLY);
  }

  const BOOL moved = MoveFileExW(
      tmp.c_str(), target.c_str(),
      MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
  if (!moved) {
    DeleteFileW(tmp.c_str());
    return false;
  }
  return true;
#else
  const unsigned long pid = static_cast<unsigned long>(getpid());
  std::filesystem::path tmp;
  int fd = -1;
  for (int attempt = 0; attempt < 8; ++attempt) {
    tmp = parent / (target.filename().native() + ".tmp." + std::to_string(pid) +
                    "." + std::to_string(NextTempCounter()));
    fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd >= 0) {
      break;
    }
  }
  if (fd < 0) {
    return false;
  }
  bool write_ok = true;
  size_t offset = 0;
  while (offset < data.size()) {
    const ssize_t n =
        ::write(fd, data.data() + offset, data.size() - offset);
    if (n <= 0) {
      write_ok = false;
      break;
    }
    offset += static_cast<size_t>(n);
  }
  if (write_ok && ::fsync(fd) != 0) {
    write_ok = false;
  }
  ::close(fd);

  if (!write_ok || IsPathSymlinkOrReparsePoint(target)) {
    std::filesystem::remove(tmp, ec);
    return false;
  }
  std::filesystem::rename(tmp, target, ec);
  if (ec) {
    std::filesystem::remove(tmp, ec);
    return false;
  }
  return true;
#endif
}

bool QuarantineCorruptFile(const std::filesystem::path& source,
                           std::string* out_backup_path) {
  bool src_exists = false;
  if (IsPathSymlinkOrReparsePoint(source, &src_exists) || !src_exists) {
    return false;
  }
  std::error_code ec;
  const std::filesystem::file_status src_st =
      std::filesystem::symlink_status(source, ec);
  if (ec || !std::filesystem::is_regular_file(src_st)) {
    return false;
  }

  const std::filesystem::path backup =
      source.parent_path() /
      (source.filename().native() +
#if defined(_WIN32)
       L".corrupt.bak");
#else
       ".corrupt.bak");
#endif

  bool bak_exists = false;
  if (IsPathSymlinkOrReparsePoint(backup, &bak_exists)) {
    return false;
  }
  if (bak_exists) {
    const std::filesystem::file_status bak_st =
        std::filesystem::symlink_status(backup, ec);
    if (ec || !std::filesystem::is_regular_file(bak_st)) {
      return false;
    }
  }

  // Copy bounded bytes without following symlinks (capped at
  // kMaxNamedSessionsFileBytes so oversized corrupt files stay bounded).
  std::string raw_prefix;
#if defined(_WIN32)
  HANDLE src_handle = CreateFileW(
      source.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (src_handle == INVALID_HANDLE_VALUE) {
    return false;
  }
  BY_HANDLE_FILE_INFORMATION info{};
  if (!GetFileInformationByHandle(src_handle, &info) ||
      (info.dwFileAttributes &
       (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0) {
    CloseHandle(src_handle);
    return false;
  }
  const uint64_t src_size =
      (static_cast<uint64_t>(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
  const size_t to_copy = static_cast<size_t>(
      std::min<uint64_t>(src_size, kMaxNamedSessionsFileBytes));
  raw_prefix.resize(to_copy);
  size_t offset = 0;
  while (offset < to_copy) {
    const DWORD chunk = static_cast<DWORD>(
        std::min<size_t>(to_copy - offset, 1024U * 1024U));
    DWORD got = 0;
    if (!ReadFile(src_handle, raw_prefix.data() + offset, chunk, &got,
                  nullptr) ||
        got == 0) {
      CloseHandle(src_handle);
      return false;
    }
    offset += got;
  }
  CloseHandle(src_handle);
#else
  const int fd = ::open(source.c_str(), O_RDONLY | O_NOFOLLOW);
  if (fd < 0) {
    return false;
  }
  char chunk_buf[4096];
  while (raw_prefix.size() < kMaxNamedSessionsFileBytes) {
    const size_t want = std::min<size_t>(
        sizeof(chunk_buf), kMaxNamedSessionsFileBytes - raw_prefix.size());
    const ssize_t n = ::read(fd, chunk_buf, want);
    if (n < 0) {
      ::close(fd);
      return false;
    }
    if (n == 0) {
      break;
    }
    raw_prefix.append(chunk_buf, static_cast<size_t>(n));
  }
  ::close(fd);
#endif

  if (!WriteFileAtomically(backup, raw_prefix)) {
    return false;
  }
  if (out_backup_path) {
    *out_backup_path = PathToUtf8(backup);
  }
  return true;
}

// Howard Hinnant's civil-from-days algorithm (UTC, zero locale/TZ deps).
std::string FormatUtcTimestamp(int64_t epoch_ms) {
  if (epoch_ms <= 0) {
    return {};
  }
  const int64_t total_secs = epoch_ms / 1000;
  int64_t days = total_secs / 86400;
  int64_t rem = total_secs % 86400;
  if (rem < 0) {
    rem += 86400;
    --days;
  }
  const int hour = static_cast<int>(rem / 3600);
  const int minute = static_cast<int>((rem % 3600) / 60);

  const int64_t z = days + 719468;
  const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
  const unsigned doe = static_cast<unsigned>(z - era * 146097);
  const unsigned yoe =
      (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  int64_t y = static_cast<int64_t>(yoe) + era * 400;
  const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  const unsigned mp = (5 * doy + 2) / 153;
  const unsigned d = doy - (153 * mp + 2) / 5 + 1;
  const unsigned m = mp + (mp < 10 ? 3 : -9);
  y += (m <= 2);

  char buf[32];
  std::snprintf(buf, sizeof(buf), "%04lld-%02u-%02u %02d:%02d UTC",
                static_cast<long long>(y), m, d, hour, minute);
  return std::string(buf);
}

std::string EscapeMarkdownText(std::string_view raw) {
  std::string out;
  out.reserve(raw.size() + 8);
  for (char c : raw) {
    switch (c) {
      case '\\':
      case '[':
      case ']':
      case '(':
      case ')':
      case '`':
      case '<':
      case '>':
        out.push_back('\\');
        out.push_back(c);
        break;
      default:
        out.push_back(c);
        break;
    }
  }
  return out;
}

std::string EscapeMarkdownUrl(std::string_view sanitized_url) {
  std::string out;
  out.reserve(sanitized_url.size() + 8);
  for (char c : sanitized_url) {
    if (c == '(') {
      out.append("%28");
    } else if (c == ')') {
      out.append("%29");
    } else if (c == '<') {
      out.append("%3C");
    } else if (c == '>') {
      out.append("%3E");
    } else {
      out.push_back(c);
    }
  }
  return out;
}

void SortSessionsDeterministically(std::vector<NamedSession>* sessions) {
  std::sort(sessions->begin(), sessions->end(),
            [](const NamedSession& a, const NamedSession& b) {
              if (a.updated_at_ms != b.updated_at_ms) {
                return a.updated_at_ms > b.updated_at_ms;
              }
              const std::string la = ToLowerAscii(a.name);
              const std::string lb = ToLowerAscii(b.name);
              if (la != lb) {
                return la < lb;
              }
              return a.id < b.id;
            });
}

// Parses an embedded snapshot JSON object inside a named session entry.
SessionSnapshot ParseEmbeddedSnapshotObject(
    const JsonValue& snap_obj,
    size_t* parse_repaired,
    size_t* parse_dropped,
    size_t* parse_dropped_incognito,
    SanitizeStats* stats_out) {
  SessionSnapshot raw;
  raw.schema_version = kSnapshotSchemaVersion;

  if (!ReadUint64Field(snap_obj, "snapshot_seq", &raw.snapshot_seq)) {
    raw.snapshot_seq = 0;
    ++(*parse_repaired);
  }
  if (!ReadInt64Field(snap_obj, "captured_at_ms", &raw.captured_at_ms)) {
    raw.captured_at_ms = 0;
    ++(*parse_repaired);
  }
  uint64_t active_win_u64 = 0;
  if (!ReadUint64Field(snap_obj, "active_window_index", &active_win_u64)) {
    raw.active_window_index = 0;
    ++(*parse_repaired);
  } else if (active_win_u64 > std::numeric_limits<size_t>::max()) {
    raw.active_window_index = std::numeric_limits<size_t>::max();
    ++(*parse_repaired);
  } else {
    raw.active_window_index = static_cast<size_t>(active_win_u64);
  }

  const JsonValue* windows_arr = snap_obj.Find("windows");
  if (!windows_arr || windows_arr->type != JsonValue::Type::kArray) {
    ++(*parse_dropped);
    return SanitizeNamedSessionSnapshot(raw, stats_out);
  }

  for (const JsonValue& w_val : windows_arr->array_val) {
    if (w_val.type != JsonValue::Type::kObject) {
      ++(*parse_dropped);
      continue;
    }
    if (JsonObjectIndicatesOtr(w_val)) {
      ++(*parse_dropped);
      ++(*parse_dropped_incognito);
      continue;
    }

    const JsonValue* tabs_arr = w_val.Find("tabs");
    if (!tabs_arr || tabs_arr->type != JsonValue::Type::kArray) {
      ++(*parse_dropped);
      continue;
    }

    SessionWindow win;
    win.is_incognito = false;
    if (!ReadUint64Field(w_val, "window_id", &win.window_id)) {
      win.window_id = 0;
      ++(*parse_repaired);
    }
    if (w_val.Find("workspace_id") != nullptr) {
      if (!ReadStringField(w_val, "workspace_id", &win.workspace_id)) {
        ++(*parse_repaired);
      }
    }
    uint64_t active_tab_u64 = 0;
    if (!ReadUint64Field(w_val, "active_tab_index", &active_tab_u64)) {
      win.active_tab_index = 0;
      ++(*parse_repaired);
    } else if (active_tab_u64 > std::numeric_limits<size_t>::max()) {
      win.active_tab_index = std::numeric_limits<size_t>::max();
      ++(*parse_repaired);
    } else {
      win.active_tab_index = static_cast<size_t>(active_tab_u64);
    }

    for (const JsonValue& t_val : tabs_arr->array_val) {
      if (t_val.type != JsonValue::Type::kObject) {
        ++(*parse_dropped);
        continue;
      }
      if (JsonObjectIndicatesOtr(t_val)) {
        ++(*parse_dropped);
        ++(*parse_dropped_incognito);
        continue;
      }
      SessionTab tab;
      if (!ReadStringField(t_val, "url", &tab.url)) {
        ++(*parse_dropped);
        continue;
      }
      if (t_val.Find("title") != nullptr) {
        if (!ReadStringField(t_val, "title", &tab.title)) {
          ++(*parse_repaired);
        }
      }
      if (t_val.Find("pinned") != nullptr) {
        if (!ReadBoolField(t_val, "pinned", &tab.pinned)) {
          tab.pinned = false;
          ++(*parse_repaired);
        }
      }
      if (t_val.Find("tab_group_id") != nullptr) {
        if (!ReadStringField(t_val, "tab_group_id", &tab.tab_group_id)) {
          ++(*parse_repaired);
        }
      }
      if (t_val.Find("workspace_id") != nullptr) {
        if (!ReadStringField(t_val, "workspace_id", &tab.workspace_id)) {
          ++(*parse_repaired);
        }
      }
      if (t_val.Find("container_id") != nullptr) {
        if (!ReadStringField(t_val, "container_id", &tab.container_id)) {
          ++(*parse_repaired);
        }
      }
      if (t_val.Find("last_active_ms") != nullptr) {
        if (!ReadInt64Field(t_val, "last_active_ms", &tab.last_active_ms)) {
          tab.last_active_ms = 0;
          ++(*parse_repaired);
        }
      }
      win.tabs.push_back(std::move(tab));
    }
    raw.windows.push_back(std::move(win));
  }

  return SanitizeNamedSessionSnapshot(raw, stats_out);
}

bool CheckDiskNewerSchema(const std::filesystem::path& path) {
  std::string existing;
  if (ReadBoundedFile(path, kMaxNamedSessionsFileBytes, &existing) !=
      ReadFileStatus::kOk) {
    return false;
  }
  const NamedSessionsParseResult parsed = ParseNamedSessionsJson(existing);
  return parsed.status == NamedSessionsStatus::kNewerSchemaVersion;
}

}  // namespace

std::string_view NamedSessionsStatusToString(NamedSessionsStatus status) {
  switch (status) {
    case NamedSessionsStatus::kOk:
      return "ok";
    case NamedSessionsStatus::kNotFound:
      return "not_found";
    case NamedSessionsStatus::kRecoveredPartial:
      return "recovered_partial";
    case NamedSessionsStatus::kNewerSchemaVersion:
      return "newer_schema_version";
    case NamedSessionsStatus::kCorrupt:
      return "corrupt";
    case NamedSessionsStatus::kOffTheRecordRefused:
      return "off_the_record_refused";
    case NamedSessionsStatus::kCapacityExceeded:
      return "capacity_exceeded";
    case NamedSessionsStatus::kInvalidArgument:
      return "invalid_argument";
    case NamedSessionsStatus::kEmptySnapshot:
      return "empty_snapshot";
    case NamedSessionsStatus::kIoError:
      return "io_error";
  }
  return "unknown";
}

bool NamedSession::CheckInvariants(std::string* error_out) const {
  auto fail = [error_out](std::string msg) {
    if (error_out) {
      *error_out = std::move(msg);
    }
    return false;
  };

  if (id.empty() || !IsValidMetadataId(id, kMaxNamedSessionIdBytes)) {
    return fail("invalid or empty session id");
  }
  if (name.empty() || name.size() > kMaxNamedSessionNameBytes ||
      HasControlChars(name) || ContainsCredentialedUrl(name)) {
    return fail("invalid session name");
  }
  if (created_at_ms < 0 || updated_at_ms < 0) {
    return fail("negative session timestamp");
  }
  if (snapshot.windows.size() > kMaxNamedSessionWindows) {
    return fail("session exceeds kMaxNamedSessionWindows");
  }
  if (TabCount() > kMaxNamedSessionTabs) {
    return fail("session exceeds kMaxNamedSessionTabs");
  }
  if (snapshot.IsEmpty()) {
    return fail("named session must contain at least one sanitized tab");
  }
  return snapshot.CheckInvariants(error_out);
}

std::string NamedSessionsPathUtf8(std::string_view profile_dir_utf8) {
  if (profile_dir_utf8.empty()) {
    return {};
  }
  return PathToUtf8(Utf8ToPath(profile_dir_utf8) /
                    Utf8ToPath(kNamedSessionsFileName));
}

std::string SanitizeNamedSessionName(std::string_view raw_name) {
  if (raw_name.empty()) {
    return {};
  }
  std::string cleaned = CleanSessionTitle(raw_name, kMaxNamedSessionNameBytes * 2);
  if (cleaned.empty()) {
    return {};
  }
  if (ContainsCredentialedUrl(cleaned)) {
    cleaned = RedactCredentialedUrls(cleaned);
  }
  return CleanSessionTitle(cleaned, kMaxNamedSessionNameBytes);
}

std::string GenerateDefaultSessionName(int64_t now_ms) {
  const std::string stamp = FormatUtcTimestamp(now_ms);
  if (stamp.empty()) {
    return "Session Snapshot";
  }
  return "Session " + stamp;
}

SessionSnapshot SanitizeNamedSessionSnapshot(const SessionSnapshot& raw,
                                             SanitizeStats* stats_out) {
  SanitizeStats stats;
  SessionSnapshot base = SanitizeSessionSnapshot(raw, &stats);

  SessionSnapshot bounded;
  bounded.schema_version = kSnapshotSchemaVersion;
  bounded.snapshot_seq = base.snapshot_seq;
  bounded.captured_at_ms = base.captured_at_ms;

  size_t total_tabs = 0;
  std::optional<size_t> mapped_active_window;

  for (size_t wi = 0; wi < base.windows.size(); ++wi) {
    const SessionWindow& src_win = base.windows[wi];
    if (src_win.is_incognito) {
      ++stats.dropped_entries;
      ++stats.dropped_incognito_windows;
      continue;
    }
    if (bounded.windows.size() >= kMaxNamedSessionWindows ||
        total_tabs >= kMaxNamedSessionTabs) {
      ++stats.dropped_entries;
      ++stats.dropped_over_limit;
      continue;
    }

    const size_t remaining_tabs = kMaxNamedSessionTabs - total_tabs;
    SessionWindow dst_win = src_win;
    if (dst_win.tabs.size() > remaining_tabs) {
      const size_t dropped = dst_win.tabs.size() - remaining_tabs;
      stats.dropped_entries += dropped;
      stats.dropped_over_limit += dropped;
      dst_win.tabs.resize(remaining_tabs);
      if (dst_win.active_tab_index >= dst_win.tabs.size()) {
        dst_win.active_tab_index = dst_win.tabs.size() - 1;
        ++stats.repaired_entries;
      }
    }
    if (dst_win.tabs.empty()) {
      ++stats.dropped_entries;
      continue;
    }
    if (wi == base.active_window_index) {
      mapped_active_window = bounded.windows.size();
    }
    total_tabs += dst_win.tabs.size();
    bounded.windows.push_back(std::move(dst_win));
  }

  if (bounded.windows.empty()) {
    bounded.active_window_index = 0;
  } else if (mapped_active_window.has_value()) {
    bounded.active_window_index = *mapped_active_window;
  } else {
    bounded.active_window_index =
        std::min(base.active_window_index, bounded.windows.size() - 1);
    ++stats.repaired_entries;
  }

  if (stats_out) {
    *stats_out = stats;
  }
  return bounded;
}

std::string SerializeNamedSessions(const std::vector<NamedSession>& sessions,
                                   bool* truncated_out) {
  if (truncated_out) {
    *truncated_out = false;
  }
  bool truncated = false;
  std::vector<NamedSession> clean_sessions;
  clean_sessions.reserve(std::min(sessions.size(), kMaxNamedSessions));
  std::set<std::string> seen_ids;

  for (const NamedSession& raw : sessions) {
    const std::string clean_name = SanitizeNamedSessionName(raw.name);
    if (clean_name.empty()) {
      continue;
    }
    const SessionSnapshot clean_snap =
        SanitizeNamedSessionSnapshot(raw.snapshot);
    if (clean_snap.IsEmpty()) {
      continue;
    }
    if (clean_sessions.size() >= kMaxNamedSessions) {
      truncated = true;
      break;
    }
    std::string clean_id =
        (!raw.id.empty() && IsValidMetadataId(raw.id, kMaxNamedSessionIdBytes))
            ? raw.id
            : ("sess_" + Fnv1a64Hex(clean_name + "|" +
                                    std::to_string(raw.created_at_ms)));
    size_t suffix = 1;
    std::string unique_id = clean_id;
    while (!seen_ids.insert(unique_id).second) {
      const std::string tag = "_" + std::to_string(suffix++);
      const size_t base_cap = kMaxNamedSessionIdBytes > tag.size()
                                  ? kMaxNamedSessionIdBytes - tag.size()
                                  : 1;
      unique_id = clean_id.substr(0, base_cap) + tag;
    }

    NamedSession entry;
    entry.id = std::move(unique_id);
    entry.name = clean_name;
    entry.created_at_ms = std::max<int64_t>(0, raw.created_at_ms);
    entry.updated_at_ms =
        std::max<int64_t>(entry.created_at_ms, raw.updated_at_ms);
    entry.snapshot = clean_snap;
    clean_sessions.push_back(std::move(entry));
  }

  SortSessionsDeterministically(&clean_sessions);

  std::string out;
  out.reserve(512 + clean_sessions.size() * 512);
  out.append("{\"schema_version\":");
  out.append(std::to_string(kNamedSessionsSchemaVersion));
  out.append(",\"sessions\":[");

  bool emitted_any = false;
  for (const NamedSession& entry : clean_sessions) {
    std::string item_json;
    item_json.reserve(256 + entry.TabCount() * 192);
    item_json.append("{\"id\":");
    AppendJsonString(entry.id, &item_json);
    item_json.append(",\"name\":");
    AppendJsonString(entry.name, &item_json);
    item_json.append(",\"created_at_ms\":");
    item_json.append(std::to_string(entry.created_at_ms));
    item_json.append(",\"updated_at_ms\":");
    item_json.append(std::to_string(entry.updated_at_ms));
    item_json.append(",\"snapshot\":");
    AppendSnapshotJsonObject(entry.snapshot, &item_json);
    item_json.push_back('}');

    const size_t extra = (emitted_any ? 1U : 0U) + item_json.size();
    if (out.size() + extra + kFileClosingHeadroom >
        kMaxNamedSessionsFileBytes) {
      truncated = true;
      break;
    }
    if (emitted_any) {
      out.push_back(',');
    }
    out.append(item_json);
    emitted_any = true;
  }

  out.append("]}\n");
  if (truncated_out) {
    *truncated_out = truncated;
  }
  return out;
}

NamedSessionsParseResult ParseNamedSessionsJson(std::string_view json) {
  NamedSessionsParseResult result;
  if (json.empty() || json.size() > kMaxNamedSessionsFileBytes) {
    result.status = NamedSessionsStatus::kCorrupt;
    return result;
  }

  NamedJsonReader reader(json);
  JsonValue root;
  if (!reader.ParseDocument(&root) || root.type != JsonValue::Type::kObject) {
    result.status = NamedSessionsStatus::kCorrupt;
    return result;
  }

  uint64_t schema_version = 0;
  if (!ReadUint64Field(root, "schema_version", &schema_version) ||
      schema_version == 0) {
    result.status = NamedSessionsStatus::kCorrupt;
    return result;
  }
  result.parsed_schema_version = schema_version;
  if (schema_version > kNamedSessionsSchemaVersion) {
    result.status = NamedSessionsStatus::kNewerSchemaVersion;
    return result;
  }

  const JsonValue* sessions_arr = root.Find("sessions");
  if (!sessions_arr || sessions_arr->type != JsonValue::Type::kArray) {
    result.status = NamedSessionsStatus::kCorrupt;
    return result;
  }

  std::set<std::string> seen_ids;
  for (const JsonValue& elem : sessions_arr->array_val) {
    if (result.sessions.size() >= kMaxNamedSessions) {
      ++result.dropped_entries;
      continue;
    }
    if (elem.type != JsonValue::Type::kObject) {
      ++result.dropped_entries;
      continue;
    }
    if (JsonObjectIndicatesOtr(elem)) {
      ++result.dropped_entries;
      ++result.dropped_incognito_windows;
      continue;
    }

    std::string raw_name;
    if (!ReadStringField(elem, "name", &raw_name)) {
      ++result.dropped_entries;
      continue;
    }
    const std::string clean_name = SanitizeNamedSessionName(raw_name);
    if (clean_name.empty()) {
      ++result.dropped_entries;
      continue;
    }
    if (clean_name != raw_name) {
      ++result.repaired_entries;
    }

    int64_t created_ms = 0;
    if (!ReadInt64Field(elem, "created_at_ms", &created_ms) || created_ms < 0) {
      created_ms = 0;
      ++result.repaired_entries;
    }
    int64_t updated_ms = created_ms;
    if (!ReadInt64Field(elem, "updated_at_ms", &updated_ms) || updated_ms < 0) {
      updated_ms = created_ms;
      ++result.repaired_entries;
    }

    std::string raw_id;
    const bool has_id = ReadStringField(elem, "id", &raw_id);
    std::string clean_id;
    if (has_id && !raw_id.empty() &&
        IsValidMetadataId(raw_id, kMaxNamedSessionIdBytes) &&
        !seen_ids.contains(raw_id)) {
      clean_id = raw_id;
    } else {
      clean_id = "sess_" + Fnv1a64Hex(clean_name + "|" +
                                      std::to_string(created_ms) + "|" +
                                      std::to_string(result.sessions.size()));
      size_t suffix = 1;
      while (seen_ids.contains(clean_id)) {
        clean_id = "sess_" + Fnv1a64Hex(clean_name + "|" +
                                        std::to_string(suffix++));
      }
      ++result.repaired_entries;
    }

    const JsonValue* snap_val = elem.Find("snapshot");
    if (!snap_val || snap_val->type != JsonValue::Type::kObject) {
      ++result.dropped_entries;
      continue;
    }
    if (JsonObjectIndicatesOtr(*snap_val)) {
      ++result.dropped_entries;
      ++result.dropped_incognito_windows;
      continue;
    }

    size_t parse_repaired = 0;
    size_t parse_dropped = 0;
    size_t parse_dropped_incognito = 0;
    SanitizeStats stats;
    SessionSnapshot clean_snap = ParseEmbeddedSnapshotObject(
        *snap_val, &parse_repaired, &parse_dropped, &parse_dropped_incognito,
        &stats);

    result.repaired_entries += parse_repaired + stats.repaired_entries;
    result.dropped_entries += parse_dropped + stats.dropped_entries;
    result.dropped_incognito_windows +=
        parse_dropped_incognito + stats.dropped_incognito_windows;
    result.dropped_invalid_urls += stats.dropped_invalid_urls;
    result.stripped_credentials += stats.stripped_credentials;

    if (clean_snap.IsEmpty()) {
      ++result.dropped_entries;
      continue;
    }

    seen_ids.insert(clean_id);
    NamedSession session;
    session.id = std::move(clean_id);
    session.name = clean_name;
    session.created_at_ms = created_ms;
    session.updated_at_ms = std::max(created_ms, updated_ms);
    session.snapshot = std::move(clean_snap);
    result.sessions.push_back(std::move(session));
  }

  SortSessionsDeterministically(&result.sessions);

  if (result.repaired_entries > 0 || result.dropped_entries > 0) {
    result.status = NamedSessionsStatus::kRecoveredPartial;
  } else {
    result.status = NamedSessionsStatus::kOk;
  }
  return result;
}

std::string ExportSessionMarkdown(const NamedSession& session) {
  std::string safe_name = SanitizeNamedSessionName(session.name);
  if (safe_name.empty()) {
    safe_name = "Unnamed Session";
  }
  const SessionSnapshot clean = SanitizeNamedSessionSnapshot(session.snapshot);

  std::string out;
  out.reserve(256 + clean.TotalTabCount() * 96);
  out.append("# ");
  out.append(EscapeMarkdownText(safe_name));
  out.append("\n\n");

  out.append("Windows: ");
  out.append(std::to_string(clean.windows.size()));
  out.append(" | Tabs: ");
  out.append(std::to_string(clean.TotalTabCount()));
  const int64_t ts =
      session.updated_at_ms > 0 ? session.updated_at_ms : session.created_at_ms;
  if (ts > 0) {
    out.append(" | Updated: ");
    out.append(FormatUtcTimestamp(ts));
  }
  out.append("\n");

  for (size_t wi = 0; wi < clean.windows.size(); ++wi) {
    const SessionWindow& win = clean.windows[wi];
    if (win.is_incognito) {
      continue;
    }
    out.append("\n## Window ");
    out.append(std::to_string(wi + 1));
    if (wi == clean.active_window_index) {
      out.append(" (active)");
    }
    out.append("\n\n");

    for (size_t ti = 0; ti < win.tabs.size(); ++ti) {
      const SessionTab& tab = win.tabs[ti];
      const std::optional<std::string> clean_url = SanitizeSessionUrl(tab.url);
      if (!clean_url.has_value()) {
        continue;
      }
      std::string label = CleanSessionTitle(tab.title);
      if (label.empty()) {
        label = *clean_url;
      }
      out.append("- [");
      out.append(EscapeMarkdownText(label));
      out.append("](");
      out.append(EscapeMarkdownUrl(*clean_url));
      out.push_back(')');
      if (tab.pinned) {
        out.append(" [pinned]");
      }
      if (ti == win.active_tab_index) {
        out.append(" [active]");
      }
      out.push_back('\n');
    }
  }
  return out;
}

// --- NamedSessionsStore ---------------------------------------------------

NamedSessionsStore::NamedSessionsStore(std::string profile_dir_utf8,
                                       bool is_off_the_record)
    : profile_dir_utf8_(std::move(profile_dir_utf8)),
      is_off_the_record_(is_off_the_record) {}

NamedSessionsStore::~NamedSessionsStore() = default;

NamedSessionsLoadResult NamedSessionsStore::Load(
    const NamedSessionsLoadOptions& options) {
  NamedSessionsLoadResult out;
  if (is_off_the_record_ || options.is_off_the_record) {
    sessions_.clear();
    out.status = NamedSessionsStatus::kOffTheRecordRefused;
    return out;
  }
  if (profile_dir_utf8_.empty()) {
    sessions_.clear();
    can_safely_overwrite_ = false;
    read_only_reason_ = NamedSessionsStatus::kIoError;
    out.status = NamedSessionsStatus::kIoError;
    return out;
  }

  const std::filesystem::path file_path =
      Utf8ToPath(profile_dir_utf8_) / Utf8ToPath(kNamedSessionsFileName);

  std::string raw;
  const ReadFileStatus read_st =
      ReadBoundedFile(file_path, kMaxNamedSessionsFileBytes, &raw);
  if (read_st == ReadFileStatus::kNotFound) {
    sessions_.clear();
    can_safely_overwrite_ = true;
    read_only_reason_ = NamedSessionsStatus::kOk;
    out.status = NamedSessionsStatus::kNotFound;
    return out;
  }
  if (read_st == ReadFileStatus::kTooLarge) {
    if (options.quarantine_corrupt_file) {
      QuarantineCorruptFile(file_path, &out.corrupt_backup_path);
    }
    sessions_.clear();
    can_safely_overwrite_ = true;
    read_only_reason_ = NamedSessionsStatus::kOk;
    out.status = NamedSessionsStatus::kCorrupt;
    return out;
  }
  if (read_st == ReadFileStatus::kIoError) {
    sessions_.clear();
    can_safely_overwrite_ = false;
    read_only_reason_ = NamedSessionsStatus::kIoError;
    out.status = NamedSessionsStatus::kIoError;
    return out;
  }

  NamedSessionsParseResult parsed = ParseNamedSessionsJson(raw);
  out.parsed_schema_version = parsed.parsed_schema_version;
  out.repaired_entries = parsed.repaired_entries;
  out.dropped_entries = parsed.dropped_entries;

  if (parsed.status == NamedSessionsStatus::kNewerSchemaVersion) {
    can_safely_overwrite_ = false;
    read_only_reason_ = NamedSessionsStatus::kNewerSchemaVersion;
    sessions_.clear();
    out.status = NamedSessionsStatus::kNewerSchemaVersion;
    return out;
  }
  if (parsed.status == NamedSessionsStatus::kCorrupt) {
    if (options.quarantine_corrupt_file) {
      QuarantineCorruptFile(file_path, &out.corrupt_backup_path);
    }
    sessions_.clear();
    can_safely_overwrite_ = true;
    read_only_reason_ = NamedSessionsStatus::kOk;
    out.status = NamedSessionsStatus::kCorrupt;
    return out;
  }

  if (parsed.status == NamedSessionsStatus::kRecoveredPartial &&
      options.quarantine_corrupt_file) {
    QuarantineCorruptFile(file_path, &out.corrupt_backup_path);
  }

  can_safely_overwrite_ = true;
  read_only_reason_ = NamedSessionsStatus::kOk;
  sessions_ = parsed.sessions;
  out.sessions = std::move(parsed.sessions);
  out.status = parsed.status;
  return out;
}

NamedSessionsStatus NamedSessionsStore::Persist() const {
  if (is_off_the_record_) {
    return NamedSessionsStatus::kOffTheRecordRefused;
  }
  if (!can_safely_overwrite_) {
    return read_only_reason_ != NamedSessionsStatus::kOk
               ? read_only_reason_
               : NamedSessionsStatus::kNewerSchemaVersion;
  }
  if (profile_dir_utf8_.empty()) {
    return NamedSessionsStatus::kIoError;
  }

  bool truncated = false;
  const std::string payload = SerializeNamedSessions(sessions_, &truncated);
  if (truncated || payload.size() > kMaxNamedSessionsFileBytes) {
    return NamedSessionsStatus::kCapacityExceeded;
  }

  const std::filesystem::path file_path =
      Utf8ToPath(profile_dir_utf8_) / Utf8ToPath(kNamedSessionsFileName);
  if (CheckDiskNewerSchema(file_path)) {
    can_safely_overwrite_ = false;
    read_only_reason_ = NamedSessionsStatus::kNewerSchemaVersion;
    return NamedSessionsStatus::kNewerSchemaVersion;
  }

  return WriteFileAtomically(file_path, payload)
             ? NamedSessionsStatus::kOk
             : NamedSessionsStatus::kIoError;
}

NamedSessionMutationResult NamedSessionsStore::SaveSession(
    std::string_view name,
    const SessionSnapshot& snapshot,
    int64_t now_ms,
    bool persist_to_disk) {
  NamedSessionMutationResult out;
  if (is_off_the_record_) {
    out.status = NamedSessionsStatus::kOffTheRecordRefused;
    return out;
  }
  if (!can_safely_overwrite_) {
    out.status = read_only_reason_ != NamedSessionsStatus::kOk
                     ? read_only_reason_
                     : NamedSessionsStatus::kNewerSchemaVersion;
    return out;
  }

  const std::string clean_name = SanitizeNamedSessionName(name);
  if (clean_name.empty()) {
    out.status = NamedSessionsStatus::kInvalidArgument;
    return out;
  }

  const SessionSnapshot clean_snap = SanitizeNamedSessionSnapshot(snapshot);
  if (clean_snap.IsEmpty()) {
    out.status = NamedSessionsStatus::kEmptySnapshot;
    return out;
  }

  const int64_t ts = std::max<int64_t>(0, now_ms);
  std::vector<NamedSession> next = sessions_;

  // Update existing session if a case-insensitive name match already exists.
  NamedSession* existing = nullptr;
  for (NamedSession& candidate : next) {
    if (EqualsIgnoreCaseAscii(candidate.name, clean_name)) {
      existing = &candidate;
      break;
    }
  }

  NamedSession saved;
  if (existing) {
    existing->name = clean_name;
    existing->updated_at_ms =
        ts > 0 ? std::max(existing->created_at_ms, ts) : existing->updated_at_ms;
    existing->snapshot = clean_snap;
    saved = *existing;
  } else {
    if (next.size() >= kMaxNamedSessions) {
      out.status = NamedSessionsStatus::kCapacityExceeded;
      return out;
    }
    saved.id = GenerateUniqueId(clean_name, ts);
    saved.name = clean_name;
    saved.created_at_ms = ts;
    saved.updated_at_ms = ts;
    saved.snapshot = clean_snap;
    next.push_back(saved);
  }

  SortSessionsDeterministically(&next);

  // Enforce the 4 MiB serialized file budget before committing so sessions_
  // never diverges from what Persist() can write without silent truncation.
  bool truncated = false;
  const std::string candidate_json = SerializeNamedSessions(next, &truncated);
  if (truncated || candidate_json.size() > kMaxNamedSessionsFileBytes) {
    out.status = NamedSessionsStatus::kCapacityExceeded;
    return out;
  }

  std::vector<NamedSession> prev = std::move(sessions_);
  sessions_ = std::move(next);
  if (persist_to_disk && !profile_dir_utf8_.empty()) {
    const NamedSessionsStatus persist_st = Persist();
    if (persist_st != NamedSessionsStatus::kOk) {
      sessions_ = std::move(prev);
      out.status = persist_st;
      return out;
    }
  }

  out.status = NamedSessionsStatus::kOk;
  out.session = std::move(saved);
  return out;
}

NamedSessionMutationResult NamedSessionsStore::RenameSession(
    std::string_view id,
    std::string_view new_name,
    int64_t now_ms,
    bool persist_to_disk) {
  NamedSessionMutationResult out;
  if (is_off_the_record_) {
    out.status = NamedSessionsStatus::kOffTheRecordRefused;
    return out;
  }
  if (!can_safely_overwrite_) {
    out.status = read_only_reason_ != NamedSessionsStatus::kOk
                     ? read_only_reason_
                     : NamedSessionsStatus::kNewerSchemaVersion;
    return out;
  }
  if (id.empty()) {
    out.status = NamedSessionsStatus::kInvalidArgument;
    return out;
  }

  const std::string clean_name = SanitizeNamedSessionName(new_name);
  if (clean_name.empty()) {
    out.status = NamedSessionsStatus::kInvalidArgument;
    return out;
  }

  std::vector<NamedSession> next = sessions_;
  NamedSession* target = nullptr;
  for (NamedSession& entry : next) {
    if (entry.id == id) {
      target = &entry;
      break;
    }
  }
  if (!target) {
    out.status = NamedSessionsStatus::kNotFound;
    return out;
  }

  for (const NamedSession& entry : next) {
    if (entry.id != id && EqualsIgnoreCaseAscii(entry.name, clean_name)) {
      out.status = NamedSessionsStatus::kInvalidArgument;
      return out;
    }
  }

  target->name = clean_name;
  if (now_ms > 0) {
    target->updated_at_ms = std::max(target->created_at_ms, now_ms);
  }
  NamedSession renamed = *target;
  SortSessionsDeterministically(&next);

  bool truncated = false;
  const std::string candidate_json = SerializeNamedSessions(next, &truncated);
  if (truncated || candidate_json.size() > kMaxNamedSessionsFileBytes) {
    out.status = NamedSessionsStatus::kCapacityExceeded;
    return out;
  }

  std::vector<NamedSession> prev = std::move(sessions_);
  sessions_ = std::move(next);
  if (persist_to_disk && !profile_dir_utf8_.empty()) {
    const NamedSessionsStatus persist_st = Persist();
    if (persist_st != NamedSessionsStatus::kOk) {
      sessions_ = std::move(prev);
      out.status = persist_st;
      return out;
    }
  }

  out.status = NamedSessionsStatus::kOk;
  out.session = std::move(renamed);
  return out;
}

NamedSessionsStatus NamedSessionsStore::DeleteSession(std::string_view id,
                                                      bool persist_to_disk) {
  if (is_off_the_record_) {
    return NamedSessionsStatus::kOffTheRecordRefused;
  }
  if (!can_safely_overwrite_) {
    return read_only_reason_ != NamedSessionsStatus::kOk
               ? read_only_reason_
               : NamedSessionsStatus::kNewerSchemaVersion;
  }
  if (id.empty()) {
    return NamedSessionsStatus::kInvalidArgument;
  }

  std::vector<NamedSession> next = sessions_;
  const size_t erased =
      std::erase_if(next, [&](const NamedSession& s) { return s.id == id; });
  if (erased == 0) {
    return NamedSessionsStatus::kNotFound;
  }

  std::vector<NamedSession> prev = std::move(sessions_);
  sessions_ = std::move(next);
  if (persist_to_disk && !profile_dir_utf8_.empty()) {
    const NamedSessionsStatus persist_st = Persist();
    if (persist_st != NamedSessionsStatus::kOk) {
      sessions_ = std::move(prev);
      return persist_st;
    }
  }
  return NamedSessionsStatus::kOk;
}

std::vector<NamedSession> NamedSessionsStore::ListSessions() const {
  if (is_off_the_record_) {
    return {};
  }
  std::vector<NamedSession> copy = sessions_;
  SortSessionsDeterministically(&copy);
  return copy;
}

std::optional<NamedSession> NamedSessionsStore::FindSession(
    std::string_view id_or_name) const {
  if (is_off_the_record_ || id_or_name.empty()) {
    return std::nullopt;
  }
  // Exact ID lookup first.
  for (const NamedSession& entry : sessions_) {
    if (entry.id == id_or_name) {
      return entry;
    }
  }
  // Case-insensitive sanitized name lookup second.
  const std::string clean_query = SanitizeNamedSessionName(id_or_name);
  if (clean_query.empty()) {
    return std::nullopt;
  }
  for (const NamedSession& entry : sessions_) {
    if (EqualsIgnoreCaseAscii(entry.name, clean_query)) {
      return entry;
    }
  }
  return std::nullopt;
}

bool NamedSessionsStore::CheckInvariants(std::string* error_out) const {
  auto fail = [error_out](std::string msg) {
    if (error_out) {
      *error_out = std::move(msg);
    }
    return false;
  };
  if (is_off_the_record_ && !sessions_.empty()) {
    return fail("OTR store must never retain named sessions");
  }
  if (sessions_.size() > kMaxNamedSessions) {
    return fail("store exceeds kMaxNamedSessions");
  }
  std::set<std::string_view> seen_ids;
  for (const NamedSession& session : sessions_) {
    if (!seen_ids.insert(session.id).second) {
      return fail("duplicate session id: " + session.id);
    }
    if (!session.CheckInvariants(error_out)) {
      return false;
    }
  }
  return true;
}

std::string NamedSessionsStore::GenerateUniqueId(std::string_view clean_name,
                                                 int64_t now_ms) const {
  auto exists = [this](std::string_view candidate) {
    for (const NamedSession& s : sessions_) {
      if (s.id == candidate) {
        return true;
      }
    }
    return false;
  };

  const std::string base_seed =
      std::string(clean_name) + "|" + std::to_string(now_ms);
  std::string candidate = "sess_" + Fnv1a64Hex(base_seed);
  uint64_t salt = 1;
  while (exists(candidate)) {
    candidate = "sess_" + Fnv1a64Hex(base_seed + "|" + std::to_string(salt++));
  }
  return candidate;
}

NamedSessionMutationResult SaveSessionToDiskAtomic(
    std::string_view profile_dir_utf8,
    std::string_view name,
    const SessionSnapshot& snapshot,
    int64_t now_ms,
    bool is_off_the_record) {
  NamedSessionMutationResult out;
  if (is_off_the_record) {
    out.status = NamedSessionsStatus::kOffTheRecordRefused;
    return out;
  }
  if (profile_dir_utf8.empty()) {
    out.status = NamedSessionsStatus::kIoError;
    return out;
  }

  std::lock_guard<std::mutex> lock(NamedSessionsDiskMutex());
  NamedSessionsStore store(std::string(profile_dir_utf8),
                           /*is_off_the_record=*/false);
  const NamedSessionsLoadResult loaded = store.Load();
  // Strictly abort on transient I/O errors or newer schema so we NEVER clobber
  // up to 63 existing saved sessions with an empty store! Proceed ONLY on kOk,
  // kNotFound, kRecoveredPartial, or kCorrupt (already quarantined).
  if (loaded.status != NamedSessionsStatus::kOk &&
      loaded.status != NamedSessionsStatus::kNotFound &&
      loaded.status != NamedSessionsStatus::kRecoveredPartial &&
      loaded.status != NamedSessionsStatus::kCorrupt) {
    out.status = loaded.status;
    return out;
  }
  return store.SaveSession(name, snapshot, now_ms, /*persist_to_disk=*/true);
}

NamedSessionsStatus DeleteSessionFromDiskAtomic(
    std::string_view profile_dir_utf8,
    std::string_view session_id,
    bool is_off_the_record) {
  if (is_off_the_record) {
    return NamedSessionsStatus::kOffTheRecordRefused;
  }
  if (profile_dir_utf8.empty()) {
    return NamedSessionsStatus::kIoError;
  }
  if (session_id.empty()) {
    return NamedSessionsStatus::kInvalidArgument;
  }

  std::lock_guard<std::mutex> lock(NamedSessionsDiskMutex());
  NamedSessionsStore store(std::string(profile_dir_utf8),
                           /*is_off_the_record=*/false);
  const NamedSessionsLoadResult loaded = store.Load();
  if (loaded.status != NamedSessionsStatus::kOk &&
      loaded.status != NamedSessionsStatus::kRecoveredPartial) {
    return loaded.status;
  }
  return store.DeleteSession(session_id, /*persist_to_disk=*/true);
}

void* GetOrInitSharedNamedSessionsRunnerSlot(void* (*factory)()) {
  static std::mutex* mu = new std::mutex();
  static void* slot = nullptr;
  std::lock_guard<std::mutex> lock(*mu);
  if (!slot && factory) {
    slot = factory();
  }
  return slot;
}

}  // namespace boring::session_guard
