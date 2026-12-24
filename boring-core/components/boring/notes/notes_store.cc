// Copyright 2026 boring. BSD style license.

#include "components/boring/notes/notes_store.h"

#include <algorithm>
#include <atomic>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <limits>
#include <map>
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

namespace boring::notes {

namespace {

constexpr size_t kMaxJsonContainers = 4096u;

char ToLowerAsciiChar(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

std::string ToLowerAscii(std::string_view text) {
  std::string out;
  out.reserve(text.size());
  for (char c : text) {
    out.push_back(ToLowerAsciiChar(c));
  }
  return out;
}

bool IsAsciiSpace(char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

std::string_view TrimAscii(std::string_view s) {
  while (!s.empty() && IsAsciiSpace(s.front())) {
    s.remove_prefix(1u);
  }
  while (!s.empty() && IsAsciiSpace(s.back())) {
    s.remove_suffix(1u);
  }
  return s;
}

bool IsAsciiDigit(char c) {
  return c >= '0' && c <= '9';
}

bool IsHexDigit(char c) {
  return IsAsciiDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

bool HasInvalidHostChar(std::string_view host) {
  if (host.empty() || host.size() > 255u) {
    return true;
  }
  if (host.front() == '[') {
    if (host.back() != ']' || host.size() < 4u) {
      return true;
    }
    const std::string_view inner = host.substr(1u, host.size() - 2u);
    bool has_colon = false;
    for (char c : inner) {
      if (c == ':') {
        has_colon = true;
      } else if (!IsHexDigit(c) && c != '.') {
        return true;
      }
    }
    return !has_colon;
  }

  if (host.front() == '.' || host.back() == '.') {
    return true;
  }
  bool prev_dot = false;
  for (unsigned char c : host) {
    if (c <= 0x20u || c >= 0x7Fu) {
      return true;
    }
    const bool ok =
        (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_';
    if (!ok) {
      return true;
    }
    if (c == '.') {
      if (prev_dot) {
        return true;
      }
      prev_dot = true;
    } else {
      prev_dot = false;
    }
  }
  return false;
}

// Sanitizes a single-line title: replaces CR/LF/TAB with space, removes NUL
// and other ASCII control chars, collapses leading/trailing whitespace.
std::string SanitizeTitle(std::string_view raw) {
  std::string out;
  out.reserve(raw.size());
  bool prev_space = false;
  for (unsigned char c : raw) {
    if (c == '\r' || c == '\n' || c == '\t' || c == ' ') {
      if (!out.empty() && !prev_space) {
        out.push_back(' ');
        prev_space = true;
      }
    } else if (c < 0x20u || c == 0x7Fu) {
      continue;
    } else {
      out.push_back(static_cast<char>(c));
      prev_space = false;
    }
  }
  while (!out.empty() && out.back() == ' ') {
    out.pop_back();
  }
  return out;
}

// Sanitizes Markdown body text: normalizes CRLF/CR to LF and strips NUL and
// non-printable ASCII control chars while preserving LF and TAB.
std::string SanitizeBody(std::string_view raw) {
  std::string out;
  out.reserve(raw.size());
  for (size_t i = 0u; i < raw.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(raw[i]);
    if (c == '\r') {
      if (i + 1u < raw.size() && raw[i + 1u] == '\n') {
        ++i;
      }
      out.push_back('\n');
    } else if (c == '\n' || c == '\t') {
      out.push_back(static_cast<char>(c));
    } else if (c < 0x20u || c == 0x7Fu) {
      continue;
    } else {
      out.push_back(static_cast<char>(c));
    }
  }
  return out;
}

std::string_view ScopeToString(NoteScope scope) {
  switch (scope) {
    case NoteScope::kPage:
      return "page";
    case NoteScope::kOrigin:
      return "origin";
    case NoteScope::kGeneral:
      return "general";
  }
  return "page";
}

std::optional<NoteScope> ParseScopeString(std::string_view text) {
  if (text == "page") {
    return NoteScope::kPage;
  }
  if (text == "origin") {
    return NoteScope::kOrigin;
  }
  if (text == "general") {
    return NoteScope::kGeneral;
  }
  return std::nullopt;
}

bool NoteSortLess(const NoteEntry& a, const NoteEntry& b) {
  if (a.pinned != b.pinned) {
    return a.pinned && !b.pinned;
  }
  if (a.updated_at_ms != b.updated_at_ms) {
    return a.updated_at_ms > b.updated_at_ms;
  }
  return a.id < b.id;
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
        if (c < 0x20u) {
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

// --- Zero-dependency, exception-free bounded JSON reader ------------------

struct JsonValue {
  enum class Type { kNull, kBool, kInt, kUint, kString, kArray, kObject };
  Type type = Type::kNull;
  bool bool_val = false;
  int64_t int_val = 0;
  uint64_t uint_val = 0u;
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

class JsonReader {
 public:
  explicit JsonReader(std::string_view input) : input_(input) {}

  bool ParseDocument(JsonValue* out) {
    SkipWs();
    if (!ParseValue(out, 0u)) {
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
    if (depth > kMaxNotesJsonDepth || pos_ >= input_.size()) {
      return false;
    }
    const char c = input_[pos_];
    if (c == '{') {
      return ParseObject(out, depth + 1u);
    }
    if (c == '[') {
      return ParseArray(out, depth + 1u);
    }
    if (c == '"') {
      out->type = JsonValue::Type::kString;
      return ParseString(&out->str_val);
    }
    if (c == 't') {
      if (input_.substr(pos_, 4u) != "true") {
        return false;
      }
      pos_ += 4u;
      out->type = JsonValue::Type::kBool;
      out->bool_val = true;
      return true;
    }
    if (c == 'f') {
      if (input_.substr(pos_, 5u) != "false") {
        return false;
      }
      pos_ += 5u;
      out->type = JsonValue::Type::kBool;
      out->bool_val = false;
      return true;
    }
    if (c == 'n') {
      if (input_.substr(pos_, 4u) != "null") {
        return false;
      }
      pos_ += 4u;
      out->type = JsonValue::Type::kNull;
      return true;
    }
    if (c == '-' || IsAsciiDigit(c)) {
      return ParseNumber(out);
    }
    return false;
  }

  static void AppendUtf8(uint32_t cp, std::string* out) {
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

  bool ParseHex4(uint16_t* out) {
    if (pos_ + 4u > input_.size()) {
      return false;
    }
    uint16_t val = 0u;
    for (size_t i = 0u; i < 4u; ++i) {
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
      if (c < 0x20u) {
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
          uint16_t u1 = 0u;
          if (!ParseHex4(&u1)) {
            return false;
          }
          if (u1 >= 0xD800u && u1 <= 0xDBFFu) {
            if (pos_ + 2u > input_.size() || input_[pos_] != '\\' ||
                input_[pos_ + 1u] != 'u') {
              return false;
            }
            pos_ += 2u;
            uint16_t u2 = 0u;
            if (!ParseHex4(&u2) || u2 < 0xDC00u || u2 > 0xDFFFu) {
              return false;
            }
            const uint32_t cp =
                0x10000u +
                ((static_cast<uint32_t>(u1 - 0xD800u) << 10) |
                 static_cast<uint32_t>(u2 - 0xDC00u));
            AppendUtf8(cp, out);
          } else if (u1 >= 0xDC00u && u1 <= 0xDFFFu) {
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
      while (pos_ < input_.size() && IsAsciiDigit(input_[pos_])) {
        ++pos_;
      }
    } else {
      return false;
    }
    bool is_float = false;
    if (pos_ < input_.size() && input_[pos_] == '.') {
      is_float = true;
      ++pos_;
      if (pos_ >= input_.size() || !IsAsciiDigit(input_[pos_])) {
        return false;
      }
      while (pos_ < input_.size() && IsAsciiDigit(input_[pos_])) {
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
      if (pos_ >= input_.size() || !IsAsciiDigit(input_[pos_])) {
        return false;
      }
      while (pos_ < input_.size() && IsAsciiDigit(input_[pos_])) {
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
    uint64_t val = 0u;
    const auto res = std::from_chars(num.data(), num.data() + num.size(), val);
    if (res.ec != std::errc{} || res.ptr != num.data() + num.size()) {
      return false;
    }
    out->type = JsonValue::Type::kUint;
    out->uint_val = val;
    return true;
  }

  bool ParseArray(JsonValue* out, size_t depth) {
    if (++containers_ > kMaxJsonContainers) {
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
    if (++containers_ > kMaxJsonContainers) {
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
  size_t pos_ = 0u;
  size_t containers_ = 0u;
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
  const std::optional<int64_t> val = v->AsInt64();
  if (!val.has_value()) {
    return false;
  }
  *out = *val;
  return true;
}

// --- Filesystem helpers (UTF-8 paths, symlink guard, atomic replace) ------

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
  static std::atomic<uint64_t> counter{0u};
  return counter.fetch_add(1u, std::memory_order_relaxed);
}

bool IsSymlinkPath(const std::filesystem::path& path) {
  std::error_code ec;
  const auto st = std::filesystem::symlink_status(path, ec);
  if (ec) {
    return false;
  }
  return std::filesystem::is_symlink(st);
}

bool WriteAtomically(const std::filesystem::path& target,
                     std::string_view data) {
  if (IsSymlinkPath(target)) {
    return false;
  }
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
  const std::filesystem::path tmp =
      target.parent_path() /
      (target.filename().native() + L".tmp." + std::to_wstring(pid) + L"." +
       std::to_wstring(NextTempCounter()));

  HANDLE handle = CreateFileW(
      tmp.c_str(), GENERIC_WRITE, 0u, nullptr, CREATE_NEW,
      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (handle == INVALID_HANDLE_VALUE) {
    return false;
  }

  bool ok = true;
  size_t offset = 0u;
  while (offset < data.size()) {
    const size_t remaining = data.size() - offset;
    const DWORD chunk =
        static_cast<DWORD>(std::min<size_t>(remaining, 1024u * 1024u));
    DWORD written = 0u;
    if (!WriteFile(handle, data.data() + offset, chunk, &written, nullptr) ||
        written == 0u) {
      ok = false;
      break;
    }
    offset += static_cast<size_t>(written);
  }
  if (ok && !FlushFileBuffers(handle)) {
    ok = false;
  }
  CloseHandle(handle);

  if (!ok) {
    DeleteFileW(tmp.c_str());
    return false;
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
  const std::filesystem::path tmp =
      target.parent_path() /
      (target.filename().native() + ".tmp." + std::to_string(pid) + "." +
       std::to_string(NextTempCounter()));

  const int fd =
      ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
  if (fd < 0) {
    return false;
  }
  bool ok = true;
  size_t offset = 0u;
  while (offset < data.size()) {
    const ssize_t n =
        ::write(fd, data.data() + offset, data.size() - offset);
    if (n <= 0) {
      ok = false;
      break;
    }
    offset += static_cast<size_t>(n);
  }
  if (ok && ::fsync(fd) != 0) {
    ok = false;
  }
  if (::close(fd) != 0) {
    ok = false;
  }
  if (!ok) {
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
  if (IsSymlinkPath(source)) {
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
  if (IsSymlinkPath(backup)) {
    return false;
  }
  std::error_code ec;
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

NotesStatus ValidateAndNormalizeNote(const NoteEntry& input,
                                     NoteEntry* out) {
  NoteEntry clean = input;

  // Reject oversized inputs BEFORE sanitization truncation surprises callers.
  if (clean.title.size() > kMaxNoteTitleBytes) {
    return NotesStatus::kTitleTooLong;
  }
  if (clean.body.size() > kMaxNoteBodyBytes) {
    return NotesStatus::kBodyTooLong;
  }

  clean.title = SanitizeTitle(clean.title);
  clean.body = SanitizeBody(clean.body);

  if (clean.title.size() > kMaxNoteTitleBytes) {
    return NotesStatus::kTitleTooLong;
  }
  if (clean.body.size() > kMaxNoteBodyBytes) {
    return NotesStatus::kBodyTooLong;
  }

  if (clean.title.empty() && TrimAscii(clean.body).empty()) {
    return NotesStatus::kEmptyNote;
  }

  if (clean.scope == NoteScope::kGeneral) {
    if (!TrimAscii(clean.url).empty() || !TrimAscii(clean.origin).empty()) {
      return NotesStatus::kInvalidUrl;
    }
    clean.url.clear();
    clean.origin.clear();
  } else if (clean.scope == NoteScope::kPage) {
    const CanonicalNoteUrl canon = CanonicalizeNoteUrl(clean.url);
    if (!canon.ok) {
      return NotesStatus::kInvalidUrl;
    }
    clean.url = canon.url;
    clean.origin = canon.origin;
  } else if (clean.scope == NoteScope::kOrigin) {
    const std::string_view raw_target =
        !TrimAscii(clean.origin).empty() ? std::string_view(clean.origin)
                                         : std::string_view(clean.url);
    const CanonicalNoteUrl canon = CanonicalizeNoteUrl(raw_target);
    if (!canon.ok) {
      return NotesStatus::kInvalidUrl;
    }
    clean.url.clear();
    clean.origin = canon.origin;
  } else {
    return NotesStatus::kInvalidUrl;
  }

  *out = std::move(clean);
  return NotesStatus::kOk;
}

std::string SerializeNotesList(const std::vector<NoteEntry>& notes) {
  std::vector<const NoteEntry*> sorted;
  sorted.reserve(notes.size());
  for (const NoteEntry& n : notes) {
    sorted.push_back(&n);
  }
  std::sort(sorted.begin(), sorted.end(),
            [](const NoteEntry* a, const NoteEntry* b) {
              return a->id < b->id;
            });

  std::string out;
  out.reserve(128u + notes.size() * 256u);
  out.append("{\"schema_version\":");
  out.append(std::to_string(kNotesSchemaVersion));
  out.append(",\"notes\":[");
  for (size_t i = 0u; i < sorted.size(); ++i) {
    if (i > 0u) {
      out.push_back(',');
    }
    const NoteEntry& n = *sorted[i];
    out.append("{\"id\":");
    AppendJsonString(n.id, &out);
    out.append(",\"scope\":");
    AppendJsonString(ScopeToString(n.scope), &out);
    out.append(",\"url\":");
    AppendJsonString(n.url, &out);
    out.append(",\"origin\":");
    AppendJsonString(n.origin, &out);
    out.append(",\"title\":");
    AppendJsonString(n.title, &out);
    out.append(",\"body\":");
    AppendJsonString(n.body, &out);
    out.append(",\"created_at_ms\":");
    out.append(std::to_string(n.created_at_ms));
    out.append(",\"updated_at_ms\":");
    out.append(std::to_string(n.updated_at_ms));
    out.append(",\"pinned\":");
    out.append(n.pinned ? "true" : "false");
    out.push_back('}');
  }
  out.append("]}\n");
  return out;
}

}  // namespace

NoteEntry::NoteEntry() = default;
NoteEntry::NoteEntry(const NoteEntry&) = default;
NoteEntry& NoteEntry::operator=(const NoteEntry&) = default;
NoteEntry::NoteEntry(NoteEntry&&) noexcept = default;
NoteEntry& NoteEntry::operator=(NoteEntry&&) noexcept = default;
NoteEntry::~NoteEntry() = default;

CanonicalNoteUrl CanonicalizeNoteUrl(std::string_view raw_url) {
  CanonicalNoteUrl result;
  const std::string_view trimmed = TrimAscii(raw_url);
  if (trimmed.empty() || trimmed.size() > kMaxNoteUrlBytes) {
    return result;
  }
  for (unsigned char c : trimmed) {
    if (c <= 0x20u || c == 0x7Fu) {
      return result;
    }
  }

  const size_t scheme_sep = trimmed.find("://");
  if (scheme_sep == std::string_view::npos || scheme_sep == 0u) {
    return result;
  }
  const std::string scheme = ToLowerAscii(trimmed.substr(0u, scheme_sep));
  if (scheme != "http" && scheme != "https") {
    return result;
  }

  const std::string_view rest = trimmed.substr(scheme_sep + 3u);
  if (rest.empty()) {
    return result;
  }

  // Strip fragment first so it never participates in authority or page key.
  const size_t frag_pos = rest.find('#');
  const std::string_view no_frag =
      frag_pos == std::string_view::npos ? rest : rest.substr(0u, frag_pos);

  const size_t path_pos = no_frag.find_first_of("/?");
  const std::string_view authority = path_pos == std::string_view::npos
                                         ? no_frag
                                         : no_frag.substr(0u, path_pos);
  const std::string_view path_and_query =
      path_pos == std::string_view::npos ? std::string_view()
                                         : no_frag.substr(path_pos);

  if (authority.empty() || authority.find('\\') != std::string_view::npos) {
    return result;
  }

  // Strip any embedded userinfo (user:pass@) so credentials are never saved.
  std::string_view hostport = authority;
  const size_t at_pos = hostport.rfind('@');
  if (at_pos != std::string_view::npos) {
    hostport = hostport.substr(at_pos + 1u);
  }
  if (hostport.empty()) {
    return result;
  }

  std::string_view host_raw;
  std::string_view port_raw;
  bool has_port_colon = false;
  if (hostport.front() == '[') {
    const size_t close = hostport.find(']');
    if (close == std::string_view::npos) {
      return result;
    }
    host_raw = hostport.substr(0u, close + 1u);
    if (close + 1u < hostport.size()) {
      if (hostport[close + 1u] != ':') {
        return result;
      }
      has_port_colon = true;
      port_raw = hostport.substr(close + 2u);
    }
  } else {
    const size_t colon = hostport.rfind(':');
    if (colon != std::string_view::npos) {
      if (hostport.find(':') != colon) {
        // Multiple colons outside brackets -> invalid hostport.
        return result;
      }
      has_port_colon = true;
      host_raw = hostport.substr(0u, colon);
      port_raw = hostport.substr(colon + 1u);
    } else {
      host_raw = hostport;
    }
  }

  if (HasInvalidHostChar(host_raw)) {
    return result;
  }

  if (has_port_colon && port_raw.empty()) {
    return result;
  }

  uint32_t port = 0u;
  if (!port_raw.empty()) {
    if (port_raw.size() > 5u) {
      return result;
    }
    for (char c : port_raw) {
      if (!IsAsciiDigit(c)) {
        return result;
      }
    }
    const auto parsed = std::from_chars(
        port_raw.data(), port_raw.data() + port_raw.size(), port);
    if (parsed.ec != std::errc{} ||
        parsed.ptr != port_raw.data() + port_raw.size() || port == 0u ||
        port > 65535u) {
      return result;
    }
  }

  const std::string host = ToLowerAscii(host_raw);
  const bool default_port =
      port == 0u || (scheme == "http" && port == 80u) ||
      (scheme == "https" && port == 443u);

  std::string origin = scheme + "://" + host;
  if (!default_port) {
    origin.push_back(':');
    origin.append(std::to_string(port));
  }

  std::string canonical_url = origin;
  if (path_and_query.empty()) {
    canonical_url.push_back('/');
  } else if (path_and_query.front() == '?') {
    canonical_url.push_back('/');
    canonical_url.append(path_and_query);
  } else {
    canonical_url.append(path_and_query);
  }

  if (canonical_url.size() > kMaxNoteUrlBytes) {
    return result;
  }

  result.ok = true;
  result.origin = std::move(origin);
  result.url = std::move(canonical_url);
  return result;
}

std::string ExtractCanonicalOrigin(std::string_view raw_url) {
  const CanonicalNoteUrl canon = CanonicalizeNoteUrl(raw_url);
  return canon.ok ? canon.origin : std::string();
}

bool IsValidNoteId(std::string_view id) {
  if (id.empty() || id.size() > kMaxNoteIdBytes) {
    return false;
  }
  for (char c : id) {
    const bool ok =
        (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9') || c == '-' || c == '_';
    if (!ok) {
      return false;
    }
  }
  return true;
}

std::string NotesFilePathUtf8(std::string_view profile_dir_utf8) {
  if (profile_dir_utf8.empty()) {
    return {};
  }
  return PathToUtf8(Utf8ToPath(profile_dir_utf8) / Utf8ToPath(kNotesFileName));
}

NotesStore::NotesStore(bool is_off_the_record)
    : is_off_the_record_(is_off_the_record) {}

NotesStore::NotesStore(const NotesStore&) = default;
NotesStore& NotesStore::operator=(const NotesStore&) = default;
NotesStore::NotesStore(NotesStore&&) noexcept = default;
NotesStore& NotesStore::operator=(NotesStore&&) noexcept = default;
NotesStore::~NotesStore() = default;

std::string NotesStore::GenerateNoteId(int64_t now_ms) const {
  const uint64_t base_ts = now_ms > 0 ? static_cast<uint64_t>(now_ms) : 0u;
  for (uint64_t suffix = 1u; suffix <= kMaxNotes + 100u; ++suffix) {
    const std::string candidate =
        "note_" + std::to_string(base_ts) + "_" + std::to_string(suffix);
    if (!FindNoteById(candidate).has_value()) {
      return candidate;
    }
  }
  return "note_overflow";
}

NotesUpsertResult NotesStore::UpsertNote(const NoteEntry& note,
                                         int64_t now_ms) {
  NotesUpsertResult res;
  if (is_off_the_record_) {
    res.status = NotesStatus::kOffTheRecordRefused;
    return res;
  }
  if (!can_safely_overwrite_) {
    res.status = load_error_read_only_ ? NotesStatus::kReadOnlyLoadError
                                       : NotesStatus::kReadOnlyNewerSchema;
    return res;
  }

  NoteEntry clean;
  const NotesStatus valid_status = ValidateAndNormalizeNote(note, &clean);
  if (valid_status != NotesStatus::kOk) {
    res.status = valid_status;
    return res;
  }

  if (clean.id.empty()) {
    clean.id = GenerateNoteId(now_ms);
  }
  if (!IsValidNoteId(clean.id)) {
    res.status = NotesStatus::kInvalidId;
    return res;
  }

  auto existing =
      std::find_if(notes_.begin(), notes_.end(),
                   [&](const NoteEntry& e) { return e.id == clean.id; });
  if (existing == notes_.end() && notes_.size() >= kMaxNotes) {
    res.status = NotesStatus::kCapacityExceeded;
    return res;
  }

  if (existing != notes_.end()) {
    if (clean.created_at_ms == 0) {
      clean.created_at_ms = existing->created_at_ms;
    }
    if (clean.updated_at_ms == 0) {
      clean.updated_at_ms =
          now_ms > 0 ? now_ms : std::max<int64_t>(existing->updated_at_ms, 1);
    }
  } else {
    if (clean.created_at_ms == 0) {
      clean.created_at_ms = now_ms;
    }
    if (clean.updated_at_ms == 0) {
      clean.updated_at_ms =
          now_ms > 0 ? now_ms : clean.created_at_ms;
    }
  }

  std::vector<NoteEntry> candidate = notes_;
  if (existing != notes_.end()) {
    const size_t idx = static_cast<size_t>(existing - notes_.begin());
    candidate[idx] = clean;
  } else {
    candidate.push_back(clean);
  }

  if (SerializeNotesList(candidate).size() > kMaxNotesFileBytes) {
    res.status = NotesStatus::kStoreSizeLimitExceeded;
    return res;
  }

  notes_ = std::move(candidate);
  res.status = NotesStatus::kOk;
  res.note_id = clean.id;
  return res;
}

NotesStatus NotesStore::InsertParsedNoteForLoader(NoteEntry note) {
  NoteEntry clean;
  const NotesStatus valid_status = ValidateAndNormalizeNote(note, &clean);
  if (valid_status != NotesStatus::kOk) {
    return valid_status;
  }
  if (!IsValidNoteId(clean.id)) {
    return NotesStatus::kInvalidId;
  }
  if (FindNoteById(clean.id).has_value()) {
    return NotesStatus::kInvalidId;
  }
  if (notes_.size() >= kMaxNotes) {
    return NotesStatus::kCapacityExceeded;
  }
  notes_.push_back(std::move(clean));
  return NotesStatus::kOk;
}

NotesStatus NotesStore::DeleteNote(std::string_view note_id) {
  if (is_off_the_record_) {
    return NotesStatus::kOffTheRecordRefused;
  }
  if (!can_safely_overwrite_) {
    return load_error_read_only_ ? NotesStatus::kReadOnlyLoadError
                                 : NotesStatus::kReadOnlyNewerSchema;
  }
  auto it = std::find_if(notes_.begin(), notes_.end(),
                         [&](const NoteEntry& e) { return e.id == note_id; });
  if (it == notes_.end()) {
    return NotesStatus::kNotFound;
  }
  notes_.erase(it);
  return NotesStatus::kOk;
}

std::optional<NoteEntry> NotesStore::FindNoteById(
    std::string_view note_id) const {
  auto it = std::find_if(notes_.begin(), notes_.end(),
                         [&](const NoteEntry& e) { return e.id == note_id; });
  if (it == notes_.end()) {
    return std::nullopt;
  }
  return *it;
}

std::vector<NoteEntry> NotesStore::FindNotesForUrl(std::string_view raw_url,
                                                   UrlMatchMode mode) const {
  const CanonicalNoteUrl canon = CanonicalizeNoteUrl(raw_url);
  if (!canon.ok) {
    return {};
  }

  std::vector<NoteEntry> exact_page;
  std::vector<NoteEntry> origin_notes;
  std::vector<NoteEntry> same_origin_pages;

  for (const NoteEntry& note : notes_) {
    if (note.scope == NoteScope::kPage && note.url == canon.url) {
      exact_page.push_back(note);
    } else if (mode != UrlMatchMode::kExactPageOnly &&
               note.scope == NoteScope::kOrigin &&
               note.origin == canon.origin) {
      origin_notes.push_back(note);
    } else if (mode == UrlMatchMode::kSameOriginAll &&
               note.scope == NoteScope::kPage &&
               note.origin == canon.origin) {
      same_origin_pages.push_back(note);
    }
  }

  std::sort(exact_page.begin(), exact_page.end(), NoteSortLess);
  std::sort(origin_notes.begin(), origin_notes.end(), NoteSortLess);
  std::sort(same_origin_pages.begin(), same_origin_pages.end(), NoteSortLess);

  std::vector<NoteEntry> out;
  out.reserve(exact_page.size() + origin_notes.size() +
              same_origin_pages.size());
  for (NoteEntry& e : exact_page) {
    out.push_back(std::move(e));
  }
  for (NoteEntry& e : origin_notes) {
    out.push_back(std::move(e));
  }
  for (NoteEntry& e : same_origin_pages) {
    out.push_back(std::move(e));
  }
  return out;
}

std::vector<NoteEntry> NotesStore::ListAllNotes(bool general_only) const {
  std::vector<NoteEntry> out;
  out.reserve(notes_.size());
  for (const NoteEntry& n : notes_) {
    if (general_only && n.scope != NoteScope::kGeneral) {
      continue;
    }
    out.push_back(n);
  }
  std::sort(out.begin(), out.end(), NoteSortLess);
  return out;
}

std::vector<NoteEntry> NotesStore::SearchNotes(std::string_view query,
                                               size_t max_results) const {
  if (max_results == 0u) {
    return {};
  }
  const std::string_view trimmed = TrimAscii(query);
  if (trimmed.empty()) {
    std::vector<NoteEntry> all = ListAllNotes(false);
    if (all.size() > max_results) {
      all.resize(max_results);
    }
    return all;
  }

  // Split query into lowercase tokens (linear scan, zero regexes).
  std::vector<std::string> tokens;
  size_t i = 0u;
  while (i < trimmed.size() && tokens.size() < 16u) {
    while (i < trimmed.size() && IsAsciiSpace(trimmed[i])) {
      ++i;
    }
    const size_t start = i;
    while (i < trimmed.size() && !IsAsciiSpace(trimmed[i])) {
      ++i;
    }
    if (i > start) {
      tokens.push_back(ToLowerAscii(trimmed.substr(start, i - start)));
    }
  }

  std::vector<NoteEntry> matches;
  for (const NoteEntry& note : ListAllNotes(false)) {
    const std::string title_low = ToLowerAscii(note.title);
    const std::string body_low = ToLowerAscii(note.body);
    const std::string url_low = ToLowerAscii(note.url);
    const std::string origin_low = ToLowerAscii(note.origin);

    bool all_found = true;
    for (const std::string& tok : tokens) {
      if (title_low.find(tok) == std::string::npos &&
          body_low.find(tok) == std::string::npos &&
          url_low.find(tok) == std::string::npos &&
          origin_low.find(tok) == std::string::npos) {
        all_found = false;
        break;
      }
    }
    if (all_found) {
      matches.push_back(note);
      if (matches.size() >= max_results) {
        break;
      }
    }
  }
  return matches;
}

std::string SerializeNotesStore(const NotesStore& store) {
  return SerializeNotesList(store.raw_notes());
}

NotesParseResult ParseNotesJson(std::string_view json) {
  NotesParseResult result;
  if (json.empty() || json.size() > kMaxNotesFileBytes) {
    result.status = NotesParseStatus::kCorrupt;
    return result;
  }

  JsonReader reader(json);
  JsonValue root;
  if (!reader.ParseDocument(&root) || root.type != JsonValue::Type::kObject) {
    result.status = NotesParseStatus::kCorrupt;
    return result;
  }

  const JsonValue* ver_val = root.Find("schema_version");
  const std::optional<uint64_t> ver =
      ver_val ? ver_val->AsUint64() : std::nullopt;
  if (!ver || *ver == 0u) {
    result.status = NotesParseStatus::kCorrupt;
    return result;
  }
  result.parsed_schema_version = *ver;
  const bool newer_schema = *ver > kNotesSchemaVersion;
  if (newer_schema) {
    result.store.set_can_safely_overwrite(false);
  }

  const JsonValue* notes_val = root.Find("notes");
  if (!notes_val || notes_val->type != JsonValue::Type::kArray) {
    result.status = newer_schema ? NotesParseStatus::kNewerSchemaVersion
                                 : NotesParseStatus::kCorrupt;
    return result;
  }

  for (const JsonValue& item : notes_val->array_val) {
    if (item.type != JsonValue::Type::kObject) {
      ++result.dropped_entries;
      continue;
    }

    NoteEntry entry;
    std::string scope_str = "page";
    if (!ReadStringField(item, "id", &entry.id)) {
      ++result.dropped_entries;
      continue;
    }
    if (item.Find("scope")) {
      if (!ReadStringField(item, "scope", &scope_str)) {
        ++result.dropped_entries;
        continue;
      }
    }
    const std::optional<NoteScope> parsed_scope = ParseScopeString(scope_str);
    if (!parsed_scope.has_value()) {
      ++result.dropped_entries;
      continue;
    }
    entry.scope = *parsed_scope;

    ReadStringField(item, "url", &entry.url);
    ReadStringField(item, "origin", &entry.origin);
    ReadStringField(item, "title", &entry.title);
    ReadStringField(item, "body", &entry.body);
    ReadInt64Field(item, "created_at_ms", &entry.created_at_ms);
    ReadInt64Field(item, "updated_at_ms", &entry.updated_at_ms);
    ReadBoolField(item, "pinned", &entry.pinned);

    if (result.store.InsertParsedNoteForLoader(std::move(entry)) !=
        NotesStatus::kOk) {
      ++result.dropped_entries;
      continue;
    }
  }

  if (SerializeNotesStore(result.store).size() > kMaxNotesFileBytes) {
    result.status = NotesParseStatus::kCorrupt;
    result.store = NotesStore();
    if (newer_schema) {
      result.status = NotesParseStatus::kNewerSchemaVersion;
      result.store.set_can_safely_overwrite(false);
    }
    return result;
  }

  if (newer_schema) {
    result.status = NotesParseStatus::kNewerSchemaVersion;
  } else if (result.dropped_entries > 0u) {
    result.status = NotesParseStatus::kRecoveredPartial;
  } else {
    result.status = NotesParseStatus::kOk;
  }
  return result;
}

NotesIoStatus SaveNotesFile(std::string_view file_path_utf8,
                            const NotesStore& store,
                            const NotesSaveOptions& options) {
  if (options.is_off_the_record || store.is_off_the_record()) {
    return NotesIoStatus::kOffTheRecordRefused;
  }
  if (!options.can_safely_overwrite || !store.can_safely_overwrite()) {
    return store.load_error_read_only() ? NotesIoStatus::kIoError
                                        : NotesIoStatus::kNewerSchemaVersion;
  }
  if (file_path_utf8.empty()) {
    return NotesIoStatus::kIoError;
  }

  const std::string payload = SerializeNotesStore(store);
  if (payload.size() > kMaxNotesFileBytes) {
    return NotesIoStatus::kStoreSizeLimitExceeded;
  }
  return WriteAtomically(Utf8ToPath(file_path_utf8), payload)
             ? NotesIoStatus::kOk
             : NotesIoStatus::kIoError;
}

NotesLoadResult LoadNotesFile(std::string_view file_path_utf8,
                              const NotesLoadOptions& options) {
  NotesLoadResult out;
  out.store.set_off_the_record(options.is_off_the_record);
  if (options.is_off_the_record) {
    out.store.set_can_safely_overwrite(false);
  }

  auto fail_io = [&]() -> NotesLoadResult {
    out.status = NotesIoStatus::kIoError;
    out.store.set_load_error_read_only(true);
    return out;
  };

  if (file_path_utf8.empty()) {
    return fail_io();
  }

  const std::filesystem::path path = Utf8ToPath(file_path_utf8);
  std::error_code ec;
  if (!std::filesystem::exists(path, ec)) {
    if (ec) {
      return fail_io();
    }
    out.status = NotesIoStatus::kNotFound;
    return out;
  }
  if (IsSymlinkPath(path)) {
    return fail_io();
  }
  if (!std::filesystem::is_regular_file(path, ec) || ec) {
    return fail_io();
  }

  const uintmax_t size = std::filesystem::file_size(path, ec);
  if (ec) {
    return fail_io();
  }
  if (size > kMaxNotesFileBytes) {
    out.status = NotesIoStatus::kCorrupt;
    if (!options.is_off_the_record && options.quarantine_corrupt_file) {
      if (!QuarantineCorruptFile(path, &out.backup_path)) {
        out.store.set_load_error_read_only(true);
      }
    }
    return out;
  }

  std::ifstream in(path, std::ios::binary);
  if (!in.is_open()) {
    return fail_io();
  }
  std::string payload(static_cast<size_t>(size), '\0');
  if (size > 0u) {
    in.read(payload.data(), static_cast<std::streamsize>(size));
    if (!in) {
      return fail_io();
    }
  }

  NotesParseResult parsed = ParseNotesJson(payload);
  out.store = std::move(parsed.store);
  out.store.set_off_the_record(options.is_off_the_record);
  if (options.is_off_the_record) {
    out.store.set_can_safely_overwrite(false);
  }
  out.parsed_schema_version = parsed.parsed_schema_version;
  out.dropped_entries = parsed.dropped_entries;

  switch (parsed.status) {
    case NotesParseStatus::kOk:
      out.status = NotesIoStatus::kOk;
      break;
    case NotesParseStatus::kRecoveredPartial:
      out.status = NotesIoStatus::kRecoveredPartial;
      if (!options.is_off_the_record && options.quarantine_corrupt_file) {
        if (!QuarantineCorruptFile(path, &out.backup_path)) {
          out.store.set_load_error_read_only(true);
        }
      }
      break;
    case NotesParseStatus::kNewerSchemaVersion:
      out.status = NotesIoStatus::kNewerSchemaVersion;
      out.store.set_can_safely_overwrite(false);
      break;
    case NotesParseStatus::kCorrupt:
      out.status = NotesIoStatus::kCorrupt;
      if (!options.is_off_the_record && options.quarantine_corrupt_file) {
        if (!QuarantineCorruptFile(path, &out.backup_path)) {
          out.store.set_load_error_read_only(true);
        }
      }
      break;
  }
  return out;
}

}  // namespace boring::notes
