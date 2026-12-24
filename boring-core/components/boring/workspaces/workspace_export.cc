// Copyright 2026 boring. BSD style license.

#include "components/boring/workspaces/workspace_export.h"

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

namespace boring::workspaces {

namespace {

constexpr size_t kMaxJsonContainers = 8192u;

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

bool EqualsIgnoreCaseAscii(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) {
    return false;
  }
  for (size_t i = 0u; i < a.size(); ++i) {
    if (ToLowerAsciiChar(a[i]) != ToLowerAsciiChar(b[i])) {
      return false;
    }
  }
  return true;
}

bool StartsWithIgnoreCaseAscii(std::string_view s, std::string_view prefix) {
  if (s.size() < prefix.size()) {
    return false;
  }
  return EqualsIgnoreCaseAscii(s.substr(0u, prefix.size()), prefix);
}

bool IsAsciiSpace(char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

bool IsAsciiDigit(char c) {
  return c >= '0' && c <= '9';
}

bool IsHexDigit(char c) {
  return IsAsciiDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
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

std::string TruncateUtf8Safe(std::string_view text, size_t max_bytes) {
  if (text.size() <= max_bytes) {
    return std::string(text);
  }
  size_t cut = max_bytes;
  while (cut > 0u &&
         (static_cast<unsigned char>(text[cut]) & 0xC0u) == 0x80u) {
    --cut;
  }
  return std::string(text.substr(0u, cut));
}

std::string SanitizeSingleLine(std::string_view raw, size_t max_bytes) {
  std::string out;
  out.reserve(std::min(raw.size(), max_bytes));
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
    if (out.size() >= max_bytes + 4u) {
      break;
    }
  }
  while (!out.empty() && out.back() == ' ') {
    out.pop_back();
  }
  return TruncateUtf8Safe(out, max_bytes);
}

std::string SanitizeMetaToken(std::string_view raw,
                              std::string_view fallback) {
  std::string out;
  for (char c : raw) {
    const char low = ToLowerAsciiChar(c);
    if ((low >= 'a' && low <= 'z') || (low >= '0' && low <= '9') ||
        low == '-' || low == '_') {
      out.push_back(low);
      if (out.size() >= kMaxExportedMetaBytes) {
        break;
      }
    }
  }
  return out.empty() ? std::string(fallback) : out;
}

std::string SanitizeWorkspaceId(std::string_view raw, size_t fallback_index) {
  std::string out = SanitizeMetaToken(raw, "");
  if (!out.empty()) {
    return out;
  }
  return "ws_" + std::to_string(fallback_index + 1u);
}

std::string AllocateUniqueWorkspaceId(std::string_view raw,
                                      size_t fallback_index,
                                      std::set<std::string>* seen_ids) {
  std::string candidate = SanitizeWorkspaceId(raw, fallback_index);
  if (seen_ids->insert(candidate).second) {
    return candidate;
  }
  for (size_t suffix = 1u;; ++suffix) {
    std::string fallback =
        "ws_" + std::to_string(fallback_index + 1u) + "_" +
        std::to_string(suffix);
    if (seen_ids->insert(fallback).second) {
      return fallback;
    }
  }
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

std::string FallbackTitleFromUrl(std::string_view url) {
  const size_t sep = url.find("://");
  std::string_view s = sep == std::string_view::npos ? url : url.substr(sep + 3u);
  const size_t end = s.find_first_of("/?#");
  if (end != std::string_view::npos) {
    s = s.substr(0u, end);
  }
  return SanitizeSingleLine(s.empty() ? url : s, kMaxExportedTitleBytes);
}

// Sanitizes a bundle before exporting so exported output always obeys bounds
// and never leaks credentials or non-HTTP(S) schemes.
WorkspaceExportBundle NormalizeBundleForExport(
    const WorkspaceExportBundle& input) {
  WorkspaceExportBundle out;
  out.schema_version = kWorkspaceExportSchemaVersion;
  out.exported_at_ms = input.exported_at_ms;

  std::set<std::string> seen_ids;
  for (size_t i = 0u;
       i < input.workspaces.size() && out.workspaces.size() < kMaxImportedWorkspaces;
       ++i) {
    const ExportedWorkspace& src = input.workspaces[i];
    ExportedWorkspace ws;
    ws.id = AllocateUniqueWorkspaceId(src.id, out.workspaces.size(), &seen_ids);
    ws.name = SanitizeSingleLine(src.name, kMaxExportedNameBytes);
    if (ws.name.empty()) {
      ws.name = "Workspace " + std::to_string(out.workspaces.size() + 1u);
    }
    ws.icon_id = SanitizeMetaToken(src.icon_id, "home");
    ws.accent_id = SanitizeMetaToken(src.accent_id, "indigo");
    ws.is_default = src.is_default;

    std::set<std::string> seen_urls;
    for (const ExportedTab& tab : src.tabs) {
      if (ws.tabs.size() >= kMaxImportedTabsPerWorkspace) {
        break;
      }
      const std::string clean_url = SanitizeExportUrl(tab.url);
      if (clean_url.empty()) {
        continue;
      }
      if (!seen_urls.insert(clean_url).second) {
        continue;
      }
      ExportedTab clean_tab;
      clean_tab.url = clean_url;
      clean_tab.title = SanitizeSingleLine(tab.title, kMaxExportedTitleBytes);
      if (clean_tab.title.empty()) {
        clean_tab.title = FallbackTitleFromUrl(clean_url);
      }
      clean_tab.pinned = tab.pinned;
      clean_tab.group_title =
          SanitizeSingleLine(tab.group_title, kMaxExportedNameBytes);
      ws.tabs.push_back(std::move(clean_tab));
    }
    out.workspaces.push_back(std::move(ws));
  }
  return out;
}

// --- Markdown escaping / unescaping ---------------------------------------

std::string EscapeMarkdownLinkLabel(std::string_view text) {
  std::string out;
  out.reserve(text.size() + 8u);
  for (char c : text) {
    if (c == '\\' || c == '[' || c == ']') {
      out.push_back('\\');
    }
    out.push_back(c);
  }
  return out;
}

std::string EscapeMarkdownLinkUrl(std::string_view url) {
  std::string out;
  out.reserve(url.size() + 8u);
  for (char c : url) {
    if (c == '(') {
      out.append("%28");
    } else if (c == ')') {
      out.append("%29");
    } else if (c == ' ') {
      out.append("%20");
    } else {
      out.push_back(c);
    }
  }
  return out;
}

std::string UnescapeMarkdownText(std::string_view text) {
  std::string out;
  out.reserve(text.size());
  for (size_t i = 0u; i < text.size(); ++i) {
    if (text[i] == '\\' && i + 1u < text.size()) {
      const char next = text[i + 1u];
      if (next == '\\' || next == '[' || next == ']' || next == '(' ||
          next == ')') {
        out.push_back(next);
        ++i;
        continue;
      }
    }
    out.push_back(text[i]);
  }
  return out;
}

// --- HTML entity decoder (single-pass, zero double-decoding) --------------

void AppendUtf8CodePoint(uint32_t cp, std::string* out) {
  if (cp == 0u || cp > 0x10FFFFu || (cp >= 0xD800u && cp <= 0xDFFFu)) {
    return;
  }
  if (cp <= 0x7Fu) {
    out->push_back(static_cast<char>(cp));
  } else if (cp <= 0x7FFu) {
    out->push_back(static_cast<char>(0xC0u | ((cp >> 6) & 0x1Fu)));
    out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
  } else if (cp <= 0xFFFFu) {
    out->push_back(static_cast<char>(0xE0u | ((cp >> 12) & 0x0Fu)));
    out->push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
    out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
  } else {
    out->push_back(static_cast<char>(0xF0u | ((cp >> 18) & 0x07u)));
    out->push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
    out->push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
    out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
  }
}

std::string DecodeHtmlEntitiesOnce(std::string_view input,
                                   size_t max_bytes = 0u) {
  std::string out;
  out.reserve(max_bytes > 0u ? std::min(input.size(), max_bytes)
                             : input.size());
  for (size_t i = 0u; i < input.size(); ++i) {
    if (max_bytes > 0u && out.size() >= max_bytes) {
      break;
    }
    if (input[i] != '&') {
      out.push_back(input[i]);
      continue;
    }
    const size_t semi = input.find(';', i + 1u);
    if (semi == std::string_view::npos || semi - i > 12u) {
      out.push_back('&');
      continue;
    }
    const std::string_view entity = input.substr(i + 1u, semi - i - 1u);
    if (entity == "amp") {
      out.push_back('&');
      i = semi;
    } else if (entity == "lt") {
      out.push_back('<');
      i = semi;
    } else if (entity == "gt") {
      out.push_back('>');
      i = semi;
    } else if (entity == "quot") {
      out.push_back('"');
      i = semi;
    } else if (entity == "apos") {
      out.push_back('\'');
      i = semi;
    } else if (entity == "nbsp") {
      out.push_back(' ');
      i = semi;
    } else if (entity.size() >= 2u && entity[0] == '#') {
      uint32_t cp = 0u;
      bool parsed = false;
      if (entity[1] == 'x' || entity[1] == 'X') {
        if (entity.size() >= 3u && entity.size() <= 8u) {
          parsed = true;
          for (size_t k = 2u; k < entity.size(); ++k) {
            const char h = entity[k];
            uint32_t d = 0u;
            if (h >= '0' && h <= '9') {
              d = static_cast<uint32_t>(h - '0');
            } else if (h >= 'a' && h <= 'f') {
              d = static_cast<uint32_t>(h - 'a' + 10);
            } else if (h >= 'A' && h <= 'F') {
              d = static_cast<uint32_t>(h - 'A' + 10);
            } else {
              parsed = false;
              break;
            }
            cp = (cp << 4) | d;
          }
        }
      } else if (entity.size() <= 8u) {
        parsed = true;
        for (size_t k = 1u; k < entity.size(); ++k) {
          if (!IsAsciiDigit(entity[k])) {
            parsed = false;
            break;
          }
          cp = cp * 10u + static_cast<uint32_t>(entity[k] - '0');
        }
      }
      if (parsed) {
        AppendUtf8CodePoint(cp, &out);
        i = semi;
      } else {
        out.push_back('&');
      }
    } else {
      out.push_back('&');
    }
  }
  return max_bytes > 0u ? TruncateUtf8Safe(out, max_bytes) : out;
}

// --- JSON encoder & bounded reader ----------------------------------------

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
    while (pos_ < input_.size() && IsAsciiSpace(input_[pos_])) {
      ++pos_;
    }
  }

  bool ParseValue(JsonValue* out, size_t depth) {
    if (depth > kMaxWorkspaceExportJsonDepth || pos_ >= input_.size()) {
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
            AppendUtf8CodePoint(cp, out);
          } else if (u1 >= 0xDC00u && u1 <= 0xDFFFu) {
            return false;
          } else {
            AppendUtf8CodePoint(u1, out);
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
  const std::optional<int64_t> parsed = v->AsInt64();
  if (!parsed.has_value()) {
    return false;
  }
  *out = *parsed;
  return true;
}

// --- HTML tag attribute extractor (linear, zero regex) --------------------

std::string ExtractHtmlAttr(std::string_view tag_attrs,
                            std::string_view attr_name) {
  size_t pos = 0u;
  while (pos < tag_attrs.size()) {
    while (pos < tag_attrs.size() && IsAsciiSpace(tag_attrs[pos])) {
      ++pos;
    }
    if (pos >= tag_attrs.size() || tag_attrs[pos] == '>') {
      break;
    }
    const size_t name_start = pos;
    while (pos < tag_attrs.size() && !IsAsciiSpace(tag_attrs[pos]) &&
           tag_attrs[pos] != '=' && tag_attrs[pos] != '>') {
      ++pos;
    }
    const std::string_view name = tag_attrs.substr(name_start, pos - name_start);
    while (pos < tag_attrs.size() && IsAsciiSpace(tag_attrs[pos])) {
      ++pos;
    }
    std::string_view value;
    if (pos < tag_attrs.size() && tag_attrs[pos] == '=') {
      ++pos;
      while (pos < tag_attrs.size() && IsAsciiSpace(tag_attrs[pos])) {
        ++pos;
      }
      if (pos < tag_attrs.size() &&
          (tag_attrs[pos] == '"' || tag_attrs[pos] == '\'')) {
        const char quote = tag_attrs[pos++];
        const size_t val_start = pos;
        while (pos < tag_attrs.size() && tag_attrs[pos] != quote) {
          ++pos;
        }
        value = tag_attrs.substr(val_start, pos - val_start);
        if (pos < tag_attrs.size() && tag_attrs[pos] == quote) {
          ++pos;
        }
      } else {
        const size_t val_start = pos;
        while (pos < tag_attrs.size() && !IsAsciiSpace(tag_attrs[pos]) &&
               tag_attrs[pos] != '>') {
          ++pos;
        }
        value = tag_attrs.substr(val_start, pos - val_start);
      }
    } else if (pos == name_start) {
      ++pos;
      continue;
    }
    if (!name.empty() && EqualsIgnoreCaseAscii(name, attr_name)) {
      return DecodeHtmlEntitiesOnce(value, kMaxExportedUrlBytes);
    }
  }
  return {};
}

// --- Markdown workspace heading metadata parser ---------------------------

void ParseMarkdownWorkspaceHeading(std::string_view heading_raw,
                                   ExportedWorkspace* ws) {
  std::string_view text = TrimAscii(heading_raw);
  // Check for optional trailing metadata block: [icon:foo accent:bar default]
  if (!text.empty() && text.back() == ']') {
    const size_t open = text.rfind(" [");
    if (open != std::string_view::npos) {
      const std::string_view meta =
          text.substr(open + 2u, text.size() - open - 3u);
      bool recognized = false;
      size_t i = 0u;
      while (i < meta.size()) {
        while (i < meta.size() && IsAsciiSpace(meta[i])) {
          ++i;
        }
        const size_t start = i;
        while (i < meta.size() && !IsAsciiSpace(meta[i])) {
          ++i;
        }
        const std::string_view tok = meta.substr(start, i - start);
        if (tok.starts_with("icon:")) {
          ws->icon_id = SanitizeMetaToken(tok.substr(5u), "home");
          recognized = true;
        } else if (tok.starts_with("accent:")) {
          ws->accent_id = SanitizeMetaToken(tok.substr(7u), "indigo");
          recognized = true;
        } else if (tok == "default") {
          ws->is_default = true;
          recognized = true;
        }
      }
      if (recognized) {
        text = TrimAscii(text.substr(0u, open));
      }
    }
  }
  ws->name = SanitizeSingleLine(text, kMaxExportedNameBytes);
}

// Parses a Markdown link `[title](url)` linearly without regexes.
bool ParseMarkdownLink(std::string_view line,
                       std::string* title_out,
                       std::string* url_out) {
  const size_t open_br = line.find('[');
  if (open_br == std::string_view::npos) {
    return false;
  }
  size_t i = open_br + 1u;
  size_t close_br = std::string_view::npos;
  while (i < line.size()) {
    if (line[i] == '\\' && i + 1u < line.size()) {
      i += 2u;
      continue;
    }
    if (line[i] == ']') {
      close_br = i;
      break;
    }
    ++i;
  }
  if (close_br == std::string_view::npos || close_br + 1u >= line.size() ||
      line[close_br + 1u] != '(') {
    return false;
  }
  const size_t url_start = close_br + 2u;
  size_t j = url_start;
  int paren_depth = 0;
  size_t close_paren = std::string_view::npos;
  while (j < line.size()) {
    if (line[j] == '\\' && j + 1u < line.size()) {
      j += 2u;
      continue;
    }
    if (line[j] == '(') {
      ++paren_depth;
    } else if (line[j] == ')') {
      if (paren_depth == 0) {
        close_paren = j;
        break;
      }
      --paren_depth;
    }
    ++j;
  }
  if (close_paren == std::string_view::npos) {
    return false;
  }
  *title_out = UnescapeMarkdownText(
      line.substr(open_br + 1u, close_br - open_br - 1u));
  *url_out = UnescapeMarkdownText(
      TrimAscii(line.substr(url_start, close_paren - url_start)));
  return true;
}

// --- Filesystem helpers (atomic replace + symlink refusal) ----------------

std::filesystem::path Utf8ToPath(std::string_view utf8) {
  return std::filesystem::path(
      std::u8string_view(reinterpret_cast<const char8_t*>(utf8.data()),
                         utf8.size()));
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

bool IsReservedWindowsDeviceStem(std::string_view stem_lower) {
  static constexpr std::string_view kReserved[] = {
      "con",  "prn",  "aux",  "nul",  "com1", "com2", "com3", "com4",
      "com5", "com6", "com7", "com8", "com9", "lpt1", "lpt2", "lpt3",
      "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
  };
  for (std::string_view r : kReserved) {
    if (stem_lower == r) {
      return true;
    }
  }
  return false;
}

void FinalizeImportStatus(WorkspaceImportResult* res) {
  if (res->bundle.workspaces.empty()) {
    const bool had_skips = res->skipped_invalid_urls > 0u ||
                           res->skipped_duplicates > 0u ||
                           res->skipped_over_limit > 0u ||
                           res->skipped_malformed > 0u;
    res->status = had_skips ? WorkspaceImportStatus::kMalformedInput
                            : WorkspaceImportStatus::kEmpty;
    return;
  }
  const bool had_skips = res->skipped_invalid_urls > 0u ||
                         res->skipped_duplicates > 0u ||
                         res->skipped_over_limit > 0u ||
                         res->skipped_malformed > 0u;
  res->status =
      had_skips ? WorkspaceImportStatus::kPartial : WorkspaceImportStatus::kOk;
}

}  // namespace

ExportedTab::ExportedTab() = default;
ExportedTab::ExportedTab(const ExportedTab&) = default;
ExportedTab& ExportedTab::operator=(const ExportedTab&) = default;
ExportedTab::ExportedTab(ExportedTab&&) noexcept = default;
ExportedTab& ExportedTab::operator=(ExportedTab&&) noexcept = default;
ExportedTab::~ExportedTab() = default;

ExportedWorkspace::ExportedWorkspace() = default;
ExportedWorkspace::ExportedWorkspace(const ExportedWorkspace&) = default;
ExportedWorkspace& ExportedWorkspace::operator=(const ExportedWorkspace&) =
    default;
ExportedWorkspace::ExportedWorkspace(ExportedWorkspace&&) noexcept = default;
ExportedWorkspace& ExportedWorkspace::operator=(ExportedWorkspace&&) noexcept =
    default;
ExportedWorkspace::~ExportedWorkspace() = default;

WorkspaceExportBundle::WorkspaceExportBundle() = default;
WorkspaceExportBundle::WorkspaceExportBundle(const WorkspaceExportBundle&) =
    default;
WorkspaceExportBundle& WorkspaceExportBundle::operator=(
    const WorkspaceExportBundle&) = default;
WorkspaceExportBundle::WorkspaceExportBundle(
    WorkspaceExportBundle&&) noexcept = default;
WorkspaceExportBundle& WorkspaceExportBundle::operator=(
    WorkspaceExportBundle&&) noexcept = default;
WorkspaceExportBundle::~WorkspaceExportBundle() = default;

WorkspaceImportResult::WorkspaceImportResult() = default;
WorkspaceImportResult::WorkspaceImportResult(const WorkspaceImportResult&) =
    default;
WorkspaceImportResult& WorkspaceImportResult::operator=(
    const WorkspaceImportResult&) = default;
WorkspaceImportResult::WorkspaceImportResult(
    WorkspaceImportResult&&) noexcept = default;
WorkspaceImportResult& WorkspaceImportResult::operator=(
    WorkspaceImportResult&&) noexcept = default;
WorkspaceImportResult::~WorkspaceImportResult() = default;

std::string SanitizeExportUrl(std::string_view raw_url) {
  const std::string_view trimmed = TrimAscii(raw_url);
  if (trimmed.empty() || trimmed.size() > kMaxExportedUrlBytes) {
    return {};
  }
  for (unsigned char c : trimmed) {
    if (c <= 0x20u || c == 0x7Fu) {
      return {};
    }
  }

  const size_t scheme_sep = trimmed.find("://");
  if (scheme_sep == std::string_view::npos || scheme_sep == 0u) {
    return {};
  }
  const std::string scheme = ToLowerAscii(trimmed.substr(0u, scheme_sep));
  if (scheme != "http" && scheme != "https") {
    return {};
  }

  const std::string_view rest = trimmed.substr(scheme_sep + 3u);
  if (rest.empty()) {
    return {};
  }

  const size_t path_pos = rest.find_first_of("/?#");
  const std::string_view authority =
      path_pos == std::string_view::npos ? rest : rest.substr(0u, path_pos);
  const std::string_view suffix =
      path_pos == std::string_view::npos ? std::string_view()
                                         : rest.substr(path_pos);

  if (authority.empty() || authority.find('\\') != std::string_view::npos) {
    return {};
  }

  // Strip embedded userinfo (user:pass@) so credentials are never exported or
  // imported.
  std::string_view hostport = authority;
  const size_t at_pos = hostport.rfind('@');
  if (at_pos != std::string_view::npos) {
    hostport = hostport.substr(at_pos + 1u);
  }
  if (hostport.empty()) {
    return {};
  }

  std::string_view host_raw;
  std::string_view port_raw;
  bool has_port_colon = false;
  if (hostport.front() == '[') {
    const size_t close = hostport.find(']');
    if (close == std::string_view::npos) {
      return {};
    }
    host_raw = hostport.substr(0u, close + 1u);
    if (close + 1u < hostport.size()) {
      if (hostport[close + 1u] != ':') {
        return {};
      }
      has_port_colon = true;
      port_raw = hostport.substr(close + 2u);
    }
  } else {
    const size_t colon = hostport.rfind(':');
    if (colon != std::string_view::npos) {
      if (hostport.find(':') != colon) {
        return {};
      }
      has_port_colon = true;
      host_raw = hostport.substr(0u, colon);
      port_raw = hostport.substr(colon + 1u);
    } else {
      host_raw = hostport;
    }
  }

  if (HasInvalidHostChar(host_raw)) {
    return {};
  }

  if (has_port_colon && port_raw.empty()) {
    return {};
  }

  uint32_t port = 0u;
  if (!port_raw.empty()) {
    if (port_raw.size() > 5u) {
      return {};
    }
    for (char c : port_raw) {
      if (!IsAsciiDigit(c)) {
        return {};
      }
    }
    const auto parsed = std::from_chars(
        port_raw.data(), port_raw.data() + port_raw.size(), port);
    if (parsed.ec != std::errc{} ||
        parsed.ptr != port_raw.data() + port_raw.size() || port == 0u ||
        port > 65535u) {
      return {};
    }
  }

  const bool default_port =
      port == 0u || (scheme == "http" && port == 80u) ||
      (scheme == "https" && port == 443u);

  std::string out = scheme + "://" + ToLowerAscii(host_raw);
  if (!default_port) {
    out.push_back(':');
    out.append(std::to_string(port));
  }
  if (suffix.empty()) {
    out.push_back('/');
  } else if (suffix.front() == '?' || suffix.front() == '#') {
    out.push_back('/');
    out.append(suffix);
  } else {
    out.append(suffix);
  }

  if (out.size() > kMaxExportedUrlBytes) {
    return {};
  }
  return out;
}

std::string EscapeHtmlAttributeAndText(std::string_view text) {
  std::string out;
  out.reserve(text.size() + 16u);
  for (char c : text) {
    switch (c) {
      case '&':
        out.append("&amp;");
        break;
      case '<':
        out.append("&lt;");
        break;
      case '>':
        out.append("&gt;");
        break;
      case '"':
        out.append("&quot;");
        break;
      case '\'':
        out.append("&#39;");
        break;
      default:
        out.push_back(c);
        break;
    }
  }
  return out;
}

std::string SanitizeWorkspaceExportFilename(std::string_view label,
                                            WorkspaceExportFormat format) {
  std::string slug;
  bool prev_dash = false;
  for (unsigned char c : label) {
    if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
      slug.push_back(static_cast<char>(c));
      prev_dash = false;
    } else if (c >= 'A' && c <= 'Z') {
      slug.push_back(static_cast<char>(c - 'A' + 'a'));
      prev_dash = false;
    } else if (!slug.empty() && !prev_dash) {
      slug.push_back('-');
      prev_dash = true;
    }
    if (slug.size() >= 48u) {
      break;
    }
  }
  while (!slug.empty() && slug.back() == '-') {
    slug.pop_back();
  }
  if (slug.empty() || IsReservedWindowsDeviceStem(slug)) {
    slug = "all";
  }

  std::string ext = ".json";
  switch (format) {
    case WorkspaceExportFormat::kMarkdown:
      ext = ".md";
      break;
    case WorkspaceExportFormat::kHtml:
      ext = ".html";
      break;
    case WorkspaceExportFormat::kJson:
      ext = ".json";
      break;
  }
  return "boring-workspaces-" + slug + ext;
}

std::string ExportWorkspacesToMarkdown(const WorkspaceExportBundle& bundle) {
  const WorkspaceExportBundle clean = NormalizeBundleForExport(bundle);
  std::string out;
  out.reserve(256u + clean.workspaces.size() * 256u);
  out.append("# Boring Workspaces Export\n");

  for (const ExportedWorkspace& ws : clean.workspaces) {
    out.append("\n## ");
    out.append(ws.name);
    out.append(" [icon:");
    out.append(ws.icon_id);
    out.append(" accent:");
    out.append(ws.accent_id);
    if (ws.is_default) {
      out.append(" default");
    }
    out.append("]\n");

    std::vector<const ExportedTab*> pinned;
    std::vector<const ExportedTab*> regular;
    for (const ExportedTab& tab : ws.tabs) {
      if (tab.pinned) {
        pinned.push_back(&tab);
      } else {
        regular.push_back(&tab);
      }
    }

    if (!pinned.empty()) {
      out.append("\n### Pinned\n");
      for (const ExportedTab* tab : pinned) {
        out.append("- [");
        out.append(EscapeMarkdownLinkLabel(tab->title));
        out.append("](");
        out.append(EscapeMarkdownLinkUrl(tab->url));
        out.append(")\n");
      }
    }
    if (!regular.empty()) {
      out.append("\n### Tabs\n");
      for (const ExportedTab* tab : regular) {
        out.append("- [");
        out.append(EscapeMarkdownLinkLabel(tab->title));
        out.append("](");
        out.append(EscapeMarkdownLinkUrl(tab->url));
        out.append(")\n");
      }
    }
  }
  return out;
}

std::string ExportWorkspacesToHtml(const WorkspaceExportBundle& bundle) {
  const WorkspaceExportBundle clean = NormalizeBundleForExport(bundle);
  std::string out;
  out.reserve(512u + clean.workspaces.size() * 384u);
  out.append("<!DOCTYPE NETSCAPE-Bookmark-file-1>\n");
  out.append("<!-- This is an automatically generated file. -->\n");
  out.append(
      "<META HTTP-EQUIV=\"Content-Type\" CONTENT=\"text/html; "
      "charset=UTF-8\">\n");
  out.append("<TITLE>Boring Workspaces</TITLE>\n");
  out.append("<H1>Boring Workspaces</H1>\n");
  out.append("<DL><p>\n");

  for (const ExportedWorkspace& ws : clean.workspaces) {
    out.append("  <DT><H3 DATA-BORING-ICON=\"");
    out.append(EscapeHtmlAttributeAndText(ws.icon_id));
    out.append("\" DATA-BORING-ACCENT=\"");
    out.append(EscapeHtmlAttributeAndText(ws.accent_id));
    out.append("\" DATA-BORING-DEFAULT=\"");
    out.append(ws.is_default ? "true" : "false");
    out.append("\">");
    out.append(EscapeHtmlAttributeAndText(ws.name));
    out.append("</H3>\n");
    out.append("  <DL><p>\n");
    for (const ExportedTab& tab : ws.tabs) {
      out.append("    <DT><A HREF=\"");
      out.append(EscapeHtmlAttributeAndText(tab.url));
      out.append("\" DATA-BORING-PINNED=\"");
      out.append(tab.pinned ? "true" : "false");
      if (!tab.group_title.empty()) {
        out.append("\" DATA-BORING-GROUP=\"");
        out.append(EscapeHtmlAttributeAndText(tab.group_title));
      }
      out.append("\">");
      out.append(EscapeHtmlAttributeAndText(tab.title));
      out.append("</A>\n");
    }
    out.append("  </DL><p>\n");
  }

  out.append("</DL><p>\n");
  return out;
}

std::string ExportWorkspacesToJson(const WorkspaceExportBundle& bundle) {
  const WorkspaceExportBundle clean = NormalizeBundleForExport(bundle);
  std::string out;
  out.reserve(256u + clean.workspaces.size() * 320u);

  out.append("{\"schema_version\":");
  out.append(std::to_string(kWorkspaceExportSchemaVersion));
  out.append(",\"exported_at_ms\":");
  out.append(std::to_string(clean.exported_at_ms));
  out.append(",\"workspaces\":[");

  for (size_t i = 0u; i < clean.workspaces.size(); ++i) {
    if (i > 0u) {
      out.push_back(',');
    }
    const ExportedWorkspace& ws = clean.workspaces[i];
    out.append("{\"id\":");
    AppendJsonString(ws.id, &out);
    out.append(",\"name\":");
    AppendJsonString(ws.name, &out);
    out.append(",\"icon_id\":");
    AppendJsonString(ws.icon_id, &out);
    out.append(",\"accent_id\":");
    AppendJsonString(ws.accent_id, &out);
    out.append(",\"is_default\":");
    out.append(ws.is_default ? "true" : "false");
    out.append(",\"tabs\":[");
    for (size_t t = 0u; t < ws.tabs.size(); ++t) {
      if (t > 0u) {
        out.push_back(',');
      }
      const ExportedTab& tab = ws.tabs[t];
      out.append("{\"url\":");
      AppendJsonString(tab.url, &out);
      out.append(",\"title\":");
      AppendJsonString(tab.title, &out);
      out.append(",\"pinned\":");
      out.append(tab.pinned ? "true" : "false");
      out.append(",\"group_title\":");
      AppendJsonString(tab.group_title, &out);
      out.push_back('}');
    }
    out.append("]}");
  }

  out.append("]}\n");
  return out;
}

std::string ExportWorkspaces(const WorkspaceExportBundle& bundle,
                             WorkspaceExportFormat format) {
  switch (format) {
    case WorkspaceExportFormat::kMarkdown:
      return ExportWorkspacesToMarkdown(bundle);
    case WorkspaceExportFormat::kHtml:
      return ExportWorkspacesToHtml(bundle);
    case WorkspaceExportFormat::kJson:
      return ExportWorkspacesToJson(bundle);
  }
  return ExportWorkspacesToJson(bundle);
}

WorkspaceImportResult ImportWorkspaceJson(std::string_view json) {
  WorkspaceImportResult res;
  if (json.size() > kMaxWorkspaceExportInputBytes) {
    res.status = WorkspaceImportStatus::kInputTooLarge;
    return res;
  }
  if (TrimAscii(json).empty()) {
    res.status = WorkspaceImportStatus::kEmpty;
    return res;
  }

  JsonReader reader(json);
  JsonValue root;
  if (!reader.ParseDocument(&root) || root.type != JsonValue::Type::kObject) {
    res.status = WorkspaceImportStatus::kMalformedInput;
    return res;
  }

  const JsonValue* ver_val = root.Find("schema_version");
  const std::optional<uint64_t> ver =
      ver_val ? ver_val->AsUint64() : std::nullopt;
  if (!ver || *ver == 0u) {
    res.status = WorkspaceImportStatus::kMalformedInput;
    return res;
  }
  res.parsed_schema_version = *ver;
  if (*ver > kWorkspaceExportSchemaVersion) {
    res.status = WorkspaceImportStatus::kUnsupportedSchemaVersion;
    return res;
  }

  ReadInt64Field(root, "exported_at_ms", &res.bundle.exported_at_ms);

  const JsonValue* ws_array = root.Find("workspaces");
  if (!ws_array || ws_array->type != JsonValue::Type::kArray) {
    res.status = WorkspaceImportStatus::kMalformedInput;
    return res;
  }

  std::set<std::string> seen_ids;
  for (const JsonValue& ws_val : ws_array->array_val) {
    if (ws_val.type != JsonValue::Type::kObject) {
      ++res.skipped_malformed;
      continue;
    }
    if (res.bundle.workspaces.size() >= kMaxImportedWorkspaces) {
      ++res.skipped_over_limit;
      continue;
    }

    ExportedWorkspace ws;
    std::string raw_id;
    std::string raw_name;
    std::string raw_icon;
    std::string raw_accent;
    ReadStringField(ws_val, "id", &raw_id);
    ReadStringField(ws_val, "name", &raw_name);
    ReadStringField(ws_val, "icon_id", &raw_icon);
    ReadStringField(ws_val, "accent_id", &raw_accent);
    ReadBoolField(ws_val, "is_default", &ws.is_default);

    ws.id = AllocateUniqueWorkspaceId(
        raw_id, res.bundle.workspaces.size(), &seen_ids);
    ws.name = SanitizeSingleLine(raw_name, kMaxExportedNameBytes);
    if (ws.name.empty()) {
      ws.name = "Workspace " + std::to_string(res.bundle.workspaces.size() + 1u);
    }
    ws.icon_id = SanitizeMetaToken(raw_icon, "home");
    ws.accent_id = SanitizeMetaToken(raw_accent, "indigo");

    if (const JsonValue* tabs_val = ws_val.Find("tabs")) {
      if (tabs_val->type != JsonValue::Type::kArray) {
        ++res.skipped_malformed;
      } else {
        std::set<std::string> seen_urls;
        for (const JsonValue& tab_val : tabs_val->array_val) {
          if (tab_val.type != JsonValue::Type::kObject) {
            ++res.skipped_malformed;
            continue;
          }
          if (ws.tabs.size() >= kMaxImportedTabsPerWorkspace) {
            ++res.skipped_over_limit;
            continue;
          }
          std::string raw_url;
          if (!ReadStringField(tab_val, "url", &raw_url)) {
            ++res.skipped_malformed;
            continue;
          }
          const std::string clean_url = SanitizeExportUrl(raw_url);
          if (clean_url.empty()) {
            ++res.skipped_invalid_urls;
            continue;
          }
          if (!seen_urls.insert(clean_url).second) {
            ++res.skipped_duplicates;
            continue;
          }
          ExportedTab tab;
          tab.url = clean_url;
          std::string raw_title;
          ReadStringField(tab_val, "title", &raw_title);
          tab.title = SanitizeSingleLine(raw_title, kMaxExportedTitleBytes);
          if (tab.title.empty()) {
            tab.title = FallbackTitleFromUrl(clean_url);
          }
          ReadBoolField(tab_val, "pinned", &tab.pinned);
          std::string raw_group;
          ReadStringField(tab_val, "group_title", &raw_group);
          tab.group_title =
              SanitizeSingleLine(raw_group, kMaxExportedNameBytes);
          ws.tabs.push_back(std::move(tab));
        }
      }
    }

    res.bundle.workspaces.push_back(std::move(ws));
  }

  FinalizeImportStatus(&res);
  return res;
}

WorkspaceImportResult ImportWorkspaceMarkdown(std::string_view markdown) {
  WorkspaceImportResult res;
  if (markdown.size() > kMaxWorkspaceExportInputBytes) {
    res.status = WorkspaceImportStatus::kInputTooLarge;
    return res;
  }
  if (TrimAscii(markdown).empty()) {
    res.status = WorkspaceImportStatus::kEmpty;
    return res;
  }

  std::vector<std::set<std::string>> seen_urls_per_ws;
  size_t current_ws_index = std::string::npos;
  bool current_ws_over_limit = false;
  bool in_pinned_section = false;

  auto ensure_default_workspace = [&]() -> bool {
    if (current_ws_index != std::string::npos) {
      return true;
    }
    if (res.bundle.workspaces.size() >= kMaxImportedWorkspaces) {
      ++res.skipped_over_limit;
      current_ws_over_limit = true;
      return false;
    }
    ExportedWorkspace ws;
    ws.id = "ws_1";
    ws.name = "Imported Workspace";
    res.bundle.workspaces.push_back(std::move(ws));
    seen_urls_per_ws.emplace_back();
    current_ws_index = 0u;
    return true;
  };

  size_t pos = 0u;
  while (pos < markdown.size()) {
    size_t nl = markdown.find('\n', pos);
    if (nl == std::string_view::npos) {
      nl = markdown.size();
    }
    std::string_view line = markdown.substr(pos, nl - pos);
    pos = nl < markdown.size() ? nl + 1u : nl;

    if (!line.empty() && line.back() == '\r') {
      line.remove_suffix(1u);
    }
    line = TrimAscii(line);
    if (line.empty()) {
      continue;
    }

    if (line.starts_with("## ") && !line.starts_with("###")) {
      in_pinned_section = false;
      if (res.bundle.workspaces.size() >= kMaxImportedWorkspaces) {
        ++res.skipped_over_limit;
        current_ws_over_limit = true;
        continue;
      }
      current_ws_over_limit = false;
      ExportedWorkspace ws;
      ParseMarkdownWorkspaceHeading(line.substr(3u), &ws);
      ws.id = "ws_" + std::to_string(res.bundle.workspaces.size() + 1u);
      if (ws.name.empty()) {
        ws.name =
            "Workspace " + std::to_string(res.bundle.workspaces.size() + 1u);
      }
      res.bundle.workspaces.push_back(std::move(ws));
      seen_urls_per_ws.emplace_back();
      current_ws_index = res.bundle.workspaces.size() - 1u;
      continue;
    }

    if (line.starts_with("### ")) {
      const std::string sub = ToLowerAscii(TrimAscii(line.substr(4u)));
      in_pinned_section = (sub == "pinned" || sub.starts_with("pinned "));
      continue;
    }

    if (line.starts_with("# ")) {
      continue;
    }

    // Strip common list prefixes ("- ", "* ", "+ ", "1. ").
    std::string_view item = line;
    if ((item.starts_with("- ") || item.starts_with("* ") ||
         item.starts_with("+ ")) &&
        item.size() > 2u) {
      item = TrimAscii(item.substr(2u));
    } else {
      size_t d = 0u;
      while (d < item.size() && IsAsciiDigit(item[d])) {
        ++d;
      }
      if (d > 0u && d + 1u < item.size() && item[d] == '.' &&
          item[d + 1u] == ' ') {
        item = TrimAscii(item.substr(d + 2u));
      }
    }

    std::string raw_title;
    std::string raw_url;
    bool has_link = ParseMarkdownLink(item, &raw_title, &raw_url);
    if (!has_link) {
      // Also accept bare URL items on bullet lines (e.g. "- https://...").
      if (item.find("://") != std::string_view::npos ||
          StartsWithIgnoreCaseAscii(item, "javascript:") ||
          StartsWithIgnoreCaseAscii(item, "data:") ||
          StartsWithIgnoreCaseAscii(item, "file:")) {
        raw_url = std::string(item);
        has_link = true;
      }
    }
    if (!has_link) {
      continue;
    }

    if (current_ws_over_limit) {
      ++res.skipped_over_limit;
      continue;
    }
    if (!ensure_default_workspace()) {
      continue;
    }

    ExportedWorkspace& ws = res.bundle.workspaces[current_ws_index];
    if (ws.tabs.size() >= kMaxImportedTabsPerWorkspace) {
      ++res.skipped_over_limit;
      continue;
    }

    const std::string clean_url = SanitizeExportUrl(raw_url);
    if (clean_url.empty()) {
      ++res.skipped_invalid_urls;
      continue;
    }
    if (!seen_urls_per_ws[current_ws_index].insert(clean_url).second) {
      ++res.skipped_duplicates;
      continue;
    }

    ExportedTab tab;
    tab.url = clean_url;
    tab.title = SanitizeSingleLine(raw_title, kMaxExportedTitleBytes);
    if (tab.title.empty()) {
      tab.title = FallbackTitleFromUrl(clean_url);
    }
    tab.pinned = in_pinned_section;
    ws.tabs.push_back(std::move(tab));
  }

  FinalizeImportStatus(&res);
  return res;
}

WorkspaceImportResult ImportWorkspaceHtml(std::string_view html) {
  WorkspaceImportResult res;
  if (html.size() > kMaxWorkspaceExportInputBytes) {
    res.status = WorkspaceImportStatus::kInputTooLarge;
    return res;
  }
  if (TrimAscii(html).empty()) {
    res.status = WorkspaceImportStatus::kEmpty;
    return res;
  }

  std::vector<std::set<std::string>> seen_urls_per_ws;
  size_t current_ws_index = std::string::npos;
  bool current_ws_over_limit = false;

  auto ensure_default_workspace = [&]() -> bool {
    if (current_ws_index != std::string::npos) {
      return true;
    }
    if (res.bundle.workspaces.size() >= kMaxImportedWorkspaces) {
      ++res.skipped_over_limit;
      current_ws_over_limit = true;
      return false;
    }
    ExportedWorkspace ws;
    ws.id = "ws_1";
    ws.name = "Imported Workspace";
    res.bundle.workspaces.push_back(std::move(ws));
    seen_urls_per_ws.emplace_back();
    current_ws_index = 0u;
    return true;
  };

  size_t pos = 0u;
  while (pos < html.size()) {
    const size_t lt = html.find('<', pos);
    if (lt == std::string_view::npos) {
      break;
    }
    // Skip HTML comments cleanly.
    if (html.substr(lt, 4u) == "<!--") {
      const size_t end_comment = html.find("-->", lt + 4u);
      if (end_comment == std::string_view::npos) {
        break;
      }
      pos = end_comment + 3u;
      continue;
    }

    // Find closing '>' respecting quoted attributes.
    size_t gt = lt + 1u;
    char quote = '\0';
    while (gt < html.size()) {
      const char ch = html[gt];
      if (quote != '\0') {
        if (ch == quote) {
          quote = '\0';
        }
      } else if (ch == '"' || ch == '\'') {
        quote = ch;
      } else if (ch == '>') {
        break;
      }
      ++gt;
    }
    if (gt >= html.size()) {
      break;
    }

    const std::string_view tag_inner = TrimAscii(html.substr(lt + 1u, gt - lt - 1u));
    pos = gt + 1u;
    if (tag_inner.empty() || tag_inner.front() == '!' ||
        tag_inner.front() == '/') {
      continue;
    }

    size_t name_end = 0u;
    while (name_end < tag_inner.size() && !IsAsciiSpace(tag_inner[name_end]) &&
           tag_inner[name_end] != '/') {
      ++name_end;
    }
    const std::string_view tag_name = tag_inner.substr(0u, name_end);
    const std::string_view tag_attrs = tag_inner.substr(name_end);

    // Skip <script> and <style> content completely.
    if (EqualsIgnoreCaseAscii(tag_name, "script") ||
        EqualsIgnoreCaseAscii(tag_name, "style")) {
      const std::string close_pat =
          "</" + ToLowerAscii(tag_name);
      size_t scan = pos;
      bool found_close = false;
      while (scan < html.size()) {
        const size_t next_lt = html.find('<', scan);
        if (next_lt == std::string_view::npos) {
          break;
        }
        if (StartsWithIgnoreCaseAscii(html.substr(next_lt), close_pat)) {
          const size_t close_gt = html.find('>', next_lt + close_pat.size());
          pos = close_gt == std::string_view::npos ? html.size() : close_gt + 1u;
          found_close = true;
          break;
        }
        scan = next_lt + 1u;
      }
      if (!found_close) {
        break;
      }
      continue;
    }

    if (EqualsIgnoreCaseAscii(tag_name, "h3")) {
      // Read text until </H3> or next tag.
      const size_t text_start = pos;
      const size_t next_lt = html.find('<', pos);
      const size_t text_end =
          next_lt == std::string_view::npos ? html.size() : next_lt;
      const std::string decoded_name = DecodeHtmlEntitiesOnce(
          html.substr(text_start, text_end - text_start),
          kMaxExportedNameBytes * 2u);
      pos = text_end;

      if (res.bundle.workspaces.size() >= kMaxImportedWorkspaces) {
        ++res.skipped_over_limit;
        current_ws_over_limit = true;
        continue;
      }
      current_ws_over_limit = false;

      ExportedWorkspace ws;
      ws.id = "ws_" + std::to_string(res.bundle.workspaces.size() + 1u);
      ws.name = SanitizeSingleLine(decoded_name, kMaxExportedNameBytes);
      if (ws.name.empty()) {
        ws.name =
            "Workspace " + std::to_string(res.bundle.workspaces.size() + 1u);
      }
      const std::string icon_attr =
          ExtractHtmlAttr(tag_attrs, "data-boring-icon");
      const std::string accent_attr =
          ExtractHtmlAttr(tag_attrs, "data-boring-accent");
      const std::string def_attr =
          ExtractHtmlAttr(tag_attrs, "data-boring-default");
      ws.icon_id = SanitizeMetaToken(icon_attr, "home");
      ws.accent_id = SanitizeMetaToken(accent_attr, "indigo");
      ws.is_default = EqualsIgnoreCaseAscii(TrimAscii(def_attr), "true");

      res.bundle.workspaces.push_back(std::move(ws));
      seen_urls_per_ws.emplace_back();
      current_ws_index = res.bundle.workspaces.size() - 1u;
      continue;
    }

    if (EqualsIgnoreCaseAscii(tag_name, "a")) {
      const std::string raw_href = ExtractHtmlAttr(tag_attrs, "href");
      const std::string pinned_attr =
          ExtractHtmlAttr(tag_attrs, "data-boring-pinned");
      const std::string group_attr =
          ExtractHtmlAttr(tag_attrs, "data-boring-group");

      const size_t text_start = pos;
      const size_t next_lt = html.find('<', pos);
      const size_t text_end =
          next_lt == std::string_view::npos ? html.size() : next_lt;
      const std::string decoded_title = DecodeHtmlEntitiesOnce(
          html.substr(text_start, text_end - text_start),
          kMaxExportedTitleBytes * 2u);
      pos = text_end;

      if (current_ws_over_limit) {
        ++res.skipped_over_limit;
        continue;
      }
      if (!ensure_default_workspace()) {
        continue;
      }

      ExportedWorkspace& ws = res.bundle.workspaces[current_ws_index];
      if (ws.tabs.size() >= kMaxImportedTabsPerWorkspace) {
        ++res.skipped_over_limit;
        continue;
      }

      const std::string clean_url = SanitizeExportUrl(raw_href);
      if (clean_url.empty()) {
        ++res.skipped_invalid_urls;
        continue;
      }
      if (!seen_urls_per_ws[current_ws_index].insert(clean_url).second) {
        ++res.skipped_duplicates;
        continue;
      }

      ExportedTab tab;
      tab.url = clean_url;
      tab.title = SanitizeSingleLine(decoded_title, kMaxExportedTitleBytes);
      if (tab.title.empty()) {
        tab.title = FallbackTitleFromUrl(clean_url);
      }
      tab.pinned = EqualsIgnoreCaseAscii(TrimAscii(pinned_attr), "true");
      tab.group_title = SanitizeSingleLine(group_attr, kMaxExportedNameBytes);
      ws.tabs.push_back(std::move(tab));
    }
  }

  FinalizeImportStatus(&res);
  return res;
}

WorkspaceImportResult ImportWorkspaceAuto(std::string_view content) {
  if (content.size() > kMaxWorkspaceExportInputBytes) {
    WorkspaceImportResult res;
    res.status = WorkspaceImportStatus::kInputTooLarge;
    return res;
  }
  const std::string_view trimmed = TrimAscii(content);
  if (trimmed.empty()) {
    WorkspaceImportResult res;
    res.status = WorkspaceImportStatus::kEmpty;
    return res;
  }
  if (trimmed.front() == '{') {
    return ImportWorkspaceJson(trimmed);
  }
  const std::string head_low =
      ToLowerAscii(trimmed.substr(0u, std::min<size_t>(trimmed.size(), 512u)));
  if (head_low.find("netscape-bookmark") != std::string::npos ||
      head_low.find("<dl") != std::string::npos ||
      head_low.find("<a ") != std::string::npos ||
      head_low.find("<!doctype") != std::string::npos) {
    return ImportWorkspaceHtml(trimmed);
  }
  return ImportWorkspaceMarkdown(trimmed);
}

bool WriteWorkspaceExportFileAtomically(std::string_view file_path_utf8,
                                        std::string_view content) {
  if (file_path_utf8.empty() ||
      content.size() > kMaxWorkspaceExportInputBytes) {
    return false;
  }
  const std::filesystem::path target = Utf8ToPath(file_path_utf8);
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
  while (offset < content.size()) {
    const size_t remaining = content.size() - offset;
    const DWORD chunk =
        static_cast<DWORD>(std::min<size_t>(remaining, 1024u * 1024u));
    DWORD written = 0u;
    if (!WriteFile(handle, content.data() + offset, chunk, &written, nullptr) ||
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
  while (offset < content.size()) {
    const ssize_t n =
        ::write(fd, content.data() + offset, content.size() - offset);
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

bool ReadWorkspaceImportFileBounded(std::string_view file_path_utf8,
                                    std::string* content_out,
                                    bool* too_large_out) {
  if (too_large_out) {
    *too_large_out = false;
  }
  if (!content_out || file_path_utf8.empty()) {
    return false;
  }
  content_out->clear();

  const std::filesystem::path path = Utf8ToPath(file_path_utf8);
  if (IsSymlinkPath(path)) {
    return false;
  }
  std::error_code ec;
  if (!std::filesystem::is_regular_file(path, ec) || ec) {
    return false;
  }
  const uintmax_t size = std::filesystem::file_size(path, ec);
  if (ec) {
    return false;
  }
  if (size > kMaxWorkspaceExportInputBytes) {
    if (too_large_out) {
      *too_large_out = true;
    }
    return false;
  }

  std::ifstream in(path, std::ios::binary);
  if (!in.is_open()) {
    return false;
  }
  std::string payload(static_cast<size_t>(size), '\0');
  if (size > 0u) {
    in.read(payload.data(), static_cast<std::streamsize>(size));
    if (!in) {
      return false;
    }
  }
  *content_out = std::move(payload);
  return true;
}

}  // namespace boring::workspaces
