// Copyright 2026 boring. BSD style license.

#include "components/boring/session_guard/session_snapshot.h"

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace boring::session_guard {

namespace {

constexpr size_t kMaxJsonDepth = 16;
constexpr size_t kMaxDnsHostLength = 253;
constexpr size_t kMaxDnsLabelLength = 63;
constexpr size_t kMaxIpv6LiteralLength = 45;
constexpr size_t kSerializationClosingHeadroom = 128;

char ToLowerAscii(char c) {
  if (c >= 'A' && c <= 'Z') {
    return static_cast<char>(c - 'A' + 'a');
  }
  return c;
}

bool IsAsciiAlphaNum(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
         (c >= '0' && c <= '9');
}

bool IsAsciiHex(char c) {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
         (c >= 'A' && c <= 'F');
}

bool EqualsIgnoreCaseAscii(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) {
    return false;
  }
  for (size_t i = 0; i < a.size(); ++i) {
    if (ToLowerAscii(a[i]) != ToLowerAscii(b[i])) {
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

// Truncates |s| to at most |max_bytes| without splitting a multi-byte UTF-8
// codepoint in half.
void TruncateUtf8Safely(std::string* s, size_t max_bytes) {
  if (s->size() <= max_bytes) {
    return;
  }
  size_t cut = max_bytes;
  while (cut > 0 && (static_cast<unsigned char>((*s)[cut]) & 0xC0) == 0x80) {
    --cut;
  }
  s->resize(cut);
}

bool ParseStrictIpv4Quad(std::string_view text) {
  size_t pos = 0;
  size_t octets = 0;
  while (pos <= text.size()) {
    const size_t dot = text.find('.', pos);
    const std::string_view part = (dot == std::string_view::npos)
                                      ? text.substr(pos)
                                      : text.substr(pos, dot - pos);
    if (part.empty() || part.size() > 3) {
      return false;
    }
    if (part.size() > 1 && part.front() == '0') {
      return false;
    }
    uint32_t val = 0;
    for (char c : part) {
      if (c < '0' || c > '9') {
        return false;
      }
      val = val * 10U + static_cast<uint32_t>(c - '0');
    }
    if (val > 255U) {
      return false;
    }
    ++octets;
    if (dot == std::string_view::npos) {
      break;
    }
    pos = dot + 1;
    if (pos == text.size()) {
      return false;
    }
  }
  return octets == 4;
}

// Validates an ASCII DNS hostname or IPv4 address (no scheme, port, spaces,
// brackets, or percent-encoding) and outputs the normalized lowercase host.
bool ValidateAndNormalizeHost(std::string_view raw_host, std::string* out) {
  if (raw_host.empty() || raw_host.size() > kMaxDnsHostLength) {
    return false;
  }
  // Allow a single trailing FQDN dot unless the host is solely ".".
  if (raw_host.back() == '.') {
    raw_host.remove_suffix(1);
  }
  if (raw_host.empty() || raw_host.front() == '.' || raw_host.back() == '.') {
    return false;
  }

  std::string normalized;
  normalized.reserve(raw_host.size());
  size_t label_len = 0;
  char label_start = '\0';
  char prev_char = '\0';

  for (char raw_c : raw_host) {
    const unsigned char uc = static_cast<unsigned char>(raw_c);
    if (uc >= 0x80) {
      return false;
    }
    const char c = ToLowerAscii(raw_c);
    if (c == '.') {
      if (label_len == 0 || prev_char == '-') {
        return false;
      }
      label_len = 0;
      label_start = '\0';
      prev_char = '.';
      normalized.push_back('.');
      continue;
    }
    const bool ok_char =
        (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
    if (!ok_char) {
      return false;
    }
    if (label_len == 0) {
      if (c == '-') {
        return false;
      }
      label_start = c;
    }
    ++label_len;
    if (label_len > kMaxDnsLabelLength) {
      return false;
    }
    prev_char = c;
    normalized.push_back(c);
  }

  if (label_len == 0 || label_start == '-' || prev_char == '-') {
    return false;
  }
  // Per RFC 1123 / WHATWG URL spec, a host whose final label is all-numeric
  // cannot be a DNS TLD and must be a strict 4-octet 0..255 IPv4 address.
  const size_t last_dot = normalized.rfind('.');
  const std::string_view last_label =
      (last_dot == std::string::npos)
          ? std::string_view(normalized)
          : std::string_view(normalized).substr(last_dot + 1);
  bool last_label_all_digits = !last_label.empty();
  for (char c : last_label) {
    if (c < '0' || c > '9') {
      last_label_all_digits = false;
      break;
    }
  }
  if (last_label_all_digits && !ParseStrictIpv4Quad(normalized)) {
    return false;
  }
  *out = std::move(normalized);
  return true;
}

bool IsValidHexGroup16(std::string_view group) {
  if (group.empty() || group.size() > 4) {
    return false;
  }
  for (char c : group) {
    if (!IsAsciiHex(c)) {
      return false;
    }
  }
  return true;
}

bool ParseIpv6Side(std::string_view side,
                   bool allow_ipv4_tail,
                   size_t* groups_out) {
  *groups_out = 0;
  if (side.empty()) {
    return true;
  }
  size_t pos = 0;
  while (pos <= side.size()) {
    const size_t colon = side.find(':', pos);
    const bool is_last = (colon == std::string_view::npos);
    const std::string_view part =
        is_last ? side.substr(pos) : side.substr(pos, colon - pos);
    if (part.empty()) {
      return false;
    }
    if (part.find('.') != std::string_view::npos) {
      if (!allow_ipv4_tail || !is_last || !ParseStrictIpv4Quad(part)) {
        return false;
      }
      *groups_out += 2;
    } else {
      if (!IsValidHexGroup16(part)) {
        return false;
      }
      *groups_out += 1;
    }
    if (is_last) {
      break;
    }
    pos = colon + 1;
    if (pos == side.size()) {
      return false;
    }
  }
  return true;
}

// Validates a bracketed IPv6 literal body (the part inside [...]) per RFC 4291
// / RFC 3986 (strict 16-bit group count and strict 0..255 IPv4 tail octets)
// and outputs the canonical lowercase bracketed literal "[...]".
bool ValidateAndNormalizeIpv6(std::string_view inner, std::string* out) {
  if (inner.size() < 2 || inner.size() > kMaxIpv6LiteralLength) {
    return false;
  }
  const size_t dc_pos = inner.find("::");
  const bool has_double_colon = (dc_pos != std::string_view::npos);
  if (has_double_colon) {
    // Reject more than one "::" or triple colons ":::".
    if (inner.find("::", dc_pos + 2) != std::string_view::npos) {
      return false;
    }
    if (dc_pos + 2 < inner.size() && inner[dc_pos + 2] == ':') {
      return false;
    }
    if (dc_pos > 0 && inner[dc_pos - 1] == ':') {
      return false;
    }
  }

  size_t total_groups = 0;
  if (has_double_colon) {
    const std::string_view left = inner.substr(0, dc_pos);
    const std::string_view right = inner.substr(dc_pos + 2);
    size_t left_groups = 0;
    size_t right_groups = 0;
    if (!ParseIpv6Side(left, /*allow_ipv4_tail=*/false, &left_groups) ||
        !ParseIpv6Side(right, /*allow_ipv4_tail=*/true, &right_groups)) {
      return false;
    }
    total_groups = left_groups + right_groups;
    // "::" must compress at least one 16-bit group.
    if (total_groups >= 8) {
      return false;
    }
  } else {
    if (!ParseIpv6Side(inner, /*allow_ipv4_tail=*/true, &total_groups)) {
      return false;
    }
    if (total_groups != 8) {
      return false;
    }
  }

  std::string normalized;
  normalized.reserve(inner.size() + 2);
  normalized.push_back('[');
  for (char c : inner) {
    normalized.push_back(ToLowerAscii(c));
  }
  normalized.push_back(']');
  *out = std::move(normalized);
  return true;
}

bool ParsePortNumber(std::string_view port_str, uint16_t* out_port) {
  if (port_str.empty() || port_str.size() > 5) {
    return false;
  }
  uint32_t value = 0;
  for (char c : port_str) {
    if (c < '0' || c > '9') {
      return false;
    }
    value = value * 10U + static_cast<uint32_t>(c - '0');
  }
  if (value == 0 || value > 65535U) {
    return false;
  }
  *out_port = static_cast<uint16_t>(value);
  return true;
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

size_t EstimateJsonStringBytes(std::string_view s) {
  size_t n = 2;  // quotes
  for (unsigned char c : s) {
    if (c == '"' || c == '\\' || c == '\b' || c == '\f' || c == '\n' ||
        c == '\r' || c == '\t') {
      n += 2;
    } else if (c < 0x20) {
      n += 6;
    } else {
      n += 1;
    }
  }
  return n;
}

size_t EstimateTabJsonBytes(const SessionTab& tab) {
  // Exact upper bound of serialized tab object bytes plus leading comma.
  return 128 + EstimateJsonStringBytes(tab.url) +
         EstimateJsonStringBytes(tab.title) +
         EstimateJsonStringBytes(tab.tab_group_id) +
         EstimateJsonStringBytes(tab.workspace_id) +
         EstimateJsonStringBytes(tab.container_id) + 24;
}

size_t EstimateWindowOverheadBytes(const SessionWindow& win) {
  return 96 + EstimateJsonStringBytes(win.workspace_id) + 48;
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
    ++pos_;  // '['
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
    ++pos_;  // '{'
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
// If any OTR key is present and is NOT explicitly false, null, or 0, treat the
// window as incognito/OTR and drop it.
bool JsonWindowIndicatesOtr(const JsonValue& win_obj) {
  constexpr std::string_view kOtrKeys[] = {
      "is_incognito",
      "is_off_the_record",
      "off_the_record",
      "incognito",
      "otr",
  };
  for (std::string_view key : kOtrKeys) {
    const JsonValue* v = win_obj.Find(key);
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

}  // namespace

size_t SessionSnapshot::TotalTabCount() const {
  size_t total = 0;
  for (const SessionWindow& win : windows) {
    total += win.tabs.size();
  }
  return total;
}

bool SessionSnapshot::IsEmpty() const {
  return windows.empty() || TotalTabCount() == 0;
}

bool SessionSnapshot::CheckInvariants(std::string* error_out) const {
  auto fail = [error_out](std::string msg) {
    if (error_out) {
      *error_out = std::move(msg);
    }
    return false;
  };

  if (schema_version == 0) {
    return fail("schema_version must be non-zero");
  }
  if (windows.size() > kMaxWindows) {
    return fail("windows exceed kMaxWindows");
  }
  if (windows.empty()) {
    if (active_window_index != 0) {
      return fail("active_window_index must be 0 when windows is empty");
    }
    return true;
  }
  if (active_window_index >= windows.size()) {
    return fail("active_window_index out of range");
  }

  std::set<uint64_t> seen_window_ids;
  size_t total_tabs = 0;
  for (size_t wi = 0; wi < windows.size(); ++wi) {
    const SessionWindow& win = windows[wi];
    if (win.is_incognito) {
      return fail("incognito window must never be stored in snapshot");
    }
    if (win.window_id == 0) {
      return fail("window_id must be non-zero");
    }
    if (!seen_window_ids.insert(win.window_id).second) {
      return fail("duplicate window_id in snapshot");
    }
    if (!IsValidMetadataId(win.workspace_id)) {
      return fail("invalid window workspace_id");
    }
    if (win.tabs.empty()) {
      return fail("empty window must not remain in snapshot");
    }
    if (win.active_tab_index >= win.tabs.size()) {
      return fail("active_tab_index out of range");
    }
    total_tabs += win.tabs.size();
    if (total_tabs > kMaxTabs) {
      return fail("total tabs exceed kMaxTabs");
    }

    for (const SessionTab& tab : win.tabs) {
      bool creds_stripped = false;
      const auto clean_url = SanitizeSessionUrl(tab.url, &creds_stripped);
      if (!clean_url.has_value() || creds_stripped || *clean_url != tab.url) {
        return fail("tab url is not strictly sanitized HTTP/HTTPS");
      }
      if (tab.title.size() > kMaxTitleLength || HasControlChars(tab.title)) {
        return fail("tab title exceeds bounds or contains control chars");
      }
      if (!IsValidMetadataId(tab.tab_group_id)) {
        return fail("invalid tab_group_id");
      }
      if (!IsValidMetadataId(tab.workspace_id)) {
        return fail("invalid tab workspace_id");
      }
      if (!IsValidMetadataId(tab.container_id)) {
        return fail("invalid tab container_id");
      }
    }
  }
  return true;
}

std::optional<std::string> SanitizeSessionUrl(std::string_view raw_url,
                                              bool* credentials_stripped) {
  if (credentials_stripped) {
    *credentials_stripped = false;
  }
  if (raw_url.empty() || raw_url.size() > kMaxUrlLength) {
    return std::nullopt;
  }
  // Reject all ASCII control chars (CR, LF, TAB, NUL, DEL, etc.) anywhere in
  // the raw input to block CRLF/log/header/control injection.
  if (HasControlChars(raw_url)) {
    return std::nullopt;
  }

  // Trim leading and trailing plain ASCII space only.
  while (!raw_url.empty() && raw_url.front() == ' ') {
    raw_url.remove_prefix(1);
  }
  while (!raw_url.empty() && raw_url.back() == ' ') {
    raw_url.remove_suffix(1);
  }
  if (raw_url.empty()) {
    return std::nullopt;
  }

  const size_t scheme_pos = raw_url.find("://");
  if (scheme_pos == std::string_view::npos) {
    return std::nullopt;
  }
  const std::string_view raw_scheme = raw_url.substr(0, scheme_pos);
  bool is_https = false;
  if (EqualsIgnoreCaseAscii(raw_scheme, "https")) {
    is_https = true;
  } else if (EqualsIgnoreCaseAscii(raw_scheme, "http")) {
    is_https = false;
  } else {
    // Strictly reject chrome://, file://, data:, javascript:, blob:,
    // chrome-extension://, devtools://, view-source:, ftp://, ws://, etc.
    return std::nullopt;
  }

  const size_t auth_start = scheme_pos + 3;
  if (auth_start >= raw_url.size()) {
    return std::nullopt;
  }

  // Find authority delimiter. Reject backslash appearing before the first
  // standard path/query/fragment delimiter so backslash authority confusion
  // (e.g. "https://user:pass\@host") can never bypass credential stripping.
  const size_t std_delim = raw_url.find_first_of("/?#", auth_start);
  const size_t bs_pos = raw_url.find('\\', auth_start);
  if (bs_pos != std::string_view::npos &&
      (std_delim == std::string_view::npos || bs_pos < std_delim)) {
    return std::nullopt;
  }

  std::string_view authority =
      (std_delim == std::string_view::npos)
          ? raw_url.substr(auth_start)
          : raw_url.substr(auth_start, std_delim - auth_start);
  const std::string_view remainder = (std_delim == std::string_view::npos)
                                         ? std::string_view()
                                         : raw_url.substr(std_delim);

  // Strip any userinfo ("user:pass@", "user@", ":pass@", or nested "@") up to
  // the last '@' in the authority component.
  const size_t at_pos = authority.rfind('@');
  if (at_pos != std::string_view::npos) {
    authority.remove_prefix(at_pos + 1);
    if (credentials_stripped) {
      *credentials_stripped = true;
    }
  }
  if (authority.empty()) {
    return std::nullopt;
  }

  std::string normalized_host;
  std::optional<uint16_t> port;

  if (authority.front() == '[') {
    const size_t close_bracket = authority.find(']');
    if (close_bracket == std::string_view::npos || close_bracket <= 1) {
      return std::nullopt;
    }
    const std::string_view ipv6_inner = authority.substr(1, close_bracket - 1);
    if (!ValidateAndNormalizeIpv6(ipv6_inner, &normalized_host)) {
      return std::nullopt;
    }
    const std::string_view after_bracket = authority.substr(close_bracket + 1);
    if (!after_bracket.empty()) {
      if (after_bracket.front() != ':') {
        return std::nullopt;
      }
      const std::string_view port_sv = after_bracket.substr(1);
      if (!port_sv.empty()) {
        uint16_t p = 0;
        if (!ParsePortNumber(port_sv, &p)) {
          return std::nullopt;
        }
        port = p;
      }
    }
  } else {
    const size_t first_colon = authority.find(':');
    std::string_view host_sv = authority;
    if (first_colon != std::string_view::npos) {
      if (authority.find(':', first_colon + 1) != std::string_view::npos) {
        return std::nullopt;
      }
      host_sv = authority.substr(0, first_colon);
      const std::string_view port_sv = authority.substr(first_colon + 1);
      if (!port_sv.empty()) {
        uint16_t p = 0;
        if (!ParsePortNumber(port_sv, &p)) {
          return std::nullopt;
        }
        port = p;
      }
    }
    if (!ValidateAndNormalizeHost(host_sv, &normalized_host)) {
      return std::nullopt;
    }
  }

  // Strip canonical default ports so serialized URLs stay deterministic.
  if (port.has_value()) {
    if ((is_https && *port == 443) || (!is_https && *port == 80)) {
      port.reset();
    }
  }

  std::string out;
  out.reserve(std::min(raw_url.size() + 8, kMaxUrlLength));
  out.append(is_https ? "https://" : "http://");
  out.append(normalized_host);
  if (port.has_value()) {
    out.push_back(':');
    out.append(std::to_string(*port));
  }

  if (remainder.empty()) {
    out.push_back('/');
  } else {
    if (remainder.front() != '/') {
      // Normalize "https://host?q=1" or "https://host#frag" to include "/".
      out.push_back('/');
    }
    for (char c : remainder) {
      if (c == ' ') {
        out.append("%20");
      } else {
        out.push_back(c);
      }
      if (out.size() > kMaxUrlLength) {
        return std::nullopt;
      }
    }
  }

  if (out.size() > kMaxUrlLength) {
    return std::nullopt;
  }
  return out;
}

std::string CleanSessionTitle(std::string_view raw, size_t max_len) {
  std::string cleaned;
  cleaned.reserve(std::min(raw.size(), max_len));
  bool prev_space = true;

  for (unsigned char c : raw) {
    if (c == '\r' || c == '\n' || c == '\t' || c == ' ') {
      if (!prev_space && !cleaned.empty()) {
        cleaned.push_back(' ');
        prev_space = true;
      }
      continue;
    }
    if (c < 0x20 || c == 0x7F) {
      continue;
    }
    cleaned.push_back(static_cast<char>(c));
    prev_space = false;
    if (cleaned.size() >= max_len + 4) {
      break;
    }
  }

  while (!cleaned.empty() && cleaned.back() == ' ') {
    cleaned.pop_back();
  }
  TruncateUtf8Safely(&cleaned, max_len);
  while (!cleaned.empty() && cleaned.back() == ' ') {
    cleaned.pop_back();
  }
  return cleaned;
}

bool IsValidMetadataId(std::string_view id, size_t max_len) {
  if (id.empty()) {
    return true;
  }
  if (id.size() > max_len || !IsAsciiAlphaNum(id.front())) {
    return false;
  }
  for (char c : id) {
    if (!IsAsciiAlphaNum(c) && c != '-' && c != '_') {
      return false;
    }
  }
  return true;
}

std::string SanitizeMetadataId(std::string_view raw, size_t max_len) {
  if (raw.empty()) {
    return {};
  }
  if (IsValidMetadataId(raw, max_len)) {
    return std::string(raw);
  }
  return {};
}

SessionSnapshot SanitizeSessionSnapshot(const SessionSnapshot& raw,
                                        SanitizeStats* stats_out) {
  SanitizeStats stats;
  SessionSnapshot out;
  out.schema_version = kSnapshotSchemaVersion;
  if (raw.schema_version != kSnapshotSchemaVersion) {
    ++stats.repaired_entries;
  }
  out.snapshot_seq = raw.snapshot_seq;
  out.captured_at_ms = raw.captured_at_ms;

  std::set<uint64_t> used_window_ids;
  uint64_t next_window_id = 1;
  size_t total_tabs = 0;
  size_t estimated_bytes = 128;  // top-level envelope overhead

  std::optional<size_t> mapped_active_window;

  for (size_t wi = 0; wi < raw.windows.size(); ++wi) {
    const SessionWindow& src_win = raw.windows[wi];
    if (src_win.is_incognito) {
      ++stats.dropped_entries;
      ++stats.dropped_incognito_windows;
      continue;
    }
    if (out.windows.size() >= kMaxWindows || total_tabs >= kMaxTabs) {
      ++stats.dropped_entries;
      ++stats.dropped_over_limit;
      continue;
    }

    SessionWindow dst_win;
    dst_win.is_incognito = false;

    if (IsValidMetadataId(src_win.workspace_id)) {
      dst_win.workspace_id = src_win.workspace_id;
    } else {
      dst_win.workspace_id.clear();
      ++stats.repaired_entries;
    }

    const size_t win_overhead = EstimateWindowOverheadBytes(dst_win);
    if (estimated_bytes + win_overhead + kSerializationClosingHeadroom >
        kMaxSnapshotBytes) {
      ++stats.dropped_entries;
      ++stats.dropped_over_limit;
      continue;
    }

    std::optional<size_t> mapped_active_tab;
    size_t window_bytes = win_overhead;

    for (size_t ti = 0; ti < src_win.tabs.size(); ++ti) {
      if (total_tabs >= kMaxTabs) {
        ++stats.dropped_entries;
        ++stats.dropped_over_limit;
        continue;
      }
      const SessionTab& src_tab = src_win.tabs[ti];
      bool creds_stripped = false;
      const auto clean_url = SanitizeSessionUrl(src_tab.url, &creds_stripped);
      if (!clean_url.has_value()) {
        ++stats.dropped_entries;
        ++stats.dropped_invalid_urls;
        continue;
      }

      SessionTab dst_tab;
      dst_tab.url = *clean_url;
      if (creds_stripped) {
        ++stats.stripped_credentials;
        ++stats.repaired_entries;
      } else if (dst_tab.url != src_tab.url) {
        ++stats.repaired_entries;
      }

      dst_tab.title = CleanSessionTitle(src_tab.title);
      if (dst_tab.title != src_tab.title) {
        ++stats.repaired_entries;
      }
      dst_tab.pinned = src_tab.pinned;

      if (IsValidMetadataId(src_tab.tab_group_id)) {
        dst_tab.tab_group_id = src_tab.tab_group_id;
      } else {
        ++stats.repaired_entries;
      }
      if (IsValidMetadataId(src_tab.workspace_id)) {
        dst_tab.workspace_id = src_tab.workspace_id;
      } else {
        ++stats.repaired_entries;
      }
      if (IsValidMetadataId(src_tab.container_id)) {
        dst_tab.container_id = src_tab.container_id;
      } else {
        ++stats.repaired_entries;
      }
      dst_tab.last_active_ms = src_tab.last_active_ms;

      const size_t tab_bytes = EstimateTabJsonBytes(dst_tab);
      if (estimated_bytes + window_bytes + tab_bytes +
              kSerializationClosingHeadroom >
          kMaxSnapshotBytes) {
        ++stats.dropped_entries;
        ++stats.dropped_over_limit;
        continue;
      }

      if (ti == src_win.active_tab_index) {
        mapped_active_tab = dst_win.tabs.size();
      }
      window_bytes += tab_bytes;
      dst_win.tabs.push_back(std::move(dst_tab));
      ++total_tabs;
    }

    if (dst_win.tabs.empty()) {
      ++stats.dropped_entries;
      continue;
    }

    uint64_t wid = src_win.window_id;
    if (wid == 0 || used_window_ids.contains(wid)) {
      while (next_window_id == 0 || used_window_ids.contains(next_window_id)) {
        ++next_window_id;
      }
      wid = next_window_id;
      next_window_id = (next_window_id == std::numeric_limits<uint64_t>::max())
                           ? 1
                           : (next_window_id + 1);
      ++stats.repaired_entries;
    } else if (wid < std::numeric_limits<uint64_t>::max() &&
               wid >= next_window_id) {
      next_window_id = wid + 1;
    }
    used_window_ids.insert(wid);
    dst_win.window_id = wid;

    if (mapped_active_tab.has_value()) {
      dst_win.active_tab_index = *mapped_active_tab;
    } else {
      dst_win.active_tab_index =
          std::min(src_win.active_tab_index, dst_win.tabs.size() - 1);
      if (src_win.active_tab_index >= dst_win.tabs.size()) {
        ++stats.repaired_entries;
      }
    }

    if (wi == raw.active_window_index) {
      mapped_active_window = out.windows.size();
    }
    estimated_bytes += window_bytes;
    out.windows.push_back(std::move(dst_win));
  }

  if (out.windows.empty()) {
    if (raw.active_window_index != 0) {
      ++stats.repaired_entries;
    }
    out.active_window_index = 0;
  } else if (mapped_active_window.has_value()) {
    out.active_window_index = *mapped_active_window;
  } else {
    out.active_window_index =
        std::min(raw.active_window_index, out.windows.size() - 1);
    if (raw.active_window_index >= out.windows.size()) {
      ++stats.repaired_entries;
    }
  }

  if (stats_out) {
    *stats_out = stats;
  }
  return out;
}

std::string SerializeSessionSnapshot(const SessionSnapshot& snapshot) {
  // Always sanitize before serialization as defense-in-depth so direct struct
  // mutation can never leak incognito windows, credentials, or unsafe schemes.
  const SessionSnapshot clean = SanitizeSessionSnapshot(snapshot);

  std::string out;
  out.reserve(256 + clean.TotalTabCount() * 192);

  out.append("{\"schema_version\":");
  out.append(std::to_string(kSnapshotSchemaVersion));
  out.append(",\"snapshot_seq\":");
  out.append(std::to_string(clean.snapshot_seq));
  out.append(",\"captured_at_ms\":");
  out.append(std::to_string(clean.captured_at_ms));
  out.append(",\"active_window_index\":");
  out.append(std::to_string(clean.active_window_index));
  out.append(",\"windows\":[");

  for (size_t wi = 0; wi < clean.windows.size(); ++wi) {
    if (wi > 0) {
      out.push_back(',');
    }
    const SessionWindow& win = clean.windows[wi];
    out.append("{\"window_id\":");
    out.append(std::to_string(win.window_id));
    out.append(",\"workspace_id\":");
    AppendJsonString(win.workspace_id, &out);
    out.append(",\"active_tab_index\":");
    out.append(std::to_string(win.active_tab_index));
    out.append(",\"tabs\":[");

    for (size_t ti = 0; ti < win.tabs.size(); ++ti) {
      if (ti > 0) {
        out.push_back(',');
      }
      const SessionTab& tab = win.tabs[ti];
      out.append("{\"url\":");
      AppendJsonString(tab.url, &out);
      out.append(",\"title\":");
      AppendJsonString(tab.title, &out);
      out.append(",\"pinned\":");
      AppendBool(tab.pinned, &out);
      out.append(",\"tab_group_id\":");
      AppendJsonString(tab.tab_group_id, &out);
      out.append(",\"workspace_id\":");
      AppendJsonString(tab.workspace_id, &out);
      out.append(",\"container_id\":");
      AppendJsonString(tab.container_id, &out);
      out.append(",\"last_active_ms\":");
      out.append(std::to_string(tab.last_active_ms));
      out.push_back('}');
    }
    out.append("]}");
  }

  out.append("]}\n");
  return out;
}

SnapshotParseResult ParseSessionSnapshot(std::string_view json) {
  SnapshotParseResult result;
  if (json.empty() || json.size() > kMaxSnapshotBytes) {
    result.status = SnapshotParseStatus::kCorrupt;
    return result;
  }

  JsonReader reader(json);
  JsonValue root;
  if (!reader.ParseDocument(&root) || root.type != JsonValue::Type::kObject) {
    result.status = SnapshotParseStatus::kCorrupt;
    return result;
  }

  uint64_t schema_version = 0;
  if (!ReadUint64Field(root, "schema_version", &schema_version) ||
      schema_version == 0) {
    result.status = SnapshotParseStatus::kCorrupt;
    return result;
  }
  result.parsed_schema_version = schema_version;
  const bool newer_schema = schema_version > kSnapshotSchemaVersion;

  const JsonValue* windows_arr = root.Find("windows");
  if (!windows_arr || windows_arr->type != JsonValue::Type::kArray) {
    result.status = newer_schema ? SnapshotParseStatus::kNewerSchemaVersion
                                 : SnapshotParseStatus::kCorrupt;
    return result;
  }

  SessionSnapshot raw;
  raw.schema_version = kSnapshotSchemaVersion;
  size_t parse_repaired = 0;
  size_t parse_dropped = 0;
  size_t parse_dropped_incognito = 0;

  if (!ReadUint64Field(root, "snapshot_seq", &raw.snapshot_seq)) {
    raw.snapshot_seq = 0;
    ++parse_repaired;
  }
  if (!ReadInt64Field(root, "captured_at_ms", &raw.captured_at_ms)) {
    raw.captured_at_ms = 0;
    ++parse_repaired;
  }
  uint64_t active_win_u64 = 0;
  if (!ReadUint64Field(root, "active_window_index", &active_win_u64)) {
    raw.active_window_index = 0;
    ++parse_repaired;
  } else if (active_win_u64 > std::numeric_limits<size_t>::max()) {
    raw.active_window_index = std::numeric_limits<size_t>::max();
    ++parse_repaired;
  } else {
    raw.active_window_index = static_cast<size_t>(active_win_u64);
  }

  for (const JsonValue& w_val : windows_arr->array_val) {
    if (w_val.type != JsonValue::Type::kObject) {
      ++parse_dropped;
      continue;
    }
    if (JsonWindowIndicatesOtr(w_val)) {
      ++parse_dropped;
      ++parse_dropped_incognito;
      continue;
    }

    const JsonValue* tabs_arr = w_val.Find("tabs");
    if (!tabs_arr || tabs_arr->type != JsonValue::Type::kArray) {
      ++parse_dropped;
      continue;
    }

    SessionWindow win;
    win.is_incognito = false;
    if (!ReadUint64Field(w_val, "window_id", &win.window_id)) {
      win.window_id = 0;
      ++parse_repaired;
    }
    if (w_val.Find("workspace_id") != nullptr) {
      if (!ReadStringField(w_val, "workspace_id", &win.workspace_id)) {
        ++parse_repaired;
      }
    } else {
      ++parse_repaired;
    }
    uint64_t active_tab_u64 = 0;
    if (!ReadUint64Field(w_val, "active_tab_index", &active_tab_u64)) {
      win.active_tab_index = 0;
      ++parse_repaired;
    } else if (active_tab_u64 > std::numeric_limits<size_t>::max()) {
      win.active_tab_index = std::numeric_limits<size_t>::max();
      ++parse_repaired;
    } else {
      win.active_tab_index = static_cast<size_t>(active_tab_u64);
    }

    for (const JsonValue& t_val : tabs_arr->array_val) {
      if (t_val.type != JsonValue::Type::kObject) {
        ++parse_dropped;
        continue;
      }
      SessionTab tab;
      if (!ReadStringField(t_val, "url", &tab.url)) {
        ++parse_dropped;
        continue;
      }
      if (!ReadStringField(t_val, "title", &tab.title)) {
        ++parse_repaired;
      }
      if (!ReadBoolField(t_val, "pinned", &tab.pinned)) {
        tab.pinned = false;
        ++parse_repaired;
      }
      if (!ReadStringField(t_val, "tab_group_id", &tab.tab_group_id)) {
        ++parse_repaired;
      }
      if (!ReadStringField(t_val, "workspace_id", &tab.workspace_id)) {
        ++parse_repaired;
      }
      if (!ReadStringField(t_val, "container_id", &tab.container_id)) {
        ++parse_repaired;
      }
      if (!ReadInt64Field(t_val, "last_active_ms", &tab.last_active_ms)) {
        tab.last_active_ms = 0;
        ++parse_repaired;
      }
      win.tabs.push_back(std::move(tab));
    }

    raw.windows.push_back(std::move(win));
  }

  SanitizeStats stats;
  result.snapshot = SanitizeSessionSnapshot(raw, &stats);
  result.repaired_entries = parse_repaired + stats.repaired_entries;
  result.dropped_entries = parse_dropped + stats.dropped_entries;
  result.dropped_incognito_windows =
      parse_dropped_incognito + stats.dropped_incognito_windows;
  result.dropped_invalid_urls = stats.dropped_invalid_urls;
  result.stripped_credentials = stats.stripped_credentials;

  if (newer_schema) {
    result.status = SnapshotParseStatus::kNewerSchemaVersion;
  } else if (result.repaired_entries > 0 || result.dropped_entries > 0) {
    result.status = SnapshotParseStatus::kRecoveredPartial;
  } else {
    result.status = SnapshotParseStatus::kOk;
  }
  return result;
}

}  // namespace boring::session_guard
