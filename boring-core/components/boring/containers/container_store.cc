// Copyright 2026 boring. BSD style license.

#include "components/boring/containers/container_store.h"

#include <atomic>
#include <charconv>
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

namespace boring::containers {

namespace {

constexpr size_t kMaxJsonDepth = 16;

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

void AppendProxyJson(const ContainerProxyConfig& proxy, std::string* out) {
  out->append("{\"mode\":");
  AppendJsonString(ProxyModeToString(proxy.mode), out);
  if (proxy.mode == ContainerProxyMode::kFixedServer) {
    out->append(",\"scheme\":");
    AppendJsonString(ProxySchemeToString(proxy.scheme), out);
    out->append(",\"host\":");
    AppendJsonString(proxy.host, out);
    out->append(",\"port\":");
    out->append(std::to_string(proxy.port));
    if (!proxy.bypass_rules.empty()) {
      out->append(",\"bypass_rules\":[");
      for (size_t i = 0; i < proxy.bypass_rules.size(); ++i) {
        if (i > 0) {
          out->push_back(',');
        }
        AppendJsonString(proxy.bypass_rules[i], out);
      }
      out->push_back(']');
    }
  }
  out->push_back('}');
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
      // Schema stores integer versions and timestamps; treat floats as null so
      // typed accessors reject them without failing forward-compatible files.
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

// Parses an optional container "proxy" JSON object.
// Returns true if clean (or absent, defaulting to kInherit); returns false and
// resets |out_proxy| to kInherit if any field is corrupt, unsafe, or contains
// forbidden credential/PAC fields.
bool ParseContainerProxyField(const JsonValue& c_val,
                              ContainerProxyConfig* out_proxy) {
  *out_proxy = MakeInheritProxyConfig();
  const JsonValue* p_val = c_val.Find("proxy");
  if (!p_val) {
    return true;
  }
  if (p_val->type != JsonValue::Type::kObject) {
    return false;
  }
  // Never accept credential or PAC fields in persisted container configs.
  if (p_val->Find("username") || p_val->Find("password") ||
      p_val->Find("credentials") || p_val->Find("pac_url") ||
      p_val->Find("auto_detect")) {
    return false;
  }

  std::string mode_str;
  if (!ReadStringField(*p_val, "mode", &mode_str)) {
    return false;
  }
  const auto mode = ProxyModeFromString(mode_str);
  if (!mode.has_value()) {
    return false;
  }

  if (*mode == ContainerProxyMode::kInherit) {
    if (p_val->Find("host") || p_val->Find("port") ||
        p_val->Find("bypass_rules")) {
      return false;
    }
    *out_proxy = MakeInheritProxyConfig();
    return true;
  }
  if (*mode == ContainerProxyMode::kDirect) {
    if (p_val->Find("host") || p_val->Find("port") ||
        p_val->Find("bypass_rules")) {
      return false;
    }
    *out_proxy = MakeDirectProxyConfig();
    return true;
  }

  // Fixed server mode.
  std::string scheme_str;
  std::string host_str;
  uint64_t port_u64 = 0;
  if (!ReadStringField(*p_val, "scheme", &scheme_str) ||
      !ReadStringField(*p_val, "host", &host_str) ||
      !ReadUint64Field(*p_val, "port", &port_u64)) {
    return false;
  }
  const auto scheme = ProxySchemeFromString(scheme_str);
  if (!scheme.has_value() || port_u64 == 0 || port_u64 > 65535u) {
    return false;
  }

  ContainerProxyConfig cfg;
  cfg.mode = ContainerProxyMode::kFixedServer;
  cfg.scheme = *scheme;
  cfg.host = std::move(host_str);
  cfg.port = static_cast<uint16_t>(port_u64);

  if (const JsonValue* bypass_val = p_val->Find("bypass_rules")) {
    if (bypass_val->type != JsonValue::Type::kArray ||
        bypass_val->array_val.size() > kMaxProxyBypassRules) {
      return false;
    }
    for (const JsonValue& elem : bypass_val->array_val) {
      if (elem.type != JsonValue::Type::kString) {
        return false;
      }
      cfg.bypass_rules.push_back(elem.str_val);
    }
  }

  const ProxyParseResult normalized =
      NormalizeAndValidateContainerProxyConfig(cfg);
  if (!normalized.ok()) {
    return false;
  }
  *out_proxy = normalized.config;
  return true;
}

// --- Filesystem helpers (UTF-8 paths, atomic replace) ---------------------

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

std::string ProfileStorePathUtf8(std::string_view profile_dir_utf8) {
  if (profile_dir_utf8.empty()) {
    return {};
  }
  return PathToUtf8(Utf8ToPath(profile_dir_utf8) / Utf8ToPath(kStoreFileName));
}

std::string SerializeContainerState(const ContainerModel& model) {
  std::string out;
  out.reserve(256 + model.containers().size() * 144 +
              model.site_rules().size() * 96);

  out.append("{\"schema_version\":");
  out.append(std::to_string(kContainerSchemaVersion));
  out.append(",\"containers\":[");

  const auto& containers = model.containers();
  for (size_t i = 0; i < containers.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    const Container& c = containers[i];
    out.append("{\"id\":");
    AppendJsonString(c.id, &out);
    out.append(",\"name\":");
    AppendJsonString(c.name, &out);
    out.append(",\"icon_id\":");
    AppendJsonString(c.icon_id, &out);
    out.append(",\"accent_id\":");
    AppendJsonString(c.accent_id, &out);
    out.append(",\"is_default\":");
    AppendBool(c.is_default, &out);
    out.append(",\"created_at_ms\":");
    out.append(std::to_string(c.created_at_ms));
    out.append(",\"updated_at_ms\":");
    out.append(std::to_string(c.updated_at_ms));
    if (c.proxy.mode != ContainerProxyMode::kInherit &&
        ValidateContainerProxyConfig(c.proxy).ok()) {
      out.append(",\"proxy\":");
      AppendProxyJson(c.proxy, &out);
    }
    out.push_back('}');
  }

  out.append("],\"site_rules\":[");
  bool first_rule = true;
  for (const auto& [host, rule] : model.site_rules()) {
    if (!first_rule) {
      out.push_back(',');
    }
    first_rule = false;
    out.append("{\"host\":");
    AppendJsonString(host, &out);
    out.append(",\"container_id\":");
    AppendJsonString(rule.container_id, &out);
    out.append(",\"include_subdomains\":");
    AppendBool(rule.include_subdomains, &out);
    out.append(",\"created_at_ms\":");
    out.append(std::to_string(rule.created_at_ms));
    out.push_back('}');
  }

  out.append("]}\n");
  return out;
}

StoreParseResult ParseContainerState(std::string_view json) {
  StoreParseResult result;
  if (json.empty() || json.size() > kMaxStorePayloadBytes) {
    result.status = StoreParseStatus::kFallbackToDefault;
    result.model = ContainerModel();
    return result;
  }

  JsonReader reader(json);
  JsonValue root;
  if (!reader.ParseDocument(&root) || root.type != JsonValue::Type::kObject) {
    result.status = StoreParseStatus::kFallbackToDefault;
    result.model = ContainerModel();
    return result;
  }

  uint64_t schema_version = 0;
  if (!ReadUint64Field(root, "schema_version", &schema_version) ||
      schema_version == 0) {
    result.status = StoreParseStatus::kFallbackToDefault;
    result.model = ContainerModel();
    return result;
  }
  result.parsed_schema_version = schema_version;
  const bool newer_schema = schema_version > kContainerSchemaVersion;

  const JsonValue* containers_arr = root.Find("containers");
  if (!containers_arr || containers_arr->type != JsonValue::Type::kArray) {
    result.status = newer_schema ? StoreParseStatus::kNewerSchemaVersion
                                 : StoreParseStatus::kFallbackToDefault;
    result.model = ContainerModel();
    return result;
  }

  ContainerModel::RawState raw;
  size_t parse_repaired = 0;
  size_t parse_dropped = 0;

  for (const JsonValue& c_val : containers_arr->array_val) {
    if (c_val.type != JsonValue::Type::kObject) {
      ++parse_dropped;
      continue;
    }
    Container c;
    if (!ReadStringField(c_val, "id", &c.id)) {
      ++parse_dropped;
      continue;
    }
    if (!ReadStringField(c_val, "name", &c.name)) {
      ++parse_repaired;
    }
    if (!ReadStringField(c_val, "icon_id", &c.icon_id)) {
      ++parse_repaired;
    }
    if (!ReadStringField(c_val, "accent_id", &c.accent_id)) {
      ++parse_repaired;
    }
    ReadBoolField(c_val, "is_default", &c.is_default);
    ReadInt64Field(c_val, "created_at_ms", &c.created_at_ms);
    ReadInt64Field(c_val, "updated_at_ms", &c.updated_at_ms);
    if (!ParseContainerProxyField(c_val, &c.proxy)) {
      c.proxy = MakeInheritProxyConfig();
      ++parse_repaired;
    }
    raw.containers.push_back(std::move(c));
  }

  if (const JsonValue* rules_arr = root.Find("site_rules")) {
    if (rules_arr->type == JsonValue::Type::kArray) {
      for (const JsonValue& r_val : rules_arr->array_val) {
        if (r_val.type != JsonValue::Type::kObject) {
          ++parse_dropped;
          continue;
        }
        SiteRule rule;
        if (!ReadStringField(r_val, "host", &rule.host) ||
            !ReadStringField(r_val, "container_id", &rule.container_id)) {
          ++parse_dropped;
          continue;
        }
        if (!ReadBoolField(r_val, "include_subdomains",
                           &rule.include_subdomains)) {
          rule.include_subdomains = true;
          ++parse_repaired;
        }
        ReadInt64Field(r_val, "created_at_ms", &rule.created_at_ms);
        raw.site_rules.push_back(std::move(rule));
      }
    } else {
      ++parse_repaired;
    }
  } else {
    ++parse_repaired;
  }

  size_t model_repaired = 0;
  size_t model_dropped = 0;
  result.model = ContainerModel::RebuildAndRepair(
      std::move(raw), &model_repaired, &model_dropped);
  result.repaired_entries = parse_repaired + model_repaired;
  result.dropped_entries = parse_dropped + model_dropped;

  if (newer_schema) {
    result.status = StoreParseStatus::kNewerSchemaVersion;
  } else if (result.repaired_entries > 0 || result.dropped_entries > 0) {
    result.status = StoreParseStatus::kRecoveredPartial;
  } else {
    result.status = StoreParseStatus::kOk;
  }
  return result;
}

StoreIoStatus SaveContainerStoreFile(std::string_view file_path_utf8,
                                     const ContainerModel& model,
                                     bool can_safely_overwrite) {
  if (!can_safely_overwrite) {
    return StoreIoStatus::kNewerSchemaVersion;
  }
  if (file_path_utf8.empty()) {
    return StoreIoStatus::kIoError;
  }
  const std::string payload = SerializeContainerState(model);
  return WriteAtomically(Utf8ToPath(file_path_utf8), payload)
             ? StoreIoStatus::kOk
             : StoreIoStatus::kIoError;
}

StoreLoadResult LoadContainerStoreFile(std::string_view file_path_utf8,
                                       const LoadOptions& options) {
  StoreLoadResult out;
  if (file_path_utf8.empty()) {
    out.status = StoreIoStatus::kIoError;
    return out;
  }

  const std::filesystem::path path = Utf8ToPath(file_path_utf8);
  std::error_code ec;
  if (!std::filesystem::exists(path, ec)) {
    out.status = ec ? StoreIoStatus::kIoError : StoreIoStatus::kNotFound;
    out.model = options.seed_default_presets_if_missing
                    ? ContainerModel::CreateWithDefaultPresets(options.now_ms)
                    : ContainerModel();
    return out;
  }

  const uintmax_t size = std::filesystem::file_size(path, ec);
  if (ec) {
    out.status = StoreIoStatus::kIoError;
    out.model = ContainerModel();
    return out;
  }
  if (size > kMaxStorePayloadBytes) {
    out.status = StoreIoStatus::kFallbackToDefault;
    out.model = ContainerModel();
    if (options.quarantine_corrupt_file) {
      QuarantineCorruptFile(path, &out.backup_path);
    }
    return out;
  }

  std::ifstream in(path, std::ios::binary);
  if (!in.is_open()) {
    out.status = StoreIoStatus::kIoError;
    out.model = ContainerModel();
    return out;
  }
  std::string payload(static_cast<size_t>(size), '\0');
  if (size > 0) {
    in.read(payload.data(), static_cast<std::streamsize>(size));
    if (!in) {
      out.status = StoreIoStatus::kIoError;
      out.model = ContainerModel();
      return out;
    }
  }

  StoreParseResult parsed = ParseContainerState(payload);
  out.model = std::move(parsed.model);
  out.parsed_schema_version = parsed.parsed_schema_version;
  out.repaired_entries = parsed.repaired_entries;
  out.dropped_entries = parsed.dropped_entries;

  switch (parsed.status) {
    case StoreParseStatus::kOk:
      out.status = StoreIoStatus::kOk;
      break;
    case StoreParseStatus::kRecoveredPartial:
      out.status = StoreIoStatus::kRecoveredPartial;
      if (options.quarantine_corrupt_file) {
        QuarantineCorruptFile(path, &out.backup_path);
      }
      break;
    case StoreParseStatus::kNewerSchemaVersion:
      out.status = StoreIoStatus::kNewerSchemaVersion;
      break;
    case StoreParseStatus::kFallbackToDefault:
      out.status = StoreIoStatus::kFallbackToDefault;
      if (options.quarantine_corrupt_file) {
        QuarantineCorruptFile(path, &out.backup_path);
      }
      break;
  }
  return out;
}

bool QuarantineContainerStoreFile(std::string_view file_path_utf8,
                                  std::string* out_backup_path) {
  if (file_path_utf8.empty()) {
    return false;
  }
  const std::filesystem::path path = Utf8ToPath(file_path_utf8);
  std::error_code ec;
  if (!std::filesystem::exists(path, ec) || ec) {
    return false;
  }
  return QuarantineCorruptFile(path, out_backup_path);
}

}  // namespace boring::containers
