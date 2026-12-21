// Copyright 2026 boring. BSD style license.

#include "components/boring/workspaces/workspace_store.h"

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

namespace boring::workspaces {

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
      // Schema only stores integer IDs and timestamps; store float as null so
      // typed accessors reject it cleanly without failing the whole document.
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

std::string SerializeWorkspaceState(const WorkspaceModel& model) {
  std::string out;
  out.reserve(512 + model.workspaces().size() * 192 +
              model.tabs().size() * 128 + model.groups().size() * 96);

  out.append("{\"schema_version\":");
  out.append(std::to_string(kWorkspaceSchemaVersion));
  out.append(",\"active_workspace_id\":");
  AppendJsonString(model.active_workspace_id(), &out);

  out.append(",\"mru_stack\":[");
  for (size_t i = 0; i < model.mru_stack().size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    AppendJsonString(model.mru_stack()[i], &out);
  }

  out.append("],\"workspaces\":[");
  const auto& workspaces = model.workspaces();
  for (size_t i = 0; i < workspaces.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    const Workspace& ws = workspaces[i];
    out.append("{\"id\":");
    AppendJsonString(ws.id, &out);
    out.append(",\"name\":");
    AppendJsonString(ws.name, &out);
    out.append(",\"icon_id\":");
    AppendJsonString(ws.icon_id, &out);
    out.append(",\"accent_id\":");
    AppendJsonString(ws.accent_id, &out);
    out.append(",\"is_default\":");
    AppendBool(ws.is_default, &out);
    out.append(",\"created_at_ms\":");
    out.append(std::to_string(ws.created_at_ms));
    out.append(",\"last_active_at_ms\":");
    out.append(std::to_string(ws.last_active_at_ms));
    out.append(",\"active_tab_id\":");
    out.append(std::to_string(ws.active_tab_id));
    out.append(",\"tab_ids\":[");
    for (size_t t = 0; t < ws.tab_ids.size(); ++t) {
      if (t > 0) {
        out.push_back(',');
      }
      out.append(std::to_string(ws.tab_ids[t]));
    }
    out.append("],\"group_ids\":[");
    for (size_t g = 0; g < ws.group_ids.size(); ++g) {
      if (g > 0) {
        out.push_back(',');
      }
      AppendJsonString(ws.group_ids[g], &out);
    }
    out.append("]}");
  }

  out.append("],\"tabs\":[");
  bool first_tab = true;
  for (const auto& [tid, tab] : model.tabs()) {
    if (!first_tab) {
      out.push_back(',');
    }
    first_tab = false;
    out.append("{\"id\":");
    out.append(std::to_string(tid));
    out.append(",\"url\":");
    AppendJsonString(tab.url, &out);
    out.append(",\"title\":");
    AppendJsonString(tab.title, &out);
    out.append(",\"group_id\":");
    AppendJsonString(tab.group_id, &out);
    out.append(",\"pinned\":");
    AppendBool(tab.pinned, &out);
    out.push_back('}');
  }

  out.append("],\"groups\":[");
  bool first_group = true;
  for (const auto& [gid, grp] : model.groups()) {
    if (!first_group) {
      out.push_back(',');
    }
    first_group = false;
    out.append("{\"id\":");
    AppendJsonString(gid, &out);
    out.append(",\"title\":");
    AppendJsonString(grp.title, &out);
    out.append(",\"color_id\":");
    AppendJsonString(grp.color_id, &out);
    out.append(",\"collapsed\":");
    AppendBool(grp.collapsed, &out);
    out.push_back('}');
  }

  out.append("],\"archived_tabs\":[");
  const auto& archived = model.archived_tabs();
  for (size_t i = 0; i < archived.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    const ArchivedTab& a = archived[i];
    out.append("{\"original_tab_id\":");
    out.append(std::to_string(a.original_tab_id));
    out.append(",\"source_workspace_id\":");
    AppendJsonString(a.source_workspace_id, &out);
    out.append(",\"source_workspace_name\":");
    AppendJsonString(a.source_workspace_name, &out);
    out.append(",\"url\":");
    AppendJsonString(a.url, &out);
    out.append(",\"title\":");
    AppendJsonString(a.title, &out);
    out.append(",\"group_id\":");
    AppendJsonString(a.group_id, &out);
    out.append(",\"archived_at_ms\":");
    out.append(std::to_string(a.archived_at_ms));
    out.push_back('}');
  }

  out.append("]}\n");
  return out;
}

StoreParseResult ParseWorkspaceState(std::string_view json) {
  StoreParseResult result;
  if (json.empty() || json.size() > kMaxStorePayloadBytes) {
    result.status = StoreParseStatus::kFallbackToDefault;
    result.model = WorkspaceModel();
    return result;
  }

  JsonReader reader(json);
  JsonValue root;
  if (!reader.ParseDocument(&root) || root.type != JsonValue::Type::kObject) {
    result.status = StoreParseStatus::kFallbackToDefault;
    result.model = WorkspaceModel();
    return result;
  }

  uint64_t schema_version = 0;
  if (!ReadUint64Field(root, "schema_version", &schema_version) ||
      schema_version == 0) {
    result.status = StoreParseStatus::kFallbackToDefault;
    result.model = WorkspaceModel();
    return result;
  }
  const bool newer_schema = schema_version > kWorkspaceSchemaVersion;

  const JsonValue* ws_array = root.Find("workspaces");
  if (!ws_array || ws_array->type != JsonValue::Type::kArray) {
    result.status = StoreParseStatus::kFallbackToDefault;
    result.model = WorkspaceModel();
    return result;
  }

  WorkspaceModel::RawState raw;
  size_t parse_repaired = 0;
  size_t parse_dropped = 0;

  if (!ReadStringField(root, "active_workspace_id", &raw.active_workspace_id)) {
    ++parse_repaired;
  }

  if (const JsonValue* mru = root.Find("mru_stack")) {
    if (mru->type == JsonValue::Type::kArray) {
      for (const JsonValue& item : mru->array_val) {
        if (item.type == JsonValue::Type::kString) {
          raw.mru_stack.push_back(item.str_val);
        } else {
          ++parse_dropped;
        }
      }
    } else {
      ++parse_repaired;
    }
  } else {
    ++parse_repaired;
  }

  for (const JsonValue& ws_val : ws_array->array_val) {
    if (ws_val.type != JsonValue::Type::kObject) {
      ++parse_dropped;
      continue;
    }
    Workspace ws;
    if (!ReadStringField(ws_val, "id", &ws.id)) {
      ++parse_dropped;
      continue;
    }
    if (!ReadStringField(ws_val, "name", &ws.name)) {
      ++parse_repaired;
    }
    if (!ReadStringField(ws_val, "icon_id", &ws.icon_id)) {
      ++parse_repaired;
    }
    if (!ReadStringField(ws_val, "accent_id", &ws.accent_id)) {
      ++parse_repaired;
    }
    ReadBoolField(ws_val, "is_default", &ws.is_default);
    ReadInt64Field(ws_val, "created_at_ms", &ws.created_at_ms);
    ReadInt64Field(ws_val, "last_active_at_ms", &ws.last_active_at_ms);
    ReadUint64Field(ws_val, "active_tab_id", &ws.active_tab_id);

    if (const JsonValue* tids = ws_val.Find("tab_ids")) {
      if (tids->type == JsonValue::Type::kArray) {
        for (const JsonValue& item : tids->array_val) {
          const auto id = item.AsUint64();
          if (id.has_value() && *id != kInvalidTabId) {
            ws.tab_ids.push_back(*id);
          } else {
            ++parse_dropped;
          }
        }
      } else {
        ++parse_repaired;
      }
    }

    if (const JsonValue* gids = ws_val.Find("group_ids")) {
      if (gids->type == JsonValue::Type::kArray) {
        for (const JsonValue& item : gids->array_val) {
          if (item.type == JsonValue::Type::kString && !item.str_val.empty()) {
            ws.group_ids.push_back(item.str_val);
          } else {
            ++parse_dropped;
          }
        }
      } else {
        ++parse_repaired;
      }
    }

    raw.workspaces.push_back(std::move(ws));
  }

  if (const JsonValue* tabs_val = root.Find("tabs")) {
    if (tabs_val->type == JsonValue::Type::kArray) {
      for (const JsonValue& item : tabs_val->array_val) {
        if (item.type != JsonValue::Type::kObject) {
          ++parse_dropped;
          continue;
        }
        WorkspaceTab tab;
        if (!ReadUint64Field(item, "id", &tab.id) || tab.id == kInvalidTabId) {
          ++parse_dropped;
          continue;
        }
        ReadStringField(item, "url", &tab.url);
        ReadStringField(item, "title", &tab.title);
        ReadStringField(item, "group_id", &tab.group_id);
        ReadBoolField(item, "pinned", &tab.pinned);
        if (raw.tabs.contains(tab.id)) {
          ++parse_repaired;
        }
        raw.tabs[tab.id] = std::move(tab);
      }
    } else {
      ++parse_repaired;
    }
  }

  if (const JsonValue* groups_val = root.Find("groups")) {
    if (groups_val->type == JsonValue::Type::kArray) {
      for (const JsonValue& item : groups_val->array_val) {
        if (item.type != JsonValue::Type::kObject) {
          ++parse_dropped;
          continue;
        }
        WorkspaceTabGroup grp;
        if (!ReadStringField(item, "id", &grp.id) || grp.id.empty()) {
          ++parse_dropped;
          continue;
        }
        ReadStringField(item, "title", &grp.title);
        ReadStringField(item, "color_id", &grp.color_id);
        ReadBoolField(item, "collapsed", &grp.collapsed);
        if (raw.groups.contains(grp.id)) {
          ++parse_repaired;
        }
        raw.groups[grp.id] = std::move(grp);
      }
    } else {
      ++parse_repaired;
    }
  }

  if (const JsonValue* arch_val = root.Find("archived_tabs")) {
    if (arch_val->type == JsonValue::Type::kArray) {
      for (const JsonValue& item : arch_val->array_val) {
        if (item.type != JsonValue::Type::kObject) {
          ++parse_dropped;
          continue;
        }
        ArchivedTab a;
        ReadUint64Field(item, "original_tab_id", &a.original_tab_id);
        ReadStringField(item, "source_workspace_id", &a.source_workspace_id);
        ReadStringField(item, "source_workspace_name",
                        &a.source_workspace_name);
        ReadStringField(item, "url", &a.url);
        ReadStringField(item, "title", &a.title);
        ReadStringField(item, "group_id", &a.group_id);
        ReadInt64Field(item, "archived_at_ms", &a.archived_at_ms);
        raw.archived_tabs.push_back(std::move(a));
      }
    } else {
      ++parse_repaired;
    }
  }

  size_t model_repaired = 0;
  size_t model_dropped = 0;
  result.model = WorkspaceModel::RebuildAndRepair(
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

StoreIoStatus SaveWorkspaceStoreFile(std::string_view file_path_utf8,
                                     const WorkspaceModel& model) {
  if (file_path_utf8.empty()) {
    return StoreIoStatus::kIoError;
  }
  const std::string payload = SerializeWorkspaceState(model);
  return WriteAtomically(Utf8ToPath(file_path_utf8), payload)
             ? StoreIoStatus::kOk
             : StoreIoStatus::kIoError;
}

StoreLoadResult LoadWorkspaceStoreFile(std::string_view file_path_utf8,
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
    out.model = WorkspaceModel();
    return out;
  }

  const uintmax_t size = std::filesystem::file_size(path, ec);
  if (ec) {
    out.status = StoreIoStatus::kIoError;
    out.model = WorkspaceModel();
    return out;
  }
  if (size > kMaxStorePayloadBytes) {
    out.status = StoreIoStatus::kFallbackToDefault;
    out.model = WorkspaceModel();
    if (options.quarantine_corrupt_file) {
      QuarantineCorruptFile(path, &out.backup_path);
    }
    return out;
  }

  std::ifstream in(path, std::ios::binary);
  if (!in.is_open()) {
    out.status = StoreIoStatus::kIoError;
    out.model = WorkspaceModel();
    return out;
  }
  std::string payload(static_cast<size_t>(size), '\0');
  if (size > 0) {
    in.read(payload.data(), static_cast<std::streamsize>(size));
    if (!in) {
      out.status = StoreIoStatus::kIoError;
      out.model = WorkspaceModel();
      return out;
    }
  }

  StoreParseResult parsed = ParseWorkspaceState(payload);
  out.model = std::move(parsed.model);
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

}  // namespace boring::workspaces
