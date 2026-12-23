// Copyright 2026 boring. BSD style license.

#include "components/boring/shortcuts/shortcut_store.h"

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

namespace boring::shortcuts {

namespace {

constexpr size_t kMaxJsonDepth = 16;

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
        uint_val <=
            static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
      return static_cast<int64_t>(uint_val);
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

}  // namespace

std::string SerializeShortcutStore(const ShortcutOverrideMap& overrides) {
  const SanitizeShortcutMapResult sanitized =
      SanitizeShortcutOverrides(overrides);

  std::string out;
  out.reserve(128 + sanitized.overrides.size() * 48);
  out.append("{\"schema_version\":");
  out.append(std::to_string(kShortcutSchemaVersion));
  out.append(",\"overrides\":{");
  bool first = true;
  for (const auto& [action_id, chord] : sanitized.overrides) {
    if (!first) {
      out.push_back(',');
    }
    first = false;
    AppendJsonString(action_id, &out);
    out.push_back(':');
    AppendJsonString(FormatShortcutChord(chord), &out);
  }
  out.append("}}\n");
  return out;
}

ShortcutParseResult ParseShortcutStore(std::string_view json) {
  ShortcutParseResult result;
  if (json.empty() || json.size() > kMaxStorePayloadBytes) {
    result.status = ShortcutStoreStatus::kFallbackToDefault;
    return result;
  }

  JsonValue root;
  JsonReader reader(json);
  if (!reader.ParseDocument(&root) || root.type != JsonValue::Type::kObject) {
    result.status = ShortcutStoreStatus::kFallbackToDefault;
    return result;
  }

  const JsonValue* version_val = root.Find("schema_version");
  const auto version =
      version_val ? version_val->AsInt64() : std::optional<int64_t>{};
  if (!version.has_value() || *version < 1) {
    result.status = ShortcutStoreStatus::kFallbackToDefault;
    return result;
  }
  const bool newer_schema = *version > kShortcutSchemaVersion;

  const JsonValue* overrides_val = root.Find("overrides");
  if (!overrides_val || overrides_val->type != JsonValue::Type::kObject) {
    result.status = ShortcutStoreStatus::kFallbackToDefault;
    return result;
  }

  ShortcutOverrideMap raw;
  size_t parse_dropped = 0;
  for (const auto& [action_id, chord_val] : overrides_val->obj_val) {
    if (chord_val.type != JsonValue::Type::kString) {
      ++parse_dropped;
      continue;
    }
    if (chord_val.str_val.empty()) {
      // Empty string means default / unbound; skip cleanly.
      continue;
    }
    auto parsed_chord = ParseShortcutChord(chord_val.str_val);
    if (!parsed_chord.has_value()) {
      ++parse_dropped;
      continue;
    }
    raw.emplace(action_id, std::move(*parsed_chord));
  }

  SanitizeShortcutMapResult sanitized = SanitizeShortcutOverrides(raw);
  result.overrides = std::move(sanitized.overrides);
  result.dropped_entries = parse_dropped + sanitized.dropped_entries;

  if (newer_schema) {
    result.status = ShortcutStoreStatus::kNewerSchemaVersion;
  } else if (result.dropped_entries > 0) {
    result.status = ShortcutStoreStatus::kRecoveredPartial;
  } else {
    result.status = ShortcutStoreStatus::kOk;
  }
  return result;
}

std::string SerializeShortcutSummaryJson(const ShortcutOverrideMap& overrides,
                                         bool is_off_the_record) {
  const SanitizeShortcutMapResult sanitized =
      SanitizeShortcutOverrides(overrides);
  const ShortcutOverrideMap effective =
      BuildEffectiveShortcutMap(sanitized.overrides);

  std::string out;
  out.reserve(2048);
  out.append("{\"schema_version\":");
  out.append(std::to_string(kShortcutSchemaVersion));
  out.append(",\"is_off_the_record\":");
  out.append(is_off_the_record ? "true" : "false");
  out.append(",\"actions\":[");

  const auto actions = GetRemappableShortcutActions();
  for (size_t i = 0; i < actions.size(); ++i) {
    const ShortcutActionSpec& spec = actions[i];
    if (i > 0) {
      out.push_back(',');
    }
    const bool customized = sanitized.overrides.contains(spec.action_id);
    std::string current_chord;
    if (auto it = effective.find(spec.action_id); it != effective.end()) {
      current_chord = FormatShortcutChord(it->second);
    }

    out.append("{\"action_id\":");
    AppendJsonString(spec.action_id, &out);
    out.append(",\"command_id\":");
    out.append(std::to_string(spec.command_id));
    out.append(",\"label\":");
    AppendJsonString(spec.label, &out);
    out.append(",\"category\":");
    AppendJsonString(spec.category, &out);
    out.append(",\"default_chord\":");
    AppendJsonString(spec.default_chord ? spec.default_chord : "", &out);
    out.append(",\"current_chord\":");
    AppendJsonString(current_chord, &out);
    out.append(",\"customized\":");
    out.append(customized ? "true" : "false");
    out.push_back('}');
  }

  out.append("]}");
  return out;
}

ShortcutStore::ShortcutStore(std::string profile_dir_utf8,
                             bool is_off_the_record)
    : profile_dir_utf8_(std::move(profile_dir_utf8)),
      is_off_the_record_(is_off_the_record) {}

std::string ShortcutStore::file_path_utf8() const {
  if (profile_dir_utf8_.empty()) {
    return "";
  }
  const std::filesystem::path full =
      Utf8ToPath(profile_dir_utf8_) / kShortcutsFileName;
  return PathToUtf8(full);
}

ShortcutLoadResult ShortcutStore::Load() const {
  ShortcutLoadResult out;
  if (profile_dir_utf8_.empty()) {
    out.status = ShortcutStoreStatus::kIoError;
    return out;
  }

  const std::filesystem::path path =
      Utf8ToPath(profile_dir_utf8_) / kShortcutsFileName;
  std::error_code ec;
  if (!std::filesystem::exists(path, ec)) {
    out.status =
        ec ? ShortcutStoreStatus::kIoError : ShortcutStoreStatus::kNotFound;
    return out;
  }

  const uintmax_t size = std::filesystem::file_size(path, ec);
  if (ec) {
    out.status = ShortcutStoreStatus::kIoError;
    return out;
  }
  if (size > kMaxStorePayloadBytes) {
    out.status = ShortcutStoreStatus::kFallbackToDefault;
    if (!is_off_the_record_) {
      QuarantineCorruptFile(path, &out.backup_path);
    }
    return out;
  }

  std::ifstream in(path, std::ios::binary);
  if (!in.is_open()) {
    out.status = ShortcutStoreStatus::kIoError;
    return out;
  }
  std::string payload(static_cast<size_t>(size), '\0');
  if (size > 0) {
    in.read(payload.data(), static_cast<std::streamsize>(size));
    if (!in) {
      out.status = ShortcutStoreStatus::kIoError;
      return out;
    }
  }

  ShortcutParseResult parsed = ParseShortcutStore(payload);
  out.status = parsed.status;
  out.overrides = std::move(parsed.overrides);
  out.dropped_entries = parsed.dropped_entries;

  if (out.status == ShortcutStoreStatus::kFallbackToDefault &&
      !is_off_the_record_) {
    QuarantineCorruptFile(path, &out.backup_path);
  }
  return out;
}

ShortcutSaveResult ShortcutStore::Save(
    const ShortcutOverrideMap& overrides) const {
  ShortcutSaveResult out;
  if (is_off_the_record_) {
    out.status = ShortcutStoreStatus::kReadOnlyOtr;
    return out;
  }
  if (profile_dir_utf8_.empty()) {
    out.status = ShortcutStoreStatus::kIoError;
    return out;
  }

  out.validation = ValidateShortcutMap(overrides);
  if (!out.validation.ok()) {
    out.status = ShortcutStoreStatus::kValidationError;
    return out;
  }

  const std::filesystem::path path =
      Utf8ToPath(profile_dir_utf8_) / kShortcutsFileName;
  const std::string payload = SerializeShortcutStore(overrides);
  out.status = WriteAtomically(path, payload) ? ShortcutStoreStatus::kOk
                                              : ShortcutStoreStatus::kIoError;
  return out;
}

ShortcutSaveResult ShortcutStore::ResetToDefaults() const {
  return Save(ShortcutOverrideMap{});
}

ShortcutOverrideMap ShortcutStore::LoadEffectiveBindings() const {
  const ShortcutLoadResult loaded = Load();
  return BuildEffectiveShortcutMap(loaded.overrides);
}

std::string ShortcutStore::BuildSummaryJson() const {
  const ShortcutLoadResult loaded = Load();
  return SerializeShortcutSummaryJson(loaded.overrides, is_off_the_record_);
}

}  // namespace boring::shortcuts
