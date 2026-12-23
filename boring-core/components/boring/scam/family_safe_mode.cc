// Copyright 2026 boring. BSD style license.

#include "components/boring/scam/family_safe_mode.h"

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
constexpr int64_t kMaxEpochSec = 4102444800LL;  // 2100-01-01T00:00:00Z

constexpr std::array<FamilySafePrefSpec, 6> kFamilySafePrefSpecs = {{
    {
        "boring.protection.no_scam_bypass",
        "No way past scam warnings",
        "Removes the continue anyway link on scam warnings.",
        true,
    },
    {
        "boring.protection.stop_takeovers",
        "Stop screen takeovers",
        "Blocks pages from locking the screen, keyboard, or pointer behind "
        "fake alerts.",
        true,
    },
    {
        "boring.protection.warn_scam_tricks",
        "Warn about scam tricks",
        "Guards against remote access tool downloads, clipboard shell "
        "commands, phone scams, fake browser updates, login impersonation, "
        "and lookalike sites.",
        true,
    },
    {
        kHttpsOnlyModeEnabledPref,
        "Always use HTTPS",
        "Warns before opening unencrypted HTTP sites.",
        true,
    },
    {
        "boring.hide_sponsored_results",
        "Hide sponsored search ads",
        "Removes paid search ads that frequently impersonate support desks "
        "and software downloads.",
        true,
    },
    {
        "boring.privacy.skip_redirects",
        "Skip tracking redirects",
        "Opens the real destination directly instead of passing through "
        "redirector pages.",
        true,
    },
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

  std::optional<bool> AsBool() const {
    if (type == Type::kBool) {
      return bool_val;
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

std::span<const FamilySafePrefSpec> GetFamilySafePrefSpecs() {
  return kFamilySafePrefSpecs;
}

const FamilySafePrefSpec* FindFamilySafePrefSpec(std::string_view pref_name) {
  for (const FamilySafePrefSpec& spec : kFamilySafePrefSpecs) {
    if (spec.pref_name == pref_name) {
      return &spec;
    }
  }
  return nullptr;
}

const char* FamilySafeStoreStatusToString(FamilySafeStoreStatus status) {
  switch (status) {
    case FamilySafeStoreStatus::kOk:
      return "ok";
    case FamilySafeStoreStatus::kNotFound:
      return "not_found";
    case FamilySafeStoreStatus::kRecoveredPartial:
      return "recovered_partial";
    case FamilySafeStoreStatus::kNewerSchemaVersion:
      return "newer_schema_version";
    case FamilySafeStoreStatus::kFallbackToDefault:
      return "fallback_to_default";
    case FamilySafeStoreStatus::kReadOnlyOtr:
      return "read_only_otr";
    case FamilySafeStoreStatus::kIoError:
      return "io_error";
  }
  return "io_error";
}

const FamilySafePrefSnapshotEntry* FamilySafeModeSnapshot::FindEntry(
    std::string_view pref_name) const {
  for (const FamilySafePrefSnapshotEntry& entry : entries) {
    if (entry.pref_name == pref_name) {
      return &entry;
    }
  }
  return nullptr;
}

std::string SerializeFamilySafeSnapshot(
    const FamilySafeModeSnapshot& snapshot) {
  std::string out;
  out.reserve(512);
  out.append("{\"schema_version\":");
  out.append(std::to_string(kFamilySafeModeSchemaVersion));
  out.append(",\"active\":");
  out.append(snapshot.active ? "true" : "false");
  out.append(",\"enabled_at_epoch_sec\":");
  out.append(std::to_string(ClampEpochSec(snapshot.enabled_at_epoch_sec)));
  out.append(",\"entries\":[");

  bool first = true;
  for (const FamilySafePrefSpec& spec : kFamilySafePrefSpecs) {
    const FamilySafePrefSnapshotEntry* entry =
        snapshot.FindEntry(spec.pref_name);
    if (!entry) {
      continue;
    }
    if (!first) {
      out.push_back(',');
    }
    first = false;
    out.append("{\"pref_name\":");
    AppendJsonString(entry->pref_name, &out);
    out.append(",\"had_user_value\":");
    out.append(entry->had_user_value ? "true" : "false");
    out.append(",\"previous_value\":");
    out.append(entry->previous_value ? "true" : "false");
    out.append(",\"skipped_managed\":");
    out.append(entry->skipped_managed ? "true" : "false");
    out.push_back('}');
  }
  out.append("]}\n");
  return out;
}

FamilySafeParseResult ParseFamilySafeSnapshot(std::string_view json) {
  FamilySafeParseResult result;
  if (json.empty() || json.size() > kMaxFamilySafeModePayloadBytes) {
    result.status = FamilySafeStoreStatus::kFallbackToDefault;
    return result;
  }

  JsonValue root;
  JsonReader reader(json);
  if (!reader.ParseDocument(&root) || root.type != JsonValue::Type::kObject) {
    result.status = FamilySafeStoreStatus::kFallbackToDefault;
    return result;
  }

  const JsonValue* version_val = root.Find("schema_version");
  const auto version =
      version_val ? version_val->AsInt64() : std::optional<int64_t>{};
  if (!version.has_value() || *version < 1) {
    result.status = FamilySafeStoreStatus::kFallbackToDefault;
    return result;
  }
  const bool newer_schema = *version > kFamilySafeModeSchemaVersion;

  const JsonValue* active_val = root.Find("active");
  const auto active =
      active_val ? active_val->AsBool() : std::optional<bool>{};
  if (!active.has_value()) {
    result.status = FamilySafeStoreStatus::kFallbackToDefault;
    return result;
  }

  const JsonValue* entries_val = root.Find("entries");
  if (!entries_val || entries_val->type != JsonValue::Type::kArray) {
    result.status = FamilySafeStoreStatus::kFallbackToDefault;
    return result;
  }

  result.snapshot.schema_version =
      static_cast<int>(std::min<int64_t>(*version, 1000000));
  result.snapshot.active = *active;
  if (const JsonValue* ts_val = root.Find("enabled_at_epoch_sec")) {
    if (const auto ts = ts_val->AsInt64()) {
      result.snapshot.enabled_at_epoch_sec = ClampEpochSec(*ts);
    }
  }

  std::map<std::string, FamilySafePrefSnapshotEntry> by_name;
  for (const JsonValue& item : entries_val->array_val) {
    if (item.type != JsonValue::Type::kObject) {
      ++result.dropped_entries;
      continue;
    }
    const JsonValue* name_val = item.Find("pref_name");
    const JsonValue* had_val = item.Find("had_user_value");
    const JsonValue* prev_val = item.Find("previous_value");
    const JsonValue* managed_val = item.Find("skipped_managed");
    if (!name_val || name_val->type != JsonValue::Type::kString ||
        !FindFamilySafePrefSpec(name_val->str_val) || !had_val ||
        !had_val->AsBool().has_value() || !prev_val ||
        !prev_val->AsBool().has_value() || !managed_val ||
        !managed_val->AsBool().has_value()) {
      ++result.dropped_entries;
      continue;
    }
    if (by_name.contains(name_val->str_val)) {
      ++result.dropped_entries;
      continue;
    }
    FamilySafePrefSnapshotEntry entry;
    entry.pref_name = name_val->str_val;
    entry.had_user_value = *had_val->AsBool();
    entry.previous_value = *prev_val->AsBool();
    entry.skipped_managed = *managed_val->AsBool();
    by_name.emplace(entry.pref_name, std::move(entry));
  }

  for (const FamilySafePrefSpec& spec : kFamilySafePrefSpecs) {
    auto it = by_name.find(std::string(spec.pref_name));
    if (it != by_name.end()) {
      result.snapshot.entries.push_back(std::move(it->second));
    }
  }

  if (newer_schema) {
    result.status = FamilySafeStoreStatus::kNewerSchemaVersion;
  } else if (result.dropped_entries > 0) {
    result.status = FamilySafeStoreStatus::kRecoveredPartial;
  } else {
    result.status = FamilySafeStoreStatus::kOk;
  }
  return result;
}

FamilySafeModeStatus EvaluateFamilySafeMode(
    const FamilySafePrefStore* prefs,
    const FamilySafeModeSnapshot& snapshot,
    bool is_off_the_record,
    bool can_safely_overwrite) {
  FamilySafeModeStatus out;
  out.active = snapshot.active;
  out.is_off_the_record = is_off_the_record;
  out.newer_schema_version = !can_safely_overwrite;
  out.enabled_at_epoch_sec = snapshot.active ? snapshot.enabled_at_epoch_sec : 0;
  out.total_prefs = kFamilySafePrefSpecs.size();

  size_t unlocked_available = 0;
  size_t unlocked_hardened = 0;
  for (const FamilySafePrefSpec& spec : kFamilySafePrefSpecs) {
    FamilySafePrefLiveState state;
    state.pref_name = std::string(spec.pref_name);
    state.label = std::string(spec.label);
    state.description = std::string(spec.description);
    state.target_value = spec.target_value;
    if (prefs && prefs->HasPref(spec.pref_name)) {
      state.available = true;
      state.managed = prefs->IsManaged(spec.pref_name);
      state.current_value = prefs->GetBool(spec.pref_name);
      state.hardened = (state.current_value == spec.target_value);
      if (state.hardened) {
        ++out.hardened_prefs;
      }
      if (state.managed) {
        ++out.managed_prefs;
      } else {
        ++unlocked_available;
        if (state.hardened) {
          ++unlocked_hardened;
        }
      }
    }
    out.prefs.push_back(std::move(state));
  }

  out.all_unlocked_hardened =
      unlocked_available > 0 && unlocked_hardened == unlocked_available;
  out.drifted = out.active && !out.all_unlocked_hardened;
  out.can_change =
      !is_off_the_record && can_safely_overwrite && unlocked_available > 0;
  out.can_revert = out.active && out.can_change && !snapshot.entries.empty();
  return out;
}

FamilySafeModeSnapshot BuildEnableFamilySafeSnapshot(
    const FamilySafePrefStore* prefs,
    const FamilySafeModeSnapshot& existing,
    int64_t now_epoch_sec) {
  FamilySafeModeSnapshot next;
  next.schema_version = kFamilySafeModeSchemaVersion;
  next.active = true;
  next.enabled_at_epoch_sec =
      (existing.active && existing.enabled_at_epoch_sec > 0)
          ? existing.enabled_at_epoch_sec
          : (now_epoch_sec > 0 ? ClampEpochSec(now_epoch_sec)
                               : CurrentUtcEpochSec());

  for (const FamilySafePrefSpec& spec : kFamilySafePrefSpecs) {
    if (existing.active) {
      if (const FamilySafePrefSnapshotEntry* prior =
              existing.FindEntry(spec.pref_name)) {
        // Preserve the original baseline unless the pref was previously skipped
        // due to GPO management and is now unmanaged; in that case capture its
        // current unmanaged baseline so Revert can restore it cleanly.
        if (!prior->skipped_managed || !prefs ||
            !prefs->HasPref(spec.pref_name) ||
            prefs->IsManaged(spec.pref_name)) {
          next.entries.push_back(*prior);
          continue;
        }
      }
    }
    if (!prefs || !prefs->HasPref(spec.pref_name)) {
      continue;
    }
    FamilySafePrefSnapshotEntry entry;
    entry.pref_name = std::string(spec.pref_name);
    entry.skipped_managed = prefs->IsManaged(spec.pref_name);
    if (!entry.skipped_managed) {
      entry.had_user_value = prefs->HasUserValue(spec.pref_name);
      entry.previous_value = prefs->GetBool(spec.pref_name);
    }
    next.entries.push_back(std::move(entry));
  }
  return next;
}

size_t ApplyFamilySafeHardening(FamilySafePrefStore* prefs,
                                bool is_off_the_record,
                                size_t* out_skipped_managed) {
  size_t skipped = 0;
  size_t changed = 0;
  if (is_off_the_record || !prefs) {
    if (out_skipped_managed) {
      *out_skipped_managed = 0;
    }
    return 0;
  }
  for (const FamilySafePrefSpec& spec : kFamilySafePrefSpecs) {
    if (!prefs->HasPref(spec.pref_name)) {
      continue;
    }
    if (prefs->IsManaged(spec.pref_name)) {
      ++skipped;
      continue;
    }
    if (prefs->GetBool(spec.pref_name) != spec.target_value ||
        !prefs->HasUserValue(spec.pref_name)) {
      prefs->SetBool(spec.pref_name, spec.target_value);
      ++changed;
    }
  }
  if (out_skipped_managed) {
    *out_skipped_managed = skipped;
  }
  return changed;
}

size_t ApplyFamilySafeRevert(FamilySafePrefStore* prefs,
                             const FamilySafeModeSnapshot& snapshot,
                             bool is_off_the_record,
                             size_t* out_skipped_managed) {
  size_t skipped = 0;
  size_t changed = 0;
  if (is_off_the_record || !prefs || !snapshot.active) {
    if (out_skipped_managed) {
      *out_skipped_managed = 0;
    }
    return 0;
  }
  for (const FamilySafePrefSnapshotEntry& entry : snapshot.entries) {
    if (!FindFamilySafePrefSpec(entry.pref_name) ||
        !prefs->HasPref(entry.pref_name)) {
      continue;
    }
    // Never touch a pref that was managed when enabled OR is managed now.
    if (entry.skipped_managed || prefs->IsManaged(entry.pref_name)) {
      ++skipped;
      continue;
    }
    if (entry.had_user_value) {
      prefs->SetBool(entry.pref_name, entry.previous_value);
    } else {
      prefs->ClearUserValue(entry.pref_name);
    }
    ++changed;
  }
  if (out_skipped_managed) {
    *out_skipped_managed = skipped;
  }
  return changed;
}

FamilySafeSnapshotStore::FamilySafeSnapshotStore(std::string profile_dir_utf8,
                                                 bool is_off_the_record)
    : profile_dir_utf8_(std::move(profile_dir_utf8)),
      is_off_the_record_(is_off_the_record) {}

std::string FamilySafeSnapshotStore::file_path_utf8() const {
  if (profile_dir_utf8_.empty()) {
    return "";
  }
  const std::filesystem::path full =
      Utf8ToPath(profile_dir_utf8_) / kFamilySafeModeFileName;
  return PathToUtf8(full);
}

FamilySafeLoadResult FamilySafeSnapshotStore::Load() const {
  FamilySafeLoadResult out;
  if (profile_dir_utf8_.empty()) {
    out.status = FamilySafeStoreStatus::kIoError;
    return out;
  }

  const std::filesystem::path path =
      Utf8ToPath(profile_dir_utf8_) / kFamilySafeModeFileName;
  std::error_code ec;
  if (!std::filesystem::exists(path, ec)) {
    out.status =
        ec ? FamilySafeStoreStatus::kIoError : FamilySafeStoreStatus::kNotFound;
    return out;
  }

  const uintmax_t size = std::filesystem::file_size(path, ec);
  if (ec) {
    out.status = FamilySafeStoreStatus::kIoError;
    return out;
  }
  if (size > kMaxFamilySafeModePayloadBytes) {
    out.status = FamilySafeStoreStatus::kFallbackToDefault;
    if (!is_off_the_record_) {
      QuarantineCorruptFile(path, &out.backup_path);
    }
    return out;
  }

  std::ifstream in(path, std::ios::binary);
  if (!in.is_open()) {
    out.status = FamilySafeStoreStatus::kIoError;
    return out;
  }
  std::string payload(static_cast<size_t>(size), '\0');
  if (size > 0) {
    in.read(payload.data(), static_cast<std::streamsize>(size));
    if (!in) {
      out.status = FamilySafeStoreStatus::kIoError;
      return out;
    }
  }

  FamilySafeParseResult parsed = ParseFamilySafeSnapshot(payload);
  out.status = parsed.status;
  out.snapshot = std::move(parsed.snapshot);
  out.dropped_entries = parsed.dropped_entries;

  if (out.status == FamilySafeStoreStatus::kFallbackToDefault &&
      !is_off_the_record_) {
    QuarantineCorruptFile(path, &out.backup_path);
  }
  return out;
}

FamilySafeStoreStatus FamilySafeSnapshotStore::Save(
    const FamilySafeModeSnapshot& snapshot) const {
  if (is_off_the_record_) {
    return FamilySafeStoreStatus::kReadOnlyOtr;
  }
  if (profile_dir_utf8_.empty()) {
    return FamilySafeStoreStatus::kIoError;
  }
  const std::filesystem::path path =
      Utf8ToPath(profile_dir_utf8_) / kFamilySafeModeFileName;
  const std::string payload = SerializeFamilySafeSnapshot(snapshot);
  return WriteAtomically(path, payload) ? FamilySafeStoreStatus::kOk
                                        : FamilySafeStoreStatus::kIoError;
}

FamilySafeActionResult EnableFamilySafeMode(
    const FamilySafeSnapshotStore& store,
    FamilySafePrefStore* prefs,
    int64_t now_epoch_sec) {
  FamilySafeActionResult result;
  if (store.is_off_the_record()) {
    result.status = FamilySafeStoreStatus::kReadOnlyOtr;
    return result;
  }
  if (!prefs) {
    result.status = FamilySafeStoreStatus::kIoError;
    return result;
  }

  const FamilySafeLoadResult loaded = store.Load();
  if (!loaded.can_safely_overwrite()) {
    result.status = FamilySafeStoreStatus::kNewerSchemaVersion;
    result.snapshot = loaded.snapshot;
    return result;
  }

  FamilySafeModeSnapshot next =
      BuildEnableFamilySafeSnapshot(prefs, loaded.snapshot, now_epoch_sec);
  // Persist the baseline snapshot atomically BEFORE mutating any preference so
  // even an abrupt crash preserves the exact revert state.
  const FamilySafeStoreStatus saved = store.Save(next);
  if (saved != FamilySafeStoreStatus::kOk) {
    result.status = saved;
    return result;
  }

  result.changed_prefs = ApplyFamilySafeHardening(
      prefs, /*is_off_the_record=*/false, &result.skipped_managed_prefs);
  result.snapshot = std::move(next);
  result.status = FamilySafeStoreStatus::kOk;
  return result;
}

FamilySafeActionResult RevertFamilySafeMode(
    const FamilySafeSnapshotStore& store,
    FamilySafePrefStore* prefs) {
  FamilySafeActionResult result;
  if (store.is_off_the_record()) {
    result.status = FamilySafeStoreStatus::kReadOnlyOtr;
    return result;
  }
  if (!prefs) {
    result.status = FamilySafeStoreStatus::kIoError;
    return result;
  }

  const FamilySafeLoadResult loaded = store.Load();
  if (!loaded.can_safely_overwrite()) {
    result.status = FamilySafeStoreStatus::kNewerSchemaVersion;
    result.snapshot = loaded.snapshot;
    return result;
  }
  if (!loaded.snapshot.active) {
    result.status = FamilySafeStoreStatus::kOk;
    result.snapshot = loaded.snapshot;
    return result;
  }

  result.changed_prefs =
      ApplyFamilySafeRevert(prefs, loaded.snapshot, /*is_off_the_record=*/false,
                            &result.skipped_managed_prefs);
  FamilySafeModeSnapshot cleared;
  cleared.schema_version = kFamilySafeModeSchemaVersion;
  cleared.active = false;
  cleared.enabled_at_epoch_sec = 0;
  const FamilySafeStoreStatus saved = store.Save(cleared);
  result.status = saved;
  result.snapshot = std::move(cleared);
  return result;
}

}  // namespace boring
