// Copyright 2026 boring. BSD style license.

#include "components/boring/folder_copy/folder_sync_merge.h"

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace boring::folder_copy {

namespace {

constexpr size_t kMaxJsonDepth = 16;

bool HasControlChars(std::string_view s) {
  for (unsigned char c : s) {
    if (c < 0x20 || c == 0x7f) {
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

bool IsValidBookmark(const SyncBookmark& b) {
  if (b.id.empty() || b.id.size() > 256 || HasControlChars(b.id) ||
      b.title.size() > kMaxSyncStringBytes ||
      b.folder_path.size() > 1024 || HasControlChars(b.folder_path)) {
    return false;
  }
  if (!b.deleted) {
    return IsAllowedSyncBookmarkUrl(b.url);
  }
  return b.url.empty() || b.url.size() <= 4096;
}

bool IsValidSetting(const SyncSetting& s) {
  if (s.key.empty() || s.key.size() > 256 || HasControlChars(s.key) ||
      IsBlockedSensitiveSettingKey(s.key) ||
      s.value_json.size() > kMaxSyncStringBytes) {
    return false;
  }
  return true;
}

bool IsValidCustomRule(const SyncCustomRule& r) {
  if (r.id.empty() || r.id.size() > 1024 || HasControlChars(r.id) ||
      r.rule_text.size() > 4096) {
    return false;
  }
  if (!r.deleted && r.rule_text.empty()) {
    return false;
  }
  return true;
}

// Deterministic tie-breaker when two distinct values carry an identical
// (timestamp_ms, counter, device_id) tuple so Merge(A, B) == Merge(B, A)
// holds even under malformed clock/counter collisions.
int CompareBookmarkTie(const SyncBookmark& a, const SyncBookmark& b) {
  if (a.deleted != b.deleted) {
    return a.deleted ? 1 : -1;
  }
  if (a.url != b.url) {
    return a.url < b.url ? -1 : 1;
  }
  if (a.title != b.title) {
    return a.title < b.title ? -1 : 1;
  }
  if (a.folder_path != b.folder_path) {
    return a.folder_path < b.folder_path ? -1 : 1;
  }
  if (a.position != b.position) {
    return a.position < b.position ? -1 : 1;
  }
  return 0;
}

int CompareSettingTie(const SyncSetting& a, const SyncSetting& b) {
  if (a.deleted != b.deleted) {
    return a.deleted ? 1 : -1;
  }
  if (a.value_json != b.value_json) {
    return a.value_json < b.value_json ? -1 : 1;
  }
  return 0;
}

int CompareRuleTie(const SyncCustomRule& a, const SyncCustomRule& b) {
  if (a.deleted != b.deleted) {
    return a.deleted ? 1 : -1;
  }
  if (a.rule_text != b.rule_text) {
    return a.rule_text < b.rule_text ? -1 : 1;
  }
  return 0;
}

template <typename T, typename TieCompare>
void MergeMap(const std::map<std::string, T>& local_map,
              const std::map<std::string, T>& remote_map,
              TieCompare tie_compare,
              std::map<std::string, T>* out_map,
              size_t* conflicts_resolved,
              size_t* tombstones_applied) {
  auto it_l = local_map.begin();
  auto it_r = remote_map.begin();
  while (it_l != local_map.end() || it_r != remote_map.end()) {
    if (it_r == remote_map.end() ||
        (it_l != local_map.end() && it_l->first < it_r->first)) {
      out_map->emplace(it_l->first, it_l->second);
      ++it_l;
    } else if (it_l == local_map.end() || it_r->first < it_l->first) {
      out_map->emplace(it_r->first, it_r->second);
      ++it_r;
    } else {
      const T& l = it_l->second;
      const T& r = it_r->second;
      if (l == r) {
        out_map->emplace(it_l->first, l);
      } else {
        ++(*conflicts_resolved);
        int cmp = CompareRevision(l.rev, r.rev);
        if (cmp == 0) {
          cmp = tie_compare(l, r);
        }
        const T& winner = (cmp >= 0) ? l : r;
        if (!l.deleted && winner.deleted) {
          ++(*tombstones_applied);
        }
        out_map->emplace(it_l->first, winner);
      }
      ++it_l;
      ++it_r;
    }
  }
}

bool DropTriggersWipeGuard(size_t before_live,
                           size_t after_live,
                           const MergeOptions& options) {
  if (before_live < options.min_live_items_for_wipe_guard ||
      after_live >= before_live) {
    return false;
  }
  const size_t dropped = before_live - after_live;
  const double ratio =
      static_cast<double>(dropped) / static_cast<double>(before_live);
  const double clamped_threshold =
      std::clamp(options.max_drop_ratio, 0.0, 1.0);
  return ratio >= clamped_threshold;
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

void AppendRevisionJson(const ItemRevision& rev, std::string* out) {
  out->append("{\"ts\":");
  out->append(std::to_string(rev.timestamp_ms));
  out->append(",\"c\":");
  out->append(std::to_string(rev.counter));
  out->append(",\"dev\":");
  AppendJsonString(rev.device_id, out);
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
    auto it = obj_val.find(std::string(key));
    return it == obj_val.end() ? nullptr : &it->second;
  }
};

class JsonReader {
 public:
  explicit JsonReader(std::string_view input) : input_(input) {}

  bool ParseDocument(JsonValue* out) {
    SkipWs();
    if (Eof()) {
      truncated_ = true;
      return false;
    }
    if (!ParseValue(out, 0)) {
      return false;
    }
    SkipWs();
    if (!Eof()) {
      corrupt_ = true;
      return false;
    }
    return true;
  }

  bool ParseSingleObjectAt(size_t offset, JsonValue* out, size_t* next_offset) {
    pos_ = offset;
    truncated_ = false;
    corrupt_ = false;
    SkipWs();
    if (Eof() || Peek() != '{') {
      return false;
    }
    if (!ParseObject(out, 0)) {
      return false;
    }
    if (next_offset) {
      *next_offset = pos_;
    }
    return true;
  }

  bool truncated() const { return truncated_; }
  bool corrupt() const { return corrupt_; }

 private:
  bool Eof() const { return pos_ >= input_.size(); }
  char Peek() const { return input_[pos_]; }

  void SkipWs() {
    while (!Eof()) {
      const char c = input_[pos_];
      if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
        ++pos_;
      } else {
        break;
      }
    }
  }

  bool ParseValue(JsonValue* out, size_t depth) {
    if (depth > kMaxJsonDepth) {
      corrupt_ = true;
      return false;
    }
    SkipWs();
    if (Eof()) {
      truncated_ = true;
      return false;
    }
    const char c = Peek();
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
    if (c == 't' || c == 'f') {
      return ParseBool(out);
    }
    if (c == 'n') {
      return ParseNull(out);
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
      return ParseNumber(out);
    }
    corrupt_ = true;
    return false;
  }

  bool ParseNull(JsonValue* out) {
    if (input_.size() - pos_ < 4) {
      truncated_ = true;
      return false;
    }
    if (input_.substr(pos_, 4) != "null") {
      corrupt_ = true;
      return false;
    }
    pos_ += 4;
    out->type = JsonValue::Type::kNull;
    return true;
  }

  bool ParseBool(JsonValue* out) {
    if (input_.substr(pos_, 4) == "true") {
      pos_ += 4;
      out->type = JsonValue::Type::kBool;
      out->bool_val = true;
      return true;
    }
    if (input_.substr(pos_, 5) == "false") {
      pos_ += 5;
      out->type = JsonValue::Type::kBool;
      out->bool_val = false;
      return true;
    }
    if (std::string_view("true").starts_with(input_.substr(pos_)) ||
        std::string_view("false").starts_with(input_.substr(pos_))) {
      truncated_ = true;
    } else {
      corrupt_ = true;
    }
    return false;
  }

  bool ParseNumber(JsonValue* out) {
    const size_t start = pos_;
    bool negative = false;
    if (Peek() == '-') {
      negative = true;
      ++pos_;
    }
    if (Eof()) {
      truncated_ = true;
      return false;
    }
    const size_t digits_start = pos_;
    while (!Eof() && input_[pos_] >= '0' && input_[pos_] <= '9') {
      ++pos_;
    }
    if (pos_ == digits_start) {
      corrupt_ = true;
      return false;
    }
    // Reject floating point / exponents for integer snapshot fields.
    if (!Eof() && (input_[pos_] == '.' || input_[pos_] == 'e' ||
                   input_[pos_] == 'E')) {
      corrupt_ = true;
      return false;
    }
    const std::string_view token = input_.substr(start, pos_ - start);
    if (negative) {
      int64_t val = 0;
      auto res = std::from_chars(token.data(), token.data() + token.size(),
                                 val);
      if (res.ec != std::errc{} || res.ptr != token.data() + token.size()) {
        corrupt_ = true;
        return false;
      }
      out->type = JsonValue::Type::kInt;
      out->int_val = val;
      return true;
    }
    uint64_t uval = 0;
    auto res =
        std::from_chars(token.data(), token.data() + token.size(), uval);
    if (res.ec != std::errc{} || res.ptr != token.data() + token.size()) {
      corrupt_ = true;
      return false;
    }
    out->type = JsonValue::Type::kUint;
    out->uint_val = uval;
    if (uval <= static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
      out->int_val = static_cast<int64_t>(uval);
    }
    return true;
  }

  bool ParseHex4(uint32_t* code) {
    if (input_.size() - pos_ < 4) {
      truncated_ = true;
      return false;
    }
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) {
      const char c = input_[pos_++];
      v <<= 4;
      if (c >= '0' && c <= '9') {
        v |= static_cast<uint32_t>(c - '0');
      } else if (c >= 'a' && c <= 'f') {
        v |= static_cast<uint32_t>(c - 'a' + 10);
      } else if (c >= 'A' && c <= 'F') {
        v |= static_cast<uint32_t>(c - 'A' + 10);
      } else {
        corrupt_ = true;
        return false;
      }
    }
    *code = v;
    return true;
  }

  static void AppendUtf8(uint32_t cp, std::string* out) {
    if (cp <= 0x7fu) {
      out->push_back(static_cast<char>(cp));
    } else if (cp <= 0x7ffu) {
      out->push_back(static_cast<char>(0xc0u | (cp >> 6)));
      out->push_back(static_cast<char>(0x80u | (cp & 0x3fu)));
    } else if (cp <= 0xffffu) {
      out->push_back(static_cast<char>(0xe0u | (cp >> 12)));
      out->push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3fu)));
      out->push_back(static_cast<char>(0x80u | (cp & 0x3fu)));
    } else {
      out->push_back(static_cast<char>(0xf0u | (cp >> 18)));
      out->push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3fu)));
      out->push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3fu)));
      out->push_back(static_cast<char>(0x80u | (cp & 0x3fu)));
    }
  }

  bool ParseString(std::string* out) {
    out->clear();
    if (Eof() || Peek() != '"') {
      corrupt_ = true;
      return false;
    }
    ++pos_;
    while (!Eof()) {
      const unsigned char c = static_cast<unsigned char>(input_[pos_++]);
      if (c == '"') {
        return true;
      }
      if (c < 0x20) {
        corrupt_ = true;
        return false;
      }
      if (c == '\\') {
        if (Eof()) {
          truncated_ = true;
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
            if (cp >= 0xd800u && cp <= 0xdbffu) {
              if (input_.size() - pos_ < 6 || input_[pos_] != '\\' ||
                  input_[pos_ + 1] != 'u') {
                corrupt_ = true;
                return false;
              }
              pos_ += 2;
              uint32_t low = 0;
              if (!ParseHex4(&low) || low < 0xdc00u || low > 0xdfffu) {
                corrupt_ = true;
                return false;
              }
              cp = 0x10000u + (((cp - 0xd800u) << 10) | (low - 0xdc00u));
            }
            AppendUtf8(cp, out);
            break;
          }
          default:
            corrupt_ = true;
            return false;
        }
      } else {
        out->push_back(static_cast<char>(c));
      }
      if (out->size() > kMaxSyncStringBytes * 2) {
        corrupt_ = true;
        return false;
      }
    }
    truncated_ = true;
    return false;
  }

  bool ParseArray(JsonValue* out, size_t depth) {
    out->type = JsonValue::Type::kArray;
    out->array_val.clear();
    ++pos_;  // '['
    SkipWs();
    if (Eof()) {
      truncated_ = true;
      return false;
    }
    if (Peek() == ']') {
      ++pos_;
      return true;
    }
    while (true) {
      JsonValue elem;
      if (!ParseValue(&elem, depth)) {
        return false;
      }
      out->array_val.push_back(std::move(elem));
      SkipWs();
      if (Eof()) {
        truncated_ = true;
        return false;
      }
      if (Peek() == ']') {
        ++pos_;
        return true;
      }
      if (Peek() != ',') {
        corrupt_ = true;
        return false;
      }
      ++pos_;
    }
  }

  bool ParseObject(JsonValue* out, size_t depth) {
    out->type = JsonValue::Type::kObject;
    out->obj_val.clear();
    ++pos_;  // '{'
    SkipWs();
    if (Eof()) {
      truncated_ = true;
      return false;
    }
    if (Peek() == '}') {
      ++pos_;
      return true;
    }
    while (true) {
      SkipWs();
      if (Eof()) {
        truncated_ = true;
        return false;
      }
      if (Peek() != '"') {
        corrupt_ = true;
        return false;
      }
      std::string key;
      if (!ParseString(&key)) {
        return false;
      }
      SkipWs();
      if (Eof()) {
        truncated_ = true;
        return false;
      }
      if (Peek() != ':') {
        corrupt_ = true;
        return false;
      }
      ++pos_;
      JsonValue val;
      if (!ParseValue(&val, depth)) {
        return false;
      }
      out->obj_val[std::move(key)] = std::move(val);
      SkipWs();
      if (Eof()) {
        truncated_ = true;
        return false;
      }
      if (Peek() == '}') {
        ++pos_;
        return true;
      }
      if (Peek() != ',') {
        corrupt_ = true;
        return false;
      }
      ++pos_;
    }
  }

  std::string_view input_;
  size_t pos_ = 0;
  bool truncated_ = false;
  bool corrupt_ = false;
};

bool ExtractInt64(const JsonValue* v, int64_t* out) {
  if (!v) {
    return false;
  }
  if (v->type == JsonValue::Type::kInt) {
    *out = v->int_val;
    return true;
  }
  if (v->type == JsonValue::Type::kUint &&
      v->uint_val <=
          static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
    *out = static_cast<int64_t>(v->uint_val);
    return true;
  }
  return false;
}

bool ExtractUint64(const JsonValue* v, uint64_t* out) {
  if (!v || v->type != JsonValue::Type::kUint) {
    return false;
  }
  *out = v->uint_val;
  return true;
}

bool ExtractString(const JsonValue* v, std::string* out) {
  if (!v || v->type != JsonValue::Type::kString) {
    return false;
  }
  *out = v->str_val;
  return true;
}

bool ExtractBool(const JsonValue* v, bool* out) {
  if (!v || v->type != JsonValue::Type::kBool) {
    return false;
  }
  *out = v->bool_val;
  return true;
}

bool DecodeRevision(const JsonValue* v, ItemRevision* rev) {
  if (!v || v->type != JsonValue::Type::kObject) {
    return false;
  }
  if (!ExtractInt64(v->Find("ts"), &rev->timestamp_ms) ||
      !ExtractUint64(v->Find("c"), &rev->counter) ||
      !ExtractString(v->Find("dev"), &rev->device_id) ||
      rev->device_id.empty() || rev->device_id.size() > 128 ||
      HasControlChars(rev->device_id)) {
    return false;
  }
  return true;
}

std::optional<SyncBookmark> DecodeBookmark(const JsonValue& obj) {
  if (obj.type != JsonValue::Type::kObject) {
    return std::nullopt;
  }
  SyncBookmark b;
  if (!ExtractString(obj.Find("id"), &b.id) ||
      !ExtractBool(obj.Find("deleted"), &b.deleted) ||
      !DecodeRevision(obj.Find("rev"), &b.rev)) {
    return std::nullopt;
  }
  if (const JsonValue* url = obj.Find("url")) {
    if (!ExtractString(url, &b.url)) {
      return std::nullopt;
    }
  }
  if (const JsonValue* title = obj.Find("title")) {
    if (!ExtractString(title, &b.title)) {
      return std::nullopt;
    }
  }
  if (const JsonValue* folder = obj.Find("folder")) {
    if (!ExtractString(folder, &b.folder_path)) {
      return std::nullopt;
    }
  }
  if (const JsonValue* pos = obj.Find("pos")) {
    if (!ExtractInt64(pos, &b.position)) {
      return std::nullopt;
    }
  }
  if (!IsValidBookmark(b)) {
    return std::nullopt;
  }
  return b;
}

std::optional<SyncSetting> DecodeSetting(const JsonValue& obj) {
  if (obj.type != JsonValue::Type::kObject) {
    return std::nullopt;
  }
  SyncSetting s;
  if (!ExtractString(obj.Find("key"), &s.key) ||
      !ExtractBool(obj.Find("deleted"), &s.deleted) ||
      !DecodeRevision(obj.Find("rev"), &s.rev)) {
    return std::nullopt;
  }
  if (const JsonValue* val = obj.Find("value")) {
    if (!ExtractString(val, &s.value_json)) {
      return std::nullopt;
    }
  }
  if (!IsValidSetting(s)) {
    return std::nullopt;
  }
  return s;
}

std::optional<SyncCustomRule> DecodeCustomRule(const JsonValue& obj) {
  if (obj.type != JsonValue::Type::kObject) {
    return std::nullopt;
  }
  SyncCustomRule r;
  if (!ExtractString(obj.Find("id"), &r.id) ||
      !ExtractBool(obj.Find("deleted"), &r.deleted) ||
      !DecodeRevision(obj.Find("rev"), &r.rev)) {
    return std::nullopt;
  }
  if (const JsonValue* rule = obj.Find("rule")) {
    if (!ExtractString(rule, &r.rule_text)) {
      return std::nullopt;
    }
  }
  if (!IsValidCustomRule(r)) {
    return std::nullopt;
  }
  return r;
}

// Scans a named JSON array inside a possibly truncated or corrupted payload
// and salvages every complete, strictly valid record object.
template <typename DecodeFn, typename InsertFn>
void SalvageArrayEntries(std::string_view payload,
                         std::string_view section_token,
                         size_t max_items,
                         DecodeFn decode_fn,
                         InsertFn insert_fn,
                         size_t* salvaged_count,
                         size_t* discarded_count) {
  const size_t key_pos = payload.find(section_token);
  if (key_pos == std::string_view::npos) {
    return;
  }
  size_t pos = payload.find('[', key_pos + section_token.size());
  if (pos == std::string_view::npos) {
    return;
  }
  ++pos;
  size_t count = 0;
  JsonReader reader(payload);
  while (pos < payload.size() && count < max_items) {
    while (pos < payload.size() &&
           (payload[pos] == ' ' || payload[pos] == '\t' ||
            payload[pos] == '\r' || payload[pos] == '\n' ||
            payload[pos] == ',')) {
      ++pos;
    }
    if (pos >= payload.size() || payload[pos] == ']') {
      break;
    }
    if (payload[pos] != '{') {
      // Skip ahead to the next candidate object or end of array.
      ++(*discarded_count);
      const size_t next_obj = payload.find('{', pos);
      const size_t next_end = payload.find(']', pos);
      if (next_obj == std::string_view::npos ||
          (next_end != std::string_view::npos && next_end < next_obj)) {
        break;
      }
      pos = next_obj;
      continue;
    }
    JsonValue obj;
    size_t next_pos = pos;
    if (!reader.ParseSingleObjectAt(pos, &obj, &next_pos)) {
      ++(*discarded_count);
      if (reader.truncated()) {
        break;
      }
      const size_t next_obj = payload.find('{', pos + 1);
      const size_t next_end = payload.find(']', pos + 1);
      if (next_obj == std::string_view::npos ||
          (next_end != std::string_view::npos && next_end < next_obj)) {
        break;
      }
      pos = next_obj;
      continue;
    }
    pos = next_pos;
    auto decoded = decode_fn(obj);
    if (decoded) {
      insert_fn(std::move(*decoded));
      ++(*salvaged_count);
      ++count;
    } else {
      ++(*discarded_count);
    }
  }
}

}  // namespace

int CompareRevision(const ItemRevision& a, const ItemRevision& b) {
  if (a.timestamp_ms != b.timestamp_ms) {
    return a.timestamp_ms < b.timestamp_ms ? -1 : 1;
  }
  if (a.counter != b.counter) {
    return a.counter < b.counter ? -1 : 1;
  }
  if (a.device_id != b.device_id) {
    return a.device_id < b.device_id ? -1 : 1;
  }
  return 0;
}

bool IsAllowedSyncBookmarkUrl(std::string_view url) {
  if (url.empty() || url.size() > 4096 || HasControlChars(url)) {
    return false;
  }
  std::string_view rest;
  if (url.size() > 8 && ToLowerAscii(url.substr(0, 8)) == "https://") {
    rest = url.substr(8);
  } else if (url.size() > 7 && ToLowerAscii(url.substr(0, 7)) == "http://") {
    rest = url.substr(7);
  } else {
    return false;
  }
  if (rest.empty() || rest.front() == '/' || rest.front() == ' ') {
    return false;
  }
  return true;
}

bool IsBlockedSensitiveSettingKey(std::string_view key) {
  if (key.empty()) {
    return true;
  }
  const std::string lower = ToLowerAscii(key);
  constexpr std::string_view kBlockedFragments[] = {
      "password", "cookie", "token",      "secret",      "api_key",
      "apikey",   "oauth",  "credential", "private_key", "master_key",
      "passport",
  };
  for (std::string_view fragment : kBlockedFragments) {
    if (lower.find(fragment) != std::string::npos) {
      return true;
    }
  }
  return false;
}

ItemRevision NextRevision(SyncSnapshot* snapshot,
                          std::string_view device_id,
                          int64_t now_ms) {
  ItemRevision rev;
  rev.timestamp_ms = now_ms;
  rev.device_id = std::string(device_id);
  if (!snapshot) {
    rev.counter = 1;
    return rev;
  }
  uint64_t& dev_counter = snapshot->device_revisions[rev.device_id];
  ++dev_counter;
  rev.counter = dev_counter;
  snapshot->origin_device_id = rev.device_id;
  ++snapshot->snapshot_revision;
  snapshot->updated_at_ms = std::max(snapshot->updated_at_ms, now_ms);
  return rev;
}

size_t CountLiveBookmarks(const SyncSnapshot& snapshot) {
  size_t count = 0;
  for (const auto& [id, item] : snapshot.bookmarks) {
    if (!item.deleted) {
      ++count;
    }
  }
  return count;
}

size_t CountLiveSettings(const SyncSnapshot& snapshot) {
  size_t count = 0;
  for (const auto& [key, item] : snapshot.settings) {
    if (!item.deleted) {
      ++count;
    }
  }
  return count;
}

size_t CountLiveCustomRules(const SyncSnapshot& snapshot) {
  size_t count = 0;
  for (const auto& [id, item] : snapshot.custom_rules) {
    if (!item.deleted) {
      ++count;
    }
  }
  return count;
}

size_t PruneTombstones(SyncSnapshot* snapshot, int64_t cutoff_timestamp_ms) {
  if (!snapshot) {
    return 0;
  }
  size_t removed = 0;
  auto prune_map = [&](auto& map) {
    for (auto it = map.begin(); it != map.end();) {
      if (it->second.deleted &&
          it->second.rev.timestamp_ms < cutoff_timestamp_ms) {
        it = map.erase(it);
        ++removed;
      } else {
        ++it;
      }
    }
  };
  prune_map(snapshot->bookmarks);
  prune_map(snapshot->settings);
  prune_map(snapshot->custom_rules);
  return removed;
}

MergeResult MergeSnapshots(const SyncSnapshot& local,
                           const SyncSnapshot& remote,
                           const MergeOptions& options) {
  MergeResult result;
  result.stats.local_live_bookmarks = CountLiveBookmarks(local);
  result.stats.local_live_settings = CountLiveSettings(local);
  result.stats.local_live_rules = CountLiveCustomRules(local);

  SyncSnapshot candidate;
  candidate.schema_version = kSyncSchemaVersion;
  candidate.snapshot_revision =
      std::max(local.snapshot_revision, remote.snapshot_revision);
  candidate.updated_at_ms = std::max(local.updated_at_ms, remote.updated_at_ms);

  // Commutative deterministic origin_device_id selection.
  if (local.updated_at_ms != remote.updated_at_ms) {
    candidate.origin_device_id = local.updated_at_ms > remote.updated_at_ms
                                     ? local.origin_device_id
                                     : remote.origin_device_id;
  } else if (local.snapshot_revision != remote.snapshot_revision) {
    candidate.origin_device_id =
        local.snapshot_revision > remote.snapshot_revision
            ? local.origin_device_id
            : remote.origin_device_id;
  } else {
    candidate.origin_device_id =
        std::max(local.origin_device_id, remote.origin_device_id);
  }

  // Merge per-device revision vector (element-wise max).
  candidate.device_revisions = local.device_revisions;
  for (const auto& [dev, rev] : remote.device_revisions) {
    uint64_t& slot = candidate.device_revisions[dev];
    slot = std::max(slot, rev);
  }

  MergeMap(local.bookmarks, remote.bookmarks, CompareBookmarkTie,
           &candidate.bookmarks, &result.stats.conflicts_resolved,
           &result.stats.tombstones_applied);
  MergeMap(local.settings, remote.settings, CompareSettingTie,
           &candidate.settings, &result.stats.conflicts_resolved,
           &result.stats.tombstones_applied);
  MergeMap(local.custom_rules, remote.custom_rules, CompareRuleTie,
           &candidate.custom_rules, &result.stats.conflicts_resolved,
           &result.stats.tombstones_applied);

  result.stats.merged_live_bookmarks = CountLiveBookmarks(candidate);
  result.stats.merged_live_settings = CountLiveSettings(candidate);
  result.stats.merged_live_rules = CountLiveCustomRules(candidate);

  const size_t local_total = result.stats.local_live_bookmarks +
                             result.stats.local_live_settings +
                             result.stats.local_live_rules;
  const size_t merged_total = result.stats.merged_live_bookmarks +
                              result.stats.merged_live_settings +
                              result.stats.merged_live_rules;

  const bool catastrophic_drop =
      DropTriggersWipeGuard(result.stats.local_live_bookmarks,
                            result.stats.merged_live_bookmarks, options) ||
      DropTriggersWipeGuard(result.stats.local_live_rules,
                            result.stats.merged_live_rules, options) ||
      DropTriggersWipeGuard(local_total, merged_total, options);

  if (catastrophic_drop && options.enable_wipe_guard &&
      !options.force_allow_wipe) {
    result.status = MergeStatus::kBlockedAccidentalWipe;
    result.stats.wipe_guard_triggered = true;
    result.merged = local;
    return result;
  }

  result.status = MergeStatus::kOk;
  result.merged = std::move(candidate);
  return result;
}

std::string SerializeSnapshot(const SyncSnapshot& snapshot) {
  std::string out;
  out.reserve(512 + snapshot.bookmarks.size() * 128 +
              snapshot.settings.size() * 64 +
              snapshot.custom_rules.size() * 64);

  out.append("{\"schema_version\":");
  out.append(std::to_string(snapshot.schema_version));
  out.append(",\"origin_device_id\":");
  AppendJsonString(snapshot.origin_device_id, &out);
  out.append(",\"snapshot_revision\":");
  out.append(std::to_string(snapshot.snapshot_revision));
  out.append(",\"updated_at_ms\":");
  out.append(std::to_string(snapshot.updated_at_ms));

  out.append(",\"device_revisions\":{");
  bool first = true;
  for (const auto& [dev, counter] : snapshot.device_revisions) {
    if (!first) {
      out.push_back(',');
    }
    first = false;
    AppendJsonString(dev, &out);
    out.push_back(':');
    out.append(std::to_string(counter));
  }
  out.push_back('}');

  out.append(",\"bookmarks\":[");
  first = true;
  for (const auto& [id, b] : snapshot.bookmarks) {
    if (!first) {
      out.push_back(',');
    }
    first = false;
    out.append("{\"id\":");
    AppendJsonString(b.id, &out);
    out.append(",\"url\":");
    AppendJsonString(b.url, &out);
    out.append(",\"title\":");
    AppendJsonString(b.title, &out);
    out.append(",\"folder\":");
    AppendJsonString(b.folder_path, &out);
    out.append(",\"pos\":");
    out.append(std::to_string(b.position));
    out.append(",\"deleted\":");
    out.append(b.deleted ? "true" : "false");
    out.append(",\"rev\":");
    AppendRevisionJson(b.rev, &out);
    out.push_back('}');
  }
  out.push_back(']');

  out.append(",\"settings\":[");
  first = true;
  for (const auto& [key, s] : snapshot.settings) {
    if (!first) {
      out.push_back(',');
    }
    first = false;
    out.append("{\"key\":");
    AppendJsonString(s.key, &out);
    out.append(",\"value\":");
    AppendJsonString(s.value_json, &out);
    out.append(",\"deleted\":");
    out.append(s.deleted ? "true" : "false");
    out.append(",\"rev\":");
    AppendRevisionJson(s.rev, &out);
    out.push_back('}');
  }
  out.push_back(']');

  out.append(",\"custom_rules\":[");
  first = true;
  for (const auto& [id, r] : snapshot.custom_rules) {
    if (!first) {
      out.push_back(',');
    }
    first = false;
    out.append("{\"id\":");
    AppendJsonString(r.id, &out);
    out.append(",\"rule\":");
    AppendJsonString(r.rule_text, &out);
    out.append(",\"deleted\":");
    out.append(r.deleted ? "true" : "false");
    out.append(",\"rev\":");
    AppendRevisionJson(r.rev, &out);
    out.push_back('}');
  }
  out.append("]}");
  return out;
}

ParseResult ParseSnapshot(std::string_view payload) {
  ParseResult result;
  if (payload.empty()) {
    result.status = ParseStatus::kEmpty;
    return result;
  }
  if (payload.size() > kMaxSyncPayloadBytes) {
    result.status = ParseStatus::kTooLarge;
    return result;
  }

  JsonReader reader(payload);
  JsonValue root;
  if (!reader.ParseDocument(&root)) {
    result.status =
        reader.truncated() ? ParseStatus::kTruncated : ParseStatus::kCorrupt;
    return result;
  }
  if (root.type != JsonValue::Type::kObject) {
    result.status = ParseStatus::kCorrupt;
    return result;
  }

  uint64_t version = 0;
  if (!ExtractUint64(root.Find("schema_version"), &version)) {
    result.status = ParseStatus::kCorrupt;
    return result;
  }
  if (version != kSyncSchemaVersion) {
    result.status = ParseStatus::kUnsupportedVersion;
    return result;
  }
  result.snapshot.schema_version = static_cast<uint32_t>(version);

  if (const JsonValue* dev = root.Find("origin_device_id")) {
    if (!ExtractString(dev, &result.snapshot.origin_device_id)) {
      result.status = ParseStatus::kCorrupt;
      return result;
    }
  }
  if (const JsonValue* rev = root.Find("snapshot_revision")) {
    if (!ExtractUint64(rev, &result.snapshot.snapshot_revision)) {
      result.status = ParseStatus::kCorrupt;
      return result;
    }
  }
  if (const JsonValue* ts = root.Find("updated_at_ms")) {
    if (!ExtractInt64(ts, &result.snapshot.updated_at_ms)) {
      result.status = ParseStatus::kCorrupt;
      return result;
    }
  }

  if (const JsonValue* dev_revs = root.Find("device_revisions")) {
    if (dev_revs->type != JsonValue::Type::kObject) {
      result.status = ParseStatus::kCorrupt;
      return result;
    }
    for (const auto& [dev, val] : dev_revs->obj_val) {
      uint64_t counter = 0;
      if (dev.empty() || dev.size() > 128 || HasControlChars(dev) ||
          !ExtractUint64(&val, &counter)) {
        ++result.skipped_invalid_items;
        continue;
      }
      result.snapshot.device_revisions[dev] = counter;
    }
  }

  if (const JsonValue* bookmarks = root.Find("bookmarks")) {
    if (bookmarks->type != JsonValue::Type::kArray) {
      result.status = ParseStatus::kCorrupt;
      return result;
    }
    for (const JsonValue& elem : bookmarks->array_val) {
      if (result.snapshot.bookmarks.size() >= kMaxSyncBookmarks) {
        ++result.skipped_invalid_items;
        continue;
      }
      std::optional<SyncBookmark> decoded = DecodeBookmark(elem);
      if (!decoded) {
        ++result.skipped_invalid_items;
        continue;
      }
      const std::string key = decoded->id;
      auto existing = result.snapshot.bookmarks.find(key);
      if (existing == result.snapshot.bookmarks.end() ||
          CompareRevision(decoded->rev, existing->second.rev) > 0 ||
          (CompareRevision(decoded->rev, existing->second.rev) == 0 &&
           CompareBookmarkTie(*decoded, existing->second) > 0)) {
        result.snapshot.bookmarks[key] = std::move(*decoded);
      }
    }
  }

  if (const JsonValue* settings = root.Find("settings")) {
    if (settings->type != JsonValue::Type::kArray) {
      result.status = ParseStatus::kCorrupt;
      return result;
    }
    for (const JsonValue& elem : settings->array_val) {
      if (result.snapshot.settings.size() >= kMaxSyncSettings) {
        ++result.skipped_invalid_items;
        continue;
      }
      std::optional<SyncSetting> decoded = DecodeSetting(elem);
      if (!decoded) {
        ++result.skipped_invalid_items;
        continue;
      }
      const std::string key = decoded->key;
      auto existing = result.snapshot.settings.find(key);
      if (existing == result.snapshot.settings.end() ||
          CompareRevision(decoded->rev, existing->second.rev) > 0 ||
          (CompareRevision(decoded->rev, existing->second.rev) == 0 &&
           CompareSettingTie(*decoded, existing->second) > 0)) {
        result.snapshot.settings[key] = std::move(*decoded);
      }
    }
  }

  if (const JsonValue* rules = root.Find("custom_rules")) {
    if (rules->type != JsonValue::Type::kArray) {
      result.status = ParseStatus::kCorrupt;
      return result;
    }
    for (const JsonValue& elem : rules->array_val) {
      if (result.snapshot.custom_rules.size() >= kMaxSyncCustomRules) {
        ++result.skipped_invalid_items;
        continue;
      }
      std::optional<SyncCustomRule> decoded = DecodeCustomRule(elem);
      if (!decoded) {
        ++result.skipped_invalid_items;
        continue;
      }
      const std::string key = decoded->id;
      auto existing = result.snapshot.custom_rules.find(key);
      if (existing == result.snapshot.custom_rules.end() ||
          CompareRevision(decoded->rev, existing->second.rev) > 0 ||
          (CompareRevision(decoded->rev, existing->second.rev) == 0 &&
           CompareRuleTie(*decoded, existing->second) > 0)) {
        result.snapshot.custom_rules[key] = std::move(*decoded);
      }
    }
  }

  result.status = ParseStatus::kOk;
  return result;
}

RecoveryResult RecoverAndMergePayload(const SyncSnapshot& local,
                                      std::string_view remote_payload,
                                      const MergeOptions& options) {
  RecoveryResult out;
  ParseResult parsed = ParseSnapshot(remote_payload);
  out.parse_status = parsed.status;

  if (parsed.ok()) {
    MergeResult merged = MergeSnapshots(local, parsed.snapshot, options);
    out.merge_status = merged.status;
    out.merge_stats = merged.stats;
    out.snapshot = std::move(merged.merged);
    out.discarded_entries = parsed.skipped_invalid_items;
    out.salvaged_entries = parsed.snapshot.bookmarks.size() +
                           parsed.snapshot.settings.size() +
                           parsed.snapshot.custom_rules.size();
    out.status = parsed.skipped_invalid_items == 0
                     ? RecoveryStatus::kClean
                     : RecoveryStatus::kRecoveredPartial;
    return out;
  }

  // Unsupported version, empty or oversized payloads cannot be safely salvaged.
  if (parsed.status == ParseStatus::kEmpty ||
      parsed.status == ParseStatus::kTooLarge ||
      parsed.status == ParseStatus::kUnsupportedVersion) {
    out.status = RecoveryStatus::kFallbackToLocal;
    out.snapshot = local;
    return out;
  }

  // Reject salvage if payload explicitly declares an unsupported schema version
  // (for example, a truncated snapshot from a newer browser release).
  const size_t ver_pos = remote_payload.find("\"schema_version\"");
  if (ver_pos != std::string_view::npos) {
    size_t colon = remote_payload.find(':', ver_pos + 16);
    if (colon != std::string_view::npos) {
      ++colon;
      while (colon < remote_payload.size() &&
             (remote_payload[colon] == ' ' || remote_payload[colon] == '\t' ||
              remote_payload[colon] == '\r' || remote_payload[colon] == '\n')) {
        ++colon;
      }
      size_t num_end = colon;
      while (num_end < remote_payload.size() &&
             remote_payload[num_end] >= '0' &&
             remote_payload[num_end] <= '9') {
        ++num_end;
      }
      if (num_end > colon) {
        uint64_t declared_version = 0;
        const std::string_view tok =
            remote_payload.substr(colon, num_end - colon);
        auto res = std::from_chars(tok.data(), tok.data() + tok.size(),
                                   declared_version);
        if (res.ec == std::errc{} && declared_version != kSyncSchemaVersion) {
          out.parse_status = ParseStatus::kUnsupportedVersion;
          out.status = RecoveryStatus::kFallbackToLocal;
          out.snapshot = local;
          return out;
        }
      }
    }
  }

  // Best-effort salvage for truncated or partially corrupted JSON payloads.
  SyncSnapshot salvaged;
  SalvageArrayEntries(
      remote_payload, "\"bookmarks\"", kMaxSyncBookmarks, DecodeBookmark,
      [&](SyncBookmark b) {
        const std::string id = b.id;
        salvaged.device_revisions[b.rev.device_id] =
            std::max(salvaged.device_revisions[b.rev.device_id], b.rev.counter);
        salvaged.bookmarks[id] = std::move(b);
      },
      &out.salvaged_entries, &out.discarded_entries);

  SalvageArrayEntries(
      remote_payload, "\"settings\"", kMaxSyncSettings, DecodeSetting,
      [&](SyncSetting s) {
        const std::string key = s.key;
        salvaged.device_revisions[s.rev.device_id] =
            std::max(salvaged.device_revisions[s.rev.device_id], s.rev.counter);
        salvaged.settings[key] = std::move(s);
      },
      &out.salvaged_entries, &out.discarded_entries);

  SalvageArrayEntries(
      remote_payload, "\"custom_rules\"", kMaxSyncCustomRules, DecodeCustomRule,
      [&](SyncCustomRule r) {
        const std::string id = r.id;
        salvaged.device_revisions[r.rev.device_id] =
            std::max(salvaged.device_revisions[r.rev.device_id], r.rev.counter);
        salvaged.custom_rules[id] = std::move(r);
      },
      &out.salvaged_entries, &out.discarded_entries);

  if (out.salvaged_entries == 0) {
    out.status = RecoveryStatus::kFallbackToLocal;
    out.snapshot = local;
    return out;
  }

  MergeResult merged = MergeSnapshots(local, salvaged, options);
  out.merge_status = merged.status;
  out.merge_stats = merged.stats;
  out.snapshot = std::move(merged.merged);
  out.status = RecoveryStatus::kRecoveredPartial;
  return out;
}

}  // namespace boring::folder_copy
