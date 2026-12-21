// Copyright 2026 boring. BSD style license.

#include "components/boring/translate/model_registry.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "components/boring/translate/language_detector.h"

namespace boring::translate {

namespace {

constexpr int kMaxJsonNestingDepth = 24;

bool IsAsciiLowerAlpha(char c) {
  return c >= 'a' && c <= 'z';
}

bool IsAsciiAlphaNum(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
         (c >= '0' && c <= '9');
}

char AsciiLower(char c) {
  if (c >= 'A' && c <= 'Z') {
    return static_cast<char>(c - 'A' + 'a');
  }
  return c;
}

bool IsHexDigit(char c) {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
         (c >= 'A' && c <= 'F');
}

bool IsWindowsReservedStem(std::string_view segment) {
  const size_t dot = segment.find('.');
  const std::string_view stem =
      (dot == std::string_view::npos) ? segment : segment.substr(0, dot);
  if (stem.size() < 3 || stem.size() > 4) {
    return false;
  }
  std::string upper;
  upper.reserve(stem.size());
  for (char c : stem) {
    if (c >= 'a' && c <= 'z') {
      upper.push_back(static_cast<char>(c - 'a' + 'A'));
    } else {
      upper.push_back(c);
    }
  }
  if (upper == "CON" || upper == "PRN" || upper == "AUX" || upper == "NUL") {
    return true;
  }
  if (upper.size() == 4 &&
      (upper.starts_with("COM") || upper.starts_with("LPT")) &&
      upper[3] >= '1' && upper[3] <= '9') {
    return true;
  }
  return false;
}

std::string JsonEscape(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 2);
  out.push_back('"');
  for (char c : s) {
    const unsigned char uc = static_cast<unsigned char>(c);
    switch (c) {
      case '"':
        out.append("\\\"");
        break;
      case '\\':
        out.append("\\\\");
        break;
      case '\b':
        out.append("\\b");
        break;
      case '\f':
        out.append("\\f");
        break;
      case '\n':
        out.append("\\n");
        break;
      case '\r':
        out.append("\\r");
        break;
      case '\t':
        out.append("\\t");
        break;
      default:
        if (uc < 0x20u) {
          static constexpr char kHex[] = "0123456789abcdef";
          out.append("\\u00");
          out.push_back(kHex[(uc >> 4) & 0x0Fu]);
          out.push_back(kHex[uc & 0x0Fu]);
        } else {
          out.push_back(c);
        }
        break;
    }
  }
  out.push_back('"');
  return out;
}

// Minimal bounded, exception-free recursive-descent JSON reader for manifests
// and catalogs.
class JsonCursor {
 public:
  explicit JsonCursor(std::string_view input) : input_(input) {}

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

  bool AtEnd() {
    SkipWs();
    return pos_ == input_.size();
  }

  bool Consume(char expected) {
    SkipWs();
    if (pos_ < input_.size() && input_[pos_] == expected) {
      ++pos_;
      return true;
    }
    return false;
  }

  char Peek() {
    SkipWs();
    return pos_ < input_.size() ? input_[pos_] : '\0';
  }

  bool ParseString(std::string* out) {
    if (!Consume('"')) {
      return false;
    }
    std::string result;
    while (pos_ < input_.size()) {
      const char c = input_[pos_++];
      const unsigned char uc = static_cast<unsigned char>(c);
      if (c == '"') {
        *out = std::move(result);
        return true;
      }
      if (uc < 0x20u) {
        return false;
      }
      if (c != '\\') {
        result.push_back(c);
        continue;
      }
      if (pos_ >= input_.size()) {
        return false;
      }
      const char esc = input_[pos_++];
      switch (esc) {
        case '"':
          result.push_back('"');
          break;
        case '\\':
          result.push_back('\\');
          break;
        case '/':
          result.push_back('/');
          break;
        case 'b':
          result.push_back('\b');
          break;
        case 'f':
          result.push_back('\f');
          break;
        case 'n':
          result.push_back('\n');
          break;
        case 'r':
          result.push_back('\r');
          break;
        case 't':
          result.push_back('\t');
          break;
        case 'u': {
          if (pos_ + 4 > input_.size()) {
            return false;
          }
          uint32_t cp = 0;
          for (int i = 0; i < 4; ++i) {
            const char hc = input_[pos_++];
            cp <<= 4;
            if (hc >= '0' && hc <= '9') {
              cp |= static_cast<uint32_t>(hc - '0');
            } else if (hc >= 'a' && hc <= 'f') {
              cp |= static_cast<uint32_t>(hc - 'a' + 10);
            } else if (hc >= 'A' && hc <= 'F') {
              cp |= static_cast<uint32_t>(hc - 'A' + 10);
            } else {
              return false;
            }
          }
          // Reject NUL or surrogate escapes inside manifest strings.
          if (cp == 0 || (cp >= 0xD800u && cp <= 0xDFFFu)) {
            return false;
          }
          if (cp < 0x80u) {
            result.push_back(static_cast<char>(cp));
          } else if (cp < 0x800u) {
            result.push_back(static_cast<char>(0xC0u | (cp >> 6)));
            result.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
          } else {
            result.push_back(static_cast<char>(0xE0u | (cp >> 12)));
            result.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            result.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
          }
          break;
        }
        default:
          return false;
      }
    }
    return false;
  }

  bool ParseUInt64(uint64_t* out) {
    SkipWs();
    if (pos_ >= input_.size() || input_[pos_] < '0' || input_[pos_] > '9') {
      return false;
    }
    if (input_[pos_] == '0' && pos_ + 1 < input_.size() &&
        input_[pos_ + 1] >= '0' && input_[pos_ + 1] <= '9') {
      return false;  // Disallow leading zeros.
    }
    uint64_t val = 0;
    while (pos_ < input_.size() && input_[pos_] >= '0' &&
           input_[pos_] <= '9') {
      const uint64_t digit = static_cast<uint64_t>(input_[pos_] - '0');
      if (val > (std::numeric_limits<uint64_t>::max() - digit) / 10ULL) {
        return false;
      }
      val = val * 10ULL + digit;
      ++pos_;
    }
    *out = val;
    return true;
  }

  bool SkipValue(int depth = 0) {
    if (depth > kMaxJsonNestingDepth) {
      return false;
    }
    SkipWs();
    if (pos_ >= input_.size()) {
      return false;
    }
    const char c = input_[pos_];
    if (c == '"') {
      std::string dummy;
      return ParseString(&dummy);
    }
    if (c == '{') {
      ++pos_;
      if (Consume('}')) {
        return true;
      }
      while (true) {
        std::string key;
        if (!ParseString(&key) || !Consume(':') || !SkipValue(depth + 1)) {
          return false;
        }
        if (Consume('}')) {
          return true;
        }
        if (!Consume(',')) {
          return false;
        }
      }
    }
    if (c == '[') {
      ++pos_;
      if (Consume(']')) {
        return true;
      }
      while (true) {
        if (!SkipValue(depth + 1)) {
          return false;
        }
        if (Consume(']')) {
          return true;
        }
        if (!Consume(',')) {
          return false;
        }
      }
    }
    if (c == 't' && input_.substr(pos_).starts_with("true")) {
      pos_ += 4;
      return true;
    }
    if (c == 'f' && input_.substr(pos_).starts_with("false")) {
      pos_ += 5;
      return true;
    }
    if (c == 'n' && input_.substr(pos_).starts_with("null")) {
      pos_ += 4;
      return true;
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
      if (c == '-') {
        ++pos_;
      }
      if (pos_ >= input_.size() || input_[pos_] < '0' || input_[pos_] > '9') {
        return false;
      }
      while (pos_ < input_.size() && input_[pos_] >= '0' &&
             input_[pos_] <= '9') {
        ++pos_;
      }
      if (pos_ < input_.size() && input_[pos_] == '.') {
        ++pos_;
        if (pos_ >= input_.size() || input_[pos_] < '0' ||
            input_[pos_] > '9') {
          return false;
        }
        while (pos_ < input_.size() && input_[pos_] >= '0' &&
               input_[pos_] <= '9') {
          ++pos_;
        }
      }
      if (pos_ < input_.size() &&
          (input_[pos_] == 'e' || input_[pos_] == 'E')) {
        ++pos_;
        if (pos_ < input_.size() &&
            (input_[pos_] == '+' || input_[pos_] == '-')) {
          ++pos_;
        }
        if (pos_ >= input_.size() || input_[pos_] < '0' ||
            input_[pos_] > '9') {
          return false;
        }
        while (pos_ < input_.size() && input_[pos_] >= '0' &&
               input_[pos_] <= '9') {
          ++pos_;
        }
      }
      return true;
    }
    return false;
  }

 private:
  std::string_view input_;
  size_t pos_ = 0;
};

bool ParseFileSpecObject(JsonCursor& cur, ModelFileSpec* out) {
  if (!cur.Consume('{')) {
    return false;
  }
  ModelFileSpec spec;
  if (!cur.Consume('}')) {
    while (true) {
      std::string key;
      if (!cur.ParseString(&key) || !cur.Consume(':')) {
        return false;
      }
      if (key == "relative_path") {
        if (!cur.ParseString(&spec.relative_path)) return false;
      } else if (key == "sha256_hex" || key == "sha256") {
        if (!cur.ParseString(&spec.sha256_hex)) return false;
      } else if (key == "size_bytes") {
        if (!cur.ParseUInt64(&spec.size_bytes)) return false;
      } else if (key == "role") {
        std::string role_str;
        if (!cur.ParseString(&role_str)) return false;
        const auto parsed_role = ModelFileRoleFromString(role_str);
        if (!parsed_role) return false;
        spec.role = *parsed_role;
      } else {
        if (!cur.SkipValue(2)) return false;
      }
      if (cur.Consume('}')) {
        break;
      }
      if (!cur.Consume(',')) {
        return false;
      }
    }
  }
  *out = std::move(spec);
  return true;
}

bool ParseManifestObject(JsonCursor& cur, ModelManifest* out) {
  if (!cur.Consume('{')) {
    return false;
  }
  ModelManifest manifest;
  if (!cur.Consume('}')) {
    while (true) {
      std::string key;
      if (!cur.ParseString(&key) || !cur.Consume(':')) {
        return false;
      }
      if (key == "pair_id") {
        if (!cur.ParseString(&manifest.pair_id)) return false;
      } else if (key == "from_lang") {
        if (!cur.ParseString(&manifest.from_lang)) return false;
      } else if (key == "to_lang") {
        if (!cur.ParseString(&manifest.to_lang)) return false;
      } else if (key == "version") {
        if (!cur.ParseString(&manifest.version)) return false;
      } else if (key == "engine") {
        if (!cur.ParseString(&manifest.engine)) return false;
      } else if (key == "download_url") {
        if (!cur.ParseString(&manifest.download_url)) return false;
      } else if (key == "files") {
        if (!cur.Consume('[')) return false;
        if (!cur.Consume(']')) {
          while (true) {
            if (manifest.files.size() >= kMaxFilesPerManifest + 1) {
              return false;
            }
            ModelFileSpec file_spec;
            if (!ParseFileSpecObject(cur, &file_spec)) return false;
            manifest.files.push_back(std::move(file_spec));
            if (cur.Consume(']')) break;
            if (!cur.Consume(',')) return false;
          }
        }
      } else {
        if (!cur.SkipValue(2)) return false;
      }
      if (cur.Consume('}')) {
        break;
      }
      if (!cur.Consume(',')) {
        return false;
      }
    }
  }
  // Auto-derive pair_id if omitted when from_lang and to_lang are present.
  if (manifest.pair_id.empty() && !manifest.from_lang.empty() &&
      !manifest.to_lang.empty()) {
    manifest.pair_id = MakePairId(manifest.from_lang, manifest.to_lang);
  }
  *out = std::move(manifest);
  return true;
}

ModelManifest CanonicalizeManifest(const ModelManifest& input) {
  ModelManifest norm = input;
  norm.from_lang = NormalizeLanguageCode(input.from_lang);
  norm.to_lang = NormalizeLanguageCode(input.to_lang);
  norm.pair_id = MakePairId(norm.from_lang, norm.to_lang);
  if (norm.engine.empty()) {
    norm.engine = "bergamot-opus-mt";
  }
  for (auto& file : norm.files) {
    file.sha256_hex = NormalizeSha256Hex(file.sha256_hex);
  }
  return norm;
}

}  // namespace

uint64_t ModelManifest::TotalSizeBytes() const {
  uint64_t total = 0;
  for (const auto& f : files) {
    if (f.size_bytes > std::numeric_limits<uint64_t>::max() - total) {
      return std::numeric_limits<uint64_t>::max();
    }
    total += f.size_bytes;
  }
  return total;
}

bool IsValidPairId(std::string_view pair_id) {
  if (pair_id.size() != 5 || pair_id[2] != '-') {
    return false;
  }
  if (!IsAsciiLowerAlpha(pair_id[0]) || !IsAsciiLowerAlpha(pair_id[1]) ||
      !IsAsciiLowerAlpha(pair_id[3]) || !IsAsciiLowerAlpha(pair_id[4])) {
    return false;
  }
  return pair_id.substr(0, 2) != pair_id.substr(3, 2);
}

bool IsValidModelVersion(std::string_view version) {
  if (version.empty() || version.size() > 64) {
    return false;
  }
  if (!IsAsciiAlphaNum(version.front())) {
    return false;
  }
  if (version.find("..") != std::string_view::npos) {
    return false;
  }
  for (char c : version) {
    if (!IsAsciiAlphaNum(c) && c != '.' && c != '_' && c != '-') {
      return false;
    }
  }
  return true;
}

bool IsSafeModelRelativePath(std::string_view relative_path) {
  if (relative_path.empty() || relative_path.size() > 240) {
    return false;
  }
  if (relative_path.front() == '/' || relative_path.back() == '/') {
    return false;
  }
  size_t segment_count = 0;
  size_t pos = 0;
  while (pos < relative_path.size()) {
    const size_t slash = relative_path.find('/', pos);
    const std::string_view seg =
        (slash == std::string_view::npos)
            ? relative_path.substr(pos)
            : relative_path.substr(pos, slash - pos);
    ++segment_count;
    if (segment_count > 8 || seg.empty() || seg.size() > 128) {
      return false;
    }
    if (seg == "." || seg == ".." || seg.front() == '.' || seg.back() == '.' ||
        seg.back() == ' ') {
      return false;
    }
    if (IsWindowsReservedStem(seg)) {
      return false;
    }
    for (char c : seg) {
      if (!IsAsciiAlphaNum(c) && c != '.' && c != '_' && c != '-') {
        return false;
      }
    }
    if (slash == std::string_view::npos) {
      break;
    }
    pos = slash + 1;
  }
  return segment_count > 0;
}

bool IsValidDownloadUrl(std::string_view url) {
  if (url.empty()) {
    return true;  // Optional for locally supplied manifests.
  }
  if (url.size() > 1024 || !url.starts_with("https://")) {
    return false;
  }
  const std::string_view rest = url.substr(8);
  if (rest.empty()) {
    return false;
  }
  const size_t slash = rest.find('/');
  const std::string_view authority =
      (slash == std::string_view::npos) ? rest : rest.substr(0, slash);
  if (authority.empty() || authority.find('@') != std::string_view::npos) {
    return false;
  }
  for (char c : url) {
    const unsigned char uc = static_cast<unsigned char>(c);
    if (uc <= 0x20u || uc >= 0x7Fu) {
      return false;
    }
  }
  return true;
}

bool IsValidSha256Hex(std::string_view hex) {
  if (hex.size() != 64) {
    return false;
  }
  for (char c : hex) {
    if (!IsHexDigit(c)) {
      return false;
    }
  }
  return true;
}

std::string NormalizeSha256Hex(std::string_view hex) {
  if (!IsValidSha256Hex(hex)) {
    return {};
  }
  std::string out;
  out.reserve(64);
  for (char c : hex) {
    out.push_back(AsciiLower(c));
  }
  return out;
}

std::string MakePairId(std::string_view from_lang, std::string_view to_lang) {
  const std::string from = NormalizeLanguageCode(from_lang);
  const std::string to = NormalizeLanguageCode(to_lang);
  if (from.size() != 2 || to.size() != 2 || from == to) {
    return {};
  }
  return from + "-" + to;
}

std::string_view ModelFileRoleToString(ModelFileRole role) {
  switch (role) {
    case ModelFileRole::kModel:
      return "model";
    case ModelFileRole::kVocab:
      return "vocab";
    case ModelFileRole::kLexicalShortlist:
      return "lex";
    case ModelFileRole::kWasmRuntime:
      return "wasm";
    case ModelFileRole::kConfig:
      return "config";
  }
  return "model";
}

std::optional<ModelFileRole> ModelFileRoleFromString(std::string_view s) {
  if (s == "model") return ModelFileRole::kModel;
  if (s == "vocab") return ModelFileRole::kVocab;
  if (s == "lex" || s == "lexical_shortlist") {
    return ModelFileRole::kLexicalShortlist;
  }
  if (s == "wasm" || s == "wasm_runtime") return ModelFileRole::kWasmRuntime;
  if (s == "config") return ModelFileRole::kConfig;
  return std::nullopt;
}

ManifestError ValidateManifest(const ModelManifest& manifest) {
  const std::string from = NormalizeLanguageCode(manifest.from_lang);
  const std::string to = NormalizeLanguageCode(manifest.to_lang);
  const std::string expected_pair = MakePairId(from, to);
  if (expected_pair.empty() || !IsValidPairId(expected_pair)) {
    return ManifestError::kInvalidLanguagePair;
  }
  if (!manifest.pair_id.empty() && manifest.pair_id != expected_pair) {
    return ManifestError::kInvalidLanguagePair;
  }
  if (!IsValidModelVersion(manifest.version)) {
    return ManifestError::kInvalidVersion;
  }
  if (!IsValidDownloadUrl(manifest.download_url)) {
    return ManifestError::kInvalidDownloadUrl;
  }
  if (manifest.files.empty()) {
    return ManifestError::kEmptyFiles;
  }
  if (manifest.files.size() > kMaxFilesPerManifest) {
    return ManifestError::kTooManyFiles;
  }

  std::set<std::string> seen_paths_lower;
  uint64_t total_size = 0;
  for (const auto& file : manifest.files) {
    if (!IsSafeModelRelativePath(file.relative_path)) {
      return ManifestError::kInvalidRelativePath;
    }
    std::string lower_path;
    lower_path.reserve(file.relative_path.size());
    for (char c : file.relative_path) {
      lower_path.push_back(AsciiLower(c));
    }
    if (!seen_paths_lower.insert(lower_path).second) {
      return ManifestError::kDuplicateFilePath;
    }
    if (!IsValidSha256Hex(file.sha256_hex)) {
      return ManifestError::kInvalidChecksum;
    }
    if (file.size_bytes == 0 || file.size_bytes > kMaxModelFileBytes) {
      return ManifestError::kInvalidFileSize;
    }
    if (file.size_bytes > std::numeric_limits<uint64_t>::max() - total_size) {
      return ManifestError::kInvalidFileSize;
    }
    total_size += file.size_bytes;
  }
  return ManifestError::kOk;
}

ManifestError ParseManifestJson(std::string_view json, ModelManifest* out) {
  if (!out || json.empty() || json.size() > kMaxManifestJsonBytes) {
    return ManifestError::kInvalidJson;
  }
  JsonCursor cur(json);
  ModelManifest parsed;
  if (!ParseManifestObject(cur, &parsed) || !cur.AtEnd()) {
    return ManifestError::kInvalidJson;
  }
  const ManifestError err = ValidateManifest(parsed);
  if (err != ManifestError::kOk) {
    return err;
  }
  *out = CanonicalizeManifest(parsed);
  return ManifestError::kOk;
}

std::string SerializeManifestJson(const ModelManifest& manifest) {
  std::string out;
  out.reserve(256 + manifest.files.size() * 128);
  out.append("{\"pair_id\":");
  out.append(JsonEscape(manifest.pair_id));
  out.append(",\"from_lang\":");
  out.append(JsonEscape(manifest.from_lang));
  out.append(",\"to_lang\":");
  out.append(JsonEscape(manifest.to_lang));
  out.append(",\"version\":");
  out.append(JsonEscape(manifest.version));
  out.append(",\"engine\":");
  out.append(JsonEscape(manifest.engine));
  out.append(",\"download_url\":");
  out.append(JsonEscape(manifest.download_url));
  out.append(",\"files\":[");
  for (size_t i = 0; i < manifest.files.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    const auto& f = manifest.files[i];
    out.append("{\"relative_path\":");
    out.append(JsonEscape(f.relative_path));
    out.append(",\"sha256_hex\":");
    out.append(JsonEscape(f.sha256_hex));
    out.append(",\"size_bytes\":");
    out.append(std::to_string(f.size_bytes));
    out.append(",\"role\":");
    out.append(JsonEscape(ModelFileRoleToString(f.role)));
    out.push_back('}');
  }
  out.append("]}");
  return out;
}

ModelRegistry::ModelRegistry() = default;
ModelRegistry::~ModelRegistry() = default;

ManifestError ModelRegistry::RegisterManifest(const ModelManifest& manifest) {
  const ManifestError err = ValidateManifest(manifest);
  if (err != ManifestError::kOk) {
    return err;
  }
  ModelManifest canonical = CanonicalizeManifest(manifest);
  manifests_[canonical.pair_id] = std::move(canonical);
  return ManifestError::kOk;
}

ManifestError ModelRegistry::RegisterManifestJson(std::string_view json) {
  ModelManifest parsed;
  const ManifestError err = ParseManifestJson(json, &parsed);
  if (err != ManifestError::kOk) {
    return err;
  }
  manifests_[parsed.pair_id] = std::move(parsed);
  return ManifestError::kOk;
}

ManifestError ModelRegistry::LoadCatalogJson(std::string_view json) {
  if (json.empty() || json.size() > kMaxManifestJsonBytes) {
    return ManifestError::kInvalidJson;
  }
  JsonCursor cur(json);
  if (!cur.Consume('{')) {
    return ManifestError::kInvalidJson;
  }
  std::vector<ModelManifest> staged;
  bool saw_models = false;
  if (!cur.Consume('}')) {
    while (true) {
      std::string key;
      if (!cur.ParseString(&key) || !cur.Consume(':')) {
        return ManifestError::kInvalidJson;
      }
      if (key == "models") {
        saw_models = true;
        if (!cur.Consume('[')) {
          return ManifestError::kInvalidJson;
        }
        if (!cur.Consume(']')) {
          while (true) {
            ModelManifest parsed;
            if (!ParseManifestObject(cur, &parsed)) {
              return ManifestError::kInvalidJson;
            }
            const ManifestError err = ValidateManifest(parsed);
            if (err != ManifestError::kOk) {
              return err;
            }
            staged.push_back(CanonicalizeManifest(parsed));
            if (cur.Consume(']')) {
              break;
            }
            if (!cur.Consume(',')) {
              return ManifestError::kInvalidJson;
            }
          }
        }
      } else if (key == "schema_version") {
        uint64_t ver = 0;
        if (!cur.ParseUInt64(&ver) || ver != 1) {
          return ManifestError::kInvalidJson;
        }
      } else {
        if (!cur.SkipValue(1)) {
          return ManifestError::kInvalidJson;
        }
      }
      if (cur.Consume('}')) {
        break;
      }
      if (!cur.Consume(',')) {
        return ManifestError::kInvalidJson;
      }
    }
  }
  if (!cur.AtEnd() || !saw_models) {
    return ManifestError::kInvalidJson;
  }
  for (auto& manifest : staged) {
    manifests_[manifest.pair_id] = std::move(manifest);
  }
  return ManifestError::kOk;
}

std::optional<ModelManifest> ModelRegistry::FindPair(
    std::string_view from_lang,
    std::string_view to_lang) const {
  const std::string pair_id = MakePairId(from_lang, to_lang);
  if (pair_id.empty()) {
    return std::nullopt;
  }
  return FindPairById(pair_id);
}

std::optional<ModelManifest> ModelRegistry::FindPairById(
    std::string_view pair_id) const {
  if (!IsValidPairId(pair_id)) {
    return std::nullopt;
  }
  auto it = manifests_.find(std::string(pair_id));
  if (it == manifests_.end()) {
    return std::nullopt;
  }
  return it->second;
}

std::vector<ModelManifest> ModelRegistry::ListManifests() const {
  std::vector<ModelManifest> out;
  out.reserve(manifests_.size());
  for (const auto& [id, manifest] : manifests_) {
    (void)id;
    out.push_back(manifest);
  }
  return out;
}

TranslationPlan ModelRegistry::PlanTranslation(std::string_view from_lang,
                                               std::string_view to_lang) const {
  TranslationPlan plan;
  const std::string from = NormalizeLanguageCode(from_lang);
  const std::string to = NormalizeLanguageCode(to_lang);
  plan.from_lang = from;
  plan.to_lang = to;

  if (from.empty() || to.empty()) {
    plan.status = TranslationPlanStatus::kUnsupportedPair;
    return plan;
  }
  if (from == to) {
    plan.status = TranslationPlanStatus::kSameLanguage;
    return plan;
  }

  // 1. Prefer direct pair when registered.
  if (auto direct = FindPair(from, to); direct.has_value()) {
    plan.status = TranslationPlanStatus::kDirect;
    plan.hops.push_back(std::move(*direct));
    return plan;
  }

  // 2. Otherwise plan 2-hop pivot via English (from->en + en->to).
  if (from != kPivotLanguage && to != kPivotLanguage) {
    auto hop1 = FindPair(from, kPivotLanguage);
    auto hop2 = FindPair(kPivotLanguage, to);
    if (hop1.has_value() && hop2.has_value()) {
      plan.status = TranslationPlanStatus::kPivotViaEnglish;
      plan.pivot_lang = std::string(kPivotLanguage);
      plan.hops.push_back(std::move(*hop1));
      plan.hops.push_back(std::move(*hop2));
      return plan;
    }
  }

  plan.status = TranslationPlanStatus::kUnsupportedPair;
  return plan;
}

}  // namespace boring::translate
