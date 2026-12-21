// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_TRANSLATE_MODEL_REGISTRY_H_
#define COMPONENTS_BORING_TRANSLATE_MODEL_REGISTRY_H_

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace boring::translate {

// Local language-pair model registry for private on-device translation
// (Bergamot / Firefox Translations WASM + Opus-MT compatible).
//
// Supports direct language pairs (e.g. es->en) and 2-hop English pivot
// planning (e.g. ja->de via ja->en + en->de), with strict manifest validation:
// mandatory 64-hex SHA-256 checksums, path-traversal rejection, bounded file
// sizes, and HTTPS-only optional download URLs.

inline constexpr std::string_view kPivotLanguage = "en";
inline constexpr uint64_t kMaxModelFileBytes = 256ULL * 1024 * 1024;  // 256 MB
inline constexpr size_t kMaxFilesPerManifest = 32;
inline constexpr size_t kMaxManifestJsonBytes = 256 * 1024;

enum class ModelFileRole {
  kModel = 0,
  kVocab,
  kLexicalShortlist,
  kWasmRuntime,
  kConfig,
};

struct ModelFileSpec {
  // Safe relative path inside the pair's model directory (forward slashes,
  // no leading slash, no "..", no backslashes or drive letters).
  std::string relative_path;
  // Mandatory lowercase 64-character SHA-256 hex digest.
  std::string sha256_hex;
  // Exact expected file byte length (> 0 and <= kMaxModelFileBytes).
  uint64_t size_bytes = 0;
  ModelFileRole role = ModelFileRole::kModel;

  bool operator==(const ModelFileSpec& other) const = default;
};

struct ModelManifest {
  // Canonical "<from>-<to>" pair identifier, e.g. "es-en".
  std::string pair_id;
  std::string from_lang;
  std::string to_lang;
  // Safe version token, e.g. "1.0.0".
  std::string version;
  std::string engine = "bergamot-opus-mt";
  // Informational HTTPS URL for explicit user-initiated download only.
  // Never fetched automatically.
  std::string download_url;
  std::vector<ModelFileSpec> files;

  uint64_t TotalSizeBytes() const;
  bool operator==(const ModelManifest& other) const = default;
};

enum class ManifestError {
  kOk = 0,
  kInvalidJson,
  kInvalidLanguagePair,
  kInvalidVersion,
  kInvalidDownloadUrl,
  kEmptyFiles,
  kTooManyFiles,
  kInvalidRelativePath,
  kDuplicateFilePath,
  kInvalidChecksum,
  kInvalidFileSize,
};

enum class TranslationPlanStatus {
  kDirect = 0,
  kPivotViaEnglish,
  kSameLanguage,
  kUnsupportedPair,
};

struct TranslationPlan {
  TranslationPlanStatus status = TranslationPlanStatus::kUnsupportedPair;
  std::string from_lang;
  std::string to_lang;
  // "en" when status == kPivotViaEnglish, otherwise empty.
  std::string pivot_lang;
  // 1 manifest for direct translation, 2 manifests for English pivot.
  std::vector<ModelManifest> hops;

  bool ok() const {
    return status == TranslationPlanStatus::kDirect ||
           status == TranslationPlanStatus::kPivotViaEnglish;
  }
  bool is_pivot() const {
    return status == TranslationPlanStatus::kPivotViaEnglish;
  }
};

// Identifier, checksum, URL, and path-traversal validation helpers.
bool IsValidPairId(std::string_view pair_id);
bool IsValidModelVersion(std::string_view version);
bool IsSafeModelRelativePath(std::string_view relative_path);
bool IsValidDownloadUrl(std::string_view url);
bool IsValidSha256Hex(std::string_view hex);
std::string NormalizeSha256Hex(std::string_view hex);
std::string MakePairId(std::string_view from_lang, std::string_view to_lang);
std::string_view ModelFileRoleToString(ModelFileRole role);
std::optional<ModelFileRole> ModelFileRoleFromString(std::string_view s);

// Validates all fields of |manifest|, including strict path-traversal checks
// and mandatory SHA-256 hex digests on every file entry.
ManifestError ValidateManifest(const ModelManifest& manifest);

// Parses and validates a single JSON manifest object.
ManifestError ParseManifestJson(std::string_view json, ModelManifest* out);

// Serializes |manifest| to deterministic JSON.
std::string SerializeManifestJson(const ModelManifest& manifest);

class ModelRegistry {
 public:
  ModelRegistry();
  ~ModelRegistry();

  // Validates and registers |manifest| (normalized lowercase pair/checksums).
  // Replaces any existing manifest for the same pair_id.
  ManifestError RegisterManifest(const ModelManifest& manifest);

  // Parses, validates, and registers a single manifest JSON object.
  ManifestError RegisterManifestJson(std::string_view json);

  // Parses and registers a JSON catalog:
  //   {"schema_version": 1, "models": [ { ...manifest... }, ... ]}
  // Rejects the entire catalog atomically if any entry fails validation.
  ManifestError LoadCatalogJson(std::string_view json);

  std::optional<ModelManifest> FindPair(std::string_view from_lang,
                                        std::string_view to_lang) const;
  std::optional<ModelManifest> FindPairById(std::string_view pair_id) const;
  std::vector<ModelManifest> ListManifests() const;
  size_t size() const { return manifests_.size(); }

  // Plans translation from |from_lang| to |to_lang|:
  //  1. Prefers direct pair (from->to) when registered.
  //  2. Falls back to 2-hop English pivot (from->en + en->to) when both hops
  //     are registered and neither endpoint is English.
  //  3. Returns kSameLanguage when normalized from == to, or kUnsupportedPair.
  TranslationPlan PlanTranslation(std::string_view from_lang,
                                  std::string_view to_lang) const;

 private:
  std::map<std::string, ModelManifest> manifests_;
};

}  // namespace boring::translate

#endif  // COMPONENTS_BORING_TRANSLATE_MODEL_REGISTRY_H_
