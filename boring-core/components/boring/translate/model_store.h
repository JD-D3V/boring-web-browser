// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_TRANSLATE_MODEL_STORE_H_
#define COMPONENTS_BORING_TRANSLATE_MODEL_STORE_H_

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#if !defined(BORING_TRANSLATE_STANDALONE)
#include "base/files/file_path.h"
#endif

#include "components/boring/translate/model_registry.h"

namespace boring::translate {

// Local disk store for verified Bergamot / Opus-MT language-pair models under
// <profile>/boring_translate_models/.
//
// Security and privacy guarantees:
//  - Zero automatic or background network requests: downloads are strictly
//    gated behind DownloadTrigger::kExplicitUserRequest + confirmed user
//    gesture.
//  - Mandatory SHA-256 verification of every model artifact before install and
//    on integrity checks.
//  - Strict path-traversal rejection on pair IDs and file relative paths.
//  - Atomic temp-file + replace writes for model files and store_index.json.
//  - Configurable LRU disk budget eviction (default 512 MB cap).

inline constexpr bool kAllowAutomaticModelDownloads = false;
inline constexpr uint64_t kDefaultMaxDiskBudgetBytes =
    512ULL * 1024 * 1024;  // 512 MB
inline constexpr std::string_view kModelStoreDirName =
    "boring_translate_models";
inline constexpr std::string_view kStoreIndexFileName = "store_index.json";

enum class StoreError {
  kOk = 0,
  kInvalidConfig,
  kInvalidManifest,
  kInvalidDownloadUrl,
  kPathTraversal,
  kChecksumInvalid,
  kChecksumMismatch,
  kSizeMismatch,
  kMissingFile,
  kUnexpectedFile,
  kExceedsDiskBudget,
  kDownloadRequiresExplicitUserRequest,
  kDownloadFailed,
  kNotFound,
  kIoError,
};

enum class DownloadTrigger {
  kNone = 0,
  kAutomaticBackground,
  kPageLoadDetected,
  kExplicitUserRequest,
};

struct DownloadRequest {
  std::string pair_id;
  DownloadTrigger trigger = DownloadTrigger::kNone;
  bool user_gesture_confirmed = false;
};

struct ModelFilePayload {
  std::string relative_path;
  std::vector<uint8_t> bytes;
};

struct InstalledModelRecord {
  ModelManifest manifest;
  uint64_t total_bytes = 0;
  int64_t installed_at_sec = 0;
  int64_t last_used_at_sec = 0;
  uint64_t use_sequence = 0;
};

struct InstallResult {
  StoreError error = StoreError::kOk;
  std::vector<std::string> evicted_pairs;

  bool ok() const { return error == StoreError::kOk; }
};

struct ModelStoreConfig {
  std::string store_root_utf8;
  uint64_t max_disk_budget_bytes = kDefaultMaxDiskBudgetBytes;
};

struct StoreStats {
  uint64_t total_bytes_used = 0;
  size_t installed_pair_count = 0;
  uint64_t download_gate_rejections = 0;
  uint64_t network_fetch_invocations = 0;
};

// Returns "<profile_dir>/boring_translate_models" (preserving separator style).
std::string GetModelStoreDirUtf8(std::string_view profile_dir_utf8);

#if !defined(BORING_TRANSLATE_STANDALONE)
base::FilePath GetModelStoreDir(const base::FilePath& profile_dir);
#endif

// Computes lowercase 64-char hex SHA-256 over |data| (BoringSSL SHA256 in
// Chromium builds, pure C++ FIPS 180-4 SHA-256 in standalone test builds).
std::string ComputeSha256Hex(std::span<const uint8_t> data);

// Constant-time SHA-256 verification against |expected_hex| (64 hex chars).
bool VerifySha256Hex(std::span<const uint8_t> data,
                     std::string_view expected_hex);

// Enforces the explicit-user-request-only download contract and validates
// manifest/URL/budget preconditions before any network fetch may occur.
StoreError CheckDownloadGate(const ModelManifest& manifest,
                             const DownloadRequest& request,
                             uint64_t max_disk_budget_bytes);

class ModelStore {
 public:
  // Caller-provided network fetcher invoked ONLY after CheckDownloadGate
  // passes. Must populate |out_payloads| and return true on success.
  using FetchPayloadsFn = std::function<bool(const ModelManifest& manifest,
                                             std::vector<ModelFilePayload>* out_payloads)>;

  explicit ModelStore(ModelStoreConfig config);
  ~ModelStore();

  const ModelStoreConfig& config() const { return config_; }
  StoreStats stats() const;

  // Loads persisted model records from <store_root>/store_index.json.
  // Missing index file is treated as an empty store and returns kOk.
  StoreError LoadIndexFromDisk();

  // Installs verified model bytes atomically onto disk. Verifies manifest,
  // path safety, exact file set, exact sizes, and SHA-256 digests BEFORE
  // evicting existing models or writing any target files.
  InstallResult InstallModelFiles(
      const ModelManifest& manifest,
      const std::vector<ModelFilePayload>& payloads,
      int64_t now_epoch_sec);

  // Strict explicit-user-request download entry point.
  // Rejects any non-explicit trigger or unconfirmed gesture with
  // kDownloadRequiresExplicitUserRequest without ever invoking |fetcher|.
  InstallResult RequestModelDownload(const ModelManifest& manifest,
                                     const DownloadRequest& request,
                                     const FetchPayloadsFn& fetcher,
                                     int64_t now_epoch_sec);

  // Reads all installed files for |pair_id| from disk and verifies their
  // sizes and SHA-256 checksums against the stored manifest.
  StoreError VerifyInstalledModel(std::string_view pair_id) const;

  // Updates LRU usage metadata for |pair_id| and persists store_index.json.
  StoreError TouchModel(std::string_view pair_id, int64_t now_epoch_sec);

  // Removes |pair_id| from disk and index.
  StoreError RemoveModel(std::string_view pair_id);

  // Evicts least-recently-used models until TotalBytesUsed() <= |budget_bytes|.
  // Returns the list of evicted pair IDs in eviction order.
  std::vector<std::string> EvictToBudget(uint64_t budget_bytes);

  bool HasInstalledModel(std::string_view pair_id) const;
  std::optional<InstalledModelRecord> GetInstalledModel(
      std::string_view pair_id) const;
  std::vector<InstalledModelRecord> ListInstalledModels() const;
  uint64_t TotalBytesUsed() const;

  // Resolves the on-disk path for |relative_path| inside |pair_id|, or nullopt
  // if either identifier fails path-traversal checks.
  std::optional<std::string> ResolveInstalledFilePath(
      std::string_view pair_id,
      std::string_view relative_path) const;

  // Returns pair IDs in |plan.hops| that are not yet installed locally.
  std::vector<std::string> GetMissingPairsForPlan(
      const TranslationPlan& plan) const;

 private:
  StoreError SaveIndexToDisk() const;
  std::optional<std::string> ResolvePairDir(std::string_view pair_id) const;
  std::optional<std::string> ResolveFilePath(
      std::string_view pair_id,
      std::string_view relative_path) const;
  void EvictLruExcluding(std::string_view protected_pair_id,
                         uint64_t target_budget_bytes,
                         std::vector<std::string>* evicted_out);

  ModelStoreConfig config_;
  std::map<std::string, InstalledModelRecord> installed_;
  uint64_t next_use_seq_ = 0;
  uint64_t download_gate_rejections_ = 0;
  uint64_t network_fetch_invocations_ = 0;
};

}  // namespace boring::translate

#endif  // COMPONENTS_BORING_TRANSLATE_MODEL_STORE_H_
