// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_TRANSLATE_PACK_DOWNLOADER_H_
#define COMPONENTS_BORING_TRANSLATE_PACK_DOWNLOADER_H_

#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "base/containers/span.h"
#include "base/files/file_path.h"
#include "base/functional/callback.h"
#include "base/memory/scoped_refptr.h"
#include "base/memory/weak_ptr.h"
#include "base/sequence_checker.h"
#include "components/boring/translate/model_registry.h"
#include "components/boring/translate/model_store.h"
#include "url/gurl.h"

namespace network {
class SharedURLLoaderFactory;
class SimpleURLLoader;
}  // namespace network

namespace boring::translate {

// Command-line switches for local integration testing of signed pack feeds.
// Both switches honor non-HTTPS URLs and test signing keys strictly on
// localhost (127.0.0.1 / localhost), matching ListUpdater's trust boundary.
inline constexpr char kPacksUrlSwitch[] = "boring-packs-url";
inline constexpr char kPacksTestKeySwitch[] = "boring-packs-key";
inline constexpr char kPacksManifestFileName[] = "packs.json";
inline constexpr char kPacksSignatureFileName[] = "packs.json.sig";
inline constexpr char kPacksRuntimeSubdir[] = "runtime";

// Metadata for the pinned on-device Bergamot WASM runtime artifacts.
struct RuntimePackSpec {
  std::string id;
  std::string version;
  std::string engine;
  std::string download_url;
  std::vector<ModelFileSpec> files;
};

// Metadata for one curated Hunspell .bdic opt-in spellcheck dictionary pack.
struct SpellcheckPackSpec {
  std::string locale;
  std::string lang_code;
  std::string display_name;
  std::string file_name;
  std::string version;
  std::string sha256_hex;
  uint64_t size_bytes = 0;
  std::string download_url;
};

// Parsed representation of packs.json (schema_version == 1).
struct PackCatalog {
  int schema_version = 0;
  int version = 0;
  std::string updated;
  RuntimePackSpec runtime;
  std::vector<ModelManifest> models;
  std::vector<SpellcheckPackSpec> spellcheck_packs;

  std::optional<ModelManifest> FindModelPair(std::string_view pair_id) const;
  std::optional<SpellcheckPackSpec> FindSpellcheckPack(
      std::string_view locale_or_lang) const;
};

// Strictly opt-in HTTPS pack downloader for Boring Browser's on-device
// translation models and Hunspell .bdic spellcheck dictionaries.
//
// Security and privacy invariants:
//  - Zero automatic or background network requests: even packs.json +
//    packs.json.sig refresh happens ONLY inside an explicit user-clicked
//    download after DownloadTrigger::kExplicitUserRequest and
//    user_gesture_confirmed == true pass.
//  - Verifies packs.json.sig using the exact ecdsa-p256-sha256 envelope and
//    trusted P-256 public key shared with components/boring/lists/.
//  - Uses CredentialsMode::kOmit, net::LOAD_DISABLE_CACHE,
//    net::ReferrerPolicy::NO_REFERRER, and a strict redirect host allowlist
//    (github.com, release-assets.githubusercontent.com,
//    objects.githubusercontent.com; 127.0.0.1/localhost only under
//    --boring-packs-url).
//  - Verifies exact byte length and SHA-256 checksum on every downloaded file
//    before atomic installation via ModelStore::InstallModelFiles().
class PackDownloader {
 public:
  using ProgressCallback = base::RepeatingCallback<void(
      std::string_view pair_id,
      uint64_t bytes_received,
      uint64_t bytes_total)>;

  using ModelDownloadDoneCallback =
      base::OnceCallback<void(StoreError error,
                              std::unique_ptr<ModelStore> updated_store)>;

  using SpellcheckDownloadDoneCallback =
      base::OnceCallback<void(StoreError error,
                              SpellcheckPackSpec spec,
                              std::vector<uint8_t> bytes)>;

  explicit PackDownloader(
      scoped_refptr<network::SharedURLLoaderFactory> url_loader_factory);
  ~PackDownloader();

  PackDownloader(const PackDownloader&) = delete;
  PackDownloader& operator=(const PackDownloader&) = delete;

  // Resolves the packs release base URL (ending in '/'), honoring
  // --boring-packs-url for HTTPS or localhost test servers.
  static GURL GetPacksFeedUrl();

  // Returns true iff |target_url| is an allowed redirect destination for a
  // pack download initiated from |feed_url|.
  static bool IsAllowedPackRedirect(const GURL& feed_url,
                                    const GURL& target_url);

  // Computes the 16-char lowercase hex key identifier (SHA-256(spki)[:16]).
  static std::string ComputeKeyIdHex(base::span<const uint8_t> spki);

  // Verifies |signature_json| ({"alg":"ecdsa-p256-sha256","key":"...","sig":"..."})
  // over exact |catalog_bytes| against built-in trusted P-256 keys (or
  // |override_test_spki| / localhost --boring-packs-key).
  static bool VerifySignedCatalog(
      std::string_view catalog_bytes,
      std::string_view signature_json,
      base::span<const uint8_t> override_test_spki = {});

  // Parses a packs.json payload (schema_version == 1) without performing any
  // network requests.
  static std::optional<PackCatalog> ParseCatalogJson(std::string_view json);

  // Loads the baked-in static catalog snapshot from pack_catalog_data.h with
  // zero network calls so ModelRegistry and UI pickers work offline.
  static PackCatalog LoadBakedInCatalog();

  // Returns <model_store_dir>/runtime where verified Bergamot WASM files live.
  static base::FilePath GetRuntimeDir(const base::FilePath& model_store_dir);

  // Explicitly downloads, ECDSA-verifies, SHA-256-verifies, and installs one
  // translation model pair (plus missing Bergamot WASM runtime artifacts) into
  // the store described by |store_config| on a background ThreadPool sequence,
  // returning the updated ModelStore snapshot to the UI sequence. Rejects any
  // non-explicit or unconfirmed trigger synchronously.
  void DownloadModelPack(const ModelManifest& manifest,
                         const DownloadRequest& request,
                         ModelStoreConfig store_config,
                         ProgressCallback progress_cb,
                         ModelDownloadDoneCallback done_cb);

  // Explicitly downloads and verifies one Hunspell .bdic spellcheck pack from
  // the ECDSA-signed packs catalog. Rejects any non-explicit or unconfirmed
  // trigger synchronously.
  void DownloadSpellcheckPack(std::string_view locale_or_lang,
                              const DownloadRequest& request,
                              SpellcheckDownloadDoneCallback done_cb);

  // Cancels any active and queued opt-in downloads.
  void CancelAll();

  bool has_verified_catalog() const { return verified_catalog_.has_value(); }
  const std::optional<PackCatalog>& verified_catalog() const {
    return verified_catalog_;
  }

 private:
  struct PendingJob {
    enum class Kind {
      kModelPack,
      kSpellcheckPack,
    };

    PendingJob();
    ~PendingJob();
    PendingJob(PendingJob&&);
    PendingJob& operator=(PendingJob&&);

    Kind kind = Kind::kModelPack;
    ModelManifest requested_manifest;
    std::string requested_locale;
    DownloadRequest request;
    ModelStoreConfig store_config;
    ProgressCallback progress_cb;
    ModelDownloadDoneCallback model_done_cb;
    SpellcheckDownloadDoneCallback spellcheck_done_cb;

    // Populated after packs.json + packs.json.sig ECDSA verification passes.
    ModelManifest verified_manifest;
    RuntimePackSpec verified_runtime;
    SpellcheckPackSpec verified_spellcheck;
    bool download_runtime_first = false;
    size_t current_file_index = 0;
    uint64_t bytes_completed_before_file = 0;
    uint64_t total_expected_bytes = 0;
    std::vector<ModelFilePayload> runtime_payloads;
    std::vector<ModelFilePayload> model_payloads;
  };

  void EnqueueJob(PendingJob job);
  void StartNextJob();
  void BeginCatalogRefresh();
  void OnCatalogBodyDownloaded(std::optional<std::string> body);
  void OnCatalogSignatureDownloaded(std::optional<std::string> body);
  void ContinueActiveJobWithVerifiedCatalog();

  struct ModelInstallTaskResult {
    ModelInstallTaskResult();
    ~ModelInstallTaskResult();
    ModelInstallTaskResult(ModelInstallTaskResult&&);
    ModelInstallTaskResult& operator=(ModelInstallTaskResult&&);

    InstallResult install;
    std::unique_ptr<ModelStore> updated_store;
  };

  void StartNextRuntimeOrModelFile();
  void OnFileDownloadProgress(uint64_t current);
  void OnRuntimeFileDownloaded(std::optional<std::string> body);
  void OnModelFileDownloaded(std::optional<std::string> body);
  void OnRuntimeFilesInstalled(bool ok);
  void OnModelFilesInstalled(ModelInstallTaskResult result);

  void StartSpellcheckFileDownload();
  void OnSpellcheckFileDownloaded(std::optional<std::string> body);

  std::unique_ptr<network::SimpleURLLoader> CreateHardenedLoader(
      const GURL& url);
  void AttachRedirectGuard(network::SimpleURLLoader* loader,
                           const GURL& feed_url);
  void CompleteActiveJobWithError(StoreError error);
  void FinishActiveJob();

  scoped_refptr<network::SharedURLLoaderFactory> url_loader_factory_;
  std::unique_ptr<network::SimpleURLLoader> active_loader_;
  std::optional<PackCatalog> verified_catalog_;
  std::string pending_catalog_raw_;
  std::optional<PendingJob> active_job_;
  std::deque<PendingJob> queue_;

  SEQUENCE_CHECKER(sequence_checker_);
  base::WeakPtrFactory<PackDownloader> weak_factory_{this};
};

}  // namespace boring::translate

#endif  // COMPONENTS_BORING_TRANSLATE_PACK_DOWNLOADER_H_
