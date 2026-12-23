// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_TRANSLATE_BERGAMOT_WORKER_HOST_H_
#define COMPONENTS_BORING_TRANSLATE_BERGAMOT_WORKER_HOST_H_

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "base/files/file_path.h"
#include "base/functional/callback.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/scoped_refptr.h"
#include "base/memory/weak_ptr.h"
#include "base/scoped_observation.h"
#include "base/sequence_checker.h"
#include "base/supports_user_data.h"
#include "base/task/sequenced_task_runner.h"
#include "base/timer/timer.h"
#include "chrome/browser/profiles/profile.h"
#include "chrome/browser/profiles/profile_observer.h"
#include "components/boring/translate/model_registry.h"
#include "components/boring/translate/model_store.h"
#include "components/boring/translate/pack_downloader.h"
#include "components/boring/translate/spellcheck_pack_installer.h"
#include "components/boring/translate/translate_bar_state.h"
#include "components/boring/translate/translate_tab_helper.h"

class PrefService;

namespace content {
class BrowserContext;
class WebContents;
}  // namespace content

namespace network {
class SharedURLLoaderFactory;
}  // namespace network

namespace boring::translate {

// Loaded binary bundle for one translation plan (1 direct hop or 2 English
// pivot hops) read from local disk on a MayBlock ThreadPool sequence.
struct LoadedHopAssets {
  std::string pair_id;
  std::string from_lang;
  std::string to_lang;
  std::vector<uint8_t> model_bytes;
  std::vector<uint8_t> vocab_bytes;
  std::vector<uint8_t> lex_bytes;
};

struct LoadedRuntimeBundle {
  StoreError error = StoreError::kOk;
  std::vector<uint8_t> wasm_bytes;
  std::string worker_script;
  std::vector<LoadedHopAssets> hops;

  bool ok() const { return error == StoreError::kOk; }
};

// Local on-device Bergamot WASM runtime bridge supporting concurrent multi-tab
// translation jobs keyed by job_id.
//
// Security and privacy invariants:
//  - Loads verified WASM runtime + language-pair binaries strictly from local
//    ModelStore paths via ModelStore::ResolveInstalledFilePath() on
//    base::ThreadPool ({base::MayBlock()}).
//  - Re-verifies installed model integrity before passing bytes to the
//    isolated world.
//  - Skips TouchModel() disk writes when |read_only| is true (OTR sessions).
//  - Executes bergamot_bridge.js inside TranslateTabHelper::IsolatedWorldId()
//    with a zero-network worker sandbox (`connect-src 'none'`). Never executes
//    in the page main world and makes zero network requests.
class BergamotWorkerHost {
 public:
  using ProgressCallback = base::RepeatingCallback<void(
      size_t completed_batches,
      size_t total_batches,
      size_t active_hop_index,
      size_t total_hops)>;

  using TranslateDoneCallback = base::OnceCallback<void(
      std::optional<std::vector<TranslatedSegment>>,
      TranslateBarError)>;

  // Content Security Policy enforced on the local Bergamot worker bootstrap.
  static constexpr std::string_view kZeroNetworkWorkerCsp =
      "default-src 'none'; script-src 'unsafe-eval' blob:; connect-src 'none';";

  BergamotWorkerHost();
  ~BergamotWorkerHost();

  BergamotWorkerHost(const BergamotWorkerHost&) = delete;
  BergamotWorkerHost& operator=(const BergamotWorkerHost&) = delete;

  // Reads and verifies local Bergamot WASM runtime + hop model files on a
  // MayBlock sequence. When |read_only| is true (OTR), skips TouchModel()
  // index writes. Exposed as a static helper for deterministic testing.
  static LoadedRuntimeBundle LoadVerifiedBundleFromDisk(
      const ModelStoreConfig& store_config,
      const TranslationPlan& plan,
      bool read_only = false);

  // Translates |batches| for |web_contents| using locally installed verified
  // Bergamot WASM + model binaries inside the tab's translate isolated world.
  // Multiple tabs may run concurrently without cancelling one another; only a
  // prior in-flight job on the same |web_contents| is replaced.
  void TranslateBatches(base::WeakPtr<content::WebContents> web_contents,
                        const ModelStoreConfig& store_config,
                        const TranslationPlan& plan,
                        const std::vector<DomBatch>& batches,
                        uint64_t document_generation,
                        ProgressCallback progress_cb,
                        TranslateDoneCallback done_cb,
                        bool read_only = false);

  size_t ActiveJobCount() const { return active_jobs_.size(); }
  void CancelJob(const std::string& job_id);
  void CancelJobsForWebContents(const content::WebContents* web_contents);
  void CancelAllJobs();
  void CancelActiveJob();

 private:
  struct ActiveJob {
    ActiveJob();
    ~ActiveJob();
    ActiveJob(ActiveJob&&);
    ActiveJob& operator=(ActiveJob&&);

    std::string job_id;
    uint64_t document_generation = 0;
    base::WeakPtr<content::WebContents> web_contents;
    TranslationPlan plan;
    std::vector<DomBatch> batches;
    std::string host_job_id;
    int poll_ticks = 0;
    std::unique_ptr<base::OneShotTimer> poll_timer;
    ProgressCallback progress_cb;
    TranslateDoneCallback done_cb;
  };

  void OnBundleLoaded(std::string job_id, LoadedRuntimeBundle bundle);
  void OnHostJobStarted(std::string job_id, base::Value result);
  void SchedulePoll(const std::string& job_id);
  void PollHostJob(std::string job_id);
  void OnHostJobPolled(std::string job_id, base::Value result);
  void FinishJob(const std::string& job_id,
                 std::optional<std::vector<TranslatedSegment>> segments,
                 TranslateBarError error);

  uint64_t next_request_seq_ = 0;
  std::map<std::string, ActiveJob> active_jobs_;

  SEQUENCE_CHECKER(sequence_checker_);
  base::WeakPtrFactory<BergamotWorkerHost> weak_factory_{this};
};

// Profile-scoped binder attaching the shared ModelStore, persisted
// never-translate preferences, opt-in PackDownloader, local
// BergamotWorkerHost, and SpellcheckPackInstaller onto every tab's
// TranslateTabHelper without adding network dependencies to
// translate_tab_helper.{h,cc}.
//
// In off-the-record profiles, loads the original profile's installed
// ModelStore and never-translate lists strictly read-only (zero disk writes
// and zero model downloads).
class TranslateRuntimeBinder : public base::SupportsUserData::Data,
                               public ProfileObserver {
 public:
  ~TranslateRuntimeBinder() override;

  TranslateRuntimeBinder(const TranslateRuntimeBinder&) = delete;
  TranslateRuntimeBinder& operator=(const TranslateRuntimeBinder&) = delete;

  // Returns (creating on demand) the per-BrowserContext runtime binder.
  // Never performs any network request.
  static TranslateRuntimeBinder* GetForBrowserContext(
      content::BrowserContext* context,
      scoped_refptr<network::SharedURLLoaderFactory> url_loader_factory);

  // Wires profile-shared ModelStore, persisted never-translate prefs,
  // explicit-click ModelDownloadCallback, and local BergamotWorkerHost
  // RuntimeTranslateCallback onto |tab_helper|. Safe to call repeatedly
  // (including on tab discard).
  static void BindToTabHelper(
      TranslateTabHelper* tab_helper,
      content::BrowserContext* context,
      scoped_refptr<network::SharedURLLoaderFactory> url_loader_factory);

  ModelStore* model_store() { return model_store_.get(); }
  PackDownloader* pack_downloader() { return pack_downloader_.get(); }
  SpellcheckPackInstaller* spellcheck_installer() {
    return spellcheck_installer_.get();
  }
  const PackCatalog& offline_catalog() const { return offline_catalog_; }
  const TranslateNeverPrefs& never_translate_prefs() const {
    return never_translate_prefs_;
  }
  bool is_off_the_record() const { return is_off_the_record_; }
  PrefService* prefs() const { return prefs_.get(); }
  bool is_profile_shutting_down() const { return profile_shutting_down_; }

  // ProfileObserver:
  void OnProfileWillBeDestroyed(Profile* profile) override;

 private:
  TranslateRuntimeBinder(
      Profile* profile,
      const base::FilePath& profile_path,
      bool is_off_the_record,
      scoped_refptr<network::SharedURLLoaderFactory> url_loader_factory);

  void ShutdownForProfileTeardown();

  void TrackBoundHelper(TranslateTabHelper* tab_helper);
  void SwapModelStore(std::unique_ptr<ModelStore> new_store);
  void OnModelStoreLoaded(std::unique_ptr<ModelStore> loaded_store);
  void OnTranslatePrefsLoaded(TranslateNeverPrefs loaded_prefs);
  void HandleNeverTranslateChanged(
      base::WeakPtr<TranslateTabHelper> source_helper,
      const TranslateNeverPrefs& updated_prefs);
  void PropagateNeverTranslatePrefs(
      const TranslateTabHelper* skip_helper = nullptr);
  void OnModelPackDownloadFinished(
      base::OnceCallback<void(StoreError)> done,
      StoreError error,
      std::unique_ptr<ModelStore> updated_store);
  void HandleExplicitModelDownload(
      base::WeakPtr<TranslateTabHelper> tab_helper,
      const ModelManifest& manifest,
      const DownloadRequest& request,
      base::OnceCallback<void(StoreError)> done);
  void HandleRuntimeTranslate(
      base::WeakPtr<TranslateTabHelper> tab_helper,
      base::WeakPtr<content::WebContents> web_contents,
      const TranslationPlan& plan,
      const std::vector<DomBatch>& batches,
      uint64_t document_generation,
      base::OnceCallback<void(std::optional<std::vector<TranslatedSegment>>,
                              TranslateBarError)> done);

  const bool is_off_the_record_;
  bool profile_shutting_down_ = false;
  raw_ptr<PrefService> prefs_ = nullptr;
  base::ScopedObservation<Profile, ProfileObserver> profile_observation_{this};
  ModelStoreConfig store_config_;
  base::FilePath translate_prefs_path_;
  TranslateNeverPrefs never_translate_prefs_;
  bool never_translate_dirty_ = false;
  scoped_refptr<base::SequencedTaskRunner> prefs_io_task_runner_;
  PackCatalog offline_catalog_;
  std::unique_ptr<ModelStore> model_store_;
  std::unique_ptr<PackDownloader> pack_downloader_;
  std::unique_ptr<SpellcheckPackInstaller> spellcheck_installer_;
  std::unique_ptr<BergamotWorkerHost> worker_host_;
  std::vector<base::WeakPtr<TranslateTabHelper>> bound_helpers_;

  SEQUENCE_CHECKER(sequence_checker_);
  base::WeakPtrFactory<TranslateRuntimeBinder> weak_factory_{this};
};

}  // namespace boring::translate

#endif  // COMPONENTS_BORING_TRANSLATE_BERGAMOT_WORKER_HOST_H_
