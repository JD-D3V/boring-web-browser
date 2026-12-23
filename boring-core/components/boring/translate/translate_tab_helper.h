// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_TRANSLATE_TRANSLATE_TAB_HELPER_H_
#define COMPONENTS_BORING_TRANSLATE_TRANSLATE_TAB_HELPER_H_

#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "base/files/file_path.h"
#include "base/functional/callback.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/weak_ptr.h"
#include "base/observer_list.h"
#include "base/observer_list_types.h"
#include "base/values.h"
#include "components/boring/translate/language_detector.h"
#include "components/boring/translate/model_registry.h"
#include "components/boring/translate/model_store.h"
#include "components/boring/translate/translate_bar_state.h"
#include "content/public/browser/web_contents_observer.h"
#include "content/public/browser/web_contents_user_data.h"
#include "url/gurl.h"

namespace content {
class NavigationHandle;
}

namespace boring::translate {

// Profile-local JSON file persisting user "Never translate" languages and
// sites across tabs and restarts (read-only in off-the-record profiles).
inline constexpr base::FilePath::CharType kTranslatePrefsFileName[] =
    FILE_PATH_LITERAL("boring_translate_prefs.json");

// Persisted never-translate preference lists for a browser profile.
struct TranslateNeverPrefs {
  std::vector<std::string> never_translate_languages;
  std::vector<std::string> never_translate_sites;

  bool operator==(const TranslateNeverPrefs& other) const = default;
};

// Resolves <profile_dir>/boring_translate_prefs.json (or empty if unavailable).
base::FilePath GetTranslatePrefsFilePath(const base::FilePath& profile_dir);

// Reads and normalizes persisted never-translate preferences from |path|.
// Blocking: call on a base::MayBlock() sequence. Returns empty lists on error
// or missing file.
TranslateNeverPrefs LoadTranslatePrefsFromFile(const base::FilePath& path);

// Atomically writes normalized |prefs| to |path| via a sibling temp file and
// base::ReplaceFile(). Blocking: call on a base::MayBlock() sequence.
bool SaveTranslatePrefsToFile(const base::FilePath& path,
                              const TranslateNeverPrefs& prefs);

// One visible DOM text node extracted in the isolated translate world.
struct DomTextItem {
  std::string id;
  std::string text;
  std::string leading_whitespace;
  std::string trailing_whitespace;
  std::string block_id;
  bool is_title = false;
};

// One bounded batch of extracted DOM text items in document order.
struct DomBatch {
  size_t batch_index = 0;
  size_t char_count = 0;
  std::vector<DomTextItem> items;
};

// One translated text segment returned by the on-device Bergamot WASM bridge.
struct TranslatedSegment {
  std::string id;
  std::string text;
};

// Coordinates private on-device page translation for a single browser tab:
//  - Runs a tiny (< 50 byte) <html lang> fast-path check (and skips
//    never_translate_sites completely) before loading full dom_translator.js
//    in the isolated world on primary main-frame load completion.
//  - Runs offline language detection (language_detector) and computes
//    TranslateBarState without making any automatic network request.
//  - Shares one process-wide offline ModelRegistry and attaches the
//    profile-shared ModelStore via TranslateRuntimeBinder (lazy disk fallback
//    only if no external store is attached).
//  - Enforces DownloadTrigger::kExplicitUserRequest + user_gesture_confirmed
//    before invoking any model download handler.
//  - Dispatches dom_translator.js extract, apply, and lossless revert calls
//    strictly inside the translate isolated world.
class TranslateTabHelper
    : public content::WebContentsObserver,
      public content::WebContentsUserData<TranslateTabHelper> {
 public:
  class Observer : public base::CheckedObserver {
   public:
    virtual void OnTranslateBarStateChanged(
        const TranslateBarSnapshot& snapshot) = 0;
    virtual void OnTranslateTabHelperDestroyed() {}
  };

  // Explicit user-initiated download delegate. Invoked ONLY after both
  // TranslateBarState::RequestTranslate and CheckDownloadGate pass.
  using ModelDownloadCallback = base::RepeatingCallback<void(
      const ModelManifest& manifest,
      const DownloadRequest& request,
      base::OnceCallback<void(StoreError)> done)>;

  // On-device Bergamot / Opus-MT translation runtime delegate.
  using RuntimeTranslateCallback = base::RepeatingCallback<void(
      const TranslationPlan& plan,
      const std::vector<DomBatch>& batches,
      uint64_t document_generation,
      base::OnceCallback<void(std::optional<std::vector<TranslatedSegment>>,
                              TranslateBarError)> done)>;

  // Profile-level persistence hook fired whenever the user toggles a
  // "Never translate language" or "Never translate site" entry.
  using NeverTranslateChangedCallback =
      base::RepeatingCallback<void(const TranslateNeverPrefs& prefs)>;

  ~TranslateTabHelper() override;

  TranslateTabHelper(const TranslateTabHelper&) = delete;
  TranslateTabHelper& operator=(const TranslateTabHelper&) = delete;

  // Returns the isolated world ID used for all DOM translation scripts
  // (ISOLATED_WORLD_ID_TRANSLATE = content::ISOLATED_WORLD_ID_CONTENT_END + 1).
  static int32_t IsolatedWorldId();

  // Returns the single process-wide offline ModelRegistry initialized once
  // from kDefaultPackCatalogJson (zero per-tab JSON parsing or RAM duplication).
  static const ModelRegistry& SharedModelRegistry();

  void AddObserver(Observer* observer);
  void RemoveObserver(Observer* observer);

  const TranslateBarState& bar_state() const { return bar_state_; }
  TranslateBarSnapshot GetBarSnapshot() const;
  TranslateBarLabels GetBarLabels() const;

  const ModelRegistry& model_registry() const { return SharedModelRegistry(); }

  // Optionally attaches a profile-shared ModelStore (must outlive this tab
  // helper or be cleared with nullptr before destruction).
  void SetExternalModelStore(ModelStore* store);
  ModelStore* ActiveModelStore();
  const ModelStore* ActiveModelStore() const;

  void SetUiLanguage(std::string_view ui_lang);
  void SetModelDownloadCallback(ModelDownloadCallback callback);
  void SetRuntimeTranslateCallback(RuntimeTranslateCallback callback);
  void SetNeverTranslateChangedCallback(NeverTranslateChangedCallback callback);
  bool HasRuntimeCallbacks() const;

  // Applies profile-persisted never-translate languages and sites onto this
  // tab without triggering a write-back loop.
  void ApplyNeverTranslatePrefs(const TranslateNeverPrefs& prefs);

  // Returns sorted unique target language codes supported by the offline
  // ModelRegistry (e.g. "de", "en", "es", "fr", ...).
  std::vector<std::string> GetSupportedTargetLanguages() const;

  // Returns a weak pointer valid until WebContents destruction.
  base::WeakPtr<TranslateTabHelper> GetWeakPtr();

  // Explicit user-click entry point from the Translate bar/chip.
  // Rejects every non-explicit or unconfirmed trigger without downloading
  // models or mutating page DOM.
  bool RequestTranslate(DownloadTrigger trigger, bool user_gesture_confirmed);

  // Switches target language for the active document without auto-downloading.
  void ChangeTargetLanguage(std::string_view target_lang);

  // Cancels any in-flight job and restores exact original DOM text and lang.
  void RevertToOriginal();

  // Dismisses the Translate bar for the current document and cancels pending
  // translation work.
  void DismissBar();

  bool SetNeverTranslateLanguage(std::string_view lang, bool never_translate);
  bool SetNeverTranslateSite(std::string_view site_or_url,
                             bool never_translate);

  // Progress hooks for explicit downloads and multi-batch / pivot translation.
  void ReportModelDownloadProgress(uint64_t document_generation,
                                   std::string_view pair_id,
                                   uint64_t bytes_received,
                                   uint64_t bytes_total);
  void ReportTranslationProgress(uint64_t document_generation,
                                 size_t completed_batches,
                                 size_t total_batches,
                                 size_t active_hop_index = 0,
                                 size_t total_hops = 1);

  // content::WebContentsObserver:
  void DidFinishNavigation(content::NavigationHandle* handle) override;
  void DocumentOnLoadCompletedInPrimaryMainFrame() override;
  void WebContentsDestroyed() override;

 private:
  friend class content::WebContentsUserData<TranslateTabHelper>;

  explicit TranslateTabHelper(content::WebContents* web_contents);

  void EnsureModelStoreLoadedLazily();
  void OnOwnedModelStoreLoaded(std::unique_ptr<ModelStore> loaded_store);
  void RefreshOfferForActiveStore();
  std::vector<std::string> ComputeMissingPairs(
      const TranslationPlan& plan) const;
  void NotifyStateChanged();
  void NotifyTabHelperDestroyed();
  void NotifyNeverTranslateChanged();
  void CancelInWorldBridge();

  void OnHtmlLangPreCheck(uint64_t document_generation,
                          GURL page_url,
                          base::Value result);
  void OnLanguageSampleExtracted(uint64_t document_generation,
                                 GURL page_url,
                                 base::Value result);
  void StartNextExplicitModelDownload(uint64_t document_generation,
                                      uint64_t job_id);
  void OnExplicitModelDownloadFinished(uint64_t document_generation,
                                       uint64_t job_id,
                                       std::string pair_id,
                                       StoreError error);
  void StartDomExtraction(uint64_t document_generation, uint64_t job_id);
  void OnDomExtracted(uint64_t document_generation,
                      uint64_t job_id,
                      base::Value result);
  void OnSegmentsTranslated(
      uint64_t document_generation,
      uint64_t job_id,
      std::optional<std::vector<TranslatedSegment>> segments,
      TranslateBarError error);
  void DispatchDomApply(uint64_t document_generation,
                        uint64_t job_id,
                        const base::DictValue& translations_map,
                        std::string_view target_lang);
  void OnDomApplied(uint64_t document_generation,
                    uint64_t job_id,
                    base::Value result);

  TranslateBarState bar_state_;
  std::unique_ptr<ModelStore> owned_model_store_;
  raw_ptr<ModelStore> external_model_store_ = nullptr;
  bool owned_store_load_started_ = false;

  ModelDownloadCallback download_callback_;
  RuntimeTranslateCallback runtime_translate_callback_;
  NeverTranslateChangedCallback never_translate_changed_callback_;

  uint64_t document_generation_ = 0;
  uint64_t translation_job_id_ = 0;
  DetectionResult last_detection_;
  GURL last_page_url_;
  TranslationPlan active_plan_;
  std::deque<std::pair<ModelManifest, DownloadRequest>> pending_downloads_;

  bool destroyed_notified_ = false;
  base::ObserverList<Observer> observers_;
  // Invalidated only on tab destruction (e.g., background ModelStore load).
  base::WeakPtrFactory<TranslateTabHelper> lifetime_weak_factory_{this};
  // Invalidated on every top-level navigation to drop stale page callbacks.
  base::WeakPtrFactory<TranslateTabHelper> document_weak_factory_{this};
  WEB_CONTENTS_USER_DATA_KEY_DECL();
};

}  // namespace boring::translate

#endif  // COMPONENTS_BORING_TRANSLATE_TRANSLATE_TAB_HELPER_H_
