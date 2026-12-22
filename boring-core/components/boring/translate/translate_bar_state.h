// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_TRANSLATE_TRANSLATE_BAR_STATE_H_
#define COMPONENTS_BORING_TRANSLATE_TRANSLATE_BAR_STATE_H_

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/translate/language_detector.h"
#include "components/boring/translate/model_registry.h"
#include "components/boring/translate/model_store.h"

namespace boring::translate {

// Pure C++20, Chromium-header-free state machine for the private on-device
// page translation toolbar chip and bar.
//
// Privacy and UX invariants:
//  - Automatic page detection NEVER triggers model downloads or page
//    translation; it only evaluates whether to offer translation locally.
//  - Starting a model download or translation requires BOTH
//    DownloadTrigger::kExplicitUserRequest AND user_gesture_confirmed == true.
//  - All user-visible strings use calm plain language with zero em dashes.

enum class TranslateBarPhase {
  kHidden = 0,
  kOfferTranslate,
  kDownloadingModel,
  kTranslating,
  kTranslated,
  kError,
};

enum class TranslateBarError {
  kNone = 0,
  kUnsupportedLanguagePair,
  kDownloadRejectedNeedsUserClick,
  kModelDownloadFailed,
  kModelVerificationFailed,
  kDiskBudgetExceeded,
  kRuntimeUnavailable,
  kTranslationTimedOut,
  kTranslationFailed,
};

struct TranslateBarLabels {
  std::string chip_label;
  std::string headline;
  std::string detail;
  std::string primary_action;
  std::string secondary_action;
  std::string never_lang_label;
  std::string never_site_label;

  bool operator==(const TranslateBarLabels& other) const = default;
};

struct TranslateStartDecision {
  bool allowed = false;
  bool requires_download = false;
  std::vector<std::string> pairs_to_download;
  std::vector<DownloadRequest> download_requests;
  StoreError gate_error = StoreError::kOk;
};

struct TranslateBarSnapshot {
  uint64_t document_generation = 0;
  TranslateBarPhase phase = TranslateBarPhase::kHidden;
  TranslateBarError error = TranslateBarError::kNone;
  std::string error_detail;
  std::string page_host;
  std::string detected_lang;
  std::string target_lang;
  double detection_confidence = 0.0;
  bool used_html_lang_hint = false;
  bool is_pivot_via_english = false;
  bool plan_supported = false;
  bool dismissed_for_document = false;
  bool never_translate_lang_active = false;
  bool never_translate_site_active = false;
  std::vector<std::string> required_pairs;
  std::vector<std::string> missing_pairs;
  std::string active_download_pair;
  size_t completed_download_pairs = 0;
  size_t total_download_pairs = 0;
  uint64_t download_bytes_received = 0;
  uint64_t download_bytes_total = 0;
  int download_percent = 0;
  size_t active_hop_index = 0;
  size_t total_hops = 0;
  size_t completed_batches = 0;
  size_t total_batches = 0;
  int translate_percent = 0;
  size_t translated_nodes = 0;
  uint64_t consent_rejections = 0;
};

// Enum string helpers for diagnostics and probes.
std::string_view TranslateBarPhaseToString(TranslateBarPhase phase);
std::string_view TranslateBarErrorToString(TranslateBarError error);

// Returns the calm English display name for a supported ISO-639-1 code
// (e.g. "fr" -> "French", "zh-TW" -> "Chinese"), falling back cleanly for
// unrecognized codes.
std::string LanguageDisplayName(std::string_view lang_code);

// Formats a byte count cleanly in plain language (e.g. "14.2 MB").
std::string FormatModelSize(uint64_t bytes);

// Builds plain-language UI copy for |snapshot| with zero em dashes.
TranslateBarLabels BuildTranslateBarLabels(const TranslateBarSnapshot& snapshot);

class TranslateBarState {
 public:
  explicit TranslateBarState(std::string_view ui_lang = "en");
  ~TranslateBarState();

  void SetUiLanguage(std::string_view ui_lang);
  const std::string& ui_lang() const { return ui_lang_; }
  TranslateBarPhase phase() const { return phase_; }
  uint64_t document_generation() const { return document_generation_; }

  const std::vector<std::string>& never_translate_langs() const {
    return never_translate_langs_;
  }
  const std::vector<std::string>& never_translate_sites() const {
    return never_translate_sites_;
  }

  void SetNeverTranslateLanguages(std::span<const std::string> langs);
  void SetNeverTranslateSites(std::span<const std::string> sites);
  bool SetNeverTranslateLanguage(std::string_view lang, bool never_translate);
  bool SetNeverTranslateSite(std::string_view site_or_url,
                             bool never_translate);
  bool IsLanguageNeverTranslated(std::string_view lang) const;
  bool IsSiteNeverTranslated(std::string_view site_or_url) const;

  // Resets all per-document state on a top-level navigation while preserving
  // user preferences (UI language, never-translate languages and sites).
  void OnNavigationReset(uint64_t document_generation);

  // Processes offline language detection for the active document. Never starts
  // any network download or DOM mutation.
  void OnPageLanguageDetected(const DetectionResult& detection,
                              std::string_view page_url_or_host,
                              std::string_view target_lang,
                              const TranslationPlan& plan,
                              std::span<const std::string> missing_pairs);

  // Updates the selected target language for the active document without
  // starting any automatic download.
  void SetTargetLanguage(std::string_view new_target_lang,
                         const TranslationPlan& plan,
                         std::span<const std::string> missing_pairs);

  // Explicit-user-click gate for starting translation (and downloading any
  // missing models first). Rejects every non-explicit or unconfirmed trigger.
  TranslateStartDecision RequestTranslate(DownloadTrigger trigger,
                                          bool user_gesture_confirmed);

  // Updates byte progress for a pair currently being downloaded (including
  // 2-hop English pivot downloads). Ignored outside kDownloadingModel.
  void OnModelDownloadProgress(std::string_view pair_id,
                               uint64_t bytes_received,
                               uint64_t bytes_total);

  // Marks one downloaded pair verified and installed locally. Returns true
  // when all required pairs are ready and the bar enters kTranslating.
  bool OnModelPairDownloaded(std::string_view pair_id);

  void OnModelDownloadFailed(TranslateBarError error,
                             std::string_view detail = {});

  void OnTranslationProgress(size_t completed_batches,
                             size_t total_batches,
                             size_t active_hop_index = 0,
                             size_t total_hops = 1);

  void OnTranslationComplete(size_t translated_nodes);

  void OnTranslationFailed(TranslateBarError error,
                           std::string_view detail = {});

  // Reverts from kTranslated (or in-flight state) back to kOfferTranslate when
  // the current page is still eligible, otherwise kHidden.
  void RequestShowOriginal();

  // Dismisses the bar for the current document until next navigation or
  // explicit user action.
  void Dismiss();

  TranslateBarSnapshot Snapshot() const;
  TranslateBarLabels BuildLabels() const;

 private:
  struct PairProgress {
    std::string pair_id;
    uint64_t bytes_received = 0;
    uint64_t bytes_total = 0;
    bool completed = false;
  };

  void ApplyPlanMetadata(const TranslationPlan& plan,
                         std::span<const std::string> missing_pairs);
  void RecomputeDownloadMetrics();
  bool CurrentPageEligibleToOffer() const;

  std::string ui_lang_ = "en";
  std::vector<std::string> never_translate_langs_;
  std::vector<std::string> never_translate_sites_;

  uint64_t document_generation_ = 0;
  TranslateBarPhase phase_ = TranslateBarPhase::kHidden;
  TranslateBarError error_ = TranslateBarError::kNone;
  std::string error_detail_;

  std::string page_host_;
  std::string detected_lang_;
  std::string target_lang_;
  double detection_confidence_ = 0.0;
  bool detection_reliable_ = false;
  bool used_html_lang_hint_ = false;

  bool is_pivot_via_english_ = false;
  bool plan_supported_ = false;
  bool dismissed_for_document_ = false;

  std::vector<std::string> required_pairs_;
  std::vector<std::string> missing_pairs_;
  std::vector<std::pair<std::string, uint64_t>> expected_pair_sizes_;
  std::vector<PairProgress> download_pairs_;

  std::string active_download_pair_;
  size_t completed_download_pairs_ = 0;
  uint64_t download_bytes_received_ = 0;
  uint64_t download_bytes_total_ = 0;
  int download_percent_ = 0;

  size_t active_hop_index_ = 0;
  size_t total_hops_ = 0;
  size_t completed_batches_ = 0;
  size_t total_batches_ = 0;
  int translate_percent_ = 0;
  size_t translated_nodes_ = 0;

  uint64_t consent_rejections_ = 0;
};

}  // namespace boring::translate

#endif  // COMPONENTS_BORING_TRANSLATE_TRANSLATE_BAR_STATE_H_
