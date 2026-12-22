// Copyright 2026 boring. BSD style license.

#include "components/boring/translate/translate_bar_state.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace boring::translate {

namespace {

struct LangNameEntry {
  std::string_view code;
  std::string_view name;
};

constexpr std::array<LangNameEntry, 20> kLanguageNames = {{
    {"en", "English"},
    {"es", "Spanish"},
    {"fr", "French"},
    {"de", "German"},
    {"pt", "Portuguese"},
    {"it", "Italian"},
    {"nl", "Dutch"},
    {"pl", "Polish"},
    {"ru", "Russian"},
    {"uk", "Ukrainian"},
    {"tr", "Turkish"},
    {"ar", "Arabic"},
    {"hi", "Hindi"},
    {"ja", "Japanese"},
    {"ko", "Korean"},
    {"zh", "Chinese"},
    {"vi", "Vietnamese"},
    {"id", "Indonesian"},
    {"sv", "Swedish"},
    {"cs", "Czech"},
}};

bool HostMatchesRule(std::string_view host, std::string_view rule) {
  if (host.empty() || rule.empty()) {
    return false;
  }
  if (host == rule) {
    return true;
  }
  if (host.size() > rule.size() + 1 && host.ends_with(rule) &&
      host[host.size() - rule.size() - 1] == '.') {
    return true;
  }
  return false;
}

std::string NormalizePairToken(std::string_view raw) {
  std::string out;
  out.reserve(raw.size());
  for (char c : raw) {
    if (c >= 'A' && c <= 'Z') {
      out.push_back(static_cast<char>(c - 'A' + 'a'));
    } else {
      out.push_back(c);
    }
  }
  return out;
}

std::string FormatPairDisplay(std::string_view pair_id) {
  const size_t dash = pair_id.find('-');
  if (dash == std::string_view::npos || dash == 0 ||
      dash + 1 >= pair_id.size()) {
    return std::string(pair_id);
  }
  const std::string from = LanguageDisplayName(pair_id.substr(0, dash));
  const std::string to = LanguageDisplayName(pair_id.substr(dash + 1));
  return from + " to " + to;
}

int ClampPercent(double pct) {
  if (!std::isfinite(pct) || pct <= 0.0) {
    return 0;
  }
  if (pct >= 100.0) {
    return 100;
  }
  return static_cast<int>(std::lround(pct));
}

void InsertSortedUnique(std::vector<std::string>* list, std::string value) {
  if (!list || value.empty()) {
    return;
  }
  auto it = std::lower_bound(list->begin(), list->end(), value);
  if (it == list->end() || *it != value) {
    list->insert(it, std::move(value));
  }
}

bool EraseSorted(std::vector<std::string>* list, std::string_view value) {
  if (!list || value.empty()) {
    return false;
  }
  auto it = std::lower_bound(list->begin(), list->end(), value);
  if (it != list->end() && *it == value) {
    list->erase(it);
    return true;
  }
  return false;
}

}  // namespace

std::string_view TranslateBarPhaseToString(TranslateBarPhase phase) {
  switch (phase) {
    case TranslateBarPhase::kHidden:
      return "hidden";
    case TranslateBarPhase::kOfferTranslate:
      return "offer_translate";
    case TranslateBarPhase::kDownloadingModel:
      return "downloading_model";
    case TranslateBarPhase::kTranslating:
      return "translating";
    case TranslateBarPhase::kTranslated:
      return "translated";
    case TranslateBarPhase::kError:
      return "error";
  }
  return "hidden";
}

std::string_view TranslateBarErrorToString(TranslateBarError error) {
  switch (error) {
    case TranslateBarError::kNone:
      return "none";
    case TranslateBarError::kUnsupportedLanguagePair:
      return "unsupported_language_pair";
    case TranslateBarError::kDownloadRejectedNeedsUserClick:
      return "download_rejected_needs_user_click";
    case TranslateBarError::kModelDownloadFailed:
      return "model_download_failed";
    case TranslateBarError::kModelVerificationFailed:
      return "model_verification_failed";
    case TranslateBarError::kDiskBudgetExceeded:
      return "disk_budget_exceeded";
    case TranslateBarError::kRuntimeUnavailable:
      return "runtime_unavailable";
    case TranslateBarError::kTranslationTimedOut:
      return "translation_timed_out";
    case TranslateBarError::kTranslationFailed:
      return "translation_failed";
  }
  return "none";
}

std::string LanguageDisplayName(std::string_view lang_code) {
  const std::string norm = NormalizeLanguageCode(lang_code);
  for (const auto& entry : kLanguageNames) {
    if (entry.code == norm) {
      return std::string(entry.name);
    }
  }
  if (!norm.empty()) {
    std::string upper = norm;
    for (char& c : upper) {
      if (c >= 'a' && c <= 'z') {
        c = static_cast<char>(c - 'a' + 'A');
      }
    }
    return upper;
  }
  return "this language";
}

std::string FormatModelSize(uint64_t bytes) {
  char buf[32];
  constexpr double kKb = 1024.0;
  constexpr double kMb = 1024.0 * 1024.0;
  if (bytes >= 1024ULL * 1024ULL) {
    std::snprintf(buf, sizeof(buf), "%.1f MB",
                  static_cast<double>(bytes) / kMb);
    return std::string(buf);
  }
  if (bytes >= 1024ULL) {
    std::snprintf(buf, sizeof(buf), "%.0f KB",
                  static_cast<double>(bytes) / kKb);
    return std::string(buf);
  }
  std::snprintf(buf, sizeof(buf), "%llu B",
                static_cast<unsigned long long>(bytes));
  return std::string(buf);
}

TranslateBarLabels BuildTranslateBarLabels(
    const TranslateBarSnapshot& snapshot) {
  TranslateBarLabels labels;
  const std::string from_name = LanguageDisplayName(snapshot.detected_lang);
  const std::string to_name = LanguageDisplayName(snapshot.target_lang);

  if (!snapshot.detected_lang.empty()) {
    labels.never_lang_label = "Never translate " + from_name;
  }
  if (!snapshot.page_host.empty()) {
    labels.never_site_label = "Never translate " + snapshot.page_host;
  }

  switch (snapshot.phase) {
    case TranslateBarPhase::kHidden:
      return labels;

    case TranslateBarPhase::kOfferTranslate: {
      labels.chip_label = "Translate";
      labels.headline =
          "Translate this page from " + from_name + " to " + to_name + "?";
      labels.secondary_action = "Not now";
      if (!snapshot.missing_pairs.empty()) {
        labels.primary_action = "Download and translate";
        std::string size_note;
        if (snapshot.download_bytes_total > 0) {
          size_note = " (" + FormatModelSize(snapshot.download_bytes_total) + ")";
        }
        if (snapshot.is_pivot_via_english &&
            snapshot.missing_pairs.size() >= 2) {
          labels.detail =
              "Runs privately on your device. Press Download and translate to "
              "get the 2-step English bridge language files" +
              size_note + ". Nothing on this page is sent.";
        } else if (snapshot.is_pivot_via_english) {
          labels.detail =
              "Runs privately on your device via English. Press Download and "
              "translate to get the remaining language file" +
              size_note + ". Nothing on this page is sent.";
        } else {
          labels.detail =
              "Runs privately on your device. Press Download and translate to "
              "get the " +
              from_name + " to " + to_name + " language file" + size_note +
              ". Nothing on this page is sent.";
        }
      } else {
        labels.primary_action = "Translate";
        if (snapshot.is_pivot_via_english) {
          labels.detail =
              "Runs privately on your device using installed English bridge "
              "files. Nothing on this page is sent.";
        } else {
          labels.detail =
              "Runs privately on your device. Nothing on this page is sent.";
        }
      }
      return labels;
    }

    case TranslateBarPhase::kDownloadingModel: {
      labels.chip_label =
          "Downloading " + std::to_string(snapshot.download_percent) + "%";
      if (snapshot.total_download_pairs > 1) {
        const size_t current_step = std::min(
            snapshot.completed_download_pairs + 1,
            snapshot.total_download_pairs);
        labels.headline = "Downloading language files (" +
                          std::to_string(current_step) + " of " +
                          std::to_string(snapshot.total_download_pairs) + ")";
      } else {
        labels.headline = "Downloading " + from_name + " to " + to_name +
                          " language file";
      }
      std::string pair_note;
      if (!snapshot.active_download_pair.empty()) {
        pair_note = "Current pack: " +
                    FormatPairDisplay(snapshot.active_download_pair) + ". ";
      }
      labels.detail = pair_note + "Verifying SHA-256 checksums before saving "
                      "locally (" +
                      std::to_string(snapshot.download_percent) + "%).";
      labels.primary_action = "";
      labels.secondary_action = "Cancel";
      return labels;
    }

    case TranslateBarPhase::kTranslating: {
      if (snapshot.translate_percent > 0 && snapshot.translate_percent < 100) {
        labels.chip_label =
            "Translating " + std::to_string(snapshot.translate_percent) + "%";
      } else {
        labels.chip_label = "Translating";
      }
      labels.headline =
          "Translating from " + from_name + " to " + to_name + "...";
      if (snapshot.is_pivot_via_english && snapshot.total_hops >= 2) {
        const size_t step =
            std::min(snapshot.active_hop_index + 1, snapshot.total_hops);
        labels.detail = "Step " + std::to_string(step) + " of " +
                        std::to_string(snapshot.total_hops) +
                        " via English on your device.";
      } else {
        labels.detail = "Translating text locally on your device.";
      }
      labels.primary_action = "";
      labels.secondary_action = "Cancel";
      return labels;
    }

    case TranslateBarPhase::kTranslated: {
      labels.chip_label = "Translated";
      labels.headline =
          "Translated from " + from_name + " to " + to_name + " on this device";
      if (snapshot.is_pivot_via_english) {
        labels.detail =
            "Translated privately via English. No page text left your browser.";
      } else {
        labels.detail =
            "Translated privately on your device. No page text left your "
            "browser.";
      }
      labels.primary_action = "Show original";
      labels.secondary_action = "Done";
      return labels;
    }

    case TranslateBarPhase::kError: {
      labels.chip_label = "Translate failed";
      labels.primary_action = "Try again";
      labels.secondary_action = "Close";
      switch (snapshot.error) {
        case TranslateBarError::kUnsupportedLanguagePair:
          labels.headline = "On-device translation is not available for " +
                            from_name + " to " + to_name;
          labels.detail =
              "No local language pack or English bridge is registered for "
              "this pair.";
          labels.primary_action = "";
          break;
        case TranslateBarError::kDownloadRejectedNeedsUserClick:
          labels.headline = "Click Translate to download language files";
          labels.detail =
              "Boring Browser never downloads translation models automatically.";
          labels.primary_action = "Download and translate";
          break;
        case TranslateBarError::kModelDownloadFailed:
          labels.headline = "Could not download language files";
          labels.detail =
              "Check your connection and try again. No page text was sent.";
          break;
        case TranslateBarError::kModelVerificationFailed:
          labels.headline = "Language file verification failed";
          labels.detail =
              "The downloaded file did not match its expected SHA-256 hash "
              "and was discarded.";
          break;
        case TranslateBarError::kDiskBudgetExceeded:
          labels.headline = "Not enough space for this language pack";
          labels.detail =
              "The language files exceed the local translation storage limit.";
          break;
        case TranslateBarError::kRuntimeUnavailable:
          labels.headline = "On-device translator could not start";
          labels.detail =
              "The local translation engine is unavailable right now.";
          break;
        case TranslateBarError::kTranslationTimedOut:
          labels.headline = "Translation timed out on this page";
          labels.detail =
              "The local translator took too long and was stopped safely.";
          break;
        case TranslateBarError::kTranslationFailed:
        case TranslateBarError::kNone:
          labels.headline = "Could not translate this page";
          labels.detail =
              "The page was left in its original language. You can try again.";
          break;
      }
      return labels;
    }
  }
  return labels;
}

TranslateBarState::TranslateBarState(std::string_view ui_lang) {
  SetUiLanguage(ui_lang);
}

TranslateBarState::~TranslateBarState() = default;

void TranslateBarState::SetUiLanguage(std::string_view ui_lang) {
  const std::string norm = NormalizeLanguageCode(ui_lang);
  ui_lang_ = norm.empty() ? "en" : norm;
}

void TranslateBarState::SetNeverTranslateLanguages(
    std::span<const std::string> langs) {
  never_translate_langs_.clear();
  for (const std::string& raw : langs) {
    const std::string norm = NormalizeLanguageCode(raw);
    if (!norm.empty()) {
      InsertSortedUnique(&never_translate_langs_, norm);
    }
  }
  if (!detected_lang_.empty() && IsLanguageNeverTranslated(detected_lang_)) {
    phase_ = TranslateBarPhase::kHidden;
  }
}

void TranslateBarState::SetNeverTranslateSites(
    std::span<const std::string> sites) {
  never_translate_sites_.clear();
  for (const std::string& raw : sites) {
    const std::string norm = NormalizeSiteHost(raw);
    if (!norm.empty()) {
      InsertSortedUnique(&never_translate_sites_, norm);
    }
  }
  if (!page_host_.empty() && IsSiteNeverTranslated(page_host_)) {
    phase_ = TranslateBarPhase::kHidden;
  }
}

bool TranslateBarState::SetNeverTranslateLanguage(std::string_view lang,
                                                  bool never_translate) {
  const std::string norm = NormalizeLanguageCode(lang);
  if (norm.empty()) {
    return false;
  }
  if (never_translate) {
    InsertSortedUnique(&never_translate_langs_, norm);
    if (detected_lang_ == norm) {
      phase_ = TranslateBarPhase::kHidden;
      download_pairs_.clear();
      active_download_pair_.clear();
    }
  } else {
    EraseSorted(&never_translate_langs_, norm);
  }
  return true;
}

bool TranslateBarState::SetNeverTranslateSite(std::string_view site_or_url,
                                              bool never_translate) {
  const std::string norm = NormalizeSiteHost(site_or_url);
  if (norm.empty()) {
    return false;
  }
  if (never_translate) {
    InsertSortedUnique(&never_translate_sites_, norm);
    if (!page_host_.empty() && HostMatchesRule(page_host_, norm)) {
      phase_ = TranslateBarPhase::kHidden;
      download_pairs_.clear();
      active_download_pair_.clear();
    }
  } else {
    EraseSorted(&never_translate_sites_, norm);
  }
  return true;
}

bool TranslateBarState::IsLanguageNeverTranslated(std::string_view lang) const {
  const std::string norm = NormalizeLanguageCode(lang);
  if (norm.empty()) {
    return false;
  }
  return std::binary_search(never_translate_langs_.begin(),
                            never_translate_langs_.end(), norm);
}

bool TranslateBarState::IsSiteNeverTranslated(
    std::string_view site_or_url) const {
  const std::string host = NormalizeSiteHost(site_or_url);
  if (host.empty()) {
    return false;
  }
  for (const std::string& rule : never_translate_sites_) {
    if (HostMatchesRule(host, rule)) {
      return true;
    }
  }
  return false;
}

void TranslateBarState::OnNavigationReset(uint64_t document_generation) {
  document_generation_ = document_generation;
  phase_ = TranslateBarPhase::kHidden;
  error_ = TranslateBarError::kNone;
  error_detail_.clear();
  page_host_.clear();
  detected_lang_.clear();
  target_lang_.clear();
  detection_confidence_ = 0.0;
  detection_reliable_ = false;
  used_html_lang_hint_ = false;
  is_pivot_via_english_ = false;
  plan_supported_ = false;
  dismissed_for_document_ = false;
  required_pairs_.clear();
  missing_pairs_.clear();
  expected_pair_sizes_.clear();
  download_pairs_.clear();
  active_download_pair_.clear();
  completed_download_pairs_ = 0;
  download_bytes_received_ = 0;
  download_bytes_total_ = 0;
  download_percent_ = 0;
  active_hop_index_ = 0;
  total_hops_ = 0;
  completed_batches_ = 0;
  total_batches_ = 0;
  translate_percent_ = 0;
  translated_nodes_ = 0;
}

void TranslateBarState::ApplyPlanMetadata(
    const TranslationPlan& plan,
    std::span<const std::string> missing_pairs) {
  required_pairs_.clear();
  missing_pairs_.clear();
  expected_pair_sizes_.clear();
  download_pairs_.clear();
  active_download_pair_.clear();
  completed_download_pairs_ = 0;
  download_bytes_received_ = 0;
  download_bytes_total_ = 0;
  download_percent_ = 0;

  plan_supported_ = plan.ok() && !plan.hops.empty();
  is_pivot_via_english_ = plan.is_pivot();
  total_hops_ = plan.hops.size();

  for (const auto& hop : plan.hops) {
    const std::string pid = NormalizePairToken(hop.pair_id);
    if (!pid.empty()) {
      required_pairs_.push_back(pid);
      expected_pair_sizes_.emplace_back(pid, hop.TotalSizeBytes());
    }
  }

  for (const std::string& raw_missing : missing_pairs) {
    const std::string pid = NormalizePairToken(raw_missing);
    if (pid.empty()) {
      continue;
    }
    const bool in_required =
        std::find(required_pairs_.begin(), required_pairs_.end(), pid) !=
        required_pairs_.end();
    const bool already_added =
        std::find(missing_pairs_.begin(), missing_pairs_.end(), pid) !=
        missing_pairs_.end();
    if (in_required && !already_added) {
      missing_pairs_.push_back(pid);
    }
  }

  uint64_t total_missing_bytes = 0;
  for (const std::string& pid : missing_pairs_) {
    for (const auto& [known_id, known_size] : expected_pair_sizes_) {
      if (known_id == pid) {
        total_missing_bytes += known_size;
        break;
      }
    }
  }
  download_bytes_total_ = total_missing_bytes;
}

bool TranslateBarState::CurrentPageEligibleToOffer() const {
  if (detected_lang_.empty() || target_lang_.empty() || !plan_supported_) {
    return false;
  }
  DetectionResult det;
  det.language = detected_lang_;
  det.confidence = detection_confidence_;
  det.is_reliable = detection_reliable_;
  det.used_html_lang_hint = used_html_lang_hint_;
  return ShouldOfferTranslate(det, target_lang_, never_translate_langs_,
                              never_translate_sites_, page_host_);
}

void TranslateBarState::OnPageLanguageDetected(
    const DetectionResult& detection,
    std::string_view page_url_or_host,
    std::string_view target_lang,
    const TranslationPlan& plan,
    std::span<const std::string> missing_pairs) {
  error_ = TranslateBarError::kNone;
  error_detail_.clear();
  page_host_ = NormalizeSiteHost(page_url_or_host);
  detected_lang_ = NormalizeLanguageCode(detection.language);
  const std::string norm_target = NormalizeLanguageCode(target_lang);
  target_lang_ = norm_target.empty() ? ui_lang_ : norm_target;
  detection_confidence_ = detection.confidence;
  detection_reliable_ = detection.is_reliable;
  used_html_lang_hint_ = detection.used_html_lang_hint;
  translated_nodes_ = 0;
  completed_batches_ = 0;
  total_batches_ = 0;
  translate_percent_ = 0;
  active_hop_index_ = 0;

  ApplyPlanMetadata(plan, missing_pairs);

  // Automatic page detection NEVER downloads models or mutates DOM.
  if (!dismissed_for_document_ && CurrentPageEligibleToOffer()) {
    phase_ = TranslateBarPhase::kOfferTranslate;
  } else {
    phase_ = TranslateBarPhase::kHidden;
  }
}

void TranslateBarState::SetTargetLanguage(
    std::string_view new_target_lang,
    const TranslationPlan& plan,
    std::span<const std::string> missing_pairs) {
  const std::string norm_target = NormalizeLanguageCode(new_target_lang);
  if (norm_target.empty()) {
    return;
  }
  target_lang_ = norm_target;
  error_ = TranslateBarError::kNone;
  error_detail_.clear();
  dismissed_for_document_ = false;

  ApplyPlanMetadata(plan, missing_pairs);

  if (detected_lang_.empty() || detected_lang_ == target_lang_) {
    phase_ = TranslateBarPhase::kHidden;
    return;
  }
  if (!plan_supported_) {
    phase_ = TranslateBarPhase::kError;
    error_ = TranslateBarError::kUnsupportedLanguagePair;
    return;
  }
  phase_ = TranslateBarPhase::kOfferTranslate;
}

TranslateStartDecision TranslateBarState::RequestTranslate(
    DownloadTrigger trigger,
    bool user_gesture_confirmed) {
  TranslateStartDecision decision;

  // Hard zero-auto-network invariant: only explicit user clicks with a
  // confirmed gesture may initiate model downloads or translation.
  if (kAllowAutomaticModelDownloads ||
      trigger != DownloadTrigger::kExplicitUserRequest ||
      !user_gesture_confirmed) {
    ++consent_rejections_;
    decision.allowed = false;
    decision.gate_error = StoreError::kDownloadRequiresExplicitUserRequest;
    return decision;
  }

  if (detected_lang_.empty() || target_lang_.empty() ||
      detected_lang_ == target_lang_) {
    decision.allowed = false;
    decision.gate_error = StoreError::kInvalidManifest;
    return decision;
  }

  if (!plan_supported_ || required_pairs_.empty()) {
    phase_ = TranslateBarPhase::kError;
    error_ = TranslateBarError::kUnsupportedLanguagePair;
    error_detail_.clear();
    decision.allowed = false;
    decision.gate_error = StoreError::kNotFound;
    return decision;
  }

  error_ = TranslateBarError::kNone;
  error_detail_.clear();
  dismissed_for_document_ = false;
  decision.allowed = true;
  decision.gate_error = StoreError::kOk;

  if (!missing_pairs_.empty()) {
    decision.requires_download = true;
    decision.pairs_to_download = missing_pairs_;
    download_pairs_.clear();
    download_pairs_.reserve(missing_pairs_.size());
    for (const std::string& pid : missing_pairs_) {
      DownloadRequest req;
      req.pair_id = pid;
      req.trigger = DownloadTrigger::kExplicitUserRequest;
      req.user_gesture_confirmed = true;
      decision.download_requests.push_back(std::move(req));

      PairProgress pp;
      pp.pair_id = pid;
      for (const auto& [known_id, known_size] : expected_pair_sizes_) {
        if (known_id == pid) {
          pp.bytes_total = known_size;
          break;
        }
      }
      download_pairs_.push_back(std::move(pp));
    }
    active_download_pair_ = download_pairs_.front().pair_id;
    phase_ = TranslateBarPhase::kDownloadingModel;
    RecomputeDownloadMetrics();
    return decision;
  }

  // All required models are already installed locally.
  decision.requires_download = false;
  active_hop_index_ = 0;
  completed_batches_ = 0;
  total_batches_ = 0;
  translate_percent_ = 0;
  phase_ = TranslateBarPhase::kTranslating;
  return decision;
}

void TranslateBarState::RecomputeDownloadMetrics() {
  uint64_t received = 0;
  uint64_t total = 0;
  size_t done_count = 0;
  std::string next_active;

  for (const PairProgress& pp : download_pairs_) {
    received += pp.bytes_received;
    total += pp.bytes_total;
    if (pp.completed) {
      ++done_count;
    } else if (next_active.empty()) {
      next_active = pp.pair_id;
    }
  }

  completed_download_pairs_ = done_count;
  download_bytes_received_ = received;
  download_bytes_total_ = total;
  if (done_count == download_pairs_.size()) {
    active_download_pair_.clear();
    download_percent_ = 100;
  } else {
    if (active_download_pair_.empty()) {
      active_download_pair_ = next_active;
    }
    if (total > 0) {
      download_percent_ = ClampPercent(
          (static_cast<double>(received) * 100.0) / static_cast<double>(total));
    } else if (!download_pairs_.empty()) {
      download_percent_ = ClampPercent(
          (static_cast<double>(done_count) * 100.0) /
          static_cast<double>(download_pairs_.size()));
    } else {
      download_percent_ = 0;
    }
  }
}

void TranslateBarState::OnModelDownloadProgress(std::string_view pair_id,
                                                uint64_t bytes_received,
                                                uint64_t bytes_total) {
  if (phase_ != TranslateBarPhase::kDownloadingModel) {
    return;
  }
  const std::string norm_id = NormalizePairToken(pair_id);
  for (PairProgress& pp : download_pairs_) {
    if (pp.pair_id == norm_id) {
      if (bytes_total > 0) {
        pp.bytes_total = bytes_total;
      }
      pp.bytes_received =
          pp.bytes_total > 0 ? std::min(bytes_received, pp.bytes_total)
                             : bytes_received;
      active_download_pair_ = pp.pair_id;
      RecomputeDownloadMetrics();
      return;
    }
  }
}

bool TranslateBarState::OnModelPairDownloaded(std::string_view pair_id) {
  if (phase_ != TranslateBarPhase::kDownloadingModel) {
    return false;
  }
  const std::string norm_id = NormalizePairToken(pair_id);
  bool found = false;
  for (PairProgress& pp : download_pairs_) {
    if (pp.pair_id == norm_id) {
      pp.completed = true;
      if (pp.bytes_total > 0) {
        pp.bytes_received = pp.bytes_total;
      }
      found = true;
      break;
    }
  }
  if (!found) {
    return false;
  }

  missing_pairs_.erase(
      std::remove(missing_pairs_.begin(), missing_pairs_.end(), norm_id),
      missing_pairs_.end());
  active_download_pair_.clear();
  RecomputeDownloadMetrics();

  if (completed_download_pairs_ >= download_pairs_.size() &&
      missing_pairs_.empty()) {
    phase_ = TranslateBarPhase::kTranslating;
    active_hop_index_ = 0;
    completed_batches_ = 0;
    total_batches_ = 0;
    translate_percent_ = 0;
    return true;
  }
  return false;
}

void TranslateBarState::OnModelDownloadFailed(TranslateBarError error,
                                              std::string_view detail) {
  phase_ = TranslateBarPhase::kError;
  error_ = (error == TranslateBarError::kNone)
               ? TranslateBarError::kModelDownloadFailed
               : error;
  error_detail_.assign(detail);
  active_download_pair_.clear();
}

void TranslateBarState::OnTranslationProgress(size_t completed_batches,
                                              size_t total_batches,
                                              size_t active_hop_index,
                                              size_t total_hops) {
  if (phase_ != TranslateBarPhase::kTranslating) {
    return;
  }
  const size_t safe_hops = std::max<size_t>(1, total_hops);
  const size_t clamped_hop = std::min(active_hop_index, safe_hops - 1);
  total_hops_ = safe_hops;
  active_hop_index_ = clamped_hop;
  total_batches_ = total_batches;
  completed_batches_ =
      total_batches > 0 ? std::min(completed_batches, total_batches) : 0;

  const double hop_fraction =
      total_batches > 0
          ? static_cast<double>(completed_batches_) /
                static_cast<double>(total_batches)
          : 0.0;
  const double overall =
      (static_cast<double>(clamped_hop) + hop_fraction) /
      static_cast<double>(safe_hops);
  translate_percent_ = ClampPercent(overall * 100.0);
}

void TranslateBarState::OnTranslationComplete(size_t translated_nodes) {
  if (phase_ != TranslateBarPhase::kTranslating) {
    return;
  }
  phase_ = TranslateBarPhase::kTranslated;
  error_ = TranslateBarError::kNone;
  error_detail_.clear();
  translated_nodes_ = translated_nodes;
  translate_percent_ = 100;
}

void TranslateBarState::OnTranslationFailed(TranslateBarError error,
                                            std::string_view detail) {
  phase_ = TranslateBarPhase::kError;
  error_ = (error == TranslateBarError::kNone)
               ? TranslateBarError::kTranslationFailed
               : error;
  error_detail_.assign(detail);
}

void TranslateBarState::RequestShowOriginal() {
  error_ = TranslateBarError::kNone;
  error_detail_.clear();
  translated_nodes_ = 0;
  completed_batches_ = 0;
  total_batches_ = 0;
  translate_percent_ = 0;
  download_pairs_.clear();
  active_download_pair_.clear();

  if (!dismissed_for_document_ && CurrentPageEligibleToOffer()) {
    phase_ = TranslateBarPhase::kOfferTranslate;
  } else {
    phase_ = TranslateBarPhase::kHidden;
  }
}

void TranslateBarState::Dismiss() {
  dismissed_for_document_ = true;
  phase_ = TranslateBarPhase::kHidden;
  error_ = TranslateBarError::kNone;
  error_detail_.clear();
  download_pairs_.clear();
  active_download_pair_.clear();
}

TranslateBarSnapshot TranslateBarState::Snapshot() const {
  TranslateBarSnapshot snap;
  snap.document_generation = document_generation_;
  snap.phase = phase_;
  snap.error = error_;
  snap.error_detail = error_detail_;
  snap.page_host = page_host_;
  snap.detected_lang = detected_lang_;
  snap.target_lang = target_lang_;
  snap.detection_confidence = detection_confidence_;
  snap.used_html_lang_hint = used_html_lang_hint_;
  snap.is_pivot_via_english = is_pivot_via_english_;
  snap.plan_supported = plan_supported_;
  snap.dismissed_for_document = dismissed_for_document_;
  snap.never_translate_lang_active = IsLanguageNeverTranslated(detected_lang_);
  snap.never_translate_site_active = IsSiteNeverTranslated(page_host_);
  snap.required_pairs = required_pairs_;
  snap.missing_pairs = missing_pairs_;
  snap.active_download_pair = active_download_pair_;
  snap.completed_download_pairs = completed_download_pairs_;
  snap.total_download_pairs = download_pairs_.size();
  snap.download_bytes_received = download_bytes_received_;
  snap.download_bytes_total = download_bytes_total_;
  snap.download_percent = download_percent_;
  snap.active_hop_index = active_hop_index_;
  snap.total_hops = total_hops_;
  snap.completed_batches = completed_batches_;
  snap.total_batches = total_batches_;
  snap.translate_percent = translate_percent_;
  snap.translated_nodes = translated_nodes_;
  snap.consent_rejections = consent_rejections_;
  return snap;
}

TranslateBarLabels TranslateBarState::BuildLabels() const {
  return BuildTranslateBarLabels(Snapshot());
}

}  // namespace boring::translate
