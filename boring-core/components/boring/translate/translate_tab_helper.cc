// Copyright 2026 boring. BSD style license.

#include "components/boring/translate/translate_tab_helper.h"

#include <algorithm>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "base/files/file_path.h"
#include "base/functional/bind.h"
#include "base/functional/callback_helpers.h"
#include "base/json/json_writer.h"
#include "base/location.h"
#include "base/strings/strcat.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "base/values.h"
#include "components/boring/translate/pack_catalog_data.h"
#include "components/boring/translate/translate_scripts.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/navigation_handle.h"
#include "content/public/browser/render_frame_host.h"
#include "content/public/browser/web_contents.h"
#include "content/public/common/isolated_world_ids.h"
#include "url/gurl.h"

namespace boring::translate {

namespace {

// Matches ISOLATED_WORLD_ID_TRANSLATE in
// chrome/common/chrome_isolated_world_ids.h without pulling chrome/ headers
// into components/. Scripts run in this isolated world and never leak state
// to the page's main world.
constexpr int32_t kTranslateIsolatedWorldId =
    content::ISOLATED_WORLD_ID_CONTENT_END + 1;

constexpr size_t kLanguageSampleMaxChars = 4096;

// Ensures dom_translator.js is installed in the translate isolated world and
// creates a single per-document translator instance so original text nodes are
// preserved across repeated extract/apply/revert calls.
std::string BuildEnsureDomTranslatorPrefix() {
  return base::StrCat({
      "if (!globalThis.__boringTranslateDom) {\n",
      boring::kTranslateDomScript,
      "\n}\n"
      "if (!globalThis.__boringTranslateInstance) {\n"
      "  globalThis.__boringTranslateInstance = "
      "globalThis.__boringTranslateDom.createTranslator(document);\n"
      "}\n",
  });
}

std::string BuildLanguageSampleScript() {
  return base::StrCat({
      "(function() {\n",
      BuildEnsureDomTranslatorPrefix(),
      "return globalThis.__boringTranslateInstance.extractLanguageSample(",
      std::to_string(kLanguageSampleMaxChars),
      ");\n})()",
  });
}

std::string BuildDomExtractScript() {
  return base::StrCat({
      "(function() {\n",
      BuildEnsureDomTranslatorPrefix(),
      "if (!globalThis.__boringBergamotBridge) {\n",
      boring::kTranslateBergamotBridgeScript,
      "\n}\n"
      "return globalThis.__boringTranslateInstance.extract();\n})()",
  });
}

std::string BuildDomApplyScript(const base::DictValue& translations_map,
                                std::string_view target_lang) {
  std::optional<std::string> map_json = base::WriteJson(translations_map);
  if (!map_json.has_value()) {
    return {};
  }
  const std::string norm_target = NormalizeLanguageCode(target_lang);
  std::optional<std::string> lang_json =
      base::WriteJson(base::Value(norm_target));
  if (!lang_json.has_value()) {
    return {};
  }
  return base::StrCat({
      "(function() {\n",
      BuildEnsureDomTranslatorPrefix(),
      "var map = ",
      *map_json,
      ";\n"
      "var targetLang = ",
      *lang_json,
      ";\n"
      "return globalThis.__boringTranslateInstance.apply(map, {\n"
      "  updateHtmlLang: targetLang.length > 0,\n"
      "  targetLang: targetLang\n"
      "});\n})()",
  });
}

std::string BuildDomRevertScript() {
  return "(function() {\n"
         "  if (globalThis.__boringTranslateBridgeInstance && "
         "typeof globalThis.__boringTranslateBridgeInstance.cancel === "
         "'function') {\n"
         "    globalThis.__boringTranslateBridgeInstance.cancel('revert');\n"
         "  }\n"
         "  if (!globalThis.__boringTranslateInstance) {\n"
         "    return { state: 'original', revertedCount: 0 };\n"
         "  }\n"
         "  return globalThis.__boringTranslateInstance.revert();\n"
         "})()";
}

std::string BuildCancelInWorldScript() {
  return "(function() {\n"
         "  if (globalThis.__boringTranslateBridgeInstance && "
         "typeof globalThis.__boringTranslateBridgeInstance.onNavigation === "
         "'function') {\n"
         "    globalThis.__boringTranslateBridgeInstance.onNavigation();\n"
         "  }\n"
         "})()";
}

std::unique_ptr<ModelStore> LoadModelStoreOnBackgroundThread(
    std::string store_root_utf8) {
  ModelStoreConfig cfg;
  cfg.store_root_utf8 = std::move(store_root_utf8);
  auto store = std::make_unique<ModelStore>(std::move(cfg));
  store->LoadIndexFromDisk();
  return store;
}

TranslateBarError MapStoreErrorToBarError(StoreError err) {
  switch (err) {
    case StoreError::kOk:
      return TranslateBarError::kNone;
    case StoreError::kDownloadRequiresExplicitUserRequest:
      return TranslateBarError::kDownloadRejectedNeedsUserClick;
    case StoreError::kChecksumInvalid:
    case StoreError::kChecksumMismatch:
    case StoreError::kSizeMismatch:
    case StoreError::kPathTraversal:
    case StoreError::kUnexpectedFile:
    case StoreError::kMissingFile:
      return TranslateBarError::kModelVerificationFailed;
    case StoreError::kExceedsDiskBudget:
      return TranslateBarError::kDiskBudgetExceeded;
    default:
      return TranslateBarError::kModelDownloadFailed;
  }
}

std::vector<DomBatch> ParseDomBatches(const base::DictValue& dict) {
  std::vector<DomBatch> batches;
  const base::ListValue* raw_batches = dict.FindList("batches");
  if (!raw_batches) {
    return batches;
  }
  batches.reserve(raw_batches->size());
  for (const base::Value& entry : *raw_batches) {
    const base::DictValue* batch_dict = entry.GetIfDict();
    if (!batch_dict) {
      continue;
    }
    DomBatch batch;
    batch.batch_index = static_cast<size_t>(
        std::max(0, batch_dict->FindInt("batchIndex").value_or(0)));
    batch.char_count = static_cast<size_t>(
        std::max(0, batch_dict->FindInt("charCount").value_or(0)));
    const base::ListValue* raw_items = batch_dict->FindList("items");
    if (!raw_items) {
      continue;
    }
    batch.items.reserve(raw_items->size());
    for (const base::Value& item_val : *raw_items) {
      const base::DictValue* item_dict = item_val.GetIfDict();
      if (!item_dict) {
        continue;
      }
      const std::string* id = item_dict->FindString("id");
      const std::string* text = item_dict->FindString("text");
      if (!id || id->empty() || !text) {
        continue;
      }
      DomTextItem item;
      item.id = *id;
      item.text = *text;
      if (const std::string* lead = item_dict->FindString("leadingWhitespace")) {
        item.leading_whitespace = *lead;
      }
      if (const std::string* trail =
              item_dict->FindString("trailingWhitespace")) {
        item.trailing_whitespace = *trail;
      }
      if (const std::string* block = item_dict->FindString("blockId")) {
        item.block_id = *block;
      }
      item.is_title = item_dict->FindBool("isTitle").value_or(false);
      batch.items.push_back(std::move(item));
    }
    if (!batch.items.empty()) {
      batches.push_back(std::move(batch));
    }
  }
  return batches;
}

}  // namespace

WEB_CONTENTS_USER_DATA_KEY_IMPL(TranslateTabHelper);

// static
int32_t TranslateTabHelper::IsolatedWorldId() {
  return kTranslateIsolatedWorldId;
}

TranslateTabHelper::TranslateTabHelper(content::WebContents* web_contents)
    : content::WebContentsObserver(web_contents),
      content::WebContentsUserData<TranslateTabHelper>(*web_contents) {
  // Populate offline language-pair catalog from baked-in static snapshot so
  // detection and translation offers work immediately with zero network calls.
  registry_.LoadCatalogJson(kDefaultPackCatalogJson);

  content::BrowserContext* context = web_contents->GetBrowserContext();
  if (context && !context->IsOffTheRecord()) {
    const base::FilePath profile_path = context->GetPath();
    if (!profile_path.empty()) {
      const std::string store_root =
          GetModelStoreDir(profile_path).AsUTF8Unsafe();
      base::ThreadPool::PostTaskAndReplyWithResult(
          FROM_HERE, {base::MayBlock(), base::TaskPriority::BEST_EFFORT},
          base::BindOnce(&LoadModelStoreOnBackgroundThread, store_root),
          base::BindOnce(&TranslateTabHelper::OnOwnedModelStoreLoaded,
                         lifetime_weak_factory_.GetWeakPtr()));
    }
  }
}

TranslateTabHelper::~TranslateTabHelper() {
  NotifyTabHelperDestroyed();
}

void TranslateTabHelper::AddObserver(Observer* observer) {
  observers_.AddObserver(observer);
}

void TranslateTabHelper::RemoveObserver(Observer* observer) {
  observers_.RemoveObserver(observer);
}

TranslateBarSnapshot TranslateTabHelper::GetBarSnapshot() const {
  return bar_state_.Snapshot();
}

TranslateBarLabels TranslateTabHelper::GetBarLabels() const {
  return bar_state_.BuildLabels();
}

void TranslateTabHelper::SetExternalModelStore(ModelStore* store) {
  external_model_store_ = store;
}

ModelStore* TranslateTabHelper::ActiveModelStore() {
  return external_model_store_ ? external_model_store_.get()
                               : owned_model_store_.get();
}

const ModelStore* TranslateTabHelper::ActiveModelStore() const {
  return external_model_store_ ? external_model_store_.get()
                               : owned_model_store_.get();
}

void TranslateTabHelper::SetUiLanguage(std::string_view ui_lang) {
  bar_state_.SetUiLanguage(ui_lang);
}

void TranslateTabHelper::SetModelDownloadCallback(
    ModelDownloadCallback callback) {
  download_callback_ = std::move(callback);
}

void TranslateTabHelper::SetRuntimeTranslateCallback(
    RuntimeTranslateCallback callback) {
  runtime_translate_callback_ = std::move(callback);
}

bool TranslateTabHelper::HasRuntimeCallbacks() const {
  return !download_callback_.is_null() && !runtime_translate_callback_.is_null();
}

std::vector<std::string> TranslateTabHelper::GetSupportedTargetLanguages()
    const {
  std::set<std::string> langs;
  for (const ModelManifest& manifest : registry_.ListManifests()) {
    if (!manifest.to_lang.empty()) {
      langs.insert(manifest.to_lang);
    }
    if (!manifest.from_lang.empty()) {
      langs.insert(manifest.from_lang);
    }
  }
  return std::vector<std::string>(langs.begin(), langs.end());
}

base::WeakPtr<TranslateTabHelper> TranslateTabHelper::GetWeakPtr() {
  return lifetime_weak_factory_.GetWeakPtr();
}

void TranslateTabHelper::OnOwnedModelStoreLoaded(
    std::unique_ptr<ModelStore> loaded_store) {
  owned_model_store_ = std::move(loaded_store);
  if (bar_state_.phase() == TranslateBarPhase::kOfferTranslate &&
      active_plan_.ok() && !last_detection_.language.empty()) {
    const std::string target_lang = bar_state_.Snapshot().target_lang;
    const std::vector<std::string> missing = ComputeMissingPairs(active_plan_);
    bar_state_.OnPageLanguageDetected(last_detection_, last_page_url_.spec(),
                                      target_lang, active_plan_, missing);
    NotifyStateChanged();
  }
}

std::vector<std::string> TranslateTabHelper::ComputeMissingPairs(
    const TranslationPlan& plan) const {
  if (!plan.ok()) {
    return {};
  }
  if (const ModelStore* store = ActiveModelStore()) {
    return store->GetMissingPairsForPlan(plan);
  }
  std::vector<std::string> missing;
  missing.reserve(plan.hops.size());
  for (const auto& hop : plan.hops) {
    missing.push_back(hop.pair_id);
  }
  return missing;
}

void TranslateTabHelper::NotifyStateChanged() {
  observers_.Notify(&Observer::OnTranslateBarStateChanged,
                    bar_state_.Snapshot());
}

void TranslateTabHelper::NotifyTabHelperDestroyed() {
  if (destroyed_notified_) {
    return;
  }
  destroyed_notified_ = true;
  observers_.Notify(&Observer::OnTranslateTabHelperDestroyed);
}

void TranslateTabHelper::CancelInWorldBridge() {
  content::WebContents* contents = web_contents();
  if (!contents) {
    return;
  }
  content::RenderFrameHost* frame = contents->GetPrimaryMainFrame();
  if (!frame || !frame->IsRenderFrameLive() || frame->IsErrorDocument()) {
    return;
  }
  frame->ExecuteJavaScriptInIsolatedWorld(
      base::UTF8ToUTF16(BuildCancelInWorldScript()), base::NullCallback(),
      kTranslateIsolatedWorldId);
}

void TranslateTabHelper::DidFinishNavigation(
    content::NavigationHandle* handle) {
  if (!handle->IsInPrimaryMainFrame() || !handle->HasCommitted() ||
      handle->IsSameDocument()) {
    return;
  }
  ++document_generation_;
  ++translation_job_id_;
  document_weak_factory_.InvalidateWeakPtrs();
  pending_downloads_.clear();
  last_detection_ = DetectionResult{};
  last_page_url_ = GURL();
  active_plan_ = TranslationPlan{};
  bar_state_.OnNavigationReset(document_generation_);
  NotifyStateChanged();
}

void TranslateTabHelper::DocumentOnLoadCompletedInPrimaryMainFrame() {
  content::WebContents* contents = web_contents();
  if (!contents) {
    return;
  }
  content::RenderFrameHost* frame = contents->GetPrimaryMainFrame();
  const GURL url = contents->GetLastCommittedURL();
  if (!frame || !frame->IsRenderFrameLive() || frame->IsErrorDocument() ||
      !url.SchemeIsHTTPOrHTTPS()) {
    return;
  }

  // Strictly offline local sampling in the isolated world: never downloads
  // models or sends any text over the network.
  frame->ExecuteJavaScriptInIsolatedWorld(
      base::UTF8ToUTF16(BuildLanguageSampleScript()),
      base::BindOnce(&TranslateTabHelper::OnLanguageSampleExtracted,
                     document_weak_factory_.GetWeakPtr(), document_generation_,
                     url),
      kTranslateIsolatedWorldId);
}

void TranslateTabHelper::WebContentsDestroyed() {
  ++document_generation_;
  ++translation_job_id_;
  pending_downloads_.clear();
  document_weak_factory_.InvalidateWeakPtrs();
  lifetime_weak_factory_.InvalidateWeakPtrs();
  NotifyTabHelperDestroyed();
}

void TranslateTabHelper::OnLanguageSampleExtracted(uint64_t document_generation,
                                                   GURL page_url,
                                                   base::Value result) {
  if (document_generation != document_generation_) {
    return;
  }
  const base::DictValue* dict = result.GetIfDict();
  if (!dict) {
    return;
  }
  const std::string* html_lang = dict->FindString("htmlLang");
  const std::string* text = dict->FindString("text");
  if (!text || text->empty()) {
    return;
  }

  const DetectionResult detected =
      DetectLanguage(*text, html_lang ? std::string_view(*html_lang)
                                      : std::string_view());
  const std::string target_lang = bar_state_.ui_lang();
  const TranslationPlan plan =
      registry_.PlanTranslation(detected.language, target_lang);
  const std::vector<std::string> missing = ComputeMissingPairs(plan);

  last_detection_ = detected;
  last_page_url_ = std::move(page_url);
  active_plan_ = plan;

  bar_state_.OnPageLanguageDetected(last_detection_, last_page_url_.spec(),
                                    target_lang, active_plan_, missing);
  NotifyStateChanged();
}

bool TranslateTabHelper::RequestTranslate(DownloadTrigger trigger,
                                          bool user_gesture_confirmed) {
  // Enforce zero automatic network requests and explicit user consent.
  const TranslateStartDecision decision =
      bar_state_.RequestTranslate(trigger, user_gesture_confirmed);
  if (!decision.allowed) {
    NotifyStateChanged();
    return false;
  }

  const uint64_t generation = document_generation_;
  const uint64_t job_id = ++translation_job_id_;
  pending_downloads_.clear();

  if (decision.requires_download) {
    const ModelStore* store = ActiveModelStore();
    const uint64_t budget = store ? store->config().max_disk_budget_bytes
                                  : kDefaultMaxDiskBudgetBytes;

    for (const DownloadRequest& req : decision.download_requests) {
      std::optional<ModelManifest> manifest =
          registry_.FindPairById(req.pair_id);
      if (!manifest.has_value()) {
        pending_downloads_.clear();
        bar_state_.OnModelDownloadFailed(
            TranslateBarError::kUnsupportedLanguagePair);
        NotifyStateChanged();
        return false;
      }
      const StoreError gate_err = CheckDownloadGate(*manifest, req, budget);
      if (gate_err != StoreError::kOk) {
        pending_downloads_.clear();
        bar_state_.OnModelDownloadFailed(MapStoreErrorToBarError(gate_err));
        NotifyStateChanged();
        return false;
      }
      pending_downloads_.emplace_back(std::move(*manifest), req);
    }

    if (!download_callback_) {
      pending_downloads_.clear();
      bar_state_.OnModelDownloadFailed(
          TranslateBarError::kModelDownloadFailed,
          "Explicit model download handler is not attached.");
      NotifyStateChanged();
      return false;
    }

    NotifyStateChanged();
    StartNextExplicitModelDownload(generation, job_id);
    return true;
  }

  NotifyStateChanged();
  StartDomExtraction(generation, job_id);
  return true;
}

void TranslateTabHelper::StartNextExplicitModelDownload(
    uint64_t document_generation,
    uint64_t job_id) {
  if (document_generation != document_generation_ ||
      job_id != translation_job_id_ ||
      bar_state_.phase() != TranslateBarPhase::kDownloadingModel) {
    return;
  }
  if (pending_downloads_.empty()) {
    StartDomExtraction(document_generation, job_id);
    return;
  }

  auto [manifest, req] = std::move(pending_downloads_.front());
  pending_downloads_.pop_front();

  // Defense-in-depth gate re-check immediately prior to invoking download.
  const ModelStore* store = ActiveModelStore();
  const uint64_t budget = store ? store->config().max_disk_budget_bytes
                                : kDefaultMaxDiskBudgetBytes;
  const StoreError gate_err = CheckDownloadGate(manifest, req, budget);
  if (gate_err != StoreError::kOk || !download_callback_) {
    pending_downloads_.clear();
    bar_state_.OnModelDownloadFailed(MapStoreErrorToBarError(gate_err));
    NotifyStateChanged();
    return;
  }

  const std::string pair_id = manifest.pair_id;
  download_callback_.Run(
      manifest, req,
      base::BindOnce(&TranslateTabHelper::OnExplicitModelDownloadFinished,
                     document_weak_factory_.GetWeakPtr(), document_generation,
                     job_id, pair_id));
}

void TranslateTabHelper::OnExplicitModelDownloadFinished(
    uint64_t document_generation,
    uint64_t job_id,
    std::string pair_id,
    StoreError error) {
  if (document_generation != document_generation_ ||
      job_id != translation_job_id_ ||
      bar_state_.phase() != TranslateBarPhase::kDownloadingModel) {
    return;
  }
  if (error != StoreError::kOk) {
    pending_downloads_.clear();
    bar_state_.OnModelDownloadFailed(MapStoreErrorToBarError(error));
    NotifyStateChanged();
    return;
  }

  const bool all_models_ready = bar_state_.OnModelPairDownloaded(pair_id);
  NotifyStateChanged();

  if (all_models_ready) {
    pending_downloads_.clear();
    StartDomExtraction(document_generation, job_id);
  } else if (!pending_downloads_.empty()) {
    StartNextExplicitModelDownload(document_generation, job_id);
  }
}

void TranslateTabHelper::StartDomExtraction(uint64_t document_generation,
                                            uint64_t job_id) {
  if (document_generation != document_generation_ ||
      job_id != translation_job_id_ ||
      bar_state_.phase() != TranslateBarPhase::kTranslating) {
    return;
  }
  content::WebContents* contents = web_contents();
  if (!contents) {
    return;
  }
  content::RenderFrameHost* frame = contents->GetPrimaryMainFrame();
  if (!frame || !frame->IsRenderFrameLive() || frame->IsErrorDocument() ||
      !contents->GetLastCommittedURL().SchemeIsHTTPOrHTTPS()) {
    bar_state_.OnTranslationFailed(TranslateBarError::kTranslationFailed);
    NotifyStateChanged();
    return;
  }

  frame->ExecuteJavaScriptInIsolatedWorld(
      base::UTF8ToUTF16(BuildDomExtractScript()),
      base::BindOnce(&TranslateTabHelper::OnDomExtracted,
                     document_weak_factory_.GetWeakPtr(), document_generation,
                     job_id),
      kTranslateIsolatedWorldId);
}

void TranslateTabHelper::OnDomExtracted(uint64_t document_generation,
                                        uint64_t job_id,
                                        base::Value result) {
  if (document_generation != document_generation_ ||
      job_id != translation_job_id_ ||
      bar_state_.phase() != TranslateBarPhase::kTranslating) {
    return;
  }
  const base::DictValue* dict = result.GetIfDict();
  if (!dict) {
    bar_state_.OnTranslationFailed(TranslateBarError::kTranslationFailed);
    NotifyStateChanged();
    return;
  }

  std::vector<DomBatch> batches = ParseDomBatches(*dict);
  if (batches.empty()) {
    bar_state_.OnTranslationComplete(0);
    NotifyStateChanged();
    return;
  }

  if (!runtime_translate_callback_) {
    bar_state_.OnTranslationFailed(TranslateBarError::kRuntimeUnavailable);
    NotifyStateChanged();
    return;
  }

  runtime_translate_callback_.Run(
      active_plan_, batches, document_generation,
      base::BindOnce(&TranslateTabHelper::OnSegmentsTranslated,
                     document_weak_factory_.GetWeakPtr(), document_generation,
                     job_id));
}

void TranslateTabHelper::OnSegmentsTranslated(
    uint64_t document_generation,
    uint64_t job_id,
    std::optional<std::vector<TranslatedSegment>> segments,
    TranslateBarError error) {
  if (document_generation != document_generation_ ||
      job_id != translation_job_id_ ||
      bar_state_.phase() != TranslateBarPhase::kTranslating) {
    return;
  }
  if (error != TranslateBarError::kNone || !segments.has_value()) {
    bar_state_.OnTranslationFailed(error == TranslateBarError::kNone
                                       ? TranslateBarError::kTranslationFailed
                                       : error);
    NotifyStateChanged();
    return;
  }

  base::DictValue translations_map;
  for (const TranslatedSegment& seg : *segments) {
    if (!seg.id.empty()) {
      translations_map.Set(seg.id, seg.text);
    }
  }

  DispatchDomApply(document_generation, job_id, translations_map,
                   bar_state_.Snapshot().target_lang);
}

void TranslateTabHelper::DispatchDomApply(
    uint64_t document_generation,
    uint64_t job_id,
    const base::DictValue& translations_map,
    std::string_view target_lang) {
  content::WebContents* contents = web_contents();
  if (!contents) {
    return;
  }
  content::RenderFrameHost* frame = contents->GetPrimaryMainFrame();
  if (!frame || !frame->IsRenderFrameLive() || frame->IsErrorDocument()) {
    bar_state_.OnTranslationFailed(TranslateBarError::kTranslationFailed);
    NotifyStateChanged();
    return;
  }

  const std::string script = BuildDomApplyScript(translations_map, target_lang);
  if (script.empty()) {
    bar_state_.OnTranslationFailed(TranslateBarError::kTranslationFailed);
    NotifyStateChanged();
    return;
  }

  frame->ExecuteJavaScriptInIsolatedWorld(
      base::UTF8ToUTF16(script),
      base::BindOnce(&TranslateTabHelper::OnDomApplied,
                     document_weak_factory_.GetWeakPtr(), document_generation,
                     job_id),
      kTranslateIsolatedWorldId);
}

void TranslateTabHelper::OnDomApplied(uint64_t document_generation,
                                      uint64_t job_id,
                                      base::Value result) {
  if (document_generation != document_generation_ ||
      job_id != translation_job_id_ ||
      bar_state_.phase() != TranslateBarPhase::kTranslating) {
    return;
  }
  const base::DictValue* dict = result.GetIfDict();
  if (!dict) {
    bar_state_.OnTranslationFailed(TranslateBarError::kTranslationFailed);
    NotifyStateChanged();
    return;
  }
  const std::optional<int> applied_count = dict->FindInt("appliedCount");
  if (!applied_count.has_value() || *applied_count < 0) {
    bar_state_.OnTranslationFailed(TranslateBarError::kTranslationFailed);
    NotifyStateChanged();
    return;
  }
  bar_state_.OnTranslationComplete(static_cast<size_t>(*applied_count));
  NotifyStateChanged();
}

void TranslateTabHelper::ChangeTargetLanguage(std::string_view target_lang) {
  ++translation_job_id_;
  pending_downloads_.clear();
  CancelInWorldBridge();

  const std::string norm_target = NormalizeLanguageCode(target_lang);
  if (norm_target.empty()) {
    return;
  }
  active_plan_ =
      registry_.PlanTranslation(last_detection_.language, norm_target);
  const std::vector<std::string> missing = ComputeMissingPairs(active_plan_);
  bar_state_.SetTargetLanguage(norm_target, active_plan_, missing);
  NotifyStateChanged();
}

void TranslateTabHelper::RevertToOriginal() {
  ++translation_job_id_;
  pending_downloads_.clear();

  content::WebContents* contents = web_contents();
  if (contents) {
    content::RenderFrameHost* frame = contents->GetPrimaryMainFrame();
    if (frame && frame->IsRenderFrameLive() && !frame->IsErrorDocument()) {
      frame->ExecuteJavaScriptInIsolatedWorld(
          base::UTF8ToUTF16(BuildDomRevertScript()), base::NullCallback(),
          kTranslateIsolatedWorldId);
    }
  }

  bar_state_.RequestShowOriginal();
  NotifyStateChanged();
}

void TranslateTabHelper::DismissBar() {
  ++translation_job_id_;
  pending_downloads_.clear();
  CancelInWorldBridge();
  bar_state_.Dismiss();
  NotifyStateChanged();
}

bool TranslateTabHelper::SetNeverTranslateLanguage(std::string_view lang,
                                                   bool never_translate) {
  const TranslateBarPhase prev_phase = bar_state_.phase();
  const bool ok = bar_state_.SetNeverTranslateLanguage(lang, never_translate);
  if (ok) {
    const bool suppressed_active =
        never_translate && prev_phase != TranslateBarPhase::kHidden &&
        bar_state_.phase() == TranslateBarPhase::kHidden;
    if (suppressed_active) {
      ++translation_job_id_;
      pending_downloads_.clear();
      CancelInWorldBridge();
    }
    NotifyStateChanged();
  }
  return ok;
}

bool TranslateTabHelper::SetNeverTranslateSite(std::string_view site_or_url,
                                               bool never_translate) {
  const TranslateBarPhase prev_phase = bar_state_.phase();
  const bool ok =
      bar_state_.SetNeverTranslateSite(site_or_url, never_translate);
  if (ok) {
    const bool suppressed_active =
        never_translate && prev_phase != TranslateBarPhase::kHidden &&
        bar_state_.phase() == TranslateBarPhase::kHidden;
    if (suppressed_active) {
      ++translation_job_id_;
      pending_downloads_.clear();
      CancelInWorldBridge();
    }
    NotifyStateChanged();
  }
  return ok;
}

void TranslateTabHelper::ReportModelDownloadProgress(
    uint64_t document_generation,
    std::string_view pair_id,
    uint64_t bytes_received,
    uint64_t bytes_total) {
  if (document_generation != document_generation_) {
    return;
  }
  bar_state_.OnModelDownloadProgress(pair_id, bytes_received, bytes_total);
  NotifyStateChanged();
}

void TranslateTabHelper::ReportTranslationProgress(uint64_t document_generation,
                                                   size_t completed_batches,
                                                   size_t total_batches,
                                                   size_t active_hop_index,
                                                   size_t total_hops) {
  if (document_generation != document_generation_) {
    return;
  }
  bar_state_.OnTranslationProgress(completed_batches, total_batches,
                                   active_hop_index, total_hops);
  NotifyStateChanged();
}

}  // namespace boring::translate
