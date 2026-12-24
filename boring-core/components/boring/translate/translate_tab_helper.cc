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

#include "base/containers/span.h"
#include "base/files/file_path.h"
#include "base/files/file_util.h"
#include "base/functional/bind.h"
#include "base/functional/callback_helpers.h"
#include "base/json/json_reader.h"
#include "base/json/json_writer.h"
#include "base/location.h"
#include "base/no_destructor.h"
#include "base/strings/strcat.h"
#include "base/strings/string_util.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "base/threading/scoped_blocking_call.h"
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
constexpr int kTranslatePrefsSchemaVersion = 1;
constexpr size_t kMaxTranslatePrefsFileBytes = 256 * 1024;
constexpr size_t kMaxNeverTranslateLanguages = 64;
constexpr size_t kMaxNeverTranslateSites = 512;

// Tiny (< 50 bytes) pre-check executed in the isolated world before compiling
// full dom_translator.js so pages already matching UI language or listed in
// never_translate_languages pay near-zero V8/DOM cost.
constexpr char16_t kHtmlLangFastPathScript[] =
    u"document.documentElement?.lang||''";
static_assert(std::char_traits<char16_t>::length(kHtmlLangFastPathScript) < 50);

// True for loopback hosts ("localhost", "localhost.", IPv4 127.0.0.0/8, and
// IPv6 ::1). Used to skip spinning up the translate V8 isolated world on local
// dev servers and offline benchmarks.
bool IsLoopbackUrl(const GURL& url) {
  if (!url.is_valid() || !url.has_host()) {
    return false;
  }
  const std::string_view host = url.HostNoBracketsPiece();
  if (url.HostIsIPAddress()) {
    return host == "::1" || base::StartsWith(host, "127.");
  }
  return base::EqualsCaseInsensitiveASCII(host, "localhost") ||
         base::EqualsCaseInsensitiveASCII(host, "localhost.");
}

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

const std::u16string& GetLanguageSampleScript() {
  static const base::NoDestructor<std::u16string> script(
      base::UTF8ToUTF16(base::StrCat({
          "(function() {\n",
          BuildEnsureDomTranslatorPrefix(),
          "return globalThis.__boringTranslateInstance.extractLanguageSample(",
          std::to_string(kLanguageSampleMaxChars),
          ");\n})()",
      })));
  return *script;
}

const std::u16string& GetDomExtractScript() {
  static const base::NoDestructor<std::u16string> script(
      base::UTF8ToUTF16(base::StrCat({
          "(function() {\n",
          BuildEnsureDomTranslatorPrefix(),
          "if (!globalThis.__boringBergamotBridge) {\n",
          boring::kTranslateBergamotBridgeScript,
          "\n}\n"
          "return globalThis.__boringTranslateInstance.extract();\n})()",
      })));
  return *script;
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

const std::u16string& GetDomRevertScript() {
  static const base::NoDestructor<std::u16string> script(
      u"(function() {\n"
      u"  if (globalThis.__boringTranslateBridgeInstance && "
      u"typeof globalThis.__boringTranslateBridgeInstance.cancel === "
      u"'function') {\n"
      u"    globalThis.__boringTranslateBridgeInstance.cancel('revert');\n"
      u"  }\n"
      u"  if (!globalThis.__boringTranslateInstance) {\n"
      u"    return { state: 'original', revertedCount: 0 };\n"
      u"  }\n"
      u"  return globalThis.__boringTranslateInstance.revert();\n"
      u"})()");
  return *script;
}

const std::u16string& GetCancelInWorldScript() {
  static const base::NoDestructor<std::u16string> script(
      u"(function() {\n"
      u"  if (globalThis.__boringTranslateBridgeInstance && "
      u"typeof globalThis.__boringTranslateBridgeInstance.onNavigation === "
      u"'function') {\n"
      u"    globalThis.__boringTranslateBridgeInstance.onNavigation();\n"
      u"  }\n"
      u"})()");
  return *script;
}

TranslateNeverPrefs NormalizeTranslatePrefs(const TranslateNeverPrefs& raw) {
  std::set<std::string> langs;
  for (const std::string& lang : raw.never_translate_languages) {
    if (langs.size() >= kMaxNeverTranslateLanguages) {
      break;
    }
    const std::string norm = NormalizeLanguageCode(lang);
    if (!norm.empty()) {
      langs.insert(norm);
    }
  }
  std::set<std::string> sites;
  for (const std::string& site : raw.never_translate_sites) {
    if (sites.size() >= kMaxNeverTranslateSites) {
      break;
    }
    const std::string norm = NormalizeSiteHost(site);
    if (!norm.empty()) {
      sites.insert(norm);
    }
  }
  TranslateNeverPrefs out;
  out.never_translate_languages.assign(langs.begin(), langs.end());
  out.never_translate_sites.assign(sites.begin(), sites.end());
  return out;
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

base::FilePath GetTranslatePrefsFilePath(const base::FilePath& profile_dir) {
  if (profile_dir.empty()) {
    return base::FilePath();
  }
  return profile_dir.Append(kTranslatePrefsFileName);
}

TranslateNeverPrefs LoadTranslatePrefsFromFile(const base::FilePath& path) {
  base::ScopedBlockingCall scoped_blocking_call(FROM_HERE,
                                                base::BlockingType::MAY_BLOCK);
  TranslateNeverPrefs out;
  if (path.empty()) {
    return out;
  }
  std::string raw;
  if (!base::ReadFileToStringWithMaxSize(path, &raw,
                                         kMaxTranslatePrefsFileBytes) ||
      raw.empty()) {
    return out;
  }
  std::optional<base::Value> parsed =
      base::JSONReader::Read(raw, base::JSON_PARSE_RFC);
  if (!parsed || !parsed->is_dict()) {
    return out;
  }
  const base::DictValue& dict = parsed->GetDict();
  if (const base::ListValue* langs =
          dict.FindList("never_translate_languages")) {
    for (const base::Value& entry : *langs) {
      if (entry.is_string()) {
        out.never_translate_languages.push_back(entry.GetString());
      }
    }
  }
  if (const base::ListValue* sites = dict.FindList("never_translate_sites")) {
    for (const base::Value& entry : *sites) {
      if (entry.is_string()) {
        out.never_translate_sites.push_back(entry.GetString());
      }
    }
  }
  return NormalizeTranslatePrefs(out);
}

bool SaveTranslatePrefsToFile(const base::FilePath& path,
                              const TranslateNeverPrefs& prefs) {
  base::ScopedBlockingCall scoped_blocking_call(FROM_HERE,
                                                base::BlockingType::MAY_BLOCK);
  if (path.empty()) {
    return false;
  }
  const TranslateNeverPrefs normalized = NormalizeTranslatePrefs(prefs);
  base::DictValue root;
  root.Set("schema_version", kTranslatePrefsSchemaVersion);
  base::ListValue langs;
  for (const std::string& lang : normalized.never_translate_languages) {
    langs.Append(lang);
  }
  root.Set("never_translate_languages", std::move(langs));
  base::ListValue sites;
  for (const std::string& site : normalized.never_translate_sites) {
    sites.Append(site);
  }
  root.Set("never_translate_sites", std::move(sites));

  std::optional<std::string> encoded = base::WriteJson(root);
  if (!encoded.has_value() || encoded->size() > kMaxTranslatePrefsFileBytes) {
    return false;
  }
  const base::FilePath parent = path.DirName();
  if (!parent.empty() && !base::CreateDirectory(parent)) {
    return false;
  }
  const base::FilePath tmp_path = path.AddExtensionASCII(".tmp");
  if (!base::WriteFile(tmp_path, *encoded)) {
    base::DeleteFile(tmp_path);
    return false;
  }
  if (!base::ReplaceFile(tmp_path, path, nullptr)) {
    base::DeleteFile(tmp_path);
    return false;
  }
  return true;
}

WEB_CONTENTS_USER_DATA_KEY_IMPL(TranslateTabHelper);

// static
int32_t TranslateTabHelper::IsolatedWorldId() {
  return kTranslateIsolatedWorldId;
}

// static
const ModelRegistry& TranslateTabHelper::SharedModelRegistry() {
  static const base::NoDestructor<ModelRegistry> registry([] {
    ModelRegistry reg;
    reg.LoadCatalogJson(kDefaultPackCatalogJson);
    return reg;
  }());
  return *registry;
}

TranslateTabHelper::TranslateTabHelper(content::WebContents* web_contents)
    : content::WebContentsObserver(web_contents),
      content::WebContentsUserData<TranslateTabHelper>(*web_contents) {
  // Zero per-tab JSON parsing and zero per-tab disk I/O in the constructor:
  // SharedModelRegistry() is initialized once process-wide, and
  // TranslateRuntimeBinder attaches the single profile-scoped ModelStore.
  // A lazy per-tab ModelStore fallback runs only if no external store or
  // runtime binder is attached when a foreign-language page is detected.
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
  if (external_model_store_) {
    owned_model_store_.reset();
    RefreshOfferForActiveStore();
  }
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

void TranslateTabHelper::SetNeverTranslateChangedCallback(
    NeverTranslateChangedCallback callback) {
  never_translate_changed_callback_ = std::move(callback);
}

bool TranslateTabHelper::HasRuntimeCallbacks() const {
  return !download_callback_.is_null() && !runtime_translate_callback_.is_null();
}

void TranslateTabHelper::ApplyNeverTranslatePrefs(
    const TranslateNeverPrefs& prefs) {
  const TranslateBarPhase prev_phase = bar_state_.phase();
  bar_state_.SetNeverTranslateLanguages(prefs.never_translate_languages);
  bar_state_.SetNeverTranslateSites(prefs.never_translate_sites);
  const bool suppressed_active =
      prev_phase != TranslateBarPhase::kHidden &&
      bar_state_.phase() == TranslateBarPhase::kHidden;
  if (suppressed_active) {
    ++translation_job_id_;
    pending_downloads_.clear();
    CancelInWorldBridge();
    NotifyStateChanged();
  }
}

std::vector<std::string> TranslateTabHelper::GetSupportedTargetLanguages()
    const {
  static const base::NoDestructor<std::vector<std::string>> cached_langs([] {
    std::set<std::string> langs;
    for (const ModelManifest& manifest :
         SharedModelRegistry().ListManifests()) {
      if (!manifest.to_lang.empty()) {
        langs.insert(manifest.to_lang);
      }
      if (!manifest.from_lang.empty()) {
        langs.insert(manifest.from_lang);
      }
    }
    return std::vector<std::string>(langs.begin(), langs.end());
  }());
  return *cached_langs;
}

base::WeakPtr<TranslateTabHelper> TranslateTabHelper::GetWeakPtr() {
  return lifetime_weak_factory_.GetWeakPtr();
}

void TranslateTabHelper::EnsureModelStoreLoadedLazily() {
  // Prefer the profile-shared ModelStore attached by TranslateRuntimeBinder.
  // Only fall back to a per-tab disk load when running without a binder.
  if (external_model_store_ || owned_model_store_ ||
      owned_store_load_started_ || HasRuntimeCallbacks()) {
    return;
  }
  content::WebContents* contents = web_contents();
  content::BrowserContext* context =
      contents ? contents->GetBrowserContext() : nullptr;
  if (!context) {
    return;
  }
  const base::FilePath profile_path = context->GetPath();
  if (profile_path.empty()) {
    return;
  }
  owned_store_load_started_ = true;
  const std::string store_root =
      GetModelStoreDir(profile_path).AsUTF8Unsafe();
  base::ThreadPool::PostTaskAndReplyWithResult(
      FROM_HERE, {base::MayBlock(), base::TaskPriority::BEST_EFFORT},
      base::BindOnce(&LoadModelStoreOnBackgroundThread, store_root),
      base::BindOnce(&TranslateTabHelper::OnOwnedModelStoreLoaded,
                     lifetime_weak_factory_.GetWeakPtr()));
}

void TranslateTabHelper::OnOwnedModelStoreLoaded(
    std::unique_ptr<ModelStore> loaded_store) {
  if (external_model_store_) {
    // Profile-shared store arrived while lazy load was in flight; drop copy.
    return;
  }
  owned_model_store_ = std::move(loaded_store);
  RefreshOfferForActiveStore();
}

void TranslateTabHelper::RefreshOfferForActiveStore() {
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

void TranslateTabHelper::NotifyNeverTranslateChanged() {
  if (!never_translate_changed_callback_) {
    return;
  }
  TranslateNeverPrefs snapshot;
  snapshot.never_translate_languages = bar_state_.never_translate_langs();
  snapshot.never_translate_sites = bar_state_.never_translate_sites();
  never_translate_changed_callback_.Run(snapshot);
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
      GetCancelInWorldScript(), base::NullCallback(),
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

  // Skip JS injection completely on sites the user marked "Never translate"
  // and on loopback hosts (localhost / 127.0.0.1 / [::1]) so local apps and
  // benchmarks never spin up an extra V8 isolated world.
  if (bar_state_.IsSiteNeverTranslated(url.spec()) || IsLoopbackUrl(url)) {
    return;
  }

  // Run tiny (< 50 byte) <html lang> pre-check in the isolated world before
  // injecting full dom_translator.js. Zero network activity.
  frame->ExecuteJavaScriptInIsolatedWorld(
      kHtmlLangFastPathScript,
      base::BindOnce(&TranslateTabHelper::OnHtmlLangPreCheck,
                     document_weak_factory_.GetWeakPtr(), document_generation_,
                     url),
      kTranslateIsolatedWorldId);
}

void TranslateTabHelper::OnHtmlLangPreCheck(uint64_t document_generation,
                                            GURL page_url,
                                            base::Value result) {
  if (document_generation != document_generation_) {
    return;
  }
  if (bar_state_.IsSiteNeverTranslated(page_url.spec())) {
    return;
  }

  const std::string* raw_lang = result.GetIfString();
  const std::string norm_lang =
      raw_lang ? NormalizeLanguageCode(*raw_lang) : std::string();
  if (!norm_lang.empty() &&
      (norm_lang == bar_state_.ui_lang() ||
       bar_state_.IsLanguageNeverTranslated(norm_lang))) {
    // Fast-path exit: page declares the UI language or a never-translate
    // language, so skip compiling dom_translator.js and walking the DOM.
    return;
  }

  content::WebContents* contents = web_contents();
  if (!contents) {
    return;
  }
  content::RenderFrameHost* frame = contents->GetPrimaryMainFrame();
  if (!frame || !frame->IsRenderFrameLive() || frame->IsErrorDocument() ||
      !page_url.SchemeIsHTTPOrHTTPS()) {
    return;
  }

  // Strictly offline local sampling in the isolated world: never downloads
  // models or sends any text over the network.
  frame->ExecuteJavaScriptInIsolatedWorld(
      GetLanguageSampleScript(),
      base::BindOnce(&TranslateTabHelper::OnLanguageSampleExtracted,
                     document_weak_factory_.GetWeakPtr(), document_generation,
                     std::move(page_url)),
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
      SharedModelRegistry().PlanTranslation(detected.language, target_lang);
  if (plan.ok()) {
    EnsureModelStoreLoadedLazily();
  }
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
          SharedModelRegistry().FindPairById(req.pair_id);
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
      GetDomExtractScript(),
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
      SharedModelRegistry().PlanTranslation(last_detection_.language,
                                            norm_target);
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
          GetDomRevertScript(), base::NullCallback(),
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
    NotifyNeverTranslateChanged();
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
    NotifyNeverTranslateChanged();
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
