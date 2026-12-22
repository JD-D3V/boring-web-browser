// Copyright 2026 boring. BSD style license.

#include "components/boring/translate/bergamot_worker_host.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "base/base64.h"
#include "base/containers/span.h"
#include "base/files/file_path.h"
#include "base/files/file_util.h"
#include "base/functional/bind.h"
#include "base/json/json_writer.h"
#include "base/location.h"
#include "base/strings/strcat.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "base/time/time.h"
#include "base/values.h"
#include "components/boring/translate/translate_scripts.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/render_frame_host.h"
#include "content/public/browser/web_contents.h"
#include "services/network/public/cpp/shared_url_loader_factory.h"

namespace boring::translate {

namespace {

const void* const kTranslateRuntimeBinderUserDataKey =
    &kTranslateRuntimeBinderUserDataKey;

constexpr base::TimeDelta kHostJobPollInterval = base::Milliseconds(50);
constexpr int kMaxHostJobPollTicks = 900;  // 45 seconds max per page job.

constexpr char kWasmRuntimeFileName[] = "bergamot-translator-worker.wasm";
constexpr char kWorkerScriptFileName[] = "bergamot-translator-worker.js";
constexpr size_t kMaxWorkerScriptBytes = 4 * 1024 * 1024;
constexpr std::array<uint8_t, 8> kWasmMagicHeader = {
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
};

std::unique_ptr<ModelStore> LoadSharedModelStore(ModelStoreConfig cfg) {
  auto store = std::make_unique<ModelStore>(std::move(cfg));
  store->LoadIndexFromDisk();
  return store;
}

TranslateBarError MapBridgeErrorCode(std::string_view code) {
  if (code == "TIMEOUT") {
    return TranslateBarError::kTranslationTimedOut;
  }
  if (code == "RUNTIME_UNAVAILABLE" || code == "MISSING_ENGINE") {
    return TranslateBarError::kRuntimeUnavailable;
  }
  return TranslateBarError::kTranslationFailed;
}

std::string BuildStartLocalHostJobScript(const LoadedRuntimeBundle& bundle,
                                         const TranslationPlan& plan,
                                         const std::vector<DomBatch>& batches) {
  base::DictValue hops_assets_dict;
  base::ListValue hops_order;
  for (const LoadedHopAssets& hop : bundle.hops) {
    base::DictValue hop_entry;
    hop_entry.Set("from", hop.from_lang);
    hop_entry.Set("to", hop.to_lang);
    hop_entry.Set("modelBase64", base::Base64Encode(hop.model_bytes));
    hop_entry.Set("vocabBase64", base::Base64Encode(hop.vocab_bytes));
    if (!hop.lex_bytes.empty()) {
      hop_entry.Set("lexBase64", base::Base64Encode(hop.lex_bytes));
    }
    hops_assets_dict.Set(hop.pair_id, std::move(hop_entry));

    base::DictValue step;
    step.Set("from", hop.from_lang);
    step.Set("to", hop.to_lang);
    hops_order.Append(std::move(step));
  }

  base::ListValue batches_list;
  for (const DomBatch& batch : batches) {
    base::DictValue bdict;
    bdict.Set("batchIndex", static_cast<int>(batch.batch_index));
    bdict.Set("charCount", static_cast<int>(batch.char_count));
    base::ListValue items_list;
    for (const DomTextItem& item : batch.items) {
      base::DictValue idict;
      idict.Set("id", item.id);
      idict.Set("text", item.text);
      items_list.Append(std::move(idict));
    }
    bdict.Set("items", std::move(items_list));
    batches_list.Append(std::move(bdict));
  }

  base::DictValue runtime_bundle;
  runtime_bundle.Set("wasmBase64", base::Base64Encode(bundle.wasm_bytes));
  runtime_bundle.Set("workerScript", bundle.worker_script);
  runtime_bundle.Set("csp",
                     std::string(BergamotWorkerHost::kZeroNetworkWorkerCsp));
  runtime_bundle.Set("hops", std::move(hops_assets_dict));

  base::DictValue payload;
  payload.Set("from", plan.from_lang);
  payload.Set("to", plan.to_lang);
  payload.Set("pivotViaEnglish", plan.is_pivot());
  payload.Set("hops", std::move(hops_order));
  payload.Set("batches", std::move(batches_list));
  payload.Set("bundle", std::move(runtime_bundle));

  std::optional<std::string> payload_json = base::WriteJson(payload);
  if (!payload_json.has_value()) {
    return {};
  }

  return base::StrCat({
      "(function() {\n"
      "  if (!globalThis.__boringBergamotBridge) {\n",
      boring::kTranslateBergamotBridgeScript,
      "\n  }\n"
      "  var payload = ",
      *payload_json,
      ";\n"
      "  return globalThis.__boringBergamotBridge.startLocalHostJob(payload);\n"
      "})()",
  });
}

std::string BuildPollLocalHostJobScript(std::string_view job_id) {
  std::optional<std::string> id_json =
      base::WriteJson(base::Value(std::string(job_id)));
  if (!id_json.has_value()) {
    return {};
  }
  return base::StrCat({
      "(function() {\n"
      "  if (!globalThis.__boringBergamotBridge || "
      "typeof globalThis.__boringBergamotBridge.pollLocalHostJob !== 'function') {\n"
      "    return { status: 'done', result: { ok: false, errorCode: 'RUNTIME_UNAVAILABLE' } };\n"
      "  }\n"
      "  return globalThis.__boringBergamotBridge.pollLocalHostJob(",
      *id_json,
      ");\n})()",
  });
}

}  // namespace

BergamotWorkerHost::ActiveJob::ActiveJob() = default;
BergamotWorkerHost::ActiveJob::~ActiveJob() = default;
BergamotWorkerHost::ActiveJob::ActiveJob(ActiveJob&&) = default;
BergamotWorkerHost::ActiveJob& BergamotWorkerHost::ActiveJob::operator=(
    ActiveJob&&) = default;

BergamotWorkerHost::BergamotWorkerHost() = default;

BergamotWorkerHost::~BergamotWorkerHost() {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  CancelActiveJob();
}

// static
LoadedRuntimeBundle BergamotWorkerHost::LoadVerifiedBundleFromDisk(
    const ModelStoreConfig& store_config,
    const TranslationPlan& plan) {
  LoadedRuntimeBundle out;
  if (store_config.store_root_utf8.empty() || !plan.ok() || plan.hops.empty()) {
    out.error = StoreError::kInvalidConfig;
    return out;
  }

  const base::FilePath store_dir =
      base::FilePath::FromUTF8Unsafe(store_config.store_root_utf8);
  const base::FilePath runtime_dir = PackDownloader::GetRuntimeDir(store_dir);

  // 1. Read and validate local Bergamot WASM binary + local worker script.
  std::string wasm_raw;
  if (!base::ReadFileToStringWithMaxSize(
          runtime_dir.AppendASCII(kWasmRuntimeFileName), &wasm_raw,
          kMaxModelFileBytes)) {
    out.error = StoreError::kMissingFile;
    return out;
  }
  if (wasm_raw.size() < kWasmMagicHeader.size()) {
    out.error = StoreError::kInvalidManifest;
    return out;
  }
  const auto wasm_span = base::as_byte_span(wasm_raw);
  if (!std::equal(kWasmMagicHeader.begin(), kWasmMagicHeader.end(),
                  wasm_span.begin())) {
    out.error = StoreError::kChecksumMismatch;
    return out;
  }
  out.wasm_bytes.assign(wasm_span.begin(), wasm_span.end());

  if (!base::ReadFileToStringWithMaxSize(
          runtime_dir.AppendASCII(kWorkerScriptFileName), &out.worker_script,
          kMaxWorkerScriptBytes) ||
      out.worker_script.empty()) {
    out.error = StoreError::kMissingFile;
    return out;
  }

  // 2. Load ModelStore index, re-verify SHA-256 of every hop on disk, and load
  //    files strictly through ModelStore::ResolveInstalledFilePath().
  ModelStore store(store_config);
  const StoreError idx_err = store.LoadIndexFromDisk();
  if (idx_err != StoreError::kOk) {
    out.error = idx_err;
    return out;
  }

  const int64_t now_sec =
      (base::Time::Now() - base::Time::UnixEpoch()).InSeconds();
  for (const ModelManifest& hop : plan.hops) {
    const StoreError verify_err = store.VerifyInstalledModel(hop.pair_id);
    if (verify_err != StoreError::kOk) {
      out.error = verify_err;
      return out;
    }
    const std::optional<InstalledModelRecord> rec =
        store.GetInstalledModel(hop.pair_id);
    if (!rec.has_value()) {
      out.error = StoreError::kNotFound;
      return out;
    }

    LoadedHopAssets assets;
    assets.pair_id = rec->manifest.pair_id;
    assets.from_lang = rec->manifest.from_lang;
    assets.to_lang = rec->manifest.to_lang;

    for (const ModelFileSpec& spec : rec->manifest.files) {
      const std::optional<std::string> resolved =
          store.ResolveInstalledFilePath(hop.pair_id, spec.relative_path);
      if (!resolved.has_value()) {
        out.error = StoreError::kPathTraversal;
        return out;
      }
      std::string raw;
      if (!base::ReadFileToStringWithMaxSize(
              base::FilePath::FromUTF8Unsafe(*resolved), &raw,
              kMaxModelFileBytes)) {
        out.error = StoreError::kIoError;
        return out;
      }
      const auto fspan = base::as_byte_span(raw);
      if (fspan.size() != spec.size_bytes ||
          !VerifySha256Hex(std::span<const uint8_t>(fspan.data(), fspan.size()),
                           spec.sha256_hex)) {
        out.error = StoreError::kChecksumMismatch;
        return out;
      }
      if (spec.role == ModelFileRole::kModel) {
        assets.model_bytes.assign(fspan.begin(), fspan.end());
      } else if (spec.role == ModelFileRole::kVocab) {
        assets.vocab_bytes.assign(fspan.begin(), fspan.end());
      } else if (spec.role == ModelFileRole::kLexicalShortlist) {
        assets.lex_bytes.assign(fspan.begin(), fspan.end());
      }
    }

    if (assets.model_bytes.empty() || assets.vocab_bytes.empty()) {
      out.error = StoreError::kMissingFile;
      return out;
    }
    store.TouchModel(hop.pair_id, now_sec);
    out.hops.push_back(std::move(assets));
  }

  out.error = StoreError::kOk;
  return out;
}

void BergamotWorkerHost::TranslateBatches(
    base::WeakPtr<content::WebContents> web_contents,
    const ModelStoreConfig& store_config,
    const TranslationPlan& plan,
    const std::vector<DomBatch>& batches,
    uint64_t document_generation,
    ProgressCallback progress_cb,
    TranslateDoneCallback done_cb) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);

  CancelActiveJob();

  if (!web_contents || !plan.ok() || batches.empty()) {
    std::move(done_cb).Run(std::nullopt, TranslateBarError::kTranslationFailed);
    return;
  }

  const uint64_t seq = ++next_request_seq_;
  ActiveJob job;
  job.request_seq = seq;
  job.document_generation = document_generation;
  job.web_contents = std::move(web_contents);
  job.plan = plan;
  job.batches = batches;
  job.progress_cb = std::move(progress_cb);
  job.done_cb = std::move(done_cb);
  active_job_ = std::move(job);

  base::ThreadPool::PostTaskAndReplyWithResult(
      FROM_HERE, {base::MayBlock(), base::TaskPriority::USER_VISIBLE},
      base::BindOnce(&BergamotWorkerHost::LoadVerifiedBundleFromDisk,
                     store_config, plan),
      base::BindOnce(&BergamotWorkerHost::OnBundleLoaded,
                     weak_factory_.GetWeakPtr(), seq));
}

void BergamotWorkerHost::CancelActiveJob() {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  poll_timer_.Stop();
  if (active_job_.has_value()) {
    ActiveJob canceled = std::move(*active_job_);
    active_job_.reset();
    if (canceled.done_cb) {
      std::move(canceled.done_cb)
          .Run(std::nullopt, TranslateBarError::kTranslationFailed);
    }
  }
}

void BergamotWorkerHost::OnBundleLoaded(uint64_t request_seq,
                                        LoadedRuntimeBundle bundle) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (!active_job_.has_value() || active_job_->request_seq != request_seq) {
    return;
  }
  if (!bundle.ok()) {
    const TranslateBarError err =
        (bundle.error == StoreError::kChecksumMismatch ||
         bundle.error == StoreError::kChecksumInvalid ||
         bundle.error == StoreError::kPathTraversal)
            ? TranslateBarError::kModelVerificationFailed
            : TranslateBarError::kRuntimeUnavailable;
    FinishActiveJob(std::nullopt, err);
    return;
  }
  content::WebContents* contents = active_job_->web_contents.get();
  if (!contents) {
    FinishActiveJob(std::nullopt, TranslateBarError::kTranslationFailed);
    return;
  }
  content::RenderFrameHost* frame = contents->GetPrimaryMainFrame();
  if (!frame || !frame->IsRenderFrameLive() || frame->IsErrorDocument()) {
    FinishActiveJob(std::nullopt, TranslateBarError::kTranslationFailed);
    return;
  }

  const std::string script = BuildStartLocalHostJobScript(
      bundle, active_job_->plan, active_job_->batches);
  if (script.empty()) {
    FinishActiveJob(std::nullopt, TranslateBarError::kTranslationFailed);
    return;
  }

  frame->ExecuteJavaScriptInIsolatedWorld(
      base::UTF8ToUTF16(script),
      base::BindOnce(&BergamotWorkerHost::OnHostJobStarted,
                     weak_factory_.GetWeakPtr(), request_seq),
      TranslateTabHelper::IsolatedWorldId());
}

void BergamotWorkerHost::OnHostJobStarted(uint64_t request_seq,
                                          base::Value result) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (!active_job_.has_value() || active_job_->request_seq != request_seq) {
    return;
  }
  const base::DictValue* dict = result.GetIfDict();
  const std::string* job_id = dict ? dict->FindString("jobId") : nullptr;
  if (!job_id || job_id->empty()) {
    FinishActiveJob(std::nullopt, TranslateBarError::kRuntimeUnavailable);
    return;
  }
  active_job_->host_job_id = *job_id;
  active_job_->poll_ticks = 0;
  SchedulePoll(request_seq);
}

void BergamotWorkerHost::SchedulePoll(uint64_t request_seq) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  poll_timer_.Start(FROM_HERE, kHostJobPollInterval,
                    base::BindOnce(&BergamotWorkerHost::PollHostJob,
                                   weak_factory_.GetWeakPtr(), request_seq));
}

void BergamotWorkerHost::PollHostJob(uint64_t request_seq) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (!active_job_.has_value() || active_job_->request_seq != request_seq) {
    return;
  }
  if (++active_job_->poll_ticks > kMaxHostJobPollTicks) {
    FinishActiveJob(std::nullopt, TranslateBarError::kTranslationTimedOut);
    return;
  }
  content::WebContents* contents = active_job_->web_contents.get();
  if (!contents) {
    FinishActiveJob(std::nullopt, TranslateBarError::kTranslationFailed);
    return;
  }
  content::RenderFrameHost* frame = contents->GetPrimaryMainFrame();
  if (!frame || !frame->IsRenderFrameLive() || frame->IsErrorDocument()) {
    FinishActiveJob(std::nullopt, TranslateBarError::kTranslationFailed);
    return;
  }

  const std::string script =
      BuildPollLocalHostJobScript(active_job_->host_job_id);
  if (script.empty()) {
    FinishActiveJob(std::nullopt, TranslateBarError::kTranslationFailed);
    return;
  }

  frame->ExecuteJavaScriptInIsolatedWorld(
      base::UTF8ToUTF16(script),
      base::BindOnce(&BergamotWorkerHost::OnHostJobPolled,
                     weak_factory_.GetWeakPtr(), request_seq),
      TranslateTabHelper::IsolatedWorldId());
}

void BergamotWorkerHost::OnHostJobPolled(uint64_t request_seq,
                                         base::Value result) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (!active_job_.has_value() || active_job_->request_seq != request_seq) {
    return;
  }
  const base::DictValue* dict = result.GetIfDict();
  const std::string* status = dict ? dict->FindString("status") : nullptr;
  if (!status) {
    FinishActiveJob(std::nullopt, TranslateBarError::kTranslationFailed);
    return;
  }

  if (*status == "running") {
    if (const base::DictValue* prog = dict->FindDict("progress");
        prog && active_job_->progress_cb) {
      const size_t done = static_cast<size_t>(
          std::max(0, prog->FindInt("completedChunks").value_or(0)));
      const size_t total = static_cast<size_t>(
          std::max(0, prog->FindInt("totalChunks").value_or(0)));
      const size_t hop_idx = static_cast<size_t>(
          std::max(0, prog->FindInt("hopIndex").value_or(0)));
      const size_t total_hops = static_cast<size_t>(
          std::max(1, prog->FindInt("totalHops").value_or(1)));
      active_job_->progress_cb.Run(done, total, hop_idx, total_hops);
    }
    SchedulePoll(request_seq);
    return;
  }

  const base::DictValue* res_dict = dict->FindDict("result");
  if (!res_dict || !res_dict->FindBool("ok").value_or(false)) {
    const std::string* err_code =
        res_dict ? res_dict->FindString("errorCode") : nullptr;
    FinishActiveJob(
        std::nullopt,
        err_code ? MapBridgeErrorCode(*err_code)
                 : TranslateBarError::kTranslationFailed);
    return;
  }

  std::vector<TranslatedSegment> segments;
  if (const base::ListValue* items = res_dict->FindList("items")) {
    segments.reserve(items->size());
    for (const base::Value& entry : *items) {
      const base::DictValue* item_dict = entry.GetIfDict();
      if (!item_dict) {
        continue;
      }
      const std::string* id = item_dict->FindString("id");
      const std::string* text = item_dict->FindString("text");
      if (id && !id->empty() && text) {
        segments.push_back(TranslatedSegment{*id, *text});
      }
    }
  }
  FinishActiveJob(std::move(segments), TranslateBarError::kNone);
}

void BergamotWorkerHost::FinishActiveJob(
    std::optional<std::vector<TranslatedSegment>> segments,
    TranslateBarError error) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  poll_timer_.Stop();
  if (!active_job_.has_value()) {
    return;
  }
  ActiveJob finished = std::move(*active_job_);
  active_job_.reset();
  if (finished.done_cb) {
    std::move(finished.done_cb).Run(std::move(segments), error);
  }
}

// ---------------------------------------------------------------------------
// TranslateRuntimeBinder
// ---------------------------------------------------------------------------

// static
TranslateRuntimeBinder* TranslateRuntimeBinder::GetForBrowserContext(
    content::BrowserContext* context,
    scoped_refptr<network::SharedURLLoaderFactory> url_loader_factory) {
  if (!context) {
    return nullptr;
  }
  auto* existing = static_cast<TranslateRuntimeBinder*>(
      context->GetUserData(kTranslateRuntimeBinderUserDataKey));
  if (existing) {
    return existing;
  }
  auto created = base::WrapUnique(new TranslateRuntimeBinder(
      context->GetPath(), context->IsOffTheRecord(),
      std::move(url_loader_factory)));
  TranslateRuntimeBinder* raw = created.get();
  context->SetUserData(kTranslateRuntimeBinderUserDataKey, std::move(created));
  return raw;
}

// static
void TranslateRuntimeBinder::BindToTabHelper(
    TranslateTabHelper* tab_helper,
    content::BrowserContext* context,
    scoped_refptr<network::SharedURLLoaderFactory> url_loader_factory) {
  if (!tab_helper || !context) {
    return;
  }
  TranslateRuntimeBinder* binder =
      GetForBrowserContext(context, std::move(url_loader_factory));
  if (!binder) {
    return;
  }

  // Ensure the tab helper's ModelRegistry is populated offline with zero
  // network requests.
  if (tab_helper->model_registry().size() == 0) {
    for (const ModelManifest& manifest : binder->offline_catalog_.models) {
      tab_helper->model_registry().RegisterManifest(manifest);
    }
  }

  binder->TrackBoundHelper(tab_helper);

  base::WeakPtr<TranslateTabHelper> weak_helper = tab_helper->GetWeakPtr();
  base::WeakPtr<content::WebContents> weak_contents =
      tab_helper->web_contents() ? tab_helper->web_contents()->GetWeakPtr()
                                 : nullptr;

  tab_helper->SetModelDownloadCallback(base::BindRepeating(
      &TranslateRuntimeBinder::HandleExplicitModelDownload,
      binder->weak_factory_.GetWeakPtr(), weak_helper));

  tab_helper->SetRuntimeTranslateCallback(base::BindRepeating(
      &TranslateRuntimeBinder::HandleRuntimeTranslate,
      binder->weak_factory_.GetWeakPtr(), weak_helper, weak_contents));
}

TranslateRuntimeBinder::TranslateRuntimeBinder(
    const base::FilePath& profile_path,
    bool is_off_the_record,
    scoped_refptr<network::SharedURLLoaderFactory> url_loader_factory)
    : is_off_the_record_(is_off_the_record),
      offline_catalog_(PackDownloader::LoadBakedInCatalog()),
      pack_downloader_(
          std::make_unique<PackDownloader>(std::move(url_loader_factory))),
      spellcheck_installer_(
          std::make_unique<SpellcheckPackInstaller>(pack_downloader_.get())),
      worker_host_(std::make_unique<BergamotWorkerHost>()) {
  if (!is_off_the_record_ && !profile_path.empty()) {
    store_config_.store_root_utf8 =
        GetModelStoreDir(profile_path).AsUTF8Unsafe();
    base::ThreadPool::PostTaskAndReplyWithResult(
        FROM_HERE, {base::MayBlock(), base::TaskPriority::BEST_EFFORT},
        base::BindOnce(&LoadSharedModelStore, store_config_),
        base::BindOnce(&TranslateRuntimeBinder::OnModelStoreLoaded,
                       weak_factory_.GetWeakPtr()));
  }
}

TranslateRuntimeBinder::~TranslateRuntimeBinder() {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  // Invalidate weak pointers FIRST so shutting down in-flight worker or pack
  // jobs cannot re-enter this binder or touch tearing-down Profile/PrefService
  // state during BrowserContext destruction.
  weak_factory_.InvalidateWeakPtrs();
  if (spellcheck_installer_) {
    spellcheck_installer_->CancelPending();
  }
  if (worker_host_) {
    worker_host_->CancelActiveJob();
  }
  if (pack_downloader_) {
    pack_downloader_->CancelAll();
  }
  for (const base::WeakPtr<TranslateTabHelper>& helper : bound_helpers_) {
    if (helper) {
      helper->SetExternalModelStore(nullptr);
    }
  }
  bound_helpers_.clear();
}

void TranslateRuntimeBinder::TrackBoundHelper(TranslateTabHelper* tab_helper) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (is_off_the_record_ || !tab_helper) {
    return;
  }
  std::erase_if(bound_helpers_,
                [](const base::WeakPtr<TranslateTabHelper>& helper) {
                  return !helper;
                });
  const bool already_tracked = std::any_of(
      bound_helpers_.begin(), bound_helpers_.end(),
      [tab_helper](const base::WeakPtr<TranslateTabHelper>& helper) {
        return helper.get() == tab_helper;
      });
  if (!already_tracked) {
    bound_helpers_.push_back(tab_helper->GetWeakPtr());
  }
  if (model_store_) {
    tab_helper->SetExternalModelStore(model_store_.get());
  }
}

void TranslateRuntimeBinder::SwapModelStore(
    std::unique_ptr<ModelStore> new_store) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  std::erase_if(bound_helpers_,
                [](const base::WeakPtr<TranslateTabHelper>& helper) {
                  return !helper;
                });
  // Re-point every live tab helper BEFORE freeing the previous ModelStore so
  // no tab helper ever holds a dangling raw_ptr<ModelStore>.
  ModelStore* raw_new = new_store.get();
  for (const base::WeakPtr<TranslateTabHelper>& helper : bound_helpers_) {
    if (helper) {
      helper->SetExternalModelStore(raw_new);
    }
  }
  model_store_ = std::move(new_store);
}

void TranslateRuntimeBinder::OnModelStoreLoaded(
    std::unique_ptr<ModelStore> loaded_store) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  // Do not overwrite a newer store produced by a completed explicit download.
  if (model_store_ || !loaded_store) {
    return;
  }
  SwapModelStore(std::move(loaded_store));
}

void TranslateRuntimeBinder::OnModelPackDownloadFinished(
    base::OnceCallback<void(StoreError)> done,
    StoreError error,
    std::unique_ptr<ModelStore> updated_store) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (error == StoreError::kOk && updated_store) {
    SwapModelStore(std::move(updated_store));
  }
  if (done) {
    std::move(done).Run(error);
  }
}

void TranslateRuntimeBinder::HandleExplicitModelDownload(
    base::WeakPtr<TranslateTabHelper> tab_helper,
    const ModelManifest& manifest,
    const DownloadRequest& request,
    base::OnceCallback<void(StoreError)> done) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);

  // Never persist downloaded models from an Off-the-Record session.
  if (is_off_the_record_ || !pack_downloader_) {
    std::move(done).Run(StoreError::kDownloadFailed);
    return;
  }
  const ModelStore* active_store =
      model_store_ ? model_store_.get()
                   : (tab_helper ? tab_helper->ActiveModelStore() : nullptr);
  const ModelStoreConfig cfg =
      active_store ? active_store->config() : store_config_;
  if (cfg.store_root_utf8.empty()) {
    std::move(done).Run(StoreError::kInvalidConfig);
    return;
  }

  const uint64_t generation =
      tab_helper ? tab_helper->bar_state().document_generation() : 0;
  PackDownloader::ProgressCallback progress_cb = base::BindRepeating(
      [](base::WeakPtr<TranslateTabHelper> helper, uint64_t gen,
         std::string_view pair_id, uint64_t received, uint64_t total) {
        if (helper) {
          helper->ReportModelDownloadProgress(gen, pair_id, received, total);
        }
      },
      tab_helper, generation);

  pack_downloader_->DownloadModelPack(
      manifest, request, cfg, std::move(progress_cb),
      base::BindOnce(&TranslateRuntimeBinder::OnModelPackDownloadFinished,
                     weak_factory_.GetWeakPtr(), std::move(done)));
}

void TranslateRuntimeBinder::HandleRuntimeTranslate(
    base::WeakPtr<TranslateTabHelper> tab_helper,
    base::WeakPtr<content::WebContents> web_contents,
    const TranslationPlan& plan,
    const std::vector<DomBatch>& batches,
    uint64_t document_generation,
    base::OnceCallback<void(std::optional<std::vector<TranslatedSegment>>,
                            TranslateBarError)> done) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (!worker_host_ || !web_contents) {
    std::move(done).Run(std::nullopt, TranslateBarError::kRuntimeUnavailable);
    return;
  }

  const ModelStore* active_store =
      model_store_ ? model_store_.get()
                   : (tab_helper ? tab_helper->ActiveModelStore() : nullptr);
  const ModelStoreConfig cfg =
      active_store ? active_store->config() : store_config_;
  if (cfg.store_root_utf8.empty()) {
    std::move(done).Run(std::nullopt, TranslateBarError::kRuntimeUnavailable);
    return;
  }

  BergamotWorkerHost::ProgressCallback progress_cb = base::BindRepeating(
      [](base::WeakPtr<TranslateTabHelper> helper, uint64_t gen,
         size_t completed, size_t total, size_t hop_idx, size_t total_hops) {
        if (helper) {
          helper->ReportTranslationProgress(gen, completed, total, hop_idx,
                                            total_hops);
        }
      },
      tab_helper, document_generation);

  worker_host_->TranslateBatches(std::move(web_contents), cfg, plan, batches,
                                 document_generation, std::move(progress_cb),
                                 std::move(done));
}

}  // namespace boring::translate
