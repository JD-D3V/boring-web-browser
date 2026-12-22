// Copyright 2026 boring. BSD style license.

#include "components/boring/translate/pack_downloader.h"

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
#include "base/command_line.h"
#include "base/containers/span.h"
#include "base/files/file_path.h"
#include "base/files/file_util.h"
#include "base/functional/bind.h"
#include "base/json/json_reader.h"
#include "base/location.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/string_util.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "base/time/time.h"
#include "base/values.h"
#include "components/boring/translate/language_detector.h"
#include "components/boring/translate/pack_catalog_data.h"
#include "crypto/keypair.h"
#include "crypto/sha2.h"
#include "crypto/sign.h"
#include "net/base/load_flags.h"
#include "net/base/url_util.h"
#include "net/traffic_annotation/network_traffic_annotation.h"
#include "net/url_request/redirect_info.h"
#include "net/url_request/referrer_policy.h"
#include "services/network/public/cpp/resource_request.h"
#include "services/network/public/cpp/shared_url_loader_factory.h"
#include "services/network/public/cpp/simple_url_loader.h"
#include "services/network/public/mojom/url_response_head.mojom.h"
#include "url/gurl.h"
#include "url/url_constants.h"

namespace boring::translate {

namespace {

constexpr char kDefaultPacksFeedUrl[] =
    "https://github.com/JD-D3V/boring-web-browser/releases/download/packs/";

// Allowed HTTPS redirect targets for GitHub Release downloads.
// Matches components/boring/protection/connections.json.
constexpr std::array<std::string_view, 3> kAllowedPackHosts = {
    "github.com",
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
};

constexpr char kSignatureAlgorithm[] = "ecdsa-p256-sha256";
constexpr size_t kMaxSignatureBytes = 8 * 1024;
constexpr size_t kMaxBdicBytes = 32 * 1024 * 1024;

constexpr std::array<uint8_t, 8> kWasmMagic = {
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
};

struct TrustedPackKey {
  std::string_view id;
  std::string_view spki_base64;
};

// Production ECDSA P-256 publishing key shared with components/boring/lists/.
constexpr TrustedPackKey kTrustedPackKeys[] = {
    {"9ae7a55e96128e93",
     "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAExg3NJqnVcqheRyGhePcb7aIv/fX5VnrQ2nF"
     "wcYfBFfFgX0C9u8OcB14zTJfuCfGjVK6aDo7VlKvDB4U8LSunvQ=="},
};

std::vector<uint8_t> ReadLocalhostTestKeyFromCommandLine() {
  const base::CommandLine* cmd = base::CommandLine::ForCurrentProcess();
  if (!cmd || !cmd->HasSwitch(kPacksTestKeySwitch)) {
    return {};
  }
  const GURL feed = PackDownloader::GetPacksFeedUrl();
  if (!feed.is_valid() || !net::IsLocalhost(feed)) {
    return {};
  }
  std::optional<std::vector<uint8_t>> spki =
      base::Base64Decode(cmd->GetSwitchValueASCII(kPacksTestKeySwitch));
  return spki.value_or(std::vector<uint8_t>());
}

std::vector<uint8_t> LookupTrustedSpki(
    std::string_view key_id,
    base::span<const uint8_t> override_test_spki) {
  if (!override_test_spki.empty() &&
      PackDownloader::ComputeKeyIdHex(override_test_spki) == key_id) {
    return std::vector<uint8_t>(override_test_spki.begin(),
                                override_test_spki.end());
  }
  for (const TrustedPackKey& entry : kTrustedPackKeys) {
    if (entry.id != key_id) {
      continue;
    }
    std::optional<std::vector<uint8_t>> spki =
        base::Base64Decode(entry.spki_base64);
    if (spki && !spki->empty() &&
        PackDownloader::ComputeKeyIdHex(*spki) == entry.id) {
      return *spki;
    }
  }
  std::vector<uint8_t> cli_test_key = ReadLocalhostTestKeyFromCommandLine();
  if (!cli_test_key.empty() &&
      PackDownloader::ComputeKeyIdHex(cli_test_key) == key_id) {
    return cli_test_key;
  }
  return {};
}

bool IsHostAllowedForPacks(const GURL& feed_url, const GURL& target_url) {
  if (!target_url.is_valid()) {
    return false;
  }
  if (feed_url.is_valid() && net::IsLocalhost(feed_url)) {
    if ((target_url.SchemeIs(url::kHttpScheme) ||
         target_url.SchemeIs(url::kHttpsScheme)) &&
        target_url.scheme() == feed_url.scheme() &&
        target_url.host() == feed_url.host() &&
        target_url.port() == feed_url.port()) {
      return true;
    }
  }
  if (!target_url.SchemeIs(url::kHttpsScheme)) {
    return false;
  }
  return std::ranges::find(kAllowedPackHosts, target_url.host()) !=
         kAllowedPackHosts.end();
}

std::optional<uint64_t> ReadPositiveSize(const base::DictValue& dict,
                                         std::string_view key,
                                         uint64_t max_bytes) {
  const base::Value* val = dict.Find(key);
  if (!val) {
    return std::nullopt;
  }
  uint64_t parsed = 0;
  if (val->is_int()) {
    const int v = val->GetInt();
    if (v <= 0) {
      return std::nullopt;
    }
    parsed = static_cast<uint64_t>(v);
  } else if (val->is_double()) {
    const double d = val->GetDouble();
    if (d <= 0.0 || d > static_cast<double>(max_bytes)) {
      return std::nullopt;
    }
    parsed = static_cast<uint64_t>(d);
  } else {
    return std::nullopt;
  }
  if (parsed == 0 || parsed > max_bytes) {
    return std::nullopt;
  }
  return parsed;
}

bool ParseFileSpecDict(const base::DictValue& dict, ModelFileSpec* out) {
  const std::string* rel = dict.FindString("relative_path");
  const std::string* sha = dict.FindString("sha256_hex");
  if (!sha) {
    sha = dict.FindString("sha256");
  }
  const std::optional<uint64_t> sz =
      ReadPositiveSize(dict, "size_bytes", kMaxModelFileBytes);
  if (!rel || !sha || !sz || !IsSafeModelRelativePath(*rel) ||
      !IsValidSha256Hex(*sha)) {
    return false;
  }
  ModelFileSpec spec;
  spec.relative_path = *rel;
  spec.sha256_hex = NormalizeSha256Hex(*sha);
  spec.size_bytes = *sz;
  if (const std::string* role = dict.FindString("role")) {
    const std::optional<ModelFileRole> parsed_role =
        ModelFileRoleFromString(*role);
    if (!parsed_role) {
      return false;
    }
    spec.role = *parsed_role;
  }
  *out = std::move(spec);
  return true;
}

bool HasVerifiedRuntimeOnDisk(const base::FilePath& runtime_dir,
                              const RuntimePackSpec& runtime) {
  if (runtime_dir.empty() || runtime.files.empty()) {
    return false;
  }
  for (const ModelFileSpec& spec : runtime.files) {
    if (!IsSafeModelRelativePath(spec.relative_path)) {
      return false;
    }
    const base::FilePath file_path =
        runtime_dir.AppendASCII(spec.relative_path);
    std::string raw;
    if (!base::ReadFileToStringWithMaxSize(file_path, &raw,
                                           kMaxModelFileBytes)) {
      return false;
    }
    if (static_cast<uint64_t>(raw.size()) != spec.size_bytes) {
      return false;
    }
    const auto bytes = base::as_byte_span(raw);
    if (!VerifySha256Hex(std::span<const uint8_t>(bytes.data(), bytes.size()),
                         spec.sha256_hex)) {
      return false;
    }
  }
  return true;
}

bool InstallRuntimeFilesOnDisk(const base::FilePath& runtime_dir,
                               const RuntimePackSpec& runtime,
                               std::vector<ModelFilePayload> payloads) {
  if (runtime_dir.empty() || runtime.files.size() != payloads.size()) {
    return false;
  }
  if (!base::CreateDirectory(runtime_dir)) {
    return false;
  }
  for (size_t i = 0; i < runtime.files.size(); ++i) {
    const ModelFileSpec& spec = runtime.files[i];
    const ModelFilePayload& payload = payloads[i];
    if (payload.relative_path != spec.relative_path ||
        !IsSafeModelRelativePath(spec.relative_path)) {
      return false;
    }
    if (payload.bytes.size() != spec.size_bytes ||
        !VerifySha256Hex(payload.bytes, spec.sha256_hex)) {
      return false;
    }
    if (spec.role == ModelFileRole::kWasmRuntime) {
      if (payload.bytes.size() < kWasmMagic.size() ||
          !std::equal(kWasmMagic.begin(), kWasmMagic.end(),
                      payload.bytes.begin())) {
        return false;
      }
    }
    const base::FilePath target = runtime_dir.AppendASCII(spec.relative_path);
    const base::FilePath part = target.AddExtensionASCII(".part");
    if (!base::WriteFile(part, payload.bytes)) {
      base::DeleteFile(part);
      return false;
    }
    if (!base::ReplaceFile(part, target, nullptr)) {
      base::DeleteFile(part);
      return false;
    }
  }
  return true;
}

bool IsSafeFlatFileName(std::string_view name) {
  if (name.empty() || name.size() > 128) {
    return false;
  }
  if (name.find('/') != std::string_view::npos ||
      name.find('\\') != std::string_view::npos ||
      name.find("..") != std::string_view::npos) {
    return false;
  }
  return IsSafeModelRelativePath(name);
}

}  // namespace

std::optional<ModelManifest> PackCatalog::FindModelPair(
    std::string_view pair_id) const {
  const std::string lower = base::ToLowerASCII(pair_id);
  for (const ModelManifest& m : models) {
    if (m.pair_id == lower) {
      return m;
    }
  }
  return std::nullopt;
}

std::optional<SpellcheckPackSpec> PackCatalog::FindSpellcheckPack(
    std::string_view locale_or_lang) const {
  if (locale_or_lang.empty()) {
    return std::nullopt;
  }
  const std::string lower = base::ToLowerASCII(locale_or_lang);
  for (const SpellcheckPackSpec& sp : spellcheck_packs) {
    if (base::ToLowerASCII(sp.locale) == lower) {
      return sp;
    }
  }
  const std::string norm_lang = NormalizeLanguageCode(locale_or_lang);
  if (!norm_lang.empty()) {
    for (const SpellcheckPackSpec& sp : spellcheck_packs) {
      if (base::ToLowerASCII(sp.lang_code) == norm_lang) {
        return sp;
      }
    }
  }
  return std::nullopt;
}

PackDownloader::PendingJob::PendingJob() = default;
PackDownloader::PendingJob::~PendingJob() = default;
PackDownloader::PendingJob::PendingJob(PendingJob&&) = default;
PackDownloader::PendingJob& PackDownloader::PendingJob::operator=(
    PendingJob&&) = default;

PackDownloader::ModelInstallTaskResult::ModelInstallTaskResult() = default;
PackDownloader::ModelInstallTaskResult::~ModelInstallTaskResult() = default;
PackDownloader::ModelInstallTaskResult::ModelInstallTaskResult(
    ModelInstallTaskResult&&) = default;
PackDownloader::ModelInstallTaskResult&
PackDownloader::ModelInstallTaskResult::operator=(ModelInstallTaskResult&&) =
    default;

PackDownloader::PackDownloader(
    scoped_refptr<network::SharedURLLoaderFactory> url_loader_factory)
    : url_loader_factory_(std::move(url_loader_factory)) {}

PackDownloader::~PackDownloader() {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  CancelAll();
}

// static
GURL PackDownloader::GetPacksFeedUrl() {
  GURL url(kDefaultPacksFeedUrl);
  const base::CommandLine* cmd = base::CommandLine::ForCurrentProcess();
  if (cmd && cmd->HasSwitch(kPacksUrlSwitch)) {
    url = GURL(cmd->GetSwitchValueASCII(kPacksUrlSwitch));
    if (!url.is_valid() || !IsHostAllowedForPacks(url, url)) {
      return GURL();
    }
  }
  if (!url.is_valid() || !IsHostAllowedForPacks(url, url)) {
    return GURL();
  }
  std::string spec = url.spec();
  if (!spec.empty() && spec.back() != '/') {
    spec.push_back('/');
    url = GURL(spec);
  }
  return IsHostAllowedForPacks(url, url) ? url : GURL();
}

// static
bool PackDownloader::IsAllowedPackRedirect(const GURL& feed_url,
                                           const GURL& target_url) {
  return IsHostAllowedForPacks(feed_url, target_url);
}

// static
std::string PackDownloader::ComputeKeyIdHex(base::span<const uint8_t> spki) {
  return base::HexEncodeLower(crypto::SHA256Hash(spki)).substr(0, 16);
}

// static
bool PackDownloader::VerifySignedCatalog(
    std::string_view catalog_bytes,
    std::string_view signature_json,
    base::span<const uint8_t> override_test_spki) {
  if (catalog_bytes.empty() || catalog_bytes.size() > kMaxManifestJsonBytes ||
      signature_json.empty() || signature_json.size() > kMaxSignatureBytes) {
    return false;
  }
  const std::optional<base::DictValue> parsed =
      base::JSONReader::ReadDict(signature_json, base::JSON_PARSE_RFC);
  if (!parsed) {
    return false;
  }
  const std::string* alg = parsed->FindString("alg");
  const std::string* key_id = parsed->FindString("key");
  const std::string* sig_b64 = parsed->FindString("sig");
  if (!alg || !key_id || !sig_b64 || *alg != kSignatureAlgorithm) {
    return false;
  }

  const std::vector<uint8_t> spki =
      LookupTrustedSpki(*key_id, override_test_spki);
  if (spki.empty()) {
    return false;
  }
  const std::optional<std::vector<uint8_t>> sig_bytes =
      base::Base64Decode(*sig_b64);
  if (!sig_bytes || sig_bytes->empty()) {
    return false;
  }

  const std::optional<crypto::keypair::PublicKey> pub_key =
      crypto::keypair::PublicKey::FromSubjectPublicKeyInfo(spki);
  if (!pub_key || !pub_key->IsEcP256()) {
    return false;
  }
  return crypto::sign::Verify(crypto::sign::ECDSA_SHA256, *pub_key,
                              base::as_byte_span(catalog_bytes), *sig_bytes);
}

// static
std::optional<PackCatalog> PackDownloader::ParseCatalogJson(
    std::string_view json) {
  if (json.empty() || json.size() > kMaxManifestJsonBytes) {
    return std::nullopt;
  }

  // Validate all language-pair model manifests via ModelRegistry's strict
  // pure-C++20 validator first so both layers agree 100%.
  ModelRegistry registry;
  if (registry.LoadCatalogJson(json) != ManifestError::kOk) {
    return std::nullopt;
  }

  const std::optional<base::DictValue> root =
      base::JSONReader::ReadDict(json, base::JSON_PARSE_RFC);
  if (!root) {
    return std::nullopt;
  }

  const std::optional<int> schema_ver = root->FindInt("schema_version");
  const std::optional<int> catalog_ver = root->FindInt("version");
  if (!schema_ver || *schema_ver != 1 || !catalog_ver || *catalog_ver <= 0) {
    return std::nullopt;
  }

  PackCatalog out;
  out.schema_version = *schema_ver;
  out.version = *catalog_ver;
  if (const std::string* updated = root->FindString("updated")) {
    out.updated = *updated;
  }
  out.models = registry.ListManifests();

  if (const base::DictValue* rt = root->FindDict("runtime")) {
    RuntimePackSpec spec;
    if (const std::string* id = rt->FindString("id")) {
      spec.id = *id;
    }
    if (const std::string* ver = rt->FindString("version")) {
      spec.version = *ver;
    }
    if (const std::string* eng = rt->FindString("engine")) {
      spec.engine = *eng;
    }
    if (const std::string* url = rt->FindString("download_url")) {
      if (!IsValidDownloadUrl(*url)) {
        return std::nullopt;
      }
      spec.download_url = *url;
    }
    const base::ListValue* rt_files = rt->FindList("files");
    if (!rt_files || rt_files->empty()) {
      return std::nullopt;
    }
    for (const base::Value& entry : *rt_files) {
      const base::DictValue* fdict = entry.GetIfDict();
      ModelFileSpec fspec;
      if (!fdict || !ParseFileSpecDict(*fdict, &fspec)) {
        return std::nullopt;
      }
      spec.files.push_back(std::move(fspec));
    }
    out.runtime = std::move(spec);
  }

  if (const base::ListValue* sp_list = root->FindList("spellcheck_packs")) {
    for (const base::Value& entry : *sp_list) {
      const base::DictValue* sp_dict = entry.GetIfDict();
      if (!sp_dict) {
        return std::nullopt;
      }
      const std::string* locale = sp_dict->FindString("locale");
      const std::string* lang_code = sp_dict->FindString("lang_code");
      const std::string* display = sp_dict->FindString("display_name");
      const std::string* file_name = sp_dict->FindString("file_name");
      const std::string* ver = sp_dict->FindString("version");
      const std::string* sha = sp_dict->FindString("sha256_hex");
      const std::string* dl_url = sp_dict->FindString("download_url");
      const std::optional<uint64_t> sz =
          ReadPositiveSize(*sp_dict, "size_bytes", kMaxBdicBytes);
      if (!locale || !file_name || !sha || !sz || !dl_url ||
          !IsSafeFlatFileName(*file_name) || !file_name->ends_with(".bdic") ||
          !IsValidSha256Hex(*sha) || !IsValidDownloadUrl(*dl_url)) {
        return std::nullopt;
      }
      SpellcheckPackSpec sp;
      sp.locale = *locale;
      sp.lang_code =
          lang_code ? *lang_code : NormalizeLanguageCode(*locale);
      sp.display_name = display ? *display : *locale;
      sp.file_name = *file_name;
      sp.version = ver ? *ver : "3-0";
      sp.sha256_hex = NormalizeSha256Hex(*sha);
      sp.size_bytes = *sz;
      sp.download_url = *dl_url;
      out.spellcheck_packs.push_back(std::move(sp));
    }
  }

  return out;
}

// static
PackCatalog PackDownloader::LoadBakedInCatalog() {
  std::optional<PackCatalog> parsed =
      ParseCatalogJson(kDefaultPackCatalogJson);
  return parsed.value_or(PackCatalog{});
}

// static
base::FilePath PackDownloader::GetRuntimeDir(
    const base::FilePath& model_store_dir) {
  if (model_store_dir.empty()) {
    return base::FilePath();
  }
  return model_store_dir.AppendASCII(kPacksRuntimeSubdir);
}

void PackDownloader::DownloadModelPack(const ModelManifest& manifest,
                                       const DownloadRequest& request,
                                       ModelStoreConfig store_config,
                                       ProgressCallback progress_cb,
                                       ModelDownloadDoneCallback done_cb) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);

  // Strict explicit-user-request gate before any network activity.
  const uint64_t budget = store_config.max_disk_budget_bytes > 0
                              ? store_config.max_disk_budget_bytes
                              : kDefaultMaxDiskBudgetBytes;
  const StoreError gate_err = CheckDownloadGate(manifest, request, budget);
  if (gate_err != StoreError::kOk) {
    std::move(done_cb).Run(gate_err, nullptr);
    return;
  }
  if (store_config.store_root_utf8.empty()) {
    std::move(done_cb).Run(StoreError::kInvalidConfig, nullptr);
    return;
  }
  if (!url_loader_factory_ || !GetPacksFeedUrl().is_valid()) {
    std::move(done_cb).Run(StoreError::kDownloadFailed, nullptr);
    return;
  }

  PendingJob job;
  job.kind = PendingJob::Kind::kModelPack;
  job.requested_manifest = manifest;
  job.request = request;
  job.store_config = std::move(store_config);
  job.progress_cb = std::move(progress_cb);
  job.model_done_cb = std::move(done_cb);
  EnqueueJob(std::move(job));
}

void PackDownloader::DownloadSpellcheckPack(
    std::string_view locale_or_lang,
    const DownloadRequest& request,
    SpellcheckDownloadDoneCallback done_cb) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);

  // Strict explicit-user-request gate before any network activity.
  if (request.trigger != DownloadTrigger::kExplicitUserRequest ||
      !request.user_gesture_confirmed) {
    std::move(done_cb).Run(StoreError::kDownloadRequiresExplicitUserRequest, {},
                           {});
    return;
  }
  if (locale_or_lang.empty() || !url_loader_factory_ ||
      !GetPacksFeedUrl().is_valid()) {
    std::move(done_cb).Run(StoreError::kDownloadFailed, {}, {});
    return;
  }

  PendingJob job;
  job.kind = PendingJob::Kind::kSpellcheckPack;
  job.requested_locale = std::string(locale_or_lang);
  job.request = request;
  job.spellcheck_done_cb = std::move(done_cb);
  EnqueueJob(std::move(job));
}

void PackDownloader::CancelAll() {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  active_loader_.reset();
  pending_catalog_raw_.clear();
  if (active_job_.has_value()) {
    PendingJob canceled = std::move(*active_job_);
    active_job_.reset();
    if (canceled.kind == PendingJob::Kind::kModelPack &&
        canceled.model_done_cb) {
      std::move(canceled.model_done_cb).Run(StoreError::kDownloadFailed, nullptr);
    } else if (canceled.kind == PendingJob::Kind::kSpellcheckPack &&
               canceled.spellcheck_done_cb) {
      std::move(canceled.spellcheck_done_cb)
          .Run(StoreError::kDownloadFailed, {}, {});
    }
  }
  while (!queue_.empty()) {
    PendingJob queued = std::move(queue_.front());
    queue_.pop_front();
    if (queued.kind == PendingJob::Kind::kModelPack && queued.model_done_cb) {
      std::move(queued.model_done_cb).Run(StoreError::kDownloadFailed, nullptr);
    } else if (queued.kind == PendingJob::Kind::kSpellcheckPack &&
               queued.spellcheck_done_cb) {
      std::move(queued.spellcheck_done_cb)
          .Run(StoreError::kDownloadFailed, {}, {});
    }
  }
}

void PackDownloader::EnqueueJob(PendingJob job) {
  queue_.push_back(std::move(job));
  if (!active_job_.has_value()) {
    StartNextJob();
  }
}

void PackDownloader::StartNextJob() {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (active_job_.has_value() || queue_.empty()) {
    return;
  }
  active_job_ = std::move(queue_.front());
  queue_.pop_front();

  if (verified_catalog_.has_value()) {
    ContinueActiveJobWithVerifiedCatalog();
    return;
  }
  BeginCatalogRefresh();
}

void PackDownloader::BeginCatalogRefresh() {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  const GURL feed = GetPacksFeedUrl();
  const GURL manifest_url = feed.Resolve(kPacksManifestFileName);
  if (!feed.is_valid() || !url_loader_factory_ ||
      !IsHostAllowedForPacks(feed, manifest_url)) {
    CompleteActiveJobWithError(StoreError::kInvalidDownloadUrl);
    return;
  }
  pending_catalog_raw_.clear();
  active_loader_ = CreateHardenedLoader(manifest_url);
  AttachRedirectGuard(active_loader_.get(), feed);
  active_loader_->DownloadToString(
      url_loader_factory_.get(),
      base::BindOnce(&PackDownloader::OnCatalogBodyDownloaded,
                     weak_factory_.GetWeakPtr()),
      kMaxManifestJsonBytes);
}

void PackDownloader::OnCatalogBodyDownloaded(std::optional<std::string> body) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  active_loader_.reset();
  if (!active_job_.has_value()) {
    return;
  }
  if (!body || body->empty()) {
    CompleteActiveJobWithError(StoreError::kDownloadFailed);
    return;
  }
  const GURL feed = GetPacksFeedUrl();
  const GURL sig_url = feed.Resolve(kPacksSignatureFileName);
  if (!feed.is_valid() || !url_loader_factory_ ||
      !IsHostAllowedForPacks(feed, sig_url)) {
    CompleteActiveJobWithError(StoreError::kInvalidDownloadUrl);
    return;
  }
  pending_catalog_raw_ = std::move(*body);
  active_loader_ = CreateHardenedLoader(sig_url);
  AttachRedirectGuard(active_loader_.get(), feed);
  active_loader_->DownloadToString(
      url_loader_factory_.get(),
      base::BindOnce(&PackDownloader::OnCatalogSignatureDownloaded,
                     weak_factory_.GetWeakPtr()),
      kMaxSignatureBytes);
}

void PackDownloader::OnCatalogSignatureDownloaded(
    std::optional<std::string> body) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  active_loader_.reset();
  if (!active_job_.has_value()) {
    return;
  }
  if (!body || !VerifySignedCatalog(pending_catalog_raw_, *body)) {
    pending_catalog_raw_.clear();
    CompleteActiveJobWithError(StoreError::kChecksumInvalid);
    return;
  }
  std::optional<PackCatalog> catalog = ParseCatalogJson(pending_catalog_raw_);
  pending_catalog_raw_.clear();
  if (!catalog.has_value()) {
    CompleteActiveJobWithError(StoreError::kInvalidManifest);
    return;
  }
  verified_catalog_ = std::move(*catalog);
  ContinueActiveJobWithVerifiedCatalog();
}

void PackDownloader::ContinueActiveJobWithVerifiedCatalog() {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (!active_job_.has_value() || !verified_catalog_.has_value()) {
    CompleteActiveJobWithError(StoreError::kDownloadFailed);
    return;
  }

  PendingJob& job = *active_job_;
  if (job.kind == PendingJob::Kind::kSpellcheckPack) {
    std::optional<SpellcheckPackSpec> spec =
        verified_catalog_->FindSpellcheckPack(job.requested_locale);
    if (!spec.has_value()) {
      CompleteActiveJobWithError(StoreError::kNotFound);
      return;
    }
    job.verified_spellcheck = std::move(*spec);
    StartSpellcheckFileDownload();
    return;
  }

  std::optional<ModelManifest> signed_manifest =
      verified_catalog_->FindModelPair(job.requested_manifest.pair_id);
  if (!signed_manifest.has_value()) {
    CompleteActiveJobWithError(StoreError::kNotFound);
    return;
  }
  const uint64_t budget = job.store_config.max_disk_budget_bytes > 0
                              ? job.store_config.max_disk_budget_bytes
                              : kDefaultMaxDiskBudgetBytes;
  const StoreError gate_err =
      CheckDownloadGate(*signed_manifest, job.request, budget);
  if (gate_err != StoreError::kOk) {
    CompleteActiveJobWithError(gate_err);
    return;
  }

  job.verified_manifest = std::move(*signed_manifest);
  job.verified_runtime = verified_catalog_->runtime;
  job.total_expected_bytes = job.verified_manifest.TotalSizeBytes();

  // Check on ThreadPool whether verified Bergamot WASM runtime already lives
  // on disk; if absent or modified, download it first before model files.
  const base::FilePath runtime_dir = GetRuntimeDir(
      base::FilePath::FromUTF8Unsafe(job.store_config.store_root_utf8));
  base::ThreadPool::PostTaskAndReplyWithResult(
      FROM_HERE, {base::MayBlock(), base::TaskPriority::USER_VISIBLE},
      base::BindOnce(&HasVerifiedRuntimeOnDisk, runtime_dir,
                     job.verified_runtime),
      base::BindOnce(
          [](base::WeakPtr<PackDownloader> self, bool runtime_ready) {
            if (!self || !self->active_job_.has_value()) {
              return;
            }
            PendingJob& active = *self->active_job_;
            active.download_runtime_first =
                !runtime_ready && !active.verified_runtime.files.empty();
            if (active.download_runtime_first) {
              for (const ModelFileSpec& f : active.verified_runtime.files) {
                active.total_expected_bytes += f.size_bytes;
              }
            }
            active.current_file_index = 0;
            active.bytes_completed_before_file = 0;
            self->StartNextRuntimeOrModelFile();
          },
          weak_factory_.GetWeakPtr()));
}

void PackDownloader::StartNextRuntimeOrModelFile() {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (!active_job_.has_value()) {
    return;
  }
  PendingJob& job = *active_job_;
  const GURL feed = GetPacksFeedUrl();
  if (!feed.is_valid()) {
    CompleteActiveJobWithError(StoreError::kInvalidDownloadUrl);
    return;
  }

  if (job.download_runtime_first) {
    if (job.current_file_index >= job.verified_runtime.files.size()) {
      const base::FilePath runtime_dir = GetRuntimeDir(
          base::FilePath::FromUTF8Unsafe(job.store_config.store_root_utf8));
      base::ThreadPool::PostTaskAndReplyWithResult(
          FROM_HERE, {base::MayBlock(), base::TaskPriority::USER_VISIBLE},
          base::BindOnce(&InstallRuntimeFilesOnDisk, runtime_dir,
                         job.verified_runtime,
                         std::move(job.runtime_payloads)),
          base::BindOnce(&PackDownloader::OnRuntimeFilesInstalled,
                         weak_factory_.GetWeakPtr()));
      return;
    }
    const ModelFileSpec& spec =
        job.verified_runtime.files[job.current_file_index];
    const GURL asset_url = feed.Resolve(spec.relative_path);
    if (!IsHostAllowedForPacks(feed, asset_url)) {
      CompleteActiveJobWithError(StoreError::kInvalidDownloadUrl);
      return;
    }
    active_loader_ = CreateHardenedLoader(asset_url);
    AttachRedirectGuard(active_loader_.get(), feed);
    active_loader_->SetOnDownloadProgressCallback(base::BindRepeating(
        &PackDownloader::OnFileDownloadProgress, weak_factory_.GetWeakPtr()));
    active_loader_->DownloadToString(
        url_loader_factory_.get(),
        base::BindOnce(&PackDownloader::OnRuntimeFileDownloaded,
                       weak_factory_.GetWeakPtr()),
        static_cast<size_t>(std::min(spec.size_bytes, kMaxModelFileBytes)));
    return;
  }

  if (job.current_file_index >= job.verified_manifest.files.size()) {
    const int64_t now_sec =
        (base::Time::Now() - base::Time::UnixEpoch()).InSeconds();
    base::ThreadPool::PostTaskAndReplyWithResult(
        FROM_HERE, {base::MayBlock(), base::TaskPriority::USER_VISIBLE},
        base::BindOnce(
            [](ModelStoreConfig store_config, ModelManifest manifest,
               std::vector<ModelFilePayload> payloads,
               int64_t now_epoch_sec) -> ModelInstallTaskResult {
              ModelInstallTaskResult outcome;
              if (store_config.store_root_utf8.empty()) {
                outcome.install = InstallResult{StoreError::kInvalidConfig, {}};
                return outcome;
              }
              auto local_store =
                  std::make_unique<ModelStore>(std::move(store_config));
              const StoreError load_err = local_store->LoadIndexFromDisk();
              if (load_err != StoreError::kOk) {
                outcome.install = InstallResult{load_err, {}};
                return outcome;
              }
              outcome.install = local_store->InstallModelFiles(
                  manifest, payloads, now_epoch_sec);
              if (outcome.install.ok()) {
                outcome.updated_store = std::move(local_store);
              }
              return outcome;
            },
            job.store_config, job.verified_manifest,
            std::move(job.model_payloads), now_sec),
        base::BindOnce(&PackDownloader::OnModelFilesInstalled,
                       weak_factory_.GetWeakPtr()));
    return;
  }

  const ModelFileSpec& spec =
      job.verified_manifest.files[job.current_file_index];
  const GURL asset_url = feed.Resolve(spec.relative_path);
  if (!IsHostAllowedForPacks(feed, asset_url)) {
    CompleteActiveJobWithError(StoreError::kInvalidDownloadUrl);
    return;
  }
  active_loader_ = CreateHardenedLoader(asset_url);
  AttachRedirectGuard(active_loader_.get(), feed);
  active_loader_->SetOnDownloadProgressCallback(base::BindRepeating(
      &PackDownloader::OnFileDownloadProgress, weak_factory_.GetWeakPtr()));
  active_loader_->DownloadToString(
      url_loader_factory_.get(),
      base::BindOnce(&PackDownloader::OnModelFileDownloaded,
                     weak_factory_.GetWeakPtr()),
      static_cast<size_t>(std::min(spec.size_bytes, kMaxModelFileBytes)));
}

void PackDownloader::OnFileDownloadProgress(uint64_t current) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (!active_job_.has_value() || !active_job_->progress_cb) {
    return;
  }
  PendingJob& job = *active_job_;
  const uint64_t total_received = job.bytes_completed_before_file + current;
  job.progress_cb.Run(job.verified_manifest.pair_id, total_received,
                      job.total_expected_bytes);
}

void PackDownloader::OnRuntimeFileDownloaded(std::optional<std::string> body) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  active_loader_.reset();
  if (!active_job_.has_value()) {
    return;
  }
  PendingJob& job = *active_job_;
  if (!body) {
    CompleteActiveJobWithError(StoreError::kDownloadFailed);
    return;
  }
  const ModelFileSpec& spec =
      job.verified_runtime.files[job.current_file_index];
  if (static_cast<uint64_t>(body->size()) != spec.size_bytes) {
    CompleteActiveJobWithError(StoreError::kSizeMismatch);
    return;
  }
  const auto span = base::as_byte_span(*body);
  if (!VerifySha256Hex(std::span<const uint8_t>(span.data(), span.size()),
                       spec.sha256_hex)) {
    CompleteActiveJobWithError(StoreError::kChecksumMismatch);
    return;
  }

  ModelFilePayload payload;
  payload.relative_path = spec.relative_path;
  payload.bytes.assign(span.begin(), span.end());
  job.runtime_payloads.push_back(std::move(payload));
  job.bytes_completed_before_file += spec.size_bytes;
  ++job.current_file_index;
  if (job.progress_cb) {
    job.progress_cb.Run(job.verified_manifest.pair_id,
                        job.bytes_completed_before_file,
                        job.total_expected_bytes);
  }
  StartNextRuntimeOrModelFile();
}

void PackDownloader::OnRuntimeFilesInstalled(bool ok) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (!active_job_.has_value()) {
    return;
  }
  if (!ok) {
    CompleteActiveJobWithError(StoreError::kChecksumMismatch);
    return;
  }
  active_job_->download_runtime_first = false;
  active_job_->current_file_index = 0;
  StartNextRuntimeOrModelFile();
}

void PackDownloader::OnModelFileDownloaded(std::optional<std::string> body) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  active_loader_.reset();
  if (!active_job_.has_value()) {
    return;
  }
  PendingJob& job = *active_job_;
  if (!body) {
    CompleteActiveJobWithError(StoreError::kDownloadFailed);
    return;
  }
  const ModelFileSpec& spec =
      job.verified_manifest.files[job.current_file_index];
  if (static_cast<uint64_t>(body->size()) != spec.size_bytes) {
    CompleteActiveJobWithError(StoreError::kSizeMismatch);
    return;
  }
  const auto span = base::as_byte_span(*body);
  if (!VerifySha256Hex(std::span<const uint8_t>(span.data(), span.size()),
                       spec.sha256_hex)) {
    CompleteActiveJobWithError(StoreError::kChecksumMismatch);
    return;
  }

  ModelFilePayload payload;
  payload.relative_path = spec.relative_path;
  payload.bytes.assign(span.begin(), span.end());
  job.model_payloads.push_back(std::move(payload));
  job.bytes_completed_before_file += spec.size_bytes;
  ++job.current_file_index;
  if (job.progress_cb) {
    job.progress_cb.Run(job.verified_manifest.pair_id,
                        job.bytes_completed_before_file,
                        job.total_expected_bytes);
  }
  StartNextRuntimeOrModelFile();
}

void PackDownloader::OnModelFilesInstalled(ModelInstallTaskResult result) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (!active_job_.has_value()) {
    return;
  }
  PendingJob job = std::move(*active_job_);
  active_job_.reset();
  if (job.kind == PendingJob::Kind::kModelPack && job.model_done_cb) {
    std::move(job.model_done_cb)
        .Run(result.install.error, std::move(result.updated_store));
  }
  FinishActiveJob();
}

void PackDownloader::StartSpellcheckFileDownload() {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (!active_job_.has_value()) {
    return;
  }
  const GURL feed = GetPacksFeedUrl();
  const SpellcheckPackSpec& spec = active_job_->verified_spellcheck;
  const GURL asset_url = feed.Resolve(spec.file_name);
  if (!feed.is_valid() || !IsHostAllowedForPacks(feed, asset_url)) {
    CompleteActiveJobWithError(StoreError::kInvalidDownloadUrl);
    return;
  }
  active_loader_ = CreateHardenedLoader(asset_url);
  AttachRedirectGuard(active_loader_.get(), feed);
  active_loader_->DownloadToString(
      url_loader_factory_.get(),
      base::BindOnce(&PackDownloader::OnSpellcheckFileDownloaded,
                     weak_factory_.GetWeakPtr()),
      static_cast<size_t>(std::min<uint64_t>(spec.size_bytes, kMaxBdicBytes)));
}

void PackDownloader::OnSpellcheckFileDownloaded(
    std::optional<std::string> body) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  active_loader_.reset();
  if (!active_job_.has_value()) {
    return;
  }
  PendingJob job = std::move(*active_job_);
  active_job_.reset();

  if (!body) {
    if (job.spellcheck_done_cb) {
      std::move(job.spellcheck_done_cb)
          .Run(StoreError::kDownloadFailed, job.verified_spellcheck, {});
    }
    FinishActiveJob();
    return;
  }
  if (static_cast<uint64_t>(body->size()) !=
      job.verified_spellcheck.size_bytes) {
    if (job.spellcheck_done_cb) {
      std::move(job.spellcheck_done_cb)
          .Run(StoreError::kSizeMismatch, job.verified_spellcheck, {});
    }
    FinishActiveJob();
    return;
  }
  const auto span = base::as_byte_span(*body);
  if (!VerifySha256Hex(std::span<const uint8_t>(span.data(), span.size()),
                       job.verified_spellcheck.sha256_hex)) {
    if (job.spellcheck_done_cb) {
      std::move(job.spellcheck_done_cb)
          .Run(StoreError::kChecksumMismatch, job.verified_spellcheck, {});
    }
    FinishActiveJob();
    return;
  }

  std::vector<uint8_t> verified_bytes(span.begin(), span.end());
  if (job.spellcheck_done_cb) {
    std::move(job.spellcheck_done_cb)
        .Run(StoreError::kOk, std::move(job.verified_spellcheck),
             std::move(verified_bytes));
  }
  FinishActiveJob();
}

std::unique_ptr<network::SimpleURLLoader> PackDownloader::CreateHardenedLoader(
    const GURL& url) {
  net::NetworkTrafficAnnotationTag annotation =
      net::DefineNetworkTrafficAnnotation("boring_translate_packs", R"(
        semantics {
          sender: "boring opt-in language packs"
          description:
            "Downloads ECDSA-signed on-device translation models and Hunspell "
            "spellcheck dictionary packs strictly after explicit user click."
          trigger:
            "User explicitly clicks Translate or Install dictionary."
          data:
            "No user data, no page text, no cookies, and no referrer."
          destination: OTHER
          destination_other: "The project's signed GitHub Release packs tag."
        }
        policy {
          cookies_allowed: NO
          setting:
            "Strictly opt-in on explicit user click; zero background traffic."
          policy_exception_justification: "Not implemented yet."
        })");

  auto request = std::make_unique<network::ResourceRequest>();
  request->url = url;
  request->method = "GET";
  request->credentials_mode = network::mojom::CredentialsMode::kOmit;
  request->load_flags = net::LOAD_DISABLE_CACHE;
  request->referrer_policy = net::ReferrerPolicy::NO_REFERRER;
  return network::SimpleURLLoader::Create(std::move(request), annotation);
}

void PackDownloader::AttachRedirectGuard(network::SimpleURLLoader* loader,
                                         const GURL& feed_url) {
  loader->SetOnRedirectCallback(base::BindRepeating(
      [](base::WeakPtr<PackDownloader> self, GURL feed,
         const GURL& url_before_redirect,
         const net::RedirectInfo& redirect_info,
         const network::mojom::URLResponseHead& response_head,
         std::vector<std::string>* removed_headers) {
        if (!self || IsAllowedPackRedirect(feed, redirect_info.new_url)) {
          return;
        }
        self->active_loader_.reset();
        self->CompleteActiveJobWithError(StoreError::kInvalidDownloadUrl);
      },
      weak_factory_.GetWeakPtr(), feed_url));
}

void PackDownloader::CompleteActiveJobWithError(StoreError error) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  active_loader_.reset();
  if (!active_job_.has_value()) {
    return;
  }
  PendingJob job = std::move(*active_job_);
  active_job_.reset();
  if (job.kind == PendingJob::Kind::kModelPack && job.model_done_cb) {
    std::move(job.model_done_cb).Run(error, nullptr);
  } else if (job.kind == PendingJob::Kind::kSpellcheckPack &&
             job.spellcheck_done_cb) {
    std::move(job.spellcheck_done_cb).Run(error, job.verified_spellcheck, {});
  }
  FinishActiveJob();
}

void PackDownloader::FinishActiveJob() {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (!queue_.empty()) {
    StartNextJob();
  }
}

}  // namespace boring::translate
