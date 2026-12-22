// Copyright 2026 boring. BSD style license.

#include "components/boring/sync/self_host_sync_client.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "base/base64.h"
#include "base/containers/span.h"
#include "base/files/file_util.h"
#include "base/functional/bind.h"
#include "base/task/thread_pool.h"
#include "base/threading/scoped_blocking_call.h"
#include "base/time/time.h"
#include "build/build_config.h"
#include "components/boring/core/boring_prefs.h"
#include "components/boring/folder_copy/folder_sync_crypto.h"
#include "components/boring/folder_copy/folder_sync_merge.h"
#include "components/boring/folder_copy/folder_sync_service.h"
#include "components/prefs/pref_service.h"
#include "components/user_prefs/user_prefs.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/storage_partition.h"
#include "net/base/load_flags.h"
#include "net/http/http_request_headers.h"
#include "net/http/http_response_headers.h"
#include "net/traffic_annotation/network_traffic_annotation.h"
#include "net/url_request/referrer_policy.h"
#include "services/network/public/cpp/resource_request.h"
#include "services/network/public/cpp/shared_url_loader_factory.h"
#include "services/network/public/cpp/simple_url_loader.h"
#include "services/network/public/mojom/fetch_api.mojom.h"
#include "services/network/public/mojom/url_response_head.mojom.h"
#include "third_party/boringssl/src/include/openssl/mem.h"
#include "url/gurl.h"

#if BUILDFLAG(IS_WIN)
#include <windows.h>

#include <wincrypt.h>
#endif

namespace boring::sync {

namespace {

constexpr base::TimeDelta kSelfHostSyncTimeout = base::Seconds(20);
constexpr char kOctetStreamContentType[] = "application/octet-stream";

void CleanseString(std::string* s) {
  if (!s) {
    return;
  }
  if (!s->empty()) {
    OPENSSL_cleanse(s->data(), s->size());
  }
  s->clear();
  s->shrink_to_fit();
}

void CleanseBytes(std::vector<uint8_t>* buf) {
  if (!buf) {
    return;
  }
  if (!buf->empty()) {
    OPENSSL_cleanse(buf->data(), buf->size());
  }
  buf->clear();
  buf->shrink_to_fit();
}

#if BUILDFLAG(IS_WIN)
bool ProtectTokenWithDpapi(std::string_view plaintext,
                           std::vector<uint8_t>* encrypted_out) {
  if (!encrypted_out || plaintext.empty()) {
    return false;
  }
  DATA_BLOB in = {};
  in.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(plaintext.data()));
  in.cbData = static_cast<DWORD>(plaintext.size());

  DATA_BLOB out = {};
  if (!::CryptProtectData(&in, L"boring self-host sync token",
                          /*pOptionalEntropy=*/nullptr,
                          /*pvReserved=*/nullptr,
                          /*pPromptStruct=*/nullptr, CRYPTPROTECT_UI_FORBIDDEN,
                          &out)) {
    return false;
  }
  encrypted_out->assign(out.pbData, out.pbData + out.cbData);
  ::LocalFree(out.pbData);
  return !encrypted_out->empty() &&
         encrypted_out->size() <= kMaxDpapiTokenFileBytes;
}

bool UnprotectTokenWithDpapi(std::span<const uint8_t> ciphertext,
                             ScopedSyncSecret* plaintext_out) {
  if (!plaintext_out || ciphertext.empty() ||
      ciphertext.size() > kMaxDpapiTokenFileBytes) {
    return false;
  }
  DATA_BLOB in = {};
  in.pbData = const_cast<BYTE*>(ciphertext.data());
  in.cbData = static_cast<DWORD>(ciphertext.size());

  DATA_BLOB plain = {};
  if (!::CryptUnprotectData(&in, /*ppszDataDescr=*/nullptr,
                            /*pOptionalEntropy=*/nullptr,
                            /*pvReserved=*/nullptr,
                            /*pPromptStruct=*/nullptr,
                            CRYPTPROTECT_UI_FORBIDDEN, &plain)) {
    return false;
  }
  plaintext_out->mutable_value().assign(reinterpret_cast<char*>(plain.pbData),
                                        plain.cbData);
  ::SecureZeroMemory(plain.pbData, plain.cbData);
  ::LocalFree(plain.pbData);
  return true;
}
#else
bool ProtectTokenWithDpapi(std::string_view plaintext,
                           std::vector<uint8_t>* encrypted_out) {
  // Refuse to save a bearer token without OS-backed encryption.
  return false;
}

bool UnprotectTokenWithDpapi(std::span<const uint8_t> ciphertext,
                             ScopedSyncSecret* plaintext_out) {
  return false;
}
#endif

int ExtractHttpStatus(const network::SimpleURLLoader* loader) {
  if (!loader || !loader->ResponseInfo() || !loader->ResponseInfo()->headers) {
    return 0;
  }
  return loader->ResponseInfo()->headers->response_code();
}

net::NetworkTrafficAnnotationTag SelfHostSyncAnnotation() {
  return net::DefineNetworkTrafficAnnotation("boring_self_host_sync", R"(
      semantics {
        sender: "Boring Browser self-hosted sync client"
        description:
          "On explicit user click only, probes readiness (/healthz) or pushes "
          "and pulls an end-to-end encrypted BSYNC01 vault against a "
          "user-configured self-hosted sync server (/v1/command/)."
        trigger:
          "User explicitly clicks Test connection, Push encrypted vault, or "
          "Pull encrypted vault in Settings after entering their own server "
          "address and bearer token."
        data:
          "For /healthz: no body and no credentials. For /v1/command/: the "
          "user-configured Authorization Bearer token and an AEAD-encrypted "
          "BSYNC01 vault envelope. No cookies, no referrer, no Google traffic."
        destination: OTHER
        destination_other:
          "The self-hosted sync server address explicitly configured by the "
          "user."
      }
      policy {
        cookies_allowed: NO
        setting:
          "Off by default. Requires explicit server configuration and user "
          "click in Settings; disabled in private windows."
        policy_exception_justification:
          "Strictly opt-in on explicit user click; zero unsolicited requests."
      })");
}

std::unique_ptr<network::ResourceRequest> BuildBaseRequest(
    const GURL& url,
    const char* method) {
  auto request = std::make_unique<network::ResourceRequest>();
  request->url = url;
  request->method = method;
  request->credentials_mode = network::mojom::CredentialsMode::kOmit;
  request->referrer_policy = net::ReferrerPolicy::NO_REFERRER;
  request->load_flags = net::LOAD_DISABLE_CACHE;
  request->redirect_mode = network::mojom::RedirectMode::kError;
  return request;
}

void RecordLastStatusPref(content::BrowserContext* context,
                          std::string_view message) {
  if (!context || context->IsOffTheRecord() ||
      !user_prefs::UserPrefs::IsInitialized(context)) {
    return;
  }
  PrefService* prefs = user_prefs::UserPrefs::Get(context);
  if (prefs && prefs->FindPreference(prefs::kBoringSelfHostSyncLastStatus)) {
    prefs->SetString(prefs::kBoringSelfHostSyncLastStatus,
                     std::string(message));
  }
}

}  // namespace

ScopedSyncSecret::ScopedSyncSecret(std::string_view value) : value_(value) {}

ScopedSyncSecret::ScopedSyncSecret(ScopedSyncSecret&& other) noexcept
    : value_(std::move(other.value_)) {
  other.Scrub();
}

ScopedSyncSecret& ScopedSyncSecret::operator=(
    ScopedSyncSecret&& other) noexcept {
  if (this != &other) {
    Scrub();
    value_ = std::move(other.value_);
    other.Scrub();
  }
  return *this;
}

ScopedSyncSecret::~ScopedSyncSecret() {
  Scrub();
}

void ScopedSyncSecret::Scrub() {
  CleanseString(&value_);
}

base::FilePath GetBearerTokenFilePath(const base::FilePath& profile_dir) {
  if (profile_dir.empty()) {
    return base::FilePath();
  }
  return profile_dir.Append(kSelfHostSyncTokenFileName);
}

bool SaveBearerTokenDpapi(const base::FilePath& profile_dir,
                          std::string_view token,
                          std::string* error_out) {
  base::ScopedBlockingCall scoped_blocking_call(FROM_HERE,
                                                base::BlockingType::MAY_BLOCK);
  if (profile_dir.empty()) {
    if (error_out) {
      *error_out = "Profile directory is unavailable.";
    }
    return false;
  }
  const TokenValidationResult check = ValidateBearerToken(token);
  if (!check.valid) {
    if (error_out) {
      *error_out = check.error;
    }
    return false;
  }

  std::vector<uint8_t> encrypted;
  if (!ProtectTokenWithDpapi(token, &encrypted)) {
    if (error_out) {
      *error_out =
          "Could not protect the bearer token with Windows DPAPI encryption.";
    }
    return false;
  }

  const base::FilePath token_path = GetBearerTokenFilePath(profile_dir);
  const bool wrote =
      folder_copy::WriteEncryptedFileAtomically(token_path, encrypted);
  CleanseBytes(&encrypted);
  if (!wrote) {
    if (error_out) {
      *error_out = "Could not write the encrypted bearer token file.";
    }
    return false;
  }
  return true;
}

bool LoadBearerTokenDpapi(const base::FilePath& profile_dir,
                          ScopedSyncSecret* token_out) {
  base::ScopedBlockingCall scoped_blocking_call(FROM_HERE,
                                                base::BlockingType::MAY_BLOCK);
  if (!token_out || profile_dir.empty()) {
    return false;
  }
  token_out->Scrub();
  const base::FilePath token_path = GetBearerTokenFilePath(profile_dir);
  std::string raw_encrypted;
  if (!base::ReadFileToStringWithMaxSize(token_path, &raw_encrypted,
                                         kMaxDpapiTokenFileBytes) ||
      raw_encrypted.empty()) {
    CleanseString(&raw_encrypted);
    return false;
  }
  const std::span<const uint8_t> cipher_span(
      reinterpret_cast<const uint8_t*>(raw_encrypted.data()),
      raw_encrypted.size());
  const bool ok = UnprotectTokenWithDpapi(cipher_span, token_out);
  CleanseString(&raw_encrypted);
  if (!ok || !ValidateBearerToken(token_out->value()).valid) {
    token_out->Scrub();
    return false;
  }
  return true;
}

bool ClearBearerTokenDpapi(const base::FilePath& profile_dir) {
  base::ScopedBlockingCall scoped_blocking_call(FROM_HERE,
                                                base::BlockingType::MAY_BLOCK);
  if (profile_dir.empty()) {
    return false;
  }
  const base::FilePath token_path = GetBearerTokenFilePath(profile_dir);
  if (!base::PathExists(token_path)) {
    return true;
  }
  // Overwrite small token file before deleting.
  std::optional<int64_t> size = base::GetFileSize(token_path);
  if (size && *size > 0 && *size <= static_cast<int64_t>(kMaxDpapiTokenFileBytes)) {
    std::vector<uint8_t> zeros(static_cast<size_t>(*size), 0u);
    base::WriteFile(token_path, zeros);
  }
  return base::DeleteFile(token_path);
}

bool HasBearerTokenDpapi(const base::FilePath& profile_dir) {
  base::ScopedBlockingCall scoped_blocking_call(FROM_HERE,
                                                base::BlockingType::MAY_BLOCK);
  if (profile_dir.empty()) {
    return false;
  }
  const base::FilePath token_path = GetBearerTokenFilePath(profile_dir);
  std::optional<int64_t> size = base::GetFileSize(token_path);
  return size.has_value() && *size > 0 &&
         *size <= static_cast<int64_t>(kMaxDpapiTokenFileBytes);
}

SelfHostSyncClient::SelfHostSyncClient() = default;

SelfHostSyncClient::~SelfHostSyncClient() {
  Cancel();
}

void SelfHostSyncClient::Cancel() {
  weak_factory_.InvalidateWeakPtrs();
  active_loader_.reset();
  active_context_ = nullptr;
  in_flight_ = false;
}

void SelfHostSyncClient::TestConnection(content::BrowserContext* context,
                                        std::string_view endpoint_url,
                                        bool explicit_user_click,
                                        ActionCallback callback) {
  if (!callback) {
    return;
  }
  if (!explicit_user_click || kAllowUnsolicitedSyncRequests) {
    SelfHostSyncResult res;
    res.message = "Connection tests only run when you explicitly click Test.";
    std::move(callback).Run(std::move(res));
    return;
  }
  if (!context || context->IsOffTheRecord()) {
    SelfHostSyncResult res;
    res.message = "Self-hosted sync is not available in private windows.";
    std::move(callback).Run(std::move(res));
    return;
  }
  if (in_flight_) {
    SelfHostSyncResult res;
    res.message = "A self-hosted sync request is already in progress.";
    std::move(callback).Run(std::move(res));
    return;
  }

  const EndpointValidationResult url_check =
      ValidateSelfHostSyncUrl(endpoint_url);
  if (!url_check.valid) {
    SelfHostSyncResult res;
    res.message = url_check.error;
    FinishAndRecordStatus(context, std::move(res), std::move(callback));
    return;
  }

  const GURL healthz_url(url_check.healthz_url);
  if (!healthz_url.is_valid()) {
    SelfHostSyncResult res;
    res.message = "Invalid self-hosted sync server address.";
    FinishAndRecordStatus(context, std::move(res), std::move(callback));
    return;
  }

  content::StoragePartition* partition = context->GetDefaultStoragePartition();
  scoped_refptr<network::SharedURLLoaderFactory> factory =
      partition ? partition->GetURLLoaderFactoryForBrowserProcess() : nullptr;
  if (!factory) {
    SelfHostSyncResult res;
    res.message = "Network service is unavailable right now.";
    FinishAndRecordStatus(context, std::move(res), std::move(callback));
    return;
  }

  in_flight_ = true;
  active_context_ = context;
  auto request = BuildBaseRequest(healthz_url, "GET");
  active_loader_ =
      network::SimpleURLLoader::Create(std::move(request), SelfHostSyncAnnotation());
  active_loader_->SetTimeoutDuration(kSelfHostSyncTimeout);
  active_loader_->SetAllowHttpErrorResults(true);
  active_loader_->DownloadToString(
      factory.get(),
      base::BindOnce(&SelfHostSyncClient::OnHealthzResponse,
                     weak_factory_.GetWeakPtr(), std::move(callback)),
      kMaxHealthzResponseBytes);
}

void SelfHostSyncClient::OnHealthzResponse(
    ActionCallback callback,
    std::optional<std::string> response_body) {
  content::BrowserContext* context = active_context_;
  active_context_ = nullptr;
  const int http_status = ExtractHttpStatus(active_loader_.get());
  active_loader_.reset();
  in_flight_ = false;

  SelfHostSyncResult res;
  res.http_status = http_status;
  if (response_body && ParseHealthzResponse(http_status, *response_body)) {
    res.ok = true;
    res.message = "Server is reachable and healthy (/healthz returned ok).";
  } else if (http_status == 503) {
    res.message = "Server reported storage unavailable (HTTP 503).";
  } else if (http_status > 0) {
    res.message = "Unexpected health check response (HTTP " +
                  std::to_string(http_status) + ").";
  } else {
    res.message =
        "Could not reach your sync server. Check the address and TLS "
        "certificate.";
  }

  FinishAndRecordStatus(context, std::move(res), std::move(callback));
}

// static
SelfHostSyncClient::PreparedPush SelfHostSyncClient::PreparePushOnWorker(
    const base::FilePath& profile_dir,
    const base::FilePath& folder_sync_dir,
    std::string custom_rules,
    std::string store_birthday,
    ScopedSyncSecret passphrase,
    int64_t now_ms) {
  base::ScopedBlockingCall scoped_blocking_call(FROM_HERE,
                                                base::BlockingType::MAY_BLOCK);
  PreparedPush out;
  if (!LoadBearerTokenDpapi(profile_dir, &out.token)) {
    out.error = "Save a bearer token (16+ characters) before pushing a vault.";
    return out;
  }

  // Build local SyncSnapshot from profile-local FolderSyncEngine state (if
  // present) or current non-secret custom rules, then encrypt with BSYNC01.
  folder_copy::FolderSyncEngine engine;
  const base::FilePath local_state_path =
      profile_dir.AppendASCII(folder_copy::kSyncLocalStateFileName);
  engine.LoadLocalState(local_state_path.AsUTF8Unsafe());
  if (!custom_rules.empty() && engine.local_document().custom_rules.empty()) {
    engine.UpsertCustomRule("custom_rules", custom_rules);
  }
  const folder_copy::SyncDocument& doc = engine.local_document();
  out.bookmarks_count = doc.bookmarks.size();
  out.settings_count = doc.settings.size();
  out.rules_count = doc.custom_rules.size();

  // If a local BYO-folder vault already exists and decrypts cleanly with the
  // same passphrase, prefer its fresh encrypted envelope; otherwise encrypt
  // the current local SyncDocument directly using BSYNC01.
  std::vector<uint8_t> envelope;
  if (!folder_sync_dir.empty()) {
    const base::FilePath existing_vault =
        folder_sync_dir.AppendASCII(folder_copy::kSyncVaultFileName);
    std::vector<uint8_t> disk_bytes;
    if (folder_copy::ReadFileBoundedUtf8(existing_vault.AsUTF8Unsafe(),
                                         kMaxSelfHostRequestBytes,
                                         &disk_bytes) &&
        folder_copy::ParseEnvelopeHeader(disk_bytes).has_value()) {
      folder_copy::DecryptResult verify = folder_copy::DecryptSnapshot(
          disk_bytes, passphrase.value(), folder_copy::kSyncVaultContextAad);
      if (verify.ok()) {
        const folder_copy::ParseResult parsed =
            folder_copy::ParseSnapshot(verify.plaintext);
        if (parsed.ok()) {
          out.bookmarks_count =
              folder_copy::CountLiveBookmarks(parsed.snapshot);
          out.settings_count = folder_copy::CountLiveSettings(parsed.snapshot);
          out.rules_count = folder_copy::CountLiveCustomRules(parsed.snapshot);
        }
        CleanseString(&verify.plaintext);
        envelope = std::move(disk_bytes);
      } else {
        CleanseString(&verify.plaintext);
        out.error =
            "Passphrase does not match your existing local encrypted vault.";
        out.token.Scrub();
        return out;
      }
    }
  }

  if (envelope.empty()) {
    ScopedSyncSecret snapshot_json(folder_copy::SerializeSnapshot(doc));
    folder_copy::EncryptResult enc = folder_copy::EncryptSnapshot(
        snapshot_json.value(), passphrase.value(), {},
        folder_copy::kSyncVaultContextAad);
    snapshot_json.Scrub();
    if (!enc.ok() || !folder_copy::ParseEnvelopeHeader(enc.envelope).has_value()) {
      out.error = "Could not encrypt the vault with BSYNC01.";
      out.token.Scrub();
      return out;
    }
    envelope = std::move(enc.envelope);
  }

  const std::string vault_b64 = base::Base64Encode(base::span<const uint8_t>(
      envelope.data(), envelope.size()));
  std::vector<uint8_t> wire =
      EncodeVaultCommitRequest(vault_b64, store_birthday, now_ms);
  if (wire.empty() || wire.size() > kMaxSelfHostRequestBytes) {
    out.error =
        "Encrypted vault exceeds the self-hosted sync server 4 MiB body cap.";
    out.token.Scrub();
    return out;
  }

  const base::FilePath local_vault_path =
      profile_dir.Append(kSelfHostSyncVaultFileName);
  folder_copy::WriteEncryptedFileAtomically(local_vault_path, envelope);

  out.ok = true;
  out.encrypted_vault = std::move(envelope);
  out.request_wire = std::move(wire);
  return out;
}

void SelfHostSyncClient::PushEncryptedVault(content::BrowserContext* context,
                                            std::string_view endpoint_url,
                                            ScopedSyncSecret passphrase,
                                            bool explicit_user_click,
                                            ActionCallback callback) {
  if (!callback) {
    passphrase.Scrub();
    return;
  }
  if (!explicit_user_click || kAllowUnsolicitedSyncRequests) {
    passphrase.Scrub();
    SelfHostSyncResult res;
    res.message = "Vault push only runs when you explicitly click Push.";
    std::move(callback).Run(std::move(res));
    return;
  }
  if (!context || context->IsOffTheRecord()) {
    passphrase.Scrub();
    SelfHostSyncResult res;
    res.message = "Self-hosted sync is not available in private windows.";
    std::move(callback).Run(std::move(res));
    return;
  }
  if (in_flight_) {
    passphrase.Scrub();
    SelfHostSyncResult res;
    res.message = "A self-hosted sync request is already in progress.";
    std::move(callback).Run(std::move(res));
    return;
  }
  if (passphrase.empty() ||
      passphrase.value().size() > folder_copy::kMaxPassphraseBytes) {
    passphrase.Scrub();
    SelfHostSyncResult res;
    res.message = "Enter your vault passphrase before pushing.";
    FinishAndRecordStatus(context, std::move(res), std::move(callback));
    return;
  }

  const EndpointValidationResult url_check =
      ValidateSelfHostSyncUrl(endpoint_url);
  if (!url_check.valid) {
    passphrase.Scrub();
    SelfHostSyncResult res;
    res.message = url_check.error;
    FinishAndRecordStatus(context, std::move(res), std::move(callback));
    return;
  }

  base::FilePath folder_sync_dir;
  std::string custom_rules;
  if (user_prefs::UserPrefs::IsInitialized(context)) {
    PrefService* prefs = user_prefs::UserPrefs::Get(context);
    if (prefs) {
      if (prefs->FindPreference(prefs::kBoringFolderSyncDir)) {
        folder_sync_dir = prefs->GetFilePath(prefs::kBoringFolderSyncDir);
      }
      if (prefs->FindPreference(prefs::kBoringCustomRules)) {
        custom_rules = prefs->GetString(prefs::kBoringCustomRules);
      }
    }
  }

  in_flight_ = true;
  active_context_ = context;
  const int64_t now_ms =
      base::Time::Now().InMillisecondsSinceUnixEpoch();
  base::ThreadPool::PostTaskAndReplyWithResult(
      FROM_HERE, {base::MayBlock(), base::TaskPriority::USER_VISIBLE},
      base::BindOnce(&SelfHostSyncClient::PreparePushOnWorker,
                     context->GetPath(), folder_sync_dir,
                     std::move(custom_rules), store_birthday_,
                     std::move(passphrase), now_ms),
      base::BindOnce(&SelfHostSyncClient::OnPushPrepared,
                     weak_factory_.GetWeakPtr(), url_check.command_url,
                     std::move(callback)));
}

void SelfHostSyncClient::OnPushPrepared(std::string command_url,
                                        ActionCallback callback,
                                        PreparedPush prepared) {
  content::BrowserContext* context = active_context_;
  if (!prepared.ok) {
    prepared.token.Scrub();
    active_context_ = nullptr;
    in_flight_ = false;
    SelfHostSyncResult res;
    res.message = prepared.error;
    FinishAndRecordStatus(context, std::move(res), std::move(callback));
    return;
  }

  const GURL target(command_url);
  content::StoragePartition* partition =
      context ? context->GetDefaultStoragePartition() : nullptr;
  scoped_refptr<network::SharedURLLoaderFactory> factory =
      partition ? partition->GetURLLoaderFactoryForBrowserProcess() : nullptr;
  if (!target.is_valid() || !factory) {
    prepared.token.Scrub();
    active_context_ = nullptr;
    in_flight_ = false;
    SelfHostSyncResult res;
    res.message = "Network service is unavailable right now.";
    FinishAndRecordStatus(context, std::move(res), std::move(callback));
    return;
  }

  auto request = BuildBaseRequest(target, "POST");
  ScopedSyncSecret auth_header("Bearer " + prepared.token.value());
  prepared.token.Scrub();
  request->headers.SetHeader(net::HttpRequestHeaders::kAuthorization,
                             auth_header.value());
  auth_header.Scrub();

  std::string body(reinterpret_cast<const char*>(prepared.request_wire.data()),
                   prepared.request_wire.size());
  active_loader_ =
      network::SimpleURLLoader::Create(std::move(request), SelfHostSyncAnnotation());
  active_loader_->SetTimeoutDuration(kSelfHostSyncTimeout);
  active_loader_->SetAllowHttpErrorResults(true);
  active_loader_->AttachStringForUpload(std::move(body),
                                        kOctetStreamContentType);
  active_loader_->DownloadToString(
      factory.get(),
      base::BindOnce(&SelfHostSyncClient::OnPushResponse,
                     weak_factory_.GetWeakPtr(), prepared.bookmarks_count,
                     prepared.settings_count, prepared.rules_count,
                     std::move(callback)),
      kMaxSelfHostResponseBytes);
}

void SelfHostSyncClient::OnPushResponse(
    size_t bookmarks_count,
    size_t settings_count,
    size_t rules_count,
    ActionCallback callback,
    std::optional<std::string> response_body) {
  content::BrowserContext* context = active_context_;
  active_context_ = nullptr;
  const int http_status = ExtractHttpStatus(active_loader_.get());
  active_loader_.reset();
  in_flight_ = false;

  SelfHostSyncResult res;
  res.http_status = http_status;
  if (http_status == 401) {
    res.message =
        "Server rejected the bearer token (HTTP 401). Check your token.";
  } else if (http_status == 413) {
    res.message = "Encrypted vault exceeds the server request size limit.";
  } else if (http_status == 429) {
    res.message = "Server rate limit reached (HTTP 429). Try again shortly.";
  } else if (http_status != 200 || !response_body) {
    res.message = http_status > 0
                      ? "Push failed with HTTP " + std::to_string(http_status) +
                            "."
                      : "Could not reach your self-hosted sync server.";
  } else {
    const DecodedSyncResponse parsed = DecodeVaultSyncResponse(
        std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(response_body->data()),
            response_body->size()));
    if (parsed.birthday_mismatch) {
      store_birthday_.clear();
      res.message =
          "Sync chain was reset on the server. Click Push again to re-seed.";
    } else if (parsed.ok && parsed.commit_success) {
      if (!parsed.store_birthday.empty()) {
        store_birthday_ = parsed.store_birthday;
      }
      res.ok = true;
      res.remote_version = parsed.committed_version;
      res.bookmarks_count = bookmarks_count;
      res.settings_count = settings_count;
      res.rules_count = rules_count;
      res.message = "Pushed encrypted vault (version " +
                    std::to_string(parsed.committed_version) + ").";
    } else {
      res.message = parsed.error_message.empty()
                        ? "Server rejected the encrypted vault commit."
                        : parsed.error_message;
    }
  }

  FinishAndRecordStatus(context, std::move(res), std::move(callback));
}

// static
SelfHostSyncClient::PreparedPull SelfHostSyncClient::PreparePullOnWorker(
    const base::FilePath& profile_dir,
    std::string store_birthday) {
  base::ScopedBlockingCall scoped_blocking_call(FROM_HERE,
                                                base::BlockingType::MAY_BLOCK);
  PreparedPull out;
  if (!LoadBearerTokenDpapi(profile_dir, &out.token)) {
    out.error = "Save a bearer token (16+ characters) before pulling a vault.";
    return out;
  }
  out.request_wire = EncodeVaultGetUpdatesRequest(store_birthday);
  out.ok = !out.request_wire.empty();
  if (!out.ok) {
    out.error = "Could not encode sync pull request.";
    out.token.Scrub();
  }
  return out;
}

void SelfHostSyncClient::PullEncryptedVault(content::BrowserContext* context,
                                            std::string_view endpoint_url,
                                            ScopedSyncSecret passphrase,
                                            bool explicit_user_click,
                                            ActionCallback callback) {
  if (!callback) {
    passphrase.Scrub();
    return;
  }
  if (!explicit_user_click || kAllowUnsolicitedSyncRequests) {
    passphrase.Scrub();
    SelfHostSyncResult res;
    res.message = "Vault pull only runs when you explicitly click Pull.";
    std::move(callback).Run(std::move(res));
    return;
  }
  if (!context || context->IsOffTheRecord()) {
    passphrase.Scrub();
    SelfHostSyncResult res;
    res.message = "Self-hosted sync is not available in private windows.";
    std::move(callback).Run(std::move(res));
    return;
  }
  if (in_flight_) {
    passphrase.Scrub();
    SelfHostSyncResult res;
    res.message = "A self-hosted sync request is already in progress.";
    std::move(callback).Run(std::move(res));
    return;
  }
  if (passphrase.empty() ||
      passphrase.value().size() > folder_copy::kMaxPassphraseBytes) {
    passphrase.Scrub();
    SelfHostSyncResult res;
    res.message = "Enter your vault passphrase before pulling.";
    FinishAndRecordStatus(context, std::move(res), std::move(callback));
    return;
  }

  const EndpointValidationResult url_check =
      ValidateSelfHostSyncUrl(endpoint_url);
  if (!url_check.valid) {
    passphrase.Scrub();
    SelfHostSyncResult res;
    res.message = url_check.error;
    FinishAndRecordStatus(context, std::move(res), std::move(callback));
    return;
  }

  in_flight_ = true;
  active_context_ = context;
  base::ThreadPool::PostTaskAndReplyWithResult(
      FROM_HERE, {base::MayBlock(), base::TaskPriority::USER_VISIBLE},
      base::BindOnce(&SelfHostSyncClient::PreparePullOnWorker,
                     context->GetPath(), store_birthday_),
      base::BindOnce(&SelfHostSyncClient::OnPullPrepared,
                     weak_factory_.GetWeakPtr(), url_check.command_url,
                     std::move(passphrase), std::move(callback)));
}

void SelfHostSyncClient::OnPullPrepared(std::string command_url,
                                        ScopedSyncSecret passphrase,
                                        ActionCallback callback,
                                        PreparedPull prepared) {
  content::BrowserContext* context = active_context_;
  if (!prepared.ok) {
    prepared.token.Scrub();
    passphrase.Scrub();
    active_context_ = nullptr;
    in_flight_ = false;
    SelfHostSyncResult res;
    res.message = prepared.error;
    FinishAndRecordStatus(context, std::move(res), std::move(callback));
    return;
  }

  const GURL target(command_url);
  content::StoragePartition* partition =
      context ? context->GetDefaultStoragePartition() : nullptr;
  scoped_refptr<network::SharedURLLoaderFactory> factory =
      partition ? partition->GetURLLoaderFactoryForBrowserProcess() : nullptr;
  if (!target.is_valid() || !factory) {
    prepared.token.Scrub();
    passphrase.Scrub();
    active_context_ = nullptr;
    in_flight_ = false;
    SelfHostSyncResult res;
    res.message = "Network service is unavailable right now.";
    FinishAndRecordStatus(context, std::move(res), std::move(callback));
    return;
  }

  auto request = BuildBaseRequest(target, "POST");
  ScopedSyncSecret auth_header("Bearer " + prepared.token.value());
  prepared.token.Scrub();
  request->headers.SetHeader(net::HttpRequestHeaders::kAuthorization,
                             auth_header.value());
  auth_header.Scrub();

  std::string body(reinterpret_cast<const char*>(prepared.request_wire.data()),
                   prepared.request_wire.size());
  active_loader_ =
      network::SimpleURLLoader::Create(std::move(request), SelfHostSyncAnnotation());
  active_loader_->SetTimeoutDuration(kSelfHostSyncTimeout);
  active_loader_->SetAllowHttpErrorResults(true);
  active_loader_->AttachStringForUpload(std::move(body),
                                        kOctetStreamContentType);
  active_loader_->DownloadToString(
      factory.get(),
      base::BindOnce(&SelfHostSyncClient::OnPullResponse,
                     weak_factory_.GetWeakPtr(), std::move(passphrase),
                     std::move(callback)),
      kMaxSelfHostResponseBytes);
}

void SelfHostSyncClient::OnPullResponse(
    ScopedSyncSecret passphrase,
    ActionCallback callback,
    std::optional<std::string> response_body) {
  content::BrowserContext* context = active_context_;
  const int http_status = ExtractHttpStatus(active_loader_.get());
  active_loader_.reset();

  if (http_status != 200 || !response_body) {
    passphrase.Scrub();
    active_context_ = nullptr;
    in_flight_ = false;
    SelfHostSyncResult res;
    res.http_status = http_status;
    if (http_status == 401) {
      res.message =
          "Server rejected the bearer token (HTTP 401). Check your token.";
    } else if (http_status == 429) {
      res.message = "Server rate limit reached (HTTP 429). Try again shortly.";
    } else if (http_status > 0) {
      res.message =
          "Pull failed with HTTP " + std::to_string(http_status) + ".";
    } else {
      res.message = "Could not reach your self-hosted sync server.";
    }
    FinishAndRecordStatus(context, std::move(res), std::move(callback));
    return;
  }

  const DecodedSyncResponse parsed = DecodeVaultSyncResponse(
      std::span<const uint8_t>(
          reinterpret_cast<const uint8_t*>(response_body->data()),
          response_body->size()));
  if (parsed.birthday_mismatch) {
    store_birthday_.clear();
    passphrase.Scrub();
    active_context_ = nullptr;
    in_flight_ = false;
    SelfHostSyncResult res;
    res.http_status = http_status;
    res.message = "Sync chain was reset on the server. Click Pull again.";
    FinishAndRecordStatus(context, std::move(res), std::move(callback));
    return;
  }
  if (!parsed.ok) {
    passphrase.Scrub();
    active_context_ = nullptr;
    in_flight_ = false;
    SelfHostSyncResult res;
    res.http_status = http_status;
    res.message = parsed.error_message.empty()
                      ? "Could not parse sync server response."
                      : parsed.error_message;
    FinishAndRecordStatus(context, std::move(res), std::move(callback));
    return;
  }

  if (!parsed.store_birthday.empty()) {
    store_birthday_ = parsed.store_birthday;
  }
  if (!parsed.has_vault) {
    passphrase.Scrub();
    active_context_ = nullptr;
    in_flight_ = false;
    SelfHostSyncResult res;
    res.ok = true;
    res.http_status = http_status;
    res.message =
        "Connected to sync chain, but no encrypted vault has been pushed yet.";
    FinishAndRecordStatus(context, std::move(res), std::move(callback));
    return;
  }

  base::ThreadPool::PostTaskAndReplyWithResult(
      FROM_HERE, {base::MayBlock(), base::TaskPriority::USER_VISIBLE},
      base::BindOnce(&SelfHostSyncClient::VerifyAndStorePullOnWorker,
                     context->GetPath(), parsed.vault_blob_base64,
                     std::move(passphrase)),
      base::BindOnce(&SelfHostSyncClient::OnPullVerified,
                     weak_factory_.GetWeakPtr(), parsed.vault_version,
                     std::move(callback)));
}

// static
SelfHostSyncClient::VerifiedPullOutcome
SelfHostSyncClient::VerifyAndStorePullOnWorker(
    const base::FilePath& profile_dir,
    std::string vault_b64,
    ScopedSyncSecret passphrase) {
  base::ScopedBlockingCall scoped_blocking_call(FROM_HERE,
                                                base::BlockingType::MAY_BLOCK);
  VerifiedPullOutcome out;
  std::optional<std::vector<uint8_t>> vault_bytes =
      base::Base64Decode(vault_b64);
  if (!vault_bytes || vault_bytes->empty() ||
      !folder_copy::ParseEnvelopeHeader(*vault_bytes).has_value()) {
    out.message =
        "Remote payload is not a valid BSYNC01 encrypted vault envelope.";
    return out;
  }

  folder_copy::DecryptResult dec = folder_copy::DecryptSnapshot(
      *vault_bytes, passphrase.value(), folder_copy::kSyncVaultContextAad);
  passphrase.Scrub();
  if (!dec.ok()) {
    CleanseString(&dec.plaintext);
    out.message =
        dec.error == folder_copy::CryptoError::kAuthFailed
            ? "Wrong vault passphrase or corrupted remote vault."
            : "Could not decrypt remote vault.";
    return out;
  }

  const folder_copy::ParseResult remote_doc =
      folder_copy::ParseSnapshot(dec.plaintext);
  CleanseString(&dec.plaintext);
  if (!remote_doc.ok()) {
    out.message = "Decrypted remote vault snapshot is malformed.";
    return out;
  }

  const base::FilePath local_vault_path =
      profile_dir.Append(kSelfHostSyncVaultFileName);
  if (!folder_copy::WriteEncryptedFileAtomically(local_vault_path,
                                                 *vault_bytes)) {
    out.message = "Verified remote vault but could not save it locally.";
    return out;
  }

  out.ok = true;
  out.bookmarks_count = folder_copy::CountLiveBookmarks(remote_doc.snapshot);
  out.settings_count = folder_copy::CountLiveSettings(remote_doc.snapshot);
  out.rules_count = folder_copy::CountLiveCustomRules(remote_doc.snapshot);
  out.message = "Pulled and verified encrypted vault (" +
                std::to_string(out.bookmarks_count) + " bookmarks, " +
                std::to_string(out.settings_count) + " settings, " +
                std::to_string(out.rules_count) + " rules).";
  return out;
}

void SelfHostSyncClient::OnPullVerified(int64_t remote_version,
                                        ActionCallback callback,
                                        VerifiedPullOutcome outcome) {
  content::BrowserContext* context = active_context_;
  active_context_ = nullptr;
  in_flight_ = false;
  SelfHostSyncResult res;
  res.ok = outcome.ok;
  res.http_status = 200;
  res.remote_version = remote_version;
  res.bookmarks_count = outcome.bookmarks_count;
  res.settings_count = outcome.settings_count;
  res.rules_count = outcome.rules_count;
  res.message = std::move(outcome.message);
  FinishAndRecordStatus(context, std::move(res), std::move(callback));
}

void SelfHostSyncClient::FinishAndRecordStatus(content::BrowserContext* context,
                                               SelfHostSyncResult result,
                                               ActionCallback callback) {
  RecordLastStatusPref(context, result.message);
  if (callback) {
    std::move(callback).Run(std::move(result));
  }
}

}  // namespace boring::sync
