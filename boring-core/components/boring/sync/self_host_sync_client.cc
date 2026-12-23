// Copyright 2026 boring. BSD style license.

#include "components/boring/sync/self_host_sync_client.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "base/base64.h"
#include "base/containers/span.h"
#include "base/files/file_util.h"
#include "base/functional/bind.h"
#include "base/json/json_reader.h"
#include "base/json/json_writer.h"
#include "base/location.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/string_util.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "base/threading/scoped_blocking_call.h"
#include "base/time/time.h"
#include "base/uuid.h"
#include "base/values.h"
#include "build/build_config.h"
#include "chrome/browser/bookmarks/bookmark_model_factory.h"
#include "chrome/browser/profiles/profile.h"
#include "chrome/browser/ui/browser_window/public/browser_collection.h"
#include "chrome/browser/ui/browser_window/public/browser_window_interface.h"
#include "chrome/browser/ui/browser_window/public/profile_browser_collection.h"
#include "chrome/browser/ui/tabs/tab_strip_model.h"
#include "components/bookmarks/browser/bookmark_model.h"
#include "components/bookmarks/browser/bookmark_node.h"
#include "components/bookmarks/common/bookmark_metrics.h"
#include "components/boring/core/boring_prefs.h"
#include "components/boring/folder_copy/folder_copy_settings.h"
#include "components/boring/folder_copy/folder_sync_crypto.h"
#include "components/boring/folder_copy/folder_sync_merge.h"
#include "components/boring/folder_copy/folder_sync_service.h"
#include "components/prefs/pref_service.h"
#include "components/user_prefs/user_prefs.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/storage_partition.h"
#include "content/public/browser/web_contents.h"
#include "crypto/hash.h"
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
constexpr int kBirthdaySchemaVersion = 1;
constexpr size_t kMaxStoreBirthdayLength = 256;
constexpr size_t kMaxCustomRulesPrefBytes = 32 * 1024;
constexpr size_t kMaxFolderDepth = 16;

constexpr char kPolicyBlockedMessage[] =
    "Self-hosted sync is disabled by your organization's policy.";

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

bool HasControlChars(std::string_view s) {
  for (unsigned char c : s) {
    if (c < 0x20 || c == 0x7f) {
      return true;
    }
  }
  return false;
}

bool IsValidStoreBirthday(std::string_view birthday) {
  return !birthday.empty() && birthday.size() <= kMaxStoreBirthdayLength &&
         !HasControlChars(birthday);
}

std::string TrimRuleLine(std::string_view line) {
  return std::string(base::TrimWhitespaceASCII(line, base::TRIM_ALL));
}

std::string StableRuleId(std::string_view normalized_rule) {
  const std::array<uint8_t, crypto::hash::kSha256Size> digest =
      crypto::hash::Sha256(normalized_rule);
  const std::string hex = base::HexEncodeLower(digest);
  return "rule-" + hex.substr(0, 16);
}

std::string FolderPathForParent(const bookmarks::BookmarkNode* parent) {
  if (!parent) {
    return "other";
  }
  std::vector<std::string> segments;
  const bookmarks::BookmarkNode* cur = parent;
  std::string root_tag = "other";
  size_t guard = 0;
  while (cur && guard++ < kMaxFolderDepth + 4) {
    if (cur->type() == bookmarks::BookmarkNode::BOOKMARK_BAR) {
      root_tag = "bar";
      break;
    }
    if (cur->type() == bookmarks::BookmarkNode::OTHER_NODE) {
      root_tag = "other";
      break;
    }
    if (cur->type() == bookmarks::BookmarkNode::MOBILE) {
      root_tag = "mobile";
      break;
    }
    if (cur->is_root()) {
      break;
    }
    std::string title = base::UTF16ToUTF8(cur->GetTitle());
    std::replace(title.begin(), title.end(), '/', '-');
    if (!title.empty()) {
      segments.push_back(std::move(title));
    }
    cur = cur->parent();
  }
  std::reverse(segments.begin(), segments.end());
  std::string path = root_tag;
  for (const std::string& seg : segments) {
    path.push_back('/');
    path.append(seg);
  }
  return path;
}

const bookmarks::BookmarkNode* ResolveOrCreateFolderPath(
    bookmarks::BookmarkModel* model,
    std::string_view folder_path) {
  const bookmarks::BookmarkNode* root = model->other_node();
  size_t pos = 0;
  auto next_segment = [&]() -> std::string_view {
    while (pos < folder_path.size() && folder_path[pos] == '/') {
      ++pos;
    }
    const size_t start = pos;
    while (pos < folder_path.size() && folder_path[pos] != '/') {
      ++pos;
    }
    return folder_path.substr(start, pos - start);
  };

  const std::string_view first = next_segment();
  if (first == "bar" && model->bookmark_bar_node()) {
    root = model->bookmark_bar_node();
  } else if (first == "mobile" && model->mobile_node()) {
    root = model->mobile_node();
  } else if (first == "other" && model->other_node()) {
    root = model->other_node();
  } else {
    pos = 0;
  }

  const bookmarks::BookmarkNode* cur = root;
  size_t depth = 0;
  while (cur && pos < folder_path.size() && depth < kMaxFolderDepth) {
    const std::string_view seg = next_segment();
    if (seg.empty()) {
      continue;
    }
    const std::u16string seg16 = base::UTF8ToUTF16(seg);
    const bookmarks::BookmarkNode* found = nullptr;
    for (const auto& child : cur->children()) {
      if (child->is_folder() && child->GetTitle() == seg16) {
        found = child.get();
        break;
      }
    }
    if (!found) {
      found = model->AddFolder(cur, cur->children().size(), seg16);
    }
    cur = found;
    ++depth;
  }
  return cur;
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
          "click in Settings; disabled in private windows and under GPO deny."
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

bool IsContextBlockedByPolicy(content::BrowserContext* context) {
  if (!context || !user_prefs::UserPrefs::IsInitialized(context)) {
    return false;
  }
  return IsSelfHostSyncPolicyBlocked(user_prefs::UserPrefs::Get(context));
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

void PersistStoreBirthdayAsync(
    scoped_refptr<base::SequencedTaskRunner> state_runner,
    content::BrowserContext* context,
    std::string birthday) {
  if (!context || context->IsOffTheRecord() || context->GetPath().empty() ||
      !state_runner) {
    return;
  }
  const base::FilePath profile_dir = context->GetPath();
  if (birthday.empty()) {
    state_runner->PostTask(
        FROM_HERE,
        base::BindOnce([](base::FilePath dir) { ClearStoreBirthday(dir); },
                       profile_dir));
  } else {
    state_runner->PostTask(
        FROM_HERE,
        base::BindOnce(
            [](base::FilePath dir, std::string value) {
              SaveStoreBirthday(dir, value);
            },
            profile_dir, std::move(birthday)));
  }
}

}  // namespace

bool IsSelfHostSyncPolicyBlocked(const PrefService* prefs) {
  return prefs &&
         prefs->IsManagedPreference(prefs::kBoringSelfHostSyncEnabled) &&
         !prefs->GetBoolean(prefs::kBoringSelfHostSyncEnabled);
}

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

base::FilePath GetStoreBirthdayFilePath(const base::FilePath& profile_dir) {
  if (profile_dir.empty()) {
    return base::FilePath();
  }
  return profile_dir.Append(kSelfHostSyncBirthdayFileName);
}

std::string LoadStoreBirthday(const base::FilePath& profile_dir) {
  base::ScopedBlockingCall scoped_blocking_call(FROM_HERE,
                                                base::BlockingType::MAY_BLOCK);
  if (profile_dir.empty()) {
    return std::string();
  }
  const base::FilePath path = GetStoreBirthdayFilePath(profile_dir);
  std::string raw;
  if (!base::ReadFileToStringWithMaxSize(path, &raw,
                                         kMaxStoreBirthdayFileBytes) ||
      raw.empty()) {
    return std::string();
  }
  std::optional<base::Value> parsed =
      base::JSONReader::Read(raw, base::JSON_PARSE_RFC);
  if (!parsed || !parsed->is_dict()) {
    return std::string();
  }
  const std::string* birthday = parsed->GetDict().FindString("store_birthday");
  if (!birthday || !IsValidStoreBirthday(*birthday)) {
    return std::string();
  }
  return *birthday;
}

bool SaveStoreBirthday(const base::FilePath& profile_dir,
                       std::string_view store_birthday) {
  base::ScopedBlockingCall scoped_blocking_call(FROM_HERE,
                                                base::BlockingType::MAY_BLOCK);
  if (profile_dir.empty()) {
    return false;
  }
  if (store_birthday.empty()) {
    return ClearStoreBirthday(profile_dir);
  }
  if (!IsValidStoreBirthday(store_birthday)) {
    return false;
  }
  base::DictValue root;
  root.Set("schema_version", kBirthdaySchemaVersion);
  root.Set("store_birthday", std::string(store_birthday));
  std::optional<std::string> encoded = base::WriteJson(root);
  if (!encoded.has_value() || encoded->size() > kMaxStoreBirthdayFileBytes) {
    return false;
  }
  if (!base::CreateDirectory(profile_dir)) {
    return false;
  }
  const base::FilePath path = GetStoreBirthdayFilePath(profile_dir);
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

bool ClearStoreBirthday(const base::FilePath& profile_dir) {
  base::ScopedBlockingCall scoped_blocking_call(FROM_HERE,
                                                base::BlockingType::MAY_BLOCK);
  if (profile_dir.empty()) {
    return false;
  }
  const base::FilePath path = GetStoreBirthdayFilePath(profile_dir);
  if (!base::PathExists(path)) {
    return true;
  }
  return base::DeleteFile(path);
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
  if (size && *size > 0 &&
      *size <= static_cast<int64_t>(kMaxDpapiTokenFileBytes)) {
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
  if (scheduler_) {
    scheduler_->Disable();
  }
  auto_sync_context_ = nullptr;
  auto_sync_endpoint_url_.clear();
  auto_sync_passphrase_.Scrub();
  weak_factory_.InvalidateWeakPtrs();
  active_loader_.reset();
  active_context_ = nullptr;
  in_flight_ = false;
}

AutoSyncStatus SelfHostSyncClient::ConfigureAutoSync(
    content::BrowserContext* context,
    const AutoSyncScheduleConfig& config,
    std::string_view endpoint_url,
    ScopedSyncSecret passphrase,
    bool explicit_user_click) {
  if (!scheduler_) {
    scheduler_ = std::make_unique<SelfHostSyncScheduler>(base::BindRepeating(
        &SelfHostSyncClient::OnAutoSyncTimerTick, base::Unretained(this)));
  }

  if (!config.enabled) {
    passphrase.Scrub();
    return DisableAutoSync();
  }

  if (!explicit_user_click) {
    passphrase.Scrub();
    return scheduler_->status();
  }

  if (!context || context->IsOffTheRecord()) {
    passphrase.Scrub();
    auto_sync_context_ = nullptr;
    auto_sync_endpoint_url_.clear();
    auto_sync_passphrase_.Scrub();
    return scheduler_->Pause(AutoSyncPauseReason::kOffTheRecord);
  }

  if (IsContextBlockedByPolicy(context)) {
    passphrase.Scrub();
    auto_sync_context_ = nullptr;
    auto_sync_endpoint_url_.clear();
    auto_sync_passphrase_.Scrub();
    return scheduler_->Pause(AutoSyncPauseReason::kPolicyDisabled,
                             kPolicyBlockedMessage);
  }

  const EndpointValidationResult url_check =
      ValidateSelfHostSyncUrl(endpoint_url);
  if (!url_check.valid) {
    passphrase.Scrub();
    return scheduler_->Disable();
  }

  if (passphrase.empty() ||
      passphrase.value().size() > folder_copy::kMaxPassphraseBytes) {
    passphrase.Scrub();
    return scheduler_->Disable();
  }

  auto_sync_context_ = context;
  auto_sync_endpoint_url_ = url_check.normalized_base_url;
  auto_sync_passphrase_ = std::move(passphrase);
  return scheduler_->Configure(context, config);
}

AutoSyncStatus SelfHostSyncClient::DisableAutoSync() {
  auto_sync_context_ = nullptr;
  auto_sync_endpoint_url_.clear();
  auto_sync_passphrase_.Scrub();
  if (!scheduler_) {
    AutoSyncSchedulerStateMachine default_sm;
    return default_sm.status();
  }
  return scheduler_->Disable();
}

AutoSyncStatus SelfHostSyncClient::PauseAutoSync(AutoSyncPauseReason reason,
                                                 std::string_view detail) {
  if (!scheduler_) {
    AutoSyncSchedulerStateMachine default_sm;
    return default_sm.Pause(reason, detail);
  }
  return scheduler_->Pause(reason, detail);
}

bool SelfHostSyncClient::ResumeAutoSync(content::BrowserContext* context,
                                        bool explicit_user_click) {
  if (!scheduler_ || !explicit_user_click) {
    return false;
  }
  if (!context || context->IsOffTheRecord()) {
    scheduler_->Pause(AutoSyncPauseReason::kOffTheRecord);
    return false;
  }
  if (IsContextBlockedByPolicy(context)) {
    scheduler_->Pause(AutoSyncPauseReason::kPolicyDisabled,
                      kPolicyBlockedMessage);
    return false;
  }
  if (auto_sync_endpoint_url_.empty() || auto_sync_passphrase_.empty()) {
    return false;
  }
  auto_sync_context_ = context;
  return scheduler_->Resume(context, explicit_user_click);
}

AutoSyncStatus SelfHostSyncClient::GetAutoSyncStatus() const {
  if (!scheduler_) {
    AutoSyncSchedulerStateMachine default_sm;
    return default_sm.status();
  }
  return scheduler_->status();
}

bool SelfHostSyncClient::IsAutoSyncEnabled() const {
  return scheduler_ && scheduler_->is_enabled();
}

AutoSyncOutcomeKind SelfHostSyncClient::ClassifyAutoSyncOutcome(
    const SelfHostSyncResult& result) const {
  if (result.ok) {
    return AutoSyncOutcomeKind::kSuccess;
  }
  if (result.birthday_mismatch) {
    return AutoSyncOutcomeKind::kBirthdayMismatch;
  }
  if (result.wipe_guard_triggered) {
    return AutoSyncOutcomeKind::kWipeGuardTriggered;
  }
  if (result.conflict_paused) {
    return AutoSyncOutcomeKind::kConflictDetected;
  }
  if (result.auth_error || result.http_status == 401) {
    return AutoSyncOutcomeKind::kAuthRejected;
  }
  return AutoSyncOutcomeKind::kTransientFailure;
}

void SelfHostSyncClient::OnAutoSyncTimerTick() {
  if (!scheduler_ || !scheduler_->is_enabled()) {
    return;
  }
  content::BrowserContext* context = auto_sync_context_;
  if (!context || context->IsOffTheRecord()) {
    scheduler_->RecordSyncOutcome(AutoSyncOutcomeKind::kOffTheRecord);
    return;
  }
  if (IsContextBlockedByPolicy(context)) {
    scheduler_->RecordSyncOutcome(AutoSyncOutcomeKind::kPolicyDisabled,
                                  kPolicyBlockedMessage);
    return;
  }
  if (auto_sync_endpoint_url_.empty() || auto_sync_passphrase_.empty()) {
    scheduler_->Disable();
    return;
  }
  if (in_flight_) {
    scheduler_->RecordSyncOutcome(
        AutoSyncOutcomeKind::kTransientFailure,
        "Skipped scheduled sync because another sync request is active.");
    return;
  }

  const EndpointValidationResult url_check =
      ValidateSelfHostSyncUrl(auto_sync_endpoint_url_);
  if (!url_check.valid) {
    scheduler_->Pause(AutoSyncPauseReason::kUserPaused, url_check.error);
    return;
  }

  in_flight_ = true;
  active_context_ = context;
  ScopedSyncSecret pull_pass(auto_sync_passphrase_.value());
  scoped_refptr<base::SequencedTaskRunner> state_runner =
      ResolveStateTaskRunner(context);
  state_runner->PostTaskAndReplyWithResult(
      FROM_HERE,
      base::BindOnce(&SelfHostSyncClient::PreparePullOnWorker,
                     context->GetPath(), store_birthday_),
      base::BindOnce(&SelfHostSyncClient::OnPullPrepared,
                     weak_factory_.GetWeakPtr(), url_check.command_url,
                     std::move(pull_pass),
                     base::BindOnce(&SelfHostSyncClient::OnAutoSyncPullFinished,
                                    weak_factory_.GetWeakPtr())));
}

void SelfHostSyncClient::OnAutoSyncPullFinished(
    SelfHostSyncResult pull_result) {
  if (!scheduler_ || scheduler_->status().state != AutoSyncState::kRunning) {
    return;
  }
  if (!pull_result.ok) {
    scheduler_->RecordSyncOutcome(ClassifyAutoSyncOutcome(pull_result),
                                  pull_result.message);
    return;
  }
  content::BrowserContext* context = auto_sync_context_;
  if (!context || context->IsOffTheRecord()) {
    scheduler_->RecordSyncOutcome(AutoSyncOutcomeKind::kOffTheRecord);
    return;
  }
  if (IsContextBlockedByPolicy(context)) {
    scheduler_->RecordSyncOutcome(AutoSyncOutcomeKind::kPolicyDisabled,
                                  kPolicyBlockedMessage);
    return;
  }
  if (auto_sync_endpoint_url_.empty() || auto_sync_passphrase_.empty()) {
    scheduler_->Disable();
    return;
  }

  const EndpointValidationResult url_check =
      ValidateSelfHostSyncUrl(auto_sync_endpoint_url_);
  if (!url_check.valid) {
    scheduler_->Pause(AutoSyncPauseReason::kUserPaused, url_check.error);
    return;
  }

  LiveBrowserSnapshot live_snapshot = CaptureLiveBrowserSnapshot(context);
  in_flight_ = true;
  active_context_ = context;
  const int64_t now_ms = base::Time::Now().InMillisecondsSinceUnixEpoch();
  ScopedSyncSecret push_pass(auto_sync_passphrase_.value());
  scoped_refptr<base::SequencedTaskRunner> state_runner =
      ResolveStateTaskRunner(context);
  state_runner->PostTaskAndReplyWithResult(
      FROM_HERE,
      base::BindOnce(&SelfHostSyncClient::PreparePushOnWorker,
                     context->GetPath(), std::move(live_snapshot),
                     store_birthday_, std::move(push_pass), now_ms),
      base::BindOnce(&SelfHostSyncClient::OnPushPrepared,
                     weak_factory_.GetWeakPtr(), url_check.command_url,
                     base::BindOnce(&SelfHostSyncClient::OnAutoSyncPushFinished,
                                    weak_factory_.GetWeakPtr())));
}

void SelfHostSyncClient::OnAutoSyncPushFinished(
    SelfHostSyncResult push_result) {
  if (!scheduler_) {
    return;
  }
  scheduler_->RecordSyncOutcome(ClassifyAutoSyncOutcome(push_result),
                                push_result.message);
}

// static
SelfHostSyncClient::LiveBrowserSnapshot
SelfHostSyncClient::CaptureLiveBrowserSnapshot(
    content::BrowserContext* context) {
  LiveBrowserSnapshot snap;
  if (!context || context->IsOffTheRecord()) {
    return snap;
  }
  Profile* profile = Profile::FromBrowserContext(context);
  if (!profile || profile->IsOffTheRecord()) {
    return snap;
  }

  // Ensure FolderSyncService is initialized on the profile so its shared
  // local CRDT state and device identity stay coherent even when BYO folder
  // sync was never configured.
  folder_copy::FolderSyncService::Start(profile);

  bookmarks::BookmarkModel* bookmark_model =
      BookmarkModelFactory::GetForBrowserContext(profile);
  if (bookmark_model && bookmark_model->loaded()) {
    snap.bookmarks_loaded = true;
    auto collect_tree = [&](auto&& self,
                            const bookmarks::BookmarkNode* folder) -> void {
      if (!folder) {
        return;
      }
      int64_t pos = 0;
      for (const auto& child : folder->children()) {
        if (child->is_url()) {
          if (child->url().is_valid() && child->url().SchemeIsHTTPOrHTTPS()) {
            LiveBookmarkRecord rec;
            rec.id = child->uuid().AsLowercaseString();
            rec.url = child->url().spec();
            rec.title = base::UTF16ToUTF8(child->GetTitle());
            rec.folder_path = FolderPathForParent(folder);
            rec.position = pos;
            snap.bookmarks.push_back(std::move(rec));
          }
          ++pos;
        } else if (child->is_folder()) {
          self(self, child.get());
        }
      }
    };
    collect_tree(collect_tree, bookmark_model->bookmark_bar_node());
    collect_tree(collect_tree, bookmark_model->other_node());
    collect_tree(collect_tree, bookmark_model->mobile_node());
  }

  if (user_prefs::UserPrefs::IsInitialized(context)) {
    PrefService* prefs = user_prefs::UserPrefs::Get(context);
    if (prefs) {
      for (const std::string& name : folder_copy::SettingNames()) {
        if (name == prefs::kBoringCustomRules) {
          const std::string& text = prefs->GetString(name);
          size_t start = 0;
          while (start <= text.size()) {
            size_t end = text.find('\n', start);
            if (end == std::string::npos) {
              end = text.size();
            }
            std::string line = TrimRuleLine(
                std::string_view(text).substr(start, end - start));
            if (!line.empty() && line.size() <= 4096) {
              const std::string rid = StableRuleId(line);
              snap.custom_rules[rid] = std::move(line);
            }
            if (end == text.size()) {
              break;
            }
            start = end + 1;
          }
          continue;
        }
        if (folder_copy::IsBlockedSensitiveSettingKey(name)) {
          continue;
        }
        const base::Value* val = prefs->GetUserPrefValue(name);
        if (val) {
          std::optional<std::string> json = base::WriteJson(*val);
          if (json) {
            snap.settings_json[name] = std::move(*json);
          }
        }
      }
    }
  }

  // Capture non-OTR HTTP(S) open tabs belonging strictly to this regular
  // profile, sanitized through FolderSyncMerge's open-tab privacy filter.
  if (ProfileBrowserCollection* browsers =
          ProfileBrowserCollection::GetForProfile(profile)) {
    std::vector<folder_copy::SyncOpenTab> raw_tabs;
    browsers->ForEach(
        [&](BrowserWindowInterface* browser) {
          if (!browser || browser->IsDeleteScheduled() ||
              browser->GetType() != BrowserWindowInterface::TYPE_NORMAL) {
            return true;
          }
          Profile* browser_profile = browser->GetProfile();
          if (!browser_profile || browser_profile != profile ||
              browser_profile->IsOffTheRecord()) {
            return true;
          }
          TabStripModel* strip = browser->GetTabStripModel();
          if (!strip) {
            return true;
          }
          const int tab_count = strip->count();
          for (int i = 0; i < tab_count; ++i) {
            content::WebContents* wc = strip->GetWebContentsAt(i);
            if (!wc) {
              continue;
            }
            content::BrowserContext* wc_ctx = wc->GetBrowserContext();
            if (!wc_ctx || wc_ctx->IsOffTheRecord()) {
              continue;
            }
            const GURL& url = wc->GetLastCommittedURL();
            if (!url.is_valid() || !url.SchemeIsHTTPOrHTTPS()) {
              continue;
            }
            folder_copy::SyncOpenTab tab;
            tab.url = url.spec();
            tab.title = base::UTF16ToUTF8(wc->GetTitle());
            tab.pinned = strip->IsTabPinned(i);
            tab.off_the_record = false;
            raw_tabs.push_back(std::move(tab));
          }
          return true;
        },
        BrowserCollection::Order::kCreation);
    snap.open_tabs = folder_copy::SanitizeSyncOpenTabs(raw_tabs);
    snap.has_open_tabs = true;
  }

  return snap;
}

// static
void SelfHostSyncClient::ApplyMergedDocumentToProfile(
    content::BrowserContext* context,
    const folder_copy::SyncSnapshot& merged) {
  if (!context || context->IsOffTheRecord()) {
    return;
  }
  Profile* profile = Profile::FromBrowserContext(context);
  if (!profile || profile->IsOffTheRecord()) {
    return;
  }

  bookmarks::BookmarkModel* bookmark_model =
      BookmarkModelFactory::GetForBrowserContext(profile);
  if (bookmark_model && bookmark_model->loaded()) {
    bookmark_model->BeginExtensiveChanges();
    for (const auto& [id, b] : merged.bookmarks) {
      const base::Uuid uuid = base::Uuid::ParseCaseInsensitive(b.id);
      const bookmarks::BookmarkNode* existing =
          uuid.is_valid()
              ? bookmark_model->GetNodeByUuid(
                    uuid, bookmarks::BookmarkModel::NodeTypeForUuidLookup::
                              kLocalOrSyncableNodes)
              : nullptr;

      if (b.deleted) {
        if (existing && !bookmark_model->is_permanent_node(existing)) {
          bookmark_model->Remove(
              existing, bookmarks::metrics::BookmarkEditSource::kOther,
              FROM_HERE);
        }
        continue;
      }

      const GURL url(b.url);
      if (!url.is_valid() || !url.SchemeIsHTTPOrHTTPS()) {
        continue;
      }
      const bookmarks::BookmarkNode* target_folder =
          ResolveOrCreateFolderPath(bookmark_model, b.folder_path);
      if (!target_folder) {
        continue;
      }
      const std::u16string title16 = base::UTF8ToUTF16(b.title);
      if (existing && existing->is_url() &&
          !bookmark_model->is_permanent_node(existing)) {
        if (existing->GetTitle() != title16) {
          bookmark_model->SetTitle(
              existing, title16,
              bookmarks::metrics::BookmarkEditSource::kOther);
        }
        if (existing->url() != url) {
          bookmark_model->SetURL(
              existing, url, bookmarks::metrics::BookmarkEditSource::kOther);
        }
        if (existing->parent() != target_folder) {
          const size_t idx =
              b.position >= 0
                  ? std::min<size_t>(static_cast<size_t>(b.position),
                                     target_folder->children().size())
                  : target_folder->children().size();
          bookmark_model->Move(existing, target_folder, idx);
        }
      } else if (!existing) {
        const size_t idx =
            b.position >= 0
                ? std::min<size_t>(static_cast<size_t>(b.position),
                                   target_folder->children().size())
                : target_folder->children().size();
        bookmark_model->AddURL(
            target_folder, idx, title16, url, nullptr, std::nullopt,
            uuid.is_valid() ? std::optional<base::Uuid>(uuid) : std::nullopt,
            /*added_by_user=*/false);
      }
    }
    bookmark_model->EndExtensiveChanges();
  }

  if (user_prefs::UserPrefs::IsInitialized(context)) {
    PrefService* prefs = user_prefs::UserPrefs::Get(context);
    if (prefs) {
      const std::vector<std::string> allowed_vec = folder_copy::SettingNames();
      const std::set<std::string> allowed(allowed_vec.begin(),
                                          allowed_vec.end());

      base::DictValue settings_dict;
      for (const auto& [key, s] : merged.settings) {
        if (key == prefs::kBoringCustomRules ||
            allowed.find(key) == allowed.end() ||
            folder_copy::IsBlockedSensitiveSettingKey(key)) {
          continue;
        }
        if (s.deleted) {
          const PrefService::Preference* pref = prefs->FindPreference(key);
          if (pref && pref->IsUserModifiable() &&
              prefs->GetUserPrefValue(key)) {
            prefs->ClearPref(key);
          }
          continue;
        }
        std::optional<base::Value> parsed =
            base::JSONReader::Read(s.value_json, base::JSON_PARSE_RFC);
        if (parsed) {
          settings_dict.Set(key, std::move(*parsed));
        }
      }

      if (!settings_dict.empty()) {
        base::DictValue envelope;
        envelope.Set("version", 1);
        envelope.Set("settings", std::move(settings_dict));
        std::optional<std::string> encoded = base::WriteJson(envelope);
        if (encoded) {
          std::optional<base::DictValue> validated =
              folder_copy::ParseSettingsFile(*encoded);
          if (validated) {
            folder_copy::ApplySettings(prefs, *validated);
          }
        }
      }

      // Reassemble live custom adblock rules deterministically.
      std::vector<std::string> live_rules;
      for (const auto& [rid, r] : merged.custom_rules) {
        if (!r.deleted && !r.rule_text.empty() &&
            !HasControlChars(r.rule_text)) {
          live_rules.push_back(r.rule_text);
        }
      }
      std::sort(live_rules.begin(), live_rules.end());
      std::string joined;
      for (const std::string& line : live_rules) {
        if (!joined.empty() &&
            joined.size() + 1 + line.size() > kMaxCustomRulesPrefBytes) {
          break;
        }
        if (!joined.empty()) {
          joined.push_back('\n');
        }
        joined.append(line);
      }
      const PrefService::Preference* rules_pref =
          prefs->FindPreference(prefs::kBoringCustomRules);
      if (rules_pref && rules_pref->IsUserModifiable() &&
          prefs->GetString(prefs::kBoringCustomRules) != joined) {
        prefs->SetString(prefs::kBoringCustomRules, joined);
      }
    }
  }
}

// static
void SelfHostSyncClient::ReconcileLiveSnapshotIntoEngine(
    const LiveBrowserSnapshot& local,
    folder_copy::FolderSyncEngine* engine) {
  const folder_copy::SyncDocument& cur = engine->local_document();

  if (local.bookmarks_loaded) {
    std::set<std::string> live_ids;
    for (const auto& rec : local.bookmarks) {
      live_ids.insert(rec.id);
      auto it = cur.bookmarks.find(rec.id);
      const bool needs_upsert =
          it == cur.bookmarks.end() || it->second.deleted ||
          it->second.url != rec.url || it->second.title != rec.title ||
          it->second.folder_path != rec.folder_path ||
          it->second.position != rec.position;
      if (needs_upsert) {
        engine->UpsertBookmark(rec.id, rec.url, rec.title, rec.folder_path,
                               rec.position);
      }
    }
    std::vector<std::string> removed_ids;
    for (const auto& [id, item] : cur.bookmarks) {
      if (!item.deleted && live_ids.find(id) == live_ids.end()) {
        removed_ids.push_back(id);
      }
    }
    for (const std::string& id : removed_ids) {
      engine->DeleteBookmark(id);
    }
  }

  for (const auto& [key, json_val] : local.settings_json) {
    auto it = cur.settings.find(key);
    const bool needs_upsert = it == cur.settings.end() || it->second.deleted ||
                              it->second.value_json != json_val;
    if (needs_upsert) {
      engine->UpsertSetting(key, json_val);
    }
  }
  {
    std::vector<std::string> removed_keys;
    for (const auto& [key, item] : cur.settings) {
      if (!item.deleted &&
          local.settings_json.find(key) == local.settings_json.end()) {
        removed_keys.push_back(key);
      }
    }
    for (const std::string& key : removed_keys) {
      engine->DeleteSetting(key);
    }
  }

  for (const auto& [rid, text] : local.custom_rules) {
    auto it = cur.custom_rules.find(rid);
    const bool needs_upsert = it == cur.custom_rules.end() ||
                              it->second.deleted ||
                              it->second.rule_text != text;
    if (needs_upsert) {
      engine->UpsertCustomRule(rid, text);
    }
  }
  {
    std::vector<std::string> removed_rules;
    for (const auto& [rid, item] : cur.custom_rules) {
      if (!item.deleted &&
          local.custom_rules.find(rid) == local.custom_rules.end()) {
        removed_rules.push_back(rid);
      }
    }
    for (const std::string& rid : removed_rules) {
      engine->DeleteCustomRule(rid);
    }
  }

  if (local.has_open_tabs && !local.open_tabs.empty()) {
    engine->SetLocalOpenTabs(local.open_tabs);
  }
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
  if (IsContextBlockedByPolicy(context)) {
    SelfHostSyncResult res;
    res.message = kPolicyBlockedMessage;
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
  active_loader_ = network::SimpleURLLoader::Create(std::move(request),
                                                    SelfHostSyncAnnotation());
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
    LiveBrowserSnapshot live_snapshot,
    std::string store_birthday,
    ScopedSyncSecret passphrase,
    int64_t now_ms) {
  base::ScopedBlockingCall scoped_blocking_call(FROM_HERE,
                                                base::BlockingType::MAY_BLOCK);
  PreparedPush out;
  if (!LoadBearerTokenDpapi(profile_dir, &out.token)) {
    passphrase.Scrub();
    out.error = "Save a bearer token (16+ characters) before pushing a vault.";
    return out;
  }

  if (store_birthday.empty()) {
    store_birthday = LoadStoreBirthday(profile_dir);
  }
  out.resolved_birthday = store_birthday;

  // Reconcile the live profile snapshot (bookmarks, settings, custom rules,
  // open tabs) into FolderSyncEngine's profile-local CRDT document so pushing
  // works cleanly even when BYO folder sync was never configured.
  const std::string local_state_path =
      profile_dir.AppendASCII(folder_copy::kSyncLocalStateFileName)
          .AsUTF8Unsafe();
  folder_copy::FolderSyncEngine engine;
  engine.SetLocalStatePath(local_state_path);
  engine.LoadLocalState(local_state_path);
  ReconcileLiveSnapshotIntoEngine(live_snapshot, &engine);
  engine.SaveLocalState(local_state_path);

  const folder_copy::SyncDocument& doc = engine.local_document();
  out.bookmarks_count = folder_copy::CountLiveBookmarks(doc);
  out.settings_count = folder_copy::CountLiveSettings(doc);
  out.rules_count = folder_copy::CountLiveCustomRules(doc);

  ScopedSyncSecret snapshot_json(folder_copy::SerializeSnapshot(doc));
  folder_copy::EncryptResult enc = folder_copy::EncryptSnapshot(
      snapshot_json.value(), passphrase.value(), {},
      folder_copy::kSyncVaultContextAad);
  snapshot_json.Scrub();
  passphrase.Scrub();
  if (!enc.ok() || !folder_copy::ParseEnvelopeHeader(enc.envelope).has_value()) {
    out.error = "Could not encrypt the vault with BSYNC01.";
    out.token.Scrub();
    return out;
  }
  std::vector<uint8_t> envelope = std::move(enc.envelope);

  const std::string vault_b64 = base::Base64Encode(
      base::span<const uint8_t>(envelope.data(), envelope.size()));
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
  if (IsContextBlockedByPolicy(context)) {
    passphrase.Scrub();
    SelfHostSyncResult res;
    res.message = kPolicyBlockedMessage;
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

  LiveBrowserSnapshot live_snapshot = CaptureLiveBrowserSnapshot(context);

  in_flight_ = true;
  active_context_ = context;
  const int64_t now_ms = base::Time::Now().InMillisecondsSinceUnixEpoch();
  scoped_refptr<base::SequencedTaskRunner> state_runner =
      ResolveStateTaskRunner(context);
  state_runner->PostTaskAndReplyWithResult(
      FROM_HERE,
      base::BindOnce(&SelfHostSyncClient::PreparePushOnWorker,
                     context->GetPath(), std::move(live_snapshot),
                     store_birthday_, std::move(passphrase), now_ms),
      base::BindOnce(&SelfHostSyncClient::OnPushPrepared,
                     weak_factory_.GetWeakPtr(), url_check.command_url,
                     std::move(callback)));
}

void SelfHostSyncClient::OnPushPrepared(std::string command_url,
                                        ActionCallback callback,
                                        PreparedPush prepared) {
  content::BrowserContext* context = active_context_;
  if (!prepared.resolved_birthday.empty()) {
    store_birthday_ = prepared.resolved_birthday;
  }
  if (!prepared.ok) {
    prepared.token.Scrub();
    active_context_ = nullptr;
    in_flight_ = false;
    SelfHostSyncResult res;
    res.message = prepared.error;
    FinishAndRecordStatus(context, std::move(res), std::move(callback));
    return;
  }

  // Refresh FolderSyncService's in-memory CRDT engine so any revisions
  // reconciled and persisted by PreparePushOnWorker stay coherent.
  if (context && !context->IsOffTheRecord()) {
    if (auto* folder_sync =
            folder_copy::FolderSyncService::GetForBrowserContext(context)) {
      folder_sync->ReloadStateFromDiskAfterExternalMerge();
    }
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
  active_loader_ = network::SimpleURLLoader::Create(std::move(request),
                                                    SelfHostSyncAnnotation());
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
    res.auth_error = true;
    res.message =
        "Server rejected the bearer token (HTTP 401). Check your token.";
  } else if (http_status == 409) {
    res.conflict_paused = true;
    res.message =
        "Server reported a sync conflict (HTTP 409). Resolve before retrying.";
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
      res.birthday_mismatch = true;
      store_birthday_.clear();
      PersistStoreBirthdaySerialized(context, std::string());
      res.message =
          "Sync chain was reset on the server. Click Push again to re-seed.";
    } else if (parsed.ok && parsed.commit_success) {
      if (!parsed.store_birthday.empty() &&
          parsed.store_birthday != store_birthday_) {
        store_birthday_ = parsed.store_birthday;
        PersistStoreBirthdaySerialized(context, store_birthday_);
      }
      res.ok = true;
      res.remote_version = parsed.committed_version;
      res.bookmarks_count = bookmarks_count;
      res.settings_count = settings_count;
      res.rules_count = rules_count;
      res.message = "Pushed encrypted vault (version " +
                    std::to_string(parsed.committed_version) + ", " +
                    std::to_string(bookmarks_count) + " bookmarks, " +
                    std::to_string(settings_count) + " settings, " +
                    std::to_string(rules_count) + " rules).";
    } else {
      if (parsed.ok && !parsed.commit_success) {
        res.conflict_paused = true;
      }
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
  if (store_birthday.empty()) {
    store_birthday = LoadStoreBirthday(profile_dir);
  }
  out.resolved_birthday = store_birthday;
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
  if (IsContextBlockedByPolicy(context)) {
    passphrase.Scrub();
    SelfHostSyncResult res;
    res.message = kPolicyBlockedMessage;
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
  scoped_refptr<base::SequencedTaskRunner> state_runner =
      ResolveStateTaskRunner(context);
  state_runner->PostTaskAndReplyWithResult(
      FROM_HERE,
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
  if (!prepared.resolved_birthday.empty()) {
    store_birthday_ = prepared.resolved_birthday;
  }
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
  active_loader_ = network::SimpleURLLoader::Create(std::move(request),
                                                    SelfHostSyncAnnotation());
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
      res.auth_error = true;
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
    PersistStoreBirthdaySerialized(context, std::string());
    passphrase.Scrub();
    active_context_ = nullptr;
    in_flight_ = false;
    SelfHostSyncResult res;
    res.birthday_mismatch = true;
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

  const bool birthday_changed = !parsed.store_birthday.empty() &&
                                parsed.store_birthday != store_birthday_;
  if (!parsed.store_birthday.empty()) {
    store_birthday_ = parsed.store_birthday;
  }
  if (!parsed.has_vault) {
    if (birthday_changed) {
      PersistStoreBirthdaySerialized(context, store_birthday_);
    }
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

  LiveBrowserSnapshot live_snapshot = CaptureLiveBrowserSnapshot(context);
  scoped_refptr<base::SequencedTaskRunner> state_runner =
      ResolveStateTaskRunner(context);
  state_runner->PostTaskAndReplyWithResult(
      FROM_HERE,
      base::BindOnce(&SelfHostSyncClient::VerifyAndMergePullOnWorker,
                     context->GetPath(), std::move(live_snapshot),
                     parsed.vault_blob_base64, store_birthday_,
                     std::move(passphrase)),
      base::BindOnce(&SelfHostSyncClient::OnPullVerified,
                     weak_factory_.GetWeakPtr(), parsed.vault_version,
                     std::move(callback)));
}

// static
SelfHostSyncClient::VerifiedPullOutcome
SelfHostSyncClient::VerifyAndMergePullOnWorker(
    const base::FilePath& profile_dir,
    LiveBrowserSnapshot live_snapshot,
    std::string vault_b64,
    std::string store_birthday,
    ScopedSyncSecret passphrase) {
  base::ScopedBlockingCall scoped_blocking_call(FROM_HERE,
                                                base::BlockingType::MAY_BLOCK);
  VerifiedPullOutcome out;
  std::optional<std::vector<uint8_t>> vault_bytes =
      base::Base64Decode(vault_b64);
  if (!vault_bytes || vault_bytes->empty() ||
      !folder_copy::ParseEnvelopeHeader(*vault_bytes).has_value()) {
    passphrase.Scrub();
    out.message =
        "Remote payload is not a valid BSYNC01 encrypted vault envelope.";
    return out;
  }

  folder_copy::DecryptResult dec = folder_copy::DecryptSnapshot(
      *vault_bytes, passphrase.value(), folder_copy::kSyncVaultContextAad);
  passphrase.Scrub();
  if (!dec.ok()) {
    CleanseString(&dec.plaintext);
    out.auth_error = (dec.error == folder_copy::CryptoError::kAuthFailed);
    out.message =
        out.auth_error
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

  // Reconcile current live profile state into FolderSyncEngine and execute a
  // real 3-way LWW CRDT merge (with accidental-wipe protection) before
  // persisting boring-sync-state.json and applying merged data to the profile.
  const std::string local_state_path =
      profile_dir.AppendASCII(folder_copy::kSyncLocalStateFileName)
          .AsUTF8Unsafe();
  folder_copy::FolderSyncEngine engine;
  engine.SetLocalStatePath(local_state_path);
  engine.LoadLocalState(local_state_path);
  ReconcileLiveSnapshotIntoEngine(live_snapshot, &engine);
  const folder_copy::SyncDocument pre_merge_local = engine.local_document();

  folder_copy::MergeOptions merge_options;
  merge_options.enable_wipe_guard = true;
  merge_options.force_allow_wipe = false;
  folder_copy::MergeResult merged = folder_copy::MergeSnapshots(
      pre_merge_local, remote_doc.snapshot, merge_options);
  if (merged.status == folder_copy::MergeStatus::kBlockedAccidentalWipe) {
    out.wipe_guard_triggered = true;
    out.message =
        "Blocked pull because the remote vault would remove most of your "
        "local data.";
    return out;
  }

  const base::FilePath local_vault_path =
      profile_dir.Append(kSelfHostSyncVaultFileName);
  if (!folder_copy::WriteEncryptedFileAtomically(local_vault_path,
                                                 *vault_bytes)) {
    out.message = "Verified remote vault but could not save it locally.";
    return out;
  }

  engine.SetLocalDocument(merged.merged);
  if (!engine.SaveLocalState(local_state_path)) {
    out.message = "Merged remote vault but could not persist local sync state.";
    return out;
  }
  if (!store_birthday.empty()) {
    SaveStoreBirthday(profile_dir, store_birthday);
  }

  out.ok = true;
  out.remote_changed_local = !(merged.merged == pre_merge_local);
  out.bookmarks_count = folder_copy::CountLiveBookmarks(merged.merged);
  out.settings_count = folder_copy::CountLiveSettings(merged.merged);
  out.rules_count = folder_copy::CountLiveCustomRules(merged.merged);
  out.conflicts_resolved = merged.stats.conflicts_resolved;
  out.tombstones_applied = merged.stats.tombstones_applied;
  out.merged_document = std::move(merged.merged);
  out.message = "Pulled and merged encrypted vault (" +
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
  res.applied_remote_changes = outcome.ok && outcome.remote_changed_local;
  res.wipe_guard_triggered = outcome.wipe_guard_triggered;
  res.auth_error = outcome.auth_error;
  res.http_status = 200;
  res.remote_version = remote_version;
  res.bookmarks_count = outcome.bookmarks_count;
  res.settings_count = outcome.settings_count;
  res.rules_count = outcome.rules_count;
  res.conflicts_resolved = outcome.conflicts_resolved;
  res.tombstones_applied = outcome.tombstones_applied;
  res.message = std::move(outcome.message);

  if (outcome.ok && context && !context->IsOffTheRecord()) {
    ApplyMergedDocumentToProfile(context, outcome.merged_document);
    // Refresh FolderSyncService's in-memory FolderSyncEngine on the same
    // serialized io_task_runner_ so subsequent folder sync cycles observe the
    // pulled CRDT revisions and tombstones immediately.
    if (auto* folder_sync =
            folder_copy::FolderSyncService::GetForBrowserContext(context)) {
      folder_sync->ReloadStateFromDiskAfterExternalMerge();
    }
  }

  FinishAndRecordStatus(context, std::move(res), std::move(callback));
}

scoped_refptr<base::SequencedTaskRunner>
SelfHostSyncClient::ResolveStateTaskRunner(content::BrowserContext* context) {
  if (context) {
    if (auto* folder_sync =
            folder_copy::FolderSyncService::GetForBrowserContext(context);
        folder_sync && folder_sync->io_task_runner()) {
      return folder_sync->io_task_runner();
    }
  }
  if (!fallback_io_task_runner_) {
    fallback_io_task_runner_ = base::ThreadPool::CreateSequencedTaskRunner(
        {base::MayBlock(), base::TaskPriority::USER_VISIBLE,
         base::TaskShutdownBehavior::SKIP_ON_SHUTDOWN});
  }
  return fallback_io_task_runner_;
}

void SelfHostSyncClient::PersistStoreBirthdaySerialized(
    content::BrowserContext* context,
    std::string birthday) {
  PersistStoreBirthdayAsync(ResolveStateTaskRunner(context), context,
                            std::move(birthday));
}

void SelfHostSyncClient::FinishAndRecordStatus(content::BrowserContext* context,
                                               SelfHostSyncResult result,
                                               ActionCallback callback) {
  RecordLastStatusPref(context, result.message);
  if (scheduler_ && scheduler_->is_enabled() &&
      scheduler_->status().state != AutoSyncState::kRunning) {
    if (result.birthday_mismatch) {
      scheduler_->Pause(AutoSyncPauseReason::kBirthdayMismatch, result.message);
    } else if (result.wipe_guard_triggered) {
      scheduler_->Pause(AutoSyncPauseReason::kWipeGuardTriggered,
                        result.message);
    } else if (result.conflict_paused) {
      scheduler_->Pause(AutoSyncPauseReason::kConflictDetected, result.message);
    } else if (result.auth_error || result.http_status == 401) {
      scheduler_->Pause(AutoSyncPauseReason::kAuthRejected, result.message);
    }
  }
  if (callback) {
    std::move(callback).Run(std::move(result));
  }
}

}  // namespace boring::sync
