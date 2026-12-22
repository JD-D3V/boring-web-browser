// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_SYNC_SELF_HOST_SYNC_CLIENT_H_
#define COMPONENTS_BORING_SYNC_SELF_HOST_SYNC_CLIENT_H_

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

#include "base/files/file_path.h"
#include "base/functional/callback.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/weak_ptr.h"
#include "components/boring/sync/self_host_sync_config.h"

namespace content {
class BrowserContext;
}

namespace network {
class SimpleURLLoader;
}

namespace boring::sync {

// Profile-local filenames for DPAPI-encrypted bearer token and local encrypted
// vault copy. Never stored in plaintext prefs or exposed to WebUI JS.
inline constexpr base::FilePath::CharType kSelfHostSyncTokenFileName[] =
    FILE_PATH_LITERAL("boring-sync-token.bin");
inline constexpr base::FilePath::CharType kSelfHostSyncVaultFileName[] =
    FILE_PATH_LITERAL("boring-self-host-vault.bin");
inline constexpr size_t kMaxDpapiTokenFileBytes = 64 * 1024;

// RAII wrapper for temporary bearer token, passphrase, and decrypted snapshot
// strings. Overwrites memory with OPENSSL_cleanse before releasing storage.
class ScopedSyncSecret {
 public:
  ScopedSyncSecret() = default;
  explicit ScopedSyncSecret(std::string_view value);
  ScopedSyncSecret(ScopedSyncSecret&& other) noexcept;
  ScopedSyncSecret& operator=(ScopedSyncSecret&& other) noexcept;
  ScopedSyncSecret(const ScopedSyncSecret&) = delete;
  ScopedSyncSecret& operator=(const ScopedSyncSecret&) = delete;
  ~ScopedSyncSecret();

  std::string& mutable_value() { return value_; }
  const std::string& value() const { return value_; }
  bool empty() const { return value_.empty(); }
  void Scrub();

 private:
  std::string value_;
};

// Non-secret outcome of an explicit user-triggered self-hosted sync action.
// Never contains bearer tokens, passphrases, or decrypted vault contents.
struct SelfHostSyncResult {
  bool ok = false;
  int http_status = 0;
  int64_t remote_version = 0;
  size_t bookmarks_count = 0;
  size_t settings_count = 0;
  size_t rules_count = 0;
  std::string message;
};

// Returns the profile-local path for the DPAPI-encrypted bearer token blob.
base::FilePath GetBearerTokenFilePath(const base::FilePath& profile_dir);

// Encrypts |token| with Windows DPAPI (CryptProtectData) and atomically writes
// <profile_dir>/boring-sync-token.bin. Refuses invalid tokens and refuses
// non-Windows builds rather than storing plaintext. Blocking: call off UI.
bool SaveBearerTokenDpapi(const base::FilePath& profile_dir,
                          std::string_view token,
                          std::string* error_out = nullptr);

// Decrypts the bearer token from <profile_dir>/boring-sync-token.bin via
// Windows DPAPI (CryptUnprotectData) into |token_out|. Re-validates token
// hygiene on load and cleanses on failure. Blocking: call off UI.
bool LoadBearerTokenDpapi(const base::FilePath& profile_dir,
                          ScopedSyncSecret* token_out);

// Overwrites and deletes <profile_dir>/boring-sync-token.bin. Blocking.
bool ClearBearerTokenDpapi(const base::FilePath& profile_dir);

// True when a non-empty bounded DPAPI token file exists in |profile_dir|.
// Does not decrypt or expose token contents. Blocking.
bool HasBearerTokenDpapi(const base::FilePath& profile_dir);

// Strictly opt-in, explicit-click HTTP client for a user's self-hosted
// sync-server (/healthz and /v1/command/).
//
// Security and privacy invariants:
//   - Refuses off-the-record (private) BrowserContexts unconditionally.
//   - Zero unsolicited or background network requests: every request requires
//     explicit_user_click=true.
//   - Uses CredentialsMode::kOmit, LOAD_DISABLE_CACHE, NO_REFERRER, and
//     RedirectMode::kError.
//   - Bearer tokens are loaded strictly from Windows DPAPI storage and scrubbed
//     with OPENSSL_cleanse immediately after constructing request headers.
//   - Vault payloads are end-to-end encrypted with folder_copy::EncryptSnapshot
//     (BSYNC01) before upload and authenticated/decrypted locally on pull.
class SelfHostSyncClient {
 public:
  using ActionCallback = base::OnceCallback<void(SelfHostSyncResult)>;

  SelfHostSyncClient();
  SelfHostSyncClient(const SelfHostSyncClient&) = delete;
  SelfHostSyncClient& operator=(const SelfHostSyncClient&) = delete;
  ~SelfHostSyncClient();

  bool in_flight() const { return in_flight_; }

  // Explicit-click readiness probe: GET <endpoint>/healthz checking HTTP 200
  // and {"status":"ok"}.
  void TestConnection(content::BrowserContext* context,
                      std::string_view endpoint_url,
                      bool explicit_user_click,
                      ActionCallback callback);

  // Explicit-click encrypted vault push: encrypts local SyncSnapshot with
  // BSYNC01 (folder_sync_crypto) and sends POST <endpoint>/v1/command/ with
  // Authorization: Bearer <token>.
  void PushEncryptedVault(content::BrowserContext* context,
                          std::string_view endpoint_url,
                          ScopedSyncSecret passphrase,
                          bool explicit_user_click,
                          ActionCallback callback);

  // Explicit-click encrypted vault pull: sends POST <endpoint>/v1/command/
  // (GET_UPDATES) with Authorization: Bearer <token>, verifies BSYNC01 header
  // and AEAD authentication tag, and saves the verified encrypted vault copy
  // locally.
  void PullEncryptedVault(content::BrowserContext* context,
                          std::string_view endpoint_url,
                          ScopedSyncSecret passphrase,
                          bool explicit_user_click,
                          ActionCallback callback);

  // Cancels any in-flight request and scrubs temporary secrets.
  void Cancel();

 private:
  struct PreparedPush {
    bool ok = false;
    std::string error;
    ScopedSyncSecret token;
    std::vector<uint8_t> request_wire;
    std::vector<uint8_t> encrypted_vault;
    size_t bookmarks_count = 0;
    size_t settings_count = 0;
    size_t rules_count = 0;
  };

  struct PreparedPull {
    bool ok = false;
    std::string error;
    ScopedSyncSecret token;
    std::vector<uint8_t> request_wire;
  };

  struct VerifiedPullOutcome {
    bool ok = false;
    std::string message;
    size_t bookmarks_count = 0;
    size_t settings_count = 0;
    size_t rules_count = 0;
  };

  static PreparedPush PreparePushOnWorker(const base::FilePath& profile_dir,
                                          const base::FilePath& folder_sync_dir,
                                          std::string custom_rules,
                                          std::string store_birthday,
                                          ScopedSyncSecret passphrase,
                                          int64_t now_ms);

  static PreparedPull PreparePullOnWorker(const base::FilePath& profile_dir,
                                          std::string store_birthday);

  static VerifiedPullOutcome VerifyAndStorePullOnWorker(
      const base::FilePath& profile_dir,
      std::string vault_b64,
      ScopedSyncSecret passphrase);

  void OnHealthzResponse(ActionCallback callback,
                         std::optional<std::string> response_body);

  void OnPushPrepared(std::string command_url,
                      ActionCallback callback,
                      PreparedPush prepared);

  void OnPushResponse(size_t bookmarks_count,
                      size_t settings_count,
                      size_t rules_count,
                      ActionCallback callback,
                      std::optional<std::string> response_body);

  void OnPullPrepared(std::string command_url,
                      ScopedSyncSecret passphrase,
                      ActionCallback callback,
                      PreparedPull prepared);

  void OnPullResponse(ScopedSyncSecret passphrase,
                      ActionCallback callback,
                      std::optional<std::string> response_body);

  void OnPullVerified(int64_t remote_version,
                      ActionCallback callback,
                      VerifiedPullOutcome outcome);

  void FinishAndRecordStatus(content::BrowserContext* context,
                             SelfHostSyncResult result,
                             ActionCallback callback);

  bool in_flight_ = false;
  raw_ptr<content::BrowserContext> active_context_ = nullptr;
  std::string store_birthday_;
  std::unique_ptr<network::SimpleURLLoader> active_loader_;
  base::WeakPtrFactory<SelfHostSyncClient> weak_factory_{this};
};

}  // namespace boring::sync

#endif  // COMPONENTS_BORING_SYNC_SELF_HOST_SYNC_CLIENT_H_
