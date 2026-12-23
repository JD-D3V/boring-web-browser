// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_SYNC_SELF_HOST_SYNC_CLIENT_H_
#define COMPONENTS_BORING_SYNC_SELF_HOST_SYNC_CLIENT_H_

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "base/files/file_path.h"
#include "base/functional/callback.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/scoped_refptr.h"
#include "base/memory/weak_ptr.h"
#include "base/task/sequenced_task_runner.h"
#include "components/boring/folder_copy/folder_sync_merge.h"
#include "components/boring/sync/self_host_sync_config.h"
#include "components/boring/sync/self_host_sync_scheduler.h"

class PrefService;

namespace content {
class BrowserContext;
}

namespace network {
class SimpleURLLoader;
}

namespace boring::folder_copy {
class FolderSyncEngine;
}

namespace boring::sync {

// Profile-local filenames for DPAPI-encrypted bearer token, persisted server
// store_birthday, and local encrypted vault copy. Never stored in plaintext
// prefs or exposed to WebUI JS.
inline constexpr base::FilePath::CharType kSelfHostSyncTokenFileName[] =
    FILE_PATH_LITERAL("boring-sync-token.bin");
inline constexpr base::FilePath::CharType kSelfHostSyncBirthdayFileName[] =
    FILE_PATH_LITERAL("boring-sync-birthday.json");
inline constexpr base::FilePath::CharType kSelfHostSyncVaultFileName[] =
    FILE_PATH_LITERAL("boring-self-host-vault.bin");
inline constexpr size_t kMaxDpapiTokenFileBytes = 64 * 1024;
inline constexpr size_t kMaxStoreBirthdayFileBytes = 4 * 1024;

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

// Non-secret outcome of an explicit user-triggered or opted-in scheduled
// self-hosted sync action. Never contains bearer tokens, passphrases, or
// decrypted vault contents.
struct SelfHostSyncResult {
  bool ok = false;
  bool applied_remote_changes = false;
  bool birthday_mismatch = false;
  bool wipe_guard_triggered = false;
  bool conflict_paused = false;
  bool auth_error = false;
  int http_status = 0;
  int64_t remote_version = 0;
  size_t bookmarks_count = 0;
  size_t settings_count = 0;
  size_t rules_count = 0;
  size_t conflicts_resolved = 0;
  size_t tombstones_applied = 0;
  std::string message;
};

// Returns true when enterprise GPO policy (BoringSelfHostSyncAllowed = 0)
// explicitly locks boring.sync.self_host_enabled to false.
bool IsSelfHostSyncPolicyBlocked(const PrefService* prefs);

// Returns the profile-local path for the DPAPI-encrypted bearer token blob.
base::FilePath GetBearerTokenFilePath(const base::FilePath& profile_dir);

// Returns the profile-local path for the persisted server store_birthday JSON.
base::FilePath GetStoreBirthdayFilePath(const base::FilePath& profile_dir);

// Loads persisted server store_birthday from
// <profile_dir>/boring-sync-birthday.json. Returns empty string if missing or
// invalid. Blocking: call off UI.
std::string LoadStoreBirthday(const base::FilePath& profile_dir);

// Atomically persists |store_birthday| to
// <profile_dir>/boring-sync-birthday.json. Passing empty string clears the
// file. Blocking: call off UI.
bool SaveStoreBirthday(const base::FilePath& profile_dir,
                       std::string_view store_birthday);

// Removes <profile_dir>/boring-sync-birthday.json if present. Blocking.
bool ClearStoreBirthday(const base::FilePath& profile_dir);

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
//   - Refuses all actions when enterprise GPO disables self-hosted sync.
//   - Zero unsolicited or background network requests: every request requires
//     explicit_user_click=true.
//   - Uses CredentialsMode::kOmit, LOAD_DISABLE_CACHE, NO_REFERRER, and
//     RedirectMode::kError.
//   - Bearer tokens are loaded strictly from Windows DPAPI storage and scrubbed
//     with OPENSSL_cleanse immediately after constructing request headers.
//   - Vault payloads capture live profile bookmarks, allowlisted settings,
//     custom adblock rules, and non-OTR open tabs, encrypt with BSYNC01 before
//     upload, and merge pulled vaults through FolderSyncService's 3-way LWW
//     CRDT merge engine before applying back into the live profile.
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

  // Explicit-click encrypted vault push: captures live profile bookmarks,
  // allowlisted settings, custom rules, and open tabs into SyncSnapshot,
  // persists local CRDT state, encrypts with BSYNC01 (folder_sync_crypto), and
  // sends POST <endpoint>/v1/command/ with Authorization: Bearer <token>.
  void PushEncryptedVault(content::BrowserContext* context,
                          std::string_view endpoint_url,
                          ScopedSyncSecret passphrase,
                          bool explicit_user_click,
                          ActionCallback callback);

  // Explicit-click encrypted vault pull: sends POST <endpoint>/v1/command/
  // (GET_UPDATES) with Authorization: Bearer <token>, verifies BSYNC01 header
  // and AEAD authentication tag, runs 3-way LWW CRDT merge (MergeSnapshots),
  // persists boring-sync-state.json, and applies merged bookmarks, settings,
  // and custom rules into the live profile.
  void PullEncryptedVault(content::BrowserContext* context,
                          std::string_view endpoint_url,
                          ScopedSyncSecret passphrase,
                          bool explicit_user_click,
                          ActionCallback callback);

  // Cancels any in-flight request, stops background auto-sync, and scrubs
  // temporary secrets.
  void Cancel();

  // Opt-in background auto-sync controller (default OFF; zero default network
  // traffic). Enabling requires explicit_user_click=true, a non-OTR profile,
  // no GPO deny, a valid endpoint URL, and an in-memory passphrase (scrubbed
  // on DisableAutoSync, Cancel, and destruction). Manual Test/Push/Pull
  // methods continue to require explicit_user_click=true unconditionally.
  AutoSyncStatus ConfigureAutoSync(content::BrowserContext* context,
                                   const AutoSyncScheduleConfig& config,
                                   std::string_view endpoint_url,
                                   ScopedSyncSecret passphrase,
                                   bool explicit_user_click);
  AutoSyncStatus DisableAutoSync();
  AutoSyncStatus PauseAutoSync(AutoSyncPauseReason reason,
                               std::string_view detail = {});
  bool ResumeAutoSync(content::BrowserContext* context,
                      bool explicit_user_click);
  AutoSyncStatus GetAutoSyncStatus() const;
  bool IsAutoSyncEnabled() const;

 private:
  struct LiveBookmarkRecord {
    std::string id;
    std::string url;
    std::string title;
    std::string folder_path;
    int64_t position = 0;
  };

  struct LiveBrowserSnapshot {
    bool bookmarks_loaded = false;
    bool has_open_tabs = false;
    std::vector<LiveBookmarkRecord> bookmarks;
    std::map<std::string, std::string> settings_json;
    std::map<std::string, std::string> custom_rules;
    std::vector<folder_copy::SyncOpenTab> open_tabs;
  };

  struct PreparedPush {
    bool ok = false;
    std::string error;
    std::string resolved_birthday;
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
    std::string resolved_birthday;
    ScopedSyncSecret token;
    std::vector<uint8_t> request_wire;
  };

  struct VerifiedPullOutcome {
    bool ok = false;
    bool remote_changed_local = false;
    bool wipe_guard_triggered = false;
    bool auth_error = false;
    std::string message;
    folder_copy::SyncSnapshot merged_document;
    size_t bookmarks_count = 0;
    size_t settings_count = 0;
    size_t rules_count = 0;
    size_t conflicts_resolved = 0;
    size_t tombstones_applied = 0;
  };

  static LiveBrowserSnapshot CaptureLiveBrowserSnapshot(
      content::BrowserContext* context);

  static void ReconcileLiveSnapshotIntoEngine(
      const LiveBrowserSnapshot& local,
      folder_copy::FolderSyncEngine* engine);

  static void ApplyMergedDocumentToProfile(
      content::BrowserContext* context,
      const folder_copy::SyncSnapshot& merged);

  static PreparedPush PreparePushOnWorker(const base::FilePath& profile_dir,
                                          LiveBrowserSnapshot live_snapshot,
                                          std::string store_birthday,
                                          ScopedSyncSecret passphrase,
                                          int64_t now_ms);

  static PreparedPull PreparePullOnWorker(const base::FilePath& profile_dir,
                                          std::string store_birthday);

  static VerifiedPullOutcome VerifyAndMergePullOnWorker(
      const base::FilePath& profile_dir,
      LiveBrowserSnapshot live_snapshot,
      std::string vault_b64,
      std::string store_birthday,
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

  // Resolves the serialized MayBlock SequencedTaskRunner used for all
  // boring-sync-state.json and boring-sync-birthday.json access: reuses
  // FolderSyncService::io_task_runner() when active on |context|, falling back
  // to |fallback_io_task_runner_| otherwise.
  scoped_refptr<base::SequencedTaskRunner> ResolveStateTaskRunner(
      content::BrowserContext* context);
  void PersistStoreBirthdaySerialized(content::BrowserContext* context,
                                      std::string birthday);

  void OnAutoSyncTimerTick();
  void OnAutoSyncPullFinished(SelfHostSyncResult pull_result);
  void OnAutoSyncPushFinished(SelfHostSyncResult push_result);
  AutoSyncOutcomeKind ClassifyAutoSyncOutcome(
      const SelfHostSyncResult& result) const;

  bool in_flight_ = false;
  raw_ptr<content::BrowserContext> active_context_ = nullptr;
  std::string store_birthday_;
  scoped_refptr<base::SequencedTaskRunner> fallback_io_task_runner_;
  std::unique_ptr<network::SimpleURLLoader> active_loader_;

  // Opt-in background auto-sync state (default OFF; passphrase held in memory
  // only and scrubbed on DisableAutoSync, Cancel, and destructor).
  std::unique_ptr<SelfHostSyncScheduler> scheduler_;
  raw_ptr<content::BrowserContext> auto_sync_context_ = nullptr;
  std::string auto_sync_endpoint_url_;
  ScopedSyncSecret auto_sync_passphrase_;

  base::WeakPtrFactory<SelfHostSyncClient> weak_factory_{this};
};

}  // namespace boring::sync

#endif  // COMPONENTS_BORING_SYNC_SELF_HOST_SYNC_CLIENT_H_
