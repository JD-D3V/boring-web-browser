// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_FOLDER_COPY_FOLDER_SYNC_SERVICE_H_
#define COMPONENTS_BORING_FOLDER_COPY_FOLDER_SYNC_SERVICE_H_

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/folder_copy/folder_sync_crypto.h"
#include "components/boring/folder_copy/folder_sync_merge.h"

#if !defined(BORING_FOLDER_SYNC_STANDALONE)
#include "base/callback_list.h"
#include "base/files/file_path.h"
#include "base/functional/callback.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/scoped_refptr.h"
#include "base/memory/weak_ptr.h"
#include "base/scoped_observation.h"
#include "base/supports_user_data.h"
#include "base/task/sequenced_task_runner.h"
#include "base/time/time.h"
#include "base/timer/timer.h"
#include "base/values.h"
#include "components/bookmarks/browser/base_bookmark_model_observer.h"
#include "components/prefs/pref_change_registrar.h"

class PrefService;
class Profile;

namespace bookmarks {
class BookmarkModel;
}

namespace content {
class BrowserContext;
}
#endif

namespace boring::folder_copy {

// Encrypted bidirectional BYO-folder sync filenames and domain separation.
inline constexpr char kSyncVaultFileName[] = "boring-sync.vault";
inline constexpr char kSyncVaultBackupFileName[] = "boring-sync.vault.bak";
inline constexpr char kSyncLocalStateFileName[] = "boring-sync-state.json";
inline constexpr char kSyncVaultContextAad[] = "boring-folder-sync-vault-v1";
inline constexpr size_t kDefaultMaxConflictRetries = 4;

// SyncDocument is the bidirectional CRDT document synced through the encrypted
// vault (bookmarks, non-sensitive settings, and custom adblock rules).
using SyncDocument = SyncSnapshot;

inline MergeResult MergeDocuments(const SyncDocument& local,
                                  const SyncDocument& remote,
                                  const MergeOptions& options = {}) {
  return MergeSnapshots(local, remote, options);
}

enum class SyncState {
  kDisabled = 0,
  kLocked,
  kSynced,
  kMergedRemoteChanges,
  kBlockedAccidentalWipe,
  kWrongPassphrase,
  kRecoveredFromBackup,
  kIoError,
};

const char* SyncStateToString(SyncState state);

struct SyncAuditMetadata {
  std::string device_id;
  int64_t last_sync_time_ms = 0;
  std::string last_remote_hash;
  uint64_t sync_count = 0;
  size_t last_conflicts_resolved = 0;
  size_t total_conflicts_resolved = 0;
  size_t last_tombstones_applied = 0;
  size_t total_tombstones_applied = 0;
  size_t last_merged_items = 0;
  size_t backup_recovery_count = 0;
  size_t concurrent_retry_count = 0;
};

struct SyncStatus {
  SyncState state = SyncState::kDisabled;
  // Plain-language diagnostic text suitable for UI display (no em dashes).
  std::string message;
  bool remote_changed_local = false;
  bool wrote_remote_vault = false;
  bool recovered_from_backup = false;
  bool wipe_guard_triggered = false;
  size_t conflicts_resolved = 0;
  size_t tombstones_applied = 0;
  size_t merged_items = 0;
  size_t concurrent_retries = 0;
  size_t local_live_bookmarks = 0;
  size_t merged_live_bookmarks = 0;
  size_t local_live_settings = 0;
  size_t merged_live_settings = 0;
  size_t local_live_rules = 0;
  size_t merged_live_rules = 0;
  size_t local_live_device_tab_sets = 0;
  size_t merged_live_device_tab_sets = 0;
  size_t remote_device_count = 0;
  size_t remote_open_tab_count = 0;
  SyncAuditMetadata audit;

  bool ok() const {
    return state == SyncState::kSynced ||
           state == SyncState::kMergedRemoteChanges ||
           state == SyncState::kRecoveredFromBackup;
  }
};

struct FolderSyncOptions {
  EncryptOptions encrypt_options;
  MergeOptions merge_options;
  size_t max_conflict_retries = kDefaultMaxConflictRetries;
  // Expiry window (ms) for pruning stale/vanished device open-tab sets during
  // sync. Set to 0 to disable automatic expiry.
  int64_t device_tabs_expiry_ms = kDefaultDeviceTabsExpiryMs;
  // Optional profile-local path for persisting device_id, audit metadata, and
  // local revision tombstones. Never placed in the shared sync folder and
  // never stores any passphrase material.
  std::string local_state_path_utf8;
  // Optional clock override returning Unix epoch milliseconds.
  std::function<int64_t()> clock_ms;
};

// Pure file-based bidirectional encrypted folder sync engine.
//
// Coordinates local CRDT documents against <sync_folder>/boring-sync.vault
// with zero network calls:
//   - Rolling backup (boring-sync.vault.bak) preserved atomically before every
//     overwrite of a valid vault, with automatic fallback + recovery if the
//     primary vault is truncated or corrupted.
//   - Lock-free optimistic concurrency control checking file existence, size,
//     mtime, and SHA-256 before writing, retrying with a fresh read + merge on
//     concurrent remote edits.
//   - Passphrase held in memory only and scrubbed on Lock(), rotation, and
//     destruction; never written to disk or diagnostics.
//   - Explicit accidental-wipe guard requiring force_allow_wipe=true before
//     overwriting or dropping a majority of items.
//
// Free of Chromium UI/profile dependencies so standalone C++20 probes can test
// the exact production engine directly.
class FolderSyncEngine {
 public:
  explicit FolderSyncEngine(FolderSyncOptions options = {});
  FolderSyncEngine(const FolderSyncEngine&) = delete;
  FolderSyncEngine& operator=(const FolderSyncEngine&) = delete;
  ~FolderSyncEngine();

  // Sync folder and persistent device identity.
  void SetSyncFolder(std::string_view folder_path_utf8);
  const std::string& sync_folder() const { return sync_folder_; }
  const std::string& device_id() const { return audit_.device_id; }
  void SetDeviceIdForTesting(std::string_view device_id);

  // Passphrase lifecycle (in-memory only).
  bool SetPassphrase(std::string_view passphrase);
  void Lock();
  bool IsUnlocked() const { return !passphrase_.empty(); }

  // Re-encrypts the vault with a fresh random salt and nonce while preserving
  // a rolling backup. Uses the currently unlocked passphrase, or verifies an
  // explicit current passphrase in the two-argument overload.
  SyncStatus RotatePassphrase(std::string_view new_passphrase);
  SyncStatus RotatePassphrase(std::string_view current_passphrase,
                              std::string_view new_passphrase);

  // Local document mutations (validate input and stamp monotonic revisions).
  bool UpsertBookmark(std::string_view id,
                      std::string_view url,
                      std::string_view title,
                      std::string_view folder_path,
                      int64_t position = 0);
  bool DeleteBookmark(std::string_view id);

  bool UpsertSetting(std::string_view key, std::string_view value_json);
  bool DeleteSetting(std::string_view key);

  bool UpsertCustomRule(std::string_view id, std::string_view rule_text);
  bool DeleteCustomRule(std::string_view id);

  // Per-device encrypted open-tab sync. Strictly discards OTR/incognito tabs,
  // drops non-HTTP(S) URLs, strips credentials, and bounds to
  // kMaxSyncedTabsPerDevice.
  bool SetLocalOpenTabs(const std::vector<SyncOpenTab>& tabs,
                        std::string_view device_label = {});
  bool ClearLocalOpenTabs();
  std::vector<DeviceTabSet> GetRemoteDeviceTabs() const;
  size_t PruneExpiredDeviceTabSets(int64_t cutoff_timestamp_ms,
                                   bool preserve_local_device = true);

  const SyncDocument& local_document() const { return local_doc_; }
  void SetLocalDocument(SyncDocument doc);

  // Executes one lock-free bidirectional sync cycle against boring-sync.vault.
  SyncStatus SyncNow(bool force_allow_wipe = false);

  // Removes deletion tombstones strictly older than |cutoff_timestamp_ms|.
  size_t PruneOldTombstones(int64_t cutoff_timestamp_ms);

  // Loads/saves non-secret local metadata (device_id, audit stats, local doc).
  void SetLocalStatePath(std::string_view state_path_utf8);
  bool LoadLocalState(std::string_view state_path_utf8);
  bool SaveLocalState(std::string_view state_path_utf8) const;

  const SyncStatus& last_status() const { return last_status_; }
  const SyncAuditMetadata& audit() const { return audit_; }

  std::string VaultFilePath() const;
  std::string BackupFilePath() const;

  // Deterministic testing hook invoked right before the pre-write remote
  // fingerprint verification check inside SyncNow() / RotatePassphrase().
  void SetBeforeWriteHookForTesting(std::function<void(size_t attempt)> hook);

 private:
  struct FileFingerprint {
    bool exists = false;
    uint64_t size = 0;
    uint64_t mtime_ticks = 0;
    std::string sha256_hex;

    bool operator==(const FileFingerprint& other) const = default;
  };

  struct RemoteReadOutcome {
    SyncState error_state = SyncState::kSynced;
    std::string error_message;
    bool ok = false;
    bool has_remote = false;
    bool pre_primary_valid = false;
    bool recovered_from_backup = false;
    bool need_write = false;
    bool remote_changed_local = false;
    size_t merged_items = 0;
    FileFingerprint pre_fp;
    std::vector<uint8_t> pre_primary_bytes;
    SyncDocument remote_snapshot;
    SyncDocument merged_doc;
    MergeStats merge_stats;
  };

  int64_t NowMs() const;
  ItemRevision NextItemRevision(const ItemRevision* existing_rev);
  bool ReadVaultWithFingerprint(const std::string& path_utf8,
                                FileFingerprint* out_fp,
                                std::vector<uint8_t>* out_bytes) const;
  bool InspectFingerprint(const std::string& path_utf8,
                          FileFingerprint* out_fp) const;
  RemoteReadOutcome ReadAndMergeRemote(std::string_view passphrase,
                                       bool force_allow_wipe) const;
  SyncStatus MakeStatus(SyncState state, std::string message) const;
  void PersistLocalStateIfConfigured() const;

  FolderSyncOptions options_;
  std::string sync_folder_;
  // In-memory only. Cleansed with SecureZeroMemory / OPENSSL_cleanse on Lock,
  // rotation, overwrite, and destructor.
  std::string passphrase_;
  SyncDocument local_doc_;
  SyncAuditMetadata audit_;
  SyncStatus last_status_;
  std::function<void(size_t attempt)> before_write_hook_;
};

#if !defined(BORING_FOLDER_SYNC_STANDALONE)

// Chromium BrowserContext / Profile adapter wiring FolderSyncEngine to
// BookmarkModel and PrefService while keeping all vault crypto and disk I/O
// off the UI thread on a dedicated sequenced ThreadPool task runner.
//
// Coexists cleanly with the legacy one-way FolderCopy service without altering
// its behavior or requiring any Chromium patches.
class FolderSyncService : public base::SupportsUserData::Data,
                          public bookmarks::BaseBookmarkModelObserver {
 public:
  static void Start(Profile* profile);
  static FolderSyncService* Get(Profile* profile);
  static FolderSyncService* GetForBrowserContext(
      content::BrowserContext* browser_context);

  FolderSyncService(const FolderSyncService&) = delete;
  FolderSyncService& operator=(const FolderSyncService&) = delete;
  ~FolderSyncService() override;

  // Plain-language status dictionary for UI surfaces (never exposes passphrase).
  base::DictValue UiState() const;
  base::CallbackListSubscription Subscribe(base::RepeatingClosure callback);

  base::FilePath SyncDir() const;
  // Empty path disables encrypted folder sync.
  void SetSyncDir(const base::FilePath& dir);

  // Controls whether background debounce and poll timers run while unlocked.
  // Turning auto-sync off stops background timers; manual SyncNow() still runs.
  void SetAutoSyncEnabled(bool enabled);
  bool IsAutoSyncEnabled() const { return auto_sync_enabled_; }

  // Passphrase lifecycle (never written to prefs, disk, or logs).
  bool SetPassphrase(std::string_view passphrase);
  void Lock();
  bool IsUnlocked() const { return unlocked_; }
  void RotatePassphrase(std::string_view new_passphrase,
                        base::OnceCallback<void(SyncStatus)> callback = {});

  // Triggers an asynchronous bidirectional sync cycle.
  void SyncNow(bool force_allow_wipe = false,
               base::OnceCallback<void(SyncStatus)> callback = {});

  // Per-device open-tab sync API (encrypted inside boring-sync.vault; zero
  // OTR/incognito tabs and zero plaintext URLs on disk in the sync folder).
  void SetLocalOpenTabs(std::vector<SyncOpenTab> tabs,
                        std::string_view device_label = {});
  void ClearLocalOpenTabs();
  std::vector<DeviceTabSet> GetRemoteDeviceTabs() const;

  const SyncStatus& last_status() const { return last_status_; }
  const SyncAuditMetadata& audit() const { return last_status_.audit; }

  // Returns the single MayBlock SequencedTaskRunner that serializes all reads
  // and writes of <profile>/boring-sync-state.json and in-memory
  // FolderSyncEngine operations. External sync clients (such as
  // SelfHostSyncClient) must run local state operations on this sequence.
  scoped_refptr<base::SequencedTaskRunner> io_task_runner() const {
    return io_task_runner_;
  }

  // Reloads the in-memory FolderSyncEngine from <profile>/boring-sync-state.json
  // on io_task_runner_ after an external sync client (e.g. SelfHostSyncClient)
  // merged and persisted updated CRDT state on the same sequence.
  void ReloadStateFromDiskAfterExternalMerge();

 private:
  struct LocalBookmarkRecord {
    std::string id;
    std::string url;
    std::string title;
    std::string folder_path;
    int64_t position = 0;
  };

  struct LocalBrowserSnapshot {
    bool bookmarks_loaded = false;
    std::vector<LocalBookmarkRecord> bookmarks;
    std::map<std::string, std::string> settings_json;
    std::map<std::string, std::string> custom_rules;
  };

  struct SyncCycleReply {
    SyncStatus status;
    SyncDocument merged_document;
    std::vector<DeviceTabSet> remote_device_tabs;
  };

  struct LocalStateLoadReply {
    SyncAuditMetadata audit;
    std::vector<DeviceTabSet> remote_device_tabs;
  };

  struct ScopedSecretString {
    std::string value;
    ScopedSecretString() = default;
    explicit ScopedSecretString(std::string_view v);
    ScopedSecretString(ScopedSecretString&& other) noexcept;
    ScopedSecretString& operator=(ScopedSecretString&& other) noexcept;
    ScopedSecretString(const ScopedSecretString&) = delete;
    ScopedSecretString& operator=(const ScopedSecretString&) = delete;
    ~ScopedSecretString();
  };

  FolderSyncService(content::BrowserContext* browser_context,
                    PrefService* prefs,
                    bookmarks::BookmarkModel* bookmark_model);

  void Init();
  void OnLocalStateLoaded(LocalStateLoadReply loaded);
  void OnExternalStateReloaded(LocalStateLoadReply loaded);
  void Notify();
  void ScheduleSync(base::TimeDelta delay);
  void OnAutoSyncPrefChanged();
  void OnLocalPrefChanged();
  void OnPollTimer();
  LocalBrowserSnapshot CaptureLocalBrowserSnapshot() const;
  void ApplyMergedDocumentToBrowser(const SyncDocument& merged);
  void OnSyncCycleDone(const base::FilePath& requested_dir,
                       base::OnceCallback<void(SyncStatus)> callback,
                       SyncCycleReply reply);
  void OnRotatePassphraseDone(const base::FilePath& requested_dir,
                              base::OnceCallback<void(SyncStatus)> callback,
                              SyncCycleReply reply);

  static void ReconcileLocalSnapshotIntoEngine(
      const LocalBrowserSnapshot& local,
      FolderSyncEngine* engine);
  static SyncCycleReply RunSyncOnIoSequence(FolderSyncEngine* engine,
                                            LocalBrowserSnapshot local,
                                            bool force_allow_wipe);
  static SyncCycleReply RunRotateOnIoSequence(
      FolderSyncEngine* engine,
      LocalBrowserSnapshot local,
      ScopedSecretString new_passphrase);

  // bookmarks::BaseBookmarkModelObserver:
  void BookmarkModelChanged() override;
  void BookmarkModelBeingDeleted() override;

  const raw_ptr<content::BrowserContext> browser_context_;
  const raw_ptr<PrefService> prefs_;
  raw_ptr<bookmarks::BookmarkModel> bookmark_model_;
  PrefChangeRegistrar pref_registrar_;
  base::ScopedObservation<bookmarks::BookmarkModel,
                          bookmarks::BookmarkModelObserver>
      bookmark_observation_{this};

  scoped_refptr<base::SequencedTaskRunner> io_task_runner_;
  std::unique_ptr<FolderSyncEngine, base::OnTaskRunnerDeleter> engine_;

  base::FilePath sync_dir_;
  bool auto_sync_enabled_ = true;
  bool unlocked_ = false;
  bool syncing_ = false;
  bool sync_again_ = false;
  bool sync_again_force_wipe_ = false;
  bool applying_remote_changes_ = false;
  bool has_local_open_tabs_ = false;
  std::string local_device_label_;
  std::vector<SyncOpenTab> local_open_tabs_;
  std::vector<DeviceTabSet> remote_device_tabs_;
  SyncStatus last_status_;

  base::OneShotTimer debounce_timer_;
  base::RepeatingTimer poll_timer_;
  base::RepeatingCallbackList<void()> changed_;

  base::WeakPtrFactory<FolderSyncService> weak_factory_{this};
};

#endif  // !defined(BORING_FOLDER_SYNC_STANDALONE)

}  // namespace boring::folder_copy

#endif  // COMPONENTS_BORING_FOLDER_COPY_FOLDER_SYNC_SERVICE_H_
