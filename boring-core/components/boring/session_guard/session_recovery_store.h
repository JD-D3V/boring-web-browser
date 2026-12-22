// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_SESSION_GUARD_SESSION_RECOVERY_STORE_H_
#define COMPONENTS_BORING_SESSION_GUARD_SESSION_RECOVERY_STORE_H_

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/session_guard/session_snapshot.h"

namespace boring::session_guard {

// Crash-Safe Session Recovery Store, Crash-Loop Detector, and
// Forget-This-Session Privacy Purge engine.
//
// Guarantees:
//   1. Rolling atomic persistence:
//        - Primary backup: <profile>/boring_session_backup.json
//        - Previous valid backup: <profile>/boring_session_backup.prev.json
//        Before every overwrite, the previous valid primary snapshot is
//        atomically preserved to `.prev.json`. All writes flush to disk before
//        atomic replace (FlushFileBuffers + MoveFileExW WRITE_THROUGH on
//        Windows; fsync + rename on POSIX).
//        If the primary file is truncated, oversized, or corrupted after a
//        power loss or BSOD, loading automatically quarantines the corrupt
//        primary and falls back to `.prev.json`.
//   2. Crash-Loop Guard (CrashLoopTracker):
//        Tracks unclean startup timestamps in a configurable rolling window
//        (default 60 seconds). When >= 3 rapid unclean startups occur within
//        the window, transitions to RecoveryAction::kOfferSafeRestorePicker so
//        users can selectively reopen tabs instead of crashing infinitely.
//   3. Forget-This-Session Privacy Guarantee (PurgeForForgetSession):
//        Unconditionally zero-overwrites and deletes BOTH
//        boring_session_backup.json, boring_session_backup.prev.json, all
//        .corrupt.bak files, the crash-state/marker file, and any orphaned
//        boring_session_* temp files in the profile directory. Never follows
//        symlinks and never claims success if any file could not be deleted.
//   4. Read-only forward-compatibility guard:
//        Payloads carrying schema_version > current return kNewerSchemaVersion
//        with can_safely_overwrite() == false and are preserved unmodified.
//
// Kept free of Chromium headers so offline unit probes compile and execute the
// exact production code directly.

inline constexpr uint32_t kCrashStateSchemaVersion = 1;
inline constexpr size_t kMaxCrashStateBytes = 64 * 1024;
inline constexpr size_t kDefaultCrashLoopThreshold = 3;
inline constexpr int64_t kDefaultCrashWindowMs = 60 * 1000;
inline constexpr size_t kMaxStoredCrashTimestamps = 64;

inline constexpr std::string_view kPrimaryBackupFileName =
    "boring_session_backup.json";
inline constexpr std::string_view kPreviousBackupFileName =
    "boring_session_backup.prev.json";
inline constexpr std::string_view kCrashStateFileName =
    "boring_session_crash_state.json";

enum class RecoveryAction {
  kCleanStart = 0,
  kAutoRestore,
  kOfferSafeRestorePicker,
};

enum class RecoverySource {
  kNone = 0,
  kPrimary,
  kPreviousBackup,
};

enum class RecoveryIoStatus {
  kOk = 0,
  kNotFound,
  kRecoveredPartial,
  kRecoveredFromPrevious,
  kRecoveredPartialFromPrevious,
  kNewerSchemaVersion,
  kCorrupt,
  kIoError,
};

struct CrashLoopConfig {
  // Number of unclean startups within |crash_window_ms| that triggers
  // RecoveryAction::kOfferSafeRestorePicker. Clamped to >= 1.
  size_t crash_threshold = kDefaultCrashLoopThreshold;
  // Rolling window duration in milliseconds. Non-positive values fall back to
  // kDefaultCrashWindowMs (60,000 ms).
  int64_t crash_window_ms = kDefaultCrashWindowMs;

  bool operator==(const CrashLoopConfig& other) const = default;
};

struct StartupDecision {
  RecoveryAction action = RecoveryAction::kCleanStart;
  bool previous_exit_was_unclean = false;
  bool crash_loop_detected = false;
  size_t recent_crash_count = 0;

  bool operator==(const StartupDecision& other) const = default;
};

struct CrashStateParseResult {
  SnapshotParseStatus status = SnapshotParseStatus::kOk;
  uint64_t parsed_schema_version = kCrashStateSchemaVersion;
  bool session_active = false;
  int64_t last_startup_ms = 0;
  int64_t last_clean_shutdown_ms = 0;
  std::vector<int64_t> recent_unclean_timestamps_ms;
  size_t repaired_entries = 0;
  size_t dropped_entries = 0;

  bool ok() const { return status == SnapshotParseStatus::kOk; }
  bool can_safely_overwrite() const {
    return status != SnapshotParseStatus::kNewerSchemaVersion;
  }
};

class CrashLoopTracker {
 public:
  explicit CrashLoopTracker(CrashLoopConfig config = {});
  ~CrashLoopTracker();

  CrashLoopTracker(const CrashLoopTracker&) = default;
  CrashLoopTracker& operator=(const CrashLoopTracker&) = default;
  CrashLoopTracker(CrashLoopTracker&&) noexcept = default;
  CrashLoopTracker& operator=(CrashLoopTracker&&) noexcept = default;

  bool operator==(const CrashLoopTracker& other) const = default;

  const CrashLoopConfig& config() const { return config_; }
  void SetConfig(CrashLoopConfig config);

  bool session_active() const { return session_active_; }
  int64_t last_startup_ms() const { return last_startup_ms_; }
  int64_t last_clean_shutdown_ms() const { return last_clean_shutdown_ms_; }
  const std::vector<int64_t>& recent_unclean_timestamps_ms() const {
    return recent_unclean_timestamps_ms_;
  }

  // Records a browser startup at |now_ms|. If the previous session did not
  // record a clean shutdown (session_active() == true), logs |now_ms| as an
  // unclean startup timestamp and decides between kAutoRestore and
  // kOfferSafeRestorePicker (or kCleanStart when no recoverable session
  // exists). Marks session_active() = true for the new run.
  StartupDecision RecordStartup(int64_t now_ms,
                                bool has_recoverable_session = true);

  // Explicit helper for callers that detected an unclean previous exit via an
  // external signal: records |now_ms| as an unclean startup timestamp, sets
  // session_active() = true, and returns the recovery action.
  StartupDecision RecordUncleanStartup(int64_t now_ms,
                                       bool has_recoverable_session = true);

  // Records a clean browser exit at |now_ms|, clearing the dirty crash marker
  // and resetting the rapid-crash streak.
  void RecordCleanShutdown(int64_t now_ms);

  // Clears the rapid-crash history once the browser has run stably past the
  // crash window, while keeping session_active() == true.
  void MarkSessionStable(int64_t now_ms);

  // Resets all in-memory state (used after Forget-This-Session purge).
  void Reset();

  // Read-only queries evaluated against |now_ms|.
  size_t RecentCrashCount(int64_t now_ms) const;
  bool IsCrashLoop(int64_t now_ms) const;
  RecoveryAction EvaluateAction(int64_t now_ms,
                                bool previous_exit_was_unclean,
                                bool has_recoverable_session = true) const;

  // Deterministic JSON persistence helpers for crash tracker state.
  std::string SerializeState() const;
  static CrashStateParseResult ParseState(std::string_view json);
  void ApplyParsedState(const CrashStateParseResult& parsed);

 private:
  void PruneWindow(int64_t now_ms);

  CrashLoopConfig config_;
  bool session_active_ = false;
  int64_t last_startup_ms_ = 0;
  int64_t last_clean_shutdown_ms_ = 0;
  std::vector<int64_t> recent_unclean_timestamps_ms_;
};

struct RecoveryLoadOptions {
  // When true, corrupt or partially damaged snapshot files are copied to
  // `<path>.corrupt.bak` before recovery/fallback.
  bool quarantine_corrupt_file = true;
};

struct RecoveryLoadResult {
  RecoveryIoStatus status = RecoveryIoStatus::kOk;
  RecoverySource source = RecoverySource::kNone;
  SessionSnapshot snapshot;
  uint64_t parsed_schema_version = kSnapshotSchemaVersion;
  size_t repaired_entries = 0;
  size_t dropped_entries = 0;
  bool used_previous_backup = false;
  std::string corrupt_backup_path;

  bool ok() const { return status == RecoveryIoStatus::kOk; }
  bool has_usable_snapshot() const {
    return status == RecoveryIoStatus::kOk ||
           status == RecoveryIoStatus::kRecoveredPartial ||
           status == RecoveryIoStatus::kRecoveredFromPrevious ||
           status == RecoveryIoStatus::kRecoveredPartialFromPrevious;
  }
  bool can_safely_overwrite() const {
    return status != RecoveryIoStatus::kNewerSchemaVersion;
  }
};

struct StartupRecoveryResult {
  StartupDecision decision;
  RecoveryIoStatus snapshot_status = RecoveryIoStatus::kNotFound;
  RecoverySource snapshot_source = RecoverySource::kNone;
  RecoveryIoStatus crash_state_status = RecoveryIoStatus::kOk;
  bool used_previous_backup = false;
  bool can_safely_overwrite_snapshot = true;
  bool can_safely_overwrite_crash_state = true;
  std::string corrupt_backup_path;
  // Populated with the recovered session when decision.action is kAutoRestore
  // or kOfferSafeRestorePicker; empty on kCleanStart.
  SessionSnapshot snapshot;
};

struct PurgeResult {
  bool ok = true;
  size_t files_overwritten = 0;
  size_t files_removed = 0;
  std::vector<std::string> removed_paths;
  std::vector<std::string> failed_paths;
};

// Profile path builders (UTF-8 encoded).
std::string PrimaryBackupPathUtf8(std::string_view profile_dir_utf8);
std::string PreviousBackupPathUtf8(std::string_view profile_dir_utf8);
std::string CrashStatePathUtf8(std::string_view profile_dir_utf8);

// Rolling atomic save:
//   - Refuses to overwrite if |can_safely_overwrite| is false or if an
//     existing primary file on disk carries a newer schema_version.
//   - Preserves the existing valid primary snapshot into
//     <profile>/boring_session_backup.prev.json atomically before overwriting
//     <profile>/boring_session_backup.json.
//   - Never overwrites a good `.prev.json` with a corrupt primary.
RecoveryIoStatus SaveSessionSnapshotFile(std::string_view profile_dir_utf8,
                                         const SessionSnapshot& snapshot,
                                         bool can_safely_overwrite = true);

// Rolling crash-safe load:
//   - Loads <profile>/boring_session_backup.json.
//   - Automatically falls back to <profile>/boring_session_backup.prev.json if
//     the primary snapshot is truncated, corrupt, oversized, or missing.
//   - Respects kNewerSchemaVersion read-only guard without quarantining or
//     modifying disk.
RecoveryLoadResult LoadSessionSnapshotFile(
    std::string_view profile_dir_utf8,
    const RecoveryLoadOptions& options = {});

// Atomic persistence for CrashLoopTracker state at
// <profile>/boring_session_crash_state.json.
RecoveryIoStatus SaveCrashStateFile(std::string_view profile_dir_utf8,
                                    const CrashLoopTracker& tracker,
                                    bool can_safely_overwrite = true);
RecoveryIoStatus LoadCrashStateFile(std::string_view profile_dir_utf8,
                                    CrashLoopTracker* tracker,
                                    const RecoveryLoadOptions& options = {},
                                    bool* can_safely_overwrite_out = nullptr);

// Forget-This-Session Privacy Guarantee:
// Unconditionally zero-overwrites and deletes BOTH boring_session_backup.json,
// boring_session_backup.prev.json, all .corrupt.bak quarantine copies, the
// crash-state/marker file, and any orphaned boring_session_* temp files in
// |profile_dir_utf8|. Never follows symlinks. Returns ok == false if any
// matching file could not be deleted.
PurgeResult PurgeForForgetSession(std::string_view profile_dir_utf8);

// High-level per-profile coordinator binding rolling snapshot persistence,
// CrashLoopTracker lifecycle, and Forget-This-Session purge together.
class SessionRecoveryStore {
 public:
  explicit SessionRecoveryStore(std::string profile_dir_utf8,
                                CrashLoopConfig crash_config = {});
  ~SessionRecoveryStore();

  SessionRecoveryStore(const SessionRecoveryStore&) = default;
  SessionRecoveryStore& operator=(const SessionRecoveryStore&) = default;
  SessionRecoveryStore(SessionRecoveryStore&&) noexcept = default;
  SessionRecoveryStore& operator=(SessionRecoveryStore&&) noexcept = default;

  const std::string& profile_dir_utf8() const { return profile_dir_utf8_; }
  const CrashLoopTracker& crash_tracker() const { return crash_tracker_; }
  bool can_safely_overwrite_snapshot() const {
    return can_safely_overwrite_snapshot_;
  }
  bool can_safely_overwrite_crash_state() const {
    return can_safely_overwrite_crash_state_;
  }

  // Runs full startup orchestration:
  //   1. Loads crash tracker state from disk.
  //   2. Loads best valid session snapshot (primary -> .prev.json fallback).
  //   3. Evaluates CrashLoopTracker::RecordStartup(now_ms, has_tabs).
  //   4. Persists updated crash marker/timestamps atomically.
  StartupRecoveryResult BeginSession(int64_t now_ms,
                                     const RecoveryLoadOptions& options = {});

  // Rolling atomic save honoring the kNewerSchemaVersion read-only guard.
  RecoveryIoStatus SaveSnapshot(const SessionSnapshot& snapshot);

  // Reads the best valid snapshot from disk (primary -> .prev.json fallback).
  RecoveryLoadResult LoadSnapshot(
      const RecoveryLoadOptions& options = {}) const;

  // Marks clean exit and clears rapid-crash streak on disk.
  RecoveryIoStatus RecordCleanShutdown(int64_t now_ms);

  // Clears rapid-crash streak after stable runtime while keeping active marker.
  RecoveryIoStatus MarkSessionStable(int64_t now_ms);

  // Unconditionally overwrites/deletes all session backup, .prev.json,
  // .corrupt.bak, temp, and crash-marker files on disk and resets in-memory
  // state.
  PurgeResult PurgeForForgetSession();

 private:
  std::string profile_dir_utf8_;
  CrashLoopTracker crash_tracker_;
  bool can_safely_overwrite_snapshot_ = true;
  bool can_safely_overwrite_crash_state_ = true;
};

}  // namespace boring::session_guard

#endif  // COMPONENTS_BORING_SESSION_GUARD_SESSION_RECOVERY_STORE_H_
