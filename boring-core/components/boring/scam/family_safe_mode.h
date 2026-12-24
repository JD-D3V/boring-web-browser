// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_SCAM_FAMILY_SAFE_MODE_H_
#define COMPONENTS_BORING_SCAM_FAMILY_SAFE_MODE_H_

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace boring {

// Pure C++20 1-click "Extra Protection / Family Safe Mode" profile preset and
// atomic snapshot store (<Profile>/boring_family_safe_mode.json).
//
// Design guarantees:
//   - Zero //chrome/, //content/, //base/, or //components/prefs/ dependencies.
//   - Snapshots each user pref value BEFORE enabling lockdown so 1-click revert
//     restores exact prior user values (and clears prefs that were unset).
//   - Respects managed (GPO/policy) preferences: managed prefs are never
//     modified on enable or revert.
//   - Atomic persistence via unique temp file + MoveFileExW/rename.
//   - Corrupt/oversized JSON quarantine to .corrupt.bak (regular profiles only).
//   - Off-the-record (OTR) profiles are strictly read-only with zero disk
//     writes and zero preference mutations.

inline constexpr char kFamilySafeModeFileName[] = "boring_family_safe_mode.json";
inline constexpr int kFamilySafeModeSchemaVersion = 1;
inline constexpr size_t kMaxFamilySafeModePayloadBytes = 64 * 1024;

// Chromium 159 HTTPS-Only Mode pref name (chrome/common/pref_names.h), kept as
// a literal so components/boring/scam stays free of //chrome/common deps.
inline constexpr char kHttpsOnlyModeEnabledPref[] = "https_only_mode_enabled";

struct FamilySafePrefSpec {
  std::string_view pref_name;
  std::string_view label;
  std::string_view description;
  bool target_value;
};

// Returns the canonical list of real Boring Browser / Chromium 159 boolean
// profile prefs locked down by Family Safe Mode.
std::span<const FamilySafePrefSpec> GetFamilySafePrefSpecs();

// Returns the spec matching |pref_name|, or nullptr if not part of the preset.
const FamilySafePrefSpec* FindFamilySafePrefSpec(std::string_view pref_name);

// Minimal abstract pref store so pure C++20 logic works identically against
// Chromium's PrefService and offline C++20 unit test doubles.
class FamilySafePrefStore {
 public:
  virtual ~FamilySafePrefStore() = default;

  virtual bool HasPref(std::string_view pref_name) const = 0;
  virtual bool IsManaged(std::string_view pref_name) const = 0;
  virtual bool HasUserValue(std::string_view pref_name) const = 0;
  virtual bool GetBool(std::string_view pref_name) const = 0;
  virtual void SetBool(std::string_view pref_name, bool value) = 0;
  virtual void ClearUserValue(std::string_view pref_name) = 0;
};

enum class FamilySafeStoreStatus {
  kOk = 0,
  kNotFound,
  kRecoveredPartial,
  kNewerSchemaVersion,
  kFallbackToDefault,
  kReadOnlyOtr,
  kIoError,
};

const char* FamilySafeStoreStatusToString(FamilySafeStoreStatus status);

struct FamilySafePrefSnapshotEntry {
  std::string pref_name;
  bool had_user_value = false;
  bool previous_value = false;
  bool skipped_managed = false;
};

struct FamilySafeModeSnapshot {
  int schema_version = kFamilySafeModeSchemaVersion;
  bool active = false;
  int64_t enabled_at_epoch_sec = 0;
  std::vector<FamilySafePrefSnapshotEntry> entries;

  const FamilySafePrefSnapshotEntry* FindEntry(
      std::string_view pref_name) const;
};

struct FamilySafeParseResult {
  FamilySafeStoreStatus status = FamilySafeStoreStatus::kOk;
  FamilySafeModeSnapshot snapshot;
  size_t dropped_entries = 0;

  bool ok() const { return status == FamilySafeStoreStatus::kOk; }
  bool can_safely_overwrite() const {
    return status != FamilySafeStoreStatus::kNewerSchemaVersion &&
           status != FamilySafeStoreStatus::kIoError &&
           status != FamilySafeStoreStatus::kReadOnlyOtr;
  }
};

struct FamilySafeLoadResult {
  FamilySafeStoreStatus status = FamilySafeStoreStatus::kOk;
  FamilySafeModeSnapshot snapshot;
  size_t dropped_entries = 0;
  std::string backup_path;

  bool ok() const { return status == FamilySafeStoreStatus::kOk; }
  bool can_safely_overwrite() const {
    return status != FamilySafeStoreStatus::kNewerSchemaVersion &&
           status != FamilySafeStoreStatus::kIoError &&
           status != FamilySafeStoreStatus::kReadOnlyOtr;
  }
};

struct FamilySafePrefLiveState {
  std::string pref_name;
  std::string label;
  std::string description;
  bool target_value = true;
  bool current_value = false;
  bool managed = false;
  bool available = false;
  bool hardened = false;
};

struct FamilySafeModeStatus {
  bool active = false;
  bool can_revert = false;
  bool all_unlocked_hardened = false;
  bool drifted = false;
  bool is_off_the_record = false;
  bool newer_schema_version = false;
  bool can_change = false;
  int64_t enabled_at_epoch_sec = 0;
  size_t total_prefs = 0;
  size_t hardened_prefs = 0;
  size_t managed_prefs = 0;
  std::vector<FamilySafePrefLiveState> prefs;
};

struct FamilySafeActionResult {
  FamilySafeStoreStatus status = FamilySafeStoreStatus::kOk;
  size_t changed_prefs = 0;
  size_t skipped_managed_prefs = 0;
  FamilySafeModeSnapshot snapshot;

  bool ok() const { return status == FamilySafeStoreStatus::kOk; }
};

// Serializes |snapshot| into deterministic canonical UTF-8 JSON.
std::string SerializeFamilySafeSnapshot(const FamilySafeModeSnapshot& snapshot);

// Parses UTF-8 JSON into a validated FamilySafeModeSnapshot. Unknown or
// malformed entries are dropped cleanly.
FamilySafeParseResult ParseFamilySafeSnapshot(std::string_view json);

// Evaluates current live protection posture by combining |prefs| with
// persisted |snapshot|.
FamilySafeModeStatus EvaluateFamilySafeMode(
    const FamilySafePrefStore* prefs,
    const FamilySafeModeSnapshot& snapshot,
    bool is_off_the_record,
    bool can_safely_overwrite = true);

// Builds the snapshot to persist before enabling Family Safe Mode. When
// |existing| is already active, preserves original captured baseline values so
// re-applying Family Safe Mode never overwrites the pre-lockdown baseline.
FamilySafeModeSnapshot BuildEnableFamilySafeSnapshot(
    const FamilySafePrefStore* prefs,
    const FamilySafeModeSnapshot& existing,
    int64_t now_epoch_sec = 0);

// Applies Family Safe Mode hardening to all available non-managed prefs in
// |prefs|. Strictly a no-op when |is_off_the_record| is true. Returns the
// number of prefs mutated.
size_t ApplyFamilySafeHardening(FamilySafePrefStore* prefs,
                                bool is_off_the_record,
                                size_t* out_skipped_managed = nullptr);

// Reverts all non-managed prefs captured in |snapshot| back to their exact
// prior values (clearing user overrides for prefs that had none). Strictly a
// no-op when |is_off_the_record| is true or |snapshot.active| is false.
size_t ApplyFamilySafeRevert(FamilySafePrefStore* prefs,
                             const FamilySafeModeSnapshot& snapshot,
                             bool is_off_the_record,
                             size_t* out_skipped_managed = nullptr);

// Profile-scoped atomic JSON snapshot store for
// <Profile>/boring_family_safe_mode.json.
class FamilySafeSnapshotStore {
 public:
  FamilySafeSnapshotStore(std::string profile_dir_utf8, bool is_off_the_record);

  const std::string& profile_dir_utf8() const { return profile_dir_utf8_; }
  std::string file_path_utf8() const;
  bool is_off_the_record() const { return is_off_the_record_; }

  // Reads and validates <Profile>/boring_family_safe_mode.json.
  // In OTR mode, performs strictly read-only access with zero disk writes
  // (never writes a .corrupt.bak quarantine file).
  FamilySafeLoadResult Load() const;

  // Atomically writes <Profile>/boring_family_safe_mode.json.
  // Returns kReadOnlyOtr with zero disk writes in OTR mode.
  FamilySafeStoreStatus Save(const FamilySafeModeSnapshot& snapshot) const;

 private:
  std::string profile_dir_utf8_;
  bool is_off_the_record_ = false;
};

// End-to-end synchronous Enable: loads existing snapshot, persists baseline
// snapshot atomically BEFORE mutating any preference, then applies lockdown
// (respecting managed prefs and OTR read-only guarantees).
FamilySafeActionResult EnableFamilySafeMode(
    const FamilySafeSnapshotStore& store,
    FamilySafePrefStore* prefs,
    int64_t now_epoch_sec = 0);

// End-to-end synchronous Revert: loads snapshot, restores non-managed prefs to
// exact prior values, then atomically marks the snapshot inactive.
FamilySafeActionResult RevertFamilySafeMode(
    const FamilySafeSnapshotStore& store,
    FamilySafePrefStore* prefs);

}  // namespace boring

#endif  // COMPONENTS_BORING_SCAM_FAMILY_SAFE_MODE_H_
