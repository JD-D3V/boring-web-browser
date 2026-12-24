// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_SHORTCUTS_SHORTCUT_STORE_H_
#define COMPONENTS_BORING_SHORTCUTS_SHORTCUT_STORE_H_

#include <cstddef>
#include <string>
#include <string_view>

#include "components/boring/shortcuts/shortcut_model.h"

namespace boring::shortcuts {

// Pure C++20 deterministic JSON persistence store for custom Boring Browser
// keyboard shortcuts (<profile>/boring_shortcuts.json, schema v1).
//
// Design guarantees:
//   - Zero //chrome/, //content/, //base/, or //ui/ dependencies.
//   - Atomic writes via unique temp file + MoveFileExW/rename.
//   - Corrupt/oversized JSON quarantine to boring_shortcuts.json.corrupt.bak
//     on parse failure (regular profiles only).
//   - Strict validation on both load and save: unsafe Ctrl+Alt, bare/Shift-only
//     printable keys, reserved chords, and duplicates are rejected.
//   - Off-the-record (OTR) profiles are strictly read-only with zero disk writes.

inline constexpr char kShortcutsFileName[] = "boring_shortcuts.json";

enum class ShortcutStoreStatus {
  kOk = 0,
  kNotFound,
  kRecoveredPartial,
  kNewerSchemaVersion,
  kFallbackToDefault,
  kReadOnlyOtr,
  kValidationError,
  kIoError,
};

struct ShortcutParseResult {
  ShortcutStoreStatus status = ShortcutStoreStatus::kOk;
  ShortcutOverrideMap overrides;
  size_t dropped_entries = 0;

  bool ok() const { return status == ShortcutStoreStatus::kOk; }
  bool can_safely_overwrite() const {
    return status != ShortcutStoreStatus::kNewerSchemaVersion &&
           status != ShortcutStoreStatus::kIoError &&
           status != ShortcutStoreStatus::kReadOnlyOtr;
  }
};

struct ShortcutLoadResult {
  ShortcutStoreStatus status = ShortcutStoreStatus::kOk;
  ShortcutOverrideMap overrides;
  size_t dropped_entries = 0;
  std::string backup_path;

  bool ok() const { return status == ShortcutStoreStatus::kOk; }
  bool can_safely_overwrite() const {
    return status != ShortcutStoreStatus::kNewerSchemaVersion &&
           status != ShortcutStoreStatus::kIoError &&
           status != ShortcutStoreStatus::kReadOnlyOtr;
  }
};

struct ShortcutSaveResult {
  ShortcutStoreStatus status = ShortcutStoreStatus::kOk;
  ShortcutValidationResult validation;

  bool ok() const { return status == ShortcutStoreStatus::kOk; }
};

// Serializes validated overrides into deterministic canonical UTF-8 JSON.
std::string SerializeShortcutStore(const ShortcutOverrideMap& overrides);

// Parses UTF-8 JSON into a strictly validated, conflict-free override map.
// Unsafe, unknown, or conflicting entries are dropped back to defaults.
ShortcutParseResult ParseShortcutStore(std::string_view json);

// Serializes the full remappable shortcut catalog plus active bindings into
// canonical JSON ready for Settings / Protection WebUI consumption.
std::string SerializeShortcutSummaryJson(const ShortcutOverrideMap& overrides,
                                         bool is_off_the_record);

// Profile-scoped JSON store for <profile>/boring_shortcuts.json.
class ShortcutStore {
 public:
  ShortcutStore(std::string profile_dir_utf8, bool is_off_the_record);

  const std::string& profile_dir_utf8() const { return profile_dir_utf8_; }
  std::string file_path_utf8() const;
  bool is_off_the_record() const { return is_off_the_record_; }

  // Reads and validates <profile>/boring_shortcuts.json.
  // In OTR mode, performs strictly read-only access with zero disk writes
  // (never writes a .corrupt.bak quarantine file).
  ShortcutLoadResult Load() const;

  // Strictly validates |overrides| and atomically writes
  // <profile>/boring_shortcuts.json. Returns kReadOnlyOtr with zero disk
  // writes when is_off_the_record_ is true, or kValidationError with zero disk
  // writes when any chord violates Windows safety rules or conflicts.
  ShortcutSaveResult Save(const ShortcutOverrideMap& overrides) const;

  // Atomically resets <profile>/boring_shortcuts.json to empty overrides
  // (restoring all built-in defaults). Returns kReadOnlyOtr with zero disk
  // writes in OTR mode.
  ShortcutSaveResult ResetToDefaults() const;

  // Loads effective bindings (defaults overlaid with validated overrides).
  ShortcutOverrideMap LoadEffectiveBindings() const;

  // Loads current bindings and returns Settings WebUI summary JSON.
  std::string BuildSummaryJson() const;

 private:
  std::string profile_dir_utf8_;
  bool is_off_the_record_ = false;
};

}  // namespace boring::shortcuts

#endif  // COMPONENTS_BORING_SHORTCUTS_SHORTCUT_STORE_H_
