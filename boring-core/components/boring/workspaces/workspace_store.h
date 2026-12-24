// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_WORKSPACES_WORKSPACE_STORE_H_
#define COMPONENTS_BORING_WORKSPACES_WORKSPACE_STORE_H_

#include <cstddef>
#include <string>
#include <string_view>

#include "components/boring/workspaces/workspace_model.h"

namespace boring::workspaces {

// Deterministic JSON persistence and corrupt-JSON recovery for WorkspaceModel.
//
// Design guarantees:
//   - Canonical, byte-for-byte deterministic JSON output.
//   - Bounded payload size and JSON nesting depth to resist DoS / corruption.
//   - Never crashes or returns an invariant-broken WorkspaceModel on malformed,
//     truncated, oversized, or partially corrupted JSON.
//   - Atomic file replacement on save (temp file + atomic rename) and safe
//     `.corrupt.bak` quarantine when loading unrecoverable files from disk.
//   - Forward-compatible schema_version handling: files written by newer builds
//     return kNewerSchemaVersion so callers avoid silently overwriting them.
//
// Kept free of Chromium headers so offline unit tests can compile and execute
// the real production code directly.

inline constexpr size_t kMaxStorePayloadBytes = 8 * 1024 * 1024;

enum class StoreParseStatus {
  kOk = 0,
  kRecoveredPartial,
  kNewerSchemaVersion,
  kFallbackToDefault,
};

struct StoreParseResult {
  StoreParseStatus status = StoreParseStatus::kOk;
  WorkspaceModel model;
  size_t repaired_entries = 0;
  size_t dropped_entries = 0;

  bool ok() const { return status == StoreParseStatus::kOk; }
  bool can_safely_overwrite() const {
    return status != StoreParseStatus::kNewerSchemaVersion;
  }
};

enum class StoreIoStatus {
  kOk = 0,
  kNotFound,
  kRecoveredPartial,
  kNewerSchemaVersion,
  kFallbackToDefault,
  kIoError,
};

struct LoadOptions {
  // When true, an unparseable or corrupted store file is backed up to
  // `<path>.corrupt.bak` so user data can still be inspected.
  bool quarantine_corrupt_file = true;
};

struct StoreLoadResult {
  StoreIoStatus status = StoreIoStatus::kOk;
  WorkspaceModel model;
  size_t repaired_entries = 0;
  size_t dropped_entries = 0;
  // Populated when a corrupt file was quarantined to a backup path.
  std::string backup_path;

  bool ok() const { return status == StoreIoStatus::kOk; }
  bool can_safely_overwrite() const {
    return status != StoreIoStatus::kNewerSchemaVersion &&
           status != StoreIoStatus::kIoError;
  }
};

// Serializes |model| to canonical deterministic UTF-8 JSON.
std::string SerializeWorkspaceState(const WorkspaceModel& model);

// Parses UTF-8 JSON into an invariant-clean WorkspaceModel, repairing partial
// structural corruption or falling back cleanly to the default workspace.
StoreParseResult ParseWorkspaceState(std::string_view json);

// Atomically writes canonical JSON for |model| to |file_path_utf8|.
StoreIoStatus SaveWorkspaceStoreFile(std::string_view file_path_utf8,
                                     const WorkspaceModel& model);

// Loads and recovers a workspace store file from |file_path_utf8|.
StoreLoadResult LoadWorkspaceStoreFile(std::string_view file_path_utf8,
                                       const LoadOptions& options = {});

}  // namespace boring::workspaces

#endif  // COMPONENTS_BORING_WORKSPACES_WORKSPACE_STORE_H_
