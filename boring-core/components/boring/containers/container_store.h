// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_CONTAINERS_CONTAINER_STORE_H_
#define COMPONENTS_BORING_CONTAINERS_CONTAINER_STORE_H_

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "components/boring/containers/container_model.h"

namespace boring::containers {

// Deterministic JSON persistence and corrupt-JSON recovery for ContainerModel.
//
// Design guarantees:
//   - Canonical, byte-for-byte deterministic UTF-8 JSON output.
//   - Bounded payload size and JSON nesting depth to resist DoS / corruption.
//   - Never crashes or returns an invariant-broken ContainerModel on malformed,
//     truncated, oversized, or partially corrupted JSON.
//   - Atomic disk persistence (<profile>/boring_containers.json via temp file
//     + atomic replace) and `.corrupt.bak` quarantine when loading damaged
//     files from disk.
//   - Forward-compatible schema_version handling: payloads written by newer
//     builds return kNewerSchemaVersion with can_safely_overwrite() == false
//     so callers preserve newer-schema files read-only.
//
// Kept free of Chromium headers so offline unit tests can compile and execute
// the real production code directly.

inline constexpr size_t kMaxStorePayloadBytes = 4 * 1024 * 1024;

enum class StoreParseStatus {
  kOk = 0,
  kRecoveredPartial,
  kNewerSchemaVersion,
  kFallbackToDefault,
};

struct StoreParseResult {
  StoreParseStatus status = StoreParseStatus::kOk;
  ContainerModel model;
  uint64_t parsed_schema_version = kContainerSchemaVersion;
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
  // When true, an unparseable or partially damaged store file is copied to
  // `<path>.corrupt.bak` before recovery so user data can still be inspected.
  bool quarantine_corrupt_file = true;
  // When true and the store file does not yet exist (kNotFound), populates the
  // returned model with all default presets (Personal, Work, Banking,
  // Shopping). When false, returns the minimal default-only model.
  bool seed_default_presets_if_missing = true;
  int64_t now_ms = 0;
};

struct StoreLoadResult {
  StoreIoStatus status = StoreIoStatus::kOk;
  ContainerModel model;
  uint64_t parsed_schema_version = kContainerSchemaVersion;
  size_t repaired_entries = 0;
  size_t dropped_entries = 0;
  // Populated when a corrupt or partially damaged file was quarantined.
  std::string backup_path;

  bool ok() const { return status == StoreIoStatus::kOk; }
  bool can_safely_overwrite() const {
    return status != StoreIoStatus::kNewerSchemaVersion &&
           status != StoreIoStatus::kIoError;
  }
};

// Returns `<profile_dir>/boring_containers.json` encoded as UTF-8.
std::string ProfileStorePathUtf8(std::string_view profile_dir_utf8);

// Serializes |model| to canonical deterministic UTF-8 JSON.
std::string SerializeContainerState(const ContainerModel& model);

// Parses UTF-8 JSON into an invariant-clean ContainerModel, salvaging valid
// containers and rules on partial corruption or falling back to default.
StoreParseResult ParseContainerState(std::string_view json);

// Atomically writes canonical JSON for |model| to |file_path_utf8|.
// When |can_safely_overwrite| is false (read-only guard after loading a
// kNewerSchemaVersion store), refuses to modify disk and returns
// StoreIoStatus::kNewerSchemaVersion.
StoreIoStatus SaveContainerStoreFile(std::string_view file_path_utf8,
                                     const ContainerModel& model,
                                     bool can_safely_overwrite = true);

// Loads and recovers a container store file from |file_path_utf8|.
StoreLoadResult LoadContainerStoreFile(std::string_view file_path_utf8,
                                       const LoadOptions& options = {});

// Copies a damaged store file at |file_path_utf8| to `<path>.corrupt.bak`.
// Blocking disk copy; callers on the UI thread should schedule this on a
// MayBlock ThreadPool sequence.
bool QuarantineContainerStoreFile(std::string_view file_path_utf8,
                                  std::string* out_backup_path = nullptr);

}  // namespace boring::containers

#endif  // COMPONENTS_BORING_CONTAINERS_CONTAINER_STORE_H_
