// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_DOWNLOADS_ARCHIVE_INSPECTOR_H_
#define COMPONENTS_BORING_DOWNLOADS_ARCHIVE_INSPECTOR_H_

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace boring::downloads {

// Pure C++20 offline ZIP Central Directory security inspector.
//
// Parses End-of-Central-Directory (EOCD), ZIP64 EOCD Locator / Record, and
// Central Directory File Headers ONLY. It NEVER reads or decompresses member
// payloads, making it strictly immune to zip bombs and decompression exploits.
// Every binary offset and size calculation uses overflow-safe bounds checks.

inline constexpr size_t kMaxEntries = 4096u;
inline constexpr size_t kMaxCentralDirectoryBytes = 16u * 1024u * 1024u;
inline constexpr size_t kMaxFindings = 64u;
inline constexpr size_t kMaxDisplayNameBytes = 256u;
inline constexpr uint64_t kMaxArchiveFileBytes =
    16ULL * 1024ULL * 1024ULL * 1024ULL;
inline constexpr uint64_t kZipBombMinUncompressedBytes =
    100ULL * 1024ULL * 1024ULL;
inline constexpr uint64_t kZipBombMinRatio = 100ULL;

enum class ArchiveVerdict {
  kSafe = 0,
  kCaution,
  kDangerous,
  kCorruptOrTruncated,
};

enum ArchiveThreatFlag : uint32_t {
  kThreatNone = 0u,
  kThreatHiddenExecutable = 1u << 0u,
  kThreatDoubleExtension = 1u << 1u,
  kThreatBidiSpoofing = 1u << 2u,
  kThreatPathTraversal = 1u << 3u,
  kThreatEncryptedEntry = 1u << 4u,
  kThreatEncryptedExecutable = 1u << 5u,
  kThreatNullByteInName = 1u << 6u,
  kThreatEntryLimitExceeded = 1u << 7u,
  kThreatZipBombSuspected = 1u << 8u,
};

struct ArchiveInspectOptions {
  // Maximum Central Directory entries inspected (clamped to [1, kMaxEntries]).
  size_t max_entries = kMaxEntries;
  // Maximum Central Directory bytes read (clamped to
  // [46, kMaxCentralDirectoryBytes]).
  size_t max_central_directory_bytes = kMaxCentralDirectoryBytes;
  // Maximum archive file size accepted for metadata inspection.
  uint64_t max_file_bytes = kMaxArchiveFileBytes;
};

struct ArchiveEntryFinding {
  // Escaped, length-bounded display name safe for UI rendering (control bytes
  // and Unicode bidi overrides are replaced with visible escape tokens).
  std::string display_name;
  // Lowercase detected executable/script/shortcut extension with leading dot
  // (e.g. ".exe", ".lnk"), or empty if none.
  std::string detected_extension;
  // Bitmask of ArchiveThreatFlag values triggered by this entry.
  uint32_t flags = kThreatNone;
  bool is_encrypted = false;
  uint64_t compressed_size = 0;
  uint64_t uncompressed_size = 0;
};

struct ArchiveInspectionResult {
  ArchiveVerdict verdict = ArchiveVerdict::kCorruptOrTruncated;
  bool is_zip64 = false;
  uint64_t archive_size_bytes = 0;
  uint64_t declared_entry_count = 0;
  size_t inspected_entry_count = 0;
  uint64_t total_compressed_bytes = 0;
  uint64_t total_uncompressed_bytes = 0;
  // Aggregate bitmask of ArchiveThreatFlag across all inspected entries and
  // archive-level caps.
  uint32_t threat_flags = kThreatNone;
  bool truncated_by_entry_limit = false;
  bool truncated_by_size_limit = false;
  // Capped at kMaxFindings entries.
  std::vector<ArchiveEntryFinding> findings;
  // Plain-language user warning strings (empty when kSafe; zero em dashes).
  std::vector<std::string> warnings;
  // Concise plain-language summary (zero em dashes).
  std::string summary;
  // Machine-readable diagnostic token when verdict == kCorruptOrTruncated.
  std::string parse_error;
};

// Returns stable ASCII string representation of `verdict`.
std::string_view ArchiveVerdictToString(ArchiveVerdict verdict);

// Escapes NUL, ASCII control characters, and Unicode bidi override/isolate
// sequences in `raw_name` so archive entry names can never spoof UI labels.
std::string SanitizeEntryDisplayName(std::string_view raw_name);

// Inspects an in-memory ZIP / ZIP64 byte buffer using Central Directory
// headers only (zero decompression).
ArchiveInspectionResult InspectZipBytes(
    std::span<const uint8_t> bytes,
    const ArchiveInspectOptions& options = {});

// Convenience overload for raw string buffers.
ArchiveInspectionResult InspectZipBytes(
    std::string_view bytes,
    const ArchiveInspectOptions& options = {});

// Inspects a ZIP / ZIP64 file on disk via strictly bounded tail/Central
// Directory seeks and reads (never reads or decompresses payloads).
ArchiveInspectionResult InspectZipFile(
    const std::filesystem::path& path,
    const ArchiveInspectOptions& options = {});

}  // namespace boring::downloads

#endif  // COMPONENTS_BORING_DOWNLOADS_ARCHIVE_INSPECTOR_H_
