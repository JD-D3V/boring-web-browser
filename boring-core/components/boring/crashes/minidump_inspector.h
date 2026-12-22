// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_CRASHES_MINIDUMP_INSPECTOR_H_
#define COMPONENTS_BORING_CRASHES_MINIDUMP_INSPECTOR_H_

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace boring::crashes {

// Strictly local, zero-PII Windows Minidump metadata inspector and privacy-safe
// bug report formatter.
//
// Security and privacy invariants:
//   1. Strictly bounded reads (< 64 KiB total per file): parses ONLY the
//      32-byte MINIDUMP_HEADER, bounded MINIDUMP_DIRECTORY entries, and the
//      16-byte header of MINIDUMP_EXCEPTION_STREAM (ThreadId + ExceptionCode).
//      NEVER reads stack memory, heap memory, thread contexts, environment
//      blocks, or module lists (which embed C:\Users\%USERNAME%\ paths).
//   2. Zero network I/O and zero upload paths.
//   3. Strict path-traversal and symlink defenses on Crashpad directory scans
//      and local dump deletion.
//   4. Kept pure C++20 (zero content/ or chrome/ headers) so standalone offline
//      unit probes compile and exercise the exact production code directly.

inline constexpr uint32_t kMinidumpMagic = 0x504D444Du;  // "MDMP" little-endian
inline constexpr size_t kMinidumpHeaderSize = 32;
inline constexpr size_t kMinidumpDirectoryEntrySize = 12;
inline constexpr uint32_t kMinidumpStreamTypeException = 6;
inline constexpr size_t kMinidumpExceptionHeaderSize = 16;

// Hard upper bound on bytes read from any .dmp file (strictly < 64 KiB).
inline constexpr size_t kMaxMinidumpReadBytes = 64 * 1024 - 1;
inline constexpr uint32_t kMaxMinidumpStreams = 512;
inline constexpr size_t kMaxScannedCrashDumps = 64;
inline constexpr size_t kMaxDumpIdLength = 128;

struct MinidumpMetadata {
  bool valid = false;
  std::string error;
  uint16_t format_version = 0;
  uint16_t implementation_version = 0;
  uint32_t stream_count = 0;
  uint32_t time_date_stamp = 0;
  std::string timestamp_utc;
  uint64_t flags = 0;
  bool has_exception = false;
  uint32_t exception_code = 0;
  std::string exception_code_hex;
  std::string exception_name;
  uint32_t exception_thread_id = 0;
  size_t bytes_read = 0;
};

struct CrashDumpRecord {
  // Validated relative Crashpad identifier (e.g. "reports/<uuid>.dmp").
  // Never contains absolute paths or user profile directories.
  std::string id;
  std::string bucket;
  std::string file_name;
  uint64_t file_size_bytes = 0;
  MinidumpMetadata metadata;
};

struct SessionCrashHistory {
  bool available = false;
  bool session_active = false;
  bool crash_loop_detected = false;
  size_t recent_crash_count = 0;
  int64_t last_startup_ms = 0;
  int64_t last_clean_shutdown_ms = 0;
  std::string last_startup_utc;
  std::string last_clean_shutdown_utc;
  std::vector<int64_t> recent_unclean_timestamps_ms;
  std::vector<std::string> recent_unclean_timestamps_utc;
};

struct BugReportContext {
  std::string boring_version;
  std::string chromium_version;
  std::string os_version;
  std::string architecture;
  std::vector<std::string> enabled_switches;
  std::vector<CrashDumpRecord> dumps;
  SessionCrashHistory session_history;
  // Optional OS username to scrub defensively if present in any input string.
  std::string redact_username;
};

// Formats Unix epoch timestamps as ISO-8601 UTC ("YYYY-MM-DDTHH:MM:SSZ"), or
// "unknown" for zero/out-of-range values.
std::string FormatUtcTimestampSeconds(uint64_t unix_seconds);
std::string FormatUtcTimestampMillis(int64_t unix_ms);

// Formats a Windows NTSTATUS / Win32 exception code as uppercase hex
// ("0xC0000005") and maps common codes to symbolic names.
std::string ExceptionCodeToHex(uint32_t code);
std::string ExceptionCodeToName(uint32_t code);

// Parses bounded (< 64 KiB) minidump metadata from an in-memory buffer.
// Never inspects stack/heap/module streams.
MinidumpMetadata ParseMinidumpBytes(std::span<const uint8_t> data);

// Reads strictly bounded (< 64 KiB) header, directory, and exception stream
// header bytes from a local regular .dmp file. Refuses symlinks.
MinidumpMetadata InspectMinidumpFile(const std::filesystem::path& file_path);

// Validates a relative Crashpad dump identifier ("<bucket>/<name>.dmp" or
// "<name>.dmp") against strict allowlisted buckets, filename characters, and
// .dmp extension. Rejects path traversal, drive letters, backslashes, and NUL.
bool IsValidCrashDumpId(std::string_view dump_id);

// Resolves |dump_id| strictly inside |crashpad_dir|, verifying no symlink
// traversal and no escape outside |crashpad_dir|. Returns nullopt on any
// validation failure.
std::optional<std::filesystem::path> ResolveSafeCrashDumpPath(
    const std::filesystem::path& crashpad_dir,
    std::string_view dump_id);

// Scans Crashpad subdirectories (reports, pending, completed, new, and root)
// for regular .dmp files, parses bounded headers, and returns records sorted
// newest-first (capped at |max_entries|).
std::vector<CrashDumpRecord> ScanCrashpadDirectory(
    const std::filesystem::path& crashpad_dir,
    size_t max_entries = kMaxScannedCrashDumps);

// Deletes one validated local .dmp file strictly inside |crashpad_dir|.
// Refuses path traversal, symlinks, non-.dmp files, and directories.
bool DeleteLocalCrashDump(const std::filesystem::path& crashpad_dir,
                          std::string_view dump_id);

// Read-only loader for SessionRecoveryStore's local crash-loop state
// (<profile>/boring_session_crash_state.json). Never reads tab URLs/titles and
// never mutates disk.
SessionCrashHistory LoadSessionCrashHistory(std::string_view profile_dir_utf8,
                                            int64_t now_ms);

// Redacts URLs, Windows/POSIX user home paths, UNC paths, emails, control
// characters, and any explicit username token.
std::string SanitizeForBugReport(std::string_view raw,
                                 std::string_view redact_username = {});

// Builds a deterministic, zero-PII plain-text bug report safe to copy and
// paste into a public issue tracker.
std::string FormatPrivacySafeBugReport(const BugReportContext& context);

}  // namespace boring::crashes

#endif  // COMPONENTS_BORING_CRASHES_MINIDUMP_INSPECTOR_H_
