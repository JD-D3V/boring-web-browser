// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_FOLDER_COPY_PROFILE_BACKUP_H_
#define COMPONENTS_BORING_FOLDER_COPY_PROFILE_BACKUP_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/folder_copy/folder_sync_crypto.h"

namespace boring::folder_copy {

// Portable, single-file encrypted profile backup (.bbackup).
//
// Security and privacy invariants:
//   - Reuses folder_sync_crypto's authenticated BSYNC01 envelope with scrypt
//     KDF + AES-256-GCM AEAD and distinct domain-separated AAD
//     ("boring-profile-backup-v1"), so BYO folder-sync vaults cannot be
//     replayed as profile backups and vice versa.
//   - Captures ONLY portable, non-sensitive profile sections: bookmarks,
//     allowlisted settings, Cookie Container metadata + proxy configuration
//     (zero cookies), workspaces, custom shortcuts, reader preferences,
//     custom cosmetic/filter rules + user list URLs, and per-site lists.
//   - Strictly excludes cookies, saved passwords, session tokens, bearer
//     tokens, and browsing history; rejects unknown or dangerous manifest keys
//     and any path traversal or non-allowlisted local file targets.
//   - Enforces hard size and item caps (<= 32 MiB decrypted manifest),
//     strict passphrase minimum length, and zero-on-free cleansing of
//     sensitive plaintext/key buffers.
//   - Supports side-effect-free Dry-Run Preview and transactional
//     Rollback-Safe Restore (refused unconditionally in OTR/private mode).
//
// Pure C++20 with zero //chrome/ or //content/ dependencies so Chromium builds,
// standalone runtime probes, and libFuzzer harnesses compile the exact same
// production code.

inline constexpr char kProfileBackupExtension[] = ".bbackup";
inline constexpr char kProfileBackupContextAad[] = "boring-profile-backup-v1";
inline constexpr uint32_t kProfileBackupSchemaVersion = 1;

// Multi-chunk framing header used automatically when a serialized manifest
// exceeds a single BSYNC01 envelope (16 MiB) up to kMaxBackupManifestBytes
// (32 MiB). Backups <= 16 MiB are written directly as a single BSYNC01
// envelope with AAD kProfileBackupContextAad.
inline constexpr std::array<uint8_t, 8> kBackupChunkMagic = {
    'B', 'B', 'K', 'P', '0', '1', '\0', '\0'};
inline constexpr uint16_t kBackupChunkFormatVersion = 1;
inline constexpr size_t kBackupChunkHeaderSize = 16;
inline constexpr uint16_t kMaxBackupChunks = 4;

// Hard caps preventing untrusted .bbackup files from exhausting RAM or CPU.
inline constexpr size_t kMinBackupPassphraseBytes = 10;
inline constexpr size_t kMaxBackupManifestBytes = 32 * 1024 * 1024;
inline constexpr size_t kMaxBackupArchiveBytes =
    kMaxBackupManifestBytes + 64 * 1024;
inline constexpr size_t kMaxBackupBookmarks = 50000;
inline constexpr size_t kMaxBackupSettings = 500;
inline constexpr size_t kMaxBackupContainers = 128;
inline constexpr size_t kMaxBackupWorkspaces = 128;
inline constexpr size_t kMaxBackupShortcuts = 256;
inline constexpr size_t kMaxBackupCustomRules = 20000;
inline constexpr size_t kMaxBackupUserListUrls = 128;
inline constexpr size_t kMaxBackupPerSiteEntriesPerList = 512;
inline constexpr size_t kMaxBackupLocalFiles = 12;
inline constexpr size_t kMaxBackupLocalFileBytes = 4 * 1024 * 1024;
inline constexpr size_t kMaxBackupStringBytes = 32 * 1024;
inline constexpr size_t kMaxBackupJsonDepth = 16;

enum class BackupError {
  kOk = 0,
  kOffTheRecordRefused,
  kWeakPassphrase,
  kPassphraseTooLong,
  kArchiveTooLarge,
  kManifestTooLarge,
  kInvalidFraming,
  kUnsupportedSchemaVersion,
  kWrongPassphraseOrTampered,
  kCryptoFailed,
  kMalformedManifest,
  kForbiddenOrUnknownKey,
  kPathTraversalRejected,
  kInvalidSectionData,
  kInvalidProfileDir,
  kIoFailed,
  kRestoreRolledBack,
};

const char* BackupErrorToString(BackupError err);

// Returns the production .bbackup encryption configuration:
// BSYNC01 with KdfAlgorithm::kScrypt + AeadAlgorithm::kAes256Gcm.
EncryptOptions DefaultProfileBackupEncryptOptions();

// Validates backup passphrase strength (length in [10, 4096], no NUL bytes).
BackupError ValidateBackupPassphrase(std::string_view passphrase,
                                     std::string* reason_out = nullptr);

// Strict allowlist check for portable non-sensitive setting keys.
bool IsAllowedBackupSettingKey(std::string_view key);

// Strict allowlist check for flat profile-local JSON filenames that may be
// backed up and restored transactionally (zero path separators, zero "..").
bool IsAllowedBackupLocalFilename(std::string_view filename);

// Maps legacy archive local filenames to their canonical on-disk target
// filename during restore (e.g., "boring_reader_prefs.json" ->
// "Boring Reader Prefs").
std::string_view ResolveBackupRestoreFilename(std::string_view filename);

// Returns true when |path| is free of path traversal (".."), drive prefixes,
// backslashes, and control characters.
bool IsSafeBackupRelativePath(std::string_view path);

struct BackupBookmark {
  std::string id;
  std::string url;
  std::string title;
  std::string folder_path;
  int64_t position = 0;

  bool operator==(const BackupBookmark& other) const = default;
};

struct BackupContainer {
  std::string id;
  std::string name;
  std::string color;
  std::string icon;
  // Proxy configuration metadata only (never credentials or cookies).
  std::string proxy_mode;
  std::string proxy_host;
  uint16_t proxy_port = 0;
  std::vector<std::string> proxy_bypass_rules;
  std::vector<std::string> site_rules;

  bool operator==(const BackupContainer& other) const = default;
};

struct BackupWorkspace {
  std::string id;
  std::string name;
  std::string color;
  std::string icon;
  bool is_default = false;

  bool operator==(const BackupWorkspace& other) const = default;
};

struct BackupShortcut {
  std::string command_id;
  std::string accelerator;

  bool operator==(const BackupShortcut& other) const = default;
};

struct BackupReaderPrefs {
  bool present = false;
  std::string font_family;
  int font_size_px = 19;
  double line_height = 1.65;
  int column_width_px = 680;
  std::string theme;
  double tts_rate = 1.0;

  bool operator==(const BackupReaderPrefs& other) const = default;
};

struct BackupFilterConfig {
  std::vector<std::string> custom_rules;
  std::vector<std::string> user_list_urls;

  bool operator==(const BackupFilterConfig& other) const = default;
};

struct BackupPerSiteLists {
  std::vector<std::string> blocking_off_sites;
  std::vector<std::string> fingerprint_allowlist;
  std::vector<std::string> lna_allowlist;
  std::vector<std::string> ephemeral_sites;
  std::vector<std::string> ephemeral_keep_sites;
  std::vector<std::string> never_sleep_sites;

  bool operator==(const BackupPerSiteLists& other) const = default;
};

struct BackupLocalFile {
  std::string filename;
  std::string content_json;

  bool operator==(const BackupLocalFile& other) const = default;
};

struct ProfileBackupManifest {
  uint32_t schema_version = kProfileBackupSchemaVersion;
  int64_t created_at_ms = 0;
  std::string browser_version;
  std::vector<BackupBookmark> bookmarks;
  std::map<std::string, std::string> settings;
  std::vector<BackupContainer> containers;
  std::vector<BackupWorkspace> workspaces;
  std::vector<BackupShortcut> shortcuts;
  BackupReaderPrefs reader_prefs;
  BackupFilterConfig filters;
  BackupPerSiteLists per_site_lists;
  std::vector<BackupLocalFile> local_files;

  bool operator==(const ProfileBackupManifest& other) const = default;
};

struct BackupSectionCounts {
  size_t bookmarks = 0;
  size_t settings = 0;
  size_t containers = 0;
  size_t container_site_rules = 0;
  size_t workspaces = 0;
  size_t shortcuts = 0;
  bool has_reader_prefs = false;
  size_t custom_rules = 0;
  size_t user_list_urls = 0;
  size_t per_site_blocking_off = 0;
  size_t per_site_fingerprint_allowlist = 0;
  size_t per_site_lna_allowlist = 0;
  size_t per_site_ephemeral = 0;
  size_t per_site_ephemeral_keep = 0;
  size_t per_site_never_sleep = 0;
  size_t local_files = 0;

  size_t total_per_site_entries() const {
    return per_site_blocking_off + per_site_fingerprint_allowlist +
           per_site_lna_allowlist + per_site_ephemeral +
           per_site_ephemeral_keep + per_site_never_sleep;
  }

  size_t total_items() const {
    return bookmarks + settings + containers + workspaces + shortcuts +
           (has_reader_prefs ? 1u : 0u) + custom_rules + user_list_urls +
           total_per_site_entries();
  }

  bool operator==(const BackupSectionCounts& other) const = default;
};

struct BackupFramingInfo {
  bool is_chunked = false;
  uint16_t chunk_count = 0;
  uint32_t declared_plaintext_bytes = 0;
  std::vector<std::span<const uint8_t>> envelope_chunks;
  std::vector<EnvelopeHeader> envelope_headers;
};

struct BackupCreateResult {
  BackupError error = BackupError::kOk;
  std::string message;
  std::vector<uint8_t> archive_bytes;
  BackupSectionCounts counts;

  bool ok() const { return error == BackupError::kOk; }
};

struct BackupManifestParseResult {
  BackupError error = BackupError::kOk;
  std::string message;
  ProfileBackupManifest manifest;
  BackupSectionCounts counts;

  bool ok() const { return error == BackupError::kOk; }
};

struct BackupPreviewResult {
  BackupError error = BackupError::kOk;
  std::string message;
  uint32_t schema_version = 0;
  int64_t created_at_ms = 0;
  std::string browser_version;
  size_t decrypted_bytes = 0;
  BackupSectionCounts counts;
  std::vector<std::string> local_file_names;

  bool ok() const { return error == BackupError::kOk; }
};

struct RestoreProfileOptions {
  std::string profile_dir_utf8;
  bool is_off_the_record = false;
  // Optional callback invoked after all local profile JSON files are written.
  // Returning false triggers a full rollback of every overwritten/created file.
  std::function<bool(const ProfileBackupManifest&)> apply_profile_hook;
  // Optional deterministic test hook invoked immediately before writing
  // local_files[file_index]. Returning false simulates an I/O write failure.
  std::function<bool(size_t file_index, std::string_view filename)>
      before_write_hook_for_testing;
};

struct BackupRestoreResult {
  BackupError error = BackupError::kOk;
  std::string message;
  bool rolled_back = false;
  bool rollback_succeeded = false;
  size_t files_written = 0;
  BackupSectionCounts counts;
  ProfileBackupManifest manifest;

  bool ok() const { return error == BackupError::kOk; }
};

// Computes exact section item counts for a validated manifest.
BackupSectionCounts ComputeBackupSectionCounts(
    const ProfileBackupManifest& manifest);

// Parses and validates .bbackup archive framing (either a direct BSYNC01
// envelope or a bounded BBKP01 multi-chunk container) without running any KDF.
std::optional<BackupFramingInfo> ParseProfileBackupFraming(
    std::span<const uint8_t> archive_bytes,
    BackupError* error_out = nullptr,
    std::string* message_out = nullptr);

// Validates a ProfileBackupManifest against all caps, allowlists, and safety
// invariants, returning canonical deterministic UTF-8 JSON on success.
BackupError SerializeProfileBackupManifest(const ProfileBackupManifest& manifest,
                                           std::string* json_out,
                                           std::string* message_out = nullptr);

// Strictly parses and validates a decrypted manifest JSON string, enforcing
// <= 32 MiB cap, schema_version == 1, nesting depth <= 16, unknown/dangerous
// key rejection, path traversal checks, and per-section bounds.
BackupManifestParseResult ParseProfileBackupManifest(
    std::string_view manifest_json);

// Validates |manifest|, serializes it, encrypts it into a portable .bbackup
// archive using BSYNC01 + AAD "boring-profile-backup-v1", and scrubs temporary
// plaintext buffers before returning.
BackupCreateResult CreateProfileBackup(
    const ProfileBackupManifest& manifest,
    std::string_view passphrase,
    const EncryptOptions& encrypt_options = DefaultProfileBackupEncryptOptions(),
    bool is_off_the_record = false);

// Creates a .bbackup archive and writes it atomically to |output_path_utf8|.
BackupCreateResult ExportProfileBackupFile(
    std::string_view output_path_utf8,
    const ProfileBackupManifest& manifest,
    std::string_view passphrase,
    const EncryptOptions& encrypt_options = DefaultProfileBackupEncryptOptions(),
    bool is_off_the_record = false);

// Dry-Run Preview: decrypts, validates, and summarizes a .bbackup archive in
// memory without modifying any file on disk. Always cleanses decrypted JSON.
BackupPreviewResult PreviewProfileBackup(std::span<const uint8_t> archive_bytes,
                                         std::string_view passphrase);

// Dry-Run Preview reading a bounded .bbackup file from disk.
BackupPreviewResult PreviewProfileBackupFile(std::string_view archive_path_utf8,
                                             std::string_view passphrase);

// Rollback-Safe Restore:
//   - Refuses OTR/private profiles unconditionally.
//   - Decrypts and validates the entire manifest before touching disk.
//   - Stages backup copies of all pre-existing target profile JSON files before
//     modifying any file.
//   - Rolls back every modified/created file atomically if any write or
//     |apply_profile_hook| fails.
BackupRestoreResult RestoreProfileBackup(std::span<const uint8_t> archive_bytes,
                                         std::string_view passphrase,
                                         const RestoreProfileOptions& options);

// Rollback-Safe Restore reading a bounded .bbackup file from disk.
BackupRestoreResult RestoreProfileBackupFile(
    std::string_view archive_path_utf8,
    std::string_view passphrase,
    const RestoreProfileOptions& options);

}  // namespace boring::folder_copy

#endif  // COMPONENTS_BORING_FOLDER_COPY_PROFILE_BACKUP_H_
