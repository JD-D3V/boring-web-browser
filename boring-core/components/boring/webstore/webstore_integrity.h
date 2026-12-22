// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_WEBSTORE_WEBSTORE_INTEGRITY_H_
#define COMPONENTS_BORING_WEBSTORE_WEBSTORE_INTEGRITY_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/webstore/chromium_web_store_version.h"

namespace boring::webstore {

// Minimum allowed background update check interval for the bundled helper
// extension (5 hours = 300 minutes, matching Chromium's default cadence).
inline constexpr int kMinBundledUpdateIntervalMinutes = 300;

// Hard resource bounds to prevent malformed inputs from exhausting memory.
inline constexpr size_t kMaxBundledManifestBytes = 256 * 1024;
inline constexpr uint64_t kMaxBundledHelperFileBytes = 8 * 1024 * 1024;
inline constexpr size_t kMaxUpdateUrlBytes = 4096;
inline constexpr size_t kMaxUpdateRedirects = 5;
inline constexpr size_t kSha256DigestBytes = 32;
inline constexpr size_t kSha256HexLength = 64;
inline constexpr size_t kCrxExtensionIdLength = 32;

// Exponential backoff defaults for failed extension update checks.
inline constexpr int64_t kDefaultBackoffBaseSeconds = 300;
inline constexpr int64_t kDefaultBackoffMaxSeconds = 86400;
inline constexpr uint32_t kMaxBackoffExponent = 10;
inline constexpr uint32_t kDefaultBackoffDegradedThreshold = 6;

// Pinned Chrome Web Store update and CRX download hosts (stored without a
// scheme so URL validation always checks scheme, authority, and path apart).
inline constexpr char kCwsUpdateHost[] = "clients2.google.com";
inline constexpr char kCwsUpdatePath[] = "/service/update2/crx";
inline constexpr char kCwsDownloadHost[] = "clients2.googleusercontent.com";

// ============================================================================
// Constant-Time Crypto & File Integrity Verification
// ============================================================================

// Returns true iff `hex` is strictly 64 ASCII hexadecimal characters.
bool IsValidSha256Hex(std::string_view hex);

// Compares two byte strings in constant time when their lengths match.
bool ConstantTimeEquals(std::string_view a, std::string_view b);

// Computes SHA-256 over raw bytes (BoringSSL SHA256 in Chromium, FIPS 180-4
// fallback in standalone C++20 builds).
std::array<uint8_t, kSha256DigestBytes> ComputeSha256(
    std::span<const uint8_t> data);

// Returns lowercase 64-character SHA-256 hex digest of `data`.
std::string ComputeSha256Hex(std::string_view data);

enum class FileVerifyStatus {
  kOk = 0,
  kInvalidExpectedHash,
  kInvalidPath,
  kOpenFailed,
  kReadFailed,
  kFileTooLarge,
  kHashMismatch,
};

struct FileIntegrityResult {
  FileVerifyStatus status = FileVerifyStatus::kOpenFailed;
  bool ok = false;
  std::string actual_sha256_hex;
  uint64_t bytes_read = 0;
  std::string detail;
};

// Verifies an in-memory buffer against an expected 64-hex-char SHA-256 digest
// using constant-time digest comparison.
FileIntegrityResult VerifyBytesSha256(std::string_view content,
                                      std::string_view expected_sha256_hex);

// Streams a regular file (rejecting symlinks, directories, and oversized files)
// and verifies its SHA-256 digest in constant time.
FileIntegrityResult VerifyFileSha256(
    const std::string& file_path,
    std::string_view expected_sha256_hex,
    uint64_t max_bytes = kMaxBundledHelperFileBytes);

// ============================================================================
// Bundled Helper Integrity & Manifest Audit
// ============================================================================

enum class BundledAuditFindingCode {
  kManifestTooLarge = 0,
  kManifestParseError,
  kDuplicateJsonKey,
  kManifestNotObject,
  kInvalidManifestVersion,
  kUpdateUrlPresent,
  kVersionMissingOrMismatch,
  kPublicKeyMissingOrMismatch,
  kDerivedExtensionIdMismatch,
  kCheckIntervalMissing,
  kCheckIntervalTooFrequent,
  kUnexpectedPermission,
  kBroadHostPermission,
  kUnexpectedHostPermission,
  kBroadContentScriptMatch,
  kBroadExternallyConnectable,
  kInvalidCriticalFilePath,
  kCriticalFileHashMismatch,
  kCriticalFileUnreadable,
};

struct BundledAuditFinding {
  BundledAuditFindingCode code = BundledAuditFindingCode::kManifestParseError;
  std::string field;
  std::string detail;
};

struct ExpectedFileHash {
  std::string relative_path;
  std::string expected_sha256_hex;
};

struct InMemoryHelperFile {
  std::string relative_path;
  std::string content;
};

struct BundledHelperAuditInput {
  std::string manifest_json;
  // Optional contents of `scripts/util.js` used to verify the default
  // `update_period_in_minutes` setting.
  std::string util_js_source;
  // Optional explicit check interval in minutes (verified when set).
  std::optional<int> check_interval_minutes;
  // Optional helper root directory on disk for `expected_file_hashes`.
  std::string helper_root_dir;
  // Optional critical helper files whose SHA-256 digests must match.
  std::vector<ExpectedFileHash> expected_file_hashes;
  // Optional in-memory file map checked before disk for `expected_file_hashes`.
  std::vector<InMemoryHelperFile> in_memory_files;
};

struct BundledHelperAuditOptions {
  std::string expected_version = kBundledVersion;
  std::string expected_public_key = kBundledPublicKey;
  std::string expected_extension_id = kBundledId;
  int min_check_interval_minutes = kMinBundledUpdateIntervalMinutes;
  bool require_check_interval = true;
  bool verify_key_and_id = true;
};

struct BundledHelperAuditResult {
  bool ok = false;
  std::string observed_version;
  std::string derived_extension_id;
  std::optional<int> observed_check_interval_minutes;
  size_t verified_file_count = 0;
  std::vector<BundledAuditFinding> findings;
  std::string summary;
};

// Extracts `update_period_in_minutes` from bundled helper JS source, ignoring
// comments and string literals. Returns std::nullopt if absent or malformed.
std::optional<int> ExtractBundledUpdateIntervalMinutes(
    std::string_view util_js_source);

// Audits the bundled Chromium Web Store helper manifest, check interval,
// permission boundaries, key-to-ID binding, and optional critical file hashes.
BundledHelperAuditResult AuditBundledHelperManifest(
    const BundledHelperAuditInput& input,
    const BundledHelperAuditOptions& options = {});

// ============================================================================
// CRX3 Extension ID, Version, Update URL Pinning & Exponential Backoff
// ============================================================================

// Returns true iff `id` is strictly 32 lowercase characters in `[a-p]`.
bool IsValidCrxExtensionId(std::string_view id);

// Derives a 32-character `[a-p]{32}` Chrome extension ID from a base64-encoded
// DER SubjectPublicKeyInfo manifest "key". Returns empty string on error.
std::string DeriveExtensionIdFromPublicKey(std::string_view base64_der_key);

struct ExtensionVersion {
  std::array<uint16_t, 4> parts = {0, 0, 0, 0};
  size_t component_count = 0;
  bool valid = false;
};

// Parses a 1 to 4 component dot-separated Chrome extension version (`0..65535`
// per component, no multi-digit leading zeros or non-digit characters).
bool ParseExtensionVersion(std::string_view version_str, ExtensionVersion* out);

// Compares two parsed versions: returns -1 if a < b, 0 if equal, +1 if a > b.
int CompareExtensionVersions(const ExtensionVersion& a,
                             const ExtensionVersion& b);

// Returns true iff both versions parse strictly and `candidate_version` is
// strictly newer than `current_version`.
bool IsStrictVersionUpgrade(std::string_view current_version,
                            std::string_view candidate_version);

enum class UpdateUrlReason {
  kOk = 0,
  kEmptyOrTooLong,
  kControlOrWhitespaceChar,
  kInsecureScheme,
  kUnsupportedScheme,
  kMalformedUrl,
  kEmbeddedCredentials,
  kBackslashNotAllowed,
  kFragmentNotAllowed,
  kDisallowedHost,
  kDisallowedPort,
  kPathTraversal,
  kDisallowedPath,
  kDisallowedQueryRedirect,
  kExtensionIdMismatchInUrl,
};

struct UpdateUrlValidationResult {
  bool valid = false;
  UpdateUrlReason reason = UpdateUrlReason::kMalformedUrl;
  std::string normalized_host;
  std::string normalized_path;
  std::string detail;
};

// Strictly validates an HTTPS-only Google Chrome Web Store update check URL
// (`clients2.google.com/service/update2/crx`) or CRX payload download URL
// (`clients2.googleusercontent.com/<safe-path>`).
UpdateUrlValidationResult ValidateCwsUpdateUrl(
    std::string_view url,
    std::string_view expected_extension_id = {});

struct UpdateBackoffPolicy {
  int64_t base_delay_seconds = kDefaultBackoffBaseSeconds;
  int64_t max_delay_seconds = kDefaultBackoffMaxSeconds;
  uint32_t max_exponent = kMaxBackoffExponent;
  uint32_t degraded_threshold = kDefaultBackoffDegradedThreshold;
  uint32_t jitter_percent = 0;
};

enum class UpdateBackoffState {
  kReady = 0,
  kRetryScheduled,
  kDegradedPaused,
};

struct UpdateBackoffDiagnostic {
  UpdateBackoffState state = UpdateBackoffState::kReady;
  uint32_t consecutive_failures = 0;
  int64_t next_retry_delay_seconds = 0;
  int64_t next_allowed_at_unix_seconds = 0;
  int64_t remaining_wait_seconds = 0;
  bool retry_allowed_now = true;
  bool capped_at_max = false;
  std::string diagnostic_summary;
};

// Computes overflow-safe exponential backoff diagnostics for failed extension
// update attempts, safely handling system clock rollback.
UpdateBackoffDiagnostic ComputeUpdateBackoff(
    uint32_t consecutive_failures,
    int64_t last_failure_unix_seconds,
    int64_t now_unix_seconds,
    const UpdateBackoffPolicy& policy = {},
    std::string_view jitter_seed = {});

enum class UpdateValidationReason {
  kAllowed = 0,
  kInvalidExtensionId,
  kInsecureUpdateScheme,
  kEmbeddedCredentials,
  kPathTraversal,
  kDisallowedUpdateHost,
  kDisallowedUpdatePort,
  kDisallowedUpdatePath,
  kMalformedUpdateUrl,
  kExtensionIdMismatchInUrl,
  kTooManyRedirects,
  kDisallowedRedirectUrl,
  kInvalidCurrentVersion,
  kInvalidCandidateVersion,
  kVersionReplayOrSame,
  kVersionDowngrade,
  kBackoffActive,
};

struct ExtensionUpdateRequest {
  std::string extension_id;
  std::string update_url;
  // Optional redirect hops or resolved CRX download URLs to validate.
  std::vector<std::string> redirect_urls;
  std::string current_version;
  std::string candidate_version;
  bool allow_initial_install = false;
  uint32_t consecutive_failures = 0;
  int64_t last_failure_unix_seconds = 0;
  int64_t now_unix_seconds = 0;
  UpdateBackoffPolicy backoff_policy;
};

struct ExtensionUpdateValidationResult {
  bool allowed = false;
  UpdateValidationReason reason = UpdateValidationReason::kMalformedUpdateUrl;
  UpdateUrlValidationResult primary_url;
  std::optional<size_t> rejected_redirect_index;
  UpdateBackoffDiagnostic backoff;
  std::string detail;
};

// Validates a CRX3 extension update request: extension ID format, pinned HTTPS
// update and redirect URLs, strict monotonic version progression, and backoff
// gating/diagnostics.
ExtensionUpdateValidationResult ValidateExtensionUpdateRequest(
    const ExtensionUpdateRequest& request);

// ============================================================================
// Extension Update Permission-Escalation Detector
// ============================================================================

enum class PermissionRiskLevel {
  kNone = 0,
  kModerate,
  kHigh,
  kCritical,
};

struct PermissionSet {
  std::vector<std::string> permissions;
  std::vector<std::string> host_permissions;
};

struct PermissionEscalationRequest {
  std::string extension_id;
  std::string extension_name;
  PermissionSet old_manifest;
  PermissionSet new_manifest;
};

struct PermissionEscalationFinding {
  std::string capability;
  std::string category;  // "api_permission" or "host_permission"
  PermissionRiskLevel risk = PermissionRiskLevel::kNone;
  std::string user_warning;
};

struct PermissionEscalationReport {
  bool has_high_risk_escalation = false;
  bool block_silent_update = false;
  PermissionRiskLevel max_risk = PermissionRiskLevel::kNone;
  std::vector<PermissionEscalationFinding> findings;
  std::vector<std::string> newly_added_permissions;
  std::vector<std::string> newly_added_host_permissions;
  std::vector<std::string> removed_permissions;
  std::vector<std::string> removed_host_permissions;
  std::string user_summary;
};

// Compares old vs new extension permissions and host_permissions and flags any
// newly added high-risk capabilities with plain-language warnings so an update
// cannot silently escalate privileges.
PermissionEscalationReport AnalyzePermissionEscalation(
    const PermissionEscalationRequest& request);

// ============================================================================
// String Formatting Helpers
// ============================================================================

const char* FileVerifyStatusToString(FileVerifyStatus status);
const char* BundledAuditFindingCodeToString(BundledAuditFindingCode code);
const char* UpdateUrlReasonToString(UpdateUrlReason reason);
const char* UpdateBackoffStateToString(UpdateBackoffState state);
const char* UpdateValidationReasonToString(UpdateValidationReason reason);
const char* PermissionRiskLevelToString(PermissionRiskLevel level);

}  // namespace boring::webstore

#endif  // COMPONENTS_BORING_WEBSTORE_WEBSTORE_INTEGRITY_H_
