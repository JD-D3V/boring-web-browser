// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_DOWNLOADS_DOWNLOAD_HYGIENE_H_
#define COMPONENTS_BORING_DOWNLOADS_DOWNLOAD_HYGIENE_H_

#include <cstddef>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

namespace boring::downloads {

// Pure C++20 Windows Mark-of-the-Web (MotW) :Zone.Identifier privacy sanitizer.
//
// Security and privacy invariants:
//   1. ZoneId=3 (Internet security zone) is ALWAYS preserved or enforced
//      (ZoneId=4 Restricted Sites is preserved and never downgraded). A crafted,
//      missing, duplicate, or invalid ZoneId can never weaken Mark-of-the-Web
//      below ZoneId=3.
//   2. ReferrerUrl and HostUrl never leak embedded credentials (user:pass@),
//      URL fragments (#...), tracking click IDs (fbclid, gclid, utm_*, etc.),
//      session/auth/signed-URL tokens, or (in default kCollapseToOrigin mode)
//      private URL paths into Windows NTFS file metadata.
//   3. Strict rejection of INI section/key smuggling, CRLF/newline injection,
//      percent-encoded CRLF/NUL, embedded NUL bytes, control characters, and
//      authority backslash confusion.
//   4. Zero external dependencies, zero network calls, zero exceptions.

inline constexpr int kLocalMachineZoneId = 0;
inline constexpr int kIntranetZoneId = 1;
inline constexpr int kTrustedSitesZoneId = 2;
inline constexpr int kInternetZoneId = 3;
inline constexpr int kRestrictedSitesZoneId = 4;

inline constexpr size_t kMaxMotwInputBytes = 64u * 1024u;
inline constexpr size_t kMaxMotwUrlBytes = 4096u;

enum class MotwUrlPrivacyMode {
  // Collapses HTTP(S) ReferrerUrl/HostUrl to "<scheme>://<host>[:port]/"
  // stripping credentials, private paths, query strings, and fragments.
  kCollapseToOrigin = 0,
  // Keeps HTTP(S) path and benign query parameters while stripping
  // credentials, fragments, tracking click IDs, and session/auth tokens.
  kStripSensitiveParts,
  // Omits ReferrerUrl and HostUrl completely, emitting only ZoneId (>= 3).
  kOmitUrls,
};

enum class MotwUrlSanitizeStatus {
  kKept = 0,
  kSanitized,
  kOmittedByPolicy,
  kEmpty,
  kRejectedInjection,
  kRejectedUnsupportedOrInvalid,
};

struct MotwUrlSanitizeResult {
  MotwUrlSanitizeStatus status = MotwUrlSanitizeStatus::kEmpty;
  std::string sanitized_url;
  bool stripped_credentials = false;
  bool stripped_fragment = false;
  bool stripped_path = false;
  size_t stripped_query_params = 0;
  bool rejected_injection = false;

  bool has_url() const { return !sanitized_url.empty(); }
};

struct MotwSanitizeOptions {
  MotwUrlPrivacyMode url_mode = MotwUrlPrivacyMode::kCollapseToOrigin;
  // Minimum enforced ZoneId. Always clamped to [kInternetZoneId,
  // kRestrictedSitesZoneId] so callers cannot weaken MotW below ZoneId=3.
  int min_zone_id = kInternetZoneId;
  // When true (and url_mode != kOmitUrls), emits "HostUrl=about:internet" if
  // HostUrl was absent, invalid, or rejected.
  bool fallback_host_to_about_internet = false;
  // Bounded input limits.
  size_t max_input_bytes = kMaxMotwInputBytes;
  size_t max_url_bytes = kMaxMotwUrlBytes;
};

struct MotwSanitizeResult {
  // Canonical Windows CRLF INI content starting with "[ZoneTransfer]\r\n" and
  // containing "ZoneId=3\r\n" (or "ZoneId=4\r\n").
  std::string sanitized_ini;
  // First numeric ZoneId observed in input, or -1 if missing/unparseable.
  int original_zone_id = -1;
  // Effective ZoneId written to sanitized_ini (always 3 or 4).
  int effective_zone_id = kInternetZoneId;
  // True when ZoneId had to be enforced (missing, invalid, < min_zone_id, > 4).
  bool zone_id_enforced = false;
  std::string sanitized_referrer_url;
  std::string sanitized_host_url;
  bool stripped_credentials = false;
  bool stripped_tracking_or_query = false;
  bool stripped_fragment = false;
  bool stripped_path = false;
  bool dropped_unknown_entries = false;
  bool rejected_injection = false;
  bool modified = false;
  // Plain-language summary (zero em dashes).
  std::string summary;
};

// Returns true when query parameter `key` (case-insensitive, ASCII
// percent-decoded) is a known tracking identifier, auth/session token, signed
// URL parameter, or sensitive credential/PII field that must not be written to
// Windows file metadata.
bool IsSensitiveOrTrackingQueryParam(std::string_view key);

// Sanitizes a single ReferrerUrl or HostUrl for safe inclusion in a Windows
// :Zone.Identifier stream. Rejects CRLF/newline/control/NUL injection,
// percent-encoded CRLF/NUL, authority backslashes, and non-HTTP(S) schemes
// (other than the Windows "about:internet" sentinel and "blob:http(s)://"
// origins).
MotwUrlSanitizeResult SanitizeMotwUrl(std::string_view raw_url,
                                      const MotwSanitizeOptions& options = {});

// Parses and rewrites raw NTFS :Zone.Identifier INI content. Always preserves
// or enforces ZoneId >= 3 (never weakens MotW), sanitizes ReferrerUrl and
// HostUrl, strips unknown or leaking keys (such as HostIpAddress), and rejects
// INI/newline injection attempts.
MotwSanitizeResult SanitizeZoneIdentifier(
    std::string_view raw_ini,
    const MotwSanitizeOptions& options = {});

// Builds canonical sanitized :Zone.Identifier INI content directly from a
// requested ZoneId and raw ReferrerUrl / HostUrl strings.
MotwSanitizeResult BuildZoneIdentifier(
    int requested_zone_id,
    std::string_view referrer_url,
    std::string_view host_url,
    const MotwSanitizeOptions& options = {});

// Constructs the Windows NTFS Alternate Data Stream path
// "<file_path>:Zone.Identifier". Returns std::nullopt if `file_path` is empty,
// contains embedded NUL bytes, or already contains an unexpected stream colon.
std::optional<std::filesystem::path> BuildZoneIdentifierStreamPath(
    const std::filesystem::path& file_path);

// Reads any existing :Zone.Identifier stream on `file_path`, sanitizes it (or
// enforces ZoneId=3 if absent), and writes the canonical result back to
// "<file_path>:Zone.Identifier". Returns false if `file_path` does not refer
// to an existing regular file or the stream cannot be written.
bool SanitizeFileZoneIdentifier(const std::filesystem::path& file_path,
                                MotwSanitizeResult* out_result = nullptr,
                                const MotwSanitizeOptions& options = {});

}  // namespace boring::downloads

#endif  // COMPONENTS_BORING_DOWNLOADS_DOWNLOAD_HYGIENE_H_
