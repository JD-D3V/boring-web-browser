// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_UPDATE_UPDATE_POLICY_H_
#define COMPONENTS_BORING_UPDATE_UPDATE_POLICY_H_

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace boring::update {

// Pure C++20 automatic update verification, downgrade protection, URL pinning,
// and failure-recovery policy. Kept free of Chromium headers so standalone
// C++20 probes and Chromium 159 builds compile and exercise the exact same
// production code with zero Chromium patches.

inline constexpr size_t kEd25519PublicKeyBytes = 32;
inline constexpr size_t kEd25519SignatureBytes = 64;
inline constexpr size_t kSha256HexLength = 64;
inline constexpr size_t kMaxUpdateUrlLength = 2048;
inline constexpr uint64_t kMaxInstallerBytes = 512ULL * 1024ULL * 1024ULL;
inline constexpr uint64_t kMaxDeltaBytes = 256ULL * 1024ULL * 1024ULL;

inline constexpr int64_t kDefaultBaseBackoffSeconds = 300;       // 5 minutes
inline constexpr int64_t kDefaultMaxBackoffSeconds = 86400;      // 24 hours
inline constexpr uint32_t kDefaultMaxConsecutiveFailures = 3;
inline constexpr int64_t kDefaultMaxFeedAgeSeconds = 30 * 86400; // 30 days
inline constexpr int64_t kDefaultMaxFutureSkewSeconds = 86400;   // 24 hours
inline constexpr int64_t kDefaultCheckIntervalSeconds = 86400;   // 24 hours

// Pinned Boring Browser feed and enclosure hosts (all declared in
// components/boring/protection/connections.json).
inline constexpr std::array<std::string_view, 1> kDefaultAllowedFeedHosts = {
    "jd-d3v.github.io",
};

inline constexpr std::array<std::string_view, 4>
    kDefaultAllowedEnclosureHosts = {
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "jd-d3v.github.io",
};

struct ChromiumVersion {
  uint32_t major = 0;
  uint32_t minor = 0;
  uint32_t build = 0;
  uint32_t patch = 0;

  auto operator<=>(const ChromiumVersion&) const = default;
  bool operator==(const ChromiumVersion&) const = default;
};

// Strict 5-part Boring version:
//   <major>.<minor>.<build>.<patch>.<boring_release>
// Example: 159.0.8154.112.1
struct BoringVersion {
  ChromiumVersion chromium;
  uint32_t boring_release = 0;

  auto operator<=>(const BoringVersion&) const = default;
  bool operator==(const BoringVersion&) const = default;
};

enum class UpdatePolicyDecision {
  kAllow = 0,
  kRejectInvalidCurrentVersion,
  kRejectInvalidCandidateVersion,
  kRejectDowngrade,
  kRejectSameChromiumVersion,
  kRejectMalformedUrl,
  kRejectInsecureScheme,
  kRejectUrlCredentials,
  kRejectUntrustedHost,
  kRejectDisallowedPort,
  kRejectPathTraversal,
  kRejectInvalidPayloadLength,
  kRejectMissingSignature,
  kRejectMalformedSignature,
  kRejectMissingSha256,
  kRejectMalformedSha256,
  kRejectStaleFeed,
  kRejectInvalidDeltaFromVersion,
  kRejectDeltaBaseMismatch,
  kRejectDeltaNotMonotonic,
};

struct UpdateValidationResult {
  UpdatePolicyDecision decision = UpdatePolicyDecision::kAllow;
  std::string detail;

  bool allowed() const { return decision == UpdatePolicyDecision::kAllow; }
};

struct UpdateOffer {
  std::string_view current_version;
  std::string_view candidate_version;
  std::string_view feed_url;
  std::string_view enclosure_url;
  std::string_view ed25519_signature;
  std::string_view expected_sha256;
  uint64_t expected_length_bytes = 0;
  int64_t feed_published_unix_seconds = 0;
  int64_t now_unix_seconds = 0;
};

struct DeltaOffer {
  std::string delta_from_version;
  std::string url;
  std::string ed_signature_b64;
  std::string sha256_hex;
  uint64_t length_bytes = 0;

  bool operator==(const DeltaOffer&) const = default;
};

struct UpdatePolicyConfig {
  bool allow_localhost_http = false;
  bool require_sha256 = true;
  bool enforce_feed_freshness = true;
  uint64_t max_installer_bytes = kMaxInstallerBytes;
  uint64_t max_delta_bytes = kMaxDeltaBytes;
  int64_t max_feed_age_seconds = kDefaultMaxFeedAgeSeconds;
  int64_t max_future_skew_seconds = kDefaultMaxFutureSkewSeconds;
  std::span<const std::string_view> allowed_feed_hosts =
      kDefaultAllowedFeedHosts;
  std::span<const std::string_view> allowed_enclosure_hosts =
      kDefaultAllowedEnclosureHosts;
};

enum class UpdateFailureKind {
  kNone = 0,
  kFeedUnreachable,
  kStaleFeed,
  kDowngradeBlocked,
  kSameChromiumBlocked,
  kInvalidUrl,
  kSignatureMismatch,
  kDigestMismatch,
  kPartialDownload,
  kInstallerFailed,
};

enum class UpdateRecoveryPhase {
  kHealthy = 0,
  kRetryingWithBackoff,
  kStaleFeedWarning,
  kSecurityHold,
  kRollbackRecommended,
};

struct UpdateRecoveryPolicy {
  int64_t base_backoff_seconds = kDefaultBaseBackoffSeconds;
  int64_t max_backoff_seconds = kDefaultMaxBackoffSeconds;
  uint32_t max_consecutive_failures = kDefaultMaxConsecutiveFailures;
  int64_t max_feed_age_seconds = kDefaultMaxFeedAgeSeconds;
  int64_t max_future_skew_seconds = kDefaultMaxFutureSkewSeconds;
  int64_t normal_check_interval_seconds = kDefaultCheckIntervalSeconds;
};

struct UpdateRecoveryState {
  UpdateRecoveryPhase phase = UpdateRecoveryPhase::kHealthy;
  UpdateFailureKind last_failure = UpdateFailureKind::kNone;
  uint32_t consecutive_failures = 0;
  int64_t last_attempt_unix_seconds = 0;
  int64_t next_retry_unix_seconds = 0;
  int64_t last_success_unix_seconds = 0;
  int64_t last_feed_published_unix_seconds = 0;
  bool profile_intact = true;
  std::string last_known_good_version;
  std::string rejected_candidate_version;

  bool operator==(const UpdateRecoveryState& other) const = default;
};

// Strict 5-part Boring version parsing and formatting.
std::optional<BoringVersion> ParseBoringVersion(std::string_view text);
std::string FormatChromiumVersion(const ChromiumVersion& version);
std::string FormatBoringVersion(const BoringVersion& version);

// Enforces strict monotonic upgrades:
//   - Rejects downgrades (candidate < current)
//   - Rejects same-Chromium-version updates (candidate.chromium ==
//     current.chromium), enforcing the Windows Chromium installer invariant
//     that same-version updates fail while the browser is running.
UpdatePolicyDecision EvaluateVersionUpgrade(const BoringVersion& current,
                                            const BoringVersion& candidate);
UpdatePolicyDecision EvaluateVersionUpgrade(std::string_view current_version,
                                            std::string_view candidate_version);

// Validates HTTPS-only pinned feed/enclosure URLs. Rejects HTTP (unless
// allow_localhost_http is explicitly true AND host is loopback), embedded
// credentials, non-allowlisted hosts, disallowed ports, backslashes, control
// chars, fragments, and raw or percent-encoded path traversal.
UpdatePolicyDecision ValidatePinnedUrl(
    std::string_view url,
    std::span<const std::string_view> allowed_hosts,
    bool allow_localhost_http = false);

UpdatePolicyDecision ValidateFeedUrl(std::string_view url,
                                     bool allow_localhost_http = false);

UpdatePolicyDecision ValidateEnclosureUrl(std::string_view url,
                                          bool allow_localhost_http = false);

// Strict canonical RFC 4648 base64 & hex attribute validators.
bool IsValidEd25519PublicKeyBase64(std::string_view encoded_key);
bool IsValidEd25519SignatureBase64(std::string_view encoded_signature);
bool IsValidSha256Hex(std::string_view digest_hex);

// Constant-time case-insensitive comparison of two 64-char SHA-256 hex strings.
bool Sha256HexEquals(std::string_view a, std::string_view b);

// Validates a complete appcast update offer against all policy invariants.
UpdateValidationResult ValidateUpdateOffer(
    const UpdateOffer& offer,
    const UpdatePolicyConfig& config = {});

// Validates an optional binary delta offer from <sparkle:deltas>. Enforces
// the exact same pinned enclosure hosts, strict monotonic versions
// (delta_from_version < target_version and delta_from_version ==
// current_version), strict Ed25519 base64 and SHA-256 hex syntax, and bounded
// delta size cap.
UpdateValidationResult ValidateDeltaOffer(
    const DeltaOffer& delta,
    std::string_view current_version,
    std::string_view target_version,
    const UpdatePolicyConfig& config = {});

// Feed freshness check (rejects missing/stale timestamps and future skew).
bool IsFeedStale(int64_t feed_published_unix_seconds,
                 int64_t now_unix_seconds,
                 const UpdateRecoveryPolicy& policy = {});

// Overflow-safe exponential backoff in seconds (capped at max_backoff_seconds).
int64_t ComputeBackoffSeconds(uint32_t consecutive_failures,
                              const UpdateRecoveryPolicy& policy = {});

// Recovery state machine transitions.
void RecordUpdateFailure(UpdateRecoveryState& state,
                         UpdateFailureKind failure,
                         int64_t now_unix_seconds,
                         std::string_view candidate_version = {},
                         const UpdateRecoveryPolicy& policy = {});

void RecordUpdateSuccess(UpdateRecoveryState& state,
                         std::string_view installed_version,
                         int64_t feed_published_unix_seconds,
                         int64_t now_unix_seconds,
                         const UpdateRecoveryPolicy& policy = {});

bool CanAutoRetryNow(const UpdateRecoveryState& state,
                     int64_t now_unix_seconds);

// Human-readable names and plain-language UI status/recovery copy (zero em
// dashes).
std::string_view DecisionToString(UpdatePolicyDecision decision);
std::string_view FailureKindToString(UpdateFailureKind kind);
std::string_view RecoveryPhaseToString(UpdateRecoveryPhase phase);

std::string FormatRecoveryStatusMessage(const UpdateRecoveryState& state);
std::string FormatRecoveryGuidance(const UpdateRecoveryState& state);

}  // namespace boring::update

#endif  // COMPONENTS_BORING_UPDATE_UPDATE_POLICY_H_
