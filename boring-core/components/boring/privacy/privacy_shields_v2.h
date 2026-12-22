// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_PRIVACY_PRIVACY_SHIELDS_V2_H_
#define COMPONENTS_BORING_PRIVACY_PRIVACY_SHIELDS_V2_H_

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace boring::privacy {

// Pure C++20 Privacy Shields v2 core engine:
//   1. Local-Network / Private-IP Port-Scan Blocker
//      (`ClassifyHost`, `EvaluateLocalNetworkAccess`)
//   2. Cross-Site Referer Privacy Trimmer
//      (`ComputePrivacyReferer`, `IsKnownBounceOrAdTrackerHost`)
//   3. Stateful Bounce-Tracker Storage Purge Planner
//      (`BounceTrackerLedger`)
//
// Design guarantees:
//   - Zero Chromium headers, zero external dependencies, zero network calls,
//     zero disk I/O, zero exceptions, zero logging, zero exit-time destructors.
//   - Strictly bounded parsing and bounded ledger state (`kMaxTrackedSites`).
//   - Compiles cleanly both standalone (offline C++20 probes) and inside
//     Chromium 159 with strict warning flags.

inline constexpr size_t kMaxUrlLength = 8192;
inline constexpr size_t kMaxHostLength = 255;
inline constexpr size_t kMaxLocalNetworkAllowlistEntries = 256;
inline constexpr size_t kMaxExtraTrackerHosts = 512;
inline constexpr size_t kMaxTrackedSites = 1024;
inline constexpr size_t kMaxAllowlistedSites = 512;

inline constexpr int64_t kDefaultMaxBounceDwellMs = 3000;
inline constexpr int64_t kDefaultPurgeGraceWindowMs = 45LL * 60LL * 1000LL;
inline constexpr int64_t kDefaultInteractionTtlMs =
    45LL * 24LL * 60LL * 60LL * 1000LL;

// ---------------------------------------------------------------------------
// 1. Local-Network / Private-IP Port-Scan Blocker
// ---------------------------------------------------------------------------

enum class NetworkAddressSpace {
  kUnknown = 0,
  kLoopback,
  kPrivate,
  kPublic,
};

enum class HostClassification {
  kInvalid = 0,
  kPublic,
  kLoopbackIpv4,
  kLoopbackHostname,
  kUnspecifiedIpv4,
  kPrivateRfc1918,
  kLinkLocalMetadata,
  kCarrierGradeNat,
  kLoopbackIpv6,
  kUnspecifiedIpv6,
  kUniqueLocalIpv6,
  kLinkLocalIpv6,
  kIpv4MappedLoopback,
  kIpv4MappedPrivate,
  kMdnsLocalHostname,
  kIntranetInternalHostname,
};

struct HostClassificationResult {
  bool valid = false;
  NetworkAddressSpace space = NetworkAddressSpace::kUnknown;
  HostClassification classification = HostClassification::kInvalid;
  // Canonical lowercase host or canonicalized IP literal (IPv4 dotted-quad
  // even when parsed from octal/hex/decimal shorthand, or lowercase IPv6).
  std::string canonical_host;
  // Private-network partition identifier used to enforce private-to-same-
  // private scoping (empty for public/loopback/invalid hosts).
  std::string private_scope;
  bool is_ip_literal = false;
  bool was_obfuscated_ipv4 = false;
};

struct LocalNetworkAllowRule {
  // Exact canonical initiator origin (scheme + host + effective port),
  // e.g. "https://ide.example.invalid" or "https://ide.example.invalid:8443".
  std::string initiator_origin;
  // Optional exact canonical target origin. When empty, the allowlisted
  // initiator may access any local or private target.
  std::string target_origin;
};

struct LocalNetworkPolicy {
  bool enabled = true;
  // Explicit per-origin developer allowlist entries (exact origin match).
  std::vector<std::string> allowed_initiator_origins;
  // Optional initiator->target allowlist pairs for narrower scoping.
  std::vector<LocalNetworkAllowRule> allow_rules;
};

enum class LocalNetworkDecision {
  kAllowedPublicTarget = 0,
  kAllowedPolicyDisabled,
  kAllowedLocalToLocal,
  kAllowedLocalToPrivate,
  kAllowedPrivateToSamePrivate,
  kAllowedByDeveloperAllowlist,
  kBlockedPublicToLoopback,
  kBlockedPublicToPrivate,
  kBlockedPrivateToLoopback,
  kBlockedCrossPrivateScope,
  kBlockedOpaqueToLocalOrPrivate,
  kBlockedInvalidTarget,
};

struct LocalNetworkAccessResult {
  bool allowed = false;
  LocalNetworkDecision decision = LocalNetworkDecision::kBlockedInvalidTarget;
  NetworkAddressSpace initiator_space = NetworkAddressSpace::kUnknown;
  NetworkAddressSpace target_space = NetworkAddressSpace::kUnknown;
  HostClassification target_classification = HostClassification::kInvalid;
  std::string canonical_target_host;
  bool target_was_obfuscated_ipv4 = false;
  std::string reason_detail;
};

// Classifies a raw hostname, IP literal (including octal/hex/decimal/shorthand
// IPv4, IPv6, IPv4-mapped IPv6, and link-local zone IDs), or URL host into its
// network address space and specific classification.
HostClassificationResult ClassifyHost(std::string_view raw_host_or_url);

// Evaluates whether a request from `initiator_url_or_origin` to
// `target_url_or_host` is permitted under local-network port-scan protection.
LocalNetworkAccessResult EvaluateLocalNetworkAccess(
    std::string_view initiator_url_or_origin,
    std::string_view target_url_or_host,
    const LocalNetworkPolicy& policy = {});

// ---------------------------------------------------------------------------
// 2. Cross-Site Referer Privacy Trimmer
// ---------------------------------------------------------------------------

enum class RefererPolicyMode {
  // Default: cross-site referer trimmed to strict origin ("<scheme>://<host>/"),
  // same-site referer sanitized (credentials, fragment, tracking params removed).
  kStrictOriginCrossSite = 0,
  // Strict: cross-site referer stripped completely; same-site still sanitized.
  kNoCrossSiteReferer,
  // Never send Referer on any navigation or request.
  kNeverSendReferer,
};

struct RefererPolicyConfig {
  RefererPolicyMode mode = RefererPolicyMode::kStrictOriginCrossSite;
  bool strip_on_tracker_hops = true;
  bool strip_tracking_params_same_site = true;
  // Additional caller-supplied bounce-tracker or ad-network hostnames
  // (matched on exact host or dot-boundary subdomain).
  std::vector<std::string> extra_tracker_hosts;
};

enum class RefererAction {
  kKeptSameSite = 0,
  kSanitizedSameSite,
  kTrimmedToOrigin,
  kStrippedCrossSiteStrict,
  kStrippedDowngrade,
  kStrippedTrackerHop,
  kStrippedNonHttpSource,
  kStrippedNonHttpDestination,
  kStrippedInvalidOrUnsafe,
  kStrippedByPolicy,
};

struct RefererResult {
  // Final Referer header value, or empty string when stripped/omitted.
  std::string referer;
  RefererAction action = RefererAction::kStrippedInvalidOrUnsafe;
  bool is_same_site = false;
  bool is_downgrade = false;
  bool stripped_credentials = false;
  bool stripped_fragment = false;
  bool stripped_path_and_query = false;
  size_t stripped_tracking_params = 0;
  bool matched_tracker_hop = false;

  bool has_referer() const { return !referer.empty(); }
};

// Computes the privacy-hardened Referer header for a navigation/request from
// `source_url` to `destination_url`.
RefererResult ComputePrivacyReferer(std::string_view source_url,
                                    std::string_view destination_url,
                                    const RefererPolicyConfig& config = {});

// Returns true if `host_or_url` matches the built-in curated bounce-tracker /
// ad-network domain list (exact host or dot-boundary subdomain).
bool IsKnownBounceOrAdTrackerHost(std::string_view host_or_url);

// Returns true if `key` (ASCII case-insensitive, percent-decoded) is a known
// tracking/click-ID query parameter stripped from same-site referers.
bool IsTrackingRefererParam(std::string_view key);

// Extracts the normalized registrable domain (eTLD+1) from a host or URL, or
// empty string for invalid hosts or bare public suffixes. For IP literals or
// single-label hosts like "localhost", returns the canonicalized IP/host.
std::string ExtractRegistrableDomain(std::string_view host_or_url);

// ---------------------------------------------------------------------------
// 3. Stateful Bounce-Tracker Storage Purge Planner
// ---------------------------------------------------------------------------

struct BounceTrackerConfig {
  // Maximum dwell duration (strictly less than this value) for a redirect
  // intermediary to be classified as a brief bounce. Default: 3000 ms (< 3s).
  int64_t max_bounce_dwell_ms = kDefaultMaxBounceDwellMs;
  // Grace period after the first observed stateful bounce before storage is
  // eligible for purge. Default: 45 minutes.
  int64_t purge_grace_window_ms = kDefaultPurgeGraceWindowMs;
  // Lifetime of a recorded user interaction stamp before it expires cleanly.
  // Default: 45 days.
  int64_t interaction_ttl_ms = kDefaultInteractionTtlMs;
  // Hard cap on tracked sites, clamped into [1, kMaxTrackedSites].
  size_t max_tracked_sites = kMaxTrackedSites;
};

struct RedirectHopEvent {
  std::string initiator_url;
  std::string hop_url;
  std::string destination_url;
  int64_t timestamp_ms = 0;
  int64_t dwell_ms = 0;
  bool accessed_storage = true;
  bool had_user_interaction = false;
  bool is_redirect = true;
};

enum class BounceRecordOutcome {
  kRecordedBounce = 0,
  kIgnoredInvalid,
  kIgnoredNotRedirect,
  kIgnoredStateless,
  kIgnoredSameSiteRedirect,
  kIgnoredLongDwell,
  kIgnoredUserEngaged,
  kIgnoredAllowlisted,
};

struct BouncePurgeCandidate {
  // Deduplicated registrable domain (eTLD+1), e.g. "tracker.example.invalid".
  std::string site;
  // Canonical registrable origin, e.g. "https://tracker.example.invalid".
  std::string registrable_origin;
  int64_t first_bounce_ms = 0;
  int64_t last_bounce_ms = 0;
  uint32_t bounce_count = 0;
};

// Bounded, deterministic ledger tracking stateful redirect intermediaries and
// user interactions to plan automatic cookie/storage purges after a grace
// window. Never exceeds `kMaxTrackedSites` (1024) entries.
class BounceTrackerLedger {
 public:
  explicit BounceTrackerLedger(BounceTrackerConfig config = {});

  // Records a navigation hop. Only brief (< 3s) stateful cross-site redirect
  // intermediaries without active user interaction or allowlist exemption are
  // scheduled for future storage purge.
  BounceRecordOutcome RecordRedirectHop(const RedirectHopEvent& event);

  // Records genuine user engagement (click, keypress, form input) on a site,
  // cancelling any pending bounce purge for that registrable domain until the
  // interaction stamp expires.
  bool RecordUserInteraction(std::string_view url_or_host,
                             int64_t timestamp_ms);

  // Returns deterministically sorted, deduplicated registrable sites whose
  // grace window has elapsed at `now_ms`, expiring old interaction stamps
  // cleanly first. When `consume_collected` is true, pending bounce flags on
  // returned candidates are cleared so each bounce cycle is purged once.
  std::vector<BouncePurgeCandidate> CollectSitesDueForStoragePurge(
      int64_t now_ms,
      bool consume_collected = true);

  // Explicitly expires stale user interaction stamps at `now_ms` and removes
  // entries that hold neither an active interaction nor a pending bounce.
  // Returns the number of expired interaction stamps.
  size_t ExpireStaleEntries(int64_t now_ms);

  // User allowlist management (normalized to eTLD+1, bounded to
  // `kMaxAllowlistedSites`). Adding a site also cancels any pending bounce.
  bool AddAllowlistedSite(std::string_view url_or_host);
  bool RemoveAllowlistedSite(std::string_view url_or_host);
  bool IsSiteAllowlisted(std::string_view url_or_host) const;

  // Inspection helpers.
  bool HasActiveUserInteraction(std::string_view url_or_host,
                                int64_t now_ms) const;
  bool HasPendingBounce(std::string_view url_or_host) const;
  size_t TrackedSiteCount() const { return entries_.size(); }
  size_t PendingBounceCount() const;
  size_t AllowlistedSiteCount() const { return allowlisted_sites_.size(); }
  const BounceTrackerConfig& config() const { return config_; }
  void Clear();

 private:
  struct TrackedSiteState {
    std::string scheme = "https";
    bool has_interaction = false;
    int64_t last_interaction_ms = 0;
    bool has_pending_bounce = false;
    int64_t first_bounce_ms = 0;
    int64_t last_bounce_ms = 0;
    uint32_t bounce_count = 0;
    int64_t last_activity_ms = 0;
  };

  bool IsInteractionActiveAt(const TrackedSiteState& state,
                             int64_t now_ms) const;
  void EnsureCapacityForNewSite(int64_t now_ms);

  BounceTrackerConfig config_;
  std::map<std::string, TrackedSiteState, std::less<>> entries_;
  std::set<std::string, std::less<>> allowlisted_sites_;
};

// ---------------------------------------------------------------------------
// Stable ASCII Enum Label Helpers (zero em dashes)
// ---------------------------------------------------------------------------

std::string_view NetworkAddressSpaceToString(NetworkAddressSpace space);
std::string_view HostClassificationToString(HostClassification classification);
std::string_view LocalNetworkDecisionToString(LocalNetworkDecision decision);
std::string_view RefererActionToString(RefererAction action);
std::string_view BounceRecordOutcomeToString(BounceRecordOutcome outcome);

}  // namespace boring::privacy

#endif  // COMPONENTS_BORING_PRIVACY_PRIVACY_SHIELDS_V2_H_
