// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_PRIVACY_PRIVACY_SHIELDS_THROTTLE_H_
#define COMPONENTS_BORING_PRIVACY_PRIVACY_SHIELDS_THROTTLE_H_

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/privacy/privacy_shields_v2.h"

#if !defined(BORING_PRIVACY_SHIELDS_THROTTLE_STANDALONE)
#include "base/memory/raw_ptr.h"
#include "base/supports_user_data.h"
#include "base/synchronization/lock.h"
#include "base/thread_annotations.h"
#include "base/time/time.h"
#include "components/prefs/pref_change_registrar.h"
#include "content/public/browser/navigation_throttle.h"
#include "content/public/browser/navigation_throttle_registry.h"

namespace content {
class BrowserContext;
}  // namespace content
#endif  // !defined(BORING_PRIVACY_SHIELDS_THROTTLE_STANDALONE)

namespace boring {

// Shared profile list pref name (owned and exposed in Protection UI by the
// privacy settings layer) containing strictly validated lowercase hostnames,
// IP literals, or explicit HTTP(S) origins permitted to bypass Local Network
// Access / PNA blocking for home routers, NAS devices, or local dev servers.
inline constexpr char kBoringLnaAllowlistPref[] =
    "boring.privacy.lna_allowlist";

// Action chosen by PrivacyShieldsThrottle for a navigation start or redirect.
enum class PrivacyShieldsThrottleAction {
  kProceed = 0,
  kBlockRequest,
  kCancelAndIgnore,
};

// Pure C++20 mirror of network::mojom::ReferrerPolicy used by the shared
// decision engine so both Chromium 159 builds and standalone offline probes
// exercise the exact same policy tightening logic.
enum class ShieldReferrerPolicy {
  kAlways = 0,
  kDefault,
  kNoReferrerWhenDowngrade,
  kNever,
  kOrigin,
  kOriginWhenCrossOrigin,
  kStrictOriginWhenCrossOrigin,
  kSameOrigin,
  kStrictOrigin,
};

// Normalized navigation snapshot extracted from content::NavigationHandle on
// WillStartRequest() or WillRedirectRequest().
struct ShieldsNavigationInput {
  bool is_redirect = false;
  bool is_in_primary_main_frame = true;
  bool is_in_main_frame = true;
  bool is_in_prerendered_main_frame = false;
  bool is_renderer_initiated = false;
  bool is_history = false;

  std::string target_url;

  bool has_initiator_origin = false;
  bool initiator_is_opaque = false;
  bool initiator_is_browser_webui = false;
  std::string initiator_origin;

  // Immediate previous hop in the redirect chain (chain[size - 2]) and the
  // hop/origin that initiated that bounce (chain[size - 3], initiator origin,
  // or previous primary main frame URL).
  std::string previous_hop_url;
  std::string bounce_initiator_url;

  std::string current_referrer_url;
  ShieldReferrerPolicy current_referrer_policy = ShieldReferrerPolicy::kDefault;

  // Wall-clock timestamp (ms since Unix epoch), monotonic dwell time on the
  // redirecting hop (ms), and whether the hop accessed storage/cookies.
  int64_t now_ms = 0;
  int64_t hop_dwell_ms = 0;
  bool hop_accessed_storage = false;

  // Optional raw/validated hostnames, IP literals, or origins read from the
  // shared profile pref `kBoringLnaAllowlistPref` ("boring.privacy.lna_allowlist").
  std::vector<std::string> lna_allowlist_entries;
};

// Outcome produced by EvaluateShieldsNavigation() for one navigation phase.
struct ShieldsNavigationDecision {
  PrivacyShieldsThrottleAction action = PrivacyShieldsThrottleAction::kProceed;

  bool evaluated_lna = false;
  privacy::LocalNetworkAccessResult lna_result;

  bool evaluated_referer = false;
  bool should_update_referrer = false;
  std::string updated_referrer_url;
  ShieldReferrerPolicy updated_referrer_policy = ShieldReferrerPolicy::kDefault;
  privacy::RefererResult referer_result;

  bool evaluated_bounce = false;
  privacy::BounceRecordOutcome bounce_outcome =
      privacy::BounceRecordOutcome::kIgnoredNotRedirect;
  privacy::RedirectHopEvent recorded_bounce_event;
};

// Structured validated allowlist derived from "boring.privacy.lna_allowlist".
struct ValidatedLnaAllowlist {
  // Canonical lowercase local/private target hostnames or IP literals (e.g.
  // "192.168.1.1", "localhost", "nas.local", "[::1]").
  std::vector<std::string> target_hosts;
  // Canonical explicit HTTP(S) initiator origins (e.g.
  // "https://dev.example.invalid" or "https://dev.example.invalid:8443").
  std::vector<std::string> initiator_origins;
};

// Strictly validates and normalizes one entry from
// "boring.privacy.lna_allowlist". Accepts bare hostnames/IP literals or
// explicit HTTP(S) origins without credentials, paths, queries, fragments,
// wildcards, or control characters. Returns empty string when invalid.
std::string NormalizeLnaAllowlistEntry(std::string_view raw_entry);

// Validates, deduplicates, and bounds (to kMaxLocalNetworkAllowlistEntries)
// raw allowlist entries into canonical target hosts and initiator origins.
ValidatedLnaAllowlist BuildValidatedLnaAllowlist(
    const std::vector<std::string>& raw_entries);

// Tightens an existing navigation referrer policy without ever weakening a
// stricter policy already requested by the page or browser.
ShieldReferrerPolicy TightenReferrerPolicy(ShieldReferrerPolicy current,
                                           privacy::RefererPolicyMode mode);

// Evaluates local-network port-scan protection, stateful bounce-tracker hop
// recording, and cross-site referer privacy trimming for a navigation start or
// server redirect. Zero network calls, zero disk I/O, zero logging.
ShieldsNavigationDecision EvaluateShieldsNavigation(
    const ShieldsNavigationInput& input,
    const privacy::LocalNetworkPolicy& lna_policy,
    const privacy::RefererPolicyConfig& referer_config,
    privacy::BounceTrackerLedger* bounce_ledger);

// Same as EvaluateShieldsNavigation() using an already-validated allowlist so
// hot-path callers avoid re-parsing and re-normalizing pref entries per load.
ShieldsNavigationDecision EvaluateShieldsNavigationWithValidatedAllowlist(
    const ShieldsNavigationInput& input,
    const privacy::LocalNetworkPolicy& lna_policy,
    const ValidatedLnaAllowlist& validated_allowlist,
    const privacy::RefererPolicyConfig& referer_config,
    privacy::BounceTrackerLedger* bounce_ledger);

#if !defined(BORING_PRIVACY_SHIELDS_THROTTLE_STANDALONE)

// Per-BrowserContext in-memory Privacy Shields v2 state (policies + bounded
// BounceTrackerLedger). Attached via SupportsUserData so regular and
// off-the-record profiles remain strictly isolated and state is destroyed
// cleanly with the BrowserContext (zero disk I/O, zero exit-time destructors).
class PrivacyShieldsContextState : public base::SupportsUserData::Data {
 public:
  // Returns the state attached to `context` on the UI thread, creating it on
  // first access. Returns nullptr when `context` is nullptr.
  static PrivacyShieldsContextState* ForContext(
      content::BrowserContext* context);

  explicit PrivacyShieldsContextState(
      content::BrowserContext* context = nullptr);
  PrivacyShieldsContextState(const PrivacyShieldsContextState&) = delete;
  PrivacyShieldsContextState& operator=(const PrivacyShieldsContextState&) =
      delete;
  ~PrivacyShieldsContextState() override;

  // Evaluates a navigation start or redirect against this profile's active
  // policies (using the cached ValidatedLnaAllowlist when available) and
  // updates the bounded bounce-tracker ledger under `lock_`.
  ShieldsNavigationDecision EvaluateAndRecordNavigation(
      const ShieldsNavigationInput& input);

  // Evaluates a navigation using an explicit pre-validated allowlist (used by
  // off-the-record contexts where PrefChangeRegistrar is never attached).
  ShieldsNavigationDecision EvaluateAndRecordNavigationWithAllowlist(
      const ShieldsNavigationInput& input,
      const ValidatedLnaAllowlist& validated_allowlist);

  // Lazily binds PrefChangeRegistrar on regular (non-OTR) profiles once
  // UserPrefs is initialized, caching the normalized ValidatedLnaAllowlist.
  void EnsureLnaAllowlistCache(content::BrowserContext* context);

  privacy::LocalNetworkPolicy GetLocalNetworkPolicy() const;
  void SetLocalNetworkPolicy(privacy::LocalNetworkPolicy policy);
  bool AddLocalNetworkAllowedOrigin(std::string_view origin);
  bool AddLocalNetworkAllowRule(privacy::LocalNetworkAllowRule rule);

  privacy::RefererPolicyConfig GetRefererPolicyConfig() const;
  void SetRefererPolicyConfig(privacy::RefererPolicyConfig config);

  privacy::BounceRecordOutcome RecordRedirectHop(
      const privacy::RedirectHopEvent& event);
  bool RecordUserInteraction(std::string_view url_or_host,
                             int64_t timestamp_ms);
  std::vector<privacy::BouncePurgeCandidate> CollectSitesDueForStoragePurge(
      int64_t now_ms,
      bool consume_collected = true);
  size_t ExpireStaleEntries(int64_t now_ms);

  bool AddBounceAllowlistedSite(std::string_view url_or_host);
  bool RemoveBounceAllowlistedSite(std::string_view url_or_host);
  bool IsBounceSiteAllowlisted(std::string_view url_or_host) const;

  size_t TrackedSiteCount() const;
  size_t PendingBounceCount() const;
  void Clear();

 private:
  void RefreshLnaAllowlistFromPrefs();

  raw_ptr<content::BrowserContext> browser_context_ = nullptr;
  // Attached strictly to regular (non-OTR) BrowserContexts only; never bound
  // to OffTheRecordProfileImpl whose PrefService tears down before
  // ~SupportsUserData().
  PrefChangeRegistrar lna_pref_registrar_;
  bool lna_cache_initialized_ = false;

  mutable base::Lock lock_;
  privacy::LocalNetworkPolicy local_network_policy_ GUARDED_BY(lock_);
  ValidatedLnaAllowlist cached_lna_allowlist_ GUARDED_BY(lock_);
  privacy::RefererPolicyConfig referer_policy_config_ GUARDED_BY(lock_);
  privacy::BounceTrackerLedger bounce_ledger_ GUARDED_BY(lock_);
};

// Chromium 159 NavigationThrottle wiring Privacy Shields v2 into navigation
// start and redirect phases:
//   1. Blocks public and opaque origins attempting to navigate or redirect
//      into loopback, private RFC1918, CGNAT, link-local metadata, or intranet
//      targets, while allowing local-to-local, private-to-same-private, and
//      per-origin developer allowlist entries.
//   2. Records brief stateful cross-site redirect hops into the per-profile
//      BounceTrackerLedger (thread-safe, UI-thread safe, zero disk I/O).
//   3. Trims cross-site referers, strips HTTPS->HTTP downgrades and known
//      tracker hops, and sanitizes same-site tracking query parameters.
class PrivacyShieldsThrottle : public content::NavigationThrottle {
 public:
  static void MaybeCreateAndAdd(content::NavigationThrottleRegistry& registry);

  explicit PrivacyShieldsThrottle(
      content::NavigationThrottleRegistry& registry);
  PrivacyShieldsThrottle(const PrivacyShieldsThrottle&) = delete;
  PrivacyShieldsThrottle& operator=(const PrivacyShieldsThrottle&) = delete;
  ~PrivacyShieldsThrottle() override;

  // content::NavigationThrottle:
  ThrottleCheckResult WillStartRequest() override;
  ThrottleCheckResult WillRedirectRequest() override;
  const char* GetNameForLogging() override;

 private:
  ThrottleCheckResult EvaluatePhase(bool is_redirect);

  base::TimeTicks last_hop_time_;
};

#endif  // !defined(BORING_PRIVACY_SHIELDS_THROTTLE_STANDALONE)

}  // namespace boring

#endif  // COMPONENTS_BORING_PRIVACY_PRIVACY_SHIELDS_THROTTLE_H_
