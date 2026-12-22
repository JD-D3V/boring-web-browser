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
#include "base/supports_user_data.h"
#include "base/synchronization/lock.h"
#include "base/thread_annotations.h"
#include "base/time/time.h"
#include "content/public/browser/navigation_throttle.h"
#include "content/public/browser/navigation_throttle_registry.h"

namespace content {
class BrowserContext;
}  // namespace content
#endif  // !defined(BORING_PRIVACY_SHIELDS_THROTTLE_STANDALONE)

namespace boring {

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

  PrivacyShieldsContextState();
  PrivacyShieldsContextState(const PrivacyShieldsContextState&) = delete;
  PrivacyShieldsContextState& operator=(const PrivacyShieldsContextState&) =
      delete;
  ~PrivacyShieldsContextState() override;

  // Evaluates a navigation start or redirect against this profile's active
  // policies and updates the bounded bounce-tracker ledger under `lock_`.
  ShieldsNavigationDecision EvaluateAndRecordNavigation(
      const ShieldsNavigationInput& input);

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
  mutable base::Lock lock_;
  privacy::LocalNetworkPolicy local_network_policy_ GUARDED_BY(lock_);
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
