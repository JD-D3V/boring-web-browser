// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_PRIVACY_EPHEMERAL_POLICY_H_
#define COMPONENTS_BORING_PRIVACY_EPHEMERAL_POLICY_H_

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

// Pure C++20 policy and tab ref-count engine for Ephemeral "Forget me when I
// close this site" storage auto-purge.
//
// Design guarantees:
//   - Zero Chromium headers, zero external dependencies beyond
//     privacy_shields_v2, zero network calls, zero disk I/O, zero exceptions,
//     zero logging, zero exit-time destructors.
//   - Strictly bounded state (max 500 entries per user list, bounded tracked
//     tabs/domains).
//   - Only public registrable HTTP(S) domains (eTLD+1) are eligible; non-HTTP
//     schemes, IP literals, localhost, .local, .internal, and bare public
//     suffixes are always rejected.

inline constexpr size_t kMaxEphemeralSiteEntries = 500;
inline constexpr int64_t kDefaultEphemeralGraceSeconds = 5;
inline constexpr size_t kMaxTrackedEphemeralTabs = 4096;
inline constexpr size_t kMaxTrackedEphemeralDomains = 2048;

// Extracts the canonical lowercase registrable domain (eTLD+1) from an HTTP or
// HTTPS URL. Returns an empty string for non-HTTP(S) schemes, malformed URLs,
// IP literals, localhost/loopback, private/intranet/.local/.internal hosts,
// single-label hosts, or bare public suffixes.
std::string NormalizeEphemeralUrl(std::string_view url);

// Normalizes user-entered site text (e.g. "example.com", "sub.example.com", or
// "https://www.example.com/path") to a canonical lowercase registrable domain
// (eTLD+1). Rejects non-HTTP(S) schemes, wildcards, control chars, IP literals,
// localhost, private/intranet hosts, single-label hosts, and bare suffixes.
std::string NormalizeEphemeralSite(std::string_view site_or_url);

struct EphemeralPolicyConfig {
  // When true, all eligible public sites are forgotten after their last tab
  // closes unless explicitly listed in `keep_sites`.
  bool global_enabled = false;
  // Per-site opt-in list (normalized eTLD+1, capped at 500 entries).
  std::set<std::string, std::less<>> ephemeral_sites;
  // Per-site opt-out list kept signed in even when `global_enabled` is true
  // (normalized eTLD+1, capped at 500 entries). Always takes precedence over
  // forgetting so an explicitly kept site is never wiped by mistake.
  std::set<std::string, std::less<>> keep_sites;
};

// Normalizes, deduplicates, and bounds raw preference lists into an
// EphemeralPolicyConfig. Invalid entries are silently ignored.
EphemeralPolicyConfig BuildEphemeralPolicy(
    bool global_enabled,
    const std::vector<std::string>& raw_ephemeral_sites,
    const std::vector<std::string>& raw_keep_sites);

// Returns true when `site_or_url` is an eligible public HTTP(S) eTLD+1 that
// should be purged after all tabs for it close under `policy`.
bool ShouldForgetSite(std::string_view site_or_url,
                      const EphemeralPolicyConfig& policy);

// Outcome of a single tab open/navigate/close event.
struct EphemeralSiteTransition {
  // Populated ONLY when a site's open-tab ref-count drops 1 -> 0 AND
  // ShouldForgetSite(site, policy) is true.
  std::optional<std::string> purge_candidate;
  // Populated when a site's open-tab ref-count rises 0 -> 1 so the runtime
  // cancels any pending 5-second grace timer for that site immediately.
  std::optional<std::string> cancel_pending_purge;
};

// Tracks open-tab reference counts per registrable domain (eTLD+1) for one
// regular (non-OTR) profile and emits purge candidates only on exact 1 -> 0
// transitions.
class EphemeralSiteTracker {
 public:
  EphemeralSiteTracker();
  ~EphemeralSiteTracker();

  void SetPolicy(EphemeralPolicyConfig policy);
  const EphemeralPolicyConfig& policy() const { return policy_; }

  // Low-level ref-count transitions for a site or URL.
  EphemeralSiteTransition OnTabSiteOpened(std::string_view site_or_url);
  EphemeralSiteTransition OnTabSiteLeft(std::string_view site_or_url);

  // Per-tab helpers: record a tab's committed primary main-frame URL or close.
  // Navigating within the same eTLD+1 is a no-op (never emits a purge).
  // Navigating to a different eTLD+1 opens the new site (cancelling its grace
  // timer if 0 -> 1) and leaves the previous site (emitting a purge candidate
  // only on 1 -> 0 when policy matches).
  EphemeralSiteTransition OnTabNavigated(uint64_t tab_id, std::string_view url);
  EphemeralSiteTransition OnTabClosed(uint64_t tab_id);

  size_t OpenTabCountForSite(std::string_view site_or_url) const;
  size_t TrackedTabCount() const { return tab_sites_.size(); }
  size_t ActiveSiteCount() const { return site_ref_counts_.size(); }
  void Reset();

 private:
  EphemeralPolicyConfig policy_;
  std::map<std::string, size_t, std::less<>> site_ref_counts_;
  std::map<uint64_t, std::string> tab_sites_;
};

}  // namespace boring::privacy

#endif  // COMPONENTS_BORING_PRIVACY_EPHEMERAL_POLICY_H_
