// Copyright 2026 boring. BSD style license.

#include "components/boring/privacy/privacy_shields_throttle.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if !defined(BORING_PRIVACY_SHIELDS_THROTTLE_STANDALONE)
#include "base/containers/flat_set.h"
#include "base/functional/bind.h"
#include "base/supports_user_data.h"
#include "base/synchronization/lock.h"
#include "base/time/time.h"
#include "base/values.h"
#include "components/boring/privacy/bounce_purge_scheduler.h"
#include "components/prefs/pref_service.h"
#include "components/user_prefs/user_prefs.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/browser_thread.h"
#include "content/public/browser/cookie_access_details.h"
#include "content/public/browser/navigation_handle.h"
#include "content/public/browser/render_frame_host.h"
#include "content/public/browser/web_contents.h"
#include "content/public/browser/web_contents_observer.h"
#include "content/public/browser/web_contents_user_data.h"
#include "net/base/net_errors.h"
#include "net/http/http_response_headers.h"
#include "services/network/public/mojom/referrer_policy.mojom-shared.h"
#include "third_party/blink/public/mojom/loader/referrer.mojom.h"
#include "url/gurl.h"
#include "url/origin.h"
#endif  // !defined(BORING_PRIVACY_SHIELDS_THROTTLE_STANDALONE)

namespace boring {

namespace {

constexpr char AsciiLower(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

bool IsAsciiSpace(char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

std::string_view TrimAsciiWhitespace(std::string_view s) {
  while (!s.empty() && IsAsciiSpace(s.front())) {
    s.remove_prefix(1);
  }
  while (!s.empty() && IsAsciiSpace(s.back())) {
    s.remove_suffix(1);
  }
  return s;
}

bool ValidatePortDigits(std::string_view port_str, uint16_t* out_port) {
  if (port_str.empty() || port_str.size() > 5) {
    return false;
  }
  uint32_t value = 0;
  for (char c : port_str) {
    if (c < '0' || c > '9') {
      return false;
    }
    value = value * 10u + static_cast<uint32_t>(c - '0');
  }
  if (value == 0u || value > 65535u) {
    return false;
  }
  *out_port = static_cast<uint16_t>(value);
  return true;
}

bool ContainsString(const std::vector<std::string>& items,
                    std::string_view needle) {
  return std::ranges::any_of(
      items, [&](const std::string& item) { return item == needle; });
}

bool EqualsIgnoreCaseAscii(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) {
    return false;
  }
  for (size_t i = 0; i < a.size(); ++i) {
    if (AsciiLower(a[i]) != AsciiLower(b[i])) {
      return false;
    }
  }
  return true;
}

// Returns true for URL targets that carry a network scheme subject to
// local-network / private-IP port-scan checks (http, https, ws, wss) or bare
// host targets without a scheme. Non-network schemes such as mailto:, about:,
// chrome:, data:, or javascript: are skipped by LNA.
bool IsLocalNetworkTargetCandidate(std::string_view target_url) {
  if (target_url.empty()) {
    return true;
  }
  const size_t scheme_sep = target_url.find("://");
  if (scheme_sep != std::string_view::npos) {
    const std::string_view scheme = target_url.substr(0, scheme_sep);
    return EqualsIgnoreCaseAscii(scheme, "http") ||
           EqualsIgnoreCaseAscii(scheme, "https") ||
           EqualsIgnoreCaseAscii(scheme, "ws") ||
           EqualsIgnoreCaseAscii(scheme, "wss");
  }
  const size_t colon = target_url.find(':');
  if (colon == std::string_view::npos) {
    return true;
  }
  // Distinguish non-authority schemes (e.g. "mailto:user@host", "about:blank")
  // from bare IPv6 literals or host:port targets.
  const std::string_view prefix = target_url.substr(0, colon);
  if (EqualsIgnoreCaseAscii(prefix, "about") ||
      EqualsIgnoreCaseAscii(prefix, "chrome") ||
      EqualsIgnoreCaseAscii(prefix, "chrome-extension") ||
      EqualsIgnoreCaseAscii(prefix, "chrome-untrusted") ||
      EqualsIgnoreCaseAscii(prefix, "data") ||
      EqualsIgnoreCaseAscii(prefix, "devtools") ||
      EqualsIgnoreCaseAscii(prefix, "file") ||
      EqualsIgnoreCaseAscii(prefix, "javascript") ||
      EqualsIgnoreCaseAscii(prefix, "mailto") ||
      EqualsIgnoreCaseAscii(prefix, "tel") ||
      EqualsIgnoreCaseAscii(prefix, "view-source")) {
    return false;
  }
  return true;
}

bool ShouldEvaluateLocalNetworkAccess(const ShieldsNavigationInput& input) {
  if (!IsLocalNetworkTargetCandidate(input.target_url)) {
    return false;
  }
  if (input.is_redirect) {
    // Server-initiated redirects always undergo LNA checks even when the user
    // typed the initial public URL in the omnibox.
    return true;
  }
  if (!input.is_renderer_initiated) {
    // Browser-initiated top-level navigations (omnibox, bookmarks, reload,
    // back/forward UI) express explicit user intent. Subframe navigations
    // still evaluate against the embedding parent origin when available.
    if (input.is_in_main_frame || !input.has_initiator_origin) {
      return false;
    }
  }
  if (input.is_history && !input.has_initiator_origin) {
    // Renderer-initiated history traversal to an entry originally created from
    // browser UI carries no initiator origin in Chromium.
    return false;
  }
  if (input.has_initiator_origin && !input.initiator_is_opaque &&
      input.initiator_is_browser_webui) {
    // Trusted internal chrome:// or devtools:// browser UI links.
    return false;
  }
  return true;
}

std::string ResolveLocalNetworkInitiator(const ShieldsNavigationInput& input) {
  if (input.is_redirect) {
    if (!input.previous_hop_url.empty()) {
      return input.previous_hop_url;
    }
    if (input.has_initiator_origin && !input.initiator_is_opaque &&
        !input.initiator_origin.empty()) {
      return input.initiator_origin;
    }
    return "null";
  }

  if (!input.has_initiator_origin || input.initiator_is_opaque ||
      input.initiator_origin.empty()) {
    return "null";
  }
  return input.initiator_origin;
}

#if !defined(BORING_PRIVACY_SHIELDS_THROTTLE_STANDALONE)

constexpr char kContextStateUserDataKey[] =
    "boring_privacy_shields_context_state";
constexpr char kNavDataUserDataKey[] = "boring_privacy_shields_nav_data";
constexpr size_t kMaxCookieSitesPerNavigation = 64;
constexpr size_t kMaxDeferredHopsPerNavigation = 20;

bool IsBrowserWebUiScheme(std::string_view scheme) {
  return scheme == "chrome" || scheme == "devtools";
}

ShieldReferrerPolicy FromMojomReferrerPolicy(
    network::mojom::ReferrerPolicy policy) {
  switch (policy) {
    case network::mojom::ReferrerPolicy::kAlways:
      return ShieldReferrerPolicy::kAlways;
    case network::mojom::ReferrerPolicy::kDefault:
      return ShieldReferrerPolicy::kDefault;
    case network::mojom::ReferrerPolicy::kNoReferrerWhenDowngrade:
      return ShieldReferrerPolicy::kNoReferrerWhenDowngrade;
    case network::mojom::ReferrerPolicy::kNever:
      return ShieldReferrerPolicy::kNever;
    case network::mojom::ReferrerPolicy::kOrigin:
      return ShieldReferrerPolicy::kOrigin;
    case network::mojom::ReferrerPolicy::kOriginWhenCrossOrigin:
      return ShieldReferrerPolicy::kOriginWhenCrossOrigin;
    case network::mojom::ReferrerPolicy::kStrictOriginWhenCrossOrigin:
      return ShieldReferrerPolicy::kStrictOriginWhenCrossOrigin;
    case network::mojom::ReferrerPolicy::kSameOrigin:
      return ShieldReferrerPolicy::kSameOrigin;
    case network::mojom::ReferrerPolicy::kStrictOrigin:
      return ShieldReferrerPolicy::kStrictOrigin;
  }
  return ShieldReferrerPolicy::kDefault;
}

network::mojom::ReferrerPolicy ToMojomReferrerPolicy(
    ShieldReferrerPolicy policy) {
  switch (policy) {
    case ShieldReferrerPolicy::kAlways:
      return network::mojom::ReferrerPolicy::kAlways;
    case ShieldReferrerPolicy::kDefault:
      return network::mojom::ReferrerPolicy::kDefault;
    case ShieldReferrerPolicy::kNoReferrerWhenDowngrade:
      return network::mojom::ReferrerPolicy::kNoReferrerWhenDowngrade;
    case ShieldReferrerPolicy::kNever:
      return network::mojom::ReferrerPolicy::kNever;
    case ShieldReferrerPolicy::kOrigin:
      return network::mojom::ReferrerPolicy::kOrigin;
    case ShieldReferrerPolicy::kOriginWhenCrossOrigin:
      return network::mojom::ReferrerPolicy::kOriginWhenCrossOrigin;
    case ShieldReferrerPolicy::kStrictOriginWhenCrossOrigin:
      return network::mojom::ReferrerPolicy::kStrictOriginWhenCrossOrigin;
    case ShieldReferrerPolicy::kSameOrigin:
      return network::mojom::ReferrerPolicy::kSameOrigin;
    case ShieldReferrerPolicy::kStrictOrigin:
      return network::mojom::ReferrerPolicy::kStrictOrigin;
  }
  return network::mojom::ReferrerPolicy::kStrictOriginWhenCrossOrigin;
}

// Per-NavigationHandle in-memory tracking of cookie access signals delivered
// via WebContentsObserver::OnCookiesAccessed(), automatically freed when the
// NavigationHandle is destroyed.
struct NavigationShieldsData : public base::SupportsUserData::Data {
  base::flat_set<std::string> cookie_accessed_sites;
  std::vector<privacy::RedirectHopEvent> pending_stateless_hops;
};

NavigationShieldsData* GetNavData(content::NavigationHandle& handle) {
  return static_cast<NavigationShieldsData*>(
      handle.GetUserData(kNavDataUserDataKey));
}

NavigationShieldsData* GetOrCreateNavData(content::NavigationHandle& handle) {
  if (auto* existing = GetNavData(handle)) {
    return existing;
  }
  auto owned = std::make_unique<NavigationShieldsData>();
  NavigationShieldsData* raw = owned.get();
  handle.SetUserData(kNavDataUserDataKey, std::move(owned));
  return raw;
}

// Lightweight per-WebContents observer attached lazily on first throttle
// creation. Captures navigation cookie accesses (which Chromium strips from
// Mojo URLResponseHead headers) and genuine primary-frame user activations for
// the per-profile BounceTrackerLedger without touching disk or network.
class PrivacyShieldsTabObserver
    : public content::WebContentsObserver,
      public content::WebContentsUserData<PrivacyShieldsTabObserver> {
 public:
  ~PrivacyShieldsTabObserver() override = default;

  // content::WebContentsObserver:
  void OnCookiesAccessed(content::NavigationHandle* navigation_handle,
                         const content::CookieAccessDetails& details) override {
    DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
    if (!navigation_handle || !navigation_handle->IsInPrimaryMainFrame() ||
        details.blocked_by_policy ||
        details.cookie_access_result_list.empty()) {
      return;
    }
    if (!details.url.is_valid() || !details.url.SchemeIsHTTPOrHTTPS()) {
      return;
    }
    const std::string site =
        privacy::ExtractRegistrableDomain(details.url.spec());
    if (site.empty()) {
      return;
    }

    NavigationShieldsData* nav_data = GetOrCreateNavData(*navigation_handle);
    if (nav_data->cookie_accessed_sites.size() < kMaxCookieSitesPerNavigation) {
      nav_data->cookie_accessed_sites.insert(site);
    }

    // If an earlier redirect hop in this same navigation arrived before the
    // asynchronous Mojo CookieAccessObserver notification, promote it now.
    if (nav_data->pending_stateless_hops.empty()) {
      return;
    }
    content::BrowserContext* context =
        web_contents() ? web_contents()->GetBrowserContext() : nullptr;
    PrivacyShieldsContextState* state =
        PrivacyShieldsContextState::ForContext(context);
    if (!state) {
      return;
    }

    std::erase_if(
        nav_data->pending_stateless_hops,
        [&](privacy::RedirectHopEvent& hop) {
          if (privacy::ExtractRegistrableDomain(hop.hop_url) != site) {
            return false;
          }
          hop.accessed_storage = true;
          if (state->RecordRedirectHop(hop) ==
              privacy::BounceRecordOutcome::kRecordedBounce) {
            BouncePurgeScheduler::NotifyBounceRecorded(context);
          }
          return true;
        });
  }

  void FrameReceivedUserActivation(
      content::RenderFrameHost* render_frame_host) override {
    DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
    if (!render_frame_host || !render_frame_host->IsInPrimaryMainFrame()) {
      return;
    }
    const GURL& url = render_frame_host->GetLastCommittedURL();
    if (!url.is_valid() || !url.SchemeIsHTTPOrHTTPS()) {
      return;
    }
    content::BrowserContext* context =
        web_contents() ? web_contents()->GetBrowserContext() : nullptr;
    if (auto* state = PrivacyShieldsContextState::ForContext(context)) {
      state->RecordUserInteraction(
          url.spec(), base::Time::Now().InMillisecondsSinceUnixEpoch());
    }
  }

 private:
  explicit PrivacyShieldsTabObserver(content::WebContents* web_contents)
      : content::WebContentsObserver(web_contents),
        content::WebContentsUserData<PrivacyShieldsTabObserver>(*web_contents) {
  }

  friend class content::WebContentsUserData<PrivacyShieldsTabObserver>;
  WEB_CONTENTS_USER_DATA_KEY_DECL();
};

WEB_CONTENTS_USER_DATA_KEY_IMPL(PrivacyShieldsTabObserver);

bool DidRedirectHopAccessStorage(content::NavigationHandle& handle,
                                 std::string_view hop_url) {
  if (const NavigationShieldsData* nav_data = GetNavData(handle)) {
    const std::string hop_site = privacy::ExtractRegistrableDomain(hop_url);
    if (!hop_site.empty() && nav_data->cookie_accessed_sites.contains(hop_site)) {
      return true;
    }
  }
  if (const net::HttpResponseHeaders* response_headers =
          handle.GetResponseHeaders()) {
    if (response_headers->HasHeader("Set-Cookie") ||
        response_headers->HasHeader("Set-Cookie2")) {
      return true;
    }
  }
  return false;
}

void PopulateOriginFromHandle(content::NavigationHandle& handle,
                              ShieldsNavigationInput* input) {
  if (const std::optional<url::Origin>& initiator =
          handle.GetInitiatorOrigin()) {
    input->has_initiator_origin = true;
    input->initiator_is_opaque = initiator->opaque();
    input->initiator_is_browser_webui =
        !initiator->opaque() && IsBrowserWebUiScheme(initiator->scheme());
    input->initiator_origin = initiator->Serialize();
    return;
  }
  if (!handle.IsInMainFrame()) {
    if (content::RenderFrameHost* parent =
            handle.GetParentFrameOrOuterDocument()) {
      const url::Origin& parent_origin = parent->GetLastCommittedOrigin();
      input->has_initiator_origin = true;
      input->initiator_is_opaque = parent_origin.opaque();
      input->initiator_is_browser_webui =
          !parent_origin.opaque() &&
          IsBrowserWebUiScheme(parent_origin.scheme());
      input->initiator_origin = parent_origin.Serialize();
    }
  }
}

PrefService* GetPrefsIfInitialized(content::BrowserContext* context) {
  if (context && user_prefs::UserPrefs::IsInitialized(context)) {
    return user_prefs::UserPrefs::Get(context);
  }
  return nullptr;
}

ValidatedLnaAllowlist ReadValidatedLnaAllowlistFromPrefs(
    const PrefService* prefs) {
  if (!prefs) {
    return {};
  }
  const PrefService::Preference* pref =
      prefs->FindPreference(kBoringLnaAllowlistPref);
  if (!pref || !pref->GetValue() || !pref->GetValue()->is_list()) {
    return {};
  }
  const base::ListValue& entries = pref->GetValue()->GetList();
  if (entries.empty()) {
    return {};
  }
  std::vector<std::string> raw_entries;
  const size_t cap =
      std::min(entries.size(), privacy::kMaxLocalNetworkAllowlistEntries);
  raw_entries.reserve(cap);
  for (const base::Value& entry : entries) {
    if (raw_entries.size() >= privacy::kMaxLocalNetworkAllowlistEntries) {
      break;
    }
    if (const std::string* raw = entry.GetIfString()) {
      raw_entries.push_back(*raw);
    }
  }
  return BuildValidatedLnaAllowlist(raw_entries);
}

#endif  // !defined(BORING_PRIVACY_SHIELDS_THROTTLE_STANDALONE)

}  // namespace

std::string NormalizeLnaAllowlistEntry(std::string_view raw_entry) {
  if (raw_entry.empty() || raw_entry.size() > privacy::kMaxUrlLength + 64u) {
    return {};
  }
  for (unsigned char c : raw_entry) {
    if ((c < 0x20u && c != '\t') || c >= 0x7Fu) {
      return {};
    }
  }
  std::string_view s = TrimAsciiWhitespace(raw_entry);
  if (s.empty() || s.size() > privacy::kMaxUrlLength) {
    return {};
  }
  for (unsigned char c : s) {
    if (c <= 0x20u || c >= 0x7Fu || c == '*' || c == '@' || c == '?' ||
        c == '#' || c == '\\' || c == '"' || c == '\'' || c == '<' ||
        c == '>') {
      return {};
    }
  }

  const size_t scheme_sep = s.find("://");
  if (scheme_sep != std::string_view::npos) {
    const std::string_view raw_scheme = s.substr(0, scheme_sep);
    std::string scheme;
    if (EqualsIgnoreCaseAscii(raw_scheme, "http")) {
      scheme = "http";
    } else if (EqualsIgnoreCaseAscii(raw_scheme, "https")) {
      scheme = "https";
    } else {
      return {};
    }

    std::string_view authority = s.substr(scheme_sep + 3);
    // Permit only an optional single trailing slash (no paths).
    if (!authority.empty() && authority.back() == '/') {
      authority.remove_suffix(1);
    }
    if (authority.empty() || authority.find('/') != std::string_view::npos) {
      return {};
    }

    std::string_view raw_host = authority;
    uint16_t port = 0;
    bool has_port = false;
    if (authority.front() == '[') {
      const size_t close = authority.find(']');
      if (close == std::string_view::npos) {
        return {};
      }
      raw_host = authority.substr(0, close + 1);
      const std::string_view rest = authority.substr(close + 1);
      if (!rest.empty()) {
        if (rest[0] != ':' || !ValidatePortDigits(rest.substr(1), &port)) {
          return {};
        }
        has_port = true;
      }
    } else {
      const size_t colon = authority.find(':');
      if (colon != std::string_view::npos) {
        if (authority.find(':', colon + 1) != std::string_view::npos) {
          return {};
        }
        raw_host = authority.substr(0, colon);
        if (!ValidatePortDigits(authority.substr(colon + 1), &port)) {
          return {};
        }
        has_port = true;
      }
    }

    const privacy::HostClassificationResult info =
        privacy::ClassifyHost(raw_host);
    if (!info.valid || info.canonical_host.empty()) {
      return {};
    }
    std::string out = scheme + "://" + info.canonical_host;
    const uint16_t default_port = (scheme == "https") ? 443u : 80u;
    if (has_port && port != default_port) {
      out.push_back(':');
      out.append(std::to_string(port));
    }
    return out;
  }

  // Bare hostname or IP literal (no scheme, no slash).
  if (s.size() > privacy::kMaxHostLength ||
      s.find('/') != std::string_view::npos) {
    return {};
  }
  const privacy::HostClassificationResult info = privacy::ClassifyHost(s);
  if (!info.valid || info.canonical_host.empty()) {
    return {};
  }
  return info.canonical_host;
}

ValidatedLnaAllowlist BuildValidatedLnaAllowlist(
    const std::vector<std::string>& raw_entries) {
  ValidatedLnaAllowlist out;
  const size_t limit =
      std::min(raw_entries.size(), privacy::kMaxLocalNetworkAllowlistEntries);
  for (size_t i = 0; i < limit; ++i) {
    const std::string normalized = NormalizeLnaAllowlistEntry(raw_entries[i]);
    if (normalized.empty()) {
      continue;
    }
    const size_t scheme_sep = normalized.find("://");
    const privacy::HostClassificationResult info =
        privacy::ClassifyHost(normalized);
    if (!info.valid || info.canonical_host.empty()) {
      continue;
    }
    if (info.space == privacy::NetworkAddressSpace::kLoopback ||
        info.space == privacy::NetworkAddressSpace::kPrivate) {
      if (out.target_hosts.size() < privacy::kMaxLocalNetworkAllowlistEntries &&
          !ContainsString(out.target_hosts, info.canonical_host)) {
        out.target_hosts.push_back(info.canonical_host);
      }
    } else if (scheme_sep != std::string_view::npos &&
               info.space == privacy::NetworkAddressSpace::kPublic) {
      // Only explicit scheme://host[:port] public origins may allowlist an
      // initiator origin; bare public hostnames never unlock local network
      // access.
      if (out.initiator_origins.size() <
              privacy::kMaxLocalNetworkAllowlistEntries &&
          !ContainsString(out.initiator_origins, normalized)) {
        out.initiator_origins.push_back(normalized);
      }
    }
  }
  return out;
}

ShieldReferrerPolicy TightenReferrerPolicy(ShieldReferrerPolicy current,
                                           privacy::RefererPolicyMode mode) {
  if (mode == privacy::RefererPolicyMode::kNeverSendReferer) {
    return ShieldReferrerPolicy::kNever;
  }
  switch (current) {
    case ShieldReferrerPolicy::kNever:
      return ShieldReferrerPolicy::kNever;
    case ShieldReferrerPolicy::kSameOrigin:
      return ShieldReferrerPolicy::kSameOrigin;
    case ShieldReferrerPolicy::kStrictOrigin:
      return ShieldReferrerPolicy::kStrictOrigin;
    case ShieldReferrerPolicy::kOrigin:
      // Tighten origin -> strict-origin so HTTPS->HTTP downgrades never leak.
      return ShieldReferrerPolicy::kStrictOrigin;
    case ShieldReferrerPolicy::kStrictOriginWhenCrossOrigin:
    case ShieldReferrerPolicy::kOriginWhenCrossOrigin:
    case ShieldReferrerPolicy::kNoReferrerWhenDowngrade:
    case ShieldReferrerPolicy::kAlways:
    case ShieldReferrerPolicy::kDefault:
      return ShieldReferrerPolicy::kStrictOriginWhenCrossOrigin;
  }
  return ShieldReferrerPolicy::kStrictOriginWhenCrossOrigin;
}

ShieldsNavigationDecision EvaluateShieldsNavigation(
    const ShieldsNavigationInput& input,
    const privacy::LocalNetworkPolicy& lna_policy,
    const privacy::RefererPolicyConfig& referer_config,
    privacy::BounceTrackerLedger* bounce_ledger) {
  const ValidatedLnaAllowlist validated_allowlist =
      input.lna_allowlist_entries.empty()
          ? ValidatedLnaAllowlist{}
          : BuildValidatedLnaAllowlist(input.lna_allowlist_entries);
  return EvaluateShieldsNavigationWithValidatedAllowlist(
      input, lna_policy, validated_allowlist, referer_config, bounce_ledger);
}

ShieldsNavigationDecision EvaluateShieldsNavigationWithValidatedAllowlist(
    const ShieldsNavigationInput& input,
    const privacy::LocalNetworkPolicy& lna_policy,
    const ValidatedLnaAllowlist& validated_allowlist,
    const privacy::RefererPolicyConfig& referer_config,
    privacy::BounceTrackerLedger* bounce_ledger) {
  ShieldsNavigationDecision decision;

  // 1. Local-Network / Private-IP Port-Scan Blocker.
  if (ShouldEvaluateLocalNetworkAccess(input)) {
    decision.evaluated_lna = true;
    const std::string initiator = ResolveLocalNetworkInitiator(input);

    const privacy::LocalNetworkPolicy* effective_policy_ptr = &lna_policy;
    privacy::LocalNetworkPolicy merged_lna_policy;
    if (!validated_allowlist.initiator_origins.empty()) {
      merged_lna_policy = lna_policy;
      for (const std::string& origin : validated_allowlist.initiator_origins) {
        if (merged_lna_policy.allowed_initiator_origins.size() >=
            privacy::kMaxLocalNetworkAllowlistEntries) {
          break;
        }
        if (!ContainsString(merged_lna_policy.allowed_initiator_origins,
                            origin)) {
          merged_lna_policy.allowed_initiator_origins.push_back(origin);
        }
      }
      effective_policy_ptr = &merged_lna_policy;
    }

    decision.lna_result = privacy::EvaluateLocalNetworkAccess(
        initiator, input.target_url, *effective_policy_ptr);
    if (!decision.lna_result.allowed &&
        decision.lna_result.decision !=
            privacy::LocalNetworkDecision::kBlockedInvalidTarget &&
        !decision.lna_result.canonical_target_host.empty() &&
        ContainsString(validated_allowlist.target_hosts,
                       decision.lna_result.canonical_target_host)) {
      decision.lna_result.allowed = true;
      decision.lna_result.decision =
          privacy::LocalNetworkDecision::kAllowedByDeveloperAllowlist;
      decision.lna_result.reason_detail =
          "Allowed by user Local Network Access allowlist entry.";
    }
    if (!decision.lna_result.allowed) {
      decision.action = input.is_in_prerendered_main_frame
                            ? PrivacyShieldsThrottleAction::kCancelAndIgnore
                            : PrivacyShieldsThrottleAction::kBlockRequest;
      return decision;
    }
  }

  // 2. Stateful Bounce-Tracker Ledger (primary main frame redirects only).
  if (input.is_redirect && input.is_in_primary_main_frame &&
      !input.previous_hop_url.empty()) {
    privacy::RedirectHopEvent event;
    event.initiator_url = input.bounce_initiator_url;
    event.hop_url = input.previous_hop_url;
    event.destination_url = input.target_url;
    event.timestamp_ms = input.now_ms;
    event.dwell_ms = std::max<int64_t>(0, input.hop_dwell_ms);
    event.accessed_storage = input.hop_accessed_storage;
    // Server-side redirects never commit a document for the user to interact
    // with; genuine prior interactions are checked inside BounceTrackerLedger.
    event.had_user_interaction = false;
    event.is_redirect = true;

    decision.recorded_bounce_event = event;
    if (bounce_ledger != nullptr) {
      decision.evaluated_bounce = true;
      decision.bounce_outcome = bounce_ledger->RecordRedirectHop(event);
    }
  }

  // 3. Cross-Site Referer Privacy Trimmer.
  if (!input.current_referrer_url.empty() &&
      input.current_referrer_policy != ShieldReferrerPolicy::kNever) {
    decision.evaluated_referer = true;
    decision.referer_result = privacy::ComputePrivacyReferer(
        input.current_referrer_url, input.target_url, referer_config);

    // On redirects, strip the referer completely if the intermediate hop was a
    // known bounce or ad tracker even when the original referrer was benign.
    if (input.is_redirect && referer_config.strip_on_tracker_hops &&
        decision.referer_result.has_referer() &&
        !input.previous_hop_url.empty()) {
      const privacy::RefererResult hop_check = privacy::ComputePrivacyReferer(
          input.previous_hop_url, input.target_url, referer_config);
      if (hop_check.matched_tracker_hop) {
        decision.referer_result.referer.clear();
        decision.referer_result.matched_tracker_hop = true;
        decision.referer_result.action =
            privacy::RefererAction::kStrippedTrackerHop;
      }
    }

    if (!decision.referer_result.has_referer()) {
      decision.should_update_referrer = true;
      decision.updated_referrer_url.clear();
      decision.updated_referrer_policy = ShieldReferrerPolicy::kNever;
    } else {
      const ShieldReferrerPolicy tightened = TightenReferrerPolicy(
          input.current_referrer_policy, referer_config.mode);
      decision.updated_referrer_url = decision.referer_result.referer;
      decision.updated_referrer_policy = tightened;
      decision.should_update_referrer =
          (decision.updated_referrer_url != input.current_referrer_url) ||
          (decision.updated_referrer_policy != input.current_referrer_policy);
    }
  }

  return decision;
}

#if !defined(BORING_PRIVACY_SHIELDS_THROTTLE_STANDALONE)

// static
PrivacyShieldsContextState* PrivacyShieldsContextState::ForContext(
    content::BrowserContext* context) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!context) {
    return nullptr;
  }
  auto* existing = static_cast<PrivacyShieldsContextState*>(
      context->GetUserData(kContextStateUserDataKey));
  if (existing) {
    existing->EnsureLnaAllowlistCache(context);
    return existing;
  }
  auto owned = std::make_unique<PrivacyShieldsContextState>(context);
  PrivacyShieldsContextState* raw = owned.get();
  context->SetUserData(kContextStateUserDataKey, std::move(owned));
  return raw;
}

PrivacyShieldsContextState::PrivacyShieldsContextState(
    content::BrowserContext* context)
    : browser_context_(context) {
  EnsureLnaAllowlistCache(context);
}

PrivacyShieldsContextState::~PrivacyShieldsContextState() {
  lna_pref_registrar_.Reset();
  browser_context_ = nullptr;
}

void PrivacyShieldsContextState::EnsureLnaAllowlistCache(
    content::BrowserContext* context) {
  // Never bind PrefChangeRegistrar to an OTR BrowserContext because
  // ~OffTheRecordProfileImpl() destroys its PrefService before
  // ~SupportsUserData() runs.
  if (!context || context->IsOffTheRecord() || lna_cache_initialized_) {
    return;
  }
  PrefService* prefs = GetPrefsIfInitialized(context);
  if (!prefs) {
    return;
  }
  lna_pref_registrar_.Init(prefs);
  if (prefs->FindPreference(kBoringLnaAllowlistPref)) {
    lna_pref_registrar_.Add(
        kBoringLnaAllowlistPref,
        base::BindRepeating(
            &PrivacyShieldsContextState::RefreshLnaAllowlistFromPrefs,
            base::Unretained(this)));
  }
  RefreshLnaAllowlistFromPrefs();
  lna_cache_initialized_ = true;
}

void PrivacyShieldsContextState::RefreshLnaAllowlistFromPrefs() {
  ValidatedLnaAllowlist refreshed =
      ReadValidatedLnaAllowlistFromPrefs(lna_pref_registrar_.prefs());
  base::AutoLock auto_lock(lock_);
  cached_lna_allowlist_ = std::move(refreshed);
}

ShieldsNavigationDecision
PrivacyShieldsContextState::EvaluateAndRecordNavigation(
    const ShieldsNavigationInput& input) {
  base::AutoLock auto_lock(lock_);
  if (!input.lna_allowlist_entries.empty()) {
    return EvaluateShieldsNavigation(input, local_network_policy_,
                                     referer_policy_config_, &bounce_ledger_);
  }
  return EvaluateShieldsNavigationWithValidatedAllowlist(
      input, local_network_policy_, cached_lna_allowlist_,
      referer_policy_config_, &bounce_ledger_);
}

ShieldsNavigationDecision
PrivacyShieldsContextState::EvaluateAndRecordNavigationWithAllowlist(
    const ShieldsNavigationInput& input,
    const ValidatedLnaAllowlist& validated_allowlist) {
  base::AutoLock auto_lock(lock_);
  return EvaluateShieldsNavigationWithValidatedAllowlist(
      input, local_network_policy_, validated_allowlist, referer_policy_config_,
      &bounce_ledger_);
}

privacy::LocalNetworkPolicy PrivacyShieldsContextState::GetLocalNetworkPolicy()
    const {
  base::AutoLock auto_lock(lock_);
  return local_network_policy_;
}

void PrivacyShieldsContextState::SetLocalNetworkPolicy(
    privacy::LocalNetworkPolicy policy) {
  base::AutoLock auto_lock(lock_);
  if (policy.allowed_initiator_origins.size() >
      privacy::kMaxLocalNetworkAllowlistEntries) {
    policy.allowed_initiator_origins.resize(
        privacy::kMaxLocalNetworkAllowlistEntries);
  }
  if (policy.allow_rules.size() > privacy::kMaxLocalNetworkAllowlistEntries) {
    policy.allow_rules.resize(privacy::kMaxLocalNetworkAllowlistEntries);
  }
  local_network_policy_ = std::move(policy);
}

bool PrivacyShieldsContextState::AddLocalNetworkAllowedOrigin(
    std::string_view origin) {
  if (origin.empty() || origin.size() > privacy::kMaxUrlLength) {
    return false;
  }
  base::AutoLock auto_lock(lock_);
  if (std::ranges::contains(local_network_policy_.allowed_initiator_origins,
                            origin)) {
    return true;
  }
  if (local_network_policy_.allowed_initiator_origins.size() >=
      privacy::kMaxLocalNetworkAllowlistEntries) {
    return false;
  }
  local_network_policy_.allowed_initiator_origins.emplace_back(origin);
  return true;
}

bool PrivacyShieldsContextState::AddLocalNetworkAllowRule(
    privacy::LocalNetworkAllowRule rule) {
  if (rule.initiator_origin.empty() ||
      rule.initiator_origin.size() > privacy::kMaxUrlLength ||
      rule.target_origin.size() > privacy::kMaxUrlLength) {
    return false;
  }
  base::AutoLock auto_lock(lock_);
  if (local_network_policy_.allow_rules.size() >=
      privacy::kMaxLocalNetworkAllowlistEntries) {
    return false;
  }
  local_network_policy_.allow_rules.push_back(std::move(rule));
  return true;
}

privacy::RefererPolicyConfig
PrivacyShieldsContextState::GetRefererPolicyConfig() const {
  base::AutoLock auto_lock(lock_);
  return referer_policy_config_;
}

void PrivacyShieldsContextState::SetRefererPolicyConfig(
    privacy::RefererPolicyConfig config) {
  base::AutoLock auto_lock(lock_);
  if (config.extra_tracker_hosts.size() > privacy::kMaxExtraTrackerHosts) {
    config.extra_tracker_hosts.resize(privacy::kMaxExtraTrackerHosts);
  }
  referer_policy_config_ = std::move(config);
}

privacy::BounceRecordOutcome PrivacyShieldsContextState::RecordRedirectHop(
    const privacy::RedirectHopEvent& event) {
  base::AutoLock auto_lock(lock_);
  return bounce_ledger_.RecordRedirectHop(event);
}

bool PrivacyShieldsContextState::RecordUserInteraction(
    std::string_view url_or_host,
    int64_t timestamp_ms) {
  base::AutoLock auto_lock(lock_);
  return bounce_ledger_.RecordUserInteraction(url_or_host, timestamp_ms);
}

std::vector<privacy::BouncePurgeCandidate>
PrivacyShieldsContextState::CollectSitesDueForStoragePurge(
    int64_t now_ms,
    bool consume_collected) {
  base::AutoLock auto_lock(lock_);
  return bounce_ledger_.CollectSitesDueForStoragePurge(now_ms,
                                                       consume_collected);
}

size_t PrivacyShieldsContextState::ExpireStaleEntries(int64_t now_ms) {
  base::AutoLock auto_lock(lock_);
  return bounce_ledger_.ExpireStaleEntries(now_ms);
}

bool PrivacyShieldsContextState::AddBounceAllowlistedSite(
    std::string_view url_or_host) {
  base::AutoLock auto_lock(lock_);
  return bounce_ledger_.AddAllowlistedSite(url_or_host);
}

bool PrivacyShieldsContextState::RemoveBounceAllowlistedSite(
    std::string_view url_or_host) {
  base::AutoLock auto_lock(lock_);
  return bounce_ledger_.RemoveAllowlistedSite(url_or_host);
}

bool PrivacyShieldsContextState::IsBounceSiteAllowlisted(
    std::string_view url_or_host) const {
  base::AutoLock auto_lock(lock_);
  return bounce_ledger_.IsSiteAllowlisted(url_or_host);
}

size_t PrivacyShieldsContextState::TrackedSiteCount() const {
  base::AutoLock auto_lock(lock_);
  return bounce_ledger_.TrackedSiteCount();
}

size_t PrivacyShieldsContextState::PendingBounceCount() const {
  base::AutoLock auto_lock(lock_);
  return bounce_ledger_.PendingBounceCount();
}

void PrivacyShieldsContextState::Clear() {
  base::AutoLock auto_lock(lock_);
  bounce_ledger_.Clear();
}

// static
void PrivacyShieldsThrottle::MaybeCreateAndAdd(
    content::NavigationThrottleRegistry& registry) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  content::NavigationHandle& handle = registry.GetNavigationHandle();
  if (!handle.GetURL().SchemeIsHTTPOrHTTPS() || handle.IsSameDocument()) {
    return;
  }
  if (content::WebContents* contents = handle.GetWebContents()) {
    PrivacyShieldsTabObserver::CreateForWebContents(contents);
  }
  registry.AddThrottle(std::make_unique<PrivacyShieldsThrottle>(registry));
}

PrivacyShieldsThrottle::PrivacyShieldsThrottle(
    content::NavigationThrottleRegistry& registry)
    : content::NavigationThrottle(registry) {}

PrivacyShieldsThrottle::~PrivacyShieldsThrottle() = default;

content::NavigationThrottle::ThrottleCheckResult
PrivacyShieldsThrottle::WillStartRequest() {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  last_hop_time_ = base::TimeTicks::Now();
  return EvaluatePhase(/*is_redirect=*/false);
}

content::NavigationThrottle::ThrottleCheckResult
PrivacyShieldsThrottle::WillRedirectRequest() {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  return EvaluatePhase(/*is_redirect=*/true);
}

const char* PrivacyShieldsThrottle::GetNameForLogging() {
  return "BoringPrivacyShieldsThrottle";
}

content::NavigationThrottle::ThrottleCheckResult
PrivacyShieldsThrottle::EvaluatePhase(bool is_redirect) {
  content::NavigationHandle& handle = *navigation_handle();
  const GURL& target_url = handle.GetURL();

  ShieldsNavigationInput input;
  input.is_redirect = is_redirect;
  input.is_in_primary_main_frame = handle.IsInPrimaryMainFrame();
  input.is_in_main_frame = handle.IsInMainFrame();
  input.is_in_prerendered_main_frame = handle.IsInPrerenderedMainFrame();
  input.is_renderer_initiated = handle.IsRendererInitiated();
  input.is_history = handle.IsHistory();
  input.target_url = target_url.spec();

  PopulateOriginFromHandle(handle, &input);

  const blink::mojom::Referrer& current_referrer = handle.GetReferrer();
  if (!current_referrer.url.is_empty()) {
    input.current_referrer_url = current_referrer.url.spec();
  }
  input.current_referrer_policy =
      FromMojomReferrerPolicy(current_referrer.policy);

  if (is_redirect) {
    const base::TimeTicks now_ticks = base::TimeTicks::Now();
    input.hop_dwell_ms =
        last_hop_time_.is_null()
            ? 0
            : std::max<int64_t>(0, (now_ticks - last_hop_time_).InMilliseconds());
    last_hop_time_ = now_ticks;
    input.now_ms = base::Time::Now().InMillisecondsSinceUnixEpoch();

    const std::vector<GURL>& chain = handle.GetRedirectChain();
    if (chain.size() >= 2) {
      input.previous_hop_url = chain[chain.size() - 2].spec();
      if (chain.size() >= 3) {
        input.bounce_initiator_url = chain[chain.size() - 3].spec();
      } else if (input.has_initiator_origin && !input.initiator_is_opaque) {
        input.bounce_initiator_url = input.initiator_origin;
      } else if (input.is_in_primary_main_frame) {
        const GURL& previous_main = handle.GetPreviousPrimaryMainFrameURL();
        if (previous_main.is_valid() && previous_main.SchemeIsHTTPOrHTTPS()) {
          input.bounce_initiator_url = previous_main.spec();
        }
      }
      input.hop_accessed_storage =
          DidRedirectHopAccessStorage(handle, input.previous_hop_url);
    }
  }

  content::WebContents* contents = handle.GetWebContents();
  content::BrowserContext* context =
      contents ? contents->GetBrowserContext() : nullptr;

  ShieldsNavigationDecision decision;
  if (auto* state = PrivacyShieldsContextState::ForContext(context)) {
    if (context && context->IsOffTheRecord()) {
      // OTR profiles never bind PrefChangeRegistrar on SupportsUserData; parse
      // once (zero double normalization) when evaluating OTR navigations.
      const ValidatedLnaAllowlist otr_allowlist =
          ReadValidatedLnaAllowlistFromPrefs(GetPrefsIfInitialized(context));
      decision =
          state->EvaluateAndRecordNavigationWithAllowlist(input, otr_allowlist);
    } else {
      // Regular profiles reuse the PrefChangeRegistrar-cached
      // ValidatedLnaAllowlist with zero per-navigation pref lookups or copies.
      decision = state->EvaluateAndRecordNavigation(input);
    }
  } else {
    // Fail closed with default strict policies if no BrowserContext is bound.
    const privacy::LocalNetworkPolicy default_lna_policy;
    const privacy::RefererPolicyConfig default_referer_config;
    decision = EvaluateShieldsNavigation(
        input, default_lna_policy, default_referer_config,
        /*bounce_ledger=*/nullptr);
  }

  if (decision.action == PrivacyShieldsThrottleAction::kBlockRequest) {
    return ThrottleCheckResult(BLOCK_REQUEST, net::ERR_BLOCKED_BY_CLIENT);
  }
  if (decision.action == PrivacyShieldsThrottleAction::kCancelAndIgnore) {
    return CANCEL_AND_IGNORE;
  }

  if (decision.evaluated_bounce &&
      decision.bounce_outcome ==
          privacy::BounceRecordOutcome::kRecordedBounce) {
    BouncePurgeScheduler::NotifyBounceRecorded(context);
  }

  // If a brief cross-site redirect hop had not yet received an async
  // OnCookiesAccessed() callback, stash it on the NavigationHandle so a
  // delayed notification during the same navigation still records it.
  if (is_redirect && input.is_in_primary_main_frame &&
      decision.evaluated_bounce &&
      decision.bounce_outcome == privacy::BounceRecordOutcome::kIgnoredStateless) {
    NavigationShieldsData* nav_data = GetOrCreateNavData(handle);
    if (nav_data->pending_stateless_hops.size() <
        kMaxDeferredHopsPerNavigation) {
      nav_data->pending_stateless_hops.push_back(
          std::move(decision.recorded_bounce_event));
    }
  }

  if (decision.should_update_referrer) {
    GURL next_referrer = decision.updated_referrer_url.empty()
                             ? GURL()
                             : GURL(decision.updated_referrer_url);
    if (decision.updated_referrer_url.empty() ||
        (next_referrer.is_valid() && next_referrer.SchemeIsHTTPOrHTTPS())) {
      handle.SetReferrer(blink::mojom::Referrer::New(
          next_referrer,
          ToMojomReferrerPolicy(decision.updated_referrer_policy)));
    } else {
      handle.SetReferrer(blink::mojom::Referrer::New(
          GURL(), network::mojom::ReferrerPolicy::kNever));
    }
  }

  return PROCEED;
}

#endif  // !defined(BORING_PRIVACY_SHIELDS_THROTTLE_STANDALONE)

}  // namespace boring
