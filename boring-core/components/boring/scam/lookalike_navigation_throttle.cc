// Copyright 2026 boring. BSD style license.

#include "components/boring/scam/lookalike_navigation_throttle.h"

#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "base/functional/bind.h"
#include "base/functional/callback_helpers.h"
#include "chrome/browser/lookalikes/lookalike_url_service.h"
#include "chrome/browser/lookalikes/lookalike_url_service_factory.h"
#include "chrome/browser/profiles/profile.h"
#include "components/boring/core/boring_prefs.h"
#include "components/boring/guards/guards_policy.h"
#include "components/boring/guards/notification_guard_tab_helper.h"
#include "components/boring/scam/lookalike_blocking_page.h"
#include "components/boring/scam/lookalike_brands.h"
#include "components/boring/scam/phone/phone_scam_tab_helper.h"
#include "components/boring/scam/safety_log.h"
#include "components/lookalikes/core/lookalike_url_util.h"
#include "components/security_interstitials/content/security_interstitial_tab_helper.h"
#include "components/url_formatter/url_formatter.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/navigation_handle.h"
#include "content/public/browser/web_contents.h"
#include "net/base/net_errors.h"
#include "net/base/registry_controlled_domains/registry_controlled_domain.h"
#include "net/base/url_util.h"

namespace boring {

namespace {

// A site whose name copies another's, and the site it copies.
struct Lookalike {
  // The copy's own site, from GetBlockingSite(): the one the page names,
  // "Continue anyway" lets through and "Forget this site" takes back.
  std::string site;
  // The real site, or empty when the name copies no one site.
  GURL safe_url;
};

// https, the default port and no path: where the real site is.
GURL RealSite(const std::string& domain) {
  return GURL("https://" + domain + "/");
}

// When a site lives on a private-registry host (github.io, pages.dev,
// workers.dev), lookalikes::GetDomainInfo() strips the private registry and
// inspects only the platform name. Run Chromium's IDN spoof check on the
// tenant's own registrable site as well.
bool FailsPrivateRegistryIdnSpoofCheck(const std::string& host,
                                       const std::string& site) {
  const url_formatter::IDNConversionResult tenant_idn =
      url_formatter::UnsafeIDNToUnicodeWithDetails(site);
  if (!tenant_idn.has_idn_component) {
    return false;
  }
  const std::string tenant_label = site.substr(0, site.find('.'));
  const lookalikes::DomainInfo tenant_info(
      host, site, tenant_label, tenant_idn, url_formatter::Skeletons(),
      url_formatter::Skeletons());
  return lookalikes::ShouldBlockBySpoofCheckResult(tenant_info);
}

struct LookalikeCandidate {
  std::string host;
  std::string public_domain;
};

// Cheap early-out checks run BEFORE deep-copying
// LookalikeUrlService::GetLatestEngagedSites(): skips non-HTTP(S), IP
// literals, localhost/intranet hosts, safe TLDs (.gov/.edu/.mil), and top-10k
// domains in O(1) without touching engagement state.
std::optional<LookalikeCandidate> ExtractLookalikeCandidate(const GURL& url) {
  if (!url.SchemeIsHTTPOrHTTPS() || url.HostIsIPAddress()) {
    return std::nullopt;
  }
  const std::string host = url.GetHost();
  if (host.empty() || net::HostStringIsLocalhost(host) ||
      net::IsHostnameNonUnique(host)) {
    return std::nullopt;
  }
  const std::string public_domain = lookalikes::GetETLDPlusOne(host);
  if (public_domain.empty() || lookalikes::IsSafeTLD(host)) {
    return std::nullopt;
  }
  // The name a person can register, counting free hosting platforms such as
  // github.io and pages.dev as registries: "paypa1-login.github.io" is its
  // own name, not a page of github.io.
  const std::string domain =
      net::registry_controlled_domains::GetDomainAndRegistry(
          host, net::registry_controlled_domains::INCLUDE_PRIVATE_REGISTRIES);
  // One of the 10,000 most visited sites, or under one: it is the real
  // thing, whatever it looks like.
  if (url_formatter::IsDomainAndRegistryATopDomain(
          domain.empty() ? public_domain : domain)) {
    return std::nullopt;
  }
  return LookalikeCandidate{host, public_domain};
}

std::optional<Lookalike> FindLookalike(
    const GURL& url,
    const LookalikeCandidate& candidate,
    const std::vector<lookalikes::DomainInfo>& engaged_sites) {
  const std::string& host = candidate.host;
  const std::string& public_domain = candidate.public_domain;
  // That name, or the whole host where there is none: rnetamask.eth.limo is
  // one person's, and eth.limo everyone's.
  const std::string site = GetBlockingSite(url);

  // Chromium's own checks, using this profile's cached engaged sites (no
  // network call and no safety tips file). Exclude entries matching this
  // eTLD+1 so GetMatchingDomain never compares a site against itself (which
  // DCHECKs in Chromium), and do not warn against another engaged site when
  // the user already engages with this exact public site.
  const lookalikes::DomainInfo info = lookalikes::GetDomainInfo(url);
  std::vector<lookalikes::DomainInfo> other_engaged_sites;
  bool already_engaged = false;
  for (const lookalikes::DomainInfo& engaged : engaged_sites) {
    if (engaged.domain_and_registry == info.domain_and_registry) {
      already_engaged = true;
    } else {
      other_engaged_sites.push_back(engaged);
    }
  }
  const std::vector<lookalikes::DomainInfo> no_engaged_sites;
  const std::vector<lookalikes::DomainInfo>& lookup_engaged =
      (already_engaged && site == public_domain) ? no_engaged_sites
                                                 : other_engaged_sites;

  // Full page warnings match Chromium's own interstitial tiers: a skeleton
  // copy of a top 500 site or a site the person uses, a site that embeds a
  // top or engaged site's name ("paypal.com.example.net"), and a name that
  // fails the spoof checks. Softer heuristics surface in the Site Passport.
  std::string matched;
  lookalikes::LookalikeUrlMatchType type =
      lookalikes::LookalikeUrlMatchType::kNone;
  if (lookalikes::GetMatchingDomain(
          info, lookup_engaged,
          base::BindRepeating([](const std::string&) { return false; }),
          /*config_proto=*/nullptr, &matched, &type)) {
    // Not where a translator or a gateway puts the real site's address in
    // front of its own name. Chromium has an allow list for real names this
    // rule would stop, but it comes from Google's component updater and so
    // never arrives here.
    if (type == lookalikes::LookalikeUrlMatchType::kSkeletonMatchTop500 ||
        type ==
            lookalikes::LookalikeUrlMatchType::kSkeletonMatchSiteEngagement ||
        (type == lookalikes::LookalikeUrlMatchType::kTargetEmbedding &&
         !ShowsSite(host, site, matched))) {
      return Lookalike{site, RealSite(lookalikes::GetETLDPlusOne(matched))};
    }
  } else if (lookalikes::ShouldBlockBySpoofCheckResult(info)) {
    return Lookalike{site, GURL()};
  }

  if (site != public_domain && FailsPrivateRegistryIdnSpoofCheck(host, site)) {
    return Lookalike{site, GURL()};
  }

  // Plain-letter copies such as paypa1.com, which Chromium does not warn
  // about, in the site's own name or in front of it. See lookalike_brands.h.
  const std::string brand = FindLookalikeBrandInAddress(host, site);
  if (!brand.empty()) {
    return Lookalike{site, RealSite(brand)};
  }
  return std::nullopt;
}

}  // namespace

// static
void LookalikeNavigationThrottle::MaybeCreateAndAdd(
    content::NavigationThrottleRegistry& registry) {
  if (!registry.GetNavigationHandle().IsInOutermostMainFrame()) {
    return;
  }
  registry.AddThrottle(std::make_unique<LookalikeNavigationThrottle>(registry));
}

LookalikeNavigationThrottle::LookalikeNavigationThrottle(
    content::NavigationThrottleRegistry& registry)
    : content::NavigationThrottle(registry) {}

LookalikeNavigationThrottle::~LookalikeNavigationThrottle() = default;

content::NavigationThrottle::ThrottleCheckResult
LookalikeNavigationThrottle::WillStartRequest() {
  return Check();
}

content::NavigationThrottle::ThrottleCheckResult
LookalikeNavigationThrottle::WillRedirectRequest() {
  return Check();
}

const char* LookalikeNavigationThrottle::GetNameForLogging() {
  return "BoringLookalikeNavigationThrottle";
}

content::NavigationThrottle::ThrottleCheckResult
LookalikeNavigationThrottle::Check() {
  content::NavigationHandle* handle = navigation_handle();
  content::WebContents* contents = handle->GetWebContents();
  content::BrowserContext* context =
      contents ? contents->GetBrowserContext() : nullptr;
  if (!contents || !guards::IsEnabled(context)) {
    return content::NavigationThrottle::PROCEED;
  }
  const GURL& url = handle->GetURL();
  const std::optional<LookalikeCandidate> candidate =
      ExtractLookalikeCandidate(url);
  if (!candidate) {
    return content::NavigationThrottle::PROCEED;
  }
  LookalikeUrlService* service = nullptr;
  if (Profile* profile =
          context ? Profile::FromBrowserContext(context) : nullptr) {
    service = LookalikeUrlServiceFactory::GetForProfile(profile);
  }
  std::optional<Lookalike> found;
  if (service) {
    if (service->EngagedSitesNeedUpdating()) {
      // Refresh the local engagement cache in the background without
      // blocking or delaying this navigation.
      service->ForceUpdateEngagedSites(base::DoNothing());
    }
    found = FindLookalike(url, *candidate, service->GetLatestEngagedSites());
  } else {
    found = FindLookalike(url, *candidate, {});
  }
  if (!found) {
    return content::NavigationThrottle::PROCEED;
  }
  if (auto* notification_guard =
          guards::NotificationGuardTabHelper::FromWebContents(contents)) {
    notification_guard->MarkLookalikeOriginDetected();
  }
  if (IsLookalikeAllowed(context, found->site)) {
    return content::NavigationThrottle::PROCEED;
  }
  // A page being loaded ahead of time has no one to show a warning to.
  if (handle->IsInPrerenderedMainFrame()) {
    return content::NavigationThrottle::CANCEL;
  }

  if (context && !context->IsOffTheRecord() && url.is_valid() &&
      url.SchemeIsHTTPOrHTTPS() && url.has_host()) {
    RecordSafetyLogEventAsync(context->GetPath(), /*is_off_the_record=*/false,
                              SafetyEventCategory::kLookalike, url.GetHost(),
                              "interstitial_shown");
  }

  std::unique_ptr<LookalikeBlockingPage> page = LookalikeBlockingPage::Create(
      contents, url, found->safe_url, found->site);
  std::string html = page->GetHTMLContents();
  security_interstitials::SecurityInterstitialTabHelper::AssociateBlockingPage(
      handle, std::move(page));
  return content::NavigationThrottle::ThrottleCheckResult(
      CANCEL, net::ERR_BLOCKED_BY_CLIENT, std::move(html));
}

}  // namespace boring
