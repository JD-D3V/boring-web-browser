// Copyright 2026 boring. BSD style license.

#include "components/boring/scam/scam_navigation_throttle.h"

#include <memory>
#include <string>
#include <utility>

#include "base/command_line.h"
#include "components/boring/core/boring_capabilities.h"
#include "components/boring/scam/lookalike_navigation_throttle.h"
#include "components/boring/scam/phone/phone_scam_tab_helper.h"
#include "components/boring/scam/quad9_block_throttle.h"
#include "components/boring/scam/safety_log.h"
#include "components/boring/scam/scam_blocking_page.h"
#include "components/boring/scam/scam_service.h"
#include "components/security_interstitials/content/security_interstitial_tab_helper.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/navigation_handle.h"
#include "content/public/browser/web_contents.h"
#include "net/base/net_errors.h"

namespace boring {

namespace {
constexpr char kDisableSwitch[] = "disable-boring-scam-protection";

void AddScamThrottle(content::NavigationThrottleRegistry& registry) {
  // A build without a scam list must not load, warn or pretend.
  if (!kScamBlockingAvailable) {
    return;
  }
  if (base::CommandLine::ForCurrentProcess()->HasSwitch(kDisableSwitch)) {
    return;
  }
  content::NavigationHandle& handle = registry.GetNavigationHandle();
  if (!handle.IsInOutermostMainFrame()) {
    return;
  }
  ScamService::GetInstance()->EnsureLoading();
  registry.AddThrottle(std::make_unique<ScamNavigationThrottle>(registry));
}
}  // namespace

// static
void ScamNavigationThrottle::MaybeCreateAndAdd(
    content::NavigationThrottleRegistry& registry) {
  AddScamThrottle(registry);
  // After the scam throttle, so a listed site gets the stronger warning.
  LookalikeNavigationThrottle::MaybeCreateAndAdd(registry);
  // Needs no scam list, so it is not behind kScamBlockingAvailable.
  Quad9BlockThrottle::MaybeCreateAndAdd(registry);
}

ScamNavigationThrottle::ScamNavigationThrottle(
    content::NavigationThrottleRegistry& registry)
    : content::NavigationThrottle(registry) {}

ScamNavigationThrottle::~ScamNavigationThrottle() = default;

content::NavigationThrottle::ThrottleCheckResult
ScamNavigationThrottle::WillStartRequest() {
  return Check();
}

content::NavigationThrottle::ThrottleCheckResult
ScamNavigationThrottle::WillRedirectRequest() {
  return Check();
}

const char* ScamNavigationThrottle::GetNameForLogging() {
  return "BoringScamNavigationThrottle";
}

content::NavigationThrottle::ThrottleCheckResult
ScamNavigationThrottle::Check() {
  content::NavigationHandle* handle = navigation_handle();
  if (!handle->IsInOutermostMainFrame()) {
    return content::NavigationThrottle::PROCEED;
  }
  const GURL& url = handle->GetURL();
  content::WebContents* contents = handle->GetWebContents();
  content::BrowserContext* context =
      contents ? contents->GetBrowserContext() : nullptr;
  if (!ScamService::GetInstance()->ShouldBlock(context, url)) {
    return content::NavigationThrottle::PROCEED;
  }

  if (context && !context->IsOffTheRecord() && url.is_valid() &&
      url.SchemeIsHTTPOrHTTPS() && url.has_host()) {
    RecordSafetyLogEventAsync(context->GetPath(), /*is_off_the_record=*/false,
                              SafetyEventCategory::kScamPage, url.GetHost(),
                              "interstitial_shown");
  }

  std::unique_ptr<ScamBlockingPage> page =
      ScamBlockingPage::Create(contents, url);
  std::string html = page->GetHTMLContents();
  security_interstitials::SecurityInterstitialTabHelper::AssociateBlockingPage(
      handle, std::move(page));
  return content::NavigationThrottle::ThrottleCheckResult(
      CANCEL, net::ERR_BLOCKED_BY_CLIENT, std::move(html));
}

}  // namespace boring
