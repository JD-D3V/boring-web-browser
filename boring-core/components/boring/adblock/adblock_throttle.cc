// Copyright 2026 boring. BSD style license.

#include "components/boring/adblock/adblock_throttle.h"

#include <utility>

#include "components/boring/adblock/adblock_service.h"
#include "components/boring/adblock/blocked_counts.h"
#include "components/boring/adblock/blocking_off_sites.h"
#include "content/public/browser/browser_context.h"
#include "net/base/net_errors.h"
#include "net/url_request/redirect_info.h"
#include "services/network/public/cpp/resource_request.h"
#include "url/gurl.h"
#include "url/origin.h"

namespace boring {

// static
std::unique_ptr<AdblockThrottle> AdblockThrottle::MaybeCreate(
    const network::ResourceRequest& request,
    content::BrowserContext* browser_context) {
  if (AdblockService::IsDisabled()) {
    return nullptr;
  }
  const GURL top_frame_url = TopFrameUrl(request);
  // Blocking follows the page in the tab, not the frame or server a
  // request goes to, so an ad frame on a site the person turned
  // blocking off for loads, and the same frame elsewhere does not.
  if (browser_context && BlockingOffSites::ForContext(browser_context)
                             ->IsOff(top_frame_url)) {
    return nullptr;
  }
  // Uses the PrefChangeRegistrar-cached UI snapshot (zero pref reads and zero
  // mutex locks when no custom rules engine is active).
  EnabledLists lists;
  if (browser_context) {
    lists = ProfileLists::GetSnapshotForContext(browser_context);
    if (browser_context->IsOffTheRecord()) {
      lists.is_off_the_record = true;
    }
  }
  AdblockService::GetInstance()->EnsureLoading();
  return std::make_unique<AdblockThrottle>(std::move(lists), top_frame_url);
}

// static
GURL AdblockThrottle::TopFrameUrl(const network::ResourceRequest& request) {
  if (request.trusted_params &&
      request.trusted_params->isolation_info.top_frame_origin()) {
    return request.trusted_params->isolation_info.top_frame_origin()->GetURL();
  }
  // Null in a third party frame, which then counts as no page at all
  // and stays blocked.
  if (!request.site_for_cookies.IsNull()) {
    return request.site_for_cookies.RepresentativeUrl();
  }
  return GURL();
}

AdblockThrottle::AdblockThrottle(EnabledLists lists, const GURL& top_frame_url)
    : lists_(std::move(lists)), top_frame_url_(top_frame_url) {}
AdblockThrottle::~AdblockThrottle() = default;

void AdblockThrottle::WillStartRequest(network::ResourceRequest* request,
                                       bool* defer) {
  initiator_ = request->request_initiator.has_value()
                   ? request->request_initiator->GetURL()
                   : GURL();
  request_type_ = AdblockService::RequestTypeFromDestination(
      request->destination, request->url);
  // Never block the page the user is going to. Blocking whole pages is
  // the scam protection's job, with a clear warning, not the ad
  // blocker's.
  if (request_type_ == "document") {
    // A page starts loading: what it has blocked so far is the last
    // page's, so the count starts again. Never reset regular-profile
    // counts from an Incognito/Guest navigation.
    if (request->destination == network::mojom::RequestDestination::kDocument &&
        !lists_.is_off_the_record) {
      BlockedCounts::Reset(request->url, /*is_off_the_record=*/false);
    }
    return;
  }
  CheckUrl(request->url);
}

void AdblockThrottle::WillRedirectRequest(
    net::RedirectInfo* redirect_info,
    const network::mojom::URLResponseHead& response_head,
    bool* defer,
    network::HttpRequestHeadersUpdateParams* headers_update_params) {
  if (request_type_ == "document") {
    if (!lists_.is_off_the_record) {
      BlockedCounts::Reset(redirect_info->new_url,
                           /*is_off_the_record=*/false);
    }
    return;
  }
  CheckUrl(redirect_info->new_url);
}

void AdblockThrottle::CheckUrl(const GURL& url) {
  // A $redirect rule's stub is not served here, only the block. A
  // throttle cannot answer an http(s) request with a data: URL (see
  // AdblockRendererThrottle::OnResult), and the stub is served by
  // AdblockRedirectProxy, which sits only in front of renderers' page
  // and worker requests. This throttle sees frames and the browser's
  // own fetches, which never pass that proxy, so letting one through
  // would load the real file. uBO stubs are almost all scripts, images
  // and xhr, which the renderer side handles.
  if (AdblockService::GetInstance()
          ->Check(url, initiator_, request_type_, lists_)
          .block) {
    if (!lists_.is_off_the_record) {
      BlockedCounts::Note(top_frame_url_, url, request_type_,
                          /*is_off_the_record=*/false);
    }
    delegate_->CancelWithError(net::ERR_BLOCKED_BY_CLIENT, "boring-adblock");
  }
}

}  // namespace boring
