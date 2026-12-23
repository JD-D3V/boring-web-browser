// Copyright 2026 boring. BSD style license.

#include "components/boring/scam/phone/phone_scam_tab_helper.h"

#include <algorithm>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "base/functional/bind.h"
#include "base/functional/callback_helpers.h"
#include "base/no_destructor.h"
#include "base/strings/strcat.h"
#include "base/strings/utf_string_conversions.h"
#include "base/time/time.h"
#include "chrome/browser/lookalikes/lookalike_url_service.h"
#include "chrome/browser/lookalikes/lookalike_url_service_factory.h"
#include "chrome/browser/profiles/profile.h"
#include "components/boring/core/boring_prefs.h"
#include "components/boring/guards/guard_infobar.h"
#include "components/boring/guards/guards_policy.h"
#include "components/boring/scam/login_impersonation.h"
#include "components/boring/scam/phone/phone_scam_scripts.h"
#include "components/boring/scam/takeover/takeover_tab_helper.h"
#include "components/lookalikes/core/lookalike_url_util.h"
#include "components/url_formatter/url_formatter.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/navigation_handle.h"
#include "content/public/browser/render_frame_host.h"
#include "content/public/browser/web_contents.h"
#include "content/public/common/isolated_world_ids.h"
#include "net/base/registry_controlled_domains/registry_controlled_domain.h"
#include "net/base/url_util.h"
#include "ui/display/types/display_constants.h"
#include "url/gurl.h"
#include "url/origin.h"

namespace boring {

namespace {

// Our scripts run in an isolated world, away from the page's own scripts.
// ISOLATED_WORLD_ID_CHROME_INTERNAL, worked out the same way and for the same
// reason as in serp_tab_helper.cc: this component sits below chrome/.
constexpr int32_t kBoringWorldId = content::ISOLATED_WORLD_ID_CONTENT_END + 3;

// Pop-ups and dynamically rendered login forms often appear a moment after
// load, so the page is read once more later. Two looks, no more.
constexpr base::TimeDelta kSecondLook = base::Seconds(3);

constexpr size_t kMaxExtractedFieldBytes = 512;
constexpr size_t kMaxExtractedLogos = 16;

constexpr char16_t kNotice[] =
    u"Real companies do not put phone numbers in pop-up warnings.";

// The detector is a file that evaluates to an object. It is called inside
// a function, so nothing it makes is left in the isolated world. Scripts are
// pre-built and cached once as UTF-16 via base::NoDestructor to avoid repeated
// concatenation and UTF-8->UTF-16 conversions on every page load.
const std::u16string& GetPhoneScamScript(bool tab_suspicious) {
  static const base::NoDestructor<std::u16string> kNormalScript(
      base::UTF8ToUTF16(
          base::StrCat({"(function() {\nvar detector =\n", kPhoneScamDetectScript,
                        "\nreturn detector.scanDocument(document, window, "
                        "false);\n})()"})));
  static const base::NoDestructor<std::u16string> kSuspiciousScript(
      base::UTF8ToUTF16(
          base::StrCat({"(function() {\nvar detector =\n", kPhoneScamDetectScript,
                        "\nreturn detector.scanDocument(document, window, "
                        "true);\n})()"})));
  return tab_suspicious ? *kSuspiciousScript : *kNormalScript;
}

const std::u16string& GetLoginImpersonationScript() {
  static const base::NoDestructor<std::u16string> kLoginScript(
      base::UTF8ToUTF16(base::StrCat(
          {"(function() {\nvar detector =\n", kLoginImpersonationDetectScript,
           "\nreturn detector.extractSignals(document, window);\n})()"})));
  return *kLoginScript;
}

std::string ClampedString(const base::DictValue& dict, const char* key) {
  const std::string* value = dict.FindString(key);
  if (!value || value->empty()) {
    return {};
  }
  return value->substr(0, std::min(value->size(), kMaxExtractedFieldBytes));
}

// Cheap browser-side pre-check so top-10k domains, engaged sites, localhost,
// LAN hosts, and safe TLDs (.gov/.edu/.mil) never pay for isolated-world V8
// DOM scans (phone scam or login impersonation). Checks localhost/non-unique/
// safe-TLD/top-10k BEFORE touching LookalikeUrlService::GetLatestEngagedSites().
bool ShouldScanDomForScams(content::WebContents* contents, const GURL& url) {
  if (!contents || !url.is_valid() || !url.SchemeIsHTTPOrHTTPS()) {
    return false;
  }
  const std::string host = url.GetHost();
  const std::string unbracketed = url.HostNoBrackets();
  if (host.empty() || net::HostStringIsLocalhost(unbracketed) ||
      net::IsHostnameNonUnique(unbracketed)) {
    return false;
  }
  const bool is_ip = url.HostIsIPAddress();
  std::string public_domain;
  if (!is_ip) {
    public_domain = lookalikes::GetETLDPlusOne(host);
    if (public_domain.empty() || lookalikes::IsSafeTLD(host)) {
      return false;
    }
    const std::string domain =
        net::registry_controlled_domains::GetDomainAndRegistry(
            host, net::registry_controlled_domains::INCLUDE_PRIVATE_REGISTRIES);
    if (url_formatter::IsDomainAndRegistryATopDomain(
            domain.empty() ? public_domain : domain)) {
      return false;
    }
  }

  const std::string site = GetBlockingSite(url);
  if (content::BrowserContext* context = contents->GetBrowserContext()) {
    if (Profile* profile = Profile::FromBrowserContext(context)) {
      if (LookalikeUrlService* service =
              LookalikeUrlServiceFactory::GetForProfile(profile)) {
        if (service->EngagedSitesNeedUpdating()) {
          service->ForceUpdateEngagedSites(base::DoNothing());
        }
        const std::vector<lookalikes::DomainInfo> engaged_sites =
            service->GetLatestEngagedSites();
        for (const lookalikes::DomainInfo& engaged : engaged_sites) {
          if (engaged.hostname == host ||
              (!public_domain.empty() && site == public_domain &&
               engaged.domain_and_registry == public_domain)) {
            return false;
          }
        }
      }
    }
  }
  return true;
}

}  // namespace

WEB_CONTENTS_USER_DATA_KEY_IMPL(PhoneScamTabHelper);

PhoneScamTabHelper::PhoneScamTabHelper(content::WebContents* web_contents)
    : content::WebContentsObserver(web_contents),
      content::WebContentsUserData<PhoneScamTabHelper>(*web_contents) {}

PhoneScamTabHelper::~PhoneScamTabHelper() = default;

void PhoneScamTabHelper::DidFinishNavigation(content::NavigationHandle* handle) {
  if (handle->IsInPrimaryMainFrame() && handle->HasCommitted() &&
      !handle->IsSameDocument()) {
    ++document_;
    warned_ = false;
    should_scan_dom_for_document_.reset();
    second_look_timer_.Stop();
  }
}

void PhoneScamTabHelper::DocumentOnLoadCompletedInPrimaryMainFrame() {
  second_look_timer_.Stop();
  Scan(document_, /*is_second_look=*/false);
  content::WebContents* contents = web_contents();
  if (warned_ || !contents ||
      contents->GetVisibility() == content::Visibility::HIDDEN) {
    return;
  }
  const bool looks_like_scam = TakeoverTabHelper::LooksLikeScam(contents);
  if (!looks_like_scam && !should_scan_dom_for_document_.value_or(false)) {
    return;
  }
  second_look_timer_.Start(
      FROM_HERE, kSecondLook,
      base::BindOnce(&PhoneScamTabHelper::Scan, weak_factory_.GetWeakPtr(),
                     document_, /*is_second_look=*/true));
}

bool PhoneScamTabHelper::ResolveShouldScanDom(content::WebContents* contents,
                                              const GURL& url) {
  if (!should_scan_dom_for_document_.has_value()) {
    should_scan_dom_for_document_ = ShouldScanDomForScams(contents, url);
  }
  return *should_scan_dom_for_document_;
}

void PhoneScamTabHelper::Scan(int document, bool is_second_look) {
  content::WebContents* contents = web_contents();
  if (!contents) {
    return;
  }
  if (is_second_look &&
      contents->GetVisibility() == content::Visibility::HIDDEN) {
    return;
  }
  content::RenderFrameHost* frame = contents->GetPrimaryMainFrame();
  const GURL url = contents->GetLastCommittedURL();
  if (document != document_ || warned_ || !frame || !frame->IsRenderFrameLive() ||
      !url.SchemeIsHTTPOrHTTPS() ||
      !guards::IsEnabled(contents->GetBrowserContext())) {
    return;
  }

  const bool looks_like_scam = TakeoverTabHelper::LooksLikeScam(contents);
  const bool scan_untrusted_dom = ResolveShouldScanDom(contents, url);
  if (!looks_like_scam && !scan_untrusted_dom) {
    return;
  }

  frame->ExecuteJavaScriptInIsolatedWorld(
      GetPhoneScamScript(looks_like_scam),
      base::BindOnce(&PhoneScamTabHelper::OnScanned,
                     weak_factory_.GetWeakPtr(), document),
      kBoringWorldId);

  if (scan_untrusted_dom) {
    frame->ExecuteJavaScriptInIsolatedWorld(
        GetLoginImpersonationScript(),
        base::BindOnce(&PhoneScamTabHelper::OnLoginScanned,
                       weak_factory_.GetWeakPtr(), document, url),
        kBoringWorldId);
  }
}

void PhoneScamTabHelper::OnScanned(int document, base::Value result) {
  if (document != document_ || warned_) {
    return;
  }
  const base::DictValue* dict = result.GetIfDict();
  if (dict && dict->FindBool("scary").value_or(false)) {
    Warn();
  }
}

void PhoneScamTabHelper::OnLoginScanned(int document,
                                        GURL scanned_url,
                                        base::Value result) {
  if (document != document_ || warned_) {
    return;
  }
  content::WebContents* contents = web_contents();
  if (!contents || !guards::IsEnabled(contents->GetBrowserContext())) {
    return;
  }
  const GURL current_url = contents->GetLastCommittedURL();
  if (!current_url.SchemeIsHTTPOrHTTPS() ||
      !url::Origin::Create(current_url)
           .IsSameOriginWith(url::Origin::Create(scanned_url))) {
    return;
  }

  const base::DictValue* dict = result.GetIfDict();
  if (!dict) {
    return;
  }

  LoginImpersonationSignals signals;
  signals.host = current_url.GetHost();
  signals.registrable_domain = GetBlockingSite(current_url);
  signals.has_password_field =
      dict->FindBool("hasPasswordField").value_or(false);
  signals.has_payment_field = dict->FindBool("hasPaymentField").value_or(false);
  if (!signals.has_password_field && !signals.has_payment_field) {
    return;
  }
  signals.has_login_submit = dict->FindBool("hasLoginSubmit").value_or(false);
  signals.distinct_payment_brand_badges =
      std::max(0, dict->FindInt("distinctPaymentBrandBadges").value_or(0));
  signals.title = ClampedString(*dict, "title");
  signals.og_site_name = ClampedString(*dict, "ogSiteName");
  signals.primary_heading = ClampedString(*dict, "primaryHeading");
  signals.form_heading = ClampedString(*dict, "formHeading");
  signals.submit_text = ClampedString(*dict, "submitText");
  if (const base::ListValue* logos = dict->FindList("logoAlts")) {
    for (const base::Value& item : *logos) {
      if (signals.logo_alts.size() >= kMaxExtractedLogos) {
        break;
      }
      if (const std::string* alt = item.GetIfString(); alt && !alt->empty()) {
        signals.logo_alts.push_back(
            alt->substr(0, std::min(alt->size(), kMaxExtractedFieldBytes)));
      }
    }
  }

  const LoginImpersonationVerdict verdict = DetectLoginImpersonation(signals);
  if (verdict.is_impersonation && !verdict.warning_message.empty()) {
    WarnWithMessage(base::UTF8ToUTF16(verdict.warning_message));
  }
}

void PhoneScamTabHelper::Warn() {
  WarnWithMessage(std::u16string(kNotice));
}

void PhoneScamTabHelper::WarnWithMessage(std::u16string message) {
  if (warned_ || message.empty()) {
    return;
  }
  warned_ = true;
  second_look_timer_.Stop();
  content::WebContents* contents = web_contents();
  // The same signal the takeover detector sets, so the guards for remote
  // access downloads, pasted commands, and Passport risk summaries use their
  // strong wording.
  TakeoverTabHelper::MarkLooksLikeScam(contents);
  // The bar is part of the browser window, which a fullscreen page covers.
  // The block on going back in is let go when this leaves scope: this is a
  // one-time exit, as in the clipboard guard.
  std::optional<base::ScopedClosureRunner> drop;
  if (contents->IsFullscreen()) {
    drop = contents->ForSecurityDropFullscreen(display::kInvalidDisplayId);
  }
  guards::GuardInfoBarDelegate::Show(contents,
                                     {.message = std::move(message),
                                      .safe_label = {},
                                      .risk_label = {}},
                                     guards::GuardInfoBarDelegate::Answered());
}

}  // namespace boring
