// Copyright 2026 boring. BSD style license.

#include "components/boring/scam/phone/phone_scam_tab_helper.h"

#include <algorithm>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "base/functional/bind.h"
#include "base/functional/callback_helpers.h"
#include "base/no_destructor.h"
#include "base/strings/strcat.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/thread_pool.h"
#include "base/time/time.h"
#include "chrome/browser/lookalikes/lookalike_url_service.h"
#include "chrome/browser/lookalikes/lookalike_url_service_factory.h"
#include "chrome/browser/profiles/profile.h"
#include "components/boring/core/boring_prefs.h"
#include "components/boring/guards/guard_infobar.h"
#include "components/boring/guards/guards_policy.h"
#include "components/boring/scam/bitb_oauth_guard.h"
#include "components/boring/scam/login_impersonation.h"
#include "components/boring/scam/phone/phone_scam_scripts.h"
#include "components/boring/scam/safety_log.h"
#include "components/boring/scam/takeover/takeover_tab_helper.h"
#include "components/boring/scam/wallet_seed_guard.h"
#include "components/lookalikes/core/lookalike_url_util.h"
#include "components/url_formatter/url_formatter.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/navigation_handle.h"
#include "content/public/browser/render_frame_host.h"
#include "content/public/browser/web_contents.h"
#include "content/public/common/isolated_world_ids.h"
#include "content/public/common/referrer.h"
#include "net/base/registry_controlled_domains/registry_controlled_domain.h"
#include "net/base/url_util.h"
#include "ui/display/types/display_constants.h"
#include "url/gurl.h"
#include "url/origin.h"

namespace boring_fake_update_fallback {
// Fallback selected only if an older offline test harness invokes
// embed_scripts.py without kFakeUpdateDetectScript. In real GN builds
// (scam/phone/BUILD.gn), boring::kFakeUpdateDetectScript is defined in
// phone_scam_scripts.h and wins unqualified lookup inside namespace boring.
inline constexpr char kFakeUpdateDetectScript[] =
    "(() => Object.freeze({scanDocument: () => ({lure: false})}))()";
}  // namespace boring_fake_update_fallback

namespace boring_bitb_detect_fallback {
// Fallback selected only if an older offline test harness invokes
// embed_scripts.py without kBitbDetectScript. In real GN builds
// (scam/phone/BUILD.gn), boring::kBitbDetectScript is defined in
// phone_scam_scripts.h and wins unqualified lookup inside namespace boring.
inline constexpr char kBitbDetectScript[] =
    "(() => Object.freeze({extractSignals: () => ({hasFloatingOverlay: false})}))()";
}  // namespace boring_bitb_detect_fallback

namespace boring_wallet_seed_detect_fallback {
// Fallback selected only if an older offline test harness invokes
// embed_scripts.py without kWalletSeedDetectScript. In real GN builds
// (scam/phone/BUILD.gn), boring::kWalletSeedDetectScript is defined in
// phone_scam_scripts.h and wins unqualified lookup inside namespace boring.
inline constexpr char kWalletSeedDetectScript[] =
    "(() => Object.freeze({extractSignals: () => ({hasCandidateSignals: false})}))()";
}  // namespace boring_wallet_seed_detect_fallback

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
constexpr char16_t kFakeUpdateNotice[] =
    u"This page is showing a fake browser update. Real browser updates never "
    u"come from a pop-up or download on a web page.";

std::string_view ResolveFakeUpdateDetectScript() {
  using namespace boring_fake_update_fallback;
  return kFakeUpdateDetectScript;
}

std::string_view ResolveBitbDetectScript() {
  using namespace boring_bitb_detect_fallback;
  return kBitbDetectScript;
}

std::string_view ResolveWalletSeedDetectScript() {
  using namespace boring_wallet_seed_detect_fallback;
  return kWalletSeedDetectScript;
}

std::string NormalizeSafetyLogProfileKey(const base::FilePath& profile_path) {
  std::string key = profile_path.AsUTF8Unsafe();
  for (char& c : key) {
    if (c == '\\') {
      c = '/';
    }
  }
  while (key.size() > 1 && key.back() == '/') {
    key.pop_back();
  }
  return key.empty() ? std::string("__default__") : key;
}

struct SafetyLogRunnerRegistry {
  std::mutex mutex;
  std::map<std::string, scoped_refptr<base::SequencedTaskRunner>> runners;
};

SafetyLogRunnerRegistry& GetSafetyLogRunnerRegistry() {
  static base::NoDestructor<SafetyLogRunnerRegistry> registry;
  return *registry;
}

void RecordSafetyLogEventOnWorker(base::FilePath profile_path,
                                  SafetyEventCategory category,
                                  std::string raw_url_or_host,
                                  std::string action) {
  if (profile_path.empty()) {
    return;
  }
  const SafetyLogStore store(profile_path.AsUTF8Unsafe(),
                             /*is_off_the_record=*/false);
  store.RecordEvent(category, raw_url_or_host, action);
}

// Coalesced isolated-world bundle cached on `globalThis.__boringScamBundle`.
// On first look, installs the phone-scam, fake-update, login-impersonation,
// BitB popup, and crypto-wallet seed-phrase/drainer detectors once and runs
// them in a single ExecuteJavaScriptInIsolatedWorld IPC. On the t+3s second
// look, invokes the cached functions directly without recompiling any detector
// in V8. Scripts are pre-built once as UTF-16 via base::NoDestructor to avoid
// repeated concatenation and UTF-8->UTF-16 work.
const std::u16string& GetCombinedScamBootstrapScript(bool tab_suspicious,
                                                     bool include_login) {
  auto make_script = [](const char* suspicious_lit, const char* login_expr,
                        const char* bitb_expr, const char* wallet_seed_expr,
                        bool embed_untrusted) {
    return base::UTF8ToUTF16(base::StrCat({
        "(function() {\n"
        "var b = globalThis.__boringScamBundle || "
        "(globalThis.__boringScamBundle = {});\n"
        "if (!b.phone) { b.phone =\n",
        kPhoneScamDetectScript,
        "\n; }\n"
        "if (!b.fakeUpdate) { b.fakeUpdate =\n",
        ResolveFakeUpdateDetectScript(),
        "\n; }\n",
        embed_untrusted ? "if (!b.login) { b.login =\n" : "",
        embed_untrusted ? kLoginImpersonationDetectScript : "",
        embed_untrusted ? "\n; }\n" : "",
        embed_untrusted ? "if (!b.bitb) { b.bitb =\n" : "",
        embed_untrusted ? ResolveBitbDetectScript() : "",
        embed_untrusted ? "\n; }\n" : "",
        embed_untrusted ? "if (!b.walletSeed) { b.walletSeed =\n" : "",
        embed_untrusted ? ResolveWalletSeedDetectScript() : "",
        embed_untrusted ? "\n; }\n" : "",
        "return { phone: b.phone.scanDocument(document, window, ",
        suspicious_lit,
        "), fakeUpdate: b.fakeUpdate.scanDocument(document, window, ",
        suspicious_lit,
        "), login: ",
        login_expr,
        ", bitb: ",
        bitb_expr,
        ", walletSeed: ",
        wallet_seed_expr,
        " };\n})()",
    }));
  };
  static const base::NoDestructor<std::u16string> kNormalWithLogin(
      make_script("false", "b.login.extractSignals(document, window)",
                  "b.bitb.extractSignals(document, window)",
                  "b.walletSeed.extractSignals(document, window)", true));
  static const base::NoDestructor<std::u16string> kSuspiciousWithLogin(
      make_script("true", "b.login.extractSignals(document, window)",
                  "b.bitb.extractSignals(document, window)",
                  "b.walletSeed.extractSignals(document, window)", true));
  static const base::NoDestructor<std::u16string> kSuspiciousPhoneOnly(
      make_script("true", "null", "null", "null", false));
  static const base::NoDestructor<std::u16string> kNormalPhoneOnly(
      make_script("false", "null", "null", "null", false));
  if (include_login) {
    return tab_suspicious ? *kSuspiciousWithLogin : *kNormalWithLogin;
  }
  return tab_suspicious ? *kSuspiciousPhoneOnly : *kNormalPhoneOnly;
}

const std::u16string& GetCombinedScamInvokeScript(bool tab_suspicious,
                                                  bool include_login) {
  static const base::NoDestructor<std::u16string> kNormalWithLogin(
      u"(function() {\n"
      u"var b = globalThis.__boringScamBundle;\n"
      u"if (!b || !b.phone) return null;\n"
      u"return { phone: b.phone.scanDocument(document, window, false), "
      u"fakeUpdate: b.fakeUpdate ? b.fakeUpdate.scanDocument(document, window, false) : null, "
      u"login: b.login ? b.login.extractSignals(document, window) : null, "
      u"bitb: b.bitb ? b.bitb.extractSignals(document, window) : null, "
      u"walletSeed: b.walletSeed ? b.walletSeed.extractSignals(document, window) : null };\n"
      u"})()");
  static const base::NoDestructor<std::u16string> kSuspiciousWithLogin(
      u"(function() {\n"
      u"var b = globalThis.__boringScamBundle;\n"
      u"if (!b || !b.phone) return null;\n"
      u"return { phone: b.phone.scanDocument(document, window, true), "
      u"fakeUpdate: b.fakeUpdate ? b.fakeUpdate.scanDocument(document, window, true) : null, "
      u"login: b.login ? b.login.extractSignals(document, window) : null, "
      u"bitb: b.bitb ? b.bitb.extractSignals(document, window) : null, "
      u"walletSeed: b.walletSeed ? b.walletSeed.extractSignals(document, window) : null };\n"
      u"})()");
  static const base::NoDestructor<std::u16string> kSuspiciousPhoneOnly(
      u"(function() {\n"
      u"var b = globalThis.__boringScamBundle;\n"
      u"if (!b || !b.phone) return null;\n"
      u"return { phone: b.phone.scanDocument(document, window, true), "
      u"fakeUpdate: b.fakeUpdate ? b.fakeUpdate.scanDocument(document, window, true) : null, "
      u"login: null, bitb: null, walletSeed: null };\n"
      u"})()");
  static const base::NoDestructor<std::u16string> kNormalPhoneOnly(
      u"(function() {\n"
      u"var b = globalThis.__boringScamBundle;\n"
      u"if (!b || !b.phone) return null;\n"
      u"return { phone: b.phone.scanDocument(document, window, false), "
      u"fakeUpdate: b.fakeUpdate ? b.fakeUpdate.scanDocument(document, window, false) : null, "
      u"login: null, bitb: null, walletSeed: null };\n"
      u"})()");
  if (include_login) {
    return tab_suspicious ? *kSuspiciousWithLogin : *kNormalWithLogin;
  }
  return tab_suspicious ? *kSuspiciousPhoneOnly : *kNormalPhoneOnly;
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

void PhoneScamTabHelper::DidRedirectNavigation(
    content::NavigationHandle* handle) {
  if (!handle || !handle->IsInPrimaryMainFrame()) {
    return;
  }
  CheckOAuthNavigation(handle, /*is_committed=*/false);
}

void PhoneScamTabHelper::DidFinishNavigation(content::NavigationHandle* handle) {
  if (!handle || !handle->IsInPrimaryMainFrame() || !handle->HasCommitted()) {
    return;
  }
  if (!handle->IsSameDocument()) {
    ++document_;
    warned_ = false;
    bundle_installed_for_document_ = false;
    should_scan_dom_for_document_.reset();
    second_look_timer_.Stop();
  }
  if (!handle->IsErrorPage()) {
    CheckOAuthNavigation(handle, /*is_committed=*/true);
  }
  if (pending_oauth_warning_.has_value() &&
      (!handle->IsSameDocument() ||
       pending_oauth_warning_->navigation_id == handle->GetNavigationId())) {
    pending_oauth_warning_.reset();
  }
}

void PhoneScamTabHelper::CheckOAuthNavigation(content::NavigationHandle* handle,
                                              bool is_committed) {
  if (!handle || (is_committed && warned_)) {
    return;
  }
  content::WebContents* contents = web_contents();
  if (!contents || !guards::IsEnabled(contents->GetBrowserContext())) {
    return;
  }

  const GURL& nav_url = handle->GetURL();
  if (!nav_url.is_valid() || !nav_url.SchemeIsHTTPOrHTTPS()) {
    return;
  }

  OAuthNavigationContext ctx;
  const content::Referrer referrer(handle->GetReferrer());
  if (referrer.url.is_valid() && referrer.url.SchemeIsHTTPOrHTTPS()) {
    ctx.referrer_url = referrer.url.spec();
  }
  const GURL& prev_url = handle->GetPreviousPrimaryMainFrameURL();
  if (prev_url.is_valid() && prev_url.SchemeIsHTTPOrHTTPS()) {
    ctx.previous_url = prev_url.spec();
  }
  ctx.was_server_redirect = handle->WasServerRedirect();
  ctx.is_renderer_initiated = handle->IsRendererInitiated();

  const std::vector<GURL>& chain = handle->GetRedirectChain();
  const size_t chain_limit = std::min(chain.size(), kMaxOAuthRedirectChainHops);
  ctx.redirect_chain.reserve(chain_limit);
  for (size_t i = 0; i < chain_limit; ++i) {
    if (chain[i].is_valid() && chain[i].SchemeIsHTTPOrHTTPS()) {
      ctx.redirect_chain.push_back(chain[i].spec());
    }
  }

  OAuthAnalysisVerdict verdict =
      AnalyzeOAuthAuthorizationUrl(nav_url.spec(), ctx);
  if (!verdict.is_phishing) {
    // Also inspect earlier hops in the redirect chain in case the IdP
    // redirected immediately from /oauth2/v2.0/authorize to a sign-in step.
    for (size_t i = 0; i < chain_limit; ++i) {
      if (!chain[i].is_valid() || !chain[i].SchemeIsHTTPOrHTTPS() ||
          chain[i] == nav_url) {
        continue;
      }
      OAuthAnalysisVerdict hop_verdict =
          AnalyzeOAuthAuthorizationUrl(chain[i].spec(), ctx);
      if (hop_verdict.is_phishing) {
        verdict = std::move(hop_verdict);
        break;
      }
    }
  }

  if (verdict.is_phishing && !verdict.warning_message.empty()) {
    const std::string action =
        verdict.kind == OAuthThreatKind::kDeviceCodePhishing
            ? "oauth_device_code_warning"
            : "oauth_consent_warning";
    if (!is_committed) {
      pending_oauth_warning_ = PendingOAuthWarning{
          .navigation_id = handle->GetNavigationId(),
          .action = action,
          .warning_message = std::move(verdict.warning_message),
      };
      return;
    }
    WarnWithMessage(base::UTF8ToUTF16(verdict.warning_message));
    // RecordSafetyEvent passes ONLY url.GetHost() off-UI-thread (non-OTR),
    // ensuring zero OAuth query/token PII is ever persisted.
    RecordSafetyEvent(SafetyEventCategory::kLoginImpersonation, nav_url,
                      action);
    return;
  }

  if (is_committed && !warned_ && pending_oauth_warning_.has_value() &&
      pending_oauth_warning_->navigation_id == handle->GetNavigationId()) {
    WarnWithMessage(base::UTF8ToUTF16(pending_oauth_warning_->warning_message));
    RecordSafetyEvent(SafetyEventCategory::kLoginImpersonation, nav_url,
                      pending_oauth_warning_->action);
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

  const bool use_cached_invoke =
      is_second_look && bundle_installed_for_document_;
  const std::u16string& script =
      use_cached_invoke
          ? GetCombinedScamInvokeScript(looks_like_scam, scan_untrusted_dom)
          : GetCombinedScamBootstrapScript(looks_like_scam, scan_untrusted_dom);
  bundle_installed_for_document_ = true;

  frame->ExecuteJavaScriptInIsolatedWorld(
      script,
      base::BindOnce(&PhoneScamTabHelper::OnCombinedScanned,
                     weak_factory_.GetWeakPtr(), document, url,
                     scan_untrusted_dom),
      kBoringWorldId);
}

scoped_refptr<base::SequencedTaskRunner> GetSafetyLogTaskRunner(
    const base::FilePath& profile_path) {
  const std::string key = NormalizeSafetyLogProfileKey(profile_path);
  SafetyLogRunnerRegistry& reg = GetSafetyLogRunnerRegistry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  auto& runner = reg.runners[key];
  if (!runner) {
    runner = base::ThreadPool::CreateSequencedTaskRunner(
        {base::MayBlock(), base::TaskPriority::BEST_EFFORT,
         base::TaskShutdownBehavior::BLOCK_SHUTDOWN});
  }
  return runner;
}

void RecordSafetyLogEventAsync(const base::FilePath& profile_path,
                               bool is_off_the_record,
                               SafetyEventCategory category,
                               std::string raw_url_or_host,
                               std::string action) {
  if (is_off_the_record || profile_path.empty()) {
    return;
  }
  GetSafetyLogTaskRunner(profile_path)
      ->PostTask(FROM_HERE,
                 base::BindOnce(&RecordSafetyLogEventOnWorker, profile_path,
                                category, std::move(raw_url_or_host),
                                std::move(action)));
}

void PhoneScamTabHelper::OnCombinedScanned(int document,
                                           GURL scanned_url,
                                           bool scan_untrusted_dom,
                                           base::Value result) {
  if (document != document_ || warned_) {
    return;
  }
  const base::DictValue* dict = result.GetIfDict();
  if (!dict) {
    return;
  }
  if (const base::DictValue* phone_dict = dict->FindDict("phone")) {
    OnScanned(document, scanned_url, *phone_dict);
  }
  if (!warned_ && scan_untrusted_dom) {
    if (const base::DictValue* bitb_dict = dict->FindDict("bitb")) {
      OnBitbScanned(document, scanned_url, *bitb_dict);
    }
  }
  if (!warned_ && scan_untrusted_dom) {
    if (const base::DictValue* wallet_seed_dict = dict->FindDict("walletSeed")) {
      OnWalletSeedScanned(document, scanned_url, *wallet_seed_dict);
    }
  }
  if (!warned_ && scan_untrusted_dom) {
    if (const base::DictValue* login_dict = dict->FindDict("login")) {
      OnLoginScanned(document, scanned_url, *login_dict);
    }
  }
  if (!warned_) {
    if (const base::DictValue* fake_update_dict = dict->FindDict("fakeUpdate")) {
      OnFakeUpdateScanned(document, scanned_url, *fake_update_dict);
    }
  }
}

void PhoneScamTabHelper::OnScanned(int document,
                                   const GURL& scanned_url,
                                   const base::DictValue& dict) {
  if (document != document_ || warned_) {
    return;
  }
  if (dict.FindBool("scary").value_or(false)) {
    Warn();
    RecordSafetyEvent(SafetyEventCategory::kPhoneScam, scanned_url,
                      "banner_shown");
  }
}

void PhoneScamTabHelper::OnLoginScanned(int document,
                                        const GURL& scanned_url,
                                        const base::DictValue& dict) {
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

  LoginImpersonationSignals signals;
  signals.host = current_url.GetHost();
  signals.registrable_domain = GetBlockingSite(current_url);
  signals.has_password_field =
      dict.FindBool("hasPasswordField").value_or(false);
  signals.has_payment_field = dict.FindBool("hasPaymentField").value_or(false);
  if (!signals.has_password_field && !signals.has_payment_field) {
    return;
  }
  signals.has_login_submit = dict.FindBool("hasLoginSubmit").value_or(false);
  signals.distinct_payment_brand_badges =
      std::max(0, dict.FindInt("distinctPaymentBrandBadges").value_or(0));
  signals.title = ClampedString(dict, "title");
  signals.og_site_name = ClampedString(dict, "ogSiteName");
  signals.primary_heading = ClampedString(dict, "primaryHeading");
  signals.form_heading = ClampedString(dict, "formHeading");
  signals.submit_text = ClampedString(dict, "submitText");
  if (const base::ListValue* logos = dict.FindList("logoAlts")) {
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
    RecordSafetyEvent(SafetyEventCategory::kLoginImpersonation, current_url,
                      "banner_shown");
  }
}

void PhoneScamTabHelper::OnBitbScanned(int document,
                                       const GURL& scanned_url,
                                       const base::DictValue& dict) {
  if (document != document_ || warned_) {
    return;
  }
  if (!dict.FindBool("hasFloatingOverlay").value_or(false)) {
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

  BitbSignal signal;
  signal.page_host = current_url.GetHost();
  signal.page_registrable_domain = GetBlockingSite(current_url);
  signal.has_floating_overlay =
      dict.FindBool("hasFloatingOverlay").value_or(false);
  signal.has_titlebar = dict.FindBool("hasTitlebar").value_or(false);
  signal.has_window_controls =
      dict.FindBool("hasWindowControls").value_or(false);
  signal.has_fake_address_bar =
      dict.FindBool("hasFakeAddressBar").value_or(false);
  signal.has_fake_https_lock =
      dict.FindBool("hasFakeHttpsLock").value_or(false);
  signal.has_signin_surface =
      dict.FindBool("hasSigninSurface").value_or(false);
  signal.has_signin_iframe = dict.FindBool("hasSigninIframe").value_or(false);
  signal.is_code_or_article_context =
      dict.FindBool("isCodeOrArticleContext").value_or(false);
  signal.spoofed_url_text = ClampedString(dict, "spoofedUrlText");
  signal.fake_title_text = ClampedString(dict, "fakeTitleText");
  signal.overlay_z_index = dict.FindInt("overlayZIndex").value_or(0);

  const BitbVerdict verdict = AnalyzeBitbSignal(signal);
  if (verdict.is_bitb && !verdict.warning_message.empty()) {
    WarnWithMessage(base::UTF8ToUTF16(verdict.warning_message));
    RecordSafetyEvent(SafetyEventCategory::kLoginImpersonation, current_url,
                      "bitb_banner_shown");
  }
}

void PhoneScamTabHelper::OnWalletSeedScanned(int document,
                                             const GURL& scanned_url,
                                             const base::DictValue& dict) {
  if (document != document_ || warned_) {
    return;
  }
  if (!dict.FindBool("hasCandidateSignals").value_or(false)) {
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

  WalletSeedSignal signal;
  signal.page_host = current_url.GetHost();
  signal.page_registrable_domain = GetBlockingSite(current_url);
  signal.seed_word_input_count =
      std::clamp(dict.FindInt("seedWordInputCount").value_or(0), 0,
                 kMaxWalletWordGridCount);
  signal.total_grid_text_inputs =
      std::clamp(dict.FindInt("totalGridTextInputs").value_or(0), 0,
                 kMaxWalletWordGridCount);
  signal.has_seed_textarea =
      dict.FindBool("hasSeedTextarea").value_or(false);
  signal.has_private_key_input =
      dict.FindBool("hasPrivateKeyInput").value_or(false);
  signal.has_word_count_selector =
      dict.FindBool("hasWordCountSelector").value_or(false);
  signal.has_wallet_connect_cta =
      dict.FindBool("hasWalletConnectCta").value_or(false);
  signal.has_floating_overlay =
      dict.FindBool("hasFloatingOverlay").value_or(false);
  signal.is_code_or_article_context =
      dict.FindBool("isCodeOrArticleContext").value_or(false);
  signal.title = ClampedString(dict, "title");
  signal.primary_heading = ClampedString(dict, "primaryHeading");
  signal.form_context_text = ClampedString(dict, "formContextText");
  signal.cta_text = ClampedString(dict, "ctaText");
  signal.brand_hint = ClampedString(dict, "brandHint");

  const WalletSeedVerdict verdict = AnalyzeWalletSeedSignal(signal);
  if (verdict.is_phishing && !verdict.warning_message.empty()) {
    WarnWithMessage(base::UTF8ToUTF16(verdict.warning_message));
    RecordSafetyEvent(SafetyEventCategory::kLoginImpersonation, current_url,
                      "wallet_seed_banner_shown");
  }
}

void PhoneScamTabHelper::OnFakeUpdateScanned(int document,
                                             const GURL& scanned_url,
                                             const base::DictValue& dict) {
  if (document != document_ || warned_) {
    return;
  }
  if (!dict.FindBool("lure").value_or(false)) {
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
  WarnWithMessage(std::u16string(kFakeUpdateNotice));
  RecordSafetyEvent(SafetyEventCategory::kFakeUpdate, current_url,
                    "banner_shown");
}

void PhoneScamTabHelper::RecordSafetyEvent(SafetyEventCategory category,
                                           const GURL& url,
                                           std::string_view action) {
  content::WebContents* contents = web_contents();
  content::BrowserContext* context =
      contents ? contents->GetBrowserContext() : nullptr;
  if (!context || context->IsOffTheRecord() || !url.is_valid() ||
      !url.SchemeIsHTTPOrHTTPS() || !url.has_host()) {
    return;
  }
  RecordSafetyLogEventAsync(context->GetPath(), /*is_off_the_record=*/false,
                            category, url.GetHost(), std::string(action));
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
