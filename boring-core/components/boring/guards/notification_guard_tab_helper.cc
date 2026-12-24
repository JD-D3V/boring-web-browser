// Copyright 2026 boring. BSD style license.

#include "components/boring/guards/notification_guard_tab_helper.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#if __has_include("base/files/file_path.h")
#include "base/files/file_path.h"
#endif
#include "base/functional/bind.h"
#include "base/functional/callback_helpers.h"
#include "base/location.h"
#if __has_include("base/no_destructor.h")
#include "base/no_destructor.h"
#endif
#include "base/strings/strcat.h"
#include "base/strings/utf_string_conversions.h"
#if !__has_include("base/timer/timer.h")
#include "base/task/single_thread_task_runner.h"
#endif
#include "base/time/time.h"
#include "base/values.h"
#include "components/boring/core/boring_prefs.h"
#include "components/boring/guards/clickfix_page_guard.h"
#include "components/boring/guards/guard_infobar.h"
#include "components/boring/guards/guards_policy.h"
#include "components/boring/guards/notification_trap_scripts.h"
#include "components/boring/scam/safety_log.h"
#include "components/boring/scam/takeover/takeover_policy.h"
#include "components/boring/scam/takeover/takeover_tab_helper.h"
#if __has_include("components/url_formatter/url_formatter.h")
#include "components/url_formatter/url_formatter.h"
#endif
#include "content/public/browser/browser_context.h"
#include "content/public/browser/navigation_handle.h"
#include "content/public/browser/render_frame_host.h"
#if __has_include("content/public/browser/visibility.h")
#include "content/public/browser/visibility.h"
#endif
#include "content/public/browser/web_contents.h"
#include "content/public/common/isolated_world_ids.h"
#if __has_include("net/base/registry_controlled_domains/registry_controlled_domain.h")
#include "net/base/registry_controlled_domains/registry_controlled_domain.h"
#endif
#include "net/base/url_util.h"
#include "ui/display/types/display_constants.h"
#include "url/gurl.h"

namespace boring {

#if __has_include("base/files/file_path.h")
// Declared here rather than including phone_scam_tab_helper.h because
// //components/boring/scam/phone depends on //components/boring/guards.
// Both static libraries are linked together via //components/boring/scam,
// matching guard_infobar.cc's link-time resolution of CreateConfirmInfoBar().
void RecordSafetyLogEventAsync(const base::FilePath& profile_path,
                               bool is_off_the_record,
                               SafetyEventCategory category,
                               std::string raw_url_or_host,
                               std::string action);
#endif

namespace guards {

namespace {

// Cap retained visible page text to 16 KiB per tab (cleared on navigation) to
// keep 50-tab idle browser RAM minimal while still covering overlay traps.
constexpr size_t kMaxCachedPageTextBytes = 16 * 1024;
constexpr size_t kMaxTrapDomTextBytes = 16 * 1024;
constexpr size_t kMaxTrapHeadlineBytes = 512;

// Isolated world matching ISOLATED_WORLD_ID_CHROME_INTERNAL (below chrome/).
constexpr int32_t kBoringWorldId = content::ISOLATED_WORLD_ID_CONTENT_END + 3;

// Fake-CAPTCHA overlays frequently appear shortly after initial load. Aligned
// to 3s to coalesce timer wakeups with PhoneScamTabHelper.
constexpr base::TimeDelta kTrapSecondLook = base::Seconds(3);

// Caches the notification trap extractor on globalThis.__boringScamBundle so
// the t+3s second look invokes the already-compiled function instead of
// recompiling kNotificationTrapDetectScript in V8.
const std::u16string& GetTrapDetectBootstrapScript() {
#if __has_include("base/no_destructor.h")
  static const base::NoDestructor<std::u16string> kScript(
      base::UTF8ToUTF16(base::StrCat({
          "(function() {\n"
          "var b = globalThis.__boringScamBundle || "
          "(globalThis.__boringScamBundle = {});\n"
          "if (!b.trap) { b.trap =\n",
          kNotificationTrapDetectScript,
          "\n; }\n"
          "return b.trap.extractTrapText(document, window);\n})()",
      })));
  return *kScript;
#else
  static const std::u16string* const kScript = new std::u16string(
      base::UTF8ToUTF16(base::StrCat({
          "(function() {\n"
          "var b = globalThis.__boringScamBundle || "
          "(globalThis.__boringScamBundle = {});\n"
          "if (!b.trap) { b.trap =\n",
          kNotificationTrapDetectScript,
          "\n; }\n"
          "return b.trap.extractTrapText(document, window);\n})()",
      })));
  return *kScript;
#endif
}

const std::u16string& GetTrapDetectInvokeScript() {
#if __has_include("base/no_destructor.h")
  static const base::NoDestructor<std::u16string> kScript(
      u"(function() {\n"
      u"var b = globalThis.__boringScamBundle;\n"
      u"return (b && b.trap) ? b.trap.extractTrapText(document, window) : "
      u"null;\n})()");
  return *kScript;
#else
  static const std::u16string* const kScript = new std::u16string(
      u"(function() {\n"
      u"var b = globalThis.__boringScamBundle;\n"
      u"return (b && b.trap) ? b.trap.extractTrapText(document, window) : "
      u"null;\n})()");
  return *kScript;
#endif
}

template <typename WebContentsT>
bool IsTabHidden(WebContentsT* contents) {
  if (!contents) {
    return true;
  }
#if __has_include("content/public/browser/visibility.h")
  if constexpr (requires(WebContentsT* wc) { wc->GetVisibility(); }) {
    return contents->GetVisibility() == content::Visibility::HIDDEN;
  } else {
    return false;
  }
#else
  if constexpr (requires(WebContentsT* wc) { wc->GetVisibility(); }) {
    using VisibilityT = std::decay_t<decltype(contents->GetVisibility())>;
    return contents->GetVisibility() == VisibilityT::HIDDEN;
  } else {
    return false;
  }
#endif
}

bool HasSafeInstitutionalTld(std::string_view host) {
  return host.ends_with(".gov") || host.ends_with(".edu") ||
         host.ends_with(".mil");
}

bool IsTopTenThousandDomain(const GURL& url, std::string_view host) {
#if __has_include("components/url_formatter/url_formatter.h") && \
    __has_include("net/base/registry_controlled_domains/registry_controlled_domain.h")
  if (host.empty() || url.HostIsIPAddress()) {
    return false;
  }
  const std::string reg =
      net::registry_controlled_domains::GetDomainAndRegistry(
          host, net::registry_controlled_domains::INCLUDE_PRIVATE_REGISTRIES);
  if (reg.empty()) {
    return false;
  }
  return url_formatter::IsDomainAndRegistryATopDomain(reg);
#else
  (void)url;
  (void)host;
  return false;
#endif
}

bool IsPrivateOrLoopbackIp(std::string_view host) {
  if (host == "localhost" || host == "::1" || host == "[::1]") {
    return true;
  }
  std::array<int, 4> ip{};
  int idx = 0;
  size_t pos = 0;
  while (pos < host.size() && idx < 4) {
    size_t start = pos;
    int val = 0;
    while (pos < host.size() && host[pos] >= '0' && host[pos] <= '9') {
      val = val * 10 + (host[pos] - '0');
      if (val > 255) {
        return false;
      }
      ++pos;
    }
    if (pos == start || pos - start > 3) {
      return false;
    }
    ip[idx++] = val;
    if (pos == host.size()) {
      break;
    }
    if (host[pos] != '.') {
      return false;
    }
    ++pos;
    if (pos == host.size()) {
      return false;
    }
  }
  if (idx != 4 || pos != host.size()) {
    return false;
  }
  return ip[0] == 127 || ip[0] == 10 || ip[0] == 0 ||
         (ip[0] == 192 && ip[1] == 168) ||
         (ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31) ||
         (ip[0] == 169 && ip[1] == 254);
}

bool IsLocalRawIpOnlyDanger(const GURL& hop,
                            const DestinationRiskReport& report) {
  if (report.level != DestinationRiskLevel::kDanger) {
    return false;
  }
  const uint32_t raw_ip_bit =
      static_cast<uint32_t>(DestinationRiskFlag::kRawIpHost);
  if (report.flags != raw_ip_bit) {
    return false;
  }
  return net::IsLocalhost(hop) || IsPrivateOrLoopbackIp(hop.HostNoBrackets());
}

// Calm, plain-language notices (no em dashes).
constexpr char16_t kCaptchaTrapNotice[] =
    u"This page asks you to click Allow as a fake human check. Real "
    u"verification checks never ask for notification permission.";
constexpr char16_t kVirusTrapNotice[] =
    u"This page uses a fake virus alert to trick you into turning on "
    u"notifications. Websites cannot scan your computer.";
constexpr char16_t kMediaGateTrapNotice[] =
    u"This page pretends you must click Allow to continue, watch video, or "
    u"download a file. Notifications are not needed.";
constexpr char16_t kFakeAvPayloadNotice[] =
    u"This site showed a fake antivirus alert trying to scare you into "
    u"clicking or paying.";
constexpr char16_t kFakeSystemPayloadNotice[] =
    u"This site showed a fake system security warning. Websites cannot scan "
    u"your computer for viruses.";
constexpr char16_t kFakeAccountPayloadNotice[] =
    u"This site used urgent account warning text to pressure you into "
    u"clicking a link.";
constexpr char16_t kBlockedNotificationNotice[] =
    u"Boring Browser blocked a suspicious notification request from this "
    u"page.";
constexpr char16_t kDangerousDestinationFallbackNotice[] =
    u"This link destination looks unsafe. Check the web address before "
    u"continuing.";
constexpr char16_t kClickFixRunNotice[] =
    u"This page asks you to press Win+R, paste, and press Enter as a fake "
    u"verification step. Real sites never ask you to run commands in Windows.";
constexpr char16_t kFileFixExplorerNotice[] =
    u"This page asks you to paste into the File Explorer address bar as a "
    u"fake verification step. Real sites never ask you to run paths or "
    u"commands in File Explorer.";

std::u16string NoticeForClickFixKind(ClickFixPageKind kind) {
  switch (kind) {
    case ClickFixPageKind::kClickFixRunDialog:
      return std::u16string(kClickFixRunNotice);
    case ClickFixPageKind::kFileFixExplorerBar:
      return std::u16string(kFileFixExplorerNotice);
    case ClickFixPageKind::kNone:
      return std::u16string(kClickFixRunNotice);
  }
  return std::u16string(kClickFixRunNotice);
}

std::string_view ActionForClickFixKind(ClickFixPageKind kind) {
  switch (kind) {
    case ClickFixPageKind::kClickFixRunDialog:
      return "clickfix_page_warned";
    case ClickFixPageKind::kFileFixExplorerBar:
      return "filefix_page_warned";
    case ClickFixPageKind::kNone:
      return "clickfix_page_warned";
  }
  return "clickfix_page_warned";
}

std::u16string NoticeForTrapKind(NotificationTrapKind kind) {
  switch (kind) {
    case NotificationTrapKind::kFakeCaptchaVerification:
      return std::u16string(kCaptchaTrapNotice);
    case NotificationTrapKind::kFakeSecurityOrVirusAlert:
      return std::u16string(kVirusTrapNotice);
    case NotificationTrapKind::kFakeMediaOrDownloadGate:
      return std::u16string(kMediaGateTrapNotice);
    case NotificationTrapKind::kNone:
      return std::u16string(kBlockedNotificationNotice);
  }
  return std::u16string(kBlockedNotificationNotice);
}

std::u16string NoticeForScamKind(NotificationScamKind kind) {
  switch (kind) {
    case NotificationScamKind::kFakeAntivirusAlert:
      return std::u16string(kFakeAvPayloadNotice);
    case NotificationScamKind::kFakeSystemAlert:
      return std::u16string(kFakeSystemPayloadNotice);
    case NotificationScamKind::kFakeUrgentAccountScam:
      return std::u16string(kFakeAccountPayloadNotice);
    case NotificationScamKind::kNone:
      return std::u16string(kBlockedNotificationNotice);
  }
  return std::u16string(kBlockedNotificationNotice);
}

}  // namespace

WEB_CONTENTS_USER_DATA_KEY_IMPL(NotificationGuardTabHelper);

// static
bool NotificationGuardTabHelper::ShouldSuppressNotificationPrompt(
    content::WebContents* web_contents,
    const GURL& requesting_origin,
    bool has_user_gesture,
    bool is_popunder_or_unsolicited,
    NotificationPermissionVerdict* out_verdict) {
  if (!web_contents) {
    return false;
  }
  NotificationGuardTabHelper* helper = FromWebContents(web_contents);
  if (!helper) {
    return false;
  }
  return helper->ShouldSuppressNotificationPrompt(
      requesting_origin, has_user_gesture, is_popunder_or_unsolicited,
      out_verdict);
}

// static
bool NotificationGuardTabHelper::OnSuspiciousPageText(
    content::WebContents* web_contents,
    std::string_view page_text,
    std::string_view headline) {
  if (!web_contents) {
    return false;
  }
  NotificationGuardTabHelper* helper = FromWebContents(web_contents);
  if (!helper) {
    return false;
  }
  return helper->OnSuspiciousPageText(page_text, headline);
}

// static
DestinationRiskReport NotificationGuardTabHelper::InspectDestinationUrl(
    content::WebContents* web_contents,
    std::string_view raw_url_or_qr_payload,
    bool is_qr_payload,
    bool show_infobar_on_danger) {
  if (web_contents) {
    if (NotificationGuardTabHelper* helper = FromWebContents(web_contents)) {
      return helper->InspectDestinationUrl(raw_url_or_qr_payload, is_qr_payload,
                                           show_infobar_on_danger);
    }
  }
  return is_qr_payload ? AnalyzeQrPayload(raw_url_or_qr_payload)
                       : AnalyzeDestinationUrl(raw_url_or_qr_payload);
}

NotificationGuardTabHelper::NotificationGuardTabHelper(
    content::WebContents* web_contents)
    : content::WebContentsObserver(web_contents),
      content::WebContentsUserData<NotificationGuardTabHelper>(*web_contents) {}

NotificationGuardTabHelper::~NotificationGuardTabHelper() = default;

bool NotificationGuardTabHelper::ShouldSuppressNotificationPrompt(
    const GURL& requesting_origin,
    bool has_user_gesture,
    bool is_popunder_or_unsolicited,
    NotificationPermissionVerdict* out_verdict) {
  content::WebContents* contents = web_contents();
  if (!contents || !IsEnabled(contents->GetBrowserContext())) {
    NotificationPermissionVerdict allow;
    allow.decision = NotificationPermissionDecision::kAllowPrompt;
    last_permission_verdict_ = allow;
    if (out_verdict) {
      *out_verdict = allow;
    }
    return false;
  }

  const GURL effective_url = requesting_origin.is_valid()
                                 ? requesting_origin
                                 : contents->GetLastCommittedURL();

  if (ShouldBlockNotificationsForTakeover(contents)) {
    NotificationPermissionVerdict blocked;
    blocked.decision = NotificationPermissionDecision::kBlockRequest;
    blocked.reason =
        "Blocked notifications because this tab shows scam or takeover "
        "behavior.";
    last_permission_verdict_ = blocked;
    if (out_verdict) {
      *out_verdict = blocked;
    }
    if (TakeoverTabHelper::LooksLikeScam(contents) ||
        IsUnfamiliarOrSuspiciousTab(effective_url)) {
      ShowGuardNoticeIfNeeded(std::u16string(kBlockedNotificationNotice));
    }
    return true;
  }

  const DestinationRiskReport origin_risk =
      effective_url.is_valid() ? AnalyzeDestinationUrl(effective_url.spec())
                               : DestinationRiskReport();

  NotificationPermissionContext ctx;
  ctx.host = effective_url.is_valid() ? effective_url.HostNoBrackets()
                                      : std::string();
  ctx.scheme =
      effective_url.is_valid() ? effective_url.GetScheme() : std::string();
  ctx.familiarity = DetermineSiteFamiliarity(effective_url);
  ctx.is_lookalike = detected_lookalike_;
  ctx.is_punycode_spoof =
      detected_punycode_spoof_ ||
      HasRiskFlag(origin_risk, DestinationRiskFlag::kPunycodeOrIdnSpoof);
  ctx.is_popunder_or_unsolicited = is_popunder_or_unsolicited;
  ctx.has_user_gesture = has_user_gesture;
  ctx.tab_looks_like_scam =
      tab_marked_suspicious_ || TakeoverTabHelper::LooksLikeScam(contents);
  ctx.prior_dismissals = prior_dismissals_;
  ctx.page_text = observed_page_text_;

  const NotificationPermissionVerdict verdict =
      EvaluateNotificationPermission(ctx);
  last_permission_verdict_ = verdict;
  if (out_verdict) {
    *out_verdict = verdict;
  }

  if (verdict.decision == NotificationPermissionDecision::kBlockRequest) {
    if (verdict.trap_kind != NotificationTrapKind::kNone) {
      tab_marked_suspicious_ = true;
      TakeoverTabHelper::MarkLooksLikeScam(contents);
      ShowGuardNoticeIfNeeded(NoticeForTrapKind(verdict.trap_kind));
      RecordSafetyEvent(effective_url, "notif_trap_blocked");
    } else if (IsUnfamiliarOrSuspiciousTab(effective_url)) {
      ShowGuardNoticeIfNeeded(std::u16string(kBlockedNotificationNotice));
    }
    return true;
  }

  // Quiet-gated prompts suppress the loud modal without showing an infobar so
  // ordinary unfamiliar sites remain calm and non-intrusive.
  return verdict.decision == NotificationPermissionDecision::kQuietPrompt;
}

bool NotificationGuardTabHelper::OnSuspiciousPageText(
    std::string_view page_text,
    std::string_view headline) {
  content::WebContents* contents = web_contents();
  if (!contents || !IsEnabled(contents->GetBrowserContext())) {
    return false;
  }

  const GURL& current_url = contents->GetLastCommittedURL();
  if (!current_url.is_valid() || !current_url.SchemeIsHTTPOrHTTPS()) {
    return false;
  }

  if (!page_text.empty() && !detected_trap_.is_trap) {
    const size_t keep = std::min(page_text.size(), kMaxCachedPageTextBytes);
    observed_page_text_.assign(page_text.data(), keep);
  }

  const NotificationTrapResult trap =
      ClassifyNotificationPermissionTrap(page_text);
  if (trap.is_trap) {
    detected_trap_ = trap;
    tab_marked_suspicious_ = true;
    TakeoverTabHelper::MarkLooksLikeScam(contents);
    ShowGuardNoticeIfNeeded(NoticeForTrapKind(trap.kind));
    RecordSafetyEvent(current_url, "notif_trap_warned");
    return true;
  }

  if (HandleClickFixPageText(page_text, headline)) {
    return true;
  }

  const std::string host = current_url.HostNoBrackets();
  const NotificationPayloadResult payload =
      ClassifyNotificationPayload(headline, page_text, host);
  if (payload.is_scam) {
    detected_payload_scam_ = payload;
    if (IsUnfamiliarOrSuspiciousTab(current_url)) {
      tab_marked_suspicious_ = true;
      TakeoverTabHelper::MarkLooksLikeScam(contents);
      ShowGuardNoticeIfNeeded(NoticeForScamKind(payload.kind));
      RecordSafetyEvent(current_url, "notif_payload_warned");
    }
    return true;
  }

  return false;
}

bool NotificationGuardTabHelper::HandleClickFixPageText(
    std::string_view page_text,
    std::string_view headline) {
#if __has_include("base/files/file_path.h") || \
    defined(BORING_LINK_CLICKFIX_PAGE_GUARD)
  content::WebContents* contents = web_contents();
  if (!contents || !IsEnabled(contents->GetBrowserContext())) {
    return false;
  }
  const GURL& current_url = contents->GetLastCommittedURL();
  if (!current_url.is_valid() || !current_url.SchemeIsHTTPOrHTTPS()) {
    return false;
  }
  const ClickFixPageResult clickfix =
      ClassifyClickFixPage(page_text, headline);
  if (!clickfix.is_clickfix) {
    return false;
  }
  detected_clickfix_ = clickfix;
  tab_marked_suspicious_ = true;
  TakeoverTabHelper::MarkLooksLikeScam(contents);
  ShowGuardNoticeIfNeeded(NoticeForClickFixKind(clickfix.kind));
  RecordSafetyEvent(current_url, ActionForClickFixKind(clickfix.kind));
  return true;
#else
  (void)page_text;
  (void)headline;
  (void)&NoticeForClickFixKind;
  (void)&ActionForClickFixKind;
  return false;
#endif
}

void NotificationGuardTabHelper::RecordSafetyEvent(const GURL& url,
                                                   std::string_view action) {
  if (logged_safety_event_for_document_) {
    return;
  }
#if __has_include("base/files/file_path.h")
  content::WebContents* contents = web_contents();
  content::BrowserContext* context =
      contents ? contents->GetBrowserContext() : nullptr;
  if (!context || context->IsOffTheRecord() || !url.is_valid() ||
      !url.SchemeIsHTTPOrHTTPS() || !url.has_host()) {
    return;
  }
  if constexpr (requires(content::BrowserContext* bc) { bc->GetPath(); }) {
    logged_safety_event_for_document_ = true;
    boring::RecordSafetyLogEventAsync(
        context->GetPath(), /*is_off_the_record=*/false,
        SafetyEventCategory::kNotifTrap, url.GetHost(), std::string(action));
  }
#else
  (void)url;
  (void)action;
#endif
}

bool NotificationGuardTabHelper::ShouldBlockNotificationPayload(
    std::string_view title,
    std::string_view body,
    std::string_view origin_host) {
  content::WebContents* contents = web_contents();
  if (!contents || !IsEnabled(contents->GetBrowserContext())) {
    return false;
  }

  const GURL& current_url = contents->GetLastCommittedURL();
  const std::string effective_host =
      !origin_host.empty()
          ? std::string(origin_host)
          : (current_url.is_valid() ? current_url.HostNoBrackets()
                                    : std::string());

  const NotificationPayloadResult payload =
      ClassifyNotificationPayload(title, body, effective_host);
  if (!payload.is_scam) {
    return false;
  }

  detected_payload_scam_ = payload;
  if (IsUnfamiliarOrSuspiciousTab(current_url)) {
    tab_marked_suspicious_ = true;
    TakeoverTabHelper::MarkLooksLikeScam(contents);
    ShowGuardNoticeIfNeeded(NoticeForScamKind(payload.kind));
  }
  return true;
}

void NotificationGuardTabHelper::ApplyDestinationRiskReport(
    const DestinationRiskReport& report,
    bool show_infobar_on_danger) {
  last_risk_report_ = report;

  if (report.level == DestinationRiskLevel::kDanger) {
    content::WebContents* contents = web_contents();
    if (show_infobar_on_danger && contents &&
        IsEnabled(contents->GetBrowserContext())) {
      const std::u16string notice =
          !report.summary.empty()
              ? base::UTF8ToUTF16(report.summary)
              : std::u16string(kDangerousDestinationFallbackNotice);
      ShowGuardNoticeIfNeeded(notice);
    }
  }
}

DestinationRiskReport NotificationGuardTabHelper::InspectDestinationUrl(
    std::string_view raw_url_or_qr_payload,
    bool is_qr_payload,
    bool show_infobar_on_danger) {
  const DestinationRiskReport report =
      is_qr_payload ? AnalyzeQrPayload(raw_url_or_qr_payload)
                    : AnalyzeDestinationUrl(raw_url_or_qr_payload);
  ApplyDestinationRiskReport(report, show_infobar_on_danger);
  return report;
}

void NotificationGuardTabHelper::RecordNotificationPromptDismissed() {
  ++prior_dismissals_;
}

void NotificationGuardTabHelper::MarkLookalikeOriginDetected() {
  detected_lookalike_ = true;
  if (active_navigation_id_ != 0) {
    pending_lookalike_nav_id_ = active_navigation_id_;
  }
}

void NotificationGuardTabHelper::DidStartNavigation(
    content::NavigationHandle* navigation_handle) {
  if (!navigation_handle || !navigation_handle->IsInPrimaryMainFrame() ||
      navigation_handle->IsSameDocument()) {
    return;
  }
  active_navigation_id_ = navigation_handle->GetNavigationId();
}

void NotificationGuardTabHelper::DidFinishNavigation(
    content::NavigationHandle* navigation_handle) {
  if (!navigation_handle || !navigation_handle->IsInPrimaryMainFrame()) {
    return;
  }
  const int64_t nav_id = navigation_handle->GetNavigationId();
  if (!navigation_handle->HasCommitted()) {
    if (nav_id != 0 && nav_id == active_navigation_id_) {
      active_navigation_id_ = 0;
    }
    if (nav_id != 0 && nav_id == pending_lookalike_nav_id_) {
      pending_lookalike_nav_id_ = 0;
    }
    return;
  }
  if (navigation_handle->IsSameDocument()) {
    return;
  }

  const bool lookalike_from_nav =
      (nav_id != 0 && nav_id == pending_lookalike_nav_id_);
  if (nav_id != 0 && nav_id == active_navigation_id_) {
    active_navigation_id_ = 0;
  }
  if (nav_id != 0 && nav_id == pending_lookalike_nav_id_) {
    pending_lookalike_nav_id_ = 0;
  }

  ++document_;
  ResetForNewDocument();
  detected_lookalike_ = lookalike_from_nav;

  if (navigation_handle->IsErrorPage()) {
    return;
  }

  const GURL& url = navigation_handle->GetURL();
  if (!url.is_valid() || !url.SchemeIsHTTPOrHTTPS()) {
    last_site_key_.clear();
    prior_dismissals_ = 0;
    return;
  }

  const std::string new_site = boring::GetBlockingSite(url);
  if (new_site != last_site_key_) {
    prior_dismissals_ = 0;
    last_site_key_ = new_site;
  }

  // Walk every hop in the redirect chain (plus the final committed URL) so
  // open-redirect chains, data:/javascript: hops, credential-in-URL spoofs,
  // public raw-IP hops, and punycode spoofs are inspected immediately.
  std::vector<GURL> hops = navigation_handle->GetRedirectChain();
  if (hops.empty() || hops.back() != url) {
    hops.push_back(url);
  }

  DestinationRiskReport highest_report;
  for (const GURL& hop : hops) {
    if (!hop.is_valid()) {
      continue;
    }
    const DestinationRiskReport hop_report = AnalyzeDestinationUrl(hop.spec());
    const bool suppress_local_ip_bar =
        IsLocalRawIpOnlyDanger(hop, hop_report);
    ApplyDestinationRiskReport(hop_report,
                               /*show_infobar_on_danger=*/!suppress_local_ip_bar);

    if (HasRiskFlag(hop_report, DestinationRiskFlag::kPunycodeOrIdnSpoof)) {
      detected_punycode_spoof_ = true;
      tab_marked_suspicious_ = true;
    }
    if (HasRiskFlag(hop_report, DestinationRiskFlag::kCredentialInUrl) ||
        (hop_report.level == DestinationRiskLevel::kDanger &&
         !suppress_local_ip_bar)) {
      tab_marked_suspicious_ = true;
    }
    if (static_cast<int>(hop_report.level) >
            static_cast<int>(highest_report.level) ||
        (hop_report.level == highest_report.level &&
         hop_report.reasons.size() > highest_report.reasons.size())) {
      highest_report = hop_report;
    }
  }
  last_risk_report_ = std::move(highest_report);
}

bool NotificationGuardTabHelper::ShouldScanPageForNotificationTrap(
    content::WebContents* contents,
    const GURL& url) const {
  if (!contents || !url.is_valid() || !url.SchemeIsHTTPOrHTTPS()) {
    return false;
  }
  // Always scan if this tab already carries a scam/lookalike signal.
  if (detected_lookalike_ || tab_marked_suspicious_ ||
      TakeoverTabHelper::LooksLikeScam(contents)) {
    return true;
  }
  const std::string host = url.HostNoBrackets();
  if (host.empty() || net::IsLocalhost(url) || IsPrivateOrLoopbackIp(host) ||
      IsLegitimateNotificationOrigin(host) || HasSafeInstitutionalTld(host) ||
      IsTopTenThousandDomain(url, host)) {
    return false;
  }
  return true;
}

void NotificationGuardTabHelper::DocumentOnLoadCompletedInPrimaryMainFrame() {
#if __has_include("base/timer/timer.h")
  second_look_timer_.Stop();
#endif
  content::WebContents* contents = web_contents();
  if (!contents) {
    return;
  }
  const GURL& url = contents->GetLastCommittedURL();
  if (!ShouldScanPageForNotificationTrap(contents, url)) {
    return;
  }
  ScanPageForNotificationTrap(document_, /*is_second_look=*/false);
  if (warned_for_document_ || detected_trap_.is_trap ||
      detected_clickfix_.is_clickfix || IsTabHidden(contents)) {
    return;
  }
#if __has_include("base/timer/timer.h")
  second_look_timer_.Start(
      FROM_HERE, kTrapSecondLook,
      base::BindOnce(&NotificationGuardTabHelper::ScanPageForNotificationTrap,
                     weak_factory_.GetWeakPtr(), document_,
                     /*is_second_look=*/true));
#else
  // Standalone mock stub fallback when base/timer/timer.h is absent.
  base::SingleThreadTaskRunner::GetCurrentDefault()->PostDelayedTask(
      FROM_HERE,
      base::BindOnce(&NotificationGuardTabHelper::ScanPageForNotificationTrap,
                     weak_factory_.GetWeakPtr(), document_,
                     /*is_second_look=*/true),
      kTrapSecondLook);
#endif
}

void NotificationGuardTabHelper::ScanPageForNotificationTrap(
    int document,
    bool is_second_look) {
  content::WebContents* contents = web_contents();
  if (document != document_ || warned_for_document_ ||
      detected_trap_.is_trap || detected_clickfix_.is_clickfix || !contents ||
      !IsEnabled(contents->GetBrowserContext())) {
    return;
  }
  if (is_second_look && IsTabHidden(contents)) {
    return;
  }
  content::RenderFrameHost* frame = contents->GetPrimaryMainFrame();
  const GURL& url = contents->GetLastCommittedURL();
  if (!frame || !frame->IsRenderFrameLive() || frame->IsErrorDocument() ||
      !ShouldScanPageForNotificationTrap(contents, url)) {
    return;
  }
  const bool use_cached_invoke =
      is_second_look && trap_bundle_installed_for_document_;
  const std::u16string& script = use_cached_invoke
                                     ? GetTrapDetectInvokeScript()
                                     : GetTrapDetectBootstrapScript();
  trap_bundle_installed_for_document_ = true;
  frame->ExecuteJavaScriptInIsolatedWorld(
      script,
      base::BindOnce(&NotificationGuardTabHelper::OnTrapScriptResult,
                     weak_factory_.GetWeakPtr(), document),
      kBoringWorldId);
}

void NotificationGuardTabHelper::OnTrapScriptResult(int document,
                                                    base::Value result) {
  if (document != document_ || warned_for_document_) {
    return;
  }
  const base::DictValue* dict = result.GetIfDict();
  if (!dict) {
    return;
  }
  std::string page_text;
  if (const std::string* raw_text = dict->FindString("text")) {
    page_text = raw_text->substr(
        0, std::min(raw_text->size(), kMaxTrapDomTextBytes));
  }
  std::string headline;
  if (const std::string* raw_headline = dict->FindString("headline")) {
    headline = raw_headline->substr(
        0, std::min(raw_headline->size(), kMaxTrapHeadlineBytes));
  }
  if (page_text.empty() && headline.empty()) {
    return;
  }

  const bool has_overlay = dict->FindBool("hasOverlay").value_or(false);
  const bool is_compact = dict->FindBool("isCompactPage").value_or(false);
  if (has_overlay || is_compact ||
      ClassifyNotificationPermissionTrap(page_text).is_trap) {
    OnSuspiciousPageText(page_text, headline);
    return;
  }

  // Run ClickFix / FileFix step-guard directly on non-overlay pages too
  // (multi-signal framing + paste-run steps keeps 0 FP on ordinary articles),
  // reusing the already-extracted DOM text with zero extra IPCs or scripts.
  if (HandleClickFixPageText(page_text, headline)) {
    return;
  }

  // On long ordinary editorial pages with no overlay, cache the bounded text
  // for notification permission gating without running the short-payload lure
  // classifier over a full article body.
  if (!page_text.empty() && !detected_trap_.is_trap) {
    const size_t keep = std::min(page_text.size(), kMaxCachedPageTextBytes);
    observed_page_text_.assign(page_text.data(), keep);
  }
}

SiteFamiliarity NotificationGuardTabHelper::DetermineSiteFamiliarity(
    const GURL& url) const {
  if (!url.is_valid() || !url.SchemeIsHTTPOrHTTPS()) {
    return SiteFamiliarity::kUnknown;
  }

  // Passport's "I know this site" mark only changes the Passport chip/layout
  // and must never weaken or bypass any guard.
  if (IsLegitimateNotificationOrigin(url.HostNoBrackets())) {
    return SiteFamiliarity::kKnown;
  }
  return SiteFamiliarity::kNewToYou;
}

bool NotificationGuardTabHelper::IsUnfamiliarOrSuspiciousTab(
    const GURL& url) const {
  content::WebContents* contents = web_contents();
  if (tab_marked_suspicious_ || detected_lookalike_ ||
      detected_punycode_spoof_ ||
      (contents && TakeoverTabHelper::LooksLikeScam(contents))) {
    return true;
  }
  if (!url.is_valid()) {
    return true;
  }
  const std::string host = url.HostNoBrackets();
  if (IsFreeHostingTenantHost(host) || IsRawIpHost(host)) {
    return true;
  }
  return DetermineSiteFamiliarity(url) != SiteFamiliarity::kKnown;
}

void NotificationGuardTabHelper::ShowGuardNoticeIfNeeded(
    std::u16string message) {
  if (warned_for_document_ || message.empty()) {
    return;
  }
  content::WebContents* contents = web_contents();
  if (!contents || !IsEnabled(contents->GetBrowserContext())) {
    return;
  }
  content::RenderFrameHost* primary_frame = contents->GetPrimaryMainFrame();
  if (!primary_frame || primary_frame->IsErrorDocument()) {
    return;
  }

  // Drop fullscreen once so the browser-owned infobar is visible above the
  // page, matching clipboard_guard.cc and phone_scam_tab_helper.cc.
  std::optional<base::ScopedClosureRunner> drop;
  if (contents->IsFullscreen()) {
    drop = contents->ForSecurityDropFullscreen(display::kInvalidDisplayId);
  }

  GuardInfoBarDelegate::Text text;
  text.message = std::move(message);
  active_infobar_ = GuardInfoBarDelegate::Show(
      contents, std::move(text), GuardInfoBarDelegate::Answered());
  if (active_infobar_) {
    warned_for_document_ = true;
#if __has_include("base/timer/timer.h")
    second_look_timer_.Stop();
#endif
  }
}

void NotificationGuardTabHelper::ResetForNewDocument() {
#if __has_include("base/timer/timer.h")
  second_look_timer_.Stop();
#endif
  observed_page_text_.clear();
  observed_page_text_.shrink_to_fit();
  detected_trap_ = NotificationTrapResult();
  detected_clickfix_ = ClickFixPageResult();
  detected_payload_scam_ = NotificationPayloadResult();
  last_permission_verdict_ = NotificationPermissionVerdict();
  last_risk_report_ = DestinationRiskReport();
  detected_lookalike_ = false;
  detected_punycode_spoof_ = false;
  tab_marked_suspicious_ = false;
  warned_for_document_ = false;
  logged_safety_event_for_document_ = false;
  trap_bundle_installed_for_document_ = false;
  if (active_infobar_) {
    active_infobar_->Close();
    active_infobar_.reset();
  }
}

}  // namespace guards
}  // namespace boring
