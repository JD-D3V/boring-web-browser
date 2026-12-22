// Copyright 2026 boring. BSD style license.

#include "components/boring/guards/notification_guard_tab_helper.h"

#include <algorithm>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "base/functional/callback_helpers.h"
#include "base/strings/utf_string_conversions.h"
#include "components/boring/core/boring_prefs.h"
#include "components/boring/guards/guard_infobar.h"
#include "components/boring/guards/guards_policy.h"
#include "components/boring/scam/takeover/takeover_policy.h"
#include "components/boring/scam/takeover/takeover_tab_helper.h"
#include "components/prefs/pref_service.h"
#include "components/user_prefs/user_prefs.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/navigation_handle.h"
#include "content/public/browser/render_frame_host.h"
#include "content/public/browser/web_contents.h"
#include "ui/display/types/display_constants.h"
#include "url/gurl.h"

namespace boring {
namespace guards {

namespace {

// Cap cached visible page text to match notification_guard.cc's scan limit.
constexpr size_t kMaxCachedPageTextBytes = 64 * 1024;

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
    }
    return true;
  }

  return false;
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

DestinationRiskReport NotificationGuardTabHelper::InspectDestinationUrl(
    std::string_view raw_url_or_qr_payload,
    bool is_qr_payload,
    bool show_infobar_on_danger) {
  const DestinationRiskReport report =
      is_qr_payload ? AnalyzeQrPayload(raw_url_or_qr_payload)
                    : AnalyzeDestinationUrl(raw_url_or_qr_payload);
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

  return report;
}

void NotificationGuardTabHelper::RecordNotificationPromptDismissed() {
  ++prior_dismissals_;
}

void NotificationGuardTabHelper::DidFinishNavigation(
    content::NavigationHandle* navigation_handle) {
  if (!navigation_handle || !navigation_handle->IsInPrimaryMainFrame() ||
      !navigation_handle->HasCommitted() ||
      navigation_handle->IsSameDocument()) {
    return;
  }

  ResetForNewDocument();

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

  const DestinationRiskReport report = AnalyzeDestinationUrl(url.spec());
  last_risk_report_ = report;
  if (HasRiskFlag(report, DestinationRiskFlag::kPunycodeOrIdnSpoof)) {
    detected_punycode_spoof_ = true;
  }
  if ((HasRiskFlag(report, DestinationRiskFlag::kPunycodeOrIdnSpoof) ||
       HasRiskFlag(report, DestinationRiskFlag::kCredentialInUrl)) &&
      IsEnabled(web_contents()->GetBrowserContext())) {
    tab_marked_suspicious_ = true;
    const std::u16string notice =
        !report.summary.empty()
            ? base::UTF8ToUTF16(report.summary)
            : std::u16string(kDangerousDestinationFallbackNotice);
    ShowGuardNoticeIfNeeded(notice);
  }
}

SiteFamiliarity NotificationGuardTabHelper::DetermineSiteFamiliarity(
    const GURL& url) const {
  if (!url.is_valid() || !url.SchemeIsHTTPOrHTTPS()) {
    return SiteFamiliarity::kUnknown;
  }

  content::WebContents* contents = web_contents();
  content::BrowserContext* context =
      contents ? contents->GetBrowserContext() : nullptr;
  PrefService* prefs = context ? user_prefs::UserPrefs::Get(context) : nullptr;
  if (prefs && prefs->FindPreference(prefs::kPassportKnownSites)) {
    const std::string site = boring::GetBlockingSite(url);
    if (!site.empty() &&
        prefs->GetList(prefs::kPassportKnownSites).contains(site)) {
      return SiteFamiliarity::kKnown;
    }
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
  }
}

void NotificationGuardTabHelper::ResetForNewDocument() {
  observed_page_text_.clear();
  detected_trap_ = NotificationTrapResult();
  detected_payload_scam_ = NotificationPayloadResult();
  last_permission_verdict_ = NotificationPermissionVerdict();
  last_risk_report_ = DestinationRiskReport();
  detected_lookalike_ = false;
  detected_punycode_spoof_ = false;
  tab_marked_suspicious_ = false;
  warned_for_document_ = false;
  if (active_infobar_) {
    active_infobar_->Close();
    active_infobar_.reset();
  }
}

}  // namespace guards
}  // namespace boring
