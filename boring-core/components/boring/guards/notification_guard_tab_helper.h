// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_GUARDS_NOTIFICATION_GUARD_TAB_HELPER_H_
#define COMPONENTS_BORING_GUARDS_NOTIFICATION_GUARD_TAB_HELPER_H_

#include <cstdint>
#include <string>
#include <string_view>

#include "base/memory/weak_ptr.h"
#if __has_include("base/timer/timer.h")
#include "base/timer/timer.h"
#endif
#include "base/values.h"
#include "components/boring/guards/clickfix_page_guard.h"
#include "components/boring/guards/notification_guard.h"
#include "components/boring/guards/qr_url_guard.h"
#include "content/public/browser/web_contents_observer.h"
#include "content/public/browser/web_contents_user_data.h"

class GURL;

namespace content {
class NavigationHandle;
}

namespace boring {
namespace guards {

class GuardInfoBarDelegate;

// Connects notification_guard and qr_url_guard to a live browser tab without
// adding Chromium patches or making any network requests.
//
// Responsibilities:
//   - Gates notification permission requests via
//     ShouldSuppressNotificationPrompt(), combining notification_guard policy,
//     site familiarity, takeover state, and observed page text.
//   - Inspects visible page/overlay text via OnSuspiciousPageText() for
//     deceptive Allow-traps and fake antivirus / system alert notification
//     lures.
//   - Inspects untrusted links and QR payloads via InspectDestinationUrl()
//     using qr_url_guard.
//   - Shows a calm, non-intrusive guard infobar (reusing GuardInfoBarDelegate)
//     at most once per document when a deceptive Allow-trap, fake antivirus
//     lure, or dangerous link destination is detected on an unfamiliar or
//     suspicious tab.
//
// Respects the profile's "Warn about scam tricks" preference
// (boring.protection.warn_scam_tricks) via guards::IsEnabled().
class NotificationGuardTabHelper
    : public content::WebContentsObserver,
      public content::WebContentsUserData<NotificationGuardTabHelper> {
 public:
  ~NotificationGuardTabHelper() override;

  NotificationGuardTabHelper(const NotificationGuardTabHelper&) = delete;
  NotificationGuardTabHelper& operator=(const NotificationGuardTabHelper&) =
      delete;

  // Static convenience entrypoints for callers that hold a WebContents*.
  static bool ShouldSuppressNotificationPrompt(
      content::WebContents* web_contents,
      const GURL& requesting_origin,
      bool has_user_gesture,
      bool is_popunder_or_unsolicited = false,
      NotificationPermissionVerdict* out_verdict = nullptr);

  static bool OnSuspiciousPageText(content::WebContents* web_contents,
                                   std::string_view page_text,
                                   std::string_view headline = {});

  static DestinationRiskReport InspectDestinationUrl(
      content::WebContents* web_contents,
      std::string_view raw_url_or_qr_payload,
      bool is_qr_payload = false,
      bool show_infobar_on_danger = true);

  // Evaluates whether a notification permission prompt on this tab should be
  // suppressed (blocked or downgraded to a quiet prompt). Optionally writes
  // the detailed verdict to `out_verdict`. Shows a calm guard infobar when a
  // deceptive Allow-trap or high-risk scam block occurs on an unfamiliar or
  // suspicious tab.
  bool ShouldSuppressNotificationPrompt(
      const GURL& requesting_origin,
      bool has_user_gesture,
      bool is_popunder_or_unsolicited = false,
      NotificationPermissionVerdict* out_verdict = nullptr);

  // Inspects visible page or overlay text (and an optional headline/title) for
  // deceptive notification Allow-traps and fake antivirus / system security
  // notification lures. Returns true if a trap or lure was detected. Shows a
  // calm guard infobar when detected on an unfamiliar or suspicious tab.
  bool OnSuspiciousPageText(std::string_view page_text,
                            std::string_view headline = {});

  // Classifies an incoming notification payload for fake antivirus, fake
  // system warning, or urgent account scam wording. Returns true if the
  // payload should be blocked, and shows a calm guard infobar when triggered
  // on an unfamiliar or suspicious tab.
  bool ShouldBlockNotificationPayload(std::string_view title,
                                      std::string_view body,
                                      std::string_view origin_host = {});

  // Inspects an untrusted destination URL or QR-code payload via
  // guards/qr_url_guard. Records destination risk signals on the tab and
  // optionally displays a calm guard infobar when rated kDanger.
  DestinationRiskReport InspectDestinationUrl(
      std::string_view raw_url_or_qr_payload,
      bool is_qr_payload = false,
      bool show_infobar_on_danger = true);

  // Records a user dismissal of a notification prompt in this tab so repeated
  // prompts are automatically quiet-gated.
  void RecordNotificationPromptDismissed();

  // Allows lookalike checks on this tab to feed into notification gating.
  void MarkLookalikeOriginDetected();

  bool HasWarnedForCurrentDocument() const { return warned_for_document_; }
  const ClickFixPageResult& last_clickfix_result() const {
    return detected_clickfix_;
  }
  const NotificationPermissionVerdict& last_permission_verdict() const {
    return last_permission_verdict_;
  }
  const DestinationRiskReport& last_risk_report() const {
    return last_risk_report_;
  }

  // content::WebContentsObserver:
  void DidStartNavigation(
      content::NavigationHandle* navigation_handle) override;
  void DidFinishNavigation(
      content::NavigationHandle* navigation_handle) override;
  void DocumentOnLoadCompletedInPrimaryMainFrame() override;

 private:
  friend class content::WebContentsUserData<NotificationGuardTabHelper>;

  explicit NotificationGuardTabHelper(content::WebContents* web_contents);

  void ScanPageForNotificationTrap(int document, bool is_second_look);
  bool ShouldScanPageForNotificationTrap(content::WebContents* contents,
                                         const GURL& url) const;
  void ApplyDestinationRiskReport(const DestinationRiskReport& report,
                                  bool show_infobar_on_danger);
  void OnTrapScriptResult(int document, base::Value result);
  bool HandleClickFixPageText(std::string_view page_text,
                              std::string_view headline);
  void RecordSafetyEvent(const GURL& url, std::string_view action);
  SiteFamiliarity DetermineSiteFamiliarity(const GURL& url) const;
  bool IsUnfamiliarOrSuspiciousTab(const GURL& url) const;
  void ShowGuardNoticeIfNeeded(std::u16string message);
  void ResetForNewDocument();

  std::string observed_page_text_;
  NotificationTrapResult detected_trap_;
  ClickFixPageResult detected_clickfix_;
  NotificationPayloadResult detected_payload_scam_;
  NotificationPermissionVerdict last_permission_verdict_;
  DestinationRiskReport last_risk_report_;

  int document_ = 0;
  int64_t active_navigation_id_ = 0;
  int64_t pending_lookalike_nav_id_ = 0;
  bool detected_lookalike_ = false;
  bool detected_punycode_spoof_ = false;
  bool tab_marked_suspicious_ = false;
  bool warned_for_document_ = false;
  bool logged_safety_event_for_document_ = false;
  bool trap_bundle_installed_for_document_ = false;
  int prior_dismissals_ = 0;
  std::string last_site_key_;

#if __has_include("base/timer/timer.h")
  base::OneShotTimer second_look_timer_;
#endif

  base::WeakPtr<GuardInfoBarDelegate> active_infobar_;
  base::WeakPtrFactory<NotificationGuardTabHelper> weak_factory_{this};
  WEB_CONTENTS_USER_DATA_KEY_DECL();
};

}  // namespace guards
}  // namespace boring

#endif  // COMPONENTS_BORING_GUARDS_NOTIFICATION_GUARD_TAB_HELPER_H_
