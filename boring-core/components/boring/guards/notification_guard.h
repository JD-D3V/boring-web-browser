// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_GUARDS_NOTIFICATION_GUARD_H_
#define COMPONENTS_BORING_GUARDS_NOTIFICATION_GUARD_H_

#include <string>
#include <string_view>

namespace boring {
namespace guards {

// Pure standard C++ classifier and host-level policy for dangerous browser
// notification scams:
//   1. Deceptive notification-permission traps ("Click Allow to verify you are
//      human", "Press Allow to continue/watch/download", "Enable notifications
//      to remove virus").
//   2. Fake antivirus, OS, and account security alert notification payloads
//      ("McAfee expired", "Windows Defender found 3 threats", "Your PC is
//      infected").
//   3. Host-level quiet-gating policy for notification permission requests from
//      New-to-you, lookalike, free-hosting tenant, popunder, or raw-IP origins
//      while keeping legitimate communication sites (email, calendar, chat)
//      and known sites uninterrupted.
//
// Plain standard C++ on purpose: tools/tests/test_notification_and_qr_guards.py
// compiles this file by itself without a Chromium build tree.

enum class NotificationTrapKind {
  kNone,
  kFakeCaptchaVerification,
  kFakeMediaOrDownloadGate,
  kFakeSecurityOrVirusAlert,
};

struct NotificationTrapResult {
  bool is_trap = false;
  NotificationTrapKind kind = NotificationTrapKind::kNone;
  std::string reason;
};

enum class NotificationScamKind {
  kNone,
  kFakeAntivirusAlert,
  kFakeSystemAlert,
  kFakeUrgentAccountScam,
};

struct NotificationPayloadResult {
  bool is_scam = false;
  NotificationScamKind kind = NotificationScamKind::kNone;
  std::string reason;
};

// Mirrors the site familiarity signal without depending on passport headers.
enum class SiteFamiliarity {
  kUnknown,
  kKnown,
  kNewToYou,
  kBlockedOrScamListed,
};

enum class NotificationPermissionDecision {
  kAllowPrompt,
  kQuietPrompt,
  kBlockRequest,
};

struct NotificationPermissionContext {
  std::string host;
  std::string scheme = "https";
  SiteFamiliarity familiarity = SiteFamiliarity::kUnknown;
  bool is_lookalike = false;
  bool is_punycode_spoof = false;
  bool is_popunder_or_unsolicited = false;
  bool has_user_gesture = true;
  bool tab_looks_like_scam = false;
  int prior_dismissals = 0;
  std::string page_text;
};

struct NotificationPermissionVerdict {
  NotificationPermissionDecision decision =
      NotificationPermissionDecision::kAllowPrompt;
  NotificationTrapKind trap_kind = NotificationTrapKind::kNone;
  bool is_free_hosting_tenant = false;
  bool is_raw_ip = false;
  bool is_known_communication_site = false;
  std::string reason;
};

// Classifies visible page or overlay text accompanying a notification
// permission request to detect deceptive permission traps.
NotificationTrapResult ClassifyNotificationPermissionTrap(
    std::string_view text);

// Classifies an incoming notification's title and body (plus optional origin
// host) to detect fake antivirus, fake Defender/system alerts, and urgent
// account scam payloads.
NotificationPayloadResult ClassifyNotificationPayload(
    std::string_view title,
    std::string_view body,
    std::string_view origin_host = {});

// True when `host` is a tenant subdomain on a free-hosting, serverless,
// object-storage, or dynamic tunnel platform frequently abused for scam pushes.
bool IsFreeHostingTenantHost(std::string_view host);

// True when `host` is a raw IPv4 or IPv6 literal (including bracketed IPv6).
bool IsRawIpHost(std::string_view host);

// True when `host` belongs to a well-known legitimate email, calendar, chat,
// or collaboration service where notification prompts are expected.
bool IsLegitimateNotificationOrigin(std::string_view host);

// Evaluates a host-level notification permission request and returns whether
// to show the normal prompt, downgrade to a quiet prompt, or auto-block it.
NotificationPermissionVerdict EvaluateNotificationPermission(
    const NotificationPermissionContext& ctx);

}  // namespace guards
}  // namespace boring

#endif  // COMPONENTS_BORING_GUARDS_NOTIFICATION_GUARD_H_
