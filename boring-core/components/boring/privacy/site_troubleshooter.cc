// Copyright 2026 boring. BSD style license.

#include "components/boring/privacy/site_troubleshooter.h"

#include <string>
#include <string_view>
#include <utility>

namespace boring::privacy {

namespace {

constexpr char kGpoLockMessage[] = "Managed by your organization's policy.";
constexpr char kOtrLockMessage[] =
    "Unavailable in private windows (does not save to your regular profile).";

void ApplyLocks(TroubleshootSuggestion* s,
                bool locked_by_gpo,
                bool locked_by_otr) {
  s->blocked_by_gpo = locked_by_gpo;
  s->blocked_by_otr = locked_by_otr;
  if (locked_by_gpo) {
    s->actionable = false;
    s->lock_reason = kGpoLockMessage;
  } else if (locked_by_otr) {
    s->actionable = false;
    s->lock_reason = kOtrLockMessage;
  } else {
    s->actionable = true;
    s->lock_reason.clear();
  }
}

bool HasLock(uint32_t flags, GpoLockedFlags bit) {
  return (flags & static_cast<uint32_t>(bit)) != 0u;
}

}  // namespace

TroubleshootReport DiagnoseSiteBreakage(const SiteProtectionState& state) {
  TroubleshootReport report;
  int next_priority = 1;

  // 1. Narrowest high-impact cause: JavaScript is explicitly blocked here.
  // Per-site JS content setting is OTR-isolated in HostContentSettingsMap, so
  // only enterprise/supervised policy locks prevent unblocking JS.
  if (state.js_blocked) {
    TroubleshootSuggestion s;
    s.action = TroubleshootActionKind::kUnblockJavaScript;
    s.priority = next_priority++;
    s.title = "Allow JavaScript on this site";
    s.explanation =
        "JavaScript is currently blocked here, which disables interactive "
        "menus, forms, and sign-in flows while ad blocking stays on.";
    ApplyLocks(&s, HasLock(state.gpo_locked_flags, kGpoLockJavaScript),
               /*locked_by_otr=*/false);
    report.suggestions.push_back(std::move(s));
  }

  // 2. Canvas / WebGL / font / CAPTCHA breakage: pause Fingerprint Shield for
  // this site only while keeping ad and tracker blocking active.
  if (state.fingerprint_shield_enabled) {
    TroubleshootSuggestion s;
    s.action = TroubleshootActionKind::kRelaxFingerprintShield;
    s.priority = next_priority++;
    s.title = "Pause Fingerprint Shield on this site";
    s.explanation =
        "Fixes broken CAPTCHAs, canvas or WebGL apps, and layout glitches "
        "without turning off ad or tracker blocking.";
    ApplyLocks(&s, HasLock(state.gpo_locked_flags, kGpoLockFingerprintShield),
               state.is_otr);
    report.suggestions.push_back(std::move(s));
  }

  // 3. Local Network Access: recommend ONLY when LNA blocked requests on this
  // page or the site is a local/private router, printer, NAS, or dev server.
  if (state.lna_blocked_count > 0u || state.is_local_or_private_host) {
    TroubleshootSuggestion s;
    s.action = TroubleshootActionKind::kAllowLocalNetworkAccess;
    s.priority = next_priority++;
    s.title = "Allow local network access for this site";
    s.explanation =
        "Allows this page to reach local routers, printers, or dev servers on "
        "your network without weakening blocking on other sites.";
    ApplyLocks(&s, HasLock(state.gpo_locked_flags, kGpoLockLocalNetwork),
               state.is_otr);
    report.suggestions.push_back(std::move(s));
  }

  // 4. Aggressive blocking -> Standard blocking before disabling adblock.
  if (state.blocking_enabled && state.aggressive_mode) {
    TroubleshootSuggestion s;
    s.action = TroubleshootActionKind::kDisableAggressiveBlocking;
    s.priority = next_priority++;
    s.title = "Switch from Aggressive to Standard blocking";
    s.explanation =
        "Uses standard filter lists to reduce false positives on embedded "
        "media, comments, or checkout widgets.";
    if (state.cname_blocked_count > 0u) {
      s.explanation += " (" + std::to_string(state.cname_blocked_count) +
                       " CNAME tracker alias blocked here.)";
    }
    ApplyLocks(&s, HasLock(state.gpo_locked_flags, kGpoLockBlockingLevel),
               state.is_otr);
    report.suggestions.push_back(std::move(s));
  }

  // 5. Last resort: full 1-click Relax protections (or Restore if already
  // relaxed).
  if (state.already_relaxed) {
    TroubleshootSuggestion s;
    s.action = TroubleshootActionKind::kRestoreProtections;
    s.priority = next_priority++;
    s.title = "Restore protections for this site";
    s.explanation =
        "Protections are currently relaxed on this site. Restore your normal "
        "settings when you finish.";
    ApplyLocks(&s, HasLock(state.gpo_locked_flags, kGpoLockBlockingOffSites),
               state.is_otr);
    report.suggestions.push_back(std::move(s));
  } else if (state.blocking_enabled) {
    TroubleshootSuggestion s;
    s.action = TroubleshootActionKind::kRelaxAllProtections;
    s.priority = next_priority++;
    s.title = "Relax protections on this site (last resort)";
    s.explanation =
        "Temporarily pauses ad blocking and fingerprint noise for this site "
        "only, with 1-click restore when done.";
    if (state.cname_blocked_count > 0u) {
      s.explanation += " " + std::to_string(state.cname_blocked_count) +
                       " CNAME tracker alias was uncloaked and blocked.";
    }
    ApplyLocks(&s, HasLock(state.gpo_locked_flags, kGpoLockBlockingOffSites),
               state.is_otr);
    report.suggestions.push_back(std::move(s));
  }

  for (const TroubleshootSuggestion& s : report.suggestions) {
    if (s.actionable) {
      report.has_actionable_fix = true;
      break;
    }
  }

  // Always offer Settings for this site as a safe fallback when no targeted
  // protection relaxation is actionable (e.g. cookies/permissions issue or
  // every profile-persisted toggle is locked in OTR/GPO).
  if (!report.has_actionable_fix) {
    TroubleshootSuggestion fallback;
    fallback.action = TroubleshootActionKind::kInspectSiteSettings;
    fallback.priority = 99;
    fallback.actionable = true;
    fallback.title = "Open Settings for this site";
    fallback.explanation =
        "Review cookies, pop-ups, and site permissions if the page still does "
        "not work as expected.";
    report.suggestions.push_back(std::move(fallback));
    report.has_actionable_fix = true;
  }

  // Concise deterministic summary (strictly free of em dashes).
  if (state.js_blocked) {
    report.summary =
        "JavaScript is blocked on this site. Try allowing JavaScript first "
        "before relaxing other protections.";
  } else if (state.lna_blocked_count > 0u) {
    report.summary =
        "Local network requests were blocked here. Allow local network access "
        "only if this is your router, printer, or local device.";
  } else if (state.already_relaxed) {
    report.summary =
        "Protections are already relaxed here. Check site settings if the "
        "problem continues.";
  } else if (state.cname_blocked_count > 0u || state.debounce_hop_count > 0u ||
             state.bounce_tracker_flagged) {
    report.summary =
        "Try the narrowest fix first so tracking defenses stay active while "
        "the page loads cleanly.";
  } else if (state.is_otr) {
    report.summary =
        "Private window settings do not modify your regular profile. Use "
        "per-site JavaScript or site settings for temporary fixes.";
  } else {
    report.summary =
        "Try the smallest targeted step first instead of turning off all "
        "protections at once.";
  }

  return report;
}

std::string_view TroubleshootActionKindToString(TroubleshootActionKind action) {
  switch (action) {
    case TroubleshootActionKind::kUnblockJavaScript:
      return "unblock_javascript";
    case TroubleshootActionKind::kRelaxFingerprintShield:
      return "relax_fingerprint_shield";
    case TroubleshootActionKind::kAllowLocalNetworkAccess:
      return "allow_local_network_access";
    case TroubleshootActionKind::kDisableAggressiveBlocking:
      return "disable_aggressive_blocking";
    case TroubleshootActionKind::kRelaxAllProtections:
      return "relax_all_protections";
    case TroubleshootActionKind::kRestoreProtections:
      return "restore_protections";
    case TroubleshootActionKind::kInspectSiteSettings:
      return "inspect_site_settings";
  }
  return "inspect_site_settings";
}

}  // namespace boring::privacy
