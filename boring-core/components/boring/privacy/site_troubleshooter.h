// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_PRIVACY_SITE_TROUBLESHOOTER_H_
#define COMPONENTS_BORING_PRIVACY_SITE_TROUBLESHOOTER_H_

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace boring::privacy {

// Pure C++20 deterministic "Why did this site break?" minimal targeted-fix
// advisor. Zero Chromium headers, zero network calls, zero disk I/O, zero
// exit-time destructors.

// Bitmask of enterprise / GPO locks active on the current profile or site.
enum GpoLockedFlags : uint32_t {
  kGpoLockNone = 0u,
  kGpoLockBlockingLevel = 1u << 0,
  kGpoLockBlockingOffSites = 1u << 1,
  kGpoLockFingerprintShield = 1u << 2,
  kGpoLockJavaScript = 1u << 3,
  kGpoLockLocalNetwork = 1u << 4,
  kGpoLockEphemeralGlobal = 1u << 5,
};

struct SiteProtectionState {
  std::string site_host;
  bool blocking_enabled = true;
  bool aggressive_mode = false;
  bool fingerprint_shield_enabled = true;
  bool js_blocked = false;
  uint32_t blocked_request_count = 0;
  uint32_t lna_blocked_count = 0;
  uint32_t cname_blocked_count = 0;
  uint32_t debounce_hop_count = 0;
  bool bounce_tracker_flagged = false;
  bool is_otr = false;
  uint32_t gpo_locked_flags = kGpoLockNone;
  bool is_local_or_private_host = false;
  bool already_relaxed = false;
};

enum class TroubleshootActionKind {
  kUnblockJavaScript = 0,
  kRelaxFingerprintShield,
  kAllowLocalNetworkAccess,
  kDisableAggressiveBlocking,
  kRelaxAllProtections,
  kRestoreProtections,
  kInspectSiteSettings,
};

struct TroubleshootSuggestion {
  TroubleshootActionKind action = TroubleshootActionKind::kInspectSiteSettings;
  int priority = 0;  // Lower number means try first (narrowest scope first).
  bool actionable = true;
  bool blocked_by_gpo = false;
  bool blocked_by_otr = false;
  std::string title;
  std::string explanation;
  std::string lock_reason;
};

struct TroubleshootReport {
  std::string summary;
  std::vector<TroubleshootSuggestion> suggestions;
  bool has_actionable_fix = false;
};

// Evaluates active protections on the current site and returns prioritized
// minimal targeted-fix suggestions (unblock JS -> pause Fingerprint Shield ->
// allow Local Network for router/printer/local hosts -> lower Aggressive to
// Standard -> 1-click Relax only as last resort), strictly respecting OTR and
// GPO locks.
TroubleshootReport DiagnoseSiteBreakage(const SiteProtectionState& state);

std::string_view TroubleshootActionKindToString(TroubleshootActionKind action);

}  // namespace boring::privacy

#endif  // COMPONENTS_BORING_PRIVACY_SITE_TROUBLESHOOTER_H_
