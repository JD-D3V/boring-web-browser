// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_PROTECTION_PASSWORD_HEALTH_BRIDGE_H_
#define COMPONENTS_BORING_PROTECTION_PASSWORD_HEALTH_BRIDGE_H_

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "base/functional/callback.h"

namespace content {
class BrowserContext;
}

namespace boring {

// GN-cycle-free bridge interface between chrome://boring-protection and
// Chromium's ProfilePasswordStoreFactory + boring::password_hygiene (same split
// as components/boring/protection/memory_saver.h and
// chrome/browser/ui/views/boring/boring_memory_saver_bridge.cc).
//
// Privacy and security invariants:
//   - NEVER returns plaintext passwords, usernames, or raw hashes to WebUI.
//   - Returns ONLY aggregate counts, sanitized site host labels, and calm
//     plain-language tips.
//   - HIBP k-Anonymity breach checks run strictly on explicit user click
//     (never automatically) and never run in OTR/incognito contexts.

struct PasswordWeakSiteSummary {
  PasswordWeakSiteSummary();
  PasswordWeakSiteSummary(const PasswordWeakSiteSummary&);
  PasswordWeakSiteSummary& operator=(const PasswordWeakSiteSummary&);
  PasswordWeakSiteSummary(PasswordWeakSiteSummary&&) noexcept;
  PasswordWeakSiteSummary& operator=(PasswordWeakSiteSummary&&) noexcept;
  ~PasswordWeakSiteSummary();

  // Sanitized hostname only (never password, username, or query string).
  std::string site;
  // Stable ASCII label: "very_weak", "weak", or "fair".
  std::string strength_label;
  // Plain-language offline improvement tips (zero secret echoing).
  std::vector<std::string> tips;
};

struct PasswordReuseGroupSummary {
  PasswordReuseGroupSummary();
  PasswordReuseGroupSummary(const PasswordReuseGroupSummary&);
  PasswordReuseGroupSummary& operator=(const PasswordReuseGroupSummary&);
  PasswordReuseGroupSummary(PasswordReuseGroupSummary&&) noexcept;
  PasswordReuseGroupSummary& operator=(PasswordReuseGroupSummary&&) noexcept;
  ~PasswordReuseGroupSummary();

  // Sorted, deduplicated site hostnames sharing a password (no hashes!).
  std::vector<std::string> sites;
};

struct PasswordHealthSummary {
  PasswordHealthSummary();
  PasswordHealthSummary(const PasswordHealthSummary&);
  PasswordHealthSummary& operator=(const PasswordHealthSummary&);
  PasswordHealthSummary(PasswordHealthSummary&&) noexcept;
  PasswordHealthSummary& operator=(PasswordHealthSummary&&) noexcept;
  ~PasswordHealthSummary();

  bool available = false;
  bool loaded = false;
  bool error = false;
  size_t total_saved = 0;
  size_t weak_count = 0;
  size_t fair_count = 0;
  size_t strong_count = 0;
  size_t reused_group_count = 0;
  size_t reused_site_count = 0;
  std::vector<PasswordWeakSiteSummary> weak_sites;
  std::vector<PasswordReuseGroupSummary> reused_groups;
  std::string summary;
};

struct PasskeyHealthCheckSummary {
  PasskeyHealthCheckSummary();
  PasskeyHealthCheckSummary(const PasskeyHealthCheckSummary&);
  PasskeyHealthCheckSummary& operator=(const PasskeyHealthCheckSummary&);
  PasskeyHealthCheckSummary(PasskeyHealthCheckSummary&&) noexcept;
  PasskeyHealthCheckSummary& operator=(PasskeyHealthCheckSummary&&) noexcept;
  ~PasskeyHealthCheckSummary();

  std::string code;
  std::string severity;
  std::string title;
  std::string detail;
  std::string action;
};

struct PasskeyManagerEntrySummary {
  PasskeyManagerEntrySummary();
  PasskeyManagerEntrySummary(const PasskeyManagerEntrySummary&);
  PasskeyManagerEntrySummary& operator=(const PasskeyManagerEntrySummary&);
  PasskeyManagerEntrySummary(PasskeyManagerEntrySummary&&) noexcept;
  PasskeyManagerEntrySummary& operator=(PasskeyManagerEntrySummary&&) noexcept;
  ~PasskeyManagerEntrySummary();

  std::string display_name;
  bool enabled = false;
  bool ready = false;
  std::string native_host_state;
};

struct PasskeyHealthSummary {
  PasskeyHealthSummary();
  PasskeyHealthSummary(const PasskeyHealthSummary&);
  PasskeyHealthSummary& operator=(const PasskeyHealthSummary&);
  PasskeyHealthSummary(PasskeyHealthSummary&&) noexcept;
  PasskeyHealthSummary& operator=(PasskeyHealthSummary&&) noexcept;
  ~PasskeyHealthSummary();

  bool available = false;
  std::string overall_status;
  bool passkeys_ready = false;
  bool platform_authenticator_ready = false;
  bool has_active_external_manager = false;
  bool has_conflicting_managers = false;
  bool has_native_host_issue = false;
  uint32_t webauthn_api_version = 0;
  std::vector<PasskeyManagerEntrySummary> managers;
  std::vector<PasskeyHealthCheckSummary> checks;
  std::string summary;
};

struct BreachCheckSummary {
  BreachCheckSummary();
  BreachCheckSummary(const BreachCheckSummary&);
  BreachCheckSummary& operator=(const BreachCheckSummary&);
  BreachCheckSummary(BreachCheckSummary&&) noexcept;
  BreachCheckSummary& operator=(BreachCheckSummary&&) noexcept;
  ~BreachCheckSummary();

  bool available = false;
  bool ran = false;
  bool in_progress = false;
  bool error = false;
  size_t checked_count = 0;
  size_t breached_count = 0;
  size_t prefixes_queried = 0;
  // Affected site hostnames only (never passwords, usernames, or hashes).
  std::vector<std::string> breached_sites;
  std::string status_message;
};

// Audits saved passwords 100% offline via ProfilePasswordStoreFactory (non-OTR
// only), cleansing every temporary UTF-8 password buffer via RAII before
// delivering aggregate counts, site host labels, and tips to |callback|.
void RequestPasswordHealthAudit(
    content::BrowserContext* context,
    base::OnceCallback<void(PasswordHealthSummary)> callback);

// Probes local Windows Hello / platform WebAuthn availability on ThreadPool
// (MayBlock), inspects installed extensions and native messaging hosts, and
// delivers the evaluated health report to |callback|. Zero network calls.
void RequestPasskeyHealthDiagnostics(
    content::BrowserContext* context,
    base::OnceCallback<void(PasskeyHealthSummary)> callback);

// Runs strictly opt-in HIBP k-Anonymity range breach check across saved
// passwords ONLY when |explicit_user_click| is true (non-OTR only).
void RequestOptInBreachCheck(
    content::BrowserContext* context,
    bool explicit_user_click,
    base::OnceCallback<void(BreachCheckSummary)> callback);

}  // namespace boring

#endif  // COMPONENTS_BORING_PROTECTION_PASSWORD_HEALTH_BRIDGE_H_
