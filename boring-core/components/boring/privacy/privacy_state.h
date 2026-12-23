// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_PRIVACY_PRIVACY_STATE_H_
#define COMPONENTS_BORING_PRIVACY_PRIVACY_STATE_H_

#include <string>
#include <string_view>

namespace content {
class BrowserContext;
}

namespace boring {

// What the browser's own settings say right now about the protections
// that live in Chromium rather than in our code, read fresh each time
// so the Protection page never shows a default the person has changed.
struct PrivacyState {
  // Secure DNS: "off", "automatic" or "secure", and the server address.
  std::string dns_mode;
  std::string dns_server;
  // Identified preset id ("quad9", "cloudflare", "mullvad", "custom", or "").
  std::string dns_provider_id;
  // True when Secure DNS is in secure mode with Quad9 as the only server,
  // set by the person (not automatic mode, a policy or parental controls).
  // Quad9's filtering is what blocks known malware and phishing domains.
  bool dns_filters_threats = false;
  // Set by an administrator or policy, so the person cannot change it.
  bool dns_managed = false;
  // True when prefs::kDnsOverHttpsTemplates itself is managed by policy.
  bool dns_templates_managed = false;

  // "Always use secure connections": on, and balanced or strict.
  bool https_first = false;
  bool https_balanced = false;

  // WebRTC IP handling, Chromium's own names, e.g.
  // "disable_non_proxied_udp".
  std::string webrtc_policy;
};

struct SetDohProviderResult {
  bool ok = false;
  std::string provider_id;
  std::string normalized_template;
  std::string error;
};

// Declared here for our pages, defined in
// chrome/browser/boring/privacy_bridge.cc, which is built into
// chrome/browser, for the same reason as search_engines.h: the prefs it
// reads are named in chrome/common, which components/boring may not
// depend on.
PrivacyState GetPrivacyState(content::BrowserContext* context);

// The "Secure DNS" switch on Protection: on is secure mode (the default
// server, or the one the person chose), off is Chromium's own off. Does
// nothing when an administrator has set it.
void SetSecureDnsEnabled(bool enabled);

// Selects a built-in Secure DNS provider preset ("quad9", "cloudflare",
// "mullvad") or a validated custom HTTPS RFC 6570 URI template ("custom").
// Strictly refuses changes in off-the-record profiles or when either
// kDnsOverHttpsMode or kDnsOverHttpsTemplates is managed by policy.
SetDohProviderResult SetSecureDnsProvider(content::BrowserContext* context,
                                          std::string_view provider_id,
                                          std::string_view custom_template);

// Resets Secure DNS back to the default Quad9 Filtered resolver in secure
// mode. Refuses changes in off-the-record profiles or when managed by policy.
SetDohProviderResult ResetSecureDnsProvider(content::BrowserContext* context);

}  // namespace boring

#endif  // COMPONENTS_BORING_PRIVACY_PRIVACY_STATE_H_
