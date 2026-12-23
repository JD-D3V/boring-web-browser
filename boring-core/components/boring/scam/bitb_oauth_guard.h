// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_SCAM_BITB_OAUTH_GUARD_H_
#define COMPONENTS_BORING_SCAM_BITB_OAUTH_GUARD_H_

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace boring {

// Pure C++20 classifiers for Scam Shield v4:
//   1. Browser-in-the-Browser (BitB) fake login popup detection
//      (AnalyzeBitbSignal).
//   2. OAuth/SSO over-privileged consent phishing and device-code phishing
//      lure detection (AnalyzeOAuthAuthorizationUrl).
//
// Zero network calls, zero //chrome/ or //content/ dependencies, and linear
// non-backtracking parsers. Compiled standalone in pytest, GTest, and
// libFuzzer, and linked into //components/boring/scam.
//
// Privacy contract: callers MUST ONLY pass structural overlay metadata or
// navigation URLs. Never pass user-typed form input values, and never persist
// URL query strings or OAuth tokens to disk or SafetyLog.

inline constexpr size_t kMaxBitbFieldBytes = 512;
inline constexpr size_t kMaxOAuthUrlBytes = 16384;
inline constexpr size_t kMaxOAuthRedirectChainHops = 16;
inline constexpr size_t kMaxOAuthScopes = 64;

struct BitbSignal {
  // Normalized or raw hostname and registrable site of the hosting page.
  std::string page_host;
  std::string page_registrable_domain;

  // Browser-supplied exemptions (top domains, engaged sites, localhost/LAN/
  // safe TLDs).
  bool is_top_domain = false;
  bool is_engaged_site = false;
  bool is_safe_or_local = false;

  // Structural chrome flags from a floating high-z-index overlay/dialog
  // (never user-typed form data).
  bool has_floating_overlay = false;
  bool has_titlebar = false;
  bool has_window_controls = false;
  bool has_fake_address_bar = false;
  bool has_fake_https_lock = false;
  bool has_signin_surface = false;
  bool has_signin_iframe = false;
  bool is_code_or_article_context = false;

  // Spoofed identity-provider URL/host text from the fake address bar and
  // optional fake window titlebar text.
  std::string spoofed_url_text;
  std::string fake_title_text;
  int overlay_z_index = 0;
};

enum class BitbThreatKind {
  kNone = 0,
  kFakeLoginPopup,
};

struct BitbVerdict {
  bool is_bitb = false;
  BitbThreatKind kind = BitbThreatKind::kNone;
  std::string spoofed_idp_host;
  std::string spoofed_idp_display;
  std::string display_page_site;
  // Calm plain-language warning text (zero em dashes).
  std::string warning_message;
  std::string reason;
};

enum class OAuthRiskLevel {
  kSafe = 0,
  kCaution,
  kHighRisk,
};

enum class OAuthThreatKind {
  kNone = 0,
  kOverPrivilegedConsent,
  kDeviceCodePhishing,
};

enum class OAuthRiskFlag : uint32_t {
  kNone = 0,
  kDangerousScopes = 1u << 0,
  kOfflineAccessAmplifier = 1u << 1,
  kNonHttpsRedirectUri = 1u << 2,
  kIpRedirectUri = 1u << 3,
  kPunycodeOrIdnRedirectUri = 1u << 4,
  kLookalikeRedirectUri = 1u << 5,
  kSuspiciousTldRedirectUri = 1u << 6,
  kDangerousSchemeRedirectUri = 1u << 7,
  kCredentialInRedirectUri = 1u << 8,
  kUrlShortenerRedirectUri = 1u << 9,
  kDeviceCodePrefilledCode = 1u << 10,
  kDeviceCodeCrossSiteLure = 1u << 11,
};

struct OAuthNavigationContext {
  // Optional navigation provenance used for device-code lure detection.
  std::string referrer_url;
  std::string previous_url;
  std::vector<std::string> redirect_chain;
  bool was_server_redirect = false;
  bool is_renderer_initiated = false;
};

struct OAuthAnalysisVerdict {
  bool is_phishing = false;
  OAuthRiskLevel risk_level = OAuthRiskLevel::kSafe;
  OAuthThreatKind kind = OAuthThreatKind::kNone;
  uint32_t flags = 0;

  std::string idp_host;
  std::string idp_display;
  // Sanitized host only (never query strings, paths, credentials, or tokens).
  std::string redirect_uri_host;
  std::vector<std::string> dangerous_scopes;
  std::vector<std::string> requested_access_summary;

  // Calm plain-language explanation describing exactly what access is
  // requested (zero em dashes, zero token/query PII).
  std::string warning_message;
  std::string reason;
};

inline bool HasOAuthRiskFlag(const OAuthAnalysisVerdict& verdict,
                             OAuthRiskFlag flag) {
  return (verdict.flags & static_cast<uint32_t>(flag)) != 0;
}

// Classifies whether a page on an untrusted host is rendering a fake OS
// browser popup (BitB) impersonating a trusted identity provider while
// presenting a live sign-in surface or iframe. Strictly ignores legitimate
// identity providers, top/engaged/local sites, docs/blog tutorials, and
// ordinary modal dialogs.
BitbVerdict AnalyzeBitbSignal(const BitbSignal& signal);

// Inspects a navigation URL targeting a real identity provider's OAuth
// consent or device-code endpoint for over-privileged scopes paired with a
// suspicious redirect_uri, or for device-code phishing lures.
OAuthAnalysisVerdict AnalyzeOAuthAuthorizationUrl(
    std::string_view navigation_url,
    const OAuthNavigationContext& context = {});

}  // namespace boring

#endif  // COMPONENTS_BORING_SCAM_BITB_OAUTH_GUARD_H_
