// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_SCAM_LOGIN_IMPERSONATION_H_
#define COMPONENTS_BORING_SCAM_LOGIN_IMPERSONATION_H_

#include <string>
#include <vector>

namespace boring {

// Pure C++20 structural classifier for live fake banking, credential-harvesting
// login, and payment-form brand impersonation.
//
// Zero network calls and zero Chromium dependencies: compiled standalone in
// pytest/GTest AND linked into //components/boring/scam.
//
// Privacy contract: callers MUST ONLY pass structural page metadata (whether a
// visible password/payment input exists, page title, og:site_name, headings,
// submit label, and logo alt text). Never pass user-typed form input values.
struct LoginImpersonationSignals {
  // Normalized lowercase host and registrable site (from GetBlockingSite).
  std::string host;
  std::string registrable_domain;

  // Browser-supplied exemptions (Chromium-side lookups stay outside this pure
  // C++ core, using Chromium's top-domain list and site engagement cache).
  bool is_top_domain = false;           // IsDomainAndRegistryATopDomain()
  bool is_engaged_site = false;         // LookalikeUrlService engaged sites
  bool is_safe_or_local = false;        // localhost, non-unique, IsSafeTLD()
  bool is_proxy_or_translator = false;  // ShowsSite() proxy/gateway/translator

  // Structural form presence flags (never input values).
  bool has_password_field = false;
  bool has_payment_field = false;
  bool has_login_submit = false;
  // Number of distinct payment-network badges (e.g. Visa + Mastercard + PayPal)
  // displayed together in a checkout footer or payment-method strip.
  int distinct_payment_brand_badges = 0;

  // Bounded structural brand-claim surfaces (trimmed UTF-8, <= 512 bytes each).
  std::string title;
  std::string og_site_name;
  std::string primary_heading;
  std::string form_heading;
  std::string submit_text;
  std::vector<std::string> logo_alts;
};

enum class ImpersonationKind {
  kNone,
  kFakeLogin,
  kFakePayment,
  kFakeLoginAndPayment,
};

struct LoginImpersonationVerdict {
  bool is_impersonation = false;
  ImpersonationKind kind = ImpersonationKind::kNone;
  std::string brand_key;
  std::string brand_display;
  std::string official_domain;
  std::string display_site;
  // Plain-language banner wording (zero em dashes).
  std::string warning_message;
  std::string reason;
};

// Evaluates structural login/payment form signals against Boring's 242-brand
// corpus (lookalike_brands.inc) and official/sibling domain rules.
LoginImpersonationVerdict DetectLoginImpersonation(
    const LoginImpersonationSignals& signals);

// Returns a human-readable brand label for a canonical brand key from
// lookalike_brands.inc (e.g. "paypal" -> "PayPal", "wellsfargo" -> "Wells
// Fargo").
std::string DisplayNameForBrandKey(std::string_view brand_key);

}  // namespace boring

#endif  // COMPONENTS_BORING_SCAM_LOGIN_IMPERSONATION_H_
