// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_PASSPORT_RISK_EXPLAINER_H_
#define COMPONENTS_BORING_PASSPORT_RISK_EXPLAINER_H_

// Composite plain-language anti-scam risk summary for the Site Passport.
// Combines strictly local signals (unfamiliarity, look-alike brand/site,
// punycode spoof, password or card fields, recently registered domain,
// non-private connection, and fake support warning) into a calm, everyday
// multi-bullet explanation. Plain standard C++ with no Chromium headers, so
// tools/tests/test_passport_risk.py can compile and probe this file directly.

#include <string>
#include <vector>

#include "components/boring/passport/passport_words.h"

namespace boring::passport {

enum class RiskSeverity {
  kNone = 0,
  kCaution = 1,
  kHighRisk = 2,
};

struct RiskInputs {
  // The Passport layout decided for this page.
  Chip layout = Chip::kNone;
  // True when history has no prior visit to this site.
  bool first_visit = false;
  // True when the address resembles a known brand or a site the person uses.
  bool lookalike = false;
  // Official or matched domain formatted for display (e.g. u"chase.com").
  // Never page-supplied text.
  std::u16string lookalike_official;
  // Optional explicit brand name (e.g. u"Chase"). If empty, derived offline
  // from `lookalike_official` when available.
  std::u16string lookalike_brand;
  // True when `lookalike_official` is a site the person regularly uses.
  bool lookalike_used_site = false;
  // True when the address fell back to punycode due to IDN spoof checks.
  bool punycode_spoof = false;
  // True when the page asks for payment card details.
  bool asks_card = false;
  // True when the page asks for sign-in or password details.
  bool asks_password = false;
  // True when a user-requested RDAP check found a registration under 30 days.
  bool recent_rdap = false;
  // True when the connection is not private (e.g. plain HTTP or non-SECURE).
  bool insecure_http = false;
  // True when the tab triggered the local phone-scam or takeover detector.
  bool phone_scam = false;
};

struct RiskSummary {
  RiskSeverity severity = RiskSeverity::kNone;
  // Calm plain-language headline. Empty when severity == kNone.
  std::u16string headline;
  // Plain-language bullet sentences explaining why the site carries risk.
  // Empty when severity == kNone.
  std::vector<std::u16string> bullets;
  // Short plain-language guidance sentence. Empty when severity == kNone.
  std::u16string guidance;

  bool operator==(const RiskSummary&) const = default;
};

// Derives a human-friendly brand label from an official domain (for example,
// u"paypal.com" -> u"PayPal", u"wellsfargo.com" -> u"Wells Fargo"). Returns
// empty string when `official_domain` is empty.
std::u16string DisplayBrandForDomain(const std::u16string& official_domain);

// Evaluates local Passport signals into a composite plain-language risk
// summary. Pure function, zero network, never reads page text.
RiskSummary ExplainRisk(const RiskInputs& in);

}  // namespace boring::passport

#endif  // COMPONENTS_BORING_PASSPORT_RISK_EXPLAINER_H_
