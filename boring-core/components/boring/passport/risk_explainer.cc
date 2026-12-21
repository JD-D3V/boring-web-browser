// Copyright 2026 boring. BSD style license.

#include "components/boring/passport/risk_explainer.h"

#include <string_view>

namespace boring::passport {

namespace {

struct BrandLabel {
  std::u16string_view domain;
  const char16_t* brand;
};

// Offline display labels for commonly impersonated brands so the Passport
// reads like a helpful person speaking instead of a raw domain string.
constexpr BrandLabel kBrandLabels[] = {
    {u"paypal.com", u"PayPal"},
    {u"venmo.com", u"Venmo"},
    {u"zellepay.com", u"Zelle"},
    {u"stripe.com", u"Stripe"},
    {u"wise.com", u"Wise"},
    {u"revolut.com", u"Revolut"},
    {u"chase.com", u"Chase"},
    {u"wellsfargo.com", u"Wells Fargo"},
    {u"bankofamerica.com", u"Bank of America"},
    {u"citibank.com", u"Citibank"},
    {u"capitalone.com", u"Capital One"},
    {u"americanexpress.com", u"American Express"},
    {u"discover.com", u"Discover"},
    {u"usbank.com", u"U.S. Bank"},
    {u"rbcroyalbank.com", u"RBC Royal Bank"},
    {u"scotiabank.com", u"Scotiabank"},
    {u"cibc.com", u"CIBC"},
    {u"td.com", u"TD"},
    {u"hsbc.com", u"HSBC"},
    {u"barclays.co.uk", u"Barclays"},
    {u"lloydsbank.com", u"Lloyds Bank"},
    {u"natwest.com", u"NatWest"},
    {u"santander.com", u"Santander"},
    {u"monzo.com", u"Monzo"},
    {u"halifax.co.uk", u"Halifax"},
    {u"nationwide.co.uk", u"Nationwide"},
    {u"deutsche-bank.de", u"Deutsche Bank"},
    {u"sparkasse.de", u"Sparkasse"},
    {u"ing.com", u"ING"},
    {u"commbank.com.au", u"CommBank"},
    {u"westpac.com.au", u"Westpac"},
    {u"apple.com", u"Apple"},
    {u"icloud.com", u"iCloud"},
    {u"google.com", u"Google"},
    {u"microsoft.com", u"Microsoft"},
    {u"live.com", u"Microsoft"},
    {u"outlook.com", u"Outlook"},
    {u"amazon.com", u"Amazon"},
    {u"ebay.com", u"eBay"},
    {u"walmart.com", u"Walmart"},
    {u"costco.com", u"Costco"},
    {u"target.com", u"Target"},
    {u"bestbuy.com", u"Best Buy"},
    {u"netflix.com", u"Netflix"},
    {u"facebook.com", u"Facebook"},
    {u"instagram.com", u"Instagram"},
    {u"whatsapp.com", u"WhatsApp"},
    {u"linkedin.com", u"LinkedIn"},
    {u"yahoo.com", u"Yahoo"},
    {u"dropbox.com", u"Dropbox"},
    {u"docusign.com", u"DocuSign"},
    {u"usps.com", u"USPS"},
    {u"fedex.com", u"FedEx"},
    {u"ups.com", u"UPS"},
    {u"dhl.com", u"DHL"},
    {u"royalmail.com", u"Royal Mail"},
    {u"canadapost-postescanada.ca", u"Canada Post"},
    {u"coinbase.com", u"Coinbase"},
    {u"binance.com", u"Binance"},
    {u"kraken.com", u"Kraken"},
    {u"metamask.io", u"MetaMask"},
    {u"irs.gov", u"IRS"},
    {u"ssa.gov", u"Social Security"},
    {u"gov.uk", u"GOV.UK"},
    {u"canada.ca", u"Canada.ca"},
};

bool IsAsciiUpper(char16_t c) {
  return c >= u'A' && c <= u'Z';
}

bool IsAsciiLower(char16_t c) {
  return c >= u'a' && c <= u'z';
}

bool IsAsciiDigit(char16_t c) {
  return c >= u'0' && c <= u'9';
}

std::u16string NormalizeDomain(const std::u16string& domain) {
  std::u16string out;
  out.reserve(domain.size());
  for (char16_t c : domain) {
    out.push_back(IsAsciiUpper(c) ? static_cast<char16_t>(c - u'A' + u'a') : c);
  }
  while (!out.empty() && out.back() == u'.') {
    out.pop_back();
  }
  constexpr std::u16string_view kWww = u"www.";
  if (out.size() > kWww.size() && out.compare(0, kWww.size(), kWww) == 0) {
    out.erase(0, kWww.size());
  }
  return out;
}

std::u16string KnownBrandFor(const std::u16string& normalized) {
  for (const BrandLabel& row : kBrandLabels) {
    if (row.domain == normalized) {
      return row.brand;
    }
  }
  return std::u16string();
}

}  // namespace

std::u16string DisplayBrandForDomain(const std::u16string& official_domain) {
  const std::u16string normalized = NormalizeDomain(official_domain);
  if (normalized.empty()) {
    return std::u16string();
  }
  if (std::u16string known = KnownBrandFor(normalized); !known.empty()) {
    return known;
  }
  const size_t dot = normalized.find(u'.');
  const std::u16string label =
      dot == std::u16string::npos ? normalized : normalized.substr(0, dot);
  if (label.empty()) {
    return normalized;
  }
  // For plain ASCII host labels, convert "my-bank" into "My Bank".
  bool plain_ascii = true;
  for (char16_t c : label) {
    if (!IsAsciiLower(c) && !IsAsciiDigit(c) && c != u'-') {
      plain_ascii = false;
      break;
    }
  }
  if (!plain_ascii) {
    return official_domain;
  }
  std::u16string pretty;
  pretty.reserve(label.size());
  bool cap_next = true;
  for (char16_t c : label) {
    if (c == u'-') {
      if (!pretty.empty() && pretty.back() != u' ') {
        pretty.push_back(u' ');
      }
      cap_next = true;
      continue;
    }
    if (cap_next && IsAsciiLower(c)) {
      pretty.push_back(static_cast<char16_t>(c - u'a' + u'A'));
    } else {
      pretty.push_back(c);
    }
    cap_next = false;
  }
  while (!pretty.empty() && pretty.back() == u' ') {
    pretty.pop_back();
  }
  return pretty.empty() ? normalized : pretty;
}

RiskSummary ExplainRisk(const RiskInputs& in) {
  RiskSummary out;
  if (in.layout == Chip::kBlocked) {
    return out;
  }

  const bool is_scam_list = in.layout == Chip::kScamList;
  const bool is_new_to_you = in.layout == Chip::kNewToYou;
  const bool impersonation = in.lookalike || in.punycode_spoof;
  const bool asks_sensitive = in.asks_password || in.asks_card;

  const int structural_flags =
      (impersonation ? 1 : 0) + (in.recent_rdap ? 1 : 0) +
      (in.insecure_http ? 1 : 0);

  if (is_scam_list || in.phone_scam ||
      (asks_sensitive && structural_flags >= 1) || structural_flags >= 2) {
    out.severity = RiskSeverity::kHighRisk;
  } else if (structural_flags >= 1 || (is_new_to_you && asks_sensitive)) {
    out.severity = RiskSeverity::kCaution;
  } else {
    return out;
  }

  // Headline.
  if (out.severity == RiskSeverity::kHighRisk) {
    if (is_scam_list) {
      out.headline = u"High risk: this site is on the scam list.";
    } else if (in.phone_scam) {
      out.headline = u"High risk: this looks like a support scam.";
    } else if (impersonation && asks_sensitive) {
      out.headline = u"High risk: pause before signing in or paying.";
    } else if (asks_sensitive) {
      out.headline = u"High risk: pause before entering your details.";
    } else {
      out.headline = u"High risk: take extra care on this site.";
    }
  } else {
    out.headline = u"Take a closer look at this site.";
  }

  // Bullets, ordered from most urgent to supporting context.
  if (is_scam_list) {
    out.bullets.push_back(u"This site is on the scam list.");
  }
  if (in.phone_scam) {
    out.bullets.push_back(u"This page showed a fake support warning.");
  }

  if (in.lookalike && !in.lookalike_official.empty()) {
    const std::u16string normalized = NormalizeDomain(in.lookalike_official);
    std::u16string brand = in.lookalike_brand;
    if (brand.empty()) {
      brand = KnownBrandFor(normalized);
      if (brand.empty() && !in.lookalike_used_site) {
        brand = DisplayBrandForDomain(in.lookalike_official);
      }
    }
    if (!brand.empty()) {
      out.bullets.push_back(u"This site may be impersonating " + brand + u".");
    } else {
      out.bullets.push_back(u"This site may be impersonating a site you use.");
    }
    if (in.lookalike_used_site && !brand.empty()) {
      out.bullets.push_back(u"Its address looks like " + in.lookalike_official +
                            u", a site you use.");
    } else {
      out.bullets.push_back(u"Its address looks like " + in.lookalike_official +
                            u".");
    }
  } else if (in.lookalike && !in.punycode_spoof) {
    out.bullets.push_back(u"This site's address closely resembles another site.");
  }

  if (in.punycode_spoof) {
    out.bullets.push_back(
        u"Its address uses disguised characters that can mimic another site.");
  }

  if (in.asks_password && in.asks_card) {
    out.bullets.push_back(u"It asks for sign-in and card details.");
  } else if (in.asks_password) {
    out.bullets.push_back(u"It asks for sign-in details.");
  } else if (in.asks_card) {
    out.bullets.push_back(u"It asks for card details.");
  }

  if (in.insecure_http) {
    if (asks_sensitive) {
      out.bullets.push_back(
          u"The connection is not private, so anything you type could be seen "
          u"by others.");
    } else {
      out.bullets.push_back(u"The connection is not private.");
    }
  }

  if (in.first_visit) {
    out.bullets.push_back(u"You have never visited this site before.");
  } else if (is_new_to_you) {
    out.bullets.push_back(u"You do not visit this site regularly.");
  }

  if (in.recent_rdap) {
    out.bullets.push_back(u"The domain was registered recently.");
  }

  // Guidance.
  if (out.severity == RiskSeverity::kHighRisk) {
    if (in.phone_scam && !asks_sensitive) {
      out.guidance =
          u"Do not call any phone number shown on this page or install "
          u"remote-access software.";
    } else if (asks_sensitive) {
      out.guidance =
          u"Do not enter passwords or card details unless you are sure this is "
          u"the real site.";
    } else {
      out.guidance =
          u"Check the web address carefully, or leave this site and go to the "
          u"official site yourself.";
    }
  } else if (asks_sensitive) {
    out.guidance =
        u"Check the web address carefully before entering sign-in or card "
        u"details.";
  } else {
    out.guidance =
        u"Check the web address carefully before sharing any personal "
        u"information.";
  }

  return out;
}

}  // namespace boring::passport
