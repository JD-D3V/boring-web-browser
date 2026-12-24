// Copyright 2026 boring. BSD style license.

#include "components/boring/scam/lookalike_brands.h"

#include <algorithm>
#include <cstddef>
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

namespace boring {

namespace {

struct Brand {
  std::string_view name;
  std::string_view domain;
};

constexpr Brand kBrands[] = {
#include "components/boring/scam/lookalike_brands.inc"
};

// Other addresses of the brands above that people know, and so copies write
// out in front of another site's name: {the address, the brand's real
// domain}. The address itself is the brand's own and never a copy.
constexpr Brand kOtherAddresses[] = {
    {"amazon.co.uk", "amazon.com"},
    {"canadapost.ca", "canadapost-postescanada.ca"},
    {"creditagricole.fr", "credit-agricole.fr"},
    {"deutschebank.de", "deutsche-bank.de"},
    {"ezpass.com", "e-zpassiag.com"},
    {"fastrak.org", "bayareafastrak.org"},
    {"live.com", "microsoft.com"},
    {"microsoftonline.com", "microsoft.com"},
    {"office365.com", "office.com"},
    {"protonmail.com", "proton.me"},
    {"rbc.com", "rbcroyalbank.com"},
    {"royalbank.com", "rbcroyalbank.com"},
    {"steamcommunity.com", "steampowered.com"},
    {"wal-mart.com", "walmart.com"},
};

// Brand names that are also everyday words. "target.bigshop.com" is a real
// kind of address, and so is "booking-com" for a hotel's booking tool, so
// these need a stronger sign than the others do.
constexpr std::string_view kEverydayWords[] = {
    "blockchain", "booking",    "chase",   "discover", "exodus",
    "halifax",    "ledger",     "live",    "messenger", "nationwide",
    "norton",     "office",     "outlook", "phantom",  "rogers",
    "steam",      "stripe",     "target",  "uber",     "visa",
    "wise",       "zoom",
};

// The words a made-up sign-in site is called by. Support and service words
// are left out: companies do rent "brand.customer-support.com".
constexpr std::string_view kAccountWords[] = {
    "account", "accounts", "check",        "confirm",  "login",
    "logon",   "recovery", "secure",       "security", "signin",
    "unlock",  "update",   "verification", "verify",
};

// Spellings that read as a brand but are names of their own: 1cloud is a
// hosting company, Stearn a surname, and c1bc four digits of a random id.
constexpr std::string_view kOwnNames[] = {"1cloud", "c1bc", "stearn"};

// Translators and page caches. They fold a site's whole address into the one
// part in front of their own name, a hyphen for each dot and two for each
// hyphen: "www-paypal-com.translate.goog" is PayPal's page, translated.
// Every site on the web has such a name, a scam's copy of PayPal's address
// too ("www-paypal-com-parcel--fee-net.translate.goog"), so an address there
// is the one being shown only when nothing follows it in that part.
constexpr std::string_view kFoldsAddresses[] = {
    "cdn.ampproject.org",
    "translate.goog",
    "turbopages.org",
};

// Services that put another site's whole address in front of their own name
// on purpose, often with names of their own in between:
// "login.microsoftonline.com.us3.mcas.ms".
constexpr std::string_view kShowsOtherSites[] = {
    // Company and library gateways (Microsoft, Netskope, OCLC).
    "goskope.com",
    "mcas.ms",
    "oclc.org",
    // Facts about a site.
    "ipaddress.com",
    // Delivery and measurement networks.
    "akadns.net",
    "akamaized.net",
    "cloudflare.net",
    "datadome.co",
    "edgekey.net",
    "edgesuite.net",
    "omtrdc.net",
};

// What libraries and companies call the gateway that does the same on their
// own name: "www-linkedin-com.ezproxy.library.ubc.ca". Compared with a
// label's first word, its closing digits aside ("proxy1", "ezproxy-prd"),
// and only after the address: in front of it ("www.lib.paypal.com.evil.top")
// the word is part of the copy. The word alone says nothing, since whoever
// owns evil.top can call a part of it proxy. It counts only on the names
// below.
constexpr std::string_view kGatewayLabels[] = {
    "ezproxy", "lib", "libproxy", "library", "proxy", "remotexs", "rproxy",
};

// Endings under which only schools and universities get a name. Others of
// the same shape are left out because anyone can buy one (edu.pl).
constexpr std::string_view kSchoolEndings[] = {
    "ac.id",  "ac.il",  "ac.in",  "ac.jp",  "ac.kr",  "ac.nz",
    "ac.uk",  "ac.za",  "edu",    "edu.au", "edu.br", "edu.cn",
    "edu.hk", "edu.my", "edu.sg", "edu.tr", "edu.tw",
};

// Sites with such gateways on an ending that is open to all: the one many
// libraries rent, and universities of Canada, which are plain .ca names.
constexpr std::string_view kGatewaySites[] = {
    "bcit.ca",        "carleton.ca",  "concordia.ca", "dal.ca",
    "mcgill.ca",      "mcmaster.ca",  "mtroyal.ca",   "mun.ca",
    "openathens.net", "queensu.ca",   "sfu.ca",       "torontomu.ca",
    "ualberta.ca",    "ubc.ca",       "ucalgary.ca",  "ulaval.ca",
    "umanitoba.ca",   "umontreal.ca", "unb.ca",       "uoguelph.ca",
    "uottawa.ca",     "uregina.ca",   "usask.ca",     "utoronto.ca",
    "uvic.ca",        "uwaterloo.ca", "uwo.ca",       "yorku.ca",
};

// Shorter than this, a name is too likely to be an ordinary word.
constexpr size_t kMinLength = 4;

template <size_t N>
bool Contains(const std::string_view (&list)[N], std::string_view word) {
  return std::find(std::begin(list), std::end(list), word) != std::end(list);
}

bool IsNameCharacter(char c) {
  return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
}

// Plain letters, digits and hyphens. "xn--" names are other alphabets:
// Chromium's checks do those.
bool IsPlainLabel(std::string_view label) {
  return std::all_of(label.begin(), label.end(), IsNameCharacter) &&
         label.find("xn--") == std::string_view::npos;
}

// The parts of `text` between `separator`s, empty ones left out.
std::vector<std::string_view> Split(std::string_view text, char separator) {
  std::vector<std::string_view> out;
  while (!text.empty()) {
    const size_t at = std::min(text.find(separator), text.size());
    if (at > 0) {
      out.push_back(text.substr(0, at));
    }
    text.remove_prefix(std::min(at + 1, text.size()));
  }
  return out;
}

// One of the brands' own sites, which may name its machines as it likes.
bool IsOwnSite(std::string_view registrable_domain) {
  return std::any_of(std::begin(kBrands), std::end(kBrands),
                     [=](const Brand& brand) {
                       return brand.domain == registrable_domain;
                     }) ||
         std::any_of(std::begin(kOtherAddresses), std::end(kOtherAddresses),
                     [=](const Brand& other) {
                       return other.name == registrable_domain;
                     });
}

// The name before the first dot: "paypal" of "paypal.com".
std::string_view NameOf(std::string_view domain) {
  return domain.substr(0, domain.find('.'));
}

// How the name reads at a glance: "rn" is m, "vv" is w, 0 is o. A 1 is an
// l or an i, so the caller says which (`one`) and tries both.
std::string Skeleton(std::string_view name, char one) {
  std::string out;
  out.reserve(name.size());
  for (size_t i = 0; i < name.size(); ++i) {
    const char c = name[i];
    const char next = i + 1 < name.size() ? name[i + 1] : '\0';
    if (c == 'r' && next == 'n') {
      out.push_back('m');
      ++i;
    } else if (c == 'v' && next == 'v') {
      out.push_back('w');
      ++i;
    } else if (c == '0') {
      out.push_back('o');
    } else if (c == '1') {
      out.push_back(one);
    } else {
      out.push_back(c);
    }
  }
  return out;
}

// The brand `form` reads as, or null. `shown` is the text the person would
// be looking at when they read it, and is what must differ from the brand:
// "paypal" in "paypal-support" is the brand's own name, but "pay-pal" as one
// name is not.
const Brand* MisspeltBrand(std::string_view form, std::string_view shown) {
  if (form.size() < kMinLength) {
    return nullptr;
  }
  const std::string as_l = Skeleton(form, 'l');
  const std::string as_i = Skeleton(form, 'i');
  for (const Brand& brand : kBrands) {
    if (shown == brand.name) {
      continue;
    }
    const std::string brand_skeleton = Skeleton(brand.name, 'l');
    if (as_l == brand_skeleton || as_i == brand_skeleton) {
      return &brand;
    }
  }
  return nullptr;
}

// Whether the registrable name `site` is one a stranger cannot have, so that
// a part of it called "proxy" or "library" is what it says.
bool HasGateways(std::string_view site) {
  const size_t dot = site.find('.');
  return Contains(kGatewaySites, site) ||
         (dot != std::string_view::npos &&
          Contains(kSchoolEndings, site.substr(dot + 1)));
}

// Whether a whole address can start at `at`: the front of the name, after a
// dot or after "www-", and after any hyphen too with `after_any_hyphen`.
bool AddressStartsAt(std::string_view host, size_t at, bool after_any_hyphen) {
  if (at == 0 || host[at - 1] == '.') {
    return true;
  }
  if (host[at - 1] != '-') {
    return false;
  }
  const std::string_view before = host.substr(0, at - 1);
  return after_any_hyphen || before == "www" || before.ends_with(".www");
}

// Whether the address written in `host` up to `end` is there because a
// service or a gateway shows that site. Only what comes after the address
// counts, up to the site's own name, which starts after the dot at `front`.
// That name says nothing itself: anyone can register proxy-login.top.
bool IsShownThere(std::string_view host, size_t front, size_t end) {
  // Nothing more may follow in the address's own part of the name, but for
  // the country of "www-amazon-com-au.translate.goog".
  const size_t dot = host.find('.', end);
  if (dot == std::string_view::npos ||
      (dot != end && (host[end] != '-' || dot - end > 3))) {
    return false;
  }
  const std::string_view after = host.substr(dot + 1);
  if (Contains(kFoldsAddresses, after)) {
    return true;
  }
  for (const std::string_view service : kShowsOtherSites) {
    if (after.ends_with(service) &&
        (after.size() == service.size() ||
         after[after.size() - service.size() - 1] == '.')) {
      return true;
    }
  }
  if (front <= dot || !HasGateways(host.substr(front + 1))) {
    return false;
  }
  for (std::string_view word : Split(after.substr(0, front - dot - 1), '.')) {
    word = word.substr(0, word.find('-'));
    while (!word.empty() && word.back() >= '0' && word.back() <= '9') {
      word.remove_suffix(1);
    }
    if (Contains(kGatewayLabels, word)) {
      return true;
    }
  }
  return false;
}

// Whether `address` is written out in `host` in front of the site's own
// name, which starts after the dot at `front`, and no service shows it there.
// It may run into that name at a hyphen ("royalbank.com-verify.top"), but not
// be all of its first part: amazon.com.be is Amazon's own site, on a name
// called com.be.
bool SpellsOut(std::string_view host,
               size_t front,
               std::string_view address,
               bool after_any_hyphen) {
  for (size_t at = host.find(address); at < front;
       at = host.find(address, at + 1)) {
    const size_t end = at + address.size();
    if (end >= host.size() || !AddressStartsAt(host, at, after_any_hyphen) ||
        IsShownThere(host, front, end)) {
      continue;
    }
    if (host[end] == '-' || (host[end] == '.' && end <= front)) {
      return true;
    }
  }
  return false;
}

bool SpellsOutAddress(std::string_view host,
                      size_t front,
                      std::string_view address) {
  const bool everyday = Contains(kEverydayWords, NameOf(address));
  // "zoom.us" in front of a company's name is as likely its Zoom for the US.
  if (!address.ends_with(".us") && SpellsOut(host, front, address, !everyday)) {
    return true;
  }
  // The same with a hyphen for the dot: "paypal-com.secure.top". An everyday
  // word needs the "www-" too.
  if (!address.ends_with(".com")) {
    return false;
  }
  std::string hyphened(NameOf(address));
  hyphened += "-com";
  return SpellsOut(host, front, everyday ? "www-" + hyphened : hyphened,
                   !everyday);
}

// "paypal.com.account-check.xyz": the brand's whole address is written out
// in front of another site's name.
std::string_view SpelledOutBrand(std::string_view host,
                                 size_t front,
                                 std::string_view site_name) {
  for (const Brand& brand : kBrands) {
    if (site_name != brand.name && site_name != NameOf(brand.domain) &&
        SpellsOutAddress(host, front, brand.domain)) {
      return brand.domain;
    }
  }
  for (const Brand& other : kOtherAddresses) {
    if (site_name != NameOf(other.name) && site_name != NameOf(other.domain) &&
        SpellsOutAddress(host, front, other.name)) {
      return other.domain;
    }
  }
  return std::string_view();
}

// "paypa1.secure-check.com": one part of the name, or one word of a part, is
// a misspelt copy. Words are not joined over a hyphen here, as they are in
// the site's own name: "drop-box" and "best-buy" are ordinary subdomains.
std::string_view MisspeltBrandInFront(
    const std::vector<std::string_view>& labels,
    std::string_view site_name) {
  for (const std::string_view label : labels) {
    if (!IsPlainLabel(label)) {
      continue;
    }
    std::vector<std::string_view> words = Split(label, '-');
    words.push_back(label);
    for (const std::string_view word : words) {
      const Brand* brand =
          Contains(kOwnNames, word) ? nullptr : MisspeltBrand(word, word);
      if (brand && site_name != brand->name) {
        return brand->domain;
      }
    }
  }
  return std::string_view();
}

// "www-paypal.secure-login.top": the brand's own name, spelt right. That is
// how companies name their own machines, so it only counts when the site's
// name is nothing but words for signing in, two or more of them, and the
// rest of the part is such words or "www" too.
std::string_view BrandOnAccountWords(
    const std::vector<std::string_view>& labels,
    std::string_view site_name) {
  const std::vector<std::string_view> site_words = Split(site_name, '-');
  const auto is_account_word = [](std::string_view word) {
    return Contains(kAccountWords, word);
  };
  if (site_words.size() < 2 ||
      !std::all_of(site_words.begin(), site_words.end(), is_account_word)) {
    return std::string_view();
  }
  for (const std::string_view label : labels) {
    const Brand* found = nullptr;
    bool only_these = true;
    for (const std::string_view word : Split(label, '-')) {
      const auto* brand =
          std::find_if(std::begin(kBrands), std::end(kBrands),
                       [word](const Brand& b) { return b.name == word; });
      if (brand != std::end(kBrands) && !Contains(kEverydayWords, word)) {
        found = brand;
      } else if (word != "www" && !is_account_word(word)) {
        only_these = false;
      }
    }
    if (found && only_these) {
      return found->domain;
    }
  }
  return std::string_view();
}

}  // namespace

std::string FindLookalikeBrand(std::string_view registrable_domain) {
  if (IsOwnSite(registrable_domain)) {
    return std::string();
  }
  const std::string_view label = NameOf(registrable_domain);
  if (label.size() < kMinLength || !IsPlainLabel(label)) {
    return std::string();
  }

  // The whole name, each word of it, and the words joined.
  if (const Brand* brand = MisspeltBrand(label, label)) {
    return std::string(brand->domain);
  }
  if (label.find('-') == std::string_view::npos) {
    return std::string();
  }
  std::string joined;
  for (const std::string_view word : Split(label, '-')) {
    if (const Brand* brand = MisspeltBrand(word, word)) {
      return std::string(brand->domain);
    }
    joined.append(word);
  }
  const Brand* brand = MisspeltBrand(joined, label);
  return brand ? std::string(brand->domain) : std::string();
}

std::string FindLookalikeBrandInAddress(std::string_view host,
                                        std::string_view registrable_domain) {
  std::string brand = FindLookalikeBrand(registrable_domain);
  if (!brand.empty()) {
    return brand;
  }
  // From here on, what stands in front of the site's own name, at a dot.
  if (registrable_domain.empty() || IsOwnSite(registrable_domain) ||
      host.size() <= registrable_domain.size() + 1 ||
      !host.ends_with(registrable_domain)) {
    return std::string();
  }
  const size_t front = host.size() - registrable_domain.size() - 1;
  if (host[front] != '.') {
    return std::string();
  }

  const std::string_view site_name = NameOf(registrable_domain);
  const std::string_view spelled = SpelledOutBrand(host, front, site_name);
  if (!spelled.empty()) {
    return std::string(spelled);
  }
  const std::vector<std::string_view> labels =
      Split(host.substr(0, front), '.');
  const std::string_view misspelt = MisspeltBrandInFront(labels, site_name);
  if (!misspelt.empty()) {
    return std::string(misspelt);
  }
  return std::string(BrandOnAccountWords(labels, site_name));
}

bool ShowsSite(std::string_view host,
               std::string_view registrable_domain,
               std::string_view address) {
  if (address.empty()) {
    return false;
  }
  const size_t front = host.ends_with(registrable_domain) &&
                               host.size() > registrable_domain.size()
                           ? host.size() - registrable_domain.size() - 1
                           : 0;
  std::string hyphened(address);
  std::replace(hyphened.begin(), hyphened.end(), '.', '-');
  // Every place it is written in must be such a one:
  // "paypal.com.proxy.paypal.com.evil.top" is a copy all the same.
  bool found = false;
  for (const std::string_view form : {address, std::string_view(hyphened)}) {
    for (size_t at = host.find(form); at != std::string_view::npos;
         at = host.find(form, at + 1)) {
      if (!AddressStartsAt(host, at, /*after_any_hyphen=*/true)) {
        continue;
      }
      if (!IsShownThere(host, front, at + form.size())) {
        return false;
      }
      found = true;
    }
  }
  return found;
}

std::string SiteBehindAddress(std::string_view host,
                              std::string_view registrable_domain) {
  if (host == registrable_domain || registrable_domain.empty() ||
      (host.starts_with("www.") && host.substr(4) == registrable_domain)) {
    return std::string();
  }
  return std::string(registrable_domain);
}

}  // namespace boring
