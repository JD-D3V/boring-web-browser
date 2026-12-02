// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_SCAM_LOOKALIKE_BRANDS_H_
#define COMPONENTS_BORING_SCAM_LOOKALIKE_BRANDS_H_

#include <string>
#include <string_view>

namespace boring {

// Finds the well known site that a plain-letter address is dressed up as.
//
// `registrable_domain` is the part of the address a person can buy: the
// site name plus its ending, lower case, as in "paypa1.com" or
// "paypa1.co.uk". Only the name before the first dot is looked at, so any
// ending counts.
//
// The name is rewritten the way the eye reads it: "rn" as m, "vv" as w, a
// zero as o, a one as l (or i). It matches when that reading is the name
// of a brand in lookalike_brands.inc and the name itself is not. Names
// are also taken apart at hyphens, and with their hyphens removed, so
// "paypa1-support" and "pay-pal" are caught too.
//
// Returns the brand's real domain ("paypal.com"), or an empty string.
// An address that is the brand itself ("paypal.org"), or only adds words
// to it ("paypal-support.com"), is left alone: that is a different kind of
// trouble, and warning about it would be wrong far too often.
//
// Names with letters of other alphabets (xn--) are not handled here:
// Chromium's own spoof checks do those. Plain standard C++, so
// tools/tests/test_lookalike.py can build it without Chromium.
std::string FindLookalikeBrand(std::string_view registrable_domain);

// The same question for a whole address: first the site's own name, as
// above, then what stands in front of it. `host` is the full name in lower
// case and `registrable_domain` its end, as above.
//
// Three things in front of another site's name count:
//   the brand's whole address, written out with dots or hyphens
//     ("paypal.com.account-check.xyz", "paypal-com.account-check.xyz",
//     "royalbank.com-verify.top");
//   a misspelt copy of its name ("paypa1.secure-check.com");
//   its name spelt right, where the site is called nothing but words for
//     signing in ("www-paypal.secure-login.top").
// The name spelt right is not enough anywhere else. That is how real
// addresses are made: apple.stackexchange.com, paypal.zendesk.com,
// target.questrade.com. The word lists are in lookalike_brands.cc.
std::string FindLookalikeBrandInAddress(std::string_view host,
                                        std::string_view registrable_domain);

// True for a service that puts other sites' whole addresses in front of its
// own name on purpose, such as a translator or a company's or a library's
// gateway ("www-paypal-com.translate.goog", "linkedin.com.mcas.ms",
// "www-linkedin-com.ezproxy.library.ubc.ca"). An address written out there
// is not a copy.
bool ShowsOtherSites(std::string_view host,
                     std::string_view registrable_domain);

// The site to name beside `host` when what is in front of its name could
// pass for the site itself: `registrable_domain`, or an empty string when
// `host` is that name, with or without "www.".
std::string SiteBehindAddress(std::string_view host,
                              std::string_view registrable_domain);

}  // namespace boring

#endif  // COMPONENTS_BORING_SCAM_LOOKALIKE_BRANDS_H_
