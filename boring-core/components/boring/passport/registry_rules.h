// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_PASSPORT_REGISTRY_RULES_H_
#define COMPONENTS_BORING_PASSPORT_REGISTRY_RULES_H_

// "Check registration date" on the Passport: which registry server a name
// belongs to, the one address that is asked, where an answer may send the
// browser on to, how its date is read and how it is said. Plain standard
// C++ with no Chromium headers, so tools/tests/test_registry_rules.py can
// build this file alone and check every case. The request itself is made in
// registry_check.cc.

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace boring::passport {

// Limits on the one request a press makes.
inline constexpr int kRegistryTimeoutSeconds = 5;
inline constexpr size_t kMaxRegistryAnswerBytes = 64 * 1024;
inline constexpr int kMaxRegistryRedirects = 3;

// The last label: "xyz" for "shop-deals.xyz", "uk" for "shop.co.uk".
std::string_view EndingOf(std::string_view domain);

// The https server of the registry that runs `ending`, from IANA's list
// (rdap_bootstrap.inc). Empty where there is none.
std::string_view RegistryServerFor(std::string_view ending);

// The address asked about `domain`, the registrable name as GURL spells it
// (lower case, punycode), and nothing else: never a subdomain, path or
// query of the page. Empty for anything that is not such a name, or whose
// ending has no server.
std::string RegistryAddressFor(std::string_view domain);

// Whether an answer may send the browser on. The person was told that the
// registry is asked, so only a registry may be: another server of the one
// asked (`same_site`, the caller's check), or one in IANA's list. Never the
// company that sold the name, which the owner of a scam site picked. Besides:
// https only, port 443, no login, a public name of two labels or more and
// never an IP address, at most kMaxRegistryRedirects times. `hop` is 1 for
// the first. `public_name` is the caller's check that the name is one a
// registry can hold. That the name does not lead to a private address is
// checked when connecting.
bool RegistryHopAllowed(std::string_view scheme,
                        std::string_view host,
                        int port,
                        bool has_login,
                        bool public_name,
                        bool same_site,
                        int hop);

// The date in an RDAP event (RFC 3339, "2026-11-25T08:00:00Z"), as seconds
// since 1970. Nothing for text that is not a date, a date before 1985 (no
// name is older) or one after `now`.
std::optional<int64_t> ReadRegistrationDate(std::string_view text, int64_t now);
bool RegistrationDateBelievable(int64_t registered, int64_t now);

// What one press found out. The date is all that is ever taken from an
// answer: no other text of a server is kept or shown.
struct RegistryAnswer {
  enum class Kind {
    kNoAnswer,  // No answer, or one that cannot be used. Never kept.
    kNoDate,    // The registry answered without a date we can believe.
    kDate,
  };
  Kind kind = Kind::kNoAnswer;
  int64_t registered = 0;  // Seconds since 1970, for kDate.
};

// Registered under 30 days ago: the row's icon takes the caution tone.
// Everything else, an old date included, gets the plain one, never a
// reassuring one.
bool IsRecent(const RegistryAnswer& answer, int64_t now);

// The words. `ending` is shown as ".shop", in the script people read.
inline constexpr char16_t kCheckRegistrationDate[] = u"Check registration date";
inline constexpr char16_t kCheckingRegistry[] = u"Checking...";
// Under the button, before anything is sent.
std::u16string RegistryNote(const std::u16string& ending);
std::u16string RegistryFact(const RegistryAnswer& answer,
                            int64_t now,
                            const std::u16string& ending);

}  // namespace boring::passport

#endif  // COMPONENTS_BORING_PASSPORT_REGISTRY_RULES_H_
