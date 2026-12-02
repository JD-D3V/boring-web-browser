// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_PASSPORT_REGISTRY_CHECK_H_
#define COMPONENTS_BORING_PASSPORT_REGISTRY_CHECK_H_

#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "base/functional/callback.h"
#include "components/boring/passport/registry_rules.h"

class GURL;

namespace content {
class BrowserContext;
}

namespace net {
struct RedirectInfo;
}

namespace network {
class SimpleURLLoader;
namespace mojom {
class URLResponseHead;
}
}  // namespace network

namespace boring::passport {

// The name that can be asked about for a page at `url`: its registrable
// domain, "shop-deals.xyz" for https://www.shop-deals.xyz/track. Empty, and
// the button is not offered, for anything but https, for IP addresses,
// localhost and intranet names, for a name under a private registry (the
// site is shop.github.io, but the registry only knows github.io), and where
// the ending has no registry server.
std::string RegistryDomainFor(const GURL& url);

// Asks the registry, once, when a name was registered: one RDAP request
// (RFC 9082) over https straight to the server IANA lists for the ending,
// with the registrable name and nothing else. Made only by a press of
// "Check registration date" on the Passport (boring_passport_bubble.cc).
//
// It goes through the profile's own network context, so secure DNS applies
// and a private window's stays in memory. No cookies, no credentials, no
// referrer, no cache, no retry, a timeout and a cap on the answer. A
// redirect is followed only where RegistryHopAllowed says so, and no hop
// may connect to this computer or the local network.
//
// Everything in the answer is untrusted: one date is read from it, and no
// text of it is ever kept or shown.
class RegistryCheck {
 public:
  using Callback = base::OnceCallback<void(const RegistryAnswer&)>;

  RegistryCheck();
  RegistryCheck(const RegistryCheck&) = delete;
  RegistryCheck& operator=(const RegistryCheck&) = delete;
  // Deleting it stops the request; the callback then never runs.
  ~RegistryCheck();

  // Call once. `domain` is from RegistryDomainFor. `callback` runs later,
  // never from inside Start, and may delete this object.
  void Start(content::BrowserContext* context,
             const std::string& domain,
             Callback callback);

 private:
  void OnRedirect(const GURL& url_before_redirect,
                  const net::RedirectInfo& redirect,
                  const network::mojom::URLResponseHead& response,
                  std::vector<std::string>* removed_headers);
  void OnDownloaded(std::optional<std::string> body);
  void Finish(const RegistryAnswer& answer);

  std::unique_ptr<network::SimpleURLLoader> loader_;
  int hops_ = 0;
  Callback callback_;
};

}  // namespace boring::passport

#endif  // COMPONENTS_BORING_PASSPORT_REGISTRY_CHECK_H_
