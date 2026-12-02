// Command line front for the look-alike matcher, so a test can ask it
// questions without a Chromium build. See test_lookalike.py.
//
// Reads one question per line from stdin and prints one answer line:
//   DOMAIN               the real domain this registrable domain is dressed
//                        up as;
//   HOST DOMAIN          the same for a whole address, then a space, then the
//                        site the warning page names beside it. An answer
//                        that is empty prints as "-";
//   HOST DOMAIN ADDRESS  1 if a service in HOST shows the site at ADDRESS,
//                        or 0.

#include <iostream>
#include <sstream>
#include <string>

#include "components/boring/scam/lookalike_brands.h"

namespace {

std::string OrDash(const std::string& text) {
  return text.empty() ? "-" : text;
}

}  // namespace

int main() {
  std::string line;
  while (std::getline(std::cin, line)) {
    std::istringstream words(line);
    std::string host;
    std::string domain;
    std::string address;
    words >> host >> domain >> address;
    if (domain.empty()) {
      std::cout << boring::FindLookalikeBrand(host) << "\n";
    } else if (address.empty()) {
      std::cout << OrDash(boring::FindLookalikeBrandInAddress(host, domain))
                << " " << OrDash(boring::SiteBehindAddress(host, domain))
                << "\n";
    } else {
      std::cout << boring::ShowsSite(host, domain, address) << "\n";
    }
  }
  return 0;
}
