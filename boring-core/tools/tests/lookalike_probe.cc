// Command line front for the look-alike matcher, so a test can ask it
// questions without a Chromium build. See test_lookalike.py.
//
// Reads one question per line from stdin and prints one answer line:
//   DOMAIN        the real domain this registrable domain is dressed up as;
//   HOST DOMAIN   the same for a whole address, then a space, then 1 if its
//                 service shows other sites' addresses or 0, then a space,
//                 then the site the warning page names beside it.
// An answer that is empty prints as "-" in the second form.

#include <iostream>
#include <string>
#include <string_view>

#include "components/boring/scam/lookalike_brands.h"

namespace {

std::string OrDash(const std::string& text) {
  return text.empty() ? "-" : text;
}

}  // namespace

int main() {
  std::string line;
  while (std::getline(std::cin, line)) {
    if (!line.empty() && line.back() == '\r') {
      line.pop_back();
    }
    const size_t space = line.find(' ');
    if (space == std::string::npos) {
      std::cout << boring::FindLookalikeBrand(line) << "\n";
      continue;
    }
    const std::string_view host = std::string_view(line).substr(0, space);
    const std::string_view domain = std::string_view(line).substr(space + 1);
    std::cout << OrDash(boring::FindLookalikeBrandInAddress(host, domain))
              << " " << boring::ShowsOtherSites(host, domain) << " "
              << OrDash(boring::SiteBehindAddress(host, domain)) << "\n";
  }
  return 0;
}
