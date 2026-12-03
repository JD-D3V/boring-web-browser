// Command line front for the rules about which copy of a list is newer, so a
// test can ask them without a Chromium build. See test_lists_floor.py.
//
// Reads one question per line from stdin, "-" meaning unknown or absent:
//   today <seconds since 1970>           prints the day number
//   start <version>                      prints when that day began
//   real <version> <today>               prints yes or no
//   made <file time> <version> <today>   prints when a shipped list was made
//   check <filters> <scam> <last check> <now>
//                                        prints yes when it is time to look
//   newer <held> <offered> <today>       prints yes when the held copy stays
//   value <marker> <key>                 prints the marker's value for the key
//   downloaded <marker> <name>           prints the list's version or -
//   use <shipped time> <shipped version> <downloaded time> <version>
//                                        prints shipped or downloaded
// In a marker "|" stands for the end of a line.

#include <iostream>
#include <sstream>
#include <string>

#include "components/boring/lists/list_versions.h"

namespace {

std::string Marker(std::string text) {
  if (text == "-") {
    return std::string();
  }
  for (char& c : text) {
    if (c == '|') {
      c = '\n';
    }
  }
  return text;
}

boring::ListCopy Copy(const std::string& written, const std::string& version) {
  boring::ListCopy copy;
  if (written != "-") {
    copy.exists = true;
    copy.written = std::stoll(written);
  }
  if (version != "-") {
    copy.version = std::stoi(version);
  }
  return copy;
}

}  // namespace

int main() {
  std::string line;
  while (std::getline(std::cin, line)) {
    std::istringstream in(line);
    std::string op, a, b, c, d;
    in >> op >> a >> b >> c >> d;
    if (op == "today") {
      std::cout << boring::ListDayNumber(std::stoll(a));
    } else if (op == "start") {
      std::cout << boring::ListDayStart(std::stoi(a));
    } else if (op == "real") {
      std::cout << (boring::IsRealListVersion(std::stoi(a), std::stoi(b))
                        ? "yes"
                        : "no");
    } else if (op == "made") {
      std::cout << boring::ShippedListMadeAt(std::stoll(a), Copy("-", b).version,
                                             std::stoi(c));
    } else if (op == "check") {
      const auto time = [](const std::string& text) {
        return text == "-" ? std::nullopt
                           : std::optional<int64_t>(std::stoll(text));
      };
      std::cout << (boring::IsTimeToCheck(time(a), time(b), time(c),
                                          std::stoll(d))
                        ? "yes"
                        : "no");
    } else if (op == "newer") {
      std::cout << (boring::HoldsNewerCopy(Copy("-", a).version, std::stoi(b),
                                           std::stoi(c))
                        ? "yes"
                        : "no");
    } else if (op == "value") {
      std::cout << boring::MarkerValue(Marker(a), b);
    } else if (op == "downloaded") {
      const std::optional<int> version =
          boring::DownloadedListVersion(Marker(a), b);
      std::cout << (version ? std::to_string(*version) : "-");
    } else if (op == "use") {
      std::cout << (boring::UseDownloadedCopy(Copy(a, b), Copy(c, d))
                        ? "downloaded"
                        : "shipped");
    } else {
      return 1;
    }
    std::cout << "\n";
  }
  return 0;
}
