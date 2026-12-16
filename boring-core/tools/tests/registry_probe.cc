// Small program for test_registry_rules.py: reads one question per line on
// stdin and prints one answer per line. Fields are separated by "|", so a
// question can hold an empty one. Every string in the tests is plain ASCII,
// so the answers are narrowed character by character.

#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

#include "components/boring/passport/registry_rules.h"

using namespace boring::passport;

namespace {

std::string Narrow(const std::u16string& s) {
  return std::string(s.begin(), s.end());
}

std::u16string Widen(const std::string& s) {
  return std::u16string(s.begin(), s.end());
}

std::vector<std::string> Split(const std::string& line) {
  std::vector<std::string> out(1);
  for (char c : line) {
    if (c == '|') {
      out.emplace_back();
    } else {
      out.back() += c;
    }
  }
  return out;
}

}  // namespace

int main() {
  std::string line;
  while (std::getline(std::cin, line)) {
    const std::vector<std::string> in = Split(line);
    const auto field = [&in](size_t i) {
      return i < in.size() ? in[i] : std::string();
    };
    const auto number = [&field](size_t i) {
      return std::strtoll(field(i).c_str(), nullptr, 10);
    };
    if (in[0] == "server") {
      std::cout << RegistryServerFor(field(1)) << "\n";
    } else if (in[0] == "ending") {
      std::cout << EndingOf(field(1)) << "\n";
    } else if (in[0] == "address") {
      std::cout << RegistryAddressFor(field(1)) << "\n";
    } else if (in[0] == "hop") {
      // hop|scheme|host|port|login|public|same site|hop
      std::cout << RegistryHopAllowed(field(1), field(2),
                                      static_cast<int>(number(3)),
                                      number(4) != 0, number(5) != 0,
                                      number(6) != 0,
                                      static_cast<int>(number(7)))
                << "\n";
    } else if (in[0] == "date") {
      // date|now|text
      const auto seconds = ReadRegistrationDate(field(2), number(1));
      std::cout << (seconds ? std::to_string(*seconds) : "none") << "\n";
    } else if (in[0] == "fact") {
      // fact|kind|registered|now|ending
      RegistryAnswer answer;
      answer.kind = static_cast<RegistryAnswer::Kind>(number(1));
      answer.registered = number(2);
      std::cout << Narrow(RegistryFact(answer, number(3), Widen(field(4))))
                << "|" << IsRecent(answer, number(3)) << "\n";
    } else if (in[0] == "note") {
      std::cout << Narrow(kCheckRegistrationDate) << "|"
                << Narrow(RegistryNote(Widen(field(1)))) << "|"
                << Narrow(kCheckingRegistry) << "\n";
    } else if (in[0] == "limits") {
      std::cout << kRegistryTimeoutSeconds << " " << kMaxRegistryAnswerBytes
                << " " << kMaxRegistryRedirects << "\n";
    } else {
      std::cout << "?\n";
    }
  }
  return 0;
}
