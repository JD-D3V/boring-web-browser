// Small program for test_passport_words.py and test_passport_risk.py: reads
// one question per line on stdin and prints one answer per line. Every string
// in the tests is plain ASCII, so the answers are narrowed character by
// character.

#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include "components/boring/passport/passport_words.h"
#include "components/boring/passport/risk_explainer.h"

using namespace boring::passport;

namespace {

std::string Narrow(const std::u16string& s) {
  return std::string(s.begin(), s.end());
}

std::u16string Widen(const std::string& s) {
  return std::u16string(s.begin(), s.end());
}

const char* FactName(Fact f) {
  switch (f) {
    case Fact::kScamList:
      return "scam";
    case Fact::kVisits:
      return "visits";
    case Fact::kTwin:
      return "twin";
    case Fact::kCard:
      return "card";
    case Fact::kSignIn:
      return "signin";
    case Fact::kConnection:
      return "connection";
    case Fact::kPassword:
      return "password";
    case Fact::kRegistry:
      return "registry";
  }
  return "?";
}

const char* SeverityName(RiskSeverity s) {
  switch (s) {
    case RiskSeverity::kNone:
      return "none";
    case RiskSeverity::kCaution:
      return "caution";
    case RiskSeverity::kHighRisk:
      return "highRisk";
  }
  return "?";
}

std::vector<std::string> Split(const std::string& line, char delim) {
  std::vector<std::string> parts;
  size_t start = 0;
  while (true) {
    const size_t pos = line.find(delim, start);
    if (pos == std::string::npos) {
      parts.push_back(line.substr(start));
      break;
    }
    parts.push_back(line.substr(start, pos - start));
    start = pos + 1;
  }
  return parts;
}

}  // namespace

int main() {
  std::string line;
  while (std::getline(std::cin, line)) {
    if (line.rfind("risk|", 0) == 0) {
      // risk|layout|first_visit|lookalike|official|brand|used_site|punycode|
      //      asks_card|asks_password|recent_rdap|insecure_http|phone_scam
      const std::vector<std::string> p = Split(line, '|');
      if (p.size() < 13) {
        std::cout << "?\n";
        continue;
      }
      RiskInputs r;
      r.layout = static_cast<Chip>(std::stoi(p[1]));
      r.first_visit = std::stoi(p[2]) != 0;
      r.lookalike = std::stoi(p[3]) != 0;
      if (!p[4].empty() && p[4] != "-") {
        r.lookalike_official = Widen(p[4]);
      }
      if (!p[5].empty() && p[5] != "-") {
        r.lookalike_brand = Widen(p[5]);
      }
      r.lookalike_used_site = std::stoi(p[6]) != 0;
      r.punycode_spoof = std::stoi(p[7]) != 0;
      r.asks_card = std::stoi(p[8]) != 0;
      r.asks_password = std::stoi(p[9]) != 0;
      r.recent_rdap = std::stoi(p[10]) != 0;
      r.insecure_http = std::stoi(p[11]) != 0;
      r.phone_scam = std::stoi(p[12]) != 0;

      const RiskSummary summary = ExplainRisk(r);
      std::cout << static_cast<int>(summary.severity) << "|"
                << SeverityName(summary.severity) << "|"
                << Narrow(summary.headline) << "|";
      for (const std::u16string& bullet : summary.bullets) {
        std::cout << Narrow(bullet) << ";";
      }
      std::cout << "|" << Narrow(summary.guidance) << "\n";
      continue;
    }

    std::istringstream in(line);
    std::string op;
    in >> op;
    if (op == "chip" || op == "layout") {
      ChipInputs c;
      in >> c.eligible >> c.blocked_page >> c.scam_listed >> c.chromium_text >>
          c.marked_known >> c.days_before_today >> c.lookalike >> c.pending >>
          c.held_warning >> c.scam_list_failed >> c.punycode_spoof >>
          c.asks_password;
      const Chip chip = op == "chip" ? DecideChip(c) : DecideLayout(c);
      std::cout << static_cast<int>(chip) << "|" << Narrow(ChipText(chip))
                << "|" << Narrow(Verdict(chip)) << "|";
      for (const auto& b : ButtonsFor(chip)) {
        std::cout << Narrow(b) << ";";
      }
      std::cout << "\n";
    } else if (op == "visits") {
      int before, total, fy, today, ty;
      std::string month;
      in >> before >> total >> fy >> today >> ty >> month;
      std::cout << Narrow(VisitsFact(before, total, fy, today != 0, ty,
                                     Widen(month)))
                << "\n";
    } else if (op == "twin") {
      std::string domain;
      int used = 0;
      int punycode = 0;
      in >> domain >> used >> punycode;
      if (domain == "-") {
        domain.clear();
      }
      std::cout << Narrow(TwinFact(Widen(domain), used != 0, punycode != 0))
                << "\n";
    } else if (op == "punycode") {
      std::cout << Narrow(PunycodeFact()) << "\n";
    } else if (op == "signin") {
      std::cout << Narrow(SignInFact()) << "\n";
    } else if (op == "brand") {
      std::string domain;
      in >> domain;
      if (domain == "-") {
        domain.clear();
      }
      std::cout << Narrow(DisplayBrandForDomain(Widen(domain))) << "\n";
    } else if (op == "footer") {
      uint32_t a, t, c, s, p;
      in >> a >> t >> c >> s >> p;
      std::cout << Narrow(FooterText(a, t, c, s, p)) << "\n";
    } else if (op == "facts") {
      int layout;
      FactInputs f;
      in >> layout >> f.lookalike >> f.asks_card >> f.connection_private >>
          f.saved_password >> f.registry >> f.punycode_spoof >> f.asks_password;
      for (Fact fact : FactsFor(static_cast<Chip>(layout), f)) {
        std::cout << FactName(fact) << ";";
      }
      std::cout << "\n";
    } else if (op == "knowndays") {
      // knowndays TODAY FIRST_SHOWN then TIME DAY TRANSITION per visit.
      int64_t today, first_shown;
      in >> today >> first_shown;
      std::vector<SiteVisit> visits;
      SiteVisit v;
      while (in >> v.time >> v.day >> v.transition) {
        visits.push_back(v);
      }
      std::cout << CountKnownDays(visits, today, first_shown) << "\n";
    } else if (op == "connection") {
      int priv;
      in >> priv;
      std::cout << Narrow(ConnectionFact(priv != 0)) << "\n";
    } else {
      std::cout << "?\n";
    }
  }
  return 0;
}
