// Copyright 2026 boring. BSD style license.

#include "components/boring/passport/registry_rules.h"

#include <algorithm>
#include <iterator>

#include "components/boring/passport/passport_words.h"

namespace boring::passport {

namespace {

struct Server {
  std::string_view ending;
  std::string_view address;
};

// Sorted by ending (tools/tests/test_rdap_bootstrap.py).
constexpr Server kServers[] = {
#include "components/boring/passport/rdap_bootstrap.inc"
};

constexpr int64_t kDay = 24 * 60 * 60;
constexpr size_t kMaxDateLength = 40;

bool IsDigit(char c) {
  return c >= '0' && c <= '9';
}

bool IsLetter(char c) {
  return c >= 'a' && c <= 'z';
}

// Whether `host` is a registry's server in IANA's list.
bool IsRegistryHost(std::string_view host) {
  constexpr std::string_view kScheme = "https://";
  return std::any_of(
      std::begin(kServers), std::end(kServers), [&](const Server& row) {
        std::string_view address = row.address;
        if (!address.starts_with(kScheme)) {
          return false;
        }
        address.remove_prefix(kScheme.size());
        return address.substr(0, address.find_first_of(":/")) == host;
      });
}

// Two or more labels of a-z, 0-9 and inner hyphens, the last with a letter
// in it: a name, never an IPv4 or bracketed IPv6 address, never with a port
// or a trailing dot.
bool IsPlainName(std::string_view name) {
  if (name.empty() || name.size() > 253) {
    return false;
  }
  size_t labels = 0;
  bool letter = false;
  while (true) {
    const size_t dot = name.find('.');
    const std::string_view label = name.substr(0, dot);
    if (label.empty() || label.size() > 63 || label.front() == '-' ||
        label.back() == '-' ||
        !std::all_of(label.begin(), label.end(), [](char c) {
          return IsLetter(c) || IsDigit(c) || c == '-';
        })) {
      return false;
    }
    ++labels;
    letter = std::any_of(label.begin(), label.end(), IsLetter);
    if (dot == std::string_view::npos) {
      return labels >= 2 && letter;
    }
    name.remove_prefix(dot + 1);
  }
}

// Days since 1970-01-01 of a date in the Gregorian calendar, and back
// (Howard Hinnant's days_from_civil and civil_from_days, for years from 1).
int64_t DaysFromDate(int64_t year, int month, int day) {
  year -= month <= 2;
  const int64_t era = year / 400;
  const int64_t year_of_era = year - era * 400;
  const int64_t day_of_year =
      (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + day - 1;
  return era * 146097 + year_of_era * 365 + year_of_era / 4 -
         year_of_era / 100 + day_of_year - 719468;
}

void MonthFromDays(int64_t days, int64_t* year, int* month) {
  days += 719468;
  const int64_t era = days / 146097;
  const int64_t day_of_era = days - era * 146097;
  const int64_t year_of_era = (day_of_era - day_of_era / 1460 +
                               day_of_era / 36524 - day_of_era / 146096) /
                              365;
  const int64_t day_of_year =
      day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
  const int64_t shifted = (5 * day_of_year + 2) / 153;
  *month = static_cast<int>(shifted < 10 ? shifted + 3 : shifted - 9);
  *year = year_of_era + era * 400 + (*month <= 2);
}

int DaysInMonth(int64_t year, int month) {
  static constexpr int kDays[] = {31, 28, 31, 30, 31, 30,
                                  31, 31, 30, 31, 30, 31};
  const bool leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
  return month == 2 && leap ? 29 : kDays[month - 1];
}

// Takes exactly `count` digits off the front of `text`.
bool TakeNumber(std::string_view* text, size_t count, int* out) {
  if (text->size() < count) {
    return false;
  }
  int value = 0;
  for (char c : text->substr(0, count)) {
    if (!IsDigit(c)) {
      return false;
    }
    value = value * 10 + (c - '0');
  }
  text->remove_prefix(count);
  *out = value;
  return true;
}

bool TakeChar(std::string_view* text, std::string_view any_of) {
  if (text->empty() || any_of.find(text->front()) == std::string_view::npos) {
    return false;
  }
  text->remove_prefix(1);
  return true;
}

std::u16string Number(int64_t n) {
  const std::string digits = std::to_string(n);
  return std::u16string(digits.begin(), digits.end());
}

}  // namespace

std::string_view EndingOf(std::string_view domain) {
  const size_t dot = domain.rfind('.');
  return dot == std::string_view::npos ? std::string_view()
                                       : domain.substr(dot + 1);
}

std::string_view RegistryServerFor(std::string_view ending) {
  const auto* found = std::lower_bound(
      std::begin(kServers), std::end(kServers), ending,
      [](const Server& row, std::string_view value) {
        return row.ending < value;
      });
  return found != std::end(kServers) && found->ending == ending
             ? found->address
             : std::string_view();
}

std::string RegistryAddressFor(std::string_view domain) {
  if (!IsPlainName(domain)) {
    return std::string();
  }
  const std::string_view server = RegistryServerFor(EndingOf(domain));
  if (server.empty()) {
    return std::string();
  }
  // RFC 9082, 3.1.3: {server}domain/{name}.
  std::string address(server);
  address += "domain/";
  address += domain;
  return address;
}

bool RegistryHopAllowed(std::string_view scheme,
                        std::string_view host,
                        int port,
                        bool has_login,
                        bool public_name,
                        bool same_site,
                        int hop) {
  return hop >= 1 && hop <= kMaxRegistryRedirects && scheme == "https" &&
         port == 443 && !has_login && public_name && IsPlainName(host) &&
         (same_site || IsRegistryHost(host));
}

std::optional<int64_t> ReadRegistrationDate(std::string_view text,
                                            int64_t now) {
  int year = 0;
  int month = 0;
  int day = 0;
  if (text.size() > kMaxDateLength || !TakeNumber(&text, 4, &year) ||
      !TakeChar(&text, "-") || !TakeNumber(&text, 2, &month) ||
      !TakeChar(&text, "-") || !TakeNumber(&text, 2, &day) || month < 1 ||
      month > 12 || day < 1 || day > DaysInMonth(year, month)) {
    return std::nullopt;
  }
  int64_t seconds = DaysFromDate(year, month, day) * kDay;
  // A time is usual, not needed: the words are about days.
  if (!text.empty()) {
    int hour = 0;
    int minute = 0;
    int second = 0;
    if (!TakeChar(&text, "Tt ") || !TakeNumber(&text, 2, &hour) ||
        !TakeChar(&text, ":") || !TakeNumber(&text, 2, &minute) || hour > 23 ||
        minute > 59) {
      return std::nullopt;
    }
    if (TakeChar(&text, ":")) {
      if (!TakeNumber(&text, 2, &second) || second > 60) {
        return std::nullopt;
      }
      if (TakeChar(&text, ".")) {
        const size_t digits = std::min(
            text.find_first_not_of("0123456789"), text.size());
        if (digits == 0) {
          return std::nullopt;
        }
        text.remove_prefix(digits);
      }
    }
    seconds += hour * 3600 + minute * 60 + second;
    // "Z", an offset, or neither (some servers), which is read as UTC.
    if (!text.empty() && !TakeChar(&text, "Zz")) {
      const int sign = text.front() == '-' ? 1 : -1;
      int off_hour = 0;
      int off_minute = 0;
      if (!TakeChar(&text, "+-") || !TakeNumber(&text, 2, &off_hour)) {
        return std::nullopt;
      }
      TakeChar(&text, ":");
      if (!TakeNumber(&text, 2, &off_minute) || off_hour > 23 ||
          off_minute > 59) {
        return std::nullopt;
      }
      seconds += sign * (off_hour * 3600 + off_minute * 60);
    }
    if (!text.empty()) {
      return std::nullopt;
    }
  }
  if (!RegistrationDateBelievable(seconds, now)) {
    return std::nullopt;
  }
  return seconds;
}

bool RegistrationDateBelievable(int64_t registered, int64_t now) {
  // The first names were registered in 1985.
  return registered >= DaysFromDate(1985, 1, 1) * kDay && registered <= now;
}

bool IsRecent(const RegistryAnswer& answer, int64_t now) {
  return answer.kind == RegistryAnswer::Kind::kDate &&
         now - answer.registered < 30 * kDay;
}

std::u16string RegistryNote(const std::u16string& ending) {
  return u"Asks the ." + ending + u" registry. It will see this site's name.";
}

std::u16string RegistryFact(const RegistryAnswer& answer,
                            int64_t now,
                            const std::u16string& ending) {
  switch (answer.kind) {
    case RegistryAnswer::Kind::kNoAnswer:
      return u"The registry did not answer. Try again later.";
    case RegistryAnswer::Kind::kNoDate:
      return u"The ." + ending +
             u" registry does not say when this site was registered.";
    case RegistryAnswer::Kind::kDate:
      break;
  }
  std::u16string text = u"Registered ";
  const int64_t days = (now - answer.registered) / kDay;
  if (days < 1) {
    text += u"less than a day ago";
  } else if (days < 60) {
    text += Number(days) + (days == 1 ? u" day ago" : u" days ago");
  } else {
    int64_t year = 0;
    int month = 0;
    MonthFromDays(answer.registered / kDay, &year, &month);
    text += u"in " + MonthName(month) + u" " + Number(year);
  }
  return text + u", says the ." + ending + u" registry.";
}

}  // namespace boring::passport
