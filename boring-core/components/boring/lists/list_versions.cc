// Copyright 2026 boring. BSD style license.

#include "components/boring/lists/list_versions.h"

namespace boring {

namespace {

// 2026-01-01, in days since the Unix epoch.
constexpr int64_t kEpochDay = 20454;
constexpr int64_t kSecondsPerDay = 24 * 60 * 60;

constexpr int kMaxDaysAhead = 366;

// Filter lists change slowly, so a fresh install stays quiet about them for a
// week. Phishing hosts churn by the hour, so the scam list refreshes daily.
constexpr int64_t kFiltersFreshEnough = 7 * kSecondsPerDay;
constexpr int64_t kScamFreshEnough = kSecondsPerDay;

// Once either list is old enough to be worth replacing, look this often.
constexpr int64_t kCheckInterval = kSecondsPerDay;

// True for a time in the past that is less than `within` seconds away.
bool IsWithin(std::optional<int64_t> then, int64_t now, int64_t within) {
  return then && *then <= now && now - *then < within;
}

std::string_view Trimmed(std::string_view text) {
  constexpr std::string_view kSpace = " \t\r\n\v\f";
  const size_t first = text.find_first_not_of(kSpace);
  if (first == std::string_view::npos) {
    return std::string_view();
  }
  return text.substr(first, text.find_last_not_of(kSpace) - first + 1);
}

// A plain number of at most nine digits, so it always fits an int.
std::optional<int> ParseVersion(std::string_view text) {
  if (text.empty() || text.size() > 9) {
    return std::nullopt;
  }
  int value = 0;
  for (char c : text) {
    if (c < '0' || c > '9') {
      return std::nullopt;
    }
    value = value * 10 + (c - '0');
  }
  return value;
}

}  // namespace

int ListDayNumber(int64_t unix_seconds) {
  int64_t day = unix_seconds / kSecondsPerDay;
  if (unix_seconds % kSecondsPerDay < 0) {
    --day;  // Division rounds towards zero; a day begins before it.
  }
  return static_cast<int>(day - kEpochDay);
}

int64_t ListDayStart(int version) {
  return (kEpochDay + version) * kSecondsPerDay;
}

bool IsRealListVersion(int version, int today) {
  return version > 0 &&
         static_cast<int64_t>(version) <= int64_t{today} + kMaxDaysAhead;
}

bool IsTimeToCheck(std::optional<int64_t> filters_at,
                   std::optional<int64_t> scam_at,
                   std::optional<int64_t> checked_at,
                   int64_t now) {
  const bool fresh = IsWithin(filters_at, now, kFiltersFreshEnough) &&
                     IsWithin(scam_at, now, kScamFreshEnough);
  return !fresh && !IsWithin(checked_at, now, kCheckInterval);
}

bool HoldsNewerCopy(std::optional<int> held, int offered, int today) {
  return held && *held > offered && IsRealListVersion(*held, today);
}

int64_t ShippedListMadeAt(int64_t written,
                          std::optional<int> version,
                          int today) {
  return version && *version <= today ? ListDayStart(*version) : written;
}

std::string MarkerValue(std::string_view text, std::string_view key) {
  while (!text.empty()) {
    const size_t end = text.find('\n');
    const std::string_view line = Trimmed(text.substr(0, end));
    if (line.size() > key.size() && line.starts_with(key) &&
        line[key.size()] == '=') {
      return std::string(line.substr(key.size() + 1));
    }
    text = end == std::string_view::npos ? std::string_view()
                                         : text.substr(end + 1);
  }
  return std::string();
}

std::optional<int> DownloadedListVersion(std::string_view marker,
                                         std::string_view name) {
  if (Trimmed(marker).empty()) {
    return std::nullopt;
  }
  if (const std::optional<int> own = ParseVersion(MarkerValue(marker, name))) {
    return own;
  }
  return ParseVersion(MarkerValue(marker, kMarkerVersionKey)).value_or(0);
}

bool UseDownloadedCopy(const ListCopy& shipped, const ListCopy& downloaded) {
  if (!downloaded.exists) {
    return false;
  }
  if (!shipped.exists) {
    return true;
  }
  if (shipped.version && downloaded.version) {
    return *downloaded.version > *shipped.version;
  }
  return downloaded.written > shipped.written;
}

}  // namespace boring
