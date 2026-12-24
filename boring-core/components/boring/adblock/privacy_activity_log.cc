// Copyright 2026 boring. BSD style license.

#include "components/boring/adblock/privacy_activity_log.h"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace boring {

namespace {

constexpr char AsciiLower(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

bool IsAsciiSpace(char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

std::string_view TrimAsciiWhitespace(std::string_view s) {
  while (!s.empty() && IsAsciiSpace(s.front())) {
    s.remove_prefix(1);
  }
  while (!s.empty() && IsAsciiSpace(s.back())) {
    s.remove_suffix(1);
  }
  return s;
}

bool IsValidDnsOrIpChar(char c) {
  return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' ||
         c == '-' || c == '_';
}

bool IsValidIpv6Char(char c) {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || c == ':' ||
         c == '.';
}

bool HostMatchesSite(std::string_view host, std::string_view site) {
  if (host.empty() || site.empty()) {
    return false;
  }
  if (host == site) {
    return true;
  }
  if (host.size() > site.size() &&
      host[host.size() - site.size() - 1] == '.' &&
      host.compare(host.size() - site.size(), site.size(), site) == 0) {
    return true;
  }
  return false;
}

int64_t CurrentUnixTimeMs() {
  const auto now = std::chrono::system_clock::now().time_since_epoch();
  return std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
}

bool EqualsIgnoreCaseAscii(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) {
    return false;
  }
  for (size_t i = 0; i < a.size(); ++i) {
    if (AsciiLower(a[i]) != AsciiLower(b[i])) {
      return false;
    }
  }
  return true;
}

bool IsValidPortString(std::string_view port_str) {
  if (port_str.empty() || port_str.size() > 5u || port_str[0] == '0') {
    return false;
  }
  uint32_t val = 0;
  for (char c : port_str) {
    if (c < '0' || c > '9') {
      return false;
    }
    val = val * 10u + static_cast<uint32_t>(c - '0');
  }
  return val >= 1u && val <= 65535u;
}

}  // namespace

std::string SanitizePrivacyActivityHost(std::string_view raw_host_or_url) {
  std::string_view s = TrimAsciiWhitespace(raw_host_or_url);
  if (s.empty() || s.size() > 8192u) {
    return {};
  }

  // Strip scheme when a URL is provided; accept only http:// or https://.
  const size_t scheme_sep = s.find("://");
  const bool had_scheme = (scheme_sep != std::string_view::npos);
  if (had_scheme) {
    const std::string_view scheme = s.substr(0, scheme_sep);
    if (!EqualsIgnoreCaseAscii(scheme, "http") &&
        !EqualsIgnoreCaseAscii(scheme, "https")) {
      return {};
    }
    s = s.substr(scheme_sep + 3u);
  }

  // Strip path, query, fragment, and backslash suffixes so zero PII survives.
  const size_t cut = s.find_first_of("/\\?#");
  if (cut != std::string_view::npos) {
    s = s.substr(0, cut);
  }

  // Strip embedded userinfo/credentials only when a URL scheme was present;
  // bare inputs with '@' (e.g. mailto:user@host) are rejected.
  const size_t at = s.rfind('@');
  if (at != std::string_view::npos) {
    if (!had_scheme) {
      return {};
    }
    s = s.substr(at + 1u);
  }

  s = TrimAsciiWhitespace(s);
  if (s.empty()) {
    return {};
  }

  // Bracketed IPv6 literal with optional :port.
  if (s.front() == '[') {
    const size_t close = s.find(']');
    if (close == std::string_view::npos || close <= 1u) {
      return {};
    }
    const std::string_view after_bracket = s.substr(close + 1u);
    if (!after_bracket.empty()) {
      if (after_bracket.front() != ':' ||
          !IsValidPortString(after_bracket.substr(1u))) {
        return {};
      }
    }
    const std::string_view inner = s.substr(1u, close - 1u);
    if (inner.size() > 45u) {
      return {};
    }
    std::string out;
    out.reserve(inner.size() + 2u);
    out.push_back('[');
    for (char c : inner) {
      const char lo = AsciiLower(c);
      if (!IsValidIpv6Char(lo)) {
        return {};
      }
      out.push_back(lo);
    }
    out.push_back(']');
    return out;
  }

  // Bare IPv6 literal without brackets (two or more colons).
  size_t colon_count = 0;
  for (char c : s) {
    if (c == ':') {
      ++colon_count;
    }
  }
  if (colon_count >= 2u) {
    if (s.size() > 45u) {
      return {};
    }
    std::string out;
    out.reserve(s.size() + 2u);
    out.push_back('[');
    for (char c : s) {
      const char lo = AsciiLower(c);
      if (!IsValidIpv6Char(lo)) {
        return {};
      }
      out.push_back(lo);
    }
    out.push_back(']');
    return out;
  }

  // Strip single :port suffix only when the port is a valid decimal 1..65535.
  // This rejects non-HTTP schemes such as "javascript:alert(1)" or
  // "data:text/html,..." instead of treating the scheme name as a host.
  if (colon_count == 1u) {
    const size_t colon = s.find(':');
    const std::string_view port_str = s.substr(colon + 1u);
    if (!IsValidPortString(port_str)) {
      return {};
    }
    s = s.substr(0, colon);
  }

  // Strip at most one trailing DNS root dot.
  if (!s.empty() && s.back() == '.') {
    s.remove_suffix(1u);
  }
  if (s.empty() || s.size() > kMaxPrivacyActivityHostLength ||
      s.front() == '.' || s.back() == '.') {
    return {};
  }

  std::string out;
  out.reserve(s.size());
  size_t label_len = 0;
  char label_first = '\0';
  char prev = '\0';
  for (char c : s) {
    const unsigned char u = static_cast<unsigned char>(c);
    if (u <= 0x20u || u >= 0x7Fu) {
      return {};
    }
    const char lo = AsciiLower(c);
    if (!IsValidDnsOrIpChar(lo)) {
      return {};
    }
    if (lo == '.') {
      if (label_len == 0u || label_len > 63u || label_first == '-' ||
          prev == '-') {
        return {};
      }
      label_len = 0u;
      label_first = '\0';
    } else {
      if (label_len == 0u) {
        label_first = lo;
      }
      ++label_len;
      if (label_len > 63u) {
        return {};
      }
    }
    out.push_back(lo);
    prev = lo;
  }
  if (label_len == 0u || label_first == '-' || prev == '-') {
    return {};
  }
  return out;
}

std::string_view PrivacyActivityKindToString(PrivacyActivityKind kind) {
  switch (kind) {
    case PrivacyActivityKind::kCnameUncloaked:
      return "cname_uncloaked";
    case PrivacyActivityKind::kDebounceUnwrapped:
      return "debounce_unwrapped";
    case PrivacyActivityKind::kBouncePurged:
      return "bounce_purged";
  }
  return "unknown";
}

// static
PrivacyActivityLog& PrivacyActivityLog::GetInstance() {
  static PrivacyActivityLog* const kInstance = new PrivacyActivityLog();
  return *kInstance;
}

bool PrivacyActivityLog::RecordEvent(PrivacyActivityKind kind,
                                     std::string_view page_host_or_url,
                                     std::string_view detail_host_or_url,
                                     bool is_otr,
                                     int64_t timestamp_ms) {
  // Strict OTR isolation: never record Incognito / off-the-record hosts.
  if (is_otr) {
    return false;
  }

  const std::string detail_host =
      SanitizePrivacyActivityHost(detail_host_or_url);
  if (detail_host.empty()) {
    return false;
  }

  std::string page_host = SanitizePrivacyActivityHost(page_host_or_url);
  if (page_host.empty()) {
    if (kind == PrivacyActivityKind::kBouncePurged &&
        page_host_or_url.empty()) {
      page_host = detail_host;
    } else {
      return false;
    }
  }

  PrivacyActivityEvent event;
  event.timestamp_ms =
      (timestamp_ms > 0) ? timestamp_ms : CurrentUnixTimeMs();
  event.kind = kind;
  event.page_host = std::move(page_host);
  event.detail_host = std::move(detail_host);

  std::lock_guard<std::mutex> lock(mutex_);
  ring_[head_] = std::move(event);
  head_ = (head_ + 1u) % kMaxPrivacyActivityEvents;
  if (count_ < kMaxPrivacyActivityEvents) {
    ++count_;
  }
  return true;
}

size_t PrivacyActivityLog::Size() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return count_;
}

std::vector<PrivacyActivityEvent> PrivacyActivityLog::Snapshot(
    size_t max_events) const {
  std::lock_guard<std::mutex> lock(mutex_);
  const size_t limit = std::min(count_, max_events);
  std::vector<PrivacyActivityEvent> out;
  out.reserve(limit);
  for (size_t i = 0; i < limit; ++i) {
    const size_t idx =
        (head_ + kMaxPrivacyActivityEvents - 1u - i) % kMaxPrivacyActivityEvents;
    out.push_back(ring_[idx]);
  }
  return out;
}

SitePrivacyActivitySummary PrivacyActivityLog::GetSummaryForSite(
    std::string_view site_or_host,
    size_t max_recent) const {
  SitePrivacyActivitySummary summary;
  const std::string site = SanitizePrivacyActivityHost(site_or_host);
  if (site.empty()) {
    return summary;
  }

  std::lock_guard<std::mutex> lock(mutex_);
  for (size_t i = 0; i < count_; ++i) {
    const size_t idx =
        (head_ + kMaxPrivacyActivityEvents - 1u - i) % kMaxPrivacyActivityEvents;
    const PrivacyActivityEvent& event = ring_[idx];
    const bool matches =
        HostMatchesSite(event.page_host, site) ||
        (event.kind == PrivacyActivityKind::kBouncePurged &&
         HostMatchesSite(event.detail_host, site));
    if (!matches) {
      continue;
    }
    switch (event.kind) {
      case PrivacyActivityKind::kCnameUncloaked:
        ++summary.cname_uncloaked_count;
        break;
      case PrivacyActivityKind::kDebounceUnwrapped:
        ++summary.debounce_unwrapped_count;
        break;
      case PrivacyActivityKind::kBouncePurged:
        ++summary.bounce_purged_count;
        break;
    }
    if (summary.recent_events.size() < max_recent) {
      summary.recent_events.push_back(event);
    }
  }
  return summary;
}

void PrivacyActivityLog::Clear() {
  std::lock_guard<std::mutex> lock(mutex_);
  for (PrivacyActivityEvent& slot : ring_) {
    slot = PrivacyActivityEvent{};
  }
  head_ = 0;
  count_ = 0;
}

}  // namespace boring
