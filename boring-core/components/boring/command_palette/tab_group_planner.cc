// Copyright 2026 boring. BSD style license.

#include "components/boring/command_palette/tab_group_planner.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace boring::command_palette {

namespace {

constexpr size_t kMaxInputUrlLength = 8192;
constexpr size_t kMaxDnsHostLength = 253;
constexpr size_t kMaxGroupTitleLength = 64;

// Common two-label public suffixes so subdomains like news.bbc.co.uk and
// www.bbc.co.uk group cleanly under "bbc.co.uk" rather than "co.uk".
constexpr std::array<std::string_view, 56> kMultiPartPublicSuffixes = {{
    "ac.jp",     "ac.uk",      "co.id",      "co.il",     "co.in",
    "co.jp",     "co.kr",      "co.nz",      "co.th",     "co.uk",
    "co.za",     "com.ar",     "com.au",     "com.br",    "com.cl",
    "com.cn",    "com.co",     "com.eg",     "com.es",    "com.hk",
    "com.mx",    "com.my",     "com.ng",     "com.pe",    "com.ph",
    "com.pk",    "com.pl",     "com.sa",     "com.sg",    "com.tr",
    "com.tw",    "com.ua",     "com.vn",     "edu.au",    "edu.cn",
    "edu.uk",    "github.io",  "go.jp",      "gov.au",    "gov.br",
    "gov.cn",    "gov.in",     "gov.uk",     "govt.nz",   "me.uk",
    "ne.jp",     "net.au",     "net.br",     "net.cn",    "net.nz",
    "net.uk",    "netlify.app","or.jp",      "or.kr",     "org.au",
    "org.uk",
}};

constexpr std::array<std::string_view, 6> kMorePublicSuffixes = {{
    "org.br", "org.cn", "org.in", "org.nz", "pages.dev", "vercel.app",
}};

char ToLowerAsciiChar(char c) {
  if (c >= 'A' && c <= 'Z') {
    return static_cast<char>(c - 'A' + 'a');
  }
  return c;
}

bool IsAsciiSpace(char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' ||
         c == '\v';
}

bool IsAsciiDigit(char c) {
  return c >= '0' && c <= '9';
}

bool IsAsciiLower(char c) {
  return c >= 'a' && c <= 'z';
}

bool IsAsciiAlpha(char c) {
  return IsAsciiLower(c) || (c >= 'A' && c <= 'Z');
}

bool IsAsciiHex(char c) {
  return IsAsciiDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

bool IsSchemeChar(char c) {
  return IsAsciiAlpha(c) || IsAsciiDigit(c) || c == '+' || c == '-' || c == '.';
}

bool HasControlChars(std::string_view s) {
  for (unsigned char uc : s) {
    if (uc < 0x20u || uc == 0x7Fu) {
      return true;
    }
  }
  return false;
}

std::string_view TrimAscii(std::string_view s) {
  size_t start = 0;
  while (start < s.size() && IsAsciiSpace(s[start])) {
    ++start;
  }
  size_t end = s.size();
  while (end > start && IsAsciiSpace(s[end - 1])) {
    --end;
  }
  return s.substr(start, end - start);
}

std::string LowerAscii(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    out.push_back(ToLowerAsciiChar(c));
  }
  return out;
}

bool IsValidPort(std::string_view port_str) {
  if (port_str.empty() || port_str.size() > 5) {
    return false;
  }
  for (char c : port_str) {
    if (!IsAsciiDigit(c)) {
      return false;
    }
  }
  uint32_t port = 0;
  const auto res = std::from_chars(
      port_str.data(), port_str.data() + port_str.size(), port);
  return res.ec == std::errc{} &&
         res.ptr == port_str.data() + port_str.size() && port >= 1 &&
         port <= 65535;
}

bool IsValidIpv6Literal(std::string_view bracketed) {
  if (bracketed.size() < 4 || bracketed.front() != '[' ||
      bracketed.back() != ']') {
    return false;
  }
  const std::string_view inner = bracketed.substr(1, bracketed.size() - 2);
  bool has_colon = false;
  for (char c : inner) {
    if (c == ':') {
      has_colon = true;
    } else if (!IsAsciiHex(c) && c != '.') {
      return false;
    }
  }
  return has_colon;
}

bool IsIpv4Address(std::string_view host) {
  size_t pos = 0;
  int octets = 0;
  while (pos < host.size()) {
    const size_t dot = host.find('.', pos);
    const size_t end = (dot == std::string_view::npos) ? host.size() : dot;
    const std::string_view part = host.substr(pos, end - pos);
    if (part.empty() || part.size() > 3) {
      return false;
    }
    for (char c : part) {
      if (!IsAsciiDigit(c)) {
        return false;
      }
    }
    uint32_t value = 0;
    const auto res =
        std::from_chars(part.data(), part.data() + part.size(), value);
    if (res.ec != std::errc{} || res.ptr != part.data() + part.size() ||
        value > 255) {
      return false;
    }
    ++octets;
    if (dot == std::string_view::npos) {
      break;
    }
    pos = dot + 1;
  }
  return octets == 4;
}

bool IsValidHostName(std::string_view host) {
  if (host.empty() || host.size() > kMaxDnsHostLength) {
    return false;
  }
  if (host.front() == '[') {
    return IsValidIpv6Literal(host);
  }
  if (host.front() == '.' || host.back() == '.') {
    return false;
  }
  size_t pos = 0;
  while (pos < host.size()) {
    const size_t dot = host.find('.', pos);
    const size_t end = (dot == std::string_view::npos) ? host.size() : dot;
    const size_t len = end - pos;
    if (len == 0 || len > 63) {
      return false;
    }
    const std::string_view label = host.substr(pos, len);
    if (label.front() == '-' || label.back() == '-') {
      return false;
    }
    for (char c : label) {
      if (!IsAsciiLower(c) && !IsAsciiDigit(c) && c != '-') {
        return false;
      }
    }
    if (dot == std::string_view::npos) {
      break;
    }
    pos = dot + 1;
  }
  return true;
}

bool IsMultiPartPublicSuffix(std::string_view two_label_suffix) {
  for (std::string_view s : kMultiPartPublicSuffixes) {
    if (two_label_suffix == s) {
      return true;
    }
  }
  for (std::string_view s : kMorePublicSuffixes) {
    if (two_label_suffix == s) {
      return true;
    }
  }
  return false;
}

std::string CollapseToRegistrableDomain(std::string_view host) {
  if (host.empty() || host.front() == '[' || IsIpv4Address(host)) {
    return std::string(host);
  }

  std::vector<std::string_view> labels;
  size_t pos = 0;
  while (pos < host.size()) {
    const size_t dot = host.find('.', pos);
    const size_t end = (dot == std::string_view::npos) ? host.size() : dot;
    labels.push_back(host.substr(pos, end - pos));
    if (dot == std::string_view::npos) {
      break;
    }
    pos = dot + 1;
  }

  if (labels.size() <= 2) {
    return std::string(host);
  }

  const size_t n = labels.size();
  const std::string last_two =
      std::string(labels[n - 2]) + "." + std::string(labels[n - 1]);
  if (IsMultiPartPublicSuffix(last_two)) {
    return std::string(labels[n - 3]) + "." + last_two;
  }
  return last_two;
}

std::string MakeCleanGroupTitle(std::string_view site_key) {
  if (site_key.size() <= kMaxGroupTitleLength) {
    return std::string(site_key);
  }
  return std::string(site_key.substr(0, kMaxGroupTitleLength));
}

}  // namespace

std::string ExtractRegistrableSiteForGrouping(std::string_view url_or_host) {
  std::string_view s = TrimAscii(url_or_host);
  if (s.empty() || s.size() > kMaxInputUrlLength || HasControlChars(s)) {
    return {};
  }

  const size_t scheme_sep = s.find("://");
  const size_t first_slash = s.find('/');
  const size_t first_colon = s.find(':');

  if (scheme_sep != std::string_view::npos &&
      (first_slash == std::string_view::npos || scheme_sep < first_slash)) {
    const std::string_view raw_scheme = s.substr(0, scheme_sep);
    if (raw_scheme.empty() || !IsAsciiAlpha(raw_scheme.front())) {
      return {};
    }
    for (char c : raw_scheme) {
      if (!IsSchemeChar(c)) {
        return {};
      }
    }
    const std::string scheme = LowerAscii(raw_scheme);
    if (scheme != "http" && scheme != "https") {
      return {};
    }
    s.remove_prefix(scheme_sep + 3);
  } else if (first_colon != std::string_view::npos &&
             (first_slash == std::string_view::npos ||
              first_colon < first_slash)) {
    // Reject opaque schemes like about:, data:, javascript:, file:, mailto:.
    const std::string prefix = LowerAscii(s.substr(0, first_colon));
    if (prefix == "about" || prefix == "data" || prefix == "javascript" ||
        prefix == "file" || prefix == "mailto" || prefix == "blob" ||
        prefix == "view-source" || prefix == "chrome" || prefix == "boring" ||
        prefix == "chrome-extension" || prefix == "devtools" ||
        prefix == "ftp" || prefix == "ws" || prefix == "wss") {
      return {};
    }
  }

  size_t auth_end = s.size();
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '/' || s[i] == '?' || s[i] == '#' || s[i] == '\\') {
      auth_end = i;
      break;
    }
  }
  std::string_view authority = TrimAscii(s.substr(0, auth_end));
  if (authority.empty()) {
    return {};
  }

  // Strictly drop any userinfo@ prefix so credentials never leak into group
  // titles or site keys.
  const size_t at = authority.rfind('@');
  if (at != std::string_view::npos) {
    authority.remove_prefix(at + 1);
  }
  if (authority.empty()) {
    return {};
  }

  std::string_view host_part = authority;
  if (authority.front() == '[') {
    const size_t close = authority.find(']');
    if (close == std::string_view::npos) {
      return {};
    }
    if (close + 1 < authority.size()) {
      if (authority[close + 1] != ':' ||
          !IsValidPort(authority.substr(close + 2))) {
        return {};
      }
    }
    host_part = authority.substr(0, close + 1);
  } else {
    const size_t colon = authority.rfind(':');
    if (colon != std::string_view::npos) {
      if (!IsValidPort(authority.substr(colon + 1))) {
        return {};
      }
      host_part = authority.substr(0, colon);
    }
  }

  if (!host_part.empty() && host_part.back() == '.') {
    host_part.remove_suffix(1);
  }

  const std::string host = LowerAscii(host_part);
  if (!IsValidHostName(host)) {
    return {};
  }
  return CollapseToRegistrableDomain(host);
}

uint32_t DeterministicTabGroupColorIndex(std::string_view site_key) {
  // FNV-1a 64-bit hash mapped deterministically into [1, kTabGroupColorCount)
  // (kBlue = 1 through kOrange = 8) so auto-grouped domains get consistent,
  // colorful headers while avoiding kGrey = 0.
  static_assert(kTabGroupColorCount > 1, "need at least 2 tab group colors");
  uint64_t hash = 14695981039346656037ULL;
  for (unsigned char byte : site_key) {
    hash ^= static_cast<uint64_t>(byte);
    hash *= 1099511628211ULL;
  }
  const uint32_t palette_size = kTabGroupColorCount - 1u;
  return 1u + static_cast<uint32_t>(hash % palette_size);
}

std::vector<PlannedTabGroup> PlanAutoGroupTabsBySite(
    std::span<const TabGroupEntry> entries) {
  std::map<std::string, std::vector<int>> buckets;
  std::set<int> seen_indices;

  const size_t limit = std::min(entries.size(), kMaxAutoGroupTabs);
  for (size_t i = 0; i < limit; ++i) {
    const TabGroupEntry& entry = entries[i];
    if (entry.index < 0 || entry.is_pinned || entry.is_grouped ||
        entry.is_split || entry.is_internal_url) {
      continue;
    }
    if (!seen_indices.insert(entry.index).second) {
      continue;
    }

    // When a full URL is provided, validate scheme and extract site from it so
    // non-HTTP(S) URLs are rejected even if is_internal_url was left false.
    std::string site_key;
    if (!entry.url.empty()) {
      site_key = ExtractRegistrableSiteForGrouping(entry.url);
    } else if (!entry.origin_host.empty()) {
      site_key = ExtractRegistrableSiteForGrouping(entry.origin_host);
    }
    if (site_key.empty()) {
      continue;
    }

    buckets[site_key].push_back(entry.index);
  }

  std::vector<PlannedTabGroup> planned;
  for (auto& [site_key, indices] : buckets) {
    if (indices.size() < kMinTabsToAutoGroup) {
      continue;
    }
    std::sort(indices.begin(), indices.end());
    indices.erase(std::unique(indices.begin(), indices.end()), indices.end());
    if (indices.size() < kMinTabsToAutoGroup) {
      continue;
    }

    PlannedTabGroup group;
    group.site_key = site_key;
    group.title = MakeCleanGroupTitle(site_key);
    group.color_index = DeterministicTabGroupColorIndex(site_key);
    group.tab_indices = std::move(indices);
    planned.push_back(std::move(group));
  }

  // Order groups left-to-right by their earliest tab index in the strip.
  std::sort(planned.begin(), planned.end(),
            [](const PlannedTabGroup& a, const PlannedTabGroup& b) {
              if (a.tab_indices.front() != b.tab_indices.front()) {
                return a.tab_indices.front() < b.tab_indices.front();
              }
              return a.site_key < b.site_key;
            });

  return planned;
}

double PlanNextSplitRatio(double current_ratio) {
  if (!std::isfinite(current_ratio) || current_ratio <= 0.0 ||
      current_ratio >= 1.0) {
    return kSplitRatioEqual;
  }
  if (std::abs(current_ratio - kSplitRatioEqual) <= kSplitRatioEpsilon) {
    return kSplitRatioWideLeft;
  }
  if (std::abs(current_ratio - kSplitRatioWideLeft) <= kSplitRatioEpsilon) {
    return kSplitRatioWideRight;
  }
  if (std::abs(current_ratio - kSplitRatioWideRight) <= kSplitRatioEpsilon) {
    return kSplitRatioEqual;
  }
  return kSplitRatioEqual;
}

}  // namespace boring::command_palette
