// Copyright 2026 boring. BSD style license.

#include "components/boring/command_palette/tab_cleanup_planner.h"

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace boring::command_palette {

namespace {

constexpr size_t kMaxUrlLength = 8192;
constexpr size_t kMaxHostLength = 253;

char ToLowerChar(char c) {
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

bool IsAsciiHex(char c) {
  return IsAsciiDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

bool ContainsControlChars(std::string_view s) {
  for (unsigned char uc : s) {
    if (uc < 0x20u || uc == 0x7Fu) {
      return true;
    }
  }
  return false;
}

std::string_view TrimAscii(std::string_view s) {
  size_t begin = 0;
  while (begin < s.size() && IsAsciiSpace(s[begin])) {
    ++begin;
  }
  size_t end = s.size();
  while (end > begin && IsAsciiSpace(s[end - 1])) {
    --end;
  }
  return s.substr(begin, end - begin);
}

std::string LowerAscii(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    out.push_back(ToLowerChar(c));
  }
  return out;
}

bool ParsePort(std::string_view port_str, uint16_t* out_port) {
  if (port_str.empty() || port_str.size() > 5) {
    return false;
  }
  for (char c : port_str) {
    if (!IsAsciiDigit(c)) {
      return false;
    }
  }
  uint32_t value = 0;
  const auto res = std::from_chars(
      port_str.data(), port_str.data() + port_str.size(), value);
  if (res.ec != std::errc{} ||
      res.ptr != port_str.data() + port_str.size() || value < 1 ||
      value > 65535) {
    return false;
  }
  if (out_port) {
    *out_port = static_cast<uint16_t>(value);
  }
  return true;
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

bool IsValidNormalizedHost(std::string_view host) {
  if (host.empty() || host.size() > kMaxHostLength) {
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
    const size_t end = dot == std::string_view::npos ? host.size() : dot;
    const size_t len = end - pos;
    if (len == 0 || len > 63) {
      return false;
    }
    const std::string_view label = host.substr(pos, len);
    if (label.front() == '-' || label.back() == '-') {
      return false;
    }
    for (char c : label) {
      if (!IsAsciiLower(c) && !IsAsciiDigit(c) && c != '-' && c != '_') {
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

// Extracts a normalized lowercase hostname (without scheme, userinfo, port,
// path, query, fragment, or leading/trailing dots) from a raw host, pattern,
// or URL string. Returns empty string if invalid or bare wildcard.
std::string NormalizeHostToken(std::string_view raw, bool allow_wildcard) {
  std::string_view s = TrimAscii(raw);
  if (s.empty() || s.size() > kMaxUrlLength || ContainsControlChars(s)) {
    return {};
  }

  const size_t scheme_sep = s.find("://");
  const size_t first_slash = s.find('/');
  if (scheme_sep != std::string_view::npos &&
      (first_slash == std::string_view::npos || scheme_sep < first_slash)) {
    s.remove_prefix(scheme_sep + 3);
  }

  // Cut at path/query/fragment/backslash.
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

  // Strip optional userinfo@.
  const size_t at = authority.rfind('@');
  if (at != std::string_view::npos) {
    authority.remove_prefix(at + 1);
  }
  if (authority.empty()) {
    return {};
  }

  // Strip optional :port while respecting bracketed IPv6 literals.
  std::string_view host_part = authority;
  if (authority.front() == '[') {
    const size_t close = authority.find(']');
    if (close == std::string_view::npos) {
      return {};
    }
    if (close + 1 < authority.size()) {
      if (authority[close + 1] != ':' ||
          !ParsePort(authority.substr(close + 2), nullptr)) {
        return {};
      }
    }
    host_part = authority.substr(0, close + 1);
  } else {
    const size_t colon = authority.rfind(':');
    if (colon != std::string_view::npos) {
      if (!ParsePort(authority.substr(colon + 1), nullptr)) {
        return {};
      }
      host_part = authority.substr(0, colon);
    }
  }

  if (allow_wildcard) {
    if (host_part.starts_with("*.")) {
      host_part.remove_prefix(2);
    } else if (host_part.starts_with(".")) {
      host_part.remove_prefix(1);
    }
  }

  // Strip a single trailing FQDN dot.
  if (!host_part.empty() && host_part.back() == '.') {
    host_part.remove_suffix(1);
  }

  std::string host = LowerAscii(host_part);
  if (!IsValidNormalizedHost(host)) {
    return {};
  }
  return host;
}

int PriorityRank(const TabCleanupEntry& entry) {
  // Active > pinned > unsaved-form/beforeunload > regular.
  int rank = 0;
  if (entry.is_active) {
    rank += 4;
  }
  if (entry.is_pinned) {
    rank += 2;
  }
  if (entry.has_unsaved_form_or_beforeunload) {
    rank += 1;
  }
  return rank;
}

bool IsBetterDuplicateKeeper(const TabCleanupEntry& candidate,
                             const TabCleanupEntry& current) {
  const int cand_rank = PriorityRank(candidate);
  const int cur_rank = PriorityRank(current);
  if (cand_rank != cur_rank) {
    return cand_rank > cur_rank;
  }
  return candidate.index < current.index;
}

bool IsEligibleBackgroundSleepTab(
    const TabCleanupEntry& entry,
    const std::vector<std::string>& never_sleep_sites) {
  if (entry.index < 0) {
    return false;
  }
  if (entry.is_active || entry.is_pinned || entry.is_audible ||
      entry.has_active_media_capture ||
      entry.has_unsaved_form_or_beforeunload || entry.is_discarded ||
      entry.is_internal_url || IsInternalOrNonWebUrl(entry.url)) {
    return false;
  }
  const std::string_view host_source =
      entry.origin_host.empty() ? std::string_view(entry.url)
                                : std::string_view(entry.origin_host);
  if (HostMatchesNeverSleepSites(host_source, never_sleep_sites)) {
    return false;
  }
  return true;
}

}  // namespace

bool IsInternalOrNonWebUrl(std::string_view raw_url) {
  std::string_view s = TrimAscii(raw_url);
  if (s.empty() || ContainsControlChars(s)) {
    return true;
  }
  const size_t sep = s.find("://");
  if (sep == std::string_view::npos) {
    return true;
  }
  const std::string scheme = LowerAscii(s.substr(0, sep));
  return scheme != "http" && scheme != "https";
}

std::string CanonicalizeTabUrlForDedup(std::string_view raw_url) {
  std::string_view s = TrimAscii(raw_url);
  if (s.empty() || s.size() > kMaxUrlLength || ContainsControlChars(s)) {
    return {};
  }

  const size_t scheme_sep = s.find("://");
  if (scheme_sep == std::string_view::npos) {
    return {};
  }

  const std::string scheme = LowerAscii(s.substr(0, scheme_sep));
  if (scheme != "http" && scheme != "https") {
    return {};
  }
  const uint16_t default_port = (scheme == "https") ? 443 : 80;

  std::string_view rest = s.substr(scheme_sep + 3);

  // Strip #fragment completely.
  const size_t hash_pos = rest.find('#');
  if (hash_pos != std::string_view::npos) {
    rest = rest.substr(0, hash_pos);
  }

  // Split authority from path/query.
  size_t auth_end = rest.size();
  for (size_t i = 0; i < rest.size(); ++i) {
    if (rest[i] == '/' || rest[i] == '?') {
      auth_end = i;
      break;
    }
    if (rest[i] == '\\' || IsAsciiSpace(rest[i])) {
      return {};
    }
  }

  std::string_view authority = rest.substr(0, auth_end);
  if (authority.empty()) {
    return {};
  }

  // Preserve any userinfo@ prefix so distinct accounts on the same host are
  // never conflated, while canonicalizing host and port.
  std::string_view userinfo;
  std::string_view host_port = authority;
  const size_t at = authority.rfind('@');
  if (at != std::string_view::npos) {
    userinfo = authority.substr(0, at + 1);
    host_port = authority.substr(at + 1);
    if (host_port.empty()) {
      return {};
    }
  }

  std::string_view host_part = host_port;
  uint16_t port = 0;
  bool has_port = false;

  if (host_port.front() == '[') {
    const size_t close = host_port.find(']');
    if (close == std::string_view::npos) {
      return {};
    }
    host_part = host_port.substr(0, close + 1);
    if (close + 1 < host_port.size()) {
      if (host_port[close + 1] != ':') {
        return {};
      }
      const std::string_view port_str = host_port.substr(close + 2);
      if (!port_str.empty()) {
        if (!ParsePort(port_str, &port)) {
          return {};
        }
        has_port = true;
      }
    }
  } else {
    const size_t colon = host_port.rfind(':');
    if (colon != std::string_view::npos) {
      host_part = host_port.substr(0, colon);
      const std::string_view port_str = host_port.substr(colon + 1);
      if (!port_str.empty()) {
        if (!ParsePort(port_str, &port)) {
          return {};
        }
        has_port = true;
      }
    }
  }

  if (!host_part.empty() && host_part.back() == '.') {
    host_part.remove_suffix(1);
  }
  const std::string host = LowerAscii(host_part);
  if (!IsValidNormalizedHost(host)) {
    return {};
  }

  std::string_view path_and_query = rest.substr(auth_end);
  std::string_view raw_path = path_and_query;
  std::string_view raw_query;
  const size_t q_pos = path_and_query.find('?');
  if (q_pos != std::string_view::npos) {
    raw_path = path_and_query.substr(0, q_pos);
    raw_query = path_and_query.substr(q_pos);
  }

  // Normalize path consistently: empty -> "/", non-root strips trailing '/'.
  std::string normalized_path;
  if (raw_path.empty()) {
    normalized_path = "/";
  } else {
    normalized_path.assign(raw_path);
    while (normalized_path.size() > 1 && normalized_path.back() == '/') {
      normalized_path.pop_back();
    }
  }

  std::string out;
  out.reserve(scheme.size() + 3 + userinfo.size() + host.size() + 6 +
              normalized_path.size() + raw_query.size());
  out.append(scheme);
  out.append("://");
  out.append(userinfo);
  out.append(host);
  if (has_port && port != default_port) {
    out.push_back(':');
    out.append(std::to_string(port));
  }
  out.append(normalized_path);
  out.append(raw_query);
  return out;
}

bool HostMatchesNeverSleepSites(
    std::string_view host_or_url,
    const std::vector<std::string>& never_sleep_sites) {
  if (never_sleep_sites.empty()) {
    return false;
  }
  const std::string tab_host =
      NormalizeHostToken(host_or_url, /*allow_wildcard=*/false);
  if (tab_host.empty()) {
    return false;
  }
  const bool is_ipv6 = tab_host.front() == '[';

  for (const std::string& raw_pattern : never_sleep_sites) {
    const std::string pattern =
        NormalizeHostToken(raw_pattern, /*allow_wildcard=*/true);
    if (pattern.empty()) {
      continue;
    }
    if (tab_host == pattern) {
      return true;
    }
    if (!is_ipv6 && pattern.front() != '[' &&
        tab_host.size() > pattern.size() && tab_host.ends_with(pattern) &&
        tab_host[tab_host.size() - pattern.size() - 1] == '.') {
      return true;
    }
  }
  return false;
}

std::vector<int> PlanCloseDuplicateTabs(
    std::span<const TabCleanupEntry> entries) {
  std::map<std::string, std::vector<const TabCleanupEntry*>> groups;

  for (const TabCleanupEntry& entry : entries) {
    if (entry.index < 0 || entry.is_internal_url) {
      continue;
    }
    const std::string canonical = CanonicalizeTabUrlForDedup(entry.url);
    if (canonical.empty()) {
      continue;
    }
    groups[canonical].push_back(&entry);
  }

  std::vector<int> to_close;
  for (const auto& [canonical, group] : groups) {
    if (group.size() < 2) {
      continue;
    }
    const TabCleanupEntry* keeper = group.front();
    for (size_t i = 1; i < group.size(); ++i) {
      if (IsBetterDuplicateKeeper(*group[i], *keeper)) {
        keeper = group[i];
      }
    }
    for (const TabCleanupEntry* entry : group) {
      if (entry == keeper) {
        continue;
      }
      // Never close active, pinned, unsaved-form, or internal tabs even when
      // multiple protected copies exist for the same URL.
      if (entry->is_active || entry->is_pinned ||
          entry->has_unsaved_form_or_beforeunload || entry->is_internal_url) {
        continue;
      }
      to_close.push_back(entry->index);
    }
  }

  // Strictly descending order so CloseWebContentsAt(idx) never shifts later
  // indices in the plan.
  std::sort(to_close.begin(), to_close.end(), std::greater<int>());
  to_close.erase(std::unique(to_close.begin(), to_close.end()), to_close.end());
  return to_close;
}

std::vector<int> PlanSleepBackgroundTabs(
    std::span<const TabCleanupEntry> entries,
    const std::vector<std::string>& never_sleep_sites) {
  std::vector<int> to_sleep;
  to_sleep.reserve(entries.size());

  for (const TabCleanupEntry& entry : entries) {
    if (!IsEligibleBackgroundSleepTab(entry, never_sleep_sites)) {
      continue;
    }
    to_sleep.push_back(entry.index);
  }

  std::sort(to_sleep.begin(), to_sleep.end());
  to_sleep.erase(std::unique(to_sleep.begin(), to_sleep.end()), to_sleep.end());
  return to_sleep;
}

std::vector<int> PlanSleepHeavyTabs(
    std::span<const TabCleanupEntry> entries,
    const std::vector<std::string>& never_sleep_sites,
    uint64_t threshold_bytes) {
  std::vector<int> to_sleep;
  to_sleep.reserve(entries.size());

  for (const TabCleanupEntry& entry : entries) {
    if (!IsEligibleBackgroundSleepTab(entry, never_sleep_sites)) {
      continue;
    }
    if (entry.memory_bytes == 0 || entry.memory_bytes < threshold_bytes) {
      continue;
    }
    to_sleep.push_back(entry.index);
  }

  std::sort(to_sleep.begin(), to_sleep.end());
  to_sleep.erase(std::unique(to_sleep.begin(), to_sleep.end()), to_sleep.end());
  return to_sleep;
}

std::vector<int> PlanMuteOtherTabs(std::span<const TabCleanupEntry> entries) {
  std::vector<int> to_mute;
  to_mute.reserve(entries.size());

  for (const TabCleanupEntry& entry : entries) {
    if (entry.index < 0) {
      continue;
    }
    if (!entry.is_active && entry.is_audible && !entry.is_muted) {
      to_mute.push_back(entry.index);
    }
  }

  std::sort(to_mute.begin(), to_mute.end());
  to_mute.erase(std::unique(to_mute.begin(), to_mute.end()), to_mute.end());
  return to_mute;
}

}  // namespace boring::command_palette
