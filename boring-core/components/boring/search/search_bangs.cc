// Copyright 2026 boring. BSD style license.

#include "components/boring/search/search_bangs.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace boring {

namespace {

constexpr std::string_view kHttpsSchemePrefix = "https://";
constexpr std::string_view kSearchTermsToken = "{searchTerms}";
constexpr std::string_view kPercentSToken = "%s";
constexpr size_t kMaxJsonDepth = 8u;
constexpr size_t kMaxHostLength = 253u;
constexpr size_t kMaxLabelLength = 63u;

// Structured curated offline search bang entry. Keeping host and path/query
// separate guarantees every built-in bang is structurally HTTPS-only and
// provides direct host display metadata without reparsing per keystroke.
// These templates are strictly user-triggered omnibox navigations (zero
// background network requests).
struct CuratedBangSpec {
  const char* trigger;
  const char* name;
  const char* category;
  const char* host;
  const char* path_and_query;
};

constexpr CuratedBangSpec kCuratedBangSpecs[] = {
    {"w", "Wikipedia", "Reference", "en.wikipedia.org",
     "/w/index.php?search={searchTerms}"},
    {"gh", "GitHub", "Code", "github.com", "/search?q={searchTerms}"},
    {"mdn", "MDN Web Docs", "Docs", "developer.mozilla.org",
     "/en-US/search?q={searchTerms}"},
    {"yt", "YouTube", "Media", "www.youtube.com",
     "/results?search_query={searchTerms}"},
    {"so", "Stack Overflow", "Code", "stackoverflow.com",
     "/search?q={searchTerms}"},
    {"npm", "npm", "Packages", "www.npmjs.com", "/search?q={searchTerms}"},
    {"pypi", "PyPI", "Packages", "pypi.org", "/search/?q={searchTerms}"},
    {"rs", "docs.rs", "Docs", "docs.rs",
     "/releases/search?query={searchTerms}"},
    {"cr", "crates.io", "Packages", "crates.io", "/search?q={searchTerms}"},
    {"cpp", "cppreference", "Docs", "en.cppreference.com",
     "/mwiki/index.php?search={searchTerms}"},
    {"arch", "ArchWiki", "Docs", "wiki.archlinux.org",
     "/index.php?search={searchTerms}"},
    {"maps", "OpenStreetMap", "Maps", "www.openstreetmap.org",
     "/search?query={searchTerms}"},
    {"wb", "Wayback Machine", "Reference", "web.archive.org",
     "/web/*/{searchTerms}"},
    {"cve", "CVE", "Security", "www.cve.org",
     "/CVERecord/SearchResults?query={searchTerms}"},
    {"rfc", "IETF Datatracker", "Docs", "datatracker.ietf.org",
     "/doc/search/?name={searchTerms}&rfcs=on"},
    {"ddg", "DuckDuckGo", "Search", "duckduckgo.com", "/?q={searchTerms}"},
    {"sp", "Startpage", "Search", "www.startpage.com",
     "/sp/search?query={searchTerms}"},
    {"brave", "Brave Search", "Search", "search.brave.com",
     "/search?q={searchTerms}"},
    {"kagi", "Kagi", "Search", "kagi.com", "/search?q={searchTerms}"},
    {"pkg", "pkg.go.dev", "Packages", "pkg.go.dev", "/search?q={searchTerms}"},
    {"man", "Linux man pages", "Docs", "man.archlinux.org",
     "/search?q={searchTerms}"},
    {"g", "Google", "Search", "www.google.com", "/search?q={searchTerms}"},
    {"b", "Bing", "Search", "www.bing.com", "/search?q={searchTerms}"},
    {"amz", "Amazon", "Shopping", "www.amazon.com", "/s?k={searchTerms}"},
    {"rd", "Reddit", "Community", "www.reddit.com", "/search/?q={searchTerms}"},
};

constexpr char ToLowerAsciiChar(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

constexpr bool IsAsciiWhitespace(char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' ||
         c == '\f';
}

constexpr bool IsAsciiDigit(char c) {
  return c >= '0' && c <= '9';
}

constexpr bool IsAsciiHex(char c) {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
         (c >= 'A' && c <= 'F');
}

constexpr bool IsAsciiAlnum(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
         (c >= '0' && c <= '9');
}

constexpr bool IsRfc3986Unreserved(unsigned char c) {
  return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
         (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~';
}

std::string_view TrimAsciiWhitespace(std::string_view s) {
  size_t begin = 0u;
  while (begin < s.size() && IsAsciiWhitespace(s[begin])) {
    ++begin;
  }
  size_t end = s.size();
  while (end > begin && IsAsciiWhitespace(s[end - 1u])) {
    --end;
  }
  return s.substr(begin, end - begin);
}

std::string ToLowerAscii(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    out.push_back(ToLowerAsciiChar(c));
  }
  return out;
}

// Truncates UTF-8 string to <= max_bytes without splitting a multi-byte
// code point.
std::string TruncateUtf8Safe(std::string_view s, size_t max_bytes) {
  if (s.size() <= max_bytes) {
    return std::string(s);
  }
  size_t len = max_bytes;
  while (len > 0u &&
         (static_cast<unsigned char>(s[len]) & 0xC0u) == 0x80u) {
    --len;
  }
  return std::string(s.substr(0u, len));
}

// Cleans display text (name or category): strips ASCII control characters,
// collapses whitespace, trims edges, and caps UTF-8 byte length.
std::string SanitizeDisplayText(std::string_view raw, size_t max_bytes) {
  std::string cleaned;
  cleaned.reserve(std::min(raw.size(), max_bytes));
  bool prev_space = true;
  for (unsigned char c : raw) {
    if (c == '\0') {
      continue;
    }
    if (c < 0x20u || c == 0x7Fu) {
      if (IsAsciiWhitespace(static_cast<char>(c)) && !prev_space) {
        cleaned.push_back(' ');
        prev_space = true;
      }
      continue;
    }
    if (c == ' ') {
      if (!prev_space) {
        cleaned.push_back(' ');
        prev_space = true;
      }
      continue;
    }
    cleaned.push_back(static_cast<char>(c));
    prev_space = false;
  }
  std::string out = TruncateUtf8Safe(cleaned, max_bytes);
  while (!out.empty() && out.back() == ' ') {
    out.pop_back();
  }
  return out;
}

std::string SanitizeQueryText(std::string_view raw) {
  std::string cleaned;
  cleaned.reserve(std::min(raw.size(), kMaxBangQueryLength));
  for (unsigned char c : raw) {
    if (c == '\0') {
      continue;
    }
    if (c < 0x20u || c == 0x7Fu) {
      if (IsAsciiWhitespace(static_cast<char>(c))) {
        cleaned.push_back(' ');
      }
      continue;
    }
    cleaned.push_back(static_cast<char>(c));
  }
  const std::string_view trimmed = TrimAsciiWhitespace(cleaned);
  std::string out = TruncateUtf8Safe(trimmed, kMaxBangQueryLength);
  while (!out.empty() && IsAsciiWhitespace(out.back())) {
    out.pop_back();
  }
  return out;
}

SearchBang MaterializeCuratedBang(const CuratedBangSpec& spec) {
  SearchBang bang;
  bang.trigger = spec.trigger;
  bang.name = spec.name;
  bang.category = spec.category;
  bang.host = spec.host;
  bang.url_template.reserve(kHttpsSchemePrefix.size() + bang.host.size() +
                            std::string_view(spec.path_and_query).size());
  bang.url_template.append(kHttpsSchemePrefix);
  bang.url_template.append(spec.host);
  bang.url_template.append(spec.path_and_query);
  bang.is_custom = false;
  return bang;
}

// --- IPv4 / IPv6 & Host Security Validation -------------------------------

bool IsPrivateOrSpecialIpv4(uint32_t ip) {
  const uint32_t a = (ip >> 24) & 0xFFu;
  const uint32_t b = (ip >> 16) & 0xFFu;
  const uint32_t c = (ip >> 8) & 0xFFu;

  if (a == 0u) {
    return true;  // 0.0.0.0/8 ("this network")
  }
  if (a == 10u) {
    return true;  // 10.0.0.0/8 (RFC 1918)
  }
  if (a == 100u && b >= 64u && b <= 127u) {
    return true;  // 100.64.0.0/10 (RFC 6598 CGNAT)
  }
  if (a == 127u) {
    return true;  // 127.0.0.0/8 (loopback)
  }
  if (a == 169u && b == 254u) {
    return true;  // 169.254.0.0/16 (link-local / metadata)
  }
  if (a == 172u && b >= 16u && b <= 31u) {
    return true;  // 172.16.0.0/12 (RFC 1918)
  }
  if (a == 192u && b == 0u && c == 0u) {
    return true;  // 192.0.0.0/24 (IETF protocol assignments)
  }
  if (a == 192u && b == 168u) {
    return true;  // 192.168.0.0/16 (RFC 1918)
  }
  if (a == 198u && (b == 18u || b == 19u)) {
    return true;  // 198.18.0.0/15 (benchmarking)
  }
  if (a >= 224u) {
    return true;  // 224.0.0.0/4 multicast, 240.0.0.0/4 reserved, broadcast
  }
  return false;
}

bool ParseStrictDottedIpv4(std::string_view s, uint32_t* out_ip) {
  size_t pos = 0u;
  uint32_t ip = 0u;
  for (int part = 0; part < 4; ++part) {
    if (pos >= s.size()) {
      return false;
    }
    const size_t start = pos;
    while (pos < s.size() && s[pos] != '.') {
      if (!IsAsciiDigit(s[pos])) {
        return false;
      }
      ++pos;
    }
    const size_t len = pos - start;
    if (len == 0u || len > 3u) {
      return false;
    }
    if (len > 1u && s[start] == '0') {
      return false;  // Disallow octal-looking leading zeros.
    }
    uint32_t octet = 0u;
    for (size_t i = start; i < pos; ++i) {
      octet = octet * 10u + static_cast<uint32_t>(s[i] - '0');
    }
    if (octet > 255u) {
      return false;
    }
    ip = (ip << 8) | octet;
    if (part < 3) {
      if (pos >= s.size() || s[pos] != '.') {
        return false;
      }
      ++pos;
    }
  }
  if (pos != s.size()) {
    return false;
  }
  *out_ip = ip;
  return true;
}

bool ParseWhatwgIpv4Part(std::string_view part,
                         uint64_t* out_val,
                         bool* out_non_canonical) {
  if (part.empty()) {
    return false;
  }
  int base = 10;
  size_t idx = 0u;
  if (part.size() >= 2u && part[0] == '0' &&
      (part[1] == 'x' || part[1] == 'X')) {
    base = 16;
    idx = 2u;
    *out_non_canonical = true;
    if (idx == part.size()) {
      *out_val = 0u;
      return true;
    }
  } else if (part.size() >= 2u && part[0] == '0') {
    base = 8;
    idx = 1u;
    *out_non_canonical = true;
  }

  uint64_t val = 0u;
  for (; idx < part.size(); ++idx) {
    const char c = part[idx];
    int digit = -1;
    if (c >= '0' && c <= '9') {
      digit = c - '0';
    } else if (base == 16 && c >= 'a' && c <= 'f') {
      digit = 10 + (c - 'a');
    } else if (base == 16 && c >= 'A' && c <= 'F') {
      digit = 10 + (c - 'A');
    }
    if (digit < 0 || digit >= base) {
      return false;
    }
    val = val * static_cast<uint64_t>(base) + static_cast<uint64_t>(digit);
    if (val > 0xFFFFFFFFULL) {
      return false;
    }
  }
  *out_val = val;
  return true;
}

bool LooksLikeNumericIpv4Label(std::string_view label) {
  if (label.empty()) {
    return false;
  }
  if (label.size() >= 2u && label[0] == '0' &&
      (label[1] == 'x' || label[1] == 'X')) {
    for (size_t i = 2u; i < label.size(); ++i) {
      if (!IsAsciiHex(label[i])) {
        return false;
      }
    }
    return true;
  }
  for (char c : label) {
    if (!IsAsciiDigit(c)) {
      return false;
    }
  }
  return true;
}

enum class Ipv4CheckResult {
  kNotIpv4 = 0,
  kValidPublicIpv4,
  kPrivateOrNonCanonicalIpv4,
  kInvalidNumericHost,
};

Ipv4CheckResult InspectIpv4Candidate(std::string_view host) {
  // Split into dot-separated labels.
  std::vector<std::string_view> parts;
  size_t pos = 0u;
  while (pos <= host.size()) {
    const size_t dot = host.find('.', pos);
    if (dot == std::string_view::npos) {
      parts.push_back(host.substr(pos));
      break;
    }
    parts.push_back(host.substr(pos, dot - pos));
    pos = dot + 1u;
  }
  if (parts.empty()) {
    return Ipv4CheckResult::kInvalidNumericHost;
  }
  // Ignore one trailing dot if present when testing numeric TLD.
  if (parts.size() > 1u && parts.back().empty()) {
    parts.pop_back();
  }
  if (parts.empty() || !LooksLikeNumericIpv4Label(parts.back())) {
    return Ipv4CheckResult::kNotIpv4;
  }
  if (parts.size() > 4u) {
    return Ipv4CheckResult::kInvalidNumericHost;
  }

  bool non_canonical = (parts.size() != 4u) || host.ends_with('.');
  std::array<uint64_t, 4> nums = {0u, 0u, 0u, 0u};
  for (size_t i = 0u; i < parts.size(); ++i) {
    if (!ParseWhatwgIpv4Part(parts[i], &nums[i], &non_canonical)) {
      return Ipv4CheckResult::kInvalidNumericHost;
    }
  }
  for (size_t i = 0u; i + 1u < parts.size(); ++i) {
    if (nums[i] > 255u) {
      return Ipv4CheckResult::kInvalidNumericHost;
    }
  }
  const uint64_t max_last =
      1ULL << (8u * (5u - static_cast<unsigned>(parts.size())));
  if (nums[parts.size() - 1u] >= max_last) {
    return Ipv4CheckResult::kInvalidNumericHost;
  }

  uint32_t ip = static_cast<uint32_t>(nums[parts.size() - 1u]);
  for (size_t i = 0u; i + 1u < parts.size(); ++i) {
    ip |= static_cast<uint32_t>(nums[i]) << (24u - 8u * i);
  }
  if (IsPrivateOrSpecialIpv4(ip)) {
    return Ipv4CheckResult::kPrivateOrNonCanonicalIpv4;
  }
  if (non_canonical) {
    // Reject ambiguous integer/octal/hex/shorthand IPv4 forms outright.
    return Ipv4CheckResult::kInvalidNumericHost;
  }
  return Ipv4CheckResult::kValidPublicIpv4;
}

bool ParseIpv6Bytes(std::string_view text, std::array<uint8_t, 16>* out) {
  if (text.empty() || text.size() > 45u) {
    return false;
  }
  // Reject zone IDs (%) or invalid characters up front.
  for (char c : text) {
    if (!IsAsciiHex(c) && c != ':' && c != '.') {
      return false;
    }
  }

  std::array<uint16_t, 8> head = {};
  std::array<uint16_t, 8> tail = {};
  size_t head_count = 0u;
  size_t tail_count = 0u;
  bool seen_compress = false;

  size_t pos = 0u;
  if (text.starts_with("::")) {
    seen_compress = true;
    pos = 2u;
    if (pos == text.size()) {
      out->fill(0u);
      return true;
    }
  } else if (text[0] == ':') {
    return false;
  }

  while (pos < text.size()) {
    const size_t colon = text.find(':', pos);
    const std::string_view token =
        (colon == std::string_view::npos)
            ? text.substr(pos)
            : text.substr(pos, colon - pos);

    if (token.empty()) {
      return false;
    }

    // Embedded IPv4 dotted-quad suffix is only legal at the very end.
    if (token.find('.') != std::string_view::npos) {
      if (colon != std::string_view::npos) {
        return false;
      }
      uint32_t ipv4 = 0u;
      if (!ParseStrictDottedIpv4(token, &ipv4)) {
        return false;
      }
      const uint16_t hi = static_cast<uint16_t>((ipv4 >> 16) & 0xFFFFu);
      const uint16_t lo = static_cast<uint16_t>(ipv4 & 0xFFFFu);
      if (seen_compress) {
        if (tail_count + 2u > 8u) {
          return false;
        }
        tail[tail_count++] = hi;
        tail[tail_count++] = lo;
      } else {
        if (head_count + 2u > 8u) {
          return false;
        }
        head[head_count++] = hi;
        head[head_count++] = lo;
      }
      pos = text.size();
      break;
    }

    if (token.size() > 4u) {
      return false;
    }
    uint16_t val = 0u;
    for (char c : token) {
      if (!IsAsciiHex(c)) {
        return false;
      }
      int d = 0;
      if (c >= '0' && c <= '9') {
        d = c - '0';
      } else if (c >= 'a' && c <= 'f') {
        d = 10 + (c - 'a');
      } else {
        d = 10 + (c - 'A');
      }
      val = static_cast<uint16_t>((val << 4) | d);
    }

    if (seen_compress) {
      if (tail_count >= 8u) {
        return false;
      }
      tail[tail_count++] = val;
    } else {
      if (head_count >= 8u) {
        return false;
      }
      head[head_count++] = val;
    }

    if (colon == std::string_view::npos) {
      pos = text.size();
      break;
    }
    pos = colon + 1u;
    if (pos == text.size()) {
      return false;  // Trailing single ':' is illegal.
    }
    if (text[pos] == ':') {
      if (seen_compress) {
        return false;  // Second '::' is illegal.
      }
      seen_compress = true;
      ++pos;
      if (pos == text.size()) {
        break;  // Legal trailing '::'.
      }
      if (text[pos] == ':') {
        return false;  // ':::' is illegal.
      }
    }
  }

  if (seen_compress) {
    if (head_count + tail_count >= 8u) {
      return false;  // '::' must compress at least one 16-bit group.
    }
  } else if (head_count != 8u) {
    return false;
  }

  std::array<uint16_t, 8> groups = {};
  for (size_t i = 0u; i < head_count; ++i) {
    groups[i] = head[i];
  }
  const size_t tail_start = 8u - tail_count;
  for (size_t i = 0u; i < tail_count; ++i) {
    groups[tail_start + i] = tail[i];
  }
  for (size_t i = 0u; i < 8u; ++i) {
    (*out)[i * 2u] = static_cast<uint8_t>((groups[i] >> 8) & 0xFFu);
    (*out)[i * 2u + 1u] = static_cast<uint8_t>(groups[i] & 0xFFu);
  }
  return true;
}

bool IsGlobalUnicastIpv6(const std::array<uint8_t, 16>& bytes) {
  // RFC 4291 Global Unicast range is 2000::/3 (top 3 bits == 001).
  // Automatically excludes :: (unspecified), ::1 (loopback), ::ffff:0:0/96
  // (IPv4-mapped), fe80::/10 (link-local), fc00::/7 (ULA private), ff00::/8
  // (multicast), 64:ff9b::/96 (NAT64), etc.
  if ((bytes[0] & 0xE0u) != 0x20u) {
    return false;
  }
  // Exclude special-use IANA 2001:: prefixes:
  //   - Teredo tunneling 2001::/32 (RFC 4380; can embed private/loopback IPv4)
  //   - Benchmarking 2001:2::/48 (RFC 5180)
  //   - ORCHID 2001:10::/28 (RFC 4843) & ORCHIDv2 2001:20::/28 (RFC 7343)
  //   - Documentation 2001:db8::/32 (RFC 3849)
  if (bytes[0] == 0x20u && bytes[1] == 0x01u) {
    if (bytes[2] == 0x00u && bytes[3] == 0x00u) {
      return false;  // 2001::/32 Teredo
    }
    if (bytes[2] == 0x00u && bytes[3] == 0x02u && bytes[4] == 0x00u &&
        bytes[5] == 0x00u) {
      return false;  // 2001:2::/48 Benchmarking
    }
    if (bytes[2] == 0x00u &&
        ((bytes[3] & 0xF0u) == 0x10u || (bytes[3] & 0xF0u) == 0x20u)) {
      return false;  // 2001:10::/28 ORCHID & 2001:20::/28 ORCHIDv2
    }
    if (bytes[2] == 0x0Du && bytes[3] == 0xB8u) {
      return false;  // 2001:db8::/32 Documentation
    }
  }
  // Exclude 6to4 (2002::/16) addresses wrapping private/loopback/special IPv4.
  if (bytes[0] == 0x20u && bytes[1] == 0x02u) {
    const uint32_t embedded_v4 =
        (static_cast<uint32_t>(bytes[2]) << 24) |
        (static_cast<uint32_t>(bytes[3]) << 16) |
        (static_cast<uint32_t>(bytes[4]) << 8) |
        static_cast<uint32_t>(bytes[5]);
    if (IsPrivateOrSpecialIpv4(embedded_v4)) {
      return false;
    }
  }
  return true;
}

bool ValidatePortString(std::string_view port_str) {
  if (port_str.empty() || port_str.size() > 5u) {
    return false;
  }
  uint32_t port = 0u;
  for (char c : port_str) {
    if (!IsAsciiDigit(c)) {
      return false;
    }
    port = port * 10u + static_cast<uint32_t>(c - '0');
  }
  return port >= 1u && port <= 65535u;
}

bool ValidateDomainLabels(std::string_view host) {
  if (host.empty() || host.size() > kMaxHostLength) {
    return false;
  }
  if (host.front() == '.' || host.back() == '.') {
    return false;
  }
  size_t label_count = 0u;
  size_t pos = 0u;
  while (pos < host.size()) {
    const size_t dot = host.find('.', pos);
    const std::string_view label =
        (dot == std::string_view::npos)
            ? host.substr(pos)
            : host.substr(pos, dot - pos);
    if (label.empty() || label.size() > kMaxLabelLength) {
      return false;
    }
    if (label.front() == '-' || label.back() == '-') {
      return false;
    }
    for (char c : label) {
      if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) {
        return false;
      }
    }
    ++label_count;
    if (dot == std::string_view::npos) {
      break;
    }
    pos = dot + 1u;
  }
  // Require at least two labels (reject bare single-label intranet hostnames).
  return label_count >= 2u;
}

bool IsLocalOrInternalHostname(std::string_view lower_host) {
  std::string_view trimmed = lower_host;
  if (!trimmed.empty() && trimmed.back() == '.') {
    trimmed.remove_suffix(1u);
  }
  if (trimmed == "localhost" || trimmed.ends_with(".localhost") ||
      trimmed.ends_with(".local") || trimmed.ends_with(".internal")) {
    return true;
  }
  return false;
}

// --- Canonical JSON encoder & bounded zero-dep JSON reader ----------------

void AppendJsonString(std::string_view s, std::string* out) {
  out->push_back('"');
  for (unsigned char c : s) {
    switch (c) {
      case '"':
        out->append("\\\"");
        break;
      case '\\':
        out->append("\\\\");
        break;
      case '\b':
        out->append("\\b");
        break;
      case '\f':
        out->append("\\f");
        break;
      case '\n':
        out->append("\\n");
        break;
      case '\r':
        out->append("\\r");
        break;
      case '\t':
        out->append("\\t");
        break;
      default:
        if (c < 0x20u) {
          char esc[7];
          std::snprintf(esc, sizeof(esc), "\\u%04x", static_cast<unsigned>(c));
          out->append(esc);
        } else {
          out->push_back(static_cast<char>(c));
        }
        break;
    }
  }
  out->push_back('"');
}

struct JsonValue {
  enum class Type { kNull, kBool, kInt, kUint, kString, kArray, kObject };
  Type type = Type::kNull;
  bool bool_val = false;
  int64_t int_val = 0;
  uint64_t uint_val = 0u;
  std::string str_val;
  std::vector<JsonValue> array_val;
  std::map<std::string, JsonValue> obj_val;

  const JsonValue* Find(std::string_view key) const {
    if (type != Type::kObject) {
      return nullptr;
    }
    const auto it = obj_val.find(std::string(key));
    return it == obj_val.end() ? nullptr : &it->second;
  }

  std::optional<uint64_t> AsUint64() const {
    if (type == Type::kUint) {
      return uint_val;
    }
    if (type == Type::kInt && int_val >= 0) {
      return static_cast<uint64_t>(int_val);
    }
    return std::nullopt;
  }
};

class JsonReader {
 public:
  explicit JsonReader(std::string_view input) : input_(input) {}

  bool ParseDocument(JsonValue* out) {
    SkipWs();
    if (!ParseValue(out, 0u)) {
      return false;
    }
    SkipWs();
    return pos_ == input_.size();
  }

 private:
  void SkipWs() {
    while (pos_ < input_.size()) {
      const char c = input_[pos_];
      if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
        ++pos_;
      } else {
        break;
      }
    }
  }

  bool ParseValue(JsonValue* out, size_t depth) {
    if (depth > kMaxJsonDepth || pos_ >= input_.size()) {
      return false;
    }
    const char c = input_[pos_];
    if (c == '{') {
      return ParseObject(out, depth + 1u);
    }
    if (c == '[') {
      return ParseArray(out, depth + 1u);
    }
    if (c == '"') {
      out->type = JsonValue::Type::kString;
      return ParseString(&out->str_val);
    }
    if (c == 't') {
      if (input_.substr(pos_, 4u) != "true") {
        return false;
      }
      pos_ += 4u;
      out->type = JsonValue::Type::kBool;
      out->bool_val = true;
      return true;
    }
    if (c == 'f') {
      if (input_.substr(pos_, 5u) != "false") {
        return false;
      }
      pos_ += 5u;
      out->type = JsonValue::Type::kBool;
      out->bool_val = false;
      return true;
    }
    if (c == 'n') {
      if (input_.substr(pos_, 4u) != "null") {
        return false;
      }
      pos_ += 4u;
      out->type = JsonValue::Type::kNull;
      return true;
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
      return ParseNumber(out);
    }
    return false;
  }

  static void AppendUtf8(uint32_t cp, std::string* out) {
    if (cp <= 0x7Fu) {
      out->push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFu) {
      out->push_back(static_cast<char>(0xC0u | ((cp >> 6) & 0x1Fu)));
      out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
      out->push_back(static_cast<char>(0xE0u | ((cp >> 12) & 0x0Fu)));
      out->push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
      out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0x10FFFFu) {
      out->push_back(static_cast<char>(0xF0u | ((cp >> 18) & 0x07u)));
      out->push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
      out->push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
      out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
  }

  bool ParseHex4(uint16_t* out) {
    if (pos_ + 4u > input_.size()) {
      return false;
    }
    uint16_t val = 0u;
    for (size_t i = 0u; i < 4u; ++i) {
      const char c = input_[pos_++];
      int d = -1;
      if (c >= '0' && c <= '9') {
        d = c - '0';
      } else if (c >= 'a' && c <= 'f') {
        d = c - 'a' + 10;
      } else if (c >= 'A' && c <= 'F') {
        d = c - 'A' + 10;
      }
      if (d < 0) {
        return false;
      }
      val = static_cast<uint16_t>((val << 4) | d);
    }
    *out = val;
    return true;
  }

  bool ParseString(std::string* out) {
    if (pos_ >= input_.size() || input_[pos_] != '"') {
      return false;
    }
    ++pos_;
    out->clear();
    while (pos_ < input_.size()) {
      const unsigned char c = static_cast<unsigned char>(input_[pos_++]);
      if (c == '"') {
        return true;
      }
      if (c < 0x20u) {
        return false;
      }
      if (c != '\\') {
        out->push_back(static_cast<char>(c));
        continue;
      }
      if (pos_ >= input_.size()) {
        return false;
      }
      const char esc = input_[pos_++];
      switch (esc) {
        case '"':
        case '\\':
        case '/':
          out->push_back(esc);
          break;
        case 'b':
          out->push_back('\b');
          break;
        case 'f':
          out->push_back('\f');
          break;
        case 'n':
          out->push_back('\n');
          break;
        case 'r':
          out->push_back('\r');
          break;
        case 't':
          out->push_back('\t');
          break;
        case 'u': {
          uint16_t unit1 = 0u;
          if (!ParseHex4(&unit1)) {
            return false;
          }
          if (unit1 >= 0xD800u && unit1 <= 0xDBFFu) {
            if (pos_ + 2u > input_.size() || input_[pos_] != '\\' ||
                input_[pos_ + 1u] != 'u') {
              return false;
            }
            pos_ += 2u;
            uint16_t unit2 = 0u;
            if (!ParseHex4(&unit2) || unit2 < 0xDC00u || unit2 > 0xDFFFu) {
              return false;
            }
            const uint32_t cp =
                0x10000u +
                ((static_cast<uint32_t>(unit1 - 0xD800u) << 10) |
                 static_cast<uint32_t>(unit2 - 0xDC00u));
            AppendUtf8(cp, out);
          } else if (unit1 >= 0xDC00u && unit1 <= 0xDFFFu) {
            return false;
          } else {
            AppendUtf8(static_cast<uint32_t>(unit1), out);
          }
          break;
        }
        default:
          return false;
      }
    }
    return false;
  }

  bool ParseNumber(JsonValue* out) {
    const size_t start = pos_;
    bool negative = false;
    if (input_[pos_] == '-') {
      negative = true;
      ++pos_;
    }
    if (pos_ >= input_.size()) {
      return false;
    }
    if (input_[pos_] == '0') {
      ++pos_;
    } else if (input_[pos_] >= '1' && input_[pos_] <= '9') {
      while (pos_ < input_.size() && IsAsciiDigit(input_[pos_])) {
        ++pos_;
      }
    } else {
      return false;
    }
    bool is_float = false;
    if (pos_ < input_.size() && input_[pos_] == '.') {
      is_float = true;
      ++pos_;
      if (pos_ >= input_.size() || !IsAsciiDigit(input_[pos_])) {
        return false;
      }
      while (pos_ < input_.size() && IsAsciiDigit(input_[pos_])) {
        ++pos_;
      }
    }
    if (pos_ < input_.size() && (input_[pos_] == 'e' || input_[pos_] == 'E')) {
      is_float = true;
      ++pos_;
      if (pos_ < input_.size() &&
          (input_[pos_] == '+' || input_[pos_] == '-')) {
        ++pos_;
      }
      if (pos_ >= input_.size() || !IsAsciiDigit(input_[pos_])) {
        return false;
      }
      while (pos_ < input_.size() && IsAsciiDigit(input_[pos_])) {
        ++pos_;
      }
    }
    if (is_float) {
      out->type = JsonValue::Type::kNull;
      return true;
    }
    const std::string_view num = input_.substr(start, pos_ - start);
    if (negative) {
      int64_t val = 0;
      const auto res =
          std::from_chars(num.data(), num.data() + num.size(), val);
      if (res.ec != std::errc{} || res.ptr != num.data() + num.size()) {
        return false;
      }
      out->type = JsonValue::Type::kInt;
      out->int_val = val;
      return true;
    }
    uint64_t val = 0u;
    const auto res = std::from_chars(num.data(), num.data() + num.size(), val);
    if (res.ec != std::errc{} || res.ptr != num.data() + num.size()) {
      return false;
    }
    out->type = JsonValue::Type::kUint;
    out->uint_val = val;
    return true;
  }

  bool ParseArray(JsonValue* out, size_t depth) {
    ++pos_;
    out->type = JsonValue::Type::kArray;
    out->array_val.clear();
    SkipWs();
    if (pos_ < input_.size() && input_[pos_] == ']') {
      ++pos_;
      return true;
    }
    while (pos_ < input_.size()) {
      JsonValue elem;
      if (!ParseValue(&elem, depth)) {
        return false;
      }
      out->array_val.push_back(std::move(elem));
      SkipWs();
      if (pos_ >= input_.size()) {
        return false;
      }
      if (input_[pos_] == ']') {
        ++pos_;
        return true;
      }
      if (input_[pos_] != ',') {
        return false;
      }
      ++pos_;
      SkipWs();
    }
    return false;
  }

  bool ParseObject(JsonValue* out, size_t depth) {
    ++pos_;
    out->type = JsonValue::Type::kObject;
    out->obj_val.clear();
    SkipWs();
    if (pos_ < input_.size() && input_[pos_] == '}') {
      ++pos_;
      return true;
    }
    while (pos_ < input_.size()) {
      if (input_[pos_] != '"') {
        return false;
      }
      std::string key;
      if (!ParseString(&key)) {
        return false;
      }
      SkipWs();
      if (pos_ >= input_.size() || input_[pos_] != ':') {
        return false;
      }
      ++pos_;
      SkipWs();
      JsonValue val;
      if (!ParseValue(&val, depth)) {
        return false;
      }
      out->obj_val[std::move(key)] = std::move(val);
      SkipWs();
      if (pos_ >= input_.size()) {
        return false;
      }
      if (input_[pos_] == '}') {
        ++pos_;
        return true;
      }
      if (input_[pos_] != ',') {
        return false;
      }
      ++pos_;
      SkipWs();
    }
    return false;
  }

  std::string_view input_;
  size_t pos_ = 0u;
};

bool ReadStringField(const JsonValue& obj,
                     std::string_view key,
                     std::string* out) {
  const JsonValue* v = obj.Find(key);
  if (!v || v->type != JsonValue::Type::kString) {
    return false;
  }
  *out = v->str_val;
  return true;
}

// --- Filesystem helpers (UTF-8 paths, symlink guard, atomic replace) ------

std::filesystem::path Utf8ToPath(std::string_view utf8) {
  return std::filesystem::path(
      std::u8string_view(reinterpret_cast<const char8_t*>(utf8.data()),
                         utf8.size()));
}

std::string PathToUtf8(const std::filesystem::path& path) {
  const std::u8string u8 = path.u8string();
  return std::string(reinterpret_cast<const char*>(u8.data()), u8.size());
}

uint64_t NextTempCounter() {
  static std::atomic<uint64_t> counter{0u};
  return counter.fetch_add(1u, std::memory_order_relaxed);
}

bool IsSymlinkPath(const std::filesystem::path& path) {
  std::error_code ec;
  const auto status = std::filesystem::symlink_status(path, ec);
  if (ec) {
    return false;
  }
  return std::filesystem::is_symlink(status);
}

bool WriteAtomically(const std::filesystem::path& target,
                     std::string_view data) {
  if (IsSymlinkPath(target)) {
    return false;
  }
  std::error_code ec;
  const std::filesystem::path parent = target.parent_path();
  if (!parent.empty()) {
    std::filesystem::create_directories(parent, ec);
    if (ec) {
      return false;
    }
  }

#if defined(_WIN32)
  const unsigned long pid = GetCurrentProcessId();
  const std::filesystem::path tmp =
      target.parent_path() /
      (target.filename().native() + L".tmp." + std::to_wstring(pid) + L"." +
       std::to_wstring(NextTempCounter()));

  HANDLE handle = CreateFileW(
      tmp.c_str(), GENERIC_WRITE, 0u, nullptr, CREATE_NEW,
      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (handle == INVALID_HANDLE_VALUE) {
    return false;
  }

  bool ok = true;
  size_t offset = 0u;
  while (offset < data.size()) {
    const size_t remaining = data.size() - offset;
    const DWORD chunk = static_cast<DWORD>(
        std::min<size_t>(remaining, 1024u * 1024u));
    DWORD written = 0u;
    if (!WriteFile(handle, data.data() + offset, chunk, &written, nullptr) ||
        written == 0u) {
      ok = false;
      break;
    }
    offset += static_cast<size_t>(written);
  }
  if (ok && !FlushFileBuffers(handle)) {
    ok = false;
  }
  CloseHandle(handle);

  if (!ok) {
    DeleteFileW(tmp.c_str());
    return false;
  }

  const BOOL moved = MoveFileExW(
      tmp.c_str(), target.c_str(),
      MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
  if (!moved) {
    DeleteFileW(tmp.c_str());
    return false;
  }
  return true;
#else
  const unsigned long pid = static_cast<unsigned long>(getpid());
  const std::filesystem::path tmp =
      target.parent_path() /
      (target.filename().native() + ".tmp." + std::to_string(pid) + "." +
       std::to_string(NextTempCounter()));

  const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW,
                        0600);
  if (fd < 0) {
    return false;
  }
  bool ok = true;
  size_t offset = 0u;
  while (offset < data.size()) {
    const ssize_t n =
        ::write(fd, data.data() + offset, data.size() - offset);
    if (n <= 0) {
      ok = false;
      break;
    }
    offset += static_cast<size_t>(n);
  }
  if (ok && ::fsync(fd) != 0) {
    ok = false;
  }
  if (::close(fd) != 0) {
    ok = false;
  }
  if (!ok) {
    std::filesystem::remove(tmp, ec);
    return false;
  }
  std::filesystem::rename(tmp, target, ec);
  if (ec) {
    std::filesystem::remove(tmp, ec);
    return false;
  }
  return true;
#endif
}

bool QuarantineCorruptFile(const std::filesystem::path& source,
                           std::string* out_backup_path) {
  if (IsSymlinkPath(source)) {
    return false;
  }
  const std::filesystem::path backup =
      source.parent_path() /
      (source.filename().native() +
#if defined(_WIN32)
       L".corrupt.bak");
#else
       ".corrupt.bak");
#endif
  if (IsSymlinkPath(backup)) {
    return false;
  }
  std::error_code ec;
  std::filesystem::copy_file(
      source, backup, std::filesystem::copy_options::overwrite_existing, ec);
  if (ec) {
    return false;
  }
  if (out_backup_path) {
    *out_backup_path = PathToUtf8(backup);
  }
  return true;
}

// Single-pass template expansion replacing {searchTerms} and %s with the
// pre-encoded query string. Never recursively re-expands placeholders inside
// user queries.
std::optional<std::string> ExpandValidatedTemplate(
    std::string_view validated_template,
    std::string_view encoded_query) {
  std::string out;
  out.reserve(std::min(kMaxExpandedUrlLength,
                       validated_template.size() + encoded_query.size()));
  bool replaced = false;
  size_t pos = 0u;
  while (pos < validated_template.size()) {
    if (validated_template.substr(pos).starts_with(kSearchTermsToken)) {
      if (out.size() + encoded_query.size() > kMaxExpandedUrlLength) {
        return std::nullopt;
      }
      out.append(encoded_query);
      pos += kSearchTermsToken.size();
      replaced = true;
      continue;
    }
    if (validated_template.substr(pos).starts_with(kPercentSToken)) {
      if (out.size() + encoded_query.size() > kMaxExpandedUrlLength) {
        return std::nullopt;
      }
      out.append(encoded_query);
      pos += kPercentSToken.size();
      replaced = true;
      continue;
    }
    if (out.size() + 1u > kMaxExpandedUrlLength) {
      return std::nullopt;
    }
    out.push_back(validated_template[pos++]);
  }
  if (!replaced || !out.starts_with(kHttpsSchemePrefix)) {
    return std::nullopt;
  }
  return out;
}

}  // namespace

SearchBang::SearchBang() = default;
SearchBang::SearchBang(const SearchBang&) = default;
SearchBang& SearchBang::operator=(const SearchBang&) = default;
SearchBang::SearchBang(SearchBang&&) noexcept = default;
SearchBang& SearchBang::operator=(SearchBang&&) noexcept = default;
SearchBang::~SearchBang() = default;

CustomBangStore::CustomBangStore() = default;
CustomBangStore::CustomBangStore(const CustomBangStore&) = default;
CustomBangStore& CustomBangStore::operator=(const CustomBangStore&) = default;
CustomBangStore::CustomBangStore(CustomBangStore&&) noexcept = default;
CustomBangStore& CustomBangStore::operator=(CustomBangStore&&) noexcept =
    default;
CustomBangStore::~CustomBangStore() = default;

std::string NormalizeBangTrigger(std::string_view raw_trigger) {
  std::string_view trimmed = TrimAsciiWhitespace(raw_trigger);
  if (!trimmed.empty() && trimmed.front() == '!') {
    trimmed.remove_prefix(1u);
    if (trimmed.empty() || trimmed.front() == '!' ||
        IsAsciiWhitespace(trimmed.front())) {
      return {};
    }
  }
  return ToLowerAscii(trimmed);
}

bool IsValidBangTrigger(std::string_view trigger) {
  const std::string normalized = NormalizeBangTrigger(trigger);
  if (normalized.empty() || normalized.size() > kMaxBangTriggerLength) {
    return false;
  }
  if (!IsAsciiAlnum(normalized.front())) {
    return false;
  }
  for (char c : normalized) {
    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ||
          c == '_')) {
      return false;
    }
  }
  return true;
}

BangTemplateValidation ValidateBangTemplate(std::string_view url_template) {
  BangTemplateValidation result;
  if (url_template.empty()) {
    result.error = BangTemplateError::kEmpty;
    return result;
  }
  if (url_template.size() > kMaxBangTemplateLength) {
    result.error = BangTemplateError::kTooLong;
    return result;
  }

  for (unsigned char c : url_template) {
    if (c <= 0x20u || c >= 0x7Fu) {
      result.error = BangTemplateError::kControlOrWhitespace;
      return result;
    }
  }

  if (url_template.size() <= kHttpsSchemePrefix.size() ||
      ToLowerAscii(url_template.substr(0u, kHttpsSchemePrefix.size())) !=
          kHttpsSchemePrefix) {
    result.error = BangTemplateError::kInvalidScheme;
    return result;
  }

  for (unsigned char c : url_template) {
    if (c == '\\' || c == '<' || c == '>' || c == '"' || c == '\'' ||
        c == '`') {
      result.error = BangTemplateError::kControlOrWhitespace;
      return result;
    }
  }

  const std::string_view after_scheme =
      url_template.substr(kHttpsSchemePrefix.size());
  const size_t auth_end = after_scheme.find_first_of("/?#");
  const std::string_view authority =
      (auth_end == std::string_view::npos)
          ? after_scheme
          : after_scheme.substr(0u, auth_end);
  const std::string_view remainder =
      (auth_end == std::string_view::npos) ? std::string_view()
                                           : after_scheme.substr(auth_end);

  if (authority.empty()) {
    result.error = BangTemplateError::kInvalidHost;
    return result;
  }
  if (authority.find('@') != std::string_view::npos) {
    result.error = BangTemplateError::kEmbeddedCredentials;
    return result;
  }
  if (authority.find('{') != std::string_view::npos ||
      authority.find('}') != std::string_view::npos ||
      authority.find('%') != std::string_view::npos) {
    result.error = BangTemplateError::kPlaceholderInHost;
    return result;
  }

  if (remainder.empty() ||
      (remainder.find(kSearchTermsToken) == std::string_view::npos &&
       remainder.find(kPercentSToken) == std::string_view::npos)) {
    result.error = BangTemplateError::kMissingPlaceholder;
    return result;
  }

  std::string canonical_host;
  std::string_view port_part;

  if (authority.front() == '[') {
    const size_t close = authority.find(']');
    if (close == std::string_view::npos || close <= 1u) {
      result.error = BangTemplateError::kInvalidHost;
      return result;
    }
    const std::string_view ipv6_inner = authority.substr(1u, close - 1u);
    const std::string_view after_bracket = authority.substr(close + 1u);
    if (!after_bracket.empty()) {
      if (after_bracket.front() != ':') {
        result.error = BangTemplateError::kInvalidHost;
        return result;
      }
      port_part = after_bracket.substr(1u);
      if (!ValidatePortString(port_part)) {
        result.error = BangTemplateError::kInvalidPort;
        return result;
      }
    }
    std::array<uint8_t, 16> bytes = {};
    if (!ParseIpv6Bytes(ipv6_inner, &bytes)) {
      result.error = BangTemplateError::kInvalidHost;
      return result;
    }
    if (!IsGlobalUnicastIpv6(bytes)) {
      result.error = BangTemplateError::kNonGlobalUnicastIpv6;
      return result;
    }
    canonical_host = "[" + ToLowerAscii(ipv6_inner) + "]";
  } else {
    if (authority.find(']') != std::string_view::npos) {
      result.error = BangTemplateError::kInvalidHost;
      return result;
    }
    std::string_view raw_host = authority;
    const size_t colon = authority.find(':');
    if (colon != std::string_view::npos) {
      if (authority.find(':', colon + 1u) != std::string_view::npos) {
        result.error = BangTemplateError::kInvalidHost;
        return result;
      }
      raw_host = authority.substr(0u, colon);
      port_part = authority.substr(colon + 1u);
      if (!ValidatePortString(port_part)) {
        result.error = BangTemplateError::kInvalidPort;
        return result;
      }
    }
    const std::string lower_host = ToLowerAscii(raw_host);
    if (lower_host.empty() || lower_host.size() > kMaxHostLength) {
      result.error = BangTemplateError::kInvalidHost;
      return result;
    }
    if (IsLocalOrInternalHostname(lower_host)) {
      result.error = BangTemplateError::kPrivateOrLoopbackHost;
      return result;
    }
    const Ipv4CheckResult v4 = InspectIpv4Candidate(lower_host);
    if (v4 == Ipv4CheckResult::kPrivateOrNonCanonicalIpv4) {
      result.error = BangTemplateError::kPrivateOrLoopbackHost;
      return result;
    }
    if (v4 == Ipv4CheckResult::kInvalidNumericHost) {
      result.error = BangTemplateError::kInvalidHost;
      return result;
    }
    if (v4 == Ipv4CheckResult::kNotIpv4 && !ValidateDomainLabels(lower_host)) {
      result.error = BangTemplateError::kInvalidHost;
      return result;
    }
    canonical_host = lower_host;
  }

  result.error = BangTemplateError::kOk;
  result.host = canonical_host;
  result.normalized_template.reserve(url_template.size());
  result.normalized_template.append(kHttpsSchemePrefix);
  result.normalized_template.append(canonical_host);
  if (!port_part.empty()) {
    result.normalized_template.push_back(':');
    result.normalized_template.append(port_part);
  }
  result.normalized_template.append(remainder);
  return result;
}

std::string PercentEncodeRfc3986(std::string_view text) {
  static constexpr char kHex[] = "0123456789ABCDEF";
  std::string out;
  out.reserve(text.size() + text.size() / 4u);
  for (unsigned char c : text) {
    if (IsRfc3986Unreserved(c)) {
      out.push_back(static_cast<char>(c));
    } else {
      out.push_back('%');
      out.push_back(kHex[(c >> 4) & 0x0Fu]);
      out.push_back(kHex[c & 0x0Fu]);
    }
  }
  return out;
}

ParsedBangInput ParseBangInput(std::string_view input) {
  ParsedBangInput parsed;
  // Trim leading ASCII whitespace only first so we can detect trailing spaces.
  size_t begin = 0u;
  while (begin < input.size() && IsAsciiWhitespace(input[begin])) {
    ++begin;
  }
  const std::string_view rest = input.substr(begin);
  if (rest.empty() || rest.front() != '!') {
    return parsed;
  }
  const std::string_view after_bang = rest.substr(1u);
  if (after_bang.empty()) {
    parsed.kind = BangInputKind::kPrefix;
    return parsed;
  }

  size_t ws_pos = 0u;
  while (ws_pos < after_bang.size() && !IsAsciiWhitespace(after_bang[ws_pos])) {
    ++ws_pos;
  }

  const std::string_view raw_trigger = after_bang.substr(0u, ws_pos);
  if (raw_trigger.empty() || raw_trigger.front() == '!') {
    // Reject whitespace right after '!' ("! hello") and doubled bangs
    // ("!!w", "!!w x") so a second leading '!' is never stripped.
    return parsed;
  }
  if (!IsValidBangTrigger(raw_trigger)) {
    return parsed;
  }
  const std::string trigger = NormalizeBangTrigger(raw_trigger);

  if (ws_pos == after_bang.size()) {
    parsed.kind = BangInputKind::kPrefix;
    parsed.trigger = trigger;
    return parsed;
  }

  const std::string query = SanitizeQueryText(after_bang.substr(ws_pos));
  if (query.empty()) {
    parsed.kind = BangInputKind::kPrefix;
    parsed.trigger = trigger;
    parsed.has_trailing_space = true;
    return parsed;
  }

  parsed.kind = BangInputKind::kQuery;
  parsed.trigger = trigger;
  parsed.query = query;
  return parsed;
}

std::vector<SearchBang> GetCuratedSearchBangs() {
  std::vector<SearchBang> out;
  out.reserve(std::size(kCuratedBangSpecs));
  for (const CuratedBangSpec& spec : kCuratedBangSpecs) {
    out.push_back(MaterializeCuratedBang(spec));
  }
  return out;
}

size_t GetCuratedSearchBangCount() {
  return std::size(kCuratedBangSpecs);
}

BangAddStatus CustomBangStore::AddOrUpdate(std::string_view trigger,
                                           std::string_view name,
                                           std::string_view url_template,
                                           std::string_view category) {
  if (!IsValidBangTrigger(trigger)) {
    return BangAddStatus::kInvalidTrigger;
  }
  const std::string norm_trigger = NormalizeBangTrigger(trigger);
  const std::string clean_name = SanitizeDisplayText(name, kMaxBangNameLength);
  if (clean_name.empty()) {
    return BangAddStatus::kInvalidName;
  }
  const BangTemplateValidation validation = ValidateBangTemplate(url_template);
  if (!validation.ok()) {
    return BangAddStatus::kInvalidTemplate;
  }
  std::string clean_category =
      SanitizeDisplayText(category, kMaxBangCategoryLength);
  if (clean_category.empty()) {
    clean_category = "Custom";
  }

  auto it = std::lower_bound(
      bangs_.begin(), bangs_.end(), norm_trigger,
      [](const SearchBang& b, const std::string& key) {
        return b.trigger < key;
      });
  if (it != bangs_.end() && it->trigger == norm_trigger) {
    it->name = clean_name;
    it->url_template = validation.normalized_template;
    it->host = validation.host;
    it->category = clean_category;
    it->is_custom = true;
    return BangAddStatus::kOk;
  }

  if (bangs_.size() >= kMaxCustomBangs) {
    return BangAddStatus::kCapacityExceeded;
  }

  SearchBang entry;
  entry.trigger = norm_trigger;
  entry.name = clean_name;
  entry.url_template = validation.normalized_template;
  entry.host = validation.host;
  entry.category = clean_category;
  entry.is_custom = true;
  bangs_.insert(it, std::move(entry));
  return BangAddStatus::kOk;
}

bool CustomBangStore::Remove(std::string_view trigger) {
  const std::string norm = NormalizeBangTrigger(trigger);
  auto it = std::lower_bound(
      bangs_.begin(), bangs_.end(), norm,
      [](const SearchBang& b, const std::string& key) {
        return b.trigger < key;
      });
  if (it == bangs_.end() || it->trigger != norm) {
    return false;
  }
  bangs_.erase(it);
  return true;
}

void CustomBangStore::Clear() {
  bangs_.clear();
}

std::optional<SearchBang> CustomBangStore::Find(
    std::string_view trigger) const {
  const std::string norm = NormalizeBangTrigger(trigger);
  if (norm.empty()) {
    return std::nullopt;
  }
  auto it = std::lower_bound(
      bangs_.begin(), bangs_.end(), norm,
      [](const SearchBang& b, const std::string& key) {
        return b.trigger < key;
      });
  if (it == bangs_.end() || it->trigger != norm) {
    return std::nullopt;
  }
  return *it;
}

std::optional<SearchBang> FindSearchBang(std::string_view trigger,
                                         const CustomBangStore* custom_store) {
  const std::string norm = NormalizeBangTrigger(trigger);
  if (norm.empty() || !IsValidBangTrigger(norm)) {
    return std::nullopt;
  }
  if (custom_store) {
    if (std::optional<SearchBang> custom = custom_store->Find(norm)) {
      return custom;
    }
  }
  for (const CuratedBangSpec& spec : kCuratedBangSpecs) {
    if (norm == spec.trigger) {
      return MaterializeCuratedBang(spec);
    }
  }
  return std::nullopt;
}

BangExpansionResult ExpandBangQuery(std::string_view trigger,
                                    std::string_view query,
                                    const CustomBangStore* custom_store) {
  BangExpansionResult result;
  const std::string clean_query = SanitizeQueryText(query);
  if (clean_query.empty()) {
    return result;
  }
  std::optional<SearchBang> bang = FindSearchBang(trigger, custom_store);
  if (!bang) {
    return result;
  }
  const BangTemplateValidation validation =
      ValidateBangTemplate(bang->url_template);
  if (!validation.ok()) {
    return result;
  }
  const std::string encoded = PercentEncodeRfc3986(clean_query);
  std::optional<std::string> expanded =
      ExpandValidatedTemplate(validation.normalized_template, encoded);
  if (!expanded) {
    return result;
  }
  result.ok = true;
  result.bang = std::move(*bang);
  result.query = clean_query;
  result.expanded_url = std::move(*expanded);
  return result;
}

BangExpansionResult ExpandBangInput(std::string_view input,
                                    const CustomBangStore* custom_store) {
  const ParsedBangInput parsed = ParseBangInput(input);
  if (parsed.kind != BangInputKind::kQuery) {
    return {};
  }
  return ExpandBangQuery(parsed.trigger, parsed.query, custom_store);
}

std::vector<SearchBang> MatchBangPrefix(std::string_view input,
                                        const CustomBangStore* custom_store,
                                        size_t max_results) {
  std::vector<SearchBang> matches;
  if (max_results == 0u) {
    return matches;
  }

  std::string prefix;
  bool exact_only = false;
  const std::string_view trimmed = TrimAsciiWhitespace(input);
  if (trimmed.empty()) {
    return matches;
  }
  if (trimmed.front() == '!') {
    const ParsedBangInput parsed = ParseBangInput(input);
    if (parsed.kind != BangInputKind::kPrefix) {
      return matches;
    }
    prefix = parsed.trigger;
    exact_only = parsed.has_trailing_space;
  } else {
    if (!IsValidBangTrigger(trimmed)) {
      return matches;
    }
    prefix = NormalizeBangTrigger(trimmed);
  }

  std::set<std::string> seen;
  auto push_unique = [&](SearchBang bang) {
    if (matches.size() >= max_results) {
      return;
    }
    if (seen.insert(bang.trigger).second) {
      matches.push_back(std::move(bang));
    }
  };

  // Tier 1: Exact trigger match (custom overrides curated).
  if (!prefix.empty()) {
    if (std::optional<SearchBang> exact =
            FindSearchBang(prefix, custom_store)) {
      push_unique(std::move(*exact));
    }
  }
  if (exact_only || matches.size() >= max_results) {
    return matches;
  }

  // Tier 2: Custom bangs whose trigger starts with prefix (alphabetical).
  if (custom_store) {
    for (const SearchBang& bang : custom_store->bangs()) {
      if (prefix.empty() || bang.trigger.starts_with(prefix)) {
        push_unique(bang);
        if (matches.size() >= max_results) {
          return matches;
        }
      }
    }
  }

  // Tier 3: Curated bangs whose trigger starts with prefix (utility order).
  for (const CuratedBangSpec& spec : kCuratedBangSpecs) {
    const std::string_view trig(spec.trigger);
    if (prefix.empty() || trig.starts_with(prefix)) {
      // Respect custom override if a custom bang shares this trigger.
      if (custom_store && custom_store->Find(trig).has_value()) {
        continue;
      }
      push_unique(MaterializeCuratedBang(spec));
      if (matches.size() >= max_results) {
        return matches;
      }
    }
  }

  // Tier 4: Name prefix matches when user typed a partial site name (e.g.
  // "!wiki" -> "!w" Wikipedia, "!git" -> "!gh" GitHub).
  if (!prefix.empty() && matches.size() < max_results) {
    if (custom_store) {
      for (const SearchBang& bang : custom_store->bangs()) {
        if (ToLowerAscii(bang.name).starts_with(prefix)) {
          push_unique(bang);
          if (matches.size() >= max_results) {
            return matches;
          }
        }
      }
    }
    for (const CuratedBangSpec& spec : kCuratedBangSpecs) {
      if (custom_store && custom_store->Find(spec.trigger).has_value()) {
        continue;
      }
      if (ToLowerAscii(spec.name).starts_with(prefix)) {
        push_unique(MaterializeCuratedBang(spec));
        if (matches.size() >= max_results) {
          return matches;
        }
      }
    }
  }

  return matches;
}

std::string CustomBangsPathUtf8(std::string_view profile_dir_utf8) {
  if (profile_dir_utf8.empty()) {
    return {};
  }
  return PathToUtf8(Utf8ToPath(profile_dir_utf8) /
                    Utf8ToPath(kCustomBangsFileName));
}

std::string SerializeCustomBangs(const CustomBangStore& store) {
  std::string out;
  out.reserve(128u + store.size() * 144u);
  out.append("{\"schema_version\":");
  out.append(std::to_string(kSearchBangsSchemaVersion));
  out.append(",\"bangs\":[");

  const auto& bangs = store.bangs();
  for (size_t i = 0u; i < bangs.size(); ++i) {
    if (i > 0u) {
      out.push_back(',');
    }
    const SearchBang& b = bangs[i];
    out.append("{\"trigger\":");
    AppendJsonString(b.trigger, &out);
    out.append(",\"name\":");
    AppendJsonString(b.name, &out);
    out.append(",\"url_template\":");
    AppendJsonString(b.url_template, &out);
    out.append(",\"category\":");
    AppendJsonString(b.category, &out);
    out.push_back('}');
  }
  out.append("]}\n");
  return out;
}

BangStoreParseResult ParseCustomBangsJson(std::string_view json) {
  BangStoreParseResult result;
  if (json.empty() || json.size() > kMaxCustomBangsFileBytes) {
    result.status = BangStoreParseStatus::kCorrupt;
    return result;
  }

  JsonReader reader(json);
  JsonValue root;
  if (!reader.ParseDocument(&root) || root.type != JsonValue::Type::kObject) {
    result.status = BangStoreParseStatus::kCorrupt;
    return result;
  }

  const JsonValue* ver_val = root.Find("schema_version");
  const std::optional<uint64_t> ver =
      ver_val ? ver_val->AsUint64() : std::nullopt;
  if (!ver || *ver == 0u) {
    result.status = BangStoreParseStatus::kCorrupt;
    return result;
  }
  result.parsed_schema_version = *ver;
  const bool newer_schema = *ver > kSearchBangsSchemaVersion;

  const JsonValue* bangs_val = root.Find("bangs");
  if (!bangs_val || bangs_val->type != JsonValue::Type::kArray) {
    result.status = newer_schema ? BangStoreParseStatus::kNewerSchemaVersion
                                 : BangStoreParseStatus::kCorrupt;
    return result;
  }

  std::set<std::string> seen_triggers;
  for (const JsonValue& item : bangs_val->array_val) {
    if (item.type != JsonValue::Type::kObject) {
      ++result.dropped_entries;
      continue;
    }
    std::string trigger;
    std::string name;
    std::string url_template;
    std::string category = "Custom";
    if (!ReadStringField(item, "trigger", &trigger) ||
        !ReadStringField(item, "name", &name) ||
        !ReadStringField(item, "url_template", &url_template)) {
      ++result.dropped_entries;
      continue;
    }
    ReadStringField(item, "category", &category);

    const std::string norm_trigger = NormalizeBangTrigger(trigger);
    if (!IsValidBangTrigger(norm_trigger) ||
        !seen_triggers.insert(norm_trigger).second) {
      ++result.dropped_entries;
      continue;
    }
    if (result.store.AddOrUpdate(norm_trigger, name, url_template, category) !=
        BangAddStatus::kOk) {
      ++result.dropped_entries;
      continue;
    }
  }

  if (newer_schema) {
    result.status = BangStoreParseStatus::kNewerSchemaVersion;
  } else if (result.dropped_entries > 0u) {
    result.status = BangStoreParseStatus::kRecoveredPartial;
  } else {
    result.status = BangStoreParseStatus::kOk;
  }
  return result;
}

BangStoreIoStatus SaveCustomBangsFile(std::string_view file_path_utf8,
                                      const CustomBangStore& store,
                                      const BangStoreSaveOptions& options) {
  if (options.is_off_the_record) {
    return BangStoreIoStatus::kReadOnlyRejected;
  }
  if (!options.can_safely_overwrite) {
    return BangStoreIoStatus::kNewerSchemaVersion;
  }
  if (file_path_utf8.empty()) {
    return BangStoreIoStatus::kIoError;
  }
  const std::string payload = SerializeCustomBangs(store);
  return WriteAtomically(Utf8ToPath(file_path_utf8), payload)
             ? BangStoreIoStatus::kOk
             : BangStoreIoStatus::kIoError;
}

BangStoreLoadResult LoadCustomBangsFile(std::string_view file_path_utf8,
                                        const BangStoreLoadOptions& options) {
  BangStoreLoadResult out;
  if (file_path_utf8.empty()) {
    out.status = BangStoreIoStatus::kIoError;
    return out;
  }

  const std::filesystem::path path = Utf8ToPath(file_path_utf8);
  std::error_code ec;
  if (!std::filesystem::exists(path, ec)) {
    out.status = ec ? BangStoreIoStatus::kIoError : BangStoreIoStatus::kNotFound;
    return out;
  }
  if (IsSymlinkPath(path)) {
    out.status = BangStoreIoStatus::kIoError;
    return out;
  }

  const uintmax_t size = std::filesystem::file_size(path, ec);
  if (ec) {
    out.status = BangStoreIoStatus::kIoError;
    return out;
  }
  if (size > kMaxCustomBangsFileBytes) {
    out.status = BangStoreIoStatus::kCorrupt;
    if (!options.is_off_the_record && options.quarantine_corrupt_file) {
      QuarantineCorruptFile(path, &out.backup_path);
    }
    return out;
  }

  std::ifstream in(path, std::ios::binary);
  if (!in.is_open()) {
    out.status = BangStoreIoStatus::kIoError;
    return out;
  }
  std::string payload(static_cast<size_t>(size), '\0');
  if (size > 0u) {
    in.read(payload.data(), static_cast<std::streamsize>(size));
    if (!in) {
      out.status = BangStoreIoStatus::kIoError;
      return out;
    }
  }

  BangStoreParseResult parsed = ParseCustomBangsJson(payload);
  out.store = std::move(parsed.store);
  out.parsed_schema_version = parsed.parsed_schema_version;
  out.dropped_entries = parsed.dropped_entries;

  switch (parsed.status) {
    case BangStoreParseStatus::kOk:
      out.status = BangStoreIoStatus::kOk;
      break;
    case BangStoreParseStatus::kRecoveredPartial:
      out.status = BangStoreIoStatus::kRecoveredPartial;
      if (!options.is_off_the_record && options.quarantine_corrupt_file) {
        QuarantineCorruptFile(path, &out.backup_path);
      }
      break;
    case BangStoreParseStatus::kNewerSchemaVersion:
      out.status = BangStoreIoStatus::kNewerSchemaVersion;
      break;
    case BangStoreParseStatus::kCorrupt:
      out.status = BangStoreIoStatus::kCorrupt;
      if (!options.is_off_the_record && options.quarantine_corrupt_file) {
        QuarantineCorruptFile(path, &out.backup_path);
      }
      break;
  }
  return out;
}

}  // namespace boring
