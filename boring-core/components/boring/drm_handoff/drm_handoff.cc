// Copyright 2026 boring. BSD style license.

#include "components/boring/drm_handoff/drm_handoff.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace boring::drm_handoff {

namespace {

constexpr KnownDrmSite kKnownDrmSites[] = {
    {"netflix.com", "Netflix"},
    {"disneyplus.com", "Disney+"},
    {"hulu.com", "Hulu"},
    {"max.com", "Max"},
    {"hbomax.com", "Max"},
    {"primevideo.com", "Prime Video"},
    {"peacocktv.com", "Peacock"},
    {"paramountplus.com", "Paramount+"},
    {"tv.apple.com", "Apple TV+"},
    {"open.spotify.com", "Spotify"},
    {"tidal.com", "TIDAL"},
    {"crunchyroll.com", "Crunchyroll"},
    {"fubo.tv", "Fubo"},
    {"sling.com", "Sling TV"},
    {"tv.youtube.com", "YouTube TV"},
    {"dazn.com", "DAZN"},
    {"discoveryplus.com", "discovery+"},
    {"showtime.com", "Showtime"},
    {"starz.com", "STARZ"},
    {"britbox.com", "BritBox"},
    {"skyshowtime.com", "SkyShowtime"},
    {"stan.com.au", "Stan"},
    {"crave.ca", "Crave"},
    {"nowtv.com", "NOW"},
    {"hotstar.com", "Disney+ Hotstar"},
    {"viaplay.com", "Viaplay"},
};

constexpr std::string_view kReservedLocalSuffixes[] = {
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".home.arpa",
    ".arpa",
    ".lan",
    ".home",
    ".corp",
    ".intranet",
    ".private",
    ".invalid",
};

char ToLowerAsciiChar(char c) {
  if (c >= 'A' && c <= 'Z') {
    return static_cast<char>(c - 'A' + 'a');
  }
  return c;
}

std::string ToLowerAscii(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    out.push_back(ToLowerAsciiChar(c));
  }
  return out;
}

int HexDigitValue(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}

bool IsForbiddenRawChar(unsigned char c) {
  // Reject all ASCII controls, space, DEL, and non-ASCII bytes.
  if (c <= 0x20 || c >= 0x7F) {
    return true;
  }
  switch (static_cast<char>(c)) {
    case '"':
    case '\'':
    case '`':
    case '\\':
    case '<':
    case '>':
    case '{':
    case '}':
    case '|':
    case '^':
    case '$':
    case ';':
    case '!':
    case '*':
    case '(':
    case ')':
      return true;
    default:
      return false;
  }
}

bool IsForbiddenDecodedPercentByte(unsigned char b) {
  // Reject percent-encoded control chars, DEL, quotes, backslash, and shell
  // metacharacters that could break out of Windows URI / shell dispatchers.
  if (b <= 0x1F || b == 0x7F) {
    return true;
  }
  switch (static_cast<char>(b)) {
    case '"':
    case '\'':
    case '`':
    case '\\':
    case '<':
    case '>':
    case '{':
    case '}':
    case '|':
    case '^':
    case '$':
    case ';':
      return true;
    default:
      return false;
  }
}

bool HasControlWhitespaceOrQuoteChars(std::string_view raw_url) {
  for (unsigned char c : raw_url) {
    if (c <= 0x20 || c >= 0x7F) {
      return true;
    }
    if (c == '"' || c == '\'' || c == '`' || c == '\\') {
      return true;
    }
  }
  return false;
}

bool HasSafeCharacters(std::string_view raw_url) {
  for (size_t i = 0; i < raw_url.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(raw_url[i]);
    if (IsForbiddenRawChar(c)) {
      return false;
    }
    if (c == '%') {
      if (i + 2 >= raw_url.size()) {
        return false;
      }
      const int hi = HexDigitValue(raw_url[i + 1]);
      const int lo = HexDigitValue(raw_url[i + 2]);
      if (hi < 0 || lo < 0) {
        return false;
      }
      const unsigned char decoded = static_cast<unsigned char>((hi << 4) | lo);
      if (IsForbiddenDecodedPercentByte(decoded)) {
        return false;
      }
      i += 2;
    }
  }
  return true;
}

bool StartsWithHttpsScheme(std::string_view url) {
  if (url.size() < 8) {
    return false;
  }
  return ToLowerAsciiChar(url[0]) == 'h' && ToLowerAsciiChar(url[1]) == 't' &&
         ToLowerAsciiChar(url[2]) == 't' && ToLowerAsciiChar(url[3]) == 'p' &&
         ToLowerAsciiChar(url[4]) == 's' && url[5] == ':' && url[6] == '/' &&
         url[7] == '/';
}

// Parses one inet_aton-style numeric component (decimal, 0x hex, or 0 octal).
bool ParseIpv4Number(std::string_view part, uint64_t* out) {
  if (part.empty()) {
    return false;
  }
  uint64_t value = 0;
  int base = 10;
  size_t idx = 0;
  if (part.size() >= 2 && part[0] == '0' &&
      (part[1] == 'x' || part[1] == 'X')) {
    base = 16;
    idx = 2;
    if (idx == part.size()) {
      return false;
    }
  } else if (part.size() > 1 && part[0] == '0') {
    base = 8;
    idx = 1;
  }
  for (; idx < part.size(); ++idx) {
    const int d = HexDigitValue(part[idx]);
    if (d < 0 || d >= base) {
      return false;
    }
    if (value > (std::numeric_limits<uint64_t>::max() - d) / base) {
      return false;
    }
    value = value * static_cast<uint64_t>(base) + static_cast<uint64_t>(d);
  }
  *out = value;
  return true;
}

// Attempts to parse dotted/compact/hex/octal/integer IPv4 literal.
// Returns the 32-bit IPv4 value in host byte order if |host| is an IPv4 literal.
std::optional<uint32_t> TryParseIpv4Literal(std::string_view host) {
  if (host.empty()) {
    return std::nullopt;
  }
  std::vector<std::string_view> parts;
  size_t start = 0;
  while (start <= host.size()) {
    const size_t dot = host.find('.', start);
    if (dot == std::string_view::npos) {
      parts.push_back(host.substr(start));
      break;
    }
    parts.push_back(host.substr(start, dot - start));
    start = dot + 1;
  }
  if (parts.empty() || parts.size() > 4) {
    return std::nullopt;
  }
  std::array<uint64_t, 4> nums{};
  for (size_t i = 0; i < parts.size(); ++i) {
    if (!ParseIpv4Number(parts[i], &nums[i])) {
      return std::nullopt;
    }
  }
  if (parts.size() == 1) {
    if (nums[0] > 0xFFFFFFFFULL) {
      return std::nullopt;
    }
    return static_cast<uint32_t>(nums[0]);
  }
  if (parts.size() == 2) {
    if (nums[0] > 0xFFULL || nums[1] > 0xFFFFFFULL) {
      return std::nullopt;
    }
    return static_cast<uint32_t>((nums[0] << 24) | nums[1]);
  }
  if (parts.size() == 3) {
    if (nums[0] > 0xFFULL || nums[1] > 0xFFULL || nums[2] > 0xFFFFULL) {
      return std::nullopt;
    }
    return static_cast<uint32_t>((nums[0] << 24) | (nums[1] << 16) | nums[2]);
  }
  if (nums[0] > 0xFFULL || nums[1] > 0xFFULL || nums[2] > 0xFFULL ||
      nums[3] > 0xFFULL) {
    return std::nullopt;
  }
  return static_cast<uint32_t>((nums[0] << 24) | (nums[1] << 16) |
                               (nums[2] << 8) | nums[3]);
}

bool IsPrivateOrReservedIpv4(uint32_t ip) {
  const uint8_t a = static_cast<uint8_t>((ip >> 24) & 0xFF);
  const uint8_t b = static_cast<uint8_t>((ip >> 16) & 0xFF);
  const uint8_t c = static_cast<uint8_t>((ip >> 8) & 0xFF);

  // 0.0.0.0/8 (this network / unspecified)
  if (a == 0) {
    return true;
  }
  // 10.0.0.0/8 (RFC 1918)
  if (a == 10) {
    return true;
  }
  // 100.64.0.0/10 (RFC 6598 CGNAT)
  if (a == 100 && (b & 0xC0) == 64) {
    return true;
  }
  // 127.0.0.0/8 (loopback)
  if (a == 127) {
    return true;
  }
  // 169.254.0.0/16 (RFC 3927 link-local / cloud metadata)
  if (a == 169 && b == 254) {
    return true;
  }
  // 172.16.0.0/12 (RFC 1918)
  if (a == 172 && b >= 16 && b <= 31) {
    return true;
  }
  // 192.0.0.0/24 (IETF protocol assignments) & 192.0.2.0/24 (TEST-NET-1)
  if (a == 192 && b == 0 && (c == 0 || c == 2)) {
    return true;
  }
  // 192.168.0.0/16 (RFC 1918)
  if (a == 192 && b == 168) {
    return true;
  }
  // 198.18.0.0/15 (benchmarking)
  if (a == 198 && (b == 18 || b == 19)) {
    return true;
  }
  // 198.51.100.0/24 (TEST-NET-2)
  if (a == 198 && b == 51 && c == 100) {
    return true;
  }
  // 203.0.113.0/24 (TEST-NET-3)
  if (a == 203 && b == 0 && c == 113) {
    return true;
  }
  // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved / broadcast)
  if (a >= 224) {
    return true;
  }
  return false;
}

bool ParseIpv4StrictDottedQuad(std::string_view text, uint32_t* out) {
  std::array<uint32_t, 4> octets{};
  size_t start = 0;
  for (size_t idx = 0; idx < 4; ++idx) {
    const size_t dot = text.find('.', start);
    if ((idx < 3 && dot == std::string_view::npos) ||
        (idx == 3 && dot != std::string_view::npos)) {
      return false;
    }
    const std::string_view seg =
        (dot == std::string_view::npos) ? text.substr(start)
                                        : text.substr(start, dot - start);
    if (seg.empty() || seg.size() > 3) {
      return false;
    }
    if (seg.size() > 1 && seg[0] == '0') {
      return false;
    }
    uint32_t val = 0;
    for (char ch : seg) {
      if (ch < '0' || ch > '9') {
        return false;
      }
      val = val * 10 + static_cast<uint32_t>(ch - '0');
    }
    if (val > 255) {
      return false;
    }
    octets[idx] = val;
    if (dot != std::string_view::npos) {
      start = dot + 1;
    }
  }
  *out = (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3];
  return true;
}

// Parses a bracket-stripped IPv6 address into 8 16-bit groups.
std::optional<std::array<uint16_t, 8>> TryParseIpv6Literal(
    std::string_view addr) {
  if (addr.empty() || addr.find(':') == std::string_view::npos) {
    return std::nullopt;
  }
  // Reject zone IDs (for example fe80::1%eth0) as unsafe / local.
  if (addr.find('%') != std::string_view::npos) {
    return std::nullopt;
  }

  std::vector<uint16_t> head;
  std::vector<uint16_t> tail;
  bool seen_double_colon = false;

  auto parse_segment = [&](std::string_view seg,
                           std::vector<uint16_t>* target) -> bool {
    if (seg.empty()) {
      return false;
    }
    if (seg.find('.') != std::string_view::npos) {
      uint32_t v4 = 0;
      if (!ParseIpv4StrictDottedQuad(seg, &v4)) {
        return false;
      }
      target->push_back(static_cast<uint16_t>((v4 >> 16) & 0xFFFF));
      target->push_back(static_cast<uint16_t>(v4 & 0xFFFF));
      return true;
    }
    if (seg.size() > 4) {
      return false;
    }
    uint16_t val = 0;
    for (char c : seg) {
      const int d = HexDigitValue(c);
      if (d < 0) {
        return false;
      }
      val = static_cast<uint16_t>((val << 4) | d);
    }
    target->push_back(val);
    return true;
  };

  const size_t dc = addr.find("::");
  if (dc != std::string_view::npos) {
    if (addr.find("::", dc + 2) != std::string_view::npos) {
      return std::nullopt;
    }
    seen_double_colon = true;
  }

  auto split_part = [&](std::string_view part,
                        std::vector<uint16_t>* target) -> bool {
    if (part.empty()) {
      return true;
    }
    size_t pos = 0;
    while (pos <= part.size()) {
      const size_t colon = part.find(':', pos);
      const std::string_view seg = (colon == std::string_view::npos)
                                       ? part.substr(pos)
                                       : part.substr(pos, colon - pos);
      // Embedded IPv4 must only appear in the final segment.
      if (seg.find('.') != std::string_view::npos &&
          colon != std::string_view::npos) {
        return false;
      }
      if (!parse_segment(seg, target)) {
        return false;
      }
      if (colon == std::string_view::npos) {
        break;
      }
      pos = colon + 1;
    }
    return true;
  };

  if (seen_double_colon) {
    const std::string_view left = addr.substr(0, dc);
    const std::string_view right = addr.substr(dc + 2);
    if (!split_part(left, &head) || !split_part(right, &tail)) {
      return std::nullopt;
    }
    if (head.size() + tail.size() >= 8) {
      return std::nullopt;
    }
  } else {
    if (!split_part(addr, &head) || head.size() != 8) {
      return std::nullopt;
    }
  }

  std::array<uint16_t, 8> groups{};
  for (size_t i = 0; i < head.size(); ++i) {
    groups[i] = head[i];
  }
  const size_t tail_offset = 8 - tail.size();
  for (size_t i = 0; i < tail.size(); ++i) {
    groups[tail_offset + i] = tail[i];
  }
  return groups;
}

bool IsPrivateOrReservedIpv6(const std::array<uint16_t, 8>& g) {
  // :: (unspecified) and ::1 (loopback)
  const bool first_seven_zero =
      g[0] == 0 && g[1] == 0 && g[2] == 0 && g[3] == 0 && g[4] == 0 &&
      g[5] == 0 && g[6] == 0;
  if (first_seven_zero && (g[7] == 0 || g[7] == 1)) {
    return true;
  }
  // ::ffff:0:0/96 (IPv4-mapped)
  if (g[0] == 0 && g[1] == 0 && g[2] == 0 && g[3] == 0 && g[4] == 0 &&
      g[5] == 0xFFFF) {
    const uint32_t v4 =
        (static_cast<uint32_t>(g[6]) << 16) | static_cast<uint32_t>(g[7]);
    return IsPrivateOrReservedIpv4(v4);
  }
  // fc00::/7 (Unique Local Address)
  if ((g[0] & 0xFE00) == 0xFC00) {
    return true;
  }
  // fe80::/10 (Link-local) and fec0::/10 (deprecated site-local)
  if ((g[0] & 0xFFC0) == 0xFE80 || (g[0] & 0xFFC0) == 0xFEC0) {
    return true;
  }
  // ff00::/8 (Multicast)
  if ((g[0] & 0xFF00) == 0xFF00) {
    return true;
  }
  // 2001:db8::/32 (Documentation)
  if (g[0] == 0x2001 && g[1] == 0x0DB8) {
    return true;
  }
  // 100::/64 (Discard-only)
  if (g[0] == 0x0100 && g[1] == 0 && g[2] == 0 && g[3] == 0) {
    return true;
  }
  return false;
}

bool ParsePort(std::string_view port_text, uint16_t* out_port) {
  if (port_text.empty() || port_text.size() > 5) {
    return false;
  }
  if (port_text[0] == '0') {
    return false;
  }
  uint32_t value = 0;
  for (char c : port_text) {
    if (c < '0' || c > '9') {
      return false;
    }
    value = value * 10 + static_cast<uint32_t>(c - '0');
  }
  if (value == 0 || value > 65535) {
    return false;
  }
  *out_port = static_cast<uint16_t>(value);
  return true;
}

bool IsReservedLocalHostname(std::string_view lower_host) {
  if (lower_host == "localhost" || lower_host == "localhost.") {
    return true;
  }
  for (std::string_view suffix : kReservedLocalSuffixes) {
    if (lower_host.size() > suffix.size() && lower_host.ends_with(suffix)) {
      return true;
    }
  }
  return false;
}

bool IsValidDnsLabel(std::string_view label) {
  if (label.empty() || label.size() > 63) {
    return false;
  }
  if (label.front() == '-' || label.back() == '-') {
    return false;
  }
  for (char c : label) {
    const bool ok =
        (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
    if (!ok) {
      return false;
    }
  }
  return true;
}

bool IsValidPublicTld(std::string_view tld) {
  if (tld.size() < 2 || tld.size() > 63) {
    return false;
  }
  if (tld.starts_with("xn--")) {
    return tld.size() >= 6 && IsValidDnsLabel(tld);
  }
  for (char c : tld) {
    if (c < 'a' || c > 'z') {
      return false;
    }
  }
  return true;
}

bool MatchesDomainBoundary(std::string_view lower_host,
                           std::string_view domain) {
  if (lower_host == domain) {
    return true;
  }
  if (lower_host.size() <= domain.size() + 1) {
    return false;
  }
  return lower_host.ends_with(domain) &&
         lower_host[lower_host.size() - domain.size() - 1] == '.';
}

bool HasSafeSiteKeyChars(std::string_view key) {
  if (key.empty() || key.size() > kMaxHostLength) {
    return false;
  }
  for (char c : key) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                    c == '.' || c == '-';
    if (!ok) {
      return false;
    }
  }
  return true;
}

}  // namespace

std::span<const KnownDrmSite> KnownDrmSites() {
  return kKnownDrmSites;
}

const KnownDrmSite* FindKnownDrmSite(std::string_view host) {
  const std::string lower = ToLowerAscii(host);
  const KnownDrmSite* best = nullptr;
  size_t best_len = 0;
  for (const KnownDrmSite& site : kKnownDrmSites) {
    const std::string_view domain(site.domain);
    if (MatchesDomainBoundary(lower, domain) && domain.size() > best_len) {
      best = &site;
      best_len = domain.size();
    }
  }
  return best;
}

bool IsWidevineOrDrmKeySystem(std::string_view key_system) {
  const std::string lower = ToLowerAscii(key_system);
  if (lower.empty() || lower == "org.w3.clearkey") {
    return false;
  }
  constexpr std::string_view kProprietaryPrefixes[] = {
      "com.widevine.alpha",
      "com.microsoft.playready",
      "com.apple.fps",
  };
  for (std::string_view prefix : kProprietaryPrefixes) {
    if (lower == prefix ||
        (lower.size() > prefix.size() && lower.starts_with(prefix) &&
         lower[prefix.size()] == '.')) {
      return true;
    }
  }
  return false;
}

std::string NormalizeSiteKey(std::string_view host) {
  std::string lower = ToLowerAscii(host);
  if (!HasSafeSiteKeyChars(lower)) {
    return {};
  }
  if (const KnownDrmSite* known = FindKnownDrmSite(lower)) {
    return known->domain;
  }
  if (lower.starts_with("www.") && lower.find('.', 4) != std::string::npos) {
    lower.erase(0, 4);
  }
  return lower;
}

UriBuildResult BuildEdgeHandoffUri(std::string_view raw_url) {
  UriBuildResult out;
  if (raw_url.empty()) {
    out.reason = RejectReason::kEmptyUrl;
    return out;
  }
  if (raw_url.size() > kMaxUrlLength) {
    out.reason = RejectReason::kUrlTooLong;
    return out;
  }
  if (HasControlWhitespaceOrQuoteChars(raw_url)) {
    out.reason = RejectReason::kUnsafeCharacters;
    return out;
  }
  if (!StartsWithHttpsScheme(raw_url)) {
    out.reason = RejectReason::kUnsupportedScheme;
    return out;
  }
  if (!HasSafeCharacters(raw_url)) {
    out.reason = RejectReason::kUnsafeCharacters;
    return out;
  }

  const std::string_view rest = raw_url.substr(8);
  const size_t suffix_pos = rest.find_first_of("/?#");
  const std::string_view authority =
      (suffix_pos == std::string_view::npos) ? rest : rest.substr(0, suffix_pos);
  const std::string_view suffix =
      (suffix_pos == std::string_view::npos) ? std::string_view()
                                             : rest.substr(suffix_pos);

  if (authority.empty()) {
    out.reason = RejectReason::kInvalidHost;
    return out;
  }
  if (authority.find('@') != std::string_view::npos) {
    out.reason = RejectReason::kCredentialsNotAllowed;
    return out;
  }
  if (authority.find('%') != std::string_view::npos) {
    out.reason = RejectReason::kUnsafeCharacters;
    return out;
  }

  // Handle IPv6 bracketed literals explicitly so private/loopback vs public
  // IP literals produce clear rejection reasons.
  if (authority.front() == '[') {
    const size_t close = authority.find(']');
    if (close == std::string_view::npos) {
      out.reason = RejectReason::kInvalidHost;
      return out;
    }
    const std::string_view ip6_text = authority.substr(1, close - 1);
    const std::string_view after = authority.substr(close + 1);
    if (!after.empty()) {
      if (after[0] != ':') {
        out.reason = RejectReason::kInvalidHost;
        return out;
      }
      uint16_t ignored_port = 0;
      if (!ParsePort(after.substr(1), &ignored_port)) {
        out.reason = RejectReason::kInvalidPort;
        return out;
      }
    }
    const auto parsed_v6 = TryParseIpv6Literal(ip6_text);
    if (!parsed_v6.has_value()) {
      out.reason = RejectReason::kInvalidHost;
      return out;
    }
    out.reason = IsPrivateOrReservedIpv6(*parsed_v6)
                     ? RejectReason::kPrivateOrLocalHost
                     : RejectReason::kIpLiteralNotAllowed;
    return out;
  }

  // Split optional :port on non-bracketed authorities.
  std::string_view raw_host = authority;
  uint16_t port = 0;
  bool has_port = false;
  const size_t colon = authority.find(':');
  if (colon != std::string_view::npos) {
    if (authority.find(':', colon + 1) != std::string_view::npos) {
      out.reason = RejectReason::kInvalidHost;
      return out;
    }
    raw_host = authority.substr(0, colon);
    const std::string_view port_text = authority.substr(colon + 1);
    if (!ParsePort(port_text, &port)) {
      out.reason = RejectReason::kInvalidPort;
      return out;
    }
    has_port = true;
  }

  if (raw_host.empty() || raw_host.size() > kMaxHostLength) {
    out.reason = RejectReason::kInvalidHost;
    return out;
  }

  const std::string lower_host = ToLowerAscii(raw_host);

  if (lower_host.front() == '.' || lower_host.back() == '.') {
    out.reason = RejectReason::kInvalidHost;
    return out;
  }

  // Reject all IPv4 literals (standard, compact, hex, octal, decimal integer).
  if (const auto parsed_v4 = TryParseIpv4Literal(lower_host);
      parsed_v4.has_value()) {
    out.reason = IsPrivateOrReservedIpv4(*parsed_v4)
                     ? RejectReason::kPrivateOrLocalHost
                     : RejectReason::kIpLiteralNotAllowed;
    return out;
  }

  if (IsReservedLocalHostname(lower_host)) {
    out.reason = RejectReason::kPrivateOrLocalHost;
    return out;
  }

  // Validate multi-label public DNS hostname syntax.
  const std::string_view host_view(lower_host);
  std::vector<std::string_view> labels;
  size_t pos = 0;
  while (pos <= host_view.size()) {
    const size_t dot = host_view.find('.', pos);
    const std::string_view label =
        (dot == std::string_view::npos) ? host_view.substr(pos)
                                        : host_view.substr(pos, dot - pos);
    if (!IsValidDnsLabel(label)) {
      out.reason = RejectReason::kInvalidHost;
      return out;
    }
    labels.push_back(label);
    if (dot == std::string_view::npos) {
      break;
    }
    pos = dot + 1;
  }

  if (labels.size() < 2 || !IsValidPublicTld(labels.back())) {
    out.reason = RejectReason::kInvalidHost;
    return out;
  }

  std::string normalized = "https://";
  normalized.append(lower_host);
  if (has_port && port != 443) {
    normalized.push_back(':');
    normalized.append(std::to_string(port));
  }
  normalized.append(suffix);

  if (normalized.size() > kMaxUrlLength) {
    out.reason = RejectReason::kUrlTooLong;
    return out;
  }

  out.reason = RejectReason::kOk;
  out.host = lower_host;
  out.site_key = NormalizeSiteKey(lower_host);
  out.normalized_url = std::move(normalized);
  out.uri.reserve(kEdgeUriPrefix.size() + out.normalized_url.size());
  out.uri.append(kEdgeUriPrefix);
  out.uri.append(out.normalized_url);
  return out;
}

PromptCopy BuildPromptCopy(std::string_view site_display_name,
                           PromptTrigger trigger) {
  PromptCopy copy;
  const std::string site =
      site_display_name.empty() ? "this site" : std::string(site_display_name);
  if (!site_display_name.empty()) {
    copy.title = "Open " + site + " in Microsoft Edge?";
  } else {
    copy.title = "Open this video in Microsoft Edge?";
  }

  if (trigger == PromptTrigger::kEmeKeySystemUnavailable ||
      trigger == PromptTrigger::kBoth) {
    copy.body =
        "This page asked for Widevine DRM video playback, which Boring "
        "Browser does not include. You can open this page in Microsoft Edge "
        "instead. Nothing opens unless you click Open in Edge.";
  } else {
    copy.body =
        "Protected streams on " + site +
        " need Widevine DRM, which Boring Browser does not include. You can "
        "open this page in Microsoft Edge instead. Nothing opens unless you "
        "click Open in Edge.";
  }

  copy.open_button = "Open in Edge";
  copy.dismiss_button = "Not now";
  copy.never_ask_site_button = "Don't ask on this site";
  return copy;
}

HandoffDecision EvaluateHandoffPolicy(const PromptPolicyInput& input) {
  HandoffDecision decision;
  decision.auto_launch_allowed = false;

  if (input.drm_playback_available) {
    decision.reason = DecisionReason::kDrmAlreadyAvailable;
    return decision;
  }
  if (!input.is_windows) {
    decision.reason = DecisionReason::kUnsupportedPlatform;
    return decision;
  }

  const UriBuildResult built = BuildEdgeHandoffUri(input.url);
  decision.url_reject_reason = built.reason;
  if (!built.ok()) {
    decision.reason = DecisionReason::kInvalidOrUnsafeUrl;
    return decision;
  }

  decision.site_key = built.site_key;
  decision.normalized_url = built.normalized_url;

  const KnownDrmSite* known = FindKnownDrmSite(built.host);
  if (known != nullptr) {
    decision.site_display_name = known->display_name;
  } else {
    decision.site_display_name = built.site_key;
  }

  const bool known_hit = input.prompt_on_known_drm_site && known != nullptr;
  const bool eme_has_key = !input.eme_key_system.empty();
  const bool eme_proprietary =
      !eme_has_key || IsWidevineOrDrmKeySystem(input.eme_key_system);
  const bool eme_hit = input.eme_key_system_failed && eme_proprietary;

  if (!known_hit && !eme_hit) {
    decision.reason = (input.eme_key_system_failed && !eme_proprietary)
                          ? DecisionReason::kNonProprietaryKeySystem
                          : DecisionReason::kNoDrmSignal;
    return decision;
  }

  if (known_hit && eme_hit) {
    decision.trigger = PromptTrigger::kBoth;
  } else if (known_hit) {
    decision.trigger = PromptTrigger::kKnownDrmSite;
  } else {
    decision.trigger = PromptTrigger::kEmeKeySystemUnavailable;
  }

  if (input.global_never_ask) {
    decision.reason = DecisionReason::kGloballyDisabled;
    return decision;
  }
  if (IsSiteDismissed(decision.site_key, input.dismissed_sites)) {
    decision.reason = DecisionReason::kSiteDismissed;
    return decision;
  }

  decision.should_prompt = true;
  decision.can_launch_on_user_click = true;
  decision.auto_launch_allowed = false;
  decision.can_persist_dismissal = !input.is_incognito;
  decision.reason = DecisionReason::kPromptEligible;
  decision.handoff_uri = built.uri;
  decision.copy = BuildPromptCopy(known ? known->display_name : "",
                                  decision.trigger);
  return decision;
}

ExplicitLaunchResult PrepareExplicitUserLaunch(
    const ExplicitLaunchRequest& request) {
  ExplicitLaunchResult result;
  if (!request.is_windows) {
    result.status = LaunchStatus::kUnsupportedPlatform;
    return result;
  }
  if (!request.explicit_user_gesture || !request.user_confirmed_prompt) {
    result.status = LaunchStatus::kUserConsentRequired;
    return result;
  }
  const UriBuildResult built = BuildEdgeHandoffUri(request.url);
  result.url_reject_reason = built.reason;
  if (!built.ok()) {
    result.status = LaunchStatus::kInvalidOrUnsafeUrl;
    return result;
  }
  result.status = LaunchStatus::kReady;
  result.uri = built.uri;
  result.normalized_url = built.normalized_url;
  return result;
}

bool IsSiteDismissed(std::string_view site_key,
                     const std::vector<std::string>& dismissed_sites) {
  const std::string normalized = NormalizeSiteKey(site_key);
  if (normalized.empty()) {
    return false;
  }
  for (const std::string& entry : dismissed_sites) {
    if (NormalizeSiteKey(entry) == normalized) {
      return true;
    }
  }
  return false;
}

bool AddDismissedSite(std::string_view site_key,
                      std::vector<std::string>* dismissed_sites) {
  if (!dismissed_sites) {
    return false;
  }
  const std::string normalized = NormalizeSiteKey(site_key);
  if (normalized.empty()) {
    return false;
  }
  if (IsSiteDismissed(normalized, *dismissed_sites)) {
    return false;
  }
  if (dismissed_sites->size() >= kMaxDismissedSites) {
    return false;
  }
  dismissed_sites->push_back(normalized);
  return true;
}

bool RemoveDismissedSite(std::string_view site_key,
                         std::vector<std::string>* dismissed_sites) {
  if (!dismissed_sites) {
    return false;
  }
  const std::string normalized = NormalizeSiteKey(site_key);
  if (normalized.empty()) {
    return false;
  }
  const auto old_size = dismissed_sites->size();
  dismissed_sites->erase(
      std::remove_if(dismissed_sites->begin(), dismissed_sites->end(),
                     [&](const std::string& entry) {
                       return NormalizeSiteKey(entry) == normalized;
                     }),
      dismissed_sites->end());
  return dismissed_sites->size() != old_size;
}

}  // namespace boring::drm_handoff
