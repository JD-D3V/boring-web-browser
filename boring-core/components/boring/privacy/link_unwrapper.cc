// Copyright 2026 boring. BSD style license.

#include "components/boring/privacy/link_unwrapper.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace boring::privacy {

namespace {

constexpr char AsciiLower(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

bool IsAsciiAlpha(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

bool IsAsciiDigit(char c) {
  return c >= '0' && c <= '9';
}

bool IsAsciiAlphaNum(char c) {
  return IsAsciiAlpha(c) || IsAsciiDigit(c);
}

int HexValue(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return 10 + (c - 'a');
  }
  if (c >= 'A' && c <= 'F') {
    return 10 + (c - 'A');
  }
  return -1;
}

bool IsHexDigit(char c) {
  return HexValue(c) >= 0;
}

std::string ToLowerAscii(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    out.push_back(AsciiLower(c));
  }
  return out;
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

bool StartsWithIgnoreCaseAscii(std::string_view text, std::string_view prefix) {
  if (text.size() < prefix.size()) {
    return false;
  }
  return EqualsIgnoreCaseAscii(text.substr(0, prefix.size()), prefix);
}

bool HasDotBoundaryDomain(std::string_view host_lower,
                          std::string_view domain) {
  if (domain.empty() || host_lower.size() < domain.size()) {
    return false;
  }
  if (host_lower == domain) {
    return true;
  }
  return host_lower[host_lower.size() - domain.size() - 1u] == '.' &&
         host_lower.compare(host_lower.size() - domain.size(), domain.size(),
                            domain) == 0;
}

// Strict check for disallowed raw bytes or percent-encoded control bytes.
bool HasControlOrForbiddenUrlChars(std::string_view text) {
  for (size_t i = 0; i < text.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(text[i]);
    if (c <= 0x20u || c >= 0x7Fu || c == '\\' || c == '"' || c == '\'' ||
        c == '<' || c == '>' || c == '`') {
      return true;
    }
    if (c == '%' && i + 2u < text.size()) {
      const int hi = HexValue(text[i + 1u]);
      const int lo = HexValue(text[i + 2u]);
      if (hi >= 0 && lo >= 0) {
        const unsigned char decoded =
            static_cast<unsigned char>((hi << 4) | lo);
        if (decoded < 0x20u || decoded == 0x7Fu) {
          return true;
        }
      }
    }
  }
  return false;
}

bool HasEscapedControlInRawToken(std::string_view text) {
  for (size_t i = 0; i + 2u < text.size(); ++i) {
    if (text[i] != '%') {
      continue;
    }
    const int hi = HexValue(text[i + 1u]);
    const int lo = HexValue(text[i + 2u]);
    if (hi < 0 || lo < 0) {
      continue;
    }
    const unsigned char byte = static_cast<unsigned char>((hi << 4) | lo);
    if (byte < 0x20u || byte == 0x7Fu) {
      return true;
    }
  }
  return false;
}

// ---------------------------------------------------------------------------
// Strict Host & IP Classification (Blocks Private / Loopback / Link-Local)
// ---------------------------------------------------------------------------

bool ParseStrictIpv4(std::string_view host, std::array<uint8_t, 4>* out) {
  size_t pos = 0;
  for (size_t idx = 0; idx < 4u; ++idx) {
    if (pos >= host.size()) {
      return false;
    }
    const size_t dot =
        (idx < 3u) ? host.find('.', pos) : std::string_view::npos;
    if (idx < 3u && dot == std::string_view::npos) {
      return false;
    }
    const std::string_view part =
        (idx < 3u) ? host.substr(pos, dot - pos) : host.substr(pos);
    if (part.empty() || part.size() > 3u) {
      return false;
    }
    if (part.size() > 1u && part[0] == '0') {
      return false;
    }
    unsigned int val = 0;
    for (char c : part) {
      if (!IsAsciiDigit(c)) {
        return false;
      }
      val = val * 10u + static_cast<unsigned int>(c - '0');
    }
    if (val > 255u) {
      return false;
    }
    (*out)[idx] = static_cast<uint8_t>(val);
    pos = (idx < 3u) ? (dot + 1u) : host.size();
  }
  return pos == host.size();
}

bool IsNonPublicIpv4(const std::array<uint8_t, 4>& ip) {
  const uint8_t a = ip[0];
  const uint8_t b = ip[1];
  const uint8_t c = ip[2];
  if (a == 0u || a == 10u || a == 127u) {
    return true;
  }
  if (a == 100u && b >= 64u && b <= 127u) {
    return true;
  }
  if (a == 169u && b == 254u) {
    return true;
  }
  if (a == 172u && b >= 16u && b <= 31u) {
    return true;
  }
  if (a == 192u && b == 168u) {
    return true;
  }
  if (a == 192u && b == 0u && (c == 0u || c == 2u)) {
    return true;
  }
  if (a == 198u && (b == 18u || b == 19u || (b == 51u && c == 100u))) {
    return true;
  }
  if (a == 203u && b == 0u && c == 113u) {
    return true;
  }
  if (a >= 224u) {
    return true;
  }
  return false;
}

bool ParseStrictIpv6(std::string_view text, std::array<uint16_t, 8>* out) {
  if (text.empty() || text.size() > 45u) {
    return false;
  }
  if (text.find('%') != std::string_view::npos) {
    return false;
  }
  std::array<uint16_t, 8> head{};
  std::array<uint16_t, 8> tail{};
  size_t head_count = 0;
  size_t tail_count = 0;
  bool seen_double = false;

  size_t i = 0;
  if (text.starts_with("::")) {
    seen_double = true;
    i = 2u;
    if (i == text.size()) {
      out->fill(0u);
      return true;
    }
  } else if (text.front() == ':') {
    return false;
  }

  while (i < text.size()) {
    const size_t colon = text.find(':', i);
    const std::string_view token =
        (colon == std::string_view::npos) ? text.substr(i)
                                          : text.substr(i, colon - i);
    if (token.empty()) {
      return false;
    }
    if (token.find('.') != std::string_view::npos) {
      if (colon != std::string_view::npos) {
        return false;
      }
      std::array<uint8_t, 4> ipv4{};
      if (!ParseStrictIpv4(token, &ipv4)) {
        return false;
      }
      const uint16_t hi =
          static_cast<uint16_t>((static_cast<uint16_t>(ipv4[0]) << 8) | ipv4[1]);
      const uint16_t lo =
          static_cast<uint16_t>((static_cast<uint16_t>(ipv4[2]) << 8) | ipv4[3]);
      if (seen_double) {
        if (head_count + tail_count + 2u > 8u) {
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
      break;
    }

    if (token.size() > 4u) {
      return false;
    }
    uint16_t group = 0;
    for (char c : token) {
      const int hv = HexValue(c);
      if (hv < 0) {
        return false;
      }
      group = static_cast<uint16_t>((group << 4) | static_cast<uint16_t>(hv));
    }
    if (seen_double) {
      if (head_count + tail_count + 1u > 8u) {
        return false;
      }
      tail[tail_count++] = group;
    } else {
      if (head_count + 1u > 8u) {
        return false;
      }
      head[head_count++] = group;
    }

    if (colon == std::string_view::npos) {
      break;
    }
    i = colon + 1u;
    if (i == text.size()) {
      return false;
    }
    if (text[i] == ':') {
      if (seen_double) {
        return false;
      }
      seen_double = true;
      ++i;
      if (i == text.size()) {
        break;
      }
      if (text[i] == ':') {
        return false;
      }
    }
  }

  if (seen_double) {
    if (head_count + tail_count >= 8u) {
      return false;
    }
    out->fill(0u);
    for (size_t k = 0; k < head_count; ++k) {
      (*out)[k] = head[k];
    }
    const size_t tail_start = 8u - tail_count;
    for (size_t k = 0; k < tail_count; ++k) {
      (*out)[tail_start + k] = tail[k];
    }
    return true;
  }

  if (head_count != 8u) {
    return false;
  }
  *out = head;
  return true;
}

bool IsNonPublicIpv6(const std::array<uint16_t, 8>& g) {
  // Allow only Global Unicast 2000::/3, rejecting ::, ::1, IPv4-mapped/SIIT,
  // NAT64, ULA fc00::/7, link-local fe80::/10, site-local, multicast, etc.
  if ((g[0] & 0xe000u) != 0x2000u) {
    return true;
  }
  if (g[0] == 0x2001u && g[1] == 0x0db8u) {
    return true;
  }
  if (g[0] == 0x2001u && g[1] == 0x0000u) {
    return true;
  }
  if (g[0] == 0x2001u && g[1] == 0x0002u && g[2] == 0x0000u) {
    return true;
  }
  if (g[0] == 0x2001u && (g[1] & 0xfff0u) == 0x0010u) {
    return true;
  }
  if (g[0] == 0x2001u && (g[1] & 0xfff0u) == 0x0020u) {
    return true;
  }
  if (g[0] == 0x2002u) {
    const std::array<uint8_t, 4> embedded = {
        static_cast<uint8_t>(g[1] >> 8),
        static_cast<uint8_t>(g[1] & 0xffu),
        static_cast<uint8_t>(g[2] >> 8),
        static_cast<uint8_t>(g[2] & 0xffu),
    };
    return IsNonPublicIpv4(embedded);
  }
  return false;
}

bool IsDisallowedLocalHost(std::string_view host_lower) {
  if (host_lower == "localhost") {
    return true;
  }
  constexpr std::array<std::string_view, 8> kLocalSuffixes = {
      ".localhost", ".local", ".internal", ".localdomain",
      ".lan",       ".home.arpa", ".corp", ".intranet",
  };
  for (std::string_view suffix : kLocalSuffixes) {
    if (host_lower.ends_with(suffix)) {
      return true;
    }
  }
  return false;
}

bool LooksLikeObfuscatedNumericHost(std::string_view host_lower) {
  if (host_lower.empty()) {
    return false;
  }
  // Single integer IP (e.g. 2130706433 or 0x7f000001) or dotted numeric/octal/
  // hex shorthand (e.g. 127.1, 0177.0.0.1, 0x7f.0.0.1).
  size_t pos = 0;
  size_t parts = 0;
  while (pos < host_lower.size()) {
    const size_t dot = host_lower.find('.', pos);
    const std::string_view seg =
        (dot == std::string_view::npos) ? host_lower.substr(pos)
                                        : host_lower.substr(pos, dot - pos);
    if (seg.empty()) {
      return false;
    }
    ++parts;
    if (seg.starts_with("0x")) {
      if (seg.size() == 2u) {
        return false;
      }
      for (char c : seg.substr(2u)) {
        if (!IsHexDigit(c)) {
          return false;
        }
      }
    } else {
      for (char c : seg) {
        if (!IsAsciiDigit(c)) {
          return false;
        }
      }
    }
    if (dot == std::string_view::npos) {
      break;
    }
    pos = dot + 1u;
  }
  return parts >= 1u && parts <= 4u;
}

bool IsValidPublicDnsHostname(std::string_view host_lower) {
  if (host_lower.empty() || host_lower.size() > 253u) {
    return false;
  }
  if (host_lower.front() == '.' || host_lower.back() == '.') {
    return false;
  }
  size_t labels = 0;
  std::string_view last_label;
  size_t pos = 0;
  while (pos < host_lower.size()) {
    const size_t dot = host_lower.find('.', pos);
    const std::string_view label =
        (dot == std::string_view::npos) ? host_lower.substr(pos)
                                        : host_lower.substr(pos, dot - pos);
    if (label.empty() || label.size() > 63u) {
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
    ++labels;
    last_label = label;
    if (dot == std::string_view::npos) {
      break;
    }
    pos = dot + 1u;
  }
  if (labels < 2u || last_label.size() < 2u) {
    return false;
  }
  bool tld_has_alpha = false;
  for (char c : last_label) {
    if (c >= 'a' && c <= 'z') {
      tld_has_alpha = true;
      break;
    }
  }
  if (!tld_has_alpha) {
    return false;
  }
  if (last_label.starts_with("0x")) {
    bool all_hex = true;
    for (char c : last_label.substr(2u)) {
      if (!IsHexDigit(c)) {
        all_hex = false;
        break;
      }
    }
    if (all_hex) {
      return false;
    }
  }
  return true;
}

bool ParsePort(std::string_view port_str, uint16_t* out_port) {
  if (port_str.empty() || port_str.size() > 5u || port_str[0] == '0') {
    return false;
  }
  uint32_t val = 0;
  for (char c : port_str) {
    if (!IsAsciiDigit(c)) {
      return false;
    }
    val = val * 10u + static_cast<uint32_t>(c - '0');
  }
  if (val == 0u || val > 65535u) {
    return false;
  }
  *out_port = static_cast<uint16_t>(val);
  return true;
}

// ---------------------------------------------------------------------------
// Parsed URL Components
// ---------------------------------------------------------------------------

struct ParsedHttpUrl {
  bool valid = false;
  std::string scheme;  // "https" or "http"
  std::string host;    // lowercase DNS host, dotted IPv4, or "[ipv6]"
  uint16_t port = 0;
  bool has_port = false;
  std::string path;    // starts with '/' or empty
  bool has_query = false;
  std::string query;
  bool has_fragment = false;
  std::string fragment;

  std::string Reconstruct() const {
    std::string out;
    out.reserve(scheme.size() + 3u + host.size() + 8u + path.size() +
                query.size() + fragment.size());
    out.append(scheme);
    out.append("://");
    out.append(host);
    const uint16_t default_port = (scheme == "https") ? 443u : 80u;
    if (has_port && port != default_port) {
      out.push_back(':');
      out.append(std::to_string(port));
    }
    out.append(path);
    if (has_query) {
      out.push_back('?');
      out.append(query);
    }
    if (has_fragment) {
      out.push_back('#');
      out.append(fragment);
    }
    return out;
  }
};

ParsedHttpUrl ParseAndValidateHttpUrl(std::string_view raw,
                                      bool allow_http,
                                      size_t max_len,
                                      UnwrapRejectReason* reason_out) {
  auto fail = [&](UnwrapRejectReason r) -> ParsedHttpUrl {
    if (reason_out) {
      *reason_out = r;
    }
    return ParsedHttpUrl{};
  };

  if (raw.empty()) {
    return fail(UnwrapRejectReason::kInvalidInput);
  }
  if (raw.size() > max_len) {
    return fail(UnwrapRejectReason::kTooLong);
  }
  if (HasControlOrForbiddenUrlChars(raw)) {
    return fail(UnwrapRejectReason::kControlCharacters);
  }

  ParsedHttpUrl out;
  size_t after_scheme_pos = 0;
  if (StartsWithIgnoreCaseAscii(raw, "https://")) {
    out.scheme = "https";
    after_scheme_pos = 8u;
  } else if (StartsWithIgnoreCaseAscii(raw, "http://")) {
    if (!allow_http) {
      return fail(UnwrapRejectReason::kSchemeDowngrade);
    }
    out.scheme = "http";
    after_scheme_pos = 7u;
  } else {
    return fail(UnwrapRejectReason::kUnsupportedScheme);
  }

  const std::string_view rest = raw.substr(after_scheme_pos);
  const size_t auth_end = rest.find_first_of("/?#");
  const std::string_view authority =
      (auth_end == std::string_view::npos) ? rest : rest.substr(0, auth_end);
  if (authority.empty()) {
    return fail(UnwrapRejectReason::kInvalidHost);
  }
  if (authority.find('@') != std::string_view::npos) {
    return fail(UnwrapRejectReason::kEmbeddedCredentials);
  }

  if (authority.front() == '[') {
    const size_t close = authority.find(']');
    if (close == std::string_view::npos) {
      return fail(UnwrapRejectReason::kInvalidHost);
    }
    const std::string_view ipv6_text = authority.substr(1u, close - 1u);
    std::array<uint16_t, 8> groups{};
    if (!ParseStrictIpv6(ipv6_text, &groups)) {
      return fail(UnwrapRejectReason::kInvalidHost);
    }
    if (IsNonPublicIpv6(groups)) {
      return fail(UnwrapRejectReason::kPrivateOrLoopbackHost);
    }
    const std::string_view port_tail = authority.substr(close + 1u);
    if (!port_tail.empty()) {
      if (port_tail.front() != ':' ||
          !ParsePort(port_tail.substr(1u), &out.port)) {
        return fail(UnwrapRejectReason::kInvalidHost);
      }
      out.has_port = true;
    }
    out.host = "[" + ToLowerAscii(ipv6_text) + "]";
  } else {
    std::string_view host_part = authority;
    const size_t colon = authority.find(':');
    if (colon != std::string_view::npos) {
      if (authority.find(':', colon + 1u) != std::string_view::npos) {
        return fail(UnwrapRejectReason::kInvalidHost);
      }
      host_part = authority.substr(0, colon);
      if (!ParsePort(authority.substr(colon + 1u), &out.port)) {
        return fail(UnwrapRejectReason::kInvalidHost);
      }
      out.has_port = true;
    }
    std::string host_lower = ToLowerAscii(host_part);
    if (!host_lower.empty() && host_lower.back() == '.') {
      host_lower.pop_back();
    }
    if (host_lower.empty()) {
      return fail(UnwrapRejectReason::kInvalidHost);
    }
    std::array<uint8_t, 4> ipv4{};
    if (ParseStrictIpv4(host_lower, &ipv4)) {
      if (IsNonPublicIpv4(ipv4)) {
        return fail(UnwrapRejectReason::kPrivateOrLoopbackHost);
      }
      out.host = std::move(host_lower);
    } else if (IsDisallowedLocalHost(host_lower) ||
               LooksLikeObfuscatedNumericHost(host_lower)) {
      return fail(UnwrapRejectReason::kPrivateOrLoopbackHost);
    } else if (!IsValidPublicDnsHostname(host_lower)) {
      return fail(UnwrapRejectReason::kInvalidHost);
    } else {
      out.host = std::move(host_lower);
    }
  }

  std::string_view tail =
      (auth_end == std::string_view::npos) ? std::string_view()
                                           : rest.substr(auth_end);
  const size_t hash = tail.find('#');
  if (hash != std::string_view::npos) {
    out.has_fragment = true;
    out.fragment = std::string(tail.substr(hash + 1u));
    tail = tail.substr(0, hash);
  }
  const size_t qmark = tail.find('?');
  if (qmark != std::string_view::npos) {
    out.has_query = true;
    out.query = std::string(tail.substr(qmark + 1u));
    tail = tail.substr(0, qmark);
  }
  out.path = std::string(tail);
  out.valid = true;
  if (reason_out) {
    *reason_out = UnwrapRejectReason::kNone;
  }
  return out;
}

// ---------------------------------------------------------------------------
// Linear Decoders (Percent, Proofpoint v2, Base64url + Tiny Flat JSON)
// ---------------------------------------------------------------------------

std::optional<std::string> PercentDecodeOnce(std::string_view raw,
                                             bool plus_to_space) {
  if (raw.size() > kMaxUnwrapInputLength || HasEscapedControlInRawToken(raw)) {
    return std::nullopt;
  }
  std::string out;
  out.reserve(raw.size());
  for (size_t i = 0; i < raw.size(); ++i) {
    const char c = raw[i];
    if (c == '%') {
      if (i + 2u >= raw.size()) {
        return std::nullopt;
      }
      const int hi = HexValue(raw[i + 1u]);
      const int lo = HexValue(raw[i + 2u]);
      if (hi < 0 || lo < 0) {
        return std::nullopt;
      }
      const unsigned char byte = static_cast<unsigned char>((hi << 4) | lo);
      if (byte < 0x20u || byte == 0x7Fu) {
        return std::nullopt;
      }
      out.push_back(static_cast<char>(byte));
      i += 2u;
    } else if (plus_to_space && c == '+') {
      out.push_back(' ');
    } else {
      out.push_back(c);
    }
  }
  return out;
}

// Extracts the unique value of query parameter `key` (case-sensitive or ASCII
// case-insensitive match). Returns std::nullopt if missing, duplicated, or
// containing escaped control bytes.
std::optional<std::string> ExtractUniqueQueryParam(
    std::string_view query,
    std::string_view wanted_key,
    bool percent_decode,
    bool* saw_duplicate = nullptr) {
  bool found = false;
  std::string_view raw_value;
  size_t pos = 0;
  while (pos <= query.size()) {
    const size_t amp = query.find('&', pos);
    const std::string_view pair = (amp == std::string_view::npos)
                                      ? query.substr(pos)
                                      : query.substr(pos, amp - pos);
    const size_t eq = pair.find('=');
    const std::string_view key =
        (eq == std::string_view::npos) ? pair : pair.substr(0, eq);
    if (EqualsIgnoreCaseAscii(key, wanted_key)) {
      if (found) {
        if (saw_duplicate) {
          *saw_duplicate = true;
        }
        return std::nullopt;
      }
      found = true;
      raw_value =
          (eq == std::string_view::npos) ? std::string_view()
                                         : pair.substr(eq + 1u);
    }
    if (amp == std::string_view::npos) {
      break;
    }
    pos = amp + 1u;
  }
  if (!found || raw_value.empty()) {
    return std::nullopt;
  }
  if (!percent_decode) {
    return std::string(raw_value);
  }
  return PercentDecodeOnce(raw_value, /*plus_to_space=*/false);
}

// Proofpoint URL Defense v2 decoder:
// '_' -> '/', and '-HH' (two hex digits) -> decoded byte (single pass).
std::optional<std::string> DecodeProofpointV2(std::string_view encoded) {
  if (encoded.empty() || encoded.size() > kMaxUnwrapInputLength) {
    return std::nullopt;
  }
  std::string out;
  out.reserve(encoded.size());
  for (size_t i = 0; i < encoded.size(); ++i) {
    const char c = encoded[i];
    if (c == '_') {
      out.push_back('/');
    } else if (c == '-' && i + 2u < encoded.size() &&
               IsHexDigit(encoded[i + 1u]) && IsHexDigit(encoded[i + 2u])) {
      const unsigned char byte = static_cast<unsigned char>(
          (HexValue(encoded[i + 1u]) << 4) | HexValue(encoded[i + 2u]));
      if (byte <= 0x20u || byte == 0x7Fu) {
        return std::nullopt;
      }
      out.push_back(static_cast<char>(byte));
      i += 2u;
    } else {
      out.push_back(c);
    }
  }
  return out;
}

int Base64DigitValue(char c) {
  if (c >= 'A' && c <= 'Z') {
    return c - 'A';
  }
  if (c >= 'a' && c <= 'z') {
    return 26 + (c - 'a');
  }
  if (c >= '0' && c <= '9') {
    return 52 + (c - '0');
  }
  if (c == '+' || c == '-') {
    return 62;
  }
  if (c == '/' || c == '_') {
    return 63;
  }
  return -1;
}

std::optional<std::string> DecodeBase64Url(std::string_view input) {
  if (input.empty() || input.size() > 4096u) {
    return std::nullopt;
  }
  // Strip optional trailing '=' padding (at most 2).
  size_t pad = 0;
  while (!input.empty() && input.back() == '=' && pad < 2u) {
    input.remove_suffix(1u);
    ++pad;
  }
  if (input.empty() || (input.size() % 4u) == 1u) {
    return std::nullopt;
  }
  std::string out;
  out.reserve((input.size() * 3u) / 4u + 1u);
  uint32_t acc = 0;
  int bits = 0;
  for (char c : input) {
    const int val = Base64DigitValue(c);
    if (val < 0) {
      return std::nullopt;
    }
    acc = (acc << 6) | static_cast<uint32_t>(val);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<char>((acc >> bits) & 0xFFu));
    }
  }
  return out;
}

// Linear, non-recursive extractor for string value of JSON key `"e"` in
// Substack's `/redirect/2/<base64url>` payload (e.g. `{"e":"https://..."}`).
std::optional<std::string> ExtractFlatJsonStringField(std::string_view json,
                                                      std::string_view key) {
  if (json.size() < 6u || json.size() > 4096u || json.front() != '{') {
    return std::nullopt;
  }
  auto parse_json_string = [&](size_t& pos, std::string* out) -> bool {
    if (pos >= json.size() || json[pos] != '"') {
      return false;
    }
    ++pos;
    out->clear();
    while (pos < json.size()) {
      const char c = json[pos++];
      if (c == '"') {
        return true;
      }
      if (c == '\\') {
        if (pos >= json.size()) {
          return false;
        }
        const char esc = json[pos++];
        if (esc == '"' || esc == '\\' || esc == '/') {
          out->push_back(esc);
        } else if (esc == 'u') {
          if (pos + 4u > json.size()) {
            return false;
          }
          uint32_t cp = 0;
          for (size_t k = 0; k < 4u; ++k) {
            const int hv = HexValue(json[pos++]);
            if (hv < 0) {
              return false;
            }
            cp = (cp << 4) | static_cast<uint32_t>(hv);
          }
          if (cp < 0x20u || cp >= 0x7Fu) {
            return false;
          }
          out->push_back(static_cast<char>(cp));
        } else {
          return false;
        }
      } else {
        if (static_cast<unsigned char>(c) < 0x20u) {
          return false;
        }
        out->push_back(c);
      }
    }
    return false;
  };

  auto skip_ws = [&](size_t& pos) {
    while (pos < json.size() &&
           (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' ||
            json[pos] == '\n')) {
      ++pos;
    }
  };

  size_t pos = 1u;
  int depth = 0;
  while (pos < json.size()) {
    skip_ws(pos);
    if (pos >= json.size() || (depth == 0 && json[pos] == '}')) {
      break;
    }
    if (json[pos] == ',') {
      ++pos;
      continue;
    }
    if (depth == 0 && json[pos] == '"') {
      std::string field_name;
      if (!parse_json_string(pos, &field_name)) {
        return std::nullopt;
      }
      skip_ws(pos);
      if (pos >= json.size() || json[pos] != ':') {
        return std::nullopt;
      }
      ++pos;
      skip_ws(pos);
      if (pos < json.size() && json[pos] == '"') {
        std::string field_val;
        if (!parse_json_string(pos, &field_val)) {
          return std::nullopt;
        }
        if (field_name == key) {
          return field_val;
        }
        continue;
      }
    }
    const char ch = json[pos++];
    if (ch == '{' || ch == '[') {
      ++depth;
      if (depth > 8) {
        return std::nullopt;
      }
    } else if (ch == '}' || ch == ']') {
      --depth;
      if (depth < 0) {
        return std::nullopt;
      }
    } else if (ch == '"') {
      --pos;
      std::string ignored;
      if (!parse_json_string(pos, &ignored)) {
        return std::nullopt;
      }
    }
  }
  return std::nullopt;
}

// ---------------------------------------------------------------------------
// Domain Matchers (Google, Amazon, eBay, AliExpress, Spotify, TikTok)
// ---------------------------------------------------------------------------

bool MatchesBrandAllowedSuffixes(std::string_view host_lower,
                                 std::string_view brand,
                                 const std::string_view* suffixes_begin,
                                 const std::string_view* suffixes_end) {
  std::string dot_brand;
  dot_brand.reserve(brand.size() + 2u);
  dot_brand.push_back('.');
  dot_brand.append(brand);
  dot_brand.push_back('.');

  size_t suffix_pos = std::string_view::npos;
  if (host_lower.size() > brand.size() + 1u && host_lower.starts_with(brand) &&
      host_lower[brand.size()] == '.') {
    suffix_pos = brand.size() + 1u;
  } else {
    const size_t idx = host_lower.rfind(dot_brand);
    if (idx != std::string_view::npos) {
      suffix_pos = idx + dot_brand.size();
    }
  }
  if (suffix_pos == std::string_view::npos || suffix_pos >= host_lower.size()) {
    return false;
  }
  const std::string_view suffix = host_lower.substr(suffix_pos);
  return std::binary_search(suffixes_begin, suffixes_end, suffix);
}

bool IsGoogleHost(std::string_view host_lower) {
  static constexpr std::array<std::string_view, 48> kGoogleTlds = {
      "ae",     "at",     "be",     "ca",     "ch",     "cl",
      "co.id",  "co.il",  "co.in",  "co.jp",  "co.kr",  "co.nz",
      "co.th",  "co.uk",  "co.za",  "com",    "com.ar", "com.au",
      "com.br", "com.co", "com.eg", "com.hk", "com.mx", "com.my",
      "com.pe", "com.ph", "com.pk", "com.sa", "com.sg", "com.tr",
      "com.tw", "com.ua", "com.vn", "cz",     "de",     "dk",
      "es",     "fi",     "fr",     "gr",     "hu",     "ie",
      "it",     "nl",     "no",     "pl",     "pt",     "ro",
  };
  if (MatchesBrandAllowedSuffixes(host_lower, "google", kGoogleTlds.data(),
                                  kGoogleTlds.data() + kGoogleTlds.size())) {
    return true;
  }
  static constexpr std::array<std::string_view, 3> kGoogleExtra = {
      "ru",
      "se",
      "sk",
  };
  return MatchesBrandAllowedSuffixes(host_lower, "google", kGoogleExtra.data(),
                                     kGoogleExtra.data() + kGoogleExtra.size());
}

bool IsAmazonHost(std::string_view host_lower) {
  static constexpr std::array<std::string_view, 23> kAmazonTlds = {
      "ae",     "ca",     "co.jp",  "co.uk",  "co.za",  "com",
      "com.au", "com.be", "com.br", "com.mx", "com.tr", "de",
      "eg",     "es",     "fr",     "ie",     "in",     "it",
      "nl",     "pl",     "sa",     "se",     "sg",
  };
  return MatchesBrandAllowedSuffixes(host_lower, "amazon", kAmazonTlds.data(),
                                     kAmazonTlds.data() + kAmazonTlds.size());
}

bool IsEbayHost(std::string_view host_lower) {
  static constexpr std::array<std::string_view, 18> kEbayTlds = {
      "at",     "be",     "ca",     "ch",     "co.uk",  "com",
      "com.au", "com.hk", "com.my", "com.sg", "de",     "es",
      "fr",     "ie",     "it",     "nl",     "ph",     "pl",
  };
  return MatchesBrandAllowedSuffixes(host_lower, "ebay", kEbayTlds.data(),
                                     kEbayTlds.data() + kEbayTlds.size());
}

bool IsAliExpressHost(std::string_view host_lower) {
  return HasDotBoundaryDomain(host_lower, "aliexpress.com") ||
         HasDotBoundaryDomain(host_lower, "aliexpress.us") ||
         HasDotBoundaryDomain(host_lower, "aliexpress.ru");
}

bool IsSpotifyHost(std::string_view host_lower) {
  return HasDotBoundaryDomain(host_lower, "spotify.com");
}

bool IsTikTokHost(std::string_view host_lower) {
  return HasDotBoundaryDomain(host_lower, "tiktok.com");
}

// ---------------------------------------------------------------------------
// Single-Hop Redirector / AMP Extraction
// ---------------------------------------------------------------------------

struct HopExtraction {
  bool matched_rule = false;
  UnwrapRuleKind rule = UnwrapRuleKind::kNone;
  std::string raw_target;
  UnwrapRejectReason error = UnwrapRejectReason::kNone;
};

HopExtraction ExtractSingleRedirectorHop(const ParsedHttpUrl& url) {
  HopExtraction hop;
  const std::string_view host = url.host;
  const std::string_view path = url.path;

  // 1. Outlook / Microsoft SafeLinks (*.safelinks.protection.outlook.com ?url=)
  if (HasDotBoundaryDomain(host, "safelinks.protection.outlook.com")) {
    hop.matched_rule = true;
    hop.rule = UnwrapRuleKind::kOutlookSafeLinks;
    bool dup = false;
    auto target =
        ExtractUniqueQueryParam(url.query, "url", /*percent_decode=*/true, &dup);
    if (!target) {
      hop.error = UnwrapRejectReason::kMalformedPayload;
      return hop;
    }
    hop.raw_target = std::move(*target);
    return hop;
  }

  // 2. Proofpoint URL Defense v2 (urldefense.proofpoint.com/v2/url?u=...)
  if (HasDotBoundaryDomain(host, "urldefense.proofpoint.com") &&
      (path == "/v2/url" || path == "/v2/url/")) {
    hop.matched_rule = true;
    hop.rule = UnwrapRuleKind::kProofpointV2;
    bool dup = false;
    auto u_val =
        ExtractUniqueQueryParam(url.query, "u", /*percent_decode=*/true, &dup);
    if (!u_val) {
      hop.error = UnwrapRejectReason::kMalformedPayload;
      return hop;
    }
    auto decoded = DecodeProofpointV2(*u_val);
    if (!decoded) {
      hop.error = UnwrapRejectReason::kControlCharacters;
      return hop;
    }
    hop.raw_target = std::move(*decoded);
    return hop;
  }

  // 3. Proofpoint URL Defense v3 (urldefense.com/v3/__https://...__;!!...)
  if ((HasDotBoundaryDomain(host, "urldefense.com") ||
       HasDotBoundaryDomain(host, "urldefense.proofpoint.com")) &&
      path.starts_with("/v3/__")) {
    hop.matched_rule = true;
    hop.rule = UnwrapRuleKind::kProofpointV3;
    std::string combined = url.path;
    if (url.has_query) {
      combined.push_back('?');
      combined.append(url.query);
    }
    const size_t start = 6u;  // after "/v3/__"
    const size_t end = combined.find("__;", start);
    if (end == std::string_view::npos || end <= start) {
      hop.error = UnwrapRejectReason::kMalformedPayload;
      return hop;
    }
    const std::string_view extracted =
        std::string_view(combined).substr(start, end - start);
    const std::string_view after_delim =
        std::string_view(combined).substr(end + 3u);
    const size_t bang = after_delim.find('!');
    const std::string_view enc_bytes =
        (bang == std::string_view::npos) ? after_delim
                                         : after_delim.substr(0, bang);
    // If Proofpoint v3 applied '*' character substitution (non-empty enc_bytes
    // and '*' in payload), fail closed rather than emitting a corrupted URL.
    if (!enc_bytes.empty() && extracted.find('*') != std::string_view::npos) {
      hop.error = UnwrapRejectReason::kMalformedPayload;
      return hop;
    }
    hop.raw_target = std::string(extracted);
    return hop;
  }

  // 4. Substack redirectors (/redirect?url=... or /redirect/2/<base64url-json>)
  if (HasDotBoundaryDomain(host, "substack.com")) {
    if (path == "/redirect" || path == "/redirect/") {
      hop.matched_rule = true;
      hop.rule = UnwrapRuleKind::kSubstackRedirect;
      bool dup = false;
      auto target = ExtractUniqueQueryParam(url.query, "url",
                                            /*percent_decode=*/true, &dup);
      if (!target && !dup) {
        target = ExtractUniqueQueryParam(url.query, "u",
                                         /*percent_decode=*/true, &dup);
      }
      if (!target) {
        hop.error = UnwrapRejectReason::kMalformedPayload;
        return hop;
      }
      hop.raw_target = std::move(*target);
      return hop;
    }
    if (path.starts_with("/redirect/2/")) {
      hop.matched_rule = true;
      hop.rule = UnwrapRuleKind::kSubstackRedirect;
      std::string_view token = path.substr(12u);
      const size_t slash = token.find('/');
      if (slash != std::string_view::npos) {
        token = token.substr(0, slash);
      }
      // Substack appends ".<hmac>" after the base64url JSON payload.
      const size_t dot = token.find('.');
      if (dot != std::string_view::npos) {
        token = token.substr(0, dot);
      }
      auto decoded_json = DecodeBase64Url(token);
      if (!decoded_json) {
        hop.error = UnwrapRejectReason::kMalformedPayload;
        return hop;
      }
      auto target = ExtractFlatJsonStringField(*decoded_json, "e");
      if (!target) {
        hop.error = UnwrapRejectReason::kMalformedPayload;
        return hop;
      }
      hop.raw_target = std::move(*target);
      return hop;
    }
  }

  // 5. Medium outbound redirector (medium.com/r?url=... or /r/?url=...)
  if (HasDotBoundaryDomain(host, "medium.com") &&
      (path == "/r" || path == "/r/")) {
    hop.matched_rule = true;
    hop.rule = UnwrapRuleKind::kMediumRedirect;
    bool dup = false;
    auto target =
        ExtractUniqueQueryParam(url.query, "url", /*percent_decode=*/true, &dup);
    if (!target) {
      hop.error = UnwrapRejectReason::kMalformedPayload;
      return hop;
    }
    hop.raw_target = std::move(*target);
    return hop;
  }

  // 6. Google /url (?q=... or ?url=...) and Google AMP (/amp/s/<host>/...)
  if (IsGoogleHost(host)) {
    if (path == "/url" || path == "/url/") {
      hop.matched_rule = true;
      hop.rule = UnwrapRuleKind::kGoogleUrlRedirect;
      bool dup_q = false;
      auto q_val = ExtractUniqueQueryParam(url.query, "q",
                                           /*percent_decode=*/true, &dup_q);
      if (dup_q) {
        hop.error = UnwrapRejectReason::kMalformedPayload;
        return hop;
      }
      if (q_val && !q_val->empty()) {
        hop.raw_target = std::move(*q_val);
        return hop;
      }
      bool dup_u = false;
      auto u_val = ExtractUniqueQueryParam(url.query, "url",
                                           /*percent_decode=*/true, &dup_u);
      if (!u_val) {
        hop.error = UnwrapRejectReason::kMalformedPayload;
        return hop;
      }
      hop.raw_target = std::move(*u_val);
      return hop;
    }
    if (path.starts_with("/amp/s/") && path.size() > 7u) {
      hop.matched_rule = true;
      hop.rule = UnwrapRuleKind::kAmpViewer;
      std::string_view target_part = path.substr(7u);
      if (target_part.empty() || target_part.front() == '/' ||
          target_part.find("://") != std::string_view::npos) {
        hop.error = UnwrapRejectReason::kMalformedPayload;
        return hop;
      }
      std::string built = "https://";
      built.append(target_part);
      if (url.has_query) {
        built.push_back('?');
        built.append(url.query);
      }
      if (url.has_fragment) {
        built.push_back('#');
        built.append(url.fragment);
      }
      hop.raw_target = std::move(built);
      return hop;
    }
  }

  // 7. AMP CDN project (*.cdn.ampproject.org/c/s/, /v/s/, /i/s/, /c/, /v/)
  if (HasDotBoundaryDomain(host, "cdn.ampproject.org") &&
      host != "cdn.ampproject.org") {
    std::string_view prefix;
    std::string target_scheme;
    if (path.starts_with("/c/s/")) {
      prefix = "/c/s/";
      target_scheme = "https://";
    } else if (path.starts_with("/v/s/")) {
      prefix = "/v/s/";
      target_scheme = "https://";
    } else if (path.starts_with("/i/s/")) {
      prefix = "/i/s/";
      target_scheme = "https://";
    } else if (path.starts_with("/c/")) {
      prefix = "/c/";
      target_scheme = "http://";
    } else if (path.starts_with("/v/")) {
      prefix = "/v/";
      target_scheme = "http://";
    }
    if (!prefix.empty() && path.size() > prefix.size()) {
      hop.matched_rule = true;
      hop.rule = UnwrapRuleKind::kAmpViewer;
      std::string_view target_part = path.substr(prefix.size());
      if (target_part.empty() || target_part.front() == '/' ||
          target_part.find("://") != std::string_view::npos) {
        hop.error = UnwrapRejectReason::kMalformedPayload;
        return hop;
      }
      std::string built = target_scheme;
      built.append(target_part);
      if (url.has_query) {
        built.push_back('?');
        built.append(url.query);
      }
      if (url.has_fragment) {
        built.push_back('#');
        built.append(url.fragment);
      }
      hop.raw_target = std::move(built);
      return hop;
    }
  }

  return hop;
}

// ---------------------------------------------------------------------------
// ClearURLs Protected-Flow Guard & Domain-Scoped Canonicalizers
// ---------------------------------------------------------------------------

bool IsProtectedFlowUrl(const ParsedHttpUrl& url) {
  const std::string path_lower = ToLowerAscii(url.path);
  const std::string query_lower = ToLowerAscii(url.query);

  // Never alter unsubscribe / email preference / email webview flows.
  constexpr std::array<std::string_view, 5> kUnsubTokens = {
      "unsubscribe", "emailwebview", "/email-preferences", "/optout",
      "/opt-out",
  };
  for (std::string_view tok : kUnsubTokens) {
    if (path_lower.find(tok) != std::string::npos ||
        query_lower.find(tok) != std::string::npos) {
      return true;
    }
  }

  // Never alter OAuth, OIDC, SAML, SSO, login, or checkout/payment paths.
  constexpr std::array<std::string_view, 29> kProtectedPathSegments = {
      "/oauth",         "/authorize", "/auth/",      "/login",   "/signin",
      "/sign-in",       "/sso",       "/saml",       "/oidc",    "/ap/signin",
      "/ap/oauth",      "/callback",  "/token",      "/consent", "/verify",
      "/2fa",           "/mfa",       "/challenge",  "/checkout", "/cart",
      "/gp/buy",        "/gp/cart",   "/buy/",       "/pay/",    "/payment",
      "/billing",       "/order/",    "/orders",     "/order-details",
  };
  for (std::string_view seg : kProtectedPathSegments) {
    if (path_lower.find(seg) != std::string::npos) {
      return true;
    }
  }
  if (path_lower == "/pay" || path_lower == "/order") {
    return true;
  }

  // Never alter URLs carrying OAuth / SAML query parameters.
  if (!query_lower.empty()) {
    size_t pos = 0;
    while (pos <= query_lower.size()) {
      const size_t amp = query_lower.find('&', pos);
      const std::string_view pair =
          (amp == std::string::npos) ? std::string_view(query_lower).substr(pos)
                                     : std::string_view(query_lower)
                                           .substr(pos, amp - pos);
      const size_t eq = pair.find('=');
      const std::string_view key =
          (eq == std::string_view::npos) ? pair : pair.substr(0, eq);
      if (key == "client_id" || key == "redirect_uri" ||
          key == "response_type" || key == "code_challenge" ||
          key == "samlrequest" || key == "samlresponse" ||
          key == "relaystate" || key == "oauth_token" || key == "id_token") {
        return true;
      }
      if (amp == std::string::npos) {
        break;
      }
      pos = amp + 1u;
    }
  }
  return false;
}

bool IsValidAmazonAsin(std::string_view seg) {
  if (seg.size() != 10u) {
    return false;
  }
  for (char c : seg) {
    if (!IsAsciiAlphaNum(c)) {
      return false;
    }
  }
  return true;
}

bool IsAllDigitsInRange(std::string_view seg, size_t min_len, size_t max_len) {
  if (seg.size() < min_len || seg.size() > max_len) {
    return false;
  }
  for (char c : seg) {
    if (!IsAsciiDigit(c)) {
      return false;
    }
  }
  return true;
}

bool CanonicalizeAmazonPath(std::string* path) {
  if (!path || path->empty()) {
    return false;
  }
  // Scan path segments linearly for /dp/<ASIN> or /gp/product/<ASIN>.
  std::vector<std::string_view> segs;
  size_t pos = 0;
  while (pos < path->size()) {
    if ((*path)[pos] == '/') {
      ++pos;
      continue;
    }
    const size_t slash = path->find('/', pos);
    const std::string_view seg =
        (slash == std::string::npos)
            ? std::string_view(*path).substr(pos)
            : std::string_view(*path).substr(pos, slash - pos);
    if (!seg.empty()) {
      segs.push_back(seg);
    }
    if (slash == std::string::npos) {
      break;
    }
    pos = slash + 1u;
  }

  for (size_t i = 0; i < segs.size(); ++i) {
    if (EqualsIgnoreCaseAscii(segs[i], "dp") && i + 1u < segs.size() &&
        IsValidAmazonAsin(segs[i + 1u])) {
      std::string canonical = "/dp/";
      canonical.append(segs[i + 1u]);
      if (*path != canonical) {
        *path = std::move(canonical);
        return true;
      }
      return false;
    }
    if (EqualsIgnoreCaseAscii(segs[i], "gp") && i + 2u < segs.size() &&
        EqualsIgnoreCaseAscii(segs[i + 1u], "product") &&
        IsValidAmazonAsin(segs[i + 2u])) {
      std::string canonical = "/dp/";
      canonical.append(segs[i + 2u]);
      if (*path != canonical) {
        *path = std::move(canonical);
        return true;
      }
      return false;
    }
  }

  // Strip trailing /ref=... segment on non-product Amazon paths (e.g. /s/ref=...).
  const size_t ref_pos = path->rfind("/ref=");
  if (ref_pos != std::string::npos && ref_pos > 0u) {
    path->erase(ref_pos);
    return true;
  }
  return false;
}

bool CanonicalizeEbayPath(std::string* path) {
  if (!path || path->empty()) {
    return false;
  }
  std::vector<std::string_view> segs;
  size_t pos = 0;
  while (pos < path->size()) {
    if ((*path)[pos] == '/') {
      ++pos;
      continue;
    }
    const size_t slash = path->find('/', pos);
    const std::string_view seg =
        (slash == std::string::npos)
            ? std::string_view(*path).substr(pos)
            : std::string_view(*path).substr(pos, slash - pos);
    if (!seg.empty()) {
      segs.push_back(seg);
    }
    if (slash == std::string::npos) {
      break;
    }
    pos = slash + 1u;
  }
  for (size_t i = 0; i < segs.size(); ++i) {
    if (!EqualsIgnoreCaseAscii(segs[i], "itm")) {
      continue;
    }
    // /itm/<id> or /itm/<title-slug>/<id>
    if (i + 1u < segs.size() && IsAllDigitsInRange(segs[i + 1u], 6u, 18u)) {
      std::string canonical = "/itm/";
      canonical.append(segs[i + 1u]);
      if (*path != canonical) {
        *path = std::move(canonical);
        return true;
      }
      return false;
    }
    if (i + 2u < segs.size() && IsAllDigitsInRange(segs[i + 2u], 6u, 18u)) {
      std::string canonical = "/itm/";
      canonical.append(segs[i + 2u]);
      if (*path != canonical) {
        *path = std::move(canonical);
        return true;
      }
      return false;
    }
  }
  return false;
}

bool IsSortedKeyInArray(std::string_view key_lower,
                        const std::string_view* begin,
                        const std::string_view* end) {
  return std::binary_search(begin, end, key_lower);
}

bool ShouldStripAmazonParam(std::string_view key_lower) {
  if (key_lower.starts_with("pd_rd_") || key_lower.starts_with("pf_rd_")) {
    return true;
  }
  static constexpr std::array<std::string_view, 21> kKeys = {
      "ascsubtag", "camp",       "content-id", "creative", "creativeasin",
      "crid",      "dchild",     "dib",        "dib_tag",  "ie",
      "linkcode",  "linkid",     "qid",        "qualifier", "ref",
      "ref_",      "rnid",       "sbo",        "sprefix",  "sr",
      "tag",
  };
  return IsSortedKeyInArray(key_lower, kKeys.data(), kKeys.data() + kKeys.size());
}

bool ShouldStripEbayParam(std::string_view key_lower) {
  if (key_lower.starts_with("utm_")) {
    return true;
  }
  static constexpr std::array<std::string_view, 16> kKeys = {
      "_trkparms", "_trksid", "amdata",   "campid", "customid", "epid",
      "fbclid",    "gclid",   "hash",     "itmmeta", "itmprp",  "mkcid",
      "mkevt",     "mkrid",   "norover",  "toolid",
  };
  return IsSortedKeyInArray(key_lower, kKeys.data(), kKeys.data() + kKeys.size());
}

bool ShouldStripAliExpressParam(std::string_view key_lower) {
  if (key_lower.starts_with("utm_") || key_lower.starts_with("aff_")) {
    return true;
  }
  static constexpr std::array<std::string_view, 25> kKeys = {
      "afsmartredirect", "algo_exp_id", "algo_pvid",     "biztype",
      "btsid",           "businesstype", "clickid",      "curpageloguid",
      "gatewayadapt",    "gps-id",      "pdp_ext_f",     "pdp_npi",
      "platform",        "pvid",        "rd",            "scm",
      "scm-url",         "scm_id",      "shareid",       "sk",
      "social_params",   "sourcetype",  "spm",           "spreadtype",
      "ws_ab_test",
  };
  return IsSortedKeyInArray(key_lower, kKeys.data(), kKeys.data() + kKeys.size());
}

bool ShouldStripSpotifyParam(std::string_view key_lower) {
  if (key_lower.starts_with("utm_")) {
    return true;
  }
  static constexpr std::array<std::string_view, 6> kKeys = {
      "context", "dl_branch", "nd", "pi", "pt", "si",
  };
  return IsSortedKeyInArray(key_lower, kKeys.data(), kKeys.data() + kKeys.size());
}

bool ShouldStripTikTokParam(std::string_view key_lower) {
  if (key_lower.starts_with("utm_") || key_lower.starts_with("share_")) {
    return true;
  }
  static constexpr std::array<std::string_view, 15> kKeys = {
      "_d",            "_r",            "_t",
      "checksum",      "is_copy_url",   "is_from_webapp",
      "refer",         "referer_url",   "referer_video_id",
      "sec_uid",       "sec_user_id",   "sender_device",
      "sender_web_id", "social_sharing", "tt_from",
  };
  return IsSortedKeyInArray(key_lower, kKeys.data(), kKeys.data() + kKeys.size());
}

bool ShouldStripEmailMarketingParam(std::string_view key_lower) {
  static constexpr std::array<std::string_view, 8> kKeys = {
      "__hsfp", "__hssc", "__hstc", "_hsenc",
      "_hsmi",  "hsctatracking", "mc_cid", "mc_eid",
  };
  return IsSortedKeyInArray(key_lower, kKeys.data(), kKeys.data() + kKeys.size());
}

void ApplyClearUrlsRules(ParsedHttpUrl* url, UnwrapResult* result) {
  if (!url || !url->valid || IsProtectedFlowUrl(*url)) {
    return;
  }

  const bool is_amazon = IsAmazonHost(url->host);
  const bool is_ebay = IsEbayHost(url->host);
  const bool is_aliexpress = IsAliExpressHost(url->host);
  const bool is_spotify = IsSpotifyHost(url->host);
  const bool is_tiktok = IsTikTokHost(url->host);

  UnwrapRuleKind domain_rule = UnwrapRuleKind::kNone;
  bool domain_changed = false;
  if (is_amazon) {
    domain_rule = UnwrapRuleKind::kClearUrlsAmazon;
    if (CanonicalizeAmazonPath(&url->path)) {
      result->canonicalized_path = true;
      domain_changed = true;
    }
  } else if (is_ebay) {
    domain_rule = UnwrapRuleKind::kClearUrlsEbay;
    if (CanonicalizeEbayPath(&url->path)) {
      result->canonicalized_path = true;
      domain_changed = true;
    }
  } else if (is_aliexpress) {
    domain_rule = UnwrapRuleKind::kClearUrlsAliExpress;
  } else if (is_spotify) {
    domain_rule = UnwrapRuleKind::kClearUrlsSpotify;
  } else if (is_tiktok) {
    domain_rule = UnwrapRuleKind::kClearUrlsTikTok;
  }

  bool email_marketing_changed = false;
  if (url->has_query && !url->query.empty()) {
    std::vector<std::string_view> kept;
    size_t stripped_here = 0;
    size_t pos = 0;
    while (pos <= url->query.size()) {
      const size_t amp = url->query.find('&', pos);
      const std::string_view pair =
          (amp == std::string::npos) ? std::string_view(url->query).substr(pos)
                                     : std::string_view(url->query)
                                           .substr(pos, amp - pos);
      const size_t eq = pair.find('=');
      const std::string_view key =
          (eq == std::string_view::npos) ? pair : pair.substr(0, eq);

      bool strip = false;
      if (!key.empty() && key.size() <= 64u) {
        const std::string key_lower = ToLowerAscii(key);
        if (is_amazon && ShouldStripAmazonParam(key_lower)) {
          strip = true;
          domain_changed = true;
        } else if (is_ebay && ShouldStripEbayParam(key_lower)) {
          strip = true;
          domain_changed = true;
        } else if (is_aliexpress && ShouldStripAliExpressParam(key_lower)) {
          strip = true;
          domain_changed = true;
        } else if (is_spotify && ShouldStripSpotifyParam(key_lower)) {
          strip = true;
          domain_changed = true;
        } else if (is_tiktok && ShouldStripTikTokParam(key_lower)) {
          strip = true;
          domain_changed = true;
        } else if (ShouldStripEmailMarketingParam(key_lower)) {
          strip = true;
          email_marketing_changed = true;
        }
      }

      if (strip) {
        ++stripped_here;
      } else if (!pair.empty()) {
        kept.push_back(pair);
      }

      if (amp == std::string::npos) {
        break;
      }
      pos = amp + 1u;
    }

    if (stripped_here > 0u) {
      result->stripped_param_count += stripped_here;
      if (kept.empty()) {
        url->has_query = false;
        url->query.clear();
      } else {
        std::string rebuilt;
        rebuilt.reserve(url->query.size());
        for (size_t i = 0; i < kept.size(); ++i) {
          if (i > 0u) {
            rebuilt.push_back('&');
          }
          rebuilt.append(kept[i]);
        }
        url->query = std::move(rebuilt);
      }
    }
  }

  auto push_rule = [&](UnwrapRuleKind kind) {
    if (kind == UnwrapRuleKind::kNone) {
      return;
    }
    if (result->primary_rule == UnwrapRuleKind::kNone) {
      result->primary_rule = kind;
    }
    if (std::ranges::find(result->applied_rules, kind) ==
        result->applied_rules.end()) {
      result->applied_rules.push_back(kind);
    }
  };

  if (domain_changed) {
    push_rule(domain_rule);
  }
  if (email_marketing_changed) {
    push_rule(UnwrapRuleKind::kClearUrlsEmailMarketing);
  }
}

}  // namespace

bool ValidateUnwrappedTargetUrl(std::string_view candidate_url,
                                bool allow_http,
                                std::string* normalized_out,
                                UnwrapRejectReason* reason_out) {
  UnwrapRejectReason reason = UnwrapRejectReason::kNone;
  const ParsedHttpUrl parsed = ParseAndValidateHttpUrl(
      candidate_url, allow_http, kMaxUnwrapOutputLength, &reason);
  if (reason_out) {
    *reason_out = reason;
  }
  if (!parsed.valid) {
    return false;
  }
  if (normalized_out) {
    *normalized_out = parsed.Reconstruct();
  }
  return true;
}

UnwrapResult UnwrapUrl(std::string_view raw_url) {
  UnwrapResult result;
  result.unwrapped_url = std::string(raw_url);

  if (raw_url.empty()) {
    result.reject_reason = UnwrapRejectReason::kInvalidInput;
    return result;
  }
  if (raw_url.size() > kMaxUnwrapInputLength) {
    result.reject_reason = UnwrapRejectReason::kTooLong;
    return result;
  }

  // Allow http:// input only to track whether the initial URL was HTTP;
  // an https:// input can never downgrade to http:// at any hop.
  const bool initial_is_http = StartsWithIgnoreCaseAscii(raw_url, "http://");
  UnwrapRejectReason init_reason = UnwrapRejectReason::kNone;
  ParsedHttpUrl current = ParseAndValidateHttpUrl(
      raw_url, /*allow_http=*/initial_is_http, kMaxUnwrapInputLength,
      &init_reason);
  if (!current.valid) {
    result.reject_reason = init_reason;
    return result;
  }

  result.source_host = current.host;
  result.destination_host = current.host;

  // Once any URL in the chain is https://, disallow any downgrade to http://.
  bool allow_http = (current.scheme == "http");
  std::set<std::string> seen;
  seen.insert(current.Reconstruct());

  for (int depth = 0; depth <= kMaxUnwrapDepth; ++depth) {
    const HopExtraction hop = ExtractSingleRedirectorHop(current);
    if (!hop.matched_rule) {
      break;
    }
    if (depth == kMaxUnwrapDepth) {
      // Recursion depth > 4: reject the whole chain cleanly.
      result.modified = false;
      result.unwrapped_url = std::string(raw_url);
      result.destination_host = result.source_host;
      result.hop_count = 0;
      result.applied_rules.clear();
      result.primary_rule = UnwrapRuleKind::kNone;
      result.reject_reason = UnwrapRejectReason::kMaxDepthExceeded;
      return result;
    }
    if (hop.error != UnwrapRejectReason::kNone) {
      result.modified = false;
      result.unwrapped_url = std::string(raw_url);
      result.destination_host = result.source_host;
      result.hop_count = 0;
      result.applied_rules.clear();
      result.primary_rule = UnwrapRuleKind::kNone;
      result.reject_reason = hop.error;
      return result;
    }

    UnwrapRejectReason target_reason = UnwrapRejectReason::kNone;
    ParsedHttpUrl next = ParseAndValidateHttpUrl(
        hop.raw_target, allow_http, kMaxUnwrapOutputLength, &target_reason);
    if (!next.valid) {
      result.modified = false;
      result.unwrapped_url = std::string(raw_url);
      result.destination_host = result.source_host;
      result.hop_count = 0;
      result.applied_rules.clear();
      result.primary_rule = UnwrapRuleKind::kNone;
      result.reject_reason = target_reason;
      return result;
    }

    const std::string next_spec = next.Reconstruct();
    if (!seen.insert(next_spec).second) {
      result.modified = false;
      result.unwrapped_url = std::string(raw_url);
      result.destination_host = result.source_host;
      result.hop_count = 0;
      result.applied_rules.clear();
      result.primary_rule = UnwrapRuleKind::kNone;
      result.reject_reason = UnwrapRejectReason::kRedirectLoop;
      return result;
    }

    if (next.scheme == "https") {
      allow_http = false;
    }
    if (result.primary_rule == UnwrapRuleKind::kNone) {
      result.primary_rule = hop.rule;
    }
    result.applied_rules.push_back(hop.rule);
    ++result.hop_count;
    current = std::move(next);
  }

  // Apply ClearURLs domain-scoped rules to the validated destination URL.
  ApplyClearUrlsRules(&current, &result);

  if (result.hop_count == 0 && !result.canonicalized_path &&
      result.stripped_param_count == 0u) {
    result.modified = false;
    result.unwrapped_url = std::string(raw_url);
    result.destination_host = result.source_host;
    return result;
  }

  const std::string final_url = current.Reconstruct();
  if (final_url.size() > kMaxUnwrapOutputLength) {
    result.modified = false;
    result.unwrapped_url = std::string(raw_url);
    result.destination_host = result.source_host;
    result.reject_reason = UnwrapRejectReason::kTooLong;
    return result;
  }

  result.modified = (final_url != raw_url);
  result.unwrapped_url = result.modified ? final_url : std::string(raw_url);
  result.destination_host = current.host;
  return result;
}

std::string_view UnwrapRuleKindToString(UnwrapRuleKind kind) {
  switch (kind) {
    case UnwrapRuleKind::kNone:
      return "none";
    case UnwrapRuleKind::kOutlookSafeLinks:
      return "outlook_safelinks";
    case UnwrapRuleKind::kProofpointV2:
      return "proofpoint_v2";
    case UnwrapRuleKind::kProofpointV3:
      return "proofpoint_v3";
    case UnwrapRuleKind::kSubstackRedirect:
      return "substack_redirect";
    case UnwrapRuleKind::kMediumRedirect:
      return "medium_redirect";
    case UnwrapRuleKind::kGoogleUrlRedirect:
      return "google_url_redirect";
    case UnwrapRuleKind::kAmpViewer:
      return "amp_viewer";
    case UnwrapRuleKind::kClearUrlsAmazon:
      return "clearurls_amazon";
    case UnwrapRuleKind::kClearUrlsEbay:
      return "clearurls_ebay";
    case UnwrapRuleKind::kClearUrlsAliExpress:
      return "clearurls_aliexpress";
    case UnwrapRuleKind::kClearUrlsSpotify:
      return "clearurls_spotify";
    case UnwrapRuleKind::kClearUrlsTikTok:
      return "clearurls_tiktok";
    case UnwrapRuleKind::kClearUrlsEmailMarketing:
      return "clearurls_email_marketing";
  }
  return "none";
}

std::string_view UnwrapRejectReasonToString(UnwrapRejectReason reason) {
  switch (reason) {
    case UnwrapRejectReason::kNone:
      return "none";
    case UnwrapRejectReason::kInvalidInput:
      return "invalid_input";
    case UnwrapRejectReason::kTooLong:
      return "too_long";
    case UnwrapRejectReason::kUnsupportedScheme:
      return "unsupported_scheme";
    case UnwrapRejectReason::kSchemeDowngrade:
      return "scheme_downgrade";
    case UnwrapRejectReason::kEmbeddedCredentials:
      return "embedded_credentials";
    case UnwrapRejectReason::kControlCharacters:
      return "control_characters";
    case UnwrapRejectReason::kPrivateOrLoopbackHost:
      return "private_or_loopback_host";
    case UnwrapRejectReason::kInvalidHost:
      return "invalid_host";
    case UnwrapRejectReason::kMaxDepthExceeded:
      return "max_depth_exceeded";
    case UnwrapRejectReason::kRedirectLoop:
      return "redirect_loop";
    case UnwrapRejectReason::kMalformedPayload:
      return "malformed_payload";
  }
  return "invalid_input";
}

}  // namespace boring::privacy
