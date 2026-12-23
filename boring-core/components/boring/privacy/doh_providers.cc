// Copyright 2026 boring. BSD style license.

#include "components/boring/privacy/doh_providers.h"

#include <array>
#include <cstdint>
#include <string>
#include <string_view>

namespace boring {

namespace {

constexpr std::array<DohProviderPreset, 3> kDohPresets = {{
    {
        kDohProviderIdQuad9,
        "Quad9 Filtered",
        "dns.quad9.net",
        "https://dns.quad9.net/dns-query",
        true,
        true,
        "Default. Blocks known malware and phishing domains over encrypted "
        "DNS.",
    },
    {
        kDohProviderIdCloudflare,
        "Cloudflare (1.1.1.1)",
        "cloudflare-dns.com",
        "https://cloudflare-dns.com/dns-query",
        false,
        false,
        "Fast encrypted DNS resolver without malware or phishing filtering.",
    },
    {
        kDohProviderIdMullvad,
        "Mullvad DNS",
        "dns.mullvad.net",
        "https://dns.mullvad.net/dns-query",
        false,
        false,
        "No-logging encrypted DNS resolver without threat filtering.",
    },
}};

char AsciiLower(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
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

bool IsAsciiDigit(char c) {
  return c >= '0' && c <= '9';
}

bool IsHexDigit(char c) {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
         (c >= 'A' && c <= 'F');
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

bool ParseStrictIpv4(std::string_view host, std::array<uint8_t, 4>* out) {
  size_t pos = 0;
  for (size_t octet_idx = 0; octet_idx < 4; ++octet_idx) {
    if (pos >= host.size()) {
      return false;
    }
    const size_t dot =
        (octet_idx < 3) ? host.find('.', pos) : std::string_view::npos;
    if (octet_idx < 3 && dot == std::string_view::npos) {
      return false;
    }
    const std::string_view part =
        (octet_idx < 3) ? host.substr(pos, dot - pos) : host.substr(pos);
    if (part.empty() || part.size() > 3) {
      return false;
    }
    if (part.size() > 1 && part[0] == '0') {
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
    (*out)[octet_idx] = static_cast<uint8_t>(val);
    pos = (octet_idx < 3) ? (dot + 1) : host.size();
  }
  return pos == host.size();
}

bool IsNonPublicIpv4(const std::array<uint8_t, 4>& ip) {
  const uint8_t a = ip[0];
  const uint8_t b = ip[1];
  const uint8_t c = ip[2];
  // 0.0.0.0/8 (unspecified / "this" network)
  if (a == 0) {
    return true;
  }
  // 10.0.0.0/8 (RFC 1918 private)
  if (a == 10) {
    return true;
  }
  // 100.64.0.0/10 (RFC 6598 CGNAT)
  if (a == 100 && b >= 64 && b <= 127) {
    return true;
  }
  // 127.0.0.0/8 (loopback)
  if (a == 127) {
    return true;
  }
  // 169.254.0.0/16 (link-local & cloud metadata)
  if (a == 169 && b == 254) {
    return true;
  }
  // 172.16.0.0/12 (RFC 1918 private)
  if (a == 172 && b >= 16 && b <= 31) {
    return true;
  }
  // 192.0.0.0/24 (IETF protocol assignments) and 192.0.2.0/24 (TEST-NET-1)
  if (a == 192 && b == 0 && (c == 0 || c == 2)) {
    return true;
  }
  // 192.168.0.0/16 (RFC 1918 private)
  if (a == 192 && b == 168) {
    return true;
  }
  // 198.18.0.0/15 (benchmarking) and 198.51.100.0/24 (TEST-NET-2)
  if (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100))) {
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

bool ParseStrictIpv6(std::string_view text, std::array<uint16_t, 8>* out) {
  if (text.empty() || text.size() > 45) {
    return false;
  }
  // Reject zone IDs like %eth0.
  if (text.find('%') != std::string_view::npos) {
    return false;
  }

  std::array<uint16_t, 8> head{};
  std::array<uint16_t, 8> tail{};
  size_t head_count = 0;
  size_t tail_count = 0;
  bool seen_double_colon = false;

  size_t i = 0;
  if (text.starts_with("::")) {
    seen_double_colon = true;
    i = 2;
    if (i == text.size()) {
      out->fill(0);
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

    // Embedded dotted IPv4 suffix (only valid at the end).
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
      if (seen_double_colon) {
        if (head_count + tail_count + 2 > 8) {
          return false;
        }
        tail[tail_count++] = hi;
        tail[tail_count++] = lo;
      } else {
        if (head_count + 2 > 8) {
          return false;
        }
        head[head_count++] = hi;
        head[head_count++] = lo;
      }
      i = text.size();
      break;
    }

    if (token.size() > 4) {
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
    if (seen_double_colon) {
      if (head_count + tail_count + 1 > 8) {
        return false;
      }
      tail[tail_count++] = group;
    } else {
      if (head_count + 1 > 8) {
        return false;
      }
      head[head_count++] = group;
    }

    if (colon == std::string_view::npos) {
      break;
    }
    i = colon + 1;
    if (i == text.size()) {
      return false;  // trailing single colon
    }
    if (text[i] == ':') {
      if (seen_double_colon) {
        return false;  // more than one ::
      }
      seen_double_colon = true;
      ++i;
      if (i == text.size()) {
        break;
      }
      if (text[i] == ':') {
        return false;  // triple colon
      }
    }
  }

  if (seen_double_colon) {
    if (head_count + tail_count >= 8) {
      return false;
    }
    out->fill(0);
    for (size_t k = 0; k < head_count; ++k) {
      (*out)[k] = head[k];
    }
    const size_t tail_start = 8 - tail_count;
    for (size_t k = 0; k < tail_count; ++k) {
      (*out)[tail_start + k] = tail[k];
    }
    return true;
  }

  if (head_count != 8) {
    return false;
  }
  *out = head;
  return true;
}

bool IsNonPublicIpv6(const std::array<uint16_t, 8>& g) {
  const bool first_six_zero = g[0] == 0 && g[1] == 0 && g[2] == 0 &&
                              g[3] == 0 && g[4] == 0 && g[5] == 0;
  // :: (unspecified) and ::1 (loopback)
  if (first_six_zero && g[6] == 0 && (g[7] == 0 || g[7] == 1)) {
    return true;
  }
  // ::ffff:0:0/96 (IPv4-mapped IPv6)
  if (g[0] == 0 && g[1] == 0 && g[2] == 0 && g[3] == 0 && g[4] == 0 &&
      g[5] == 0xffffu) {
    const std::array<uint8_t, 4> mapped = {
        static_cast<uint8_t>(g[6] >> 8),
        static_cast<uint8_t>(g[6] & 0xffu),
        static_cast<uint8_t>(g[7] >> 8),
        static_cast<uint8_t>(g[7] & 0xffu),
    };
    return IsNonPublicIpv4(mapped);
  }
  // 64:ff9b::/96 (NAT64 well-known prefix embedding IPv4)
  if (g[0] == 0x0064u && g[1] == 0xff9bu && g[2] == 0 && g[3] == 0 &&
      g[4] == 0 && g[5] == 0) {
    const std::array<uint8_t, 4> mapped = {
        static_cast<uint8_t>(g[6] >> 8),
        static_cast<uint8_t>(g[6] & 0xffu),
        static_cast<uint8_t>(g[7] >> 8),
        static_cast<uint8_t>(g[7] & 0xffu),
    };
    return IsNonPublicIpv4(mapped);
  }
  // fc00::/7 (Unique Local Address)
  if ((g[0] & 0xfe00u) == 0xfc00u) {
    return true;
  }
  // fe80::/10 (Link-local) and fec0::/10 (Site-local deprecated)
  if ((g[0] & 0xffc0u) == 0xfe80u || (g[0] & 0xffc0u) == 0xfec0u) {
    return true;
  }
  // ff00::/8 (Multicast)
  if ((g[0] & 0xff00u) == 0xff00u) {
    return true;
  }
  // 2001:db8::/32 (Documentation)
  if (g[0] == 0x2001u && g[1] == 0x0db8u) {
    return true;
  }
  return false;
}

bool HasDisallowedLocalSuffix(std::string_view host_lower) {
  static constexpr std::array<std::string_view, 4> kLocalSuffixes = {
      ".local",
      ".localhost",
      ".internal",
      ".home.arpa",
  };
  if (host_lower == "localhost") {
    return true;
  }
  for (std::string_view suffix : kLocalSuffixes) {
    if (host_lower.ends_with(suffix)) {
      return true;
    }
  }
  return false;
}

bool IsValidPublicHostname(std::string_view host_lower) {
  if (host_lower.empty() || host_lower.size() > 253) {
    return false;
  }
  if (host_lower.front() == '.' || host_lower.back() == '.') {
    return false;
  }
  size_t label_count = 0;
  std::string_view last_label;
  size_t pos = 0;
  while (pos < host_lower.size()) {
    const size_t dot = host_lower.find('.', pos);
    const std::string_view label =
        (dot == std::string_view::npos) ? host_lower.substr(pos)
                                        : host_lower.substr(pos, dot - pos);
    if (label.empty() || label.size() > 63) {
      return false;
    }
    if (label.front() == '-' || label.back() == '-') {
      return false;
    }
    for (char c : label) {
      const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                      c == '-';
      if (!ok) {
        return false;
      }
    }
    ++label_count;
    last_label = label;
    if (dot == std::string_view::npos) {
      break;
    }
    pos = dot + 1;
  }
  if (label_count < 2 || last_label.size() < 2) {
    return false;
  }
  // Final TLD label must contain at least one ASCII letter (blocks numeric /
  // octal / hex / shorthand IP forms such as 127.1 or 0177.0.0.1).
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
  // Reject hex-encoded shorthand IPv4 labels like 0x7f.0x01.
  if (last_label.starts_with("0x")) {
    bool all_hex = true;
    for (char c : last_label.substr(2)) {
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
  if (port_str.empty() || port_str.size() > 5 || port_str[0] == '0') {
    return false;
  }
  uint32_t value = 0;
  for (char c : port_str) {
    if (!IsAsciiDigit(c)) {
      return false;
    }
    value = value * 10u + static_cast<uint32_t>(c - '0');
  }
  if (value == 0 || value > 65535u) {
    return false;
  }
  *out_port = static_cast<uint16_t>(value);
  return true;
}

bool HasInvalidPercentOrPathTraversal(std::string_view path_and_query) {
  // Check percent-escapes across the full remainder, and check path traversal
  // on the path portion before any '?' or '{'.
  std::string decoded;
  decoded.reserve(path_and_query.size());
  for (size_t i = 0; i < path_and_query.size(); ++i) {
    if (path_and_query[i] == '%') {
      if (i + 2 >= path_and_query.size()) {
        return true;
      }
      const int hi = HexValue(path_and_query[i + 1]);
      const int lo = HexValue(path_and_query[i + 2]);
      if (hi < 0 || lo < 0) {
        return true;
      }
      const unsigned char byte =
          static_cast<unsigned char>((hi << 4) | lo);
      if (byte == 0 || byte < 0x20 || byte == 0x7f || byte == '\\') {
        return true;
      }
      decoded.push_back(static_cast<char>(byte));
      i += 2;
    } else {
      decoded.push_back(path_and_query[i]);
    }
  }

  auto check_segments = [](std::string_view text) -> bool {
    const size_t q = text.find_first_of("?{");
    const std::string_view path =
        (q == std::string_view::npos) ? text : text.substr(0, q);
    size_t pos = 0;
    while (pos < path.size()) {
      const size_t slash = path.find('/', pos);
      const std::string_view seg =
          (slash == std::string_view::npos) ? path.substr(pos)
                                            : path.substr(pos, slash - pos);
      if (seg == ".." || seg == ".") {
        return true;
      }
      if (slash == std::string_view::npos) {
        break;
      }
      pos = slash + 1;
    }
    return false;
  };

  if (check_segments(path_and_query) || check_segments(decoded)) {
    return true;
  }
  // Catch double-encoded traversal like %252e%252e.
  const std::string low = ToLowerAscii(path_and_query);
  if (low.find("%252e") != std::string::npos ||
      low.find("%255c") != std::string::npos) {
    return true;
  }
  return false;
}

bool ValidateRfc6570PathAndQuery(std::string_view remainder) {
  bool seen_question = false;
  int dns_var_count = 0;

  for (size_t i = 0; i < remainder.size(); ++i) {
    const char c = remainder[i];
    if (c == '}') {
      return false;
    }
    if (c == '?') {
      seen_question = true;
      continue;
    }
    if (c == '{') {
      const size_t close = remainder.find('}', i + 1);
      if (close == std::string_view::npos) {
        return false;
      }
      const std::string_view expr = remainder.substr(i + 1, close - i - 1);
      if (expr.empty() || expr.find('{') != std::string_view::npos) {
        return false;
      }
      if (expr == "?dns") {
        if (seen_question) {
          return false;
        }
        seen_question = true;
        ++dns_var_count;
      } else if (expr == "&dns") {
        if (!seen_question) {
          return false;
        }
        ++dns_var_count;
      } else if (expr == "dns" || expr == "/dns") {
        ++dns_var_count;
      } else {
        return false;
      }
      if (dns_var_count > 1) {
        return false;
      }
      i = close;
    }
  }
  return true;
}

}  // namespace

std::span<const DohProviderPreset> GetDohProviderPresets() {
  return kDohPresets;
}

const DohProviderPreset& DefaultDohProvider() {
  return kDohPresets[0];
}

const DohProviderPreset* LookupDohProviderById(std::string_view id) {
  for (const DohProviderPreset& preset : kDohPresets) {
    if (EqualsIgnoreCaseAscii(preset.id, id)) {
      return &preset;
    }
  }
  return nullptr;
}

std::string IdentifyDohProviderFromTemplate(std::string_view doh_templates) {
  std::string_view single_token;
  size_t token_count = 0;
  size_t pos = 0;
  while (pos < doh_templates.size()) {
    while (pos < doh_templates.size() &&
           (doh_templates[pos] == ' ' || doh_templates[pos] == '\t' ||
            doh_templates[pos] == '\r' || doh_templates[pos] == '\n')) {
      ++pos;
    }
    if (pos >= doh_templates.size()) {
      break;
    }
    const size_t start = pos;
    while (pos < doh_templates.size() && doh_templates[pos] != ' ' &&
           doh_templates[pos] != '\t' && doh_templates[pos] != '\r' &&
           doh_templates[pos] != '\n') {
      ++pos;
    }
    single_token = doh_templates.substr(start, pos - start);
    ++token_count;
    if (token_count > 1) {
      return kDohProviderIdCustom;
    }
  }

  if (token_count == 0) {
    return std::string();
  }

  const DohTemplateValidationResult parsed =
      ValidateCustomDohTemplate(single_token);
  if (!parsed.valid) {
    return kDohProviderIdCustom;
  }

  std::string_view candidate = parsed.normalized_template;
  if (candidate.ends_with("{?dns}")) {
    candidate.remove_suffix(6);
  }
  for (const DohProviderPreset& preset : kDohPresets) {
    if (candidate == preset.uri_template) {
      return std::string(preset.id);
    }
  }
  return kDohProviderIdCustom;
}

DohTemplateValidationResult ValidateCustomDohTemplate(
    std::string_view raw_template) {
  DohTemplateValidationResult result;

  if (raw_template.empty() || raw_template.size() > kMaxDohTemplateLength) {
    result.error = DohTemplateError::kEmptyOrTooLong;
    result.detail =
        "Enter an HTTPS DNS-over-HTTPS template up to 512 characters.";
    return result;
  }

  for (unsigned char c : raw_template) {
    if (c <= 0x20 || c >= 0x7f || c == '\\' || c == '"' || c == '\'' ||
        c == '<' || c == '>' || c == '#' || c == '`') {
      result.error = DohTemplateError::kInvalidCharacters;
      result.detail =
          "Remove spaces, control characters, quotes, or fragments from the "
          "template.";
      return result;
    }
  }

  if (raw_template.size() >= 7 &&
      EqualsIgnoreCaseAscii(raw_template.substr(0, 7), "http://")) {
    result.error = DohTemplateError::kInsecureScheme;
    result.detail =
        "Secure DNS requires an https:// address. Unencrypted http:// is not "
        "allowed.";
    return result;
  }

  if (raw_template.size() < 8 ||
      !EqualsIgnoreCaseAscii(raw_template.substr(0, 8), "https://")) {
    result.error = DohTemplateError::kInvalidScheme;
    result.detail = "Secure DNS templates must start with https://.";
    return result;
  }

  const std::string_view after_scheme = raw_template.substr(8);
  const size_t path_start = after_scheme.find_first_of("/?");
  const std::string_view authority =
      (path_start == std::string_view::npos)
          ? after_scheme
          : after_scheme.substr(0, path_start);
  const std::string_view remainder =
      (path_start == std::string_view::npos) ? std::string_view()
                                             : after_scheme.substr(path_start);

  if (authority.empty()) {
    result.error = DohTemplateError::kInvalidHost;
    result.detail = "Enter a valid Secure DNS resolver hostname.";
    return result;
  }
  if (authority.find('@') != std::string_view::npos) {
    result.error = DohTemplateError::kEmbeddedCredentials;
    result.detail =
        "Usernames and passwords cannot be embedded in a Secure DNS address.";
    return result;
  }
  if (authority.find('{') != std::string_view::npos ||
      authority.find('}') != std::string_view::npos) {
    result.error = DohTemplateError::kInvalidTemplateSyntax;
    result.detail =
        "URI template variables are not allowed in the resolver hostname.";
    return result;
  }

  std::string canonical_host;
  uint16_t port = 0;

  if (authority.front() == '[') {
    const size_t close_bracket = authority.find(']');
    if (close_bracket == std::string_view::npos) {
      result.error = DohTemplateError::kInvalidHost;
      result.detail = "Malformed IPv6 address in Secure DNS template.";
      return result;
    }
    const std::string_view ipv6_text = authority.substr(1, close_bracket - 1);
    std::array<uint16_t, 8> ipv6_groups{};
    if (!ParseStrictIpv6(ipv6_text, &ipv6_groups)) {
      result.error = DohTemplateError::kInvalidHost;
      result.detail = "Invalid IPv6 address in Secure DNS template.";
      return result;
    }
    if (IsNonPublicIpv6(ipv6_groups)) {
      result.error = DohTemplateError::kPrivateOrLoopbackHost;
      result.detail =
          "Private, loopback, or link-local IP addresses cannot be used as a "
          "Secure DNS template.";
      return result;
    }
    const std::string_view after_bracket = authority.substr(close_bracket + 1);
    if (!after_bracket.empty()) {
      if (after_bracket.front() != ':' ||
          !ParsePort(after_bracket.substr(1), &port)) {
        result.error = DohTemplateError::kInvalidPort;
        result.detail = "Invalid port number in Secure DNS template.";
        return result;
      }
    }
    canonical_host = "[" + ToLowerAscii(ipv6_text) + "]";
  } else {
    const size_t colon = authority.find(':');
    std::string_view host_part = authority;
    if (colon != std::string_view::npos) {
      if (authority.find(':', colon + 1) != std::string_view::npos) {
        result.error = DohTemplateError::kInvalidHost;
        result.detail = "Wrap IPv6 addresses in brackets, such as [2620:fe::fe].";
        return result;
      }
      host_part = authority.substr(0, colon);
      if (!ParsePort(authority.substr(colon + 1), &port)) {
        result.error = DohTemplateError::kInvalidPort;
        result.detail = "Invalid port number in Secure DNS template.";
        return result;
      }
    }

    const std::string host_lower = ToLowerAscii(host_part);
    std::array<uint8_t, 4> ipv4{};
    if (ParseStrictIpv4(host_lower, &ipv4)) {
      if (IsNonPublicIpv4(ipv4)) {
        result.error = DohTemplateError::kPrivateOrLoopbackHost;
        result.detail =
            "Private, loopback, or link-local IP addresses cannot be used as a "
            "Secure DNS template.";
        return result;
      }
      canonical_host = host_lower;
    } else {
      if (HasDisallowedLocalSuffix(host_lower)) {
        result.error = DohTemplateError::kPrivateOrLoopbackHost;
        result.detail =
            "Local or internal hostnames cannot be used as a Secure DNS "
            "template.";
        return result;
      }
      if (!IsValidPublicHostname(host_lower)) {
        result.error = DohTemplateError::kInvalidHost;
        result.detail = "Enter a valid public resolver domain or IP address.";
        return result;
      }
      canonical_host = host_lower;
    }
  }

  if (remainder.empty() || remainder.front() != '/') {
    result.error = DohTemplateError::kMissingPath;
    result.detail =
        "Include the resolver endpoint path (for example /dns-query).";
    return result;
  }

  if (HasInvalidPercentOrPathTraversal(remainder)) {
    result.error = DohTemplateError::kPathTraversal;
    result.detail =
        "Secure DNS template path contains invalid escapes or traversal.";
    return result;
  }

  if (!ValidateRfc6570PathAndQuery(remainder)) {
    result.error = DohTemplateError::kInvalidTemplateSyntax;
    result.detail =
        "Invalid RFC 6570 URI template expression. Use {?dns} or omit it for "
        "POST.";
    return result;
  }

  result.valid = true;
  result.error = DohTemplateError::kOk;
  result.host =
      (!canonical_host.empty() && canonical_host.front() == '[' &&
       canonical_host.back() == ']')
          ? canonical_host.substr(1, canonical_host.size() - 2)
          : canonical_host;
  result.normalized_template = "https://" + canonical_host;
  if (port != 0 && port != 443) {
    result.normalized_template += ":" + std::to_string(port);
  }
  result.normalized_template.append(remainder);
  return result;
}

const char* DohTemplateErrorToString(DohTemplateError error) {
  switch (error) {
    case DohTemplateError::kOk:
      return "ok";
    case DohTemplateError::kEmptyOrTooLong:
      return "empty_or_too_long";
    case DohTemplateError::kInvalidCharacters:
      return "invalid_characters";
    case DohTemplateError::kInsecureScheme:
      return "insecure_scheme";
    case DohTemplateError::kInvalidScheme:
      return "invalid_scheme";
    case DohTemplateError::kEmbeddedCredentials:
      return "embedded_credentials";
    case DohTemplateError::kInvalidHost:
      return "invalid_host";
    case DohTemplateError::kPrivateOrLoopbackHost:
      return "private_or_loopback_host";
    case DohTemplateError::kInvalidPort:
      return "invalid_port";
    case DohTemplateError::kMissingPath:
      return "missing_path";
    case DohTemplateError::kPathTraversal:
      return "path_traversal";
    case DohTemplateError::kInvalidTemplateSyntax:
      return "invalid_template_syntax";
  }
  return "unknown";
}

}  // namespace boring
