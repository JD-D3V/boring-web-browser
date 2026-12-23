// Copyright 2026 boring. BSD style license.

#include "components/boring/containers/container_proxy.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace boring::containers {

namespace {

constexpr std::string_view kStorageDir = "Storage";
constexpr std::string_view kExtDir = "ext";
constexpr std::string_view kContainerDomain = "boring_container";

char ToLowerAsciiChar(char c) {
  if (c >= 'A' && c <= 'Z') {
    return static_cast<char>(c - 'A' + 'a');
  }
  return c;
}

char ToUpperAsciiChar(char c) {
  if (c >= 'a' && c <= 'z') {
    return static_cast<char>(c - 'a' + 'A');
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

bool IsAsciiDigit(char c) {
  return c >= '0' && c <= '9';
}

bool IsLowerAlpha(char c) {
  return c >= 'a' && c <= 'z';
}

bool IsLowerAlphaNum(char c) {
  return IsLowerAlpha(c) || IsAsciiDigit(c);
}

bool IsHexDigit(char c) {
  return IsAsciiDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

bool HasControlOrNonAscii(std::string_view s) {
  for (unsigned char c : s) {
    if (c < 0x20 || c >= 0x7F) {
      return true;
    }
  }
  return false;
}

bool HasForbiddenProxyChars(std::string_view s) {
  for (unsigned char uc : s) {
    if (uc < 0x20 || uc >= 0x7F) {
      return true;
    }
    const char c = static_cast<char>(uc);
    if (c == ';' || c == ',' || c == '"' || c == '\'' || c == '\\' ||
        c == ' ' || c == '=') {
      return true;
    }
  }
  return false;
}

std::string_view TrimAsciiSpaces(std::string_view s) {
  while (!s.empty() && s.front() == ' ') {
    s.remove_prefix(1);
  }
  while (!s.empty() && s.back() == ' ') {
    s.remove_suffix(1);
  }
  return s;
}

bool IsValidPort(uint16_t port) {
  return port >= 1;
}

bool ParseStrictPort(std::string_view s, uint16_t* out_port) {
  if (s.empty() || s.size() > 5) {
    return false;
  }
  if (s.size() > 1 && s.front() == '0') {
    return false;
  }
  uint32_t value = 0;
  for (char c : s) {
    if (!IsAsciiDigit(c)) {
      return false;
    }
    value = value * 10u + static_cast<uint32_t>(c - '0');
    if (value > 65535u) {
      return false;
    }
  }
  if (value == 0u) {
    return false;
  }
  *out_port = static_cast<uint16_t>(value);
  return true;
}

bool IsStrictIpv4Literal(std::string_view s) {
  if (s.empty() || s.size() > 15) {
    return false;
  }
  size_t octets = 0;
  size_t pos = 0;
  while (pos <= s.size()) {
    const size_t dot = s.find('.', pos);
    const size_t end = (dot == std::string_view::npos) ? s.size() : dot;
    const std::string_view part = s.substr(pos, end - pos);
    if (part.empty() || part.size() > 3) {
      return false;
    }
    // Reject leading zeros (e.g. 010) to avoid octal interpretation bugs.
    if (part.size() > 1 && part.front() == '0') {
      return false;
    }
    uint32_t val = 0;
    for (char c : part) {
      if (!IsAsciiDigit(c)) {
        return false;
      }
      val = val * 10u + static_cast<uint32_t>(c - '0');
    }
    if (val > 255u) {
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

bool LooksNumericOnlyWithDots(std::string_view s) {
  if (s.empty()) {
    return false;
  }
  for (char c : s) {
    if (!IsAsciiDigit(c) && c != '.') {
      return false;
    }
  }
  return true;
}

bool IsStrictIpv6Body(std::string_view body) {
  // Minimum IPv6 literal is "::" (2 chars); max is 45 chars (mapped IPv4).
  if (body.size() < 2 || body.size() > 45) {
    return false;
  }
  if (body.find(':') == std::string_view::npos) {
    return false;
  }
  if (body.find(":::") != std::string_view::npos) {
    return false;
  }
  // Reject leading/trailing single colon.
  if (body.front() == ':' && body[1] != ':') {
    return false;
  }
  if (body.back() == ':' && body[body.size() - 2] != ':') {
    return false;
  }

  const size_t double_colon = body.find("::");
  const bool has_compression = (double_colon != std::string_view::npos);
  if (has_compression &&
      body.find("::", double_colon + 2) != std::string_view::npos) {
    return false;
  }

  auto count_groups = [](std::string_view segment, bool allow_ipv4_tail,
                         size_t* out_groups) -> bool {
    if (segment.empty()) {
      *out_groups = 0;
      return true;
    }
    size_t groups = 0;
    size_t pos = 0;
    while (pos <= segment.size()) {
      const size_t colon = segment.find(':', pos);
      const bool is_last = (colon == std::string_view::npos);
      const size_t end = is_last ? segment.size() : colon;
      const std::string_view token = segment.substr(pos, end - pos);
      if (token.empty()) {
        return false;
      }
      if (token.find('.') != std::string_view::npos) {
        if (!is_last || !allow_ipv4_tail || !IsStrictIpv4Literal(token)) {
          return false;
        }
        groups += 2;
      } else {
        if (token.size() > 4) {
          return false;
        }
        for (char c : token) {
          if (!IsHexDigit(c)) {
            return false;
          }
        }
        ++groups;
      }
      if (is_last) {
        break;
      }
      pos = colon + 1;
    }
    *out_groups = groups;
    return true;
  };

  if (has_compression) {
    size_t left_groups = 0;
    size_t right_groups = 0;
    const std::string_view left = body.substr(0, double_colon);
    const std::string_view right = body.substr(double_colon + 2);
    if (!count_groups(left, /*allow_ipv4_tail=*/false, &left_groups) ||
        !count_groups(right, /*allow_ipv4_tail=*/true, &right_groups)) {
      return false;
    }
    // "::" must compress at least one 16-bit group, so total explicit groups < 8.
    return (left_groups + right_groups) < 8;
  }

  size_t total_groups = 0;
  if (!count_groups(body, /*allow_ipv4_tail=*/true, &total_groups)) {
    return false;
  }
  return total_groups == 8;
}

bool IsValidProxyDnsLabel(std::string_view label) {
  if (label.empty() || label.size() > 63) {
    return false;
  }
  if (label.front() == '-' || label.back() == '-') {
    return false;
  }
  if (label.starts_with("xn--") && label.size() < 5) {
    return false;
  }
  for (char c : label) {
    if (!IsLowerAlphaNum(c) && c != '-') {
      return false;
    }
  }
  return true;
}

bool IsValidProxyHostname(std::string_view lower_host) {
  if (lower_host.empty() || lower_host.size() > kMaxProxyHostLength) {
    return false;
  }
  if (lower_host.front() == '.' || lower_host.back() == '.') {
    return false;
  }
  // Numeric-only dot-separated strings must be valid IPv4 literals, never
  // bogus integers or malformed IPs like "127.0.0.999" or "2130706433".
  if (LooksNumericOnlyWithDots(lower_host)) {
    return IsStrictIpv4Literal(lower_host);
  }
  // Reject 0x... hex IP tricks as bare single-label numeric forms? Keep normal
  // DNS labels valid, and require last label not to be all digits.
  size_t start = 0;
  std::string_view last_label;
  while (start <= lower_host.size()) {
    const size_t dot = lower_host.find('.', start);
    const size_t end = (dot == std::string_view::npos) ? lower_host.size() : dot;
    const std::string_view label = lower_host.substr(start, end - start);
    if (!IsValidProxyDnsLabel(label)) {
      return false;
    }
    last_label = label;
    if (dot == std::string_view::npos) {
      break;
    }
    start = dot + 1;
  }
  bool last_all_digits = !last_label.empty();
  for (char c : last_label) {
    if (!IsAsciiDigit(c)) {
      last_all_digits = false;
      break;
    }
  }
  if (last_all_digits) {
    return false;
  }
  return true;
}

ProxyValidationResult ValidateAndCanonicalizeHost(std::string_view raw_host,
                                                  std::string* canonical_out) {
  if (raw_host.empty()) {
    return {ProxyValidationError::kEmptyHost,
            "Proxy host is required (for example 127.0.0.1 or localhost)."};
  }
  if (raw_host.size() > kMaxProxyHostLength) {
    return {ProxyValidationError::kHostTooLong,
            "Proxy host exceeds maximum allowed length."};
  }
  if (raw_host.find('@') != std::string_view::npos) {
    return {ProxyValidationError::kCredentialsForbidden,
            "Proxy credentials in addresses are not supported. Use a local or "
            "VPN proxy without embedded passwords."};
  }
  if (HasForbiddenProxyChars(raw_host)) {
    return {ProxyValidationError::kControlOrForbiddenChar,
            "Proxy host contains forbidden characters or whitespace."};
  }
  if (raw_host.find('/') != std::string_view::npos ||
      raw_host.find('?') != std::string_view::npos ||
      raw_host.find('#') != std::string_view::npos) {
    return {ProxyValidationError::kInvalidHost,
            "Proxy host must not contain paths, query strings, or fragments."};
  }

  const std::string lower = ToLowerAscii(raw_host);
  if (lower.front() == '[' || lower.back() == ']') {
    if (lower.size() < 4 || lower.front() != '[' || lower.back() != ']') {
      return {ProxyValidationError::kInvalidHost,
              "IPv6 proxy host must be wrapped in matching brackets like "
              "[::1]."};
    }
    const std::string_view inner(lower.data() + 1, lower.size() - 2);
    if (!IsStrictIpv6Body(inner)) {
      return {ProxyValidationError::kInvalidHost,
              "Invalid IPv6 proxy address."};
    }
    if (canonical_out) {
      *canonical_out = lower;
    }
    return {ProxyValidationError::kOk, ""};
  }

  if (lower.find(':') != std::string::npos) {
    if (!IsStrictIpv6Body(lower)) {
      return {ProxyValidationError::kInvalidHost,
              "Invalid IPv6 proxy address."};
    }
    if (canonical_out) {
      *canonical_out = "[" + lower + "]";
    }
    return {ProxyValidationError::kOk, ""};
  }

  if (!IsValidProxyHostname(lower)) {
    return {ProxyValidationError::kInvalidHost,
            "Invalid proxy hostname or IP address."};
  }

  if (canonical_out) {
    *canonical_out = lower;
  }
  return {ProxyValidationError::kOk, ""};
}

bool ValidateAndCanonicalizeBypassRule(std::string_view raw_rule,
                                       std::string* canonical_out) {
  if (raw_rule.empty() || raw_rule.size() > kMaxProxyBypassRuleLength) {
    return false;
  }
  if (raw_rule.find('@') != std::string_view::npos ||
      HasForbiddenProxyChars(raw_rule)) {
    return false;
  }
  if (raw_rule.find("://") != std::string_view::npos ||
      raw_rule.find("//") != std::string_view::npos ||
      raw_rule.find('?') != std::string_view::npos ||
      raw_rule.find('#') != std::string_view::npos) {
    return false;
  }

  const std::string lower = ToLowerAscii(raw_rule);
  if (lower == "<local>" || lower == "<-loopback>") {
    if (canonical_out) {
      *canonical_out = lower;
    }
    return true;
  }
  if (lower.find('<') != std::string::npos ||
      lower.find('>') != std::string::npos) {
    return false;
  }

  // CIDR bypass rule: "<ipv4>/<0..32>" or "<ipv6>/<0..128>" (optional brackets).
  const size_t slash = lower.find('/');
  if (slash != std::string::npos) {
    if (lower.find('/', slash + 1) != std::string::npos) {
      return false;
    }
    const std::string_view addr = std::string_view(lower).substr(0, slash);
    const std::string_view prefix_str = std::string_view(lower).substr(slash + 1);
    if (prefix_str.empty() || prefix_str.size() > 3) {
      return false;
    }
    if (prefix_str.size() > 1 && prefix_str.front() == '0') {
      return false;
    }
    uint32_t prefix_len = 0;
    for (char c : prefix_str) {
      if (!IsAsciiDigit(c)) {
        return false;
      }
      prefix_len = prefix_len * 10u + static_cast<uint32_t>(c - '0');
    }
    if (IsStrictIpv4Literal(addr)) {
      if (prefix_len > 32u) {
        return false;
      }
      if (canonical_out) {
        *canonical_out = lower;
      }
      return true;
    }
    std::string_view ipv6_body = addr;
    if (ipv6_body.size() >= 2 && ipv6_body.front() == '[' &&
        ipv6_body.back() == ']') {
      ipv6_body = ipv6_body.substr(1, ipv6_body.size() - 2);
    }
    if (IsStrictIpv6Body(ipv6_body) && prefix_len <= 128u) {
      if (canonical_out) {
        *canonical_out = std::string(ipv6_body) + "/" + std::string(prefix_str);
      }
      return true;
    }
    return false;
  }

  // Bracketed IPv6 with optional ":port".
  if (lower.front() == '[') {
    const size_t close = lower.find(']');
    if (close == std::string::npos) {
      return false;
    }
    const std::string_view body(lower.data() + 1, close - 1);
    if (!IsStrictIpv6Body(body)) {
      return false;
    }
    if (close + 1 == lower.size()) {
      if (canonical_out) {
        *canonical_out = lower;
      }
      return true;
    }
    if (lower[close + 1] != ':') {
      return false;
    }
    uint16_t port = 0;
    if (!ParseStrictPort(std::string_view(lower).substr(close + 2), &port)) {
      return false;
    }
    if (canonical_out) {
      *canonical_out = lower;
    }
    return true;
  }

  // Bare IPv6 without port (contains more than one ':').
  const size_t first_colon = lower.find(':');
  if (first_colon != std::string::npos &&
      lower.find(':', first_colon + 1) != std::string::npos) {
    if (!IsStrictIpv6Body(lower)) {
      return false;
    }
    if (canonical_out) {
      *canonical_out = "[" + lower + "]";
    }
    return true;
  }

  // Host / suffix / wildcard pattern with optional ":port".
  std::string_view host_part = lower;
  std::string_view port_part;
  if (first_colon != std::string::npos) {
    host_part = std::string_view(lower).substr(0, first_colon);
    port_part = std::string_view(lower).substr(first_colon + 1);
    uint16_t port = 0;
    if (!ParseStrictPort(port_part, &port)) {
      return false;
    }
  }

  std::string_view domain_part = host_part;
  if (domain_part.starts_with("*.")) {
    domain_part.remove_prefix(2);
    if (domain_part.empty() || LooksNumericOnlyWithDots(domain_part)) {
      return false;
    }
  } else if (domain_part.starts_with(".")) {
    domain_part.remove_prefix(1);
    if (domain_part.empty() || LooksNumericOnlyWithDots(domain_part)) {
      return false;
    }
  }

  if (domain_part.find('*') != std::string_view::npos) {
    return false;
  }
  if (!IsValidProxyHostname(domain_part)) {
    return false;
  }

  if (canonical_out) {
    *canonical_out = lower;
  }
  return true;
}

bool LooksLikePacSpec(std::string_view lower_spec) {
  if (lower_spec == "auto" || lower_spec == "wpad" ||
      lower_spec == "pac" || lower_spec.starts_with("pac+") ||
      lower_spec.starts_with("pac://") || lower_spec.starts_with("wpad://") ||
      lower_spec.starts_with("file://") ||
      lower_spec.starts_with("javascript:") ||
      lower_spec.starts_with("data:") || lower_spec.starts_with("ftp://")) {
    return true;
  }
  if (lower_spec.ends_with(".pac") || lower_spec.ends_with(".dat")) {
    return true;
  }
  if (lower_spec.find(".pac?") != std::string_view::npos ||
      lower_spec.find(".pac#") != std::string_view::npos ||
      lower_spec.find("/wpad.dat") != std::string_view::npos) {
    return true;
  }
  return false;
}

// --- Self-contained FIPS 180-4 SHA-256 (zero external deps) ---------------

constexpr uint32_t kSha256K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu,
    0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u,
    0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u,
    0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u,
    0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
    0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
    0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u,
    0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u, 0x1e376c08u,
    0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu,
    0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

uint32_t Rotr32(uint32_t x, uint32_t n) {
  return (x >> n) | (x << (32u - n));
}

void Sha256ProcessBlock(const uint8_t block[64], uint32_t state[8]) {
  uint32_t w[64];
  for (size_t i = 0; i < 16; ++i) {
    w[i] = (static_cast<uint32_t>(block[i * 4]) << 24) |
           (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
           (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
           static_cast<uint32_t>(block[i * 4 + 3]);
  }
  for (size_t i = 16; i < 64; ++i) {
    const uint32_t s0 = Rotr32(w[i - 15], 7) ^ Rotr32(w[i - 15], 18) ^
                        (w[i - 15] >> 3);
    const uint32_t s1 = Rotr32(w[i - 2], 17) ^ Rotr32(w[i - 2], 19) ^
                        (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }

  uint32_t a = state[0];
  uint32_t b = state[1];
  uint32_t c = state[2];
  uint32_t d = state[3];
  uint32_t e = state[4];
  uint32_t f = state[5];
  uint32_t g = state[6];
  uint32_t h = state[7];

  for (size_t i = 0; i < 64; ++i) {
    const uint32_t S1 = Rotr32(e, 6) ^ Rotr32(e, 11) ^ Rotr32(e, 25);
    const uint32_t ch = (e & f) ^ ((~e) & g);
    const uint32_t temp1 = h + S1 + ch + kSha256K[i] + w[i];
    const uint32_t S0 = Rotr32(a, 2) ^ Rotr32(a, 13) ^ Rotr32(a, 22);
    const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    const uint32_t temp2 = S0 + maj;

    h = g;
    g = f;
    f = e;
    e = d + temp1;
    d = c;
    c = b;
    b = a;
    a = temp1 + temp2;
  }

  state[0] += a;
  state[1] += b;
  state[2] += c;
  state[3] += d;
  state[4] += e;
  state[5] += f;
  state[6] += g;
  state[7] += h;
}

std::array<uint8_t, 32> ComputeSha256(std::string_view input) {
  uint32_t state[8] = {
      0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
      0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
  };

  const uint8_t* bytes = reinterpret_cast<const uint8_t*>(input.data());
  size_t remaining = input.size();
  size_t offset = 0;
  while (remaining >= 64) {
    Sha256ProcessBlock(bytes + offset, state);
    offset += 64;
    remaining -= 64;
  }

  uint8_t tail[64] = {};
  for (size_t i = 0; i < remaining; ++i) {
    tail[i] = bytes[offset + i];
  }
  tail[remaining] = 0x80u;
  if (remaining >= 56) {
    Sha256ProcessBlock(tail, state);
    std::fill(std::begin(tail), std::end(tail), static_cast<uint8_t>(0));
  }

  const uint64_t bit_len = static_cast<uint64_t>(input.size()) * 8u;
  for (size_t i = 0; i < 8; ++i) {
    tail[56 + i] = static_cast<uint8_t>((bit_len >> (56u - i * 8u)) & 0xFFu);
  }
  Sha256ProcessBlock(tail, state);

  std::array<uint8_t, 32> digest{};
  for (size_t i = 0; i < 8; ++i) {
    digest[i * 4] = static_cast<uint8_t>((state[i] >> 24) & 0xFFu);
    digest[i * 4 + 1] = static_cast<uint8_t>((state[i] >> 16) & 0xFFu);
    digest[i * 4 + 2] = static_cast<uint8_t>((state[i] >> 8) & 0xFFu);
    digest[i * 4 + 3] = static_cast<uint8_t>(state[i] & 0xFFu);
  }
  return digest;
}

}  // namespace

std::string_view ProxyModeToString(ContainerProxyMode mode) {
  switch (mode) {
    case ContainerProxyMode::kInherit:
      return "inherit";
    case ContainerProxyMode::kDirect:
      return "direct";
    case ContainerProxyMode::kFixedServer:
      return "fixed_server";
  }
  return "inherit";
}

std::optional<ContainerProxyMode> ProxyModeFromString(std::string_view raw) {
  const std::string lower = ToLowerAscii(raw);
  if (lower == "inherit") {
    return ContainerProxyMode::kInherit;
  }
  if (lower == "direct") {
    return ContainerProxyMode::kDirect;
  }
  if (lower == "fixed_server") {
    return ContainerProxyMode::kFixedServer;
  }
  return std::nullopt;
}

std::string_view ProxySchemeToString(ContainerProxyScheme scheme) {
  switch (scheme) {
    case ContainerProxyScheme::kHttp:
      return "http";
    case ContainerProxyScheme::kHttps:
      return "https";
    case ContainerProxyScheme::kSocks4:
      return "socks4";
    case ContainerProxyScheme::kSocks5:
      return "socks5";
  }
  return "socks5";
}

std::optional<ContainerProxyScheme> ProxySchemeFromString(
    std::string_view raw) {
  const std::string lower = ToLowerAscii(raw);
  if (lower == "http") {
    return ContainerProxyScheme::kHttp;
  }
  if (lower == "https") {
    return ContainerProxyScheme::kHttps;
  }
  if (lower == "socks4") {
    return ContainerProxyScheme::kSocks4;
  }
  if (lower == "socks5") {
    return ContainerProxyScheme::kSocks5;
  }
  return std::nullopt;
}

ContainerProxyConfig MakeInheritProxyConfig() {
  return ContainerProxyConfig{};
}

ContainerProxyConfig MakeDirectProxyConfig() {
  ContainerProxyConfig cfg;
  cfg.mode = ContainerProxyMode::kDirect;
  return cfg;
}

ProxyValidationResult ValidateContainerProxyConfig(
    const ContainerProxyConfig& config) {
  switch (config.mode) {
    case ContainerProxyMode::kInherit:
    case ContainerProxyMode::kDirect:
      if (!config.host.empty() || config.port != 0 ||
          !config.bypass_rules.empty()) {
        return {ProxyValidationError::kMalformedSpec,
                "Inherit and Direct proxy modes must not define a proxy host, "
                "port, or bypass rules."};
      }
      return {ProxyValidationError::kOk, ""};
    case ContainerProxyMode::kFixedServer:
      break;
    default:
      return {ProxyValidationError::kInvalidMode, "Unknown proxy mode."};
  }

  switch (config.scheme) {
    case ContainerProxyScheme::kHttp:
    case ContainerProxyScheme::kHttps:
    case ContainerProxyScheme::kSocks4:
    case ContainerProxyScheme::kSocks5:
      break;
    default:
      return {ProxyValidationError::kInvalidScheme, "Unsupported proxy scheme."};
  }

  const ProxyValidationResult host_check =
      ValidateAndCanonicalizeHost(config.host, nullptr);
  if (!host_check.ok()) {
    return host_check;
  }

  if (!IsValidPort(config.port)) {
    return {ProxyValidationError::kInvalidPort,
            "Proxy port must be between 1 and 65535."};
  }

  if (config.bypass_rules.size() > kMaxProxyBypassRules) {
    return {ProxyValidationError::kTooManyBypassRules,
            "Too many proxy bypass rules (maximum 64)."};
  }

  for (const std::string& rule : config.bypass_rules) {
    if (rule.find('@') != std::string::npos) {
      return {ProxyValidationError::kCredentialsForbidden,
              "Bypass rules must not contain credentials."};
    }
    if (HasForbiddenProxyChars(rule)) {
      return {ProxyValidationError::kControlOrForbiddenChar,
              "Bypass rule contains forbidden characters or whitespace."};
    }
    if (!ValidateAndCanonicalizeBypassRule(rule, nullptr)) {
      return {ProxyValidationError::kInvalidBypassRule,
              "Invalid proxy bypass rule entry."};
    }
  }

  return {ProxyValidationError::kOk, ""};
}

ProxyParseResult NormalizeAndValidateContainerProxyConfig(
    const ContainerProxyConfig& config) {
  ProxyParseResult out;
  const ProxyValidationResult check = ValidateContainerProxyConfig(config);
  if (!check.ok()) {
    out.error = check.error;
    out.message = check.message;
    return out;
  }

  if (config.mode != ContainerProxyMode::kFixedServer) {
    out.config.mode = config.mode;
    out.config.scheme = ContainerProxyScheme::kSocks5;
    out.config.host.clear();
    out.config.port = 0;
    out.config.bypass_rules.clear();
    out.error = ProxyValidationError::kOk;
    return out;
  }

  out.config.mode = ContainerProxyMode::kFixedServer;
  out.config.scheme = config.scheme;
  out.config.port = config.port;
  ValidateAndCanonicalizeHost(config.host, &out.config.host);

  std::set<std::string> seen_rules;
  for (const std::string& rule : config.bypass_rules) {
    std::string canonical;
    if (!ValidateAndCanonicalizeBypassRule(rule, &canonical)) {
      out.error = ProxyValidationError::kInvalidBypassRule;
      out.message = "Invalid proxy bypass rule entry.";
      out.config = ContainerProxyConfig{};
      return out;
    }
    if (seen_rules.insert(canonical).second) {
      out.config.bypass_rules.push_back(std::move(canonical));
    }
  }

  out.error = ProxyValidationError::kOk;
  return out;
}

ProxyParseResult ParseContainerProxySpec(std::string_view raw_spec,
                                         std::string_view raw_bypass_rules) {
  ProxyParseResult out;

  if (raw_spec.size() > kMaxProxySpecLength) {
    out.error = ProxyValidationError::kSpecTooLong;
    out.message = "Proxy address exceeds maximum length.";
    return out;
  }
  if (HasControlOrNonAscii(raw_spec)) {
    out.error = ProxyValidationError::kControlOrForbiddenChar;
    out.message =
        "Proxy address must use plain ASCII without control characters or line "
        "breaks.";
    return out;
  }
  if (raw_spec.find('@') != std::string_view::npos) {
    out.error = ProxyValidationError::kCredentialsForbidden;
    out.message =
        "Proxy credentials in addresses are not supported. Use a local or VPN "
        "proxy without embedded passwords.";
    return out;
  }
  const std::string_view trimmed = TrimAsciiSpaces(raw_spec);
  const std::string lower = ToLowerAscii(trimmed);

  // Reject PAC / WPAD and unsupported script URLs explicitly before delimiter
  // checks (e.g. data: URIs containing commas).
  if (LooksLikePacSpec(lower)) {
    out.error = ProxyValidationError::kPacUrlForbidden;
    out.message =
        "Automatic proxy scripts (PAC/WPAD) are disabled for safety. Enter a "
        "fixed http, https, socks4, or socks5 proxy server.";
    return out;
  }

  if (raw_spec.find(';') != std::string_view::npos ||
      raw_spec.find(',') != std::string_view::npos ||
      raw_spec.find('"') != std::string_view::npos ||
      raw_spec.find('\'') != std::string_view::npos ||
      raw_spec.find('\\') != std::string_view::npos ||
      raw_spec.find('=') != std::string_view::npos) {
    out.error = ProxyValidationError::kControlOrForbiddenChar;
    out.message = "Proxy address contains forbidden characters.";
    return out;
  }

  if (trimmed.find(' ') != std::string_view::npos) {
    out.error = ProxyValidationError::kControlOrForbiddenChar;
    out.message = "Proxy address must not contain spaces.";
    return out;
  }

  // Special modes: Inherit and Direct.
  if (lower.empty() || lower == "inherit" || lower == "system" ||
      lower == "default") {
    out.error = ProxyValidationError::kOk;
    out.config = MakeInheritProxyConfig();
    return out;
  }
  if (lower == "direct" || lower == "direct://") {
    out.error = ProxyValidationError::kOk;
    out.config = MakeDirectProxyConfig();
    return out;
  }

  const size_t scheme_sep = lower.find("://");
  if (scheme_sep == std::string::npos) {
    out.error = ProxyValidationError::kMalformedSpec;
    out.message =
        "Include a proxy scheme and port, such as socks5://127.0.0.1:1080.";
    return out;
  }

  const std::string_view scheme_str(lower.data(), scheme_sep);
  const auto scheme = ProxySchemeFromString(scheme_str);
  if (!scheme.has_value()) {
    out.error = ProxyValidationError::kInvalidScheme;
    out.message =
        "Unsupported proxy scheme. Use http://, https://, socks4://, or "
        "socks5://.";
    return out;
  }

  const std::string_view authority =
      std::string_view(lower).substr(scheme_sep + 3);
  if (authority.empty()) {
    out.error = ProxyValidationError::kEmptyHost;
    out.message = "Proxy host and port are required.";
    return out;
  }
  if (authority.find('/') != std::string_view::npos ||
      authority.find('?') != std::string_view::npos ||
      authority.find('#') != std::string_view::npos) {
    out.error = ProxyValidationError::kMalformedSpec;
    out.message =
        "Proxy address must be scheme://host:port with no path or query.";
    return out;
  }

  std::string_view host_token;
  std::string_view port_token;
  if (authority.front() == '[') {
    const size_t close = authority.find(']');
    if (close == std::string_view::npos || close + 1 >= authority.size() ||
        authority[close + 1] != ':') {
      out.error = ProxyValidationError::kInvalidHost;
      out.message =
          "IPv6 proxy address must use bracketed host and port, such as "
          "socks5://[::1]:1080.";
      return out;
    }
    host_token = authority.substr(0, close + 1);
    port_token = authority.substr(close + 2);
  } else {
    const size_t colon = authority.find(':');
    if (colon == std::string_view::npos) {
      out.error = ProxyValidationError::kInvalidPort;
      out.message = "Proxy port is required (1 to 65535).";
      return out;
    }
    if (authority.find(':', colon + 1) != std::string_view::npos) {
      out.error = ProxyValidationError::kInvalidHost;
      out.message =
          "Wrap IPv6 addresses in brackets, such as socks5://[::1]:1080.";
      return out;
    }
    host_token = authority.substr(0, colon);
    port_token = authority.substr(colon + 1);
  }

  std::string canonical_host;
  const ProxyValidationResult host_res =
      ValidateAndCanonicalizeHost(host_token, &canonical_host);
  if (!host_res.ok()) {
    out.error = host_res.error;
    out.message = host_res.message;
    return out;
  }

  uint16_t port = 0;
  if (!ParseStrictPort(port_token, &port)) {
    out.error = ProxyValidationError::kInvalidPort;
    out.message = "Proxy port must be a number between 1 and 65535.";
    return out;
  }

  // Parse optional bypass rules separated by ',' or ';'.
  std::vector<std::string> bypass_rules;
  if (!raw_bypass_rules.empty()) {
    if (raw_bypass_rules.size() >
        kMaxProxyBypassRules * (kMaxProxyBypassRuleLength + 2)) {
      out.error = ProxyValidationError::kTooManyBypassRules;
      out.message = "Proxy bypass list is too long.";
      return out;
    }
    if (HasControlOrNonAscii(raw_bypass_rules) ||
        raw_bypass_rules.find('"') != std::string_view::npos ||
        raw_bypass_rules.find('\'') != std::string_view::npos ||
        raw_bypass_rules.find('\\') != std::string_view::npos ||
        raw_bypass_rules.find('=') != std::string_view::npos) {
      out.error = ProxyValidationError::kControlOrForbiddenChar;
      out.message = "Bypass list contains forbidden characters.";
      return out;
    }
    if (raw_bypass_rules.find('@') != std::string_view::npos) {
      out.error = ProxyValidationError::kCredentialsForbidden;
      out.message = "Bypass list must not contain credentials.";
      return out;
    }

    std::set<std::string> seen;
    size_t pos = 0;
    while (pos <= raw_bypass_rules.size()) {
      const size_t sep = raw_bypass_rules.find_first_of(",;", pos);
      const size_t end =
          (sep == std::string_view::npos) ? raw_bypass_rules.size() : sep;
      const std::string_view item =
          TrimAsciiSpaces(raw_bypass_rules.substr(pos, end - pos));
      if (!item.empty()) {
        if (bypass_rules.size() >= kMaxProxyBypassRules) {
          out.error = ProxyValidationError::kTooManyBypassRules;
          out.message = "Too many proxy bypass rules (maximum 64).";
          return out;
        }
        std::string canonical_rule;
        if (!ValidateAndCanonicalizeBypassRule(item, &canonical_rule)) {
          out.error = ProxyValidationError::kInvalidBypassRule;
          out.message = "Invalid proxy bypass host or CIDR rule.";
          return out;
        }
        if (seen.insert(canonical_rule).second) {
          bypass_rules.push_back(std::move(canonical_rule));
        }
      }
      if (sep == std::string_view::npos) {
        break;
      }
      pos = sep + 1;
    }
  }

  ContainerProxyConfig cfg;
  cfg.mode = ContainerProxyMode::kFixedServer;
  cfg.scheme = *scheme;
  cfg.host = std::move(canonical_host);
  cfg.port = port;
  cfg.bypass_rules = std::move(bypass_rules);

  const ProxyValidationResult final_check = ValidateContainerProxyConfig(cfg);
  if (!final_check.ok()) {
    out.error = final_check.error;
    out.message = final_check.message;
    return out;
  }

  out.error = ProxyValidationError::kOk;
  out.config = std::move(cfg);
  return out;
}

std::string FormatChromiumProxyRules(const ContainerProxyConfig& config) {
  if (config.mode != ContainerProxyMode::kFixedServer) {
    return {};
  }
  const ProxyParseResult normalized =
      NormalizeAndValidateContainerProxyConfig(config);
  if (!normalized.ok()) {
    return {};
  }
  const ContainerProxyConfig& c = normalized.config;
  std::string out;
  out.reserve(16 + c.host.size() + 8);
  out.append(ProxySchemeToString(c.scheme));
  out.append("://");
  out.append(c.host);
  out.push_back(':');
  out.append(std::to_string(c.port));
  return out;
}

std::string FormatBypassRules(const ContainerProxyConfig& config) {
  if (config.mode != ContainerProxyMode::kFixedServer ||
      config.bypass_rules.empty()) {
    return {};
  }
  const ProxyParseResult normalized =
      NormalizeAndValidateContainerProxyConfig(config);
  if (!normalized.ok()) {
    return {};
  }
  std::string out;
  for (size_t i = 0; i < normalized.config.bypass_rules.size(); ++i) {
    if (i > 0) {
      out.push_back(';');
    }
    out.append(normalized.config.bypass_rules[i]);
  }
  return out;
}

std::string FormatContainerProxySpec(const ContainerProxyConfig& config) {
  switch (config.mode) {
    case ContainerProxyMode::kInherit:
      return {};
    case ContainerProxyMode::kDirect:
      return "direct";
    case ContainerProxyMode::kFixedServer:
      return FormatChromiumProxyRules(config);
  }
  return {};
}

std::string FormatShortBadgeLabel(const ContainerProxyConfig& config) {
  switch (config.mode) {
    case ContainerProxyMode::kInherit:
      return {};
    case ContainerProxyMode::kDirect:
      return "Direct";
    case ContainerProxyMode::kFixedServer: {
      if (!ValidateContainerProxyConfig(config).ok()) {
        return {};
      }
      std::string_view label = "SOCKS5";
      switch (config.scheme) {
        case ContainerProxyScheme::kHttp:
          label = "HTTP";
          break;
        case ContainerProxyScheme::kHttps:
          label = "HTTPS";
          break;
        case ContainerProxyScheme::kSocks4:
          label = "SOCKS4";
          break;
        case ContainerProxyScheme::kSocks5:
          label = "SOCKS5";
          break;
      }
      return std::string(label) + " :" + std::to_string(config.port);
    }
  }
  return {};
}

std::string DescribeDnsPrivacyNote(const ContainerProxyConfig& config) {
  switch (config.mode) {
    case ContainerProxyMode::kInherit:
      return "Inherits your system or profile proxy settings. WebRTC follows "
             "your browser privacy policy.";
    case ContainerProxyMode::kDirect:
      return "Direct mode bypasses system proxy settings and uses your "
             "browser DNS and WebRTC privacy settings.";
    case ContainerProxyMode::kFixedServer:
      switch (config.scheme) {
        case ContainerProxyScheme::kSocks5:
          return "SOCKS5 resolves domain names (DNS) through this proxy "
                 "server. WebRTC follows your browser privacy policy.";
        case ContainerProxyScheme::kSocks4:
          return "SOCKS4 resolves domain names (DNS) locally before "
                 "connecting. Use SOCKS5 to resolve DNS through the proxy.";
        case ContainerProxyScheme::kHttp:
        case ContainerProxyScheme::kHttps:
          return "HTTP/HTTPS proxies may resolve some domain names (DNS) "
                 "locally depending on the request. Use SOCKS5 to resolve DNS "
                 "through the proxy.";
      }
  }
  return {};
}

std::string ComputeContainerPartitionPathHex(std::string_view container_id) {
  if (container_id.empty()) {
    return {};
  }
  const std::array<uint8_t, 32> digest = ComputeSha256(container_id);
  static constexpr char kUpperHex[] = "0123456789ABCDEF";
  std::string out;
  out.reserve(kContainerPartitionHashHexLength);
  for (size_t i = 0; i < 6; ++i) {
    const uint8_t b = digest[i];
    out.push_back(kUpperHex[(b >> 4) & 0x0Fu]);
    out.push_back(kUpperHex[b & 0x0Fu]);
  }
  return out;
}

std::optional<std::string> ExtractContainerHashFromRelativePartitionPath(
    std::string_view relative_path) {
  if (relative_path.empty() || relative_path.size() > 256) {
    return std::nullopt;
  }
  if (HasControlOrNonAscii(relative_path)) {
    return std::nullopt;
  }
  // Reject absolute paths, leading/trailing separators, or drive prefixes.
  if (relative_path.front() == '/' || relative_path.front() == '\\' ||
      relative_path.back() == '/' || relative_path.back() == '\\' ||
      relative_path.find(':') != std::string_view::npos) {
    return std::nullopt;
  }

  std::string_view segments[4];
  size_t seg_count = 0;
  size_t pos = 0;
  while (pos <= relative_path.size()) {
    const size_t sep = relative_path.find_first_of("/\\", pos);
    const size_t end =
        (sep == std::string_view::npos) ? relative_path.size() : sep;
    const std::string_view seg = relative_path.substr(pos, end - pos);
    if (seg.empty() || seg == "." || seg == ".." || seg_count >= 4) {
      return std::nullopt;
    }
    segments[seg_count++] = seg;
    if (sep == std::string_view::npos) {
      break;
    }
    pos = sep + 1;
  }

  if (seg_count != 4) {
    return std::nullopt;
  }
  if (segments[0] != kStorageDir || segments[1] != kExtDir ||
      segments[2] != kContainerDomain) {
    return std::nullopt;
  }

  const std::string_view hash_seg = segments[3];
  if (hash_seg.size() != kContainerPartitionHashHexLength) {
    return std::nullopt;
  }

  std::string upper_hex;
  upper_hex.reserve(kContainerPartitionHashHexLength);
  for (char c : hash_seg) {
    if (!IsHexDigit(c)) {
      return std::nullopt;
    }
    upper_hex.push_back(ToUpperAsciiChar(c));
  }
  return upper_hex;
}

}  // namespace boring::containers
