// Copyright 2026 boring. BSD style license.

#include "components/boring/privacy/privacy_shields_v2.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

namespace boring::privacy {

namespace {

// ---------------------------------------------------------------------------
// ASCII & String Helpers
// ---------------------------------------------------------------------------

constexpr char AsciiLower(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

constexpr bool IsAsciiDigit(char c) {
  return c >= '0' && c <= '9';
}

constexpr bool IsAsciiOctalDigit(char c) {
  return c >= '0' && c <= '7';
}

constexpr bool IsAsciiAlpha(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

constexpr bool IsAsciiHex(char c) {
  return IsAsciiDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

constexpr int HexDigitValue(char c) {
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

std::string ToLowerAscii(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (char c : input) {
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

bool HasDotBoundarySuffix(std::string_view host, std::string_view suffix) {
  if (host.size() < suffix.size() || suffix.empty()) {
    return false;
  }
  if (host.size() == suffix.size()) {
    return host == suffix;
  }
  const size_t offset = host.size() - suffix.size();
  return host[offset - 1] == '.' && host.compare(offset, suffix.size(), suffix) == 0;
}

bool ContainsControlChar(std::string_view s) {
  for (unsigned char c : s) {
    if (c < 0x20u || c == 0x7Fu) {
      return true;
    }
  }
  return false;
}

bool ContainsWhitespaceOrControl(std::string_view s) {
  for (unsigned char c : s) {
    if (c <= 0x20u || c == 0x7Fu) {
      return true;
    }
  }
  return false;
}

// Rejects percent-encoded NUL (%00), LF (%0a), or CR (%0d) header smuggling.
bool ContainsPercentEncodedCrlfOrNul(std::string_view s) {
  for (size_t i = 0; i + 2 < s.size(); ++i) {
    if (s[i] != '%') {
      continue;
    }
    const int hi = HexDigitValue(s[i + 1]);
    const int lo = HexDigitValue(s[i + 2]);
    if (hi < 0 || lo < 0) {
      continue;
    }
    const unsigned int byte = static_cast<unsigned int>((hi << 4) | lo);
    if (byte == 0x00u || byte == 0x0Au || byte == 0x0Du) {
      return true;
    }
  }
  return false;
}

std::string DecodeAndLowerQueryKey(std::string_view key) {
  std::string out;
  out.reserve(key.size());
  for (size_t i = 0; i < key.size(); ++i) {
    if (key[i] == '%' && i + 2 < key.size()) {
      const int hi = HexDigitValue(key[i + 1]);
      const int lo = HexDigitValue(key[i + 2]);
      if (hi >= 0 && lo >= 0) {
        const unsigned char decoded =
            static_cast<unsigned char>((hi << 4) | lo);
        if (decoded >= 0x20u && decoded < 0x7Fu) {
          out.push_back(AsciiLower(static_cast<char>(decoded)));
          i += 2;
          continue;
        }
      }
    }
    out.push_back(AsciiLower(key[i]));
  }
  return out;
}

std::string BytesToHex(const uint8_t* data, size_t len) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(len * 2);
  for (size_t i = 0; i < len; ++i) {
    out.push_back(kHex[(data[i] >> 4) & 0x0Fu]);
    out.push_back(kHex[data[i] & 0x0Fu]);
  }
  return out;
}

// ---------------------------------------------------------------------------
// IPv4 & IPv6 Parsers (Pure C++20)
// ---------------------------------------------------------------------------

std::string FormatIpv4(uint32_t ip) {
  return std::to_string((ip >> 24) & 0xFFu) + "." +
         std::to_string((ip >> 16) & 0xFFu) + "." +
         std::to_string((ip >> 8) & 0xFFu) + "." + std::to_string(ip & 0xFFu);
}

// Parses a single WHATWG / inet_aton IPv4 numeric part (decimal, octal with
// leading '0', or hex with '0x'/'0X'). Returns false on syntax error or
// overflow above UINT32_MAX.
bool ParseIpv4NumberPart(std::string_view part,
                         uint64_t* out_value,
                         bool* out_obfuscated) {
  if (part.empty()) {
    return false;
  }
  uint32_t base = 10;
  std::string_view digits = part;
  bool obf = false;

  if (digits.size() >= 2 && digits[0] == '0' &&
      (digits[1] == 'x' || digits[1] == 'X')) {
    base = 16;
    obf = true;
    digits.remove_prefix(2);
    // WHATWG URL spec treats bare "0x" as 0.
    if (digits.empty()) {
      *out_value = 0;
      *out_obfuscated = true;
      return true;
    }
  } else if (digits.size() >= 2 && digits[0] == '0') {
    base = 8;
    obf = true;
    digits.remove_prefix(1);
  }

  uint64_t acc = 0;
  for (char c : digits) {
    int digit = -1;
    if (base == 16) {
      digit = HexDigitValue(c);
    } else if (base == 8) {
      if (IsAsciiOctalDigit(c)) {
        digit = c - '0';
      }
    } else {
      if (IsAsciiDigit(c)) {
        digit = c - '0';
      }
    }
    if (digit < 0) {
      return false;
    }
    acc = acc * base + static_cast<uint64_t>(digit);
    if (acc > 0xFFFFFFFFULL) {
      return false;
    }
  }

  *out_value = acc;
  *out_obfuscated = obf;
  return true;
}

// Per WHATWG URL §3.5.1 ("ends in a number"): returns true if the final
// non-empty dot-separated label is a decimal or 0x-hex number, meaning the
// host MUST be interpreted as an IPv4 address (and rejected if malformed,
// rather than falling through as a public DNS hostname).
bool HostEndsInIpv4Number(std::string_view host) {
  if (host.empty()) {
    return false;
  }
  std::string_view trimmed = host;
  if (trimmed.back() == '.') {
    trimmed.remove_suffix(1);
    if (trimmed.empty()) {
      return false;
    }
  }
  const size_t last_dot = trimmed.rfind('.');
  const std::string_view last = (last_dot == std::string_view::npos)
                                    ? trimmed
                                    : trimmed.substr(last_dot + 1);
  if (last.empty()) {
    return false;
  }
  bool all_digits = true;
  for (char c : last) {
    if (!IsAsciiDigit(c)) {
      all_digits = false;
      break;
    }
  }
  if (all_digits) {
    return true;
  }
  if (last.size() >= 2 && last[0] == '0' &&
      (last[1] == 'x' || last[1] == 'X')) {
    for (size_t i = 2; i < last.size(); ++i) {
      if (!IsAsciiHex(last[i])) {
        return false;
      }
    }
    return true;
  }
  return false;
}

enum class Ipv4ParseOutcome {
  kNotIpv4 = 0,
  kValidIpv4,
  kMalformedIpv4,
};

// Parses standard dotted-quad AND octal/hex/decimal/shorthand IPv4 literals
// following the WHATWG URL IPv4 parser.
Ipv4ParseOutcome ParseIpv4Host(std::string_view raw_host,
                               uint32_t* out_ip,
                               bool* out_obfuscated) {
  if (raw_host.empty() || raw_host.size() > kMaxHostLength) {
    return Ipv4ParseOutcome::kNotIpv4;
  }
  if (!HostEndsInIpv4Number(raw_host)) {
    return Ipv4ParseOutcome::kNotIpv4;
  }

  std::string_view host = raw_host;
  bool trailing_dot = false;
  if (host.back() == '.') {
    trailing_dot = true;
    host.remove_suffix(1);
    if (host.empty() || host.back() == '.') {
      return Ipv4ParseOutcome::kMalformedIpv4;
    }
  }

  std::array<uint64_t, 4> parts{};
  size_t count = 0;
  bool any_obfuscated = trailing_dot;

  size_t pos = 0;
  while (pos <= host.size()) {
    if (count >= 4) {
      return Ipv4ParseOutcome::kMalformedIpv4;
    }
    const size_t dot = host.find('.', pos);
    const std::string_view seg = (dot == std::string_view::npos)
                                     ? host.substr(pos)
                                     : host.substr(pos, dot - pos);
    if (seg.empty()) {
      return Ipv4ParseOutcome::kMalformedIpv4;
    }
    uint64_t value = 0;
    bool part_obf = false;
    if (!ParseIpv4NumberPart(seg, &value, &part_obf)) {
      return Ipv4ParseOutcome::kMalformedIpv4;
    }
    parts[count++] = value;
    any_obfuscated = any_obfuscated || part_obf;
    if (dot == std::string_view::npos) {
      break;
    }
    pos = dot + 1;
  }

  if (count == 0) {
    return Ipv4ParseOutcome::kMalformedIpv4;
  }
  if (count < 4) {
    any_obfuscated = true;
  }

  // All leading parts except the final one must fit in 0..255.
  for (size_t i = 0; i + 1 < count; ++i) {
    if (parts[i] > 255ULL) {
      return Ipv4ParseOutcome::kMalformedIpv4;
    }
  }

  // Final part limit depends on how many octets it supplies:
  // count=1 -> 2^32 - 1, count=2 -> 2^24 - 1, count=3 -> 2^16 - 1, count=4 -> 255.
  const uint64_t max_last = (count == 1)
                                ? 0xFFFFFFFFULL
                                : ((1ULL << (8u * (5u - count))) - 1ULL);
  if (parts[count - 1] > max_last) {
    return Ipv4ParseOutcome::kMalformedIpv4;
  }

  uint32_t ip = static_cast<uint32_t>(parts[count - 1]);
  for (size_t i = 0; i + 1 < count; ++i) {
    ip |= static_cast<uint32_t>(parts[i]) << (24u - 8u * i);
  }

  *out_ip = ip;
  *out_obfuscated = any_obfuscated;
  return Ipv4ParseOutcome::kValidIpv4;
}

// Strict dotted-quad decimal parser used for IPv4 tails embedded inside IPv6
// literals (e.g. "::ffff:127.0.0.1").
bool ParseStrictDottedIpv4(std::string_view text, uint32_t* out_ip) {
  if (text.empty() || text.size() > 15) {
    return false;
  }
  uint32_t octets[4] = {0, 0, 0, 0};
  size_t idx = 0;
  size_t pos = 0;
  while (pos <= text.size()) {
    if (idx >= 4) {
      return false;
    }
    const size_t dot = text.find('.', pos);
    const std::string_view seg = (dot == std::string_view::npos)
                                     ? text.substr(pos)
                                     : text.substr(pos, dot - pos);
    if (seg.empty() || seg.size() > 3) {
      return false;
    }
    if (seg.size() > 1 && seg[0] == '0') {
      return false;
    }
    uint32_t val = 0;
    for (char c : seg) {
      if (!IsAsciiDigit(c)) {
        return false;
      }
      val = val * 10u + static_cast<uint32_t>(c - '0');
    }
    if (val > 255u) {
      return false;
    }
    octets[idx++] = val;
    if (dot == std::string_view::npos) {
      break;
    }
    pos = dot + 1;
  }
  if (idx != 4) {
    return false;
  }
  *out_ip = (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3];
  return true;
}

// Parses a pure IPv6 literal (without surrounding brackets, with optional
// RFC 6874 "%zone" / "%25zone" suffix stripped) into its exact 16 bytes.
bool ParseIpv6Bytes(std::string_view raw_inner,
                    std::array<uint8_t, 16>* out_bytes) {
  if (raw_inner.empty() || raw_inner.size() > 64) {
    return false;
  }

  // Strip optional RFC 6874 zone identifier ("%eth0" or "%25eth0").
  std::string_view inner = raw_inner;
  const size_t pct = inner.find('%');
  if (pct != std::string_view::npos) {
    const std::string_view zone = inner.substr(pct + 1);
    if (zone.empty()) {
      return false;
    }
    for (char c : zone) {
      if (!IsAsciiAlpha(c) && !IsAsciiDigit(c) && c != '-' && c != '_' &&
          c != '.' && c != '%') {
        return false;
      }
    }
    inner = inner.substr(0, pct);
    if (inner.empty()) {
      return false;
    }
  }

  std::array<uint16_t, 8> head{};
  std::array<uint16_t, 8> tail{};
  size_t head_count = 0;
  size_t tail_count = 0;
  bool seen_compress = false;

  size_t pos = 0;
  if (inner.size() >= 2 && inner[0] == ':' && inner[1] == ':') {
    seen_compress = true;
    pos = 2;
    if (pos == inner.size()) {
      out_bytes->fill(0);
      return true;
    }
  } else if (inner[0] == ':') {
    // Leading single colon is invalid.
    return false;
  }

  while (pos < inner.size()) {
    const size_t colon = inner.find(':', pos);
    const std::string_view token = (colon == std::string_view::npos)
                                       ? inner.substr(pos)
                                       : inner.substr(pos, colon - pos);

    // Embedded IPv4 tail must be the final token and occupy two 16-bit groups.
    if (token.find('.') != std::string_view::npos) {
      if (colon != std::string_view::npos) {
        return false;
      }
      uint32_t v4 = 0;
      if (!ParseStrictDottedIpv4(token, &v4)) {
        return false;
      }
      if (head_count + tail_count + 2 > 8) {
        return false;
      }
      auto& target = seen_compress ? tail : head;
      size_t& target_count = seen_compress ? tail_count : head_count;
      target[target_count++] = static_cast<uint16_t>((v4 >> 16) & 0xFFFFu);
      target[target_count++] = static_cast<uint16_t>(v4 & 0xFFFFu);
      pos = inner.size();
      break;
    }

    if (token.empty() || token.size() > 4) {
      return false;
    }
    uint16_t group = 0;
    for (char c : token) {
      const int v = HexDigitValue(c);
      if (v < 0) {
        return false;
      }
      group = static_cast<uint16_t>((group << 4) | static_cast<uint16_t>(v));
    }
    if (head_count + tail_count >= 8) {
      return false;
    }
    if (seen_compress) {
      tail[tail_count++] = group;
    } else {
      head[head_count++] = group;
    }

    if (colon == std::string_view::npos) {
      break;
    }
    pos = colon + 1;
    if (pos == inner.size()) {
      // Trailing single colon is invalid.
      return false;
    }
    if (inner[pos] == ':') {
      if (seen_compress) {
        return false;
      }
      seen_compress = true;
      ++pos;
      if (pos == inner.size()) {
        // Trailing "::" compression.
        break;
      }
      if (inner[pos] == ':') {
        // ":::" is invalid.
        return false;
      }
    }
  }

  if (!seen_compress) {
    if (head_count != 8) {
      return false;
    }
  } else {
    // "::" must compress at least one 16-bit zero group.
    if (head_count + tail_count >= 8) {
      return false;
    }
  }

  std::array<uint16_t, 8> full{};
  for (size_t i = 0; i < head_count; ++i) {
    full[i] = head[i];
  }
  const size_t tail_start = 8 - tail_count;
  for (size_t i = 0; i < tail_count; ++i) {
    full[tail_start + i] = tail[i];
  }

  for (size_t i = 0; i < 8; ++i) {
    (*out_bytes)[i * 2] = static_cast<uint8_t>((full[i] >> 8) & 0xFFu);
    (*out_bytes)[i * 2 + 1] = static_cast<uint8_t>(full[i] & 0xFFu);
  }
  return true;
}

// Formats 16 IPv6 bytes into RFC 5952 lowercase canonical form (without []).
std::string FormatIpv6Canonical(const std::array<uint8_t, 16>& bytes) {
  std::array<uint16_t, 8> groups{};
  for (size_t i = 0; i < 8; ++i) {
    groups[i] = static_cast<uint16_t>(
        (static_cast<uint16_t>(bytes[i * 2]) << 8) | bytes[i * 2 + 1]);
  }

  // Find longest run of >= 2 zero groups for "::" compression.
  size_t best_start = 8;
  size_t best_len = 0;
  size_t cur_start = 0;
  size_t cur_len = 0;
  for (size_t i = 0; i < 8; ++i) {
    if (groups[i] == 0) {
      if (cur_len == 0) {
        cur_start = i;
      }
      ++cur_len;
      if (cur_len > best_len) {
        best_start = cur_start;
        best_len = cur_len;
      }
    } else {
      cur_len = 0;
    }
  }
  if (best_len < 2) {
    best_start = 8;
    best_len = 0;
  }

  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(39);
  for (size_t i = 0; i < 8; ++i) {
    if (i == best_start) {
      out.append("::");
      i += best_len - 1;
      continue;
    }
    if (i > 0 && !(best_len > 0 && i == best_start + best_len)) {
      out.push_back(':');
    }
    const uint16_t g = groups[i];
    if (g == 0) {
      out.push_back('0');
    } else {
      bool started = false;
      for (int shift = 12; shift >= 0; shift -= 4) {
        const unsigned int nib = (g >> shift) & 0xFu;
        if (nib != 0 || started) {
          out.push_back(kHex[nib]);
          started = true;
        }
      }
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// IPv4 / IPv6 / Hostname Space Classification
// ---------------------------------------------------------------------------

void ClassifyIpv4Value(uint32_t ip,
                       bool was_ipv4_mapped,
                       HostClassificationResult* out) {
  const uint8_t a = static_cast<uint8_t>((ip >> 24) & 0xFFu);
  const uint8_t b = static_cast<uint8_t>((ip >> 16) & 0xFFu);

  // 127.0.0.0/8 (loopback)
  if (a == 127u) {
    out->space = NetworkAddressSpace::kLoopback;
    out->classification = was_ipv4_mapped ? HostClassification::kIpv4MappedLoopback
                                          : HostClassification::kLoopbackIpv4;
    return;
  }
  // 0.0.0.0/8 (unspecified / "this network", routes to localhost on many stacks)
  if (a == 0u) {
    out->space = NetworkAddressSpace::kLoopback;
    out->classification = was_ipv4_mapped ? HostClassification::kIpv4MappedLoopback
                                          : HostClassification::kUnspecifiedIpv4;
    return;
  }
  // 10.0.0.0/8 (RFC 1918 private)
  if (a == 10u) {
    out->space = NetworkAddressSpace::kPrivate;
    out->classification = was_ipv4_mapped ? HostClassification::kIpv4MappedPrivate
                                          : HostClassification::kPrivateRfc1918;
    out->private_scope = "rfc1918_10";
    return;
  }
  // 172.16.0.0/12 (RFC 1918 private: 172.16.0.0 - 172.31.255.255)
  if (a == 172u && (b >= 16u && b <= 31u)) {
    out->space = NetworkAddressSpace::kPrivate;
    out->classification = was_ipv4_mapped ? HostClassification::kIpv4MappedPrivate
                                          : HostClassification::kPrivateRfc1918;
    out->private_scope = "rfc1918_172";
    return;
  }
  // 192.168.0.0/16 (RFC 1918 private)
  if (a == 192u && b == 168u) {
    out->space = NetworkAddressSpace::kPrivate;
    out->classification = was_ipv4_mapped ? HostClassification::kIpv4MappedPrivate
                                          : HostClassification::kPrivateRfc1918;
    out->private_scope = "rfc1918_192";
    return;
  }
  // 169.254.0.0/16 (link-local & cloud IMDS metadata 169.254.169.254)
  if (a == 169u && b == 254u) {
    out->space = NetworkAddressSpace::kPrivate;
    out->classification = was_ipv4_mapped
                              ? HostClassification::kIpv4MappedPrivate
                              : HostClassification::kLinkLocalMetadata;
    // Isolate IMDS 169.254.169.254 into its own scope so even another
    // link-local host cannot silently cross-access cloud metadata.
    out->private_scope =
        (ip == 0xA9FEA9FEu) ? "cloud_metadata_imds" : "link_local_v4";
    return;
  }
  // 100.64.0.0/10 (RFC 6598 CGNAT: 100.64.0.0 - 100.127.255.255)
  if (a == 100u && (b >= 64u && b <= 127u)) {
    out->space = NetworkAddressSpace::kPrivate;
    out->classification = was_ipv4_mapped ? HostClassification::kIpv4MappedPrivate
                                          : HostClassification::kCarrierGradeNat;
    out->private_scope = "cgnat_100";
    return;
  }

  out->space = NetworkAddressSpace::kPublic;
  out->classification = HostClassification::kPublic;
}

void ClassifyIpv6Bytes(const std::array<uint8_t, 16>& b,
                       HostClassificationResult* out) {
  auto is_zero_range = [&](size_t start, size_t count) {
    for (size_t i = start; i < start + count; ++i) {
      if (b[i] != 0) {
        return false;
      }
    }
    return true;
  };

  // :: (unspecified IPv6)
  if (is_zero_range(0, 16)) {
    out->space = NetworkAddressSpace::kLoopback;
    out->classification = HostClassification::kUnspecifiedIpv6;
    return;
  }
  // ::1 (loopback IPv6)
  if (is_zero_range(0, 15) && b[15] == 1u) {
    out->space = NetworkAddressSpace::kLoopback;
    out->classification = HostClassification::kLoopbackIpv6;
    return;
  }
  // ::ffff:0:0/96 (IPv4-mapped IPv6)
  if (is_zero_range(0, 10) && b[10] == 0xFFu && b[11] == 0xFFu) {
    const uint32_t v4 = (static_cast<uint32_t>(b[12]) << 24) |
                        (static_cast<uint32_t>(b[13]) << 16) |
                        (static_cast<uint32_t>(b[14]) << 8) |
                        static_cast<uint32_t>(b[15]);
    ClassifyIpv4Value(v4, /*was_ipv4_mapped=*/true, out);
    return;
  }
  // ::/96 (deprecated IPv4-compatible IPv6, excluding :: and ::1 handled above)
  if (is_zero_range(0, 12)) {
    const uint32_t v4 = (static_cast<uint32_t>(b[12]) << 24) |
                        (static_cast<uint32_t>(b[13]) << 16) |
                        (static_cast<uint32_t>(b[14]) << 8) |
                        static_cast<uint32_t>(b[15]);
    ClassifyIpv4Value(v4, /*was_ipv4_mapped=*/true, out);
    return;
  }
  // 64:ff9b:1::/48 (RFC 8215 local-use NAT64 translation prefix)
  if (b[0] == 0x00u && b[1] == 0x64u && b[2] == 0xFFu && b[3] == 0x9Bu &&
      b[4] == 0x00u && b[5] == 0x01u) {
    const uint32_t v4 = (static_cast<uint32_t>(b[12]) << 24) |
                        (static_cast<uint32_t>(b[13]) << 16) |
                        (static_cast<uint32_t>(b[14]) << 8) |
                        static_cast<uint32_t>(b[15]);
    HostClassificationResult embedded;
    ClassifyIpv4Value(v4, /*was_ipv4_mapped=*/true, &embedded);
    if (embedded.space != NetworkAddressSpace::kPublic) {
      out->space = embedded.space;
      out->classification = embedded.classification;
      out->private_scope = embedded.private_scope;
    } else {
      out->space = NetworkAddressSpace::kPrivate;
      out->classification = HostClassification::kIpv4MappedPrivate;
      out->private_scope = "nat64_local_use";
    }
    return;
  }
  // ::ffff:0:0:0/96 (IPv4-translated SIIT) or 64:ff9b::/96 (NAT64 well-known)
  const bool is_siit =
      is_zero_range(0, 8) && b[8] == 0xFFu && b[9] == 0xFFu && b[10] == 0u &&
      b[11] == 0u;
  const bool is_nat64 = b[0] == 0x00u && b[1] == 0x64u && b[2] == 0xFFu &&
                        b[3] == 0x9Bu && is_zero_range(4, 8);
  if (is_siit || is_nat64) {
    const uint32_t v4 = (static_cast<uint32_t>(b[12]) << 24) |
                        (static_cast<uint32_t>(b[13]) << 16) |
                        (static_cast<uint32_t>(b[14]) << 8) |
                        static_cast<uint32_t>(b[15]);
    ClassifyIpv4Value(v4, /*was_ipv4_mapped=*/true, out);
    return;
  }
  // 2002::/16 (6to4 embedding IPv4 in bytes 2..5)
  if (b[0] == 0x20u && b[1] == 0x02u) {
    const uint32_t v4 = (static_cast<uint32_t>(b[2]) << 24) |
                        (static_cast<uint32_t>(b[3]) << 16) |
                        (static_cast<uint32_t>(b[4]) << 8) |
                        static_cast<uint32_t>(b[5]);
    HostClassificationResult embedded;
    ClassifyIpv4Value(v4, /*was_ipv4_mapped=*/true, &embedded);
    if (embedded.space != NetworkAddressSpace::kPublic) {
      out->space = embedded.space;
      out->classification = embedded.classification;
      out->private_scope = embedded.private_scope;
      return;
    }
  }
  // fc00::/7 (Unique Local Addresses, RFC 4193)
  if ((b[0] & 0xFEu) == 0xFCu) {
    out->space = NetworkAddressSpace::kPrivate;
    out->classification = HostClassification::kUniqueLocalIpv6;
    // Scope by the /48 ULA prefix (first 6 bytes).
    out->private_scope = "ula_" + BytesToHex(b.data(), 6);
    return;
  }
  // fe80::/10 (Link-Local unicast, RFC 4291)
  if (b[0] == 0xFEu && (b[1] & 0xC0u) == 0x80u) {
    out->space = NetworkAddressSpace::kPrivate;
    out->classification = HostClassification::kLinkLocalIpv6;
    out->private_scope = "link_local_v6";
    return;
  }
  // fec0::/10 (Deprecated IPv6 site-local unicast, RFC 3879)
  if (b[0] == 0xFEu && (b[1] & 0xC0u) == 0xC0u) {
    out->space = NetworkAddressSpace::kPrivate;
    out->classification = HostClassification::kUniqueLocalIpv6;
    out->private_scope = "site_local_v6";
    return;
  }

  out->space = NetworkAddressSpace::kPublic;
  out->classification = HostClassification::kPublic;
}

bool ValidateDnsHostname(std::string_view raw, std::string* out_lower) {
  if (raw.empty() || raw.size() > 253) {
    return false;
  }
  if (raw.front() == '.') {
    return false;
  }
  std::string_view host = raw;
  if (host.back() == '.') {
    host.remove_suffix(1);
    if (host.empty() || host.back() == '.') {
      return false;
    }
  }

  size_t label_start = 0;
  for (size_t i = 0; i <= host.size(); ++i) {
    if (i == host.size() || host[i] == '.') {
      const size_t len = i - label_start;
      if (len == 0 || len > 63) {
        return false;
      }
      if (host[label_start] == '-' || host[i - 1] == '-') {
        return false;
      }
      label_start = i + 1;
      continue;
    }
    const char c = host[i];
    if (!IsAsciiAlpha(c) && !IsAsciiDigit(c) && c != '-' && c != '_') {
      return false;
    }
  }

  *out_lower = ToLowerAscii(host);
  return true;
}

HostClassificationResult ClassifyBareHost(std::string_view raw_host) {
  HostClassificationResult res;
  if (raw_host.empty() || raw_host.size() > kMaxHostLength ||
      ContainsWhitespaceOrControl(raw_host)) {
    return res;
  }

  // Bracketed IPv6 literal, e.g. "[::1]" or "[::ffff:127.0.0.1]".
  if (raw_host.front() == '[' || raw_host.back() == ']') {
    if (raw_host.size() < 4 || raw_host.front() != '[' ||
        raw_host.back() != ']') {
      return res;
    }
    std::array<uint8_t, 16> bytes{};
    if (!ParseIpv6Bytes(raw_host.substr(1, raw_host.size() - 2), &bytes)) {
      return res;
    }
    res.valid = true;
    res.is_ip_literal = true;
    res.canonical_host = "[" + FormatIpv6Canonical(bytes) + "]";
    ClassifyIpv6Bytes(bytes, &res);
    return res;
  }

  // Unbracketed IPv6 literal (contains at least two colons, e.g. "::1").
  size_t colon_count = 0;
  for (char c : raw_host) {
    if (c == ':') {
      ++colon_count;
    }
  }
  if (colon_count >= 2) {
    std::array<uint8_t, 16> bytes{};
    if (!ParseIpv6Bytes(raw_host, &bytes)) {
      return res;
    }
    res.valid = true;
    res.is_ip_literal = true;
    res.canonical_host = "[" + FormatIpv6Canonical(bytes) + "]";
    ClassifyIpv6Bytes(bytes, &res);
    return res;
  }
  if (colon_count == 1) {
    // Unexpected port or stray colon in bare host.
    return res;
  }

  // IPv4 literal (standard dotted-quad OR octal/hex/decimal/shorthand).
  uint32_t ipv4 = 0;
  bool obf_v4 = false;
  const Ipv4ParseOutcome v4_outcome = ParseIpv4Host(raw_host, &ipv4, &obf_v4);
  if (v4_outcome == Ipv4ParseOutcome::kMalformedIpv4) {
    return res;
  }
  if (v4_outcome == Ipv4ParseOutcome::kValidIpv4) {
    res.valid = true;
    res.is_ip_literal = true;
    res.was_obfuscated_ipv4 = obf_v4;
    res.canonical_host = FormatIpv4(ipv4);
    ClassifyIpv4Value(ipv4, /*was_ipv4_mapped=*/false, &res);
    return res;
  }

  // DNS hostname.
  std::string lower_host;
  if (!ValidateDnsHostname(raw_host, &lower_host)) {
    return res;
  }
  res.valid = true;
  res.canonical_host = lower_host;

  // localhost and *.localhost (RFC 6761)
  if (HasDotBoundarySuffix(lower_host, "localhost")) {
    res.space = NetworkAddressSpace::kLoopback;
    res.classification = HostClassification::kLoopbackHostname;
    return res;
  }
  // GCP / cloud metadata hostname
  if (lower_host == "metadata.google.internal" ||
      HasDotBoundarySuffix(lower_host, "metadata.google.internal")) {
    res.space = NetworkAddressSpace::kPrivate;
    res.classification = HostClassification::kLinkLocalMetadata;
    res.private_scope = "cloud_metadata_google";
    return res;
  }
  // .local (mDNS, RFC 6762)
  if (HasDotBoundarySuffix(lower_host, "local")) {
    res.space = NetworkAddressSpace::kPrivate;
    res.classification = HostClassification::kMdnsLocalHostname;
    res.private_scope = "mdns_local";
    return res;
  }
  // .internal (ICANN reserved internal-use TLD)
  if (HasDotBoundarySuffix(lower_host, "internal")) {
    res.space = NetworkAddressSpace::kPrivate;
    res.classification = HostClassification::kIntranetInternalHostname;
    // Scope by two-label suffix "<org>.internal" when present so distinct
    // corporate namespaces don't collide, or "internal" for "<host>.internal".
    const size_t last_dot = lower_host.rfind('.');
    if (last_dot != std::string::npos && last_dot > 0) {
      const size_t prev_dot = lower_host.rfind('.', last_dot - 1);
      if (prev_dot != std::string::npos) {
        res.private_scope = "internal_" + lower_host.substr(prev_dot + 1);
      } else {
        res.private_scope = "internal";
      }
    } else {
      res.private_scope = "internal";
    }
    return res;
  }
  // .home.arpa (RFC 8375 residential home network)
  if (HasDotBoundarySuffix(lower_host, "home.arpa")) {
    res.space = NetworkAddressSpace::kPrivate;
    res.classification = HostClassification::kIntranetInternalHostname;
    res.private_scope = "home_arpa";
    return res;
  }
  // Bare single-label non-IP hostnames (e.g. "router", "intranet", "nas")
  // resolve only on local LANs via search suffixes / LLMNR / NetBIOS.
  if (lower_host.find('.') == std::string::npos) {
    res.space = NetworkAddressSpace::kPrivate;
    res.classification = HostClassification::kIntranetInternalHostname;
    res.private_scope = "single_label_" + lower_host;
    return res;
  }

  res.space = NetworkAddressSpace::kPublic;
  res.classification = HostClassification::kPublic;
  return res;
}

// ---------------------------------------------------------------------------
// Strict Bounded URL Parser
// ---------------------------------------------------------------------------

bool ParsePortNumber(std::string_view port_str, uint16_t* out_port) {
  if (port_str.empty() || port_str.size() > 5) {
    return false;
  }
  uint32_t value = 0;
  for (char c : port_str) {
    if (!IsAsciiDigit(c)) {
      return false;
    }
    value = value * 10u + static_cast<uint32_t>(c - '0');
  }
  if (value == 0u || value > 65535u) {
    return false;
  }
  *out_port = static_cast<uint16_t>(value);
  return true;
}

uint16_t DefaultPortForScheme(std::string_view scheme) {
  if (scheme == "http" || scheme == "ws") {
    return 80u;
  }
  if (scheme == "https" || scheme == "wss") {
    return 443u;
  }
  if (scheme == "ftp") {
    return 21u;
  }
  return 0u;
}

bool IsHttpOrHttpsScheme(std::string_view scheme) {
  return scheme == "http" || scheme == "https";
}

struct ParsedUrl {
  bool valid = false;
  bool has_scheme = false;
  bool has_credentials = false;
  bool had_backslash_in_authority = false;
  bool has_fragment = false;
  bool has_query = false;
  bool has_non_root_path = false;
  bool unwrapped_blob = false;
  std::string scheme;
  HostClassificationResult host_info;
  uint16_t port = 0;
  bool explicit_port = false;
  std::string path;
  std::string query;

  uint16_t effective_port() const {
    return explicit_port ? port : DefaultPortForScheme(scheme);
  }

  // Canonical origin without trailing slash, e.g. "https://example.invalid" or
  // "https://example.invalid:8443".
  std::string CanonicalOrigin() const {
    if (!valid || !has_scheme) {
      return {};
    }
    std::string out;
    out.reserve(scheme.size() + 3 + host_info.canonical_host.size() + 6);
    out.append(scheme);
    out.append("://");
    out.append(host_info.canonical_host);
    const uint16_t def_port = DefaultPortForScheme(scheme);
    if (explicit_port && port != def_port) {
      out.push_back(':');
      out.append(std::to_string(port));
    }
    return out;
  }
};

// Splits authority into optional userinfo, host, and optional port.
bool SplitAuthorityHostPort(std::string_view authority,
                            std::string_view* out_host,
                            uint16_t* out_port,
                            bool* out_explicit_port,
                            bool* out_has_credentials) {
  if (authority.empty()) {
    return false;
  }
  std::string_view host_port = authority;
  const size_t at = authority.rfind('@');
  if (at != std::string_view::npos) {
    *out_has_credentials = true;
    host_port = authority.substr(at + 1);
  } else {
    *out_has_credentials = false;
  }
  if (host_port.empty()) {
    return false;
  }

  *out_port = 0;
  *out_explicit_port = false;

  if (host_port.front() == '[') {
    const size_t close = host_port.find(']');
    if (close == std::string_view::npos) {
      return false;
    }
    *out_host = host_port.substr(0, close + 1);
    const std::string_view rest = host_port.substr(close + 1);
    if (rest.empty()) {
      return true;
    }
    if (rest[0] != ':') {
      return false;
    }
    const std::string_view port_str = rest.substr(1);
    if (port_str.empty()) {
      return true;
    }
    if (!ParsePortNumber(port_str, out_port)) {
      return false;
    }
    *out_explicit_port = true;
    return true;
  }

  const size_t colon = host_port.find(':');
  if (colon == std::string_view::npos) {
    *out_host = host_port;
    return true;
  }
  // More than one colon without brackets is invalid in a URL authority.
  if (host_port.find(':', colon + 1) != std::string_view::npos) {
    return false;
  }
  *out_host = host_port.substr(0, colon);
  const std::string_view port_str = host_port.substr(colon + 1);
  if (port_str.empty()) {
    return true;
  }
  if (!ParsePortNumber(port_str, out_port)) {
    return false;
  }
  *out_explicit_port = true;
  return true;
}

ParsedUrl ParseUrlStrict(std::string_view raw,
                         bool allow_blob_unwrap,
                         bool allow_bare_host_port) {
  ParsedUrl out;
  if (raw.empty() || raw.size() > kMaxUrlLength) {
    return out;
  }
  if (ContainsWhitespaceOrControl(raw)) {
    return out;
  }

  std::string_view working = raw;
  if (allow_blob_unwrap && working.size() > 5 &&
      EqualsIgnoreCaseAscii(working.substr(0, 5), "blob:")) {
    out.unwrapped_blob = true;
    working.remove_prefix(5);
  }

  const size_t scheme_sep = working.find("://");
  if (scheme_sep != std::string_view::npos) {
    if (scheme_sep == 0 || scheme_sep > 32) {
      return out;
    }
    const std::string_view raw_scheme = working.substr(0, scheme_sep);
    if (!IsAsciiAlpha(raw_scheme[0])) {
      return out;
    }
    for (char c : raw_scheme) {
      if (!IsAsciiAlpha(c) && !IsAsciiDigit(c) && c != '+' && c != '-' &&
          c != '.') {
        return out;
      }
    }
    out.scheme = ToLowerAscii(raw_scheme);
    out.has_scheme = true;

    const std::string_view after_scheme = working.substr(scheme_sep + 3);
    if (after_scheme.empty()) {
      return out;
    }

    // Per WHATWG URL standard for special schemes, authority ends at the
    // first '/', '\', '?', or '#'.
    size_t auth_end = after_scheme.size();
    for (size_t i = 0; i < after_scheme.size(); ++i) {
      const char c = after_scheme[i];
      if (c == '/' || c == '\\' || c == '?' || c == '#') {
        auth_end = i;
        if (c == '\\') {
          out.had_backslash_in_authority = true;
        }
        break;
      }
    }

    const std::string_view authority = after_scheme.substr(0, auth_end);
    std::string_view raw_host;
    if (!SplitAuthorityHostPort(authority, &raw_host, &out.port,
                                &out.explicit_port, &out.has_credentials)) {
      return out;
    }

    // For URLs with a scheme, unbracketed raw IPv6 is not valid authority.
    if (!raw_host.empty() && raw_host.front() != '[' &&
        raw_host.find(':') != std::string_view::npos) {
      return out;
    }

    out.host_info = ClassifyBareHost(raw_host);
    if (!out.host_info.valid) {
      return out;
    }

    std::string_view tail = after_scheme.substr(auth_end);
    const size_t hash = tail.find('#');
    if (hash != std::string_view::npos) {
      out.has_fragment = true;
      tail = tail.substr(0, hash);
    }
    const size_t qmark = tail.find('?');
    if (qmark != std::string_view::npos) {
      out.has_query = true;
      out.query = std::string(tail.substr(qmark + 1));
      tail = tail.substr(0, qmark);
    }

    if (tail.empty()) {
      out.path = "/";
    } else if (tail[0] == '/') {
      out.path = std::string(tail);
    } else if (tail[0] == '\\') {
      out.path = "/";
      out.path.append(tail.substr(1));
    } else {
      out.path = "/";
      out.path.append(tail);
    }
    out.has_non_root_path = (out.path != "/");
    out.valid = true;
    return out;
  }

  // Scheme without "://" (e.g. "about:blank", "data:...", "javascript:...",
  // "mailto:..."). Distinguish from bare IPv6 ("::1", "[::1]") and
  // bare "host:port" (e.g. "127.0.0.1:8080", "localhost:3000").
  if (!allow_bare_host_port) {
    return out;
  }

  // Reject slashes/query/fragment in bare host mode.
  if (working.find('/') != std::string_view::npos ||
      working.find('\\') != std::string_view::npos ||
      working.find('?') != std::string_view::npos ||
      working.find('#') != std::string_view::npos) {
    return out;
  }

  // Bare IPv6 with or without brackets (and optional port if bracketed).
  if (working.front() == '[') {
    std::string_view raw_host;
    if (!SplitAuthorityHostPort(working, &raw_host, &out.port,
                                &out.explicit_port, &out.has_credentials)) {
      return out;
    }
    out.host_info = ClassifyBareHost(raw_host);
    out.valid = out.host_info.valid;
    return out;
  }

  size_t colons = 0;
  for (char c : working) {
    if (c == ':') {
      ++colons;
    }
  }
  if (colons >= 2) {
    out.host_info = ClassifyBareHost(working);
    out.valid = out.host_info.valid;
    return out;
  }
  if (colons == 1) {
    const size_t colon = working.find(':');
    const std::string_view lhs = working.substr(0, colon);
    const std::string_view rhs = working.substr(colon + 1);
    uint16_t port = 0;
    if (ParsePortNumber(rhs, &port)) {
      out.host_info = ClassifyBareHost(lhs);
      if (out.host_info.valid) {
        out.port = port;
        out.explicit_port = true;
        out.valid = true;
      }
      return out;
    }
    // Non-numeric right-hand side means a non-authority scheme like "data:..."
    // or "about:blank", not a host:port.
    return out;
  }

  out.host_info = ClassifyBareHost(working);
  out.valid = out.host_info.valid;
  return out;
}

// ---------------------------------------------------------------------------
// Public Suffix / eTLD+1 Registrable Domain Extraction
// ---------------------------------------------------------------------------

// Common multi-label public suffixes (ccTLD second-level registries and major
// shared-hosting PSL entries so subdomains like alice.github.io and
// bob.github.io are properly treated as cross-site).
constexpr std::string_view kMultiLabelPublicSuffixes[] = {
    // UK
    "ac.uk",
    "co.uk",
    "gov.uk",
    "me.uk",
    "net.uk",
    "org.uk",
    "plc.uk",
    "sch.uk",
    // Australia & New Zealand
    "asn.au",
    "com.au",
    "edu.au",
    "gov.au",
    "id.au",
    "net.au",
    "org.au",
    "ac.nz",
    "co.nz",
    "geek.nz",
    "govt.nz",
    "net.nz",
    "org.nz",
    "school.nz",
    // Japan & Korea
    "ac.jp",
    "co.jp",
    "ed.jp",
    "go.jp",
    "gr.jp",
    "lg.jp",
    "ne.jp",
    "or.jp",
    "ac.kr",
    "co.kr",
    "go.kr",
    "ne.kr",
    "or.kr",
    "re.kr",
    // Europe & Middle East & Africa
    "co.il",
    "org.il",
    "gov.il",
    "co.za",
    "gov.za",
    "net.za",
    "org.za",
    "com.tr",
    "gen.tr",
    "gov.tr",
    "net.tr",
    "org.tr",
    "com.pl",
    "net.pl",
    "org.pl",
    "com.ua",
    "net.ua",
    "org.ua",
    "com.es",
    "nom.es",
    "org.es",
    "eu.org",
    "gc.ca",
    // Asia
    "co.in",
    "firm.in",
    "gen.in",
    "gov.in",
    "ind.in",
    "net.in",
    "org.in",
    "ac.cn",
    "com.cn",
    "edu.cn",
    "gov.cn",
    "net.cn",
    "org.cn",
    "com.hk",
    "edu.hk",
    "gov.hk",
    "net.hk",
    "org.hk",
    "com.tw",
    "edu.tw",
    "gov.tw",
    "net.tw",
    "org.tw",
    "com.sg",
    "edu.sg",
    "gov.sg",
    "net.sg",
    "org.sg",
    "com.my",
    "net.my",
    "org.my",
    "com.ph",
    "net.ph",
    "org.ph",
    "com.vn",
    "net.vn",
    "org.vn",
    "co.id",
    "or.id",
    "web.id",
    "co.th",
    "in.th",
    "or.th",
    "com.pk",
    "com.bd",
    "com.sa",
    "com.eg",
    "com.ng",
    // Americas
    "com.br",
    "edu.br",
    "gov.br",
    "net.br",
    "org.br",
    "com.mx",
    "gob.mx",
    "net.mx",
    "org.mx",
    "com.ar",
    "gob.ar",
    "net.ar",
    "org.ar",
    "com.co",
    "net.co",
    "org.co",
    "com.pe",
    "com.ve",
    "com.cl",
    // Shared-hosting PSL entries (aligned with Chromium INCLUDE_PRIVATE_REGISTRIES)
    "appspot.com",
    "azurewebsites.net",
    "blogspot.com",
    "cloudfront.net",
    "firebaseapp.com",
    "fly.dev",
    "github.io",
    "gitlab.io",
    "herokuapp.com",
    "netlify.app",
    "onrender.com",
    "pages.dev",
    "s3.amazonaws.com",
    "vercel.app",
    "web.app",
    "workers.dev",
};

std::string RegistrableDomainFromHostInfo(const HostClassificationResult& info) {
  if (!info.valid || info.canonical_host.empty()) {
    return {};
  }
  if (info.is_ip_literal) {
    return info.canonical_host;
  }

  const std::string_view host = info.canonical_host;
  const size_t last_dot = host.rfind('.');
  if (last_dot == std::string_view::npos) {
    // Single-label host (e.g. "localhost").
    return std::string(host);
  }

  // Check known multi-label public suffixes (longest match wins).
  std::string_view matched_suffix;
  for (std::string_view suffix : kMultiLabelPublicSuffixes) {
    if (HasDotBoundarySuffix(host, suffix) &&
        suffix.size() > matched_suffix.size()) {
      matched_suffix = suffix;
    }
  }
  if (!matched_suffix.empty()) {
    if (host.size() == matched_suffix.size()) {
      // Bare public suffix itself (e.g. "co.uk" or "github.io") has no site.
      return {};
    }
    const size_t before_dot = host.size() - matched_suffix.size() - 1;
    const size_t prev_dot =
        (before_dot > 0) ? host.rfind('.', before_dot - 1) : std::string_view::npos;
    if (prev_dot == std::string_view::npos) {
      return std::string(host);
    }
    return std::string(host.substr(prev_dot + 1));
  }

  // Default single-label TLD: keep last two labels.
  if (last_dot == 0) {
    return {};
  }
  const size_t prev_dot = host.rfind('.', last_dot - 1);
  if (prev_dot == std::string_view::npos) {
    return std::string(host);
  }
  return std::string(host.substr(prev_dot + 1));
}

// Schemeful same-site check: same scheme + same registrable domain (or same
// canonical IP/single-label host).
bool AreSchemefullySameSite(const ParsedUrl& a, const ParsedUrl& b) {
  if (!a.valid || !b.valid || !a.has_scheme || !b.has_scheme) {
    return false;
  }
  if (a.scheme != b.scheme) {
    return false;
  }
  const std::string site_a = RegistrableDomainFromHostInfo(a.host_info);
  const std::string site_b = RegistrableDomainFromHostInfo(b.host_info);
  if (site_a.empty() || site_b.empty()) {
    return a.host_info.canonical_host == b.host_info.canonical_host;
  }
  return site_a == site_b;
}

// ---------------------------------------------------------------------------
// Curated Known Bounce-Tracker / Ad-Network Domains & Tracking Query Params
// ---------------------------------------------------------------------------

constexpr std::string_view kKnownBounceAndAdTrackerDomains[] = {
    "2o7.net",
    "7eer.net",
    "adclick.g.doubleclick.net",
    "adj.st",
    "adjust.com",
    "adnxs.com",
    "ads.linkedin.com",
    "ads.twitter.com",
    "ads.yahoo.com",
    "adservice.google.com",
    "adsrvr.org",
    "amazon-adsystem.com",
    "analytics.tiktok.com",
    "anrdoezrs.net",
    "app.link",
    "appsflyer.com",
    "awstrack.me",
    "bat.bing.com",
    "bluekai.com",
    "branch.io",
    "casalemedia.com",
    "click.pstmrk.it",
    "clicks.aweber.com",
    "clickserve.dartsearch.net",
    "criteo.com",
    "criteo.net",
    "ct.sendgrid.net",
    "demdex.net",
    "doubleclick.net",
    "dpbolvw.net",
    "evyy.net",
    "exelator.com",
    "go.pardot.com",
    "go2cloud.org",
    "googleadservices.com",
    "googlesyndication.com",
    "impact.com",
    "jdoqocy.com",
    "kqzyfj.com",
    "krxd.net",
    "l.facebook.com",
    "l.instagram.com",
    "list-manage.com",
    "lm.facebook.com",
    "lnkd.in",
    "mailchi.mp",
    "mandrillapp.com",
    "mktoresp.com",
    "mktoweb.com",
    "ojrq.net",
    "omtrdc.net",
    "onelink.me",
    "openx.net",
    "out.reddit.com",
    "outbrain.com",
    "pixel.advertising.com",
    "pubmatic.com",
    "quantserve.com",
    "r.bing.com",
    "rlcdn.com",
    "rubiconproject.com",
    "safelinks.protection.outlook.com",
    "scorecardresearch.com",
    "shareasale.com",
    "sjv.io",
    "t.co",
    "t.sidekickopen.com",
    "taboola.com",
    "tkqlhce.com",
    "tr.snapchat.com",
    "track.hubspot.com",
    "trk.klclick.com",
    "urldefense.proofpoint.com",
};

constexpr std::string_view kExactTrackingRefererParams[] = {
    "__hsfp",
    "__hssc",
    "__hstc",
    "__s",
    "_bhlid",
    "_branch_match_id",
    "_branch_referrer",
    "_ga",
    "_gac",
    "_gl",
    "_hsenc",
    "_hsmi",
    "_kx",
    "_openstat",
    "at_recipient_id",
    "at_recipient_list",
    "bbeml",
    "bsft_clkid",
    "bsft_uid",
    "ck_subscriber_id",
    "dclid",
    "et_rid",
    "fb_action_ids",
    "fb_comment_id",
    "fbclid",
    "gbraid",
    "gclid",
    "guce_referrer",
    "guce_referrer_sig",
    "h_sid",
    "h_slt",
    "hsctatracking",
    "igsh",
    "igshid",
    "irclickid",
    "mc_cid",
    "mc_eid",
    "mkt_tok",
    "ml_subscriber",
    "ml_subscriber_hash",
    "msclkid",
    "mtm_cid",
    "oft_c",
    "oft_ck",
    "oft_d",
    "oft_id",
    "oft_ids",
    "oft_k",
    "oft_lk",
    "oft_sk",
    "oly_anon_id",
    "oly_enc_id",
    "pk_cid",
    "rb_clickid",
    "ref_src",
    "ref_url",
    "s_cid",
    "sc_customer",
    "sc_eh",
    "sc_uid",
    "sfmc_activityid",
    "sfmc_id",
    "si",
    "sms_click",
    "sms_source",
    "sms_uph",
    "srsltid",
    "ss_email_id",
    "syclid",
    "ttclid",
    "twclid",
    "unicorn_click_id",
    "vero_conv",
    "vero_id",
    "vgo_ee",
    "wbraid",
    "wickedid",
    "yclid",
    "ymclid",
    "ysclid",
};

constexpr std::string_view kTrackingRefererParamPrefixes[] = {
    "utm_",
    "hsa_",
    "mc_",
    "pk_",
    "mtm_",
    "oly_",
    "sfmc_",
    "bsft_",
    "oft_",
    "vero_",
    "guce_",
    "fb_",
    "_hs",
};

bool MatchesTrackerDomainList(
    std::string_view canonical_host,
    const std::vector<std::string>& extra_tracker_hosts) {
  if (canonical_host.empty()) {
    return false;
  }
  for (std::string_view domain : kKnownBounceAndAdTrackerDomains) {
    if (HasDotBoundarySuffix(canonical_host, domain)) {
      return true;
    }
  }
  const size_t limit =
      std::min(extra_tracker_hosts.size(), kMaxExtraTrackerHosts);
  for (size_t i = 0; i < limit; ++i) {
    const HostClassificationResult info = ClassifyHost(extra_tracker_hosts[i]);
    if (info.valid && !info.canonical_host.empty() &&
        HasDotBoundarySuffix(canonical_host, info.canonical_host)) {
      return true;
    }
  }
  return false;
}

std::string FilterTrackingQueryParams(std::string_view query,
                                      size_t* stripped_count_out) {
  std::string kept;
  size_t stripped = 0;
  size_t pos = 0;
  while (pos <= query.size()) {
    const size_t amp = query.find('&', pos);
    const std::string_view seg = (amp == std::string_view::npos)
                                     ? query.substr(pos)
                                     : query.substr(pos, amp - pos);
    if (!seg.empty()) {
      const size_t eq = seg.find('=');
      const std::string_view raw_key =
          (eq == std::string_view::npos) ? seg : seg.substr(0, eq);
      if (IsTrackingRefererParam(raw_key)) {
        ++stripped;
      } else {
        if (!kept.empty()) {
          kept.push_back('&');
        }
        kept.append(seg);
      }
    }
    if (amp == std::string_view::npos) {
      break;
    }
    pos = amp + 1;
  }
  *stripped_count_out = stripped;
  return kept;
}

// ---------------------------------------------------------------------------
// Allowlist Origin Matching Helper
// ---------------------------------------------------------------------------

bool OriginsMatchExactly(const ParsedUrl& a, const ParsedUrl& b) {
  if (!a.valid || !b.valid || !a.has_scheme || !b.has_scheme) {
    return false;
  }
  return a.scheme == b.scheme &&
         a.host_info.canonical_host == b.host_info.canonical_host &&
         a.effective_port() == b.effective_port();
}

bool IsAllowlistedByDeveloperPolicy(const ParsedUrl& initiator,
                                    const ParsedUrl& target,
                                    const LocalNetworkPolicy& policy) {
  if (!initiator.valid || !initiator.has_scheme) {
    return false;
  }

  const size_t origin_limit = std::min(policy.allowed_initiator_origins.size(),
                                       kMaxLocalNetworkAllowlistEntries);
  for (size_t i = 0; i < origin_limit; ++i) {
    const ParsedUrl rule_origin = ParseUrlStrict(
        policy.allowed_initiator_origins[i], /*allow_blob_unwrap=*/false,
        /*allow_bare_host_port=*/false);
    if (OriginsMatchExactly(initiator, rule_origin)) {
      return true;
    }
  }

  const size_t pair_limit =
      std::min(policy.allow_rules.size(), kMaxLocalNetworkAllowlistEntries);
  for (size_t i = 0; i < pair_limit; ++i) {
    const auto& rule = policy.allow_rules[i];
    const ParsedUrl rule_init = ParseUrlStrict(rule.initiator_origin,
                                               /*allow_blob_unwrap=*/false,
                                               /*allow_bare_host_port=*/false);
    if (!OriginsMatchExactly(initiator, rule_init)) {
      continue;
    }
    if (rule.target_origin.empty()) {
      return true;
    }
    if (!target.valid || !target.has_scheme) {
      continue;
    }
    const ParsedUrl rule_target = ParseUrlStrict(rule.target_origin,
                                                 /*allow_blob_unwrap=*/false,
                                                 /*allow_bare_host_port=*/false);
    if (OriginsMatchExactly(target, rule_target)) {
      return true;
    }
  }

  return false;
}

// Safe non-overflowing elapsed check: returns true iff now_ms >= start_ms and
// (now_ms - start_ms) >= threshold_ms.
bool HasElapsedAtLeast(int64_t now_ms, int64_t start_ms, int64_t threshold_ms) {
  if (threshold_ms <= 0) {
    return now_ms >= start_ms;
  }
  if (now_ms < start_ms) {
    return false;
  }
  const uint64_t diff =
      static_cast<uint64_t>(now_ms) - static_cast<uint64_t>(start_ms);
  return diff >= static_cast<uint64_t>(threshold_ms);
}

bool ExtractHttpRegistrableSite(std::string_view url_or_host,
                                bool require_http_scheme,
                                std::string* out_site,
                                std::string* out_scheme) {
  if (url_or_host.empty() || url_or_host.size() > kMaxUrlLength ||
      ContainsWhitespaceOrControl(url_or_host)) {
    return false;
  }
  const ParsedUrl parsed = ParseUrlStrict(
      url_or_host, /*allow_blob_unwrap=*/false,
      /*allow_bare_host_port=*/!require_http_scheme);
  if (!parsed.valid) {
    return false;
  }
  if (parsed.has_scheme) {
    if (!IsHttpOrHttpsScheme(parsed.scheme)) {
      return false;
    }
    if (parsed.had_backslash_in_authority) {
      return false;
    }
    *out_scheme = parsed.scheme;
  } else {
    if (require_http_scheme) {
      return false;
    }
    *out_scheme = "https";
  }

  std::string site = RegistrableDomainFromHostInfo(parsed.host_info);
  if (site.empty()) {
    return false;
  }
  *out_site = std::move(site);
  return true;
}

BounceTrackerConfig NormalizeBounceConfig(BounceTrackerConfig config) {
  if (config.max_bounce_dwell_ms <= 0) {
    config.max_bounce_dwell_ms = kDefaultMaxBounceDwellMs;
  }
  if (config.purge_grace_window_ms < 0) {
    config.purge_grace_window_ms = kDefaultPurgeGraceWindowMs;
  }
  if (config.interaction_ttl_ms <= 0) {
    config.interaction_ttl_ms = kDefaultInteractionTtlMs;
  }
  if (config.max_tracked_sites == 0 ||
      config.max_tracked_sites > kMaxTrackedSites) {
    config.max_tracked_sites = kMaxTrackedSites;
  }
  return config;
}

}  // namespace

// ---------------------------------------------------------------------------
// 1. Local-Network / Private-IP Port-Scan Blocker Public API
// ---------------------------------------------------------------------------

HostClassificationResult ClassifyHost(std::string_view raw_host_or_url) {
  const ParsedUrl parsed = ParseUrlStrict(raw_host_or_url,
                                          /*allow_blob_unwrap=*/true,
                                          /*allow_bare_host_port=*/true);
  if (!parsed.valid) {
    return {};
  }
  return parsed.host_info;
}

LocalNetworkAccessResult EvaluateLocalNetworkAccess(
    std::string_view initiator_url_or_origin,
    std::string_view target_url_or_host,
    const LocalNetworkPolicy& policy) {
  LocalNetworkAccessResult res;

  const ParsedUrl target = ParseUrlStrict(target_url_or_host,
                                          /*allow_blob_unwrap=*/false,
                                          /*allow_bare_host_port=*/true);
  if (!target.valid) {
    res.allowed = false;
    res.decision = LocalNetworkDecision::kBlockedInvalidTarget;
    res.reason_detail = "Blocked malformed or invalid target host.";
    return res;
  }

  res.target_space = target.host_info.space;
  res.target_classification = target.host_info.classification;
  res.canonical_target_host = target.host_info.canonical_host;
  res.target_was_obfuscated_ipv4 = target.host_info.was_obfuscated_ipv4;

  const bool is_opaque_null =
      EqualsIgnoreCaseAscii(initiator_url_or_origin, "null");
  const ParsedUrl initiator =
      is_opaque_null ? ParsedUrl{}
                     : ParseUrlStrict(initiator_url_or_origin,
                                      /*allow_blob_unwrap=*/true,
                                      /*allow_bare_host_port=*/true);
  const bool initiator_trusted =
      initiator.valid && !initiator.had_backslash_in_authority;
  if (initiator_trusted) {
    // Non-network schemes (e.g. file://, chrome://) are treated as unknown
    // unless explicitly HTTP(S)/WS(S) or bare host.
    if (!initiator.has_scheme || initiator.scheme == "http" ||
        initiator.scheme == "https" || initiator.scheme == "ws" ||
        initiator.scheme == "wss") {
      res.initiator_space = initiator.host_info.space;
    } else {
      res.initiator_space = NetworkAddressSpace::kUnknown;
    }
  } else {
    res.initiator_space = NetworkAddressSpace::kUnknown;
  }

  // Fail closed on ambiguous backslash authority confusion in target URLs
  // (e.g. "http://evil.example\\@127.0.0.1/") whenever the pre-backslash host
  // is public; when pre-backslash host is already local/private, preserve the
  // specific block reason below and still block if any allow branch would fire.
  if (target.had_backslash_in_authority &&
      res.target_space == NetworkAddressSpace::kPublic) {
    res.allowed = false;
    res.decision = LocalNetworkDecision::kBlockedInvalidTarget;
    res.reason_detail = "Blocked ambiguous backslash in target authority.";
    return res;
  }

  if (res.target_space == NetworkAddressSpace::kPublic) {
    res.allowed = true;
    res.decision = LocalNetworkDecision::kAllowedPublicTarget;
    res.reason_detail = "Allowed request to public network target.";
    return res;
  }

  if (!policy.enabled) {
    res.allowed = true;
    res.decision = LocalNetworkDecision::kAllowedPolicyDisabled;
    res.reason_detail = "Allowed because local-network shield is disabled.";
    return res;
  }

  if (!target.had_backslash_in_authority && initiator_trusted &&
      IsAllowlistedByDeveloperPolicy(initiator, target, policy)) {
    res.allowed = true;
    res.decision = LocalNetworkDecision::kAllowedByDeveloperAllowlist;
    res.reason_detail =
        "Allowed by explicit per-origin developer allowlist entry.";
    return res;
  }

  if (res.initiator_space == NetworkAddressSpace::kLoopback) {
    if (target.had_backslash_in_authority) {
      res.allowed = false;
      res.decision = LocalNetworkDecision::kBlockedInvalidTarget;
      res.reason_detail = "Blocked ambiguous backslash in target authority.";
      return res;
    }
    if (res.target_space == NetworkAddressSpace::kLoopback) {
      res.allowed = true;
      res.decision = LocalNetworkDecision::kAllowedLocalToLocal;
      res.reason_detail = "Allowed local-to-local loopback request.";
      return res;
    }
    res.allowed = true;
    res.decision = LocalNetworkDecision::kAllowedLocalToPrivate;
    res.reason_detail = "Allowed local loopback origin accessing private target.";
    return res;
  }

  if (res.initiator_space == NetworkAddressSpace::kPrivate) {
    if (res.target_space == NetworkAddressSpace::kLoopback) {
      res.allowed = false;
      res.decision = LocalNetworkDecision::kBlockedPrivateToLoopback;
      res.reason_detail =
          "Blocked private-network origin from probing local loopback target.";
      return res;
    }
    if (res.target_space == NetworkAddressSpace::kPrivate) {
      if (target.had_backslash_in_authority) {
        res.allowed = false;
        res.decision = LocalNetworkDecision::kBlockedInvalidTarget;
        res.reason_detail = "Blocked ambiguous backslash in target authority.";
        return res;
      }
      const bool same_host =
          initiator.host_info.canonical_host == target.host_info.canonical_host;
      const bool same_scope =
          !initiator.host_info.private_scope.empty() &&
          initiator.host_info.private_scope == target.host_info.private_scope;
      if (same_host || same_scope) {
        res.allowed = true;
        res.decision = LocalNetworkDecision::kAllowedPrivateToSamePrivate;
        res.reason_detail = "Allowed request within the same private network.";
        return res;
      }
      res.allowed = false;
      res.decision = LocalNetworkDecision::kBlockedCrossPrivateScope;
      res.reason_detail =
          "Blocked private-network origin from probing a different private "
          "or metadata subnet.";
      return res;
    }
  }

  if (res.initiator_space == NetworkAddressSpace::kPublic) {
    res.allowed = false;
    if (res.target_space == NetworkAddressSpace::kLoopback) {
      res.decision = LocalNetworkDecision::kBlockedPublicToLoopback;
      res.reason_detail =
          "Blocked public website from probing local loopback address.";
    } else {
      res.decision = LocalNetworkDecision::kBlockedPublicToPrivate;
      res.reason_detail =
          "Blocked public website from probing private or local-network host.";
    }
    return res;
  }

  res.allowed = false;
  res.decision = LocalNetworkDecision::kBlockedOpaqueToLocalOrPrivate;
  res.reason_detail =
      "Blocked opaque or unknown origin from probing local or private target.";
  return res;
}

// ---------------------------------------------------------------------------
// 2. Cross-Site Referer Privacy Trimmer Public API
// ---------------------------------------------------------------------------

bool IsKnownBounceOrAdTrackerHost(std::string_view host_or_url) {
  const HostClassificationResult info = ClassifyHost(host_or_url);
  if (!info.valid || info.canonical_host.empty()) {
    return false;
  }
  for (std::string_view domain : kKnownBounceAndAdTrackerDomains) {
    if (HasDotBoundarySuffix(info.canonical_host, domain)) {
      return true;
    }
  }
  return false;
}

bool IsTrackingRefererParam(std::string_view key) {
  if (key.empty()) {
    return false;
  }
  const std::string normalized = DecodeAndLowerQueryKey(key);
  if (normalized.empty()) {
    return false;
  }
  for (std::string_view exact : kExactTrackingRefererParams) {
    if (normalized == exact) {
      return true;
    }
  }
  for (std::string_view prefix : kTrackingRefererParamPrefixes) {
    if (normalized.size() >= prefix.size() &&
        normalized.compare(0, prefix.size(), prefix) == 0) {
      return true;
    }
  }
  return false;
}

std::string ExtractRegistrableDomain(std::string_view host_or_url) {
  const HostClassificationResult info = ClassifyHost(host_or_url);
  return RegistrableDomainFromHostInfo(info);
}

RefererResult ComputePrivacyReferer(std::string_view source_url,
                                    std::string_view destination_url,
                                    const RefererPolicyConfig& config) {
  RefererResult out;
  if (config.mode == RefererPolicyMode::kNeverSendReferer) {
    out.action = RefererAction::kStrippedByPolicy;
    return out;
  }

  if (source_url.empty() || source_url.size() > kMaxUrlLength ||
      ContainsControlChar(source_url) ||
      ContainsPercentEncodedCrlfOrNul(source_url)) {
    out.action = RefererAction::kStrippedInvalidOrUnsafe;
    return out;
  }
  if (destination_url.empty() || destination_url.size() > kMaxUrlLength ||
      ContainsControlChar(destination_url) ||
      ContainsPercentEncodedCrlfOrNul(destination_url)) {
    out.action = RefererAction::kStrippedInvalidOrUnsafe;
    return out;
  }

  // Non-HTTP(S) sources (including blob:, data:, file:, chrome:, about:,
  // javascript:, ftp:, ws:, etc.) must never emit a Referer header.
  const size_t src_colon = source_url.find(':');
  if (src_colon == std::string_view::npos || src_colon == 0) {
    out.action = RefererAction::kStrippedInvalidOrUnsafe;
    return out;
  }
  const std::string src_scheme_prefix =
      ToLowerAscii(source_url.substr(0, src_colon));
  if (!IsHttpOrHttpsScheme(src_scheme_prefix)) {
    out.action = RefererAction::kStrippedNonHttpSource;
    return out;
  }

  const ParsedUrl src = ParseUrlStrict(source_url, /*allow_blob_unwrap=*/false,
                                       /*allow_bare_host_port=*/false);
  if (!src.valid || !src.has_scheme || !IsHttpOrHttpsScheme(src.scheme) ||
      src.had_backslash_in_authority) {
    out.action = RefererAction::kStrippedInvalidOrUnsafe;
    return out;
  }

  // Non-HTTP(S) destinations (mailto:, javascript:, file:, data:, etc.) never
  // receive a Referer header.
  const size_t dst_colon = destination_url.find(':');
  if (dst_colon == std::string_view::npos || dst_colon == 0) {
    out.action = RefererAction::kStrippedInvalidOrUnsafe;
    return out;
  }
  const std::string dst_scheme_prefix =
      ToLowerAscii(destination_url.substr(0, dst_colon));
  if (!IsHttpOrHttpsScheme(dst_scheme_prefix)) {
    out.action = RefererAction::kStrippedNonHttpDestination;
    return out;
  }

  const ParsedUrl dst = ParseUrlStrict(destination_url,
                                       /*allow_blob_unwrap=*/false,
                                       /*allow_bare_host_port=*/false);
  if (!dst.valid || !dst.has_scheme || !IsHttpOrHttpsScheme(dst.scheme) ||
      dst.had_backslash_in_authority) {
    out.action = RefererAction::kStrippedInvalidOrUnsafe;
    return out;
  }

  // Never leak an HTTPS referer onto a plaintext HTTP destination, even when
  // navigating within the same site.
  if (src.scheme == "https" && dst.scheme == "http") {
    out.is_downgrade = true;
    out.action = RefererAction::kStrippedDowngrade;
    return out;
  }

  // Strip completely on known bounce-tracker / ad-network hops (either coming
  // from or going to a tracker/ad-network domain).
  if (config.strip_on_tracker_hops) {
    const bool src_is_tracker = MatchesTrackerDomainList(
        src.host_info.canonical_host, config.extra_tracker_hosts);
    const bool dst_is_tracker = MatchesTrackerDomainList(
        dst.host_info.canonical_host, config.extra_tracker_hosts);
    if (src_is_tracker || dst_is_tracker) {
      out.matched_tracker_hop = true;
      out.action = RefererAction::kStrippedTrackerHop;
      return out;
    }
  }

  out.is_same_site = AreSchemefullySameSite(src, dst);
  out.stripped_credentials = src.has_credentials;
  out.stripped_fragment = src.has_fragment;

  if (!out.is_same_site) {
    if (config.mode == RefererPolicyMode::kNoCrossSiteReferer) {
      out.action = RefererAction::kStrippedCrossSiteStrict;
      return out;
    }
    out.referer = src.CanonicalOrigin() + "/";
    out.stripped_path_and_query = src.has_non_root_path || src.has_query;
    out.action = RefererAction::kTrimmedToOrigin;
    return out;
  }

  // Same-site: preserve origin + path + benign query parameters while
  // stripping credentials, fragments, and known tracking parameters.
  std::string sanitized = src.CanonicalOrigin();
  sanitized.append(src.path);

  if (src.has_query) {
    if (config.strip_tracking_params_same_site) {
      size_t stripped_params = 0;
      const std::string clean_query =
          FilterTrackingQueryParams(src.query, &stripped_params);
      out.stripped_tracking_params = stripped_params;
      if (!clean_query.empty()) {
        sanitized.push_back('?');
        sanitized.append(clean_query);
      }
    } else if (!src.query.empty()) {
      sanitized.push_back('?');
      sanitized.append(src.query);
    }
  }

  out.referer = std::move(sanitized);
  const bool modified = out.stripped_credentials || out.stripped_fragment ||
                        out.stripped_tracking_params > 0 ||
                        out.referer != source_url;
  out.action = modified ? RefererAction::kSanitizedSameSite
                        : RefererAction::kKeptSameSite;
  return out;
}

// ---------------------------------------------------------------------------
// 3. Stateful Bounce-Tracker Storage Purge Planner Public API
// ---------------------------------------------------------------------------

BounceTrackerLedger::BounceTrackerLedger(BounceTrackerConfig config)
    : config_(NormalizeBounceConfig(config)) {}

bool BounceTrackerLedger::IsInteractionActiveAt(const TrackedSiteState& state,
                                                int64_t now_ms) const {
  if (!state.has_interaction) {
    return false;
  }
  return !HasElapsedAtLeast(now_ms, state.last_interaction_ms,
                            config_.interaction_ttl_ms);
}

size_t BounceTrackerLedger::ExpireStaleEntries(int64_t now_ms) {
  size_t expired_count = 0;
  for (auto it = entries_.begin(); it != entries_.end();) {
    TrackedSiteState& state = it->second;
    if (state.has_interaction &&
        HasElapsedAtLeast(now_ms, state.last_interaction_ms,
                          config_.interaction_ttl_ms)) {
      state.has_interaction = false;
      state.last_interaction_ms = 0;
      ++expired_count;
    }
    if (!state.has_interaction && !state.has_pending_bounce) {
      it = entries_.erase(it);
    } else {
      ++it;
    }
  }
  return expired_count;
}

void BounceTrackerLedger::EnsureCapacityForNewSite(int64_t now_ms) {
  if (entries_.size() < config_.max_tracked_sites) {
    return;
  }
  ExpireStaleEntries(now_ms);
  while (entries_.size() >= config_.max_tracked_sites && !entries_.empty()) {
    // Deterministic LRU eviction: oldest last_activity_ms, tie-breaking by
    // lexicographically smallest site key (natural std::map order).
    auto victim = entries_.begin();
    for (auto it = std::next(entries_.begin()); it != entries_.end(); ++it) {
      if (it->second.last_activity_ms < victim->second.last_activity_ms) {
        victim = it;
      }
    }
    entries_.erase(victim);
  }
}

BounceRecordOutcome BounceTrackerLedger::RecordRedirectHop(
    const RedirectHopEvent& event) {
  if (!event.is_redirect) {
    return BounceRecordOutcome::kIgnoredNotRedirect;
  }
  if (event.dwell_ms < 0) {
    return BounceRecordOutcome::kIgnoredInvalid;
  }

  std::string hop_site;
  std::string hop_scheme;
  if (!ExtractHttpRegistrableSite(event.hop_url, /*require_http_scheme=*/true,
                                  &hop_site, &hop_scheme)) {
    return BounceRecordOutcome::kIgnoredInvalid;
  }

  std::string dest_site;
  std::string dest_scheme;
  if (!ExtractHttpRegistrableSite(event.destination_url,
                                  /*require_http_scheme=*/true, &dest_site,
                                  &dest_scheme)) {
    return BounceRecordOutcome::kIgnoredInvalid;
  }

  // Same-site redirects (either apex->www destination redirects or first-party
  // outbound redirects where initiator_site == hop_site) are never cross-site
  // bounce intermediaries. Empty initiator_url remains eligible (e.g. links
  // opened from email or external apps).
  if (hop_site == dest_site) {
    return BounceRecordOutcome::kIgnoredSameSiteRedirect;
  }
  if (!event.initiator_url.empty()) {
    std::string init_site;
    std::string init_scheme;
    if (ExtractHttpRegistrableSite(event.initiator_url,
                                   /*require_http_scheme=*/true, &init_site,
                                   &init_scheme) &&
        init_site == hop_site) {
      return BounceRecordOutcome::kIgnoredSameSiteRedirect;
    }
  }

  // If the user interacted directly during this hop, record engagement and
  // cancel any pending bounce purge for this site.
  if (event.had_user_interaction) {
    RecordUserInteraction(event.hop_url, event.timestamp_ms);
    return BounceRecordOutcome::kIgnoredUserEngaged;
  }

  if (allowlisted_sites_.find(hop_site) != allowlisted_sites_.end()) {
    return BounceRecordOutcome::kIgnoredAllowlisted;
  }

  if (!event.accessed_storage) {
    return BounceRecordOutcome::kIgnoredStateless;
  }

  if (event.dwell_ms >= config_.max_bounce_dwell_ms) {
    return BounceRecordOutcome::kIgnoredLongDwell;
  }

  auto existing = entries_.find(hop_site);
  if (existing != entries_.end()) {
    TrackedSiteState& state = existing->second;
    if (state.has_interaction) {
      if (IsInteractionActiveAt(state, event.timestamp_ms)) {
        return BounceRecordOutcome::kIgnoredUserEngaged;
      }
      // Cleanly expire old interaction stamp now that TTL has elapsed.
      state.has_interaction = false;
      state.last_interaction_ms = 0;
    }

    if (hop_scheme == "https") {
      state.scheme = "https";
    }
    if (!state.has_pending_bounce) {
      state.has_pending_bounce = true;
      state.first_bounce_ms = event.timestamp_ms;
      state.last_bounce_ms = event.timestamp_ms;
      state.bounce_count = 1;
    } else {
      // Preserve earliest pending bounce timestamp so repeated bouncing cannot
      // indefinitely reset the purge grace timer.
      if (event.timestamp_ms < state.first_bounce_ms) {
        state.first_bounce_ms = event.timestamp_ms;
      }
      if (event.timestamp_ms > state.last_bounce_ms) {
        state.last_bounce_ms = event.timestamp_ms;
      }
      if (state.bounce_count < std::numeric_limits<uint32_t>::max()) {
        ++state.bounce_count;
      }
    }
    if (event.timestamp_ms > state.last_activity_ms) {
      state.last_activity_ms = event.timestamp_ms;
    }
    return BounceRecordOutcome::kRecordedBounce;
  }

  EnsureCapacityForNewSite(event.timestamp_ms);
  TrackedSiteState state;
  state.scheme = hop_scheme;
  state.has_pending_bounce = true;
  state.first_bounce_ms = event.timestamp_ms;
  state.last_bounce_ms = event.timestamp_ms;
  state.bounce_count = 1;
  state.last_activity_ms = event.timestamp_ms;
  entries_.emplace(std::move(hop_site), std::move(state));
  return BounceRecordOutcome::kRecordedBounce;
}

bool BounceTrackerLedger::RecordUserInteraction(std::string_view url_or_host,
                                                int64_t timestamp_ms) {
  std::string site;
  std::string scheme;
  if (!ExtractHttpRegistrableSite(url_or_host, /*require_http_scheme=*/false,
                                  &site, &scheme)) {
    return false;
  }

  auto it = entries_.find(site);
  if (it == entries_.end()) {
    EnsureCapacityForNewSite(timestamp_ms);
    TrackedSiteState state;
    state.scheme = scheme;
    state.has_interaction = true;
    state.last_interaction_ms = timestamp_ms;
    state.last_activity_ms = timestamp_ms;
    entries_.emplace(std::move(site), std::move(state));
    return true;
  }

  TrackedSiteState& state = it->second;
  if (scheme == "https") {
    state.scheme = "https";
  }
  if (!state.has_interaction || timestamp_ms > state.last_interaction_ms) {
    state.has_interaction = true;
    state.last_interaction_ms = timestamp_ms;
  }
  // Active user interaction cancels any pending bounce purge.
  state.has_pending_bounce = false;
  state.first_bounce_ms = 0;
  state.last_bounce_ms = 0;
  state.bounce_count = 0;
  if (timestamp_ms > state.last_activity_ms) {
    state.last_activity_ms = timestamp_ms;
  }
  return true;
}

std::vector<BouncePurgeCandidate>
BounceTrackerLedger::CollectSitesDueForStoragePurge(int64_t now_ms,
                                                    bool consume_collected) {
  ExpireStaleEntries(now_ms);

  std::vector<BouncePurgeCandidate> due;
  for (auto it = entries_.begin(); it != entries_.end();) {
    const std::string& site = it->first;
    TrackedSiteState& state = it->second;

    if (!state.has_pending_bounce) {
      ++it;
      continue;
    }
    if (allowlisted_sites_.find(site) != allowlisted_sites_.end() ||
        IsInteractionActiveAt(state, now_ms)) {
      state.has_pending_bounce = false;
      state.first_bounce_ms = 0;
      state.last_bounce_ms = 0;
      state.bounce_count = 0;
      if (!state.has_interaction) {
        it = entries_.erase(it);
      } else {
        ++it;
      }
      continue;
    }

    if (HasElapsedAtLeast(now_ms, state.first_bounce_ms,
                          config_.purge_grace_window_ms)) {
      BouncePurgeCandidate cand;
      cand.site = site;
      cand.registrable_origin = state.scheme + "://" + site;
      cand.first_bounce_ms = state.first_bounce_ms;
      cand.last_bounce_ms = state.last_bounce_ms;
      cand.bounce_count = state.bounce_count;
      due.push_back(std::move(cand));

      if (consume_collected) {
        state.has_pending_bounce = false;
        state.first_bounce_ms = 0;
        state.last_bounce_ms = 0;
        state.bounce_count = 0;
        if (!state.has_interaction) {
          it = entries_.erase(it);
          continue;
        }
      }
    }
    ++it;
  }
  return due;
}

bool BounceTrackerLedger::AddAllowlistedSite(std::string_view url_or_host) {
  std::string site;
  std::string scheme;
  if (!ExtractHttpRegistrableSite(url_or_host, /*require_http_scheme=*/false,
                                  &site, &scheme)) {
    return false;
  }
  if (allowlisted_sites_.find(site) == allowlisted_sites_.end()) {
    if (allowlisted_sites_.size() >= kMaxAllowlistedSites) {
      return false;
    }
    allowlisted_sites_.insert(site);
  }
  // Immediately cancel any pending bounce purge for an allowlisted site.
  auto it = entries_.find(site);
  if (it != entries_.end()) {
    it->second.has_pending_bounce = false;
    it->second.first_bounce_ms = 0;
    it->second.last_bounce_ms = 0;
    it->second.bounce_count = 0;
    if (!it->second.has_interaction) {
      entries_.erase(it);
    }
  }
  return true;
}

bool BounceTrackerLedger::RemoveAllowlistedSite(std::string_view url_or_host) {
  std::string site;
  std::string scheme;
  if (!ExtractHttpRegistrableSite(url_or_host, /*require_http_scheme=*/false,
                                  &site, &scheme)) {
    return false;
  }
  return allowlisted_sites_.erase(site) > 0;
}

bool BounceTrackerLedger::IsSiteAllowlisted(std::string_view url_or_host) const {
  std::string site;
  std::string scheme;
  if (!ExtractHttpRegistrableSite(url_or_host, /*require_http_scheme=*/false,
                                  &site, &scheme)) {
    return false;
  }
  return allowlisted_sites_.find(site) != allowlisted_sites_.end();
}

bool BounceTrackerLedger::HasActiveUserInteraction(std::string_view url_or_host,
                                                   int64_t now_ms) const {
  std::string site;
  std::string scheme;
  if (!ExtractHttpRegistrableSite(url_or_host, /*require_http_scheme=*/false,
                                  &site, &scheme)) {
    return false;
  }
  const auto it = entries_.find(site);
  if (it == entries_.end()) {
    return false;
  }
  return IsInteractionActiveAt(it->second, now_ms);
}

bool BounceTrackerLedger::HasPendingBounce(std::string_view url_or_host) const {
  std::string site;
  std::string scheme;
  if (!ExtractHttpRegistrableSite(url_or_host, /*require_http_scheme=*/false,
                                  &site, &scheme)) {
    return false;
  }
  const auto it = entries_.find(site);
  if (it == entries_.end()) {
    return false;
  }
  return it->second.has_pending_bounce;
}

size_t BounceTrackerLedger::PendingBounceCount() const {
  size_t count = 0;
  for (const auto& kv : entries_) {
    if (kv.second.has_pending_bounce) {
      ++count;
    }
  }
  return count;
}

void BounceTrackerLedger::Clear() {
  entries_.clear();
  allowlisted_sites_.clear();
}

// ---------------------------------------------------------------------------
// Enum String Helpers
// ---------------------------------------------------------------------------

std::string_view NetworkAddressSpaceToString(NetworkAddressSpace space) {
  switch (space) {
    case NetworkAddressSpace::kUnknown:
      return "unknown";
    case NetworkAddressSpace::kLoopback:
      return "loopback";
    case NetworkAddressSpace::kPrivate:
      return "private";
    case NetworkAddressSpace::kPublic:
      return "public";
  }
  return "unknown";
}

std::string_view HostClassificationToString(HostClassification classification) {
  switch (classification) {
    case HostClassification::kInvalid:
      return "invalid";
    case HostClassification::kPublic:
      return "public";
    case HostClassification::kLoopbackIpv4:
      return "loopback_ipv4";
    case HostClassification::kLoopbackHostname:
      return "loopback_hostname";
    case HostClassification::kUnspecifiedIpv4:
      return "unspecified_ipv4";
    case HostClassification::kPrivateRfc1918:
      return "private_rfc1918";
    case HostClassification::kLinkLocalMetadata:
      return "link_local_metadata";
    case HostClassification::kCarrierGradeNat:
      return "carrier_grade_nat";
    case HostClassification::kLoopbackIpv6:
      return "loopback_ipv6";
    case HostClassification::kUnspecifiedIpv6:
      return "unspecified_ipv6";
    case HostClassification::kUniqueLocalIpv6:
      return "unique_local_ipv6";
    case HostClassification::kLinkLocalIpv6:
      return "link_local_ipv6";
    case HostClassification::kIpv4MappedLoopback:
      return "ipv4_mapped_loopback";
    case HostClassification::kIpv4MappedPrivate:
      return "ipv4_mapped_private";
    case HostClassification::kMdnsLocalHostname:
      return "mdns_local_hostname";
    case HostClassification::kIntranetInternalHostname:
      return "intranet_internal_hostname";
  }
  return "invalid";
}

std::string_view LocalNetworkDecisionToString(LocalNetworkDecision decision) {
  switch (decision) {
    case LocalNetworkDecision::kAllowedPublicTarget:
      return "allowed_public_target";
    case LocalNetworkDecision::kAllowedPolicyDisabled:
      return "allowed_policy_disabled";
    case LocalNetworkDecision::kAllowedLocalToLocal:
      return "allowed_local_to_local";
    case LocalNetworkDecision::kAllowedLocalToPrivate:
      return "allowed_local_to_private";
    case LocalNetworkDecision::kAllowedPrivateToSamePrivate:
      return "allowed_private_to_same_private";
    case LocalNetworkDecision::kAllowedByDeveloperAllowlist:
      return "allowed_by_developer_allowlist";
    case LocalNetworkDecision::kBlockedPublicToLoopback:
      return "blocked_public_to_loopback";
    case LocalNetworkDecision::kBlockedPublicToPrivate:
      return "blocked_public_to_private";
    case LocalNetworkDecision::kBlockedPrivateToLoopback:
      return "blocked_private_to_loopback";
    case LocalNetworkDecision::kBlockedCrossPrivateScope:
      return "blocked_cross_private_scope";
    case LocalNetworkDecision::kBlockedOpaqueToLocalOrPrivate:
      return "blocked_opaque_to_local_or_private";
    case LocalNetworkDecision::kBlockedInvalidTarget:
      return "blocked_invalid_target";
  }
  return "blocked_invalid_target";
}

std::string_view RefererActionToString(RefererAction action) {
  switch (action) {
    case RefererAction::kKeptSameSite:
      return "kept_same_site";
    case RefererAction::kSanitizedSameSite:
      return "sanitized_same_site";
    case RefererAction::kTrimmedToOrigin:
      return "trimmed_to_origin";
    case RefererAction::kStrippedCrossSiteStrict:
      return "stripped_cross_site_strict";
    case RefererAction::kStrippedDowngrade:
      return "stripped_downgrade";
    case RefererAction::kStrippedTrackerHop:
      return "stripped_tracker_hop";
    case RefererAction::kStrippedNonHttpSource:
      return "stripped_non_http_source";
    case RefererAction::kStrippedNonHttpDestination:
      return "stripped_non_http_destination";
    case RefererAction::kStrippedInvalidOrUnsafe:
      return "stripped_invalid_or_unsafe";
    case RefererAction::kStrippedByPolicy:
      return "stripped_by_policy";
  }
  return "stripped_invalid_or_unsafe";
}

std::string_view BounceRecordOutcomeToString(BounceRecordOutcome outcome) {
  switch (outcome) {
    case BounceRecordOutcome::kRecordedBounce:
      return "recorded_bounce";
    case BounceRecordOutcome::kIgnoredInvalid:
      return "ignored_invalid";
    case BounceRecordOutcome::kIgnoredNotRedirect:
      return "ignored_not_redirect";
    case BounceRecordOutcome::kIgnoredStateless:
      return "ignored_stateless";
    case BounceRecordOutcome::kIgnoredSameSiteRedirect:
      return "ignored_same_site_redirect";
    case BounceRecordOutcome::kIgnoredLongDwell:
      return "ignored_long_dwell";
    case BounceRecordOutcome::kIgnoredUserEngaged:
      return "ignored_user_engaged";
    case BounceRecordOutcome::kIgnoredAllowlisted:
      return "ignored_allowlisted";
  }
  return "ignored_invalid";
}

}  // namespace boring::privacy
