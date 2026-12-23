// Copyright 2026 boring. BSD style license.

#include "components/boring/bookmarks/bookmark_hygiene.h"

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
#include <queue>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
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

constexpr std::string_view kHttpScheme = "http://";
constexpr std::string_view kHttpsScheme = "https://";
constexpr size_t kMaxJsonDepth = 8u;

constexpr char AsciiLowerChar(char c) {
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

std::string ToLowerAscii(std::string_view text) {
  std::string out;
  out.reserve(text.size());
  for (char c : text) {
    out.push_back(AsciiLowerChar(c));
  }
  return out;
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

bool AsciiStartsWithIgnoreCase(std::string_view text, std::string_view prefix) {
  if (text.size() < prefix.size()) {
    return false;
  }
  for (size_t i = 0u; i < prefix.size(); ++i) {
    if (AsciiLowerChar(text[i]) != AsciiLowerChar(prefix[i])) {
      return false;
    }
  }
  return true;
}

bool ContainsIgnoreCaseAscii(std::string_view haystack,
                             std::string_view needle_lower) {
  if (needle_lower.empty() || haystack.size() < needle_lower.size()) {
    return false;
  }
  const size_t limit = haystack.size() - needle_lower.size();
  for (size_t i = 0u; i <= limit; ++i) {
    bool match = true;
    for (size_t j = 0u; j < needle_lower.size(); ++j) {
      if (AsciiLowerChar(haystack[i + j]) != needle_lower[j]) {
        match = false;
        break;
      }
    }
    if (match) {
      return true;
    }
  }
  return false;
}

std::string TruncateUtf8Safe(std::string_view s, size_t max_bytes) {
  if (s.size() <= max_bytes) {
    return std::string(s);
  }
  size_t len = max_bytes;
  while (len > 0u && (static_cast<unsigned char>(s[len]) & 0xC0u) == 0x80u) {
    --len;
  }
  return std::string(s.substr(0u, len));
}

// --- Tracking-Param Cleaner (aligned with Wave 22C rules) -----------------

constexpr auto kCopyTrackers = std::to_array<std::string_view>({
    "__hsfp",
    "__hssc",
    "__hstc",
    "__s",
    "_bhlid",
    "_branch_match_id",
    "_branch_referrer",
    "_ga",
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
    "dclid",
    "ef_id",
    "epik",
    "et_rid",
    "fb_action_ids",
    "fb_action_types",
    "fb_comment_id",
    "fb_source",
    "fbclid",
    "gbraid",
    "gclid",
    "gclsrc",
    "guce_referrer",
    "guce_referrer_sig",
    "hsctatracking",
    "icid",
    "irclickid",
    "li_fat_id",
    "mc_cid",
    "mc_eid",
    "ml_subscriber",
    "ml_subscriber_hash",
    "msclkid",
    "ncid",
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
    "rb_clickid",
    "rdt_cid",
    "s_cid",
    "s_kwcid",
    "sc_customer",
    "sc_eh",
    "sc_uid",
    "sfmc_activityid",
    "sfmc_id",
    "sms_click",
    "sms_source",
    "sms_uph",
    "spm",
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
});

constexpr bool IsSortedUnique(const auto& arr) {
  for (size_t i = 1u; i < arr.size(); ++i) {
    if (!(arr[i - 1u] < arr[i])) {
      return false;
    }
  }
  return true;
}

static_assert(IsSortedUnique(kCopyTrackers),
              "kCopyTrackers must stay strictly sorted and unique");

constexpr std::array<std::string_view, 4> kCopyTrackerPrefixes = {
    "hsa_",
    "mtm_",
    "pk_",
    "utm_",
};

struct ConditionalTrackerRule {
  std::string_view param;
  std::string_view keep_if_contains;
};

constexpr ConditionalTrackerRule kConditionalTrackers[] = {
    {"ck_subscriber_id", "/unsubscribe"},
    {"h_sid", "/email/"},
    {"h_slt", "/email/"},
    {"mkt_tok", "nsubscribe"},
};

constexpr std::string_view kMktTokAlsoKeptOn = "emailwebview";

struct ScopedTrackerRule {
  std::string_view param;
  std::string_view domains[3];
};

constexpr ScopedTrackerRule kScopedTrackers[] = {
    {"igsh", {"instagram.com", "", ""}},
    {"igshid", {"instagram.com", "", ""}},
    {"ref_src", {"twitter.com", "x.com", ""}},
    {"ref_url", {"twitter.com", "x.com", ""}},
    {"si", {"youtube.com", "youtu.be", "spotify.com"}},
};

constexpr std::array<std::string_view, 1> kExemptHosts = {
    "urldefense.com",
};

bool DomainMatchesHost(std::string_view host_lower, std::string_view domain) {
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

bool IsGoogleDomain(std::string_view host_lower) {
  constexpr std::string_view kGooglePrefix = "google.";
  size_t suffix_pos = std::string_view::npos;
  if (host_lower.starts_with(kGooglePrefix)) {
    suffix_pos = kGooglePrefix.size();
  } else {
    const size_t dot_google = host_lower.rfind(".google.");
    if (dot_google != std::string_view::npos) {
      suffix_pos = dot_google + 8u;
    }
  }
  if (suffix_pos == std::string_view::npos || suffix_pos >= host_lower.size()) {
    return false;
  }
  const std::string_view suffix = host_lower.substr(suffix_pos);
  const size_t dot = suffix.find('.');
  if (dot == std::string_view::npos) {
    if (suffix.size() < 2u || suffix.size() > 12u) {
      return false;
    }
    for (char c : suffix) {
      if (c < 'a' || c > 'z') {
        return false;
      }
    }
    return true;
  }
  if (suffix.find('.', dot + 1u) != std::string_view::npos) {
    return false;
  }
  const std::string_view sld = suffix.substr(0u, dot);
  const std::string_view tld = suffix.substr(dot + 1u);
  if ((sld != "co" && sld != "com") || tld.size() != 2u) {
    return false;
  }
  return (tld[0] >= 'a' && tld[0] <= 'z') && (tld[1] >= 'a' && tld[1] <= 'z');
}

bool IsScopedTracker(std::string_view lower_key, std::string_view host_lower) {
  if ((lower_key == "ei" || lower_key == "ved") && IsGoogleDomain(host_lower)) {
    return true;
  }
  for (const ScopedTrackerRule& scoped : kScopedTrackers) {
    if (scoped.param != lower_key) {
      continue;
    }
    for (std::string_view domain : scoped.domains) {
      if (!domain.empty() && DomainMatchesHost(host_lower, domain)) {
        return true;
      }
    }
  }
  return false;
}

bool IsConditionalTracker(std::string_view lower_key,
                          std::string_view url_before_hash) {
  for (const ConditionalTrackerRule& rule : kConditionalTrackers) {
    if (rule.param != lower_key) {
      continue;
    }
    if (ContainsIgnoreCaseAscii(url_before_hash, rule.keep_if_contains)) {
      return false;
    }
    if (lower_key == "mkt_tok" &&
        ContainsIgnoreCaseAscii(url_before_hash, kMktTokAlsoKeptOn)) {
      return false;
    }
    return true;
  }
  return false;
}

bool IsTrackingParamKey(std::string_view raw_key,
                        std::string_view host_lower,
                        std::string_view url_before_hash) {
  if (raw_key.empty() || raw_key.size() > 64u) {
    return false;
  }
  const std::string lower = ToLowerAscii(raw_key);
  for (std::string_view prefix : kCopyTrackerPrefixes) {
    if (lower.starts_with(prefix) && lower.size() > prefix.size()) {
      return true;
    }
  }
  if (std::ranges::binary_search(kCopyTrackers, std::string_view(lower))) {
    return true;
  }
  if (IsScopedTracker(lower, host_lower)) {
    return true;
  }
  return IsConditionalTracker(lower, url_before_hash);
}

struct ParsedHttpUrl {
  bool valid = false;
  bool is_https = false;
  std::string_view userinfo_with_at;
  std::string host_lower;
  std::string_view port;
  std::string_view path;
  bool has_query = false;
  std::string_view query;
  bool has_fragment = false;
  std::string_view fragment;
};

ParsedHttpUrl ParseHttpUrl(std::string_view url) {
  ParsedHttpUrl out;
  if (url.empty() || url.size() > kMaxBookmarkHygieneUrlLength) {
    return out;
  }
  size_t authority_start = 0u;
  if (AsciiStartsWithIgnoreCase(url, kHttpsScheme)) {
    out.is_https = true;
    authority_start = kHttpsScheme.size();
  } else if (AsciiStartsWithIgnoreCase(url, kHttpScheme)) {
    out.is_https = false;
    authority_start = kHttpScheme.size();
  } else {
    return out;
  }

  const size_t hash_pos = url.find('#', authority_start);
  const std::string_view before_hash =
      (hash_pos == std::string_view::npos) ? url : url.substr(0u, hash_pos);
  if (hash_pos != std::string_view::npos) {
    out.has_fragment = true;
    out.fragment = url.substr(hash_pos);
  }

  const size_t query_pos = before_hash.find('?', authority_start);
  const std::string_view before_query =
      (query_pos == std::string_view::npos)
          ? before_hash
          : before_hash.substr(0u, query_pos);
  if (query_pos != std::string_view::npos) {
    out.has_query = true;
    out.query = before_hash.substr(query_pos + 1u);
  }

  const size_t path_pos = before_query.find('/', authority_start);
  std::string_view authority =
      (path_pos == std::string_view::npos)
          ? before_query.substr(authority_start)
          : before_query.substr(authority_start, path_pos - authority_start);
  if (path_pos != std::string_view::npos) {
    out.path = before_query.substr(path_pos);
  }

  const size_t at = authority.rfind('@');
  if (at != std::string_view::npos) {
    out.userinfo_with_at = authority.substr(0u, at + 1u);
    authority.remove_prefix(at + 1u);
  }
  if (authority.empty()) {
    return out;
  }

  std::string_view raw_host = authority;
  if (authority.front() == '[') {
    const size_t close = authority.find(']');
    if (close == std::string_view::npos || close <= 1u) {
      return out;
    }
    raw_host = authority.substr(0u, close + 1u);
    const std::string_view after_bracket = authority.substr(close + 1u);
    if (!after_bracket.empty()) {
      if (after_bracket.front() != ':') {
        return out;
      }
      out.port = after_bracket.substr(1u);
    }
  } else {
    const size_t colon = authority.find(':');
    if (colon != std::string_view::npos) {
      raw_host = authority.substr(0u, colon);
      out.port = authority.substr(colon + 1u);
    }
  }

  if (raw_host.empty()) {
    return out;
  }
  // Reject control chars or whitespace in host.
  for (unsigned char c : raw_host) {
    if (c <= 0x20u || c >= 0x7Fu) {
      return out;
    }
  }
  out.host_lower = ToLowerAscii(raw_host);
  out.valid = true;
  return out;
}

std::string HostWithoutTrailingDot(std::string_view host_lower) {
  std::string h(host_lower);
  if (!h.empty() && h.back() == '.' && h.front() != '[') {
    h.pop_back();
  }
  return h;
}

// --- Local / LAN Host Exclusion for Insecure http:// Audit ----------------

bool IsPrivateOrLocalIpv4(uint32_t ip) {
  const uint32_t a = (ip >> 24) & 0xFFu;
  const uint32_t b = (ip >> 16) & 0xFFu;
  if (a == 0u) {
    return true;  // 0.0.0.0/8
  }
  if (a == 10u) {
    return true;  // 10.0.0.0/8 RFC 1918
  }
  if (a == 100u && b >= 64u && b <= 127u) {
    return true;  // 100.64.0.0/10 CGNAT / Tailscale
  }
  if (a == 127u) {
    return true;  // 127.0.0.0/8 loopback
  }
  if (a == 169u && b == 254u) {
    return true;  // 169.254.0.0/16 link-local
  }
  if (a == 172u && b >= 16u && b <= 31u) {
    return true;  // 172.16.0.0/12 RFC 1918
  }
  if (a == 192u && b == 168u) {
    return true;  // 192.168.0.0/16 RFC 1918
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

bool ParseIpv6Bytes(std::string_view text, std::array<uint8_t, 16>* out) {
  if (text.empty() || text.size() > 45u) {
    return false;
  }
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
    const std::string_view token = (colon == std::string_view::npos)
                                       ? text.substr(pos)
                                       : text.substr(pos, colon - pos);
    if (token.empty()) {
      return false;
    }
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
      break;
    }
    if (token.size() > 4u) {
      return false;
    }
    uint16_t val = 0u;
    for (char c : token) {
      int d = 0;
      if (c >= '0' && c <= '9') {
        d = c - '0';
      } else if (c >= 'a' && c <= 'f') {
        d = 10 + (c - 'a');
      } else if (c >= 'A' && c <= 'F') {
        d = 10 + (c - 'A');
      } else {
        return false;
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
      break;
    }
    pos = colon + 1u;
    if (pos == text.size()) {
      return false;
    }
    if (text[pos] == ':') {
      if (seen_compress) {
        return false;
      }
      seen_compress = true;
      ++pos;
      if (pos == text.size()) {
        break;
      }
      if (text[pos] == ':') {
        return false;
      }
    }
  }

  if (seen_compress) {
    if (head_count + tail_count >= 8u) {
      return false;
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

bool IsLocalOrLanHost(std::string_view raw_host_lower) {
  if (raw_host_lower.empty()) {
    return true;
  }
  if (raw_host_lower.front() == '[' && raw_host_lower.back() == ']' &&
      raw_host_lower.size() > 2u) {
    const std::string_view inner =
        raw_host_lower.substr(1u, raw_host_lower.size() - 2u);
    std::array<uint8_t, 16> bytes = {};
    if (!ParseIpv6Bytes(inner, &bytes)) {
      return true;
    }
    // Unspecified :: or loopback ::1.
    bool all_zero_prefix = true;
    for (size_t i = 0u; i < 15u; ++i) {
      if (bytes[i] != 0u) {
        all_zero_prefix = false;
        break;
      }
    }
    if (all_zero_prefix && (bytes[15] == 0u || bytes[15] == 1u)) {
      return true;
    }
    // IPv4-mapped ::ffff:a.b.c.d.
    bool is_v4_mapped = true;
    for (size_t i = 0u; i < 10u; ++i) {
      if (bytes[i] != 0u) {
        is_v4_mapped = false;
        break;
      }
    }
    if (is_v4_mapped && bytes[10] == 0xFFu && bytes[11] == 0xFFu) {
      const uint32_t v4 = (static_cast<uint32_t>(bytes[12]) << 24) |
                          (static_cast<uint32_t>(bytes[13]) << 16) |
                          (static_cast<uint32_t>(bytes[14]) << 8) |
                          static_cast<uint32_t>(bytes[15]);
      return IsPrivateOrLocalIpv4(v4);
    }
    // ULA fc00::/7 or link-local fe80::/10.
    if ((bytes[0] & 0xFEu) == 0xFCu) {
      return true;
    }
    if (bytes[0] == 0xFEu && (bytes[1] & 0xC0u) == 0x80u) {
      return true;
    }
    return false;
  }

  const std::string host = HostWithoutTrailingDot(raw_host_lower);
  if (host.empty()) {
    return true;
  }
  if (host == "localhost" || host.ends_with(".localhost") ||
      host.ends_with(".local") || host.ends_with(".internal") ||
      host.ends_with(".lan") || host.ends_with(".home.arpa") ||
      host.ends_with(".localdomain")) {
    return true;
  }
  uint32_t ipv4 = 0u;
  if (ParseStrictDottedIpv4(host, &ipv4)) {
    return IsPrivateOrLocalIpv4(ipv4);
  }
  // Single-label intranet hostnames without a dot (e.g., http://nas/ or
  // http://router/) are local LAN hosts.
  if (host.find('.') == std::string::npos) {
    return true;
  }
  return false;
}

bool IsBookmarkBarRoot(const BookmarkNodeSnapshot& node) {
  if (!node.is_permanent_root) {
    return false;
  }
  if (node.is_bookmark_bar) {
    return true;
  }
  const std::string lower = ToLowerAscii(TrimAsciiWhitespace(node.title));
  return lower == "bookmarks bar" || lower == "bookmark bar" ||
         lower == "bookmarks toolbar";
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

  std::optional<int64_t> AsInt64() const {
    if (type == Type::kInt) {
      return int_val;
    }
    if (type == Type::kUint &&
        uint_val <= static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
      return static_cast<int64_t>(uint_val);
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
      if (out->array_val.size() >= kMaxBookmarkHygieneNodes + 1u) {
        return false;
      }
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

bool ReadInt64Field(const JsonValue& obj, std::string_view key, int64_t* out) {
  const JsonValue* v = obj.Find(key);
  if (!v) {
    return false;
  }
  const std::optional<int64_t> parsed = v->AsInt64();
  if (!parsed) {
    return false;
  }
  *out = *parsed;
  return true;
}

bool ReadSizeField(const JsonValue& obj, std::string_view key, size_t* out) {
  const JsonValue* v = obj.Find(key);
  if (!v) {
    return false;
  }
  const std::optional<uint64_t> parsed = v->AsUint64();
  if (!parsed ||
      *parsed > static_cast<uint64_t>(std::numeric_limits<size_t>::max())) {
    return false;
  }
  *out = static_cast<size_t>(*parsed);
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
    const DWORD chunk =
        static_cast<DWORD>(std::min<size_t>(remaining, 1024u * 1024u));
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

  const BOOL moved =
      MoveFileExW(tmp.c_str(), target.c_str(),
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

  const int fd =
      ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
  if (fd < 0) {
    return false;
  }
  bool ok = true;
  size_t offset = 0u;
  while (offset < data.size()) {
    const ssize_t n = ::write(fd, data.data() + offset, data.size() - offset);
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

std::string CleanWithOptionalOverride(
    std::string_view url,
    const TrackingParamCleanerCallback& external_cleaner) {
  if (IsBookmarkletUrl(url)) {
    return std::string(url);
  }
  const ParsedHttpUrl parsed = ParseHttpUrl(url);
  if (!parsed.valid) {
    return std::string(url);
  }
  if (external_cleaner) {
    std::string custom = external_cleaner(url);
    if (!custom.empty() && custom.size() <= kMaxBookmarkHygieneUrlLength &&
        !IsBookmarkletUrl(custom) && ParseHttpUrl(custom).valid) {
      return custom;
    }
    return std::string(url);
  }
  return CleanBookmarkTrackingParams(url);
}

}  // namespace

// Out-of-line constructors/destructors for complex structs.
BookmarkNodeSnapshot::BookmarkNodeSnapshot() = default;
BookmarkNodeSnapshot::BookmarkNodeSnapshot(const BookmarkNodeSnapshot&) =
    default;
BookmarkNodeSnapshot& BookmarkNodeSnapshot::operator=(
    const BookmarkNodeSnapshot&) = default;
BookmarkNodeSnapshot::BookmarkNodeSnapshot(BookmarkNodeSnapshot&&) noexcept =
    default;
BookmarkNodeSnapshot& BookmarkNodeSnapshot::operator=(
    BookmarkNodeSnapshot&&) noexcept = default;
BookmarkNodeSnapshot::~BookmarkNodeSnapshot() = default;

BookmarkHygieneOptions::BookmarkHygieneOptions() = default;
BookmarkHygieneOptions::BookmarkHygieneOptions(const BookmarkHygieneOptions&) =
    default;
BookmarkHygieneOptions& BookmarkHygieneOptions::operator=(
    const BookmarkHygieneOptions&) = default;
BookmarkHygieneOptions::BookmarkHygieneOptions(
    BookmarkHygieneOptions&&) noexcept = default;
BookmarkHygieneOptions& BookmarkHygieneOptions::operator=(
    BookmarkHygieneOptions&&) noexcept = default;
BookmarkHygieneOptions::~BookmarkHygieneOptions() = default;

UrlCleanAction::UrlCleanAction() = default;
UrlCleanAction::UrlCleanAction(const UrlCleanAction&) = default;
UrlCleanAction& UrlCleanAction::operator=(const UrlCleanAction&) = default;
UrlCleanAction::UrlCleanAction(UrlCleanAction&&) noexcept = default;
UrlCleanAction& UrlCleanAction::operator=(UrlCleanAction&&) noexcept = default;
UrlCleanAction::~UrlCleanAction() = default;

DuplicateRemoveAction::DuplicateRemoveAction() = default;
DuplicateRemoveAction::DuplicateRemoveAction(const DuplicateRemoveAction&) =
    default;
DuplicateRemoveAction& DuplicateRemoveAction::operator=(
    const DuplicateRemoveAction&) = default;
DuplicateRemoveAction::DuplicateRemoveAction(
    DuplicateRemoveAction&&) noexcept = default;
DuplicateRemoveAction& DuplicateRemoveAction::operator=(
    DuplicateRemoveAction&&) noexcept = default;
DuplicateRemoveAction::~DuplicateRemoveAction() = default;

EmptyFolderRemoveAction::EmptyFolderRemoveAction() = default;
EmptyFolderRemoveAction::EmptyFolderRemoveAction(
    const EmptyFolderRemoveAction&) = default;
EmptyFolderRemoveAction& EmptyFolderRemoveAction::operator=(
    const EmptyFolderRemoveAction&) = default;
EmptyFolderRemoveAction::EmptyFolderRemoveAction(
    EmptyFolderRemoveAction&&) noexcept = default;
EmptyFolderRemoveAction& EmptyFolderRemoveAction::operator=(
    EmptyFolderRemoveAction&&) noexcept = default;
EmptyFolderRemoveAction::~EmptyFolderRemoveAction() = default;

HygienePreviewItem::HygienePreviewItem() = default;
HygienePreviewItem::HygienePreviewItem(const HygienePreviewItem&) = default;
HygienePreviewItem& HygienePreviewItem::operator=(const HygienePreviewItem&) =
    default;
HygienePreviewItem::HygienePreviewItem(HygienePreviewItem&&) noexcept = default;
HygienePreviewItem& HygienePreviewItem::operator=(
    HygienePreviewItem&&) noexcept = default;
HygienePreviewItem::~HygienePreviewItem() = default;

BookmarkHygienePlan::BookmarkHygienePlan() = default;
BookmarkHygienePlan::BookmarkHygienePlan(const BookmarkHygienePlan&) = default;
BookmarkHygienePlan& BookmarkHygienePlan::operator=(
    const BookmarkHygienePlan&) = default;
BookmarkHygienePlan::BookmarkHygienePlan(BookmarkHygienePlan&&) noexcept =
    default;
BookmarkHygienePlan& BookmarkHygienePlan::operator=(
    BookmarkHygienePlan&&) noexcept = default;
BookmarkHygienePlan::~BookmarkHygienePlan() = default;

UndoUrlRecord::UndoUrlRecord() = default;
UndoUrlRecord::UndoUrlRecord(const UndoUrlRecord&) = default;
UndoUrlRecord& UndoUrlRecord::operator=(const UndoUrlRecord&) = default;
UndoUrlRecord::UndoUrlRecord(UndoUrlRecord&&) noexcept = default;
UndoUrlRecord& UndoUrlRecord::operator=(UndoUrlRecord&&) noexcept = default;
UndoUrlRecord::~UndoUrlRecord() = default;

UndoFolderRecord::UndoFolderRecord() = default;
UndoFolderRecord::UndoFolderRecord(const UndoFolderRecord&) = default;
UndoFolderRecord& UndoFolderRecord::operator=(const UndoFolderRecord&) =
    default;
UndoFolderRecord::UndoFolderRecord(UndoFolderRecord&&) noexcept = default;
UndoFolderRecord& UndoFolderRecord::operator=(UndoFolderRecord&&) noexcept =
    default;
UndoFolderRecord::~UndoFolderRecord() = default;

UndoBookmarkRecord::UndoBookmarkRecord() = default;
UndoBookmarkRecord::UndoBookmarkRecord(const UndoBookmarkRecord&) = default;
UndoBookmarkRecord& UndoBookmarkRecord::operator=(const UndoBookmarkRecord&) =
    default;
UndoBookmarkRecord::UndoBookmarkRecord(UndoBookmarkRecord&&) noexcept = default;
UndoBookmarkRecord& UndoBookmarkRecord::operator=(
    UndoBookmarkRecord&&) noexcept = default;
UndoBookmarkRecord::~UndoBookmarkRecord() = default;

BookmarkHygieneUndoRecord::BookmarkHygieneUndoRecord() = default;
BookmarkHygieneUndoRecord::BookmarkHygieneUndoRecord(
    const BookmarkHygieneUndoRecord&) = default;
BookmarkHygieneUndoRecord& BookmarkHygieneUndoRecord::operator=(
    const BookmarkHygieneUndoRecord&) = default;
BookmarkHygieneUndoRecord::BookmarkHygieneUndoRecord(
    BookmarkHygieneUndoRecord&&) noexcept = default;
BookmarkHygieneUndoRecord& BookmarkHygieneUndoRecord::operator=(
    BookmarkHygieneUndoRecord&&) noexcept = default;
BookmarkHygieneUndoRecord::~BookmarkHygieneUndoRecord() = default;

BookmarkHygieneUndoParseResult::BookmarkHygieneUndoParseResult() = default;
BookmarkHygieneUndoParseResult::BookmarkHygieneUndoParseResult(
    const BookmarkHygieneUndoParseResult&) = default;
BookmarkHygieneUndoParseResult& BookmarkHygieneUndoParseResult::operator=(
    const BookmarkHygieneUndoParseResult&) = default;
BookmarkHygieneUndoParseResult::BookmarkHygieneUndoParseResult(
    BookmarkHygieneUndoParseResult&&) noexcept = default;
BookmarkHygieneUndoParseResult& BookmarkHygieneUndoParseResult::operator=(
    BookmarkHygieneUndoParseResult&&) noexcept = default;
BookmarkHygieneUndoParseResult::~BookmarkHygieneUndoParseResult() = default;

BookmarkHygieneUndoLoadResult::BookmarkHygieneUndoLoadResult() = default;
BookmarkHygieneUndoLoadResult::BookmarkHygieneUndoLoadResult(
    const BookmarkHygieneUndoLoadResult&) = default;
BookmarkHygieneUndoLoadResult& BookmarkHygieneUndoLoadResult::operator=(
    const BookmarkHygieneUndoLoadResult&) = default;
BookmarkHygieneUndoLoadResult::BookmarkHygieneUndoLoadResult(
    BookmarkHygieneUndoLoadResult&&) noexcept = default;
BookmarkHygieneUndoLoadResult& BookmarkHygieneUndoLoadResult::operator=(
    BookmarkHygieneUndoLoadResult&&) noexcept = default;
BookmarkHygieneUndoLoadResult::~BookmarkHygieneUndoLoadResult() = default;

bool IsBookmarkletUrl(std::string_view url) {
  const std::string_view trimmed = TrimAsciiWhitespace(url);
  return AsciiStartsWithIgnoreCase(trimmed, "javascript:");
}

bool IsInsecurePublicHttpUrl(std::string_view url) {
  const ParsedHttpUrl parsed = ParseHttpUrl(url);
  if (!parsed.valid || parsed.is_https) {
    return false;
  }
  return !IsLocalOrLanHost(parsed.host_lower);
}

std::string CleanBookmarkTrackingParams(std::string_view url) {
  if (IsBookmarkletUrl(url)) {
    return std::string(url);
  }
  const ParsedHttpUrl parsed = ParseHttpUrl(url);
  if (!parsed.valid || !parsed.has_query || parsed.query.empty()) {
    return std::string(url);
  }
  const std::string host = HostWithoutTrailingDot(parsed.host_lower);
  if (host.empty()) {
    return std::string(url);
  }
  for (std::string_view exempt : kExemptHosts) {
    if (host == exempt) {
      return std::string(url);
    }
  }

  const size_t hash_pos = url.find('#');
  const std::string_view before_hash =
      (hash_pos == std::string_view::npos) ? url : url.substr(0u, hash_pos);
  const std::string_view fragment =
      (hash_pos == std::string_view::npos) ? std::string_view()
                                           : url.substr(hash_pos);
  const size_t query_pos = before_hash.find('?');
  if (query_pos == std::string_view::npos) {
    return std::string(url);
  }
  const std::string_view prefix = before_hash.substr(0u, query_pos);
  const std::string_view query = before_hash.substr(query_pos + 1u);

  std::vector<std::string_view> kept;
  bool removed = false;
  size_t pos = 0u;
  while (pos <= query.size()) {
    const size_t amp = query.find('&', pos);
    const std::string_view pair = (amp == std::string_view::npos)
                                      ? query.substr(pos)
                                      : query.substr(pos, amp - pos);
    const size_t eq = pair.find('=');
    const std::string_view key =
        (eq == std::string_view::npos) ? pair : pair.substr(0u, eq);
    if (!key.empty() && IsTrackingParamKey(key, host, before_hash)) {
      removed = true;
    } else if (!pair.empty()) {
      kept.push_back(pair);
    }
    if (amp == std::string_view::npos) {
      break;
    }
    pos = amp + 1u;
  }

  if (!removed) {
    return std::string(url);
  }

  std::string out;
  out.reserve(url.size());
  out.append(prefix);
  if (!kept.empty()) {
    out.push_back('?');
    for (size_t i = 0u; i < kept.size(); ++i) {
      if (i > 0u) {
        out.push_back('&');
      }
      out.append(kept[i]);
    }
  }
  out.append(fragment);
  return out;
}

std::string CanonicalizeBookmarkUrlForDedup(
    std::string_view url,
    bool strip_tracking_params,
    const TrackingParamCleanerCallback& external_cleaner) {
  if (url.empty() || IsBookmarkletUrl(url)) {
    return std::string(url);
  }
  const std::string working =
      strip_tracking_params ? CleanWithOptionalOverride(url, external_cleaner)
                            : std::string(url);
  const ParsedHttpUrl parsed = ParseHttpUrl(working);
  if (!parsed.valid) {
    return std::string(url);
  }

  std::string out;
  out.reserve(working.size() + 1u);
  out.append(parsed.is_https ? kHttpsScheme : kHttpScheme);
  out.append(parsed.userinfo_with_at);
  out.append(parsed.host_lower);

  // Strip default ports (:80 for http, :443 for https); keep custom ports.
  if (!parsed.port.empty()) {
    const bool is_default_port =
        (parsed.is_https && parsed.port == "443") ||
        (!parsed.is_https && parsed.port == "80");
    if (!is_default_port) {
      out.push_back(':');
      out.append(parsed.port);
    }
  }

  // Trailing-slash normalization on the root path only.
  if (parsed.path.empty()) {
    out.push_back('/');
  } else {
    out.append(parsed.path);
  }

  if (parsed.has_query && !parsed.query.empty()) {
    out.push_back('?');
    out.append(parsed.query);
  }
  if (parsed.has_fragment) {
    out.append(parsed.fragment);
  }
  return out;
}

BookmarkHygienePlan BuildBookmarkHygienePlan(
    const std::vector<BookmarkNodeSnapshot>& snapshot,
    const BookmarkHygieneOptions& options) {
  BookmarkHygienePlan plan;
  if (options.is_off_the_record) {
    plan.ok = false;
    plan.error = HygienePlanError::kOffTheRecordRejected;
    return plan;
  }
  if (snapshot.size() > kMaxBookmarkHygieneNodes) {
    plan.ok = false;
    plan.error = HygienePlanError::kTooManyNodes;
    return plan;
  }

  plan.total_nodes_scanned = snapshot.size();
  if (snapshot.empty()) {
    return plan;
  }

  // Index first occurrence of each node ID deterministically.
  std::unordered_map<int64_t, size_t> id_to_index;
  id_to_index.reserve(snapshot.size());
  std::vector<size_t> active_indices;
  active_indices.reserve(snapshot.size());
  for (size_t i = 0u; i < snapshot.size(); ++i) {
    if (id_to_index.emplace(snapshot[i].id, i).second) {
      active_indices.push_back(i);
    }
  }

  // Iteratively compute depth, detect cycles, and detect Bookmark Bar lineage.
  std::vector<size_t> depths(snapshot.size(), 0u);
  std::vector<uint8_t> in_bookmark_bar(snapshot.size(), 0u);
  std::vector<uint8_t> visit_state(snapshot.size(), 0u);  // 0=unseen,1=visiting,2=done

  for (size_t start_idx : active_indices) {
    if (visit_state[start_idx] == 2u) {
      continue;
    }
    std::vector<size_t> chain;
    size_t cur = start_idx;
    while (true) {
      if (visit_state[cur] == 1u) {
        plan.ok = false;
        plan.error = HygienePlanError::kCycleDetected;
        return plan;
      }
      if (visit_state[cur] == 2u) {
        break;
      }
      visit_state[cur] = 1u;
      chain.push_back(cur);
      if (chain.size() > kMaxBookmarkHygieneDepth + 2u) {
        plan.ok = false;
        plan.error = HygienePlanError::kMaxDepthExceeded;
        return plan;
      }

      const BookmarkNodeSnapshot& node = snapshot[cur];
      const auto pit = id_to_index.find(node.parent_id);
      if (pit == id_to_index.end()) {
        // Parent is outside snapshot -> treat as top-level root (depth 0).
        break;
      }
      if (pit->second == cur) {
        if (node.is_permanent_root) {
          // Permanent root using parent_id == id convention -> depth 0.
          break;
        }
        plan.ok = false;
        plan.error = HygienePlanError::kCycleDetected;
        return plan;
      }
      cur = pit->second;
    }

    size_t parent_depth = 0u;
    bool parent_bar = false;
    bool has_resolved_parent = false;
    if (visit_state[cur] == 2u) {
      parent_depth = depths[cur];
      parent_bar = in_bookmark_bar[cur] != 0u;
      has_resolved_parent = true;
    }

    for (auto it = chain.rbegin(); it != chain.rend(); ++it) {
      const size_t idx = *it;
      const BookmarkNodeSnapshot& node = snapshot[idx];
      const size_t depth = has_resolved_parent ? (parent_depth + 1u) : 0u;
      if (depth > kMaxBookmarkHygieneDepth) {
        plan.ok = false;
        plan.error = HygienePlanError::kMaxDepthExceeded;
        return plan;
      }
      depths[idx] = depth;
      const bool bar = parent_bar || IsBookmarkBarRoot(node);
      in_bookmark_bar[idx] = bar ? 1u : 0u;
      visit_state[idx] = 2u;
      plan.max_depth_seen = std::max(plan.max_depth_seen, depth);
      parent_depth = depth;
      parent_bar = bar;
      has_resolved_parent = true;
    }
  }

  // Count bookmarks/folders, insecure public http:// URLs, cleaned URLs, and
  // group non-permanent bookmarks by canonical dedup key.
  std::vector<std::string> cleaned_urls(snapshot.size());
  std::vector<std::string> canonical_urls(snapshot.size());
  std::map<std::string, std::vector<size_t>> canonical_groups;

  for (size_t idx : active_indices) {
    const BookmarkNodeSnapshot& node = snapshot[idx];
    if (node.is_folder) {
      ++plan.total_folders_scanned;
      continue;
    }
    ++plan.total_bookmarks_scanned;
    if (IsInsecurePublicHttpUrl(node.url)) {
      ++plan.insecure_http_count;
    }
    if (node.is_permanent_root || node.url.empty()) {
      continue;
    }

    if (options.strip_tracking_params) {
      cleaned_urls[idx] =
          CleanWithOptionalOverride(node.url, options.external_url_cleaner);
    } else {
      cleaned_urls[idx] = node.url;
    }

    if (options.remove_duplicates) {
      canonical_urls[idx] = CanonicalizeBookmarkUrlForDedup(
          cleaned_urls[idx], /*strip_tracking_params=*/false);
      canonical_groups[canonical_urls[idx]].push_back(idx);
    }
  }

  std::unordered_set<int64_t> removed_bookmark_ids;

  if (options.remove_duplicates) {
    auto is_better_keeper = [&](size_t a, size_t b) -> bool {
      const BookmarkNodeSnapshot& na = snapshot[a];
      const BookmarkNodeSnapshot& nb = snapshot[b];

      // 1. Prefer Bookmark Bar descendants.
      const bool bar_a = in_bookmark_bar[a] != 0u;
      const bool bar_b = in_bookmark_bar[b] != 0u;
      if (bar_a != bar_b) {
        return bar_a;
      }
      // 2. Prefer non-empty title.
      const bool title_a = !TrimAsciiWhitespace(na.title).empty();
      const bool title_b = !TrimAsciiWhitespace(nb.title).empty();
      if (title_a != title_b) {
        return title_a;
      }
      // 3. Prefer oldest positive creation timestamp.
      const bool has_time_a = na.date_added_ms > 0;
      const bool has_time_b = nb.date_added_ms > 0;
      if (has_time_a != has_time_b) {
        return has_time_a;
      }
      if (has_time_a && na.date_added_ms != nb.date_added_ms) {
        return na.date_added_ms < nb.date_added_ms;
      }
      // 4. Deterministic ID and snapshot-order tie-breaker.
      if (na.id != nb.id) {
        return na.id < nb.id;
      }
      return a < b;
    };

    for (auto& [canon_key, group] : canonical_groups) {
      if (group.size() <= 1u) {
        continue;
      }
      std::sort(group.begin(), group.end(), is_better_keeper);
      const size_t keeper_idx = group.front();
      const int64_t kept_id = snapshot[keeper_idx].id;
      for (size_t i = 1u; i < group.size(); ++i) {
        const size_t dup_idx = group[i];
        const BookmarkNodeSnapshot& dup = snapshot[dup_idx];
        if (dup.is_permanent_root) {
          continue;
        }
        DuplicateRemoveAction action;
        action.node_id = dup.id;
        action.parent_id = dup.parent_id;
        action.kept_node_id = kept_id;
        action.index_in_parent = dup.index_in_parent;
        action.date_added_ms = dup.date_added_ms;
        action.title = dup.title;
        action.url = dup.url;
        action.canonical_url = canon_key;
        removed_bookmark_ids.insert(dup.id);
        plan.duplicates_to_remove.push_back(std::move(action));
      }
    }

    std::sort(plan.duplicates_to_remove.begin(),
              plan.duplicates_to_remove.end(),
              [](const DuplicateRemoveAction& a,
                 const DuplicateRemoveAction& b) {
                return a.node_id < b.node_id;
              });
  }

  // Schedule tracking-param cleanups only for surviving non-permanent bookmarks.
  if (options.strip_tracking_params) {
    for (size_t idx : active_indices) {
      const BookmarkNodeSnapshot& node = snapshot[idx];
      if (node.is_folder || node.is_permanent_root || node.url.empty()) {
        continue;
      }
      if (removed_bookmark_ids.contains(node.id)) {
        continue;
      }
      if (!cleaned_urls[idx].empty() && cleaned_urls[idx] != node.url) {
        UrlCleanAction clean;
        clean.node_id = node.id;
        clean.title = node.title;
        clean.old_url = node.url;
        clean.new_url = cleaned_urls[idx];
        plan.urls_to_clean.push_back(std::move(clean));
      }
    }
    std::sort(plan.urls_to_clean.begin(), plan.urls_to_clean.end(),
              [](const UrlCleanAction& a, const UrlCleanAction& b) {
                return a.node_id < b.node_id;
              });
  }

  // Iteratively find empty folders in deterministic bottom-up order.
  if (options.remove_empty_folders) {
    std::unordered_map<int64_t, size_t> remaining_children;
    remaining_children.reserve(active_indices.size());
    for (size_t idx : active_indices) {
      const BookmarkNodeSnapshot& node = snapshot[idx];
      if (node.is_folder) {
        remaining_children.emplace(node.id, 0u);
      }
    }
    for (size_t idx : active_indices) {
      const BookmarkNodeSnapshot& node = snapshot[idx];
      if (!node.is_folder && removed_bookmark_ids.contains(node.id)) {
        continue;
      }
      if (node.parent_id == node.id) {
        continue;
      }
      auto it = remaining_children.find(node.parent_id);
      if (it != remaining_children.end()) {
        ++it->second;
      }
    }

    // Priority queue: deepest folder first, then lowest ID for determinism.
    struct FolderCandidate {
      size_t depth = 0u;
      int64_t id = 0;
      size_t snapshot_index = 0u;
    };
    struct FolderOrder {
      bool operator()(const FolderCandidate& a,
                      const FolderCandidate& b) const {
        if (a.depth != b.depth) {
          return a.depth < b.depth;  // max-heap by depth
        }
        return a.id > b.id;  // min-heap by id
      }
    };
    std::priority_queue<FolderCandidate, std::vector<FolderCandidate>,
                        FolderOrder>
        ready;
    std::unordered_set<int64_t> queued;
    queued.reserve(active_indices.size());

    for (size_t idx : active_indices) {
      const BookmarkNodeSnapshot& node = snapshot[idx];
      if (!node.is_folder || node.is_permanent_root) {
        continue;
      }
      const auto it = remaining_children.find(node.id);
      if (it != remaining_children.end() && it->second == 0u) {
        ready.push(FolderCandidate{depths[idx], node.id, idx});
        queued.insert(node.id);
      }
    }

    while (!ready.empty()) {
      const FolderCandidate cand = ready.top();
      ready.pop();
      const BookmarkNodeSnapshot& folder = snapshot[cand.snapshot_index];

      EmptyFolderRemoveAction action;
      action.node_id = folder.id;
      action.parent_id = folder.parent_id;
      action.index_in_parent = folder.index_in_parent;
      action.date_added_ms = folder.date_added_ms;
      action.depth = cand.depth;
      action.title = folder.title;
      plan.empty_folders_to_remove.push_back(std::move(action));

      if (folder.parent_id != folder.id) {
        auto pit = remaining_children.find(folder.parent_id);
        if (pit != remaining_children.end() && pit->second > 0u) {
          --pit->second;
          if (pit->second == 0u && !queued.contains(folder.parent_id)) {
            const auto pidx_it = id_to_index.find(folder.parent_id);
            if (pidx_it != id_to_index.end()) {
              const BookmarkNodeSnapshot& parent = snapshot[pidx_it->second];
              if (parent.is_folder && !parent.is_permanent_root) {
                ready.push(FolderCandidate{depths[pidx_it->second], parent.id,
                                           pidx_it->second});
                queued.insert(parent.id);
              }
            }
          }
        }
      }
    }
  }

  // Build bounded sample preview list.
  const size_t preview_cap = options.max_preview_items;
  auto push_preview = [&](std::string kind, std::string title,
                          std::string before, std::string after) {
    if (plan.preview_items.size() >= preview_cap) {
      return;
    }
    HygienePreviewItem item;
    item.kind = std::move(kind);
    item.title = TruncateUtf8Safe(title, kMaxBookmarkHygieneTitleLength);
    item.before = TruncateUtf8Safe(before, kMaxBookmarkHygieneUrlLength);
    item.after = TruncateUtf8Safe(after, kMaxBookmarkHygieneUrlLength);
    plan.preview_items.push_back(std::move(item));
  };

  for (const UrlCleanAction& c : plan.urls_to_clean) {
    if (plan.preview_items.size() >= preview_cap) {
      break;
    }
    push_preview("clean_url", c.title, c.old_url, c.new_url);
  }
  for (const DuplicateRemoveAction& d : plan.duplicates_to_remove) {
    if (plan.preview_items.size() >= preview_cap) {
      break;
    }
    push_preview("remove_duplicate", d.title, d.url, "");
  }
  for (const EmptyFolderRemoveAction& f : plan.empty_folders_to_remove) {
    if (plan.preview_items.size() >= preview_cap) {
      break;
    }
    push_preview("remove_empty_folder", f.title, f.title, "");
  }

  return plan;
}

BookmarkHygieneUndoRecord BuildUndoRecordFromPlan(
    const BookmarkHygienePlan& plan,
    int64_t created_at_ms) {
  BookmarkHygieneUndoRecord record;
  record.schema_version = kBookmarkHygieneUndoSchemaVersion;
  record.created_at_ms = created_at_ms;

  record.cleaned_urls.reserve(plan.urls_to_clean.size());
  for (const UrlCleanAction& c : plan.urls_to_clean) {
    UndoUrlRecord u;
    u.node_id = c.node_id;
    u.old_url = c.old_url;
    u.new_url = c.new_url;
    record.cleaned_urls.push_back(std::move(u));
  }

  // Reverse bottom-up folder removal order into top-down reconstruction order
  // so every parent folder is recreated before its child folders.
  record.removed_folders.reserve(plan.empty_folders_to_remove.size());
  for (auto it = plan.empty_folders_to_remove.rbegin();
       it != plan.empty_folders_to_remove.rend(); ++it) {
    UndoFolderRecord f;
    f.original_id = it->node_id;
    f.parent_id = it->parent_id;
    f.index_in_parent = it->index_in_parent;
    f.date_added_ms = it->date_added_ms;
    f.title = it->title;
    record.removed_folders.push_back(std::move(f));
  }

  record.removed_bookmarks.reserve(plan.duplicates_to_remove.size());
  for (const DuplicateRemoveAction& d : plan.duplicates_to_remove) {
    UndoBookmarkRecord b;
    b.original_id = d.node_id;
    b.parent_id = d.parent_id;
    b.index_in_parent = d.index_in_parent;
    b.date_added_ms = d.date_added_ms;
    b.title = d.title;
    b.url = d.url;
    record.removed_bookmarks.push_back(std::move(b));
  }
  std::sort(record.removed_bookmarks.begin(), record.removed_bookmarks.end(),
            [](const UndoBookmarkRecord& a, const UndoBookmarkRecord& b) {
              if (a.parent_id != b.parent_id) {
                return a.parent_id < b.parent_id;
              }
              if (a.index_in_parent != b.index_in_parent) {
                return a.index_in_parent < b.index_in_parent;
              }
              return a.original_id < b.original_id;
            });

  return record;
}

std::vector<BookmarkNodeSnapshot> ApplyHygienePlanToSnapshot(
    const std::vector<BookmarkNodeSnapshot>& snapshot,
    const BookmarkHygienePlan& plan) {
  if (!plan.ok) {
    return snapshot;
  }
  std::unordered_map<int64_t, std::string> url_updates;
  url_updates.reserve(plan.urls_to_clean.size());
  for (const UrlCleanAction& c : plan.urls_to_clean) {
    url_updates.emplace(c.node_id, c.new_url);
  }
  std::unordered_set<int64_t> removed_ids;
  removed_ids.reserve(plan.duplicates_to_remove.size() +
                      plan.empty_folders_to_remove.size());
  for (const DuplicateRemoveAction& d : plan.duplicates_to_remove) {
    removed_ids.insert(d.node_id);
  }
  for (const EmptyFolderRemoveAction& f : plan.empty_folders_to_remove) {
    removed_ids.insert(f.node_id);
  }

  std::vector<BookmarkNodeSnapshot> out;
  out.reserve(snapshot.size());
  for (BookmarkNodeSnapshot node : snapshot) {
    if (!node.is_permanent_root && removed_ids.contains(node.id)) {
      continue;
    }
    if (!node.is_folder && !node.is_permanent_root) {
      const auto it = url_updates.find(node.id);
      if (it != url_updates.end()) {
        node.url = it->second;
      }
    }
    out.push_back(std::move(node));
  }
  return out;
}

std::vector<BookmarkNodeSnapshot> ApplyUndoRecordToSnapshot(
    const std::vector<BookmarkNodeSnapshot>& snapshot,
    const BookmarkHygieneUndoRecord& record) {
  std::vector<BookmarkNodeSnapshot> out = snapshot;
  std::unordered_set<int64_t> existing_ids;
  existing_ids.reserve(out.size() + record.removed_folders.size() +
                       record.removed_bookmarks.size());
  std::unordered_map<int64_t, size_t> id_to_pos;
  id_to_pos.reserve(out.size());
  for (size_t i = 0u; i < out.size(); ++i) {
    existing_ids.insert(out[i].id);
    id_to_pos.emplace(out[i].id, i);
  }

  for (const UndoUrlRecord& u : record.cleaned_urls) {
    const auto it = id_to_pos.find(u.node_id);
    if (it != id_to_pos.end() && !out[it->second].is_folder &&
        !out[it->second].is_permanent_root) {
      out[it->second].url = u.old_url;
    }
  }

  for (const UndoFolderRecord& f : record.removed_folders) {
    if (existing_ids.contains(f.original_id)) {
      continue;
    }
    BookmarkNodeSnapshot restored;
    restored.id = f.original_id;
    restored.parent_id = f.parent_id;
    restored.is_folder = true;
    restored.title = f.title;
    restored.date_added_ms = f.date_added_ms;
    restored.index_in_parent = f.index_in_parent;
    restored.is_permanent_root = false;
    existing_ids.insert(restored.id);
    out.push_back(std::move(restored));
  }

  for (const UndoBookmarkRecord& b : record.removed_bookmarks) {
    if (existing_ids.contains(b.original_id)) {
      continue;
    }
    BookmarkNodeSnapshot restored;
    restored.id = b.original_id;
    restored.parent_id = b.parent_id;
    restored.is_folder = false;
    restored.title = b.title;
    restored.url = b.url;
    restored.date_added_ms = b.date_added_ms;
    restored.index_in_parent = b.index_in_parent;
    restored.is_permanent_root = false;
    existing_ids.insert(restored.id);
    out.push_back(std::move(restored));
  }

  return out;
}

std::string BookmarkHygieneUndoPathUtf8(std::string_view profile_dir_utf8) {
  if (profile_dir_utf8.empty()) {
    return {};
  }
  return PathToUtf8(Utf8ToPath(profile_dir_utf8) /
                    Utf8ToPath(kBookmarkHygieneUndoFileName));
}

std::string SerializeBookmarkHygieneUndo(
    const BookmarkHygieneUndoRecord& record) {
  std::string out;
  out.reserve(256u + record.cleaned_urls.size() * 128u +
              record.removed_folders.size() * 96u +
              record.removed_bookmarks.size() * 144u);
  out.append("{\"schema_version\":");
  out.append(std::to_string(kBookmarkHygieneUndoSchemaVersion));
  out.append(",\"created_at_ms\":");
  out.append(std::to_string(record.created_at_ms));

  out.append(",\"cleaned_urls\":[");
  for (size_t i = 0u; i < record.cleaned_urls.size(); ++i) {
    if (i > 0u) {
      out.push_back(',');
    }
    const UndoUrlRecord& u = record.cleaned_urls[i];
    out.append("{\"node_id\":");
    out.append(std::to_string(u.node_id));
    out.append(",\"old_url\":");
    AppendJsonString(u.old_url, &out);
    out.append(",\"new_url\":");
    AppendJsonString(u.new_url, &out);
    out.push_back('}');
  }

  out.append("],\"removed_folders\":[");
  for (size_t i = 0u; i < record.removed_folders.size(); ++i) {
    if (i > 0u) {
      out.push_back(',');
    }
    const UndoFolderRecord& f = record.removed_folders[i];
    out.append("{\"original_id\":");
    out.append(std::to_string(f.original_id));
    out.append(",\"parent_id\":");
    out.append(std::to_string(f.parent_id));
    out.append(",\"index_in_parent\":");
    out.append(std::to_string(f.index_in_parent));
    out.append(",\"date_added_ms\":");
    out.append(std::to_string(f.date_added_ms));
    out.append(",\"title\":");
    AppendJsonString(f.title, &out);
    out.push_back('}');
  }

  out.append("],\"removed_bookmarks\":[");
  for (size_t i = 0u; i < record.removed_bookmarks.size(); ++i) {
    if (i > 0u) {
      out.push_back(',');
    }
    const UndoBookmarkRecord& b = record.removed_bookmarks[i];
    out.append("{\"original_id\":");
    out.append(std::to_string(b.original_id));
    out.append(",\"parent_id\":");
    out.append(std::to_string(b.parent_id));
    out.append(",\"index_in_parent\":");
    out.append(std::to_string(b.index_in_parent));
    out.append(",\"date_added_ms\":");
    out.append(std::to_string(b.date_added_ms));
    out.append(",\"title\":");
    AppendJsonString(b.title, &out);
    out.append(",\"url\":");
    AppendJsonString(b.url, &out);
    out.push_back('}');
  }

  out.append("]}\n");
  return out;
}

BookmarkHygieneUndoParseResult ParseBookmarkHygieneUndoJson(
    std::string_view json) {
  BookmarkHygieneUndoParseResult result;
  if (json.empty()) {
    result.status = BookmarkHygieneUndoParseStatus::kCorrupt;
    return result;
  }
  if (json.size() > kMaxBookmarkHygieneUndoBytes) {
    result.status = BookmarkHygieneUndoParseStatus::kTooLarge;
    return result;
  }

  JsonReader reader(json);
  JsonValue root;
  if (!reader.ParseDocument(&root) || root.type != JsonValue::Type::kObject) {
    result.status = BookmarkHygieneUndoParseStatus::kCorrupt;
    return result;
  }

  const JsonValue* ver_val = root.Find("schema_version");
  const std::optional<uint64_t> ver =
      ver_val ? ver_val->AsUint64() : std::nullopt;
  if (!ver || *ver == 0u) {
    result.status = BookmarkHygieneUndoParseStatus::kCorrupt;
    return result;
  }
  result.parsed_schema_version = *ver;
  const bool newer_schema = *ver > kBookmarkHygieneUndoSchemaVersion;

  if (int64_t ts = 0; ReadInt64Field(root, "created_at_ms", &ts)) {
    result.record.created_at_ms = ts;
  }

  const JsonValue* cleaned_val = root.Find("cleaned_urls");
  const JsonValue* folders_val = root.Find("removed_folders");
  const JsonValue* bookmarks_val = root.Find("removed_bookmarks");
  if (!cleaned_val || cleaned_val->type != JsonValue::Type::kArray ||
      !folders_val || folders_val->type != JsonValue::Type::kArray ||
      !bookmarks_val || bookmarks_val->type != JsonValue::Type::kArray) {
    result.status = newer_schema
                        ? BookmarkHygieneUndoParseStatus::kNewerSchemaVersion
                        : BookmarkHygieneUndoParseStatus::kCorrupt;
    return result;
  }

  size_t total_items = 0u;

  for (const JsonValue& item : cleaned_val->array_val) {
    if (item.type != JsonValue::Type::kObject ||
        total_items >= kMaxBookmarkHygieneNodes) {
      ++result.dropped_entries;
      continue;
    }
    UndoUrlRecord u;
    if (!ReadInt64Field(item, "node_id", &u.node_id) ||
        !ReadStringField(item, "old_url", &u.old_url) ||
        !ReadStringField(item, "new_url", &u.new_url) || u.old_url.empty() ||
        u.old_url.size() > kMaxBookmarkHygieneUrlLength || u.new_url.empty() ||
        u.new_url.size() > kMaxBookmarkHygieneUrlLength) {
      ++result.dropped_entries;
      continue;
    }
    result.record.cleaned_urls.push_back(std::move(u));
    ++total_items;
  }

  for (const JsonValue& item : folders_val->array_val) {
    if (item.type != JsonValue::Type::kObject ||
        total_items >= kMaxBookmarkHygieneNodes) {
      ++result.dropped_entries;
      continue;
    }
    UndoFolderRecord f;
    if (!ReadInt64Field(item, "original_id", &f.original_id) ||
        !ReadInt64Field(item, "parent_id", &f.parent_id) ||
        !ReadStringField(item, "title", &f.title) ||
        f.title.size() > kMaxBookmarkHygieneTitleLength) {
      ++result.dropped_entries;
      continue;
    }
    ReadSizeField(item, "index_in_parent", &f.index_in_parent);
    ReadInt64Field(item, "date_added_ms", &f.date_added_ms);
    result.record.removed_folders.push_back(std::move(f));
    ++total_items;
  }

  for (const JsonValue& item : bookmarks_val->array_val) {
    if (item.type != JsonValue::Type::kObject ||
        total_items >= kMaxBookmarkHygieneNodes) {
      ++result.dropped_entries;
      continue;
    }
    UndoBookmarkRecord b;
    if (!ReadInt64Field(item, "original_id", &b.original_id) ||
        !ReadInt64Field(item, "parent_id", &b.parent_id) ||
        !ReadStringField(item, "title", &b.title) ||
        !ReadStringField(item, "url", &b.url) || b.url.empty() ||
        b.url.size() > kMaxBookmarkHygieneUrlLength ||
        b.title.size() > kMaxBookmarkHygieneTitleLength) {
      ++result.dropped_entries;
      continue;
    }
    ReadSizeField(item, "index_in_parent", &b.index_in_parent);
    ReadInt64Field(item, "date_added_ms", &b.date_added_ms);
    result.record.removed_bookmarks.push_back(std::move(b));
    ++total_items;
  }

  if (newer_schema) {
    result.status = BookmarkHygieneUndoParseStatus::kNewerSchemaVersion;
  } else if (result.dropped_entries > 0u) {
    result.status = BookmarkHygieneUndoParseStatus::kRecoveredPartial;
  } else {
    result.status = BookmarkHygieneUndoParseStatus::kOk;
  }
  return result;
}

BookmarkHygieneIoStatus SaveBookmarkHygieneUndoFile(
    std::string_view file_path_utf8,
    const BookmarkHygieneUndoRecord& record,
    const BookmarkHygieneSaveOptions& options) {
  if (options.is_off_the_record) {
    return BookmarkHygieneIoStatus::kReadOnlyRejected;
  }
  if (!options.can_safely_overwrite) {
    return BookmarkHygieneIoStatus::kNewerSchemaVersion;
  }
  if (file_path_utf8.empty()) {
    return BookmarkHygieneIoStatus::kIoError;
  }
  const std::string payload = SerializeBookmarkHygieneUndo(record);
  if (payload.size() > kMaxBookmarkHygieneUndoBytes) {
    return BookmarkHygieneIoStatus::kTooLarge;
  }
  return WriteAtomically(Utf8ToPath(file_path_utf8), payload)
             ? BookmarkHygieneIoStatus::kOk
             : BookmarkHygieneIoStatus::kIoError;
}

BookmarkHygieneUndoLoadResult LoadBookmarkHygieneUndoFile(
    std::string_view file_path_utf8,
    const BookmarkHygieneLoadOptions& options) {
  BookmarkHygieneUndoLoadResult out;
  if (file_path_utf8.empty()) {
    out.status = BookmarkHygieneIoStatus::kIoError;
    return out;
  }

  const std::filesystem::path path = Utf8ToPath(file_path_utf8);
  std::error_code ec;
  if (!std::filesystem::exists(path, ec)) {
    out.status = ec ? BookmarkHygieneIoStatus::kIoError
                    : BookmarkHygieneIoStatus::kNotFound;
    return out;
  }
  if (IsSymlinkPath(path)) {
    out.status = BookmarkHygieneIoStatus::kIoError;
    return out;
  }

  const uintmax_t size = std::filesystem::file_size(path, ec);
  if (ec) {
    out.status = BookmarkHygieneIoStatus::kIoError;
    return out;
  }
  if (size > kMaxBookmarkHygieneUndoBytes) {
    out.status = BookmarkHygieneIoStatus::kTooLarge;
    if (!options.is_off_the_record && options.quarantine_corrupt_file) {
      QuarantineCorruptFile(path, &out.backup_path);
    }
    return out;
  }

  std::ifstream in(path, std::ios::binary);
  if (!in.is_open()) {
    out.status = BookmarkHygieneIoStatus::kIoError;
    return out;
  }
  std::string payload(static_cast<size_t>(size), '\0');
  if (size > 0u) {
    in.read(payload.data(), static_cast<std::streamsize>(size));
    if (!in) {
      out.status = BookmarkHygieneIoStatus::kIoError;
      return out;
    }
  }

  BookmarkHygieneUndoParseResult parsed = ParseBookmarkHygieneUndoJson(payload);
  out.record = std::move(parsed.record);
  out.parsed_schema_version = parsed.parsed_schema_version;
  out.dropped_entries = parsed.dropped_entries;

  switch (parsed.status) {
    case BookmarkHygieneUndoParseStatus::kOk:
      out.status = BookmarkHygieneIoStatus::kOk;
      break;
    case BookmarkHygieneUndoParseStatus::kRecoveredPartial:
      out.status = BookmarkHygieneIoStatus::kRecoveredPartial;
      if (!options.is_off_the_record && options.quarantine_corrupt_file) {
        QuarantineCorruptFile(path, &out.backup_path);
      }
      break;
    case BookmarkHygieneUndoParseStatus::kNewerSchemaVersion:
      out.status = BookmarkHygieneIoStatus::kNewerSchemaVersion;
      break;
    case BookmarkHygieneUndoParseStatus::kTooLarge:
      out.status = BookmarkHygieneIoStatus::kTooLarge;
      if (!options.is_off_the_record && options.quarantine_corrupt_file) {
        QuarantineCorruptFile(path, &out.backup_path);
      }
      break;
    case BookmarkHygieneUndoParseStatus::kCorrupt:
      out.status = BookmarkHygieneIoStatus::kCorrupt;
      if (!options.is_off_the_record && options.quarantine_corrupt_file) {
        QuarantineCorruptFile(path, &out.backup_path);
      }
      break;
  }
  return out;
}

BookmarkHygieneIoStatus DeleteBookmarkHygieneUndoFile(
    std::string_view file_path_utf8,
    const BookmarkHygieneSaveOptions& options) {
  if (options.is_off_the_record) {
    return BookmarkHygieneIoStatus::kReadOnlyRejected;
  }
  if (!options.can_safely_overwrite) {
    return BookmarkHygieneIoStatus::kNewerSchemaVersion;
  }
  if (file_path_utf8.empty()) {
    return BookmarkHygieneIoStatus::kIoError;
  }
  const std::filesystem::path path = Utf8ToPath(file_path_utf8);
  if (IsSymlinkPath(path)) {
    return BookmarkHygieneIoStatus::kIoError;
  }
  std::error_code ec;
  if (!std::filesystem::exists(path, ec)) {
    return ec ? BookmarkHygieneIoStatus::kIoError
              : BookmarkHygieneIoStatus::kNotFound;
  }
  std::filesystem::remove(path, ec);
  return ec ? BookmarkHygieneIoStatus::kIoError : BookmarkHygieneIoStatus::kOk;
}

}  // namespace boring
