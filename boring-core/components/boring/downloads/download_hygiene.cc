// Copyright 2026 boring. BSD style license.

#include "components/boring/downloads/download_hygiene.h"

#include <algorithm>
#include <cstdint>
#include <fstream>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

namespace boring::downloads {

namespace {

constexpr std::string_view kZoneTransferHeader = "[ZoneTransfer]";
constexpr std::string_view kAboutInternet = "about:internet";

// Exact lowercase tracking, session, auth, signed-URL, and PII query parameter
// names stripped in kStripSensitiveParts mode.
constexpr std::string_view kExactSensitiveParams[] = {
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
    "access_token",
    "api_key",
    "apikey",
    "aspsessionid",
    "at_recipient_id",
    "at_recipient_list",
    "auth",
    "auth_token",
    "authorization",
    "bbeml",
    "bearer",
    "bsft_clkid",
    "bsft_uid",
    "ck_subscriber_id",
    "client_secret",
    "code",
    "cookie",
    "credential",
    "credentials",
    "csrf",
    "csrf_token",
    "dclid",
    "email",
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
    "hmac",
    "hsctatracking",
    "id_token",
    "igsh",
    "igshid",
    "irclickid",
    "jsessionid",
    "jwt",
    "key",
    "mail",
    "mc_cid",
    "mc_eid",
    "mkt_tok",
    "ml_subscriber",
    "ml_subscriber_hash",
    "msclkid",
    "mtm_cid",
    "nonce",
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
    "otp",
    "pass",
    "passwd",
    "password",
    "phpsessid",
    "pk_cid",
    "private_key",
    "pwd",
    "rb_clickid",
    "ref_src",
    "ref_url",
    "refresh_token",
    "s_cid",
    "sc_customer",
    "sc_eh",
    "sc_uid",
    "se",
    "secret",
    "sess",
    "sessid",
    "session",
    "session_id",
    "sessionid",
    "sfmc_activityid",
    "sfmc_id",
    "si",
    "sid",
    "sig",
    "signature",
    "ske",
    "skoid",
    "sks",
    "skt",
    "sktid",
    "skv",
    "sms_click",
    "sms_source",
    "sms_uph",
    "sp",
    "spr",
    "sr",
    "srsltid",
    "ss_email_id",
    "st",
    "state",
    "sv",
    "syclid",
    "ticket",
    "token",
    "token_id",
    "ttclid",
    "twclid",
    "unicorn_click_id",
    "user",
    "username",
    "vero_conv",
    "vero_id",
    "vgo_ee",
    "wbraid",
    "wickedid",
    "xsrf",
    "xsrf_token",
    "yclid",
    "ymclid",
    "ysclid",
};

// Lowercase prefixes covering campaign trackers, cloud signed-URL credentials
// (AWS SigV4, GCS, Azure SAS), and auth/session parameter families.
constexpr std::string_view kSensitiveParamPrefixes[] = {
    "utm_",
    "x-amz-",
    "x-goog-",
    "x-ms-",
    "auth_",
    "oauth_",
    "session_",
    "csrf_",
    "xsrf_",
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

char AsciiLower(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

bool IsAsciiDigit(char c) {
  return c >= '0' && c <= '9';
}

bool IsAsciiAlpha(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

bool IsAsciiHex(char c) {
  return IsAsciiDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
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

std::string_view TrimHorizontalWhitespace(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) {
    s.remove_prefix(1);
  }
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) {
    s.remove_suffix(1);
  }
  return s;
}

bool ContainsControlOrNewline(std::string_view s) {
  for (unsigned char c : s) {
    if (c < 0x20u || c == 0x7Fu) {
      return true;
    }
  }
  return false;
}

// Detects percent-encoded CR (%0d), LF (%0a), or NUL (%00) smuggling attempts.
bool ContainsPercentEncodedControl(std::string_view s) {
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

int ClampEffectiveMinZoneId(int requested_min_zone) {
  return std::clamp(requested_min_zone, kInternetZoneId,
                    kRestrictedSitesZoneId);
}

size_t EffectiveMaxInputBytes(const MotwSanitizeOptions& options) {
  if (options.max_input_bytes == 0 ||
      options.max_input_bytes > kMaxMotwInputBytes) {
    return kMaxMotwInputBytes;
  }
  return options.max_input_bytes;
}

size_t EffectiveMaxUrlBytes(const MotwSanitizeOptions& options) {
  if (options.max_url_bytes == 0 || options.max_url_bytes > kMaxMotwUrlBytes) {
    return kMaxMotwUrlBytes;
  }
  return options.max_url_bytes;
}

bool ValidateAndNormalizeHost(std::string_view raw_host,
                              std::string* normalized_host) {
  if (raw_host.empty()) {
    return false;
  }

  // Bracketed IPv6 literal, e.g. [2001:db8::1] or [::1].
  if (raw_host.front() == '[') {
    if (raw_host.size() < 4 || raw_host.back() != ']') {
      return false;
    }
    const std::string_view inner = raw_host.substr(1, raw_host.size() - 2);
    if (inner.size() > 64) {
      return false;
    }
    bool saw_colon = false;
    for (char c : inner) {
      if (c == ':') {
        saw_colon = true;
      } else if (!IsAsciiHex(c) && c != '.') {
        return false;
      }
    }
    if (!saw_colon) {
      return false;
    }
    *normalized_host = "[" + ToLowerAscii(inner) + "]";
    return true;
  }

  // DNS hostname or IPv4 literal.
  if (raw_host.size() > 253) {
    return false;
  }
  if (raw_host.front() == '.') {
    return false;
  }

  // Allow a single trailing FQDN dot on input, normalized away in output.
  std::string_view host = raw_host;
  if (host.back() == '.') {
    host.remove_suffix(1);
    if (host.empty() || host.back() == '.') {
      return false;
    }
  }

  size_t label_start = 0;
  for (size_t i = 0; i <= host.size(); ++i) {
    if (i == host.size() || host[i] == '.') {
      const size_t label_len = i - label_start;
      if (label_len == 0 || label_len > 63) {
        return false;
      }
      if (host[label_start] == '-' || host[i - 1] == '-') {
        return false;
      }
      label_start = i + 1;
      continue;
    }
    const char c = host[i];
    if (!IsAsciiAlpha(c) && !IsAsciiDigit(c) && c != '-') {
      return false;
    }
  }

  *normalized_host = ToLowerAscii(host);
  return true;
}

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

bool ParseStrictZoneIdInt(std::string_view value, int* out_zone_id) {
  if (value.empty() || value.size() > 3) {
    return false;
  }
  int parsed = 0;
  for (char c : value) {
    if (!IsAsciiDigit(c)) {
      return false;
    }
    parsed = parsed * 10 + (c - '0');
  }
  *out_zone_id = parsed;
  return true;
}

size_t CountQueryParams(std::string_view query) {
  if (query.empty()) {
    return 0;
  }
  size_t count = 0;
  size_t pos = 0;
  while (pos <= query.size()) {
    const size_t amp = query.find('&', pos);
    const std::string_view seg = (amp == std::string_view::npos)
                                     ? query.substr(pos)
                                     : query.substr(pos, amp - pos);
    if (!seg.empty()) {
      ++count;
    }
    if (amp == std::string_view::npos) {
      break;
    }
    pos = amp + 1;
  }
  return count;
}

std::string FilterQueryString(std::string_view query,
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
      if (IsSensitiveOrTrackingQueryParam(raw_key)) {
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

std::string BuildCanonicalIni(int zone_id,
                              std::string_view referrer_url,
                              std::string_view host_url) {
  std::string out;
  out.reserve(64 + referrer_url.size() + host_url.size());
  out.append(kZoneTransferHeader);
  out.append("\r\nZoneId=");
  out.append(std::to_string(zone_id));
  out.append("\r\n");
  if (!referrer_url.empty()) {
    out.append("ReferrerUrl=");
    out.append(referrer_url);
    out.append("\r\n");
  }
  if (!host_url.empty()) {
    out.append("HostUrl=");
    out.append(host_url);
    out.append("\r\n");
  }
  return out;
}

std::string BuildHygieneSummary(const MotwSanitizeResult& res) {
  if (res.rejected_injection) {
    return "Rejected unsafe Mark-of-the-Web metadata and enforced Internet "
           "security zone (ZoneId=" +
           std::to_string(res.effective_zone_id) + ").";
  }
  if (res.zone_id_enforced) {
    return "Enforced Mark-of-the-Web Internet security zone (ZoneId=" +
           std::to_string(res.effective_zone_id) +
           ") and sanitized download metadata.";
  }
  if (res.stripped_credentials || res.stripped_tracking_or_query ||
      res.stripped_fragment || res.stripped_path ||
      res.dropped_unknown_entries) {
    return "Preserved Mark-of-the-Web security zone (ZoneId=" +
           std::to_string(res.effective_zone_id) +
           ") and removed sensitive URL metadata.";
  }
  return "Mark-of-the-Web metadata is already clean (ZoneId=" +
         std::to_string(res.effective_zone_id) + ").";
}

}  // namespace

bool IsSensitiveOrTrackingQueryParam(std::string_view key) {
  if (key.empty()) {
    return false;
  }
  const std::string normalized = DecodeAndLowerQueryKey(key);
  if (normalized.empty()) {
    return false;
  }
  for (std::string_view exact : kExactSensitiveParams) {
    if (normalized == exact) {
      return true;
    }
  }
  for (std::string_view prefix : kSensitiveParamPrefixes) {
    if (normalized.size() >= prefix.size() &&
        normalized.compare(0, prefix.size(), prefix) == 0) {
      return true;
    }
  }
  return false;
}

MotwUrlSanitizeResult SanitizeMotwUrl(std::string_view raw_url,
                                      const MotwSanitizeOptions& options) {
  MotwUrlSanitizeResult out;
  if (raw_url.empty()) {
    out.status = MotwUrlSanitizeStatus::kEmpty;
    return out;
  }

  // Strict injection rejection before any parsing or trimming.
  if (ContainsControlOrNewline(raw_url) ||
      ContainsPercentEncodedControl(raw_url)) {
    out.status = MotwUrlSanitizeStatus::kRejectedInjection;
    out.rejected_injection = true;
    return out;
  }

  if (raw_url.size() > EffectiveMaxUrlBytes(options)) {
    out.status = MotwUrlSanitizeStatus::kRejectedInjection;
    out.rejected_injection = true;
    return out;
  }

  // Any raw whitespace inside a URL value is rejected (INI callers trim
  // outer horizontal spaces around '=' before calling SanitizeMotwUrl).
  if (raw_url.find(' ') != std::string_view::npos) {
    out.status = MotwUrlSanitizeStatus::kRejectedInjection;
    out.rejected_injection = true;
    return out;
  }

  if (options.url_mode == MotwUrlPrivacyMode::kOmitUrls) {
    out.status = MotwUrlSanitizeStatus::kOmittedByPolicy;
    return out;
  }

  // Allow Windows' opaque-origin MotW sentinel literally.
  if (EqualsIgnoreCaseAscii(raw_url, kAboutInternet)) {
    out.sanitized_url = std::string(kAboutInternet);
    out.status = (raw_url == kAboutInternet)
                     ? MotwUrlSanitizeStatus::kKept
                     : MotwUrlSanitizeStatus::kSanitized;
    return out;
  }

  // Unwrap blob:http(s)://... to its inner HTTP(S) origin so ephemeral blob
  // UUIDs never leak into Windows file metadata.
  bool unwrapped_blob = false;
  std::string_view working = raw_url;
  if (working.size() > 5 && EqualsIgnoreCaseAscii(working.substr(0, 5), "blob:")) {
    unwrapped_blob = true;
    working.remove_prefix(5);
  }

  const size_t scheme_sep = working.find("://");
  if (scheme_sep == std::string_view::npos || scheme_sep == 0) {
    out.status = MotwUrlSanitizeStatus::kRejectedUnsupportedOrInvalid;
    return out;
  }

  const std::string scheme = ToLowerAscii(working.substr(0, scheme_sep));
  if (scheme != "http" && scheme != "https") {
    out.status = MotwUrlSanitizeStatus::kRejectedUnsupportedOrInvalid;
    return out;
  }

  const std::string_view after_scheme = working.substr(scheme_sep + 3);
  const size_t auth_end = after_scheme.find_first_of("/?#");
  const std::string_view authority = (auth_end == std::string_view::npos)
                                         ? after_scheme
                                         : after_scheme.substr(0, auth_end);
  const std::string_view rest = (auth_end == std::string_view::npos)
                                    ? std::string_view()
                                    : after_scheme.substr(auth_end);

  if (authority.empty()) {
    out.status = MotwUrlSanitizeStatus::kRejectedUnsupportedOrInvalid;
    return out;
  }

  // Reject backslashes in authority (classic URL host-confusion smuggling).
  if (authority.find('\\') != std::string_view::npos) {
    out.status = MotwUrlSanitizeStatus::kRejectedInjection;
    out.rejected_injection = true;
    return out;
  }

  // Strip userinfo (user@ or user:pass@) using the last '@' inside authority.
  std::string_view host_port = authority;
  const size_t at_pos = authority.rfind('@');
  if (at_pos != std::string_view::npos) {
    out.stripped_credentials = true;
    host_port = authority.substr(at_pos + 1);
    if (host_port.empty()) {
      out.status = MotwUrlSanitizeStatus::kRejectedUnsupportedOrInvalid;
      return out;
    }
  }

  std::string_view raw_host;
  std::string_view raw_port;
  bool has_port = false;
  if (host_port.front() == '[') {
    const size_t close_bracket = host_port.find(']');
    if (close_bracket == std::string_view::npos) {
      out.status = MotwUrlSanitizeStatus::kRejectedUnsupportedOrInvalid;
      return out;
    }
    raw_host = host_port.substr(0, close_bracket + 1);
    if (close_bracket + 1 < host_port.size()) {
      if (host_port[close_bracket + 1] != ':') {
        out.status = MotwUrlSanitizeStatus::kRejectedUnsupportedOrInvalid;
        return out;
      }
      has_port = true;
      raw_port = host_port.substr(close_bracket + 2);
    }
  } else {
    const size_t colon = host_port.find(':');
    if (colon != std::string_view::npos) {
      // Multiple colons outside brackets are invalid.
      if (host_port.find(':', colon + 1) != std::string_view::npos) {
        out.status = MotwUrlSanitizeStatus::kRejectedUnsupportedOrInvalid;
        return out;
      }
      raw_host = host_port.substr(0, colon);
      has_port = true;
      raw_port = host_port.substr(colon + 1);
    } else {
      raw_host = host_port;
    }
  }

  std::string normalized_host;
  if (!ValidateAndNormalizeHost(raw_host, &normalized_host)) {
    out.status = MotwUrlSanitizeStatus::kRejectedUnsupportedOrInvalid;
    return out;
  }

  std::string port_suffix;
  if (has_port) {
    uint16_t port_num = 0;
    if (!ParsePortNumber(raw_port, &port_num)) {
      out.status = MotwUrlSanitizeStatus::kRejectedUnsupportedOrInvalid;
      return out;
    }
    const bool is_default_port =
        (scheme == "http" && port_num == 80u) ||
        (scheme == "https" && port_num == 443u);
    if (!is_default_port) {
      port_suffix = ":" + std::to_string(port_num);
    }
  }

  // Split path, query, and fragment from `rest`.
  std::string_view path_and_query = rest;
  const size_t hash_pos = path_and_query.find('#');
  if (hash_pos != std::string_view::npos) {
    out.stripped_fragment = true;
    path_and_query = path_and_query.substr(0, hash_pos);
  }

  std::string_view path = path_and_query;
  std::string_view query;
  const size_t q_pos = path_and_query.find('?');
  if (q_pos != std::string_view::npos) {
    path = path_and_query.substr(0, q_pos);
    query = path_and_query.substr(q_pos + 1);
  }

  std::string result_url;
  result_url.reserve(scheme.size() + 3 + normalized_host.size() +
                     port_suffix.size() + 1 + path.size() + query.size());
  result_url.append(scheme);
  result_url.append("://");
  result_url.append(normalized_host);
  result_url.append(port_suffix);

  if (options.url_mode == MotwUrlPrivacyMode::kCollapseToOrigin ||
      unwrapped_blob) {
    if (!path.empty() && path != "/") {
      out.stripped_path = true;
    }
    if (!query.empty() || q_pos != std::string_view::npos) {
      out.stripped_query_params = std::max<size_t>(1u, CountQueryParams(query));
    }
    result_url.push_back('/');
  } else {
    // kStripSensitiveParts: keep path (defaulting to "/") and non-sensitive
    // query parameters.
    if (path.empty()) {
      result_url.push_back('/');
    } else {
      result_url.append(path);
    }
    if (q_pos != std::string_view::npos) {
      size_t stripped_count = 0;
      const std::string filtered_query =
          FilterQueryString(query, &stripped_count);
      out.stripped_query_params = stripped_count;
      if (!filtered_query.empty()) {
        result_url.push_back('?');
        result_url.append(filtered_query);
      }
    }
  }

  out.sanitized_url = std::move(result_url);
  out.status = (out.sanitized_url == raw_url)
                   ? MotwUrlSanitizeStatus::kKept
                   : MotwUrlSanitizeStatus::kSanitized;
  return out;
}

MotwSanitizeResult SanitizeZoneIdentifier(std::string_view raw_ini,
                                          const MotwSanitizeOptions& options) {
  MotwSanitizeResult out;
  const int effective_min_zone = ClampEffectiveMinZoneId(options.min_zone_id);
  const size_t max_input = EffectiveMaxInputBytes(options);

  if (raw_ini.size() > max_input) {
    out.effective_zone_id = effective_min_zone;
    out.zone_id_enforced = true;
    out.rejected_injection = true;
    out.modified = true;
    if (options.fallback_host_to_about_internet &&
        options.url_mode != MotwUrlPrivacyMode::kOmitUrls) {
      out.sanitized_host_url = std::string(kAboutInternet);
    }
    out.sanitized_ini = BuildCanonicalIni(out.effective_zone_id,
                                          out.sanitized_referrer_url,
                                          out.sanitized_host_url);
    out.summary = BuildHygieneSummary(out);
    return out;
  }

  std::string_view view = raw_ini;
  bool had_bom = false;
  if (view.size() >= 3 &&
      static_cast<unsigned char>(view[0]) == 0xEFu &&
      static_cast<unsigned char>(view[1]) == 0xBBu &&
      static_cast<unsigned char>(view[2]) == 0xBFu) {
    had_bom = true;
    view.remove_prefix(3);
  }

  bool saw_zone_transfer = false;
  bool in_zone_transfer = false;
  int highest_valid_zone = -1;
  int zone_id_count = 0;
  bool saw_weak_or_invalid_zone = false;
  bool saw_referrer = false;
  bool saw_host = false;
  std::string raw_referrer;
  std::string raw_host;

  size_t pos = 0;
  while (pos < view.size()) {
    size_t line_end = pos;
    while (line_end < view.size() && view[line_end] != '\n' &&
           view[line_end] != '\r') {
      ++line_end;
    }
    const std::string_view line = view.substr(pos, line_end - pos);

    // Advance past line terminator (\r\n, \n, or standalone \r).
    if (line_end < view.size()) {
      if (view[line_end] == '\r') {
        if (line_end + 1 < view.size() && view[line_end + 1] == '\n') {
          pos = line_end + 2;
        } else {
          // Bare CR without LF can cause parser differentials across Windows
          // INI consumers.
          out.rejected_injection = true;
          pos = line_end + 1;
        }
      } else {
        pos = line_end + 1;
      }
    } else {
      pos = line_end;
    }

    // Reject embedded NUL or non-tab ASCII control bytes in any line.
    bool line_has_bad_control = false;
    for (unsigned char c : line) {
      if ((c < 0x20u && c != '\t') || c == 0x7Fu) {
        line_has_bad_control = true;
        break;
      }
    }
    if (line_has_bad_control) {
      out.rejected_injection = true;
      out.dropped_unknown_entries = true;
      continue;
    }

    const std::string_view trimmed = TrimHorizontalWhitespace(line);
    if (trimmed.empty()) {
      continue;
    }
    if (trimmed.front() == ';' || trimmed.front() == '#') {
      out.dropped_unknown_entries = true;
      continue;
    }

    if (trimmed.front() == '[') {
      if (trimmed.back() == ']' &&
          trimmed.find('[', 1) == std::string_view::npos &&
          trimmed.find(']') == trimmed.size() - 1 &&
          EqualsIgnoreCaseAscii(trimmed, kZoneTransferHeader)) {
        if (saw_zone_transfer) {
          // Duplicate [ZoneTransfer] section smuggling.
          out.rejected_injection = true;
        }
        saw_zone_transfer = true;
        in_zone_transfer = true;
      } else {
        // Unknown or malformed INI section header.
        in_zone_transfer = false;
        out.dropped_unknown_entries = true;
        out.rejected_injection = true;
      }
      continue;
    }

    if (!in_zone_transfer) {
      out.dropped_unknown_entries = true;
      out.rejected_injection = true;
      continue;
    }

    const size_t eq = trimmed.find('=');
    if (eq == std::string_view::npos || eq == 0) {
      out.dropped_unknown_entries = true;
      out.rejected_injection = true;
      continue;
    }

    const std::string_view key = TrimHorizontalWhitespace(trimmed.substr(0, eq));
    const std::string_view val =
        TrimHorizontalWhitespace(trimmed.substr(eq + 1));

    if (EqualsIgnoreCaseAscii(key, "zoneid")) {
      ++zone_id_count;
      int parsed_zone = -1;
      if (ParseStrictZoneIdInt(val, &parsed_zone)) {
        if (out.original_zone_id == -1) {
          out.original_zone_id = parsed_zone;
        }
        if (parsed_zone < effective_min_zone ||
            parsed_zone > kRestrictedSitesZoneId) {
          saw_weak_or_invalid_zone = true;
          if (zone_id_count > 1) {
            out.rejected_injection = true;
          }
        } else if (parsed_zone > highest_valid_zone) {
          highest_valid_zone = parsed_zone;
        }
      } else {
        saw_weak_or_invalid_zone = true;
        out.rejected_injection = true;
      }
    } else if (EqualsIgnoreCaseAscii(key, "referrerurl")) {
      if (saw_referrer) {
        out.rejected_injection = true;
      }
      saw_referrer = true;
      raw_referrer = std::string(val);
    } else if (EqualsIgnoreCaseAscii(key, "hosturl")) {
      if (saw_host) {
        out.rejected_injection = true;
      }
      saw_host = true;
      raw_host = std::string(val);
    } else {
      // Strip unknown/leaking keys (e.g. HostIpAddress, AppZoneId, etc.).
      out.dropped_unknown_entries = true;
    }
  }

  if (zone_id_count > 1) {
    out.rejected_injection = true;
  }

  if (highest_valid_zone >= effective_min_zone &&
      highest_valid_zone <= kRestrictedSitesZoneId) {
    out.effective_zone_id = highest_valid_zone;
  } else {
    out.effective_zone_id = effective_min_zone;
    out.zone_id_enforced = true;
  }

  if (!saw_zone_transfer || zone_id_count == 0 || saw_weak_or_invalid_zone) {
    out.zone_id_enforced = true;
  }

  auto apply_url_result = [&out](const MotwUrlSanitizeResult& r,
                                 std::string* dst) {
    *dst = r.sanitized_url;
    out.stripped_credentials =
        out.stripped_credentials || r.stripped_credentials;
    out.stripped_tracking_or_query =
        out.stripped_tracking_or_query || (r.stripped_query_params > 0);
    out.stripped_fragment = out.stripped_fragment || r.stripped_fragment;
    out.stripped_path = out.stripped_path || r.stripped_path;
    out.rejected_injection = out.rejected_injection || r.rejected_injection;
  };

  if (saw_referrer) {
    apply_url_result(SanitizeMotwUrl(raw_referrer, options),
                     &out.sanitized_referrer_url);
  }
  if (saw_host) {
    apply_url_result(SanitizeMotwUrl(raw_host, options),
                     &out.sanitized_host_url);
  }
  if (out.sanitized_host_url.empty() &&
      options.fallback_host_to_about_internet &&
      options.url_mode != MotwUrlPrivacyMode::kOmitUrls) {
    out.sanitized_host_url = std::string(kAboutInternet);
  }

  out.sanitized_ini = BuildCanonicalIni(
      out.effective_zone_id, out.sanitized_referrer_url, out.sanitized_host_url);
  out.modified = had_bom || (out.sanitized_ini != raw_ini) ||
                 out.zone_id_enforced || out.rejected_injection ||
                 out.dropped_unknown_entries || out.stripped_credentials ||
                 out.stripped_tracking_or_query || out.stripped_fragment ||
                 out.stripped_path;
  out.summary = BuildHygieneSummary(out);
  return out;
}

MotwSanitizeResult BuildZoneIdentifier(int requested_zone_id,
                                       std::string_view referrer_url,
                                       std::string_view host_url,
                                       const MotwSanitizeOptions& options) {
  MotwSanitizeResult out;
  const int effective_min_zone = ClampEffectiveMinZoneId(options.min_zone_id);
  out.original_zone_id = requested_zone_id;

  if (requested_zone_id >= effective_min_zone &&
      requested_zone_id <= kRestrictedSitesZoneId) {
    out.effective_zone_id = requested_zone_id;
    out.zone_id_enforced = false;
  } else {
    out.effective_zone_id = effective_min_zone;
    out.zone_id_enforced = true;
  }

  const auto apply = [&out, &options](std::string_view raw, std::string* dst) {
    if (raw.empty()) {
      return;
    }
    const MotwUrlSanitizeResult r = SanitizeMotwUrl(raw, options);
    *dst = r.sanitized_url;
    out.stripped_credentials =
        out.stripped_credentials || r.stripped_credentials;
    out.stripped_tracking_or_query =
        out.stripped_tracking_or_query || (r.stripped_query_params > 0);
    out.stripped_fragment = out.stripped_fragment || r.stripped_fragment;
    out.stripped_path = out.stripped_path || r.stripped_path;
    out.rejected_injection = out.rejected_injection || r.rejected_injection;
  };

  apply(referrer_url, &out.sanitized_referrer_url);
  apply(host_url, &out.sanitized_host_url);

  if (out.sanitized_host_url.empty() &&
      options.fallback_host_to_about_internet &&
      options.url_mode != MotwUrlPrivacyMode::kOmitUrls) {
    out.sanitized_host_url = std::string(kAboutInternet);
  }

  out.sanitized_ini = BuildCanonicalIni(
      out.effective_zone_id, out.sanitized_referrer_url, out.sanitized_host_url);
  out.modified = out.zone_id_enforced || out.rejected_injection ||
                 out.stripped_credentials || out.stripped_tracking_or_query ||
                 out.stripped_fragment || out.stripped_path;
  out.summary = BuildHygieneSummary(out);
  return out;
}

std::optional<std::filesystem::path> BuildZoneIdentifierStreamPath(
    const std::filesystem::path& file_path) {
  const auto native = file_path.native();
  if (native.empty()) {
    return std::nullopt;
  }
  using CharT = std::filesystem::path::value_type;
  for (CharT ch : native) {
    if (ch == static_cast<CharT>(0)) {
      return std::nullopt;
    }
  }

  // Reject any unexpected ':' after a Windows drive prefix ("C:\...") or
  // extended path prefix ("\\?\C:\...") so callers cannot target arbitrary
  // NTFS Alternate Data Streams.
  size_t colon_scan_start = 0;
  if (native.size() >= 6 &&
      native[0] == static_cast<CharT>('\\') &&
      native[1] == static_cast<CharT>('\\') &&
      native[2] == static_cast<CharT>('?') &&
      native[3] == static_cast<CharT>('\\') &&
      native[5] == static_cast<CharT>(':')) {
    colon_scan_start = 6;
  } else if (native.size() >= 2 && native[1] == static_cast<CharT>(':')) {
    colon_scan_start = 2;
  }
  if (native.size() <= colon_scan_start || file_path.filename().empty()) {
    return std::nullopt;
  }
  if (native.find(static_cast<CharT>(':'), colon_scan_start) !=
      std::filesystem::path::string_type::npos) {
    return std::nullopt;
  }

  auto stream_native = native;
#if defined(_WIN32)
  stream_native.append(L":Zone.Identifier");
#else
  stream_native.append(":Zone.Identifier");
#endif
  return std::filesystem::path(std::move(stream_native));
}

bool SanitizeFileZoneIdentifier(const std::filesystem::path& file_path,
                                MotwSanitizeResult* out_result,
                                const MotwSanitizeOptions& options) {
  std::error_code ec;
  if (!std::filesystem::is_regular_file(file_path, ec) || ec) {
    return false;
  }

  const auto stream_path = BuildZoneIdentifierStreamPath(file_path);
  if (!stream_path.has_value()) {
    return false;
  }

  const size_t max_input = EffectiveMaxInputBytes(options);
  std::string existing;
  {
    std::ifstream in(*stream_path, std::ios::binary);
    if (in.is_open()) {
      // Read up to max_input + 1 bytes so oversized streams trigger bounded
      // enforcement without unbounded allocation.
      std::vector<char> buf(max_input + 1);
      in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
      const std::streamsize got = in.gcount();
      if (got > 0) {
        existing.assign(buf.data(), static_cast<size_t>(got));
      }
    }
  }

  MotwSanitizeResult sanitized = SanitizeZoneIdentifier(existing, options);

  {
    std::ofstream out(*stream_path, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) {
      return false;
    }
    out.write(sanitized.sanitized_ini.data(),
              static_cast<std::streamsize>(sanitized.sanitized_ini.size()));
    out.flush();
    if (!out.good()) {
      return false;
    }
  }

  if (out_result != nullptr) {
    *out_result = std::move(sanitized);
  }
  return true;
}

}  // namespace boring::downloads
