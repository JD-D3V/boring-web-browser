// Copyright 2026 boring. BSD style license.

#include "components/boring/update/update_policy.h"

#include <algorithm>
#include <limits>
#include <string>
#include <string_view>

namespace boring::update {

namespace {

bool IsAsciiDigit(char c) {
  return c >= '0' && c <= '9';
}

bool IsAsciiAlpha(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

char AsciiLower(char c) {
  if (c >= 'A' && c <= 'Z') {
    return static_cast<char>(c - 'A' + 'a');
  }
  return c;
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

bool AsciiEqualsIgnoreCase(std::string_view a, std::string_view b) {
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

// Parses a canonical unsigned decimal integer (no leading zeros except "0",
// no signs, no whitespace, overflow-checked against uint32_t).
std::optional<uint32_t> ParseCanonicalUint32(std::string_view token) {
  if (token.empty()) {
    return std::nullopt;
  }
  if (token.size() > 1 && token[0] == '0') {
    return std::nullopt;
  }
  uint64_t value = 0;
  constexpr uint64_t kMaxU32 = std::numeric_limits<uint32_t>::max();
  for (char c : token) {
    if (!IsAsciiDigit(c)) {
      return std::nullopt;
    }
    value = value * 10ULL + static_cast<uint64_t>(c - '0');
    if (value > kMaxU32) {
      return std::nullopt;
    }
  }
  return static_cast<uint32_t>(value);
}

bool IsValidBoringVersionValue(const BoringVersion& version) {
  return version.chromium.major >= 1 && version.boring_release >= 1;
}

bool IsLoopbackHost(std::string_view lower_host) {
  return lower_host == "127.0.0.1" || lower_host == "localhost" ||
         lower_host == "[::1]";
}

bool IsValidDnsOrIpv4Host(std::string_view host) {
  if (host.empty() || host.size() > 253) {
    return false;
  }
  if (host.front() == '.' || host.back() == '.' || host.front() == '-' ||
      host.back() == '-') {
    return false;
  }
  bool prev_dot = false;
  for (size_t i = 0; i < host.size(); ++i) {
    const char c = host[i];
    if (c == '.') {
      if (prev_dot) {
        return false;
      }
      if (i > 0 && host[i - 1] == '-') {
        return false;
      }
      prev_dot = true;
      continue;
    }
    if (c == '-') {
      if (prev_dot) {
        return false;
      }
      prev_dot = false;
      continue;
    }
    if (!IsAsciiAlpha(c) && !IsAsciiDigit(c)) {
      return false;
    }
    prev_dot = false;
  }
  return true;
}

// Decodes RFC 3986 percent-escapes once. Returns std::nullopt if any '%' is
// not followed by two valid ASCII hex digits.
std::optional<std::string> PercentDecodeOnce(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (size_t i = 0; i < input.size(); ++i) {
    if (input[i] == '%') {
      if (i + 2 >= input.size()) {
        return std::nullopt;
      }
      const int hi = HexDigitValue(input[i + 1]);
      const int lo = HexDigitValue(input[i + 2]);
      if (hi < 0 || lo < 0) {
        return std::nullopt;
      }
      out.push_back(static_cast<char>((hi << 4) | lo));
      i += 2;
    } else {
      out.push_back(input[i]);
    }
  }
  return out;
}

bool HasSuspiciousDecodedChars(std::string_view text) {
  for (char c : text) {
    const unsigned char uc = static_cast<unsigned char>(c);
    if (uc <= 0x1F || uc == 0x7F || c == '/' || c == '\\') {
      return true;
    }
  }
  return false;
}

bool IsDotOrTraversalSegment(std::string_view segment) {
  if (segment == "." || segment == "..") {
    return true;
  }
  // Reject Tomcat/proxy-style path parameter smuggling such as "..;" or ".;".
  if (segment.starts_with("..;") || segment.starts_with(".;")) {
    return true;
  }
  return false;
}

UpdatePolicyDecision ValidatePathAndQuery(std::string_view path_and_query) {
  if (path_and_query.empty() || path_and_query.front() != '/') {
    return UpdatePolicyDecision::kRejectMalformedUrl;
  }

  std::string_view path = path_and_query;
  std::string_view query;
  if (const size_t qpos = path_and_query.find('?');
      qpos != std::string_view::npos) {
    path = path_and_query.substr(0, qpos);
    query = path_and_query.substr(qpos + 1);
  }

  // Feed and enclosure URLs must point to a concrete resource path, never bare
  // "/" or a directory path ending in "/".
  if (path.size() < 2 || path.back() == '/') {
    return UpdatePolicyDecision::kRejectMalformedUrl;
  }

  // Inspect each segment between '/'. Empty segments ("//") are rejected.
  size_t pos = 1;
  while (pos <= path.size()) {
    const size_t next = path.find('/', pos);
    const size_t end = (next == std::string_view::npos) ? path.size() : next;
    const std::string_view raw_seg = path.substr(pos, end - pos);
    if (raw_seg.empty()) {
      return UpdatePolicyDecision::kRejectPathTraversal;
    }
    if (IsDotOrTraversalSegment(raw_seg)) {
      return UpdatePolicyDecision::kRejectPathTraversal;
    }

    // Decode up to 4 passes to catch single, double, and multi-encoded
    // traversal (%2e%2e, %252e%252e, %25252e%25252e, %2f, %5c, %00).
    std::string current(raw_seg);
    for (int pass = 0; pass < 4; ++pass) {
      if (current.find('%') == std::string::npos) {
        break;
      }
      const std::optional<std::string> decoded = PercentDecodeOnce(current);
      if (!decoded.has_value()) {
        return UpdatePolicyDecision::kRejectMalformedUrl;
      }
      if (HasSuspiciousDecodedChars(*decoded) ||
          IsDotOrTraversalSegment(*decoded)) {
        return UpdatePolicyDecision::kRejectPathTraversal;
      }
      if (*decoded == current) {
        break;
      }
      current = *decoded;
    }

    if (next == std::string_view::npos) {
      break;
    }
    pos = next + 1;
  }

  if (!query.empty()) {
    std::string current_q(query);
    for (int pass = 0; pass < 2; ++pass) {
      if (current_q.find('%') == std::string::npos) {
        break;
      }
      const std::optional<std::string> decoded_q = PercentDecodeOnce(current_q);
      if (!decoded_q.has_value()) {
        return UpdatePolicyDecision::kRejectMalformedUrl;
      }
      if (*decoded_q == current_q) {
        break;
      }
      current_q = *decoded_q;
    }
    for (char c : current_q) {
      const unsigned char uc = static_cast<unsigned char>(c);
      if (uc <= 0x1F || uc == 0x7F || c == '\\') {
        return UpdatePolicyDecision::kRejectPathTraversal;
      }
    }
    if (current_q.find("../") != std::string::npos ||
        current_q.find("/..") != std::string::npos) {
      return UpdatePolicyDecision::kRejectPathTraversal;
    }
  }

  return UpdatePolicyDecision::kAllow;
}

int Base64Sextet(char c) {
  if (c >= 'A' && c <= 'Z') {
    return c - 'A';
  }
  if (c >= 'a' && c <= 'z') {
    return c - 'a' + 26;
  }
  if (c >= '0' && c <= '9') {
    return c - '0' + 52;
  }
  if (c == '+') {
    return 62;
  }
  if (c == '/') {
    return 63;
  }
  return -1;
}

// Strict RFC 4648 standard Base64 validation (no whitespace, exact padding,
// canonical zero trailing pad bits). Returns exact decoded byte count.
std::optional<size_t> DecodedStrictBase64Length(std::string_view encoded) {
  if (encoded.empty() || (encoded.size() % 4) != 0) {
    return std::nullopt;
  }
  const size_t n = encoded.size();
  size_t padding = 0;
  if (encoded[n - 1] == '=') {
    padding = 1;
    if (encoded[n - 2] == '=') {
      padding = 2;
    }
  }

  const size_t data_len = n - padding;
  for (size_t i = 0; i < data_len; ++i) {
    if (Base64Sextet(encoded[i]) < 0) {
      return std::nullopt;
    }
  }

  // Enforce canonical RFC 4648 zero pad bits in the final data character.
  if (padding == 1) {
    const int last = Base64Sextet(encoded[data_len - 1]);
    if ((last & 0x03) != 0) {
      return std::nullopt;
    }
  } else if (padding == 2) {
    const int last = Base64Sextet(encoded[data_len - 1]);
    if ((last & 0x0F) != 0) {
      return std::nullopt;
    }
  }

  return (n / 4) * 3 - padding;
}

int64_t SaturatingAddInt64(int64_t a, int64_t b) {
  constexpr int64_t kMax = std::numeric_limits<int64_t>::max();
  if (b > 0 && a > kMax - b) {
    return kMax;
  }
  return a + b;
}

bool IsSecurityHoldFailure(UpdateFailureKind kind) {
  switch (kind) {
    case UpdateFailureKind::kDowngradeBlocked:
    case UpdateFailureKind::kSameChromiumBlocked:
    case UpdateFailureKind::kInvalidUrl:
    case UpdateFailureKind::kSignatureMismatch:
    case UpdateFailureKind::kDigestMismatch:
      return true;
    case UpdateFailureKind::kNone:
    case UpdateFailureKind::kFeedUnreachable:
    case UpdateFailureKind::kStaleFeed:
    case UpdateFailureKind::kPartialDownload:
    case UpdateFailureKind::kInstallerFailed:
      return false;
  }
  return false;
}

std::string DescribeDecision(UpdatePolicyDecision decision) {
  switch (decision) {
    case UpdatePolicyDecision::kAllow:
      return "Update offer meets all version, URL, signature, and freshness "
             "checks.";
    case UpdatePolicyDecision::kRejectInvalidCurrentVersion:
      return "Installed browser version does not match the 5-part Boring "
             "version format.";
    case UpdatePolicyDecision::kRejectInvalidCandidateVersion:
      return "Offered update version does not match the 5-part Boring version "
             "format.";
    case UpdatePolicyDecision::kRejectDowngrade:
      return "Update blocked because the offered version is older than the "
             "installed browser.";
    case UpdatePolicyDecision::kRejectSameChromiumVersion:
      return "Update blocked because the offered build uses the same Chromium "
             "version as the running browser.";
    case UpdatePolicyDecision::kRejectMalformedUrl:
      return "Update blocked because the feed or installer URL is malformed.";
    case UpdatePolicyDecision::kRejectInsecureScheme:
      return "Update blocked because update URLs must use HTTPS.";
    case UpdatePolicyDecision::kRejectUrlCredentials:
      return "Update blocked because update URLs must not contain embedded "
             "credentials.";
    case UpdatePolicyDecision::kRejectUntrustedHost:
      return "Update blocked because the feed or installer host is not on the "
             "pinned allowlist.";
    case UpdatePolicyDecision::kRejectDisallowedPort:
      return "Update blocked because the URL specifies a non-standard port.";
    case UpdatePolicyDecision::kRejectPathTraversal:
      return "Update blocked because the URL contains path traversal or "
             "disallowed path characters.";
    case UpdatePolicyDecision::kRejectInvalidPayloadLength:
      return "Update blocked because the declared installer size is missing "
             "or outside safe limits.";
    case UpdatePolicyDecision::kRejectMissingSignature:
      return "Update blocked because the appcast entry has no Ed25519 "
             "signature.";
    case UpdatePolicyDecision::kRejectMalformedSignature:
      return "Update blocked because the Ed25519 signature format is invalid.";
    case UpdatePolicyDecision::kRejectMissingSha256:
      return "Update blocked because the expected SHA-256 digest is missing.";
    case UpdatePolicyDecision::kRejectMalformedSha256:
      return "Update blocked because the expected SHA-256 digest is not 64 "
             "hex characters.";
    case UpdatePolicyDecision::kRejectStaleFeed:
      return "Update blocked because the update feed timestamp is stale or "
             "outside the allowed clock window.";
    case UpdatePolicyDecision::kRejectInvalidDeltaFromVersion:
      return "Delta update skipped because its base version does not match "
             "the 5-part Boring version format.";
    case UpdatePolicyDecision::kRejectDeltaBaseMismatch:
      return "Delta update skipped because its base version does not match "
             "the currently installed browser version.";
    case UpdatePolicyDecision::kRejectDeltaNotMonotonic:
      return "Delta update skipped because its base version is not strictly "
             "older than the target version.";
  }
  return "Update blocked by policy.";
}

}  // namespace

std::optional<BoringVersion> ParseBoringVersion(std::string_view text) {
  if (text.empty() || text.size() > 64) {
    return std::nullopt;
  }

  std::array<uint32_t, 5> parts{};
  size_t part_index = 0;
  size_t start = 0;
  while (true) {
    const size_t dot = text.find('.', start);
    if (part_index >= 5) {
      return std::nullopt;
    }
    const std::string_view token = (dot == std::string_view::npos)
                                       ? text.substr(start)
                                       : text.substr(start, dot - start);
    const std::optional<uint32_t> parsed = ParseCanonicalUint32(token);
    if (!parsed.has_value()) {
      return std::nullopt;
    }
    parts[part_index++] = *parsed;
    if (dot == std::string_view::npos) {
      break;
    }
    start = dot + 1;
  }

  if (part_index != 5) {
    return std::nullopt;
  }

  BoringVersion version;
  version.chromium.major = parts[0];
  version.chromium.minor = parts[1];
  version.chromium.build = parts[2];
  version.chromium.patch = parts[3];
  version.boring_release = parts[4];

  if (!IsValidBoringVersionValue(version)) {
    return std::nullopt;
  }
  return version;
}

std::string FormatChromiumVersion(const ChromiumVersion& version) {
  return std::to_string(version.major) + "." + std::to_string(version.minor) +
         "." + std::to_string(version.build) + "." +
         std::to_string(version.patch);
}

std::string FormatBoringVersion(const BoringVersion& version) {
  return FormatChromiumVersion(version.chromium) + "." +
         std::to_string(version.boring_release);
}

UpdatePolicyDecision EvaluateVersionUpgrade(const BoringVersion& current,
                                            const BoringVersion& candidate) {
  if (!IsValidBoringVersionValue(current)) {
    return UpdatePolicyDecision::kRejectInvalidCurrentVersion;
  }
  if (!IsValidBoringVersionValue(candidate)) {
    return UpdatePolicyDecision::kRejectInvalidCandidateVersion;
  }
  if (candidate < current) {
    return UpdatePolicyDecision::kRejectDowngrade;
  }
  if (candidate.chromium == current.chromium) {
    return UpdatePolicyDecision::kRejectSameChromiumVersion;
  }
  return UpdatePolicyDecision::kAllow;
}

UpdatePolicyDecision EvaluateVersionUpgrade(
    std::string_view current_version,
    std::string_view candidate_version) {
  const std::optional<BoringVersion> current =
      ParseBoringVersion(current_version);
  if (!current.has_value()) {
    return UpdatePolicyDecision::kRejectInvalidCurrentVersion;
  }
  const std::optional<BoringVersion> candidate =
      ParseBoringVersion(candidate_version);
  if (!candidate.has_value()) {
    return UpdatePolicyDecision::kRejectInvalidCandidateVersion;
  }
  return EvaluateVersionUpgrade(*current, *candidate);
}

UpdatePolicyDecision ValidatePinnedUrl(
    std::string_view url,
    std::span<const std::string_view> allowed_hosts,
    bool allow_localhost_http) {
  if (url.empty() || url.size() > kMaxUpdateUrlLength) {
    return UpdatePolicyDecision::kRejectMalformedUrl;
  }

  for (char c : url) {
    const unsigned char uc = static_cast<unsigned char>(c);
    if (uc <= 0x20 || uc >= 0x7F) {
      return UpdatePolicyDecision::kRejectMalformedUrl;
    }
    if (c == '\\') {
      return UpdatePolicyDecision::kRejectPathTraversal;
    }
    if (c == '#') {
      return UpdatePolicyDecision::kRejectMalformedUrl;
    }
  }

  const size_t scheme_end = url.find("://");
  if (scheme_end == std::string_view::npos || scheme_end == 0) {
    return UpdatePolicyDecision::kRejectMalformedUrl;
  }

  const std::string_view scheme = url.substr(0, scheme_end);
  const bool is_https = AsciiEqualsIgnoreCase(scheme, "https");
  const bool is_http = AsciiEqualsIgnoreCase(scheme, "http");
  if (!is_https && !is_http) {
    return UpdatePolicyDecision::kRejectInsecureScheme;
  }

  const size_t authority_start = scheme_end + 3;
  const size_t authority_end = url.find_first_of("/?", authority_start);
  if (authority_end == std::string_view::npos ||
      authority_end == authority_start) {
    return UpdatePolicyDecision::kRejectMalformedUrl;
  }
  // Must have a '/' path right after authority (reject https://host?query).
  if (url[authority_end] != '/') {
    return UpdatePolicyDecision::kRejectMalformedUrl;
  }

  const std::string_view authority =
      url.substr(authority_start, authority_end - authority_start);
  if (authority.find('@') != std::string_view::npos) {
    return UpdatePolicyDecision::kRejectUrlCredentials;
  }

  std::string_view raw_host;
  std::string_view raw_port;
  bool is_bracketed_ipv6 = false;
  if (authority.front() == '[') {
    const size_t close = authority.find(']');
    if (close == std::string_view::npos) {
      return UpdatePolicyDecision::kRejectMalformedUrl;
    }
    raw_host = authority.substr(0, close + 1);
    is_bracketed_ipv6 = true;
    if (close + 1 < authority.size()) {
      if (authority[close + 1] != ':') {
        return UpdatePolicyDecision::kRejectMalformedUrl;
      }
      raw_port = authority.substr(close + 2);
      if (raw_port.empty()) {
        return UpdatePolicyDecision::kRejectMalformedUrl;
      }
    }
  } else {
    const size_t colon = authority.find(':');
    if (colon == std::string_view::npos) {
      raw_host = authority;
    } else {
      if (authority.find(':', colon + 1) != std::string_view::npos) {
        return UpdatePolicyDecision::kRejectMalformedUrl;
      }
      raw_host = authority.substr(0, colon);
      raw_port = authority.substr(colon + 1);
      if (raw_port.empty()) {
        return UpdatePolicyDecision::kRejectMalformedUrl;
      }
    }
  }

  std::string lower_host;
  lower_host.reserve(raw_host.size());
  for (char c : raw_host) {
    lower_host.push_back(AsciiLower(c));
  }

  const bool loopback = IsLoopbackHost(lower_host);
  if (is_bracketed_ipv6) {
    if (!loopback) {
      return UpdatePolicyDecision::kRejectUntrustedHost;
    }
  } else if (!IsValidDnsOrIpv4Host(lower_host)) {
    return UpdatePolicyDecision::kRejectMalformedUrl;
  }

  // Enforce HTTPS-only unless explicit loopback test override matches loopback.
  if (is_http && !(allow_localhost_http && loopback)) {
    return UpdatePolicyDecision::kRejectInsecureScheme;
  }

  // Validate port if present.
  if (!raw_port.empty()) {
    const std::optional<uint32_t> port = ParseCanonicalUint32(raw_port);
    if (!port.has_value() || *port == 0 || *port > 65535) {
      return UpdatePolicyDecision::kRejectMalformedUrl;
    }
    if (!(allow_localhost_http && loopback) && *port != 443) {
      return UpdatePolicyDecision::kRejectDisallowedPort;
    }
  }

  // Enforce pinned host allowlist (unless explicit loopback test override).
  if (!(allow_localhost_http && loopback)) {
    bool host_allowed = false;
    for (std::string_view allowed : allowed_hosts) {
      if (AsciiEqualsIgnoreCase(lower_host, allowed)) {
        host_allowed = true;
        break;
      }
    }
    if (!host_allowed) {
      return UpdatePolicyDecision::kRejectUntrustedHost;
    }
  }

  return ValidatePathAndQuery(url.substr(authority_end));
}

UpdatePolicyDecision ValidateFeedUrl(std::string_view url,
                                     bool allow_localhost_http) {
  return ValidatePinnedUrl(url, kDefaultAllowedFeedHosts, allow_localhost_http);
}

UpdatePolicyDecision ValidateEnclosureUrl(std::string_view url,
                                          bool allow_localhost_http) {
  return ValidatePinnedUrl(url, kDefaultAllowedEnclosureHosts,
                           allow_localhost_http);
}

bool IsValidEd25519PublicKeyBase64(std::string_view encoded_key) {
  const std::optional<size_t> len = DecodedStrictBase64Length(encoded_key);
  return len.has_value() && *len == kEd25519PublicKeyBytes;
}

bool IsValidEd25519SignatureBase64(std::string_view encoded_signature) {
  const std::optional<size_t> len =
      DecodedStrictBase64Length(encoded_signature);
  return len.has_value() && *len == kEd25519SignatureBytes;
}

bool IsValidSha256Hex(std::string_view digest_hex) {
  if (digest_hex.size() != kSha256HexLength) {
    return false;
  }
  for (char c : digest_hex) {
    if (HexDigitValue(c) < 0) {
      return false;
    }
  }
  return true;
}

bool Sha256HexEquals(std::string_view a, std::string_view b) {
  if (!IsValidSha256Hex(a) || !IsValidSha256Hex(b)) {
    return false;
  }
  unsigned char diff = 0;
  for (size_t i = 0; i < kSha256HexLength; ++i) {
    diff |= static_cast<unsigned char>(AsciiLower(a[i]) ^ AsciiLower(b[i]));
  }
  return diff == 0;
}

UpdateValidationResult ValidateUpdateOffer(const UpdateOffer& offer,
                                           const UpdatePolicyConfig& config) {
  const UpdatePolicyDecision version_decision =
      EvaluateVersionUpgrade(offer.current_version, offer.candidate_version);
  if (version_decision != UpdatePolicyDecision::kAllow) {
    return {version_decision, DescribeDecision(version_decision)};
  }

  const UpdatePolicyDecision feed_decision = ValidatePinnedUrl(
      offer.feed_url, config.allowed_feed_hosts, config.allow_localhost_http);
  if (feed_decision != UpdatePolicyDecision::kAllow) {
    return {feed_decision, DescribeDecision(feed_decision)};
  }

  const UpdatePolicyDecision enc_decision = ValidatePinnedUrl(
      offer.enclosure_url, config.allowed_enclosure_hosts,
      config.allow_localhost_http);
  if (enc_decision != UpdatePolicyDecision::kAllow) {
    return {enc_decision, DescribeDecision(enc_decision)};
  }

  if (offer.expected_length_bytes == 0 ||
      offer.expected_length_bytes > config.max_installer_bytes) {
    return {UpdatePolicyDecision::kRejectInvalidPayloadLength,
            DescribeDecision(UpdatePolicyDecision::kRejectInvalidPayloadLength)};
  }

  if (offer.ed25519_signature.empty()) {
    return {UpdatePolicyDecision::kRejectMissingSignature,
            DescribeDecision(UpdatePolicyDecision::kRejectMissingSignature)};
  }
  if (!IsValidEd25519SignatureBase64(offer.ed25519_signature)) {
    return {UpdatePolicyDecision::kRejectMalformedSignature,
            DescribeDecision(UpdatePolicyDecision::kRejectMalformedSignature)};
  }

  if (config.require_sha256 || !offer.expected_sha256.empty()) {
    if (offer.expected_sha256.empty()) {
      return {UpdatePolicyDecision::kRejectMissingSha256,
              DescribeDecision(UpdatePolicyDecision::kRejectMissingSha256)};
    }
    if (!IsValidSha256Hex(offer.expected_sha256)) {
      return {UpdatePolicyDecision::kRejectMalformedSha256,
              DescribeDecision(UpdatePolicyDecision::kRejectMalformedSha256)};
    }
  }

  if (config.enforce_feed_freshness) {
    UpdateRecoveryPolicy freshness_policy;
    freshness_policy.max_feed_age_seconds = config.max_feed_age_seconds;
    freshness_policy.max_future_skew_seconds = config.max_future_skew_seconds;
    if (IsFeedStale(offer.feed_published_unix_seconds, offer.now_unix_seconds,
                    freshness_policy)) {
      return {UpdatePolicyDecision::kRejectStaleFeed,
              DescribeDecision(UpdatePolicyDecision::kRejectStaleFeed)};
    }
  }

  return {UpdatePolicyDecision::kAllow,
          DescribeDecision(UpdatePolicyDecision::kAllow)};
}

UpdateValidationResult ValidateDeltaOffer(const DeltaOffer& delta,
                                          std::string_view current_version,
                                          std::string_view target_version,
                                          const UpdatePolicyConfig& config) {
  const UpdatePolicyDecision upgrade_decision =
      EvaluateVersionUpgrade(current_version, target_version);
  if (upgrade_decision != UpdatePolicyDecision::kAllow) {
    return {upgrade_decision, DescribeDecision(upgrade_decision)};
  }

  const std::optional<BoringVersion> current =
      ParseBoringVersion(current_version);
  const std::optional<BoringVersion> target =
      ParseBoringVersion(target_version);
  const std::optional<BoringVersion> delta_from =
      ParseBoringVersion(delta.delta_from_version);
  if (!current.has_value()) {
    return {UpdatePolicyDecision::kRejectInvalidCurrentVersion,
            DescribeDecision(
                UpdatePolicyDecision::kRejectInvalidCurrentVersion)};
  }
  if (!target.has_value()) {
    return {UpdatePolicyDecision::kRejectInvalidCandidateVersion,
            DescribeDecision(
                UpdatePolicyDecision::kRejectInvalidCandidateVersion)};
  }
  if (!delta_from.has_value()) {
    return {UpdatePolicyDecision::kRejectInvalidDeltaFromVersion,
            DescribeDecision(
                UpdatePolicyDecision::kRejectInvalidDeltaFromVersion)};
  }

  if (!(*delta_from < *target) || delta_from->chromium == target->chromium) {
    return {UpdatePolicyDecision::kRejectDeltaNotMonotonic,
            DescribeDecision(UpdatePolicyDecision::kRejectDeltaNotMonotonic)};
  }

  if (*delta_from != *current) {
    return {UpdatePolicyDecision::kRejectDeltaBaseMismatch,
            DescribeDecision(UpdatePolicyDecision::kRejectDeltaBaseMismatch)};
  }

  const UpdatePolicyDecision url_decision = ValidatePinnedUrl(
      delta.url, config.allowed_enclosure_hosts, config.allow_localhost_http);
  if (url_decision != UpdatePolicyDecision::kAllow) {
    return {url_decision, DescribeDecision(url_decision)};
  }

  const uint64_t effective_delta_cap = std::min(
      {config.max_delta_bytes, config.max_installer_bytes, kMaxDeltaBytes});
  if (delta.length_bytes == 0 || delta.length_bytes > effective_delta_cap) {
    return {UpdatePolicyDecision::kRejectInvalidPayloadLength,
            DescribeDecision(
                UpdatePolicyDecision::kRejectInvalidPayloadLength)};
  }

  if (delta.ed_signature_b64.empty()) {
    return {UpdatePolicyDecision::kRejectMissingSignature,
            DescribeDecision(UpdatePolicyDecision::kRejectMissingSignature)};
  }
  if (!IsValidEd25519SignatureBase64(delta.ed_signature_b64)) {
    return {UpdatePolicyDecision::kRejectMalformedSignature,
            DescribeDecision(UpdatePolicyDecision::kRejectMalformedSignature)};
  }

  if (delta.sha256_hex.empty()) {
    return {UpdatePolicyDecision::kRejectMissingSha256,
            DescribeDecision(UpdatePolicyDecision::kRejectMissingSha256)};
  }
  if (!IsValidSha256Hex(delta.sha256_hex)) {
    return {UpdatePolicyDecision::kRejectMalformedSha256,
            DescribeDecision(UpdatePolicyDecision::kRejectMalformedSha256)};
  }

  return {UpdatePolicyDecision::kAllow,
          DescribeDecision(UpdatePolicyDecision::kAllow)};
}

bool IsFeedStale(int64_t feed_published_unix_seconds,
                 int64_t now_unix_seconds,
                 const UpdateRecoveryPolicy& policy) {
  if (feed_published_unix_seconds <= 0 || now_unix_seconds <= 0) {
    return true;
  }
  const int64_t max_age =
      policy.max_feed_age_seconds > 0 ? policy.max_feed_age_seconds : 0;
  const int64_t max_skew =
      policy.max_future_skew_seconds > 0 ? policy.max_future_skew_seconds : 0;

  if (now_unix_seconds >= feed_published_unix_seconds) {
    const uint64_t age = static_cast<uint64_t>(now_unix_seconds) -
                         static_cast<uint64_t>(feed_published_unix_seconds);
    return age > static_cast<uint64_t>(max_age);
  }
  const uint64_t skew = static_cast<uint64_t>(feed_published_unix_seconds) -
                        static_cast<uint64_t>(now_unix_seconds);
  return skew > static_cast<uint64_t>(max_skew);
}

int64_t ComputeBackoffSeconds(uint32_t consecutive_failures,
                              const UpdateRecoveryPolicy& policy) {
  if (consecutive_failures == 0) {
    return 0;
  }
  const int64_t base =
      policy.base_backoff_seconds > 0 ? policy.base_backoff_seconds : 1;
  const int64_t cap =
      policy.max_backoff_seconds >= base ? policy.max_backoff_seconds : base;

  int64_t delay = base;
  for (uint32_t step = 1; step < consecutive_failures; ++step) {
    if (delay >= cap / 2) {
      return cap;
    }
    delay *= 2;
  }
  return delay > cap ? cap : delay;
}

void RecordUpdateFailure(UpdateRecoveryState& state,
                         UpdateFailureKind failure,
                         int64_t now_unix_seconds,
                         std::string_view candidate_version,
                         const UpdateRecoveryPolicy& policy) {
  if (failure == UpdateFailureKind::kNone) {
    return;
  }
  if (state.consecutive_failures < std::numeric_limits<uint32_t>::max()) {
    ++state.consecutive_failures;
  }
  state.last_failure = failure;
  state.last_attempt_unix_seconds = now_unix_seconds;
  state.profile_intact = true;
  if (!candidate_version.empty()) {
    state.rejected_candidate_version.assign(candidate_version);
  }

  const int64_t backoff =
      ComputeBackoffSeconds(state.consecutive_failures, policy);
  state.next_retry_unix_seconds = SaturatingAddInt64(now_unix_seconds, backoff);

  const uint32_t threshold =
      policy.max_consecutive_failures > 0 ? policy.max_consecutive_failures : 1;

  if (IsSecurityHoldFailure(failure)) {
    state.phase = UpdateRecoveryPhase::kSecurityHold;
  } else if (state.consecutive_failures >= threshold) {
    state.phase = UpdateRecoveryPhase::kRollbackRecommended;
  } else if (failure == UpdateFailureKind::kStaleFeed) {
    state.phase = UpdateRecoveryPhase::kStaleFeedWarning;
  } else {
    state.phase = UpdateRecoveryPhase::kRetryingWithBackoff;
  }
}

void RecordUpdateSuccess(UpdateRecoveryState& state,
                         std::string_view installed_version,
                         int64_t feed_published_unix_seconds,
                         int64_t now_unix_seconds,
                         const UpdateRecoveryPolicy& policy) {
  state.phase = UpdateRecoveryPhase::kHealthy;
  state.last_failure = UpdateFailureKind::kNone;
  state.consecutive_failures = 0;
  state.last_attempt_unix_seconds = now_unix_seconds;
  state.last_success_unix_seconds = now_unix_seconds;
  state.last_feed_published_unix_seconds = feed_published_unix_seconds;
  state.profile_intact = true;
  state.last_known_good_version.assign(installed_version);
  state.rejected_candidate_version.clear();

  const int64_t interval = policy.normal_check_interval_seconds > 0
                               ? policy.normal_check_interval_seconds
                               : kDefaultCheckIntervalSeconds;
  state.next_retry_unix_seconds =
      SaturatingAddInt64(now_unix_seconds, interval);
}

bool CanAutoRetryNow(const UpdateRecoveryState& state,
                     int64_t now_unix_seconds) {
  if (state.phase == UpdateRecoveryPhase::kRollbackRecommended) {
    return false;
  }
  return now_unix_seconds >= state.next_retry_unix_seconds;
}

std::string_view DecisionToString(UpdatePolicyDecision decision) {
  switch (decision) {
    case UpdatePolicyDecision::kAllow:
      return "allow";
    case UpdatePolicyDecision::kRejectInvalidCurrentVersion:
      return "reject_invalid_current_version";
    case UpdatePolicyDecision::kRejectInvalidCandidateVersion:
      return "reject_invalid_candidate_version";
    case UpdatePolicyDecision::kRejectDowngrade:
      return "reject_downgrade";
    case UpdatePolicyDecision::kRejectSameChromiumVersion:
      return "reject_same_chromium_version";
    case UpdatePolicyDecision::kRejectMalformedUrl:
      return "reject_malformed_url";
    case UpdatePolicyDecision::kRejectInsecureScheme:
      return "reject_insecure_scheme";
    case UpdatePolicyDecision::kRejectUrlCredentials:
      return "reject_url_credentials";
    case UpdatePolicyDecision::kRejectUntrustedHost:
      return "reject_untrusted_host";
    case UpdatePolicyDecision::kRejectDisallowedPort:
      return "reject_disallowed_port";
    case UpdatePolicyDecision::kRejectPathTraversal:
      return "reject_path_traversal";
    case UpdatePolicyDecision::kRejectInvalidPayloadLength:
      return "reject_invalid_payload_length";
    case UpdatePolicyDecision::kRejectMissingSignature:
      return "reject_missing_signature";
    case UpdatePolicyDecision::kRejectMalformedSignature:
      return "reject_malformed_signature";
    case UpdatePolicyDecision::kRejectMissingSha256:
      return "reject_missing_sha256";
    case UpdatePolicyDecision::kRejectMalformedSha256:
      return "reject_malformed_sha256";
    case UpdatePolicyDecision::kRejectStaleFeed:
      return "reject_stale_feed";
    case UpdatePolicyDecision::kRejectInvalidDeltaFromVersion:
      return "reject_invalid_delta_from_version";
    case UpdatePolicyDecision::kRejectDeltaBaseMismatch:
      return "reject_delta_base_mismatch";
    case UpdatePolicyDecision::kRejectDeltaNotMonotonic:
      return "reject_delta_not_monotonic";
  }
  return "unknown";
}

std::string_view FailureKindToString(UpdateFailureKind kind) {
  switch (kind) {
    case UpdateFailureKind::kNone:
      return "none";
    case UpdateFailureKind::kFeedUnreachable:
      return "feed_unreachable";
    case UpdateFailureKind::kStaleFeed:
      return "stale_feed";
    case UpdateFailureKind::kDowngradeBlocked:
      return "downgrade_blocked";
    case UpdateFailureKind::kSameChromiumBlocked:
      return "same_chromium_blocked";
    case UpdateFailureKind::kInvalidUrl:
      return "invalid_url";
    case UpdateFailureKind::kSignatureMismatch:
      return "signature_mismatch";
    case UpdateFailureKind::kDigestMismatch:
      return "digest_mismatch";
    case UpdateFailureKind::kPartialDownload:
      return "partial_download";
    case UpdateFailureKind::kInstallerFailed:
      return "installer_failed";
  }
  return "unknown";
}

std::string_view RecoveryPhaseToString(UpdateRecoveryPhase phase) {
  switch (phase) {
    case UpdateRecoveryPhase::kHealthy:
      return "healthy";
    case UpdateRecoveryPhase::kRetryingWithBackoff:
      return "retrying_with_backoff";
    case UpdateRecoveryPhase::kStaleFeedWarning:
      return "stale_feed_warning";
    case UpdateRecoveryPhase::kSecurityHold:
      return "security_hold";
    case UpdateRecoveryPhase::kRollbackRecommended:
      return "rollback_recommended";
  }
  return "unknown";
}

std::string FormatRecoveryStatusMessage(const UpdateRecoveryState& state) {
  switch (state.phase) {
    case UpdateRecoveryPhase::kHealthy:
      if (!state.last_known_good_version.empty()) {
        return "Boring Browser " + state.last_known_good_version +
               " is up to date and automatic update checks are working.";
      }
      return "Automatic update checks are working normally.";
    case UpdateRecoveryPhase::kRetryingWithBackoff:
      if (state.last_failure == UpdateFailureKind::kPartialDownload) {
        return "The update download was interrupted before it finished. "
               "Boring Browser cleaned up the incomplete file and will retry "
               "automatically after a short wait.";
      }
      if (state.last_failure == UpdateFailureKind::kFeedUnreachable) {
        return "Could not reach the update feed. Boring Browser will retry "
               "automatically after a short wait.";
      }
      return "The last update attempt did not finish. Boring Browser kept "
             "your current version working and will retry automatically after "
             "a short wait.";
    case UpdateRecoveryPhase::kStaleFeedWarning:
      return "The update feed looks older than expected, so Boring Browser did "
             "not apply an update yet. Your current version stays active.";
    case UpdateRecoveryPhase::kSecurityHold:
      switch (state.last_failure) {
        case UpdateFailureKind::kDowngradeBlocked:
          return "Blocked an update that offered an older version than the "
                 "browser already installed.";
        case UpdateFailureKind::kSameChromiumBlocked:
          return "Skipped an update on the same Chromium version because "
                 "Windows cannot replace files in use by the running browser.";
        case UpdateFailureKind::kInvalidUrl:
          return "Blocked an update because its download address failed HTTPS "
                 "and host safety checks.";
        case UpdateFailureKind::kSignatureMismatch:
          return "Blocked an update because its Ed25519 signature did not "
                 "match the trusted Boring Browser signing key.";
        case UpdateFailureKind::kDigestMismatch:
          return "Blocked an update because the downloaded file did not match "
                 "its expected SHA-256 checksum.";
        default:
          return "Blocked an update that did not pass verification checks.";
      }
    case UpdateRecoveryPhase::kRollbackRecommended:
      return "Automatic updates paused after " +
             std::to_string(state.consecutive_failures) +
             " failed attempts. Your current browser installation was left "
             "unchanged.";
  }
  return "Update status is unavailable.";
}

std::string FormatRecoveryGuidance(const UpdateRecoveryState& state) {
  switch (state.phase) {
    case UpdateRecoveryPhase::kHealthy:
      return "No action needed. Your bookmarks, preferences, and profile data "
             "stay intact across updates.";
    case UpdateRecoveryPhase::kRetryingWithBackoff:
      return "Keep browsing normally. Your bookmarks, preferences, and profile "
             "data were not changed. You can also run Check for updates again "
             "once your network connection is steady.";
    case UpdateRecoveryPhase::kStaleFeedWarning:
      return "Check your system clock and network connection, then try Check "
             "for updates again. Your bookmarks, preferences, and profile data "
             "were not changed.";
    case UpdateRecoveryPhase::kSecurityHold:
      return "Do not install unverified packages. Your current version, "
             "bookmarks, preferences, and profile data were not touched. Wait "
             "for a verified release or compare SHA256SUMS.txt from the "
             "official release page.";
    case UpdateRecoveryPhase::kRollbackRecommended: {
      std::string version_note = state.last_known_good_version.empty()
                                     ? "your current working version"
                                     : ("version " +
                                        state.last_known_good_version);
      return "Keep running " + version_note +
             " while automatic retries stay paused. Your bookmarks, "
             "preferences, and profile data were not changed. To recover "
             "manually, close Boring Browser, download the official installer, "
             "verify its SHA-256 checksum against SHA256SUMS.txt, and run it.";
    }
  }
  return "Your bookmarks, preferences, and profile data were not changed.";
}

}  // namespace boring::update
