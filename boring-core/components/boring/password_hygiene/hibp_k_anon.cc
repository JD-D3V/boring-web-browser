// Copyright 2026 boring. BSD style license.

#include "components/boring/password_hygiene/hibp_k_anon.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>

#include "components/boring/password_hygiene/password_strength.h"

#if !defined(BORING_PASSWORD_HYGIENE_STANDALONE) && defined(__has_include)
#if __has_include("third_party/boringssl/src/include/openssl/mem.h") && \
    __has_include("third_party/boringssl/src/include/openssl/sha.h") && \
    __has_include(<openssl/base.h>)
#include "third_party/boringssl/src/include/openssl/mem.h"
#include "third_party/boringssl/src/include/openssl/sha.h"
#define BORING_HIBP_HAS_BORINGSSL 1
#endif
#endif

#if defined(BORING_PASSWORD_HYGIENE_REQUIRE_BORINGSSL) && \
    !defined(BORING_HIBP_HAS_BORINGSSL)
#error "Expected BoringSSL headers (mem.h, sha.h) for HIBP k-Anonymity"
#endif

namespace boring::password_hygiene {

namespace {

constexpr char kUpperHexDigits[] = "0123456789ABCDEF";

template <typename T, size_t N>
class ScopedArrayScrub {
 public:
  explicit ScopedArrayScrub(std::array<T, N>* target) : target_(target) {}
  ScopedArrayScrub(const ScopedArrayScrub&) = delete;
  ScopedArrayScrub& operator=(const ScopedArrayScrub&) = delete;
  ~ScopedArrayScrub() {
    if (target_) {
      CleanseMemory(target_->data(), target_->size() * sizeof(T));
    }
  }

 private:
  std::array<T, N>* target_;
};

#if !defined(BORING_HIBP_HAS_BORINGSSL)

constexpr uint32_t RotateLeft32(uint32_t value, uint32_t bits) {
  return (value << bits) | (value >> (32u - bits));
}

// Self-contained FIPS 180-4 SHA-1 for standalone builds. Scrubs state, block,
// and message schedule via RAII CleanseMemory.
struct StandaloneSha1 {
  std::array<uint32_t, 5> state = {
      0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u,
  };
  std::array<uint8_t, 64> block{};
  size_t block_len = 0;
  uint64_t total_bytes = 0;

  ~StandaloneSha1() {
    CleanseMemory(state.data(), state.size() * sizeof(uint32_t));
    CleanseMemory(block.data(), block.size());
    block_len = 0;
    total_bytes = 0;
  }

  void Compress(const uint8_t* chunk) {
    std::array<uint32_t, 80> w{};
    ScopedArrayScrub<uint32_t, 80> w_guard(&w);

    for (size_t i = 0; i < 16; ++i) {
      const size_t base = i * 4;
      w[i] = (static_cast<uint32_t>(chunk[base]) << 24) |
             (static_cast<uint32_t>(chunk[base + 1]) << 16) |
             (static_cast<uint32_t>(chunk[base + 2]) << 8) |
             static_cast<uint32_t>(chunk[base + 3]);
    }
    for (size_t i = 16; i < 80; ++i) {
      w[i] = RotateLeft32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];

    for (size_t i = 0; i < 80; ++i) {
      uint32_t f = 0;
      uint32_t k = 0;
      if (i < 20) {
        f = (b & c) | ((~b) & d);
        k = 0x5A827999u;
      } else if (i < 40) {
        f = b ^ c ^ d;
        k = 0x6ED9EBA1u;
      } else if (i < 60) {
        f = (b & c) | (b & d) | (c & d);
        k = 0x8F1BBCDCu;
      } else {
        f = b ^ c ^ d;
        k = 0xCA62C1D6u;
      }
      const uint32_t temp = RotateLeft32(a, 5) + f + e + k + w[i];
      e = d;
      d = c;
      c = RotateLeft32(b, 30);
      b = a;
      a = temp;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
  }

  void Update(const uint8_t* data, size_t len) {
    if (!data || len == 0) {
      return;
    }
    total_bytes += static_cast<uint64_t>(len);
    size_t offset = 0;
    if (block_len > 0) {
      const size_t take = std::min(len, size_t{64} - block_len);
      std::copy_n(data, take, block.data() + block_len);
      block_len += take;
      offset += take;
      if (block_len == 64) {
        Compress(block.data());
        block_len = 0;
      }
    }
    while (offset + 64 <= len) {
      Compress(data + offset);
      offset += 64;
    }
    if (offset < len) {
      const size_t rem = len - offset;
      std::copy_n(data + offset, rem, block.data());
      block_len = rem;
    }
  }

  Sha1Digest Final() {
    const uint64_t total_bits = total_bytes * 8ULL;
    block[block_len++] = 0x80u;
    if (block_len > 56) {
      std::fill(block.begin() + static_cast<std::ptrdiff_t>(block_len),
                block.end(), static_cast<uint8_t>(0));
      Compress(block.data());
      block_len = 0;
    }
    std::fill(block.begin() + static_cast<std::ptrdiff_t>(block_len),
              block.begin() + 56, static_cast<uint8_t>(0));
    for (size_t i = 0; i < 8; ++i) {
      block[56 + i] = static_cast<uint8_t>((total_bits >> (56 - i * 8)) & 0xFF);
    }
    Compress(block.data());
    block_len = 0;

    Sha1Digest out{};
    for (size_t i = 0; i < 5; ++i) {
      out[i * 4] = static_cast<uint8_t>((state[i] >> 24) & 0xFFu);
      out[i * 4 + 1] = static_cast<uint8_t>((state[i] >> 16) & 0xFFu);
      out[i * 4 + 2] = static_cast<uint8_t>((state[i] >> 8) & 0xFFu);
      out[i * 4 + 3] = static_cast<uint8_t>(state[i] & 0xFFu);
    }
    return out;
  }
};

#endif  // !BORING_HIBP_HAS_BORINGSSL

bool IsUpperHexChar(char c) {
  return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F');
}

bool IsAnyHexChar(char c) {
  return IsUpperHexChar(c) || (c >= 'a' && c <= 'f');
}

char ToUpperHexChar(char c) {
  return (c >= 'a' && c <= 'f') ? static_cast<char>(c - 'a' + 'A') : c;
}

HibpError ValidateConsentAndPassword(std::string_view password,
                                     const BreachCheckConsent& consent) {
  if (kAllowAutomaticBreachChecks || consent.allow_automatic ||
      consent.trigger == BreachCheckTrigger::kAutomaticBackground ||
      consent.trigger == BreachCheckTrigger::kAutofillOrFormSubmit ||
      consent.trigger == BreachCheckTrigger::kVaultSyncOrImport) {
    return HibpError::kAutomaticChecksForbidden;
  }
  if (!IsExplicitBreachCheckAllowed(consent)) {
    return HibpError::kExplicitUserClickRequired;
  }
  if (password.empty()) {
    return HibpError::kEmptyPassword;
  }
  if (password.size() > kMaxPasswordBytesForBreachCheck) {
    return HibpError::kPasswordTooLong;
  }
  return HibpError::kOk;
}

void FormatDigestUpperHex(const Sha1Digest& digest,
                          std::array<char, kSha1HexLength>* out_hex) {
  for (size_t i = 0; i < kSha1DigestBytes; ++i) {
    (*out_hex)[i * 2] = kUpperHexDigits[(digest[i] >> 4) & 0x0Fu];
    (*out_hex)[i * 2 + 1] = kUpperHexDigits[digest[i] & 0x0Fu];
  }
}

void PopulateRangeRequest(std::string_view prefix_hex,
                          RangeRequest* out_request) {
  out_request->prefix_hex.assign(prefix_hex);
  out_request->url.clear();
  out_request->url.reserve(kHibpRangeEndpointBase.size() + kHibpPrefixLength);
  out_request->url.append(kHibpRangeEndpointBase);
  out_request->url.append(prefix_hex);
  out_request->headers.clear();
  out_request->headers.push_back(
      {std::string(kHibpPaddingHeaderName),
       std::string(kHibpPaddingHeaderValue)});
  out_request->send_cookies = false;
  out_request->send_referrer = false;
}

// Parses one "<35HEX>:<uint64>" range response line strictly.
bool ParseRangeLine(std::string_view line,
                    std::array<char, kHibpSuffixLength>* out_suffix_upper,
                    uint64_t* out_count) {
  // Minimum valid line: 35 hex chars + ':' + at least 1 digit = 37 bytes.
  if (line.size() < kHibpSuffixLength + 2 || line[kHibpSuffixLength] != ':') {
    return false;
  }

  for (size_t i = 0; i < kHibpSuffixLength; ++i) {
    const char c = line[i];
    if (!IsAnyHexChar(c)) {
      return false;
    }
    (*out_suffix_upper)[i] = ToUpperHexChar(c);
  }

  const std::string_view count_sv = line.substr(kHibpSuffixLength + 1);
  if (count_sv.empty() || count_sv.size() > 20) {
    return false;
  }
  if (count_sv.size() > 1 && count_sv[0] == '0') {
    return false;
  }

  uint64_t val = 0;
  constexpr uint64_t kMaxU64 = std::numeric_limits<uint64_t>::max();
  for (char c : count_sv) {
    if (c < '0' || c > '9') {
      return false;
    }
    const uint64_t digit = static_cast<uint64_t>(c - '0');
    if (val > (kMaxU64 - digit) / 10ULL) {
      return false;
    }
    val = val * 10ULL + digit;
  }

  *out_count = val;
  return true;
}

std::string DescribeError(HibpError err) {
  switch (err) {
    case HibpError::kOk:
      return "Breach check request ready.";
    case HibpError::kAutomaticChecksForbidden:
      return "Automatic background breach checks are disabled by policy.";
    case HibpError::kExplicitUserClickRequired:
      return "Breach check requires an explicit user click.";
    case HibpError::kEmptyPassword:
      return "Cannot check an empty password.";
    case HibpError::kPasswordTooLong:
      return "Password exceeds maximum supported check length.";
    case HibpError::kResponseEmpty:
      return "Breach check server returned an empty response.";
    case HibpError::kResponseTooLarge:
      return "Breach check response exceeded the safety size limit.";
    case HibpError::kTooManyLines:
      return "Breach check response exceeded the maximum allowed line count.";
    case HibpError::kMalformedResponse:
      return "Breach check response could not be parsed safely.";
    case HibpError::kSessionInactive:
      return "Breach check session is inactive or already completed.";
  }
  return "Breach check failed.";
}

}  // namespace

bool IsValidHibpRangeUrl(std::string_view url) {
  if (url.size() != kHibpRangeEndpointBase.size() + kHibpPrefixLength) {
    return false;
  }
  if (!url.starts_with(kHibpRangeEndpointBase)) {
    return false;
  }
  const std::string_view prefix = url.substr(kHibpRangeEndpointBase.size());
  for (char c : prefix) {
    if (!IsUpperHexChar(c)) {
      return false;
    }
  }
  return true;
}

Sha1Digest ComputeSha1Digest(std::string_view data) {
  Sha1Digest out{};
#if defined(BORING_HIBP_HAS_BORINGSSL)
  SHA_CTX ctx{};
  SHA1_Init(&ctx);
  if (!data.empty()) {
    SHA1_Update(&ctx, data.data(), data.size());
  }
  SHA1_Final(out.data(), &ctx);
  CleanseMemory(&ctx, sizeof(ctx));
#else
  StandaloneSha1 sha1;
  if (!data.empty()) {
    sha1.Update(reinterpret_cast<const uint8_t*>(data.data()), data.size());
  }
  out = sha1.Final();
#endif
  return out;
}

RangeRequestResult BuildRangeRequest(std::string_view password,
                                     const BreachCheckConsent& consent) {
  RangeRequestResult result;
  const HibpError check_err = ValidateConsentAndPassword(password, consent);
  if (check_err != HibpError::kOk) {
    result.error = check_err;
    result.detail = DescribeError(check_err);
    return result;
  }

  Sha1Digest digest = ComputeSha1Digest(password);
  ScopedArrayScrub<uint8_t, kSha1DigestBytes> digest_guard(&digest);

  // Extract ONLY the first 5 uppercase hex chars (2.5 bytes) and never format
  // or retain the 35-char suffix here.
  std::array<char, kHibpPrefixLength> prefix_chars = {
      kUpperHexDigits[(digest[0] >> 4) & 0x0Fu],
      kUpperHexDigits[digest[0] & 0x0Fu],
      kUpperHexDigits[(digest[1] >> 4) & 0x0Fu],
      kUpperHexDigits[digest[1] & 0x0Fu],
      kUpperHexDigits[(digest[2] >> 4) & 0x0Fu],
  };

  PopulateRangeRequest(
      std::string_view(prefix_chars.data(), prefix_chars.size()),
      &result.request);
  result.error = HibpError::kOk;
  result.detail =
      "Ready to send only the 5-character SHA-1 prefix with padding enabled.";
  return result;
}

ScopedBreachCheckSession::ScopedBreachCheckSession() = default;

ScopedBreachCheckSession::ScopedBreachCheckSession(
    ScopedBreachCheckSession&& other) noexcept
    : suffix_upper_(other.suffix_upper_), active_(other.active_) {
  other.Scrub();
}

ScopedBreachCheckSession& ScopedBreachCheckSession::operator=(
    ScopedBreachCheckSession&& other) noexcept {
  if (this != &other) {
    Scrub();
    suffix_upper_ = other.suffix_upper_;
    active_ = other.active_;
    other.Scrub();
  }
  return *this;
}

ScopedBreachCheckSession::~ScopedBreachCheckSession() {
  Scrub();
}

void ScopedBreachCheckSession::Scrub() {
  CleanseMemory(suffix_upper_.data(), suffix_upper_.size());
  active_ = false;
}

HibpError ScopedBreachCheckSession::Start(std::string_view password,
                                          const BreachCheckConsent& consent,
                                          RangeRequest* out_request) {
  Scrub();
  if (out_request) {
    *out_request = RangeRequest{};
  }
  const HibpError check_err = ValidateConsentAndPassword(password, consent);
  if (check_err != HibpError::kOk) {
    return check_err;
  }

  Sha1Digest digest = ComputeSha1Digest(password);
  ScopedArrayScrub<uint8_t, kSha1DigestBytes> digest_guard(&digest);

  std::array<char, kSha1HexLength> full_hex{};
  ScopedArrayScrub<char, kSha1HexLength> hex_guard(&full_hex);
  FormatDigestUpperHex(digest, &full_hex);

  if (out_request) {
    PopulateRangeRequest(std::string_view(full_hex.data(), kHibpPrefixLength),
                         out_request);
  }
  std::copy_n(full_hex.data() + kHibpPrefixLength, kHibpSuffixLength,
              suffix_upper_.data());
  active_ = true;
  return HibpError::kOk;
}

BreachCheckResult ScopedBreachCheckSession::Complete(
    std::string_view response_body) {
  BreachCheckResult result;

  // Always scrub the retained suffix before returning from Complete(), even on
  // early validation failures.
  struct SessionAutoScrub {
    ScopedBreachCheckSession* self;
    ~SessionAutoScrub() { self->Scrub(); }
  } auto_scrub{this};

  if (!active_) {
    result.error = HibpError::kSessionInactive;
    result.summary = DescribeError(result.error);
    return result;
  }

  if (response_body.empty()) {
    result.error = HibpError::kResponseEmpty;
    result.summary = DescribeError(result.error);
    return result;
  }

  if (response_body.size() > kMaxRangeResponseBytes) {
    result.error = HibpError::kResponseTooLarge;
    result.summary = DescribeError(result.error);
    return result;
  }

  std::array<char, kHibpSuffixLength> line_suffix{};
  ScopedArrayScrub<char, kHibpSuffixLength> line_suffix_guard(&line_suffix);

  uint64_t found_flag = 0;
  uint64_t matched_count = 0;
  size_t total_non_empty_lines = 0;

  size_t pos = 0;
  const size_t n = response_body.size();
  while (pos < n) {
    const size_t lf = response_body.find('\n', pos);
    const size_t line_end = (lf == std::string_view::npos) ? n : lf;
    std::string_view line = response_body.substr(pos, line_end - pos);
    pos = (lf == std::string_view::npos) ? n : (lf + 1);

    if (!line.empty() && line.back() == '\r') {
      line.remove_suffix(1);
    }
    if (line.empty()) {
      continue;
    }

    ++total_non_empty_lines;
    if (total_non_empty_lines > kMaxRangeResponseLines) {
      result.error = HibpError::kTooManyLines;
      result.breached = false;
      result.breach_count = 0;
      result.summary = DescribeError(result.error);
      return result;
    }

    uint64_t count = 0;
    if (!ParseRangeLine(line, &line_suffix, &count)) {
      ++result.malformed_lines_skipped;
      continue;
    }

    ++result.lines_parsed;
    if (count == 0) {
      ++result.padded_entries_ignored;
    }

    // Constant-time 35-byte suffix comparison across ALL valid lines without
    // early exit. Padded ":0" entries are ignored via branchless masks.
    const bool eq = ConstantTimeEquals(
        reinterpret_cast<const uint8_t*>(line_suffix.data()),
        reinterpret_cast<const uint8_t*>(suffix_upper_.data()),
        kHibpSuffixLength);
    const uint64_t eq_mask = eq ? ~uint64_t{0} : uint64_t{0};
    const uint64_t nonzero_mask = (count != 0) ? ~uint64_t{0} : uint64_t{0};
    const uint64_t hit_mask = eq_mask & nonzero_mask;
    found_flag |= (hit_mask & 1ULL);

    const uint64_t greater_mask =
        (count > matched_count) ? ~uint64_t{0} : uint64_t{0};
    const uint64_t take_mask = hit_mask & greater_mask;
    matched_count = (matched_count & ~take_mask) | (count & take_mask);
  }

  if (result.lines_parsed == 0) {
    result.error = HibpError::kMalformedResponse;
    result.summary = DescribeError(result.error);
    return result;
  }

  result.error = HibpError::kOk;
  result.breached = (found_flag != 0);
  result.breach_count = result.breached ? matched_count : 0;

  if (result.breached) {
    result.summary =
        "This password appeared in known data breaches (" +
        std::to_string(result.breach_count) +
        " times). Change it to a unique password.";
  } else {
    result.summary =
        "No match found in known public password breaches for this check.";
  }
  return result;
}

BreachCheckResult EvaluateRangeResponse(std::string_view password,
                                        std::string_view response_body,
                                        const BreachCheckConsent& consent) {
  ScopedBreachCheckSession session;
  const HibpError start_err = session.Start(password, consent, nullptr);
  if (start_err != HibpError::kOk) {
    BreachCheckResult res;
    res.error = start_err;
    res.summary = DescribeError(start_err);
    return res;
  }
  return session.Complete(response_body);
}

std::string_view HibpErrorToString(HibpError error) {
  switch (error) {
    case HibpError::kOk:
      return "ok";
    case HibpError::kAutomaticChecksForbidden:
      return "automatic_checks_forbidden";
    case HibpError::kExplicitUserClickRequired:
      return "explicit_user_click_required";
    case HibpError::kEmptyPassword:
      return "empty_password";
    case HibpError::kPasswordTooLong:
      return "password_too_long";
    case HibpError::kResponseEmpty:
      return "response_empty";
    case HibpError::kResponseTooLarge:
      return "response_too_large";
    case HibpError::kTooManyLines:
      return "too_many_lines";
    case HibpError::kMalformedResponse:
      return "malformed_response";
    case HibpError::kSessionInactive:
      return "session_inactive";
  }
  return "malformed_response";
}

}  // namespace boring::password_hygiene
