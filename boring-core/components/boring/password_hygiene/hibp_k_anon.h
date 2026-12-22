// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_PASSWORD_HYGIENE_HIBP_K_ANON_H_
#define COMPONENTS_BORING_PASSWORD_HYGIENE_HIBP_K_ANON_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace boring::password_hygiene {

// Pure C++20 opt-in k-Anonymity SHA-1 Range Breach Check engine.
//
// Privacy and security guarantees:
//  - Compile-time and runtime kAllowAutomaticBreachChecks = false: never runs
//    automatically in the background, on page load, on autofill, or on sync.
//    Every range request requires an explicit user click + confirmed gesture.
//  - Sends ONLY the first 5 uppercase hex chars of the password's SHA-1 hash
//    to https://api.pwnedpasswords.com/range/<5HEX> with Add-Padding: true.
//  - NEVER exposes plaintext passwords or full 40-char SHA-1 hashes in URLs,
//    headers, results, or summaries.
//  - Constant-time 35-hex-char suffix matching across all response lines
//    (ignoring padded :0 entries, strict size/line bounds, malformed-line
//    resilience, and RAII OPENSSL_cleanse / SecureZeroMemory scrubbing).

inline constexpr bool kAllowAutomaticBreachChecks = false;

static_assert(!kAllowAutomaticBreachChecks,
              "Automatic background password breach checks are forbidden.");

inline constexpr size_t kSha1DigestBytes = 20;
inline constexpr size_t kSha1HexLength = 40;
inline constexpr size_t kHibpPrefixLength = 5;
inline constexpr size_t kHibpSuffixLength = 35;
inline constexpr size_t kMaxPasswordBytesForBreachCheck = 4096;
inline constexpr size_t kMaxRangeResponseBytes = 512 * 1024;
inline constexpr size_t kMaxRangeResponseLines = 4096;

inline constexpr std::string_view kHibpRangeHost = "api.pwnedpasswords.com";
inline constexpr std::string_view kHibpRangeEndpointBase =
    "https://api.pwnedpasswords.com/range/";
inline constexpr std::string_view kHibpPaddingHeaderName = "Add-Padding";
inline constexpr std::string_view kHibpPaddingHeaderValue = "true";

using Sha1Digest = std::array<uint8_t, kSha1DigestBytes>;

enum class BreachCheckTrigger {
  kNone = 0,
  kAutomaticBackground,
  kAutofillOrFormSubmit,
  kVaultSyncOrImport,
  kExplicitUserClick,
};

struct BreachCheckConsent {
  BreachCheckTrigger trigger = BreachCheckTrigger::kNone;
  bool user_gesture_confirmed = false;
  bool allow_automatic = kAllowAutomaticBreachChecks;
};

enum class HibpError {
  kOk = 0,
  kAutomaticChecksForbidden,
  kExplicitUserClickRequired,
  kEmptyPassword,
  kPasswordTooLong,
  kResponseEmpty,
  kResponseTooLarge,
  kTooManyLines,
  kMalformedResponse,
  kSessionInactive,
};

struct RangeHttpHeader {
  std::string name;
  std::string value;
};

// Public HTTPS range request descriptor. Contains ONLY the 5-hex-char SHA-1
// prefix URL and Add-Padding: true header; never holds plaintext or the
// remaining 35-hex-char suffix.
struct RangeRequest {
  std::string url;
  std::string prefix_hex;
  std::vector<RangeHttpHeader> headers;
  bool send_cookies = false;
  bool send_referrer = false;
};

struct RangeRequestResult {
  HibpError error = HibpError::kOk;
  RangeRequest request;
  std::string detail;

  bool ok() const { return error == HibpError::kOk; }
};

struct BreachCheckResult {
  HibpError error = HibpError::kOk;
  bool breached = false;
  uint64_t breach_count = 0;
  size_t lines_parsed = 0;
  size_t padded_entries_ignored = 0;
  size_t malformed_lines_skipped = 0;
  std::string summary;

  bool ok() const { return error == HibpError::kOk; }
};

// Returns true iff automatic checks remain disabled and |consent| represents
// an explicit user click with confirmed user gesture.
constexpr bool IsExplicitBreachCheckAllowed(const BreachCheckConsent& consent) {
  return !kAllowAutomaticBreachChecks && !consent.allow_automatic &&
         consent.trigger == BreachCheckTrigger::kExplicitUserClick &&
         consent.user_gesture_confirmed;
}

// Validates that |url| is strictly
// "https://api.pwnedpasswords.com/range/<5 UPPERCASE HEX>" with no extra path,
// query, fragment, port, credentials, or suffix bytes.
bool IsValidHibpRangeUrl(std::string_view url);

// Computes the FIPS 180-4 SHA-1 digest of |data| (BoringSSL SHA1 in Chromium
// builds, pure C++20 FIPS 180-4 SHA-1 in standalone builds), scrubbing all
// internal hash state via RAII. Callers handling password digests must scrub
// the returned array via CleanseMemory().
Sha1Digest ComputeSha1Digest(std::string_view data);

// Builds an opt-in k-Anonymity HIBP range request after enforcing explicit
// user consent. Computes SHA-1, extracts ONLY the 5-hex-char prefix, and
// immediately scrubs the full digest before returning.
RangeRequestResult BuildRangeRequest(std::string_view password,
                                     const BreachCheckConsent& consent);

// Two-step RAII breach check session for async callers:
//   1. Start() checks consent, hashes |password| once, populates |out_request|
//      with ONLY the 5-char prefix URL + Add-Padding: true, retains ONLY the
//      35-char suffix internally (never plaintext!), and immediately scrubs
//      the full SHA-1 digest.
//   2. Complete() matches the padded range response in constant time across
//      all lines (ignoring :0 padding entries) and immediately scrubs the
//      retained suffix.
//   3. Destruction unconditionally scrubs internal memory even if cancelled.
class ScopedBreachCheckSession {
 public:
  ScopedBreachCheckSession();
  ScopedBreachCheckSession(const ScopedBreachCheckSession&) = delete;
  ScopedBreachCheckSession& operator=(const ScopedBreachCheckSession&) = delete;
  ScopedBreachCheckSession(ScopedBreachCheckSession&& other) noexcept;
  ScopedBreachCheckSession& operator=(
      ScopedBreachCheckSession&& other) noexcept;
  ~ScopedBreachCheckSession();

  HibpError Start(std::string_view password,
                  const BreachCheckConsent& consent,
                  RangeRequest* out_request);

  BreachCheckResult Complete(std::string_view response_body);

  bool active() const { return active_; }

  void Scrub();

 private:
  std::array<char, kHibpSuffixLength> suffix_upper_{};
  bool active_ = false;
};

// One-shot helper combining explicit consent check, SHA-1 hashing, constant-
// time 35-hex-char suffix matching against a padded range response, and RAII
// cleansing of all password/digest buffers.
BreachCheckResult EvaluateRangeResponse(std::string_view password,
                                        std::string_view response_body,
                                        const BreachCheckConsent& consent);

// Stable ASCII label helper (zero em dashes).
std::string_view HibpErrorToString(HibpError error);

}  // namespace boring::password_hygiene

#endif  // COMPONENTS_BORING_PASSWORD_HYGIENE_HIBP_K_ANON_H_
