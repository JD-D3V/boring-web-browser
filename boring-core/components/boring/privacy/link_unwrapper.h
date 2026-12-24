// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_PRIVACY_LINK_UNWRAPPER_H_
#define COMPONENTS_BORING_PRIVACY_LINK_UNWRAPPER_H_

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace boring::privacy {

// Pure C++20 linear, non-backtracking redirector / AMP / ClearURLs unwrapper.
// Zero Chromium headers, zero regex engines, zero network calls, zero disk I/O,
// zero exit-time destructors.

inline constexpr size_t kMaxUnwrapInputLength = 16384;
inline constexpr size_t kMaxUnwrapOutputLength = 8192;
inline constexpr int kMaxUnwrapDepth = 4;

enum class UnwrapRuleKind {
  kNone = 0,
  kOutlookSafeLinks,
  kProofpointV2,
  kProofpointV3,
  kSubstackRedirect,
  kMediumRedirect,
  kGoogleUrlRedirect,
  kAmpViewer,
  kClearUrlsAmazon,
  kClearUrlsEbay,
  kClearUrlsAliExpress,
  kClearUrlsSpotify,
  kClearUrlsTikTok,
  kClearUrlsEmailMarketing,
};

enum class UnwrapRejectReason {
  kNone = 0,
  kInvalidInput,
  kTooLong,
  kUnsupportedScheme,
  kSchemeDowngrade,
  kEmbeddedCredentials,
  kControlCharacters,
  kPrivateOrLoopbackHost,
  kInvalidHost,
  kMaxDepthExceeded,
  kRedirectLoop,
  kMalformedPayload,
};

struct UnwrapResult {
  bool modified = false;
  // Final canonical URL (equals input when modified is false).
  std::string unwrapped_url;
  std::string source_host;
  std::string destination_host;
  int hop_count = 0;
  size_t stripped_param_count = 0;
  bool canonicalized_path = false;
  UnwrapRuleKind primary_rule = UnwrapRuleKind::kNone;
  std::vector<UnwrapRuleKind> applied_rules;
  UnwrapRejectReason reject_reason = UnwrapRejectReason::kNone;
};

// Strictly validates a target URL produced by unwrapping:
//   - Allows only https://, or http:// strictly when `allow_http` is true.
//   - Rejects javascript:, data:, file:, blob:, chrome:, and all non-HTTP(S).
//   - Rejects credentials/userinfo, control characters, backslashes, escaped
//     control bytes, private/loopback/link-local/obfuscated IPs, and local
//     hostnames.
bool ValidateUnwrappedTargetUrl(std::string_view candidate_url,
                                bool allow_http,
                                std::string* normalized_out = nullptr,
                                UnwrapRejectReason* reason_out = nullptr);

// Unwraps tracking redirectors (Outlook SafeLinks, Proofpoint v2/v3, Substack,
// Medium, Google /url), AMP links (/amp/s/, *.cdn.ampproject.org/c/s/, /v/s/,
// /i/s/), and domain-scoped ClearURLs rules (Amazon /dp/<ASIN>, eBay /itm/<id>,
// AliExpress, Spotify, TikTok, HubSpot, Mailchimp) without breaking
// /unsubscribe, OAuth/SAML flows, checkout/payment routes, or non-matching
// domains. Enforces strict recursion depth <= kMaxUnwrapDepth (4) and never
// downgrades https:// to http://.
UnwrapResult UnwrapUrl(std::string_view raw_url);

std::string_view UnwrapRuleKindToString(UnwrapRuleKind kind);
std::string_view UnwrapRejectReasonToString(UnwrapRejectReason reason);

}  // namespace boring::privacy

#endif  // COMPONENTS_BORING_PRIVACY_LINK_UNWRAPPER_H_
