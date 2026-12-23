// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_PRIVACY_DOH_PROVIDERS_H_
#define COMPONENTS_BORING_PRIVACY_DOH_PROVIDERS_H_

#include <cstddef>
#include <span>
#include <string>
#include <string_view>

namespace boring {

// Hard cap on custom DoH URI template length to bound validation and prefs.
inline constexpr size_t kMaxDohTemplateLength = 512;

inline constexpr char kDohProviderIdQuad9[] = "quad9";
inline constexpr char kDohProviderIdCloudflare[] = "cloudflare";
inline constexpr char kDohProviderIdMullvad[] = "mullvad";
inline constexpr char kDohProviderIdCustom[] = "custom";

struct DohProviderPreset {
  std::string_view id;
  std::string_view label;
  std::string_view host;
  std::string_view uri_template;
  bool filters_threats = false;
  bool is_default = false;
  std::string_view description;
};

enum class DohTemplateError {
  kOk = 0,
  kEmptyOrTooLong,
  kInvalidCharacters,
  kInsecureScheme,
  kInvalidScheme,
  kEmbeddedCredentials,
  kInvalidHost,
  kPrivateOrLoopbackHost,
  kInvalidPort,
  kMissingPath,
  kPathTraversal,
  kInvalidTemplateSyntax,
};

struct DohTemplateValidationResult {
  bool valid = false;
  DohTemplateError error = DohTemplateError::kInvalidScheme;
  std::string normalized_template;
  std::string host;
  std::string detail;
};

// Returns Boring Browser's built-in DoH provider presets (Quad9 Filtered
// default, Cloudflare, Mullvad). Pure C++20, zero network activity.
std::span<const DohProviderPreset> GetDohProviderPresets();

// Returns Boring Browser's default Secure DNS preset (Quad9 Filtered).
const DohProviderPreset& DefaultDohProvider();

// Looks up a built-in DoH provider preset by case-insensitive ID ("quad9",
// "cloudflare", "mullvad"). Returns nullptr for "custom" or unknown IDs.
const DohProviderPreset* LookupDohProviderById(std::string_view id);

// Identifies which built-in preset matches `doh_templates` (accepting optional
// `{?dns}` suffix and `:443`), returning "quad9", "cloudflare", "mullvad",
// "custom" for any other non-empty or multi-server template, or "" when empty.
std::string IdentifyDohProviderFromTemplate(std::string_view doh_templates);

// Strictly validates a single HTTPS RFC 6570 DNS-over-HTTPS URI template
// (e.g. NextDNS or custom resolver). Rejects http://, embedded credentials,
// whitespace/control chars, private/loopback/link-local IPs and local host
// suffixes, oversized strings, path traversal, and malformed template syntax.
DohTemplateValidationResult ValidateCustomDohTemplate(
    std::string_view raw_template);

const char* DohTemplateErrorToString(DohTemplateError error);

}  // namespace boring

#endif  // COMPONENTS_BORING_PRIVACY_DOH_PROVIDERS_H_
