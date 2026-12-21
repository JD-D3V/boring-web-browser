// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_GUARDS_QR_URL_GUARD_H_
#define COMPONENTS_BORING_GUARDS_QR_URL_GUARD_H_

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace boring {
namespace guards {

// Pure standard C++ destination risk analyzer for QR-code payloads and
// untrusted links. Flags:
//   - dangerous schemes (javascript:, data:, blob:, file:, vbscript:)
//   - credentials or spoofed domains before '@' in the URL authority
//   - raw IPv4/IPv6 hosts (including decimal/hex/octal IPv4 obfuscation)
//   - cross-site open-redirect chains (and nested dangerous targets)
//   - punycode / IDN confusable and mixed-script hostnames
//   - known URL / QR shorteners that require previewing before opening
//
// Plain standard C++ on purpose: tools/tests/test_notification_and_qr_guards.py
// compiles this file by itself without a Chromium build tree.

enum class DestinationRiskLevel {
  kSafe,
  kCaution,
  kDanger,
};

enum class DestinationRiskFlag : uint32_t {
  kNone = 0,
  kDangerousScheme = 1u << 0,
  kCredentialInUrl = 1u << 1,
  kRawIpHost = 1u << 2,
  kOpenRedirectChain = 1u << 3,
  kPunycodeOrIdnSpoof = 1u << 4,
  kUrlShortener = 1u << 5,
};

struct DestinationRiskReport {
  DestinationRiskLevel level = DestinationRiskLevel::kSafe;
  uint32_t flags = 0;
  std::string scheme;
  std::string host;
  std::string embedded_target;
  bool needs_preview = false;
  std::vector<std::string> reasons;
  std::string summary;
};

inline bool HasRiskFlag(const DestinationRiskReport& report,
                        DestinationRiskFlag flag) {
  return (report.flags & static_cast<uint32_t>(flag)) != 0;
}

// Analyzes a URL destination and returns its risk level, flags, and
// plain-language explanation strings.
DestinationRiskReport AnalyzeDestinationUrl(std::string_view raw_url);

// Analyzes a raw QR-code payload string (handles surrounding whitespace and
// non-URL QR payloads cleanly).
DestinationRiskReport AnalyzeQrPayload(std::string_view payload);

}  // namespace guards
}  // namespace boring

#endif  // COMPONENTS_BORING_GUARDS_QR_URL_GUARD_H_
