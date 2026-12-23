// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_CONTAINERS_CONTAINER_PROXY_H_
#define COMPONENTS_BORING_CONTAINERS_CONTAINER_PROXY_H_

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace boring::containers {

// Pure C++20 per-container proxy configuration, strict input validation,
// Chromium ProxyRules formatting, and deterministic StoragePartition path
// hash matching.
//
// Security and privacy invariants:
//   - Strictly rejects embedded credentials ('@') and never stores or
//     serializes proxy usernames or passwords.
//   - Strictly rejects PAC / WPAD automatic proxy URLs (".pac", ".dat",
//     "pac+", "auto", "wpad", "file://", "javascript:", "data:").
//   - Strictly rejects control characters, CR/LF, whitespace, semicolons,
//     commas, quotes, backslashes, non-ASCII bytes, invalid IPv4/IPv6/DNS
//     hosts, ports outside 1..65535, and oversized specs or bypass lists.
//   - Matches Chromium 159's StoragePartitionImplMap::GetStoragePartitionPath
//     formula: Storage/ext/boring_container/<UPPER_HEX_12(SHA256(id)[0..6])>
//     across both POSIX '/' and Windows '\' path separators.
//
// Kept free of Chromium headers so offline unit tests and standalone fuzzers
// compile and exercise the exact production code directly.

inline constexpr size_t kMaxProxySpecLength = 512;
inline constexpr size_t kMaxProxyHostLength = 253;
inline constexpr size_t kMaxProxyBypassRules = 64;
inline constexpr size_t kMaxProxyBypassRuleLength = 253;
inline constexpr size_t kContainerPartitionHashHexLength = 12;

enum class ContainerProxyMode {
  kInherit = 0,
  kDirect = 1,
  kFixedServer = 2,
};

enum class ContainerProxyScheme {
  kHttp = 0,
  kHttps = 1,
  kSocks4 = 2,
  kSocks5 = 3,
};

struct ContainerProxyConfig {
  ContainerProxyMode mode = ContainerProxyMode::kInherit;
  ContainerProxyScheme scheme = ContainerProxyScheme::kSocks5;
  // Canonical lowercase ASCII hostname, IPv4 literal, or bracketed IPv6
  // literal ("[::1]") when mode == kFixedServer; empty otherwise.
  std::string host;
  // TCP port in 1..65535 when mode == kFixedServer; 0 otherwise.
  uint16_t port = 0;
  // Optional Chromium proxy bypass rules (hostnames, *.domain, .domain,
  // IP/CIDR, <local>, <-loopback>) when mode == kFixedServer; empty otherwise.
  std::vector<std::string> bypass_rules;

  bool operator==(const ContainerProxyConfig& other) const = default;
};

enum class ProxyValidationError {
  kOk = 0,
  kInvalidMode,
  kInvalidScheme,
  kCredentialsForbidden,
  kPacUrlForbidden,
  kEmptyHost,
  kInvalidHost,
  kHostTooLong,
  kInvalidPort,
  kControlOrForbiddenChar,
  kTooManyBypassRules,
  kInvalidBypassRule,
  kSpecTooLong,
  kMalformedSpec,
};

struct ProxyValidationResult {
  ProxyValidationError error = ProxyValidationError::kOk;
  std::string message;

  bool ok() const { return error == ProxyValidationError::kOk; }
};

struct ProxyParseResult {
  ProxyValidationError error = ProxyValidationError::kOk;
  std::string message;
  ContainerProxyConfig config;

  bool ok() const { return error == ProxyValidationError::kOk; }
};

// Enum string conversions for deterministic JSON persistence and UI.
std::string_view ProxyModeToString(ContainerProxyMode mode);
std::optional<ContainerProxyMode> ProxyModeFromString(std::string_view raw);

std::string_view ProxySchemeToString(ContainerProxyScheme scheme);
std::optional<ContainerProxyScheme> ProxySchemeFromString(std::string_view raw);

// Convenience constructors for clean Inherit and Direct configs.
ContainerProxyConfig MakeInheritProxyConfig();
ContainerProxyConfig MakeDirectProxyConfig();

// Strictly validates |config| without mutating it.
ProxyValidationResult ValidateContainerProxyConfig(
    const ContainerProxyConfig& config);

// Validates and normalizes |config| (lowercasing DNS/IPv6 hosts, bracketing
// bare IPv6 addresses into "[...]", and canonicalizing bypass rules).
ProxyParseResult NormalizeAndValidateContainerProxyConfig(
    const ContainerProxyConfig& config);

// Parses a user-entered proxy spec ("" / "inherit", "direct" / "direct://",
// or "<scheme>://<host>:<port>" with optional comma/semicolon-separated
// |raw_bypass_rules|) into a validated, canonical ContainerProxyConfig.
ProxyParseResult ParseContainerProxySpec(
    std::string_view raw_spec,
    std::string_view raw_bypass_rules = "");

// Formats a valid kFixedServer config into the canonical Chromium
// net::ProxyConfig::ProxyRules::ParseFromString rule string (for example
// "socks5://127.0.0.1:1080", "http://127.0.0.1:8080", "socks5://[::1]:1080").
// Returns empty string for kInherit, kDirect, or invalid configs.
std::string FormatChromiumProxyRules(const ContainerProxyConfig& config);

// Formats validated bypass rules joined by Chromium's ';' delimiter.
// Returns empty string for non-fixed modes, invalid configs, or empty lists.
std::string FormatBypassRules(const ContainerProxyConfig& config);

// Formats |config| back into a user-editable spec string ("", "direct", or
// "<scheme>://<host>:<port>").
std::string FormatContainerProxySpec(const ContainerProxyConfig& config);

// Formats a compact UI badge suffix:
//   - kInherit     -> ""
//   - kDirect      -> "Direct"
//   - kFixedServer -> "SOCKS5 :1080", "SOCKS4 :1080", "HTTP :8080", "HTTPS :8443"
std::string FormatShortBadgeLabel(const ContainerProxyConfig& config);

// Returns a calm plain-language DNS and WebRTC privacy note explaining whether
// domain lookups travel through the proxy (SOCKS5) or may resolve locally
// (HTTP/HTTPS/SOCKS4).
std::string DescribeDnsPrivacyNote(const ContainerProxyConfig& config);

// Computes UPPER_HEX_12(SHA256(container_id)[0..6]), matching Chromium 159's
// content::StoragePartitionImplMap::GetStoragePartitionPath().
// Returns empty string for empty |container_id|.
std::string ComputeContainerPartitionPathHex(std::string_view container_id);

// Extracts the uppercase 12-character hex partition hash from a Chromium
// relative StoragePartition path of the form:
//   Storage/ext/boring_container/<HEX12>
//   Storage\ext\boring_container\<HEX12>
// Returns std::nullopt for default partitions, other domains, traversal paths,
// or malformed hashes.
std::optional<std::string> ExtractContainerHashFromRelativePartitionPath(
    std::string_view relative_path);

}  // namespace boring::containers

#endif  // COMPONENTS_BORING_CONTAINERS_CONTAINER_PROXY_H_
