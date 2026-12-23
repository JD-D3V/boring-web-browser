// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_POLICY_POLICY_MAPPING_H_
#define COMPONENTS_BORING_POLICY_POLICY_MAPPING_H_

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace boring::policy {

// Registry subkeys enforced by Boring Browser on Windows.
// Category 1 (Chromium-native policies) uses Chromium's native PolicyLoaderWin
// path. Category 2 (Boring-specific policies) uses BoringBrowser so custom keys
// are never silently dropped by Chromium's compiled chrome_schema filter.
inline constexpr char kChromiumPolicyRegistryPath[] =
    "Software\\Policies\\Chromium";
inline constexpr char kBoringPolicyRegistryPath[] =
    "Software\\Policies\\BoringBrowser";
inline constexpr wchar_t kBoringPolicyRegistryPathWide[] =
    L"Software\\Policies\\BoringBrowser";

enum class PolicyValueType {
  kBoolean = 0,
  kInteger = 1,
};

enum class PolicyScope {
  kProfile = 0,
  kLocalState = 1,
};

struct BoringPolicySpec {
  std::string_view policy_name;
  std::string_view pref_path;
  PolicyValueType type;
  PolicyScope scope;
  int32_t min_value;
  int32_t max_value;
};

struct RawRegistryDwordEntry {
  std::string policy_name;
  uint32_t raw_dword = 0;
  bool is_dword = true;
};

struct ResolvedPolicyValue {
  std::string policy_name;
  std::string pref_path;
  PolicyValueType type = PolicyValueType::kBoolean;
  PolicyScope scope = PolicyScope::kProfile;
  bool bool_value = false;
  int32_t int_value = 0;
  bool from_machine = false;
};

// Authoritative registry policy names referenced by runtime policy enforcers.
inline constexpr std::string_view kPolicyNameContainerProxyAllowed =
    "BoringContainerProxyAllowed";
inline constexpr std::string_view kPolicyNameUpdatesEnabled =
    "BoringUpdatesEnabled";

// Returns the authoritative 1:1 table of Boring-specific GPO policies.
// Must match packaging/enterprise/boring-browser.admx (verified by
// boring-core/tools/validate_admx.py).
std::span<const BoringPolicySpec> GetBoringPolicySpecs();

const BoringPolicySpec* FindBoringPolicyByName(std::string_view policy_name);
const BoringPolicySpec* FindBoringPolicyByPref(std::string_view pref_path);

// Validates a raw Windows REG_DWORD against |spec|'s type and inclusive range.
// Boolean policies accept strictly 0 or 1; integer policies enforce
// [min_value, max_value]. Out-of-range values return nullopt.
std::optional<ResolvedPolicyValue> ValidatePolicyDword(
    const BoringPolicySpec& spec,
    uint32_t raw_dword,
    bool from_machine);

// Merges raw HKLM (machine) and HKCU (user) registry entries using strict
// HKLM > HKCU precedence, rejecting unknown policy names, non-DWORD entries,
// and out-of-range values. Output is ordered deterministically by
// GetBoringPolicySpecs().
std::vector<ResolvedPolicyValue> MergeMachineAndUserPolicies(
    std::span<const RawRegistryDwordEntry> hklm_entries,
    std::span<const RawRegistryDwordEntry> hkcu_entries);

}  // namespace boring::policy

#endif  // COMPONENTS_BORING_POLICY_POLICY_MAPPING_H_
