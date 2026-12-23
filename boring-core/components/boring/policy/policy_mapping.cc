// Copyright 2026 boring. BSD style license.

#include "components/boring/policy/policy_mapping.h"

#include <array>
#include <optional>
#include <unordered_map>

namespace boring::policy {

namespace {

// Authoritative 1:1 Boring-specific enterprise policy table.
// Every policy_name must match a Category 2 <policy> under
// Software\Policies\BoringBrowser in packaging/enterprise/boring-browser.admx,
// and every pref_path must match boring_prefs.h.
inline constexpr std::array<BoringPolicySpec, 15> kBoringPolicySpecs = {{
    {"BoringStopTakeovers", "boring.protection.stop_takeovers",
     PolicyValueType::kBoolean, PolicyScope::kProfile, 0, 1},
    {"BoringWarnScamTricks", "boring.protection.warn_scam_tricks",
     PolicyValueType::kBoolean, PolicyScope::kProfile, 0, 1},
    {"BoringNoScamBypass", "boring.protection.no_scam_bypass",
     PolicyValueType::kBoolean, PolicyScope::kProfile, 0, 1},
    {"BoringListUpdates", "boring.list_updates",
     PolicyValueType::kBoolean, PolicyScope::kProfile, 0, 1},
    {"BoringScriptletHotUpdates", "boring.lists.scriptlet_hot_updates",
     PolicyValueType::kBoolean, PolicyScope::kProfile, 0, 1},
    {"BoringAdblockLevel", "boring.adblock.level",
     PolicyValueType::kInteger, PolicyScope::kProfile, 0, 1},
    {"BoringFingerprintNoise", "boring.fingerprint_noise",
     PolicyValueType::kBoolean, PolicyScope::kProfile, 0, 1},
    {"BoringStripTrackingParams", "boring.strip_tracking_params",
     PolicyValueType::kBoolean, PolicyScope::kProfile, 0, 1},
    {"BoringSkipRedirects", "boring.privacy.skip_redirects",
     PolicyValueType::kBoolean, PolicyScope::kProfile, 0, 1},
    {"BoringBlockCookieBanners", "boring.privacy.block_cookie_banners",
     PolicyValueType::kBoolean, PolicyScope::kProfile, 0, 1},
    {"BoringEphemeralGlobal", "boring.privacy.ephemeral_global",
     PolicyValueType::kBoolean, PolicyScope::kProfile, 0, 1},
    {"BoringWebAppInstallApis", "boring.features.web_app_install_apis",
     PolicyValueType::kBoolean, PolicyScope::kLocalState, 0, 1},
    {"BoringSelfHostSyncAllowed", "boring.sync.self_host_enabled",
     PolicyValueType::kBoolean, PolicyScope::kProfile, 0, 1},
    {"BoringContainerProxyAllowed", "boring.containers.proxy_allowed",
     PolicyValueType::kBoolean, PolicyScope::kProfile, 0, 1},
    {"BoringUpdatesEnabled", "boring.updates.enabled",
     PolicyValueType::kBoolean, PolicyScope::kLocalState, 0, 1},
}};

}  // namespace

std::span<const BoringPolicySpec> GetBoringPolicySpecs() {
  return kBoringPolicySpecs;
}

const BoringPolicySpec* FindBoringPolicyByName(std::string_view policy_name) {
  for (const BoringPolicySpec& spec : kBoringPolicySpecs) {
    if (spec.policy_name == policy_name) {
      return &spec;
    }
  }
  return nullptr;
}

const BoringPolicySpec* FindBoringPolicyByPref(std::string_view pref_path) {
  for (const BoringPolicySpec& spec : kBoringPolicySpecs) {
    if (spec.pref_path == pref_path) {
      return &spec;
    }
  }
  return nullptr;
}

std::optional<ResolvedPolicyValue> ValidatePolicyDword(
    const BoringPolicySpec& spec,
    uint32_t raw_dword,
    bool from_machine) {
  if (spec.type == PolicyValueType::kBoolean) {
    if (raw_dword != 0u && raw_dword != 1u) {
      return std::nullopt;
    }
    ResolvedPolicyValue out;
    out.policy_name = std::string(spec.policy_name);
    out.pref_path = std::string(spec.pref_path);
    out.type = spec.type;
    out.scope = spec.scope;
    out.bool_value = (raw_dword == 1u);
    out.int_value = static_cast<int32_t>(raw_dword);
    out.from_machine = from_machine;
    return out;
  }

  if (spec.type == PolicyValueType::kInteger) {
    if (spec.min_value < 0 || spec.max_value < spec.min_value) {
      return std::nullopt;
    }
    if (raw_dword < static_cast<uint32_t>(spec.min_value) ||
        raw_dword > static_cast<uint32_t>(spec.max_value)) {
      return std::nullopt;
    }
    ResolvedPolicyValue out;
    out.policy_name = std::string(spec.policy_name);
    out.pref_path = std::string(spec.pref_path);
    out.type = spec.type;
    out.scope = spec.scope;
    out.int_value = static_cast<int32_t>(raw_dword);
    out.bool_value = (raw_dword != 0u);
    out.from_machine = from_machine;
    return out;
  }

  return std::nullopt;
}

std::vector<ResolvedPolicyValue> MergeMachineAndUserPolicies(
    std::span<const RawRegistryDwordEntry> hklm_entries,
    std::span<const RawRegistryDwordEntry> hkcu_entries) {
  std::unordered_map<std::string_view, ResolvedPolicyValue> resolved;
  resolved.reserve(kBoringPolicySpecs.size());

  // Apply HKLM (machine-level) policies first so machine GPO always wins.
  for (const RawRegistryDwordEntry& entry : hklm_entries) {
    if (!entry.is_dword) {
      continue;
    }
    const BoringPolicySpec* spec = FindBoringPolicyByName(entry.policy_name);
    if (!spec) {
      continue;
    }
    std::optional<ResolvedPolicyValue> val =
        ValidatePolicyDword(*spec, entry.raw_dword, /*from_machine=*/true);
    if (val.has_value()) {
      resolved[spec->policy_name] = std::move(*val);
    }
  }

  // Apply HKCU (user-level) policies only when not already enforced by HKLM.
  for (const RawRegistryDwordEntry& entry : hkcu_entries) {
    if (!entry.is_dword) {
      continue;
    }
    const BoringPolicySpec* spec = FindBoringPolicyByName(entry.policy_name);
    if (!spec || resolved.find(spec->policy_name) != resolved.end()) {
      continue;
    }
    std::optional<ResolvedPolicyValue> val =
        ValidatePolicyDword(*spec, entry.raw_dword, /*from_machine=*/false);
    if (val.has_value()) {
      resolved[spec->policy_name] = std::move(*val);
    }
  }

  std::vector<ResolvedPolicyValue> ordered;
  ordered.reserve(resolved.size());
  for (const BoringPolicySpec& spec : kBoringPolicySpecs) {
    auto it = resolved.find(spec.policy_name);
    if (it != resolved.end()) {
      ordered.push_back(std::move(it->second));
    }
  }
  return ordered;
}

}  // namespace boring::policy
