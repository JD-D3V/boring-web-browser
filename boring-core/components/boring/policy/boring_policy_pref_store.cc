// Copyright 2026 boring. BSD style license.

#include "components/boring/policy/boring_policy_pref_store.h"

#include <string>
#include <utility>
#include <vector>

#include "base/strings/utf_string_conversions.h"
#include "build/build_config.h"

#if BUILDFLAG(IS_WIN)
#include <windows.h>

#include "base/win/registry.h"
#endif

namespace boring::policy {

namespace {

#if BUILDFLAG(IS_WIN)
std::vector<RawRegistryDwordEntry> ReadBoringRegistryHive(HKEY root) {
  std::vector<RawRegistryDwordEntry> entries;
  base::win::RegKey key;
  if (key.Open(root, kBoringPolicyRegistryPathWide, KEY_QUERY_VALUE) !=
      ERROR_SUCCESS) {
    return entries;
  }

  for (const BoringPolicySpec& spec : GetBoringPolicySpecs()) {
    const std::wstring wide_name = base::UTF8ToWide(spec.policy_name);
    DWORD value = 0;
    // ReadValueDW succeeds strictly for REG_DWORD values and automatically
    // rejects REG_SZ, REG_BINARY, REG_QWORD, and missing entries.
    if (key.ReadValueDW(wide_name.c_str(), &value) == ERROR_SUCCESS) {
      RawRegistryDwordEntry entry;
      entry.policy_name = std::string(spec.policy_name);
      entry.raw_dword = static_cast<uint32_t>(value);
      entry.is_dword = true;
      entries.push_back(std::move(entry));
    }
  }
  return entries;
}
#endif  // BUILDFLAG(IS_WIN)

std::vector<ResolvedPolicyValue> ReadPlatformBoringPolicies() {
#if BUILDFLAG(IS_WIN)
  const std::vector<RawRegistryDwordEntry> hklm =
      ReadBoringRegistryHive(HKEY_LOCAL_MACHINE);
  const std::vector<RawRegistryDwordEntry> hkcu =
      ReadBoringRegistryHive(HKEY_CURRENT_USER);
  return MergeMachineAndUserPolicies(hklm, hkcu);
#else
  return {};
#endif
}

}  // namespace

BoringPolicyPrefStore::BoringPolicyPrefStore(
    scoped_refptr<PrefStore> underlying_managed_prefs)
    : underlying_managed_prefs_(std::move(underlying_managed_prefs)) {
  ApplyResolvedPolicies(ReadPlatformBoringPolicies(),
                        /*notify_observers=*/false);
  if (underlying_managed_prefs_) {
    underlying_observation_.Observe(underlying_managed_prefs_.get());
  }
}

// static
scoped_refptr<BoringPolicyPrefStore> BoringPolicyPrefStore::CreateForTesting(
    scoped_refptr<PrefStore> underlying_managed_prefs,
    std::vector<ResolvedPolicyValue> resolved_policies) {
  return base::WrapRefCounted(new BoringPolicyPrefStore(
      std::move(underlying_managed_prefs), std::move(resolved_policies),
      ForTestingTag{}));
}

BoringPolicyPrefStore::BoringPolicyPrefStore(
    scoped_refptr<PrefStore> underlying_managed_prefs,
    std::vector<ResolvedPolicyValue> resolved_policies,
    ForTestingTag)
    : underlying_managed_prefs_(std::move(underlying_managed_prefs)) {
  ApplyResolvedPolicies(resolved_policies, /*notify_observers=*/false);
  if (underlying_managed_prefs_) {
    underlying_observation_.Observe(underlying_managed_prefs_.get());
  }
}

BoringPolicyPrefStore::~BoringPolicyPrefStore() = default;

void BoringPolicyPrefStore::RefreshFromPlatform() {
  ApplyResolvedPolicies(ReadPlatformBoringPolicies(),
                        /*notify_observers=*/true);
}

void BoringPolicyPrefStore::ApplyResolvedPolicies(
    const std::vector<ResolvedPolicyValue>& resolved_policies,
    bool notify_observers) {
  PrefValueMap next_prefs;
  for (const ResolvedPolicyValue& policy : resolved_policies) {
    if (policy.type == PolicyValueType::kBoolean) {
      next_prefs.SetBoolean(policy.pref_path, policy.bool_value);
    } else if (policy.type == PolicyValueType::kInteger) {
      next_prefs.SetInteger(policy.pref_path, policy.int_value);
    }
  }

  std::vector<std::string> changed_keys;
  if (notify_observers) {
    next_prefs.GetDifferingKeys(&boring_prefs_, &changed_keys);
  }
  boring_prefs_.Swap(&next_prefs);

  if (notify_observers) {
    for (const std::string& key : changed_keys) {
      for (PrefStore::Observer& observer : observers_) {
        observer.OnPrefValueChanged(key);
      }
    }
  }
}

void BoringPolicyPrefStore::AddObserver(PrefStore::Observer* observer) {
  observers_.AddObserver(observer);
}

void BoringPolicyPrefStore::RemoveObserver(PrefStore::Observer* observer) {
  observers_.RemoveObserver(observer);
}

bool BoringPolicyPrefStore::HasObservers() const {
  return !observers_.empty();
}

bool BoringPolicyPrefStore::IsInitializationComplete() const {
  return !underlying_managed_prefs_ ||
         underlying_managed_prefs_->IsInitializationComplete();
}

bool BoringPolicyPrefStore::GetValue(std::string_view key,
                                     const base::Value** result) const {
  if (boring_prefs_.GetValue(key, result)) {
    return true;
  }
  if (underlying_managed_prefs_) {
    return underlying_managed_prefs_->GetValue(key, result);
  }
  return false;
}

base::DictValue BoringPolicyPrefStore::GetValues() const {
  base::DictValue merged = underlying_managed_prefs_
                               ? underlying_managed_prefs_->GetValues()
                               : base::DictValue();
  merged.Merge(boring_prefs_.AsDict());
  return merged;
}

void BoringPolicyPrefStore::OnPrefValueChanged(std::string_view key) {
  // BoringBrowser GPO policies live under boring.* and take precedence over any
  // identically-named key if one ever existed in the underlying store.
  if (boring_prefs_.GetValue(key, nullptr)) {
    return;
  }
  for (PrefStore::Observer& observer : observers_) {
    observer.OnPrefValueChanged(key);
  }
}

void BoringPolicyPrefStore::OnInitializationCompleted(bool succeeded) {
  for (PrefStore::Observer& observer : observers_) {
    observer.OnInitializationCompleted(succeeded);
  }
}

}  // namespace boring::policy
