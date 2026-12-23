// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_POLICY_BORING_POLICY_PREF_STORE_H_
#define COMPONENTS_BORING_POLICY_BORING_POLICY_PREF_STORE_H_

#include <memory>
#include <optional>
#include <string_view>
#include <vector>

#include "base/memory/scoped_refptr.h"
#include "base/memory/weak_ptr.h"
#include "base/observer_list.h"
#include "base/scoped_observation.h"
#include "base/values.h"
#include "build/build_config.h"
#include "components/boring/policy/policy_mapping.h"
#include "components/prefs/pref_store.h"
#include "components/prefs/pref_value_map.h"

#if BUILDFLAG(IS_WIN)
namespace base::win {
class RegKey;
}  // namespace base::win
#endif

namespace boring::policy {

// Managed PrefStore that enforces Windows Group Policy values stored under
// HKLM\SOFTWARE\Policies\BoringBrowser > HKCU\SOFTWARE\Policies\BoringBrowser
// and overlays them cleanly atop Chromium's ConfigurationPolicyPrefStore.
//
// Plugged into PrefServiceFactory::set_managed_prefs() inside
// chrome/browser/prefs/chrome_pref_service_factory.cc (PrepareFactory /
// CreateLocalState) so PrefService::Preference::IsManaged() returns true for
// every GPO-locked Boring preference, strictly filtered to either Local State
// or Profile scope, and watches registry updates for live gpupdate refreshes.
class BoringPolicyPrefStore : public PrefStore, public PrefStore::Observer {
 public:
  // Production constructor: reads Windows registry GPO keys (HKLM > HKCU)
  // filtered to |scope|, starts non-blocking registry watchers when a default
  // SequencedTaskRunner is bound, and wraps |underlying_managed_prefs|.
  explicit BoringPolicyPrefStore(
      scoped_refptr<PrefStore> underlying_managed_prefs,
      PolicyScope scope = PolicyScope::kProfile);

  // Test constructor: uses explicit |resolved_policies| filtered to |scope|
  // without touching the Windows registry or starting platform watchers.
  static scoped_refptr<BoringPolicyPrefStore> CreateForTesting(
      scoped_refptr<PrefStore> underlying_managed_prefs,
      std::vector<ResolvedPolicyValue> resolved_policies,
      PolicyScope scope = PolicyScope::kProfile);

  BoringPolicyPrefStore(const BoringPolicyPrefStore&) = delete;
  BoringPolicyPrefStore& operator=(const BoringPolicyPrefStore&) = delete;

  PolicyScope scope() const { return scope_; }

  // Re-reads Windows BoringBrowser registry policies for |scope_| and notifies
  // observers of any changed managed preference keys.
  void RefreshFromPlatform();

  // Applies a new set of resolved policies (filtered to |scope_|) and notifies
  // observers of changed keys without touching the platform registry.
  void ApplyResolvedPoliciesForTesting(
      const std::vector<ResolvedPolicyValue>& resolved_policies);

  // PrefStore implementation:
  void AddObserver(PrefStore::Observer* observer) override;
  void RemoveObserver(PrefStore::Observer* observer) override;
  bool HasObservers() const override;
  bool IsInitializationComplete() const override;
  bool GetValue(std::string_view key,
                const base::Value** result) const override;
  base::DictValue GetValues() const override;

  // PrefStore::Observer implementation (forwards underlying Chromium policy
  // updates that are not shadowed by a Boring policy):
  void OnPrefValueChanged(std::string_view key) override;
  void OnInitializationCompleted(bool succeeded) override;

  // Reads a single Boring-specific boolean GPO directly from HKLM > HKCU
  // Software\Policies\BoringBrowser. Returns std::nullopt when Not Configured
  // or on non-Windows platforms.
  static std::optional<bool> ReadPlatformBooleanPolicy(
      std::string_view policy_name);

  // Returns the latest managed boolean policy observed by the active Local
  // State BoringPolicyPrefStore for |policy_name| (such as
  // kPolicyNameUpdatesEnabled), or std::nullopt if Not Configured or no Local
  // State store has been initialized yet. Lock-free and UI-thread safe.
  static std::optional<bool> GetActiveLocalStateBooleanPolicy(
      std::string_view policy_name);

  // Resets the lock-free Local State policy cache (for unit tests).
  static void ResetActiveLocalStatePolicyCacheForTesting();

  // Diagnostics for the process-wide Windows registry watcher hub shared
  // across kLocalState and kProfile BoringPolicyPrefStore instances.
  static size_t ActiveRegistryWatcherHubSubscriberCountForTesting();
  static size_t ActiveRegistryWatcherHandleCountForTesting();

 private:
  struct ForTestingTag {};

  BoringPolicyPrefStore(scoped_refptr<PrefStore> underlying_managed_prefs,
                        std::vector<ResolvedPolicyValue> resolved_policies,
                        PolicyScope scope,
                        ForTestingTag);
  ~BoringPolicyPrefStore() override;

  void ApplyResolvedPolicies(
      const std::vector<ResolvedPolicyValue>& resolved_policies,
      bool notify_observers);

#if BUILDFLAG(IS_WIN)
  friend class RegistryWatcherHub;
  void StartRegistryWatchers();
  void WatchRegistryHive(bool is_machine);
  void OnRegistryKeyChanged(bool is_machine);
#endif

  const PolicyScope scope_;
  scoped_refptr<PrefStore> underlying_managed_prefs_;
  base::ScopedObservation<PrefStore, PrefStore::Observer>
      underlying_observation_{this};
  PrefValueMap boring_prefs_;
  base::ObserverList<PrefStore::Observer, true> observers_;

#if BUILDFLAG(IS_WIN)
  bool registered_with_watcher_hub_ = false;
  base::WeakPtrFactory<BoringPolicyPrefStore> weak_ptr_factory_{this};
#endif
};

}  // namespace boring::policy

#endif  // COMPONENTS_BORING_POLICY_BORING_POLICY_PREF_STORE_H_
