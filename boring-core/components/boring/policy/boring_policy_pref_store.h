// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_POLICY_BORING_POLICY_PREF_STORE_H_
#define COMPONENTS_BORING_POLICY_BORING_POLICY_PREF_STORE_H_

#include <string_view>
#include <vector>

#include "base/memory/scoped_refptr.h"
#include "base/observer_list.h"
#include "base/scoped_observation.h"
#include "base/values.h"
#include "components/boring/policy/policy_mapping.h"
#include "components/prefs/pref_store.h"
#include "components/prefs/pref_value_map.h"

namespace boring::policy {

// Managed PrefStore that enforces Windows Group Policy values stored under
// HKLM\SOFTWARE\Policies\BoringBrowser > HKCU\SOFTWARE\Policies\BoringBrowser
// and overlays them cleanly atop Chromium's ConfigurationPolicyPrefStore.
//
// Plugged into PrefServiceFactory::set_managed_prefs() inside
// chrome/browser/prefs/chrome_pref_service_factory.cc (PrepareFactory) so
// PrefService::Preference::IsManaged() returns true for every GPO-locked Boring
// preference across both Local State and Profile pref services.
class BoringPolicyPrefStore : public PrefStore, public PrefStore::Observer {
 public:
  // Production constructor: reads Windows registry GPO keys (HKLM > HKCU)
  // immediately and wraps |underlying_managed_prefs| (may be null in tests).
  explicit BoringPolicyPrefStore(
      scoped_refptr<PrefStore> underlying_managed_prefs);

  // Test constructor: uses explicit |resolved_policies| without touching the
  // Windows registry.
  static scoped_refptr<BoringPolicyPrefStore> CreateForTesting(
      scoped_refptr<PrefStore> underlying_managed_prefs,
      std::vector<ResolvedPolicyValue> resolved_policies);

  BoringPolicyPrefStore(const BoringPolicyPrefStore&) = delete;
  BoringPolicyPrefStore& operator=(const BoringPolicyPrefStore&) = delete;

  // Re-reads Windows BoringBrowser registry policies and notifies observers of
  // any changed managed preference keys.
  void RefreshFromPlatform();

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

 private:
  struct ForTestingTag {};

  BoringPolicyPrefStore(scoped_refptr<PrefStore> underlying_managed_prefs,
                        std::vector<ResolvedPolicyValue> resolved_policies,
                        ForTestingTag);
  ~BoringPolicyPrefStore() override;

  void ApplyResolvedPolicies(
      const std::vector<ResolvedPolicyValue>& resolved_policies,
      bool notify_observers);

  scoped_refptr<PrefStore> underlying_managed_prefs_;
  base::ScopedObservation<PrefStore, PrefStore::Observer>
      underlying_observation_{this};
  PrefValueMap boring_prefs_;
  base::ObserverList<PrefStore::Observer, true> observers_;
};

}  // namespace boring::policy

#endif  // COMPONENTS_BORING_POLICY_BORING_POLICY_PREF_STORE_H_
