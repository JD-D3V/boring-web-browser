// Copyright 2026 boring. BSD style license.

#include "components/boring/policy/boring_policy_pref_store.h"

#include <algorithm>
#include <atomic>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "base/functional/bind.h"
#include "base/memory/raw_ptr.h"
#include "base/no_destructor.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/sequenced_task_runner.h"
#include "build/build_config.h"

#if BUILDFLAG(IS_WIN)
#include <windows.h>

#include "base/win/registry.h"
#endif

namespace boring::policy {

namespace {

// Lock-free cache for Local State boolean policies observed by the active
// Local State BoringPolicyPrefStore (-1 = unset, 0 = false, 1 = true).
// Trivially destructible (zero exit-time destructors).
std::atomic<int> g_local_state_updates_enabled_policy{-1};
std::atomic<int> g_local_state_web_app_install_apis_policy{-1};

void UpdateLocalStateBooleanCache(const PrefValueMap& prefs_map) {
  auto encode = [&](std::string_view pref_path) -> int {
    const base::Value* val = nullptr;
    if (prefs_map.GetValue(pref_path, &val) && val && val->is_bool()) {
      return val->GetBool() ? 1 : 0;
    }
    return -1;
  };
  const BoringPolicySpec* updates_spec =
      FindBoringPolicyByName(kPolicyNameUpdatesEnabled);
  g_local_state_updates_enabled_policy.store(
      updates_spec ? encode(updates_spec->pref_path) : -1,
      std::memory_order_release);
  const BoringPolicySpec* pwa_spec =
      FindBoringPolicyByName("BoringWebAppInstallApis");
  g_local_state_web_app_install_apis_policy.store(
      pwa_spec ? encode(pwa_spec->pref_path) : -1, std::memory_order_release);
}

#if BUILDFLAG(IS_WIN)
constexpr wchar_t kWindowsPoliciesParentPathWide[] = L"Software\\Policies";

std::vector<RawRegistryDwordEntry> ReadBoringRegistryHive(HKEY root,
                                                          PolicyScope scope) {
  std::vector<RawRegistryDwordEntry> entries;
  base::win::RegKey key;
  if (key.Open(root, kBoringPolicyRegistryPathWide, KEY_QUERY_VALUE) !=
      ERROR_SUCCESS) {
    return entries;
  }

  for (const BoringPolicySpec& spec : GetBoringPolicySpecs()) {
    if (spec.scope != scope) {
      continue;
    }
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

std::vector<ResolvedPolicyValue> ReadPlatformBoringPolicies(PolicyScope scope) {
#if BUILDFLAG(IS_WIN)
  const std::vector<RawRegistryDwordEntry> hklm =
      ReadBoringRegistryHive(HKEY_LOCAL_MACHINE, scope);
  const std::vector<RawRegistryDwordEntry> hkcu =
      ReadBoringRegistryHive(HKEY_CURRENT_USER, scope);
  return MergeMachineAndUserPolicies(hklm, hkcu);
#else
  (void)scope;
  return {};
#endif
}

}  // namespace

#if BUILDFLAG(IS_WIN)
// Process-wide Windows registry watcher hub shared across kLocalState and
// kProfile BoringPolicyPrefStore instances so only one HKLM and one HKCU
// RegNotifyChangeKeyValue watcher exist on Software\Policies instead of one
// pair per PrefStore.
class RegistryWatcherHub {
 public:
  static RegistryWatcherHub* GetInstance() {
    static base::NoDestructor<RegistryWatcherHub> hub;
    return hub.get();
  }

  RegistryWatcherHub() = default;
  RegistryWatcherHub(const RegistryWatcherHub&) = delete;
  RegistryWatcherHub& operator=(const RegistryWatcherHub&) = delete;

  void Register(BoringPolicyPrefStore* store,
                base::WeakPtr<BoringPolicyPrefStore> weak_store) {
    if (!store || !weak_store) {
      return;
    }
    subscribers_.push_back({store, std::move(weak_store)});
    EnsureWatchingHive(/*is_machine=*/true);
    EnsureWatchingHive(/*is_machine=*/false);
  }

  void Unregister(BoringPolicyPrefStore* store) {
    std::erase_if(subscribers_, [store](const Subscriber& entry) {
      return entry.raw == store || !entry.weak;
    });
    if (subscribers_.empty()) {
      StopWatching();
    }
  }

  void EnsureWatchingHive(bool is_machine) {
    std::unique_ptr<base::win::RegKey>& slot =
        is_machine ? hklm_watch_key_ : hkcu_watch_key_;
    if (slot && slot->Valid()) {
      return;
    }
    slot.reset();

    if (!base::SequencedTaskRunner::HasCurrentDefault()) {
      return;
    }

    const HKEY root = is_machine ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER;
    auto key = std::make_unique<base::win::RegKey>();
    LONG status = key->Open(root, kBoringPolicyRegistryPathWide,
                            KEY_NOTIFY | KEY_QUERY_VALUE);
    if (status != ERROR_SUCCESS) {
      // Watch Software\Policies (subtree notification) when BoringBrowser does
      // not exist yet so a later gpupdate /force creating BoringBrowser still
      // triggers a live refresh without polling.
      status = key->Open(root, kWindowsPoliciesParentPathWide, KEY_NOTIFY);
    }
    if (status != ERROR_SUCCESS) {
      return;
    }

    if (key->StartWatching(
            base::BindOnce(&RegistryWatcherHub::OnHiveChanged,
                           weak_ptr_factory_.GetWeakPtr(), is_machine))) {
      slot = std::move(key);
    }
  }

  size_t subscriber_count() const { return subscribers_.size(); }

  size_t active_handle_count() const {
    return static_cast<size_t>(hklm_watch_key_ && hklm_watch_key_->Valid()) +
           static_cast<size_t>(hkcu_watch_key_ && hkcu_watch_key_->Valid());
  }

 private:
  struct Subscriber {
    raw_ptr<BoringPolicyPrefStore> raw;
    base::WeakPtr<BoringPolicyPrefStore> weak;
  };

  void StopWatching() {
    weak_ptr_factory_.InvalidateWeakPtrs();
    hklm_watch_key_.reset();
    hkcu_watch_key_.reset();
  }

  void OnHiveChanged(bool is_machine) {
    // Re-arm once for the entire process before refreshing subscribers so a
    // registry write arriving during refresh is never lost.
    std::unique_ptr<base::win::RegKey>& slot =
        is_machine ? hklm_watch_key_ : hkcu_watch_key_;
    slot.reset();
    if (!subscribers_.empty()) {
      EnsureWatchingHive(is_machine);
    }

    std::vector<scoped_refptr<BoringPolicyPrefStore>> snapshot;
    snapshot.reserve(subscribers_.size());
    for (const Subscriber& entry : subscribers_) {
      if (entry.weak) {
        snapshot.emplace_back(entry.weak.get());
      }
    }
    for (const scoped_refptr<BoringPolicyPrefStore>& store : snapshot) {
      store->OnRegistryKeyChanged(is_machine);
    }
  }

  std::vector<Subscriber> subscribers_;
  std::unique_ptr<base::win::RegKey> hklm_watch_key_;
  std::unique_ptr<base::win::RegKey> hkcu_watch_key_;
  base::WeakPtrFactory<RegistryWatcherHub> weak_ptr_factory_{this};
};
#endif  // BUILDFLAG(IS_WIN)

BoringPolicyPrefStore::BoringPolicyPrefStore(
    scoped_refptr<PrefStore> underlying_managed_prefs,
    PolicyScope scope)
    : scope_(scope),
      underlying_managed_prefs_(std::move(underlying_managed_prefs)) {
  ApplyResolvedPolicies(ReadPlatformBoringPolicies(scope_),
                        /*notify_observers=*/false);
  if (underlying_managed_prefs_) {
    underlying_observation_.Observe(underlying_managed_prefs_.get());
  }
#if BUILDFLAG(IS_WIN)
  StartRegistryWatchers();
#endif
}

// static
scoped_refptr<BoringPolicyPrefStore> BoringPolicyPrefStore::CreateForTesting(
    scoped_refptr<PrefStore> underlying_managed_prefs,
    std::vector<ResolvedPolicyValue> resolved_policies,
    PolicyScope scope) {
  return base::WrapRefCounted(new BoringPolicyPrefStore(
      std::move(underlying_managed_prefs), std::move(resolved_policies), scope,
      ForTestingTag{}));
}

BoringPolicyPrefStore::BoringPolicyPrefStore(
    scoped_refptr<PrefStore> underlying_managed_prefs,
    std::vector<ResolvedPolicyValue> resolved_policies,
    PolicyScope scope,
    ForTestingTag)
    : scope_(scope),
      underlying_managed_prefs_(std::move(underlying_managed_prefs)) {
  ApplyResolvedPolicies(resolved_policies, /*notify_observers=*/false);
  if (underlying_managed_prefs_) {
    underlying_observation_.Observe(underlying_managed_prefs_.get());
  }
}

BoringPolicyPrefStore::~BoringPolicyPrefStore() {
#if BUILDFLAG(IS_WIN)
  weak_ptr_factory_.InvalidateWeakPtrs();
  if (registered_with_watcher_hub_) {
    registered_with_watcher_hub_ = false;
    RegistryWatcherHub::GetInstance()->Unregister(this);
  }
#endif
}

void BoringPolicyPrefStore::RefreshFromPlatform() {
  ApplyResolvedPolicies(ReadPlatformBoringPolicies(scope_),
                        /*notify_observers=*/true);
}

void BoringPolicyPrefStore::ApplyResolvedPoliciesForTesting(
    const std::vector<ResolvedPolicyValue>& resolved_policies) {
  ApplyResolvedPolicies(resolved_policies, /*notify_observers=*/true);
}

void BoringPolicyPrefStore::ApplyResolvedPolicies(
    const std::vector<ResolvedPolicyValue>& resolved_policies,
    bool notify_observers) {
  PrefValueMap next_prefs;
  for (const ResolvedPolicyValue& policy : resolved_policies) {
    if (policy.scope != scope_) {
      continue;
    }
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
  if (scope_ == PolicyScope::kLocalState) {
    UpdateLocalStateBooleanCache(boring_prefs_);
  }

  if (notify_observers) {
    for (const std::string& key : changed_keys) {
      for (PrefStore::Observer& observer : observers_) {
        observer.OnPrefValueChanged(key);
      }
    }
  }
}

#if BUILDFLAG(IS_WIN)
void BoringPolicyPrefStore::StartRegistryWatchers() {
  if (!base::SequencedTaskRunner::HasCurrentDefault() ||
      registered_with_watcher_hub_) {
    return;
  }
  registered_with_watcher_hub_ = true;
  RegistryWatcherHub::GetInstance()->Register(this,
                                              weak_ptr_factory_.GetWeakPtr());
}

void BoringPolicyPrefStore::WatchRegistryHive(bool is_machine) {
  if (!base::SequencedTaskRunner::HasCurrentDefault()) {
    return;
  }
  RegistryWatcherHub::GetInstance()->EnsureWatchingHive(is_machine);
}

void BoringPolicyPrefStore::OnRegistryKeyChanged(bool is_machine) {
  scoped_refptr<BoringPolicyPrefStore> keep_alive(this);
  // Ensure the shared process-wide watcher hub is re-armed before reading so a
  // policy write arriving during RefreshFromPlatform() signals the next watch
  // event instead of being lost.
  WatchRegistryHive(is_machine);
  RefreshFromPlatform();
}
#endif  // BUILDFLAG(IS_WIN)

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

// static
std::optional<bool> BoringPolicyPrefStore::ReadPlatformBooleanPolicy(
    std::string_view policy_name) {
  const BoringPolicySpec* spec = FindBoringPolicyByName(policy_name);
  if (!spec || spec->type != PolicyValueType::kBoolean) {
    return std::nullopt;
  }
  const std::vector<ResolvedPolicyValue> resolved =
      ReadPlatformBoringPolicies(spec->scope);
  for (const ResolvedPolicyValue& entry : resolved) {
    if (entry.policy_name == policy_name) {
      return entry.bool_value;
    }
  }
  return std::nullopt;
}

// static
std::optional<bool> BoringPolicyPrefStore::GetActiveLocalStateBooleanPolicy(
    std::string_view policy_name) {
  int raw = -1;
  if (policy_name == kPolicyNameUpdatesEnabled) {
    raw = g_local_state_updates_enabled_policy.load(std::memory_order_acquire);
  } else if (policy_name == "BoringWebAppInstallApis") {
    raw = g_local_state_web_app_install_apis_policy.load(
        std::memory_order_acquire);
  } else {
    return std::nullopt;
  }
  if (raw == 0) {
    return false;
  }
  if (raw == 1) {
    return true;
  }
  return std::nullopt;
}

// static
void BoringPolicyPrefStore::ResetActiveLocalStatePolicyCacheForTesting() {
  g_local_state_updates_enabled_policy.store(-1, std::memory_order_release);
  g_local_state_web_app_install_apis_policy.store(-1,
                                                  std::memory_order_release);
}

// static
size_t BoringPolicyPrefStore::ActiveRegistryWatcherHubSubscriberCountForTesting() {
#if BUILDFLAG(IS_WIN)
  return RegistryWatcherHub::GetInstance()->subscriber_count();
#else
  return 0;
#endif
}

// static
size_t BoringPolicyPrefStore::ActiveRegistryWatcherHandleCountForTesting() {
#if BUILDFLAG(IS_WIN)
  return RegistryWatcherHub::GetInstance()->active_handle_count();
#else
  return 0;
#endif
}

}  // namespace boring::policy
