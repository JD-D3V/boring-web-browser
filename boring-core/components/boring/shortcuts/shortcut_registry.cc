// Copyright 2026 boring. BSD style license.

#include "components/boring/shortcuts/shortcut_registry.h"

#include <algorithm>
#include <array>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if __has_include("base/task/thread_pool.h")
#define BORING_SHORTCUTS_HAS_THREAD_POOL 1
#include "base/functional/bind.h"
#include "base/location.h"
#include "base/task/sequenced_task_runner.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "base/task/thread_pool/thread_pool_instance.h"
#else
#define BORING_SHORTCUTS_HAS_THREAD_POOL 0
#endif

#if __has_include("base/scoped_observation.h") && __has_include("ui/views/view.h") && \
    __has_include("ui/views/view_observer.h") &&                                      \
    __has_include("ui/views/widget/widget.h") &&                                      \
    __has_include("ui/views/widget/widget_observer.h")
#define BORING_SHORTCUTS_HAS_VIEWS_LIFETIME 1
#include "base/scoped_observation.h"
#include "ui/views/view.h"
#include "ui/views/view_observer.h"
#include "ui/views/widget/widget.h"
#include "ui/views/widget/widget_observer.h"
#else
#define BORING_SHORTCUTS_HAS_VIEWS_LIFETIME 0
#endif

#include "ui/base/accelerators/accelerator_manager.h"
#include "ui/events/event_constants.h"
#include "ui/events/keycodes/keyboard_codes.h"
#include "ui/views/focus/focus_manager.h"

namespace boring {

namespace {

struct KeyCodeEntry {
  const char* canonical;
  ui::KeyboardCode keycode;
};

constexpr std::array<KeyCodeEntry, 74> kCanonicalKeyToVKey = {{
    {"A", ui::VKEY_A},
    {"B", ui::VKEY_B},
    {"C", ui::VKEY_C},
    {"D", ui::VKEY_D},
    {"E", ui::VKEY_E},
    {"F", ui::VKEY_F},
    {"G", ui::VKEY_G},
    {"H", ui::VKEY_H},
    {"I", ui::VKEY_I},
    {"J", ui::VKEY_J},
    {"K", ui::VKEY_K},
    {"L", ui::VKEY_L},
    {"M", ui::VKEY_M},
    {"N", ui::VKEY_N},
    {"O", ui::VKEY_O},
    {"P", ui::VKEY_P},
    {"Q", ui::VKEY_Q},
    {"R", ui::VKEY_R},
    {"S", ui::VKEY_S},
    {"T", ui::VKEY_T},
    {"U", ui::VKEY_U},
    {"V", ui::VKEY_V},
    {"W", ui::VKEY_W},
    {"X", ui::VKEY_X},
    {"Y", ui::VKEY_Y},
    {"Z", ui::VKEY_Z},
    {"0", ui::VKEY_0},
    {"1", ui::VKEY_1},
    {"2", ui::VKEY_2},
    {"3", ui::VKEY_3},
    {"4", ui::VKEY_4},
    {"5", ui::VKEY_5},
    {"6", ui::VKEY_6},
    {"7", ui::VKEY_7},
    {"8", ui::VKEY_8},
    {"9", ui::VKEY_9},
    {"F1", ui::VKEY_F1},
    {"F2", ui::VKEY_F2},
    {"F3", ui::VKEY_F3},
    {"F4", ui::VKEY_F4},
    {"F5", ui::VKEY_F5},
    {"F6", ui::VKEY_F6},
    {"F7", ui::VKEY_F7},
    {"F8", ui::VKEY_F8},
    {"F9", ui::VKEY_F9},
    {"F10", ui::VKEY_F10},
    {"F11", ui::VKEY_F11},
    {"F12", ui::VKEY_F12},
    {"LEFT", ui::VKEY_LEFT},
    {"RIGHT", ui::VKEY_RIGHT},
    {"UP", ui::VKEY_UP},
    {"DOWN", ui::VKEY_DOWN},
    {"HOME", ui::VKEY_HOME},
    {"END", ui::VKEY_END},
    {"PAGEUP", ui::VKEY_PRIOR},
    {"PAGEDOWN", ui::VKEY_NEXT},
    {"INSERT", ui::VKEY_INSERT},
    {"DELETE", ui::VKEY_DELETE},
    {"TAB", ui::VKEY_TAB},
    {"SPACE", ui::VKEY_SPACE},
    {"ENTER", ui::VKEY_RETURN},
    {"BACKSPACE", ui::VKEY_BACK},
    {"ESCAPE", ui::VKEY_ESCAPE},
    {"MINUS", ui::VKEY_OEM_MINUS},
    {"EQUAL", ui::VKEY_OEM_PLUS},
    {"BRACKETLEFT", ui::VKEY_OEM_4},
    {"BRACKETRIGHT", ui::VKEY_OEM_6},
    {"SEMICOLON", ui::VKEY_OEM_1},
    {"QUOTE", ui::VKEY_OEM_7},
    {"COMMA", ui::VKEY_OEM_COMMA},
    {"PERIOD", ui::VKEY_OEM_PERIOD},
    {"SLASH", ui::VKEY_OEM_2},
    {"BACKSLASH", ui::VKEY_OEM_5},
    {"BACKQUOTE", ui::VKEY_OEM_3},
}};

ui::KeyboardCode KeyNameToKeyboardCode(std::string_view canonical) {
  for (const auto& entry : kCanonicalKeyToVKey) {
    if (canonical == entry.canonical) {
      return entry.keycode;
    }
  }
  return ui::VKEY_UNKNOWN;
}

std::string NormalizeProfileKey(const base::FilePath& profile_path) {
  std::string key = profile_path.AsUTF8Unsafe();
  for (char& c : key) {
    if (c == '\\') {
      c = '/';
    }
  }
  while (key.size() > 1 && key.back() == '/') {
    key.pop_back();
  }
  return key;
}

#if BORING_SHORTCUTS_HAS_VIEWS_LIFETIME
class TargetLifetimeObserver : public views::ViewObserver,
                               public views::WidgetObserver {
 public:
  TargetLifetimeObserver(ui::AcceleratorTarget* target, views::View* view)
      : target_(target) {
    if (view) {
      view_observation_.Observe(view);
      if (views::Widget* widget = view->GetWidget()) {
        widget_observation_.Observe(widget);
      }
    }
  }

  ~TargetLifetimeObserver() override = default;

  void OnViewAddedToWidget(views::View* observed_view) override {
    if (!widget_observation_.IsObserving() && observed_view) {
      if (views::Widget* widget = observed_view->GetWidget()) {
        widget_observation_.Observe(widget);
      }
    }
  }

  void OnViewRemovedFromWidget(views::View* observed_view) override {
    UnregisterSelf();
  }

  void OnViewHierarchyWillBeDeleted(views::View* observed_view) override {
    UnregisterSelf();
  }

  void OnViewIsDeleting(views::View* observed_view) override {
    UnregisterSelf();
  }

  void OnWidgetDestroying(views::Widget* widget) override { UnregisterSelf(); }

  void OnWidgetDestroyed(views::Widget* widget) override { UnregisterSelf(); }

 private:
  void UnregisterSelf() {
    ui::AcceleratorTarget* target = target_;
    target_ = nullptr;
    view_observation_.Reset();
    widget_observation_.Reset();
    if (target) {
      UnregisterBoringAcceleratorTarget(target);
    }
  }

  ui::AcceleratorTarget* target_ = nullptr;
  base::ScopedObservation<views::View, views::ViewObserver> view_observation_{
      this};
  base::ScopedObservation<views::Widget, views::WidgetObserver>
      widget_observation_{this};
};
#endif  // BORING_SHORTCUTS_HAS_VIEWS_LIFETIME

struct ProfileCacheEntry {
  bool loaded = false;
  bool load_in_flight = false;
  shortcuts::ShortcutOverrideMap overrides;
#if BORING_SHORTCUTS_HAS_THREAD_POOL
  scoped_refptr<base::SequencedTaskRunner> task_runner;
#endif
};

struct RegisteredTarget {
  std::string profile_key;
  std::map<ui::Accelerator, int>* accelerator_table = nullptr;
  views::FocusManager* focus_manager = nullptr;
  ui::AcceleratorTarget* target = nullptr;
  views::View* host_view = nullptr;
  // Baseline default Boring accelerators present in |accelerator_table| when
  // the window registered, keyed by Boring command ID. Enables live restores
  // to defaults when a user clears or resets custom shortcuts without restart.
  std::map<int, std::vector<ui::Accelerator>> baseline_by_cmd;
#if BORING_SHORTCUTS_HAS_VIEWS_LIFETIME
  std::unique_ptr<TargetLifetimeObserver> lifetime_observer;
#endif
};

struct ShortcutRegistryState {
  std::mutex cache_mutex;
  std::map<std::string, ProfileCacheEntry> profiles;
  // UI-thread only map of active registered BrowserView / AcceleratorTargets.
  std::map<ui::AcceleratorTarget*, RegisteredTarget> targets;
};

// Intentionally leaked process-wide state (avoids -Wexit-time-destructors and
// stays safe across standalone probes without base/no_destructor.h).
ShortcutRegistryState& GetRegistryState() {
  static ShortcutRegistryState* const state = new ShortcutRegistryState();
  return *state;
}

void UpdateProfileCache(const base::FilePath& profile_path,
                        shortcuts::ShortcutOverrideMap overrides) {
  if (profile_path.empty()) {
    return;
  }
  const std::string key = NormalizeProfileKey(profile_path);
  ShortcutRegistryState& state = GetRegistryState();
  std::lock_guard<std::mutex> lock(state.cache_mutex);
  ProfileCacheEntry& entry = state.profiles[key];
  entry.loaded = true;
  entry.load_in_flight = false;
  entry.overrides = std::move(overrides);
}

std::map<int, std::vector<ui::Accelerator>> CaptureBaselineBoringAccelerators(
    const std::map<ui::Accelerator, int>& accelerator_table) {
  std::map<int, std::vector<ui::Accelerator>> baseline;
  for (const auto& [accel, cmd_id] : accelerator_table) {
    if (shortcuts::FindShortcutActionByCommandId(cmd_id) != nullptr) {
      baseline[cmd_id].push_back(accel);
    }
  }
  for (auto& [cmd_id, accels] : baseline) {
    std::sort(accels.begin(), accels.end());
    accels.erase(std::unique(accels.begin(), accels.end()), accels.end());
  }
  return baseline;
}

// Reconciles |reg_target|'s accelerator_table and FocusManager to match
// |raw_overrides| overlaid onto |reg_target.baseline_by_cmd|. Handles new
// overrides, swaps, clearing an action back to default/unbound, and full reset
// to defaults with zero FocusManager duplicate-registration crashes.
size_t SyncTargetToOverrides(
    const RegisteredTarget& reg_target,
    const shortcuts::ShortcutOverrideMap& raw_overrides) {
  if (!reg_target.accelerator_table || !reg_target.target) {
    return 0;
  }

  views::FocusManager* focus_manager = reg_target.focus_manager;
#if BORING_SHORTCUTS_HAS_VIEWS_LIFETIME
  if (reg_target.host_view) {
    views::Widget* widget = reg_target.host_view->GetWidget();
    if (!widget || widget->IsClosed()) {
      return 0;
    }
    focus_manager = reg_target.host_view->GetFocusManager();
  }
#endif
  if (!focus_manager) {
    return 0;
  }

  std::map<ui::Accelerator, int>* accelerator_table =
      reg_target.accelerator_table;
  const shortcuts::SanitizeShortcutMapResult sanitized =
      shortcuts::SanitizeShortcutOverrides(raw_overrides);

  // Build desired accelerator list per changed remappable Boring command ID.
  std::map<int, std::vector<ui::Accelerator>> pending;
  std::set<ui::Accelerator> pending_accels;

  for (const auto& spec : shortcuts::GetRemappableShortcutActions()) {
    std::vector<ui::Accelerator> desired;
    if (auto ov = sanitized.overrides.find(spec.action_id);
        ov != sanitized.overrides.end()) {
      const std::optional<ui::Accelerator> accel =
          ShortcutChordToAccelerator(ov->second);
      if (accel.has_value()) {
        desired.push_back(*accel);
      }
    } else if (auto base_it = reg_target.baseline_by_cmd.find(spec.command_id);
               base_it != reg_target.baseline_by_cmd.end()) {
      desired = base_it->second;
    }

    std::vector<ui::Accelerator> current;
    for (const auto& [existing_accel, existing_cmd] : *accelerator_table) {
      if (existing_cmd == spec.command_id) {
        current.push_back(existing_accel);
      }
    }
    std::sort(current.begin(), current.end());
    std::sort(desired.begin(), desired.end());
    desired.erase(std::unique(desired.begin(), desired.end()), desired.end());

    if (current == desired) {
      continue;
    }

    bool dup_target = false;
    for (const ui::Accelerator& accel : desired) {
      if (pending_accels.contains(accel)) {
        dup_target = true;
        break;
      }
    }
    if (dup_target) {
      continue;
    }
    for (const ui::Accelerator& accel : desired) {
      pending_accels.insert(accel);
    }
    pending.emplace(spec.command_id, std::move(desired));
  }

  if (pending.empty()) {
    return 0;
  }

  // Fixed-point conflict pruning: never clobber an existing accelerator in
  // |accelerator_table| unless its current command ID is itself changing in
  // |pending| (allowing safe swaps and cycles across Boring commands).
  bool pruned = true;
  while (pruned) {
    pruned = false;
    for (auto it = pending.begin(); it != pending.end();) {
      bool conflicts = false;
      for (const ui::Accelerator& desired_accel : it->second) {
        const auto existing = accelerator_table->find(desired_accel);
        if (existing != accelerator_table->end() &&
            existing->second != it->first &&
            !pending.contains(existing->second)) {
          conflicts = true;
          break;
        }
      }
      if (conflicts) {
        it = pending.erase(it);
        pruned = true;
      } else {
        ++it;
      }
    }
  }

  if (pending.empty()) {
    return 0;
  }

  // Phase 1: unregister all old accelerators for commands in |pending|.
  std::vector<ui::Accelerator> to_remove;
  for (const auto& [existing_accel, existing_cmd] : *accelerator_table) {
    if (pending.contains(existing_cmd)) {
      to_remove.push_back(existing_accel);
    }
  }
  for (const ui::Accelerator& old_accel : to_remove) {
    accelerator_table->erase(old_accel);
    focus_manager->UnregisterAccelerator(old_accel, reg_target.target);
  }

  // Phase 2: register every surviving desired accelerator into both
  // |accelerator_table| and |focus_manager|.
  for (const auto& [cmd_id, desired_accels] : pending) {
    for (const ui::Accelerator& new_accel : desired_accels) {
      (*accelerator_table)[new_accel] = cmd_id;
      focus_manager->RegisterAccelerator(
          new_accel, ui::AcceleratorManager::kNormalPriority,
          reg_target.target);
    }
  }

  return pending.size();
}

#if BORING_SHORTCUTS_HAS_THREAD_POOL
void OnProfileShortcutsLoadedOnUi(base::FilePath profile_path) {
  ReloadBoringAcceleratorsForProfile(profile_path);
}
#endif

}  // namespace

std::optional<ui::Accelerator> ShortcutChordToAccelerator(
    const shortcuts::ShortcutChord& chord) {
  // Defense-in-depth: never synthesize a Windows Ctrl+Alt or otherwise unsafe
  // accelerator even if a caller bypassed ShortcutStore.
  if (chord.ctrl && chord.alt) {
    return std::nullopt;
  }
  if (!shortcuts::ValidateShortcutBinding(chord).ok()) {
    return std::nullopt;
  }

  const ui::KeyboardCode keycode = KeyNameToKeyboardCode(chord.key);
  if (keycode == ui::VKEY_UNKNOWN) {
    return std::nullopt;
  }

  int modifiers = ui::EF_NONE;
  if (chord.ctrl) {
    modifiers |= ui::EF_CONTROL_DOWN;
  }
  if (chord.alt) {
    modifiers |= ui::EF_ALT_DOWN;
  }
  if (chord.shift) {
    modifiers |= ui::EF_SHIFT_DOWN;
  }

  return ui::Accelerator(keycode, modifiers);
}

size_t ApplyBoringAcceleratorOverridesFromMap(
    const shortcuts::ShortcutOverrideMap& raw_overrides,
    std::map<ui::Accelerator, int>* accelerator_table,
    views::FocusManager* focus_manager,
    ui::AcceleratorTarget* target) {
  if (!accelerator_table || !focus_manager || !target ||
      raw_overrides.empty()) {
    return 0;
  }

  const shortcuts::SanitizeShortcutMapResult sanitized =
      shortcuts::SanitizeShortcutOverrides(raw_overrides);
  if (sanitized.overrides.empty()) {
    return 0;
  }

  // Build candidate command_id -> ui::Accelerator map, guarding against any
  // duplicate accelerator targets and skipping no-ops.
  std::map<int, ui::Accelerator> pending;
  std::set<ui::Accelerator> pending_accels;
  for (const auto& [action_id, chord] : sanitized.overrides) {
    const shortcuts::ShortcutActionSpec* spec =
        shortcuts::FindShortcutActionById(action_id);
    if (!spec) {
      continue;
    }
    const std::optional<ui::Accelerator> accel =
        ShortcutChordToAccelerator(chord);
    if (!accel.has_value()) {
      continue;
    }
    if (!pending_accels.insert(*accel).second) {
      continue;
    }

    // If |accelerator_table| already maps this exact accelerator (and no other)
    // to |spec->command_id|, skip redundant unregister/register work.
    size_t existing_count = 0;
    bool already_matches = false;
    for (const auto& [existing_accel, existing_cmd] : *accelerator_table) {
      if (existing_cmd == spec->command_id) {
        ++existing_count;
        if (existing_accel == *accel) {
          already_matches = true;
        }
      }
    }
    if (existing_count == 1 && already_matches) {
      continue;
    }

    pending.emplace(spec->command_id, *accel);
  }

  if (pending.empty()) {
    return 0;
  }

  // Fixed-point conflict pruning: never clobber an existing accelerator in
  // |accelerator_table| unless its current command ID is itself being remapped
  // away in |pending| (allowing safe swaps and cycles across Boring commands).
  bool pruned = true;
  while (pruned) {
    pruned = false;
    for (auto it = pending.begin(); it != pending.end();) {
      const auto existing = accelerator_table->find(it->second);
      if (existing != accelerator_table->end() &&
          existing->second != it->first &&
          !pending.contains(existing->second)) {
        it = pending.erase(it);
        pruned = true;
      } else {
        ++it;
      }
    }
  }

  if (pending.empty()) {
    return 0;
  }

  // Phase 1: remove all old accelerators for remapped command IDs before
  // registering any new accelerator (prevents duplicate-target registration
  // DCHECKs during swaps/cycles).
  std::vector<ui::Accelerator> to_remove;
  for (const auto& [existing_accel, existing_cmd] : *accelerator_table) {
    if (pending.contains(existing_cmd)) {
      to_remove.push_back(existing_accel);
    }
  }
  for (const ui::Accelerator& old_accel : to_remove) {
    accelerator_table->erase(old_accel);
    focus_manager->UnregisterAccelerator(old_accel, target);
  }

  // Phase 2: register every surviving validated override into both
  // |accelerator_table| and |focus_manager|.
  for (const auto& [cmd_id, new_accel] : pending) {
    (*accelerator_table)[new_accel] = cmd_id;
    focus_manager->RegisterAccelerator(
        new_accel, ui::AcceleratorManager::kNormalPriority, target);
  }

  return pending.size();
}

void LoadBoringShortcutsForProfileOnWorker(const base::FilePath& profile_path,
                                           bool is_off_the_record) {
  if (profile_path.empty()) {
    return;
  }
  const shortcuts::ShortcutStore store(profile_path.AsUTF8Unsafe(),
                                       is_off_the_record);
  const shortcuts::ShortcutLoadResult loaded = store.Load();
  UpdateProfileCache(profile_path, loaded.overrides);
}

#if BORING_SHORTCUTS_HAS_THREAD_POOL
scoped_refptr<base::SequencedTaskRunner> GetBoringShortcutsTaskRunner(
    const base::FilePath& profile_path) {
  const std::string key =
      profile_path.empty() ? std::string("__default__")
                           : NormalizeProfileKey(profile_path);
  ShortcutRegistryState& state = GetRegistryState();
  std::lock_guard<std::mutex> lock(state.cache_mutex);
  ProfileCacheEntry& entry = state.profiles[key];
  if (!entry.task_runner) {
    entry.task_runner = base::ThreadPool::CreateSequencedTaskRunner(
        {base::MayBlock(), base::TaskPriority::USER_VISIBLE,
         base::TaskShutdownBehavior::BLOCK_SHUTDOWN});
  }
  return entry.task_runner;
}
#endif  // BORING_SHORTCUTS_HAS_THREAD_POOL

size_t ApplyBoringAcceleratorOverrides(
    const base::FilePath& profile_path,
    bool is_off_the_record,
    std::map<ui::Accelerator, int>* accelerator_table,
    views::FocusManager* focus_manager,
    ui::AcceleratorTarget* target,
    views::View* host_view) {
  if (profile_path.empty() || !accelerator_table || !focus_manager || !target) {
    return 0;
  }

  const std::string profile_key = NormalizeProfileKey(profile_path);
  ShortcutRegistryState& state = GetRegistryState();

  // Register (or refresh) this window for live hot-reload updates and capture
  // its initial Boring default bindings before applying overrides.
  auto [it, inserted] = state.targets.emplace(target, RegisteredTarget{});
  RegisteredTarget& reg_target = it->second;
  if (inserted || reg_target.accelerator_table != accelerator_table) {
    reg_target.baseline_by_cmd =
        CaptureBaselineBoringAccelerators(*accelerator_table);
  }
  reg_target.profile_key = profile_key;
  reg_target.accelerator_table = accelerator_table;
  reg_target.focus_manager = focus_manager;
  reg_target.target = target;
  reg_target.host_view = host_view;
#if BORING_SHORTCUTS_HAS_VIEWS_LIFETIME
  if (host_view) {
    reg_target.lifetime_observer =
        std::make_unique<TargetLifetimeObserver>(target, host_view);
  } else {
    reg_target.lifetime_observer.reset();
  }
#endif

  // Fast path: if overrides for this profile are already cached in memory,
  // apply immediately with zero disk I/O.
  bool cache_hit = false;
  shortcuts::ShortcutOverrideMap cached_overrides;
  bool should_schedule_load = false;
#if BORING_SHORTCUTS_HAS_THREAD_POOL
  scoped_refptr<base::SequencedTaskRunner> task_runner;
#endif
  {
    std::lock_guard<std::mutex> lock(state.cache_mutex);
    ProfileCacheEntry& entry = state.profiles[profile_key];
    if (entry.loaded) {
      cache_hit = true;
      cached_overrides = entry.overrides;
    } else if (!entry.load_in_flight) {
#if BORING_SHORTCUTS_HAS_THREAD_POOL
      if (base::ThreadPoolInstance::Get() != nullptr &&
          base::SequencedTaskRunner::HasCurrentDefault()) {
        entry.load_in_flight = true;
        if (!entry.task_runner) {
          entry.task_runner = base::ThreadPool::CreateSequencedTaskRunner(
              {base::MayBlock(), base::TaskPriority::USER_VISIBLE,
               base::TaskShutdownBehavior::BLOCK_SHUTDOWN});
        }
        task_runner = entry.task_runner;
        should_schedule_load = true;
      }
#endif
    }
  }

  if (cache_hit) {
    return SyncTargetToOverrides(reg_target, cached_overrides);
  }

#if BORING_SHORTCUTS_HAS_THREAD_POOL
  if (should_schedule_load && task_runner) {
    task_runner->PostTaskAndReply(
        FROM_HERE,
        base::BindOnce(&LoadBoringShortcutsForProfileOnWorker, profile_path,
                       is_off_the_record),
        base::BindOnce(&OnProfileShortcutsLoadedOnUi, profile_path));
  }
#else
  (void)is_off_the_record;
  (void)should_schedule_load;
#endif
  return 0;
}

void UnregisterBoringAcceleratorTarget(ui::AcceleratorTarget* target) {
  if (!target) {
    return;
  }
  ShortcutRegistryState& state = GetRegistryState();
  state.targets.erase(target);
}

size_t ReloadBoringAcceleratorsForProfile(const base::FilePath& profile_path) {
  if (profile_path.empty()) {
    return 0;
  }
  const std::string profile_key = NormalizeProfileKey(profile_path);
  ShortcutRegistryState& state = GetRegistryState();

  bool cache_loaded = false;
  shortcuts::ShortcutOverrideMap cached_overrides;
  {
    std::lock_guard<std::mutex> lock(state.cache_mutex);
    auto it = state.profiles.find(profile_key);
    if (it != state.profiles.end() && it->second.loaded) {
      cache_loaded = true;
      cached_overrides = it->second.overrides;
    }
  }
  if (!cache_loaded) {
    return 0;
  }

  // Snapshot matching target pointers first so re-entrant unregistration
  // cannot invalidate map iterators.
  std::vector<ui::AcceleratorTarget*> matching_targets;
  for (const auto& [target_ptr, reg_target] : state.targets) {
    if (reg_target.profile_key == profile_key) {
      matching_targets.push_back(target_ptr);
    }
  }

  size_t updated_targets = 0;
  for (ui::AcceleratorTarget* target_ptr : matching_targets) {
    auto it = state.targets.find(target_ptr);
    if (it == state.targets.end()) {
      continue;
    }
    if (SyncTargetToOverrides(it->second, cached_overrides) > 0) {
      ++updated_targets;
    }
  }
  return updated_targets;
}

void ResetBoringShortcutRegistryForTesting() {
  ShortcutRegistryState& state = GetRegistryState();
  state.targets.clear();
  std::lock_guard<std::mutex> lock(state.cache_mutex);
  state.profiles.clear();
}

std::string BuildBoringShortcutSummaryJson(const base::FilePath& profile_path,
                                           bool is_off_the_record) {
  if (profile_path.empty()) {
    return shortcuts::SerializeShortcutSummaryJson(
        shortcuts::ShortcutOverrideMap{}, is_off_the_record);
  }
  const shortcuts::ShortcutStore store(profile_path.AsUTF8Unsafe(),
                                       is_off_the_record);
  const shortcuts::ShortcutLoadResult loaded = store.Load();
  UpdateProfileCache(profile_path, loaded.overrides);
  return shortcuts::SerializeShortcutSummaryJson(loaded.overrides,
                                                 is_off_the_record);
}

shortcuts::ShortcutSaveResult SaveBoringShortcutOverrides(
    const base::FilePath& profile_path,
    bool is_off_the_record,
    const std::map<std::string, std::string>& action_chords) {
  shortcuts::ShortcutSaveResult out;
  if (is_off_the_record) {
    out.status = shortcuts::ShortcutStoreStatus::kReadOnlyOtr;
    return out;
  }
  if (profile_path.empty()) {
    out.status = shortcuts::ShortcutStoreStatus::kIoError;
    return out;
  }

  shortcuts::ShortcutOverrideMap parsed_overrides;
  for (const auto& [action_id, chord_str] : action_chords) {
    if (shortcuts::FindShortcutActionById(action_id) == nullptr) {
      out.status = shortcuts::ShortcutStoreStatus::kValidationError;
      out.validation.error = shortcuts::ShortcutValidationError::kUnknownAction;
      out.validation.message = "Unknown shortcut action: " + action_id;
      return out;
    }
    if (chord_str.empty()) {
      continue;
    }
    auto parsed = shortcuts::ParseShortcutChord(chord_str);
    if (!parsed.has_value()) {
      out.status = shortcuts::ShortcutStoreStatus::kValidationError;
      out.validation.error =
          shortcuts::ShortcutValidationError::kUnsupportedKey;
      out.validation.message = "Invalid shortcut chord: " + chord_str;
      return out;
    }
    parsed_overrides.emplace(action_id, std::move(*parsed));
  }

  const shortcuts::ShortcutStore store(profile_path.AsUTF8Unsafe(),
                                       is_off_the_record);
  out = store.Save(parsed_overrides);
  if (out.ok()) {
    const shortcuts::SanitizeShortcutMapResult sanitized =
        shortcuts::SanitizeShortcutOverrides(parsed_overrides);
    UpdateProfileCache(profile_path, sanitized.overrides);
  }
  return out;
}

shortcuts::ShortcutSaveResult ResetBoringShortcutOverrides(
    const base::FilePath& profile_path,
    bool is_off_the_record) {
  if (is_off_the_record) {
    shortcuts::ShortcutSaveResult out;
    out.status = shortcuts::ShortcutStoreStatus::kReadOnlyOtr;
    return out;
  }
  if (profile_path.empty()) {
    shortcuts::ShortcutSaveResult out;
    out.status = shortcuts::ShortcutStoreStatus::kIoError;
    return out;
  }
  const shortcuts::ShortcutStore store(profile_path.AsUTF8Unsafe(),
                                       is_off_the_record);
  const shortcuts::ShortcutSaveResult res = store.ResetToDefaults();
  if (res.ok()) {
    UpdateProfileCache(profile_path, shortcuts::ShortcutOverrideMap{});
  }
  return res;
}

}  // namespace boring
