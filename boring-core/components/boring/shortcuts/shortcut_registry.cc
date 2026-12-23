// Copyright 2026 boring. BSD style license.

#include "components/boring/shortcuts/shortcut_registry.h"

#include <array>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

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

size_t ApplyBoringAcceleratorOverrides(
    const base::FilePath& profile_path,
    bool is_off_the_record,
    std::map<ui::Accelerator, int>* accelerator_table,
    views::FocusManager* focus_manager,
    ui::AcceleratorTarget* target) {
  if (profile_path.empty() || !accelerator_table || !focus_manager || !target) {
    return 0;
  }
  const shortcuts::ShortcutStore store(profile_path.AsUTF8Unsafe(),
                                       is_off_the_record);
  const shortcuts::ShortcutLoadResult loaded = store.Load();
  if (loaded.overrides.empty()) {
    return 0;
  }
  return ApplyBoringAcceleratorOverridesFromMap(
      loaded.overrides, accelerator_table, focus_manager, target);
}

std::string BuildBoringShortcutSummaryJson(const base::FilePath& profile_path,
                                           bool is_off_the_record) {
  if (profile_path.empty()) {
    return shortcuts::SerializeShortcutSummaryJson(
        shortcuts::ShortcutOverrideMap{}, is_off_the_record);
  }
  const shortcuts::ShortcutStore store(profile_path.AsUTF8Unsafe(),
                                       is_off_the_record);
  return store.BuildSummaryJson();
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
  return store.Save(parsed_overrides);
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
  return store.ResetToDefaults();
}

}  // namespace boring
