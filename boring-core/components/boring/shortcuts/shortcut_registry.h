// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_SHORTCUTS_SHORTCUT_REGISTRY_H_
#define COMPONENTS_BORING_SHORTCUTS_SHORTCUT_REGISTRY_H_

#include <cstddef>
#include <map>
#include <optional>
#include <string>

#include "base/files/file_path.h"
#include "components/boring/shortcuts/shortcut_model.h"
#include "components/boring/shortcuts/shortcut_store.h"
#include "ui/base/accelerators/accelerator.h"

namespace views {
class FocusManager;
}  // namespace views

namespace boring {

// Converts a validated Windows-safe ShortcutChord into a Chromium
// ui::Accelerator. Returns std::nullopt for any invalid, Ctrl+Alt, reserved,
// or unsupported chord.
std::optional<ui::Accelerator> ShortcutChordToAccelerator(
    const shortcuts::ShortcutChord& chord);

// Applies validated in-memory shortcut overrides to |accelerator_table| and
// |focus_manager| for |target|:
//   - Removes any existing accelerator(s) mapped to a remapped command ID.
//   - Skips any override that conflicts with an existing non-vacating
//     accelerator in |accelerator_table| (never clobbering unrelated Chromium
//     shortcuts, while supporting safe swaps between remapped Boring commands).
//   - Registers surviving overrides into both |accelerator_table| and
//     |focus_manager| at kNormalPriority.
// Returns the number of applied command overrides.
size_t ApplyBoringAcceleratorOverridesFromMap(
    const shortcuts::ShortcutOverrideMap& raw_overrides,
    std::map<ui::Accelerator, int>* accelerator_table,
    views::FocusManager* focus_manager,
    ui::AcceleratorTarget* target);

// Loads validated custom shortcuts from <profile_path>/boring_shortcuts.json
// (read-only with zero disk writes when |is_off_the_record| is true) and
// applies them to |accelerator_table| and |focus_manager|.
// Returns the number of applied command overrides.
size_t ApplyBoringAcceleratorOverrides(
    const base::FilePath& profile_path,
    bool is_off_the_record,
    std::map<ui::Accelerator, int>* accelerator_table,
    views::FocusManager* focus_manager,
    ui::AcceleratorTarget* target);

// Builds Settings WebUI summary JSON listing all remappable Boring Browser
// actions and their active bindings for |profile_path|.
std::string BuildBoringShortcutSummaryJson(const base::FilePath& profile_path,
                                           bool is_off_the_record = false);

// Parses, strictly validates, and atomically persists custom shortcut bindings
// (action_id -> Windows-friendly chord string; empty string resets that action
// to default). Never writes to disk in OTR mode or on validation errors.
shortcuts::ShortcutSaveResult SaveBoringShortcutOverrides(
    const base::FilePath& profile_path,
    bool is_off_the_record,
    const std::map<std::string, std::string>& action_chords);

// Atomically resets all custom shortcut bindings back to defaults.
// Returns kReadOnlyOtr with zero disk writes when |is_off_the_record| is true.
shortcuts::ShortcutSaveResult ResetBoringShortcutOverrides(
    const base::FilePath& profile_path,
    bool is_off_the_record);

}  // namespace boring

#endif  // COMPONENTS_BORING_SHORTCUTS_SHORTCUT_REGISTRY_H_
