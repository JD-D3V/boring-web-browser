// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_SHORTCUTS_SHORTCUT_REGISTRY_H_
#define COMPONENTS_BORING_SHORTCUTS_SHORTCUT_REGISTRY_H_

#include <cstddef>
#include <map>
#include <optional>
#include <string>

#include "base/files/file_path.h"
#if __has_include("base/task/sequenced_task_runner.h")
#include "base/memory/scoped_refptr.h"
#include "base/task/sequenced_task_runner.h"
#endif
#include "components/boring/shortcuts/shortcut_model.h"
#include "components/boring/shortcuts/shortcut_store.h"
#include "ui/base/accelerators/accelerator.h"

namespace views {
class FocusManager;
class View;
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

// Registers |target| (and optional |host_view| for automatic View/Widget
// teardown unregistration) for live shortcut hot-reloads on |profile_path|.
// If overrides for |profile_path| are already cached in memory, applies them
// synchronously with zero disk I/O; otherwise schedules an asynchronous load
// on the profile's MayBlock SequencedTaskRunner and notifies all registered
// windows once loaded (never performing synchronous disk or quarantine
// copy_file I/O on the UI thread).
// Returns the number of command bindings changed synchronously (0 when an
// asynchronous cold-start load was scheduled).
size_t ApplyBoringAcceleratorOverrides(
    const base::FilePath& profile_path,
    bool is_off_the_record,
    std::map<ui::Accelerator, int>* accelerator_table,
    views::FocusManager* focus_manager,
    ui::AcceleratorTarget* target,
    views::View* host_view = nullptr);

// Unregisters a BrowserView / AcceleratorTarget from live hot-reload updates.
// Safe to call multiple times or for unregistered targets. Called from
// ~BrowserView() and automatically on View/Widget teardown.
void UnregisterBoringAcceleratorTarget(ui::AcceleratorTarget* target);

// Re-applies the latest cached custom shortcut overrides (or restores captured
// baseline defaults on clear/reset) to every registered non-app window for
// |profile_path| live without requiring a browser restart.
// Must be called on the UI thread.
// Returns the number of registered targets notified and updated.
size_t ReloadBoringAcceleratorsForProfile(const base::FilePath& profile_path);

// Worker-thread helper that loads <profile_path>/boring_shortcuts.json on the
// profile's MayBlock sequence and refreshes the process-wide in-memory cache.
void LoadBoringShortcutsForProfileOnWorker(const base::FilePath& profile_path,
                                           bool is_off_the_record);

#if __has_include("base/task/sequenced_task_runner.h")
// Returns the process-wide per-profile MayBlock SequencedTaskRunner that
// serializes all boring_shortcuts.json loads, saves, and resets for
// |profile_path| (eliminating concurrent ThreadPool RMW races).
scoped_refptr<base::SequencedTaskRunner> GetBoringShortcutsTaskRunner(
    const base::FilePath& profile_path);
#endif

// Clears cached profile overrides and registered targets (unit tests only).
void ResetBoringShortcutRegistryForTesting();

// Builds Settings WebUI summary JSON listing all remappable Boring Browser
// actions and their active bindings for |profile_path|.
std::string BuildBoringShortcutSummaryJson(const base::FilePath& profile_path,
                                           bool is_off_the_record = false);

// Parses, strictly validates, and atomically persists custom shortcut bindings
// (action_id -> Windows-friendly chord string; empty string resets that action
// to default). Never writes to disk in OTR mode or on validation errors.
// Updates the process-wide per-profile in-memory cache on success.
shortcuts::ShortcutSaveResult SaveBoringShortcutOverrides(
    const base::FilePath& profile_path,
    bool is_off_the_record,
    const std::map<std::string, std::string>& action_chords);

// Atomically resets all custom shortcut bindings back to defaults.
// Returns kReadOnlyOtr with zero disk writes when |is_off_the_record| is true.
// Updates the process-wide per-profile in-memory cache on success.
shortcuts::ShortcutSaveResult ResetBoringShortcutOverrides(
    const base::FilePath& profile_path,
    bool is_off_the_record);

}  // namespace boring

#endif  // COMPONENTS_BORING_SHORTCUTS_SHORTCUT_REGISTRY_H_
