// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_SHORTCUTS_SHORTCUT_MODEL_H_
#define COMPONENTS_BORING_SHORTCUTS_SHORTCUT_MODEL_H_

#include <compare>
#include <cstddef>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace boring::shortcuts {

// Pure C++20 Windows-safe keyboard shortcut model, canonical chord parser and
// formatter, and strict safety/conflict validator.
//
// Design guarantees:
//   - Zero //chrome/, //content/, //base/, or //ui/ dependencies so offline
//     unit probes compile and exercise the exact production code directly.
//   - Strictly forbids Ctrl+Alt (Windows AltGr conflict & DCHECK crash).
//   - Strictly forbids bare printable keys and Shift-only printable keys
//     (prevents hijacking typing in web pages and text inputs).
//   - Strictly forbids critical reserved OS and browser shortcuts.
//   - Strictly forbids duplicate chord bindings across effective actions.

inline constexpr int kShortcutSchemaVersion = 1;
inline constexpr size_t kMaxShortcutStringLength = 64;
inline constexpr size_t kMaxActionIdLength = 64;
inline constexpr size_t kMaxStorePayloadBytes = 256 * 1024;

// Exact Chromium 159 / Boring Browser command IDs from
// chrome/app/chrome_command_ids.h (mirrored numerically so this component has
// zero //chrome/ dependency edges).
inline constexpr int kCmdToggleVerticalTabs = 34058;       // IDC_TOGGLE_VERTICAL_TABS
inline constexpr int kCmdShowReadingModeKeyboard = 40303;  // IDC_SHOW_READING_MODE_KEYBOARD
inline constexpr int kCmdBoringProtection = 40308;         // IDC_BORING_PROTECTION
inline constexpr int kCmdBoringForgetSession = 40309;      // IDC_BORING_FORGET_SESSION
inline constexpr int kCmdBoringToggleShelf = 40320;        // IDC_BORING_TOGGLE_SHELF
inline constexpr int kCmdBoringCommandPalette = 40323;     // IDC_BORING_COMMAND_PALETTE
inline constexpr int kCmdBoringScreenshot = 40324;         // IDC_BORING_SCREENSHOT
inline constexpr int kCmdBoringMediaHub = 40325;           // IDC_BORING_MEDIA_HUB
inline constexpr int kCmdBoringWorkspace1 = 40326;         // IDC_BORING_WORKSPACE_1
inline constexpr int kCmdBoringWorkspace2 = 40327;         // IDC_BORING_WORKSPACE_2
inline constexpr int kCmdBoringWorkspace3 = 40328;         // IDC_BORING_WORKSPACE_3
inline constexpr int kCmdBoringWorkspace4 = 40329;         // IDC_BORING_WORKSPACE_4
inline constexpr int kCmdBoringWorkspace5 = 40330;         // IDC_BORING_WORKSPACE_5
inline constexpr int kCmdBoringWorkspace6 = 40331;         // IDC_BORING_WORKSPACE_6
inline constexpr int kCmdBoringWorkspace7 = 40332;         // IDC_BORING_WORKSPACE_7
inline constexpr int kCmdBoringWorkspace8 = 40333;         // IDC_BORING_WORKSPACE_8
inline constexpr int kCmdBoringWorkspace9 = 40334;         // IDC_BORING_WORKSPACE_9
inline constexpr int kCmdBoringWorkspacePrev = 40335;      // IDC_BORING_WORKSPACE_PREV
inline constexpr int kCmdBoringAutoGroupTabs = 40336;      // Boring Auto-Group Tabs by Site
inline constexpr int kCmdBoringSplitSwapPanes = 40337;     // Boring Swap Split Panes
inline constexpr int kCmdBoringSplitToggleLayout = 40338;  // Boring Toggle Split Layout
inline constexpr int kCmdBoringSplitCycleRatio = 40339;    // Boring Cycle Split Ratio
inline constexpr int kCmdBoringSplitUnsplit = 40340;       // Boring Unsplit Active Tabs
inline constexpr int kCmdTabSearch = 52500;                // IDC_TAB_SEARCH

// Canonical keyboard shortcut chord.
// `key` is stored in canonical uppercase ASCII (e.g. "P", "S", "1".."9",
// "F1".."F12", "LEFT", "RIGHT", "UP", "DOWN", "PAGEUP", "ESCAPE").
struct ShortcutChord {
  bool ctrl = false;
  bool alt = false;
  bool shift = false;
  std::string key;

  bool empty() const { return !ctrl && !alt && !shift && key.empty(); }
  bool operator==(const ShortcutChord& other) const = default;
  auto operator<=>(const ShortcutChord& other) const = default;
};

// Static metadata for one remappable Boring Browser action.
struct ShortcutActionSpec {
  const char* action_id;
  int command_id;
  const char* label;
  const char* category;
  const char* default_chord;  // Empty string when unbound by default.
};

enum class ShortcutValidationError {
  kOk = 0,
  kEmptyKey,
  kUnsupportedKey,
  kForbiddenCtrlAlt,
  kMissingSafeModifier,
  kReservedChord,
  kDuplicateBinding,
  kUnknownAction,
};

struct ShortcutValidationResult {
  ShortcutValidationError error = ShortcutValidationError::kOk;
  std::string message;
  std::string conflict_action_id;

  bool ok() const { return error == ShortcutValidationError::kOk; }
};

using ShortcutOverrideMap = std::map<std::string, ShortcutChord>;

struct SanitizeShortcutMapResult {
  ShortcutOverrideMap overrides;
  size_t dropped_entries = 0;
  std::vector<std::string> rejected_actions;
};

// Stable snake_case identifier for a ShortcutValidationError.
const char* ShortcutValidationErrorToString(ShortcutValidationError error);

// Returns the full static catalog of remappable Boring Browser actions.
std::span<const ShortcutActionSpec> GetRemappableShortcutActions();

// Looks up a remappable action specification by stable action_id or command_id.
const ShortcutActionSpec* FindShortcutActionById(std::string_view action_id);
const ShortcutActionSpec* FindShortcutActionByCommandId(int command_id);

// Returns true when |key| is a recognized canonical uppercase key name.
bool IsCanonicalShortcutKey(std::string_view key);

// Returns true when |key| is a function key ("F1".."F12").
bool IsFunctionShortcutKey(std::string_view key);

// Parses a Windows-friendly chord string such as "Ctrl+Shift+P", "alt+shift+1",
// "Ctrl+Shift+Left", or "F9" into canonical uppercase ShortcutChord form.
// Returns std::nullopt on syntax errors, empty input, unknown keys/modifiers,
// or duplicate modifiers.
std::optional<ShortcutChord> ParseShortcutChord(std::string_view text);

// Formats |chord| into canonical Windows-friendly display form
// (e.g. "Ctrl+Shift+P", "Alt+Shift+1", "Ctrl+Shift+Left").
// Returns an empty string if |chord.key| is empty.
std::string FormatShortcutChord(const ShortcutChord& chord);

// Returns true when |chord| matches a reserved OS or built-in Chromium 159
// desktop accelerator (aligned with chrome/browser/ui/accelerator_table.cc,
// including Ctrl+W/T/N/Q/L/C/V/X/Z/A/B/D/E/F/G/H/J/K/O/P/R/S/U/0-9/-/+
// and Ctrl+Shift+B/C/D/G/I/J/L/M/N/O/R/T/W/Delete/Tab/PageUp/PageDown/-/+
// plus Alt+D/E/F/Left/Right/Home/F4/Tab/Space, Alt+Shift+A/B/C/N/P/T/W/Z,
// F3/F5/F6/F7/F10/F11/F12, and Escape). All 24 Boring Browser remappable
// action defaults (Ctrl+Shift+P, Ctrl+Shift+A, Alt+Shift+R/G/X/L/E/U, and
// Alt+Shift+0..9) stay allowed.
bool IsReservedShortcutChord(const ShortcutChord& chord);

// Validates a single chord against all Windows safety rules:
//   - Non-empty canonical key.
//   - Strictly forbids Ctrl+Alt (with or without Shift).
//   - Strictly forbids critical reserved OS/browser chords.
//   - Strictly forbids bare or Shift-only non-function keys.
ShortcutValidationResult ValidateShortcutBinding(const ShortcutChord& chord);

// Validates a full custom override map:
//   - Every key must match a known remappable action_id.
//   - Every override chord must pass ValidateShortcutBinding().
//   - Effective bindings (defaults merged with overrides) must have zero
//     duplicate chords across any two actions.
ShortcutValidationResult ValidateShortcutMap(
    const ShortcutOverrideMap& overrides);

// Returns a map of all remappable actions that have a non-empty default chord.
ShortcutOverrideMap BuildDefaultShortcutMap();

// Drops unknown actions, unsafe/reserved chords, redundant entries equal to
// defaults, and conflicting duplicates until ValidateShortcutMap() passes.
SanitizeShortcutMapResult SanitizeShortcutOverrides(
    const ShortcutOverrideMap& raw_overrides);

// Builds the effective binding map (defaults overlaid with sanitized overrides).
ShortcutOverrideMap BuildEffectiveShortcutMap(
    const ShortcutOverrideMap& raw_overrides);

}  // namespace boring::shortcuts

#endif  // COMPONENTS_BORING_SHORTCUTS_SHORTCUT_MODEL_H_
