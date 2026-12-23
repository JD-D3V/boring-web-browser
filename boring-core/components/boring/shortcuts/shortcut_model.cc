// Copyright 2026 boring. BSD style license.

#include "components/boring/shortcuts/shortcut_model.h"

#include <algorithm>
#include <array>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace boring::shortcuts {

namespace {

struct KeyDescriptor {
  const char* canonical;
  const char* display;
  bool is_function_key;
};

constexpr std::array<KeyDescriptor, 72> kCanonicalKeys = {{
    {"A", "A", false},
    {"B", "B", false},
    {"C", "C", false},
    {"D", "D", false},
    {"E", "E", false},
    {"F", "F", false},
    {"G", "G", false},
    {"H", "H", false},
    {"I", "I", false},
    {"J", "J", false},
    {"K", "K", false},
    {"L", "L", false},
    {"M", "M", false},
    {"N", "N", false},
    {"O", "O", false},
    {"P", "P", false},
    {"Q", "Q", false},
    {"R", "R", false},
    {"S", "S", false},
    {"T", "T", false},
    {"U", "U", false},
    {"V", "V", false},
    {"W", "W", false},
    {"X", "X", false},
    {"Y", "Y", false},
    {"Z", "Z", false},
    {"0", "0", false},
    {"1", "1", false},
    {"2", "2", false},
    {"3", "3", false},
    {"4", "4", false},
    {"5", "5", false},
    {"6", "6", false},
    {"7", "7", false},
    {"8", "8", false},
    {"9", "9", false},
    {"F1", "F1", true},
    {"F2", "F2", true},
    {"F3", "F3", true},
    {"F4", "F4", true},
    {"F5", "F5", true},
    {"F6", "F6", true},
    {"F7", "F7", true},
    {"F8", "F8", true},
    {"F9", "F9", true},
    {"F10", "F10", true},
    {"F11", "F11", true},
    {"F12", "F12", true},
    {"LEFT", "Left", false},
    {"RIGHT", "Right", false},
    {"UP", "Up", false},
    {"DOWN", "Down", false},
    {"HOME", "Home", false},
    {"END", "End", false},
    {"PAGEUP", "PageUp", false},
    {"PAGEDOWN", "PageDown", false},
    {"INSERT", "Insert", false},
    {"DELETE", "Delete", false},
    {"TAB", "Tab", false},
    {"SPACE", "Space", false},
    {"ENTER", "Enter", false},
    {"BACKSPACE", "Backspace", false},
    {"ESCAPE", "Escape", false},
    {"MINUS", "Minus", false},
    {"EQUAL", "Equal", false},
    {"BRACKETLEFT", "BracketLeft", false},
    {"BRACKETRIGHT", "BracketRight", false},
    {"SEMICOLON", "Semicolon", false},
    {"QUOTE", "Quote", false},
    {"COMMA", "Comma", false},
    {"PERIOD", "Period", false},
    {"SLASH", "Slash", false},
}};

struct ExtraKeyDescriptor {
  const char* canonical;
  const char* display;
};

constexpr std::array<ExtraKeyDescriptor, 2> kExtraKeys = {{
    {"BACKSLASH", "Backslash"},
    {"BACKQUOTE", "Backquote"},
}};

struct KeyAlias {
  const char* alias;
  const char* canonical;
};

constexpr std::array<KeyAlias, 20> kKeyAliases = {{
    {"ARROWLEFT", "LEFT"},
    {"ARROWRIGHT", "RIGHT"},
    {"ARROWUP", "UP"},
    {"ARROWDOWN", "DOWN"},
    {"PGUP", "PAGEUP"},
    {"PRIOR", "PAGEUP"},
    {"PGDN", "PAGEDOWN"},
    {"NEXT", "PAGEDOWN"},
    {"INS", "INSERT"},
    {"DEL", "DELETE"},
    {"RETURN", "ENTER"},
    {"ESC", "ESCAPE"},
    {"-", "MINUS"},
    {"=", "EQUAL"},
    {"[", "BRACKETLEFT"},
    {"]", "BRACKETRIGHT"},
    {";", "SEMICOLON"},
    {"'", "QUOTE"},
    {",", "COMMA"},
    {".", "PERIOD"},
}};

constexpr std::array<KeyAlias, 4> kMoreKeyAliases = {{
    {"/", "SLASH"},
    {"\\", "BACKSLASH"},
    {"`", "BACKQUOTE"},
    {"SPACEBAR", "SPACE"},
}};

constexpr std::array<ShortcutActionSpec, 24> kRemappableActions = {{
    {"command_palette", kCmdBoringCommandPalette, "Command Palette",
     "Navigation", "Ctrl+Shift+P"},
    {"tab_search", kCmdTabSearch, "Tab Search", "Navigation", "Ctrl+Shift+A"},
    {"screenshot", kCmdBoringScreenshot, "Take Screenshot", "Tools", ""},
    {"media_hub", kCmdBoringMediaHub, "Media Controls", "Tools", ""},
    {"protection", kCmdBoringProtection, "Protection & Settings", "Privacy",
     ""},
    {"forget_session", kCmdBoringForgetSession, "Forget This Session",
     "Privacy", ""},
    {"reader_mode", kCmdShowReadingModeKeyboard, "Reader Mode", "Navigation",
     "Alt+Shift+R"},
    {"side_tabs", kCmdToggleVerticalTabs, "Side Tabs", "Navigation", ""},
    {"toggle_shelf", kCmdBoringToggleShelf, "Toggle Shelf", "Navigation", ""},
    {"auto_group_tabs", kCmdBoringAutoGroupTabs, "Auto-Group Tabs by Site",
     "Tabs", "Alt+Shift+G"},
    {"split_swap_panes", kCmdBoringSplitSwapPanes, "Swap Split Panes",
     "Split View", "Alt+Shift+X"},
    {"split_toggle_layout", kCmdBoringSplitToggleLayout, "Toggle Split Layout",
     "Split View", "Alt+Shift+L"},
    {"split_cycle_ratio", kCmdBoringSplitCycleRatio, "Cycle Split Ratio",
     "Split View", "Alt+Shift+E"},
    {"split_unsplit", kCmdBoringSplitUnsplit, "Unsplit Active Tabs",
     "Split View", "Alt+Shift+U"},
    {"workspace_1", kCmdBoringWorkspace1, "Workspace 1", "Workspaces",
     "Alt+Shift+1"},
    {"workspace_2", kCmdBoringWorkspace2, "Workspace 2", "Workspaces",
     "Alt+Shift+2"},
    {"workspace_3", kCmdBoringWorkspace3, "Workspace 3", "Workspaces",
     "Alt+Shift+3"},
    {"workspace_4", kCmdBoringWorkspace4, "Workspace 4", "Workspaces",
     "Alt+Shift+4"},
    {"workspace_5", kCmdBoringWorkspace5, "Workspace 5", "Workspaces",
     "Alt+Shift+5"},
    {"workspace_6", kCmdBoringWorkspace6, "Workspace 6", "Workspaces",
     "Alt+Shift+6"},
    {"workspace_7", kCmdBoringWorkspace7, "Workspace 7", "Workspaces",
     "Alt+Shift+7"},
    {"workspace_8", kCmdBoringWorkspace8, "Workspace 8", "Workspaces",
     "Alt+Shift+8"},
    {"workspace_9", kCmdBoringWorkspace9, "Workspace 9", "Workspaces",
     "Alt+Shift+9"},
    {"workspace_prev", kCmdBoringWorkspacePrev, "Previous Workspace",
     "Workspaces", "Alt+Shift+0"},
}};

std::string_view TrimAscii(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) {
    s.remove_prefix(1);
  }
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) {
    s.remove_suffix(1);
  }
  return s;
}

std::string ToAsciiUpper(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) {
    if (c >= 'a' && c <= 'z') {
      out.push_back(static_cast<char>(c - ('a' - 'A')));
    } else {
      out.push_back(static_cast<char>(c));
    }
  }
  return out;
}

const KeyDescriptor* FindPrimaryKey(std::string_view canonical) {
  for (const auto& k : kCanonicalKeys) {
    if (canonical == k.canonical) {
      return &k;
    }
  }
  return nullptr;
}

const ExtraKeyDescriptor* FindExtraKey(std::string_view canonical) {
  for (const auto& k : kExtraKeys) {
    if (canonical == k.canonical) {
      return &k;
    }
  }
  return nullptr;
}

std::optional<std::string> CanonicalizeKeyToken(std::string_view upper_token) {
  if (FindPrimaryKey(upper_token) != nullptr ||
      FindExtraKey(upper_token) != nullptr) {
    return std::string(upper_token);
  }
  for (const auto& alias : kKeyAliases) {
    if (upper_token == alias.alias) {
      return std::string(alias.canonical);
    }
  }
  for (const auto& alias : kMoreKeyAliases) {
    if (upper_token == alias.alias) {
      return std::string(alias.canonical);
    }
  }
  return std::nullopt;
}

std::string DisplayNameForKey(std::string_view canonical) {
  if (const KeyDescriptor* d = FindPrimaryKey(canonical)) {
    return std::string(d->display);
  }
  if (const ExtraKeyDescriptor* e = FindExtraKey(canonical)) {
    return std::string(e->display);
  }
  return std::string(canonical);
}

std::optional<ShortcutChord> DefaultChordForSpec(
    const ShortcutActionSpec& spec) {
  if (!spec.default_chord || spec.default_chord[0] == '\0') {
    return std::nullopt;
  }
  return ParseShortcutChord(spec.default_chord);
}

}  // namespace

const char* ShortcutValidationErrorToString(ShortcutValidationError error) {
  switch (error) {
    case ShortcutValidationError::kOk:
      return "ok";
    case ShortcutValidationError::kEmptyKey:
      return "empty_key";
    case ShortcutValidationError::kUnsupportedKey:
      return "unsupported_key";
    case ShortcutValidationError::kForbiddenCtrlAlt:
      return "forbidden_ctrl_alt";
    case ShortcutValidationError::kMissingSafeModifier:
      return "missing_safe_modifier";
    case ShortcutValidationError::kReservedChord:
      return "reserved_chord";
    case ShortcutValidationError::kDuplicateBinding:
      return "duplicate_binding";
    case ShortcutValidationError::kUnknownAction:
      return "unknown_action";
  }
  return "unknown";
}

std::span<const ShortcutActionSpec> GetRemappableShortcutActions() {
  return kRemappableActions;
}

const ShortcutActionSpec* FindShortcutActionById(std::string_view action_id) {
  if (action_id.empty() || action_id.size() > kMaxActionIdLength) {
    return nullptr;
  }
  for (const auto& spec : kRemappableActions) {
    if (action_id == spec.action_id) {
      return &spec;
    }
  }
  return nullptr;
}

const ShortcutActionSpec* FindShortcutActionByCommandId(int command_id) {
  for (const auto& spec : kRemappableActions) {
    if (spec.command_id == command_id) {
      return &spec;
    }
  }
  return nullptr;
}

bool IsCanonicalShortcutKey(std::string_view key) {
  return FindPrimaryKey(key) != nullptr || FindExtraKey(key) != nullptr;
}

bool IsFunctionShortcutKey(std::string_view key) {
  const KeyDescriptor* d = FindPrimaryKey(key);
  return d != nullptr && d->is_function_key;
}

std::optional<ShortcutChord> ParseShortcutChord(std::string_view text) {
  text = TrimAscii(text);
  if (text.empty() || text.size() > kMaxShortcutStringLength) {
    return std::nullopt;
  }
  for (unsigned char c : text) {
    if (c < 0x20 || c >= 0x7F) {
      return std::nullopt;
    }
  }

  ShortcutChord chord;
  size_t pos = 0;
  size_t token_count = 0;

  while (pos <= text.size()) {
    const size_t plus = text.find('+', pos);
    const std::string_view raw_tok =
        plus == std::string_view::npos ? text.substr(pos)
                                       : text.substr(pos, plus - pos);
    const std::string_view tok = TrimAscii(raw_tok);
    if (tok.empty()) {
      return std::nullopt;
    }
    ++token_count;
    if (token_count > 4) {
      return std::nullopt;
    }

    const std::string upper = ToAsciiUpper(tok);
    if (upper == "CTRL" || upper == "CONTROL") {
      if (chord.ctrl || !chord.key.empty()) {
        return std::nullopt;
      }
      chord.ctrl = true;
    } else if (upper == "ALT" || upper == "OPTION") {
      if (chord.alt || !chord.key.empty()) {
        return std::nullopt;
      }
      chord.alt = true;
    } else if (upper == "SHIFT") {
      if (chord.shift || !chord.key.empty()) {
        return std::nullopt;
      }
      chord.shift = true;
    } else {
      if (!chord.key.empty()) {
        return std::nullopt;
      }
      auto canonical = CanonicalizeKeyToken(upper);
      if (!canonical.has_value()) {
        return std::nullopt;
      }
      chord.key = std::move(*canonical);
    }

    if (plus == std::string_view::npos) {
      break;
    }
    pos = plus + 1;
    if (pos == text.size()) {
      // Trailing '+' with no key token.
      return std::nullopt;
    }
  }

  if (chord.key.empty()) {
    return std::nullopt;
  }
  return chord;
}

std::string FormatShortcutChord(const ShortcutChord& chord) {
  if (chord.key.empty()) {
    return "";
  }
  std::string out;
  out.reserve(32);
  if (chord.ctrl) {
    out.append("Ctrl+");
  }
  if (chord.alt) {
    out.append("Alt+");
  }
  if (chord.shift) {
    out.append("Shift+");
  }
  out.append(DisplayNameForKey(chord.key));
  return out;
}

bool IsReservedShortcutChord(const ShortcutChord& chord) {
  const std::string_view key = chord.key;
  if (key.empty()) {
    return false;
  }

  // Always reserved regardless of modifiers (Stop/Close Find, Task Manager,
  // Start menu, DevTools toggle).
  if (key == "ESCAPE" || key == "F12") {
    return true;
  }

  // F5 (bare, Ctrl+F5, Shift+F5): reload / hard reload.
  if (key == "F5" && !chord.alt) {
    return true;
  }

  // Bare function keys owned by Chromium 159 desktop accelerator_table.cc.
  if (!chord.ctrl && !chord.alt && !chord.shift) {
    if (key == "F3" || key == "F6" || key == "F7" || key == "F10" ||
        key == "F11") {
      return true;
    }
  }

  // Shift+function keys owned by Chromium 159 desktop accelerator_table.cc.
  if (!chord.ctrl && !chord.alt && chord.shift) {
    if (key == "F3" || key == "F6") {
      return true;
    }
  }

  // Ctrl-only built-in Chromium 159 desktop and standard editing chords.
  if (chord.ctrl && !chord.alt && !chord.shift) {
    if (key == "A" || key == "B" || key == "C" || key == "D" || key == "E" ||
        key == "F" || key == "G" || key == "H" || key == "J" || key == "K" ||
        key == "L" || key == "N" || key == "O" || key == "P" || key == "Q" ||
        key == "R" || key == "S" || key == "T" || key == "U" || key == "V" ||
        key == "W" || key == "X" || key == "Z" || key == "0" || key == "1" ||
        key == "2" || key == "3" || key == "4" || key == "5" || key == "6" ||
        key == "7" || key == "8" || key == "9" || key == "MINUS" ||
        key == "EQUAL" || key == "F4" || key == "F6" || key == "TAB" ||
        key == "PAGEUP" || key == "PAGEDOWN") {
      return true;
    }
  }

  // Ctrl+Shift built-in Chromium 159 desktop chords.
  // Note: Ctrl+Shift+P (Command Palette) and Ctrl+Shift+A (Tab Search) are
  // Boring's own remappable defaults and stay intentionally allowed.
  if (chord.ctrl && !chord.alt && chord.shift) {
    if (key == "B" || key == "C" || key == "D" || key == "G" ||
        key == "I" || key == "J" || key == "L" || key == "M" || key == "N" ||
        key == "O" || key == "R" || key == "T" || key == "W" ||
        key == "DELETE" || key == "TAB" || key == "PAGEUP" ||
        key == "PAGEDOWN" || key == "MINUS" || key == "EQUAL") {
      return true;
    }
  }

  // Windows OS / window-management Alt chords (with or without Shift).
  if (chord.alt && !chord.ctrl) {
    if (key == "F4" || key == "TAB" || key == "SPACE") {
      return true;
    }
  }

  // Alt-only built-in Chromium 159 desktop navigation and menu chords.
  if (!chord.ctrl && chord.alt && !chord.shift) {
    if (key == "D" || key == "E" || key == "F" || key == "LEFT" ||
        key == "RIGHT" || key == "HOME") {
      return true;
    }
  }

  // Alt+Shift built-in Chromium 159 desktop chords (excluding Boring's own
  // remappable defaults Alt+Shift+R for Reader Mode, Alt+Shift+X for Swap
  // Split Panes, Alt+Shift+G/L/E/U for Auto-Group & Split View, and
  // Alt+Shift+0..9 for Workspaces).
  if (!chord.ctrl && chord.alt && chord.shift) {
    if (key == "A" || key == "B" || key == "C" || key == "N" || key == "P" ||
        key == "T" || key == "W" || key == "Z") {
      return true;
    }
  }

  return false;
}

ShortcutValidationResult ValidateShortcutBinding(const ShortcutChord& chord) {
  ShortcutValidationResult res;
  if (chord.key.empty()) {
    res.error = ShortcutValidationError::kEmptyKey;
    res.message = "Shortcut key cannot be empty.";
    return res;
  }
  if (!IsCanonicalShortcutKey(chord.key)) {
    res.error = ShortcutValidationError::kUnsupportedKey;
    res.message = "Unsupported shortcut key.";
    return res;
  }
  if (chord.ctrl && chord.alt) {
    res.error = ShortcutValidationError::kForbiddenCtrlAlt;
    res.message =
        "Ctrl+Alt shortcuts are disabled on Windows because they conflict with "
        "AltGr keyboards.";
    return res;
  }
  if (IsReservedShortcutChord(chord)) {
    res.error = ShortcutValidationError::kReservedChord;
    res.message =
        "This shortcut is reserved for a critical Windows or browser action.";
    return res;
  }
  if (!chord.ctrl && !chord.alt && !IsFunctionShortcutKey(chord.key)) {
    res.error = ShortcutValidationError::kMissingSafeModifier;
    res.message =
        "Shortcut must include Ctrl or Alt (or use a function key F1-F11) so "
        "it does not interfere with typing.";
    return res;
  }
  res.error = ShortcutValidationError::kOk;
  return res;
}

ShortcutValidationResult ValidateShortcutMap(
    const ShortcutOverrideMap& overrides) {
  for (const auto& [action_id, chord] : overrides) {
    if (FindShortcutActionById(action_id) == nullptr) {
      ShortcutValidationResult res;
      res.error = ShortcutValidationError::kUnknownAction;
      res.message = "Unknown shortcut action: " + action_id;
      return res;
    }
    ShortcutValidationResult single = ValidateShortcutBinding(chord);
    if (!single.ok()) {
      return single;
    }
  }

  // Merge defaults with overrides to catch collisions both between two
  // overrides and between an override and another action's active default.
  std::map<ShortcutChord, std::string> seen;
  for (const auto& spec : kRemappableActions) {
    std::optional<ShortcutChord> effective;
    if (auto it = overrides.find(spec.action_id); it != overrides.end()) {
      effective = it->second;
    } else {
      effective = DefaultChordForSpec(spec);
    }
    if (!effective.has_value()) {
      continue;
    }
    auto [inserted_it, inserted] =
        seen.emplace(*effective, std::string(spec.action_id));
    if (!inserted) {
      ShortcutValidationResult res;
      res.error = ShortcutValidationError::kDuplicateBinding;
      res.conflict_action_id = inserted_it->second;
      res.message = "Shortcut " + FormatShortcutChord(*effective) +
                    " is already assigned to " + inserted_it->second + ".";
      return res;
    }
  }

  return ShortcutValidationResult{};
}

ShortcutOverrideMap BuildDefaultShortcutMap() {
  ShortcutOverrideMap defaults;
  for (const auto& spec : kRemappableActions) {
    if (auto chord = DefaultChordForSpec(spec); chord.has_value()) {
      defaults.emplace(std::string(spec.action_id), std::move(*chord));
    }
  }
  return defaults;
}

SanitizeShortcutMapResult SanitizeShortcutOverrides(
    const ShortcutOverrideMap& raw_overrides) {
  SanitizeShortcutMapResult out;
  const ShortcutOverrideMap defaults = BuildDefaultShortcutMap();

  // Pass 1: filter unknown actions, invalid/unsafe chords, and redundant
  // entries that equal the action's own default.
  for (const auto& [action_id, chord] : raw_overrides) {
    const ShortcutActionSpec* spec = FindShortcutActionById(action_id);
    if (!spec) {
      ++out.dropped_entries;
      out.rejected_actions.push_back(action_id);
      continue;
    }
    if (!ValidateShortcutBinding(chord).ok()) {
      ++out.dropped_entries;
      out.rejected_actions.push_back(action_id);
      continue;
    }
    auto def_it = defaults.find(action_id);
    if (def_it != defaults.end() && def_it->second == chord) {
      // Redundant override equal to default: normalize cleanly without error.
      continue;
    }
    out.overrides.emplace(action_id, chord);
  }

  // Pass 2: eliminate duplicate chords among custom overrides deterministically
  // (earlier action_id in std::map order wins).
  {
    std::set<ShortcutChord> used_override_chords;
    for (auto it = out.overrides.begin(); it != out.overrides.end();) {
      if (!used_override_chords.insert(it->second).second) {
        ++out.dropped_entries;
        out.rejected_actions.push_back(it->first);
        it = out.overrides.erase(it);
      } else {
        ++it;
      }
    }
  }

  // Pass 3: fixed-point pruning against active (non-overridden) defaults.
  // If override A collides with an un-overridden action B's default, drop A
  // back to its own default and re-check until the effective map is conflict-free.
  bool changed = true;
  while (changed) {
    changed = false;
    std::set<ShortcutChord> active_defaults;
    for (const auto& [def_action, def_chord] : defaults) {
      if (!out.overrides.contains(def_action)) {
        active_defaults.insert(def_chord);
      }
    }
    for (auto it = out.overrides.begin(); it != out.overrides.end();) {
      if (active_defaults.contains(it->second)) {
        ++out.dropped_entries;
        out.rejected_actions.push_back(it->first);
        it = out.overrides.erase(it);
        changed = true;
      } else {
        ++it;
      }
    }
  }

  return out;
}

ShortcutOverrideMap BuildEffectiveShortcutMap(
    const ShortcutOverrideMap& raw_overrides) {
  ShortcutOverrideMap effective = BuildDefaultShortcutMap();
  const SanitizeShortcutMapResult sanitized =
      SanitizeShortcutOverrides(raw_overrides);
  for (const auto& [action_id, chord] : sanitized.overrides) {
    effective[action_id] = chord;
  }
  return effective;
}

}  // namespace boring::shortcuts
