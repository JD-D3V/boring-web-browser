#!/usr/bin/env python3
"""Offline compiled C++20 probes, Node DOM harnesses, threading/GPO/OTR
contracts, patch hygiene, and Chromium 159 clang-cl /Zs /WX verification for
Wave 19C:
  - Custom Shortcuts built-in Chromium 159 collision alignment, zero UI-thread
    disk I/O, live hot-reload via ReloadBoringAcceleratorsForProfile, safe
    teardown unregistration, and serialized MayBlock SequencedTaskRunner.
  - ProtectionMessageHandler::OnJavascriptDisallowed cleanup, serialized
    Reader Mode appearance SequencedTaskRunner, and Fingerprint GPO lock.
  - COM STA ShellExecuteExW / ShellExecuteW in drm_handoff_infobar.cc and
    crashes_ui.cc, plus OTR Crashpad delete guard.
  - Alt+Shift+ workspace shortcut hint fix in command_palette_model.cc.

100% offline: never launches browser windows, never makes external network
calls, and accesses E:\\ung-159-112 strictly read-only when present.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave19_ui_threading_and_shortcuts.py
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
BORING = CORE / "components" / "boring"
PATCHES_DIR = CORE / "patches"
PATCH_UI_POLISH = PATCHES_DIR / "159" / "ui-polish.patch"

SHORTCUTS_DIR = BORING / "shortcuts"
MODEL_H = SHORTCUTS_DIR / "shortcut_model.h"
MODEL_CC = SHORTCUTS_DIR / "shortcut_model.cc"
STORE_H = SHORTCUTS_DIR / "shortcut_store.h"
STORE_CC = SHORTCUTS_DIR / "shortcut_store.cc"
REGISTRY_H = SHORTCUTS_DIR / "shortcut_registry.h"
REGISTRY_CC = SHORTCUTS_DIR / "shortcut_registry.cc"

PROTECTION_UI_CC = BORING / "protection" / "protection_ui.cc"
SITE_RULES_H = BORING / "protection" / "site_rules_handler.h"
SITE_RULES_CC = BORING / "protection" / "site_rules_handler.cc"

DRM_INFOBAR_CC = BORING / "drm_handoff" / "drm_handoff_infobar.cc"
CRASHES_UI_CC = BORING / "crashes" / "crashes_ui.cc"
PALETTE_MODEL_CC = BORING / "command_palette" / "command_palette_model.cc"

CHROMIUM_159_SRC = Path(r"E:\ung-159-112\build\src")
CHROMIUM_159_OUT = CHROMIUM_159_SRC / "out" / "Default"
CHROMIUM_159_FALLBACK_GEN = Path(r"E:\ung-159-58\build\src\out\Default\gen")
CHROMIUM_159_CLANG_CL = (
    CHROMIUM_159_SRC
    / "third_party"
    / "llvm-build"
    / "Release+Asserts"
    / "bin"
    / "clang-cl.exe"
)

for p in (str(TOOLS), str(TESTS)):
    if p not in sys.path:
        sys.path.insert(0, p)

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import page_checks  # noqa: E402
import patch_budget  # noqa: E402

EM_DASH_RE = re.compile(
    "(?:"
    + chr(0x2014)
    + "|"
    + "&"
    + "mdash;"
    + "|"
    + "&#"
    + "8212;"
    + "|"
    + "&#x"
    + "2014;"
    + "|"
    + "\\\\"
    + "u"
    + "2014)",
    re.IGNORECASE,
)
FORBIDDEN_WORD_RE = re.compile(r"\b" + "sen" + "ior\b", re.IGNORECASE)

OWNED_FILES = (
    MODEL_H,
    MODEL_CC,
    STORE_H,
    STORE_CC,
    REGISTRY_H,
    REGISTRY_CC,
    PATCH_UI_POLISH,
    PROTECTION_UI_CC,
    SITE_RULES_H,
    SITE_RULES_CC,
    DRM_INFOBAR_CC,
    CRASHES_UI_CC,
    PALETTE_MODEL_CC,
    Path(__file__).resolve(),
)


def make_temp_dir(prefix: str = "w19c-") -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix=prefix, dir=base)


def run_chromium_clang_cl_check(
    src_path: Path, like_obj: str, *, strict_warnings: bool = False
) -> subprocess.CompletedProcess[str]:
    base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, like_obj)
    cmd = check_compile.retarget(base_cmd, src_path.resolve(), None)
    if (
        cmd[0].lower().endswith(("ninja", "ninja.exe")) or cmd[1:3] == ["-t", "msvc"]
    ) and "--" in cmd:
        cmd = cmd[cmd.index("--") + 1 :]
    cmd[0] = str(CHROMIUM_159_CLANG_CL)
    if CHROMIUM_159_FALLBACK_GEN.is_dir():
        chained: list[str] = []
        for arg in cmd:
            chained.append(arg)
            if arg in ("-Igen", "/Igen"):
                chained.append(f"-I{CHROMIUM_159_FALLBACK_GEN.as_posix()}")
            elif arg.startswith(("-Igen/", "/Igen/")):
                chained.append(f"-I{(CHROMIUM_159_FALLBACK_GEN / arg[6:]).as_posix()}")
        cmd = chained
    cmd.insert(1, f"-I{(CORE / 'chromium_src').resolve().as_posix()}")
    cmd.insert(2, f"-I{CORE.resolve().as_posix()}")
    cmd.append("/WX")
    if strict_warnings:
        cmd.extend(
            [
                "/clang:-Wall",
                "/clang:-Wextra",
                "/clang:-Wno-unused-parameter",
                "/clang:-Wno-missing-field-initializers",
                "/clang:-Wexit-time-destructors",
                "/clang:-Werror",
            ]
        )
    return subprocess.run(
        cmd,
        cwd=CHROMIUM_159_OUT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=240,
    )


def write_registry_stub_headers(stub_root: Path) -> None:
    files = {
        "base/files/file_path.h": """
            #ifndef BASE_FILES_FILE_PATH_H_
            #define BASE_FILES_FILE_PATH_H_
            #include <string>
            namespace base {
            class FilePath {
             public:
              FilePath() = default;
              explicit FilePath(std::string p) : path_(std::move(p)) {}
              bool empty() const { return path_.empty(); }
              std::string AsUTF8Unsafe() const { return path_; }
             private:
              std::string path_;
            };
            }  // namespace base
            #endif
        """,
        "ui/events/event_constants.h": """
            #ifndef UI_EVENTS_EVENT_CONSTANTS_H_
            #define UI_EVENTS_EVENT_CONSTANTS_H_
            namespace ui {
            using EventFlags = int;
            constexpr EventFlags EF_NONE = 0;
            constexpr EventFlags EF_SHIFT_DOWN = 1 << 1;
            constexpr EventFlags EF_CONTROL_DOWN = 1 << 2;
            constexpr EventFlags EF_ALT_DOWN = 1 << 3;
            }  // namespace ui
            #endif
        """,
        "ui/events/keycodes/keyboard_codes.h": """
            #ifndef UI_EVENTS_KEYCODES_KEYBOARD_CODES_H_
            #define UI_EVENTS_KEYCODES_KEYBOARD_CODES_H_
            #include <cstdint>
            namespace ui {
            enum KeyboardCode : uint16_t {
              VKEY_UNKNOWN = 0,
              VKEY_BACK = 0x08, VKEY_TAB = 0x09, VKEY_RETURN = 0x0D,
              VKEY_ESCAPE = 0x1B, VKEY_SPACE = 0x20, VKEY_PRIOR = 0x21,
              VKEY_NEXT = 0x22, VKEY_END = 0x23, VKEY_HOME = 0x24,
              VKEY_LEFT = 0x25, VKEY_UP = 0x26, VKEY_RIGHT = 0x27,
              VKEY_DOWN = 0x28, VKEY_INSERT = 0x2D, VKEY_DELETE = 0x2E,
              VKEY_0 = 0x30, VKEY_1 = 0x31, VKEY_2 = 0x32, VKEY_3 = 0x33,
              VKEY_4 = 0x34, VKEY_5 = 0x35, VKEY_6 = 0x36, VKEY_7 = 0x37,
              VKEY_8 = 0x38, VKEY_9 = 0x39,
              VKEY_A = 0x41, VKEY_B = 0x42, VKEY_C = 0x43, VKEY_D = 0x44,
              VKEY_E = 0x45, VKEY_F = 0x46, VKEY_G = 0x47, VKEY_H = 0x48,
              VKEY_I = 0x49, VKEY_J = 0x4A, VKEY_K = 0x4B, VKEY_L = 0x4C,
              VKEY_M = 0x4D, VKEY_N = 0x4E, VKEY_O = 0x4F, VKEY_P = 0x50,
              VKEY_Q = 0x51, VKEY_R = 0x52, VKEY_S = 0x53, VKEY_T = 0x54,
              VKEY_U = 0x55, VKEY_V = 0x56, VKEY_W = 0x57, VKEY_X = 0x58,
              VKEY_Y = 0x59, VKEY_Z = 0x5A,
              VKEY_F1 = 0x70, VKEY_F2 = 0x71, VKEY_F3 = 0x72, VKEY_F4 = 0x73,
              VKEY_F5 = 0x74, VKEY_F6 = 0x75, VKEY_F7 = 0x76, VKEY_F8 = 0x77,
              VKEY_F9 = 0x78, VKEY_F10 = 0x79, VKEY_F11 = 0x7A, VKEY_F12 = 0x7B,
              VKEY_OEM_1 = 0xBA, VKEY_OEM_PLUS = 0xBB, VKEY_OEM_COMMA = 0xBC,
              VKEY_OEM_MINUS = 0xBD, VKEY_OEM_PERIOD = 0xBE, VKEY_OEM_2 = 0xBF,
              VKEY_OEM_3 = 0xC0, VKEY_OEM_4 = 0xDB, VKEY_OEM_5 = 0xDC,
              VKEY_OEM_6 = 0xDD, VKEY_OEM_7 = 0xDE,
            };
            }  // namespace ui
            #endif
        """,
        "ui/base/accelerators/accelerator.h": """
            #ifndef UI_BASE_ACCELERATORS_ACCELERATOR_H_
            #define UI_BASE_ACCELERATORS_ACCELERATOR_H_
            #include <compare>
            #include <tuple>
            #include "ui/events/event_constants.h"
            #include "ui/events/keycodes/keyboard_codes.h"
            namespace ui {
            class Accelerator {
             public:
              constexpr Accelerator() = default;
              constexpr Accelerator(KeyboardCode key_code, int modifiers)
                  : key_code_(key_code), modifiers_(modifiers) {}
              constexpr KeyboardCode key_code() const { return key_code_; }
              constexpr int modifiers() const { return modifiers_; }
              constexpr bool operator==(const Accelerator&) const = default;
              constexpr auto operator<=>(const Accelerator& rhs) const {
                return std::tie(key_code_, modifiers_) <=>
                       std::tie(rhs.key_code_, rhs.modifiers_);
              }
             private:
              KeyboardCode key_code_ = VKEY_UNKNOWN;
              int modifiers_ = EF_NONE;
            };
            class AcceleratorTarget {
             public:
              virtual ~AcceleratorTarget() = default;
            };
            }  // namespace ui
            #endif
        """,
        "ui/base/accelerators/accelerator_manager.h": """
            #ifndef UI_BASE_ACCELERATORS_ACCELERATOR_MANAGER_H_
            #define UI_BASE_ACCELERATORS_ACCELERATOR_MANAGER_H_
            namespace ui {
            class AcceleratorManager {
             public:
              enum HandlerPriority { kNormalPriority, kHighPriority };
            };
            }  // namespace ui
            #endif
        """,
        "ui/views/focus/focus_manager.h": """
            #ifndef UI_VIEWS_FOCUS_FOCUS_MANAGER_H_
            #define UI_VIEWS_FOCUS_FOCUS_MANAGER_H_
            #include <cstdlib>
            #include <iostream>
            #include <set>
            #include <utility>
            #include "ui/base/accelerators/accelerator.h"
            #include "ui/base/accelerators/accelerator_manager.h"
            namespace views {
            class FocusManager {
             public:
              void RegisterAccelerator(const ui::Accelerator& accel,
                                       ui::AcceleratorManager::HandlerPriority,
                                       ui::AcceleratorTarget* target) {
                if (!registered_.insert({accel, target}).second) {
                  std::cerr << "FAIL: duplicate RegisterAccelerator target\\n";
                  std::exit(2);
                }
              }
              void UnregisterAccelerator(const ui::Accelerator& accel,
                                         ui::AcceleratorTarget* target) {
                registered_.erase({accel, target});
              }
              bool IsRegistered(const ui::Accelerator& accel,
                                ui::AcceleratorTarget* target) const {
                return registered_.contains({accel, target});
              }
              size_t count() const { return registered_.size(); }
             private:
              std::set<std::pair<ui::Accelerator, ui::AcceleratorTarget*>>
                  registered_;
            };
            }  // namespace views
            #endif
        """,
    }
    for rel, content in files.items():
        path = stub_root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(content).lstrip(), encoding="utf-8")


MODEL_AND_PALETTE_PROBE_SRC = r"""
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>

#include "components/boring/command_palette/command_palette_model.h"
#include "components/boring/shortcuts/shortcut_model.h"
#include "components/boring/shortcuts/shortcut_store.h"

namespace {

void Check(bool cond, const char* msg) {
  if (!cond) {
    std::cerr << "FAIL: " << msg << "\n";
    std::exit(1);
  }
}

using namespace boring::shortcuts;

ShortcutChord MustParse(std::string_view text) {
  auto parsed = ParseShortcutChord(text);
  if (!parsed.has_value()) {
    std::cerr << "FAIL: could not parse chord: " << text << "\n";
    std::exit(1);
  }
  return *parsed;
}

}  // namespace

int main(int argc, char** argv) {
  Check(argc >= 2, "missing temp root arg");
  const std::filesystem::path root(argv[1]);

  // 1. Built-in Chromium 159 desktop chords MUST reject before saving.
  const char* kChromiumBuiltins[] = {
      "Ctrl+H",        "Ctrl+J",        "Ctrl+D",        "Ctrl+K",
      "Ctrl+P",        "Ctrl+S",        "Ctrl+U",        "Ctrl+O",
      "Ctrl+G",        "Ctrl+B",        "Ctrl+E",        "Ctrl+0",
      "Ctrl+1",        "Ctrl+9",        "Ctrl+Minus",    "Ctrl+Equal",
      "Ctrl+PageUp",   "Ctrl+PageDown", "Ctrl+F6",
      "Ctrl+Shift+B",  "Ctrl+Shift+C",  "Ctrl+Shift+D",  "Ctrl+Shift+G",
      "Ctrl+Shift+I",  "Ctrl+Shift+J",  "Ctrl+Shift+L",  "Ctrl+Shift+M",
      "Ctrl+Shift+O",  "Ctrl+Shift+R",  "Ctrl+Shift+Delete",
      "Ctrl+Shift+PageUp", "Ctrl+Shift+PageDown",
      "Ctrl+Shift+Minus", "Ctrl+Shift+Equal",
      "Alt+D",         "Alt+E",         "Alt+F",         "Alt+Left",
      "Alt+Right",     "Alt+Home",      "Alt+Shift+A",   "Alt+Shift+B",
      "Alt+Shift+C",   "Alt+Shift+N",   "Alt+Shift+P",   "Alt+Shift+T",
      "Alt+Shift+W",   "Alt+Shift+Z",   "F3",
      "Shift+F3",      "F6",            "Shift+F6",      "F7",
      "F10",           "F11",           "F12",           "Escape",
  };

  const ShortcutStore store(root.string(), /*is_off_the_record=*/false);
  for (const char* chord_str : kChromiumBuiltins) {
    const ShortcutChord c = MustParse(chord_str);
    Check(IsReservedShortcutChord(c), chord_str);
    const auto v = ValidateShortcutBinding(c);
    Check(v.error == ShortcutValidationError::kReservedChord, chord_str);
    ShortcutOverrideMap attempt;
    attempt["screenshot"] = c;
    const auto save_res = store.Save(attempt);
    Check(save_res.status == ShortcutStoreStatus::kValidationError, chord_str);
    Check(save_res.validation.error == ShortcutValidationError::kReservedChord,
          chord_str);
  }
  Check(!std::filesystem::exists(store.file_path_utf8()),
        "rejected built-in chords must never write boring_shortcuts.json");

  // 2. All 24 Boring action defaults + non-colliding custom chords MUST pass.
  const auto actions = GetRemappableShortcutActions();
  Check(actions.size() == 24, "24 remappable actions");
  for (const auto& spec : actions) {
    if (spec.default_chord && spec.default_chord[0] != '\0') {
      const ShortcutChord c = MustParse(spec.default_chord);
      Check(!IsReservedShortcutChord(c), spec.action_id);
      Check(ValidateShortcutBinding(c).ok(), spec.action_id);
    }
  }
  Check(ValidateShortcutMap(ShortcutOverrideMap{}).ok(),
        "empty override map with all 24 defaults must pass");

  for (const char* allowed :
       {"Ctrl+Shift+P", "Ctrl+Shift+A", "Alt+Shift+R", "Alt+Shift+G",
        "Alt+Shift+X", "Alt+Shift+L", "Alt+Shift+E", "Alt+Shift+U",
        "Alt+Shift+0", "Alt+Shift+1",
        "Alt+Shift+9", "Ctrl+Shift+K", "Ctrl+Shift+Y", "Ctrl+Shift+E",
        "Alt+Shift+S", "Alt+Shift+K", "F8", "F9", "Shift+F8", "Alt+F9",
        "Ctrl+F9", "Alt+K"}) {
    const ShortcutChord c = MustParse(allowed);
    Check(!IsReservedShortcutChord(c), allowed);
    Check(ValidateShortcutBinding(c).ok(), allowed);
  }

  // 3. CommandPaletteModel workspace hints use Windows-safe Alt+Shift+1..9.
  boring::command_palette::CommandPaletteModel palette;
  for (size_t i = 0; i < 9; ++i) {
    boring::command_palette::WorkspaceInput ws;
    ws.workspace_id = "ws_" + std::to_string(i + 1);
    ws.name = "Space " + std::to_string(i + 1);
    ws.display_index = i;
    ws.tab_count = 2;
    Check(palette.AddWorkspace(ws) >= 1, "AddWorkspace succeeds");
  }
  boring::command_palette::SearchOptions opts;
  opts.max_results = 32;
  const auto resp = palette.Search("#", opts);
  size_t checked_hints = 0;
  for (const auto& res : resp.results) {
    if (res.item.kind == boring::command_palette::ItemKind::kWorkspaceSwitch) {
      Check(res.item.shortcut_hint.starts_with("Alt+Shift+"),
            "workspace shortcut hint must use Alt+Shift+");
      Check(res.item.shortcut_hint.find("Ctrl+Alt+") == std::string::npos,
            "stale Ctrl+Alt+ hint must be gone");
      ++checked_hints;
    }
  }
  Check(checked_hints == 9, "all 9 workspace switch hints verified");

  std::cout << "W19C_MODEL_PALETTE_OK\n";
  return 0;
}
"""


HOT_RELOAD_PROBE_SRC = r"""
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <string>

#include "base/files/file_path.h"
#include "components/boring/shortcuts/shortcut_registry.h"
#include "ui/base/accelerators/accelerator.h"
#include "ui/views/focus/focus_manager.h"

namespace {

void Check(bool cond, const char* msg) {
  if (!cond) {
    std::cerr << "FAIL: " << msg << "\n";
    std::exit(1);
  }
}

struct FakeWindow {
  class Target : public ui::AcceleratorTarget {};
  Target target;
  std::map<ui::Accelerator, int> table;
  views::FocusManager fm;

  void SeedDefaults() {
    auto add = [&](const ui::Accelerator& a, int cmd) {
      table[a] = cmd;
      fm.RegisterAccelerator(a, ui::AcceleratorManager::kNormalPriority,
                             &target);
    };
    add(ui::Accelerator(ui::VKEY_P, ui::EF_CONTROL_DOWN | ui::EF_SHIFT_DOWN),
        boring::shortcuts::kCmdBoringCommandPalette);
    add(ui::Accelerator(ui::VKEY_1, ui::EF_ALT_DOWN | ui::EF_SHIFT_DOWN),
        boring::shortcuts::kCmdBoringWorkspace1);
    add(ui::Accelerator(ui::VKEY_2, ui::EF_ALT_DOWN | ui::EF_SHIFT_DOWN),
        boring::shortcuts::kCmdBoringWorkspace2);
    add(ui::Accelerator(ui::VKEY_H, ui::EF_CONTROL_DOWN), 40010);
  }
};

}  // namespace

int main(int argc, char** argv) {
  Check(argc >= 2, "missing profile dir");
  const std::filesystem::path root(argv[1]);

  const ui::Accelerator kDefaultPalette(
      ui::VKEY_P, ui::EF_CONTROL_DOWN | ui::EF_SHIFT_DOWN);
  const ui::Accelerator kCustomPalette1(
      ui::VKEY_K, ui::EF_CONTROL_DOWN | ui::EF_SHIFT_DOWN);
  const ui::Accelerator kCustomPalette2(
      ui::VKEY_K, ui::EF_ALT_DOWN | ui::EF_SHIFT_DOWN);
  const ui::Accelerator kCustomShot(ui::VKEY_S,
                                    ui::EF_ALT_DOWN | ui::EF_SHIFT_DOWN);
  const ui::Accelerator kDefaultWs1(ui::VKEY_1,
                                    ui::EF_ALT_DOWN | ui::EF_SHIFT_DOWN);
  const ui::Accelerator kDefaultWs2(ui::VKEY_2,
                                    ui::EF_ALT_DOWN | ui::EF_SHIFT_DOWN);

  // 1. Cold-start corrupt file: ApplyBoringAcceleratorOverrides MUST perform
  //    ZERO synchronous disk/copy_file I/O on the UI thread!
  {
    boring::ResetBoringShortcutRegistryForTesting();
    const std::filesystem::path corrupt_dir = root / "corrupt_cold";
    std::filesystem::create_directories(corrupt_dir);
    {
      std::ofstream f(corrupt_dir / "boring_shortcuts.json",
                      std::ios::binary | std::ios::trunc);
      f << "{corrupt!!!";
    }
    FakeWindow win;
    win.SeedDefaults();
    const base::FilePath profile(corrupt_dir.string());
    const size_t sync_applied = boring::ApplyBoringAcceleratorOverrides(
        profile, /*is_off_the_record=*/false, &win.table, &win.fm, &win.target);
    Check(sync_applied == 0, "cold Apply must not synchronously apply");
    Check(!std::filesystem::exists(
              corrupt_dir / "boring_shortcuts.json.corrupt.bak"),
          "cold Apply must NEVER run quarantine copy_file on UI thread");

    // Once worker runs on MayBlock sequence, quarantine happens off UI thread.
    boring::LoadBoringShortcutsForProfileOnWorker(profile, false);
    Check(std::filesystem::exists(
              corrupt_dir / "boring_shortcuts.json.corrupt.bak"),
          "worker load quarantines corrupt file off UI thread");
    boring::UnregisterBoringAcceleratorTarget(&win.target);
  }

  // 2. Cold async load -> live reload -> warm cache hit with zero disk I/O ->
  //    live edit across 2 open windows -> safe teardown unregistration ->
  //    live reset to defaults!
  {
    boring::ResetBoringShortcutRegistryForTesting();
    const std::filesystem::path prof_dir = root / "live_profile";
    std::filesystem::create_directories(prof_dir);
    const base::FilePath profile(prof_dir.string());

    // Pre-write overrides directly to disk (simulating previous session).
    {
      std::ofstream f(prof_dir / "boring_shortcuts.json",
                      std::ios::binary | std::ios::trunc);
      f << "{\"schema_version\":1,\"overrides\":{"
           "\"command_palette\":\"Ctrl+Shift+K\","
           "\"screenshot\":\"Alt+Shift+S\"}}";
    }

    auto win1 = std::make_unique<FakeWindow>();
    win1->SeedDefaults();

    // Cold profile: registers win1 without blocking UI thread on disk I/O.
    Check(boring::ApplyBoringAcceleratorOverrides(
              profile, false, &win1->table, &win1->fm, &win1->target) == 0,
          "cold start returns 0 synchronously");
    Check(win1->table.contains(kDefaultPalette),
          "defaults still intact prior to async worker completion");

    // Worker loads JSON off UI thread and UI reply reloads open windows live!
    boring::LoadBoringShortcutsForProfileOnWorker(profile, false);
    const size_t reloaded = boring::ReloadBoringAcceleratorsForProfile(profile);
    Check(reloaded == 1, "win1 updated live on async load completion");
    Check(!win1->table.contains(kDefaultPalette), "old Ctrl+Shift+P removed");
    Check(win1->table.at(kCustomPalette1) ==
              boring::shortcuts::kCmdBoringCommandPalette,
          "win1 command_palette live-updated to Ctrl+Shift+K");
    Check(win1->fm.IsRegistered(kCustomPalette1, &win1->target),
          "win1 FocusManager registered Ctrl+Shift+K");
    Check(win1->table.at(kCustomShot) == boring::shortcuts::kCmdBoringScreenshot,
          "win1 screenshot live-bound to Alt+Shift+S");

    // Delete the JSON file from disk to PROVE win2 applies purely from memory
    // cache with ZERO disk I/O!
    std::filesystem::remove(prof_dir / "boring_shortcuts.json");
    auto win2 = std::make_unique<FakeWindow>();
    win2->SeedDefaults();
    const size_t cache_hit_applied = boring::ApplyBoringAcceleratorOverrides(
        profile, false, &win2->table, &win2->fm, &win2->target);
    Check(cache_hit_applied == 2,
          "warm cache hit applies both overrides synchronously with 0 disk IO");
    Check(win2->table.at(kCustomPalette1) ==
              boring::shortcuts::kCmdBoringCommandPalette,
          "win2 received cached Ctrl+Shift+K");
    Check(win2->table.at(kCustomShot) == boring::shortcuts::kCmdBoringScreenshot,
          "win2 received cached Alt+Shift+S");

    // Built-in Chromium chord rejected BEFORE saving (zero cache/window drift).
    const auto bad_save = boring::SaveBoringShortcutOverrides(
        profile, false, {{"command_palette", "Ctrl+H"}});
    Check(bad_save.status == boring::shortcuts::ShortcutStoreStatus::kValidationError,
          "Ctrl+H rejected before saving");
    Check(bad_save.validation.error ==
              boring::shortcuts::ShortcutValidationError::kReservedChord,
          "Ctrl+H error is kReservedChord");
    Check(boring::ReloadBoringAcceleratorsForProfile(profile) == 0,
          "rejected save leaves open windows untouched");

    // Live edit: remap command_palette -> Alt+Shift+K and swap workspaces.
    const auto edit_save = boring::SaveBoringShortcutOverrides(
        profile, false,
        {{"command_palette", "Alt+Shift+K"},
         {"screenshot", "Alt+Shift+S"},
         {"workspace_1", "Alt+Shift+2"},
         {"workspace_2", "Alt+Shift+1"}});
    Check(edit_save.ok(), "live edit save succeeds");
    Check(boring::ReloadBoringAcceleratorsForProfile(profile) == 2,
          "both open windows hot-reloaded live");
    for (FakeWindow* w : {win1.get(), win2.get()}) {
      Check(!w->table.contains(kCustomPalette1), "old Ctrl+Shift+K removed");
      Check(w->table.at(kCustomPalette2) ==
                boring::shortcuts::kCmdBoringCommandPalette,
            "new Alt+Shift+K applied live");
      Check(w->table.at(kDefaultWs2) == boring::shortcuts::kCmdBoringWorkspace1,
            "workspace_1 swapped live");
      Check(w->table.at(kDefaultWs1) == boring::shortcuts::kCmdBoringWorkspace2,
            "workspace_2 swapped live");
    }

    // Close & destroy win1 cleanly (mirrors ~BrowserView() unregistration).
    boring::UnregisterBoringAcceleratorTarget(&win1->target);
    win1.reset();

    // Reset to defaults and hot-reload: win2 restores all defaults live and
    // unbinds screenshot with ZERO UAF on destroyed win1!
    const auto reset_res = boring::ResetBoringShortcutOverrides(profile, false);
    Check(reset_res.ok(), "reset to defaults succeeds");
    Check(boring::ReloadBoringAcceleratorsForProfile(profile) == 1,
          "only live win2 reloaded after win1 closed");
    Check(!win2->table.contains(kCustomPalette2), "custom Alt+Shift+K cleared");
    Check(!win2->fm.IsRegistered(kCustomPalette2, &win2->target),
          "custom Alt+Shift+K unregistered from FocusManager");
    Check(!win2->table.contains(kCustomShot), "unbound screenshot cleared");
    Check(!win2->fm.IsRegistered(kCustomShot, &win2->target),
          "screenshot unregistered from FocusManager");
    Check(win2->table.at(kDefaultPalette) ==
              boring::shortcuts::kCmdBoringCommandPalette,
          "default Ctrl+Shift+P restored live");
    Check(win2->fm.IsRegistered(kDefaultPalette, &win2->target),
          "default Ctrl+Shift+P re-registered in FocusManager");
    Check(win2->table.at(kDefaultWs1) == boring::shortcuts::kCmdBoringWorkspace1,
          "default workspace_1 restored live");
    Check(win2->table.at(kDefaultWs2) == boring::shortcuts::kCmdBoringWorkspace2,
          "default workspace_2 restored live");

    boring::UnregisterBoringAcceleratorTarget(&win2->target);
    win2.reset();
    Check(boring::ReloadBoringAcceleratorsForProfile(profile) == 0,
          "zero targets after all windows closed");
  }

  std::cout << "W19C_HOT_RELOAD_OK\n";
  return 0;
}
"""


class Wave19Cpp20ProbesTest(unittest.TestCase):
    model_exe: str | None = None
    reload_exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        with make_temp_dir("w19c-model-build-") as tmp:
            probe_cc = Path(tmp) / "w19c_model_palette_probe.cc"
            probe_cc.write_text(MODEL_AND_PALETTE_PROBE_SRC, encoding="utf-8")
            cls.model_exe = _probe_cache.build_probe(
                "w19c_model_palette_probe",
                [probe_cc, MODEL_CC, STORE_CC, PALETTE_MODEL_CC],
                include_dirs=[CORE],
            )
        with make_temp_dir("w19c-reload-build-") as tmp:
            root = Path(tmp)
            stub_inc = root / "stubs"
            write_registry_stub_headers(stub_inc)
            probe_cc = root / "w19c_hot_reload_probe.cc"
            probe_cc.write_text(HOT_RELOAD_PROBE_SRC, encoding="utf-8")
            cls.reload_exe = _probe_cache.build_probe(
                "w19c_hot_reload_probe",
                [probe_cc, REGISTRY_CC, MODEL_CC, STORE_CC],
                include_dirs=[stub_inc, CORE],
            )

    def test_reserved_chords_18_defaults_and_alt_shift_palette_hints(self) -> None:
        assert self.model_exe is not None
        with make_temp_dir("w19c-model-run-") as tmp:
            done = subprocess.run(
                [self.model_exe, tmp],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=60,
            )
            self.assertEqual(
                done.returncode,
                0,
                f"Model/palette probe failed:\n{done.stdout}\n{done.stderr}",
            )
            self.assertIn("W19C_MODEL_PALETTE_OK", done.stdout)

    def test_zero_ui_io_live_hot_reload_and_teardown_unregistration(self) -> None:
        assert self.reload_exe is not None
        with make_temp_dir("w19c-reload-run-") as tmp:
            done = subprocess.run(
                [self.reload_exe, tmp],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=60,
            )
            self.assertEqual(
                done.returncode,
                0,
                f"Hot-reload probe failed:\n{done.stdout}\n{done.stderr}",
            )
            self.assertIn("W19C_HOT_RELOAD_OK", done.stdout)


class Wave19StaticAndContractTests(unittest.TestCase):
    def test_shortcuts_threading_hot_reload_and_browser_view_patch(self) -> None:
        reg_h = REGISTRY_H.read_text(encoding="utf-8")
        reg_cc = REGISTRY_CC.read_text(encoding="utf-8")
        ui_polish = PATCH_UI_POLISH.read_text(encoding="utf-8")

        for sym in (
            "ReloadBoringAcceleratorsForProfile(",
            "UnregisterBoringAcceleratorTarget(",
            "GetBoringShortcutsTaskRunner(",
            "LoadBoringShortcutsForProfileOnWorker(",
        ):
            self.assertIn(sym, reg_h)
            self.assertIn(sym, reg_cc)

        self.assertIn("CreateSequencedTaskRunner(", reg_cc)
        self.assertIn("base::MayBlock()", reg_cc)
        self.assertIn("TargetLifetimeObserver", reg_cc)
        self.assertIn("OnViewIsDeleting(", reg_cc)
        self.assertIn("OnWidgetDestroying(", reg_cc)

        # ApplyBoringAcceleratorOverrides must never call ShortcutStore::Load
        # synchronously on the UI thread.
        apply_body = reg_cc.split("size_t ApplyBoringAcceleratorOverrides(", 1)[
            1
        ].split("\nvoid UnregisterBoringAcceleratorTarget(", 1)[0]
        self.assertNotIn("store.Load(", apply_body)
        self.assertNotIn("ShortcutStore ", apply_body)
        self.assertIn("PostTaskAndReply(", apply_body)

        # BrowserView patch: clean unregistration in ~BrowserView() + host_view
        # passed in existing LoadAccelerators() hunk.
        self.assertIn("+  boring::UnregisterBoringAcceleratorTarget(this);", ui_polish)
        self.assertIn("+        focus_manager, this, this);", ui_polish)
        self.assertEqual(PATCH_UI_POLISH.read_bytes().count(b"\r"), 0)

        report = patch_budget.analyze_patch_tree(PATCHES_DIR)
        self.assertTrue(report["check"]["passed"], report["check"]["violations"])
        self.assertLessEqual(report["summary"]["active_patches"], 87)
        self.assertLessEqual(report["summary"]["total_hunks"], 1080)

    def test_protection_handler_site_rules_sequences_and_fingerprint_gpo(self) -> None:
        prot_cc = PROTECTION_UI_CC.read_text(encoding="utf-8")
        sr_h = SITE_RULES_H.read_text(encoding="utf-8")
        sr_cc = SITE_RULES_CC.read_text(encoding="utf-8")

        # 1. ProtectionMessageHandler::OnJavascriptDisallowed cleans up weak ptrs
        #    and folder_picker_.
        disallowed_body = prot_cc.split("void OnJavascriptDisallowed() override {", 1)[
            1
        ].split("\n  }", 1)[0]
        self.assertIn("weak_factory_.InvalidateWeakPtrs();", disallowed_body)
        self.assertIn("folder_picker_.reset();", disallowed_body)
        self.assertIn("sync_folder_picker_.reset();", disallowed_body)

        # 2. Shortcut and Reader Appearance operations are serialized on
        #    MayBlock SequencedTaskRunners in BOTH handlers and trigger live
        #    ReloadBoringAcceleratorsForProfile after shortcut save/reset.
        self.assertIn("GetReaderAppearanceTaskRunner(", sr_h)
        self.assertIn("GetReaderAppearanceTaskRunner(", sr_cc)
        self.assertIn("GetBoringShortcutsTaskRunner(", sr_cc)
        self.assertIn("ReloadBoringAcceleratorsForProfile(", sr_cc)
        self.assertIn("GetReaderAppearanceTaskRunner(", prot_cc)
        self.assertIn("GetBoringShortcutsTaskRunner(", prot_cc)
        self.assertIn("ReloadBoringAcceleratorsForProfile(", prot_cc)

        for handler_fn in (
            "SiteRulesHandler::HandleGetShortcuts(",
            "SiteRulesHandler::HandleSaveShortcut(",
            "SiteRulesHandler::HandleResetShortcuts(",
            "SiteRulesHandler::HandleGetReaderAppearance(",
            "SiteRulesHandler::HandleSaveReaderAppearance(",
            "SiteRulesHandler::HandleResetReaderAppearance(",
        ):
            body = sr_cc.split(handler_fn, 1)[1].split("\n}\n", 1)[0]
            self.assertNotIn("base::ThreadPool::PostTask", body, handler_fn)

        for handler_fn in (
            "void RequestShortcuts()",
            "void HandleSaveShortcut(",
            "void HandleResetShortcuts(",
            "void RequestReaderAppearance()",
            "void HandleSaveReaderAppearance(",
            "void HandleResetReaderAppearance(",
        ):
            body = prot_cc.split(handler_fn, 1)[1].split("\n  }\n", 1)[0]
            self.assertNotIn("base::ThreadPool::PostTask", body, handler_fn)

        # 3. Fingerprint GPO enforcement in both SiteRulesHandler and
        #    ProtectionMessageHandler.
        self.assertIn("IsManagedPreference(prefs::kFingerprintNoise)", sr_cc)
        self.assertIn("IsManagedPreference(prefs::kFingerprintNoise)", prot_cc)
        self.assertIn('"fingerprintManaged"', sr_cc)
        self.assertIn('"fingerprintCanChange"', sr_cc)
        self.assertIn('"fingerprintManaged"', prot_cc)

        # 4. Keep Quad9 strictly out of function load(s) in protection_page.js.
        prot_js = page_checks.protection_js()
        load_start = prot_js.index("function load(s) {")
        load_end = prot_js.index("function say(", load_start)
        self.assertNotIn("Quad9", prot_js[load_start:load_end])

    def test_com_sta_shell_execute_otr_crashpad_guard_and_palette_hint(self) -> None:
        drm_cc = DRM_INFOBAR_CC.read_text(encoding="utf-8")
        crashes_cc = CRASHES_UI_CC.read_text(encoding="utf-8")
        palette_cc = PALETTE_MODEL_CC.read_text(encoding="utf-8")

        # COM STA task runners for Windows ShellExecuteExW / ShellExecuteW.
        self.assertIn("base::ThreadPool::CreateCOMSTATaskRunner(", drm_cc)
        self.assertIn("base::MayBlock()", drm_cc)
        self.assertIn("base::TaskPriority::USER_VISIBLE", drm_cc)

        open_folder_body = crashes_cc.split("void HandleOpenCrashpadFolder(", 1)[
            1
        ].split("\n  }\n", 1)[0]
        self.assertIn("base::ThreadPool::CreateCOMSTATaskRunner(", open_folder_body)
        self.assertIn("base::MayBlock()", open_folder_body)
        self.assertIn("base::TaskPriority::USER_VISIBLE", open_folder_body)

        # OTR guard on HandleDeleteCrashDump BEFORE ThreadPool post + exposed flag.
        del_body = crashes_cc.split("void HandleDeleteCrashDump(", 1)[1].split(
            "\n  }\n", 1
        )[0]
        otr_pos = del_body.find("IsOffTheRecord()")
        pool_pos = del_body.find("DeleteDumpOnWorker")
        self.assertGreater(otr_pos, -1)
        self.assertGreater(pool_pos, otr_pos)
        self.assertIn('"isOffTheRecord"', crashes_cc)

        # Command palette workspace hint uses Alt+Shift+, never Ctrl+Alt+.
        self.assertIn('"Alt+Shift+"', palette_cc)
        self.assertNotIn('"Ctrl+Alt+"', palette_cc)

    def test_hygiene_zero_em_dashes_boms_zero_byte_or_forbidden_word(self) -> None:
        for path in OWNED_FILES:
            raw = path.read_bytes()
            self.assertGreater(len(raw), 0, f"zero-byte file: {path}")
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"BOM in {path}")
            text = raw.decode("utf-8")
            self.assertIsNone(EM_DASH_RE.search(text), f"em dash in {path.name}")
            cleaned = text.replace("boring.senior_safe_mode", "")
            self.assertIsNone(
                FORBIDDEN_WORD_RE.search(cleaned), f"forbidden word in {path.name}"
            )


class Wave19NodeDomHarnessesTest(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "node is not on PATH")
    def test_protection_ui_fingerprint_gpo_disabled_and_partial_dom_safe(self) -> None:
        src = PROTECTION_UI_CC.read_text(encoding="utf-8")
        js = page_checks.raw_string(src, "kScript")
        assert js is not None
        self.assertIsNone(page_checks.js_syntax_error(js))

        harness = r"""
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
const payload = JSON.parse(fs.readFileSync(0, 'utf8'));

class FakeClassList {
  constructor() { this.set = new Set(); }
  add(c) { this.set.add(c); }
  remove(c) { this.set.delete(c); }
  contains(c) { return this.set.has(c); }
}

class FakeElement {
  constructor(tag, id) {
    this.tagName = String(tag || 'div').toUpperCase();
    this._id = '';
    this.className = '';
    this.classList = new FakeClassList();
    this.children = [];
    this.parentNode = null;
    this.dataset = {};
    this.attrs = {};
    this.listeners = {};
    this.hidden = false;
    this.disabled = false;
    this.checked = false;
    this.value = '';
    this._text = '';
    if (id) this.id = id;
  }
  get id() { return this._id; }
  set id(v) {
    if (this._id && FakeElement.byId.get(this._id) === this) FakeElement.byId.delete(this._id);
    this._id = String(v || '');
    if (this._id) FakeElement.byId.set(this._id, this);
  }
  get firstChild() { return this.children[0] || null; }
  get textContent() { return this._text; }
  set textContent(v) {
    this._text = String(v);
    if (this._text === '') {
      for (const ch of this.children) ch._unreg();
      this.children = [];
    }
  }
  _unreg() {
    if (this._id && FakeElement.byId.get(this._id) === this) FakeElement.byId.delete(this._id);
    for (const ch of this.children) ch._unreg();
  }
  append(...items) {
    for (const it of items) {
      if (it instanceof FakeElement) { it.parentNode = this; this.children.push(it); }
      else { this._text += String(it); }
    }
  }
  prepend(...items) {
    for (let i = items.length - 1; i >= 0; i--) {
      const it = items[i];
      if (it instanceof FakeElement) { it.parentNode = this; this.children.unshift(it); }
    }
  }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return this.attrs[k] || null; }
  addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); }
  click() { for (const fn of (this.listeners.click || [])) fn({ target: this, preventDefault() {} }); }
  focus() {}
  contains(node) { return node === this || this.children.some(c => c.contains && c.contains(node)); }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  querySelectorAll(sel) {
    const out = [];
    const walk = (n) => {
      for (const c of n.children) {
        if (sel === 'button' && c.tagName === 'BUTTON') out.push(c);
        else if (sel === 'p' && c.tagName === 'P') out.push(c);
        else if (sel === 'input' && c.tagName === 'INPUT') out.push(c);
        else if (sel === 'strong' && c.tagName === 'STRONG') out.push(c);
        walk(c);
      }
    };
    walk(this);
    return out;
  }
}
FakeElement.byId = new Map();

function runCase(includeFpBox) {
  FakeElement.byId.clear();
  const root = new FakeElement('div', 'root');
  const sent = [];
  for (const id of [
    'scam-state', 'scam-desc', 'ads-state', 'ads-desc', 'off-sites-state',
    'off-sites', 'https-state', 'https-desc', 'webrtc-state', 'webrtc-desc',
    'webstore-state', 'lists-state', 'lists-age', 'hide-cookies', 'regional',
    'regional-lists', 'level-standard', 'level-aggressive', 'my-filters',
    'save-filters', 'my-filters-status', 'filter-problems', 'filter-problems-list',
    'update-state', 'update-desc', 'check-update-row', 'check-update',
    'strip-params', 'skip-redirects', 'fingerprint', 'stop-takeovers',
    'warn-scam-tricks', 'no-bypass', 'confirm-off', 'keep-on', 'turn-off',
    'hide-ads', 'connections-own', 'user-list-rows', 'user-list-address',
    'add-user-list', 'user-list-status', 'connections-apps', 'connections-hosts',
    'memory-saver', 'memory-saver-desc', 'memory-level', 'memory-moderate',
    'memory-balanced', 'memory-maximum', 'never-sleep-state', 'never-sleep',
    'status',
  ]) {
    root.append(new FakeElement('div', id));
  }
  if (includeFpBox) {
    root.append(new FakeElement('div', 'fingerprint-allowlist-box'));
    root.append(new FakeElement('div', 'shortcuts-box'));
  }

  const sandbox = {
    window: {},
    document: {
      activeElement: null,
      getElementById: (id) => FakeElement.byId.get(id) || null,
      createElement: (tag) => new FakeElement(tag),
      querySelector: () => null,
      querySelectorAll: () => [],
    },
    chrome: { send: (m, a) => sent.push([m, a || []]) },
    setInterval: () => 1,
    clearInterval: () => {},
  };
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(payload.script, sandbox);

  sandbox.window.loadProtection({
    scam: 'ready', ads: 'ready', offSites: [], webStore: 'on', listDays: 0,
    listUpdates: true, listUpdatesAvailable: true, httpsFirst: true,
    httpsBalanced: true, webrtc: 'default_public_interface_only',
    connections: [], userLists: [], apps: [],
    ai: { on: false, label: 'Off', host: '', canTurnOff: false },
    passwords: { show: false, stopped: false, canChange: false },
    folder: { available: false }, hideCookies: true,
    fingerprint: true, fingerprintManaged: true,
    stripParams: true, skipRedirects: true, update: 'ready', updateAuto: true,
    version: '159.0.8154.112.1', level: 0, customRules: '',
    memory: { available: true, on: true, level: 1, managed: false },
    neverSleep: [], stopTakeovers: true, warnScamTricks: true,
    noBypass: false, hideSponsored: true,
    privacyControls: {
      webrtcPolicy: 'default_public_interface_only',
      webrtcManaged: false,
      webrtcCanChange: true,
      fingerprintManaged: true,
      fingerprintCanChange: false,
      fingerprintAllowlist: ['locked.example.com'],
      lnaAllowlist: [],
      maxAllowlistEntries: 128,
      dohMode: 'secure',
      dohServer: 'dns.quad9.net',
      dohIsQuad9: true,
      dohManaged: false,
      dohCanChange: true,
      dohProviderLabel: 'Quad9 secure',
      echActive: true,
      echStatusLabel: 'Active (Opportunistic)',
      dohCaptivePortalBanner: true,
    },
  });

  assert.strictEqual(FakeElement.byId.get('fingerprint').disabled, true);
  if (!includeFpBox) return;

  assert.strictEqual(FakeElement.byId.get('fp-allowlist-input').disabled, true);
  assert.strictEqual(FakeElement.byId.get('fp-allowlist-add').disabled, true);
  assert.ok(FakeElement.byId.get('fp-allowlist-status').textContent.includes('organization'));
  const btns = FakeElement.byId.get('fp-allowlist-list').querySelectorAll('button');
  assert.strictEqual(btns.length, 1);
  assert.strictEqual(btns[0].disabled, true);
  const before = sent.length;
  btns[0].click();
  assert.strictEqual(sent.length, before, 'managed Remove button must not send message');

  // Verify live shortcut save status wording reflects immediate reload.
  sandbox.window.showShortcuts({
    schema_version: 1, is_off_the_record: false, actions: [],
  });
  sandbox.window.showShortcutSaveResult({ ok: true, state: {
    schema_version: 1, is_off_the_record: false, actions: [],
  }});
  assert.ok(FakeElement.byId.get('shortcuts-status').textContent.includes('open windows'));
}

runCase(false);
runCase(true);
console.log('PROTECTION_GPO_DOM_OK');
"""
        done = subprocess.run(
            ["node", "-e", harness],
            input=json.dumps({"script": js}),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(done.returncode, 0, done.stdout + "\n" + done.stderr)
        self.assertEqual(done.stdout.strip(), "PROTECTION_GPO_DOM_OK")

    @unittest.skipUnless(shutil.which("node"), "node is not on PATH")
    def test_crashes_ui_otr_hides_delete_button(self) -> None:
        src = CRASHES_UI_CC.read_text(encoding="utf-8")
        script = src.split('constexpr char kScript[] = R"SCRIPT(', 1)[1].split(
            ')SCRIPT";', 1
        )[0]
        harness = """
const assert = require('assert');
const byId = new Map();
const sent = [];

function makeEl(tag, id) {
  const el = {
    tagName: tag.toUpperCase(),
    id: id || '',
    className: '',
    _text: '',
    get textContent() { return this._text; },
    set textContent(v) { this._text = String(v); if (this._text === '') this.children = []; },
    value: '',
    style: {},
    children: [],
    listeners: {},
    attrs: {},
    appendChild(c) { this.children.push(c); return c; },
    addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); },
    setAttribute(k, v) { this.attrs[k] = v; },
    click() { (this.listeners.click || []).forEach(fn => fn()); },
  };
  if (id) byId.set(id, el);
  return el;
}

['copy-report', 'open-folder', 'refresh', 'status', 'session-summary',
 'dump-count', 'dump-empty', 'dump-list', 'report-preview'].forEach(id => makeEl('div', id));

global.window = {};
global.document = {
  getElementById: (id) => byId.get(id),
  createElement: (tag) => makeEl(tag, ''),
  querySelector: () => null,
  querySelectorAll: () => [],
  body: makeEl('body', 'body'),
  execCommand: () => true,
};
global.chrome = { send: (n, a) => sent.push([n, a || []]) };

__SCRIPT__

const sampleDump = {
  id: 'reports/otr-test.dmp',
  bucket: 'reports',
  fileName: 'otr-test.dmp',
  fileSizeBytes: 4096,
  valid: true,
  error: '',
  streamCount: 1,
  timestampUtc: '2026-12-22T12:00:00Z',
  hasException: true,
  exceptionCodeHex: '0xC0000005',
  exceptionName: 'EXCEPTION_ACCESS_VIOLATION',
  exceptionThreadId: 7,
};

// In OTR mode: Delete button MUST be omitted.
window.loadCrashes({
  isOffTheRecord: true,
  dumps: [sampleDump],
  sessionHistory: { available: false },
  bugReport: 'report',
  statusMessage: '',
});
assert.strictEqual(byId.get('dump-list').children.length, 1);
const otrRow = byId.get('dump-list').children[0];
assert.strictEqual(otrRow.children.filter(c => c.tagName === 'BUTTON').length, 0);

// In regular mode: Delete button IS present.
window.loadCrashes({
  isOffTheRecord: false,
  dumps: [sampleDump],
  sessionHistory: { available: false },
  bugReport: 'report',
  statusMessage: '',
});
const regRow = byId.get('dump-list').children[0];
assert.strictEqual(regRow.children.filter(c => c.tagName === 'BUTTON').length, 1);

console.log('CRASHES_OTR_DOM_OK');
""".replace("__SCRIPT__", script)

        done = subprocess.run(
            ["node", "-"],
            input=harness,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(done.returncode, 0, done.stdout + "\n" + done.stderr)
        self.assertEqual(done.stdout.strip(), "CRASHES_OTR_DOM_OK")


class Wave19Chromium159ClangClTest(unittest.TestCase):
    def test_clang_cl_zs_wx_all_nine_modified_translation_units(self) -> None:
        if (
            not (CHROMIUM_159_OUT / "build.ninja").is_file()
            or not CHROMIUM_159_CLANG_CL.is_file()
        ):
            self.skipTest("Read-only Chromium 159 build tree not present")

        bv_obj = "obj/chrome/browser/ui/views/frame/browser_view/browser_view.obj"
        targets = (
            (MODEL_CC, bv_obj, True),
            (STORE_CC, bv_obj, True),
            (REGISTRY_CC, bv_obj, True),
            (
                PROTECTION_UI_CC,
                "obj/components/boring/protection/protection/protection_ui.obj",
                False,
            ),
            (
                SITE_RULES_CC,
                "obj/components/boring/protection/protection/site_rules_handler.obj",
                False,
            ),
            (
                DRM_INFOBAR_CC,
                "obj/components/boring/drm_handoff/drm_handoff/drm_handoff_infobar.obj",
                False,
            ),
            (
                CRASHES_UI_CC,
                "obj/components/boring/welcome/welcome/welcome_ui.obj",
                False,
            ),
            (
                PALETTE_MODEL_CC,
                "obj/components/boring/command_palette/command_palette_core/command_palette_model.obj",
                True,
            ),
        )
        for src, like_obj, strict in targets:
            with self.subTest(source=src.name):
                done = run_chromium_clang_cl_check(
                    src, like_obj, strict_warnings=strict
                )
                self.assertEqual(
                    done.returncode,
                    0,
                    f"clang-cl /Zs /WX failed on {src.name}:\n"
                    f"STDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
                )

        # Also verify patched browser_view.cc cleanly compiles with clang-cl /Zs /WX.
        with make_temp_dir("w19c-bv-clang-") as tmp:
            root = Path(tmp)
            rel = "chrome/browser/ui/views/frame/browser_view.cc"
            dst = root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(CHROMIUM_159_SRC / rel, dst)

            b80_patch = subprocess.check_output(
                ["git", "show", "b80db38:boring-core/patches/159/ui-polish.patch"],
                cwd=CORE.parent,
            )
            rev = subprocess.run(
                ["git", "apply", "-R", f"--include={rel}"],
                input=b80_patch,
                cwd=root,
                capture_output=True,
            )
            self.assertEqual(rev.returncode, 0, rev.stderr.decode("utf-8", "replace"))

            app = subprocess.run(
                ["git", "apply", f"--include={rel}", str(PATCH_UI_POLISH)],
                cwd=root,
                capture_output=True,
            )
            self.assertEqual(app.returncode, 0, app.stderr.decode("utf-8", "replace"))

            done = run_chromium_clang_cl_check(dst, bv_obj, strict_warnings=False)
            self.assertEqual(
                done.returncode,
                0,
                f"clang-cl /Zs /WX failed on patched browser_view.cc:\n"
                f"STDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
            )


if __name__ == "__main__":
    unittest.main()
