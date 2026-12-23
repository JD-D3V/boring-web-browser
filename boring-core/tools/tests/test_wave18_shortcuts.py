#!/usr/bin/env python3
"""Offline unit, compiled C++20 runtime probe, registry override probe,
patch hygiene, gn format, and Chromium 159 clang-cl /Zs /WX verification for
Wave 18B: Windows-Safe Custom Keyboard Shortcut Remapper.

100% offline: never launches browser windows, never makes external network
calls, and accesses E:\\ung-159-112 strictly read-only when present.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave18_shortcuts.py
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
PATCHES_DIR = CORE / "patches"
PATCHES_159 = PATCHES_DIR / "159"

SHORTCUTS_DIR = CORE / "components" / "boring" / "shortcuts"
MODEL_H = SHORTCUTS_DIR / "shortcut_model.h"
MODEL_CC = SHORTCUTS_DIR / "shortcut_model.cc"
STORE_H = SHORTCUTS_DIR / "shortcut_store.h"
STORE_CC = SHORTCUTS_DIR / "shortcut_store.cc"
REGISTRY_H = SHORTCUTS_DIR / "shortcut_registry.h"
REGISTRY_CC = SHORTCUTS_DIR / "shortcut_registry.cc"
SHORTCUTS_GN = SHORTCUTS_DIR / "BUILD.gn"

PATCH_UI_POLISH = PATCHES_159 / "ui-polish.patch"
PATCH_CUI_LOOK_3 = PATCHES_159 / "cui-look-3.patch"
PATCH_SIDETABS = PATCHES_159 / "sidetabs.patch"
PATCH_PROTECTION_MENU = PATCHES_159 / "protection-menu.patch"
PATCH_FORGET_SESSION = PATCHES_159 / "forget-session.patch"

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
CHROMIUM_159_GN = CHROMIUM_159_OUT / "gn.exe"

for p in (str(TOOLS), str(TESTS)):
    if p not in sys.path:
        sys.path.insert(0, p)

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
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
    SHORTCUTS_GN,
    PATCH_UI_POLISH,
    PATCH_CUI_LOOK_3,
    Path(__file__).resolve(),
)


def make_temp_dir(prefix: str = "w18b-shortcuts-") -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix=prefix, dir=base)


def run_chromium_clang_cl_check(
    src_path: Path, like_obj: str, *, strict_warnings: bool = True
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


SHORTCUT_CORE_PROBE_SRC = r"""
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <vector>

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
    std::cerr << "FAIL: expected ParseShortcutChord to succeed for: " << text
              << "\n";
    std::exit(1);
  }
  return *parsed;
}

std::string ReadAllBytes(const std::filesystem::path& p) {
  std::ifstream in(p, std::ios::binary);
  return std::string((std::istreambuf_iterator<char>(in)),
                     std::istreambuf_iterator<char>());
}

}  // namespace

int main(int argc, char** argv) {
  Check(argc >= 2, "missing profile root arg");
  const std::filesystem::path root(argv[1]);

  // 1. Remappable catalog invariants and default map validity.
  const auto actions = GetRemappableShortcutActions();
  Check(actions.size() == 24, "expected 24 remappable Boring actions");
  std::set<std::string> seen_ids;
  std::set<int> seen_cmds;
  for (const auto& spec : actions) {
    Check(seen_ids.insert(spec.action_id).second, "unique action_id");
    Check(seen_cmds.insert(spec.command_id).second, "unique command_id");
    Check(FindShortcutActionById(spec.action_id) == &spec, "FindById");
    Check(FindShortcutActionByCommandId(spec.command_id) == &spec,
          "FindByCommandId");
  }
  Check(ValidateShortcutMap(ShortcutOverrideMap{}).ok(),
        "empty overrides with built-in defaults must be valid");
  const auto defaults = BuildDefaultShortcutMap();
  Check(defaults.at("command_palette") == MustParse("Ctrl+Shift+P"),
        "default command_palette");
  Check(defaults.at("workspace_1") == MustParse("Alt+Shift+1"),
        "default workspace_1");
  Check(defaults.at("workspace_9") == MustParse("Alt+Shift+9"),
        "default workspace_9");
  Check(defaults.at("workspace_prev") == MustParse("Alt+Shift+0"),
        "default workspace_prev");
  Check(defaults.at("reader_mode") == MustParse("Alt+Shift+R"),
        "default reader_mode");

  // 2. ParseShortcutChord and FormatShortcutChord canonicalization + round-trip.
  {
    const auto c1 = MustParse("  shift + ctrl + p ");
    Check(c1.ctrl && !c1.alt && c1.shift && c1.key == "P", "normalized P");
    Check(FormatShortcutChord(c1) == "Ctrl+Shift+P", "format Ctrl+Shift+P");

    const auto c2 = MustParse("option+shift+1");
    Check(!c2.ctrl && c2.alt && c2.shift && c2.key == "1", "normalized 1");
    Check(FormatShortcutChord(c2) == "Alt+Shift+1", "format Alt+Shift+1");

    const auto c3 = MustParse("control+shift+ArrowLeft");
    Check(c3.ctrl && !c3.alt && c3.shift && c3.key == "LEFT", "ArrowLeft alias");
    Check(FormatShortcutChord(c3) == "Ctrl+Shift+Left", "format Left");
    Check(MustParse(FormatShortcutChord(c3)) == c3, "Left round-trip");

    const auto c4 = MustParse("alt+shift+pgup");
    Check(c4.key == "PAGEUP", "pgup alias");
    Check(FormatShortcutChord(c4) == "Alt+Shift+PageUp", "format PageUp");
    Check(MustParse(FormatShortcutChord(c4)) == c4, "PageUp round-trip");

    const auto c5 = MustParse("f9");
    Check(!c5.ctrl && !c5.alt && !c5.shift && c5.key == "F9", "bare F9");
    Check(FormatShortcutChord(c5) == "F9", "format F9");

    // Syntax error rejections.
    for (const char* bad : {"", "   ", "Ctrl+", "+P", "Ctrl++P", "Ctrl+Ctrl+P",
                            "P+Ctrl", "Ctrl+A+B", "Win+P", "Meta+P", "Cmd+P",
                            "AltGr+P", "Ctrl+F13", "Ctrl+F0", "Ctrl+Unknown",
                            "Ctrl+Shift"}) {
      Check(!ParseShortcutChord(bad).has_value(),
            "malformed chord must fail to parse");
    }
    Check(!ParseShortcutChord(std::string(100, 'A')).has_value(),
          "overlong chord rejected");
    Check(!ParseShortcutChord(std::string("Ctrl+\x01")).has_value(),
          "control byte chord rejected");
  }

  // 3. Hard Windows safety rules: Ctrl+Alt STRICTLY FORBIDDEN.
  for (const char* ca : {"Ctrl+Alt+P", "Ctrl+Alt+Shift+P", "Ctrl+Alt+1",
                         "Ctrl+Alt+F8", "Ctrl+Alt+Left"}) {
    const auto res = ValidateShortcutBinding(MustParse(ca));
    Check(res.error == ShortcutValidationError::kForbiddenCtrlAlt,
          "Ctrl+Alt must return kForbiddenCtrlAlt");
  }

  // 4. Hard Windows safety rules: bare and Shift-only non-F keys FORBIDDEN.
  for (const char* bare : {"P", "S", "1", "0", "Shift+P", "Shift+1", "Space",
                           "Shift+Space", "Enter", "Shift+Enter", "Backspace",
                           "Tab", "Shift+Tab", "Left", "Shift+Left", "Comma",
                           "Slash"}) {
    const auto res = ValidateShortcutBinding(MustParse(bare));
    Check(res.error == ShortcutValidationError::kMissingSafeModifier,
          "bare/Shift-only non-F key must return kMissingSafeModifier");
  }

  // 5. Hard Windows safety rules: critical reserved OS/browser chords FORBIDDEN.
  for (const char* reserved : {
           "Ctrl+W", "Ctrl+T", "Ctrl+N", "Ctrl+Q", "Ctrl+L", "Ctrl+C", "Ctrl+V",
           "Ctrl+X", "Ctrl+Z", "Ctrl+A", "Ctrl+B", "Ctrl+D", "Ctrl+E", "Ctrl+F",
           "Ctrl+G", "Ctrl+H", "Ctrl+J", "Ctrl+K", "Ctrl+O", "Ctrl+P", "Ctrl+R",
           "Ctrl+S", "Ctrl+U", "Ctrl+Shift+T", "Ctrl+Shift+N", "Ctrl+Shift+W",
           "Ctrl+Shift+B", "Ctrl+Shift+O", "Ctrl+Shift+I", "Ctrl+Shift+J",
           "Ctrl+Shift+M", "Ctrl+Shift+Delete", "Alt+D", "Alt+Left",
           "Alt+Right", "Alt+Home", "Alt+F4", "F3", "F5", "Ctrl+F5", "Shift+F5",
           "F6", "F11", "F12", "Shift+F12", "Escape", "Ctrl+Escape",
           "Alt+Escape", "Alt+Tab", "Alt+Space", "Ctrl+F4", "Ctrl+Tab",
           "Ctrl+Shift+Tab"}) {
    const auto res = ValidateShortcutBinding(MustParse(reserved));
    Check(res.error == ShortcutValidationError::kReservedChord,
          "reserved chord must return kReservedChord");
  }

  // 6. Valid Windows-safe chords PASS.
  for (const char* safe : {"Ctrl+Shift+K", "Alt+Shift+S", "Ctrl+Shift+Y",
                           "F8", "F9", "Shift+F8", "Alt+F9", "Ctrl+F9",
                           "Ctrl+Shift+Left", "Alt+Shift+Right", "Alt+K"}) {
    const auto res = ValidateShortcutBinding(MustParse(safe));
    Check(res.ok(), "valid Windows-safe chord must pass");
  }

  // 7. Duplicate chord detection across overrides and active defaults.
  {
    ShortcutOverrideMap dup_two;
    dup_two["screenshot"] = MustParse("Ctrl+Shift+K");
    dup_two["media_hub"] = MustParse("Ctrl+Shift+K");
    const auto r1 = ValidateShortcutMap(dup_two);
    Check(r1.error == ShortcutValidationError::kDuplicateBinding,
          "duplicate across two overrides rejected");
    Check(r1.conflict_action_id == "media_hub" ||
              r1.conflict_action_id == "screenshot",
          "conflict_action_id populated");

    // Colliding with un-overridden command_palette default Ctrl+Shift+P.
    ShortcutOverrideMap dup_default;
    dup_default["screenshot"] = MustParse("Ctrl+Shift+P");
    const auto r2 = ValidateShortcutMap(dup_default);
    Check(r2.error == ShortcutValidationError::kDuplicateBinding,
          "collision with un-overridden default rejected");
    Check(r2.conflict_action_id == "command_palette",
          "conflict_action_id identifies command_palette");

    // Reassigning command_palette frees Ctrl+Shift+P for screenshot.
    ShortcutOverrideMap valid_move;
    valid_move["command_palette"] = MustParse("Ctrl+Shift+K");
    valid_move["screenshot"] = MustParse("Ctrl+Shift+P");
    Check(ValidateShortcutMap(valid_move).ok(),
          "reassigning default frees chord for another action");

    // Swapping workspace_1 and workspace_2 is valid.
    ShortcutOverrideMap swap_ws;
    swap_ws["workspace_1"] = MustParse("Alt+Shift+2");
    swap_ws["workspace_2"] = MustParse("Alt+Shift+1");
    Check(ValidateShortcutMap(swap_ws).ok(), "swapping two defaults is valid");

    // Unknown action rejected.
    ShortcutOverrideMap unknown;
    unknown["not_a_real_action"] = MustParse("Ctrl+Shift+K");
    Check(ValidateShortcutMap(unknown).error ==
              ShortcutValidationError::kUnknownAction,
          "unknown action rejected");
  }

  // 8. ShortcutStore atomic save, load, validation guard, quarantine, reset, OTR.
  const std::filesystem::path reg_profile = root / "regular_profile";
  std::filesystem::create_directories(reg_profile);
  const ShortcutStore reg_store(reg_profile.string(), /*is_off_the_record=*/false);
  const ShortcutStore otr_store(reg_profile.string(), /*is_off_the_record=*/true);

  // Missing file -> kNotFound.
  {
    const auto missing = reg_store.Load();
    Check(missing.status == ShortcutStoreStatus::kNotFound, "initial kNotFound");
    Check(missing.overrides.empty(), "empty overrides when missing");
  }

  // Atomic save + reload round-trip.
  {
    ShortcutOverrideMap custom;
    custom["command_palette"] = MustParse("Ctrl+Shift+K");
    custom["screenshot"] = MustParse("Alt+Shift+S");
    custom["side_tabs"] = MustParse("F9");
    const auto saved = reg_store.Save(custom);
    Check(saved.ok(), "regular save succeeds");
    Check(std::filesystem::exists(reg_store.file_path_utf8()),
          "boring_shortcuts.json written");
    // Ensure zero stray temp files left behind.
    size_t file_count = 0;
    for (const auto& entry : std::filesystem::directory_iterator(reg_profile)) {
      (void)entry;
      ++file_count;
    }
    Check(file_count == 1, "no leftover temp files after atomic save");

    const auto loaded = reg_store.Load();
    Check(loaded.ok(), "reload succeeds");
    Check(loaded.overrides == custom, "reloaded overrides match saved");

    // OTR reads regular profile overrides cleanly.
    const auto otr_loaded = otr_store.Load();
    Check(otr_loaded.ok(), "OTR load succeeds");
    Check(otr_loaded.overrides == custom, "OTR sees regular overrides");

    // Save with unsafe Ctrl+Alt must fail with ZERO disk mutation!
    const std::string before_bytes = ReadAllBytes(reg_store.file_path_utf8());
    ShortcutOverrideMap bad_ctrl_alt = custom;
    bad_ctrl_alt["media_hub"] = MustParse("Ctrl+Alt+M");
    const auto bad_save = reg_store.Save(bad_ctrl_alt);
    Check(bad_save.status == ShortcutStoreStatus::kValidationError,
          "Ctrl+Alt save rejected");
    Check(bad_save.validation.error ==
              ShortcutValidationError::kForbiddenCtrlAlt,
          "Ctrl+Alt error reason preserved");
    Check(ReadAllBytes(reg_store.file_path_utf8()) == before_bytes,
          "failed save leaves existing file untouched");

    // OTR Save and ResetToDefaults refuse with ZERO disk mutation!
    const auto otr_save = otr_store.Save(ShortcutOverrideMap{});
    Check(otr_save.status == ShortcutStoreStatus::kReadOnlyOtr,
          "OTR save refused");
    const auto otr_reset = otr_store.ResetToDefaults();
    Check(otr_reset.status == ShortcutStoreStatus::kReadOnlyOtr,
          "OTR reset refused");
    Check(ReadAllBytes(reg_store.file_path_utf8()) == before_bytes,
          "OTR operations leave file untouched");

    // Summary JSON reflects customized bindings and OTR flag.
    const std::string reg_summary = reg_store.BuildSummaryJson();
    Check(reg_summary.find("\"is_off_the_record\":false") != std::string::npos,
          "summary regular flag");
    Check(reg_summary.find("\"current_chord\":\"Ctrl+Shift+K\"") !=
              std::string::npos,
          "summary includes custom chord");
    std::cout << "SUMMARY_JSON=" << reg_summary << "\n";
    const std::string otr_summary = otr_store.BuildSummaryJson();
    Check(otr_summary.find("\"is_off_the_record\":true") != std::string::npos,
          "summary OTR flag");
  }

  // Hand-edited partial corruption (mix of valid + unsafe + reserved + duplicate).
  {
    const std::string mixed_json =
        "{\"schema_version\":1,\"overrides\":{"
        "\"command_palette\":\"Ctrl+Shift+K\","
        "\"screenshot\":\"Ctrl+Alt+S\","
        "\"media_hub\":\"X\","
        "\"protection\":\"Ctrl+W\","
        "\"forget_session\":\"Ctrl+Shift+K\","
        "\"side_tabs\":\"Alt+Shift+1\","
        "\"bogus_action\":\"F9\"}}";
    std::ofstream out(reg_store.file_path_utf8(),
                      std::ios::binary | std::ios::trunc);
    out << mixed_json;
    out.close();

    const auto recovered = reg_store.Load();
    Check(recovered.status == ShortcutStoreStatus::kRecoveredPartial,
          "mixed invalid entries trigger kRecoveredPartial");
    Check(recovered.dropped_entries >= 5, "unsafe/duplicate entries dropped");
    Check(recovered.overrides.size() == 1,
          "only safe non-conflicting command_palette survives");
    Check(recovered.overrides.at("command_palette") == MustParse("Ctrl+Shift+K"),
          "command_palette survived sanitization");
    Check(ValidateShortcutMap(recovered.overrides).ok(),
          "sanitized loaded map ALWAYS passes ValidateShortcutMap");
  }

  // Newer schema version -> kNewerSchemaVersion (can_safely_overwrite == false).
  {
    const std::string newer_json =
        "{\"schema_version\":99,\"overrides\":{\"screenshot\":\"F9\"}}";
    const auto parsed = ParseShortcutStore(newer_json);
    Check(parsed.status == ShortcutStoreStatus::kNewerSchemaVersion,
          "future schema version flagged");
    Check(!parsed.can_safely_overwrite(), "must not overwrite newer schema");
  }

  // Corrupt JSON -> OTR does NOT quarantine; regular profile quarantines to .corrupt.bak!
  {
    const std::string corrupt = "{not valid json!!!";
    std::ofstream out(reg_store.file_path_utf8(),
                      std::ios::binary | std::ios::trunc);
    out << corrupt;
    out.close();

    const std::filesystem::path bak =
        reg_profile / "boring_shortcuts.json.corrupt.bak";
    std::filesystem::remove(bak);

    const auto otr_corrupt = otr_store.Load();
    Check(otr_corrupt.status == ShortcutStoreStatus::kFallbackToDefault,
          "OTR corrupt load falls back to default");
    Check(otr_corrupt.backup_path.empty(), "OTR does not set backup_path");
    Check(!std::filesystem::exists(bak),
          "OTR MUST NOT write .corrupt.bak to disk");

    const auto reg_corrupt = reg_store.Load();
    Check(reg_corrupt.status == ShortcutStoreStatus::kFallbackToDefault,
          "regular corrupt load falls back to default");
    Check(!reg_corrupt.backup_path.empty(), "regular load sets backup_path");
    Check(std::filesystem::exists(bak), "regular load creates .corrupt.bak");
    Check(ReadAllBytes(bak) == corrupt, ".corrupt.bak preserves corrupt bytes");
  }

  // Oversized (> 256 KiB) file -> fallback + quarantine in regular profile.
  {
    const std::filesystem::path bak =
        reg_profile / "boring_shortcuts.json.corrupt.bak";
    std::filesystem::remove(bak);
    std::ofstream out(reg_store.file_path_utf8(),
                      std::ios::binary | std::ios::trunc);
    out << std::string(kMaxStorePayloadBytes + 64, ' ');
    out.close();

    const auto over = reg_store.Load();
    Check(over.status == ShortcutStoreStatus::kFallbackToDefault,
          "oversized file falls back to default");
    Check(std::filesystem::exists(bak), "oversized file quarantined");
  }

  // ResetToDefaults clears overrides cleanly.
  {
    const auto reset = reg_store.ResetToDefaults();
    Check(reset.ok(), "ResetToDefaults succeeds");
    const auto reloaded = reg_store.Load();
    Check(reloaded.ok(), "load after reset succeeds");
    Check(reloaded.overrides.empty(), "overrides empty after reset");
  }

  // OTR save into a non-existent profile dir must NOT create the directory!
  {
    const std::filesystem::path nonexistent = root / "never_created_otr";
    const ShortcutStore ghost_otr(nonexistent.string(), true);
    Check(ghost_otr.Save(ShortcutOverrideMap{}).status ==
              ShortcutStoreStatus::kReadOnlyOtr,
          "ghost OTR save refused");
    Check(!std::filesystem::exists(nonexistent),
          "OTR must never create directories");
  }

  std::cout << "SHORTCUT_CORE_PROBE_OK\n";
  return 0;
}
"""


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


REGISTRY_PROBE_SRC = r"""
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <map>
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

class FakeBrowserView : public ui::AcceleratorTarget {};

}  // namespace

int main(int argc, char** argv) {
  Check(argc >= 2, "missing profile dir");
  const base::FilePath profile(argv[1]);

  // 1. Defense-in-depth ShortcutChordToAccelerator rejects unsafe chords.
  {
    boring::shortcuts::ShortcutChord ctrl_alt{true, true, false, "P"};
    Check(!boring::ShortcutChordToAccelerator(ctrl_alt).has_value(),
          "Ctrl+Alt never converts to ui::Accelerator");
    boring::shortcuts::ShortcutChord bare{false, false, false, "P"};
    Check(!boring::ShortcutChordToAccelerator(bare).has_value(),
          "bare printable never converts");
    boring::shortcuts::ShortcutChord reserved{true, false, false, "W"};
    Check(!boring::ShortcutChordToAccelerator(reserved).has_value(),
          "reserved Ctrl+W never converts");
    boring::shortcuts::ShortcutChord ok{true, false, true, "K"};
    auto accel = boring::ShortcutChordToAccelerator(ok);
    Check(accel.has_value(), "Ctrl+Shift+K converts");
    Check(accel->key_code() == ui::VKEY_K &&
              accel->modifiers() == (ui::EF_CONTROL_DOWN | ui::EF_SHIFT_DOWN),
          "Ctrl+Shift+K flags match");
  }

  // 2. SaveBoringShortcutOverrides + ApplyBoringAcceleratorOverrides live swap
  //    + conflict skip + previously unbound command registration.
  {
    // Save valid overrides:
    //   - remap command_palette from Ctrl+Shift+P -> Ctrl+Shift+K
    //   - bind previously unbound screenshot -> Alt+Shift+S
    //   - swap workspace_1 (Alt+Shift+1) <-> workspace_2 (Alt+Shift+2)
    //   - bind media_hub -> Ctrl+Shift+E (will collide with synthetic occupied
    //     entry in accelerator_table and MUST be skipped safely!)
    auto save_res = boring::SaveBoringShortcutOverrides(
        profile, /*is_off_the_record=*/false,
        {
            {"command_palette", "Ctrl+Shift+K"},
            {"screenshot", "Alt+Shift+S"},
            {"workspace_1", "Alt+Shift+2"},
            {"workspace_2", "Alt+Shift+1"},
            {"media_hub", "Ctrl+Shift+E"},
        });
    Check(save_res.ok(), "SaveBoringShortcutOverrides succeeds");

    // Seed accelerator_table + FocusManager like BrowserView::LoadAccelerators.
    std::map<ui::Accelerator, int> table;
    views::FocusManager fm;
    FakeBrowserView target;

    const ui::Accelerator kDefaultPalette(
        ui::VKEY_P, ui::EF_CONTROL_DOWN | ui::EF_SHIFT_DOWN);
    const ui::Accelerator kDefaultWs1(ui::VKEY_1,
                                      ui::EF_ALT_DOWN | ui::EF_SHIFT_DOWN);
    const ui::Accelerator kDefaultWs2(ui::VKEY_2,
                                      ui::EF_ALT_DOWN | ui::EF_SHIFT_DOWN);
    const ui::Accelerator kBookmarkMgr(ui::VKEY_E,
                                       ui::EF_CONTROL_DOWN | ui::EF_SHIFT_DOWN);
    constexpr int kCmdBookmarkManager = 40011;

    auto reg = [&](const ui::Accelerator& a, int cmd) {
      table[a] = cmd;
      fm.RegisterAccelerator(a, ui::AcceleratorManager::kNormalPriority,
                             &target);
    };
    reg(kDefaultPalette, boring::shortcuts::kCmdBoringCommandPalette);
    reg(kDefaultWs1, boring::shortcuts::kCmdBoringWorkspace1);
    reg(kDefaultWs2, boring::shortcuts::kCmdBoringWorkspace2);
    reg(kBookmarkMgr, kCmdBookmarkManager);

    const size_t applied = boring::ApplyBoringAcceleratorOverrides(
        profile, /*is_off_the_record=*/false, &table, &fm, &target);
    // 4 applied: command_palette, screenshot, workspace_1, workspace_2.
    // media_hub skipped because Ctrl+Shift+E belongs to kCmdBookmarkManager.
    Check(applied == 4, "expected 4 overrides applied and 1 conflict skipped");

    const ui::Accelerator kCustomPalette(
        ui::VKEY_K, ui::EF_CONTROL_DOWN | ui::EF_SHIFT_DOWN);
    const ui::Accelerator kCustomShot(ui::VKEY_S,
                                      ui::EF_ALT_DOWN | ui::EF_SHIFT_DOWN);

    // Old default palette removed from both table and FocusManager.
    Check(!table.contains(kDefaultPalette), "old Ctrl+Shift+P removed");
    Check(!fm.IsRegistered(kDefaultPalette, &target),
          "old Ctrl+Shift+P unregistered from FocusManager");
    // New palette registered in both.
    Check(table.at(kCustomPalette) ==
              boring::shortcuts::kCmdBoringCommandPalette,
          "new Ctrl+Shift+K mapped to command_palette");
    Check(fm.IsRegistered(kCustomPalette, &target),
          "new Ctrl+Shift+K registered in FocusManager");
    // Previously unbound screenshot now registered.
    Check(table.at(kCustomShot) == boring::shortcuts::kCmdBoringScreenshot,
          "Alt+Shift+S mapped to screenshot");
    Check(fm.IsRegistered(kCustomShot, &target),
          "Alt+Shift+S registered in FocusManager");
    // Swapped workspaces succeeded without duplicate-target FocusManager crash!
    Check(table.at(kDefaultWs2) == boring::shortcuts::kCmdBoringWorkspace1,
          "workspace_1 swapped to Alt+Shift+2");
    Check(table.at(kDefaultWs1) == boring::shortcuts::kCmdBoringWorkspace2,
          "workspace_2 swapped to Alt+Shift+1");
    Check(fm.IsRegistered(kDefaultWs1, &target) &&
              fm.IsRegistered(kDefaultWs2, &target),
          "swapped workspaces registered in FocusManager");
    // Conflicting Chromium Bookmark Manager shortcut was NOT clobbered!
    Check(table.at(kBookmarkMgr) == kCmdBookmarkManager,
          "Chromium Bookmark Manager shortcut preserved");
  }

  // 3. Chained conflict: workspace_1 -> Alt+Shift+2 while workspace_2 tries to
  //    take occupied Ctrl+Shift+E. Both must be skipped safely!
  {
    std::map<ui::Accelerator, int> table;
    views::FocusManager fm;
    FakeBrowserView target;
    const ui::Accelerator kDefaultWs1(ui::VKEY_1,
                                      ui::EF_ALT_DOWN | ui::EF_SHIFT_DOWN);
    const ui::Accelerator kDefaultWs2(ui::VKEY_2,
                                      ui::EF_ALT_DOWN | ui::EF_SHIFT_DOWN);
    const ui::Accelerator kOccupied(ui::VKEY_E,
                                    ui::EF_CONTROL_DOWN | ui::EF_SHIFT_DOWN);
    table[kDefaultWs1] = boring::shortcuts::kCmdBoringWorkspace1;
    table[kDefaultWs2] = boring::shortcuts::kCmdBoringWorkspace2;
    table[kOccupied] = 40011;
    fm.RegisterAccelerator(kDefaultWs1, ui::AcceleratorManager::kNormalPriority,
                           &target);
    fm.RegisterAccelerator(kDefaultWs2, ui::AcceleratorManager::kNormalPriority,
                           &target);
    fm.RegisterAccelerator(kOccupied, ui::AcceleratorManager::kNormalPriority,
                           &target);

    boring::shortcuts::ShortcutOverrideMap chain;
    chain["workspace_1"] =
        *boring::shortcuts::ParseShortcutChord("Alt+Shift+2");
    chain["workspace_2"] =
        *boring::shortcuts::ParseShortcutChord("Ctrl+Shift+E");
    const size_t applied = boring::ApplyBoringAcceleratorOverridesFromMap(
        chain, &table, &fm, &target);
    Check(applied == 0, "chained conflict prunes both safely");
    Check(table.at(kDefaultWs1) == boring::shortcuts::kCmdBoringWorkspace1,
          "workspace_1 default intact");
    Check(table.at(kDefaultWs2) == boring::shortcuts::kCmdBoringWorkspace2,
          "workspace_2 default intact");
    Check(table.at(kOccupied) == 40011, "occupied shortcut intact");
  }

  // 4. Helper guards: OTR refuses save/reset, summary JSON succeeds.
  {
    auto otr_save = boring::SaveBoringShortcutOverrides(
        profile, /*is_off_the_record=*/true, {{"screenshot", "F9"}});
    Check(otr_save.status == boring::shortcuts::ShortcutStoreStatus::kReadOnlyOtr,
          "OTR SaveBoringShortcutOverrides refused");
    auto otr_reset = boring::ResetBoringShortcutOverrides(
        profile, /*is_off_the_record=*/true);
    Check(otr_reset.status ==
              boring::shortcuts::ShortcutStoreStatus::kReadOnlyOtr,
          "OTR ResetBoringShortcutOverrides refused");
    const std::string summary =
        boring::BuildBoringShortcutSummaryJson(profile, true);
    Check(summary.find("\"action_id\":\"command_palette\"") !=
              std::string::npos,
          "BuildBoringShortcutSummaryJson populated");

    auto bad_syntax = boring::SaveBoringShortcutOverrides(
        profile, /*is_off_the_record=*/false, {{"screenshot", "Win+Bad"}});
    Check(bad_syntax.status ==
              boring::shortcuts::ShortcutStoreStatus::kValidationError,
          "syntax error rejected by SaveBoringShortcutOverrides");

    auto reg_reset = boring::ResetBoringShortcutOverrides(
        profile, /*is_off_the_record=*/false);
    Check(reg_reset.ok(), "regular ResetBoringShortcutOverrides succeeds");
  }

  std::cout << "SHORTCUT_REGISTRY_PROBE_OK\n";
  return 0;
}
"""


class ShortcutCoreCpp20ProbeTest(unittest.TestCase):
    probe_exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        with make_temp_dir("w18b-core-build-") as tmp:
            probe_cc = Path(tmp) / "w18b_shortcut_core_probe.cc"
            probe_cc.write_text(SHORTCUT_CORE_PROBE_SRC, encoding="utf-8")
            cls.probe_exe = _probe_cache.build_probe(
                "w18b_shortcut_core_probe",
                [probe_cc, MODEL_CC, STORE_CC],
                include_dirs=[CORE],
            )

    def test_compiled_cpp20_shortcut_model_and_store_probe(self) -> None:
        assert self.probe_exe is not None
        with make_temp_dir("w18b-core-run-") as tmp:
            done = subprocess.run(
                [self.probe_exe, tmp],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=60,
            )
            self.assertEqual(
                done.returncode,
                0,
                f"Shortcut core probe failed:\nSTDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
            )
            self.assertIn("SHORTCUT_CORE_PROBE_OK", done.stdout)
            summary_lines = [
                ln.split("SUMMARY_JSON=", 1)[1]
                for ln in done.stdout.splitlines()
                if ln.startswith("SUMMARY_JSON=")
            ]
            self.assertEqual(len(summary_lines), 1)
            summary = json.loads(summary_lines[0])
            self.assertEqual(summary["schema_version"], 1)
            self.assertFalse(summary["is_off_the_record"])
            self.assertEqual(len(summary["actions"]), 24)
            by_id = {a["action_id"]: a for a in summary["actions"]}
            self.assertEqual(by_id["command_palette"]["current_chord"], "Ctrl+Shift+K")
            self.assertTrue(by_id["command_palette"]["customized"])
            self.assertEqual(by_id["screenshot"]["current_chord"], "Alt+Shift+S")
            self.assertTrue(by_id["screenshot"]["customized"])
            self.assertEqual(by_id["side_tabs"]["current_chord"], "F9")
            self.assertTrue(by_id["side_tabs"]["customized"])
            self.assertEqual(by_id["workspace_1"]["current_chord"], "Alt+Shift+1")
            self.assertFalse(by_id["workspace_1"]["customized"])


class ShortcutRegistryRuntimeProbeTest(unittest.TestCase):
    probe_exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        with make_temp_dir("w18b-reg-build-") as tmp:
            root = Path(tmp)
            stub_inc = root / "stubs"
            write_registry_stub_headers(stub_inc)
            probe_cc = root / "w18b_shortcut_registry_probe.cc"
            probe_cc.write_text(REGISTRY_PROBE_SRC, encoding="utf-8")
            cls.probe_exe = _probe_cache.build_probe(
                "w18b_shortcut_registry_probe",
                [probe_cc, REGISTRY_CC, MODEL_CC, STORE_CC],
                include_dirs=[stub_inc, CORE],
            )

    def test_compiled_cpp20_registry_override_probe(self) -> None:
        assert self.probe_exe is not None
        with make_temp_dir("w18b-reg-run-") as tmp:
            done = subprocess.run(
                [self.probe_exe, tmp],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=60,
            )
            self.assertEqual(
                done.returncode,
                0,
                f"Shortcut registry probe failed:\nSTDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
            )
            self.assertIn("SHORTCUT_REGISTRY_PROBE_OK", done.stdout)


class ShortcutIntegrationAndChromium159Test(unittest.TestCase):
    def test_command_ids_match_real_chromium_159_and_boring_patches(self) -> None:
        model_h = MODEL_H.read_text(encoding="utf-8")
        cui_patch = PATCH_CUI_LOOK_3.read_text(encoding="utf-8")
        sidetabs_patch = PATCH_SIDETABS.read_text(encoding="utf-8")
        prot_patch = PATCH_PROTECTION_MENU.read_text(encoding="utf-8")
        forget_patch = PATCH_FORGET_SESSION.read_text(encoding="utf-8")

        expected_patch_defines = {
            "kCmdBoringProtection": ("IDC_BORING_PROTECTION", 40308, prot_patch),
            "kCmdBoringForgetSession": (
                "IDC_BORING_FORGET_SESSION",
                40309,
                forget_patch,
            ),
            "kCmdBoringToggleShelf": ("IDC_BORING_TOGGLE_SHELF", 40320, sidetabs_patch),
            "kCmdBoringCommandPalette": (
                "IDC_BORING_COMMAND_PALETTE",
                40323,
                cui_patch,
            ),
            "kCmdBoringScreenshot": ("IDC_BORING_SCREENSHOT", 40324, cui_patch),
            "kCmdBoringMediaHub": ("IDC_BORING_MEDIA_HUB", 40325, cui_patch),
            "kCmdBoringWorkspace1": ("IDC_BORING_WORKSPACE_1", 40326, cui_patch),
            "kCmdBoringWorkspace2": ("IDC_BORING_WORKSPACE_2", 40327, cui_patch),
            "kCmdBoringWorkspace3": ("IDC_BORING_WORKSPACE_3", 40328, cui_patch),
            "kCmdBoringWorkspace4": ("IDC_BORING_WORKSPACE_4", 40329, cui_patch),
            "kCmdBoringWorkspace5": ("IDC_BORING_WORKSPACE_5", 40330, cui_patch),
            "kCmdBoringWorkspace6": ("IDC_BORING_WORKSPACE_6", 40331, cui_patch),
            "kCmdBoringWorkspace7": ("IDC_BORING_WORKSPACE_7", 40332, cui_patch),
            "kCmdBoringWorkspace8": ("IDC_BORING_WORKSPACE_8", 40333, cui_patch),
            "kCmdBoringWorkspace9": ("IDC_BORING_WORKSPACE_9", 40334, cui_patch),
            "kCmdBoringWorkspacePrev": ("IDC_BORING_WORKSPACE_PREV", 40335, cui_patch),
        }
        for const_name, (macro, value, patch_text) in expected_patch_defines.items():
            self.assertIn(f"inline constexpr int {const_name} = {value};", model_h)
            self.assertIn(f"+#define {macro} {value}", patch_text)

        self.assertIn("inline constexpr int kCmdToggleVerticalTabs = 34058;", model_h)
        self.assertIn(
            "inline constexpr int kCmdShowReadingModeKeyboard = 40303;", model_h
        )
        cmd_ids_h = CHROMIUM_159_SRC / "chrome" / "app" / "chrome_command_ids.h"
        if cmd_ids_h.is_file():
            upstream_ids = cmd_ids_h.read_text(encoding="utf-8")
            self.assertRegex(
                upstream_ids, r"#define\s+IDC_TOGGLE_VERTICAL_TABS\s+34058\b"
            )
            self.assertRegex(
                upstream_ids, r"#define\s+IDC_SHOW_READING_MODE_KEYBOARD\s+40303\b"
            )

    def test_zero_chrome_and_content_dependencies_in_shortcuts_component(self) -> None:
        gn_text = SHORTCUTS_GN.read_text(encoding="utf-8")
        gn_code = "\n".join(
            ln for ln in gn_text.splitlines() if not ln.lstrip().startswith("#")
        )
        self.assertIn('source_set("shortcuts_core")', gn_code)
        self.assertIn('source_set("shortcuts")', gn_code)
        self.assertNotIn("//chrome/", gn_code)
        self.assertNotIn("//content/", gn_code)

        for src in (MODEL_H, MODEL_CC, STORE_H, STORE_CC):
            text = src.read_text(encoding="utf-8")
            self.assertNotIn('#include "chrome/', text)
            self.assertNotIn('#include "content/', text)
            self.assertNotIn('#include "base/', text)
            self.assertNotIn('#include "ui/', text)

        for src in (REGISTRY_H, REGISTRY_CC):
            text = src.read_text(encoding="utf-8")
            self.assertNotIn('#include "chrome/', text)
            self.assertNotIn('#include "content/', text)

    def test_patch_hooks_budget_and_hygiene_gates(self) -> None:
        ui_polish = PATCH_UI_POLISH.read_text(encoding="utf-8")
        cui_look_3 = PATCH_CUI_LOOK_3.read_text(encoding="utf-8")

        self.assertIn(
            '+#include "components/boring/shortcuts/shortcut_registry.h"', ui_polish
        )
        self.assertIn(
            "+  if (!is_app_mode && browser_ && browser_->GetProfile()) {", ui_polish
        )
        self.assertIn("+    boring::ApplyBoringAcceleratorOverrides(", ui_polish)
        self.assertIn('+    "//components/boring/shortcuts",', cui_look_3)

        report = patch_budget.analyze_patch_tree(PATCHES_DIR)
        self.assertTrue(report["check"]["passed"], report["check"]["violations"])
        self.assertLessEqual(report["summary"]["active_patches"], 87)
        self.assertLessEqual(report["summary"]["total_hunks"], 1080)

        for path in OWNED_FILES:
            raw = path.read_bytes()
            self.assertGreater(len(raw), 0, f"zero-byte file: {path}")
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM in {path}")
            text = raw.decode("utf-8")
            self.assertIsNone(EM_DASH_RE.search(text), f"em dash in {path.name}")
            self.assertIsNone(
                FORBIDDEN_WORD_RE.search(text), f"forbidden word in {path.name}"
            )
            if path.suffix == ".patch":
                self.assertEqual(raw.count(b"\r"), 0, f"CR byte found in {path.name}")

    def test_gn_format_shortcuts_build_gn(self) -> None:
        if not CHROMIUM_159_GN.is_file():
            self.skipTest("Chromium 159 gn.exe not present")
        done = subprocess.run(
            [str(CHROMIUM_159_GN), "format", "--dry-run", str(SHORTCUTS_GN)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(
            done.returncode,
            0,
            f"gn format --dry-run failed on {SHORTCUTS_GN}:\n{done.stdout}\n{done.stderr}",
        )

    def test_chromium_159_patch_apply_gn_format_and_clang_cl_strict_syntax(
        self,
    ) -> None:
        if (
            not (CHROMIUM_159_OUT / "build.ninja").is_file()
            or not CHROMIUM_159_CLANG_CL.is_file()
        ):
            self.skipTest("Read-only Chromium 159 build tree not present")

        like_obj = "obj/chrome/browser/ui/views/frame/browser_view/browser_view.obj"
        for src in (MODEL_CC, STORE_CC, REGISTRY_CC):
            with self.subTest(source=src.name):
                done = run_chromium_clang_cl_check(src, like_obj, strict_warnings=True)
                self.assertEqual(
                    done.returncode,
                    0,
                    f"clang-cl /Zs /WX failed on {src.name}:\n"
                    f"STDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
                )

        # Reconstruct pristine browser_view.cc & views/frame/BUILD.gn in E:\tmp,
        # apply HEAD patches cleanly, verify gn format on patched BUILD.gn, and
        # run clang-cl /Zs /WX on patched browser_view.cc.
        with make_temp_dir("w18b-bv-clang-") as tmp:
            root = Path(tmp)
            for rel in (
                "chrome/browser/ui/views/frame/browser_view.cc",
                "chrome/browser/ui/views/frame/BUILD.gn",
            ):
                dst = root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(CHROMIUM_159_SRC / rel, dst)

            for patch_rel in (
                "boring-core/patches/159/ui-polish.patch",
                "boring-core/patches/159/cui-look-3.patch",
                "boring-core/patches/159/earlier.patch",
                "boring-core/patches/159/shelf.patch",
            ):
                p_bytes = subprocess.check_output(
                    ["git", "show", f"b80db38:{patch_rel}"],
                    cwd=CORE.parent,
                )
                rev = subprocess.run(
                    [
                        "git",
                        "apply",
                        "-R",
                        "--include=chrome/browser/ui/views/frame/browser_view.cc",
                        "--include=chrome/browser/ui/views/frame/BUILD.gn",
                    ],
                    input=p_bytes,
                    cwd=root,
                    capture_output=True,
                )
                self.assertEqual(
                    rev.returncode,
                    0,
                    f"reverse {patch_rel} failed: {rev.stderr.decode('utf-8', 'replace')}",
                )

            for patch_path, inc in (
                (PATCH_SIDETABS, "chrome/browser/ui/views/frame/BUILD.gn"),
                (PATCH_CUI_LOOK_3, "chrome/browser/ui/views/frame/BUILD.gn"),
                (PATCH_UI_POLISH, "chrome/browser/ui/views/frame/browser_view.cc"),
            ):
                chk = subprocess.run(
                    ["git", "apply", "--check", f"--include={inc}", str(patch_path)],
                    cwd=root,
                    capture_output=True,
                )
                self.assertEqual(
                    chk.returncode,
                    0,
                    f"git apply --check {patch_path.name} failed: "
                    f"{chk.stderr.decode('utf-8', 'replace')}",
                )
                app = subprocess.run(
                    ["git", "apply", f"--include={inc}", str(patch_path)],
                    cwd=root,
                    capture_output=True,
                )
                self.assertEqual(
                    app.returncode,
                    0,
                    f"git apply {patch_path.name} failed: "
                    f"{app.stderr.decode('utf-8', 'replace')}",
                )

            if CHROMIUM_159_GN.is_file():
                patched_gn = root / "chrome/browser/ui/views/frame/BUILD.gn"
                gf = subprocess.run(
                    [str(CHROMIUM_159_GN), "format", "--stdin"],
                    input=patched_gn.read_bytes(),
                    capture_output=True,
                    timeout=30,
                )
                self.assertEqual(
                    gf.returncode,
                    0,
                    f"gn format --stdin failed on patched frame/BUILD.gn:\n"
                    f"{gf.stderr.decode('utf-8', 'replace')}",
                )
                self.assertIn(
                    b'"//components/boring/shortcuts",',
                    gf.stdout,
                )

            patched_bv = root / "chrome/browser/ui/views/frame/browser_view.cc"
            bv_check = run_chromium_clang_cl_check(
                patched_bv, like_obj, strict_warnings=False
            )
            self.assertEqual(
                bv_check.returncode,
                0,
                f"clang-cl /Zs /WX failed on patched browser_view.cc:\n"
                f"STDOUT:\n{bv_check.stdout}\nSTDERR:\n{bv_check.stderr}",
            )


if __name__ == "__main__":
    unittest.main()
