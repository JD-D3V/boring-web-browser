#!/usr/bin/env python3
"""Wave 21D tests: Auto-Group Tabs by Domain, Split View Keyboard Ergonomics,
and Ctrl+Shift+A Tab Search Mode (@ Command Palette).

Compiles and executes real production C++20 sources directly via standalone
probe:
  - components/boring/command_palette/tab_group_planner.cc
  - components/boring/command_palette/command_palette_model.cc
  - components/boring/shortcuts/shortcut_model.cc
  - components/boring/shortcuts/shortcut_store.cc

Also verifies:
  - Native Views live wiring in `boring_command_palette_popup.{h,cc}`
    (`ShowWithInitialQuery`, `AutoGroupTabsForBrowser`,
    `SwapSplitPanesForBrowser`, `ToggleSplitLayoutForBrowser`,
    `CycleSplitRatioForBrowser`, `UnsplitActiveTabForBrowser`) using real
    Chromium 159 `TabStripModel` APIs and preserving `RegisterBrowserDidClose`,
    `close_pending_`, and `instance_id_` guards.
  - `ui-polish.patch` (`browser_view.cc`) wires `Ctrl+Shift+A` (`IDC_TAB_SEARCH`)
    to `"@ "` Tab Search mode and registers + dispatches all 5 Auto-Group /
    Split View shortcuts with zero `chrome_command_ids.h` collisions.
  - Full reconstructed pristine Chromium 159.0.8154.112 (`110/110` `b80db38`
    prep patches reversed in `E:\\tmp`) **74/74** `git apply --check` +
    `git apply` pass.
  - `gn format --dry-run` rc=0 on `components/boring/command_palette/BUILD.gn`.
  - Strict standalone AND read-only Chromium 159 `clang-cl /Zs /WX` on
    `tab_group_planner.cc`, `command_palette_model.cc`,
    `boring_command_palette_popup.cc`, `shortcut_model.cc`, and patched
    `browser_view.cc`.
  - Zero em dashes, zero BOMs, zero zero-byte files, zero forbidden word, zero
    network calls, LF-only `ui-polish.patch` (0 CR bytes), and clean
    `patch_budget.py` + `check_connections.py`.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave21_autogroup_split.py
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
REPO = CORE.parent

PALETTE_DIR = CORE / "components" / "boring" / "command_palette"
SHORTCUTS_DIR = CORE / "components" / "boring" / "shortcuts"
VIEWS_BORING = CORE / "chromium_src" / "chrome" / "browser" / "ui" / "views" / "boring"
PATCHES_DIR = CORE / "patches"
PATCH_UI_POLISH = PATCHES_DIR / "159" / "ui-polish.patch"

GROUP_PLANNER_H = PALETTE_DIR / "tab_group_planner.h"
GROUP_PLANNER_CC = PALETTE_DIR / "tab_group_planner.cc"
PALETTE_MODEL_H = PALETTE_DIR / "command_palette_model.h"
PALETTE_MODEL_CC = PALETTE_DIR / "command_palette_model.cc"
PALETTE_GN = PALETTE_DIR / "BUILD.gn"

SHORTCUT_MODEL_H = SHORTCUTS_DIR / "shortcut_model.h"
SHORTCUT_MODEL_CC = SHORTCUTS_DIR / "shortcut_model.cc"
SHORTCUT_STORE_CC = SHORTCUTS_DIR / "shortcut_store.cc"

POPUP_H = VIEWS_BORING / "boring_command_palette_popup.h"
POPUP_CC = VIEWS_BORING / "boring_command_palette_popup.cc"

THIS_TEST = Path(__file__).resolve()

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
CHROMIUM_159_GN = Path(r"E:\ung-159-112\boring-bump\gnbin\gn.exe")
CHROMIUM_159_GN_ALT = CHROMIUM_159_OUT / "gn.exe"

LIKE_COMPONENT_OBJ = (
    "obj/components/boring/workspaces/workspaces/workspace_controller.obj"
)
LIKE_VIEWS_OBJ = (
    "obj/chrome/browser/ui/views/frame/horizontal_tab_strip_region_view/"
    "boring_earlier_popup.obj"
)
LIKE_BROWSER_VIEW_OBJ = (
    "obj/chrome/browser/ui/views/frame/browser_view/browser_view.obj"
)

for p in (str(TESTS), str(TOOLS)):
    if p not in sys.path:
        sys.path.insert(0, p)

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import check_connections  # noqa: E402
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


def make_temp_dir(prefix: str = "w21d-") -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix=prefix, dir=base)


def find_clang_cl() -> Path | None:
    if CHROMIUM_159_CLANG_CL.is_file():
        return CHROMIUM_159_CLANG_CL
    found = shutil.which("clang-cl")
    return Path(found) if found else None


def find_gn() -> Path | None:
    for cand in (CHROMIUM_159_GN, CHROMIUM_159_GN_ALT):
        if cand.is_file():
            return cand
    found = shutil.which("gn")
    return Path(found) if found else None


def materialize_probe(name: str, source: str) -> Path:
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()[:16]
    probe_dir = _probe_cache.cache_dir() / "probe_src"
    probe_dir.mkdir(parents=True, exist_ok=True)
    probe_path = probe_dir / f"{name}_{digest}.cc"
    if not probe_path.is_file():
        tmp_path = probe_dir / f"{name}_{digest}.tmp"
        tmp_path.write_text(source, encoding="utf-8")
        try:
            tmp_path.replace(probe_path)
        except OSError:
            if not probe_path.is_file():
                raise
    return probe_path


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


def parse_patch_paths(patch_bytes: bytes) -> list[str]:
    text = patch_bytes.decode("utf-8", errors="replace")
    parsed = patch_budget.parse_patch_text(text)
    return list(parsed.files)


WAVE21D_PROBE_SRC = r"""
#include <cmath>
#include <cstdint>
#include <iostream>
#include <limits>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/command_palette/command_palette_model.h"
#include "components/boring/command_palette/tab_group_planner.h"
#include "components/boring/shortcuts/shortcut_model.h"

namespace cp = boring::command_palette;
namespace sc = boring::shortcuts;

namespace {

int Fail(const std::string& msg) {
  std::cerr << "FAIL: " << msg << "\n";
  return 1;
}

bool ApproxEq(double a, double b) {
  return std::abs(a - b) < 1e-9;
}

sc::ShortcutChord MustParse(std::string_view text) {
  auto parsed = sc::ParseShortcutChord(text);
  if (!parsed.has_value()) {
    std::cerr << "FAIL: ParseShortcutChord failed for " << text << "\n";
    std::exit(1);
  }
  return *parsed;
}

}  // namespace

int main() {
  // 1. ExtractRegistrableSiteForGrouping edge cases and security.
  {
    struct SiteCase {
      const char* input;
      const char* expected;
    };
    const SiteCase cases[] = {
        {"https://github.com/org/repo/pulls?state=open#top", "github.com"},
        {"https://docs.github.com/en/actions", "github.com"},
        {"http://WWW.GITHUB.COM:8080/issues", "github.com"},
        {"https://news.bbc.co.uk/world/europe", "bbc.co.uk"},
        {"https://www.bbc.co.uk/sport", "bbc.co.uk"},
        {"https://shop.example.com.au/cart", "example.com.au"},
        {"https://a.github.io/page1", "a.github.io"},
        {"https://b.github.io/page2", "b.github.io"},
        {"https://alice:hunter2@bank.example.com:8443/pay?token=secret",
         "example.com"},
        {"http://192.168.1.42:3000/dashboard", "192.168.1.42"},
        {"http://[::1]:8080/local", "[::1]"},
        {"http://localhost:5173/dev", "localhost"},
        {"https://example.com./trailing-dot", "example.com"},
        {"chrome://settings/privacy", ""},
        {"boring://protection", ""},
        {"chrome-extension://abcdefghijklmnop/popup.html", ""},
        {"file:///C:/Users/Alice/file.html", ""},
        {"about:blank", ""},
        {"data:text/html,hello", ""},
        {"javascript:alert(1)", ""},
        {"ftp://files.example.org/pub", ""},
        {"https://example.com:99999/badport", ""},
        {"https://example.com/ctrl\nchar", ""},
        {"", ""},
    };
    for (const SiteCase& tc : cases) {
      const std::string got = cp::ExtractRegistrableSiteForGrouping(tc.input);
      if (got != tc.expected) {
        return Fail("ExtractRegistrableSiteForGrouping('" +
                    std::string(tc.input) + "') = '" + got + "', expected '" +
                    std::string(tc.expected) + "'");
      }
      if (got.find('@') != std::string::npos ||
          got.find("hunter2") != std::string::npos ||
          got.find("secret") != std::string::npos) {
        return Fail("credential leaked in site key: " + got);
      }
    }
  }

  // 2. DeterministicTabGroupColorIndex bounds & determinism.
  {
    const char* domains[] = {
        "github.com",   "bbc.co.uk",   "example.com",  "mozilla.org",
        "chromium.org", "sqlite.org",  "rust-lang.org", "wikipedia.org",
        "python.org",   "localhost",   "192.168.1.1",
    };
    std::set<uint32_t> distinct_colors;
    for (const char* dom : domains) {
      const uint32_t c1 = cp::DeterministicTabGroupColorIndex(dom);
      const uint32_t c2 = cp::DeterministicTabGroupColorIndex(dom);
      if (c1 != c2) {
        return Fail("color index not deterministic for " + std::string(dom));
      }
      if (c1 < 1u || c1 >= cp::kTabGroupColorCount) {
        return Fail("color index out of valid range [1,8]: " +
                    std::to_string(c1));
      }
      distinct_colors.insert(c1);
    }
    if (distinct_colors.size() < 4u) {
      return Fail("color hash distribution too narrow");
    }
  }

  // 3. PlanAutoGroupTabsBySite: grouping, exclusions, ordering, determinism.
  {
    std::vector<cp::TabGroupEntry> tabs = {
        // 0: pinned github tab -> MUST BE PRESERVED (excluded)
        {.index = 0,
         .url = "https://github.com/pinned",
         .is_pinned = true},
        // 1: already grouped github tab -> MUST BE PRESERVED (excluded)
        {.index = 1,
         .url = "https://github.com/already-grouped",
         .is_grouped = true},
        // 2: split github tab -> MUST BE PRESERVED (excluded)
        {.index = 2,
         .url = "https://github.com/in-split",
         .is_split = true},
        // 3: internal chrome:// tab (even if flag false) -> excluded
        {.index = 3, .url = "chrome://settings", .is_internal_url = false},
        // 4: internal chrome:// duplicate -> excluded
        {.index = 4, .url = "chrome://settings", .is_internal_url = true},
        // 5: first eligible bbc.co.uk tab
        {.index = 5, .url = "https://news.bbc.co.uk/world"},
        // 6: singleton domain -> excluded (< 2 tabs)
        {.index = 6, .url = "https://solo.example.net/only"},
        // 7: first eligible github.com tab (credentialed URL sanitized)
        {.index = 7, .url = "https://user:pw@docs.github.com/en/get-started"},
        // 8: second eligible bbc.co.uk tab
        {.index = 8, .url = "https://www.bbc.co.uk/sport"},
        // 9: second eligible github.com tab
        {.index = 9, .url = "https://gist.github.com/demo/123?raw=1"},
        // 10: third eligible github.com tab
        {.index = 10, .url = "https://github.com/org/boring"},
        // 11: duplicate index 10 defensively ignored
        {.index = 10, .url = "https://github.com/org/dup-index"},
        // 12: negative index ignored
        {.index = -1, .url = "https://github.com/org/neg"},
        // 13 & 14: origin_host fallback with empty url -> group under "docs.dev"
        {.index = 13, .url = "", .origin_host = "api.docs.dev"},
        {.index = 14, .url = "", .origin_host = "guide.docs.dev"},
        // 15 & 16: distinct github.io sites -> NOT merged together
        {.index = 15, .url = "https://alice.github.io/blog"},
        {.index = 16, .url = "https://bob.github.io/notes"},
    };

    const std::vector<cp::PlannedTabGroup> groups =
        cp::PlanAutoGroupTabsBySite(tabs);
    if (groups.size() != 3u) {
      return Fail("expected 3 planned groups, got " +
                  std::to_string(groups.size()));
    }

    // Group 0: bbc.co.uk (earliest index 5) -> [5, 8]
    if (groups[0].site_key != "bbc.co.uk" || groups[0].title != "bbc.co.uk" ||
        groups[0].tab_indices != std::vector<int>({5, 8}) ||
        groups[0].color_index != cp::DeterministicTabGroupColorIndex("bbc.co.uk")) {
      return Fail("group 0 (bbc.co.uk) mismatch");
    }

    // Group 1: github.com (earliest index 7) -> [7, 9, 10]
    if (groups[1].site_key != "github.com" ||
        groups[1].title != "github.com" ||
        groups[1].tab_indices != std::vector<int>({7, 9, 10}) ||
        groups[1].color_index !=
            cp::DeterministicTabGroupColorIndex("github.com")) {
      return Fail("group 1 (github.com) mismatch");
    }

    // Group 2: docs.dev (earliest index 13) -> [13, 14]
    if (groups[2].site_key != "docs.dev" || groups[2].title != "docs.dev" ||
        groups[2].tab_indices != std::vector<int>({13, 14})) {
      return Fail("group 2 (docs.dev) mismatch");
    }
  }

  // 4. PlanNextSplitRatio: 0.50 -> 0.65 -> 0.35 -> 0.50 with epsilon tolerance.
  {
    if (!ApproxEq(cp::PlanNextSplitRatio(0.50), 0.65)) {
      return Fail("0.50 should cycle to 0.65");
    }
    if (!ApproxEq(cp::PlanNextSplitRatio(0.65), 0.35)) {
      return Fail("0.65 should cycle to 0.35");
    }
    if (!ApproxEq(cp::PlanNextSplitRatio(0.35), 0.50)) {
      return Fail("0.35 should cycle to 0.50");
    }

    // Full 3-step cycle returns to exact start.
    double r = 0.50;
    r = cp::PlanNextSplitRatio(r);
    if (!ApproxEq(r, 0.65)) return Fail("cycle step 1");
    r = cp::PlanNextSplitRatio(r);
    if (!ApproxEq(r, 0.35)) return Fail("cycle step 2");
    r = cp::PlanNextSplitRatio(r);
    if (!ApproxEq(r, 0.50)) return Fail("cycle step 3");

    // Epsilon tolerance (+/- 0.03).
    if (!ApproxEq(cp::PlanNextSplitRatio(0.475), 0.65)) {
      return Fail("0.475 epsilon -> 0.65");
    }
    if (!ApproxEq(cp::PlanNextSplitRatio(0.525), 0.65)) {
      return Fail("0.525 epsilon -> 0.65");
    }
    if (!ApproxEq(cp::PlanNextSplitRatio(0.625), 0.35)) {
      return Fail("0.625 epsilon -> 0.35");
    }
    if (!ApproxEq(cp::PlanNextSplitRatio(0.675), 0.35)) {
      return Fail("0.675 epsilon -> 0.35");
    }
    if (!ApproxEq(cp::PlanNextSplitRatio(0.325), 0.50)) {
      return Fail("0.325 epsilon -> 0.50");
    }
    if (!ApproxEq(cp::PlanNextSplitRatio(0.375), 0.50)) {
      return Fail("0.375 epsilon -> 0.50");
    }

    // Custom dragged ratios and non-finite / out-of-range snap cleanly to 0.50.
    for (double bad : {0.20, 0.58, 0.80, -0.5, 0.0, 1.0, 2.5,
                       std::numeric_limits<double>::quiet_NaN(),
                       std::numeric_limits<double>::infinity(),
                       -std::numeric_limits<double>::infinity()}) {
      if (!ApproxEq(cp::PlanNextSplitRatio(bad), 0.50)) {
        return Fail("custom/invalid ratio did not snap to 0.50");
      }
    }
  }

  // 5. CommandPaletteModel: 22 built-in actions + @ Tab Search mode.
  {
    cp::CommandPaletteModel model;
    model.AddBuiltInActions();
    std::string inv_err;
    if (!model.CheckInvariants(&inv_err)) {
      return Fail("palette invariants failed: " + inv_err);
    }
    if (cp::BuiltinActionCatalog().size() != 22u) {
      return Fail("expected 22 built-in actions, got " +
                  std::to_string(cp::BuiltinActionCatalog().size()));
    }

    struct ActionCheck {
      const char* query;
      cp::BuiltinActionId id;
      const char* name;
      const char* shortcut;
    };
    const ActionCheck checks[] = {
        {">auto group", cp::BuiltinActionId::kAutoGroupTabsBySite,
         "auto_group_tabs_by_site", "Alt+Shift+G"},
        {">swap split", cp::BuiltinActionId::kSplitSwapPanes,
         "split_swap_panes", "Alt+Shift+X"},
        {">split layout", cp::BuiltinActionId::kSplitToggleLayout,
         "split_toggle_layout", "Alt+Shift+L"},
        {">split ratio", cp::BuiltinActionId::kSplitCycleRatio,
         "split_cycle_ratio", "Alt+Shift+E"},
        {">unsplit", cp::BuiltinActionId::kSplitUnsplit, "split_unsplit",
         "Alt+Shift+U"},
    };
    for (const ActionCheck& ac : checks) {
      const cp::SearchResponse resp = model.Search(ac.query);
      if (resp.results.empty()) {
        return Fail("empty search for " + std::string(ac.query));
      }
      const cp::PaletteItem& top = resp.results.front().item;
      if (top.action_id != ac.id ||
          cp::BuiltinActionIdToString(top.action_id) != ac.name ||
          top.shortcut_hint != ac.shortcut) {
        return Fail("mismatch for query " + std::string(ac.query));
      }
    }

    // Cross-window Tab Search mode ("@ ").
    cp::OpenTabEntry t1;
    t1.tab_id = 11;
    t1.title = "Issues - GitHub";
    t1.url_or_host = "https://github.com/org/boring/issues";
    t1.window_index = 1;
    t1.is_current_window = true;
    t1.last_used_ms = 5000;
    model.AddOpenTab(t1);

    cp::OpenTabEntry t2;
    t2.tab_id = 22;
    t2.title = "Release Notes";
    t2.url_or_host = "https://docs.example.org/releases";
    t2.window_index = 2;
    t2.is_current_window = false;
    t2.last_used_ms = 4900;
    model.AddOpenTab(t2);

    const cp::SearchResponse tab_search = model.Search("@ ");
    if (tab_search.parsed_query.scope != cp::FilterScope::kTabs ||
        tab_search.parsed_query.prefix_char != '@' ||
        !tab_search.parsed_query.query.empty() ||
        tab_search.results.size() != 2u) {
      return Fail("@ Tab Search mode did not isolate cross-window tabs");
    }
    for (const cp::SearchResult& r : tab_search.results) {
      if (r.item.kind != cp::ItemKind::kOpenTab) {
        return Fail("non-tab item leaked into @ Tab Search mode");
      }
    }
  }

  // 6. ShortcutModel: 24 actions, defaults, Ctrl+Shift+A ownership, safety.
  {
    const auto actions = sc::GetRemappableShortcutActions();
    if (actions.size() != 24u) {
      return Fail("expected 24 remappable actions, got " +
                  std::to_string(actions.size()));
    }
    if (!sc::ValidateShortcutMap(sc::ShortcutOverrideMap{}).ok()) {
      return Fail("default 24-action shortcut map failed validation");
    }

    struct ExpectedShortcut {
      const char* id;
      int cmd;
      const char* chord;
    };
    const ExpectedShortcut expected_new[] = {
        {"tab_search", sc::kCmdTabSearch, "Ctrl+Shift+A"},
        {"auto_group_tabs", sc::kCmdBoringAutoGroupTabs, "Alt+Shift+G"},
        {"split_swap_panes", sc::kCmdBoringSplitSwapPanes, "Alt+Shift+X"},
        {"split_toggle_layout", sc::kCmdBoringSplitToggleLayout, "Alt+Shift+L"},
        {"split_cycle_ratio", sc::kCmdBoringSplitCycleRatio, "Alt+Shift+E"},
        {"split_unsplit", sc::kCmdBoringSplitUnsplit, "Alt+Shift+U"},
    };
    const auto defaults = sc::BuildDefaultShortcutMap();
    for (const ExpectedShortcut& ex : expected_new) {
      const sc::ShortcutActionSpec* spec = sc::FindShortcutActionById(ex.id);
      if (!spec || spec->command_id != ex.cmd) {
        return Fail("missing or wrong command_id for " + std::string(ex.id));
      }
      const sc::ShortcutChord chord = MustParse(ex.chord);
      if (sc::IsReservedShortcutChord(chord) ||
          !sc::ValidateShortcutBinding(chord).ok()) {
        return Fail("Boring action default rejected: " + std::string(ex.chord));
      }
      if (defaults.at(ex.id) != chord) {
        return Fail("default chord mismatch for " + std::string(ex.id));
      }
    }

    // Windows Ctrl+Alt remains strictly forbidden even on the new letters.
    for (const char* ca :
         {"Ctrl+Alt+A", "Ctrl+Alt+G", "Ctrl+Alt+X", "Ctrl+Alt+L",
          "Ctrl+Alt+E", "Ctrl+Alt+U"}) {
      const auto res = sc::ValidateShortcutBinding(MustParse(ca));
      if (res.error != sc::ShortcutValidationError::kForbiddenCtrlAlt) {
        return Fail("Ctrl+Alt was not forbidden: " + std::string(ca));
      }
    }

    // Colliding with tab_search default Ctrl+Shift+A is caught cleanly.
    sc::ShortcutOverrideMap dup;
    dup["screenshot"] = MustParse("Ctrl+Shift+A");
    const auto dup_res = sc::ValidateShortcutMap(dup);
    if (dup_res.error != sc::ShortcutValidationError::kDuplicateBinding ||
        dup_res.conflict_action_id != "tab_search") {
      return Fail("collision with tab_search Ctrl+Shift+A not detected");
    }

    // Reassigning tab_search + swapping split actions validates cleanly.
    sc::ShortcutOverrideMap custom;
    custom["tab_search"] = MustParse("Ctrl+Shift+K");
    custom["split_swap_panes"] = MustParse("Alt+Shift+L");
    custom["split_toggle_layout"] = MustParse("Alt+Shift+X");
    if (!sc::ValidateShortcutMap(custom).ok()) {
      return Fail("valid tab_search remap + split swap rejected");
    }
  }

  std::cout << "{\"ok\":true,\"builtin_actions\":"
            << cp::BuiltinActionCatalog().size()
            << ",\"remappable_shortcuts\":"
            << sc::GetRemappableShortcutActions().size()
            << ",\"status\":\"WAVE21D_CPP_OK\"}\n";
  return 0;
}
"""


class Wave21DCpp20RuntimeProbeTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        probe_cc = materialize_probe("wave21d_autogroup_split_probe", WAVE21D_PROBE_SRC)
        cls.exe = _probe_cache.build_probe(
            "wave21d_autogroup_split_probe",
            [
                probe_cc,
                GROUP_PLANNER_CC,
                PALETTE_MODEL_CC,
                SHORTCUT_MODEL_CC,
                SHORTCUT_STORE_CC,
            ],
            include_dirs=[CORE],
        )

    def test_compiled_cpp20_runtime_probe_passes(self) -> None:
        assert self.exe is not None
        done = subprocess.run(
            [self.exe],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
        )
        self.assertEqual(
            done.returncode,
            0,
            f"Wave 21D probe failed:\nSTDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
        )
        payload = json.loads(done.stdout.strip())
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["builtin_actions"], 22)
        self.assertEqual(payload["remappable_shortcuts"], 24)
        self.assertEqual(payload["status"], "WAVE21D_CPP_OK")


class Wave21DContractsHygieneAndCompileTest(unittest.TestCase):
    OWNED_FILES = (
        GROUP_PLANNER_H,
        GROUP_PLANNER_CC,
        PALETTE_MODEL_H,
        PALETTE_MODEL_CC,
        PALETTE_GN,
        POPUP_H,
        POPUP_CC,
        SHORTCUT_MODEL_H,
        SHORTCUT_MODEL_CC,
        PATCH_UI_POLISH,
        THIS_TEST,
    )

    def test_pure_cpp20_modules_have_zero_chromium_deps(self) -> None:
        for path in (
            GROUP_PLANNER_H,
            GROUP_PLANNER_CC,
            PALETTE_MODEL_H,
            PALETTE_MODEL_CC,
            SHORTCUT_MODEL_H,
            SHORTCUT_MODEL_CC,
        ):
            text = path.read_text(encoding="utf-8")
            for forbidden in (
                '#include "base/',
                '#include "chrome/',
                '#include "content/',
                '#include "ui/',
                '#include "components/prefs/',
            ):
                self.assertNotIn(forbidden, text, f"{forbidden} in {path.name}")

    def test_hygiene_zero_em_dashes_boms_zero_byte_forbidden_word_and_lf_patch(
        self,
    ) -> None:
        url_re = re.compile(r"['\"]https?://[A-Za-z0-9.-]+")
        forbidden_net = (
            '#include "net/',
            '#include "services/network/',
            "URLLoader",
            "SimpleURLLoader",
            "winhttp",
            "wininet",
            "winsock",
        )
        for path in self.OWNED_FILES:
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
            if path not in (THIS_TEST, PATCH_UI_POLISH):
                code = "\n".join(
                    ln
                    for ln in text.splitlines()
                    if not ln.lstrip().startswith(("//", "/*", "*"))
                )
                for tok in forbidden_net:
                    self.assertNotIn(tok, code, f"{tok} in {path.name}")
                self.assertEqual(
                    url_re.findall(code),
                    [],
                    f"hardcoded remote URL in {path.name}",
                )

    def test_popup_and_patch_contracts_and_zero_command_id_collisions(self) -> None:
        popup_h = POPUP_H.read_text(encoding="utf-8")
        popup_cc = POPUP_CC.read_text(encoding="utf-8")
        combined_popup = popup_h + "\n" + popup_cc

        for needle in (
            '#include "chrome/browser/ui/tabs/tab_group_model.h"',
            '#include "components/boring/command_palette/tab_group_planner.h"',
            '#include "components/split_tabs/split_tab_visual_data.h"',
            '#include "components/tab_groups/tab_group_color.h"',
            '#include "components/tab_groups/tab_group_visual_data.h"',
            '#include "components/tabs/public/split_tab_data.h"',
            "ShowWithInitialQuery(",
            "AutoGroupTabsForBrowser(",
            "SwapSplitPanesForBrowser(",
            "ToggleSplitLayoutForBrowser(",
            "CycleSplitRatioForBrowser(",
            "UnsplitActiveTabForBrowser(",
            "cp::PlanAutoGroupTabsBySite(",
            "cp::PlanNextSplitRatio(",
            "AddToNewGroup(",
            "ChangeTabGroupVisuals(",
            "GetIndexOfTab(",
            "GetSplitForTab(",
            "GetSplitData(",
            "ReverseTabsInSplit(",
            "UpdateSplitLayout(",
            "UpdateSplitRatio(",
            "RemoveSplit(",
            "RegisterBrowserDidClose",
            "close_pending_",
            "instance_id_",
        ):
            self.assertIn(needle, combined_popup, needle)

        ui_polish = PATCH_UI_POLISH.read_text(encoding="utf-8")
        for needle in (
            '+#include "chrome/browser/ui/views/boring/boring_command_palette_popup.h"',
            "+      case IDC_TAB_SEARCH:",
            "+        BoringCommandPalettePopup::ShowWithInitialQuery(browser_.get(),",
            '+                                                        u"@ ");',
            "+      case boring::shortcuts::kCmdBoringAutoGroupTabs:",
            "+      case boring::shortcuts::kCmdBoringSplitSwapPanes:",
            "+      case boring::shortcuts::kCmdBoringSplitToggleLayout:",
            "+      case boring::shortcuts::kCmdBoringSplitCycleRatio:",
            "+      case boring::shortcuts::kCmdBoringSplitUnsplit:",
            "+    boring::ApplyBoringAcceleratorOverrides(",
        ):
            self.assertIn(needle, ui_polish, needle)

        # Verify zero chrome_command_ids.h collisions (and avoid 50250..50253).
        model_h = SHORTCUT_MODEL_H.read_text(encoding="utf-8")
        for forbidden_id in (50250, 50251, 50252, 50253):
            self.assertNotIn(f"= {forbidden_id};", model_h)

        cmd_ids_h = CHROMIUM_159_SRC / "chrome" / "app" / "chrome_command_ids.h"
        if cmd_ids_h.is_file():
            upstream = cmd_ids_h.read_text(encoding="utf-8")
            self.assertRegex(upstream, r"#define\s+IDC_TAB_SEARCH\s+52500\b")
            for cmd_val in range(40336, 40341):
                self.assertNotRegex(
                    upstream,
                    rf"#define\s+\w+\s+{cmd_val}\b",
                    f"command ID {cmd_val} collides with upstream chrome_command_ids.h",
                )

    def test_gn_format_and_patch_budget_and_connections(self) -> None:
        gn_text = PALETTE_GN.read_text(encoding="utf-8")
        self.assertIn('"tab_group_planner.cc"', gn_text)
        self.assertIn('"tab_group_planner.h"', gn_text)
        self.assertNotIn("//chrome/", gn_text)
        self.assertNotIn("//content/", gn_text)

        gn_bin = find_gn()
        if gn_bin is not None:
            done = subprocess.run(
                [str(gn_bin), "format", "--dry-run", str(PALETTE_GN)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
            )
            self.assertEqual(
                done.returncode,
                0,
                f"gn format --dry-run failed:\n{done.stdout}\n{done.stderr}",
            )

        self.assertEqual(check_connections.check(), [])
        report = patch_budget.analyze_patch_tree(
            PATCHES_DIR,
            max_patches=patch_budget.DEFAULT_MAX_PATCHES,
            max_total_hunks=patch_budget.DEFAULT_MAX_TOTAL_HUNKS,
        )
        self.assertTrue(report["check"]["passed"], report["check"]["violations"])
        self.assertLessEqual(report["summary"]["active_patches"], 74)
        self.assertLessEqual(report["summary"]["total_hunks"], 1054)

    def test_reconstructed_pristine_159_full_74_of_74_patch_apply(self) -> None:
        if not CHROMIUM_159_SRC.is_dir():
            self.skipTest("Read-only Chromium 159 source tree not present")

        prep_series_txt = subprocess.check_output(
            ["git", "show", "b80db38:boring-core/patches/series"],
            cwd=REPO,
            text=True,
            timeout=30,
        )
        prep_names = [
            ln.strip()
            for ln in prep_series_txt.splitlines()
            if ln.strip() and not ln.startswith("#")
        ]
        self.assertEqual(len(prep_names), 110)

        prep_patches: list[tuple[str, bytes, list[str]]] = []
        all_files: set[str] = set()
        for pname in prep_names:
            raw: bytes | None = None
            picked = ""
            for cand in (
                f"boring-core/patches/159/{pname}",
                f"boring-core/patches/{pname}",
            ):
                r = subprocess.run(
                    ["git", "show", f"b80db38:{cand}"],
                    cwd=REPO,
                    capture_output=True,
                    timeout=30,
                )
                if r.returncode == 0:
                    raw = r.stdout.replace(b"\r\n", b"\n")
                    picked = cand
                    break
            self.assertIsNotNone(raw, f"missing b80db38 patch: {pname}")
            assert raw is not None
            paths = parse_patch_paths(raw)
            all_files.update(paths)
            prep_patches.append((picked, raw, paths))

        head_names = patch_budget.read_series(PATCHES_DIR / "series")
        self.assertLessEqual(len(head_names), 74)
        head_patches: list[tuple[str, Path]] = []
        for pname in head_names:
            p_path, _src = patch_budget.resolve_active_patch(PATCHES_DIR, "159", pname)
            self.assertIsNotNone(p_path, f"missing HEAD patch: {pname}")
            assert p_path is not None
            all_files.update(parse_patch_paths(p_path.read_bytes()))
            head_patches.append((pname, p_path))

        with make_temp_dir("w21d-pristine74-") as tmp:
            root = Path(tmp)
            for rel in sorted(all_files):
                src = CHROMIUM_159_SRC / rel
                if src.is_file():
                    dst = root / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    dst.write_bytes(src.read_bytes().replace(b"\r\n", b"\n"))

            for picked, raw, _paths in reversed(prep_patches):
                rev = subprocess.run(
                    ["git", "apply", "-R"],
                    input=raw,
                    cwd=root,
                    capture_output=True,
                    timeout=60,
                )
                self.assertEqual(
                    rev.returncode,
                    0,
                    f"reverse prep patch failed ({picked}): "
                    f"{rev.stderr.decode('utf-8', 'replace')}",
                )

            for pname, p_path in head_patches:
                chk = subprocess.run(
                    ["git", "apply", "--check", str(p_path)],
                    cwd=root,
                    capture_output=True,
                    timeout=60,
                )
                self.assertEqual(
                    chk.returncode,
                    0,
                    f"git apply --check failed on {pname}: "
                    f"{chk.stderr.decode('utf-8', 'replace')}",
                )
                app = subprocess.run(
                    ["git", "apply", str(p_path)],
                    cwd=root,
                    capture_output=True,
                    timeout=60,
                )
                self.assertEqual(
                    app.returncode,
                    0,
                    f"git apply failed on {pname}: "
                    f"{app.stderr.decode('utf-8', 'replace')}",
                )

    def test_clang_cl_strict_standalone_syntax_check(self) -> None:
        clang_cl = find_clang_cl()
        if not clang_cl:
            self.skipTest("clang-cl is not installed here")
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("Visual Studio 2022 headers are not installed here")

        env, _cl = _probe_cache._vcvars_env(vcvars)
        for src in (GROUP_PLANNER_CC, PALETTE_MODEL_CC, SHORTCUT_MODEL_CC):
            with self.subTest(source=src.name):
                cmd = [
                    str(clang_cl),
                    "/nologo",
                    "/Zs",
                    "/std:c++20",
                    "/EHsc",
                    "/W4",
                    "/WX",
                    "/clang:-Wall",
                    "/clang:-Wextra",
                    "/clang:-Wexit-time-destructors",
                    "/clang:-Werror",
                    f"/I{CORE}",
                    str(src),
                ]
                done = subprocess.run(
                    cmd,
                    env=env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=120,
                )
                self.assertEqual(
                    done.returncode,
                    0,
                    f"standalone clang-cl /Zs /WX failed on {src.name}:\n"
                    f"{done.stdout}\n{done.stderr}",
                )

    def test_chromium_159_clang_cl_zs_wx_all_five_targets(self) -> None:
        if (
            not (CHROMIUM_159_OUT / "build.ninja").is_file()
            or not CHROMIUM_159_CLANG_CL.is_file()
        ):
            self.skipTest("Read-only Chromium 159 build tree not present")

        targets = (
            (GROUP_PLANNER_CC, LIKE_COMPONENT_OBJ, True),
            (PALETTE_MODEL_CC, LIKE_COMPONENT_OBJ, True),
            (SHORTCUT_MODEL_CC, LIKE_BROWSER_VIEW_OBJ, True),
            (POPUP_CC, LIKE_VIEWS_OBJ, True),
        )
        for src, like_obj, strict in targets:
            with self.subTest(source=src.name):
                done = run_chromium_clang_cl_check(
                    src, like_obj, strict_warnings=strict
                )
                self.assertEqual(
                    done.returncode,
                    0,
                    f"Chromium 159 clang-cl /Zs /WX failed on {src.name}:\n"
                    f"STDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
                )

        # Reconstruct pristine browser_view.cc in E:\tmp, apply ui-polish.patch,
        # and verify strict clang-cl /Zs /WX.
        with make_temp_dir("w21d-bv-clang-") as tmp:
            root = Path(tmp)
            rel = "chrome/browser/ui/views/frame/browser_view.cc"
            dst = root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(
                (CHROMIUM_159_SRC / rel).read_bytes().replace(b"\r\n", b"\n")
            )

            b80_patch = subprocess.check_output(
                ["git", "show", "b80db38:boring-core/patches/159/ui-polish.patch"],
                cwd=REPO,
            )
            rev = subprocess.run(
                ["git", "apply", "-R", f"--include={rel}"],
                input=b80_patch,
                cwd=root,
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(rev.returncode, 0, rev.stderr.decode("utf-8", "replace"))

            app = subprocess.run(
                ["git", "apply", f"--include={rel}", str(PATCH_UI_POLISH)],
                cwd=root,
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(app.returncode, 0, app.stderr.decode("utf-8", "replace"))

            bv_check = run_chromium_clang_cl_check(
                dst, LIKE_BROWSER_VIEW_OBJ, strict_warnings=False
            )
            self.assertEqual(
                bv_check.returncode,
                0,
                f"Chromium 159 clang-cl /Zs /WX failed on patched browser_view.cc:\n"
                f"STDOUT:\n{bv_check.stdout}\nSTDERR:\n{bv_check.stderr}",
            )


if __name__ == "__main__":
    unittest.main()
