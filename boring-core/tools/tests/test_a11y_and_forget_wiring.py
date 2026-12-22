#!/usr/bin/env python3
"""Offline tests for Wave 10 Forget-Session Backup Purge & Reading Comfort UI wiring.

Verifies without launching a browser or mutating E:\\ung*:
  1. Forget This Session (`boring_forget.cc`) invokes
     `boring::session_guard::SessionRecoveryStore(...).PurgeForForgetSession()`
     on `base::ThreadPool` (`base::MayBlock()`, `BLOCK_SHUTDOWN`) in parallel
     with Chromium's saved-tab deletion barrier (both before and after browsing
     data removal), preserving all existing `test_forget_session.py` invariants.
  2. Non-secret per-profile `boring.accessibility.*` prefs are declared in
     `boring_prefs.h`, registered non-syncable in `boring_prefs.cc`, observed
     and updated by both `ProtectionMessageHandler` (`protection_ui.cc`) and
     `SiteRulesHandler` (`site_rules_handler.{h,cc}`), and backed by
     `boring::accessibility` (`a11y_prefs.{h,cc}`).
  3. Zero new Chromium patches, zero `core/BUILD.gn` edits, zero em dashes,
     zero forbidden legacy mode wording, zero network calls, and zero unsafe
     DOM sinks.
  4. Real Chromium 159 `clang-cl /Zs /WX` syntax verification of all 4
     modified `.cc` files against `E:\\ung-159-112\\build\\src` +
     `E:\\ung-159-58\\build\\src\\out\\Default\\gen`.
  5. Live Node.js DOM & state harness executing real `protection_ui.cc`
     `kScript` to verify all 4 ComfortPresets, zoom/min-font clamping, 4
     individual switches, reset, focus preservation, XSS `textContent`-only
     escaping, and preservation of Folder Copy + Encrypted Folder Sync.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_a11y_and_forget_wiring.py
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
BORING = CORE / "components" / "boring"

FORGET_CC = (
    CORE
    / "chromium_src"
    / "chrome"
    / "browser"
    / "ui"
    / "views"
    / "boring"
    / "boring_forget.cc"
)
PREFS_H = BORING / "core" / "boring_prefs.h"
PREFS_CC = BORING / "core" / "boring_prefs.cc"
PROTECTION_H = BORING / "protection" / "protection_ui.h"
PROTECTION_CC = BORING / "protection" / "protection_ui.cc"
SITE_RULES_H = BORING / "protection" / "site_rules_handler.h"
SITE_RULES_CC = BORING / "protection" / "site_rules_handler.cc"
PROTECTION_GN = BORING / "protection" / "BUILD.gn"

CHROMIUM_159_SRC = Path(r"E:\ung-159-112\build\src")
CHROMIUM_159_OUT = CHROMIUM_159_SRC / "out" / "Default"
CHROMIUM_159_FALLBACK_GEN = Path(r"E:\ung-159-58\build\src\out\Default\gen")

if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import check_compile  # noqa: E402
import check_connections  # noqa: E402
import page_checks  # noqa: E402


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def cpp_function_body(source: str, signature: str) -> str:
    start = source.index(signature)
    brace = source.index("{", start)
    depth = 0
    for idx in range(brace, len(source)):
        ch = source[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return source[brace : idx + 1]
    raise AssertionError(f"Unclosed brace for {signature}")


def find_chromium_159_gen_dir() -> Path | None:
    primary = CHROMIUM_159_OUT / "gen"
    if (primary / "base" / "debug" / "debugging_buildflags.h").is_file():
        return None
    if (
        CHROMIUM_159_FALLBACK_GEN / "base" / "debug" / "debugging_buildflags.h"
    ).is_file():
        return CHROMIUM_159_FALLBACK_GEN
    return None


class ForgetSessionBackupPurgeWiringTest(unittest.TestCase):
    def test_boring_forget_includes_thread_pool_and_session_guard(self) -> None:
        cc = read(FORGET_CC)
        self.assertIn('#include "base/task/thread_pool.h"', cc)
        self.assertIn('#include "base/task/task_traits.h"', cc)
        self.assertIn(
            '#include "components/boring/session_guard/session_recovery_store.h"', cc
        )

    def test_purge_runs_off_ui_thread_with_may_block_and_block_shutdown(self) -> None:
        cc = read(FORGET_CC)
        worker = cpp_function_body(cc, "bool PurgeSessionRecoveryBackupsOnWorker(")
        self.assertIn("profile_path.AsUTF8Unsafe()", worker)
        self.assertIn("session_guard::SessionRecoveryStore store(", worker)
        self.assertIn("store.PurgeForForgetSession()", worker)
        self.assertIn("LOG(ERROR)", worker)
        self.assertIn("return result.ok;", worker)

        dispatcher = cpp_function_body(cc, "void PurgeSessionRecoveryBackups(")
        self.assertIn("profile->GetPath()", dispatcher)
        self.assertIn("base::ThreadPool::PostTaskAndReplyWithResult(", dispatcher)
        self.assertIn("base::MayBlock()", dispatcher)
        self.assertIn("base::TaskShutdownBehavior::BLOCK_SHUTDOWN", dispatcher)
        self.assertIn("&PurgeSessionRecoveryBackupsOnWorker", dispatcher)

    def test_delete_saved_tabs_then_joins_chromium_and_session_guard_purge(
        self,
    ) -> None:
        cc = read(FORGET_CC)
        then_body = cpp_function_body(cc, "void DeleteSavedTabsThen(")
        self.assertIn("base::BarrierCallback<bool>(", then_body)
        self.assertIn("DeleteSavedTabs(profile_, all_done);", then_body)
        self.assertIn("PurgeSessionRecoveryBackups(profile_, all_done);", then_body)
        self.assertIn("std::ranges::find(results, false) == results.end()", then_body)
        # Preserve DeleteSavedTabs's existing 4-way Chromium store barrier.
        delete_body = cpp_function_body(cc, "void DeleteSavedTabs(")
        self.assertRegex(delete_body, r"BarrierCallback<bool>\(\s*4,")

    def test_protection_build_gn_exposes_session_guard_and_accessibility_public_deps(
        self,
    ) -> None:
        gn = read(PROTECTION_GN)
        self.assertIn("public_deps = [", gn)
        pub_block = gn.split("public_deps = [", 1)[1].split("]", 1)[0]
        self.assertIn('"//components/boring/accessibility"', pub_block)
        self.assertIn('"//components/boring/session_guard"', pub_block)


class AccessibilityPrefsAndHandlerWiringTest(unittest.TestCase):
    EXPECTED_PREFS = {
        "kBoringA11yDefaultZoomPct": "boring.accessibility.default_zoom_pct",
        "kBoringA11yMinFontSizePx": "boring.accessibility.min_font_size_px",
        "kBoringA11yAlwaysShowFocusRing": "boring.accessibility.always_show_focus_ring",
        "kBoringA11yForceReducedMotion": "boring.accessibility.force_reduced_motion",
        "kBoringA11yHighLegibilityFont": "boring.accessibility.high_legibility_font",
        "kBoringA11yUnderlineAllLinks": "boring.accessibility.underline_all_links",
    }

    def test_accessibility_prefs_declared_with_non_secret_names(self) -> None:
        h = read(PREFS_H)
        for const_name, key in self.EXPECTED_PREFS.items():
            self.assertRegex(
                h,
                rf'inline constexpr char {const_name}\[\]\s*=\s*"{re.escape(key)}";',
                const_name,
            )
            low = key.lower()
            for forbidden in ("passphrase", "password", "secret", "key", "token"):
                self.assertNotIn(forbidden, low, key)

    def test_accessibility_prefs_registered_non_syncable_with_standard_defaults(
        self,
    ) -> None:
        body = cpp_function_body(read(PREFS_CC), "void RegisterProfilePrefs(")
        for needle in (
            "registry->RegisterIntegerPref(prefs::kBoringA11yDefaultZoomPct, 100);",
            "registry->RegisterIntegerPref(prefs::kBoringA11yMinFontSizePx, 0);",
            "registry->RegisterBooleanPref(prefs::kBoringA11yAlwaysShowFocusRing, false);",
            "registry->RegisterBooleanPref(prefs::kBoringA11yForceReducedMotion, false);",
            "registry->RegisterBooleanPref(prefs::kBoringA11yHighLegibilityFont, false);",
            "registry->RegisterBooleanPref(prefs::kBoringA11yUnderlineAllLinks, false);",
        ):
            self.assertIn(needle, body, needle)
        self.assertNotIn("SYNCABLE_PREF", body)

    def test_site_rules_handler_bridges_accessibility_core_and_validates_callbacks(
        self,
    ) -> None:
        h = read(SITE_RULES_H)
        cc = read(SITE_RULES_CC)

        for decl in (
            "ReadAccessibilityPrefs(const PrefService* prefs);",
            "WriteAccessibilityPrefs(PrefService* prefs,",
            "BuildReadingComfortDict(const PrefService* prefs);",
        ):
            self.assertIn(decl, h, decl)

        self.assertIn('#include "components/boring/accessibility/a11y_prefs.h"', cc)
        for core_call in (
            "accessibility::SanitizeA11yPrefs(",
            "accessibility::DetectComfortPreset(",
            "accessibility::PresetToString(",
            "accessibility::PresetDisplayLabel(",
            "accessibility::PresetDescription(",
            "accessibility::MakePresetPrefs(",
            "accessibility::GenerateA11yStylesheet(",
            "accessibility::PresetFromString(",
            "accessibility::ApplyPreset(",
            "accessibility::ResetToStandard(",
            "accessibility::ClampZoomPct(",
            "accessibility::ClampMinFontSizePx(",
        ):
            self.assertIn(core_call, cc, core_call)

        for msg in (
            '"boringReadingComfortGetState"',
            '"boringReadingComfortApplyPreset"',
            '"boringReadingComfortReset"',
            '"boringReadingComfortUpdate"',
            '"boring-reading-comfort-changed"',
        ):
            self.assertIn(msg, cc, msg)

        for sig in (
            "void SiteRulesHandler::HandleReadingComfortGetState(",
            "void SiteRulesHandler::HandleReadingComfortApplyPreset(",
            "void SiteRulesHandler::HandleReadingComfortReset(",
            "void SiteRulesHandler::HandleReadingComfortUpdate(",
        ):
            body = cpp_function_body(cc, sig)
            self.assertIn("!args[0].is_string()", body, sig)
            self.assertIn("AllowJavascript();", body, sig)
            self.assertIn("ResolveJavascriptCallback(", body, sig)

        disallowed = cpp_function_body(
            cc, "void SiteRulesHandler::OnJavascriptDisallowed("
        )
        self.assertIn("a11y_registrar_.reset();", disallowed)

    def test_protection_ui_registers_all_reading_comfort_handlers_and_observers(
        self,
    ) -> None:
        cc = read(PROTECTION_CC)
        self.assertIn('#include "components/boring/accessibility/a11y_prefs.h"', cc)

        for msg in (
            '"getReadingComfort"',
            '"applyReadingComfortPreset"',
            '"resetReadingComfort"',
            '"setReadingComfortZoom"',
            '"setReadingComfortMinFontSize"',
            '"setReadingComfortFocusRing"',
            '"setReadingComfortReduceMotion"',
            '"setReadingComfortLegibleFont"',
            '"setReadingComfortUnderlineLinks"',
        ):
            self.assertIn(msg, cc, msg)

        get_body = cpp_function_body(cc, "void HandleGet(")
        self.assertIn('out.Set("readingComfort", ReadingComfortValue());', get_body)

        allowed_body = cpp_function_body(cc, "void OnJavascriptAllowed()")
        for pref_const in self.EXPECTED_PREFS:
            self.assertIn(f"prefs::{pref_const}", allowed_body, pref_const)

        # Verify clamping in numeric handlers and direct SetBoolean in switch handlers.
        self.assertIn(
            "accessibility::ClampZoomPct(",
            cpp_function_body(cc, "void HandleSetReadingComfortZoom("),
        )
        self.assertIn(
            "accessibility::ClampMinFontSizePx(",
            cpp_function_body(cc, "void HandleSetReadingComfortMinFontSize("),
        )
        for pref_const in (
            "kBoringA11yAlwaysShowFocusRing",
            "kBoringA11yForceReducedMotion",
            "kBoringA11yHighLegibilityFont",
            "kBoringA11yUnderlineAllLinks",
        ):
            self.assertIn(f"SetBoolean(prefs::{pref_const},", cc, pref_const)


class HygieneAndPolicyTest(unittest.TestCase):
    OWNED_SOURCES = (
        FORGET_CC,
        PREFS_H,
        PREFS_CC,
        PROTECTION_H,
        PROTECTION_CC,
        SITE_RULES_H,
        SITE_RULES_CC,
        PROTECTION_GN,
    )

    def test_zero_em_dashes_and_zero_forbidden_retired_word(self) -> None:
        em_dash_re = re.compile(
            r"(?:\u2014|&mdash;|&#8212;|&#x2014;|\\u2014)", re.IGNORECASE
        )
        retired_word = "sen" + "ior"
        for path in self.OWNED_SOURCES:
            text = read(path)
            self.assertIsNone(em_dash_re.search(text), f"em dash in {path.name}")
            cleaned = text.replace("boring.senior_safe_mode", "")
            self.assertNotRegex(cleaned, rf"(?i){retired_word}", path.name)
        self.assertNotIn("\u2014", read(Path(__file__)))

    def test_zero_network_calls_and_unsafe_dom_sinks(self) -> None:
        for path in (FORGET_CC, SITE_RULES_H, SITE_RULES_CC):
            text = read(path)
            for forbidden in (
                '#include "net/',
                '#include "services/network/',
                "SimpleURLLoader",
                "URLLoaderFactory",
                "winhttp",
                "wininet",
                "winsock",
            ):
                self.assertNotIn(forbidden, text, f"{forbidden!r} in {path.name}")

        js = page_checks.raw_string(read(PROTECTION_CC), "kScript")
        self.assertIsNotNone(js)
        assert js is not None
        for bad in (
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
            "new Function",
            "fetch(",
            "XMLHttpRequest",
            "WebSocket",
            "sendBeacon",
            "console.log",
            "localStorage",
            "sessionStorage",
        ):
            self.assertNotIn(bad, js, bad)
        self.assertEqual(check_connections.check(CORE), [])


class Chromium159CompileCheckTest(unittest.TestCase):
    TARGETS = (
        (FORGET_CC, "obj/chrome/browser/ui/views/toolbar/impl/boring_forget.obj"),
        (PREFS_CC, "obj/components/boring/core/core/boring_prefs.obj"),
        (
            SITE_RULES_CC,
            "obj/components/boring/protection/protection/site_rules_handler.obj",
        ),
        (
            PROTECTION_CC,
            "obj/components/boring/protection/protection/protection_ui.obj",
        ),
    )

    def test_all_modified_cc_files_pass_chromium_159_clang_cl_zs_wx(self) -> None:
        if not (CHROMIUM_159_OUT / "build.ninja").is_file():
            self.skipTest(f"Chromium 159 build.ninja not found in {CHROMIUM_159_OUT}")
        gen_include = find_chromium_159_gen_dir()
        if (
            gen_include is None
            and not (
                CHROMIUM_159_OUT / "gen" / "base" / "debug" / "debugging_buildflags.h"
            ).is_file()
        ):
            self.skipTest("Chromium 159 generated buildflags headers not present")

        for src, like_obj in self.TARGETS:
            with self.subTest(source=src.name):
                base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, like_obj)
                cmd = check_compile.retarget(base_cmd, src.resolve(), None)
                if (
                    cmd[0].lower().endswith(("ninja", "ninja.exe"))
                    or cmd[1:3] == ["-t", "msvc"]
                ) and "--" in cmd:
                    cmd = cmd[cmd.index("--") + 1 :]
                if "/" in cmd[0] or os.sep in cmd[0]:
                    cmd[0] = str((CHROMIUM_159_OUT / cmd[0]).resolve())
                if gen_include is not None:
                    remapped: list[str] = []
                    for arg in cmd:
                        if arg in ("-Igen", "/Igen"):
                            remapped.append(f"-I{gen_include.as_posix()}")
                        elif arg.startswith(("-Igen/", "/Igen/")):
                            remapped.append(f"-I{(gen_include / arg[6:]).as_posix()}")
                        else:
                            remapped.append(arg)
                    cmd = remapped
                if "/WX" not in cmd and "-Werror" not in cmd:
                    cmd.append("/WX")

                done = subprocess.run(
                    cmd,
                    cwd=CHROMIUM_159_OUT,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=180,
                )
                self.assertEqual(
                    done.returncode,
                    0,
                    f"Chromium 159 clang-cl /Zs /WX failed on {src.name}:\n"
                    f"{done.stdout}\n{done.stderr}",
                )


NODE_READING_COMFORT_HARNESS = r"""
const fs = require('fs');
const payload = JSON.parse(fs.readFileSync(0, 'utf8'));

const byId = new Map();
const sent = [];

class FakeElement {
  constructor(tag) {
    this.tagName = tag.toUpperCase();
    this._id = '';
    this.className = '';
    this.hidden = false;
    this.disabled = false;
    this.checked = false;
    this.type = '';
    this.name = '';
    this.value = '';
    this.placeholder = '';
    this.autocomplete = '';
    this.spellcheck = false;
    this.htmlFor = '';
    this.href = '';
    this.dataset = {};
    this.attributes = {};
    this.children = [];
    this.parentNode = null;
    this.listeners = {};
    this._text = '';
    this.classList = {
      add() {},
      remove() {},
      contains() { return false; },
    };
  }
  get id() { return this._id; }
  set id(v) {
    if (this._id && byId.get(this._id) === this) byId.delete(this._id);
    this._id = String(v);
    if (this._id) byId.set(this._id, this);
  }
  get textContent() {
    if (this.children.length === 0) return this._text;
    return this._text + this.children.map((c) =>
      typeof c === 'string' ? c : c.textContent
    ).join('');
  }
  set textContent(v) {
    this._text = String(v);
    this.children = [];
  }
  get firstChild() { return this.children[0] || null; }
  setAttribute(k, v) { this.attributes[k] = String(v); }
  getAttribute(k) { return this.attributes[k]; }
  addEventListener(ev, fn) {
    (this.listeners[ev] ||= []).push(fn);
  }
  dispatch(ev, extra = {}) {
    const event = Object.assign({
      target: this,
      preventDefault() {},
    }, extra);
    for (const fn of (this.listeners[ev] || [])) fn(event);
  }
  focus() { document.activeElement = this; }
  contains(node) {
    if (node === this) return true;
    return this.children.some((c) => c instanceof FakeElement && c.contains(node));
  }
  append(...items) {
    for (const item of items) {
      if (item instanceof FakeElement) {
        item.parentNode = this;
        this.children.push(item);
      } else {
        this.children.push(String(item));
      }
    }
  }
  prepend(...items) {
    for (let i = items.length - 1; i >= 0; i--) {
      const item = items[i];
      if (item instanceof FakeElement) {
        item.parentNode = this;
        this.children.unshift(item);
      } else {
        this.children.unshift(String(item));
      }
    }
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  querySelectorAll(sel) {
    const out = [];
    const wantTag = sel.toUpperCase();
    const walk = (node) => {
      for (const c of node.children) {
        if (!(c instanceof FakeElement)) continue;
        if (c.tagName === wantTag ||
            (sel.startsWith('#') && c.id === sel.slice(1)) ||
            (sel === 'input[name="level"]' && c.tagName === 'INPUT' && c.name === 'level') ||
            (sel === 'input[name="memory-level"]' && c.tagName === 'INPUT' && c.name === 'memory-level')) {
          out.push(c);
        }
        walk(c);
      }
    };
    walk(this);
    return out;
  }
}

Object.defineProperty(FakeElement.prototype, 'innerHTML', {
  set() { throw new Error('innerHTML is forbidden in Protection UI'); },
  get() { return ''; },
});
Object.defineProperty(FakeElement.prototype, 'outerHTML', {
  set() { throw new Error('outerHTML is forbidden in Protection UI'); },
  get() { return ''; },
});
FakeElement.prototype.insertAdjacentHTML = function() {
  throw new Error('insertAdjacentHTML is forbidden in Protection UI');
};

const root = new FakeElement('div');
function seedId(id, tag = 'div') {
  const n = new FakeElement(tag);
  n.id = id;
  root.append(n);
  return n;
}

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
  'reading-comfort-title', 'reading-comfort-box', 'status',
]) {
  seedId(id);
}

const document = {
  activeElement: null,
  getElementById(id) { return byId.get(id) || null; },
  createElement(tag) { return new FakeElement(tag); },
  querySelector(sel) { return root.querySelector(sel); },
  querySelectorAll(sel) { return root.querySelectorAll(sel); },
};

const chrome = {
  send(msg, args) { sent.push([msg, args || []]); },
};

const window = {};
const fn = new Function(
  'window', 'document', 'chrome', 'setInterval', 'clearInterval',
  payload.script
);
fn(window, document, chrome, () => 1, () => {});

function assert(cond, msg) {
  if (!cond) throw new Error('ASSERT FAILED: ' + msg);
}

const presetCatalog = [
  {
    id: 'standard',
    label: 'Standard',
    description: 'Default zoom, font size, motion, and page styling.',
  },
  {
    id: 'large_print',
    label: 'Large Print',
    description: '125% zoom, 16px minimum text size, always-visible focus rings, and underlined links.',
  },
  {
    id: 'calm_motion',
    label: 'Calm Motion',
    description: 'Reduces page animations and keeps keyboard focus rings clearly visible.',
  },
  {
    id: 'high_contrast_focus',
    label: 'High-Contrast Focus',
    description: '125% zoom, high-visibility focus rings, underlined links, and reduced motion.',
  },
];

function fullState(readingComfort) {
  return {
    scam: 'ready',
    scamProblem: '',
    ads: 'ready',
    adsProblem: '',
    offSites: [],
    webStore: 'on',
    connections: [],
    userLists: [],
    apps: [],
    ai: { on: false, label: 'Off', host: '', canTurnOff: false },
    passwords: { show: false, stopped: false, canChange: false },
    folder: {
      available: true, dir: '', on: false, waiting: false, loading: false,
      savedAt: 0, error: '', message: '', changes: [],
    },
    folderSync: {
      available: true, enabled: false, autoSync: true, dir: '', unlocked: false,
      syncing: false, state: 'disabled', statusLabel: 'Off', message: '',
      deviceId: '', lastSyncTimeMs: 0, syncCount: 0, bookmarksCount: 0,
      localBookmarksCount: 0, settingsCount: 0, rulesCount: 0,
      totalConflictsResolved: 0, totalTombstonesApplied: 0,
      wipeGuardTriggered: false, recoveredFromBackup: false,
    },
    stopTakeovers: true,
    warnScamTricks: true,
    noBypass: false,
    hideSponsored: true,
    listDays: 0,
    listUpdates: true,
    listUpdatesAvailable: true,
    httpsFirst: true,
    httpsBalanced: true,
    webrtc: 'default_public_interface_only',
    stripParams: true,
    skipRedirects: true,
    fingerprint: true,
    hideCookies: true,
    update: 'ready',
    updateAuto: true,
    version: '1.0.0',
    level: 0,
    customRules: '',
    memory: { available: true, on: true, level: 1, managed: false },
    neverSleep: [],
    readingComfort,
  };
}

// 1. Standard initial state renders presets, controls, and preserves legacy rows.
window.loadProtection(fullState({
  preset: 'standard',
  presetLabel: 'Standard',
  presetDescription: 'Default zoom, font size, motion, and page styling.',
  defaultZoomPct: 100,
  minFontSizePx: 0,
  alwaysShowFocusRing: false,
  forceReducedMotion: false,
  highLegibilityFont: false,
  underlineAllLinks: false,
  minZoomPct: 50,
  maxZoomPct: 300,
  minFontSizePxMin: 0,
  minFontSizePxMax: 24,
  hasActiveStylesheet: false,
  presets: presetCatalog,
}));

assert(!!document.getElementById('folder-copy'), 'legacy folder-copy preserved');
assert(!!document.getElementById('folder-sync'), 'encrypted folder-sync preserved');
assert(!!document.getElementById('reading-comfort-card'), 'reading comfort card rendered');
assert(document.getElementById('reading-comfort-badge').textContent === 'Standard', 'badge standard');
assert(document.getElementById('comfort-preset-standard').getAttribute('aria-pressed') === 'true', 'standard pressed');
assert(document.getElementById('comfort-preset-large_print').getAttribute('aria-pressed') === 'false', 'large_print not pressed');
assert(document.getElementById('comfort-preset-calm_motion').getAttribute('aria-pressed') === 'false', 'calm_motion not pressed');
assert(document.getElementById('comfort-preset-high_contrast_focus').getAttribute('aria-pressed') === 'false', 'high_contrast_focus not pressed');
assert(document.getElementById('reading-comfort-zoom').value === '100', 'zoom 100');
assert(document.getElementById('reading-comfort-zoom-value').textContent === '100%', 'zoom label 100%');
assert(document.getElementById('reading-comfort-min-font').value === '0', 'min font 0');
assert(document.getElementById('reading-comfort-min-font-value').textContent === 'Off (0 px)', 'min font off label');
assert(!document.getElementById('reading-comfort-focus-ring').checked, 'focus ring off');
assert(!document.getElementById('reading-comfort-reduce-motion').checked, 'reduce motion off');
assert(!document.getElementById('reading-comfort-underline-links').checked, 'underline links off');
assert(!document.getElementById('reading-comfort-legible-font').checked, 'legible font off');
assert(document.getElementById('reading-comfort-reset').disabled, 'reset disabled on standard');
assert(document.getElementById('reading-comfort-status').textContent === '', 'status empty on standard');

// 2. Clicking each ComfortPreset sends applyReadingComfortPreset with exact id.
for (const preset of presetCatalog) {
  sent.length = 0;
  document.getElementById('comfort-preset-' + preset.id).dispatch('click');
  assert(
    sent.length === 1 && sent[0][0] === 'applyReadingComfortPreset' && sent[0][1][0] === preset.id,
    'preset click sent ' + preset.id
  );
}

// 3. Large Print state update keeps DOM node identity & activeElement focus.
const largeBtn = document.getElementById('comfort-preset-large_print');
largeBtn.focus();
window.showReadingComfort({
  preset: 'large_print',
  presetLabel: 'Large Print',
  presetDescription: '125% zoom, 16px minimum text size, always-visible focus rings, and underlined links.',
  defaultZoomPct: 125,
  minFontSizePx: 16,
  alwaysShowFocusRing: true,
  forceReducedMotion: false,
  highLegibilityFont: false,
  underlineAllLinks: true,
  minZoomPct: 50,
  maxZoomPct: 300,
  minFontSizePxMin: 0,
  minFontSizePxMax: 24,
  hasActiveStylesheet: true,
  presets: presetCatalog,
});
assert(document.activeElement === largeBtn, 'focus preserved across showReadingComfort updates');
assert(document.getElementById('reading-comfort-badge').textContent === 'Large Print', 'large print badge');
assert(largeBtn.getAttribute('aria-pressed') === 'true', 'large_print pressed');
assert(document.getElementById('comfort-preset-standard').getAttribute('aria-pressed') === 'false', 'standard unpressed');
assert(document.getElementById('reading-comfort-zoom').value === '125', 'zoom 125');
assert(document.getElementById('reading-comfort-zoom-value').textContent === '125%', 'zoom 125%');
assert(document.getElementById('reading-comfort-min-font').value === '16', 'min font 16');
assert(document.getElementById('reading-comfort-min-font-value').textContent === '16 px', 'min font 16 px');
assert(document.getElementById('reading-comfort-focus-ring').checked, 'focus ring on');
assert(!document.getElementById('reading-comfort-reduce-motion').checked, 'reduce motion off');
assert(document.getElementById('reading-comfort-underline-links').checked, 'underline links on');
assert(!document.getElementById('reading-comfort-legible-font').checked, 'legible font off');
assert(!document.getElementById('reading-comfort-reset').disabled, 'reset enabled on large_print');
assert(document.getElementById('reading-comfort-status').textContent.includes('active'), 'stylesheet status shown');

// 4. Zoom & min font clamping on input/change events.
const zoomInput = document.getElementById('reading-comfort-zoom');
sent.length = 0;
zoomInput.value = '175';
zoomInput.dispatch('input');
assert(document.getElementById('reading-comfort-zoom-value').textContent === '175%', 'live zoom readout');
assert(sent.length === 0, 'input does not send until change');

zoomInput.value = '999';
zoomInput.dispatch('change');
assert(zoomInput.value === '300', 'zoom clamped to 300');
assert(sent.length === 1 && sent[0][0] === 'setReadingComfortZoom' && sent[0][1][0] === 300, 'zoom 300 sent');

sent.length = 0;
zoomInput.value = '10';
zoomInput.dispatch('change');
assert(zoomInput.value === '50', 'zoom clamped to 50');
assert(sent.length === 1 && sent[0][0] === 'setReadingComfortZoom' && sent[0][1][0] === 50, 'zoom 50 sent');

const fontInput = document.getElementById('reading-comfort-min-font');
sent.length = 0;
fontInput.value = '99';
fontInput.dispatch('change');
assert(fontInput.value === '24', 'min font clamped to 24');
assert(document.getElementById('reading-comfort-min-font-value').textContent === '24 px', 'min font 24 px');
assert(sent.length === 1 && sent[0][0] === 'setReadingComfortMinFontSize' && sent[0][1][0] === 24, 'min font 24 sent');

sent.length = 0;
fontInput.value = '-5';
fontInput.dispatch('change');
assert(fontInput.value === '0', 'min font clamped to 0');
assert(document.getElementById('reading-comfort-min-font-value').textContent === 'Off (0 px)', 'min font off');
assert(sent.length === 1 && sent[0][0] === 'setReadingComfortMinFontSize' && sent[0][1][0] === 0, 'min font 0 sent');

// 5. All 4 comfort switches send exact messages.
for (const [id, msg, nextVal] of [
  ['reading-comfort-focus-ring', 'setReadingComfortFocusRing', false],
  ['reading-comfort-reduce-motion', 'setReadingComfortReduceMotion', true],
  ['reading-comfort-underline-links', 'setReadingComfortUnderlineLinks', false],
  ['reading-comfort-legible-font', 'setReadingComfortLegibleFont', true],
]) {
  sent.length = 0;
  const sw = document.getElementById(id);
  sw.checked = nextVal;
  sw.dispatch('change');
  assert(sent.length === 1 && sent[0][0] === msg && sent[0][1][0] === nextVal, msg + ' sent');
}

// 6. Reset to standard sends resetReadingComfort.
sent.length = 0;
document.getElementById('reading-comfort-reset').dispatch('click');
assert(sent.length === 1 && sent[0][0] === 'resetReadingComfort', 'resetReadingComfort sent');

// 7. Custom preset state + XSS canary payloads rendered strictly via textContent.
const xssLabel = '<img src=x onerror=alert(1)>';
const xssDesc = '<script>alert("xss")</script> & safe';
window.showReadingComfort({
  preset: 'custom',
  presetLabel: xssLabel,
  presetDescription: xssDesc,
  defaultZoomPct: 140,
  minFontSizePx: 14,
  alwaysShowFocusRing: true,
  forceReducedMotion: true,
  highLegibilityFont: true,
  underlineAllLinks: false,
  minZoomPct: 50,
  maxZoomPct: 300,
  minFontSizePxMin: 0,
  minFontSizePxMax: 24,
  hasActiveStylesheet: true,
  presets: presetCatalog,
});
assert(document.getElementById('reading-comfort-badge').textContent === xssLabel, 'badge literal textContent');
assert(document.getElementById('reading-comfort-badge').children.length === 0, 'no injected DOM in badge');
assert(document.getElementById('reading-comfort-desc').textContent === xssDesc, 'desc literal textContent');
assert(document.getElementById('reading-comfort-desc').children.length === 0, 'no injected DOM in desc');
for (const preset of presetCatalog) {
  assert(
    document.getElementById('comfort-preset-' + preset.id).getAttribute('aria-pressed') === 'false',
    'no preset pressed in custom state'
  );
}
assert(!document.getElementById('reading-comfort-reset').disabled, 'reset enabled in custom state');

// 8. Zero em dashes anywhere in rendered DOM text.
assert(!/\u2014/.test(root.textContent), 'em dash found in rendered DOM');

console.log('OK');
"""


class ReadingComfortDomHarnessTest(unittest.TestCase):
    def setUp(self) -> None:
        self.src = read(PROTECTION_CC)
        self.page = page_checks.raw_string(self.src, "kPage")
        self.script = page_checks.raw_string(self.src, "kScript")
        self.assertIsNotNone(self.page)
        self.assertIsNotNone(self.script)

    def test_reading_comfort_region_exists_in_kpage(self) -> None:
        assert self.page is not None
        self.assertIn('id="reading-comfort-title">Reading comfort</h2>', self.page)
        self.assertIn('id="reading-comfort-box"', self.page)
        self.assertIn('aria-labelledby="reading-comfort-title"', self.page)

    @unittest.skipUnless(shutil.which("node"), "node is not on PATH")
    def test_reading_comfort_ui_passes_node_dom_state_harness(self) -> None:
        assert self.script is not None
        self.assertIsNone(page_checks.js_syntax_error(self.script))
        res = subprocess.run(
            ["node", "-e", NODE_READING_COMFORT_HARNESS],
            input=json.dumps({"script": self.script}),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(res.returncode, 0, res.stdout + "\n" + res.stderr)
        self.assertEqual(res.stdout.strip(), "OK")


if __name__ == "__main__":
    unittest.main()
