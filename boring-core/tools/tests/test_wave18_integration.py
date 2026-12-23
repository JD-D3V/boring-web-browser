#!/usr/bin/env python3
"""Wave 18 Phase 2 integration tests: Protection WebUI (i18n, Keyboard
Shortcuts, Memory Saver custom discard timeout, Reader Mode appearance),
SiteRulesHandler, native boring_unittests GN & GTest wiring, and portfolio
docs accuracy.

100% offline: never launches browser windows, never makes network calls.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave18_integration.py
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
REPO = CORE.parent
BORING = CORE / "components" / "boring"

PROTECTION_CC = BORING / "protection" / "protection_ui.cc"
PROTECTION_GN = BORING / "protection" / "BUILD.gn"
SITE_RULES_H = BORING / "protection" / "site_rules_handler.h"
SITE_RULES_CC = BORING / "protection" / "site_rules_handler.cc"
CORE_GN = BORING / "core" / "BUILD.gn"
ROOT_GN = BORING / "BUILD.gn"
UNITTESTS_CC = BORING / "unittests" / "boring_core_unittests.cc"
ARCH_MD = REPO / "docs" / "portfolio" / "ARCHITECTURE.md"
LIMITS_MD = REPO / "docs" / "portfolio" / "LIMITATIONS.md"

CHROMIUM_159_GN = Path(r"E:\ung-159-112\build\src\out\Default\gn.exe")

for p in (str(TOOLS), str(TESTS)):
    if p not in sys.path:
        sys.path.insert(0, p)

import page_checks  # noqa: E402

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

NODE_WAVE18_HARNESS = r"""
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');

const payload = JSON.parse(fs.readFileSync(0, 'utf8'));

class FakeClassList {
  constructor(el) { this.el = el; this.set = new Set(); }
  add(...names) { names.forEach(n => this.set.add(n)); this.el.className = [...this.set].join(' '); }
  remove(...names) { names.forEach(n => this.set.delete(n)); this.el.className = [...this.set].join(' '); }
  contains(n) { return this.set.has(n); }
}

class FakeElement {
  constructor(tag, id) {
    this.tagName = String(tag || 'div').toUpperCase();
    this._id = '';
    this.children = [];
    this.parentNode = null;
    this.attrs = {};
    this.dataset = {};
    this.listeners = {};
    this.value = '';
    this.checked = false;
    this.disabled = false;
    this.hidden = false;
    this.textContent = '';
    this.className = '';
    this.classList = new FakeClassList(this);
    if (id) this.id = id;
  }
  get id() { return this._id; }
  set id(v) {
    if (this._id && FakeElement.registry.get(this._id) === this) {
      FakeElement.registry.delete(this._id);
    }
    this._id = String(v || '');
    if (this._id) FakeElement.registry.set(this._id, this);
  }
  get firstChild() { return this.children[0] || null; }
  setAttribute(k, v) {
    this.attrs[k] = String(v);
    if (k === 'id') this.id = v;
  }
  getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null; }
  append(...items) {
    for (const item of items) {
      if (typeof item === 'string') {
        const t = new FakeElement('#text');
        t.textContent = item;
        t.parentNode = this;
        this.children.push(t);
      } else if (item) {
        item.parentNode = this;
        this.children.push(item);
      }
    }
  }
  appendChild(item) { this.append(item); return item; }
  prepend(...items) {
    const wrapped = items.map(item => {
      if (typeof item === 'string') {
        const t = new FakeElement('#text');
        t.textContent = item;
        t.parentNode = this;
        return t;
      }
      item.parentNode = this;
      return item;
    });
    this.children = wrapped.concat(this.children);
  }
  addEventListener(ev, fn) {
    if (!this.listeners[ev]) this.listeners[ev] = [];
    this.listeners[ev].push(fn);
  }
  dispatch(ev, extra) {
    const fns = this.listeners[ev] || [];
    const e = Object.assign({ target: this, preventDefault() {} }, extra || {});
    for (const fn of fns) fn(e);
  }
  focus() {}
  contains(node) {
    if (node === this) return true;
    return this.children.some(c => c.contains && c.contains(node));
  }
  querySelectorAll(sel) {
    const out = [];
    const walk = (n) => {
      for (const c of n.children || []) {
        if (sel === 'p' && c.tagName === 'P') out.push(c);
        if (sel === 'input' && c.tagName === 'INPUT') out.push(c);
        if (sel === '[data-i18n]' && c.getAttribute('data-i18n')) out.push(c);
        walk(c);
      }
    };
    walk(this);
    return out;
  }
  querySelector(sel) {
    if (sel === 'strong') {
      const stack = [...this.children];
      while (stack.length) {
        const cur = stack.shift();
        if (cur.tagName === 'STRONG') return cur;
        if (cur.children) stack.push(...cur.children);
      }
      return null;
    }
    return null;
  }
}
FakeElement.registry = new Map();

function runScenario(withWave18Containers) {
  FakeElement.registry.clear();
  const root = new FakeElement('div', 'root');
  const sent = [];

  const requiredIds = [
    'scam-state', 'scam-desc', 'ads-state', 'ads-desc',
    'off-sites-state', 'off-sites-desc', 'off-sites',
    'https-state', 'https-desc', 'webrtc-state', 'webrtc-desc',
    'webstore-state', 'webstore-desc', 'lists-state', 'lists-age',
    'hide-cookies', 'regional', 'regional-lists',
    'level-standard', 'level-aggressive', 'my-filters', 'save-filters',
    'my-filters-status', 'filter-problems', 'filter-problems-list',
    'update-state', 'update-desc', 'check-update-row', 'check-update',
    'strip-params', 'skip-redirects', 'fingerprint',
    'stop-takeovers', 'warn-scam-tricks', 'no-bypass',
    'confirm-off', 'keep-on', 'turn-off', 'hide-ads',
    'connections-own', 'user-list-rows', 'user-list-address',
    'add-user-list', 'user-list-status', 'connections-apps',
    'connections-hosts',
    'memory-saver', 'memory-saver-desc', 'memory-level',
    'memory-moderate', 'memory-balanced', 'memory-maximum',
    'never-sleep-state', 'never-sleep', 'status',
  ];
  for (const id of requiredIds) {
    const el = new FakeElement('div', id);
    root.append(el);
  }

  // Test i18n data-i18n node + switch selector targets.
  const heading = new FakeElement('h1', 'page-heading');
  heading.setAttribute('data-i18n', 'protection.title');
  heading.textContent = 'Protection';
  root.append(heading);

  const switchStrong = {
    'label[for="stop-takeovers"] strong': new FakeElement('strong'),
    'label[for="no-bypass"] strong': new FakeElement('strong'),
    'label[for="hide-ads"] strong': new FakeElement('strong'),
  };

  if (withWave18Containers) {
    root.append(new FakeElement('div', 'memory-timeout-box'));
    root.append(new FakeElement('div', 'reader-appearance-box'));
    root.append(new FakeElement('div', 'shortcuts-box'));
  }

  const sandbox = {
    window: {
      BORING_I18N: {
        'protection.title': 'Schutz',
        'protection.stop_takeovers': 'Bildschirmübernahmen stoppen',
        'protection.no_bypass': 'Kein Umgehen von Betrugswarnungen',
        'protection.hide_sponsored': 'Gesponserte Ergebnisse ausblenden',
        'protection.shortcuts_reset': 'Auf Standard zurücksetzen',
        'protection.shortcuts_save': 'Speichern',
      },
    },
    document: {
      activeElement: null,
      getElementById(id) { return FakeElement.registry.get(id) || null; },
      createElement(tag) { return new FakeElement(tag); },
      querySelectorAll(sel) {
        if (sel === '[data-i18n]') return root.querySelectorAll('[data-i18n]');
        return [];
      },
      querySelector(sel) {
        return switchStrong[sel] || null;
      },
    },
    chrome: {
      send(name, args) { sent.push(JSON.parse(JSON.stringify([name, args || []]))); },
    },
    setInterval() { return 1; },
    clearInterval() {},
  };
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(payload.script, sandbox);

  assert.strictEqual(heading.textContent, 'Schutz');
  assert.strictEqual(
    switchStrong['label[for="stop-takeovers"] strong'].textContent,
    'Bildschirmübernahmen stoppen'
  );
  assert.strictEqual(
    switchStrong['label[for="no-bypass"] strong'].textContent,
    'Kein Umgehen von Betrugswarnungen'
  );
  assert.strictEqual(
    switchStrong['label[for="hide-ads"] strong'].textContent,
    'Gesponserte Ergebnisse ausblenden'
  );

  // Full loadProtection call works both with and without Wave 18 containers.
  sandbox.window.loadProtection({
    scam: 'ready',
    ads: 'ready',
    offSites: [],
    webStore: 'on',
    listDays: 0,
    listUpdates: true,
    listUpdatesAvailable: true,
    httpsFirst: true,
    httpsBalanced: true,
    webrtc: 'default_public_interface_only',
    connections: [],
    userLists: [],
    apps: [],
    ai: { on: false, label: 'Off', host: '', canTurnOff: false },
    passwords: { show: false, stopped: false, canChange: false },
    folder: { available: false },
    hideCookies: true,
    fingerprint: true,
    stripParams: true,
    skipRedirects: true,
    update: 'ready',
    updateAuto: true,
    version: '159.0.8154.112.1',
    level: 0,
    customRules: '',
    memory: {
      available: true,
      on: true,
      level: 1,
      managed: false,
      discardTimeoutMinutes: 120,
      discardTimeoutManaged: false,
      minDiscardMinutes: 5,
      maxDiscardMinutes: 720,
      isOffTheRecord: false,
    },
    neverSleep: [],
    stopTakeovers: true,
    warnScamTricks: true,
    noBypass: false,
    hideSponsored: true,
  });

  if (!withWave18Containers) {
    return;
  }

  // 1. Memory Saver custom discard timeout controls.
  assert.strictEqual(FakeElement.registry.get('memory-timeout-value').textContent, '120 min');
  assert.strictEqual(FakeElement.registry.get('memory-timeout-preset-120').getAttribute('aria-pressed'), 'true');
  FakeElement.registry.get('memory-timeout-preset-30').dispatch('click');
  assert.deepStrictEqual(sent[sent.length - 1], ['setMemorySaverDiscardMinutes', [30]]);

  const timeoutIn = FakeElement.registry.get('memory-timeout-input');
  timeoutIn.value = '999';
  FakeElement.registry.get('memory-timeout-apply').dispatch('click');
  assert.deepStrictEqual(sent[sent.length - 1], ['setMemorySaverDiscardMinutes', [720]]);

  timeoutIn.value = '1';
  FakeElement.registry.get('memory-timeout-apply').dispatch('click');
  assert.deepStrictEqual(sent[sent.length - 1], ['setMemorySaverDiscardMinutes', [5]]);

  // Managed & OTR disable timeout controls cleanly.
  sandbox.window.loadProtection({
    scam: 'ready', ads: 'ready', offSites: [], webStore: 'on', listDays: 0,
    listUpdates: true, listUpdatesAvailable: true, httpsFirst: true,
    httpsBalanced: true, webrtc: 'default_public_interface_only',
    connections: [], userLists: [], apps: [],
    ai: { on: false, label: 'Off', host: '', canTurnOff: false },
    passwords: { show: false, stopped: false, canChange: false },
    folder: { available: false }, hideCookies: true, fingerprint: true,
    stripParams: true, skipRedirects: true, update: 'ready', updateAuto: true,
    version: '159.0.8154.112.1', level: 0, customRules: '',
    memory: {
      available: true, on: true, level: 1, managed: false,
      discardTimeoutMinutes: 60, discardTimeoutManaged: true,
      minDiscardMinutes: 5, maxDiscardMinutes: 720, isOffTheRecord: false,
    },
    neverSleep: [], stopTakeovers: true, warnScamTricks: true,
    noBypass: false, hideSponsored: true,
  });
  assert.strictEqual(FakeElement.registry.get('memory-timeout-input').disabled, true);
  assert.strictEqual(FakeElement.registry.get('memory-timeout-apply').disabled, true);
  assert.strictEqual(FakeElement.registry.get('memory-timeout-preset-30').disabled, true);

  // 2. Reader Mode appearance card.
  sandbox.window.showReaderAppearance({
    fontFamily: 'serif',
    theme: 'sepia',
    themeLabel: 'Sepia',
    fontSizePx: 20,
    lineHeight: 1.7,
    columnWidthPx: 720,
    ttsRate: 1.2,
    isOffTheRecord: false,
    newerSchemaVersion: false,
    canChange: true,
    isDefault: false,
  });
  assert.strictEqual(FakeElement.registry.get('reader-font-size-value').textContent, '20 px');
  const themeSel = FakeElement.registry.get('reader-theme');
  themeSel.value = 'dark';
  themeSel.dispatch('change');
  assert.deepStrictEqual(sent[sent.length - 1], ['saveReaderAppearance', [{ theme: 'dark' }]]);

  FakeElement.registry.get('reader-appearance-reset').dispatch('click');
  assert.deepStrictEqual(sent[sent.length - 1], ['resetReaderAppearance', []]);

  // OTR disables Reader appearance controls cleanly.
  sandbox.window.showReaderAppearance({
    fontFamily: 'serif', theme: 'auto', themeLabel: 'Auto',
    fontSizePx: 19, lineHeight: 1.65, columnWidthPx: 680, ttsRate: 1.0,
    isOffTheRecord: true, newerSchemaVersion: false, canChange: false,
    isDefault: true,
  });
  assert.strictEqual(FakeElement.registry.get('reader-theme').disabled, true);
  assert.strictEqual(FakeElement.registry.get('reader-appearance-reset').disabled, true);

  // 3. Keyboard shortcuts card.
  sandbox.window.showShortcuts({
    schema_version: 1,
    is_off_the_record: false,
    actions: [
      {
        action_id: 'boring.command_palette',
        command_id: 40323,
        label: 'Command Palette',
        category: 'Navigation',
        default_chord: 'Ctrl+Shift+P',
        current_chord: 'Alt+Shift+K',
        customized: true,
      },
    ],
  });
  assert.strictEqual(FakeElement.registry.get('shortcuts-count-badge').textContent, '1 custom');
  const scInput = FakeElement.registry.get('shortcut-input-boring.command_palette');
  assert.strictEqual(scInput.value, 'Alt+Shift+K');
  scInput.value = 'Ctrl+Alt+P';
  FakeElement.registry.get('shortcut-save-boring.command_palette').dispatch('click');
  assert.deepStrictEqual(sent[sent.length - 1], ['saveShortcut', ['boring.command_palette', 'Ctrl+Alt+P']]);

  sandbox.window.showShortcutSaveResult({
    ok: false,
    status: 'validation_error',
    error: 'Ctrl+Alt is forbidden on Windows due to AltGr conflicts.',
    state: {
      schema_version: 1,
      is_off_the_record: false,
      actions: [
        {
          action_id: 'boring.command_palette',
          command_id: 40323,
          label: 'Command Palette',
          category: 'Navigation',
          default_chord: 'Ctrl+Shift+P',
          current_chord: 'Alt+Shift+K',
          customized: true,
        },
      ],
    },
  });
  assert.ok(FakeElement.registry.get('shortcuts-status').className.includes('warn'));
  assert.ok(FakeElement.registry.get('shortcuts-status').textContent.includes('Ctrl+Alt'));

  FakeElement.registry.get('shortcut-clear-boring.command_palette').dispatch('click');
  assert.deepStrictEqual(sent[sent.length - 1], ['saveShortcut', ['boring.command_palette', '']]);

  FakeElement.registry.get('shortcuts-reset').dispatch('click');
  assert.deepStrictEqual(sent[sent.length - 1], ['resetShortcuts', []]);

  // OTR read-only shortcuts.
  sandbox.window.showShortcuts({
    schema_version: 1,
    is_off_the_record: true,
    actions: [
      {
        action_id: 'boring.command_palette',
        command_id: 40323,
        label: 'Command Palette',
        category: 'Navigation',
        default_chord: 'Ctrl+Shift+P',
        current_chord: 'Ctrl+Shift+P',
        customized: false,
      },
    ],
  });
  assert.strictEqual(FakeElement.registry.get('shortcuts-count-badge').textContent, 'Read-only');
  assert.strictEqual(FakeElement.registry.get('shortcut-input-boring.command_palette').disabled, true);
  assert.strictEqual(FakeElement.registry.get('shortcuts-reset').disabled, true);
}

runScenario(false);
runScenario(true);
console.log('OK');
"""


class Wave18IntegrationTest(unittest.TestCase):
    def test_protection_ui_and_site_rules_handler_wiring(self) -> None:
        prot_cc = PROTECTION_CC.read_text(encoding="utf-8")
        sr_h = SITE_RULES_H.read_text(encoding="utf-8")
        sr_cc = SITE_RULES_CC.read_text(encoding="utf-8")

        for needle in (
            '#include "chrome/browser/browser_process.h"',
            '#include "components/boring/i18n/i18n.h"',
            'path == "i18n.js"',
            'i18n::SerializeWebUiStringsJson(locale, "protection.")',
            "i18n::LocalizeHtmlLang(kPage, locale)",
            '"setMemorySaverDiscardMinutes"',
            '"getShortcuts"',
            '"saveShortcut"',
            '"resetShortcuts"',
            '"getReaderAppearance"',
            '"saveReaderAppearance"',
            '"resetReaderAppearance"',
            "SetMemorySaverDiscardMinutes(",
            "discardTimeoutMinutes",
            "discardTimeoutManaged",
            "LoadShortcutsSummaryOnWorker",
            "SaveShortcutOverrideOnWorker",
            "ResetShortcutsOnWorker",
            "LoadReaderAppearanceOnWorker",
            "SaveReaderAppearanceOnWorker",
        ):
            self.assertIn(needle, prot_cc, needle)

        for needle in (
            "kBoringReaderPrefsFileName",
            "LoadShortcutsSummaryOnWorker",
            "SaveShortcutOverrideOnWorker",
            "ResetShortcutsOnWorker",
            "LoadReaderAppearanceOnWorker",
            "SaveReaderAppearanceOnWorker",
            "HandleGetShortcuts",
            "HandleSaveShortcut",
            "HandleResetShortcuts",
            "HandleGetReaderAppearance",
            "HandleSaveReaderAppearance",
            "HandleResetReaderAppearance",
        ):
            self.assertIn(needle, sr_h, needle)

        for needle in (
            '"getShortcuts"',
            '"saveShortcut"',
            '"resetShortcuts"',
            '"getReaderAppearance"',
            '"saveReaderAppearance"',
            '"resetReaderAppearance"',
            "BuildBoringShortcutSummaryJson",
            "SaveBoringShortcutOverrides",
            "ResetBoringShortcutOverrides",
            "can_safely_overwrite()",
            "base::ImportantFileWriter::WriteFileAtomically",
            "read_only_otr",
        ):
            self.assertIn(needle, sr_cc, needle)

        # Preserve strict logging and network boundaries in site_rules_handler.cc.
        for bad in ("LOG(", "DLOG(", "VLOG(", "DVLOG(", '#include "net/'):
            self.assertNotIn(bad, sr_cc, bad)

    def test_gn_targets_and_native_gtests_wired_cleanly(self) -> None:
        prot_gn = PROTECTION_GN.read_text(encoding="utf-8")
        core_gn = CORE_GN.read_text(encoding="utf-8")
        root_gn = ROOT_GN.read_text(encoding="utf-8")
        ut_cc = UNITTESTS_CC.read_text(encoding="utf-8")

        for dep in (
            '"//components/boring/i18n"',
            '"//components/boring/reader:reader_prefs"',
            '"//components/boring/shortcuts"',
        ):
            self.assertIn(dep, prot_gn, dep)

        for dep in (
            '"//components/boring/i18n"',
            '"//components/boring/shortcuts"',
        ):
            self.assertIn(dep, core_gn, dep)

        for dep in (
            '"//components/boring/i18n"',
            '"//components/boring/shortcuts:shortcuts_core"',
            '"//components/boring/command_palette:command_palette_core"',
        ):
            self.assertIn(dep, root_gn, dep)

        for test_name in (
            "TEST(BoringI18nTest, LocaleResolutionFormattingAndWebUiEscaping)",
            "TEST(BoringShortcutsTest, WindowsSafetyValidationAndStoreRoundTrip)",
            "TEST(BoringCommandPaletteTest, TabCleanupPlannerDedupSleepAndMute)",
        ):
            self.assertIn(test_name, ut_cc, test_name)

        if CHROMIUM_159_GN.is_file():
            for gn_file in (PROTECTION_GN, CORE_GN, ROOT_GN):
                r = subprocess.run(
                    [str(CHROMIUM_159_GN), "format", "--dry-run", str(gn_file)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=30,
                )
                self.assertEqual(r.returncode, 0, f"gn format drift in {gn_file}")

    @unittest.skipUnless(shutil.which("node"), "node is not on PATH")
    def test_protection_ui_script_wave18_interactive_node_harness(self) -> None:
        src = PROTECTION_CC.read_text(encoding="utf-8")
        js = page_checks.raw_string(src, "kScript")
        self.assertIsNotNone(js)
        assert js is not None
        self.assertIsNone(page_checks.js_syntax_error(js))
        res = subprocess.run(
            ["node", "-e", NODE_WAVE18_HARNESS],
            input=json.dumps({"script": js}),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(res.returncode, 0, res.stdout + "\n" + res.stderr)
        self.assertEqual(res.stdout.strip(), "OK")

    def test_docs_cover_wave16_and_wave18_with_strict_hygiene(self) -> None:
        arch = ARCH_MD.read_text(encoding="utf-8")
        limits = LIMITS_MD.read_text(encoding="utf-8")

        for needle in (
            "gpu_diagnostics",
            "run_microbench.py",
            "components/boring/i18n",
            "components/boring/shortcuts",
            "tab_cleanup_planner",
            "kMemorySaverModeTimeBeforeDiscardInMinutes",
            "Boring Reader Prefs",
            "pt-BR",
        ):
            self.assertIn(needle, arch, f"ARCHITECTURE.md missing {needle}")

        for needle in (
            "gpu_diagnostics",
            "run_microbench.py",
            "components/boring/i18n",
            "components/boring/shortcuts",
            "tab_cleanup_planner",
            "Boring Reader Prefs",
        ):
            self.assertIn(needle, limits, f"LIMITATIONS.md missing {needle}")

        for path in (
            PROTECTION_CC,
            PROTECTION_GN,
            SITE_RULES_H,
            SITE_RULES_CC,
            CORE_GN,
            ROOT_GN,
            UNITTESTS_CC,
            ARCH_MD,
            LIMITS_MD,
            Path(__file__).resolve(),
        ):
            raw = path.read_bytes()
            self.assertGreater(len(raw), 0, str(path))
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"BOM in {path}")
            text = raw.decode("utf-8")
            self.assertIsNone(EM_DASH_RE.search(text), f"em dash in {path}")
            self.assertIsNone(
                FORBIDDEN_WORD_RE.search(text), f"forbidden word in {path}"
            )


if __name__ == "__main__":
    unittest.main()
