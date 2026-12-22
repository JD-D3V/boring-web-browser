#!/usr/bin/env python3
"""Offline tests for Wave 5 Encrypted BYO-Folder Sync UI, prefs, and BUILD.gn wiring.

Verifies without launching a browser:
  1. Encrypted BYO-folder sync pref declarations, defaults, non-syncable flags,
     and strict prohibition on storing plaintext passphrases in prefs.
  2. Passphrase hygiene (OPENSSL_cleanse scrubbing, zero passphrase in status
     dicts/prefs/logs, immediate JS input clearing) and explicit wipe-override
     gating in both ProtectionMessageHandler and SiteRulesHandler.
  3. Zero automatic network calls, zero em dashes, zero legacy "senior" text,
     and clean check_connections.py validation.
  4. BUILD.gn wiring making Wave 4 modules (translate, drm_handoff, workspaces)
     reachable via //components/boring/core:wave4_modules without cycles or
     Chromium patches, plus Chromium 159 header signature verification.
  5. Live Node.js execution of the real protection_ui.cc kScript verifying DOM
     escaping (XSS payloads rendered strictly via textContent), legacy Folder
     Copy preservation, and all encrypted sync UI state transitions & actions.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_sync_ui.py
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
BORING = CORE / "components" / "boring"

PREFS_H = BORING / "core" / "boring_prefs.h"
PREFS_CC = BORING / "core" / "boring_prefs.cc"
CAPABILITIES_H = BORING / "core" / "boring_capabilities.h"
CORE_GN = BORING / "core" / "BUILD.gn"

PROTECTION_H = BORING / "protection" / "protection_ui.h"
PROTECTION_CC = BORING / "protection" / "protection_ui.cc"
SITE_RULES_H = BORING / "protection" / "site_rules_handler.h"
SITE_RULES_CC = BORING / "protection" / "site_rules_handler.cc"
PROTECTION_GN = BORING / "protection" / "BUILD.gn"
FOLDER_SETTINGS_CC = BORING / "folder_copy" / "folder_copy_settings.cc"
FOLDER_SYNC_SERVICE_H = BORING / "folder_copy" / "folder_sync_service.h"
FOLDER_SYNC_SERVICE_CC = BORING / "folder_copy" / "folder_sync_service.cc"

CHROMIUM_SRC = Path(r"E:\ung-159-112\build\src")

if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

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


class SyncPrefsContractTest(unittest.TestCase):
    def test_encrypted_sync_prefs_declared_with_non_secret_names(self) -> None:
        h = read(PREFS_H)
        expected = {
            "kBoringFolderSyncEnabled": "boring.folder_sync.enabled",
            "kBoringFolderSyncDir": "boring.folder_sync.dir",
            "kBoringFolderSyncAutoSync": "boring.folder_sync.auto_sync",
            "kBoringFolderSyncDeviceId": "boring.folder_sync.device_id",
            "kBoringFolderSyncLastState": "boring.folder_sync.last_state",
            "kBoringFolderSyncLastStatus": "boring.folder_sync.last_status",
            "kBoringFolderSyncLastSyncTimeMs": "boring.folder_sync.last_sync_time_ms",
        }
        for const_name, pref_key in expected.items():
            self.assertRegex(
                h,
                rf'inline constexpr char {const_name}\[\]\s*=\s*"{re.escape(pref_key)}";',
                const_name,
            )

        # No pref under boring.folder_sync.* may ever name a secret or passphrase.
        sync_pref_keys = re.findall(r'"(boring\.folder_sync\.[^"]+)"', h)
        self.assertEqual(set(sync_pref_keys), set(expected.values()))
        for key in sync_pref_keys:
            low = key.lower()
            for forbidden in ("passphrase", "password", "secret", "key", "token"):
                self.assertNotIn(forbidden, low, f"forbidden secret pref {key!r}")

    def test_encrypted_sync_prefs_registered_as_non_syncable_with_safe_defaults(
        self,
    ) -> None:
        body = cpp_function_body(read(PREFS_CC), "void RegisterProfilePrefs(")
        registrations = (
            "registry->RegisterBooleanPref(prefs::kBoringFolderSyncEnabled, false);",
            "registry->RegisterFilePathPref(prefs::kBoringFolderSyncDir, base::FilePath());",
            "registry->RegisterBooleanPref(prefs::kBoringFolderSyncAutoSync, true);",
            "registry->RegisterStringPref(prefs::kBoringFolderSyncDeviceId, std::string());",
            'registry->RegisterStringPref(prefs::kBoringFolderSyncLastState, "disabled");',
            "registry->RegisterStringPref(prefs::kBoringFolderSyncLastStatus,",
            "registry->RegisterInt64Pref(prefs::kBoringFolderSyncLastSyncTimeMs, 0);",
        )
        for needle in registrations:
            self.assertIn(needle, body, needle)
        # Never register any folder_sync pref with Chromium SYNCABLE_PREF flags.
        self.assertNotIn("SYNCABLE_PREF", body)

    def test_capability_flag_is_declared(self) -> None:
        h = read(CAPABILITIES_H)
        self.assertIn("inline constexpr bool kEncryptedFolderSyncAvailable = true;", h)

    def test_local_sync_prefs_never_exported_in_folder_copy_settings(self) -> None:
        settings_cc = read(FOLDER_SETTINGS_CC)
        self.assertNotIn("kBoringFolderSync", settings_cc)
        self.assertNotIn("boring.folder_sync.", settings_cc)


class PassphraseHygieneAndSecurityTest(unittest.TestCase):
    def test_secret_buffer_cleansing_uses_openssl_cleanse(self) -> None:
        cc = read(SITE_RULES_CC)
        body = cpp_function_body(cc, "void CleanseSecretBuffer(")
        self.assertIn("OPENSSL_cleanse(", body)
        self.assertIn("secret->clear()", body)
        self.assertIn("secret->shrink_to_fit()", body)

    def test_handlers_scrub_passphrase_and_never_store_in_prefs(self) -> None:
        for path, funcs in (
            (
                PROTECTION_CC,
                (
                    "void HandleUnlockFolderSync(",
                    "void HandleRotateFolderSyncPassphrase(",
                ),
            ),
            (
                SITE_RULES_CC,
                (
                    "void SiteRulesHandler::HandleFolderSyncUnlock(",
                    "void SiteRulesHandler::HandleFolderSyncRotatePassphrase(",
                ),
            ),
        ):
            src = read(path)
            for sig in funcs:
                body = cpp_function_body(src, sig)
                self.assertIn("kMaxPassphraseBytes", body, f"{path.name}: {sig}")
                self.assertGreaterEqual(
                    body.count("CleanseSecretBuffer(&secret)"),
                    2,
                    f"{path.name}: {sig} must cleanse secret on error and success paths",
                )
                self.assertNotIn("SetString(", body, f"{path.name}: {sig}")
                self.assertNotIn("LOG(", body, f"{path.name}: {sig}")

    def test_status_dict_and_metadata_mirror_never_expose_passphrase(self) -> None:
        cc = read(SITE_RULES_CC)
        status_body = cpp_function_body(
            cc, "base::DictValue BuildFolderSyncStatusDict("
        )
        mirror_body = cpp_function_body(cc, "void MirrorFolderSyncMetadataToPrefs(")
        for name, body in (
            ("BuildFolderSyncStatusDict", status_body),
            ("MirrorFolderSyncMetadataToPrefs", mirror_body),
        ):
            self.assertNotIn("passphrase", body.lower(), name)
            self.assertNotIn("password", body.lower(), name)
            self.assertNotIn("secret", body.lower(), name)

        # Verify expected non-secret keys are present in BuildFolderSyncStatusDict.
        for key in (
            '"available"',
            '"autoSync"',
            '"statusLabel"',
            '"deviceId"',
            '"bookmarksCount"',
            '"localBookmarksCount"',
            '"settingsCount"',
            '"rulesCount"',
            '"totalConflictsResolved"',
            '"totalTombstonesApplied"',
            '"backupRecoveryCount"',
        ):
            self.assertIn(key, status_body, key)

    def test_wipe_override_requires_explicit_confirmation_and_active_guard(
        self,
    ) -> None:
        for path, sig in (
            (PROTECTION_CC, "void HandleConfirmFolderSyncWipeOverride("),
            (
                SITE_RULES_CC,
                "void SiteRulesHandler::HandleFolderSyncConfirmWipeOverride(",
            ),
        ):
            src = read(path)
            body = cpp_function_body(src, sig)
            self.assertIn("wipe_guard_triggered", body, path.name)
            self.assertIn("SyncState::kBlockedAccidentalWipe", body, path.name)
            self.assertIn("IsUnlocked()", body, path.name)
            self.assertIn("GetBool()", body, path.name)
            self.assertIn("/*force_allow_wipe=*/true", body, path.name)
            # Only the explicit override handler may pass force_allow_wipe=true.
            self.assertEqual(
                src.count("/*force_allow_wipe=*/true"),
                1,
                f"{path.name} must only force wipe inside explicit override handler",
            )

    def test_private_windows_cannot_start_folder_sync(self) -> None:
        cc = read(SITE_RULES_CC)
        ensure_body = cpp_function_body(
            cc, "folder_copy::FolderSyncService* EnsureFolderSyncService("
        )
        self.assertIn("context->IsOffTheRecord()", ensure_body)
        self.assertIn("profile->IsOffTheRecord()", ensure_body)
        self.assertIn("kEncryptedFolderSyncAvailable", ensure_body)

        status_body = cpp_function_body(
            cc, "base::DictValue BuildFolderSyncStatusDict("
        )
        self.assertIn("context->IsOffTheRecord()", status_body)
        self.assertIn("Not available in a private window.", status_body)

    def test_site_rules_handler_validates_all_callback_ids_and_registers_all_actions(
        self,
    ) -> None:
        cc = read(SITE_RULES_CC)
        for msg in (
            '"boringGetSiteRules"',
            '"boringSetSiteRule"',
            '"boringFolderSyncGetStatus"',
            '"boringFolderSyncPickFolder"',
            '"boringFolderSyncUnlock"',
            '"boringFolderSyncSyncNow"',
            '"boringFolderSyncRotatePassphrase"',
            '"boringFolderSyncConfirmWipeOverride"',
            '"boringFolderSyncLock"',
            '"boringFolderSyncDisable"',
            '"boringFolderSyncSetAutoSync"',
        ):
            self.assertIn(msg, cc, msg)

        for sig in (
            "void SiteRulesHandler::HandleGet(",
            "void SiteRulesHandler::HandleFolderSyncGetStatus(",
            "void SiteRulesHandler::HandleFolderSyncPickFolder(",
            "void SiteRulesHandler::HandleFolderSyncUnlock(",
            "void SiteRulesHandler::HandleFolderSyncSyncNow(",
            "void SiteRulesHandler::HandleFolderSyncRotatePassphrase(",
            "void SiteRulesHandler::HandleFolderSyncConfirmWipeOverride(",
            "void SiteRulesHandler::HandleFolderSyncLock(",
            "void SiteRulesHandler::HandleFolderSyncDisable(",
            "void SiteRulesHandler::HandleFolderSyncSetAutoSync(",
        ):
            body = cpp_function_body(cc, sig)
            self.assertIn("!args[0].is_string()", body, sig)

        disallowed = cpp_function_body(
            cc, "void SiteRulesHandler::OnJavascriptDisallowed("
        )
        self.assertIn("sync_subscription_ = {};", disallowed)
        self.assertIn("sync_folder_picker_.reset();", disallowed)
        self.assertIn("weak_factory_.InvalidateWeakPtrs();", disallowed)

    def test_folder_pick_updates_service_before_prefs_to_avoid_reentrant_setdir(
        self,
    ) -> None:
        for path, sig in (
            (PROTECTION_CC, "void OnSyncFolderChosen("),
            (SITE_RULES_CC, "void SiteRulesHandler::OnSyncFolderPicked("),
        ):
            body = cpp_function_body(read(path), sig)
            self.assertLess(
                body.index("sync->SetSyncDir(dir);"),
                body.index("prefs->SetFilePath(prefs::kBoringFolderSyncDir, dir);"),
                f"{path.name}: {sig} must call SetSyncDir before writing prefs",
            )

    def test_no_console_or_cpp_logging_in_sync_code(self) -> None:
        site_cc = read(SITE_RULES_CC)
        for bad in (
            "LOG(",
            "DLOG(",
            "VLOG(",
            "DVLOG(",
            "PLOG(",
            "std::cout",
            "std::cerr",
        ):
            self.assertNotIn(bad, site_cc, bad)
        js = page_checks.raw_string(read(PROTECTION_CC), "kScript")
        self.assertIsNotNone(js)
        assert js is not None
        for bad in (
            "console.log",
            "console.debug",
            "console.info",
            "console.warn",
            "console.error",
        ):
            self.assertNotIn(bad, js, bad)
        for storage in (
            "localStorage",
            "sessionStorage",
            "document.cookie",
            "indexedDB",
        ):
            self.assertNotIn(storage, js, storage)


class ZeroAutomaticNetworkAndEmDashTest(unittest.TestCase):
    OWNED_SOURCES = (
        PREFS_H,
        PREFS_CC,
        CAPABILITIES_H,
        CORE_GN,
        PROTECTION_H,
        PROTECTION_CC,
        SITE_RULES_H,
        SITE_RULES_CC,
        PROTECTION_GN,
    )

    def test_zero_network_calls_in_sync_handler_and_ui_script(self) -> None:
        site_combined = read(SITE_RULES_H) + "\n" + read(SITE_RULES_CC)
        for bad in (
            '#include "net/',
            '#include "services/network/',
            "URLLoader",
            "SimpleURLLoader",
            "winhttp",
            "wininet",
            "winsock",
            "HttpRequest",
            "dns-query",
        ):
            self.assertNotIn(bad, site_combined, bad)

        js = page_checks.raw_string(read(PROTECTION_CC), "kScript")
        assert js is not None
        for bad in ("fetch(", "XMLHttpRequest", "WebSocket", "sendBeacon"):
            self.assertNotIn(bad, js, bad)

    def test_check_connections_passes_cleanly(self) -> None:
        self.assertEqual(check_connections.check(CORE), [])

    def test_zero_em_dashes_in_all_owned_files_and_tests(self) -> None:
        pattern = re.compile(
            r"(?:\u2014|&mdash;|&#8212;|&#x2014;|\\u2014)", re.IGNORECASE
        )
        for path in self.OWNED_SOURCES:
            text = read(path)
            self.assertIsNone(pattern.search(text), f"em dash found in {path}")
        self.assertNotIn("\u2014", read(Path(__file__)))

    def test_zero_legacy_senior_strings_in_owned_cpp_files(self) -> None:
        for path in self.OWNED_SOURCES:
            text = read(path).replace("boring.senior_safe_mode", "")
            self.assertNotRegex(text, r"(?i)senior", str(path))


class BuildGnAndChromium159ContractTest(unittest.TestCase):
    def test_wave4_modules_group_wired_without_cycle(self) -> None:
        core_gn = read(CORE_GN)
        self.assertIn('group("wave4_modules")', core_gn)
        group_block = cpp_function_body(core_gn, 'group("wave4_modules")')
        for target in (
            '"//components/boring/drm_handoff"',
            '"//components/boring/screenshot"',
            '"//components/boring/translate"',
            '"//components/boring/workspaces"',
        ):
            self.assertIn(target, group_block, target)

        # :core itself must not depend on wave4_modules (avoids GN cycles when
        # Wave 4/5 targets depend on //components/boring/core).
        core_lib = cpp_function_body(core_gn, 'static_library("core")')
        self.assertNotIn("wave4_modules", core_lib)
        self.assertNotIn("//components/boring/translate", core_lib)
        self.assertNotIn("//components/boring/drm_handoff", core_lib)
        self.assertNotIn("//components/boring/screenshot", core_lib)
        self.assertNotIn("//components/boring/workspaces", core_lib)

        # //components/boring/protection (reached from chrome/browser/ui) pulls
        # in //components/boring/core:wave4_modules so gn check verifies them.
        prot_gn = read(PROTECTION_GN)
        for dep in (
            '"//components/boring/core"',
            '"//components/boring/core:wave4_modules"',
            '"//components/boring/folder_copy"',
            '"//third_party/boringssl"',
        ):
            self.assertIn(dep, prot_gn, dep)

        for src in (
            '"protection_ui.cc"',
            '"protection_ui.h"',
            '"site_rules_handler.cc"',
            '"site_rules_handler.h"',
        ):
            self.assertIn(src, prot_gn, src)

        # All four Wave 4/5 BUILD.gn targets exist on disk.
        for mod in ("drm_handoff", "screenshot", "translate", "workspaces"):
            self.assertTrue((BORING / mod / "BUILD.gn").is_file(), mod)

    def test_folder_sync_service_honors_auto_sync_toggle_and_preserves_manual_sync(
        self,
    ) -> None:
        svc_h = read(FOLDER_SYNC_SERVICE_H)
        svc_cc = read(FOLDER_SYNC_SERVICE_CC)
        self.assertIn("void SetAutoSyncEnabled(bool enabled);", svc_h)
        self.assertIn("bool IsAutoSyncEnabled() const", svc_h)
        self.assertIn("bool auto_sync_enabled_ = true;", svc_h)

        init_body = cpp_function_body(svc_cc, "void FolderSyncService::Init(")
        self.assertIn("kBoringFolderSyncAutoSync", init_body)
        self.assertIn("OnAutoSyncPrefChanged", init_body)

        set_auto_body = cpp_function_body(
            svc_cc, "void FolderSyncService::SetAutoSyncEnabled("
        )
        self.assertIn("debounce_timer_.Stop();", set_auto_body)
        self.assertIn("poll_timer_.Stop();", set_auto_body)
        self.assertIn("poll_timer_.Start(", set_auto_body)

        sched_body = cpp_function_body(svc_cc, "void FolderSyncService::ScheduleSync(")
        self.assertIn("!auto_sync_enabled_", sched_body)

        poll_body = cpp_function_body(svc_cc, "void FolderSyncService::OnPollTimer(")
        self.assertIn("auto_sync_enabled_", poll_body)

        # Manual SyncNow() must NOT be blocked when auto-sync is turned off.
        sync_now_body = cpp_function_body(svc_cc, "void FolderSyncService::SyncNow(")
        self.assertNotIn("auto_sync_enabled_", sync_now_body)

        # Both EnsureFolderSyncService and WebUI handlers propagate SetAutoSyncEnabled.
        site_cc = read(SITE_RULES_CC)
        self.assertIn(
            "sync->SetAutoSyncEnabled(",
            cpp_function_body(
                site_cc, "folder_copy::FolderSyncService* EnsureFolderSyncService("
            ),
        )
        self.assertIn(
            "sync->SetAutoSyncEnabled(enabled);",
            cpp_function_body(
                site_cc, "void SiteRulesHandler::HandleFolderSyncSetAutoSync("
            ),
        )
        self.assertIn(
            "sync->SetAutoSyncEnabled(enabled);",
            cpp_function_body(read(PROTECTION_CC), "void HandleSetFolderSyncAutoSync("),
        )

    @unittest.skipUnless(
        CHROMIUM_SRC.is_dir(), "Chromium 159 source tree not present on this machine"
    )
    def test_chromium_159_headers_and_signatures_match(self) -> None:
        pref_reg = read(
            CHROMIUM_SRC / "components" / "prefs" / "pref_registry_simple.h"
        )
        for sig in (
            "void RegisterBooleanPref(",
            "void RegisterFilePathPref(",
            "void RegisterStringPref(",
            "void RegisterInt64Pref(",
        ):
            self.assertIn(sig, pref_reg, sig)

        pref_svc = read(CHROMIUM_SRC / "components" / "prefs" / "pref_service.h")
        for sig in (
            "void SetBoolean(",
            "void SetFilePath(",
            "void SetString(",
            "void SetInt64(",
            "int64_t GetInt64(",
        ):
            self.assertIn(sig, pref_svc, sig)

        handler_h = read(
            CHROMIUM_SRC / "content" / "public" / "browser" / "web_ui_message_handler.h"
        )
        for sig in (
            "void ResolveJavascriptCallback(",
            "void FireWebUIListener(",
            "virtual void OnJavascriptAllowed()",
            "virtual void OnJavascriptDisallowed()",
        ):
            self.assertIn(sig, handler_h, sig)

        mem_h = read(
            CHROMIUM_SRC
            / "third_party"
            / "boringssl"
            / "src"
            / "include"
            / "openssl"
            / "mem.h"
        )
        self.assertIn("OPENSSL_cleanse(", mem_h)


NODE_UI_HARNESS = r"""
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

// Guard against any accidental innerHTML / outerHTML / insertAdjacentHTML usage.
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
  'status',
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

function baseState(folderSync) {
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
      available: true,
      dir: '',
      on: false,
      waiting: false,
      loading: false,
      savedAt: 0,
      error: '',
      message: '',
      changes: [],
    },
    folderSync,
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
  };
}

function assert(cond, msg) {
  if (!cond) throw new Error('ASSERT FAILED: ' + msg);
}

// 1. Fresh disabled state: legacy folder copy + encrypted sync row present, card hidden.
window.loadProtection(baseState({
  available: true,
  enabled: false,
  autoSync: true,
  dir: '',
  unlocked: false,
  syncing: false,
  state: 'disabled',
  statusLabel: 'Off',
  message: 'Folder sync is turned off. Pick a sync folder to begin.',
  deviceId: 'dev-00112233445566778899aabbccddeeff',
  lastSyncTimeMs: 0,
  syncCount: 0,
  bookmarksCount: 0,
  localBookmarksCount: 0,
  settingsCount: 0,
  rulesCount: 0,
  totalConflictsResolved: 0,
  totalTombstonesApplied: 0,
  wipeGuardTriggered: false,
  recoveredFromBackup: false,
}));

assert(!!document.getElementById('folder-copy'), 'legacy folder-copy missing');
assert(!!document.getElementById('folder-sync'), 'folder-sync switch missing');
assert(!document.getElementById('folder-sync').checked, 'should start off');
assert(!document.getElementById('folder-sync-pick').hidden, 'pick button visible when off');
assert(document.getElementById('folder-sync-card').hidden, 'card hidden when off');
assert(document.getElementById('folder-sync-auto-row').hidden, 'auto row hidden when off');
assert(document.getElementById('folder-sync-status').textContent === '', 'status empty when off');

// Clicking Pick folder sends chooseSyncFolder.
sent.length = 0;
document.getElementById('folder-sync-pick').dispatch('click');
assert(sent.length === 1 && sent[0][0] === 'chooseSyncFolder', 'chooseSyncFolder sent');

// 2. Locked state with XSS canary strings in dir/message/deviceId/statusLabel.
const xssDir = 'C:\\Users\\<img src=x onerror=alert(1)>\\Sync';
const xssMsg = 'Locked <script>alert("xss")</script> & "safe"';
const xssDev = 'dev-<b>bad</b>';
window.showFolderSync({
  available: true,
  enabled: true,
  autoSync: true,
  dir: xssDir,
  unlocked: false,
  syncing: false,
  state: 'locked',
  statusLabel: 'Locked',
  message: xssMsg,
  deviceId: xssDev,
  lastSyncTimeMs: 0,
  syncCount: 0,
  bookmarksCount: 0,
  localBookmarksCount: 0,
  settingsCount: 0,
  rulesCount: 0,
  totalConflictsResolved: 0,
  totalTombstonesApplied: 0,
  wipeGuardTriggered: false,
  recoveredFromBackup: false,
});

assert(document.getElementById('folder-sync').checked, 'switch on when enabled');
assert(!document.getElementById('folder-sync-card').hidden, 'card visible when enabled');
assert(!document.getElementById('folder-sync-unlock-panel').hidden, 'unlock panel visible when locked');
assert(document.getElementById('folder-sync-line').textContent === xssDir, 'dir rendered as literal text');
assert(document.getElementById('folder-sync-status').textContent === xssMsg, 'msg rendered as literal text');
assert(document.getElementById('folder-sync-device').textContent.includes(xssDev), 'device rendered as literal text');
assert(document.getElementById('folder-sync-line').children.length === 0, 'no injected DOM nodes in line');
assert(document.getElementById('folder-sync-status').children.length === 0, 'no injected DOM nodes in status');
assert(document.getElementById('folder-sync-passphrase').type === 'password', 'passphrase input is type=password');

// Background showFolderSync refresh while locked must NOT wipe in-progress typing.
document.getElementById('folder-sync-passphrase').value = 'typing-in-progress';
window.showFolderSync({
  available: true,
  enabled: true,
  autoSync: false,
  dir: xssDir,
  unlocked: false,
  syncing: false,
  state: 'locked',
  statusLabel: 'Locked',
  message: xssMsg,
  deviceId: xssDev,
  lastSyncTimeMs: 0,
  syncCount: 0,
  bookmarksCount: 0,
  localBookmarksCount: 0,
  settingsCount: 0,
  rulesCount: 0,
  totalConflictsResolved: 0,
  totalTombstonesApplied: 0,
  wipeGuardTriggered: false,
  recoveredFromBackup: false,
});
assert(
  document.getElementById('folder-sync-passphrase').value === 'typing-in-progress',
  'background refresh while locked must preserve in-progress passphrase typing'
);

// Empty unlock attempt shows inline error and sends nothing.
sent.length = 0;
document.getElementById('folder-sync-passphrase').value = '';
document.getElementById('folder-sync-unlock-btn').dispatch('click');
assert(sent.length === 0, 'empty passphrase must not send');
assert(document.getElementById('folder-sync-passphrase-error').textContent.length > 0, 'inline error shown');

// Valid unlock sends unlockFolderSync and immediately clears input value.
const canaryPass = 'CanaryPassphrase#42!';
document.getElementById('folder-sync-passphrase').value = canaryPass;
document.getElementById('folder-sync-unlock-btn').dispatch('click');
assert(document.getElementById('folder-sync-passphrase').value === '', 'passphrase input must clear immediately');
assert(sent.length === 1 && sent[0][0] === 'unlockFolderSync' && sent[0][1][0] === canaryPass, 'unlock sent');

// 3. Wrong passphrase state keeps unlock panel visible with warning badge.
window.showFolderSync({
  available: true,
  enabled: true,
  autoSync: true,
  dir: 'D:\\Sync',
  unlocked: true,
  syncing: false,
  state: 'wrong_passphrase',
  statusLabel: 'Wrong passphrase',
  message: 'Incorrect sync passphrase. Vault was not modified.',
  deviceId: 'dev-alpha',
  lastSyncTimeMs: 0,
  syncCount: 0,
  bookmarksCount: 0,
  localBookmarksCount: 0,
  settingsCount: 0,
  rulesCount: 0,
  totalConflictsResolved: 0,
  totalTombstonesApplied: 0,
  wipeGuardTriggered: false,
  recoveredFromBackup: false,
});
assert(document.getElementById('folder-sync-badge').className.includes('warn'), 'wrong pass badge warn');
assert(!document.getElementById('folder-sync-unlock-panel').hidden, 'unlock stays open on wrong pass');
assert(document.getElementById('folder-sync-now').hidden, 'sync now hidden on wrong pass');
assert(document.getElementById('folder-sync-actions').hidden, 'rotate actions hidden on wrong pass');

// Background refresh while wrong_passphrase must preserve retry typing,
// and transitioning to unlocked (synced) must clear the unlock input.
document.getElementById('folder-sync-passphrase').value = 'retry-typing';
window.showFolderSync({
  available: true,
  enabled: true,
  autoSync: true,
  dir: 'D:\\Sync',
  unlocked: true,
  syncing: false,
  state: 'wrong_passphrase',
  statusLabel: 'Wrong passphrase',
  message: 'Incorrect sync passphrase. Vault was not modified.',
  deviceId: 'dev-alpha',
  lastSyncTimeMs: 0,
  syncCount: 0,
  bookmarksCount: 0,
  localBookmarksCount: 0,
  settingsCount: 0,
  rulesCount: 0,
  totalConflictsResolved: 0,
  totalTombstonesApplied: 0,
  wipeGuardTriggered: false,
  recoveredFromBackup: false,
});
assert(
  document.getElementById('folder-sync-passphrase').value === 'retry-typing',
  'background refresh on wrong_passphrase must preserve retry typing'
);

// 4. Synced state: shows counts, device ID, Sync now, Lock, Rotate, Disable, Auto-sync.
window.showFolderSync({
  available: true,
  enabled: true,
  autoSync: true,
  dir: 'D:\\Sync',
  unlocked: true,
  syncing: false,
  state: 'synced',
  statusLabel: 'Synced',
  message: 'Folder sync is up to date.',
  deviceId: 'dev-alpha',
  lastSyncTimeMs: 1700000000000,
  syncCount: 3,
  bookmarksCount: 12,
  localBookmarksCount: 12,
  settingsCount: 4,
  rulesCount: 5,
  totalConflictsResolved: 2,
  totalTombstonesApplied: 1,
  wipeGuardTriggered: false,
  recoveredFromBackup: false,
});
assert(
  document.getElementById('folder-sync-passphrase').value === '',
  'transition to synced must clear unlock passphrase input'
);
assert(!document.getElementById('folder-sync-now').hidden, 'sync now visible');
assert(!document.getElementById('folder-sync-lock').hidden, 'lock visible');
assert(!document.getElementById('folder-sync-actions').hidden, 'actions visible');
assert(document.getElementById('folder-sync-unlock-panel').hidden, 'unlock hidden when synced');
assert(document.getElementById('folder-sync-counts').textContent.includes('12 bookmarks'), 'bookmark count shown');
assert(document.getElementById('folder-sync-counts').textContent.includes('4 settings'), 'settings count shown');
assert(document.getElementById('folder-sync-counts').textContent.includes('5 filter rules'), 'rules count shown');
assert(document.getElementById('folder-sync-counts').textContent.includes('2 conflicts resolved'), 'conflicts shown');
assert(document.getElementById('folder-sync-device').textContent.includes('dev-alpha'), 'device id shown');

// Sync now, Lock, Auto-sync toggle, Rotate passphrase (mismatch + match), Disable.
sent.length = 0;
document.getElementById('folder-sync-now').dispatch('click');
assert(sent.length === 1 && sent[0][0] === 'syncFolderNow', 'syncFolderNow sent');

sent.length = 0;
document.getElementById('folder-sync-auto').checked = false;
document.getElementById('folder-sync-auto').dispatch('change');
assert(sent.length === 1 && sent[0][0] === 'setFolderSyncAutoSync' && sent[0][1][0] === false, 'autoSync sent');

sent.length = 0;
document.getElementById('folder-sync-rotate-open').dispatch('click');
assert(!document.getElementById('folder-sync-rotate-panel').hidden, 'rotate panel opens');
document.getElementById('folder-sync-new-passphrase').value = 'new-one';
document.getElementById('folder-sync-confirm-passphrase').value = 'mismatch';
document.getElementById('folder-sync-rotate-submit').dispatch('click');
assert(sent.length === 0, 'mismatched rotation must not send');
assert(document.getElementById('folder-sync-new-passphrase').value === '', 'new input cleared');
assert(document.getElementById('folder-sync-confirm-passphrase').value === '', 'confirm input cleared');
assert(document.getElementById('folder-sync-rotate-error').textContent.includes('do not match'), 'mismatch msg');

document.getElementById('folder-sync-new-passphrase').value = 'rotated-pass-99';
document.getElementById('folder-sync-confirm-passphrase').value = 'rotated-pass-99';
document.getElementById('folder-sync-rotate-submit').dispatch('click');
assert(document.getElementById('folder-sync-new-passphrase').value === '', 'new input cleared after submit');
assert(document.getElementById('folder-sync-confirm-passphrase').value === '', 'confirm input cleared after submit');
assert(document.getElementById('folder-sync-rotate-panel').hidden, 'rotate panel closes after submit');
assert(sent.length === 1 && sent[0][0] === 'rotateFolderSyncPassphrase' && sent[0][1][0] === 'rotated-pass-99', 'rotate sent');

sent.length = 0;
document.getElementById('folder-sync-lock').dispatch('click');
assert(sent.length === 1 && sent[0][0] === 'lockFolderSync', 'lock sent');

sent.length = 0;
document.getElementById('folder-sync-disable-btn').dispatch('click');
assert(sent.length === 1 && sent[0][0] === 'disableFolderSync', 'disable sent');

// 5. Accidental-wipe guard dialog + explicit confirmation.
window.showFolderSync({
  available: true,
  enabled: true,
  autoSync: true,
  dir: 'D:\\Sync',
  unlocked: true,
  syncing: false,
  state: 'blocked_accidental_wipe',
  statusLabel: 'Needs review',
  message: 'Sync paused to prevent accidental wipe.',
  deviceId: 'dev-alpha',
  lastSyncTimeMs: 1700000000000,
  lastRemoteHash: 'abc123',
  syncCount: 4,
  bookmarksCount: 2,
  localBookmarksCount: 10,
  settingsCount: 4,
  rulesCount: 3,
  totalConflictsResolved: 0,
  totalTombstonesApplied: 0,
  wipeGuardTriggered: true,
  recoveredFromBackup: false,
});
assert(!document.getElementById('folder-sync-wipe-panel').hidden, 'wipe panel shown');
assert(document.getElementById('folder-sync-wipe-text').textContent.includes('10 to 2'), 'wipe counts shown');

sent.length = 0;
document.getElementById('folder-sync-wipe-confirm').dispatch('click');
assert(sent.length === 1 && sent[0][0] === 'confirmFolderSyncWipeOverride' && sent[0][1][0] === true, 'wipe override sent');

sent.length = 0;
document.getElementById('folder-sync-wipe-cancel').dispatch('click');
assert(sent.length === 0, 'cancel sends no override');
assert(document.getElementById('folder-sync-wipe-panel').hidden, 'cancel hides panel');

// 6. Private window (unavailable): switch disabled, card hidden, unlock input cleared.
document.getElementById('folder-sync-passphrase').value = 'stale-before-disable';
window.showFolderSync({
  available: false,
  enabled: false,
  autoSync: false,
  dir: '',
  unlocked: false,
  syncing: false,
  state: 'disabled',
  statusLabel: 'Unavailable',
  message: 'Not available in a private window.',
  deviceId: '',
  lastSyncTimeMs: 0,
  syncCount: 0,
  bookmarksCount: 0,
  localBookmarksCount: 0,
  settingsCount: 0,
  rulesCount: 0,
  totalConflictsResolved: 0,
  totalTombstonesApplied: 0,
  wipeGuardTriggered: false,
  recoveredFromBackup: false,
});
assert(document.getElementById('folder-sync').disabled, 'disabled in private window');
assert(document.getElementById('folder-sync-card').hidden, 'card hidden in private window');
assert(document.getElementById('folder-sync-pick').hidden, 'pick hidden in private window');
assert(
  document.getElementById('folder-sync-passphrase').value === '',
  'disabling sync must clear unlock passphrase input'
);

// Verify no em dash appeared in any rendered text anywhere in the DOM tree.
assert(!/\u2014/.test(root.textContent), 'em dash appeared in rendered DOM');

console.log('OK');
"""


class ProtectionUiHtmlJsAndBehaviorTest(unittest.TestCase):
    def setUp(self) -> None:
        self.src = read(PROTECTION_CC)
        self.page = page_checks.raw_string(self.src, "kPage")
        self.script = page_checks.raw_string(self.src, "kScript")
        self.assertIsNotNone(self.page)
        self.assertIsNotNone(self.script)

    def test_protection_page_preserves_existing_smoke_ids_and_legacy_folder_copy(
        self,
    ) -> None:
        assert self.page is not None
        assert self.script is not None
        for html_id in (
            'id="scam-state"',
            'id="ads-state"',
            'id="off-sites-state"',
            'id="off-sites"',
            'id="https-state"',
            'id="webrtc-state"',
            'id="webstore-state"',
            'id="lists-state"',
            'id="hide-cookies"',
            'id="level-standard"',
            'id="level-aggressive"',
            'id="my-filters"',
            'id="save-filters"',
            'id="filter-problems"',
            'id="stop-takeovers"',
            'id="warn-scam-tricks"',
            'id="no-bypass"',
            'id="confirm-off"',
            'id="keep-on"',
            'id="turn-off"',
            'id="hide-ads"',
            'id="connections-own"',
            'id="connections-apps"',
            'id="connections-hosts"',
            'id="memory-saver"',
            'id="memory-balanced"',
            'id="never-sleep-state"',
            'id="never-sleep"',
        ):
            self.assertIn(html_id, self.page, html_id)

        for legacy_token in (
            "'folder-copy'",
            "'folder-copy-box'",
            "'folder-load'",
            "'folder-save-over'",
            "'folder-change'",
            "'folder-preview'",
            "'folder-apply'",
            "'folder-skip'",
            "'chooseFolder'",
            "'clearFolder'",
            "'loadFromFolder'",
            "'saveOverFolder'",
            "'applyFolderSettings'",
            "'skipFolderSettings'",
        ):
            self.assertIn(legacy_token, self.script, legacy_token)

    def test_js_has_no_unsafe_dom_sinks(self) -> None:
        assert self.script is not None
        for sink in (
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
            "new Function",
        ):
            self.assertNotIn(sink, self.script, sink)

    def test_all_protection_ui_sync_messages_registered_in_cpp(self) -> None:
        for msg in (
            '"getFolderSyncStatus"',
            '"chooseSyncFolder"',
            '"unlockFolderSync"',
            '"syncFolderNow"',
            '"rotateFolderSyncPassphrase"',
            '"confirmFolderSyncWipeOverride"',
            '"lockFolderSync"',
            '"disableFolderSync"',
            '"setFolderSyncAutoSync"',
        ):
            self.assertIn(msg, self.src, msg)

    @unittest.skipUnless(shutil.which("node"), "node is not on PATH")
    def test_script_parses_and_passes_full_interactive_ui_behavior_harness(
        self,
    ) -> None:
        assert self.script is not None
        self.assertIsNone(page_checks.js_syntax_error(self.script))
        res = subprocess.run(
            ["node", "-e", NODE_UI_HARNESS],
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
