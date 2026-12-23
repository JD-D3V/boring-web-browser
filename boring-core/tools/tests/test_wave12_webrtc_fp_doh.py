#!/usr/bin/env python3
"""Offline unit, DOM, patch, and privacy-invariant tests for Wave 12 Track C:
WebRTC compatibility, Fingerprint Hardening v2, DoH captive-portal / ECH,
per-site allowlists, and daily vs weekly list copy-drift fix.

100% offline: never opens a browser window or makes external network calls.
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
PATCHES_159 = CORE / "patches" / "159"

if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import check_connections  # noqa: E402
import compat_matrix as cm  # noqa: E402
import smoke_privacy  # noqa: E402

PREFS_H = BORING / "core" / "boring_prefs.h"
PREFS_CC = BORING / "core" / "boring_prefs.cc"
PROTECTION_UI = BORING / "protection" / "protection_ui.cc"
SITE_RULES_H = BORING / "protection" / "site_rules_handler.h"
SITE_RULES_CC = BORING / "protection" / "site_rules_handler.cc"
CONNECTIONS_JSON = BORING / "protection" / "connections.json"
CONNECTIONS_DATA_H = BORING / "protection" / "connections_data.h"
PRIVACY_PATCH = PATCHES_159 / "privacy-defaults.patch"
FP_PATCH = PATCHES_159 / "fingerprint-uniform.patch"
SETTINGS_PATCH = PATCHES_159 / "settings-boring-pages.patch"
GLASS_WEBUI_PATCH = PATCHES_159 / "settings-restyle.patch"

CHROMIUM_159_SRC = Path(r"E:\ung-159-112\build\src")

EM_DASH_RE = re.compile(r"(?:\u2014|&mdash;|&#8212;|&#x2014;|\\u2014)", re.IGNORECASE)


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def extract_protection_script() -> str:
    src = read(PROTECTION_UI)
    return src.split('constexpr char kScript[] = R"SCRIPT(', 1)[1].split(
        ')SCRIPT";', 1
    )[0]


def extract_protection_html() -> str:
    src = read(PROTECTION_UI)
    return src.split('constexpr char kPage[] = R"PAGE(', 1)[1].split(')PAGE";', 1)[0]


class PrefsAndValidationContractsTest(unittest.TestCase):
    def test_wave12_prefs_defined_and_registered(self) -> None:
        h = re.sub(r"\s+", " ", read(PREFS_H))
        cc = read(PREFS_CC)
        self.assertIn('kBoringLnaAllowlist[] = "boring.privacy.lna_allowlist"', h)
        self.assertIn(
            'kBoringFingerprintAllowlist[] = "boring.privacy.fingerprint_allowlist"',
            h,
        )
        self.assertIn(
            'kBoringDohCaptivePortalBanner[] = "boring.privacy.doh_captive_portal_banner"',
            h,
        )
        self.assertIn("RegisterListPref(prefs::kBoringLnaAllowlist);", cc)
        self.assertIn("RegisterListPref(prefs::kBoringFingerprintAllowlist);", cc)
        self.assertIn(
            "RegisterBooleanPref(prefs::kBoringDohCaptivePortalBanner, true);",
            cc,
        )

    def test_webrtc_policy_validation_is_strict_allowlist(self) -> None:
        h = read(PREFS_H)
        cc = read(PREFS_CC)
        sr_cc = read(SITE_RULES_CC)
        self.assertIn(
            'kWebRtcPolicyDefaultPublicInterfaceOnly[] =\n    "default_public_interface_only"',
            h,
        )
        self.assertIn(
            'kWebRtcPolicyDisableNonProxiedUdp[] =\n    "disable_non_proxied_udp"',
            h,
        )
        fn = cc.split("bool IsValidBoringWebRtcPolicy(", 1)[1].split("\n}\n", 1)[0]
        self.assertIn("kWebRtcPolicyDefaultPublicInterfaceOnly", fn)
        self.assertIn("kWebRtcPolicyDisableNonProxiedUdp", fn)
        self.assertNotIn("default_public_and_private_interfaces", fn)

        write_fn = sr_cc.split("bool WriteWebRtcPolicy(", 1)[1].split("\n}\n", 1)[0]
        self.assertIn("IsValidBoringWebRtcPolicy(policy)", write_fn)
        self.assertIn("pref->IsUserModifiable()", write_fn)
        self.assertIn(
            "prefs->SetString(kWebRtcIpHandlingPolicyPref, std::string(policy))",
            write_fn,
        )

    def test_allowlist_normalization_and_bounds_enforced(self) -> None:
        h = read(PREFS_H)
        cc = read(PREFS_CC)
        self.assertIn("kMaxPrivacyAllowlistEntries = 128", h)
        self.assertIn("IsBlockedSpecialIp", cc)
        # Blocks cloud metadata SSRF endpoints (169.254.169.254,
        # metadata.google.internal) and unspecified 0.0.0.0/8 + :: IPs.
        self.assertIn("bytes[0] == 0", cc)
        self.assertIn("bytes[0] == 169 && bytes[1] == 254", cc)
        self.assertIn("metadata.google.internal", cc)
        self.assertIn("ip.IsZero()", cc)
        self.assertIn("ConvertIPv4MappedIPv6ToIPv4", cc)
        # Bounds checked in AddPrivacyAllowlistHost and IsHostInPrivacyAllowlist.
        self.assertIn("current.size() >= kMaxPrivacyAllowlistEntries", cc)
        self.assertIn("inspected >= kMaxPrivacyAllowlistEntries", cc)
        # Rejects wildcards, credentials, non-HTTP(S) schemes, control chars.
        self.assertIn("parsed.has_username() || parsed.has_password()", cc)
        self.assertIn('scheme != "http" && scheme != "https"', cc)

    def test_site_rules_handler_registers_and_cleans_up_privacy_handlers(
        self,
    ) -> None:
        sr_h = read(SITE_RULES_H)
        sr_cc = read(SITE_RULES_CC)
        for msg in (
            "boringPrivacyControlsGetState",
            "boringSetWebRtcPolicy",
            "boringAddFingerprintAllowlist",
            "boringRemoveFingerprintAllowlist",
            "boringAddLnaAllowlist",
            "boringRemoveLnaAllowlist",
        ):
            self.assertIn(f'"{msg}"', sr_cc)
        self.assertIn("privacy_registrar_->Init(prefs);", sr_cc)
        self.assertIn("privacy_registrar_.reset();", sr_cc)
        self.assertIn("user_prefs::UserPrefs::IsInitialized(context)", sr_cc)
        self.assertIn("kWebRtcIpHandlingPolicyPref", sr_h)
        # Fingerprint allowlist disallows IP literals; LNA allowlist allows them.
        fp_add = sr_cc.split(
            "void SiteRulesHandler::HandleAddFingerprintAllowlist(", 1
        )[1].split("\n}\n", 1)[0]
        self.assertIn("/*allow_ip_literals=*/false", fp_add)
        lna_add = sr_cc.split("void SiteRulesHandler::HandleAddLnaAllowlist(", 1)[
            1
        ].split("\n}\n", 1)[0]
        self.assertIn("/*allow_ip_literals=*/true", lna_add)


class ProtectionUiInteractiveNodeTest(unittest.TestCase):
    def test_html_contains_new_regions_and_no_inline_handlers(self) -> None:
        html = extract_protection_html()
        for elem_id in (
            "webrtc-policy-box",
            "doh-ech-box",
            "fingerprint-allowlist-box",
            "lna-allowlist-box",
        ):
            self.assertIn(f'id="{elem_id}"', html)
        self.assertNotIn("onclick=", html.lower())
        self.assertNotIn("onerror=", html.lower())

    def test_node_exercises_webrtc_doh_ech_and_allowlists(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")

        script = extract_protection_script()
        harness = r"""
const payload = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const byId = new Map();
const sent = [];

class FakeClassList {
  constructor() { this.set = new Set(); }
  add(c) { this.set.add(c); }
  remove(c) { this.set.delete(c); }
  contains(c) { return this.set.has(c); }
}

class FakeElement {
  constructor(tag) {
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
    this.type = '';
    this.name = '';
    this.href = '';
    this.placeholder = '';
    this._text = '';
  }
  get id() { return this._id; }
  set id(v) {
    if (this._id && byId.get(this._id) === this) byId.delete(this._id);
    this._id = String(v);
    if (this._id) byId.set(this._id, this);
  }
  get firstChild() { return this.children[0] || null; }
  get textContent() { return this._text; }
  set textContent(v) {
    this._text = String(v);
    if (this._text === '') {
      for (const ch of this.children) ch._unregister();
      this.children = [];
    }
  }
  _unregister() {
    if (this._id && byId.get(this._id) === this) byId.delete(this._id);
    for (const ch of this.children) ch._unregister();
  }
  append(...items) {
    for (const item of items) {
      if (item instanceof FakeElement) {
        item.parentNode = this;
        this.children.push(item);
      } else {
        this._text += String(item);
      }
    }
  }
  prepend(...items) {
    for (let i = items.length - 1; i >= 0; i--) {
      const item = items[i];
      if (item instanceof FakeElement) {
        item.parentNode = this;
        this.children.unshift(item);
      }
    }
  }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return this.attrs[k] || null; }
  addEventListener(type, fn) {
    (this.listeners[type] = this.listeners[type] || []).push(fn);
  }
  dispatch(type, extra) {
    const ev = Object.assign({target: this, preventDefault() {}}, extra || {});
    for (const fn of (this.listeners[type] || [])) fn(ev);
  }
  click() { this.dispatch('click'); }
  focus() { document.activeElement = this; }
  contains(node) {
    let cur = node;
    while (cur) { if (cur === this) return true; cur = cur.parentNode; }
    return false;
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  querySelectorAll(sel) {
    const out = [];
    const walk = (n) => {
      for (const ch of n.children) {
        if (sel === 'p' && ch.tagName === 'P') out.push(ch);
        else if (sel === 'button' && ch.tagName === 'BUTTON') out.push(ch);
        else if (sel === 'li' && ch.tagName === 'LI') out.push(ch);
        else if (sel === 'input' && ch.tagName === 'INPUT') out.push(ch);
        else if (sel === 'strong' && ch.tagName === 'STRONG') out.push(ch);
        walk(ch);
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
FakeElement.prototype.insertAdjacentHTML = function() {
  throw new Error('insertAdjacentHTML is forbidden in Protection UI');
};

const root = new FakeElement('div');
function seed(id) {
  const n = new FakeElement('div');
  n.id = id;
  root.append(n);
  return n;
}
for (const id of [
  'scam-state', 'scam-desc', 'ads-state', 'ads-desc', 'off-sites-state',
  'off-sites', 'https-state', 'https-desc', 'webrtc-state', 'webrtc-desc',
  'webrtc-policy-box', 'doh-ech-box', 'fingerprint-allowlist-box',
  'lna-allowlist-box', 'webstore-state', 'lists-state', 'lists-age',
  'hide-cookies', 'regional', 'regional-lists', 'level-standard',
  'level-aggressive', 'my-filters', 'save-filters', 'my-filters-status',
  'filter-problems', 'filter-problems-list', 'update-state', 'update-desc',
  'check-update-row', 'check-update', 'strip-params', 'skip-redirects',
  'fingerprint', 'stop-takeovers', 'warn-scam-tricks', 'no-bypass',
  'confirm-off', 'keep-on', 'turn-off', 'hide-ads', 'connections-own',
  'user-list-rows', 'user-list-address', 'add-user-list', 'user-list-status',
  'connections-apps', 'connections-hosts', 'memory-saver', 'memory-saver-desc',
  'memory-level', 'memory-moderate', 'memory-balanced', 'memory-maximum',
  'never-sleep-state', 'never-sleep', 'reading-comfort-title',
  'reading-comfort-box', 'status',
]) seed(id);

const document = {
  activeElement: null,
  getElementById(id) { return byId.get(id) || null; },
  createElement(tag) { return new FakeElement(tag); },
  querySelector(sel) { return root.querySelector(sel); },
  querySelectorAll(sel) { return root.querySelectorAll(sel); },
};
const chrome = { send(msg, args) { sent.push([msg, args || []]); } };
const window = {};
new Function('window', 'document', 'chrome', 'setInterval', 'clearInterval', payload.script)(
  window, document, chrome, () => 1, () => {}
);

function assert(cond, msg) {
  if (!cond) throw new Error('ASSERT FAILED: ' + msg);
}

function makeState(pc) {
  return {
    scam: 'ready', scamProblem: '', ads: 'ready', adsProblem: '',
    offSites: [], webStore: 'on', connections: [], userLists: [], apps: [],
    ai: {on: false, label: 'Off', host: '', canTurnOff: false},
    passwords: {show: false, stopped: false, canChange: false},
    folder: {available: true, dir: '', on: false, waiting: false, loading: false, savedAt: 0, error: '', message: '', changes: []},
    folderSync: {available: true, enabled: false, autoSync: true, dir: '', unlocked: false, syncing: false, state: 'disabled', statusLabel: 'Off', message: '', deviceId: '', lastSyncTimeMs: 0, syncCount: 0},
    stopTakeovers: true, warnScamTricks: true, noBypass: false, hideSponsored: true,
    listDays: 0, listUpdates: true, listUpdatesAvailable: true,
    httpsFirst: true, httpsBalanced: true,
    webrtc: pc.webrtcPolicy,
    stripParams: true, skipRedirects: true, fingerprint: true, hideCookies: true,
    update: 'ready', updateAuto: true, version: '1.0.0', level: 0, customRules: '',
    memory: {available: true, on: true, level: 1, managed: false},
    neverSleep: [],
    privacyControls: pc,
  };
}

// 1. Default state: WebRTC Recommended, Quad9 secure DoH, ECH active, captive tip visible.
sent.length = 0;
window.loadProtection(makeState({
  webrtcPolicy: 'default_public_interface_only',
  webrtcManaged: false,
  webrtcCanChange: true,
  fingerprintAllowlist: [],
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
}));

assert(byId.get('webrtc-state').textContent === 'Hidden', 'webrtc-state Hidden');
assert(byId.get('webrtc-policy-default').checked === true, 'default radio checked');
assert(byId.get('webrtc-policy-strict').checked === false, 'strict radio unchecked');
assert(byId.get('doh-ech-badge').textContent === 'Quad9 secure', 'DoH badge Quad9 secure');
assert(byId.get('doh-ech-server').textContent.includes('dns.quad9.net'), 'DoH server host');
assert(byId.get('doh-ech-status').textContent.includes('Active (Opportunistic)'), 'ECH active');
assert(byId.get('doh-captive-tip').hidden === false, 'captive tip shown');
assert(byId.get('doh-captive-toggle-dns').textContent.includes('Pause Secure DNS'), 'pause button text');

// 2. Switch WebRTC policy to Strict.
byId.get('webrtc-policy-strict').checked = true;
byId.get('webrtc-policy-strict').dispatch('change');
assert(
  sent.some(([m, a]) => m === 'setWebRtcPolicy' && a[0] === 'disable_non_proxied_udp'),
  'setWebRtcPolicy strict sent'
);

// 3. Pause Secure DNS via one-click captive-portal button, and hide tip.
byId.get('doh-captive-toggle-dns').click();
assert(
  sent.some(([m, a]) => m === 'setConnection' && a[0] === 'secure_dns' && a[1] === false),
  'pause secure_dns sent'
);
byId.get('doh-captive-hide').click();
assert(
  sent.some(([m, a]) => m === 'setDohCaptivePortalBanner' && a[0] === false),
  'hide captive tip sent'
);

// 4. DoH off + tip hidden + managed WebRTC + populated allowlists (incl. XSS string).
sent.length = 0;
window.showPrivacyControls({
  webrtcPolicy: 'disable_non_proxied_udp',
  webrtcManaged: true,
  webrtcCanChange: false,
  fingerprintAllowlist: ['captcha.example.com', '<img src=x onerror=alert(1)>'],
  lnaAllowlist: ['192.168.1.1', 'localhost', 'nas.local'],
  maxAllowlistEntries: 128,
  dohMode: 'off',
  dohServer: '',
  dohIsQuad9: false,
  dohManaged: false,
  dohCanChange: true,
  dohProviderLabel: 'Off',
  echActive: false,
  echStatusLabel: 'Limited (Secure DNS off)',
  dohCaptivePortalBanner: false,
});

assert(byId.get('webrtc-policy-choice').disabled === true, 'managed WebRTC disabled');
assert(byId.get('webrtc-policy-note').textContent.includes('organisation'), 'managed WebRTC note');
assert(byId.get('doh-ech-badge').className.includes('warn'), 'DoH off badge warn');
assert(byId.get('doh-ech-status').textContent.includes('Limited'), 'ECH limited when DoH off');
assert(byId.get('doh-captive-tip').hidden === true, 'captive tip hidden');
assert(byId.get('doh-captive-show-wrap').hidden === false, 'show tip button visible');
assert(byId.get('doh-captive-toggle-dns').textContent.includes('Restore Quad9'), 'restore button text');
assert(byId.get('fp-allowlist-count').textContent === '2 sites', 'fp count 2 sites');
assert(byId.get('lna-allowlist-count').textContent === '3 sites', 'lna count 3 sites');

// 5. Empty allowlist submit shows validation error without sending message.
byId.get('fp-allowlist-input').value = '   ';
byId.get('fp-allowlist-add').click();
assert(byId.get('fp-allowlist-status').textContent.includes('valid site'), 'empty fp error');
assert(!sent.some(([m]) => m === 'addFingerprintAllowlist'), 'no send on empty fp');

// 6. Valid fingerprint + LNA add & remove actions.
byId.get('fp-allowlist-input').value = 'app.example.org';
byId.get('fp-allowlist-add').click();
assert(
  sent.some(([m, a]) => m === 'addFingerprintAllowlist' && a[0] === 'app.example.org'),
  'addFingerprintAllowlist sent'
);
window.showFingerprintAllowlistStatus('Added app.example.org.', true);
assert(byId.get('fp-allowlist-input').value === '', 'fp input cleared');

byId.get('lna-allowlist-input').value = '192.168.1.1';
byId.get('lna-allowlist-add').click();
assert(
  sent.some(([m, a]) => m === 'addLnaAllowlist' && a[0] === '192.168.1.1'),
  'addLnaAllowlist sent'
);

const fpRemoveBtns = byId.get('fp-allowlist-list').querySelectorAll('button');
assert(fpRemoveBtns.length === 2, '2 fp remove buttons');
fpRemoveBtns[0].click();
assert(
  sent.some(([m, a]) => m === 'removeFingerprintAllowlist' && a[0] === 'captcha.example.com'),
  'removeFingerprintAllowlist sent'
);

const lnaRemoveBtns = byId.get('lna-allowlist-list').querySelectorAll('button');
assert(lnaRemoveBtns.length === 3, '3 lna remove buttons');
lnaRemoveBtns[0].click();
assert(
  sent.some(([m, a]) => m === 'removeLnaAllowlist' && a[0] === '192.168.1.1'),
  'removeLnaAllowlist sent'
);

// 7. Re-showing tip and restoring Quad9 Secure DNS.
byId.get('doh-captive-show').click();
assert(
  sent.some(([m, a]) => m === 'setDohCaptivePortalBanner' && a[0] === true),
  'show captive tip sent'
);
byId.get('doh-captive-toggle-dns').click();
assert(
  sent.some(([m, a]) => m === 'setConnection' && a[0] === 'secure_dns' && a[1] === true),
  'restore secure_dns sent'
);

console.log('OK');
"""
        done = subprocess.run(
            [node, "-e", harness],
            input=json.dumps({"script": script}),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
            check=False,
        )
        self.assertEqual(
            done.returncode, 0, f"stdout={done.stdout}\nstderr={done.stderr}"
        )
        self.assertEqual(done.stdout.strip(), "OK")


class CopyDriftAndHygieneTest(unittest.TestCase):
    def test_scam_lists_daily_adblock_weekly_copy_aligned(self) -> None:
        data = json.loads(read(CONNECTIONS_JSON))
        row = next(c for c in data["connections"] if c["id"] == "blocking_lists")
        self.assertIn("daily", row["why"].lower())
        self.assertIn("weekly", row["why"].lower())
        self.assertNotIn("about once a week", row["why"].lower())

        header = read(CONNECTIONS_DATA_H)
        self.assertIn(row["why"], header)
        self.assertEqual(check_connections.check(CORE), [])

        expected_sub = (
            "Refreshes scam and phishing lists daily and ad blocking lists weekly."
        )
        for patch_path in (SETTINGS_PATCH, GLASS_WEBUI_PATCH):
            text = read(patch_path)
            self.assertIn(expected_sub, text, str(patch_path))
            self.assertNotIn(
                "Checks for newer lists about once a week",
                text,
                str(patch_path),
            )

    def test_zero_em_dashes_and_zero_forbidden_word_in_touched_files(
        self,
    ) -> None:
        files = (
            PREFS_H,
            PREFS_CC,
            PROTECTION_UI,
            SITE_RULES_H,
            SITE_RULES_CC,
            CONNECTIONS_JSON,
            CONNECTIONS_DATA_H,
            PRIVACY_PATCH,
            FP_PATCH,
            SETTINGS_PATCH,
            GLASS_WEBUI_PATCH,
        )
        for path in files:
            text = read(path)
            self.assertIsNone(EM_DASH_RE.search(text), f"em dash found in {path}")
            cleaned = text.replace("boring.senior_safe_mode", "")
            self.assertNotRegex(cleaned, r"(?i)\bsenior\b", f"forbidden word in {path}")


class PatchesAndEchVerificationTest(unittest.TestCase):
    def test_privacy_defaults_patch_webrtc_reduced_sysinfo_and_allowlist(
        self,
    ) -> None:
        text = read(PRIVACY_PATCH)
        self.assertIn("blink::kWebRTCIPHandlingDefaultPublicInterfaceOnly", text)
        self.assertIn('BASE_FEATURE(kReducedSystemInfo, "ReducedSystemInfo",', text)
        self.assertIn("base::FEATURE_ENABLED_BY_DEFAULT", text)
        self.assertIn("boring-fingerprint-allowlist", text)
        self.assertIn("boring::prefs::kBoringFingerprintAllowlist", text)
        self.assertIn("boring_prefs->FindPreference(", text)
        self.assertIn("boring::kMaxPrivacyAllowlistEntries", text)
        self.assertIn("net::SecureDnsMode::kSecure", text)
        self.assertIn("https://dns.quad9.net/dns-query", text)

    def test_fingerprint_uniform_patch_hardening_v2(self) -> None:
        text = read(FP_PATCH)
        for rel in (
            "third_party/blink/renderer/core/dom/document.h",
            "third_party/blink/renderer/core/dom/document.cc",
            "third_party/blink/renderer/core/frame/screen.cc",
            "third_party/blink/renderer/core/css/media_values.cc",
            "third_party/blink/renderer/core/frame/local_dom_window.cc",
            "third_party/blink/renderer/modules/canvas/canvas2d/base_rendering_context_2d.cc",
            "third_party/blink/renderer/modules/webaudio/offline_audio_context.cc",
            "third_party/blink/renderer/modules/webaudio/analyser_node.cc",
        ):
            self.assertIn(rel, text, f"missing {rel} in fingerprint-uniform.patch")
        self.assertIn("bool Document::IsFingerprintNoiseActive() const", text)
        self.assertIn("host_utf8.back() == '.'", text)
        self.assertIn("TopFrameOrigin()", text)
        self.assertIn("BucketDeviceScreenSize(", text)
        self.assertIn("if (array)", text)
        self.assertIn("std::isfinite(sample) && sample != 0.0f", text)
        self.assertIn("return innerHeight();", text)
        self.assertIn("return innerWidth();", text)

    @unittest.skipUnless(
        CHROMIUM_159_SRC.is_dir(), "Chromium 159 read-only source tree not present"
    )
    def test_chromium_159_ech_enabled_and_captive_portal_safe(self) -> None:
        ssl_mgr = read(
            CHROMIUM_159_SRC
            / "chrome"
            / "browser"
            / "ssl"
            / "ssl_config_service_manager.cc"
        )
        self.assertIn(
            "RegisterBooleanPref(prefs::kEncryptedClientHelloEnabled, true);",
            ssl_mgr,
        )
        net_features = read(CHROMIUM_159_SRC / "net" / "base" / "features.cc")
        self.assertIn(
            "BASE_FEATURE(kUseDnsHttpsSvcb, base::FEATURE_ENABLED_BY_DEFAULT);",
            net_features,
        )
        self.assertRegex(
            net_features,
            r"kUseDnsHttpsSvcbEnforceSecureResponse\{\s*&kUseDnsHttpsSvcb,\s*"
            r'"UseDnsHttpsSvcbEnforceSecureResponse",\s*false\}',
        )


class WebRtcAndSmokePrivacyChecksTest(unittest.TestCase):
    def test_extract_leaked_local_ips_distinguishes_safe_vs_private(self) -> None:
        safe_cands = [
            "candidate:1 1 udp 2122260223 12345678-1234-4123-8123-123456789abc.local 51234 typ host",
            "candidate:2 1 udp 2122194687 127.0.0.1 51235 typ host",
            "candidate:3 1 udp 2122129151 ::1 51236 typ host",
            "candidate:4 1 udp 1686052607 203.0.113.42 51237 typ srflx raddr 0.0.0.0 rport 0",
        ]
        safe_sdp = "v=0\r\nc=IN IP4 0.0.0.0\r\nc=IN IP6 ::\r\n"
        self.assertEqual(cm.extract_leaked_local_ips(safe_cands, safe_sdp), [])

        leaky_cands = [
            "candidate:1 1 udp 2122260223 192.168.1.42 50000 typ host",
            "candidate:2 1 udp 2122194687 10.20.30.40 50001 typ host",
            "candidate:3 1 udp 2122129151 172.16.5.9 50002 typ host",
            "candidate:4 1 udp 2122063615 169.254.12.34 50003 typ host",
            "candidate:5 1 udp 2121998079 100.64.1.2 50004 typ host",
            "candidate:6 1 udp 2121932543 fe80::1%eth0 50005 typ host",
            "candidate:7 1 udp 2121867007 fd12:3456::9 50006 typ host",
            "candidate:8 1 udp 2121801471 ::ffff:192.168.1.99 50007 typ host",
        ]
        leaky_sdp = "v=0\r\nc=IN IP4 192.168.50.10\r\n"
        leaked = cm.extract_leaked_local_ips(leaky_cands, leaky_sdp)
        self.assertEqual(
            leaked,
            sorted(
                [
                    "10.20.30.40",
                    "100.64.1.2",
                    "169.254.12.34",
                    "172.16.5.9",
                    "192.168.1.42",
                    "192.168.1.99",
                    "192.168.50.10",
                    "fd12:3456::9",
                    "fe80::1",
                ]
            ),
        )

    def test_evaluate_webrtc_privacy_failures(self) -> None:
        self.assertEqual(
            cm.evaluate_webrtc_privacy(
                {
                    "rtc_peer_connection_present": False,
                    "offer_answer_ok": False,
                    "ice_gathering_completed": False,
                }
            ).status,
            "fail",
        )
        res = cm.evaluate_webrtc_privacy(
            {
                "rtc_peer_connection_present": True,
                "offer_answer_ok": True,
                "ice_gathering_completed": True,
                "candidates": [],
                "offer_sdp": "v=0\r\nc=IN IP4 10.0.0.7\r\n",
                "answer_sdp": "v=0\r\nc=IN IP4 0.0.0.0\r\n",
            }
        )
        self.assertEqual(res.status, "fail")
        self.assertIn("10.0.0.7", res.metrics["leaked_local_ips"])

    def test_smoke_privacy_doh_ech_offline_validators(self) -> None:
        self.assertEqual(smoke_privacy.verify_doh_ech_source_defaults(CORE), [])
        self.assertEqual(smoke_privacy.verify_doh_ech_preferences({}, {}), [])
        self.assertEqual(
            smoke_privacy.verify_doh_ech_preferences(
                {
                    "dns_over_https": {
                        "mode": "secure",
                        "templates": "https://dns.quad9.net/dns-query",
                    },
                    "ssl": {"ech_enabled": True},
                },
                {"webrtc": {"ip_handling_policy": "default_public_interface_only"}},
            ),
            [],
        )
        bad = smoke_privacy.verify_doh_ech_preferences(
            {
                "dns_over_https": {
                    "mode": "off",
                    "templates": "http://insecure.example/dns",
                },
                "ssl": {"ech_enabled": False},
            },
            {"webrtc": {"ip_handling_policy": "default"}},
        )
        self.assertEqual(len(bad), 4, bad)


if __name__ == "__main__":
    unittest.main()
