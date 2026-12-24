#!/usr/bin/env python3
"""Offline tests for Wave 22E: Site Permissions & Privacy Audit Dashboard
(chrome://boring-protection) + Protection UI GPO/OTR/DoH Hardening.

Compiles and executes the real production C++20 module directly:
  - components/boring/permissions/permissions_audit.cc

Also verifies:
  - Interactive Node DOM tests for `#permissions-audit-box` (per-origin grants,
    risk tiers, stale >60d badges, policy read-only preservation, single/site/
    bulk revoke, OTR read-only, partial-DOM null safety, zero innerHTML)
  - Interactive Node DOM tests for DoH captive-portal provider-aware labels,
    Enter-key custom preset sync while focused, GPO *Managed toggle disabling,
    ephemeral keep-sites policy lock, and OTR backup-preview disabling
  - Static source contracts for OTR refusal guards (`HandleSetAutoUpdate`,
    `HandleRemoveUserList`, `HandleAdd*Allowlist`, `HandleAddEphemeral*`,
    `HandlePreviewProfileBackup` / `PreviewProfileBackupOnWorker`),
    `IsManagedPreference(prefs::kBoringEphemeralGlobal)` in
    `HandleAddEphemeralKeepSite`, all 15 GPO `*Managed` exports, and
    `permissions_bridge_impl.cc` (`HostContentSettingsMapFactory::GetForProfile`,
    `SettingSource::kPolicy`, `IsOffTheRecord`)
  - Pure C++20 dep hygiene, `gn format --dry-run` rc=0, `patch_budget.py`
    (`active_patches <= 74`), `check_connections.py` clean, zero em dashes,
    zero BOMs, zero zero-byte files, zero forbidden word
  - Standalone and read-only Chromium 159 `clang-cl /Zs /WX` on
    `permissions_audit.cc`, `permissions_bridge_impl.cc`,
    `site_rules_handler.cc`, and `protection_ui.cc`

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave22_permissions_audit.py
"""

from __future__ import annotations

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
BORING = CORE / "components" / "boring"

PERMISSIONS_DIR = BORING / "permissions"
PERMISSIONS_H = PERMISSIONS_DIR / "permissions_audit.h"
PERMISSIONS_CC = PERMISSIONS_DIR / "permissions_audit.cc"
PERMISSIONS_BRIDGE_H = PERMISSIONS_DIR / "permissions_bridge.h"
PERMISSIONS_GN = PERMISSIONS_DIR / "BUILD.gn"

PERMISSIONS_BRIDGE_IMPL_CC = (
    CORE
    / "chromium_src"
    / "chrome"
    / "browser"
    / "boring"
    / "permissions_bridge_impl.cc"
)

PROTECTION_DIR = BORING / "protection"
PROTECTION_UI_CC = PROTECTION_DIR / "protection_ui.cc"
SITE_RULES_H = PROTECTION_DIR / "site_rules_handler.h"
SITE_RULES_CC = PROTECTION_DIR / "site_rules_handler.cc"
PROTECTION_GN = PROTECTION_DIR / "BUILD.gn"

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

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import check_connections  # noqa: E402
import page_checks  # noqa: E402
import patch_budget  # noqa: E402

PROBE_SOURCE = r"""
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

#include "components/boring/permissions/permissions_audit.h"

namespace {

int g_failures = 0;

void Check(bool cond, const char* expr, int line) {
  if (!cond) {
    std::cerr << "FAIL line " << line << ": " << expr << "\n";
    ++g_failures;
  }
}

#define CHECK(expr) Check((expr), #expr, __LINE__)

using namespace boring::permissions;

void TestCatalogAndRiskClassification() {
  const auto types = GetAuditedPermissionTypes();
  CHECK(types.size() == 16);

  // High-risk hardware/sensor/LAN/clipboard grants.
  for (PermissionType pt : {
           PermissionType::kCamera,
           PermissionType::kMicrophone,
           PermissionType::kGeolocation,
           PermissionType::kClipboard,
           PermissionType::kUsb,
           PermissionType::kBluetooth,
           PermissionType::kSerial,
           PermissionType::kHid,
           PermissionType::kLocalNetwork,
       }) {
    CHECK(ClassifyPermissionRisk(pt) == PermissionRiskTier::kHigh);
    CHECK(PermissionRiskTierToString(ClassifyPermissionRisk(pt)) == "high");
    CHECK(PermissionRiskTierDisplayLabel(ClassifyPermissionRisk(pt)) == "High");
  }

  // Medium-risk grants.
  for (PermissionType pt : {
           PermissionType::kNotifications,
           PermissionType::kMidi,
           PermissionType::kPopups,
           PermissionType::kIdleDetection,
           PermissionType::kWindowManagement,
       }) {
    CHECK(ClassifyPermissionRisk(pt) == PermissionRiskTier::kMedium);
    CHECK(PermissionRiskTierToString(ClassifyPermissionRisk(pt)) == "medium");
    CHECK(PermissionRiskTierDisplayLabel(ClassifyPermissionRisk(pt)) == "Medium");
  }

  // Low-risk grants.
  for (PermissionType pt : {
           PermissionType::kAutoplay,
           PermissionType::kJavaScript,
       }) {
    CHECK(ClassifyPermissionRisk(pt) == PermissionRiskTier::kLow);
    CHECK(PermissionRiskTierToString(ClassifyPermissionRisk(pt)) == "low");
    CHECK(PermissionRiskTierDisplayLabel(ClassifyPermissionRisk(pt)) == "Low");
  }

  // ID round-trips and case-insensitivity.
  for (const PermissionTypeMeta& meta : types) {
    auto parsed = PermissionTypeFromId(meta.id);
    CHECK(parsed.has_value() && *parsed == meta.type);
    CHECK(PermissionTypeToId(meta.type) == meta.id);
  }
  CHECK(PermissionTypeFromId("CAMERA") == PermissionType::kCamera);
  CHECK(PermissionTypeFromId("Local_Network") == PermissionType::kLocalNetwork);
  CHECK(!PermissionTypeFromId("unknown_perm").has_value());
  CHECK(!PermissionTypeFromId("").has_value());

  CHECK(BulkRevokeModeFromString("stale") == BulkRevokeMode::kStaleOnly);
  CHECK(BulkRevokeModeFromString("HIGH_RISK") == BulkRevokeMode::kHighRiskOnly);
  CHECK(BulkRevokeModeFromString("single_site") == BulkRevokeMode::kSingleSite);
  CHECK(BulkRevokeModeFromString("all") == BulkRevokeMode::kAllRevocable);
  CHECK(!BulkRevokeModeFromString("bogus").has_value());
}

void TestStalePermissionDetection() {
  const int64_t now = 1766500000LL;
  int64_t days = -99;

  // Exact 60-day boundary is NOT stale; 60d + 1s IS stale.
  CHECK(!IsPermissionStale(now - 60 * kSecondsPerDay, 0, 0, now, 60, &days));
  CHECK(days == 60);

  CHECK(IsPermissionStale(now - 60 * kSecondsPerDay - 1, 0, 0, now, 60, &days));
  CHECK(days == 60);

  CHECK(IsPermissionStale(now - 61 * kSecondsPerDay, 0, 0, now, 60, &days));
  CHECK(days == 61);

  // Uses the MORE recent of last_used and last_visited.
  CHECK(!IsPermissionStale(now - 90 * kSecondsPerDay, now - 10 * kSecondsPerDay,
                           0, now, 60, &days));
  CHECK(days == 10);

  CHECK(!IsPermissionStale(now - 5 * kSecondsPerDay, now - 120 * kSecondsPerDay,
                           0, now, 60, &days));
  CHECK(days == 5);

  // Both last_used and last_visited stale -> stale.
  CHECK(IsPermissionStale(now - 75 * kSecondsPerDay, now - 90 * kSecondsPerDay,
                          now - 2 * kSecondsPerDay, now, 60, &days));
  CHECK(days == 75);

  // Falls back to last_modified only when both last_used and last_visited are 0.
  CHECK(IsPermissionStale(0, 0, now - 95 * kSecondsPerDay, now, 60, &days));
  CHECK(days == 95);

  // Zero timestamps -> unknown (-1), never falsely flagged stale.
  CHECK(!IsPermissionStale(0, 0, 0, now, 60, &days));
  CHECK(days == -1);

  // Future timestamp (clock skew) -> 0 days, not stale.
  CHECK(!IsPermissionStale(now + 3600, 0, 0, now, 60, &days));
  CHECK(days == 0);
}

void TestAuditReportPolicyPreservationAndBulkRevoke() {
  const int64_t now = 1766500000LL;
  std::vector<RawSitePermission> raw;

  // 1. Meet site: fresh Camera (user) + stale Mic (user) + policy Location.
  raw.push_back({"https://meet.example.com:443", "*", "https://meet.example.com",
                 PermissionType::kCamera, true, false, true, false, false,
                 now - 3 * kSecondsPerDay, 0, 0});
  raw.push_back({"https://meet.example.com:443", "*", "https://meet.example.com",
                 PermissionType::kMicrophone, true, false, true, false, false,
                 now - 85 * kSecondsPerDay, 0, 0});
  raw.push_back({"https://meet.example.com:443", "*", "https://meet.example.com",
                 PermissionType::kGeolocation, true, true, false, false, false,
                 now - 120 * kSecondsPerDay, 0, 0});
  // Duplicate user Location for same origin: policy rule MUST win!
  raw.push_back({"https://meet.example.com:443", "*", "https://meet.example.com",
                 PermissionType::kGeolocation, true, false, true, false, false,
                 now - 120 * kSecondsPerDay, 0, 0});

  // 2. Old hardware site: stale USB (user) + fresh Notifications (user).
  raw.push_back({"https://hw.example.org:443", "*", "https://hw.example.org/",
                 PermissionType::kUsb, true, false, true, false, false,
                 0, now - 70 * kSecondsPerDay, 0});
  raw.push_back({"https://hw.example.org:443", "*", "https://hw.example.org/",
                 PermissionType::kNotifications, true, false, true, false, false,
                 now - 2 * kSecondsPerDay, 0, 0});

  // 3. Low-risk site: stale Autoplay (user) + fresh JavaScript (user).
  raw.push_back({"https://media.example.net:443", "*",
                 "  https://media.example.net\r\n  ",
                 PermissionType::kAutoplay, true, false, true, false, false,
                 0, 0, now - 90 * kSecondsPerDay});
  raw.push_back({"https://media.example.net:443", "*",
                 "https://media.example.net",
                 PermissionType::kJavaScript, true, false, true, false, false,
                 now - 1 * kSecondsPerDay, 0, 0});

  // 4. Ignored entries: BLOCK (is_allowed=false), expired, wildcard.
  raw.push_back({"https://blocked.example.com:443", "*",
                 "https://blocked.example.com",
                 PermissionType::kCamera, false, false, true, false, false,
                 now - 90 * kSecondsPerDay, 0, 0});
  raw.push_back({"https://expired.example.com:443", "*",
                 "https://expired.example.com",
                 PermissionType::kClipboard, true, false, true, false, true,
                 now - 90 * kSecondsPerDay, 0, 0});
  raw.push_back({"*", "*", "*",
                 PermissionType::kNotifications, true, false, true, true, false,
                 now - 90 * kSecondsPerDay, 0, 0});

  const PermissionsAuditReport report =
      BuildPermissionsAuditReport(raw, now, /*is_off_the_record=*/false);

  CHECK(!report.is_off_the_record);
  CHECK(report.total_grants == 7);
  CHECK(report.total_sites == 3);
  CHECK(report.high_risk_count == 4);     // Camera, Mic, Location(policy), USB
  CHECK(report.medium_risk_count == 1);   // Notifications
  CHECK(report.low_risk_count == 2);      // Autoplay, JavaScript
  CHECK(report.stale_count == 4);         // Mic, Location(policy), USB, Autoplay
  CHECK(report.revocable_stale_count == 3);  // Excludes policy Location!
  CHECK(report.revocable_high_risk_count == 3);  // Excludes policy Location!
  CHECK(report.policy_managed_count == 1);

  // Verify sorting: high-risk sites first, stale-heavy meet before hw, then low-risk media.
  CHECK(report.sites.size() == 3);
  CHECK(report.sites[0].display_origin == "https://meet.example.com");
  CHECK(report.sites[1].display_origin == "https://hw.example.org");
  CHECK(report.sites[2].display_origin == "https://media.example.net");

  // Verify duplicate user Location did NOT override policy Location.
  bool checked_policy_geo = false;
  for (const auto& g : report.sites[0].grants) {
    if (g.type == PermissionType::kGeolocation) {
      CHECK(g.is_policy_managed);
      CHECK(!g.can_revoke);
      checked_policy_geo = true;
    }
  }
  CHECK(checked_policy_geo);

  // Plan 1: Bulk revoke stale (>60d) -> 3 targets, 1 policy skipped.
  {
    const BulkRevokePlan plan =
        PlanBulkRevoke(report, BulkRevokeMode::kStaleOnly);
    CHECK(!plan.refused_off_the_record);
    CHECK(plan.targets.size() == 3);
    CHECK(plan.skipped_policy_managed == 1);
    for (const auto& t : plan.targets) {
      CHECK(!(t.primary_pattern == "https://meet.example.com:443" &&
              t.type == PermissionType::kGeolocation));
    }
  }

  // Plan 2: Bulk revoke high-risk -> 3 targets, 1 policy skipped.
  {
    const BulkRevokePlan plan =
        PlanBulkRevoke(report, BulkRevokeMode::kHighRiskOnly);
    CHECK(!plan.refused_off_the_record);
    CHECK(plan.targets.size() == 3);
    CHECK(plan.skipped_policy_managed == 1);
  }

  // Plan 3: Single-site revoke on meet.example.com -> 2 user grants, 1 policy skipped.
  {
    const BulkRevokePlan plan = PlanBulkRevoke(
        report, BulkRevokeMode::kSingleSite, "https://meet.example.com:443");
    CHECK(!plan.refused_off_the_record);
    CHECK(plan.targets.size() == 2);
    CHECK(plan.skipped_policy_managed == 1);
  }

  // Plan 4: Single grant revoke on policy Location -> refused (0 targets, 1 skipped).
  {
    const BulkRevokePlan plan = PlanSingleRevoke(
        report, "https://meet.example.com:443", "*",
        PermissionType::kGeolocation);
    CHECK(!plan.refused_off_the_record);
    CHECK(plan.targets.empty());
    CHECK(plan.skipped_policy_managed == 1);
  }

  // Plan 5: Single grant revoke on user Camera -> 1 target.
  {
    const BulkRevokePlan plan = PlanSingleRevoke(
        report, "https://meet.example.com:443", "*", PermissionType::kCamera);
    CHECK(!plan.refused_off_the_record);
    CHECK(plan.targets.size() == 1);
    CHECK(plan.skipped_policy_managed == 0);
  }

  // Plan 6: OTR report marks all grants read-only and refuses every revoke plan.
  {
    const PermissionsAuditReport otr =
        BuildPermissionsAuditReport(raw, now, /*is_off_the_record=*/true);
    CHECK(otr.is_off_the_record);
    CHECK(otr.total_grants == 7);
    CHECK(otr.revocable_stale_count == 0);
    CHECK(otr.revocable_high_risk_count == 0);
    for (const auto& g : otr.grants) {
      CHECK(!g.can_revoke);
    }
    const BulkRevokePlan p1 = PlanBulkRevoke(otr, BulkRevokeMode::kStaleOnly);
    CHECK(p1.refused_off_the_record && p1.targets.empty());
    const BulkRevokePlan p2 = PlanSingleRevoke(
        otr, "https://meet.example.com:443", "*", PermissionType::kCamera);
    CHECK(p2.refused_off_the_record && p2.targets.empty());
  }
}

}  // namespace

int main() {
  TestCatalogAndRiskClassification();
  TestStalePermissionDetection();
  TestAuditReportPolicyPreservationAndBulkRevoke();
  if (g_failures == 0) {
    std::cout << "WAVE22_PERMISSIONS_PROBE_OK\n";
    return 0;
  }
  return 1;
}
"""


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def extract_protection_script() -> str:
    return page_checks.protection_js()


def find_clang_cl() -> Path | None:
    if CHROMIUM_159_CLANG_CL.is_file():
        return CHROMIUM_159_CLANG_CL
    found = shutil.which("clang-cl")
    return Path(found) if found else None


def find_gn() -> Path | None:
    if CHROMIUM_159_GN.is_file():
        return CHROMIUM_159_GN
    found = shutil.which("gn")
    return Path(found) if found else None


def find_chromium_159_gen_dir() -> Path | None:
    primary = CHROMIUM_159_OUT / "gen"
    if (primary / "base" / "debug" / "debugging_buildflags.h").is_file():
        return None
    if (
        CHROMIUM_159_FALLBACK_GEN / "base" / "debug" / "debugging_buildflags.h"
    ).is_file():
        return CHROMIUM_159_FALLBACK_GEN
    return None


def _resolve_chromium_cmd(
    base_cmd: list[str],
    src: Path,
    gen_include: Path | None,
) -> list[str]:
    cmd = check_compile.retarget(base_cmd, src.resolve(), gen_include)
    if "--" in cmd and (
        cmd[0].lower().endswith(("ninja", "ninja.exe")) or cmd[1:3] == ["-t", "msvc"]
    ):
        cmd = cmd[cmd.index("--") + 1 :]
    if "/" in cmd[0] or "\\" in cmd[0]:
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
    cmd.insert(1, f"-I{(CORE / 'chromium_src').resolve().as_posix()}")
    cmd.insert(2, f"-I{CORE.resolve().as_posix()}")
    return cmd


class CompiledPermissionsAuditProbeTest(unittest.TestCase):
    def test_permissions_audit_cpp20_runtime_probe(self) -> None:
        base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
        with tempfile.TemporaryDirectory(prefix="boring-w22e-probe-", dir=base) as td:
            probe_cc = Path(td) / "wave22_permissions_probe.cc"
            probe_cc.write_text(PROBE_SOURCE, encoding="utf-8", newline="\n")
            exe = _probe_cache.build_probe(
                "wave22_permissions_probe",
                [probe_cc, PERMISSIONS_CC],
                include_dirs=[CORE],
            )
            done = subprocess.run(
                [exe],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
            )
            self.assertEqual(
                done.returncode,
                0,
                f"C++20 probe failed:\nSTDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
            )
            self.assertIn("WAVE22_PERMISSIONS_PROBE_OK", done.stdout)


class ProtectionUiPermissionsOtrGpoDohNodeTest(unittest.TestCase):
    def test_node_permissions_audit_otr_gpo_and_doh_polish(self) -> None:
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
    this.htmlFor = '';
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
  appendChild(item) { this.append(item); return item; }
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
  blur() { if (document.activeElement === this) document.activeElement = null; }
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
        else if (sel === 'option' && ch.tagName === 'OPTION') out.push(ch);
        else if (sel === '.perm-site-item' && ch.className.includes('perm-site-item')) out.push(ch);
        else if (sel === '.perm-grant-row' && ch.className.includes('perm-grant-row')) out.push(ch);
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
  'lna-allowlist-box', 'ephemeral-global', 'ephemeral-sites-box',
  'ephemeral-keep-sites-box', 'webstore-state', 'lists-state', 'lists-age',
  'scriptlet-updates', 'scriptlet-state', 'scriptlet-desc',
  'hide-cookies', 'regional', 'regional-lists', 'level-choice',
  'level-standard', 'level-aggressive', 'my-filters', 'save-filters',
  'my-filters-status', 'filter-problems', 'filter-problems-list',
  'update-state', 'update-desc', 'check-update-row', 'check-update',
  'strip-params', 'skip-redirects', 'fingerprint', 'stop-takeovers',
  'warn-scam-tricks', 'no-bypass', 'confirm-off', 'keep-on', 'turn-off',
  'hide-ads', 'connections-own', 'user-list-rows', 'user-list-address',
  'add-user-list', 'user-list-status', 'connections-apps', 'connections-hosts',
  'memory-saver', 'memory-saver-desc', 'memory-level', 'memory-moderate',
  'memory-balanced', 'memory-maximum', 'never-sleep-state', 'never-sleep',
  'reading-comfort-title', 'reading-comfort-box', 'backup-sync-auto-box',
  'status',
]) seed(id);

const document = {
  activeElement: null,
  getElementById(id) { return byId.get(id) || null; },
  createElement(tag) { return new FakeElement(tag); },
  createElementNS(ns, tag) { return new FakeElement(tag); },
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

const presets = [
  {id: 'quad9', label: 'Quad9 Filtered', host: 'dns.quad9.net', filtersThreats: true, isDefault: true},
  {id: 'cloudflare', label: 'Cloudflare (1.1.1.1)', host: 'cloudflare-dns.com', filtersThreats: false, isDefault: false},
  {id: 'mullvad', label: 'Mullvad DNS', host: 'dns.mullvad.net', filtersThreats: false, isDefault: false},
];

function makeAudit(isOtr) {
  return {
    isOffTheRecord: !!isOtr,
    auditedAtEpochSec: 1766500000,
    staleThresholdDays: 60,
    totalGrants: 3,
    totalSites: 2,
    highRiskCount: 2,
    mediumRiskCount: 1,
    lowRiskCount: 0,
    staleCount: 2,
    revocableStaleCount: isOtr ? 0 : 1,
    revocableHighRiskCount: isOtr ? 0 : 1,
    policyManagedCount: 1,
    sites: [
      {
        displayOrigin: 'https://meet.example.com',
        primaryPattern: 'https://meet.example.com:443',
        highestRisk: 'high',
        highestRiskLabel: 'High',
        staleCount: 2,
        policyManagedCount: 1,
        revocableCount: isOtr ? 0 : 1,
        grants: [
          {
            primaryPattern: 'https://meet.example.com:443',
            secondaryPattern: '*',
            displayOrigin: 'https://meet.example.com',
            typeId: 'camera',
            typeLabel: 'Camera',
            riskTier: 'high',
            riskLabel: 'High',
            isPolicyManaged: false,
            canRevoke: !isOtr,
            isStale: true,
            daysSinceActivity: 75,
          },
          {
            primaryPattern: 'https://meet.example.com:443',
            secondaryPattern: '*',
            displayOrigin: 'https://meet.example.com',
            typeId: 'geolocation',
            typeLabel: 'Location',
            riskTier: 'high',
            riskLabel: 'High',
            isPolicyManaged: true,
            canRevoke: false,
            isStale: true,
            daysSinceActivity: 110,
          },
        ],
      },
      {
        displayOrigin: 'https://xss-<img src=x onerror=alert(1)>.example.org',
        primaryPattern: 'https://xss.example.org:443',
        highestRisk: 'medium',
        highestRiskLabel: 'Medium',
        staleCount: 0,
        policyManagedCount: 0,
        revocableCount: isOtr ? 0 : 1,
        grants: [
          {
            primaryPattern: 'https://xss.example.org:443',
            secondaryPattern: '*',
            displayOrigin: 'https://xss-<img src=x onerror=alert(1)>.example.org',
            typeId: 'notifications',
            typeLabel: 'Notifications',
            riskTier: 'medium',
            riskLabel: 'Medium',
            isPolicyManaged: false,
            canRevoke: !isOtr,
            isStale: false,
            daysSinceActivity: 4,
          },
        ],
      },
    ],
  };
}

function makeBaseState(overrides) {
  return Object.assign({
    scam: 'ready', scamProblem: '', ads: 'ready', adsProblem: '',
    offSites: [], webStore: 'on', connections: [], userLists: [{id: 0, url: 'https://lists.example.org/a.txt', host: 'lists.example.org', updated: 0, error: '', busy: false}],
    apps: [], ai: {on: false, label: 'Off', host: '', canTurnOff: false},
    passwords: {show: false, stopped: false, canChange: false},
    folder: {available: true, dir: '', on: false, waiting: false, loading: false, savedAt: 0, error: '', message: '', changes: []},
    folderSync: {available: true, enabled: false, autoSync: true, dir: '', unlocked: false, syncing: false, state: 'disabled', statusLabel: 'Off', message: '', deviceId: '', lastSyncTimeMs: 0, syncCount: 0},
    isOffTheRecord: false,
    stopTakeovers: true, stopTakeoversManaged: false,
    warnScamTricks: true, warnScamTricksManaged: false,
    noBypass: false, noBypassManaged: false,
    hideSponsored: true,
    listDays: 0, listUpdates: true, listUpdatesManaged: false, listUpdatesAvailable: true,
    httpsFirst: true, httpsBalanced: true, webrtc: 'default_public_interface_only',
    stripParams: true, stripParamsManaged: false,
    skipRedirects: true, skipRedirectsManaged: false,
    fingerprint: true, fingerprintManaged: false,
    hideCookies: true, hideCookiesManaged: false,
    ephemeralGlobalManaged: false,
    update: 'ready', updateAuto: true, version: '1.0.0',
    level: 0, levelManaged: false, customRules: '',
    memory: {available: true, on: true, level: 1, managed: false},
    neverSleep: [],
    scriptletStatus: {enabled: true, available: true, managed: false, isOffTheRecord: false},
    ephemeralStorage: {globalEnabled: false, globalManaged: false, keepSitesManaged: false, isOffTheRecord: false, ephemeralSites: [], keepSites: ['bank.example.com']},
    permissionsAudit: makeAudit(false),
    backupSyncAuto: {isOffTheRecord: false, managedDisabled: false, enabled: false, state: 'disabled', intervalMinutes: 30, message: ''},
    privacyControls: {
      isOffTheRecord: false,
      webrtcPolicy: 'default_public_interface_only',
      webrtcManaged: false, webrtcCanChange: true,
      fingerprintManaged: false, fingerprintCanChange: true, lnaCanChange: true,
      fingerprintAllowlist: [], lnaAllowlist: [], maxAllowlistEntries: 128,
      dohMode: 'off', dohServer: 'cloudflare-dns.com',
      dohTemplate: 'https://cloudflare-dns.com/dns-query',
      dohProviderId: 'cloudflare', dohIsQuad9: false,
      dohManaged: false, dohModeManaged: false, dohTemplatesManaged: false,
      dohIsOffTheRecord: false, dohCanChange: true,
      dohProviderLabel: 'Off', dohPresets: presets,
      echActive: false, echStatusLabel: 'Limited (Secure DNS off)',
      dohCaptivePortalBanner: true,
    },
  }, overrides || {});
}

// 1. Partial DOM null-safety: loadProtection works when #permissions-audit-box is absent!
window.loadProtection(makeBaseState());

// 2. Now mount #permissions-audit-box and verify full interactive audit UI.
seed('permissions-audit-box');
sent.length = 0;
window.loadProtection(makeBaseState());

assert(byId.get('permissions-audit-badge').textContent === '3 grants', 'badge count');
assert(byId.get('permissions-audit-summary').textContent.includes('2 sites'), 'summary sites');
assert(byId.get('permissions-audit-summary').textContent.includes('2 high-risk'), 'summary high');
assert(byId.get('permissions-audit-summary').textContent.includes('2 stale (>60d)'), 'summary stale');
assert(byId.get('permissions-audit-summary').textContent.includes('1 managed by policy'), 'summary policy');
assert(byId.get('permissions-audit-otr-note').hidden === true, 'normal window hides OTR note');

const siteItems = byId.get('permissions-audit-list').querySelectorAll('.perm-site-item');
assert(siteItems.length === 2, '2 site items rendered');
const meetGrants = siteItems[0].querySelectorAll('.perm-grant-row');
assert(meetGrants.length === 2, '2 grants on meet site');
const camBtn = meetGrants[0].querySelector('button');
const geoBtn = meetGrants[1].querySelector('button');
assert(camBtn.disabled === false && camBtn.textContent === 'Revoke', 'user camera grant revocable');
assert(geoBtn.disabled === true && geoBtn.textContent === 'Policy locked', 'policy location grant locked');

// Single grant revoke sends boringRevokeSitePermission.
sent.length = 0;
camBtn.click();
assert(
  sent.some(([m, a]) => m === 'boringRevokeSitePermission' && a[0] === 'https://meet.example.com:443' && a[1] === '*' && a[2] === 'camera'),
  'boringRevokeSitePermission sent'
);
// Clicking locked policy button sends nothing.
sent.length = 0;
geoBtn.click();
assert(sent.length === 0, 'policy locked button sends nothing');

// Filter to stale -> only meet site with 2 stale grants shown.
byId.get('permissions-filter-stale').click();
assert(byId.get('permissions-audit-list').querySelectorAll('.perm-site-item').length === 1, 'stale filter shows 1 site');
byId.get('permissions-filter-all').click();
assert(byId.get('permissions-audit-list').querySelectorAll('.perm-site-item').length === 2, 'all filter restores 2 sites');

// Bulk revoke stale & high-risk + refresh buttons.
sent.length = 0;
byId.get('permissions-revoke-stale').click();
assert(
  sent.some(([m, a]) => m === 'boringBulkRevokePermissions' && a[0] === 'stale' && a[1] === ''),
  'bulk revoke stale sent'
);
sent.length = 0;
byId.get('permissions-revoke-high').click();
assert(
  sent.some(([m, a]) => m === 'boringBulkRevokePermissions' && a[0] === 'high_risk' && a[1] === ''),
  'bulk revoke high_risk sent'
);
sent.length = 0;
byId.get('permissions-refresh').click();
assert(sent.some(([m]) => m === 'boringGetPermissionsAudit'), 'refresh sent');

// Revoke result status renders policy-kept note cleanly.
window.showPermissionsRevokeResult({
  ok: true,
  revokedCount: 1,
  skippedPolicyManaged: 1,
  error: '',
  state: makeAudit(false),
});
assert(
  byId.get('permissions-audit-status').textContent.includes('Revoked 1 permission (1 policy-managed kept).'),
  'revoke status text: ' + byId.get('permissions-audit-status').textContent
);

// 3. DoH UI Polish (#460 §1.13): provider-aware captive portal button & status.
const toggleDns = byId.get('doh-captive-toggle-dns');
assert(toggleDns.textContent === 'Restore Cloudflare Secure DNS', 'Cloudflare restore button: ' + toggleDns.textContent);
sent.length = 0;
toggleDns.click();
assert(byId.get('status').textContent === 'Restoring Cloudflare Secure DNS.', 'Cloudflare restore say: ' + byId.get('status').textContent);

// Mullvad restore button.
window.showPrivacyControls(Object.assign({}, makeBaseState().privacyControls, {
  dohMode: 'off', dohProviderId: 'mullvad', dohServer: 'dns.mullvad.net',
}));
assert(toggleDns.textContent === 'Restore Mullvad Secure DNS', 'Mullvad restore button');

// Custom restore button.
window.showPrivacyControls(Object.assign({}, makeBaseState().privacyControls, {
  dohMode: 'off', dohProviderId: 'custom', dohServer: 'dns.nextdns.io',
}));
assert(toggleDns.textContent === 'Restore Custom Secure DNS', 'Custom restore button');

// Press Enter in doh-custom-input with Quad9 URL while focused -> syncs <select> to 'quad9'!
const sel = byId.get('doh-provider-select');
const customInput = byId.get('doh-custom-input');
const customRow = byId.get('doh-custom-row');
document.activeElement = null;
sel.value = 'custom';
sel.dispatch('change');
assert(customRow.hidden === false, 'custom row visible');
customInput.focus();
customInput.value = 'https://dns.quad9.net/dns-query';
sent.length = 0;
customInput.dispatch('keydown', {key: 'Enter'});
assert(
  sent.some(([m, a]) => m === 'setDohProvider' && a[0] === 'custom' && a[1] === 'https://dns.quad9.net/dns-query'),
  'Enter submitted custom URL'
);
assert(document.activeElement === customInput, 'input still focused before server reply');
// Simulate server reply resolving preset URL to quad9 while input still focused.
window.showDohProviderStatus('Secure DNS provider updated.', true);
window.showPrivacyControls(Object.assign({}, makeBaseState().privacyControls, {
  dohMode: 'secure', dohProviderId: 'quad9', dohIsQuad9: true,
  dohServer: 'dns.quad9.net', dohTemplate: 'https://dns.quad9.net/dns-query',
  dohProviderLabel: 'Quad9 secure',
}));
assert(sel.value === 'quad9', 'select synced back to quad9 on Enter: ' + sel.value);
assert(customRow.hidden === true, 'custom row hidden after preset sync');

// Server rejection while focused preserves custom input so user can fix typo.
sel.value = 'custom';
sel.dispatch('change');
customInput.focus();
customInput.value = 'https://127.0.0.1/dns-query';
customInput.dispatch('keydown', {key: 'Enter'});
window.showDohProviderStatus('Private IP not allowed.', false);
window.showPrivacyControls(Object.assign({}, makeBaseState().privacyControls, {
  dohMode: 'secure', dohProviderId: 'quad9', dohIsQuad9: true,
}));
assert(sel.value === 'custom', 'select stayed custom after server error');
assert(customRow.hidden === false, 'custom row stayed open after server error');

// 4. GPO *Managed enforcement disables all policy-controlled toggles & ephemeral keep-sites.
window.loadProtection(makeBaseState({
  stopTakeoversManaged: true,
  warnScamTricksManaged: true,
  noBypassManaged: true,
  stripParamsManaged: true,
  skipRedirectsManaged: true,
  fingerprintManaged: true,
  hideCookiesManaged: true,
  levelManaged: true,
  ephemeralGlobalManaged: true,
  scriptletStatus: {enabled: true, available: true, managed: true, isOffTheRecord: false},
  ephemeralStorage: {
    globalEnabled: true, globalManaged: true, keepSitesManaged: true,
    isOffTheRecord: false, ephemeralSites: [], keepSites: ['bank.example.com'],
  },
}));
for (const id of [
  'stop-takeovers', 'warn-scam-tricks', 'no-bypass', 'strip-params',
  'skip-redirects', 'fingerprint', 'hide-cookies', 'level-standard',
  'level-aggressive', 'scriptlet-updates', 'ephemeral-global',
  'ephemeral-keep-sites-input', 'ephemeral-keep-sites-add',
]) {
  assert(byId.get(id).disabled === true, 'GPO managed control must be disabled: ' + id);
}
assert(
  byId.get('ephemeral-keep-sites-status').textContent.includes('policy'),
  'ephemeral keep-sites policy notice shown'
);

// 5. OTR disables permissions revokes, backup preview/export/restore, allowlists, and user lists.
window.loadProtection(makeBaseState({
  isOffTheRecord: true,
  permissionsAudit: makeAudit(true),
  backupSyncAuto: {isOffTheRecord: true, managedDisabled: false, enabled: false, state: 'paused', intervalMinutes: 30, message: ''},
  ephemeralStorage: {
    globalEnabled: false, globalManaged: false, keepSitesManaged: false,
    isOffTheRecord: true, ephemeralSites: [], keepSites: [],
  },
  privacyControls: Object.assign({}, makeBaseState().privacyControls, {
    isOffTheRecord: true, dohIsOffTheRecord: true, dohCanChange: false,
    fingerprintCanChange: false, lnaCanChange: false,
  }),
}));
assert(byId.get('permissions-audit-otr-note').hidden === false, 'OTR note shown in permissions audit');
assert(byId.get('permissions-revoke-stale').disabled === true, 'OTR disables revoke stale');
assert(byId.get('permissions-revoke-high').disabled === true, 'OTR disables revoke high');
assert(byId.get('backup-preview-btn').disabled === true, 'OTR disables backup preview (#483)');
assert(byId.get('backup-export-btn').disabled === true, 'OTR disables backup export');
assert(byId.get('backup-restore-btn').disabled === true, 'OTR disables backup restore');
assert(byId.get('fp-allowlist-input').disabled === true, 'OTR disables fp allowlist');
assert(byId.get('lna-allowlist-input').disabled === true, 'OTR disables lna allowlist');
assert(byId.get('ephemeral-sites-input').disabled === true, 'OTR disables ephemeral sites');
assert(byId.get('ephemeral-keep-sites-input').disabled === true, 'OTR disables ephemeral keep sites');
assert(byId.get('add-user-list').disabled === true, 'OTR disables add user list');
for (const btn of byId.get('user-list-rows').querySelectorAll('button')) {
  assert(btn.disabled === true, 'OTR disables remove user list');
}
for (const btn of byId.get('permissions-audit-list').querySelectorAll('button')) {
  assert(btn.disabled === true, 'OTR disables all per-site/per-grant revoke buttons');
}

console.log('WAVE22E_UI_OK');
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
        self.assertEqual(done.stdout.strip(), "WAVE22E_UI_OK")


class SecurityContractsHygieneAndBuildTest(unittest.TestCase):
    def test_otr_gpo_doh_and_permissions_bridge_contracts(self) -> None:
        prot = read(PROTECTION_UI_CC)
        srh = read(SITE_RULES_CC)
        bridge = read(PERMISSIONS_BRIDGE_IMPL_CC)

        # Quad9 strictly outside function load(s) (test_phone_banner.py guardrail).
        prot_js = page_checks.protection_js()
        load_start = prot_js.index("function load(s) {")
        load_end = prot_js.index("function say(", load_start)
        self.assertNotIn("Quad9", prot_js[load_start:load_end])
        self.assertNotIn("innerHTML", prot)
        self.assertNotIn("innerHTML", prot_js)
        self.assertNotIn("insertAdjacentHTML", prot)
        self.assertNotIn("insertAdjacentHTML", prot_js)

        # Hardcoded captive-portal Quad9 strings removed.
        self.assertNotIn("'Restore Quad9 Secure DNS'", prot_js)
        self.assertNotIn("'Restoring Quad9 Secure DNS.'", prot_js)

        # All 15 GPO *Managed flags exported in protection_ui.cc HandleGet.
        for key in (
            '"stopTakeoversManaged"',
            '"warnScamTricksManaged"',
            '"noBypassManaged"',
            '"listUpdatesManaged"',
            '"scriptletHotUpdatesManaged"',
            '"levelManaged"',
            '"fingerprintManaged"',
            '"stripParamsManaged"',
            '"skipRedirectsManaged"',
            '"hideCookiesManaged"',
            '"ephemeralGlobalManaged"',
            '"webAppInstallApisManaged"',
            '"selfHostSyncManaged"',
            '"containerProxyManaged"',
            '"updatesManaged"',
        ):
            self.assertIn(key, prot, f"Missing GPO managed export {key}")

        # OTR guards in protection_ui.cc handlers.
        for fn_name in (
            "void HandleSetAutoUpdate(",
            "void HandleRemoveUserList(",
            "void HandleAddPrivacyAllowlist(",
            "void HandleAddFingerprintAllowlist(",
            "void HandleAddEphemeralSiteToPref(",
            "void HandleAddEphemeralKeepSite(",
            "void HandlePreviewProfileBackup(",
        ):
            idx = prot.index(fn_name)
            body = prot[idx : idx + 900]
            self.assertIn(
                "IsOffTheRecord()",
                body,
                f"Missing OTR guard in protection_ui.cc {fn_name}",
            )

        # GPO bypass closure in HandleAddEphemeralKeepSite.
        keep_idx = prot.index("void HandleAddEphemeralKeepSite(")
        keep_body = prot[keep_idx : keep_idx + 1200]
        self.assertIn("IsManagedPreference(prefs::kBoringEphemeralGlobal)", keep_body)

        # OTR guards in site_rules_handler.cc including PreviewProfileBackupOnWorker (#483).
        for fn_name in (
            "void SiteRulesHandler::HandleSet(",
            "void SiteRulesHandler::HandleAddFingerprintAllowlist(",
            "void SiteRulesHandler::HandleAddLnaAllowlist(",
            "void SiteRulesHandler::HandleProfileBackupPreview(",
            "base::DictValue PreviewProfileBackupOnWorker(",
        ):
            idx = srh.index(fn_name)
            body = srh[idx : idx + 900]
            self.assertTrue(
                "IsOffTheRecord()" in body or "is_off_the_record" in body,
                f"Missing OTR guard in site_rules_handler.cc {fn_name}",
            )

        # Handler message names registered in both protection_ui.cc and site_rules_handler.cc.
        for msg in (
            '"boringGetPermissionsAudit"',
            '"boringRevokeSitePermission"',
            '"boringBulkRevokePermissions"',
        ):
            self.assertIn(msg, prot)
            self.assertIn(msg, srh)

        # Chromium permissions bridge invariants.
        for needle in (
            "HostContentSettingsMapFactory::GetForProfile",
            "GetSettingsForOneType",
            "ClearSettingsForOneTypeWithPredicate",
            "SettingSource::kPolicy",
            "SettingSource::kUser",
            "IsOffTheRecord()",
            "ContentSettingsType::MEDIASTREAM_CAMERA",
            "ContentSettingsType::MEDIASTREAM_MIC",
            "ContentSettingsType::GEOLOCATION",
            "ContentSettingsType::NOTIFICATIONS",
            "ContentSettingsType::CLIPBOARD_READ_WRITE",
            "ContentSettingsType::USB_GUARD",
            "ContentSettingsType::BLUETOOTH_GUARD",
            "ContentSettingsType::SERIAL_GUARD",
            "ContentSettingsType::HID_GUARD",
            "ContentSettingsType::MIDI_SYSEX",
            "ContentSettingsType::AUTOPLAY",
            "ContentSettingsType::POPUPS",
            "ContentSettingsType::JAVASCRIPT",
            "ContentSettingsType::LOCAL_NETWORK_ACCESS",
            "ContentSettingsType::LOCAL_NETWORK",
        ):
            self.assertIn(needle, bridge)

    def test_pure_cpp20_hygiene_gn_format_and_patch_budget(self) -> None:
        # Pure C++20 permissions_audit has ZERO Chromium deps.
        for path in (PERMISSIONS_H, PERMISSIONS_CC, PERMISSIONS_BRIDGE_H):
            text = read(path)
            for forbidden in (
                '#include "base/',
                '#include "chrome/',
                '#include "content/',
                '#include "net/',
                '#include "url/',
            ):
                self.assertNotIn(forbidden, text, f"{forbidden} in {path.name}")

        perm_gn = read(PERMISSIONS_GN)
        self.assertIn('source_set("permissions_audit")', perm_gn)
        self.assertIn('source_set("permissions")', perm_gn)
        perm_gn_code = "\n".join(line.split("#", 1)[0] for line in perm_gn.splitlines())
        self.assertNotIn("//chrome/", perm_gn_code)
        self.assertNotIn("//content/", perm_gn_code)

        prot_gn = read(PROTECTION_GN)
        self.assertIn('"//components/boring/permissions"', prot_gn)

        gn_exe = find_gn()
        if gn_exe is not None:
            for gn_file in (PERMISSIONS_GN, PROTECTION_GN):
                done = subprocess.run(
                    [str(gn_exe), "format", "--dry-run", str(gn_file)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=30,
                    check=False,
                )
                self.assertEqual(
                    done.returncode,
                    0,
                    f"gn format --dry-run failed on {gn_file}: {done.stdout}{done.stderr}",
                )

        # Patch budget: active_patches <= 74, 0 budget violations.
        report = patch_budget.analyze_patch_tree(CORE / "patches")
        self.assertLessEqual(report["summary"]["active_patches"], 74)
        self.assertTrue(report["check"]["passed"])
        self.assertEqual(report["check"]["violations"], [])

    def test_zero_em_dashes_zero_boms_zero_forbidden_word_and_connections(
        self,
    ) -> None:
        files = (
            PERMISSIONS_H,
            PERMISSIONS_CC,
            PERMISSIONS_BRIDGE_H,
            PERMISSIONS_GN,
            PERMISSIONS_BRIDGE_IMPL_CC,
            PROTECTION_UI_CC,
            SITE_RULES_H,
            SITE_RULES_CC,
            PROTECTION_GN,
            Path(__file__).resolve(),
        )
        forbidden = "sen" + "ior"
        legacy_pref = f"boring.{forbidden}_safe_mode"
        for path in files:
            raw = path.read_bytes()
            self.assertGreater(len(raw), 0, f"Zero-byte file: {path}")
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM in {path}")
            text = raw.decode("utf-8")
            if path != Path(__file__).resolve():
                self.assertIsNone(EM_DASH_RE.search(text), f"em dash in {path}")
            cleaned = text.replace(legacy_pref, "")
            self.assertNotRegex(
                cleaned, rf"(?i)\b{forbidden}\b", f"forbidden word in {path}"
            )

        self.assertEqual(check_connections.check(CORE), [])

    def test_clang_cl_strict_standalone_syntax_check(self) -> None:
        clang_cl = find_clang_cl()
        if not clang_cl:
            self.skipTest("clang-cl is not installed here")
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("Visual Studio 2022 headers are not installed here")
        env, _cl = _probe_cache._vcvars_env(vcvars)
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
            "/clang:-Wshadow",
            "/clang:-Werror",
            f"/I{CORE}",
            str(PERMISSIONS_CC),
        ]
        done = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
            check=False,
        )
        self.assertEqual(
            done.returncode,
            0,
            f"standalone clang-cl /Zs /WX failed on permissions_audit.cc:\n"
            f"{done.stdout}\n{done.stderr}",
        )

    def test_clang_cl_strict_chromium_159_syntax_check(self) -> None:
        if not (CHROMIUM_159_OUT / "build.ninja").is_file():
            self.skipTest(f"Chromium 159 build.ninja not found in {CHROMIUM_159_OUT}")
        gen_include = find_chromium_159_gen_dir()
        if (
            gen_include is None
            and not (
                CHROMIUM_159_OUT / "gen" / "base" / "debug" / "debugging_buildflags.h"
            ).is_file()
        ):
            self.skipTest("Chromium 159 generated headers not present")

        targets = (
            (
                PERMISSIONS_CC,
                "obj/components/boring/privacy/privacy/tracking_params.obj",
            ),
            (PERMISSIONS_BRIDGE_IMPL_CC, "obj/chrome/browser/core/privacy_bridge.obj"),
            (
                SITE_RULES_CC,
                "obj/components/boring/protection/protection/site_rules_handler.obj",
            ),
            (
                PROTECTION_UI_CC,
                "obj/components/boring/protection/protection/protection_ui.obj",
            ),
        )
        for src, like_obj in targets:
            with self.subTest(source=src.name):
                base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, like_obj)
                cmd = _resolve_chromium_cmd(base_cmd, src, gen_include)
                cmd.extend(
                    [
                        "/WX",
                        "/clang:-Wexit-time-destructors",
                        "/clang:-Wshadow",
                    ]
                )
                done = subprocess.run(
                    cmd,
                    cwd=CHROMIUM_159_OUT,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=180,
                    check=False,
                )
                self.assertEqual(
                    done.returncode,
                    0,
                    f"Chromium 159 clang-cl /Zs /WX failed on {src.name}:\n"
                    f"STDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
                )


if __name__ == "__main__":
    unittest.main()
