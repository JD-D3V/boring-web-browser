#!/usr/bin/env python3
"""Offline tests for Wave 20B: DoH Provider Picker UI + Live Runtime Extension
Safety Auditor on chrome://boring-protection.

Compiles and executes the real production C++20 modules directly:
  - components/boring/privacy/doh_providers.cc
  - components/boring/webstore/extension_auditor.cc (+ webstore_integrity.cc)

Also verifies:
  - Interactive Node DOM tests for `#doh-ech-box` provider picker (presets,
    NextDNS/custom validation, Apply/Reset, managed policy, OTR) and
    `showApps()` runtime extension safety badges (`Low`, `Caution`, `High`)
    with strict `innerHTML` ban
  - `test_phone_banner.py` guardrail: `"Quad9"` strictly outside `function load(s)`
  - `privacy_bridge.cc` dual validation (`ValidateCustomDohTemplate` +
    `net::DnsOverHttpsConfig::FromString`), `IsManagedPreference` checks for
    both mode & templates, and OTR enforcement
  - `gn format --dry-run` rc=0 on `privacy/BUILD.gn`, `webstore/BUILD.gn`,
    and `protection/BUILD.gn`
  - Standalone and real Chromium 159 `clang-cl /Zs /WX` syntax verification on
    all 5 production `.cc` files
  - Zero em dashes, zero BOMs, zero forbidden word, zero patches modified,
    `check_connections.py` clean

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave20_doh_and_ext_auditor.py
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
REPO = CORE.parent
BORING = CORE / "components" / "boring"

PRIVACY_DIR = BORING / "privacy"
WEBSTORE_DIR = BORING / "webstore"
PROTECTION_DIR = BORING / "protection"

DOH_H = PRIVACY_DIR / "doh_providers.h"
DOH_CC = PRIVACY_DIR / "doh_providers.cc"
PRIVACY_STATE_H = PRIVACY_DIR / "privacy_state.h"
PRIVACY_GN = PRIVACY_DIR / "BUILD.gn"
PRIVACY_BRIDGE_CC = (
    CORE / "chromium_src" / "chrome" / "browser" / "boring" / "privacy_bridge.cc"
)

AUDITOR_H = WEBSTORE_DIR / "extension_auditor.h"
AUDITOR_CC = WEBSTORE_DIR / "extension_auditor.cc"
INTEGRITY_CC = WEBSTORE_DIR / "webstore_integrity.cc"
WEBSTORE_GN = WEBSTORE_DIR / "BUILD.gn"

PROTECTION_UI_CC = PROTECTION_DIR / "protection_ui.cc"
SITE_RULES_H = PROTECTION_DIR / "site_rules_handler.h"
SITE_RULES_CC = PROTECTION_DIR / "site_rules_handler.cc"
PROTECTION_GN = PROTECTION_DIR / "BUILD.gn"
CONNECTIONS_JSON = PROTECTION_DIR / "connections.json"
CONNECTIONS_DATA_H = PROTECTION_DIR / "connections_data.h"
PRIVACY_HTML = REPO / "docs" / "download" / "privacy.html"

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

EM_DASH_RE = re.compile(r"(?:\u2014|&mdash;|&#8212;|&#x2014;|\\u2014)", re.IGNORECASE)

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import check_connections  # noqa: E402
import page_checks  # noqa: E402

PROBE_SOURCE = r"""
#include <iostream>
#include <string>
#include <vector>

#include "components/boring/privacy/doh_providers.h"
#include "components/boring/webstore/extension_auditor.h"

namespace {

int g_failures = 0;

void Check(bool cond, const char* expr, int line) {
  if (!cond) {
    std::cerr << "FAIL line " << line << ": " << expr << "\n";
    ++g_failures;
  }
}

#define CHECK(expr) Check((expr), #expr, __LINE__)

void TestDohProviders() {
  const auto presets = boring::GetDohProviderPresets();
  CHECK(presets.size() == 3);
  const auto& def = boring::DefaultDohProvider();
  CHECK(def.id == "quad9");
  CHECK(def.host == "dns.quad9.net");
  CHECK(def.uri_template == "https://dns.quad9.net/dns-query");
  CHECK(def.filters_threats);
  CHECK(def.is_default);

  const auto* q9 = boring::LookupDohProviderById("QUAD9");
  CHECK(q9 != nullptr && q9->host == "dns.quad9.net");
  const auto* cf = boring::LookupDohProviderById("cloudflare");
  CHECK(cf != nullptr && cf->host == "cloudflare-dns.com");
  CHECK(cf != nullptr && cf->uri_template == "https://cloudflare-dns.com/dns-query");
  CHECK(cf != nullptr && !cf->filters_threats);
  const auto* mv = boring::LookupDohProviderById("Mullvad");
  CHECK(mv != nullptr && mv->host == "dns.mullvad.net");
  CHECK(mv != nullptr && mv->uri_template == "https://dns.mullvad.net/dns-query");
  CHECK(mv != nullptr && !mv->filters_threats);
  CHECK(boring::LookupDohProviderById("custom") == nullptr);
  CHECK(boring::LookupDohProviderById("") == nullptr);
  CHECK(boring::LookupDohProviderById("unknown") == nullptr);

  // Identification from configured templates.
  CHECK(boring::IdentifyDohProviderFromTemplate("").empty());
  CHECK(boring::IdentifyDohProviderFromTemplate("   \t\n ").empty());
  CHECK(boring::IdentifyDohProviderFromTemplate(
            "https://dns.quad9.net/dns-query") == "quad9");
  CHECK(boring::IdentifyDohProviderFromTemplate(
            "https://DNS.QUAD9.NET:443/dns-query{?dns}") == "quad9");
  CHECK(boring::IdentifyDohProviderFromTemplate(
            "https://cloudflare-dns.com/dns-query{?dns}") == "cloudflare");
  CHECK(boring::IdentifyDohProviderFromTemplate(
            "https://dns.mullvad.net/dns-query") == "mullvad");
  CHECK(boring::IdentifyDohProviderFromTemplate(
            "https://dns10.quad9.net/dns-query") == "custom");
  CHECK(boring::IdentifyDohProviderFromTemplate(
            "https://dns.nextdns.io/a1b2c3") == "custom");
  CHECK(boring::IdentifyDohProviderFromTemplate(
            "https://dns.quad9.net/dns-query https://cloudflare-dns.com/dns-query") ==
        "custom");

  // Valid custom templates.
  {
    const auto r = boring::ValidateCustomDohTemplate(
        "https://DNS.NEXTDNS.IO:443/AbC123");
    CHECK(r.valid);
    CHECK(r.error == boring::DohTemplateError::kOk);
    CHECK(r.host == "dns.nextdns.io");
    CHECK(r.normalized_template == "https://dns.nextdns.io/AbC123");
  }
  {
    const auto r = boring::ValidateCustomDohTemplate(
        "https://doh.example.org/dns-query{?dns}");
    CHECK(r.valid);
    CHECK(r.normalized_template == "https://doh.example.org/dns-query{?dns}");
  }
  {
    const auto r = boring::ValidateCustomDohTemplate(
        "https://doh.example.org:8443/query?profile=work{&dns}");
    CHECK(r.valid);
    CHECK(r.normalized_template ==
          "https://doh.example.org:8443/query?profile=work{&dns}");
  }
  {
    const auto r = boring::ValidateCustomDohTemplate(
        "https://1.1.1.1/dns-query{?dns}");
    CHECK(r.valid);
    CHECK(r.host == "1.1.1.1");
  }
  {
    const auto r = boring::ValidateCustomDohTemplate(
        "https://9.9.9.9/dns-query");
    CHECK(r.valid);
    CHECK(r.host == "9.9.9.9");
  }
  {
    const auto r = boring::ValidateCustomDohTemplate(
        "https://[2620:FE::FE]/dns-query{?dns}");
    CHECK(r.valid);
    CHECK(r.host == "2620:fe::fe");
    CHECK(r.normalized_template == "https://[2620:fe::fe]/dns-query{?dns}");
  }

  // Rejected invalid/dangerous templates.
  CHECK(boring::ValidateCustomDohTemplate("").error ==
        boring::DohTemplateError::kEmptyOrTooLong);
  CHECK(boring::ValidateCustomDohTemplate(
            "https://doh.example.org/" + std::string(520, 'a'))
            .error == boring::DohTemplateError::kEmptyOrTooLong);
  CHECK(boring::ValidateCustomDohTemplate(
            "http://dns.quad9.net/dns-query")
            .error == boring::DohTemplateError::kInsecureScheme);
  CHECK(boring::ValidateCustomDohTemplate(
            "HTTP://dns.quad9.net/dns-query")
            .error == boring::DohTemplateError::kInsecureScheme);
  CHECK(boring::ValidateCustomDohTemplate(
            "ftp://dns.example.org/dns-query")
            .error == boring::DohTemplateError::kInvalidScheme);
  CHECK(boring::ValidateCustomDohTemplate("javascript:alert(1)").error ==
        boring::DohTemplateError::kInvalidScheme);
  CHECK(boring::ValidateCustomDohTemplate(
            "https://user:pass@dns.example.org/dns-query")
            .error == boring::DohTemplateError::kEmbeddedCredentials);
  CHECK(boring::ValidateCustomDohTemplate(
            "https://token@dns.example.org/dns-query")
            .error == boring::DohTemplateError::kEmbeddedCredentials);
  CHECK(boring::ValidateCustomDohTemplate(
            "https://dns.quad9.net/dns-query ")
            .error == boring::DohTemplateError::kInvalidCharacters);
  CHECK(boring::ValidateCustomDohTemplate(
            "https://dns.quad9.net/dns-query\r\nX:1")
            .error == boring::DohTemplateError::kInvalidCharacters);
  CHECK(boring::ValidateCustomDohTemplate(
            "https://a.example.org/dns https://b.example.org/dns")
            .error == boring::DohTemplateError::kInvalidCharacters);
  CHECK(boring::ValidateCustomDohTemplate(
            "https://dns.example.org/dns-query#frag")
            .error == boring::DohTemplateError::kInvalidCharacters);
  CHECK(boring::ValidateCustomDohTemplate(
            "https://dns.example.org\\dns-query")
            .error == boring::DohTemplateError::kInvalidCharacters);

  // Private/loopback/link-local/metadata IPv4, IPv6, and local hosts rejected.
  const char* blocked_private[] = {
      "https://127.0.0.1/dns-query",
      "https://10.0.0.1/dns-query",
      "https://172.16.0.1/dns-query",
      "https://192.168.1.1/dns-query",
      "https://169.254.169.254/dns-query",
      "https://100.64.0.1/dns-query",
      "https://0.0.0.0/dns-query",
      "https://224.0.0.1/dns-query",
      "https://[::1]/dns-query",
      "https://[::]/dns-query",
      "https://[fe80::1]/dns-query",
      "https://[fd12:3456::1]/dns-query",
      "https://[::ffff:127.0.0.1]/dns-query",
      "https://[::ffff:192.168.1.5]/dns-query",
      "https://localhost/dns-query",
      "https://router.local/dns-query",
      "https://sub.localhost/dns-query",
      "https://metadata.google.internal/dns-query",
      "https://dns.home.arpa/dns-query",
  };
  for (const char* bad : blocked_private) {
    const auto r = boring::ValidateCustomDohTemplate(bad);
    CHECK(!r.valid);
    CHECK(r.error == boring::DohTemplateError::kPrivateOrLoopbackHost);
  }

  // Obfuscated/invalid hosts & ports.
  CHECK(boring::ValidateCustomDohTemplate("https://127.1/dns-query").error ==
        boring::DohTemplateError::kInvalidHost);
  CHECK(boring::ValidateCustomDohTemplate("https://0177.0.0.1/dns-query").error ==
        boring::DohTemplateError::kInvalidHost);
  CHECK(boring::ValidateCustomDohTemplate("https://2130706433/dns-query").error ==
        boring::DohTemplateError::kInvalidHost);
  CHECK(boring::ValidateCustomDohTemplate("https://intranet/dns-query").error ==
        boring::DohTemplateError::kInvalidHost);
  CHECK(boring::ValidateCustomDohTemplate("https://doh.example.org:0/dns-query")
            .error == boring::DohTemplateError::kInvalidPort);
  CHECK(boring::ValidateCustomDohTemplate("https://doh.example.org:70000/dns-query")
            .error == boring::DohTemplateError::kInvalidPort);
  CHECK(boring::ValidateCustomDohTemplate("https://doh.example.org").error ==
        boring::DohTemplateError::kMissingPath);

  // Path traversal & malformed RFC 6570 templates.
  CHECK(boring::ValidateCustomDohTemplate("https://doh.example.org/../secret")
            .error == boring::DohTemplateError::kPathTraversal);
  CHECK(boring::ValidateCustomDohTemplate("https://doh.example.org/%2e%2e/x")
            .error == boring::DohTemplateError::kPathTraversal);
  CHECK(boring::ValidateCustomDohTemplate("https://doh.example.org/%252e%252e/x")
            .error == boring::DohTemplateError::kPathTraversal);
  CHECK(boring::ValidateCustomDohTemplate("https://doh.example.org/dns%00")
            .error == boring::DohTemplateError::kPathTraversal);
  CHECK(boring::ValidateCustomDohTemplate("https://{dns}.example.org/dns-query")
            .error == boring::DohTemplateError::kInvalidTemplateSyntax);
  CHECK(boring::ValidateCustomDohTemplate("https://doh.example.org/dns-query{?other}")
            .error == boring::DohTemplateError::kInvalidTemplateSyntax);
  CHECK(boring::ValidateCustomDohTemplate("https://doh.example.org/dns-query{?dns")
            .error == boring::DohTemplateError::kInvalidTemplateSyntax);
  CHECK(boring::ValidateCustomDohTemplate("https://doh.example.org/dns-query?a=1{?dns}")
            .error == boring::DohTemplateError::kInvalidTemplateSyntax);
  CHECK(boring::ValidateCustomDohTemplate("https://doh.example.org/dns-query{&dns}")
            .error == boring::DohTemplateError::kInvalidTemplateSyntax);
  CHECK(boring::ValidateCustomDohTemplate("https://doh.example.org/dns-query{?dns}{&dns}")
            .error == boring::DohTemplateError::kInvalidTemplateSyntax);
}

void TestExtensionAuditor() {
  using namespace boring::webstore;

  // 1. Safe store extension with scoped permissions.
  {
    ExtensionAuditInput in;
    in.extension_id = "abcdefghijklmnopabcdefghijklmnop";
    in.extension_name = "Calm Notes";
    in.install_source = ExtensionInstallSource::kInternal;
    in.active_api_permissions = {"storage", "alarms", "contextMenus"};
    in.active_host_permissions = {"https://notes.example.org/*"};
    in.has_granted_permissions = true;
    in.granted_api_permissions = {"storage", "alarms", "contextMenus"};
    in.granted_host_permissions = {"https://notes.example.org/*"};

    const auto r = AuditInstalledExtension(in);
    CHECK(r.risk_level == ExtensionRiskLevel::kLow);
    CHECK(r.risk_score == 0);
    CHECK(r.badge_label == "Low");
    CHECK(!r.is_sideloaded);
    CHECK(!r.has_broad_host_access);
    CHECK(!r.has_high_risk_combo);
    CHECK(!r.has_permission_escalation);
    CHECK(r.findings.empty());
  }

  // 2. Sideloaded unpacked extension (caution alone, high with broad hosts).
  {
    ExtensionAuditInput in;
    in.extension_id = "bcdefghijklmnopabcdefghijklmnopa";
    in.extension_name = "Local Dev Helper";
    in.install_source = ExtensionInstallSource::kUnpacked;
    in.active_api_permissions = {"storage"};

    const auto r = AuditInstalledExtension(in);
    CHECK(r.risk_level == ExtensionRiskLevel::kCaution);
    CHECK(r.is_sideloaded);
    CHECK(r.badge_label == "Caution");
    CHECK(!r.plain_reasons.empty());

    in.active_host_permissions = {"<all_urls>"};
    const auto r2 = AuditInstalledExtension(in);
    CHECK(r2.risk_level == ExtensionRiskLevel::kHigh);
    CHECK(r2.is_sideloaded);
    CHECK(r2.has_broad_host_access);
  }

  // 3. Sideloaded external registry / external pref / command line -> High.
  for (ExtensionInstallSource src : {ExtensionInstallSource::kExternalRegistry,
                                     ExtensionInstallSource::kExternalPref,
                                     ExtensionInstallSource::kCommandLine}) {
    ExtensionAuditInput in;
    in.extension_id = "cdefghijklmnopabcdefghijklmnopab";
    in.extension_name = "External Addon";
    in.install_source = src;
    const auto r = AuditInstalledExtension(in);
    CHECK(r.risk_level == ExtensionRiskLevel::kHigh);
    CHECK(r.is_sideloaded);
  }

  // 4. Standalone high-risk APIs: debugger, nativeMessaging, proxy,
  //    webRequestBlocking.
  for (const char* api :
       {"debugger", "nativeMessaging", "proxy", "webRequestBlocking"}) {
    ExtensionAuditInput in;
    in.extension_id = "defghijklmnopabcdefghijklmnopabc";
    in.extension_name = std::string("Ext ") + api;
    in.install_source = ExtensionInstallSource::kInternal;
    in.active_api_permissions = {api};
    const auto r = AuditInstalledExtension(in);
    CHECK(r.risk_level == ExtensionRiskLevel::kHigh);
    CHECK(r.badge_label == "High");
    CHECK(!r.plain_reasons.empty());
  }

  // 5. High-risk combinations with broad host permissions.
  struct ComboCase {
    const char* host;
    const char* api;
    ExtensionAuditReasonCode expected_code;
  };
  const ComboCase combos[] = {
      {"<all_urls>", "cookies",
       ExtensionAuditReasonCode::kHighRiskBroadHostsAndCookies},
      {"*://*/*", "webRequest",
       ExtensionAuditReasonCode::kHighRiskBroadHostsAndWebRequest},
      {"https://*/*", "scripting",
       ExtensionAuditReasonCode::kHighRiskBroadHostsAndScripting},
      {"*://*.com/*", "clipboardRead",
       ExtensionAuditReasonCode::kHighRiskBroadHostsAndClipboard},
  };
  for (const auto& tc : combos) {
    ExtensionAuditInput in;
    in.extension_id = "efghijklmnopabcdefghijklmnopabcd";
    in.extension_name = "Broad Combo";
    in.install_source = ExtensionInstallSource::kInternal;
    in.active_api_permissions = {tc.api};
    in.active_host_permissions = {tc.host};
    const auto r = AuditInstalledExtension(in);
    CHECK(r.risk_level == ExtensionRiskLevel::kHigh);
    CHECK(r.has_broad_host_access);
    CHECK(r.has_high_risk_combo);
    bool found_code = false;
    for (const auto& f : r.findings) {
      if (f.code == tc.expected_code) {
        found_code = true;
      }
    }
    CHECK(found_code);
  }

  // 6. Standalone clipboardRead or broad hosts alone -> Caution.
  {
    ExtensionAuditInput in;
    in.extension_id = "fghijklmnopabcdefghijklmnopabcde";
    in.extension_name = "Clipboard Helper";
    in.active_api_permissions = {"clipboardRead"};
    const auto r = AuditInstalledExtension(in);
    CHECK(r.risk_level == ExtensionRiskLevel::kCaution);
    CHECK(!r.has_high_risk_combo);
  }
  {
    ExtensionAuditInput in;
    in.extension_id = "ghijklmnopabcdefghijklmnopabcdef";
    in.extension_name = "Reader Helper";
    in.active_host_permissions = {"<all_urls>"};
    const auto r = AuditInstalledExtension(in);
    CHECK(r.risk_level == ExtensionRiskLevel::kCaution);
    CHECK(r.has_broad_host_access);
    CHECK(!r.has_high_risk_combo);
  }

  // 7. Silent granted-vs-active permission escalation + disable reasons.
  {
    ExtensionAuditInput in;
    in.extension_id = "hijklmnopabcdefghijklmnopabcdefg";
    in.extension_name = "Escalated Ext";
    in.install_source = ExtensionInstallSource::kInternal;
    in.has_granted_permissions = true;
    in.granted_api_permissions = {"storage"};
    in.active_api_permissions = {"storage", "cookies"};
    in.active_host_permissions = {"<all_urls>"};
    const auto r = AuditInstalledExtension(in);
    CHECK(r.risk_level == ExtensionRiskLevel::kHigh);
    CHECK(r.has_permission_escalation);
    CHECK(r.escalation_report.has_high_risk_escalation);
  }
  {
    ExtensionAuditInput in;
    in.extension_id = "ijklmnopabcdefghijklmnopabcdefgh";
    in.extension_name = "Paused Update Ext";
    in.disabled_for_permission_increase = true;
    const auto r = AuditInstalledExtension(in);
    CHECK(r.risk_level == ExtensionRiskLevel::kHigh);
    CHECK(r.has_permission_escalation);
  }
  {
    ExtensionAuditInput in;
    in.extension_id = "jklmnopabcdefghijklmnopabcdefghi";
    in.extension_name = "Tampered Ext";
    in.disabled_unverified_or_corrupted = true;
    const auto r = AuditInstalledExtension(in);
    CHECK(r.risk_level == ExtensionRiskLevel::kHigh);
  }
}

}  // namespace

int main() {
  TestDohProviders();
  TestExtensionAuditor();
  if (g_failures == 0) {
    std::cout << "PROBE_OK\n";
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
    return cmd


class CompiledCpp20ProbeTest(unittest.TestCase):
    def test_doh_providers_and_extension_auditor_runtime_probe(self) -> None:
        base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
        with tempfile.TemporaryDirectory(prefix="boring-w20b-probe-", dir=base) as td:
            probe_cc = Path(td) / "wave20_doh_ext_probe.cc"
            probe_cc.write_text(PROBE_SOURCE, encoding="utf-8", newline="\n")
            exe = _probe_cache.build_probe(
                "wave20_doh_ext_probe",
                [probe_cc, DOH_CC, AUDITOR_CC, INTEGRITY_CC],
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
            self.assertIn("PROBE_OK", done.stdout)


class ProtectionUiWave20NodeTest(unittest.TestCase):
    def test_node_doh_picker_and_extension_safety_auditor(self) -> None:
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
        else if (sel === 'option' && ch.tagName === 'OPTION') out.push(ch);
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

const presets = [
  {id: 'quad9', label: 'Quad9 Filtered', host: 'dns.quad9.net', filtersThreats: true, isDefault: true},
  {id: 'cloudflare', label: 'Cloudflare (1.1.1.1)', host: 'cloudflare-dns.com', filtersThreats: false, isDefault: false},
  {id: 'mullvad', label: 'Mullvad DNS', host: 'dns.mullvad.net', filtersThreats: false, isDefault: false},
];

function makeState(pc, apps) {
  return {
    scam: 'ready', scamProblem: '', ads: 'ready', adsProblem: '',
    offSites: [], webStore: 'on', connections: [], userLists: [], apps: apps || [],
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

// 1. Load default Quad9 + 3 audited extensions (High, Caution, Low, plus XSS test).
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
  dohTemplate: 'https://dns.quad9.net/dns-query',
  dohProviderId: 'quad9',
  dohIsQuad9: true,
  dohManaged: false,
  dohModeManaged: false,
  dohTemplatesManaged: false,
  dohIsOffTheRecord: false,
  dohCanChange: true,
  dohProviderLabel: 'Quad9 secure',
  dohPresets: presets,
  echActive: true,
  echStatusLabel: 'Active (Opportunistic)',
  dohCaptivePortalBanner: true,
}, [
  {
    id: 'ext-high',
    name: 'Sideload <img src=x onerror=alert(1)>',
    group: 'other',
    line: '',
    perms: ['Read and change all your data on all websites'],
    riskLevel: 'high',
    riskLabel: 'High',
    riskScore: 95,
    riskReasons: ['Sideloaded by external software via the Windows Registry.', 'Can read cookies and sign-in sessions across all websites.'],
    isSideloaded: true,
    hasEscalation: false,
    on: true,
    canSwitch: true,
    canRemove: true,
  },
  {
    id: 'ext-caution',
    name: 'Clipboard Helper',
    group: 'other',
    line: '',
    perms: [],
    riskLevel: 'caution',
    riskLabel: 'Caution',
    riskScore: 30,
    riskReasons: ['Can read text and data copied to your clipboard.'],
    isSideloaded: false,
    hasEscalation: false,
    on: true,
    canSwitch: true,
    canRemove: true,
  },
  {
    id: 'ext-low',
    name: 'Calm Notes',
    group: 'other',
    line: '',
    perms: [],
    riskLevel: 'low',
    riskLabel: 'Low',
    riskScore: 0,
    riskReasons: [],
    isSideloaded: false,
    hasEscalation: false,
    on: true,
    canSwitch: true,
    canRemove: true,
  },
]));

// Verify DoH picker options and initial state.
const sel = byId.get('doh-provider-select');
assert(sel !== null, 'doh-provider-select present');
const opts = sel.querySelectorAll('option').map(o => o.value);
assert(opts.join(',') === 'quad9,cloudflare,mullvad,custom', '4 picker options: ' + opts.join(','));
assert(sel.value === 'quad9', 'default selected quad9');
assert(byId.get('doh-custom-row').hidden === true, 'custom row hidden for preset');
assert(byId.get('doh-provider-reset').disabled === true, 'reset disabled when already default');

// Verify extension auditor badges & summary.
assert(byId.get('apps-audit-summary').textContent.includes('3 add-ons reviewed'), 'audit summary count');
assert(byId.get('apps-audit-summary').textContent.includes('1 high access'), 'audit summary high');
assert(byId.get('app-risk-ext-high').textContent === 'High', 'high badge text');
assert(byId.get('app-risk-ext-high').className.includes('risk-high'), 'high badge class');
assert(byId.get('app-risk-ext-caution').textContent === 'Caution', 'caution badge text');
assert(byId.get('app-risk-ext-low').textContent === 'Low', 'low badge text');

// 2. Switch DoH provider to Cloudflare and apply.
sent.length = 0;
sel.value = 'cloudflare';
sel.dispatch('change');
assert(byId.get('doh-custom-row').hidden === true, 'custom row stays hidden for cloudflare');
byId.get('doh-provider-apply').click();
assert(
  sent.some(([m, a]) => m === 'setDohProvider' && a[0] === 'cloudflare' && a[1] === ''),
  'setDohProvider cloudflare sent'
);

// 3. Switch to Custom, test http:// client-side rejection, then valid NextDNS submit.
sent.length = 0;
sel.value = 'custom';
sel.dispatch('change');
assert(byId.get('doh-custom-row').hidden === false, 'custom row shown');
byId.get('doh-custom-input').value = 'http://dns.nextdns.io/abc123';
byId.get('doh-provider-apply').click();
assert(!sent.some(([m]) => m === 'setDohProvider'), 'http:// rejected client-side');
assert(byId.get('doh-provider-status').textContent.includes('https://'), 'https error shown');

byId.get('doh-custom-input').value = 'https://dns.nextdns.io/abc123';
byId.get('doh-provider-apply').click();
assert(
  sent.some(([m, a]) => m === 'setDohProvider' && a[0] === 'custom' && a[1] === 'https://dns.nextdns.io/abc123'),
  'custom NextDNS sent'
);

// 4. Reflect active Cloudflare state -> Reset becomes enabled and sends resetDohProvider.
document.activeElement = null;
window.showPrivacyControls({
  webrtcPolicy: 'default_public_interface_only',
  webrtcManaged: false,
  webrtcCanChange: true,
  fingerprintAllowlist: [],
  lnaAllowlist: [],
  maxAllowlistEntries: 128,
  dohMode: 'secure',
  dohServer: 'cloudflare-dns.com',
  dohTemplate: 'https://cloudflare-dns.com/dns-query',
  dohProviderId: 'cloudflare',
  dohIsQuad9: false,
  dohManaged: false,
  dohModeManaged: false,
  dohTemplatesManaged: false,
  dohIsOffTheRecord: false,
  dohCanChange: true,
  dohProviderLabel: 'Cloudflare secure',
  dohPresets: presets,
  echActive: true,
  echStatusLabel: 'Active (Opportunistic)',
  dohCaptivePortalBanner: true,
});
assert(byId.get('doh-provider-reset').disabled === false, 'reset enabled on non-default');
assert(byId.get('doh-provider-note').textContent.includes('Quad9'), 'non-Quad9 filtering note shown');
sent.length = 0;
byId.get('doh-provider-reset').click();
assert(sent.some(([m]) => m === 'resetDohProvider'), 'resetDohProvider sent');

// 5. Policy-managed DoH disables all picker controls and shows policy notice.
window.showPrivacyControls({
  webrtcPolicy: 'default_public_interface_only',
  webrtcManaged: false,
  webrtcCanChange: true,
  fingerprintAllowlist: [],
  lnaAllowlist: [],
  maxAllowlistEntries: 128,
  dohMode: 'secure',
  dohServer: 'dns.quad9.net',
  dohProviderId: 'quad9',
  dohIsQuad9: true,
  dohManaged: true,
  dohModeManaged: false,
  dohTemplatesManaged: true,
  dohIsOffTheRecord: false,
  dohCanChange: false,
  dohProviderLabel: 'Quad9 secure',
  dohPresets: presets,
  echActive: true,
  dohCaptivePortalBanner: true,
});
assert(sel.disabled === true, 'managed select disabled');
assert(byId.get('doh-provider-apply').disabled === true, 'managed apply disabled');
assert(byId.get('doh-provider-reset').disabled === true, 'managed reset disabled');
assert(byId.get('doh-provider-note').textContent.includes('policy'), 'managed policy note');

// 6. OTR window disables picker controls and shows normal-window note.
window.showPrivacyControls({
  webrtcPolicy: 'default_public_interface_only',
  webrtcManaged: false,
  webrtcCanChange: true,
  fingerprintAllowlist: [],
  lnaAllowlist: [],
  maxAllowlistEntries: 128,
  dohMode: 'secure',
  dohServer: 'dns.quad9.net',
  dohProviderId: 'quad9',
  dohIsQuad9: true,
  dohManaged: false,
  dohModeManaged: false,
  dohTemplatesManaged: false,
  dohIsOffTheRecord: true,
  dohCanChange: false,
  dohProviderLabel: 'Quad9 secure',
  dohPresets: presets,
  echActive: true,
  dohCaptivePortalBanner: true,
});
assert(sel.disabled === true, 'OTR select disabled');
assert(byId.get('doh-provider-note').textContent.includes('normal window'), 'OTR note shown');

// 7. Status helper renders text safely without innerHTML.
window.showDohProviderStatus('<script>bad()</script>', false);
assert(byId.get('doh-provider-status').textContent === '<script>bad()</script>', 'status textContent');

console.log('WAVE20_UI_OK');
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
        self.assertEqual(done.stdout.strip(), "WAVE20_UI_OK")


class ContractsHygieneAndBuildTest(unittest.TestCase):
    def test_phone_banner_quad9_guardrail_and_wiring_contracts(self) -> None:
        prot = read(PROTECTION_UI_CC)
        prot_js = page_checks.protection_js()
        load_start = prot_js.index("function load(s) {")
        load_end = prot_js.index("function say(", load_start)
        self.assertNotIn("Quad9", prot_js[load_start:load_end])
        self.assertNotIn("innerHTML", prot)
        self.assertNotIn("innerHTML", prot_js)
        self.assertNotIn("insertAdjacentHTML", prot)
        self.assertNotIn("insertAdjacentHTML", prot_js)

        # AppRows integrates live ExtensionRegistry + ExtensionPrefs + AuditInstalledExtension.
        app_rows = prot.split("base::ListValue AppRows() {", 1)[1].split(
            "base::DictValue AiRowValue()", 1
        )[0]
        for needle in (
            "GenerateInstalledExtensionsSet()",
            "extension->location()",
            "extension->permissions_data()",
            "GetEffectiveHostPermissions()",
            "GetGrantedPermissions(",
            "DidExtensionEscalatePermissions(",
            "GetDisableReasons(",
            "AuditInstalledExtension(",
        ):
            self.assertIn(needle, app_rows)

        # privacy_bridge.cc validates with both Boring validator and Chromium parser,
        # and enforces managed prefs + OTR.
        bridge = read(PRIVACY_BRIDGE_CC)
        for needle in (
            "ValidateCustomDohTemplate(",
            "net::DnsOverHttpsConfig::FromString(",
            "doh_config->ToString()",
            "context->IsOffTheRecord()",
            "IsManagedPreference(prefs::kDnsOverHttpsMode)",
            "IsManagedPreference(prefs::kDnsOverHttpsTemplates)",
        ):
            self.assertIn(needle, bridge)

    def test_pure_cpp20_dep_hygiene_and_gn_format(self) -> None:
        for path in (DOH_H, DOH_CC, AUDITOR_H, AUDITOR_CC):
            text = read(path)
            for forbidden in (
                '#include "base/',
                '#include "chrome/',
                '#include "content/',
                '#include "extensions/',
                '#include "net/',
                '#include "url/',
            ):
                self.assertNotIn(forbidden, text, f"{forbidden} in {path.name}")

        priv_gn = read(PRIVACY_GN)
        self.assertIn('source_set("doh_providers")', priv_gn)
        self.assertIn('"doh_providers.cc"', priv_gn)
        self.assertIn('"doh_providers.h"', priv_gn)
        priv_pub_deps = (
            priv_gn.split('static_library("privacy")', 1)[1]
            .split("public_deps", 1)[1]
            .split("]", 1)[0]
        )
        self.assertIn('":doh_providers"', priv_pub_deps)

        ws_gn = read(WEBSTORE_GN)
        self.assertIn('source_set("extension_auditor")', ws_gn)
        self.assertIn('"extension_auditor.cc"', ws_gn)
        self.assertIn('"extension_auditor.h"', ws_gn)
        self.assertIn('public_deps = [ ":webstore_integrity" ]', ws_gn)
        self.assertIn('public_deps += [ ":extension_auditor" ]', ws_gn)

        prot_gn = read(PROTECTION_GN)
        self.assertIn('"//components/boring/webstore:extension_auditor"', prot_gn)

        gn_exe = find_gn()
        if gn_exe is not None:
            for gn_file in (PRIVACY_GN, WEBSTORE_GN, PROTECTION_GN):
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

    def test_zero_em_dashes_zero_boms_zero_forbidden_word_and_connections(
        self,
    ) -> None:
        files = (
            DOH_H,
            DOH_CC,
            PRIVACY_STATE_H,
            PRIVACY_GN,
            PRIVACY_BRIDGE_CC,
            AUDITOR_H,
            AUDITOR_CC,
            WEBSTORE_GN,
            PROTECTION_UI_CC,
            SITE_RULES_H,
            SITE_RULES_CC,
            PROTECTION_GN,
            CONNECTIONS_JSON,
            CONNECTIONS_DATA_H,
            PRIVACY_HTML,
            Path(__file__),
        )
        forbidden = "sen" + "ior"
        legacy_pref = f"boring.{forbidden}_safe_mode"
        for path in files:
            raw = path.read_bytes()
            self.assertGreater(len(raw), 0, f"Zero-byte file: {path}")
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM in {path}")
            text = raw.decode("utf-8")
            if path != Path(__file__):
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
        for src in (DOH_CC, AUDITOR_CC):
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
                    "/clang:-Wshadow",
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
                    check=False,
                )
                self.assertEqual(
                    done.returncode,
                    0,
                    f"standalone clang-cl /Zs /WX failed on {src.name}:\n"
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
            (DOH_CC, "obj/components/boring/privacy/privacy/tracking_params.obj"),
            (PRIVACY_BRIDGE_CC, "obj/chrome/browser/core/privacy_bridge.obj"),
            (
                AUDITOR_CC,
                "obj/components/boring/webstore/webstore/bundled_web_store.obj",
            ),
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
