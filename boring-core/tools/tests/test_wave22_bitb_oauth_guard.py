#!/usr/bin/env python3
"""Offline tests for Wave 22D: Scam Shield v4 - Browser-in-the-Browser (BitB)
Fake Login Popup & OAuth/SSO Consent Phishing Guard (+ Fuzzer).

100% offline: never launches visible browser windows, never makes network
calls, and accesses E:\\ung-159-112 strictly READ-ONLY.

Covers:
  1. Compiled C++20 runtime probe for `bitb_oauth_guard.cc` (+ `lookalike_brands.cc`):
     - BitB popups spoofing Google, Microsoft, Apple, Okta, GitHub, PayPal,
       Auth0 (form and iframe surfaces)
     - 0 FP on real IdPs, top/engaged/local/gov/edu sites, same-domain
       overlays, ordinary modals, and security blog/code demos
     - OAuth over-privileged scopes (Mail.ReadWrite, Mail.Send,
       Files.ReadWrite.All, Directory.ReadWrite.All, offline_access + high-risk
       scope, repo + admin:org, mail.google.com/) paired with suspicious / IP /
       punycode / lookalike / non-HTTPS / dangerous-scheme / credential /
       shortener redirect_uri
     - Device-code phishing lures (cross-site redirect or suspicious referrer
       landing on /devicelogin or /device with pre-filled otc= / user_code=)
     - 0 FP on benign OAuth flows, native loopback callbacks, clean SaaS apps,
       direct device-code logins, and same-IdP redirects (aka.ms/devicelogin)
     - Plain-language explanations with zero em dashes and zero token/query PII
  2. Standalone `fuzz_bitb_oauth.cc` (`BORING_FUZZ_STANDALONE`, `/W3 /WX`) build
     and run + libFuzzer mode (`/Zs /W4 /WX` with
     `-DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION`).
  3. `node --test boring-core/components/boring/scam/test_bitb_detect.js` plus
     live Node `vm` check that `globalThis.__boringScamBundle` caches all 4
     detectors (`phone`, `fakeUpdate`, `login`, `bitb`) across the t+3s second
     look with zero extra V8 compilations.
  4. `phone_scam_tab_helper.{h,cc}` wiring, `gn format --dry-run` rc=0 on
     `scam/BUILD.gn` and `scam/phone/BUILD.gn`, hygiene/privacy invariants,
     `check_connections.py`, and `patch_budget.py` (`active_patches <= 74`).
  5. Read-only Chromium 159 `clang-cl /Zs /WX` on `bitb_oauth_guard.cc` and
     `phone_scam_tab_helper.cc`.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave22_bitb_oauth_guard.py -v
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
REPO = CORE.parent
BORING = CORE / "components" / "boring"

SCAM_DIR = BORING / "scam"
PHONE_DIR = SCAM_DIR / "phone"
FUZZ_DIR = TOOLS / "fuzz"
EMBED_SCRIPTS = BORING / "assistance" / "embed_scripts.py"

BITB_GUARD_H = SCAM_DIR / "bitb_oauth_guard.h"
BITB_GUARD_CC = SCAM_DIR / "bitb_oauth_guard.cc"
BITB_DETECT_JS = SCAM_DIR / "bitb_detect.js"
BITB_TEST_JS = SCAM_DIR / "test_bitb_detect.js"
LOOKALIKE_CC = SCAM_DIR / "lookalike_brands.cc"
SAFETY_LOG_CC = SCAM_DIR / "safety_log.cc"
SCAM_GN = SCAM_DIR / "BUILD.gn"

PHONE_HELPER_H = PHONE_DIR / "phone_scam_tab_helper.h"
PHONE_HELPER_CC = PHONE_DIR / "phone_scam_tab_helper.cc"
PHONE_GN = PHONE_DIR / "BUILD.gn"

FUZZ_BITB_CC = FUZZ_DIR / "fuzz_bitb_oauth.cc"

OWNED_FILES = (
    BITB_GUARD_H,
    BITB_GUARD_CC,
    SCAM_GN,
    BITB_DETECT_JS,
    BITB_TEST_JS,
    PHONE_HELPER_H,
    PHONE_HELPER_CC,
    PHONE_GN,
    FUZZ_BITB_CC,
)

CHROMIUM_159_SRC = Path(
    os.environ.get("BORING_CHROMIUM_SRC", r"E:\ung-159-112\build\src")
)
CHROMIUM_159_OUT = CHROMIUM_159_SRC / "out" / "Default"
CHROMIUM_159_FALLBACK_GEN = Path(r"E:\ung-159-58\build\src\out\Default\gen")
CHROMIUM_159_GN = CHROMIUM_159_OUT / "gn.exe"
CLANG_CL_CANDIDATES = (
    CHROMIUM_159_SRC
    / "third_party"
    / "llvm-build"
    / "Release+Asserts"
    / "bin"
    / "clang-cl.exe",
    Path(
        r"E:\ung-159-58\build\src\third_party\llvm-build\Release+Asserts\bin\clang-cl.exe"
    ),
)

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
FORBIDDEN_WORD_RE = re.compile(r"\b" + "sen" + "ior" + r"\b", re.IGNORECASE)

for _p in (str(TESTS), str(TOOLS)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import check_connections  # noqa: E402
import patch_budget  # noqa: E402


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def make_temp_dir(prefix: str) -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix=prefix, dir=base)


def find_clang_cl() -> str | None:
    for cand in CLANG_CL_CANDIDATES:
        if cand.is_file():
            return str(cand)
    return shutil.which("clang-cl")


PROBE_SOURCE = r"""
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/scam/bitb_oauth_guard.h"
#include "components/boring/scam/safety_log.h"

namespace {

int g_failures = 0;

void Check(bool cond, const char* expr, int line) {
  if (!cond) {
    std::cerr << "FAIL line " << line << ": " << expr << "\n";
    ++g_failures;
  }
}

#define CHECK(expr) Check((expr), #expr, __LINE__)

bool HasEmDash(std::string_view s) {
  return s.find("\xE2\x80\x94") != std::string_view::npos;
}

boring::BitbSignal MakeBitbBase(std::string page_host,
                                std::string spoofed_url,
                                bool use_iframe = false) {
  boring::BitbSignal sig;
  sig.page_host = std::move(page_host);
  sig.has_floating_overlay = true;
  sig.has_titlebar = true;
  sig.has_window_controls = true;
  sig.has_fake_address_bar = true;
  sig.has_fake_https_lock = true;
  sig.has_signin_surface = !use_iframe;
  sig.has_signin_iframe = use_iframe;
  sig.spoofed_url_text = std::move(spoofed_url);
  sig.overlay_z_index = 9999;
  return sig;
}

void TestBitbDetections() {
  struct BitbCase {
    const char* page_host;
    const char* spoofed_url;
    const char* want_display;
    bool use_iframe;
  };
  const BitbCase cases[] = {
      {"prize-giveaway.example.invalid",
       "https://accounts.google.com/v3/signin/identifier", "Google", false},
      {"doc-share.example.invalid",
       "https://login.microsoftonline.com/common/oauth2/authorize", "Microsoft",
       true},
      {"icloud-unlock.example.invalid",
       "https://appleid.apple.com/auth/authorize", "Apple", false},
      {"hr-payroll.example.invalid",
       "https://acme-corp.okta.com/login/login.htm", "Okta", true},
      {"ci-runner.example.invalid", "https://github.com/login?client_id=abc",
       "GitHub", false},
      {"invoice-pay.example.invalid", "https://www.paypal.com/signin", "PayPal",
       true},
      {"sso-portal.example.invalid", "https://tenant.auth0.com/u/login", "Auth0",
       false},
  };

  for (const BitbCase& tc : cases) {
    const auto v = boring::AnalyzeBitbSignal(
        MakeBitbBase(tc.page_host, tc.spoofed_url, tc.use_iframe));
    CHECK(v.is_bitb);
    CHECK(v.kind == boring::BitbThreatKind::kFakeLoginPopup);
    CHECK(v.spoofed_idp_display == tc.want_display);
    CHECK(!v.spoofed_idp_host.empty());
    CHECK(!v.warning_message.empty());
    CHECK(!HasEmDash(v.warning_message));
    CHECK(v.warning_message.find(tc.want_display) != std::string::npos);
  }
}

void TestBitbZeroFalsePositives() {
  // 1. Legitimate identity providers must NEVER be flagged.
  const char* legit_hosts[] = {
      "accounts.google.com",    "login.microsoftonline.com",
      "appleid.apple.com",      "acme.okta.com",
      "github.com",             "www.paypal.com",
      "localhost",              "127.0.0.1",
      "portal.agency.gov",      "sso.university.edu",
      "boringbrowser.com",
  };
  for (const char* host : legit_hosts) {
    const auto v = boring::AnalyzeBitbSignal(
        MakeBitbBase(host, "https://accounts.google.com/v3/signin"));
    CHECK(!v.is_bitb);
  }

  // 2. Top-domain, engaged-site, and safe/local flags exempt the page.
  {
    auto sig = MakeBitbBase("custom.example.invalid",
                            "https://accounts.google.com/v3/signin");
    sig.is_top_domain = true;
    CHECK(!boring::AnalyzeBitbSignal(sig).is_bitb);

    sig.is_top_domain = false;
    sig.is_engaged_site = true;
    CHECK(!boring::AnalyzeBitbSignal(sig).is_bitb);

    sig.is_engaged_site = false;
    sig.is_safe_or_local = true;
    CHECK(!boring::AnalyzeBitbSignal(sig).is_bitb);
  }

  // 3. Ordinary modal dialog (no fake address bar or no window controls).
  {
    auto sig = MakeBitbBase("shop.example.invalid",
                            "https://accounts.google.com/v3/signin");
    sig.has_fake_address_bar = false;
    CHECK(!boring::AnalyzeBitbSignal(sig).is_bitb);

    sig.has_fake_address_bar = true;
    sig.has_window_controls = false;
    CHECK(!boring::AnalyzeBitbSignal(sig).is_bitb);
  }

  // 4. Developer blog / security writeup demo (no live login surface or inside
  //    article/code context).
  {
    auto sig = MakeBitbBase("infosec-blog.example.invalid",
                            "https://accounts.google.com/v3/signin");
    sig.has_signin_surface = false;
    sig.has_signin_iframe = false;
    CHECK(!boring::AnalyzeBitbSignal(sig).is_bitb);

    sig.has_signin_surface = true;
    sig.is_code_or_article_context = true;
    CHECK(!boring::AnalyzeBitbSignal(sig).is_bitb);
  }

  // 5. Bare github.com URL (not /login or /session) does not trigger.
  {
    auto sig = MakeBitbBase("portfolio.example.invalid",
                            "https://github.com/octocat/hello-world");
    CHECK(!boring::AnalyzeBitbSignal(sig).is_bitb);
  }

  // 6. Malformed quotes / angle brackets in spoofed_url_text terminate linearly.
  {
    auto sig = MakeBitbBase("fuzz-check.example.invalid",
                            "\"'<not-an-idp>'\" <<>> ''");
    CHECK(!boring::AnalyzeBitbSignal(sig).is_bitb);
  }
}

void TestOAuthConsentPhishing() {
  // 1. Microsoft Mail.ReadWrite + Mail.Send + offline_access + HTTP IP redirect.
  {
    const auto v = boring::AnalyzeOAuthAuthorizationUrl(
        "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
        "?client_id=aaaa-bbbb&response_type=code"
        "&scope=openid%20offline_access%20Mail.ReadWrite%20Mail.Send"
        "&redirect_uri=http%3A%2F%2F198.51.100.7%2Fcallback%3Ftoken%3DSECRET123");
    CHECK(v.is_phishing);
    CHECK(v.risk_level == boring::OAuthRiskLevel::kHighRisk);
    CHECK(v.kind == boring::OAuthThreatKind::kOverPrivilegedConsent);
    CHECK(boring::HasOAuthRiskFlag(v, boring::OAuthRiskFlag::kDangerousScopes));
    CHECK(boring::HasOAuthRiskFlag(
        v, boring::OAuthRiskFlag::kOfflineAccessAmplifier));
    CHECK(boring::HasOAuthRiskFlag(v,
                                   boring::OAuthRiskFlag::kNonHttpsRedirectUri));
    CHECK(boring::HasOAuthRiskFlag(v, boring::OAuthRiskFlag::kIpRedirectUri));
    CHECK(v.redirect_uri_host == "198.51.100.7");
    CHECK(v.warning_message.find("email") != std::string::npos);
    CHECK(v.warning_message.find("signed out") != std::string::npos);
    CHECK(v.warning_message.find("SECRET123") == std::string::npos);
    CHECK(!HasEmDash(v.warning_message));
  }

  // 2. Microsoft Files.ReadWrite.All + Directory.ReadWrite.All + punycode redirect.
  {
    const auto v = boring::AnalyzeOAuthAuthorizationUrl(
        "https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize"
        "?client_id=1234"
        "&scope=Files.ReadWrite.All+Directory.ReadWrite.All"
        "&redirect_uri=https%3A%2F%2Fxn--mcrosoft-99a.example.invalid%2Fauth");
    CHECK(v.is_phishing);
    CHECK(boring::HasOAuthRiskFlag(
        v, boring::OAuthRiskFlag::kPunycodeOrIdnRedirectUri));
    CHECK(v.warning_message.find("cloud files") != std::string::npos);
    CHECK(v.warning_message.find("organization") != std::string::npos);
    CHECK(!HasEmDash(v.warning_message));
  }

  // 3. Google mail.google.com/ + access_type=offline + lookalike redirect.
  {
    const auto v = boring::AnalyzeOAuthAuthorizationUrl(
        "https://accounts.google.com/o/oauth2/v2/auth"
        "?client_id=test.apps.googleusercontent.com"
        "&scope=https%3A%2F%2Fmail.google.com%2F%20openid"
        "&access_type=offline"
        "&redirect_uri=https%3A%2F%2Fpaypa1.com%2Fcb");
    CHECK(v.is_phishing);
    CHECK(v.idp_display == "Google");
    CHECK(boring::HasOAuthRiskFlag(v,
                                   boring::OAuthRiskFlag::kLookalikeRedirectUri));
    CHECK(boring::HasOAuthRiskFlag(
        v, boring::OAuthRiskFlag::kOfflineAccessAmplifier));
    CHECK(v.warning_message.find("emails") != std::string::npos);
    CHECK(!HasEmDash(v.warning_message));
  }

  // 4. GitHub repo + admin:org (comma-separated) + non-HTTPS remote redirect.
  {
    const auto v = boring::AnalyzeOAuthAuthorizationUrl(
        "https://github.com/login/oauth/authorize"
        "?client_id=Iv1.9999"
        "&scope=repo,admin:org"
        "&redirect_uri=http%3A%2F%2Fevil-ci.example.invalid%2Fhook");
    CHECK(v.is_phishing);
    CHECK(v.idp_display == "GitHub");
    CHECK(boring::HasOAuthRiskFlag(v,
                                   boring::OAuthRiskFlag::kNonHttpsRedirectUri));
    CHECK(v.warning_message.find("repositories") != std::string::npos);
    CHECK(v.warning_message.find("organization") != std::string::npos);
    CHECK(!HasEmDash(v.warning_message));
  }

  // 5. Microsoft offline_access + Mail.Read + ephemeral tunnel redirect.
  {
    const auto v = boring::AnalyzeOAuthAuthorizationUrl(
        "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
        "?scope=offline_access%20https%3A%2F%2Fgraph.microsoft.com%2FMail.Read"
        "&redirect_uri=https%3A%2F%2Fgrab-mail.trycloudflare.com%2Fcb");
    CHECK(v.is_phishing);
    CHECK(boring::HasOAuthRiskFlag(
        v, boring::OAuthRiskFlag::kSuspiciousTldRedirectUri));
    CHECK(boring::HasOAuthRiskFlag(
        v, boring::OAuthRiskFlag::kOfflineAccessAmplifier));
  }

  // 6. Dangerous javascript: scheme in redirect_uri always flags.
  {
    const auto v = boring::AnalyzeOAuthAuthorizationUrl(
        "https://accounts.google.com/o/oauth2/v2/auth"
        "?scope=openid&redirect_uri=javascript%3Aalert(1)");
    CHECK(v.is_phishing);
    CHECK(boring::HasOAuthRiskFlag(
        v, boring::OAuthRiskFlag::kDangerousSchemeRedirectUri));
  }

  // 7. Credential '@' spoof in redirect_uri with dangerous scope flags.
  {
    const auto v = boring::AnalyzeOAuthAuthorizationUrl(
        "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
        "?scope=Mail.ReadWrite"
        "&redirect_uri=https%3A%2F%2Fmicrosoft.com%40evil.example.invalid%2Fcb");
    CHECK(v.is_phishing);
    CHECK(boring::HasOAuthRiskFlag(
        v, boring::OAuthRiskFlag::kCredentialInRedirectUri));
  }
}

void TestDeviceCodePhishing() {
  // 1. Cross-site redirect to Microsoft /devicelogin with pre-filled otc=.
  {
    boring::OAuthNavigationContext ctx;
    ctx.referrer_url = "https://shared-invoice.example.invalid/open";
    ctx.was_server_redirect = true;
    ctx.redirect_chain = {
        "https://shared-invoice.example.invalid/open",
        "https://login.microsoftonline.com/common/oauth2/deviceauth?otc=E4F8G9H2",
    };
    const auto v = boring::AnalyzeOAuthAuthorizationUrl(
        "https://login.microsoftonline.com/common/oauth2/deviceauth?otc=E4F8G9H2",
        ctx);
    CHECK(v.is_phishing);
    CHECK(v.kind == boring::OAuthThreatKind::kDeviceCodePhishing);
    CHECK(boring::HasOAuthRiskFlag(
        v, boring::OAuthRiskFlag::kDeviceCodePrefilledCode));
    CHECK(boring::HasOAuthRiskFlag(
        v, boring::OAuthRiskFlag::kDeviceCodeCrossSiteLure));
    CHECK(v.warning_message.find("E4F8G9H2") == std::string::npos);
    CHECK(!HasEmDash(v.warning_message));
  }

  // 2. Email/PDF click on microsoft.com/devicelogin?otc= without referrer.
  {
    const auto v = boring::AnalyzeOAuthAuthorizationUrl(
        "https://microsoft.com/devicelogin?otc=A1B2C3D4");
    CHECK(v.is_phishing);
    CHECK(v.kind == boring::OAuthThreatKind::kDeviceCodePhishing);
  }

  // 3. Cross-site referrer landing on github.com/login/device?user_code=.
  {
    boring::OAuthNavigationContext ctx;
    ctx.referrer_url = "https://free-copilot.example.invalid/claim";
    const auto v = boring::AnalyzeOAuthAuthorizationUrl(
        "https://github.com/login/device?user_code=1234-ABCD", ctx);
    CHECK(v.is_phishing);
    CHECK(v.idp_display == "GitHub");
    CHECK(v.kind == boring::OAuthThreatKind::kDeviceCodePhishing);
  }

  // 4. Suspicious external shortener redirecting to google.com/device.
  {
    boring::OAuthNavigationContext ctx;
    ctx.was_server_redirect = true;
    ctx.redirect_chain = {
        "https://bit.ly/doc-preview",
        "https://www.google.com/device",
    };
    const auto v = boring::AnalyzeOAuthAuthorizationUrl(
        "https://www.google.com/device", ctx);
    CHECK(v.is_phishing);
    CHECK(v.idp_display == "Google");
    CHECK(v.kind == boring::OAuthThreatKind::kDeviceCodePhishing);
  }

  // 5. External non-shortener redirector hop in redirect_chain -> /devicelogin
  //    (without otc=) still flags as a cross-site device-code redirect lure.
  {
    boring::OAuthNavigationContext ctx;
    ctx.referrer_url = "https://shared-docs.example.invalid/view";
    ctx.previous_url = "https://shared-docs.example.invalid/view";
    ctx.was_server_redirect = true;
    ctx.redirect_chain = {
        "https://shared-docs.example.invalid/go",
        "https://login.microsoftonline.com/common/oauth2/deviceauth",
    };
    const auto v = boring::AnalyzeOAuthAuthorizationUrl(
        "https://login.microsoftonline.com/common/oauth2/deviceauth", ctx);
    CHECK(v.is_phishing);
    CHECK(v.kind == boring::OAuthThreatKind::kDeviceCodePhishing);
    CHECK(boring::HasOAuthRiskFlag(
        v, boring::OAuthRiskFlag::kDeviceCodeCrossSiteLure));
  }
}

void TestOAuthZeroFalsePositives() {
  // 1. Standard Sign-In with Google / Microsoft / GitHub.
  CHECK(!boring::AnalyzeOAuthAuthorizationUrl(
             "https://accounts.google.com/o/oauth2/v2/auth"
             "?client_id=123&scope=openid%20email%20profile"
             "&redirect_uri=https%3A%2F%2Fapp.notion.so%2Fauth%2Fcallback")
             .is_phishing);
  CHECK(!boring::AnalyzeOAuthAuthorizationUrl(
             "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
             "?client_id=123&scope=openid%20User.Read%20offline_access"
             "&redirect_uri=https%3A%2F%2Fportal.acme.com%2Fcallback")
             .is_phishing);
  CHECK(!boring::AnalyzeOAuthAuthorizationUrl(
             "https://github.com/login/oauth/authorize"
             "?client_id=Iv1.123&scope=read:user%20user:email"
             "&redirect_uri=https%3A%2F%2Fvercel.com%2Fapi%2Fauth%2Fcallback")
             .is_phishing);

  // 2. Legitimate SaaS apps requesting Mail.ReadWrite / mail.google.com / repo
  //    on clean HTTPS non-lookalike non-IP domains must stay quiet.
  CHECK(!boring::AnalyzeOAuthAuthorizationUrl(
             "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
             "?scope=Mail.ReadWrite%20offline_access"
             "&redirect_uri=https%3A%2F%2Fapp.superhuman.com%2Foauth%2Fcb")
             .is_phishing);
  CHECK(!boring::AnalyzeOAuthAuthorizationUrl(
             "https://accounts.google.com/o/oauth2/v2/auth"
             "?scope=https%3A%2F%2Fmail.google.com%2F&access_type=offline"
             "&redirect_uri=https%3A%2F%2Fsync.thunderbird.net%2Foauth")
             .is_phishing);
  CHECK(!boring::AnalyzeOAuthAuthorizationUrl(
             "https://github.com/login/oauth/authorize"
             "?scope=repo%20admin:org"
             "&redirect_uri=https%3A%2F%2Fci.circleci.com%2Fauth%2Fgithub")
             .is_phishing);

  // 3. RFC 8252 native CLI loopback HTTP callbacks stay quiet.
  CHECK(!boring::AnalyzeOAuthAuthorizationUrl(
             "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
             "?scope=Files.ReadWrite.All%20offline_access"
             "&redirect_uri=http%3A%2F%2F127.0.0.1%3A8400%2Fcallback")
             .is_phishing);
  CHECK(!boring::AnalyzeOAuthAuthorizationUrl(
             "https://accounts.google.com/o/oauth2/v2/auth"
             "?scope=https%3A%2F%2Fmail.google.com%2F"
             "&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Foauth")
             .is_phishing);
  CHECK(!boring::AnalyzeOAuthAuthorizationUrl(
             "https://github.com/login/oauth/authorize"
             "?scope=repo"
             "&redirect_uri=vscode%3A%2F%2Fvscode.github-authentication%2Fdid-authenticate")
             .is_phishing);

  // 4. Legitimate direct device-code logins, same-IdP redirects, and ordinary
  //    docs/support links triggering same-IdP 302s stay quiet.
  CHECK(!boring::AnalyzeOAuthAuthorizationUrl(
             "https://microsoft.com/devicelogin")
             .is_phishing);
  CHECK(!boring::AnalyzeOAuthAuthorizationUrl(
             "https://github.com/login/device")
             .is_phishing);
  CHECK(!boring::AnalyzeOAuthAuthorizationUrl(
             "https://www.google.com/device")
             .is_phishing);
  {
    boring::OAuthNavigationContext same_idp;
    same_idp.was_server_redirect = true;
    same_idp.redirect_chain = {
        "https://aka.ms/devicelogin",
        "https://login.microsoftonline.com/common/oauth2/deviceauth",
    };
    CHECK(!boring::AnalyzeOAuthAuthorizationUrl(
               "https://login.microsoftonline.com/common/oauth2/deviceauth",
               same_idp)
               .is_phishing);
  }
  // Clicking microsoft.com/devicelogin from a third-party docs page (github.com)
  // triggers a same-IdP 302 -> login.microsoftonline.com; must stay quiet.
  {
    boring::OAuthNavigationContext docs_ms;
    docs_ms.referrer_url = "https://github.com/Azure/azure-cli/blob/dev/README.md";
    docs_ms.previous_url = "https://github.com/Azure/azure-cli/blob/dev/README.md";
    docs_ms.was_server_redirect = true;
    docs_ms.is_renderer_initiated = true;
    docs_ms.redirect_chain = {
        "https://microsoft.com/devicelogin",
        "https://login.microsoftonline.com/common/oauth2/deviceauth",
    };
    CHECK(!boring::AnalyzeOAuthAuthorizationUrl(
               "https://login.microsoftonline.com/common/oauth2/deviceauth",
               docs_ms)
               .is_phishing);
    CHECK(!boring::AnalyzeOAuthAuthorizationUrl(
               "https://microsoft.com/devicelogin", docs_ms)
               .is_phishing);
  }
  // Clicking aka.ms/devicelogin from an enterprise wiki (acme.atlassian.net).
  {
    boring::OAuthNavigationContext docs_aka;
    docs_aka.referrer_url = "https://acme.atlassian.net/wiki/spaces/IT/pages/123";
    docs_aka.previous_url = "https://acme.atlassian.net/wiki/spaces/IT/pages/123";
    docs_aka.was_server_redirect = true;
    docs_aka.is_renderer_initiated = true;
    docs_aka.redirect_chain = {
        "https://aka.ms/devicelogin",
        "https://login.microsoftonline.com/common/oauth2/deviceauth",
    };
    CHECK(!boring::AnalyzeOAuthAuthorizationUrl(
               "https://login.microsoftonline.com/common/oauth2/deviceauth",
               docs_aka)
               .is_phishing);
  }
  // Clicking www.google.com/device from a TV/device support page (support.roku.com).
  {
    boring::OAuthNavigationContext docs_google;
    docs_google.referrer_url = "https://support.roku.com/article/208755668";
    docs_google.previous_url = "https://support.roku.com/article/208755668";
    docs_google.was_server_redirect = true;
    docs_google.is_renderer_initiated = true;
    docs_google.redirect_chain = {
        "https://www.google.com/device",
        "https://accounts.google.com/o/oauth2/device/usercode",
    };
    CHECK(!boring::AnalyzeOAuthAuthorizationUrl(
               "https://accounts.google.com/o/oauth2/device/usercode",
               docs_google)
               .is_phishing);
    CHECK(!boring::AnalyzeOAuthAuthorizationUrl(
               "https://www.google.com/device", docs_google)
               .is_phishing);
  }
  // Direct local CLI opening RFC 8628 verification_uri_complete (no external
  // referrer or redirect) stays non-phishing.
  CHECK(!boring::AnalyzeOAuthAuthorizationUrl(
             "https://github.com/login/device?user_code=1234-5678")
             .is_phishing);

  // 5. Non-IdP URLs and SafetyLog host sanitization (zero query/token PII).
  CHECK(!boring::AnalyzeOAuthAuthorizationUrl(
             "https://app.example.invalid/oauth2/v2.0/authorize"
             "?scope=Mail.ReadWrite&redirect_uri=http://198.51.100.7/cb")
             .is_phishing);
  CHECK(boring::SanitizeSafetyLogHost(
            "https://login.microsoftonline.com/common/oauth2/deviceauth?otc=SECRET") ==
        "login.microsoftonline.com");
}

}  // namespace

int main() {
  TestBitbDetections();
  TestBitbZeroFalsePositives();
  TestOAuthConsentPhishing();
  TestDeviceCodePhishing();
  TestOAuthZeroFalsePositives();
  if (g_failures != 0) {
    std::cerr << "TOTAL FAILURES: " << g_failures << "\n";
    return 1;
  }
  std::cout << "WAVE22D_CPP_PROBE_OK\n";
  return 0;
}
"""


class Wave22DBitbOAuthCpp20ProbeTest(unittest.TestCase):
    def test_bitb_and_oauth_classifiers_cpp20_runtime_probe(self) -> None:
        with make_temp_dir("boring-w22d-probe-") as td:
            probe_cc = Path(td) / "wave22d_probe.cc"
            probe_cc.write_text(PROBE_SOURCE, encoding="utf-8", newline="\n")
            exe = _probe_cache.build_probe(
                "wave22d_bitb_oauth_probe",
                [probe_cc, BITB_GUARD_CC, LOOKALIKE_CC, SAFETY_LOG_CC],
                include_dirs=[CORE],
            )
            done = subprocess.run(
                [exe],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
                check=False,
            )
            self.assertEqual(
                done.returncode,
                0,
                f"C++20 probe failed:\nSTDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
            )
            self.assertIn("WAVE22D_CPP_PROBE_OK", done.stdout)


class Wave22DFuzzBitbOAuthTest(unittest.TestCase):
    def test_fuzz_bitb_oauth_standalone_and_libfuzzer_compile(self) -> None:
        compiler = find_clang_cl()
        if not compiler:
            self.skipTest("clang-cl is not available")
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("Visual Studio 2022 is not installed here")
        env, _cl = _probe_cache._vcvars_env(vcvars)

        with make_temp_dir("boring-w22d-fuzz-") as td:
            workdir = Path(td)
            exe_path = workdir / "fuzz_bitb_oauth.exe"

            # 1. Standalone mode: BORING_FUZZ_STANDALONE, /W3 /WX, execute.
            build_standalone = subprocess.run(
                [
                    compiler,
                    "/nologo",
                    "/std:c++20",
                    "/EHsc",
                    "/O2",
                    "/W3",
                    "/WX",
                    "/DBORING_FUZZ_STANDALONE",
                    f"/I{CORE}",
                    f"/Fe:{exe_path}",
                    str(FUZZ_BITB_CC),
                    str(BITB_GUARD_CC),
                    str(LOOKALIKE_CC),
                ],
                cwd=str(workdir),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
            self.assertEqual(
                build_standalone.returncode,
                0,
                f"Standalone fuzz build failed:\n{build_standalone.stdout}\n{build_standalone.stderr}",
            )

            run_standalone = subprocess.run(
                [str(exe_path), "--iters=500"],
                cwd=str(workdir),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
            )
            self.assertEqual(
                run_standalone.returncode,
                0,
                f"Standalone fuzz run failed:\n{run_standalone.stdout}\n{run_standalone.stderr}",
            )
            self.assertIn("fuzz_bitb_oauth: OK", run_standalone.stdout)

            # 2. LibFuzzer entry-point syntax check:
            #    -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION, /Zs /W4 /WX clean.
            check_libfuzzer = subprocess.run(
                [
                    compiler,
                    "/nologo",
                    "/std:c++20",
                    "/EHsc",
                    "/Zs",
                    "/W4",
                    "/WX",
                    "-DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION",
                    f"/I{CORE}",
                    str(FUZZ_BITB_CC),
                ],
                cwd=str(workdir),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
            self.assertEqual(
                check_libfuzzer.returncode,
                0,
                f"libFuzzer /Zs /W4 /WX failed:\n{check_libfuzzer.stdout}\n{check_libfuzzer.stderr}",
            )


class Wave22DBitbJsAndBundleNodeTest(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "node is not on PATH")
    def test_bitb_detect_node_suite_and_cached_4_detector_bundle(self) -> None:
        suite = subprocess.run(
            ["node", "--test", str(BITB_TEST_JS)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
        )
        self.assertEqual(suite.returncode, 0, suite.stdout + suite.stderr)

        # Verify globalThis.__boringScamBundle caches all 4 detectors
        # (phone, fakeUpdate, login, bitb) across first and second looks.
        bundle_harness = textwrap.dedent(
            """\
            const fs = require('node:fs');
            const vm = require('node:vm');
            const cfg = JSON.parse(fs.readFileSync(0, 'utf8'));
            const phoneSrc = fs.readFileSync(cfg.phone, 'utf8');
            const fakeUpdateSrc = fs.readFileSync(cfg.fakeUpdate, 'utf8');
            const loginSrc = fs.readFileSync(cfg.login, 'utf8');
            const bitbSrc = fs.readFileSync(cfg.bitb, 'utf8');

            const pwdInput = {
              tagName: 'INPUT',
              textContent: '',
              getAttribute: (n) => ({type: 'password', autocomplete: 'current-password'}[n] || null),
              getBoundingClientRect: () => ({width: 300, height: 36}),
              closest: () => null,
            };
            Object.defineProperty(pwdInput, 'value', {
              get() { throw new Error('must never read input values'); }
            });
            const descendants = [
              {tagName: 'DIV', textContent: 'Sign in - Google Accounts', getAttribute: (n) => n === 'class' ? 'window-titlebar' : null, getBoundingClientRect: () => ({width: 460, height: 32})},
              {tagName: 'BUTTON', textContent: '\\u2212', getAttribute: (n) => n === 'aria-label' ? 'Minimize' : null, getBoundingClientRect: () => ({width: 24, height: 24})},
              {tagName: 'BUTTON', textContent: '\\u25a1', getAttribute: (n) => n === 'aria-label' ? 'Maximize' : null, getBoundingClientRect: () => ({width: 24, height: 24})},
              {tagName: 'BUTTON', textContent: '\\u00d7', getAttribute: (n) => n === 'aria-label' ? 'Close' : null, getBoundingClientRect: () => ({width: 24, height: 24})},
              {tagName: 'DIV', textContent: 'https://accounts.google.com/v3/signin', getAttribute: (n) => n === 'class' ? 'fake-address-bar' : null, getBoundingClientRect: () => ({width: 420, height: 28})},
              pwdInput,
            ];
            const overlayEl = {
              tagName: 'DIV',
              textContent: 'Sign in - Google Accounts https://accounts.google.com/v3/signin',
              innerText: 'Sign in - Google Accounts https://accounts.google.com/v3/signin',
              getAttribute: () => null,
              matches: () => false,
              closest: () => null,
              getBoundingClientRect: () => ({width: 480, height: 540}),
              querySelectorAll: (sel) => {
                const tags = sel.split(',').map((s) => s.trim().toLowerCase());
                return descendants.filter((d) => tags.includes(d.tagName.toLowerCase()));
              },
            };
            const doc = {
              title: 'Claim Prize',
              location: {hostname: 'evil-prize.example.invalid'},
              fullscreenElement: null,
              body: {innerText: overlayEl.innerText},
              querySelectorAll: (sel) => {
                if (sel === 'input') return [pwdInput];
                if (sel.startsWith('div,')) return [overlayEl];
                return [];
              },
              querySelector: () => null,
            };
            const win = {
              innerWidth: 1280,
              innerHeight: 720,
              location: {hostname: 'evil-prize.example.invalid'},
              getComputedStyle: () => ({
                display: 'block', visibility: 'visible', opacity: '1',
                position: 'fixed', zIndex: '9999',
              }),
            };
            const ctx = vm.createContext({document: doc, window: win});

            const bootstrap = `(function() {
              var b = globalThis.__boringScamBundle || (globalThis.__boringScamBundle = {});
              if (!b.phone) { b.phone = ${phoneSrc}; }
              if (!b.fakeUpdate) { b.fakeUpdate = ${fakeUpdateSrc}; }
              if (!b.login) { b.login = ${loginSrc}; }
              if (!b.bitb) { b.bitb = ${bitbSrc}; }
              return {
                phone: b.phone.scanDocument(document, window, false),
                fakeUpdate: b.fakeUpdate.scanDocument(document, window, false),
                login: b.login.extractSignals(document, window),
                bitb: b.bitb.extractSignals(document, window),
              };
            })()`;
            const r1 = vm.runInContext(bootstrap, ctx);
            if (!r1.bitb || !r1.bitb.hasFloatingOverlay || !r1.bitb.hasFakeAddressBar) {
              throw new Error('Expected BitB signal extraction: ' + JSON.stringify(r1.bitb));
            }
            const cachedBitb = ctx.__boringScamBundle.bitb;

            const invoke = `(function() {
              var b = globalThis.__boringScamBundle;
              if (!b || !b.phone) return null;
              return {
                phone: b.phone.scanDocument(document, window, false),
                fakeUpdate: b.fakeUpdate ? b.fakeUpdate.scanDocument(document, window, false) : null,
                login: b.login ? b.login.extractSignals(document, window) : null,
                bitb: b.bitb ? b.bitb.extractSignals(document, window) : null,
              };
            })()`;
            const r2 = vm.runInContext(invoke, ctx);
            if (ctx.__boringScamBundle.bitb !== cachedBitb) {
              throw new Error('bitb detector was not cached on __boringScamBundle');
            }
            if (JSON.stringify(r1) !== JSON.stringify(r2)) {
              throw new Error('cached second look diverged');
            }
            console.log('BUNDLE_4_DETECTORS_OK');
            """
        )
        proc = subprocess.run(
            ["node", "-e", bundle_harness],
            input=json.dumps(
                {
                    "phone": str(PHONE_DIR / "phone_scam_detect.js"),
                    "fakeUpdate": str(PHONE_DIR / "fake_update_detect.js"),
                    "login": str(SCAM_DIR / "login_impersonation_detect.js"),
                    "bitb": str(BITB_DETECT_JS),
                }
            ),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("BUNDLE_4_DETECTORS_OK", proc.stdout)


class Wave22DContractsGnAndHygieneTest(unittest.TestCase):
    def test_wiring_contracts_hygiene_patch_budget_and_gn_format(self) -> None:
        # 1. Hygiene invariants across all owned files + this test file.
        for path in (*OWNED_FILES, Path(__file__).resolve()):
            with self.subTest(file=path.name):
                self.assertTrue(path.is_file(), f"Missing {path}")
                raw = path.read_bytes()
                self.assertGreater(len(raw), 0, f"Zero-byte file: {path}")
                self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"BOM in {path}")
                text = raw.decode("utf-8")
                self.assertIsNone(EM_DASH_RE.search(text), f"Em dash in {path}")
                self.assertIsNone(
                    FORBIDDEN_WORD_RE.search(text), f"Forbidden word in {path}"
                )
                if path != Path(__file__).resolve():
                    self.assertNotIn("kPassportKnownSites", text)

        # 2. Pure C++20 guard module: zero //chrome/, zero //content/, zero std::regex.
        for pure_path in (BITB_GUARD_H, BITB_GUARD_CC):
            text = read(pure_path)
            self.assertNotIn('#include "chrome/', text, pure_path.name)
            self.assertNotIn('#include "content/', text, pure_path.name)
            self.assertNotIn("<regex>", text, pure_path.name)
            self.assertNotIn("std::regex", text, pure_path.name)

        # 3. PhoneScamTabHelper contracts: single IPC in Scan(), cached bundle
        #    with b.bitb, OAuth check on redirect & commit, non-OTR SafetyLog.
        phone_h = read(PHONE_HELPER_H)
        phone_cc = read(PHONE_HELPER_CC)
        self.assertIn("void DidRedirectNavigation(", phone_h)
        self.assertIn("void OnBitbScanned(", phone_h)
        self.assertIn("void CheckOAuthNavigation(", phone_h)

        scan_body = phone_cc.split("void PhoneScamTabHelper::Scan(", 1)[1].split(
            "scoped_refptr<base::SequencedTaskRunner> GetSafetyLogTaskRunner(", 1
        )[0]
        self.assertEqual(scan_body.count("ExecuteJavaScriptInIsolatedWorld("), 1)
        for needle in (
            "kBitbDetectScript",
            "b.bitb",
            "OnBitbScanned(",
            "AnalyzeBitbSignal(",
            "AnalyzeOAuthAuthorizationUrl(",
            "DidRedirectNavigation(",
            "CheckOAuthNavigation(",
            '"bitb_banner_shown"',
            '"oauth_consent_warning"',
            '"oauth_device_code_warning"',
            "context->IsOffTheRecord()",
        ):
            self.assertIn(needle, phone_cc, needle)

        # 4. connections.json & patch budget (<= 74 active patches).
        self.assertEqual(check_connections.check(CORE), [])
        budget = patch_budget.analyze_patch_tree(CORE / "patches")
        self.assertTrue(budget["check"]["passed"], budget["check"]["violations"])
        self.assertLessEqual(budget["summary"]["active_patches"], 74)

        # 5. gn format --dry-run rc=0 on scam/BUILD.gn & scam/phone/BUILD.gn.
        gn_bin = (
            str(CHROMIUM_159_GN) if CHROMIUM_159_GN.is_file() else shutil.which("gn")
        )
        if gn_bin:
            for gn_file in (SCAM_GN, PHONE_GN):
                with self.subTest(gn=gn_file.relative_to(CORE).as_posix()):
                    res = subprocess.run(
                        [gn_bin, "format", "--dry-run", str(gn_file)],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        timeout=30,
                    )
                    self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


class Wave22DChromium159ClangClTest(unittest.TestCase):
    def test_read_only_chromium_159_clang_cl_zs_wx_on_bitb_and_phone_helper(
        self,
    ) -> None:
        if not (CHROMIUM_159_OUT / "build.ninja").is_file():
            self.skipTest(f"Chromium 159 build.ninja missing in {CHROMIUM_159_OUT}")
        fallback_gen = (
            CHROMIUM_159_FALLBACK_GEN
            if (
                CHROMIUM_159_FALLBACK_GEN / "base" / "debug" / "debugging_buildflags.h"
            ).is_file()
            else None
        )
        if (
            fallback_gen is None
            and not (
                CHROMIUM_159_OUT / "gen" / "base" / "debug" / "debugging_buildflags.h"
            ).is_file()
        ):
            self.skipTest("Chromium 159 generated headers missing")

        with make_temp_dir("boring-w22d-clang-") as td:
            gen_tmp = Path(td)
            phone_hdr = (
                gen_tmp
                / "components"
                / "boring"
                / "scam"
                / "phone"
                / "phone_scam_scripts.h"
            )
            phone_hdr.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run(
                [
                    sys.executable,
                    str(EMBED_SCRIPTS),
                    str(phone_hdr),
                    f"kPhoneScamDetectScript={PHONE_DIR / 'phone_scam_detect.js'}",
                    f"kLoginImpersonationDetectScript={SCAM_DIR / 'login_impersonation_detect.js'}",
                    f"kFakeUpdateDetectScript={PHONE_DIR / 'fake_update_detect.js'}",
                    f"kBitbDetectScript={BITB_DETECT_JS}",
                ],
                check=True,
            )
            self.assertIn("kBitbDetectScript[]", read(phone_hdr))

            targets = (
                (BITB_GUARD_CC, "obj/components/boring/scam/scam/lookalike_brands.obj"),
                (
                    PHONE_HELPER_CC,
                    "obj/components/boring/scam/scam/lookalike_navigation_throttle.obj",
                ),
            )

            for src, like_obj in targets:
                with self.subTest(source=src.name):
                    base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, like_obj)
                    cmd = check_compile.retarget(base_cmd, src.resolve(), gen_tmp)
                    if (
                        cmd[0].lower().endswith(("ninja", "ninja.exe"))
                        or cmd[1:3] == ["-t", "msvc"]
                    ) and "--" in cmd:
                        cmd = cmd[cmd.index("--") + 1 :]
                    if "/" in cmd[0] or "\\" in cmd[0]:
                        cmd[0] = str((CHROMIUM_159_OUT / cmd[0]).resolve())
                    if fallback_gen is not None:
                        remapped: list[str] = []
                        for arg in cmd:
                            remapped.append(arg)
                            if arg in ("-Igen", "/Igen"):
                                remapped.append(f"-I{fallback_gen.as_posix()}")
                            elif arg.startswith(("-Igen/", "/Igen/")):
                                remapped.append(
                                    f"-I{(fallback_gen / arg[6:]).as_posix()}"
                                )
                        cmd = remapped
                    cmd.extend(
                        [
                            "/WX",
                            "/clang:-Wall",
                            "/clang:-Wextra",
                            "/clang:-Wno-missing-field-initializers",
                            "/clang:-Wmissing-designated-field-initializers",
                            "/clang:-Wno-unused-parameter",
                            "/clang:-Wexit-time-destructors",
                            "/clang:-Werror",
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
                    )
                    self.assertEqual(
                        done.returncode,
                        0,
                        f"clang-cl /Zs /WX failed on {src.name}:\n{done.stdout}\n{done.stderr}",
                    )


if __name__ == "__main__":
    unittest.main()
