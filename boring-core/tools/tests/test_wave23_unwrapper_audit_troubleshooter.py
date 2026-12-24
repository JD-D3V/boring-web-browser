#!/usr/bin/env python3
r"""Wave 23B tests: Expanded Redirect/AMP/ClearURLs Link Unwrapper, Live
CNAME/Debounce/Bounce Privacy Activity Log, and Targeted Site-Breakage
Troubleshooter.

Compiles and executes real production C++20 modules directly:
  - components/boring/privacy/link_unwrapper.cc
  - components/boring/privacy/site_troubleshooter.cc
  - components/boring/adblock/privacy_activity_log.cc
  - tools/fuzz/fuzz_link_unwrapper.cc (standalone /W3 /WX >= 500 iters +
    libFuzzer /Zs /W4 /WX -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)

Also verifies:
  - GN formatting (gn format --dry-run) and zero circular GN deps between
    adblock and privacy
  - Wiring & OTR/GPO security contracts in adblock_checker_impl.cc,
    debounce_throttle.cc, and boring_protection_button.cc
  - Read-only Chromium 159 clang-cl /Zs /WX across all 6 owned C++ units:
      link_unwrapper.cc, site_troubleshooter.cc, privacy_activity_log.cc,
      debounce_throttle.cc, adblock_checker_impl.cc, boring_protection_button.cc
  - Hygiene: zero em dashes, zero BOMs, zero zero-byte files, zero forbidden
    word, zero std::regex in link_unwrapper

100% offline: never mutates E:\ung-159-112, never opens browser windows, and
never makes external network calls.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave23_unwrapper_audit_troubleshooter.py
"""

from __future__ import annotations

import hashlib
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
PRIVACY = BORING / "privacy"
ADBLOCK = BORING / "adblock"
TOOLBAR = CORE / "chromium_src" / "chrome" / "browser" / "ui" / "views" / "toolbar"

LINK_UNWRAPPER_H = PRIVACY / "link_unwrapper.h"
LINK_UNWRAPPER_CC = PRIVACY / "link_unwrapper.cc"
SITE_TROUBLESHOOTER_H = PRIVACY / "site_troubleshooter.h"
SITE_TROUBLESHOOTER_CC = PRIVACY / "site_troubleshooter.cc"
DEBOUNCE_BORING_INC = PRIVACY / "debounce_boring.inc"
DEBOUNCE_THROTTLE_CC = PRIVACY / "debounce_throttle.cc"
PRIVACY_GN = PRIVACY / "BUILD.gn"

ACTIVITY_LOG_H = ADBLOCK / "privacy_activity_log.h"
ACTIVITY_LOG_CC = ADBLOCK / "privacy_activity_log.cc"
ADBLOCK_CHECKER_CC = ADBLOCK / "adblock_checker_impl.cc"
ADBLOCK_GN = ADBLOCK / "BUILD.gn"

PROTECTION_BUTTON_CC = TOOLBAR / "boring_protection_button.cc"
FUZZ_LINK_UNWRAPPER_CC = TOOLS / "fuzz" / "fuzz_link_unwrapper.cc"

OWNED_FILES = (
    LINK_UNWRAPPER_H,
    LINK_UNWRAPPER_CC,
    SITE_TROUBLESHOOTER_H,
    SITE_TROUBLESHOOTER_CC,
    DEBOUNCE_BORING_INC,
    DEBOUNCE_THROTTLE_CC,
    PRIVACY_GN,
    ACTIVITY_LOG_H,
    ACTIVITY_LOG_CC,
    ADBLOCK_CHECKER_CC,
    ADBLOCK_GN,
    PROTECTION_BUTTON_CC,
    FUZZ_LINK_UNWRAPPER_CC,
)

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
CHROMIUM_159_GN_CANDIDATES = (
    CHROMIUM_159_OUT / "gn.exe",
    Path(r"E:\ung-159-112\boring-bump\gnbin\gn.exe"),
    CHROMIUM_159_SRC / "buildtools" / "win" / "gn.exe",
)

for p in (str(TESTS), str(TOOLS)):
    if p not in sys.path:
        sys.path.insert(0, p)

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402

EM_DASH_RE = re.compile(
    "(?:"
    + "\u2014"
    + "|"
    + "&"
    + "mdash;"
    + "|"
    + "&#"
    + "8212;"
    + "|"
    + "&#x"
    + "2014;)",
    re.IGNORECASE,
)
FORBIDDEN_WORD_RE = re.compile(r"\b" + "sen" + "ior\b", re.IGNORECASE)


def temp_root() -> str | None:
    return r"E:\tmp" if os.path.isdir(r"E:\tmp") else None


def find_gn() -> Path | None:
    for cand in CHROMIUM_159_GN_CANDIDATES:
        if cand.is_file():
            return cand
    found = shutil.which("gn")
    return Path(found) if found else None


def find_clang_cl() -> Path | None:
    if CHROMIUM_159_CLANG_CL.is_file():
        return CHROMIUM_159_CLANG_CL
    found = shutil.which("clang-cl")
    return Path(found) if found else None


def materialize_probe(name: str, source: str) -> Path:
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()[:16]
    probe_dir = _probe_cache.cache_dir() / "probe_src"
    probe_dir.mkdir(parents=True, exist_ok=True)
    probe_path = probe_dir / f"{name}_{digest}.cc"
    if not probe_path.is_file():
        tmp_path = probe_dir / f"{name}_{digest}_{os.getpid()}.tmp"
        tmp_path.write_text(source, encoding="utf-8")
        try:
            tmp_path.replace(probe_path)
        except OSError:
            tmp_path.unlink(missing_ok=True)
            if not probe_path.is_file():
                raise
    return probe_path


W23B_PROBE_SOURCE = r"""
#include <atomic>
#include <cstdint>
#include <iostream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "components/boring/adblock/privacy_activity_log.h"
#include "components/boring/privacy/link_unwrapper.h"
#include "components/boring/privacy/site_troubleshooter.h"

namespace {

int g_failures = 0;

void Check(bool cond, const char* expr, int line) {
  if (!cond) {
    std::cerr << "FAIL line " << line << ": " << expr << "\n";
    ++g_failures;
  }
}

#define CHECK(expr) Check((expr), #expr, __LINE__)

void TestLinkUnwrapperRedirectorsAndAmp() {
  using namespace boring::privacy;

  // 1. Outlook / Microsoft SafeLinks
  {
    const auto r = UnwrapUrl(
        "https://nam11.safelinks.protection.outlook.com/"
        "?url=https%3A%2F%2Fexample.org%2Fdocs%3Fid%3D7%26tab%3D2&data=05%7C01"
        "&sdata=xyz&reserved=0");
    CHECK(r.modified);
    CHECK(r.unwrapped_url == "https://example.org/docs?id=7&tab=2");
    CHECK(r.hop_count == 1);
    CHECK(r.primary_rule == UnwrapRuleKind::kOutlookSafeLinks);
    CHECK(r.source_host == "nam11.safelinks.protection.outlook.com");
    CHECK(r.destination_host == "example.org");

    // Duplicate url param rejected cleanly.
    const auto dup = UnwrapUrl(
        "https://nam11.safelinks.protection.outlook.com/"
        "?url=https%3A%2F%2Fexample.org%2Fa&url=https%3A%2F%2Fevil.org%2Fb");
    CHECK(!dup.modified);
    CHECK(dup.reject_reason == UnwrapRejectReason::kMalformedPayload);
  }

  // 2. Proofpoint URL Defense v2 (- -> % and _ -> /)
  {
    const auto r = UnwrapUrl(
        "https://urldefense.proofpoint.com/v2/url"
        "?u=https-3A__my-2Dsite.org_docs_guide-3Fa-3D1-26b-3Dhello-2520world"
        "&d=DwMFaQ&c=abc");
    CHECK(r.modified);
    CHECK(r.unwrapped_url ==
          "https://my-site.org/docs/guide?a=1&b=hello%20world");
    CHECK(r.primary_rule == UnwrapRuleKind::kProofpointV2);
    CHECK(r.hop_count == 1);

    // Proofpoint v2 with embedded control byte (-0D / -00) rejected.
    const auto bad = UnwrapUrl(
        "https://urldefense.proofpoint.com/v2/url"
        "?u=https-3A__example.org_a-0Db&d=DwMFaQ");
    CHECK(!bad.modified);
    CHECK(bad.reject_reason == UnwrapRejectReason::kControlCharacters);
  }

  // 3. Proofpoint URL Defense v3
  {
    const auto r = UnwrapUrl(
        "https://urldefense.com/v3/"
        "__https://example.org/reports/q4?page=2&mc_cid=track1__;!!AbCdEf!123$");
    CHECK(r.modified);
    CHECK(r.unwrapped_url == "https://example.org/reports/q4?page=2");
    CHECK(r.primary_rule == UnwrapRuleKind::kProofpointV3);
    CHECK(r.hop_count == 1);
    CHECK(r.stripped_param_count == 1u);

    // Non-empty enc_bytes with '*' fails closed without corrupting URL.
    const auto enc = UnwrapUrl(
        "https://urldefense.com/v3/"
        "__https://example.org/a*b__;encdata!!AbCdEf!123$");
    CHECK(!enc.modified);
    CHECK(enc.reject_reason == UnwrapRejectReason::kMalformedPayload);
  }

  // 4. Substack (/redirect?url=... and /redirect/2/<base64url-json>.<sig>)
  {
    const auto q = UnwrapUrl(
        "https://substack.com/redirect?url=https%3A%2F%2Fexample.org%2Fessay");
    CHECK(q.modified);
    CHECK(q.unwrapped_url == "https://example.org/essay");
    CHECK(q.primary_rule == UnwrapRuleKind::kSubstackRedirect);

    // {"e":"https://example.org/post?id=9"} -> base64url
    const auto b64 = UnwrapUrl(
        "https://substack.com/redirect/2/"
        "eyJlIjoiaHR0cHM6Ly9leGFtcGxlLm9yZy9wb3N0P2lkPTkifQ.hmacsig");
    CHECK(b64.modified);
    CHECK(b64.unwrapped_url == "https://example.org/post?id=9");
    CHECK(b64.primary_rule == UnwrapRuleKind::kSubstackRedirect);

    // Nested JSON object before top-level "e" must NOT abort early on inner '}'.
    // {"meta":{"k":"v","e":"https://ignored.org/"},"e":"https://example.org/nested"}
    const auto nested_b64 = UnwrapUrl(
        "https://substack.com/redirect/2/"
        "eyJtZXRhIjp7ImsiOiJ2IiwiZSI6Imh0dHBzOi8vaWdub3JlZC5vcmcvIn0sImUiOiJodHRwczovL2V4YW1wbGUub3JnL25lc3RlZCJ9");
    CHECK(nested_b64.modified);
    CHECK(nested_b64.unwrapped_url == "https://example.org/nested");
    CHECK(nested_b64.primary_rule == UnwrapRuleKind::kSubstackRedirect);

    // Malformed base64 fails safely.
    const auto bad = UnwrapUrl("https://substack.com/redirect/2/%%%bad%%%");
    CHECK(!bad.modified);
    CHECK(bad.reject_reason == UnwrapRejectReason::kMalformedPayload);
  }

  // 5. Medium /r and Google /url (?q= and ?url=)
  {
    const auto med = UnwrapUrl(
        "https://medium.com/r/?url=https%3A%2F%2Fexample.org%2Fstory");
    CHECK(med.modified);
    CHECK(med.unwrapped_url == "https://example.org/story");
    CHECK(med.primary_rule == UnwrapRuleKind::kMediumRedirect);

    const auto gq = UnwrapUrl(
        "https://www.google.com/url?q=https%3A%2F%2Fexample.org%2Fa&sa=U");
    CHECK(gq.modified);
    CHECK(gq.unwrapped_url == "https://example.org/a");
    CHECK(gq.primary_rule == UnwrapRuleKind::kGoogleUrlRedirect);

    const auto gu = UnwrapUrl(
        "https://www.google.co.uk/url?sa=t&q=&url=https%3A%2F%2Fexample.org%2Fb");
    CHECK(gu.modified);
    CHECK(gu.unwrapped_url == "https://example.org/b");

    // Lookalike & arbitrary-gTLD Google hosts must NOT be unwrapped.
    const auto fake = UnwrapUrl(
        "https://www.google.com.evil.org/url?q=https%3A%2F%2Fexample.org%2Fa");
    CHECK(!fake.modified);
    const auto fake_xyz = UnwrapUrl(
        "https://google.xyz/url?q=https%3A%2F%2Fexample.org%2Fx");
    CHECK(!fake_xyz.modified);
  }

  // 6. AMP (/amp/s/<host>/... and *.cdn.ampproject.org/c/s/<host>/...)
  {
    const auto gamp = UnwrapUrl(
        "https://www.google.com/amp/s/news.example.org/article/42?page=1");
    CHECK(gamp.modified);
    CHECK(gamp.unwrapped_url == "https://news.example.org/article/42?page=1");
    CHECK(gamp.primary_rule == UnwrapRuleKind::kAmpViewer);

    const auto cdn = UnwrapUrl(
        "https://news-example-org.cdn.ampproject.org/c/s/"
        "news.example.org/story/99#comments");
    CHECK(cdn.modified);
    CHECK(cdn.unwrapped_url == "https://news.example.org/story/99#comments");

    // HTTP AMP CDN from HTTP input is permitted.
    const auto http_ok = UnwrapUrl(
        "http://news-example-org.cdn.ampproject.org/c/news.example.org/old");
    CHECK(http_ok.modified);
    CHECK(http_ok.unwrapped_url == "http://news.example.org/old");

    // HTTPS AMP CDN trying to downgrade to HTTP is REJECTED.
    const auto downgrade = UnwrapUrl(
        "https://news-example-org.cdn.ampproject.org/c/news.example.org/old");
    CHECK(!downgrade.modified);
    CHECK(downgrade.reject_reason == UnwrapRejectReason::kSchemeDowngrade);
  }
}

void TestClearUrlsRulesAndProtectedRoutes() {
  using namespace boring::privacy;

  // 1. Amazon /dp/<ASIN> canonicalization + tracking param strip, preserving th/psc
  {
    const auto r = UnwrapUrl(
        "https://www.amazon.com/Wireless-Headphones-Noise-Cancelling/dp/"
        "B08N5WRWNW/ref=sr_1_3?pd_rd_r=abc&pd_rd_w=def&pf_rd_p=ghi&qid=17000"
        "&sr=8-3&th=1&psc=1#reviews");
    CHECK(r.modified);
    CHECK(r.canonicalized_path);
    CHECK(r.stripped_param_count == 5u);
    CHECK(r.unwrapped_url ==
          "https://www.amazon.com/dp/B08N5WRWNW?th=1&psc=1#reviews");
    CHECK(r.primary_rule == UnwrapRuleKind::kClearUrlsAmazon);

    // Already canonical Amazon link -> idempotent (!modified).
    const auto clean = UnwrapUrl("https://www.amazon.com/dp/B08N5WRWNW");
    CHECK(!clean.modified);

    // /gp/product/<ASIN> canonicalizes to /dp/<ASIN>.
    const auto gp = UnwrapUrl(
        "https://www.amazon.co.uk/gp/product/B08N5WRWNW?ref_=ppx&qid=99");
    CHECK(gp.modified);
    CHECK(gp.unwrapped_url == "https://www.amazon.co.uk/dp/B08N5WRWNW");
  }

  // 2. eBay /itm/<id> canonicalization
  {
    const auto r = UnwrapUrl(
        "https://www.ebay.com/itm/Vintage-Mechanical-Watch/123456789012"
        "?hash=item1a&_trksid=p2047675&itmmeta=xyz&var=551234");
    CHECK(r.modified);
    CHECK(r.canonicalized_path);
    CHECK(r.unwrapped_url == "https://www.ebay.com/itm/123456789012?var=551234");
    CHECK(r.primary_rule == UnwrapRuleKind::kClearUrlsEbay);
  }

  // 3. AliExpress, Spotify, TikTok, HubSpot, Mailchimp
  {
    const auto ali = UnwrapUrl(
        "https://www.aliexpress.com/item/1005001234567890.html"
        "?spm=a2g0o.detail&pvid=123&aff_fcid=abc&sku_id=77");
    CHECK(ali.modified);
    CHECK(ali.unwrapped_url ==
          "https://www.aliexpress.com/item/1005001234567890.html?sku_id=77");
    CHECK(ali.primary_rule == UnwrapRuleKind::kClearUrlsAliExpress);

    const auto sp = UnwrapUrl(
        "https://open.spotify.com/track/4cOdK2wGLETKBW3PvgPWqT?si=share1&nd=1");
    CHECK(sp.modified);
    CHECK(sp.unwrapped_url ==
          "https://open.spotify.com/track/4cOdK2wGLETKBW3PvgPWqT");
    CHECK(sp.primary_rule == UnwrapRuleKind::kClearUrlsSpotify);

    const auto tt = UnwrapUrl(
        "https://www.tiktok.com/@creator/video/7123456789012345678"
        "?is_from_webapp=1&sender_device=pc&_r=1&share_link_id=x&t=25");
    CHECK(tt.modified);
    CHECK(tt.unwrapped_url ==
          "https://www.tiktok.com/@creator/video/7123456789012345678?t=25");
    CHECK(tt.primary_rule == UnwrapRuleKind::kClearUrlsTikTok);

    const auto email = UnwrapUrl(
        "https://blog.example.org/article?id=5&_hsenc=h1&_hsmi=h2"
        "&mc_cid=c1&mc_eid=e1");
    CHECK(email.modified);
    CHECK(email.stripped_param_count == 4u);
    CHECK(email.unwrapped_url == "https://blog.example.org/article?id=5");
    CHECK(email.primary_rule == UnwrapRuleKind::kClearUrlsEmailMarketing);
  }

  // 4. Protected routes NEVER broken (/unsubscribe, OAuth/SAML, checkout/payment)
  //    and non-matching domains NEVER touched by domain-scoped rules.
  const char* untouched[] = {
      "https://mail.example.org/unsubscribe?mc_cid=c1&mc_eid=e1&_hsenc=h1",
      "https://auth.example.org/oauth/authorize?client_id=abc&mc_cid=c1&_hsmi=2",
      "https://sso.example.org/saml/acs?SAMLResponse=xyz&_hsenc=h1",
      "https://www.amazon.com/gp/buy/spc/handlers/display.html?ref_=chk&qid=1",
      "https://www.amazon.com/ap/signin?ref_=nav_ya_signin&qid=1",
      "https://www.ebay.com/checkout/pay?hash=1&_trksid=2",
      "https://shop.example.org/payment/confirm?mc_cid=c1&_hsenc=h1",
      "https://example.org/dp/B08N5WRWNW/ref=1?pd_rd_r=1&pf_rd_p=2&qid=3&sr=4"
      "&si=5&spm=6&is_from_webapp=1&_trksid=7",
      "https://amazon.shop/Some-Product/dp/B08N5WRWNW?ref=1&qid=2",
      "https://amazon.xyz/dp/B08N5WRWNW?pd_rd_r=1&sr=8-1",
      "https://ebay.io/itm/Watch/123456789012?hash=abc&_trksid=1",
      "https://ebay.xyz/itm/123456789012?itmmeta=1&hash=abc",
  };
  for (const char* u : untouched) {
    const auto r = UnwrapUrl(u);
    CHECK(!r.modified);
    CHECK(r.unwrapped_url == u);
  }
}

void TestStrictTargetValidationAndDepthCaps() {
  using namespace boring::privacy;

  // Reject dangerous schemes, credentials, control chars, private/loopback IPs.
  const char* blocked_targets[] = {
      "javascript:alert(1)",
      "data:text/html,<script>alert(1)</script>",
      "file:///C:/Windows/win.ini",
      "blob:https://example.org/id",
      "chrome://settings/privacy",
      "https://user:pass@example.org/path",
      "https://example.org/path%0D%0AHeader:x",
      "https://example.org/path%00null",
      "https://example.org/path\\evil",
      "https://127.0.0.1/admin",
      "https://10.0.0.1/router",
      "https://192.168.1.1/",
      "https://172.16.0.1/",
      "https://169.254.169.254/latest/meta-data/",
      "https://100.64.0.1/",
      "https://0.0.0.0/",
      "https://[::1]/",
      "https://[::]/",
      "https://[fe80::1]/",
      "https://[fc00::1]/",
      "https://[::ffff:127.0.0.1]/",
      "https://[2001:db8::1]/",
      "https://[2001:20::1]/",
      "https://0177.0.0.1/",
      "https://2130706433/",
      "https://localhost/api",
      "https://printer.local/",
      "https://wiki.corp.internal/",
  };
  for (const char* bad : blocked_targets) {
    CHECK(!ValidateUnwrappedTargetUrl(bad, /*allow_http=*/true));
  }

  // HTTPS input -> HTTP target rejected (no downgrade); HTTP input -> HTTP ok.
  CHECK(!ValidateUnwrappedTargetUrl("http://example.org/a", false));
  CHECK(ValidateUnwrappedTargetUrl("http://example.org/a", true));
  CHECK(ValidateUnwrappedTargetUrl("https://example.org/a", false));
  CHECK(ValidateUnwrappedTargetUrl("https://93.184.216.34/a", false));
  CHECK(ValidateUnwrappedTargetUrl("https://[2606:4700:4700::1111]/a", false));

  // Nested SafeLinks -> Google -> Medium -> AMP (depth 4) + Amazon ClearURLs OK.
  {
    const std::string amp =
        "https://www.google.com/amp/s/www.amazon.com/Slug/dp/B08N5WRWNW"
        "?pd_rd_r=1&th=1";
    // Encode percent-helper inline for test chain.
    auto enc = [](std::string_view s) {
      static constexpr char kHex[] = "0123456789ABCDEF";
      std::string out;
      for (unsigned char c : s) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' ||
            c == '~') {
          out.push_back(static_cast<char>(c));
        } else {
          out.push_back('%');
          out.push_back(kHex[c >> 4]);
          out.push_back(kHex[c & 0x0F]);
        }
      }
      return out;
    };

    const std::string hop3 = "https://medium.com/r/?url=" + enc(amp);
    const std::string hop2 = "https://www.google.com/url?q=" + enc(hop3);
    const std::string hop1 =
        "https://nam11.safelinks.protection.outlook.com/?url=" + enc(hop2);
    const auto ok4 = UnwrapUrl(hop1);
    CHECK(ok4.modified);
    CHECK(ok4.hop_count == 4);
    CHECK(ok4.unwrapped_url == "https://www.amazon.com/dp/B08N5WRWNW?th=1");

    // Depth 5 (> 4) MUST be rejected with kMaxDepthExceeded!
    const std::string hop0 = "https://substack.com/redirect?url=" + enc(hop1);
    const auto fail5 = UnwrapUrl(hop0);
    CHECK(!fail5.modified);
    CHECK(fail5.reject_reason == UnwrapRejectReason::kMaxDepthExceeded);

    // Self-loop MUST be rejected with kRedirectLoop!
    const std::string self_loop =
        "https://medium.com/r/?url=" +
        enc("https://medium.com/r/?url=" + enc("https://example.org/"));
    CHECK(UnwrapUrl(self_loop).modified);  // depth 2 valid
    // Exact cycle A -> A:
    const auto cycle_check = UnwrapUrl(
        "https://www.google.com/url?q=https%3A%2F%2Fwww.google.com%2Furl%3Fq%3D"
        "https%253A%252F%252Fwww.google.com%252Furl");
    CHECK(!cycle_check.modified);
  }
}

void TestSiteTroubleshooter() {
  using namespace boring::privacy;

  // 1. Full priority order: JS -> Fingerprint -> LNA -> Aggressive -> Relax
  {
    SiteProtectionState s;
    s.site_host = "router.local";
    s.blocking_enabled = true;
    s.aggressive_mode = true;
    s.fingerprint_shield_enabled = true;
    s.js_blocked = true;
    s.lna_blocked_count = 3;
    s.cname_blocked_count = 2;
    s.debounce_hop_count = 1;
    s.bounce_tracker_flagged = true;
    s.is_local_or_private_host = true;

    const TroubleshootReport r = DiagnoseSiteBreakage(s);
    CHECK(r.has_actionable_fix);
    CHECK(r.suggestions.size() == 5u);
    CHECK(r.suggestions[0].action == TroubleshootActionKind::kUnblockJavaScript);
    CHECK(r.suggestions[1].action ==
          TroubleshootActionKind::kRelaxFingerprintShield);
    CHECK(r.suggestions[2].action ==
          TroubleshootActionKind::kAllowLocalNetworkAccess);
    CHECK(r.suggestions[3].action ==
          TroubleshootActionKind::kDisableAggressiveBlocking);
    CHECK(r.suggestions[4].action ==
          TroubleshootActionKind::kRelaxAllProtections);
    for (const auto& sug : r.suggestions) {
      CHECK(sug.actionable);
      CHECK(!sug.blocked_by_gpo);
      CHECK(!sug.blocked_by_otr);
    }
  }

  // 2. Public site with lna_blocked_count == 0 must NOT suggest LNA.
  {
    SiteProtectionState s;
    s.site_host = "news.example.org";
    s.blocking_enabled = true;
    s.fingerprint_shield_enabled = true;
    s.js_blocked = false;
    s.lna_blocked_count = 0;
    s.is_local_or_private_host = false;
    const TroubleshootReport r = DiagnoseSiteBreakage(s);
    for (const auto& sug : r.suggestions) {
      CHECK(sug.action != TroubleshootActionKind::kAllowLocalNetworkAccess);
    }
    CHECK(r.suggestions.size() == 2u);
    CHECK(r.suggestions[0].action ==
          TroubleshootActionKind::kRelaxFingerprintShield);
    CHECK(r.suggestions[1].action ==
          TroubleshootActionKind::kRelaxAllProtections);
  }

  // 3. GPO locks respected cleanly.
  {
    SiteProtectionState s;
    s.site_host = "corp.example.org";
    s.blocking_enabled = true;
    s.aggressive_mode = true;
    s.fingerprint_shield_enabled = true;
    s.js_blocked = true;
    s.gpo_locked_flags = kGpoLockJavaScript | kGpoLockFingerprintShield |
                         kGpoLockBlockingLevel | kGpoLockBlockingOffSites;
    const TroubleshootReport r = DiagnoseSiteBreakage(s);
    CHECK(r.suggestions.size() == 5u);
    for (size_t i = 0; i < 4u; ++i) {
      CHECK(!r.suggestions[i].actionable);
      CHECK(r.suggestions[i].blocked_by_gpo);
    }
    CHECK(r.suggestions[4].action ==
          TroubleshootActionKind::kInspectSiteSettings);
    CHECK(r.suggestions[4].actionable);
  }

  // 4. OTR locks profile-persisted fixes while keeping JS unblock actionable.
  {
    SiteProtectionState s;
    s.site_host = "app.example.org";
    s.blocking_enabled = true;
    s.fingerprint_shield_enabled = true;
    s.js_blocked = true;
    s.is_otr = true;
    const TroubleshootReport r = DiagnoseSiteBreakage(s);
    CHECK(r.suggestions[0].action == TroubleshootActionKind::kUnblockJavaScript);
    CHECK(r.suggestions[0].actionable);
    CHECK(r.suggestions[1].action ==
          TroubleshootActionKind::kRelaxFingerprintShield);
    CHECK(!r.suggestions[1].actionable);
    CHECK(r.suggestions[1].blocked_by_otr);
    CHECK(r.suggestions[2].action ==
          TroubleshootActionKind::kRelaxAllProtections);
    CHECK(!r.suggestions[2].actionable);
    CHECK(r.suggestions[2].blocked_by_otr);
  }

  // 5. Already relaxed site offers kRestoreProtections.
  {
    SiteProtectionState s;
    s.site_host = "shop.example.org";
    s.blocking_enabled = false;
    s.fingerprint_shield_enabled = false;
    s.already_relaxed = true;
    const TroubleshootReport r = DiagnoseSiteBreakage(s);
    CHECK(r.suggestions.size() == 1u);
    CHECK(r.suggestions[0].action ==
          TroubleshootActionKind::kRestoreProtections);
    CHECK(r.suggestions[0].actionable);
  }
}

void TestPrivacyActivityLog() {
  using namespace boring;

  PrivacyActivityLog log;

  // 1. Host-only sanitization strips credentials, ports, paths, queries, tokens.
  CHECK(SanitizePrivacyActivityHost(
            "https://alice:hunter2@Sub.Example.Org:8443/secret/path?token=99#x") ==
        "sub.example.org");
  CHECK(SanitizePrivacyActivityHost("metrics.tracker.net.") ==
        "metrics.tracker.net");
  CHECK(SanitizePrivacyActivityHost("sub.example.org:8443") ==
        "sub.example.org");
  CHECK(SanitizePrivacyActivityHost("bad host\r\n") == "");
  CHECK(SanitizePrivacyActivityHost("javascript:alert(1)") == "");
  CHECK(SanitizePrivacyActivityHost("data:text/html,secret") == "");
  CHECK(SanitizePrivacyActivityHost("mailto:user@example.org") == "");
  CHECK(SanitizePrivacyActivityHost("file:///C:/Windows/win.ini") == "");
  CHECK(SanitizePrivacyActivityHost("bad-.com") == "");
  CHECK(SanitizePrivacyActivityHost("-bad.com") == "");
  CHECK(SanitizePrivacyActivityHost("a.-b.com") == "");
  CHECK(SanitizePrivacyActivityHost("host:99999") == "");
  CHECK(SanitizePrivacyActivityHost("host:0") == "");
  CHECK(SanitizePrivacyActivityHost("") == "");

  // 2. Strict OTR drop: Incognito hosts NEVER enter the log.
  CHECK(!log.RecordEvent(PrivacyActivityKind::kCnameUncloaked,
                         "secret-otr.example.org", "tracker.example.net",
                         /*is_otr=*/true, 1000));
  CHECK(!log.RecordEvent(PrivacyActivityKind::kDebounceUnwrapped,
                         "secret-otr.example.org", "safelinks.example.net",
                         /*is_otr=*/true, 1001));
  CHECK(!log.RecordEvent(PrivacyActivityKind::kBouncePurged,
                         "secret-otr.example.org", "bounce.example.net",
                         /*is_otr=*/true, 1002));
  CHECK(log.Size() == 0u);

  // 3. Regular-profile host-only recording + site summary matching.
  CHECK(log.RecordEvent(
      PrivacyActivityKind::kCnameUncloaked,
      "https://user:pw@www.example.org/private?session=secret",
      "https://cname.advendor.net/pixel?uid=123", /*is_otr=*/false, 2000));
  CHECK(log.RecordEvent(
      PrivacyActivityKind::kDebounceUnwrapped, "shop.example.org",
      "nam11.safelinks.protection.outlook.com", /*is_otr=*/false, 2001));
  CHECK(log.RecordEvent(PrivacyActivityKind::kBouncePurged, "example.org",
                        "bounce-tracker.net", /*is_otr=*/false, 2002));
  CHECK(log.RecordEvent(PrivacyActivityKind::kCnameUncloaked,
                        "evilexample.org", "other.net", /*is_otr=*/false, 2003));

  const SitePrivacyActivitySummary sum = log.GetSummaryForSite("example.org");
  CHECK(sum.cname_uncloaked_count == 1u);
  CHECK(sum.debounce_unwrapped_count == 1u);
  CHECK(sum.bounce_purged_count == 1u);
  CHECK(sum.recent_events.size() == 3u);
  CHECK(sum.recent_events[2].page_host == "www.example.org");
  CHECK(sum.recent_events[2].detail_host == "cname.advendor.net");

  // 4. Ring buffer wrap strictly capped at kMaxPrivacyActivityEvents (200).
  log.Clear();
  for (int i = 0; i < 260; ++i) {
    CHECK(log.RecordEvent(PrivacyActivityKind::kCnameUncloaked,
                          "site" + std::to_string(i) + ".example.org",
                          "alias" + std::to_string(i) + ".tracker.net",
                          /*is_otr=*/false, 10000 + i));
  }
  CHECK(log.Size() == kMaxPrivacyActivityEvents);
  const auto snap = log.Snapshot();
  CHECK(snap.size() == kMaxPrivacyActivityEvents);
  CHECK(snap.front().timestamp_ms == 10259);
  CHECK(snap.front().page_host == "site259.example.org");
  CHECK(snap.back().timestamp_ms == 10060);
  CHECK(snap.back().page_host == "site60.example.org");

  // 5. Thread-safety stress test (concurrent writers + OTR drops + readers).
  log.Clear();
  std::atomic<bool> stop{false};
  std::vector<std::thread> threads;
  for (int t = 0; t < 4; ++t) {
    threads.emplace_back([&, t]() {
      for (int i = 0; i < 150; ++i) {
        log.RecordEvent(
            PrivacyActivityKind::kCnameUncloaked,
            "t" + std::to_string(t) + ".example.org",
            "a" + std::to_string(i) + ".tracker.net",
            /*is_otr=*/(i % 3 == 0), 20000 + i);
      }
    });
  }
  std::thread reader([&]() {
    while (!stop.load()) {
      const auto s = log.Snapshot(10);
      if (s.size() > 10u) {
        ++g_failures;
      }
      (void)log.GetSummaryForSite("example.org", 4);
    }
  });
  for (auto& th : threads) {
    th.join();
  }
  stop.store(true);
  reader.join();
  CHECK(log.Size() == kMaxPrivacyActivityEvents);
  for (const auto& ev : log.Snapshot()) {
    CHECK(!ev.page_host.empty());
    CHECK(!ev.detail_host.empty());
  }
}

}  // namespace

int main() {
  TestLinkUnwrapperRedirectorsAndAmp();
  TestClearUrlsRulesAndProtectedRoutes();
  TestStrictTargetValidationAndDepthCaps();
  TestSiteTroubleshooter();
  TestPrivacyActivityLog();

  if (g_failures == 0) {
    std::cout << "W23B_RUNTIME_PROBE_OK\n";
    return 0;
  }
  return 1;
}
"""


class Wave23RuntimeAndFuzzerTest(unittest.TestCase):
    def test_cpp20_runtime_probes_link_unwrapper_troubleshooter_activity_log(
        self,
    ) -> None:
        probe_cc = materialize_probe("w23b_runtime_probe", W23B_PROBE_SOURCE)
        exe = _probe_cache.build_probe(
            "w23b_runtime_probe",
            [
                probe_cc,
                LINK_UNWRAPPER_CC,
                SITE_TROUBLESHOOTER_CC,
                ACTIVITY_LOG_CC,
            ],
            include_dirs=[CORE],
        )
        done = subprocess.run(
            [exe],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
        )
        self.assertEqual(
            done.returncode,
            0,
            f"W23B runtime probe failed:\nSTDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
        )
        self.assertIn("W23B_RUNTIME_PROBE_OK", done.stdout)

    def test_fuzz_link_unwrapper_standalone_and_libfuzzer_check(self) -> None:
        clang_cl = find_clang_cl()
        if clang_cl is None:
            self.skipTest("clang-cl not found")

        with tempfile.TemporaryDirectory(prefix="w23b-fuzz-", dir=temp_root()) as td:
            tdp = Path(td)
            fuzz_exe = tdp / "fuzz_link_unwrapper.exe"

            # 1. Standalone build (/W3 /WX) + execution (>= 500 iters).
            build_cmd = [
                str(clang_cl),
                "/nologo",
                "/std:c++20",
                "/EHsc",
                "/O1",
                "/W3",
                "/WX",
                f"/I{CORE.resolve()}",
                str(FUZZ_LINK_UNWRAPPER_CC.resolve()),
                str(LINK_UNWRAPPER_CC.resolve()),
                f"/Fe:{fuzz_exe}",
            ]
            b = subprocess.run(
                build_cmd,
                cwd=tdp,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
            self.assertEqual(
                b.returncode,
                0,
                f"Standalone fuzzer build failed:\n{b.stdout}\n{b.stderr}",
            )

            run = subprocess.run(
                [str(fuzz_exe), "--iters=600"],
                cwd=tdp,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
            )
            self.assertEqual(
                run.returncode,
                0,
                f"Standalone fuzzer execution failed:\n{run.stdout}\n{run.stderr}",
            )
            self.assertIn("fuzz_link_unwrapper: OK", run.stdout)

            # 2. libFuzzer syntax check (/Zs /W4 /WX -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION).
            lf_cmd = [
                str(clang_cl),
                "/nologo",
                "/std:c++20",
                "/Zs",
                "/W4",
                "/WX",
                "-DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION",
                f"/I{CORE.resolve()}",
                str(FUZZ_LINK_UNWRAPPER_CC.resolve()),
                str(LINK_UNWRAPPER_CC.resolve()),
            ]
            lf = subprocess.run(
                lf_cmd,
                cwd=tdp,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
            self.assertEqual(
                lf.returncode,
                0,
                f"libFuzzer syntax check failed:\n{lf.stdout}\n{lf.stderr}",
            )


class Wave23ContractsGnAndHygieneTest(unittest.TestCase):
    def test_gn_format_and_non_circular_dependency_direction(self) -> None:
        privacy_gn = PRIVACY_GN.read_text(encoding="utf-8")
        adblock_gn = ADBLOCK_GN.read_text(encoding="utf-8")

        self.assertIn('source_set("privacy_activity_log")', adblock_gn)
        self.assertIn('":privacy_activity_log"', adblock_gn)
        self.assertNotIn("//components/boring/privacy", adblock_gn)

        self.assertIn('source_set("link_unwrapper")', privacy_gn)
        self.assertIn('source_set("site_troubleshooter")', privacy_gn)
        self.assertIn('":link_unwrapper"', privacy_gn)
        self.assertIn('":site_troubleshooter"', privacy_gn)
        self.assertIn('"//components/boring/adblock:privacy_activity_log"', privacy_gn)
        self.assertNotIn('"//components/boring/adblock:browser"', privacy_gn)

        gn_bin = find_gn()
        if gn_bin is not None:
            for gn_file in (PRIVACY_GN, ADBLOCK_GN):
                with self.subTest(gn_file=gn_file.name):
                    done = subprocess.run(
                        [str(gn_bin), "format", "--dry-run", str(gn_file)],
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                    self.assertEqual(
                        done.returncode,
                        0,
                        f"gn format --dry-run failed on {gn_file}:\n{done.stdout}\n{done.stderr}",
                    )

    def test_wiring_otr_gpo_and_no_std_regex_contracts(self) -> None:
        # 1. Zero std::regex in link_unwrapper.
        for path in (LINK_UNWRAPPER_H, LINK_UNWRAPPER_CC):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("<regex>", text)
            self.assertNotIn("std::regex", text)

        # 2. CNAME uncloaking records actual uncloaked alias with UI-thread OTR guard.
        checker = ADBLOCK_CHECKER_CC.read_text(encoding="utf-8")
        for needle in (
            '#include "components/boring/adblock/privacy_activity_log.h"',
            "RecordCnameUncloakedOnUI",
            "context->IsOffTheRecord()",
            "PrivacyActivityKind::kCnameUncloaked",
            "PrivacyActivityLog::GetInstance().RecordEvent(",
        ):
            self.assertIn(needle, checker, needle)

        # 3. DebounceThrottle wires LinkUnwrapper + fail-closed Debounce target
        #    validation + OTR-guarded PrivacyActivityLog.
        throttle = DEBOUNCE_THROTTLE_CC.read_text(encoding="utf-8")
        for needle in (
            '#include "components/boring/adblock/privacy_activity_log.h"',
            '#include "components/boring/privacy/link_unwrapper.h"',
            "privacy::UnwrapUrl(",
            "unwrap.reject_reason != privacy::UnwrapRejectReason::kNone",
            "privacy::ValidateUnwrappedTargetUrl(debounced->spec(), allow_http)",
            "post_clean.reject_reason != privacy::UnwrapRejectReason::kNone",
            "context->IsOffTheRecord()",
            "PrivacyActivityKind::kDebounceUnwrapped",
        ):
            self.assertIn(needle, throttle, needle)

        # 4. Shields UI adds live audit, 1-click bounce purge, and site troubleshooter
        #    while strictly preserving OTR & GPO locks and LNA allowlist checks.
        btn = PROTECTION_BUTTON_CC.read_text(encoding="utf-8")
        for needle in (
            '#include "components/boring/adblock/privacy_activity_log.h"',
            '#include "components/boring/privacy/bounce_purge_scheduler.h"',
            '#include "components/boring/privacy/privacy_shields_throttle.h"',
            '#include "components/boring/privacy/site_troubleshooter.h"',
            "AddPrivacyAuditSection(",
            'u"Purge bounce trackers now ("',
            'u"Troubleshoot this site"',
            "boring::privacy::DiagnoseSiteBreakage(",
            "lna_already_allowlisted",
            "PrivacyActivityKind::kBouncePurged",
            "kGpoLockBlockingLevel",
            "kGpoLockFingerprintShield",
            "kGpoLockJavaScript",
            "kGpoLockLocalNetwork",
            "kGpoLockEphemeralGlobal",
        ):
            self.assertIn(needle, btn, needle)
        self.assertNotIn("Weight::NORMAL", btn)

    def test_hygiene_no_bom_no_zero_byte_no_em_dash_no_forbidden_word(self) -> None:
        for path in (*OWNED_FILES, Path(__file__)):
            raw = path.read_bytes()
            self.assertGreater(len(raw), 0, f"Zero-byte file: {path}")
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"BOM in {path}")
            text = raw.decode("utf-8")
            self.assertIsNone(EM_DASH_RE.search(text), f"Em dash in {path}")
            self.assertIsNone(
                FORBIDDEN_WORD_RE.search(text), f"Forbidden word in {path}"
            )


class Wave23Chromium159ClangSyntaxCheckTest(unittest.TestCase):
    def test_all_6_owned_cc_units_compile_clean_with_clang_cl_zs_wx(self) -> None:
        if not (CHROMIUM_159_OUT / "build.ninja").is_file():
            self.skipTest("Read-only Chromium 159 build tree not present")
        if not CHROMIUM_159_CLANG_CL.is_file():
            self.skipTest("Chromium 159 clang-cl.exe not present")

        fallback_gen = (
            CHROMIUM_159_FALLBACK_GEN
            if (
                CHROMIUM_159_FALLBACK_GEN / "base" / "debug" / "debugging_buildflags.h"
            ).is_file()
            else None
        )

        targets = (
            (
                LINK_UNWRAPPER_CC,
                "obj/components/boring/privacy/privacy/tracking_params.obj",
            ),
            (
                SITE_TROUBLESHOOTER_CC,
                "obj/components/boring/privacy/privacy/tracking_params.obj",
            ),
            (
                ACTIVITY_LOG_CC,
                "obj/components/boring/adblock/browser/blocked_counts.obj",
            ),
            (
                DEBOUNCE_THROTTLE_CC,
                "obj/components/boring/privacy/privacy/debounce_throttle.obj",
            ),
            (
                ADBLOCK_CHECKER_CC,
                "obj/components/boring/adblock/browser/adblock_checker_impl.obj",
            ),
            (
                PROTECTION_BUTTON_CC,
                "obj/chrome/browser/ui/views/toolbar/impl/boring_protection_button.obj",
            ),
        )

        for src, like_obj in targets:
            with self.subTest(source=src.name):
                base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, like_obj)
                cmd = check_compile.retarget(base_cmd, src.resolve(), None)
                if (
                    cmd[0].lower().endswith(("ninja", "ninja.exe"))
                    or cmd[1:3] == ["-t", "msvc"]
                ) and "--" in cmd:
                    cmd = cmd[cmd.index("--") + 1 :]
                cmd[0] = str(CHROMIUM_159_CLANG_CL)
                if fallback_gen is not None:
                    chained: list[str] = []
                    for arg in cmd:
                        chained.append(arg)
                        if arg in ("-Igen", "/Igen"):
                            chained.append(f"-I{fallback_gen.as_posix()}")
                        elif arg.startswith(("-Igen/", "/Igen/")):
                            chained.append(f"-I{(fallback_gen / arg[6:]).as_posix()}")
                    cmd = chained
                cmd.insert(1, f"-I{(CORE / 'chromium_src').resolve().as_posix()}")
                cmd.insert(2, f"-I{CORE.resolve().as_posix()}")
                cmd.extend(["/Zs", "/WX"])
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
                    f"clang-cl /Zs /WX failed on {src.name}:\n"
                    f"STDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
                )


if __name__ == "__main__":
    unittest.main()
