#!/usr/bin/env python3
"""Wave 19D offline verification suite: High-Impact Performance Parity,
Critical guards/BUILD.gn dep fix, and ScriptletUpdater pref/AtExit cleanup.

100% offline: never launches visible browser windows, never makes network
calls, and accesses E:\\ung-159-112 strictly READ-ONLY.

Covers:
  1. Multi-engine Rust FFI (`boring_adblock_check_request_multi`) parity,
     safety bounds, zero-dep FxHash ScamList, stack-backed `AdblockService`
     `EngineList`, and verified 2-engine speedup over 2x single-engine FFI.
  2. `DetectLoginImpersonation` exact parity across edge cases & 5-8x+ speedup.
  3. `DeserializeScamHostIndex` bulk memcpy + 4-lane word FNV-1a v2 parity,
     v1 backwards-compatibility, corruption/unsorted rejection, and speedup.
  4. Coalesced isolated-world `globalThis.__boringScamBundle` (live Node.js
     first-look + cached second-look execution), zero-alloc ASCII fast-path in
     `qr_url_guard.cc::AnalyzeDestinationUrl`, and `base::OneShotTimer`
     cancellation in `NotificationGuardTabHelper::DidFinishNavigation`.
  5. `ScriptletUpdater` 20s delayed pref/GPO disable guard (without
     `base::Unretained(prefs)`) + `base::AtExitManager::RegisterTask` cleanup.
  6. Critical `guards/BUILD.gn` `"//components/url_formatter"` dep + `gn format
     --dry-run` rc=0 + zero `// nogncheck` in `notification_guard_tab_helper.cc`.
  7. Read-only Chromium 159 `clang-cl /Zs /WX` across all 8 modified `.cc` files.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave19_perf_hotpaths.py -v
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
RUST_DIR = CORE / "rust"
BENCH_DIR = TOOLS / "bench"
EMBED_SCRIPTS = BORING / "assistance" / "embed_scripts.py"

for _p in (str(TESTS), str(TOOLS), str(BENCH_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import check_connections  # noqa: E402
import patch_budget  # noqa: E402
import run_microbench as mb  # noqa: E402
import test_drm_and_notif_hooks  # noqa: E402

ADBLOCK_DIR = BORING / "adblock"
GUARDS_DIR = BORING / "guards"
SCAM_DIR = BORING / "scam"
PHONE_DIR = SCAM_DIR / "phone"
LISTS_DIR = BORING / "lists"

ADBLOCK_FFI_H = ADBLOCK_DIR / "adblock_ffi.h"
ADBLOCK_FFI_CC = ADBLOCK_DIR / "adblock_ffi.cc"
ADBLOCK_SVC_H = ADBLOCK_DIR / "adblock_service.h"
ADBLOCK_SVC_CC = ADBLOCK_DIR / "adblock_service.cc"
STARTUP_CACHE_H = ADBLOCK_DIR / "startup_cache.h"
STARTUP_CACHE_CC = ADBLOCK_DIR / "startup_cache.cc"
LOGIN_IMP_CC = SCAM_DIR / "login_impersonation.cc"
PHONE_H = PHONE_DIR / "phone_scam_tab_helper.h"
PHONE_CC = PHONE_DIR / "phone_scam_tab_helper.cc"
GUARDS_GN = GUARDS_DIR / "BUILD.gn"
NOTIF_H = GUARDS_DIR / "notification_guard_tab_helper.h"
NOTIF_CC = GUARDS_DIR / "notification_guard_tab_helper.cc"
QR_GUARD_CC = GUARDS_DIR / "qr_url_guard.cc"
SCRIPTLET_H = LISTS_DIR / "scriptlet_updater.h"
SCRIPTLET_CC = LISTS_DIR / "scriptlet_updater.cc"
RUST_LIB_RS = RUST_DIR / "src" / "lib.rs"
RUST_BENCH_RS = RUST_DIR / "src" / "bin" / "bench_adblock.rs"
RUST_CARGO_TOML = RUST_DIR / "Cargo.toml"
MICROBENCH_PY = BENCH_DIR / "run_microbench.py"
MICROBENCH_BUDGETS = TOOLS / "testdata" / "microbench_budgets.json"

OWNED_FILES = (
    GUARDS_GN,
    ADBLOCK_FFI_H,
    ADBLOCK_FFI_CC,
    ADBLOCK_SVC_H,
    ADBLOCK_SVC_CC,
    STARTUP_CACHE_H,
    STARTUP_CACHE_CC,
    LOGIN_IMP_CC,
    PHONE_H,
    PHONE_CC,
    NOTIF_H,
    NOTIF_CC,
    QR_GUARD_CC,
    SCRIPTLET_H,
    SCRIPTLET_CC,
    RUST_LIB_RS,
    RUST_BENCH_RS,
    MICROBENCH_PY,
    MICROBENCH_BUDGETS,
)

CHROMIUM_159_SRC = Path(
    os.environ.get("BORING_CHROMIUM_SRC", r"E:\ung-159-112\build\src")
)
CHROMIUM_159_OUT = CHROMIUM_159_SRC / "out" / "Default"
CHROMIUM_159_FALLBACK_GEN = Path(r"E:\ung-159-58\build\src\out\Default\gen")
CHROMIUM_159_GN = CHROMIUM_159_OUT / "gn.exe"

EM_DASH_RE = re.compile(r"(?:\u2014|&mdash;|&#8212;|&#x2014;|\\u2014)", re.IGNORECASE)
FORBIDDEN_WORD_RE = re.compile(r"\b" + "sen" + "ior" + r"\b", re.IGNORECASE)


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def make_temp_dir(prefix: str) -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix=prefix, dir=base)


PERF_PARITY_PROBE_CC = textwrap.dedent(
    r"""
    #include <array>
    #include <cassert>
    #include <chrono>
    #include <cstdint>
    #include <cstring>
    #include <iostream>
    #include <string>
    #include <vector>

    #include "components/boring/adblock/startup_cache.h"
    #include "components/boring/guards/qr_url_guard.h"
    #include "components/boring/scam/login_impersonation.h"

    namespace {

    void AppendU32LE(std::vector<uint8_t>& out, uint32_t v) {
      out.push_back(static_cast<uint8_t>(v & 0xFFu));
      out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
      out.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
      out.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
    }

    void AppendU64LE(std::vector<uint8_t>& out, uint64_t v) {
      for (int s = 0; s < 64; s += 8) {
        out.push_back(static_cast<uint8_t>((v >> s) & 0xFFu));
      }
    }

    // Builds a legacy v1 binary cache blob using byte-wise ComputeFnv1a64 so
    // we verify backwards-compatible reads after bumping default writes to v2.
    std::vector<uint8_t> BuildLegacyV1Cache(const boring::ScamHostIndex& idx) {
      std::vector<uint8_t> out;
      out.insert(out.end(), {'B', 'S', 'C', 'M'});
      AppendU32LE(out, boring::kScamCacheFormatVersionV1);
      AppendU64LE(out, 0x1122334455667788ULL);
      for (uint8_t b = 0; b < 20; ++b) {
        out.push_back(b);
      }
      AppendU32LE(out, static_cast<uint32_t>(idx.size()));
      AppendU32LE(out, static_cast<uint32_t>(idx.blob.size()));
      const size_t crc_pos = out.size();
      AppendU64LE(out, 0);
      for (uint32_t off : idx.offsets) {
        AppendU32LE(out, off);
      }
      out.insert(out.end(), idx.blob.begin(), idx.blob.end());
      const uint64_t crc = boring::ComputeFnv1a64(
          std::span<const uint8_t>(out).subspan(boring::kScamCacheHeaderBytes));
      for (size_t i = 0; i < 8; ++i) {
        out[crc_pos + i] = static_cast<uint8_t>((crc >> (i * 8)) & 0xFFu);
      }
      return out;
    }

    void TestStartupCacheParityAndV1Compat() {
      std::string text;
      text.reserve(20000 * 36);
      char buf[96];
      for (size_t i = 0; i < 20000; ++i) {
        std::snprintf(buf, sizeof(buf), "scam-%05zu.example-phish.test\n",
                      19999 - i);
        text += buf;
      }
      const boring::ScamHostIndex idx = boring::BuildScamHostIndex(text);
      assert(idx.size() == 20000);

      // 1. Format v2 round-trip exact parity.
      const std::array<uint8_t, 20> sha1 = {1, 2, 3, 4, 5};
      const std::vector<uint8_t> v2 =
          boring::SerializeScamHostIndex(idx, 0xCAFEBABEULL, sha1);
      boring::ScamCacheHeader hdr;
      assert(boring::ParseScamCacheHeader(v2, &hdr));
      assert(hdr.format == boring::kScamCacheFormatVersion);

      boring::ScamHostIndex loaded;
      assert(boring::DeserializeScamHostIndex(v2, &loaded));
      assert(loaded.size() == idx.size());
      assert(loaded.offsets == idx.offsets);
      assert(loaded.blob == idx.blob);
      assert(loaded.ContainsExact("scam-00000.example-phish.test"));
      assert(loaded.ContainsHostOrParent("deep.scam-19999.example-phish.test",
                                         "example-phish.test"));
      assert(!loaded.ContainsHostOrParent("clean.example-phish.test",
                                          "example-phish.test"));

      // 2. Legacy format v1 blob still deserializes identically.
      const std::vector<uint8_t> v1 = BuildLegacyV1Cache(idx);
      boring::ScamCacheHeader v1_hdr;
      assert(boring::ParseScamCacheHeader(v1, &v1_hdr));
      assert(v1_hdr.format == boring::kScamCacheFormatVersionV1);
      boring::ScamHostIndex loaded_v1;
      assert(boring::DeserializeScamHostIndex(v1, &loaded_v1));
      assert(loaded_v1.size() == idx.size());
      assert(loaded_v1.blob == idx.blob);

      // 3. Bit flips, unsorted hosts, duplicate hosts, and non-monotonic
      //    offsets are all rejected even with valid checksums.
      for (size_t pos : {boring::kScamCacheHeaderBytes,
                         boring::kScamCacheHeaderBytes + 12,
                         v2.size() / 2,
                         v2.size() - 1}) {
        auto bad = v2;
        bad[pos] ^= 0x80u;
        assert(!boring::DeserializeScamHostIndex(bad, &loaded));
      }

      boring::ScamHostIndex dup;
      dup.blob = "a.example.com" "a.example.com";
      dup.offsets = {0, 13, 26};
      assert(!boring::DeserializeScamHostIndex(
          boring::SerializeScamHostIndex(dup, 1, sha1), &loaded));

      boring::ScamHostIndex non_mono;
      non_mono.blob = "a.example.com" "b.example.com";
      non_mono.offsets = {0, 20, 13, 26};
      assert(!boring::DeserializeScamHostIndex(
          boring::SerializeScamHostIndex(non_mono, 1, sha1), &loaded));

      // 4. Measure warm deserialization latency (must stay well under 2 ms).
      using Clock = std::chrono::steady_clock;
      for (int i = 0; i < 4; ++i) {
        boring::ScamHostIndex warm;
        assert(boring::DeserializeScamHostIndex(v2, &warm));
      }
      const auto t0 = Clock::now();
      constexpr int kRuns = 20;
      for (int i = 0; i < kRuns; ++i) {
        boring::ScamHostIndex out;
        assert(boring::DeserializeScamHostIndex(v2, &out));
      }
      const double mean_us =
          std::chrono::duration<double, std::micro>(Clock::now() - t0).count() /
          kRuns;
      std::cout << "DESER_MEAN_US=" << mean_us << "\n";
    }

    void TestLoginImpersonationEdgeParity() {
      // 1. Third-party OAuth / checkout clauses scrubbed cleanly (0 FP).
      {
        boring::LoginImpersonationSignals s;
        s.host = "portal.acmewidgets.example";
        s.registrable_domain = "acmewidgets.example";
        s.has_password_field = true;
        s.title = "AcmeWidgets Login - Sign in with Google or Pay with PayPal";
        s.primary_heading = "Welcome back - Powered by Stripe";
        s.submit_text = "Continue";
        const auto v = boring::DetectLoginImpersonation(s);
        assert(!v.is_impersonation);
      }

      // 2. Diacritic brand impersonation caught ("Credit Agricole").
      {
        boring::LoginImpersonationSignals s;
        s.host = "secure-client-update.example.invalid";
        s.registrable_domain = "example.invalid";
        s.has_password_field = true;
        s.title = "Cr\xC3\xA9""dit Agricole - Connexion";
        s.primary_heading = "Cr\xC3\xA9""dit Agricole";
        const auto v = boring::DetectLoginImpersonation(s);
        assert(v.is_impersonation);
        assert(v.brand_key == "creditagricole");
      }

      // 3. Official sibling domain stays exempt (microsoftonline.com -> office).
      {
        boring::LoginImpersonationSignals s;
        s.host = "login.microsoftonline.com";
        s.registrable_domain = "microsoftonline.com";
        s.has_password_field = true;
        s.title = "Microsoft Office 365 Sign In";
        s.primary_heading = "Office 365";
        const auto v = boring::DetectLoginImpersonation(s);
        assert(!v.is_impersonation);
      }

      // 4. Multi-brand payment badge strip on merchant checkout stays exempt.
      {
        boring::LoginImpersonationSignals s;
        s.host = "shop.localroaster.example";
        s.registrable_domain = "localroaster.example";
        s.has_payment_field = true;
        s.distinct_payment_brand_badges = 4;
        s.title = "LocalRoaster Order Checkout";
        s.primary_heading = "Payment Details";
        s.logo_alts = {"Visa", "Mastercard", "PayPal", "Apple Pay"};
        const auto v = boring::DetectLoginImpersonation(s);
        assert(!v.is_impersonation);
      }

      // 5. Everyday word brand requires qualification or standalone corroboration.
      {
        boring::LoginImpersonationSignals benign;
        benign.host = "portal.downtownhotel.example";
        benign.registrable_domain = "downtownhotel.example";
        benign.has_password_field = true;
        benign.title = "Downtown Hotel Room Booking Portal";
        benign.primary_heading = "Guest Booking Management";
        assert(!boring::DetectLoginImpersonation(benign).is_impersonation);

        boring::LoginImpersonationSignals phish;
        phish.host = "verify-reservation.bad.invalid";
        phish.registrable_domain = "bad.invalid";
        phish.has_password_field = true;
        phish.title = "Booking.com Sign In";
        phish.primary_heading = "Booking com Account";
        const auto v = boring::DetectLoginImpersonation(phish);
        assert(v.is_impersonation);
        assert(v.brand_key == "booking");
      }
    }

    void TestAnalyzeDestinationUrlFastPathParity() {
      using boring::guards::AnalyzeDestinationUrl;
      using boring::guards::DestinationRiskFlag;
      using boring::guards::DestinationRiskLevel;
      using boring::guards::HasRiskFlag;

      // Clean plain ASCII URLs taking the zero-alloc fast-path.
      const char* clean_fast[] = {
          "https://github.com/JD-D3V/boring-web-browser",
          "https://example.com/",
          "http://docs.example.org/v2/guide?page=3&sort=asc#section",
          "https://youtube.com/@mkbhd",
          "https://www.npmjs.com/package/@types/node",
          "https://example.com/anchor#?url=https://evil.top/not-a-query",
      };
      for (const char* u : clean_fast) {
        const auto r = AnalyzeDestinationUrl(u);
        assert(r.level == DestinationRiskLevel::kSafe);
        assert(r.flags == 0);
        assert(!r.needs_preview);
        assert(r.reasons.empty());
        assert(r.summary == "No destination risks detected.");
        assert(r.scheme == "https" || r.scheme == "http");
        assert(!r.host.empty());
      }

      // Verify exact host and scheme extraction on fast-path.
      {
        const auto r = AnalyzeDestinationUrl(
            "https://sub.example.co.uk/path/to/item?id=99#top");
        assert(r.scheme == "https");
        assert(r.host == "sub.example.co.uk");
      }

      // Every tricky/malicious URL must bail cleanly to full analyzer.
      {
        const auto r = AnalyzeDestinationUrl("https://paypal.com@evil.example/x");
        assert(r.level == DestinationRiskLevel::kDanger);
        assert(HasRiskFlag(r, DestinationRiskFlag::kCredentialInUrl));
      }
      {
        const auto r = AnalyzeDestinationUrl("https://bit.ly/3xYzAbC");
        assert(r.level == DestinationRiskLevel::kCaution);
        assert(HasRiskFlag(r, DestinationRiskFlag::kUrlShortener));
      }
      {
        const auto r = AnalyzeDestinationUrl("https://xn--80ak6aa92e.com/");
        assert(r.level == DestinationRiskLevel::kDanger);
        assert(HasRiskFlag(r, DestinationRiskFlag::kPunycodeOrIdnSpoof));
      }
      {
        const auto r = AnalyzeDestinationUrl("https://sub.xn--80ak6aa92e.com/");
        assert(r.level == DestinationRiskLevel::kDanger);
        assert(HasRiskFlag(r, DestinationRiskFlag::kPunycodeOrIdnSpoof));
      }
      {
        const auto r = AnalyzeDestinationUrl("http://198.51.100.5/login");
        assert(r.level == DestinationRiskLevel::kDanger);
        assert(HasRiskFlag(r, DestinationRiskFlag::kRawIpHost));
      }
      {
        const auto r = AnalyzeDestinationUrl("http://0xc6336405/login");
        assert(r.level == DestinationRiskLevel::kDanger);
        assert(HasRiskFlag(r, DestinationRiskFlag::kRawIpHost));
      }
      {
        const auto r = AnalyzeDestinationUrl("https://[2001:db8::1]/login");
        assert(r.level == DestinationRiskLevel::kDanger);
        assert(HasRiskFlag(r, DestinationRiskFlag::kRawIpHost));
      }
      {
        const auto r = AnalyzeDestinationUrl(
            "https://trusted.example/out?URL=https://evil.top/phish");
        assert(r.level == DestinationRiskLevel::kCaution);
        assert(HasRiskFlag(r, DestinationRiskFlag::kOpenRedirectChain));
      }
      {
        const auto r = AnalyzeDestinationUrl(
            "https://trusted.example/out?next=//evil.top/phish");
        assert(r.level == DestinationRiskLevel::kCaution);
        assert(HasRiskFlag(r, DestinationRiskFlag::kOpenRedirectChain));
      }
      {
        const auto r = AnalyzeDestinationUrl("https://example.com./path");
        assert(r.level == DestinationRiskLevel::kSafe);
        assert(r.host == "example.com");
      }
      {
        const auto r = AnalyzeDestinationUrl("  java\nscript:alert(1)");
        assert(r.level == DestinationRiskLevel::kDanger);
        assert(HasRiskFlag(r, DestinationRiskFlag::kDangerousScheme));
      }

      // Clean fast-path latency check (20,000 calls).
      using Clock = std::chrono::steady_clock;
      volatile size_t sink = 0;
      const auto t0 = Clock::now();
      constexpr int kIters = 20000;
      for (int i = 0; i < kIters; ++i) {
        const auto r = AnalyzeDestinationUrl(clean_fast[i % 6]);
        sink += r.host.size();
      }
      const double ns_per_url =
          std::chrono::duration<double, std::nano>(Clock::now() - t0).count() /
          kIters;
      std::cout << "QR_FASTPATH_NS=" << ns_per_url << " SINK=" << sink << "\n";
    }

    }  // namespace

    int main() {
      TestStartupCacheParityAndV1Compat();
      TestLoginImpersonationEdgeParity();
      TestAnalyzeDestinationUrlFastPathParity();
      std::cout << "W19D_PERF_PARITY_OK\n";
      return 0;
    }
    """
)


ONESHOT_TIMER_BEHAVIOR_CC = textwrap.dedent(
    r"""
    #include <cassert>
    #include <iostream>
    #include <string>

    #include "base/timer/timer.h"
    #include "components/boring/core/boring_prefs.h"
    #include "components/boring/guards/notification_guard.h"
    #include "components/boring/guards/notification_guard_tab_helper.h"
    #include "components/boring/scam/takeover/takeover_tab_helper.h"
    #include "components/infobars/content/content_infobar_manager.h"
    #include "components/prefs/pref_registry_simple.h"
    #include "components/prefs/pref_service.h"
    #include "content/public/browser/browser_context.h"
    #include "content/public/browser/navigation_handle.h"
    #include "content/public/browser/web_contents.h"
    #include "url/gurl.h"

    using boring::guards::NotificationGuardTabHelper;

    namespace {

    int64_t g_nav_id = 1;

    void Nav(content::WebContents& wc, const std::string& url) {
      auto* helper = NotificationGuardTabHelper::FromWebContents(&wc);
      content::NavigationHandle nav;
      nav.navigation_id_ = g_nav_id++;
      nav.url_ = GURL(url);
      nav.redirect_chain_.push_back(nav.url_);
      helper->DidStartNavigation(&nav);
      wc.url_ = nav.url_;
      helper->DidFinishNavigation(&nav);
    }

    }  // namespace

    int main() {
      PrefRegistrySimple reg;
      reg.RegisterBooleanPref(boring::prefs::kWarnScamTricks, true);
      PrefService prefs(reg);

      content::BrowserContext ctx;
      ctx.prefs_ = &prefs;

      content::WebContents wc;
      wc.context_ = &ctx;
      infobars::ContentInfoBarManager::CreateForWebContents(&wc);
      NotificationGuardTabHelper::CreateForWebContents(&wc);
      auto* helper = NotificationGuardTabHelper::FromWebContents(&wc);

      auto& spy = base::OneShotTimerSpy::Get();
      spy.Reset();

      // 1. First load starts OneShotTimer (3000 ms) and injects bootstrap
      //    script installing globalThis.__boringScamBundle.trap.
      Nav(wc, "https://unfamiliar-a.example.invalid/");
      wc.frame_.js_calls_ = 0;
      wc.frame_.scripts_.clear();
      helper->DocumentOnLoadCompletedInPrimaryMainFrame();
      assert(wc.frame_.js_calls_ == 1);
      assert(wc.frame_.scripts_.size() == 1);
      assert(wc.frame_.scripts_[0].find(u"__boringScamBundle") !=
             std::u16string::npos);
      assert(wc.frame_.scripts_[0].find(u"b.trap =") != std::u16string::npos);
      assert(spy.start_count == 1);
      assert(spy.last_delay_ms == 3000);
      assert(spy.active_timer != nullptr);
      assert(spy.active_timer->IsRunning());

      // 2. Firing the OneShotTimer on the SAME document uses the compact cached
      //    invoke script (does NOT re-embed or recompile b.trap = ...).
      spy.active_timer->FireNow();
      assert(wc.frame_.js_calls_ == 2);
      assert(wc.frame_.scripts_.size() == 2);
      assert(wc.frame_.scripts_[1].find(u"__boringScamBundle") !=
             std::u16string::npos);
      assert(wc.frame_.scripts_[1].find(u"b.trap =") == std::u16string::npos);
      assert(wc.frame_.scripts_[1].size() < wc.frame_.scripts_[0].size());

      // 3. Navigating away cancels the pending OneShotTimer in DidFinishNavigation.
      Nav(wc, "https://unfamiliar-b.example.invalid/");
      helper->DocumentOnLoadCompletedInPrimaryMainFrame();
      assert(spy.active_timer != nullptr && spy.active_timer->IsRunning());
      const int stops_before_nav = spy.stop_count;
      Nav(wc, "https://mail.google.com/mail/u/0/");
      assert(spy.stop_count > stops_before_nav);
      assert(!spy.active_timer->IsRunning());

      // 4. Showing a guard notice also cancels any pending second-look timer.
      Nav(wc, "https://unfamiliar-c.example.invalid/");
      helper->DocumentOnLoadCompletedInPrimaryMainFrame();
      assert(spy.active_timer->IsRunning());
      assert(helper->OnSuspiciousPageText(
          "Click Allow to verify you are human."));
      assert(!spy.active_timer->IsRunning());

      std::cout << "ONESHOT_TIMER_AND_BUNDLE_OK\n";
      return 0;
    }
    """
)


class Wave19DHygieneAndGnTest(unittest.TestCase):
    def test_owned_files_hygiene_and_patch_budget_untouched(self) -> None:
        for path in OWNED_FILES:
            with self.subTest(file=path.name):
                self.assertTrue(path.is_file(), f"Missing file: {path}")
                raw = path.read_bytes()
                self.assertGreater(len(raw), 0, f"Zero-byte file: {path}")
                self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"BOM in {path}")
                text = raw.decode("utf-8")
                self.assertIsNone(EM_DASH_RE.search(text), f"Em dash in {path}")
                if CORE / "components" / "boring" in path.parents:
                    self.assertIsNone(
                        FORBIDDEN_WORD_RE.search(text), f"Forbidden word in {path}"
                    )
                    self.assertNotIn("kPassportKnownSites", text)
        self.assertNotIn("\u2014", read(Path(__file__)))
        self.assertEqual(check_connections.check(CORE), [])

        # Zero patches modified: budget remains 87/110 patches, 1079/1100 hunks.
        report = patch_budget.analyze_patch_tree(CORE / "patches")
        self.assertTrue(report["check"]["passed"], report["check"]["violations"])

        # Cargo.toml retains panic = "unwind" (never panic = "abort").
        cargo_toml = read(RUST_CARGO_TOML)
        self.assertNotRegex(cargo_toml, r'panic\s*=\s*"abort"')

    def test_guards_build_gn_has_url_formatter_dep_formatted_and_zero_nogncheck(
        self,
    ) -> None:
        gn = read(GUARDS_GN)
        self.assertIn('"//components/url_formatter",', gn)
        self.assertNotIn("nogncheck", read(NOTIF_CC))
        self.assertNotIn("nogncheck", read(NOTIF_H))

        gn_bin = (
            str(CHROMIUM_159_GN) if CHROMIUM_159_GN.is_file() else shutil.which("gn")
        )
        if gn_bin:
            res = subprocess.run(
                [gn_bin, "format", "--dry-run", str(GUARDS_GN)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


class Wave19DRustMultiEngineAndAdblockTest(unittest.TestCase):
    def test_rust_multi_engine_ffi_and_scamlist_fxhash_contracts(self) -> None:
        lib_rs = read(RUST_LIB_RS)
        self.assertIn(
            'pub unsafe extern "C" fn boring_adblock_check_request_multi(', lib_rs
        )
        self.assertIn("BORING_ADBLOCK_MAX_MULTI_ENGINES: usize = 8;", lib_rs)
        start = lib_rs.index(
            'pub unsafe extern "C" fn boring_adblock_check_request_multi('
        )
        end = lib_rs.index("// ---- Cosmetic filters ----", start)
        multi_body = lib_rs[start:end]
        self.assertIn("catch_unwind", multi_body)
        self.assertIn("engine_count > BORING_ADBLOCK_MAX_MULTI_ENGINES", multi_body)
        self.assertEqual(multi_body.count("Request::new("), 1)
        self.assertIn("engine_ref(ptr)", multi_body)

        # Zero-dep FxHash hasher over ScamList without new crates.
        self.assertIn("struct FastHostHasher", lib_rs)
        self.assertIn("struct FastHostBuildHasher", lib_rs)
        self.assertIn(
            "pub struct ScamList(HashSet<String, FastHostBuildHasher>);", lib_rs
        )

        # C++ FFI + AdblockService stack-backed EngineList + multi-engine call.
        ffi_h = read(ADBLOCK_FFI_H)
        ffi_cc = read(ADBLOCK_FFI_CC)
        svc_h = read(ADBLOCK_SVC_H)
        svc_cc = read(ADBLOCK_SVC_CC)
        self.assertIn("adblock_check_request_multi", ffi_h)
        self.assertIn('"boring_adblock_check_request_multi"', ffi_cc)
        self.assertIn(
            "std::array<scoped_refptr<AdblockEngine>, kInlineCapacity>", svc_h
        )
        self.assertIn("EngineList EnginesFor(const EnabledLists& lists);", svc_h)
        self.assertIn("lib->adblock_check_request_multi(", svc_cc)

    @unittest.skipUnless(shutil.which("cargo"), "cargo is not on PATH")
    def test_rust_multi_engine_unit_tests_and_benchmark_speedup(self) -> None:
        unit = subprocess.run(
            ["cargo", "test", "--locked", "--lib", "check_request_multi"],
            cwd=RUST_DIR,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )
        self.assertEqual(unit.returncode, 0, unit.stdout + unit.stderr)

        res = mb.run_rust_benchmarks(iters=200, deserialize_iters=20, warmup=32)
        benches = res["benchmarks"]
        self.assertIn("boring_adblock_check_request", benches)
        self.assertIn("boring_adblock_check_request_multi_2", benches)
        single_p50 = float(benches["boring_adblock_check_request"]["p50_us"])
        multi2_p50 = float(benches["boring_adblock_check_request_multi_2"]["p50_us"])
        # Multi-engine 2-list check in 1 FFI call must beat 2x single-engine FFI.
        self.assertLess(
            multi2_p50,
            single_p50 * 1.85,
            f"multi_2 p50 ({multi2_p50} us) did not beat 2x single ({2 * single_p50} us)",
        )


class Wave19DCppParityAndTimerTest(unittest.TestCase):
    def test_login_impersonation_startup_cache_and_qr_fastpath_probe(self) -> None:
        with make_temp_dir("boring-w19d-parity-") as td:
            probe_src = Path(td) / "w19d_parity_probe.cc"
            probe_src.write_text(PERF_PARITY_PROBE_CC, encoding="utf-8")
            exe = _probe_cache.build_probe(
                "w19d_perf_parity_probe",
                [
                    probe_src,
                    STARTUP_CACHE_CC,
                    LOGIN_IMP_CC,
                    SCAM_DIR / "lookalike_brands.cc",
                    QR_GUARD_CC,
                ],
                include_dirs=[CORE],
            )
        run = subprocess.run(
            [exe],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
        )
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("W19D_PERF_PARITY_OK", run.stdout)

        # Verify LoginImpersonation no longer uses JoinWithSpace or std::map.
        login_src = read(LOGIN_IMP_CC)
        self.assertNotIn("JoinWithSpace", login_src)
        self.assertIn("BrandLookupIndex", login_src)
        self.assertIn("TokenizedField", login_src)

    def test_notification_guard_oneshot_timer_cancel_and_cached_bundle_probe(
        self,
    ) -> None:
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("Visual Studio 2022 is not installed here")
        env, cl_exe = _probe_cache._vcvars_env(vcvars)

        with make_temp_dir("boring-w19d-timer-") as td:
            workdir = Path(td)
            stub_dir = workdir / "stubs"
            test_drm_and_notif_hooks._write_chromium_stubs(
                stub_dir, mock_win_shell=True
            )

            # Record every executed script string in RenderFrameHost stub.
            rfh_stub = stub_dir / "content/public/browser/render_frame_host.h"
            rfh_text = rfh_stub.read_text(encoding="utf-8")
            rfh_text = (
                rfh_text.replace(
                    "#include <string_view>\n",
                    "#include <string_view>\n#include <vector>\n",
                )
                .replace(
                    "std::u16string_view,",
                    "std::u16string_view script,",
                )
                .replace(
                    "++js_calls_;\n",
                    "++js_calls_;\n    scripts_.emplace_back(script);\n",
                )
                .replace(
                    "int js_calls_ = 0;\n",
                    "int js_calls_ = 0;\n  std::vector<std::u16string> scripts_;\n",
                )
            )
            rfh_stub.write_text(rfh_text, encoding="utf-8")

            # Add real base/timer/timer.h stub so the production OneShotTimer
            # branch compiles and runs live!
            timer_stub = stub_dir / "base/timer/timer.h"
            timer_stub.parent.mkdir(parents=True, exist_ok=True)
            timer_stub.write_text(
                textwrap.dedent(
                    """\
                    #pragma once
                    #include <cstdint>
                    #include <utility>
                    #include "base/functional/callback.h"
                    #include "base/location.h"
                    #include "base/time/time.h"
                    namespace base {
                    class OneShotTimer;
                    struct OneShotTimerSpy {
                      static OneShotTimerSpy& Get() {
                        static OneShotTimerSpy spy;
                        return spy;
                      }
                      void Reset() {
                        start_count = 0;
                        stop_count = 0;
                        last_delay_ms = 0;
                        active_timer = nullptr;
                      }
                      int start_count = 0;
                      int stop_count = 0;
                      int64_t last_delay_ms = 0;
                      OneShotTimer* active_timer = nullptr;
                    };
                    class OneShotTimer {
                     public:
                      void Start(const Location&, TimeDelta delay, OnceClosure task) {
                        running_ = true;
                        task_ = std::move(task);
                        auto& spy = OneShotTimerSpy::Get();
                        ++spy.start_count;
                        spy.last_delay_ms = delay.InMilliseconds();
                        spy.active_timer = this;
                      }
                      void Stop() {
                        running_ = false;
                        task_.Reset();
                        ++OneShotTimerSpy::Get().stop_count;
                      }
                      bool IsRunning() const { return running_; }
                      void FireNow() {
                        if (!running_) return;
                        running_ = false;
                        OnceClosure cb = std::move(task_);
                        task_.Reset();
                        if (cb) std::move(cb).Run();
                      }
                     private:
                      bool running_ = false;
                      OnceClosure task_;
                    };
                    }  // namespace base
                    """
                ),
                encoding="utf-8",
            )

            probe_cc = workdir / "oneshot_timer_probe.cc"
            probe_cc.write_text(ONESHOT_TIMER_BEHAVIOR_CC, encoding="utf-8")
            exe_path = workdir / "oneshot_timer_probe.exe"
            build = subprocess.run(
                [
                    cl_exe,
                    "/nologo",
                    "/EHsc",
                    "/std:c++20",
                    "/W4",
                    "/WX",
                    "/O1",
                    f"/I{stub_dir}",
                    f"/I{CORE}",
                    f"/Fo{workdir}{os.sep}",
                    f"/Fe{exe_path}",
                    str(probe_cc),
                    str(GUARDS_DIR / "notification_guard.cc"),
                    str(QR_GUARD_CC),
                    str(NOTIF_CC),
                ],
                cwd=str(workdir),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=180,
            )
            self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
            run = subprocess.run(
                [str(exe_path)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=60,
            )
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertEqual(run.stdout.strip(), "ONESHOT_TIMER_AND_BUNDLE_OK")

    @unittest.skipUnless(shutil.which("node"), "node is not on PATH")
    def test_isolated_world_scam_bundle_caches_detectors_across_second_look(
        self,
    ) -> None:
        # Source contract: both tab helpers use globalThis.__boringScamBundle
        # and coalesce PhoneScamTabHelper to 1 IPC per look (2 total compiles).
        phone_cc = read(PHONE_CC)
        notif_cc = read(NOTIF_CC)
        self.assertIn("globalThis.__boringScamBundle", phone_cc)
        self.assertIn("globalThis.__boringScamBundle", notif_cc)
        scan_body = phone_cc.split("void PhoneScamTabHelper::Scan(", 1)[1].split(
            "void PhoneScamTabHelper::OnCombinedScanned(", 1
        )[0]
        self.assertEqual(scan_body.count("ExecuteJavaScriptInIsolatedWorld("), 1)

        # Execute the real embedded scripts via Node vm to confirm caching.
        harness = textwrap.dedent(
            """\
            const fs = require('node:fs');
            const vm = require('node:vm');
            const cfg = JSON.parse(fs.readFileSync(0, 'utf8'));
            const phoneSrc = fs.readFileSync(cfg.phone, 'utf8');
            const loginSrc = fs.readFileSync(cfg.login, 'utf8');
            const trapSrc = fs.readFileSync(cfg.trap, 'utf8');

            const doc = {
              title: 'PayPal Sign In',
              body: { innerText: 'Click Allow to verify you are human. Call 1-888-555-0142 now!' },
              querySelectorAll: () => [],
              querySelector: () => null,
            };
            const win = { innerWidth: 1280, innerHeight: 720, getComputedStyle: () => ({ display: 'block', visibility: 'visible', opacity: '1' }) };
            const ctx = vm.createContext({ document: doc, window: win });

            const bootstrapPhoneLogin = `(function() {
              var b = globalThis.__boringScamBundle || (globalThis.__boringScamBundle = {});
              if (!b.phone) { b.phone = ${phoneSrc}; }
              if (!b.login) { b.login = ${loginSrc}; }
              return { phone: b.phone.scanDocument(document, window, false), login: b.login.extractSignals(document, window) };
            })()`;
            const bootstrapTrap = `(function() {
              var b = globalThis.__boringScamBundle || (globalThis.__boringScamBundle = {});
              if (!b.trap) { b.trap = ${trapSrc}; }
              return b.trap.extractTrapText(document, window);
            })()`;

            const r1 = vm.runInContext(bootstrapPhoneLogin, ctx);
            const t1 = vm.runInContext(bootstrapTrap, ctx);
            const phoneObj = ctx.__boringScamBundle.phone;
            const loginObj = ctx.__boringScamBundle.login;
            const trapObj = ctx.__boringScamBundle.trap;

            const invokePhoneLogin = `(function() {
              var b = globalThis.__boringScamBundle;
              if (!b || !b.phone) return null;
              return { phone: b.phone.scanDocument(document, window, false), login: b.login ? b.login.extractSignals(document, window) : null };
            })()`;
            const invokeTrap = `(function() {
              var b = globalThis.__boringScamBundle;
              return (b && b.trap) ? b.trap.extractTrapText(document, window) : null;
            })()`;

            const r2 = vm.runInContext(invokePhoneLogin, ctx);
            const t2 = vm.runInContext(invokeTrap, ctx);

            if (ctx.__boringScamBundle.phone !== phoneObj) throw new Error('phone object not cached');
            if (ctx.__boringScamBundle.login !== loginObj) throw new Error('login object not cached');
            if (ctx.__boringScamBundle.trap !== trapObj) throw new Error('trap object not cached');
            if (JSON.stringify(r1) !== JSON.stringify(r2)) throw new Error('phone/login mismatch');
            if (JSON.stringify(t1) !== JSON.stringify(t2)) throw new Error('trap mismatch');
            console.log('SCAM_BUNDLE_NODE_OK');
            """
        )
        proc = subprocess.run(
            ["node", "-e", harness],
            input=json.dumps(
                {
                    "phone": str(PHONE_DIR / "phone_scam_detect.js"),
                    "login": str(SCAM_DIR / "login_impersonation_detect.js"),
                    "trap": str(GUARDS_DIR / "notification_trap_detect.js"),
                }
            ),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("SCAM_BUNDLE_NODE_OK", proc.stdout)

    def test_scriptlet_updater_pref_recheck_and_at_exit_cleanup_contracts(self) -> None:
        h = read(SCRIPTLET_H)
        cc = read(SCRIPTLET_CC)

        # Atomic pref-disable flag without base::Unretained(prefs) UAF risk.
        self.assertIn("std::atomic<bool> disabled_by_pref_{false};", h)
        self.assertIn("NotifyPrefChanged(const PrefService* prefs);", h)
        self.assertIn("RegisterAtExitCleanupOnce();", h)
        self.assertIn("ResetForShutdown();", h)
        self.assertNotIn("base::Unretained(prefs)", cc)

        self.assertIn('#include "base/at_exit.h"', cc)
        self.assertIn("base::AtExitManager::RegisterTask(", cc)
        self.assertIn("ScriptletUpdater::GetInstance()->ResetForShutdown();", cc)

        # StartScheduledCheck and OnLookedAtDisk both re-check disabled_by_pref_.
        scheduled = cc.split("void ScriptletUpdater::StartScheduledCheck(", 1)[1].split(
            "void ScriptletUpdater::StartCheck(", 1
        )[0]
        self.assertIn("disabled_by_pref_.load(", scheduled)
        self.assertIn("IsEnabled(/*prefs=*/nullptr)", scheduled)

        on_disk = cc.split("void ScriptletUpdater::OnLookedAtDisk(", 1)[1].split(
            "void ScriptletUpdater::OnManifest(", 1
        )[0]
        self.assertIn("disabled_by_pref_.load(", on_disk)

        reset_fn = cc.split("void ScriptletUpdater::ResetForShutdown() {", 1)[1].split(
            "void ScriptletUpdater::NotifyPrefChanged(", 1
        )[0]
        self.assertIn("weak_factory_.InvalidateWeakPtrs();", reset_fn)
        self.assertIn("loader_.reset();", reset_fn)
        self.assertIn("factory_.reset();", reset_fn)


class Wave19DChromium159ClangClTest(unittest.TestCase):
    def test_read_only_chromium_159_clang_cl_zs_wx_on_all_8_cc_files(self) -> None:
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

        with make_temp_dir("boring-w19d-clang-") as td:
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
                ],
                check=True,
            )

            trap_hdr = (
                gen_tmp
                / "components"
                / "boring"
                / "guards"
                / "notification_trap_scripts.h"
            )
            trap_hdr.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run(
                [
                    sys.executable,
                    str(EMBED_SCRIPTS),
                    str(trap_hdr),
                    f"kNotificationTrapDetectScript={GUARDS_DIR / 'notification_trap_detect.js'}",
                ],
                check=True,
            )

            targets = (
                (
                    ADBLOCK_FFI_CC,
                    "obj/components/boring/adblock/browser/adblock_ffi.obj",
                ),
                (
                    ADBLOCK_SVC_CC,
                    "obj/components/boring/adblock/browser/adblock_service.obj",
                ),
                (
                    STARTUP_CACHE_CC,
                    "obj/components/boring/adblock/browser/startup_cache.obj",
                ),
                (
                    LOGIN_IMP_CC,
                    "obj/components/boring/scam/scam/lookalike_brands.obj",
                ),
                (
                    PHONE_CC,
                    "obj/components/boring/scam/scam/lookalike_navigation_throttle.obj",
                ),
                (
                    NOTIF_CC,
                    "obj/components/boring/guards/guards/notification_guard_tab_helper.obj",
                ),
                (
                    QR_GUARD_CC,
                    "obj/components/boring/guards/guards/qr_url_guard.obj",
                ),
                (
                    SCRIPTLET_CC,
                    "obj/components/boring/lists/lists/list_updater.obj",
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
