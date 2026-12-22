#!/usr/bin/env python3
"""Wave 15 Track 15A verification: Scam Protection v3.

Compiles and runs real production C++20 classifiers and Chromium-hook units,
executes isolated-world JS detectors in Node.js, validates the 7-vector
adversarial recall & <0.1% FP benchmark corpus (tools/testdata/scam_v3_corpus.json),
checks security/privacy invariants (zero kPassportKnownSites leaks, zero <input>
value reads, zero em dashes, zero network calls), and runs read-only Chromium
159 `clang-cl /Zs /WX` syntax checks across all 6 touched/patched `.cc` files.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave15_scam_v3.py -s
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
BORING = CORE / "components" / "boring"
SCAM_DIR = BORING / "scam"
PHONE_DIR = SCAM_DIR / "phone"
GUARDS_DIR = BORING / "guards"
EMBED_SCRIPTS = BORING / "assistance" / "embed_scripts.py"
CORPUS_PATH = TOOLS / "testdata" / "scam_v3_corpus.json"

CHROMIUM_159_SRC = Path(
    os.environ.get("BORING_CHROMIUM_SRC", r"E:\ung-159-112\build\src")
)
CHROMIUM_159_OUT = CHROMIUM_159_SRC / "out" / "Default"
CHROMIUM_159_FALLBACK_GEN = Path(r"E:\ung-159-58\build\src\out\Default\gen")

for _p in (str(TESTS), str(TOOLS)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import test_drm_and_notif_hooks  # noqa: E402
from newest_set import patch as patch_file  # noqa: E402


def to_hex(text: str) -> str:
    return text.encode("utf-8").hex() if text else "-"


def make_temp_dir(prefix: str) -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix=prefix, dir=base)


SCAM_V3_PROBE_CC = textwrap.dedent(
    r"""
    #include <iostream>
    #include <sstream>
    #include <string>
    #include <vector>

    #include "components/boring/guards/notification_guard.h"
    #include "components/boring/guards/qr_url_guard.h"
    #include "components/boring/guards/remote_access_tools.h"
    #include "components/boring/guards/shell_command.h"
    #include "components/boring/scam/login_impersonation.h"
    #include "components/boring/scam/lookalike_brands.h"

    namespace {

    int HexVal(char c) {
      if (c >= '0' && c <= '9') return c - '0';
      if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
      if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
      return 0;
    }

    std::string FromHex(const std::string& hex) {
      if (hex == "-") return {};
      std::string out;
      out.reserve(hex.size() / 2);
      for (size_t i = 0; i + 1 < hex.size(); i += 2) {
        out.push_back(static_cast<char>((HexVal(hex[i]) << 4) | HexVal(hex[i + 1])));
      }
      return out;
    }

    std::vector<std::string> SplitTab(const std::string& line) {
      std::vector<std::string> parts;
      size_t start = 0;
      while (true) {
        size_t tab = line.find('\t', start);
        if (tab == std::string::npos) {
          parts.push_back(line.substr(start));
          break;
        }
        parts.push_back(line.substr(start, tab - start));
        start = tab + 1;
      }
      return parts;
    }

    std::vector<std::string> SplitPipeHex(const std::string& raw) {
      std::vector<std::string> out;
      if (raw == "-" || raw.empty()) return out;
      size_t start = 0;
      while (true) {
        size_t bar = raw.find('|', start);
        if (bar == std::string::npos) {
          out.push_back(FromHex(raw.substr(start)));
          break;
        }
        out.push_back(FromHex(raw.substr(start, bar - start)));
        start = bar + 1;
      }
      return out;
    }

    }  // namespace

    int main() {
      std::string line;
      while (std::getline(std::cin, line)) {
        if (line.empty()) continue;
        const std::vector<std::string> f = SplitTab(line);
        const std::string& cmd = f[0];

        if (cmd == "login") {
          boring::LoginImpersonationSignals sig;
          sig.host = FromHex(f[1]);
          sig.registrable_domain = FromHex(f[2]);
          sig.has_password_field = (f[3] == "1");
          sig.has_payment_field = (f[4] == "1");
          sig.is_top_domain = (f[5] == "1");
          sig.is_engaged_site = (f[6] == "1");
          sig.is_safe_or_local = (f[7] == "1");
          sig.is_proxy_or_translator = (f[8] == "1");
          sig.distinct_payment_brand_badges = std::stoi(f[9]);
          sig.title = FromHex(f[10]);
          sig.og_site_name = FromHex(f[11]);
          sig.primary_heading = FromHex(f[12]);
          sig.form_heading = FromHex(f[13]);
          sig.submit_text = FromHex(f[14]);
          sig.logo_alts = SplitPipeHex(f[15]);
          const boring::LoginImpersonationVerdict v =
              boring::DetectLoginImpersonation(sig);
          std::cout << (v.is_impersonation ? "1" : "0") << "\t" << v.brand_key
                    << "\t" << v.official_domain << "\t" << v.warning_message
                    << "\n";
        } else if (cmd == "lookalike") {
          const std::string brand =
              boring::FindLookalikeBrandInAddress(FromHex(f[1]), FromHex(f[2]));
          std::cout << (brand.empty() ? "0" : "1") << "\t" << brand << "\n";
        } else if (cmd == "shell") {
          const bool hit = boring::guards::LooksLikeShellCommand(FromHex(f[1]));
          std::cout << (hit ? "1" : "0") << "\n";
        } else if (cmd == "dl") {
          const boring::guards::DownloadRiskAssessment rep =
              boring::guards::ClassifySuspiciousDownload(FromHex(f[1]),
                                                         FromHex(f[2]));
          const bool hit = rep.kind != boring::guards::DownloadThreatKind::kNone;
          std::cout << (hit ? "1" : "0") << "\t" << rep.reason << "\n";
        } else if (cmd == "url") {
          const bool is_qr = (f[2] == "1");
          const boring::guards::DestinationRiskReport rep =
              is_qr ? boring::guards::AnalyzeQrPayload(FromHex(f[1]))
                    : boring::guards::AnalyzeDestinationUrl(FromHex(f[1]));
          const bool hit = rep.level != boring::guards::DestinationRiskLevel::kSafe;
          std::cout << (hit ? "1" : "0") << "\t" << rep.summary << "\n";
        } else if (cmd == "trap") {
          const boring::guards::NotificationTrapResult res =
              boring::guards::ClassifyNotificationPermissionTrap(FromHex(f[1]));
          std::cout << (res.is_trap ? "1" : "0") << "\t" << res.reason << "\n";
        } else if (cmd == "payload") {
          const boring::guards::NotificationPayloadResult res =
              boring::guards::ClassifyNotificationPayload(
                  FromHex(f[1]), FromHex(f[2]), FromHex(f[3]));
          std::cout << (res.is_scam ? "1" : "0") << "\t" << res.reason << "\n";
        }
      }
      return 0;
    }
    """
)


WAVE15_TAB_HELPER_BEHAVIOR_CC = textwrap.dedent(
    r"""
    #include <cassert>
    #include <iostream>
    #include <string>
    #include <vector>

    #include "base/values.h"
    #include "components/boring/core/boring_prefs.h"
    #include "components/boring/guards/notification_guard.h"
    #include "components/boring/guards/notification_guard_tab_helper.h"
    #include "components/boring/guards/qr_url_guard.h"
    #include "components/boring/scam/takeover/takeover_tab_helper.h"
    #include "components/infobars/content/content_infobar_manager.h"
    #include "components/prefs/pref_registry_simple.h"
    #include "components/prefs/pref_service.h"
    #include "content/public/browser/browser_context.h"
    #include "content/public/browser/navigation_handle.h"
    #include "content/public/browser/web_contents.h"
    #include "content/public/common/isolated_world_ids.h"
    #include "url/gurl.h"

    using boring::guards::DestinationRiskFlag;
    using boring::guards::DestinationRiskLevel;
    using boring::guards::HasRiskFlag;
    using boring::guards::NotificationGuardTabHelper;
    using boring::guards::NotificationPermissionDecision;
    using boring::guards::NotificationPermissionVerdict;

    namespace {

    size_t BarCount(content::WebContents& wc) {
      auto* mgr = infobars::ContentInfoBarManager::FromWebContents(&wc);
      return mgr ? mgr->bars().size() : 0;
    }

    int64_t g_next_nav_id = 1;

    void NavigateChain(content::WebContents& wc,
                       const std::vector<std::string>& chain_urls,
                       bool mark_lookalike_during_nav = false) {
      auto* helper = NotificationGuardTabHelper::FromWebContents(&wc);
      content::NavigationHandle nav;
      nav.navigation_id_ = g_next_nav_id++;
      for (const std::string& u : chain_urls) {
        nav.redirect_chain_.emplace_back(u);
      }
      nav.url_ = GURL(chain_urls.back());
      helper->DidStartNavigation(&nav);
      if (mark_lookalike_during_nav) {
        helper->MarkLookalikeOriginDetected();
      }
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

      // 1. Redirect chain with intermediate credential-in-URL spoof flags danger
      //    and preserves highest risk even when final landing URL looks clean.
      NavigateChain(wc, {
                            "https://t.co/abcDEF123",
                            "https://paypal.com@evil.example/verify",
                            "https://evil.example/final",
                        });
      assert(BarCount(wc) == 1);
      assert(helper->last_risk_report().level == DestinationRiskLevel::kDanger);
      assert(HasRiskFlag(helper->last_risk_report(),
                         DestinationRiskFlag::kCredentialInUrl));

      // 2. Localhost / private LAN raw IPs stay calm on DidFinishNavigation.
      NavigateChain(wc, {"http://127.0.0.1:8080/dev"});
      assert(BarCount(wc) == 0);
      NavigateChain(wc, {"http://192.168.1.1/admin"});
      assert(BarCount(wc) == 0);

      // 3. Public raw IP navigation triggers calm danger infobar.
      NavigateChain(wc, {"http://198.51.100.5/login"});
      assert(BarCount(wc) == 1);
      assert(HasRiskFlag(helper->last_risk_report(),
                         DestinationRiskFlag::kRawIpHost));

      // 4. Isolated-world fake-CAPTCHA DOM hook runs in ISOLATED_WORLD_ID + 3
      //    and fires OnSuspiciousPageText when overlay trap text returns.
      boring::TakeoverTabHelper::ResetForTest(&wc);
      NavigateChain(wc, {"https://verify-human-2026.xyz/"});
      assert(BarCount(wc) == 0);
      wc.frame_.js_calls_ = 0;
      helper->DocumentOnLoadCompletedInPrimaryMainFrame();
      assert(wc.frame_.js_calls_ == 1);
      assert(wc.frame_.last_world_id_ ==
             content::ISOLATED_WORLD_ID_CONTENT_END + 3);
      assert(static_cast<bool>(wc.frame_.last_js_callback_));
      base::DictValue trap_dict;
      trap_dict.Set("text", "Human verification: Click Allow to verify you are human.");
      trap_dict.Set("headline", "Robot Check");
      trap_dict.Set("hasOverlay", true);
      trap_dict.Set("isCompactPage", true);
      std::move(wc.frame_.last_js_callback_).Run(base::Value(std::move(trap_dict)));
      assert(BarCount(wc) == 1);
      assert(boring::TakeoverTabHelper::LooksLikeScam(&wc));

      // 5. Long benign article (no overlay, not compact) never triggers fake-AV
      //    payload false positive even if prose mentions antivirus brands.
      boring::TakeoverTabHelper::ResetForTest(&wc);
      NavigateChain(wc, {"https://techblog.example.org/av-review"});
      assert(BarCount(wc) == 0);
      helper->DocumentOnLoadCompletedInPrimaryMainFrame();
      base::DictValue article_dict;
      article_dict.Set("text",
                       "Long review comparing McAfee and Norton antivirus software. "
                       "Researchers tested whether virus detected alerts appear accurately.");
      article_dict.Set("headline", "Antivirus Review 2026");
      article_dict.Set("hasOverlay", false);
      article_dict.Set("isCompactPage", false);
      std::move(wc.frame_.last_js_callback_).Run(base::Value(std::move(article_dict)));
      assert(BarCount(wc) == 0);
      assert(!boring::TakeoverTabHelper::LooksLikeScam(&wc));

      // 6. Lookalike marked during throttle (before DidFinishNavigation) persists
      //    across commit and hard-blocks notifications, then clears on next site.
      boring::TakeoverTabHelper::ResetForTest(&wc);
      NavigateChain(wc, {"https://paypa1.example.top/"},
                    /*mark_lookalike_during_nav=*/true);
      NotificationPermissionVerdict verdict;
      assert(helper->ShouldSuppressNotificationPrompt(
          GURL("https://paypa1.example.top/"), /*has_user_gesture=*/true,
          /*is_popunder_or_unsolicited=*/false, &verdict));
      assert(verdict.decision == NotificationPermissionDecision::kBlockRequest);

      NavigateChain(wc, {"https://mail.google.com/mail/u/0/"},
                    /*mark_lookalike_during_nav=*/false);
      assert(!helper->ShouldSuppressNotificationPrompt(
          GURL("https://mail.google.com/"), /*has_user_gesture=*/true,
          /*is_popunder_or_unsolicited=*/false, &verdict));
      assert(verdict.decision == NotificationPermissionDecision::kAllowPrompt);

      // 6b. Overlapping navigation race: older nav A cancels uncommitted AFTER
      //     newer lookalike nav B starts and marks lookalike; B committing must
      //     still retain detected_lookalike_ == true!
      boring::TakeoverTabHelper::ResetForTest(&wc);
      {
        content::NavigationHandle nav_a;
        nav_a.navigation_id_ = g_next_nav_id++;
        nav_a.url_ = GURL("https://slow-page.example.org/");
        nav_a.committed_ = false;
        helper->DidStartNavigation(&nav_a);

        content::NavigationHandle nav_b;
        nav_b.navigation_id_ = g_next_nav_id++;
        nav_b.url_ = GURL("https://paypa1-overlap.example.top/");
        nav_b.redirect_chain_.push_back(nav_b.url_);
        helper->DidStartNavigation(&nav_b);
        helper->MarkLookalikeOriginDetected();

        // Older nav A cancels uncommitted without wiping nav B's lookalike mark.
        helper->DidFinishNavigation(&nav_a);

        // Newer nav B commits and must still hard-block notifications.
        wc.url_ = nav_b.url_;
        helper->DidFinishNavigation(&nav_b);
        assert(helper->ShouldSuppressNotificationPrompt(
            nav_b.url_, /*has_user_gesture=*/true,
            /*is_popunder_or_unsolicited=*/false, &verdict));
        assert(verdict.decision == NotificationPermissionDecision::kBlockRequest);
      }

      // 7. Repeated prompt dismissals via RecordNotificationPromptDismissed()
      //    downgrade notification requests cleanly without crashing.
      NavigateChain(wc, {"https://news-updates.example.org/"});
      helper->RecordNotificationPromptDismissed();
      helper->RecordNotificationPromptDismissed();
      assert(helper->ShouldSuppressNotificationPrompt(
          GURL("https://news-updates.example.org/"), /*has_user_gesture=*/true,
          /*is_popunder_or_unsolicited=*/false, &verdict));
      assert(verdict.decision == NotificationPermissionDecision::kQuietPrompt);

      std::cout << "OK\n";
      return 0;
    }
    """
)


class ScamV3BenchmarkCorpusTest(unittest.TestCase):
    probe_exe: str
    corpus: dict

    @classmethod
    def setUpClass(cls) -> None:
        cls.corpus = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
        with make_temp_dir("boring-scam-v3-probe-") as tmp:
            probe_src = Path(tmp) / "scam_v3_probe.cc"
            probe_src.write_text(SCAM_V3_PROBE_CC, encoding="utf-8")
            cls.probe_exe = _probe_cache.build_probe(
                "scam_v3_probe",
                [
                    str(probe_src),
                    str(SCAM_DIR / "login_impersonation.cc"),
                    str(SCAM_DIR / "lookalike_brands.cc"),
                    str(GUARDS_DIR / "notification_guard.cc"),
                    str(GUARDS_DIR / "qr_url_guard.cc"),
                    str(GUARDS_DIR / "remote_access_tools.cc"),
                    str(GUARDS_DIR / "shell_command.cc"),
                ],
                include_dirs=[str(CORE)],
            )

    def ask_cpp(self, lines: list[str]) -> list[str]:
        done = subprocess.run(
            [self.probe_exe],
            input="\n".join(lines) + "\n",
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=120,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        out = done.stdout.split("\n")[:-1]
        self.assertEqual(len(out), len(lines), (len(out), len(lines)))
        return out

    def _login_query(self, item: dict) -> str:
        logos = "|".join(to_hex(a) for a in item.get("logos", [])) or "-"
        return "\t".join(
            [
                "login",
                to_hex(item["host"]),
                to_hex(item["reg"]),
                "1" if item.get("pwd") else "0",
                "1" if item.get("pay") else "0",
                "1" if item.get("is_top") else "0",
                "1" if item.get("is_engaged") else "0",
                "1" if item.get("is_safe") else "0",
                "1" if item.get("is_proxy") else "0",
                str(item.get("payment_badges", 0)),
                to_hex(item.get("title", "")),
                to_hex(item.get("og", "")),
                to_hex(item.get("h1", "")),
                to_hex(item.get("form", "")),
                to_hex(item.get("submit", "")),
                logos,
            ]
        )

    def test_7_vector_corpus_recall_and_under_0_1_pct_false_positive_rate(self) -> None:
        node = shutil.which("node")
        self.assertIsNotNone(node, "node is required to benchmark JS detectors")

        vectors = self.corpus["vectors"]
        self.assertEqual(len(vectors), 7)

        total_scam = 0
        total_caught = 0
        total_benign = 0
        total_fp = 0
        summary_lines: list[str] = []

        # --- Vector 1: Fake Support / Phone Scam Banners (Node.js) ---
        v1 = vectors["1_phone_scam"]
        harness = textwrap.dedent(
            """\
            const fs = require('node:fs');
            const vm = require('node:vm');
            const input = JSON.parse(fs.readFileSync(0, 'utf8'));
            const det = vm.runInNewContext(fs.readFileSync(input.js, 'utf8'), {});
            const layoutOf = (code) => ({
              overlay: (code || '').includes('o'),
              fullscreen: (code || '').includes('f'),
              bare: (code || '').includes('b'),
              alertColor: (code || '').includes('a'),
            });
            const run = (items) => items.map((s) =>
              det.analyse({text: s.text, telLinks: s.telLinks || 0, layout: layoutOf(s.layout)}).scary
            );
            console.log(JSON.stringify({scam: run(input.scam), benign: run(input.benign)}));
            """
        )
        v1_proc = subprocess.run(
            [node, "-e", harness],
            input=json.dumps(
                {
                    "js": str(PHONE_DIR / "phone_scam_detect.js"),
                    "scam": v1["scam"],
                    "benign": v1["benign"],
                }
            ),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
        )
        self.assertEqual(v1_proc.returncode, 0, v1_proc.stderr)
        v1_res = json.loads(v1_proc.stdout)
        v1_caught = sum(bool(x) for x in v1_res["scam"])
        v1_fps = [
            v1["benign"][i]["id"] for i, hit in enumerate(v1_res["benign"]) if hit
        ]
        total_scam += len(v1["scam"])
        total_caught += v1_caught
        total_benign += len(v1["benign"])
        total_fp += len(v1_fps)
        summary_lines.append(
            f"  V1 phone_scam:         recall {v1_caught}/{len(v1['scam'])}, "
            f"FP {len(v1_fps)}/{len(v1['benign'])}"
        )
        self.assertEqual(v1_fps, [], f"V1 FPs: {v1_fps}")
        self.assertGreaterEqual(v1_caught / len(v1["scam"]), 0.95)

        # --- Vector 2: Fake Bank/Brand Login & Payment Impersonation (C++20) ---
        v2 = vectors["2_login_impersonation"]
        v2_scam_ans = self.ask_cpp([self._login_query(item) for item in v2["scam"]])
        v2_benign_ans = self.ask_cpp([self._login_query(item) for item in v2["benign"]])
        v2_missed = []
        for item, ans in zip(v2["scam"], v2_scam_ans, strict=True):
            hit, _brand, _dom, msg = ans.split("\t", 3)
            self.assertNotIn("\u2014", msg)
            if hit != "1":
                v2_missed.append(item["id"])
        v2_fps = []
        for item, ans in zip(v2["benign"], v2_benign_ans, strict=True):
            hit, brand, _dom, _msg = ans.split("\t", 3)
            if hit != "0":
                v2_fps.append((item["id"], brand))
        v2_caught = len(v2["scam"]) - len(v2_missed)
        total_scam += len(v2["scam"])
        total_caught += v2_caught
        total_benign += len(v2["benign"])
        total_fp += len(v2_fps)
        summary_lines.append(
            f"  V2 login_impersonate:  recall {v2_caught}/{len(v2['scam'])}, "
            f"FP {len(v2_fps)}/{len(v2['benign'])}"
        )
        self.assertEqual(v2_fps, [], f"V2 FPs: {v2_fps[:15]}")
        self.assertEqual(v2_missed, [], f"V2 misses: {v2_missed[:15]}")

        # --- Vector 3: Delivery / Postal Phishing (Domains + Forms) ---
        v3 = vectors["3_delivery_phishing"]
        v3_sd_ans = self.ask_cpp(
            [
                f"lookalike\t{to_hex(x['host'])}\t{to_hex(x['reg'])}"
                for x in v3["scam_domains"]
            ]
        )
        v3_sf_ans = self.ask_cpp([self._login_query(x) for x in v3["scam_forms"]])
        v3_bd_ans = self.ask_cpp(
            [
                f"lookalike\t{to_hex(x['host'])}\t{to_hex(x['reg'])}"
                for x in v3["benign_domains"]
            ]
        )
        v3_bf_ans = self.ask_cpp([self._login_query(x) for x in v3["benign_forms"]])
        v3_missed = [
            x["id"]
            for x, a in zip(v3["scam_domains"], v3_sd_ans, strict=True)
            if not a.startswith("1\t")
        ] + [
            x["id"]
            for x, a in zip(v3["scam_forms"], v3_sf_ans, strict=True)
            if not a.startswith("1\t")
        ]
        v3_fps = [
            x["id"]
            for x, a in zip(v3["benign_domains"], v3_bd_ans, strict=True)
            if not a.startswith("0\t")
        ] + [
            x["id"]
            for x, a in zip(v3["benign_forms"], v3_bf_ans, strict=True)
            if not a.startswith("0\t")
        ]
        v3_scam_n = len(v3["scam_domains"]) + len(v3["scam_forms"])
        v3_benign_n = len(v3["benign_domains"]) + len(v3["benign_forms"])
        v3_caught = v3_scam_n - len(v3_missed)
        total_scam += v3_scam_n
        total_caught += v3_caught
        total_benign += v3_benign_n
        total_fp += len(v3_fps)
        summary_lines.append(
            f"  V3 delivery_phishing:  recall {v3_caught}/{v3_scam_n}, "
            f"FP {len(v3_fps)}/{v3_benign_n}"
        )
        self.assertEqual(v3_fps, [], f"V3 FPs: {v3_fps[:10]}")
        self.assertEqual(v3_missed, [], f"V3 misses: {v3_missed[:10]}")

        # --- Vector 4: ClickFix / FileFix Clipboard Shell Commands ---
        v4 = vectors["4_clickfix_commands"]
        v4_s_ans = self.ask_cpp([f"shell\t{to_hex(x['text'])}" for x in v4["scam"]])
        v4_b_ans = self.ask_cpp([f"shell\t{to_hex(x['text'])}" for x in v4["benign"]])
        v4_missed = [
            x["id"] for x, a in zip(v4["scam"], v4_s_ans, strict=True) if a != "1"
        ]
        v4_fps = [
            x["id"] for x, a in zip(v4["benign"], v4_b_ans, strict=True) if a != "0"
        ]
        v4_caught = len(v4["scam"]) - len(v4_missed)
        total_scam += len(v4["scam"])
        total_caught += v4_caught
        total_benign += len(v4["benign"])
        total_fp += len(v4_fps)
        summary_lines.append(
            f"  V4 clickfix_commands:  recall {v4_caught}/{len(v4['scam'])}, "
            f"FP {len(v4_fps)}/{len(v4['benign'])}"
        )
        self.assertEqual(v4_fps, [], f"V4 FPs: {v4_fps[:10]}")
        self.assertEqual(v4_missed, [], f"V4 misses: {v4_missed[:10]}")

        # --- Vector 5: RMM & Lure Downloads ---
        v5 = vectors["5_rmm_and_lure_downloads"]
        v5_s_ans = self.ask_cpp(
            [f"dl\t{to_hex(x['filename'])}\t{to_hex(x['host'])}" for x in v5["scam"]]
        )
        v5_b_ans = self.ask_cpp(
            [f"dl\t{to_hex(x['filename'])}\t{to_hex(x['host'])}" for x in v5["benign"]]
        )
        v5_missed = [
            x["id"]
            for x, a in zip(v5["scam"], v5_s_ans, strict=True)
            if not a.startswith("1\t")
        ]
        v5_fps = [
            x["id"]
            for x, a in zip(v5["benign"], v5_b_ans, strict=True)
            if not a.startswith("0\t")
        ]
        v5_caught = len(v5["scam"]) - len(v5_missed)
        total_scam += len(v5["scam"])
        total_caught += v5_caught
        total_benign += len(v5["benign"])
        total_fp += len(v5_fps)
        summary_lines.append(
            f"  V5 rmm_lure_downloads: recall {v5_caught}/{len(v5['scam'])}, "
            f"FP {len(v5_fps)}/{len(v5['benign'])}"
        )
        self.assertEqual(v5_fps, [], f"V5 FPs: {v5_fps[:10]}")
        self.assertEqual(v5_missed, [], f"V5 misses: {v5_missed[:10]}")

        # --- Vector 6: QR / Open-Redirect / Credential / Punycode URLs ---
        v6 = vectors["6_qr_and_redirect_urls"]
        v6_s_ans = self.ask_cpp(
            [
                f"url\t{to_hex(x['url'])}\t{'1' if x['is_qr'] else '0'}"
                for x in v6["scam"]
            ]
        )
        v6_b_ans = self.ask_cpp(
            [
                f"url\t{to_hex(x['url'])}\t{'1' if x['is_qr'] else '0'}"
                for x in v6["benign"]
            ]
        )
        v6_missed = [
            x["id"]
            for x, a in zip(v6["scam"], v6_s_ans, strict=True)
            if not a.startswith("1\t")
        ]
        v6_fps = [
            x["id"]
            for x, a in zip(v6["benign"], v6_b_ans, strict=True)
            if not a.startswith("0\t")
        ]
        v6_caught = len(v6["scam"]) - len(v6_missed)
        total_scam += len(v6["scam"])
        total_caught += v6_caught
        total_benign += len(v6["benign"])
        total_fp += len(v6_fps)
        summary_lines.append(
            f"  V6 qr_redirect_urls:   recall {v6_caught}/{len(v6['scam'])}, "
            f"FP {len(v6_fps)}/{len(v6['benign'])}"
        )
        self.assertEqual(v6_fps, [], f"V6 FPs: {v6_fps[:10]}")
        self.assertEqual(v6_missed, [], f"V6 misses: {v6_missed[:10]}")

        # --- Vector 7: Fake-CAPTCHA Traps & Malicious Push Notifications ---
        v7 = vectors["7_notifications_and_fake_captcha"]
        v7_st_ans = self.ask_cpp(
            [f"trap\t{to_hex(x['text'])}" for x in v7["scam_traps"]]
        )
        v7_sp_ans = self.ask_cpp(
            [
                f"payload\t{to_hex(x['title'])}\t{to_hex(x['body'])}\t{to_hex(x['host'])}"
                for x in v7["scam_payloads"]
            ]
        )
        v7_bt_ans = self.ask_cpp(
            [f"trap\t{to_hex(x['text'])}" for x in v7["benign_traps"]]
        )
        v7_bp_ans = self.ask_cpp(
            [
                f"payload\t{to_hex(x['title'])}\t{to_hex(x['body'])}\t{to_hex(x['host'])}"
                for x in v7["benign_payloads"]
            ]
        )
        v7_missed = [
            x["id"]
            for x, a in zip(v7["scam_traps"], v7_st_ans, strict=True)
            if not a.startswith("1\t")
        ] + [
            x["id"]
            for x, a in zip(v7["scam_payloads"], v7_sp_ans, strict=True)
            if not a.startswith("1\t")
        ]
        v7_fps = [
            x["id"]
            for x, a in zip(v7["benign_traps"], v7_bt_ans, strict=True)
            if not a.startswith("0\t")
        ] + [
            x["id"]
            for x, a in zip(v7["benign_payloads"], v7_bp_ans, strict=True)
            if not a.startswith("0\t")
        ]
        v7_scam_n = len(v7["scam_traps"]) + len(v7["scam_payloads"])
        v7_benign_n = len(v7["benign_traps"]) + len(v7["benign_payloads"])
        v7_caught = v7_scam_n - len(v7_missed)
        total_scam += v7_scam_n
        total_caught += v7_caught
        total_benign += v7_benign_n
        total_fp += len(v7_fps)
        summary_lines.append(
            f"  V7 notif_and_captcha:  recall {v7_caught}/{v7_scam_n}, "
            f"FP {len(v7_fps)}/{v7_benign_n}"
        )
        self.assertEqual(v7_fps, [], f"V7 FPs: {v7_fps[:10]}")
        self.assertEqual(v7_missed, [], f"V7 misses: {v7_missed[:10]}")

        # --- Public IPv6 phishing caught; private/loopback/ULA IPv6 exempt ---
        ipv6_cases = [
            (
                {
                    "host": "[2001:db8::1]",
                    "reg": "[2001:db8::1]",
                    "pwd": True,
                    "pay": False,
                    "title": "PayPal: Log in to your account",
                    "og": "PayPal",
                    "h1": "Log in to PayPal",
                },
                "1",
            ),
            (
                {
                    "host": "[::1]",
                    "reg": "[::1]",
                    "pwd": True,
                    "pay": False,
                    "title": "PayPal: Log in to your account",
                    "og": "PayPal",
                    "h1": "Log in to PayPal",
                },
                "0",
            ),
            (
                {
                    "host": "[fe80::1]",
                    "reg": "[fe80::1]",
                    "pwd": True,
                    "pay": False,
                    "title": "PayPal: Log in to your account",
                    "og": "PayPal",
                    "h1": "Log in to PayPal",
                },
                "0",
            ),
            (
                {
                    "host": "[fd12:3456::1]",
                    "reg": "[fd12:3456::1]",
                    "pwd": True,
                    "pay": False,
                    "title": "PayPal: Log in to your account",
                    "og": "PayPal",
                    "h1": "Log in to PayPal",
                },
                "0",
            ),
        ]
        ipv6_ans = self.ask_cpp([self._login_query(item) for item, _ in ipv6_cases])
        for (item, want), ans in zip(ipv6_cases, ipv6_ans, strict=True):
            with self.subTest(ipv6_host=item["host"]):
                self.assertEqual(ans.split("\t", 1)[0], want, ans)

        # --- Aggregate 7-vector hard gate ---
        self.assertGreaterEqual(
            total_benign, 1000, f"Expected >= 1,000 benign cases, got {total_benign}"
        )
        fp_rate = total_fp / total_benign
        recall_rate = total_caught / total_scam
        print(
            "\nWave 15A 7-Vector Scam v3 Benchmark:\n"
            + "\n".join(summary_lines)
            + f"\n  TOTAL: recall {total_caught}/{total_scam} ({recall_rate * 100:.2f}%), "
            f"FP {total_fp}/{total_benign} ({fp_rate * 100:.4f}%)"
        )
        self.assertLess(fp_rate, 0.001, f"Overall FP rate {fp_rate:.4%} >= 0.1%")
        self.assertGreaterEqual(recall_rate, 0.98)


class ScamV3JsAndWiringTest(unittest.TestCase):
    def test_node_suites_and_embed_scripts_clean(self) -> None:
        node = shutil.which("node")
        self.assertIsNotNone(node, "node is required for Wave 15A JS suites")
        for suite in (
            SCAM_DIR / "test_login_impersonation_detect.js",
            GUARDS_DIR / "test_notification_trap_detect.js",
            PHONE_DIR / "test_phone_scam_detect.js",
        ):
            with self.subTest(suite=suite.name):
                res = subprocess.run(
                    [node, "--test", str(suite)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=60,
                )
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

        with make_temp_dir("boring-embed-w15a-") as tmp:
            phone_hdr = Path(tmp) / "phone_scam_scripts.h"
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
            phone_text = phone_hdr.read_text(encoding="utf-8")
            self.assertIn("kPhoneScamDetectScript[]", phone_text)
            self.assertIn("kLoginImpersonationDetectScript[]", phone_text)

            trap_hdr = Path(tmp) / "notification_trap_scripts.h"
            subprocess.run(
                [
                    sys.executable,
                    str(EMBED_SCRIPTS),
                    str(trap_hdr),
                    f"kNotificationTrapDetectScript={GUARDS_DIR / 'notification_trap_detect.js'}",
                ],
                check=True,
            )
            trap_text = trap_hdr.read_text(encoding="utf-8")
            self.assertIn("kNotificationTrapDetectScript[]", trap_text)

    def test_privacy_security_and_hygiene_invariants(self) -> None:
        # 1. JS scripts NEVER read <input> values or touch network APIs.
        for js_path in (
            SCAM_DIR / "login_impersonation_detect.js",
            GUARDS_DIR / "notification_trap_detect.js",
        ):
            src = js_path.read_text(encoding="utf-8")
            with self.subTest(file=js_path.name):
                for forbidden in (
                    ".value",
                    "FormData",
                    "fetch(",
                    "XMLHttpRequest",
                    "sendBeacon",
                    "WebSocket",
                    ")BORINGJS",
                    "\u2014",
                ):
                    self.assertNotIn(forbidden, src, f"{js_path.name}: {forbidden}")

        # 2. Zero kPassportKnownSites leaks, zero em dashes, zero forbidden
        #    age-label word in all Wave 15A C++, BUILD.gn, JS, and patch files.
        forbidden_word_re = re.compile(r"\b" + "sen" + "ior" + r"\b", re.IGNORECASE)
        owned_sources = [
            SCAM_DIR / "login_impersonation.h",
            SCAM_DIR / "login_impersonation.cc",
            SCAM_DIR / "login_impersonation_detect.js",
            SCAM_DIR / "test_login_impersonation_detect.js",
            SCAM_DIR / "lookalike_navigation_throttle.cc",
            SCAM_DIR / "BUILD.gn",
            PHONE_DIR / "phone_scam_tab_helper.h",
            PHONE_DIR / "phone_scam_tab_helper.cc",
            PHONE_DIR / "BUILD.gn",
            GUARDS_DIR / "notification_guard_tab_helper.h",
            GUARDS_DIR / "notification_guard_tab_helper.cc",
            GUARDS_DIR / "notification_trap_detect.js",
            GUARDS_DIR / "test_notification_trap_detect.js",
            GUARDS_DIR / "clipboard_guard.cc",
            GUARDS_DIR / "BUILD.gn",
            patch_file("takeover-keyboard-lock.patch"),
        ]
        for path in owned_sources:
            text = path.read_text(encoding="utf-8")
            with self.subTest(file=path.name):
                self.assertNotIn("kPassportKnownSites", text)
                self.assertNotIn("\u2014", text)
                self.assertIsNone(forbidden_word_re.search(text))

        # 3. Verify live runtime wiring contracts.
        phone_cc = (PHONE_DIR / "phone_scam_tab_helper.cc").read_text(encoding="utf-8")
        for needle in (
            "kLoginImpersonationDetectScript",
            "DetectLoginImpersonation(",
            "LookalikeUrlServiceFactory::GetForProfile(",
            "GetLatestEngagedSites()",
            "IsDomainAndRegistryATopDomain(",
            "url.HostNoBrackets()",
            "url.HostIsIPAddress()",
            "ISOLATED_WORLD_ID_CONTENT_END + 3",
            "TakeoverTabHelper::MarkLooksLikeScam(",
            "GuardInfoBarDelegate::Show(",
            "guards::IsEnabled(",
        ):
            self.assertIn(needle, phone_cc, needle)

        notif_cc = (GUARDS_DIR / "notification_guard_tab_helper.cc").read_text(
            encoding="utf-8"
        )
        for needle in (
            "kNotificationTrapDetectScript",
            "DocumentOnLoadCompletedInPrimaryMainFrame()",
            "ISOLATED_WORLD_ID_CONTENT_END + 3",
            "ExecuteJavaScriptInIsolatedWorld(",
            "OnSuspiciousPageText(",
            "GetRedirectChain()",
            "GetNavigationId()",
            "InspectDestinationUrl(",
        ):
            self.assertIn(needle, notif_cc, needle)

        clip_cc = (GUARDS_DIR / "clipboard_guard.cc").read_text(encoding="utf-8")
        self.assertIn("NotificationGuardTabHelper::InspectDestinationUrl(", clip_cc)

        throttle_cc = (SCAM_DIR / "lookalike_navigation_throttle.cc").read_text(
            encoding="utf-8"
        )
        self.assertIn("MarkLookalikeOriginDetected()", throttle_cc)
        self.assertLess(
            throttle_cc.index("MarkLookalikeOriginDetected()"),
            throttle_cc.index("IsLookalikeAllowed(context, found->site)"),
        )

        # 4. Patch contract: LF-only + dismissal tracking + IS_MAC app-shim preserved.
        tkl_bytes = patch_file("takeover-keyboard-lock.patch").read_bytes()
        self.assertNotIn(b"\r", tkl_bytes, "takeover-keyboard-lock.patch has CRLF")
        tkl = tkl_bytes.decode("utf-8")
        for needle in (
            "chrome/browser/notifications/notification_permission_context.h",
            "void UserMadePermissionDecision(",
            "PermissionDecision::kDeny",
            "PermissionDecision::kNone",
            "RecordNotificationPromptDismissed()",
            "BUILDFLAG(IS_MAC)",
        ):
            self.assertIn(needle, tkl, needle)

    def test_live_notification_guard_redirect_trap_lookalike_and_dismissal_behavior(
        self,
    ) -> None:
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("Visual Studio 2022 is not installed here")
        env, cl_exe = _probe_cache._vcvars_env(vcvars)

        with make_temp_dir("boring-w15a-behavior-") as tmp:
            workdir = Path(tmp)
            stub_dir = workdir / "stubs"
            test_drm_and_notif_hooks._write_chromium_stubs(
                stub_dir, mock_win_shell=True
            )
            probe_cc = workdir / "wave15_behavior_probe.cc"
            probe_cc.write_text(WAVE15_TAB_HELPER_BEHAVIOR_CC, encoding="utf-8")
            exe_path = workdir / "wave15_behavior_probe.exe"

            sources = [
                probe_cc,
                GUARDS_DIR / "notification_guard.cc",
                GUARDS_DIR / "qr_url_guard.cc",
                GUARDS_DIR / "notification_guard_tab_helper.cc",
            ]
            cmd = [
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
                *[str(s) for s in sources],
            ]
            build = subprocess.run(
                cmd,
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
                errors="replace",
                timeout=60,
            )
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertEqual(run.stdout.strip(), "OK")


class ScamV3Chromium159ClangClTest(unittest.TestCase):
    def test_read_only_chromium_159_clang_cl_zs_wx_on_all_6_cc_files(self) -> None:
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

        with make_temp_dir("boring-w15a-clang-") as td:
            gen_tmp = Path(td)

            # Generate embedded JS headers into temp dir (never touch Chromium tree).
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

            # Copy pristine notification_permission_context.{h,cc} into temp dir
            # and apply only the notification_permission_context hunks cleanly.
            notif_rel_h = Path(
                "chrome/browser/notifications/notification_permission_context.h"
            )
            notif_rel_cc = Path(
                "chrome/browser/notifications/notification_permission_context.cc"
            )
            tmp_h = gen_tmp / notif_rel_h
            tmp_cc = gen_tmp / notif_rel_cc
            tmp_h.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(CHROMIUM_159_SRC / notif_rel_h, tmp_h)
            shutil.copy2(CHROMIUM_159_SRC / notif_rel_cc, tmp_cc)

            tkl_text = patch_file("takeover-keyboard-lock.patch").read_text(
                encoding="utf-8"
            )
            parts = tkl_text.split("diff --git ")
            sub_patch = "".join(
                "diff --git " + p
                for p in parts[1:]
                if p.startswith(
                    "a/chrome/browser/notifications/notification_permission_context."
                )
            )
            apply_res = subprocess.run(
                ["git", "apply", "--whitespace=nowarn", "-"],
                cwd=str(gen_tmp),
                input=sub_patch.replace("\r\n", "\n").encode("utf-8"),
                capture_output=True,
            )
            self.assertEqual(
                apply_res.returncode,
                0,
                "Failed to apply notification_permission_context hunks:\n"
                + apply_res.stderr.decode("utf-8", errors="replace"),
            )

            targets = (
                (
                    SCAM_DIR / "login_impersonation.cc",
                    "obj/components/boring/scam/scam/lookalike_brands.obj",
                ),
                (
                    PHONE_DIR / "phone_scam_tab_helper.cc",
                    "obj/components/boring/scam/scam/lookalike_navigation_throttle.obj",
                ),
                (
                    SCAM_DIR / "lookalike_navigation_throttle.cc",
                    "obj/components/boring/scam/scam/lookalike_navigation_throttle.obj",
                ),
                (
                    GUARDS_DIR / "notification_guard_tab_helper.cc",
                    "obj/components/boring/guards/guards/download_guard.obj",
                ),
                (
                    GUARDS_DIR / "clipboard_guard.cc",
                    "obj/components/boring/guards/guards/clipboard_guard.obj",
                ),
                (
                    tmp_cc,
                    "obj/chrome/browser/notifications/impl/notification_permission_context.obj",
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
