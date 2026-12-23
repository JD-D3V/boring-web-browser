#!/usr/bin/env python3
"""Wave 16B offline verification suite: Container StoragePartition purge fixes,
page-load/50-tab/navigation/adblock/session performance optimizations, and
fingerprint allowlist + media tab-drag + scriptlet retry fixes.

100% offline: never launches visible browser windows, never makes network
requests, and never mutates E:\\ung-159-112.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave16_perf_and_privacy.py -v
"""

from __future__ import annotations

import hashlib
import os
import re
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
OVERLAY = CORE / "chromium_src" / "chrome" / "browser" / "ui" / "views"
PATCHES = CORE / "patches"

for _p in (str(TESTS), str(TOOLS)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _probe_cache  # noqa: E402
import check_connections  # noqa: E402
import patch_budget  # noqa: E402
import test_drm_and_notif_hooks  # noqa: E402

PRIVACY_DIR = BORING / "privacy"
SCAM_DIR = BORING / "scam"
PHONE_DIR = SCAM_DIR / "phone"
GUARDS_DIR = BORING / "guards"
A11Y_DIR = BORING / "accessibility"
ADBLOCK_DIR = BORING / "adblock"
LISTS_DIR = BORING / "lists"
PERF_DIR = BORING / "performance"

EPHEMERAL_H = PRIVACY_DIR / "ephemeral_site_cleaner.h"
EPHEMERAL_CC = PRIVACY_DIR / "ephemeral_site_cleaner.cc"
BOUNCE_H = PRIVACY_DIR / "bounce_purge_scheduler.h"
BOUNCE_CC = PRIVACY_DIR / "bounce_purge_scheduler.cc"
SHIELDS_THROTTLE_H = PRIVACY_DIR / "privacy_shields_throttle.h"
SHIELDS_THROTTLE_CC = PRIVACY_DIR / "privacy_shields_throttle.cc"
SHIELDS_V2_CC = PRIVACY_DIR / "privacy_shields_v2.cc"
TRACKING_PARAM_CC = PRIVACY_DIR / "tracking_param_throttle.cc"
PRIVACY_GN = PRIVACY_DIR / "BUILD.gn"

FORGET_CC = OVERLAY / "boring" / "boring_forget.cc"
SESSION_BRIDGE_CC = OVERLAY / "boring" / "boring_session_recovery_bridge.cc"
WORKSPACE_STRIP_CC = OVERLAY / "boring" / "boring_workspace_strip.cc"
MEDIA_BUTTON_CC = OVERLAY / "toolbar" / "boring_media_button.cc"

A11Y_H = A11Y_DIR / "a11y_applier.h"
A11Y_CC = A11Y_DIR / "a11y_applier.cc"
LOOKALIKE_CC = SCAM_DIR / "lookalike_navigation_throttle.cc"
PHONE_H = PHONE_DIR / "phone_scam_tab_helper.h"
PHONE_CC = PHONE_DIR / "phone_scam_tab_helper.cc"
NOTIF_H = GUARDS_DIR / "notification_guard_tab_helper.h"
NOTIF_CC = GUARDS_DIR / "notification_guard_tab_helper.cc"
ADBLOCK_THROTTLE_CC = ADBLOCK_DIR / "adblock_throttle.cc"
ADBLOCK_SERVICE_H = ADBLOCK_DIR / "adblock_service.h"
ADBLOCK_SERVICE_CC = ADBLOCK_DIR / "adblock_service.cc"
SCRIPTLET_UPDATER_CC = LISTS_DIR / "scriptlet_updater.cc"
IDLE_FREEZER_CC = PERF_DIR / "idle_tab_freezer.cc"
FP_PATCH = PATCHES / "159" / "fingerprint-uniform.patch"

OWNED_FILES = (
    PRIVACY_GN,
    EPHEMERAL_H,
    EPHEMERAL_CC,
    BOUNCE_H,
    BOUNCE_CC,
    SHIELDS_THROTTLE_H,
    SHIELDS_THROTTLE_CC,
    TRACKING_PARAM_CC,
    FORGET_CC,
    SESSION_BRIDGE_CC,
    WORKSPACE_STRIP_CC,
    MEDIA_BUTTON_CC,
    A11Y_H,
    A11Y_CC,
    LOOKALIKE_CC,
    PHONE_H,
    PHONE_CC,
    NOTIF_H,
    NOTIF_CC,
    ADBLOCK_THROTTLE_CC,
    ADBLOCK_SERVICE_H,
    ADBLOCK_SERVICE_CC,
    SCRIPTLET_UPDATER_CC,
    IDLE_FREEZER_CC,
    FP_PATCH,
)

EM_DASH_RE = re.compile(r"(?:\u2014|&mdash;|&#8212;|&#x2014;|\\u2014)", re.IGNORECASE)
FORBIDDEN_WORD_RE = re.compile(r"\b" + "sen" + "ior" + r"\b", re.IGNORECASE)
HUNK_HEAD_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def strip_cpp_comments(text: str) -> str:
    return "\n".join(
        ln for ln in text.splitlines() if not ln.lstrip().startswith(("//", "/*", "*"))
    )


def make_temp_dir(prefix: str) -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix=prefix, dir=base)


def materialize_probe(name: str, source: str) -> Path:
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()[:16]
    probe_dir = _probe_cache.cache_dir() / "probe_src"
    probe_dir.mkdir(parents=True, exist_ok=True)
    probe_path = probe_dir / f"{name}_{digest}.cc"
    if not probe_path.is_file():
        tmp_path = probe_dir / f"{name}_{digest}.tmp"
        tmp_path.write_text(source, encoding="utf-8")
        try:
            tmp_path.replace(probe_path)
        except OSError:
            if not probe_path.is_file():
                raise
    return probe_path


LNA_PREVALIDATED_PROBE_SRC = r"""
#include <cassert>
#include <iostream>
#include <string>

#include "components/boring/privacy/privacy_shields_throttle.h"

int main() {
  using boring::BuildValidatedLnaAllowlist;
  using boring::EvaluateShieldsNavigationWithValidatedAllowlist;
  using boring::PrivacyShieldsThrottleAction;
  using boring::ShieldsNavigationInput;
  using boring::ValidatedLnaAllowlist;
  namespace priv = boring::privacy;

  priv::LocalNetworkPolicy lna_policy;
  priv::RefererPolicyConfig ref_config;
  const ValidatedLnaAllowlist empty_allowlist;

  // 1. Empty pre-validated allowlist blocks public -> RFC1918.
  ShieldsNavigationInput in;
  in.is_renderer_initiated = true;
  in.has_initiator_origin = true;
  in.initiator_origin = "https://pub.example.invalid";
  in.target_url = "http://192.168.1.1/admin";
  auto dec_blocked = EvaluateShieldsNavigationWithValidatedAllowlist(
      in, lna_policy, empty_allowlist, ref_config, nullptr);
  assert(!dec_blocked.lna_result.allowed);
  assert(dec_blocked.action == PrivacyShieldsThrottleAction::kBlockRequest);

  // 2. Cached pre-validated target-host allowlist permits exact host only.
  const ValidatedLnaAllowlist cached = BuildValidatedLnaAllowlist(
      {"192.168.1.1", "https://ide.example.invalid", "*.local"});
  auto dec_allowed = EvaluateShieldsNavigationWithValidatedAllowlist(
      in, lna_policy, cached, ref_config, nullptr);
  assert(dec_allowed.lna_result.allowed);
  assert(dec_allowed.action == PrivacyShieldsThrottleAction::kProceed);

  in.target_url = "http://192.168.1.2/admin";
  auto dec_other = EvaluateShieldsNavigationWithValidatedAllowlist(
      in, lna_policy, cached, ref_config, nullptr);
  assert(!dec_other.lna_result.allowed);

  // 3. Cached pre-validated initiator origin permits local dev target.
  in.initiator_origin = "https://ide.example.invalid";
  in.target_url = "http://127.0.0.1:9222/";
  auto dec_init = EvaluateShieldsNavigationWithValidatedAllowlist(
      in, lna_policy, cached, ref_config, nullptr);
  assert(dec_init.lna_result.allowed);
  assert(dec_init.action == PrivacyShieldsThrottleAction::kProceed);

  std::cout << "LNA_PREVALIDATED_OK\n";
  return 0;
}
"""


NOTIF_PERF_BEHAVIOR_CC = textwrap.dedent(
    r"""
    #include <cassert>
    #include <iostream>
    #include <string>

    #include "base/task/single_thread_task_runner.h"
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

    void Nav(content::WebContents& wc,
             const std::string& url,
             bool mark_lookalike = false) {
      auto* helper = NotificationGuardTabHelper::FromWebContents(&wc);
      content::NavigationHandle nav;
      nav.navigation_id_ = g_nav_id++;
      nav.url_ = GURL(url);
      nav.redirect_chain_.push_back(nav.url_);
      helper->DidStartNavigation(&nav);
      if (mark_lookalike) {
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

      // 1. Legitimate notification origin skips trap JS injection completely.
      wc.frame_.js_calls_ = 0;
      Nav(wc, "https://mail.google.com/mail/u/0/");
      helper->DocumentOnLoadCompletedInPrimaryMainFrame();
      assert(wc.frame_.js_calls_ == 0);

      // 2. Localhost and private LAN skip trap JS injection completely.
      Nav(wc, "http://127.0.0.1:8080/app");
      helper->DocumentOnLoadCompletedInPrimaryMainFrame();
      assert(wc.frame_.js_calls_ == 0);
      Nav(wc, "http://192.168.1.1/router");
      helper->DocumentOnLoadCompletedInPrimaryMainFrame();
      assert(wc.frame_.js_calls_ == 0);
      Nav(wc, "https://portal.agency.gov/");
      helper->DocumentOnLoadCompletedInPrimaryMainFrame();
      assert(wc.frame_.js_calls_ == 0);

      // 3. Lookalike or takeover scam flag overrides skip and still scans.
      Nav(wc, "https://mail.google.com/fake", /*mark_lookalike=*/true);
      helper->DocumentOnLoadCompletedInPrimaryMainFrame();
      assert(wc.frame_.js_calls_ == 1);

      boring::TakeoverTabHelper::ResetForTest(&wc);
      Nav(wc, "https://unfamiliar-site.example.org/");
      wc.frame_.js_calls_ = 0;
      helper->DocumentOnLoadCompletedInPrimaryMainFrame();
      assert(wc.frame_.js_calls_ == 1);

      // 4. Hidden tab skips scheduling the 3s delayed second look.
      wc.visibility_ = content::Visibility::HIDDEN;
      base::SingleThreadTaskRunner::GetCurrentDefault()->delayed_calls_ = 0;
      Nav(wc, "https://background-unfamiliar.example.org/");
      helper->DocumentOnLoadCompletedInPrimaryMainFrame();
      assert(base::SingleThreadTaskRunner::GetCurrentDefault()->delayed_calls_ == 0);

      // Visible tab schedules 3s delayed second look (3000 ms).
      wc.visibility_ = content::Visibility::VISIBLE;
      base::SingleThreadTaskRunner::GetCurrentDefault()->delayed_calls_ = 0;
      Nav(wc, "https://foreground-unfamiliar.example.org/");
      helper->DocumentOnLoadCompletedInPrimaryMainFrame();
      assert(base::SingleThreadTaskRunner::GetCurrentDefault()->delayed_calls_ == 1);
      assert(base::SingleThreadTaskRunner::GetCurrentDefault()->last_delay_ms_ == 3000);

      std::cout << "NOTIF_PERF_BEHAVIOR_OK\n";
      return 0;
    }
    """
)


class Wave16BHygieneAndInvariantsTest(unittest.TestCase):
    def test_zero_em_dashes_zero_forbidden_word_and_zero_byte_check(self) -> None:
        for path in OWNED_FILES:
            with self.subTest(file=path.name):
                self.assertTrue(path.is_file(), f"Missing owned file: {path}")
                raw = path.read_bytes()
                self.assertGreater(len(raw), 0, f"Zero-byte file: {path}")
                text = raw.decode("utf-8")
                self.assertIsNone(EM_DASH_RE.search(text), f"Em dash in {path}")
                if (
                    CORE / "components" / "boring" in path.parents
                    or path.suffix == ".patch"
                ):
                    self.assertIsNone(
                        FORBIDDEN_WORD_RE.search(text), f"Forbidden word in {path}"
                    )
        self.assertNotIn("\u2014", read(Path(__file__)))

    def test_zero_passport_known_sites_leaks_and_clean_gn_boundaries(self) -> None:
        for folder in ("scam", "guards", "privacy", "containers"):
            for path in (BORING / folder).rglob("*.[ch]*"):
                self.assertNotIn(
                    "kPassportKnownSites",
                    read(path),
                    f"kPassportKnownSites leak in {path}",
                )

        gn = read(PRIVACY_GN)
        privacy_block = gn.split('static_library("privacy")', 1)[1].split(
            'executable("debounce_test")', 1
        )[0]
        self.assertNotIn("//chrome/", privacy_block)
        self.assertIn('"//services/network/public/mojom"', privacy_block)
        self.assertIn('"//components/boring/containers"', privacy_block)

        ephemeral_block = gn.split('static_library("ephemeral_site_cleaner")', 1)[1]
        self.assertIn('"//components/boring/containers"', ephemeral_block)

        self.assertEqual(check_connections.check(CORE), [])

    def test_patch_budget_and_fingerprint_patch_lf_hunks(self) -> None:
        raw = FP_PATCH.read_bytes()
        self.assertNotIn(b"\r", raw, "CRLF in fingerprint-uniform.patch")
        text = raw.decode("utf-8")
        hunks: list[tuple[str, list[str]]] = []
        in_hunk = False
        for line in text.splitlines():
            if line.startswith(("diff --git ", "--- ", "+++ ")):
                in_hunk = False
                continue
            if line.startswith("@@ "):
                hunks.append((line, []))
                in_hunk = True
                continue
            if in_hunk and not line.startswith("\\"):
                hunks[-1][1].append(line)
        self.assertGreaterEqual(len(hunks), 1)
        for hdr, lines in hunks:
            m = HUNK_HEAD_RE.match(hdr)
            self.assertIsNotNone(m, hdr)
            eo = 1 if m.group(2) is None else int(m.group(2))
            en = 1 if m.group(4) is None else int(m.group(4))
            go = sum(1 for ln in lines if ln[:1] in (" ", "-") or ln == "")
            gn = sum(1 for ln in lines if ln[:1] in (" ", "+") or ln == "")
            self.assertEqual((go, gn), (eo, en), hdr)

        report = patch_budget.analyze_patch_tree(PATCHES)
        self.assertTrue(report["check"]["passed"], report["check"]["violations"])
        self.assertLessEqual(report["summary"]["active_patches"], 87)
        self.assertLessEqual(report["summary"]["total_hunks"], 1085)


class ContainerPartitionPurgeTest(unittest.TestCase):
    def test_ephemeral_site_cleaner_purges_containers_and_lazy_attaches(self) -> None:
        h = read(EPHEMERAL_H)
        cc = read(EPHEMERAL_CC)

        # Partition-aware (partition_key, site) ref-counting.
        self.assertIn("struct PartitionSiteKey", h)
        self.assertIn("partition_site_ref_counts_", h)
        self.assertIn("tab_partition_sites_", h)
        self.assertIn("ResolveTabPartitionKey(", cc)
        self.assertIn("ContainerIdForStoragePartitionConfig(", cc)
        self.assertIn("ContainerService::GetForBrowserContext(profile_)", cc)
        self.assertIn("BuildPartitionConfigForContainer(", cc)
        self.assertIn("filter->SetStoragePartitionConfig(*config);", cc)

        # Lazy observer attachment on default config (0 per-tab observers when off).
        self.assertIn("HasActiveEphemeralTargets()", cc)
        self.assertIn("AttachObserversIfNeeded()", cc)
        self.assertIn("DetachObservers()", cc)
        ctor = cc.split("EphemeralSiteCleaner::EphemeralSiteCleaner(", 1)[1].split(
            "EphemeralSiteCleaner::~EphemeralSiteCleaner()", 1
        )[0]
        self.assertNotIn("browser_collection_observation_.Observe(", ctor)
        track = cc.split("void EphemeralSiteCleaner::TrackWebContents(", 1)[1].split(
            "void EphemeralSiteCleaner::UntrackWebContents(", 1
        )[0]
        self.assertIn("!HasActiveEphemeralTargets()", track)

    def test_bounce_purge_scheduler_purges_containers_and_uses_lazy_oneshot(
        self,
    ) -> None:
        h = read(BOUNCE_H)
        cc = read(BOUNCE_CC)

        self.assertIn("base::OneShotTimer poll_timer_;", h)
        self.assertNotIn("base::RepeatingTimer", strip_cpp_comments(h))
        self.assertIn("NotifyBounceRecorded(", h)
        self.assertIn("ScheduleNextPollIfNeeded()", cc)
        self.assertIn("state->PendingBounceCount() == 0", cc)
        self.assertIn("ContainerService::GetForBrowserContext(", cc)
        self.assertIn("BuildPartitionConfigForContainer(", cc)
        self.assertIn("filter->SetStoragePartitionConfig(*config);", cc)

        # PrivacyShieldsThrottle arms the lazy scheduler on bounce record.
        throttle_cc = read(SHIELDS_THROTTLE_CC)
        self.assertIn(
            "BouncePurgeScheduler::NotifyBounceRecorded(context);", throttle_cc
        )

    def test_boring_forget_purges_containers_in_forget_site_and_forget_session(
        self,
    ) -> None:
        cc = read(FORGET_CC)
        self.assertIn("CollectNonDefaultContainerPartitions(", cc)
        self.assertIn("DATA_TYPE_ON_STORAGE_PARTITION", cc)
        self.assertIn("kContainerPartitionDataMask", cc)
        self.assertIn("ContainerService::GetForBrowserContext(profile)", cc)
        self.assertIn("BuildPartitionConfigForContainer(profile, container.id)", cc)

        remove_data = cc.split("void RemoveData() {", 1)[1].split(
            "void OnRemoved()", 1
        )[0]
        self.assertIn("CollectNonDefaultContainerPartitions(profile_)", remove_data)
        self.assertIn("base::BarrierClosure(", remove_data)
        self.assertIn(
            "container_filter->SetStoragePartitionConfig(config);", remove_data
        )
        self.assertIn("->Start(since, kSessionData, nullptr);", remove_data)

        forget_site = cc.split("void ForgetSite(", 1)[1].split(
            "void ShowForgetSessionDialog(", 1
        )[0]
        self.assertIn("CollectNonDefaultContainerPartitions(profile)", forget_site)
        self.assertIn("base::BarrierClosure(", forget_site)
        self.assertIn(
            "container_filter->SetStoragePartitionConfig(config);", forget_site
        )


class PageLoadAndIdlePerfTest(unittest.TestCase):
    def test_phone_scam_tab_helper_gates_scripts_caches_u16_and_skips_hidden(
        self,
    ) -> None:
        h = read(PHONE_H)
        cc = read(PHONE_CC)

        self.assertIn("base::OneShotTimer second_look_timer_;", h)
        self.assertIn("should_scan_dom_for_document_", h)
        self.assertIn("base::NoDestructor<std::u16string>", cc)
        self.assertIn("content::Visibility::HIDDEN", cc)
        self.assertIn("if (!looks_like_scam && !scan_untrusted_dom)", cc)
        # Engaged sites lookup must occur AFTER localhost/safe-TLD/top-10k checks.
        fn = cc.split("bool ShouldScanDomForScams(", 1)[1].split("\n}\n", 1)[0]
        self.assertLess(
            fn.index("IsDomainAndRegistryATopDomain("),
            fn.index("GetLatestEngagedSites()"),
        )

    def test_notification_guard_tab_helper_contracts_and_live_behavior(self) -> None:
        cc = read(NOTIF_CC)
        self.assertIn("kMaxCachedPageTextBytes = 16 * 1024;", cc)
        self.assertIn("kTrapSecondLook = base::Seconds(3);", cc)
        self.assertIn("observed_page_text_.shrink_to_fit();", cc)
        self.assertIn("IsTopTenThousandDomain(", cc)
        self.assertIn("IsLegitimateNotificationOrigin(host)", cc)
        self.assertIn("content::Visibility::HIDDEN", cc)
        self.assertIn("ApplyDestinationRiskReport(", cc)

        # Deduplicated: DidFinishNavigation calls AnalyzeDestinationUrl ONCE per hop.
        did_finish = cc.split(
            "void NotificationGuardTabHelper::DidFinishNavigation(", 1
        )[1].split(
            "bool NotificationGuardTabHelper::ShouldScanPageForNotificationTrap(", 1
        )[0]
        self.assertEqual(did_finish.count("AnalyzeDestinationUrl("), 1)
        self.assertNotIn("InspectDestinationUrl(", did_finish)

        # Live compiled behavioral probe verifying skip on legit/localhost + hidden timer skip.
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("Visual Studio 2022 not installed")
        env, cl_exe = _probe_cache._vcvars_env(vcvars)
        with make_temp_dir("boring-w16b-notif-") as td:
            workdir = Path(td)
            stub_dir = workdir / "stubs"
            test_drm_and_notif_hooks._write_chromium_stubs(
                stub_dir, mock_win_shell=True
            )
            # Extend stub web_contents.h and single_thread_task_runner.h with
            # Visibility + delayed call counter to verify live behavior.
            wc_stub = stub_dir / "content/public/browser/web_contents.h"
            wc_text = wc_stub.read_text(encoding="utf-8")
            wc_text = (
                wc_text.replace(
                    "namespace content {\n",
                    "namespace content {\nenum class Visibility { HIDDEN, OCCLUDED, VISIBLE };\n",
                )
                .replace(
                    "virtual bool IsFullscreen() { return fullscreen_; }",
                    "virtual bool IsFullscreen() { return fullscreen_; }\n"
                    "  virtual Visibility GetVisibility() { return visibility_; }",
                )
                .replace(
                    "bool fullscreen_ = false;",
                    "bool fullscreen_ = false;\n  Visibility visibility_ = Visibility::VISIBLE;",
                )
            )
            wc_stub.write_text(wc_text, encoding="utf-8")

            runner_stub = stub_dir / "base/task/single_thread_task_runner.h"
            runner_stub.write_text(
                textwrap.dedent(
                    """\
                    #pragma once
                    #include <cstdint>
                    #include "base/functional/callback.h"
                    #include "base/location.h"
                    #include "base/time/time.h"
                    namespace base {
                    class SingleThreadTaskRunner {
                     public:
                      static SingleThreadTaskRunner* GetCurrentDefault() {
                        static SingleThreadTaskRunner runner;
                        return &runner;
                      }
                      bool PostDelayedTask(const Location&, OnceClosure, TimeDelta d) {
                        ++delayed_calls_;
                        last_delay_ms_ = d.InMilliseconds();
                        return true;
                      }
                      int delayed_calls_ = 0;
                      int64_t last_delay_ms_ = 0;
                    };
                    }  // namespace base
                    """
                ),
                encoding="utf-8",
            )

            probe_cc = workdir / "notif_perf_probe.cc"
            probe_cc.write_text(NOTIF_PERF_BEHAVIOR_CC, encoding="utf-8")
            exe_path = workdir / "notif_perf_probe.exe"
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
                    str(GUARDS_DIR / "qr_url_guard.cc"),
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
            self.assertEqual(run.stdout.strip(), "NOTIF_PERF_BEHAVIOR_OK")

    def test_a11y_applier_caches_prefs_and_guards_dom_content_loaded(self) -> None:
        h = read(A11Y_H)
        cc = read(A11Y_CC)
        self.assertIn("A11yPrefs cached_prefs_;", h)
        current_fn = cc.split(
            "A11yPrefs A11yProfileObserver::CurrentPrefs() const {", 1
        )[1].split("\n}\n", 1)[0]
        self.assertIn("return cached_prefs_;", current_fn)
        self.assertNotIn("ReadA11yPrefsFromService(", current_fn)

        dcl_fn = cc.split("void A11yApplier::DOMContentLoaded(", 1)[1].split(
            "\n}\n", 1
        )[0]
        self.assertIn("if (injected_on_current_document_)", dcl_fn)

    def test_idle_tab_freezer_skips_frozen_and_discarded_tabs(self) -> None:
        cc = read(IDLE_FREEZER_CC)
        self.assertIn("PageNode::LifecycleState::kFrozen", cc)
        self.assertIn("contents->WasDiscarded()", cc)
        update_all = cc.split("void IdleTabFreezer::UpdateAll() {", 1)[1]
        self.assertIn("PageNode::LifecycleState::kFrozen", update_all)
        self.assertIn("WasDiscarded()", update_all)


class NavigationSessionAdblockPerfTest(unittest.TestCase):
    def test_privacy_shields_caches_validated_lna_allowlist_and_runs_probe(
        self,
    ) -> None:
        h = read(SHIELDS_THROTTLE_H)
        cc = read(SHIELDS_THROTTLE_CC)

        self.assertIn("PrefChangeRegistrar lna_pref_registrar_;", h)
        self.assertIn("ValidatedLnaAllowlist cached_lna_allowlist_", h)
        self.assertIn("EvaluateShieldsNavigationWithValidatedAllowlist(", h)
        # Strictly non-OTR guarded PrefChangeRegistrar.
        ensure_fn = cc.split(
            "void PrivacyShieldsContextState::EnsureLnaAllowlistCache(", 1
        )[1].split("\n}\n", 1)[0]
        self.assertIn("context->IsOffTheRecord()", ensure_fn)
        self.assertIn("lna_pref_registrar_.Init(prefs);", ensure_fn)
        self.assertIn("lna_pref_registrar_.Reset();", cc)

        # Standalone C++20 runtime probe for EvaluateShieldsNavigationWithValidatedAllowlist.
        probe_cc = materialize_probe(
            "w16b_lna_prevalidated", LNA_PREVALIDATED_PROBE_SRC
        )
        exe = _probe_cache.build_probe(
            "w16b_lna_prevalidated",
            [probe_cc, SHIELDS_THROTTLE_CC, SHIELDS_V2_CC],
            include_dirs=[CORE],
            extra_flags=("/DBORING_PRIVACY_SHIELDS_THROTTLE_STANDALONE",),
        )
        run = subprocess.run(
            [exe], capture_output=True, text=True, encoding="utf-8", timeout=60
        )
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("LNA_PREVALIDATED_OK", run.stdout)

    def test_tracking_param_and_lookalike_early_outs(self) -> None:
        tp_cc = read(TRACKING_PARAM_CC)
        maybe = tp_cc.split("void TrackingParamThrottle::MaybeCreateAndAdd(", 1)[
            1
        ].split("\n}\n", 1)[0]
        self.assertLess(maybe.index("if (!IsOn(handle))"), maybe.index("AddThrottle("))

        la_cc = read(LOOKALIKE_CC)
        check_fn = la_cc.split("LookalikeNavigationThrottle::Check() {", 1)[1]
        self.assertLess(
            check_fn.index("ExtractLookalikeCandidate(url)"),
            check_fn.index("GetLatestEngagedSites()"),
        )
        extract_fn = la_cc.split("ExtractLookalikeCandidate(const GURL& url) {", 1)[
            1
        ].split("\n}\n", 1)[0]
        for guard in (
            "url.HostIsIPAddress()",
            "net::HostStringIsLocalhost(host)",
            "net::IsHostnameNonUnique(host)",
            "lookalikes::IsSafeTLD(host)",
            "IsDomainAndRegistryATopDomain(",
        ):
            self.assertIn(guard, extract_fn)

    def test_adblock_caches_profile_lists_and_avoids_spec_copies(self) -> None:
        svc_h = read(ADBLOCK_SERVICE_H)
        svc_cc = read(ADBLOCK_SERVICE_CC)
        thr_cc = read(ADBLOCK_THROTTLE_CC)

        self.assertIn("GetSnapshotForContext(", svc_h)
        self.assertIn("ProfileLists::GetSnapshotForContext(browser_context)", thr_cc)
        self.assertIn("PrefChangeRegistrar pref_registrar;", svc_cc)
        self.assertIn("if (!is_otr && !holder->observing_prefs && prefs)", svc_cc)
        self.assertIn("pref_registrar.Reset();", svc_cc)

        check_fn = svc_cc.split("AdblockService::Decision AdblockService::Check(", 1)[
            1
        ].split("bool AdblockService::ShouldBlock(", 1)[0]
        self.assertIn("const char* spec = url.spec().c_str();", check_fn)
        self.assertIn(
            'const char* source = initiator.is_valid() ? initiator.spec().c_str() : "";',
            check_fn,
        )
        self.assertNotIn("const std::string spec = url.spec();", check_fn)
        self.assertNotIn("const std::string source =", check_fn)

    def test_session_recovery_and_workspace_strip_optimizations_and_tooltip(
        self,
    ) -> None:
        sb_cc = read(SESSION_BRIDGE_CC)
        on_tab = sb_cc.split("void BoringSessionRecoveryBridge::OnTabChangedAt(", 1)[
            1
        ].split("\n}\n", 1)[0]
        self.assertIn("TabChangeType::kAll", on_tab)
        self.assertNotIn("TabChangeType::kLoadingOnly", on_tab)
        self.assertIn("SnapshotsHaveSameContent(sanitized, latest_snapshot_)", sb_cc)

        ws_cc = read(WORKSPACE_STRIP_CC)
        mem_cc = read(BORING / "performance" / "memory_summary.cc")
        self.assertIn("boring::performance::FormatWorkspaceMemoryTooltip(", ws_cc)
        self.assertIn('out += " (Alt+Shift+";', mem_cc)
        self.assertNotIn("Ctrl+Alt+", ws_cc)
        self.assertNotIn("Ctrl+Alt+", mem_cc)
        ws_on_tab = ws_cc.split("void BoringWorkspaceStrip::OnTabChangedAt(", 1)[
            1
        ].split("\n}\n", 1)[0]
        self.assertIn("change_type == TabChangeType::kLoadingOnly", ws_on_tab)


class MediumBugsFixTest(unittest.TestCase):
    def test_fingerprint_patch_fast_path_and_all_five_sites_respect_allowlist(
        self,
    ) -> None:
        text = read(FP_PATCH)

        # Document::IsFingerprintNoiseActive fast path checks empty allowlist BEFORE Url()/TopFrameOrigin().
        doc_fn = text.split("+bool Document::IsFingerprintNoiseActive() const {", 1)[
            1
        ].split("\n \n", 1)[0]
        self.assertLess(
            doc_fn.index("GetFingerprintAllowlist().empty()"),
            doc_fn.index("IsHostFingerprintAllowlisted(Url())"),
        )
        self.assertLess(
            doc_fn.index("GetFingerprintAllowlist().empty()"),
            doc_fn.index("TopFrameOrigin()"),
        )

        # Every one of the 5 previously unallowlisted Blink files now calls IsFingerprintNoiseActive().
        for rel in (
            "third_party/blink/renderer/core/frame/navigator_concurrent_hardware.cc",
            "third_party/blink/renderer/core/events/navigator_events.cc",
            "third_party/blink/renderer/core/frame/navigator_cpu_performance.cc",
            "third_party/blink/renderer/modules/webgl/webgl_rendering_context_base.cc",
            "third_party/blink/renderer/modules/webgpu/gpu_adapter.cc",
        ):
            part = text.split(f"+++ b/{rel}\n", 1)[1]
            part = re.split(r"^(?:diff --git |--- a/)", part, maxsplit=1, flags=re.M)[0]
            self.assertIn("IsFingerprintNoiseActive()", part, rel)

    def test_media_button_preserves_tab_dragged_to_other_window(self) -> None:
        cc = read(MEDIA_BUTTON_CC)
        removed = cc.split("case TabStripModelChange::kRemoved:", 1)[1].split(
            "case TabStripModelChange::kReplaced:", 1
        )[0]
        self.assertIn("TabRemovedReason::kInsertedIntoOtherTabStrip", removed)

    def test_scriptlet_updater_rechecks_enabled_and_skips_24h_lockout_on_network_error(
        self,
    ) -> None:
        cc = read(SCRIPTLET_UPDATER_CC)
        maybe = cc.split("void ScriptletUpdater::MaybeCheck(", 1)[1].split(
            "void ScriptletUpdater::StartScheduledCheck(", 1
        )[0]
        self.assertIn("if (!IsEnabled(prefs))", maybe)
        self.assertIn("weak_factory_.InvalidateWeakPtrs();", maybe)
        self.assertIn("check_scheduled_ = false;", maybe)
        self.assertIn("&ScriptletUpdater::StartScheduledCheck", maybe)
        # Never capture raw per-profile PrefService* across the 20s startup
        # delay on a process-wide NoDestructor singleton (multi-profile UAF).
        self.assertNotIn("base::Unretained(prefs)", maybe)

        scheduled = cc.split("void ScriptletUpdater::StartScheduledCheck(", 1)[1].split(
            "void ScriptletUpdater::StartCheck(", 1
        )[0]
        self.assertIn("IsEnabled(/*prefs=*/nullptr)", scheduled)

        finish = cc.split("void ScriptletUpdater::Finish() {", 1)[1]
        self.assertIn("is_transient_network_error", finish)
        self.assertIn("&& !is_transient_network_error", finish)
        self.assertIn("kNetworkRetryBackoff", finish)


if __name__ == "__main__":
    unittest.main()
