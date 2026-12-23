#!/usr/bin/env python3
"""Deterministic offline tests for warm-startup optimizations.

Two halves:
  1. Compiled C++20 probe (startup_perf_probe.cc linked against
     components/boring/adblock/startup_cache.cc via _probe_cache.build_probe)
     verifying:
       - Adblock engine cache v2 stat fast-path hit, content-hash fallback,
         and invalidation on size, mtime, path, trust, list version/content,
         crate version, format version, legacy v1 headers, and corruption.
       - Pre-parsed flat binary scam host index (scamlist.dat) parsing parity
         with Rust boring_scamlist_new, CERT Polska subdomain/parent/PSL rules,
         serialization round-trip, stat fast-path, SHA-1 fallback, invalidation,
         and corruption/unsorted-payload rejection.
       - Multi-threaded LoadCoalescer zero-lost-wakeup stress test and
         concurrent ScamHostIndex reader/swap thread-safety stress test.
  2. Source-level architecture & invariant checks pinning every startup
     optimization across adblock, scam, lists, and performance without needing
     a browser launch or Chromium build.

Usage: python -m pytest boring-core/tools/tests/test_startup_perf.py
"""

from __future__ import annotations

import re
import subprocess
import sys
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
BORING = CORE / "components" / "boring"

for _p in (str(TOOLS), str(TESTS)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _probe_cache  # noqa: E402


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


class StartupCacheProbeTests(unittest.TestCase):
    """Exercise startup_cache.cc directly via a compiled C++20 probe."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.exe = _probe_cache.build_probe(
            "startup_perf_probe",
            [
                TESTS / "startup_perf_probe.cc",
                BORING / "adblock" / "startup_cache.cc",
            ],
            include_dirs=[CORE],
        )

    def run_mode(self, mode: str) -> None:
        done = subprocess.run(
            [self.exe, mode],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(
            done.returncode,
            0,
            f"probe mode {mode!r} failed:\nstdout:\n{done.stdout}\nstderr:\n{done.stderr}",
        )
        self.assertIn(f"OK {mode}", done.stdout)

    def test_adblock_v2_cache_fast_path_and_invalidation(self) -> None:
        self.run_mode("engine_cache")

    def test_scam_index_parsing_and_cert_polska_rules(self) -> None:
        self.run_mode("scam_rules")

    def test_scam_binary_cache_roundtrip_and_corruption_rejection(self) -> None:
        self.run_mode("scam_cache")

    def test_load_coalescer_zero_lost_wakeups_under_contention(self) -> None:
        self.run_mode("coalescer")

    def test_concurrent_scam_snapshot_swap_thread_safety(self) -> None:
        self.run_mode("concurrent_swap")


class AdblockWarmStartupInvariants(unittest.TestCase):
    """Verify AdblockService, FFI, and per-context caches stay fast and safe."""

    def setUp(self) -> None:
        self.service_h = read(BORING / "adblock" / "adblock_service.h")
        self.service_cc = read(BORING / "adblock" / "adblock_service.cc")
        self.ffi_cc = read(BORING / "adblock" / "adblock_ffi.cc")
        self.off_sites_cc = read(BORING / "adblock" / "blocking_off_sites.cc")
        self.custom_cc = read(BORING / "adblock" / "custom_rules.cc")
        self.cname_cc = read(BORING / "adblock" / "cname_uncloaker.cc")
        self.adblock_gn = read(BORING / "adblock" / "BUILD.gn")

    def test_startup_cache_sources_registered_in_build_gn(self) -> None:
        self.assertIn('"startup_cache.cc"', self.adblock_gn)
        self.assertIn('"startup_cache.h"', self.adblock_gn)

    def test_adblock_build_checks_stat_cache_before_reading_list_texts(self) -> None:
        body = self.service_cc.split("AdblockService::Build(", 1)[1].split(
            "\nvoid AdblockService::LoadMain()", 1
        )[0]
        stat_check = body.index("parsed.stat_line == stat_header")
        text_read = body.index("base::ReadFileToString(spec.path, &text)")
        self.assertLess(stat_check, text_read)
        # Memory mapping must be scoped before SaveCachedEngine replaces the
        # cache file on Windows.
        self.assertIn("base::MemoryMappedFile mapped;", body)
        self.assertLess(body.index("base::MemoryMappedFile mapped;"), text_read)
        self.assertLess(
            body.index("parsed.content_line == content_header"),
            body.index("SaveCachedEngine("),
        )

    def test_adblock_lookup_checks_engines_before_blocking_on_dll_load(self) -> None:
        check_body = self.service_cc.split("AdblockService::Check(", 1)[1].split(
            "\n}\n", 1
        )[0]
        # Single-engine fast path checks main_engine before touching GetBoringLibrary().
        first_lib = check_body.index("const BoringLibrary* lib = GetBoringLibrary();")
        self.assertLess(check_body.index("if (!main_engine)"), first_lib)
        # Multi-engine fallback checks EnginesFor(lists) before GetBoringLibrary().
        multi_part = check_body[first_lib + 1 :]
        self.assertLess(
            multi_part.index("EnginesFor(lists)"),
            multi_part.index("const BoringLibrary* lib = GetBoringLibrary();"),
        )
        for fn in (
            "AdblockService::GetCosmeticResources(",
            "AdblockService::GetHiddenClassIdSelectors(",
        ):
            with self.subTest(fn=fn):
                body = self.service_cc.split(fn, 1)[1].split("\n}\n", 1)[0]
                self.assertLess(
                    body.index("EnginesFor(lists)"),
                    body.index("const BoringLibrary* lib = GetBoringLibrary();"),
                )

    def test_adblock_background_loads_are_coalesced(self) -> None:
        self.assertIn("LoadCoalescer load_coalescer_;", self.service_h)
        post = self.service_cc.split("void AdblockService::PostLoad() {", 1)[1].split(
            "\n}\n", 1
        )[0]
        self.assertIn("if (!load_coalescer_.RequestLoad())", post)
        load = self.service_cc.split(
            "void AdblockService::LoadOnBackgroundThread() {", 1
        )[1].split("\n}\n", 1)[0]
        self.assertLess(
            load.index("load_coalescer_.BeginRun();"),
            load.index("LoadMain();"),
        )

    def test_empty_custom_rules_skip_background_task(self) -> None:
        note = self.service_cc.split("bool ProfileLists::NoteCustomRules(", 1)[1].split(
            "\n}\n", 1
        )[0]
        self.assertIn("if (!custom_noted_ && text.empty())", note)
        build = self.service_cc.split("void AdblockService::BuildCustomRules(", 1)[
            1
        ].split("\n}\n", 1)[0]
        self.assertIn("lists->SetCustomEngine(key, nullptr);", build)

    def test_profile_lists_and_blocking_off_sites_cache_unchanged_prefs(self) -> None:
        # Wave 16B upgraded ProfileListsHolder from polling comparisons to a
        # PrefChangeRegistrar-backed ui_snapshot + prefs_dirty cache.
        self.assertIn("PrefChangeRegistrar pref_registrar;", self.service_cc)
        self.assertIn("EnabledLists ui_snapshot;", self.service_cc)
        self.assertIn("bool prefs_dirty = true;", self.service_cc)
        self.assertIn("last_sites", self.off_sites_cc)
        self.assertIn(
            "if (list.empty() || !prefs->GetBoolean(prefs::kListUpdates))",
            self.custom_cc,
        )

    def test_cname_uncloaker_skips_localhost_ui_roundtrip(self) -> None:
        self.assertIn("net::IsLocalhost(url)", self.cname_cc)

    def test_ffi_checks_signer_name_before_wintrust_while_keeping_full_trust(
        self,
    ) -> None:
        expected_fn = self.ffi_cc.split("std::wstring ExpectedSigner() {", 1)[1].split(
            "\n}\n", 1
        )[0]
        self.assertLess(
            expected_fn.index("SignerName(self)"),
            expected_fn.index("HasTrustedSignature(self)"),
        )
        engine_fn = self.ffi_cc.split("bool EngineMayBeLoaded(", 1)[1].split(
            "\n}\n", 1
        )[0]
        self.assertLess(
            engine_fn.index("SameSigner(expected, SignerName(engine))"),
            engine_fn.index("HasTrustedSignature(engine)"),
        )
        # Signed builds MUST still verify the Authenticode chain via WinVerifyTrust.
        self.assertIn("return HasTrustedSignature(engine);", engine_fn)


class ScamServiceWarmStartupInvariants(unittest.TestCase):
    """Verify ScamService uses a sequenced, cached binary host index."""

    def setUp(self) -> None:
        self.h = read(BORING / "scam" / "scam_service.h")
        self.cc = read(BORING / "scam" / "scam_service.cc")

    def test_scam_service_uses_sequenced_runner_and_coalescer(self) -> None:
        self.assertIn("scoped_refptr<base::SequencedTaskRunner> load_runner_", self.h)
        self.assertIn("LoadCoalescer load_coalescer_;", self.h)
        self.assertIn("CreateSequencedTaskRunner(", self.cc)
        self.assertIn("load_coalescer_.BeginRun();", self.cc)

    def test_scam_service_uses_binary_cache_without_dll_contention(self) -> None:
        self.assertNotIn("adblock_ffi.h", self.cc)
        self.assertNotIn("GetBoringLibrary()", self.cc)
        body = self.cc.split("void ScamService::LoadOnBackgroundThread() {", 1)[
            1
        ].split("\n}\n", 1)[0]
        self.assertLess(
            body.index("cache_header.stat_fingerprint == stat_fingerprint"),
            body.index("base::ReadFileToString(path, &text)"),
        )
        self.assertIn("DeserializeScamHostIndex(", body)
        self.assertIn("SaveScamCache(", body)
        self.assertIn("INCLUDE_PRIVATE_REGISTRIES", self.cc)


class ListUpdaterAndPerformanceDeferralInvariants(unittest.TestCase):
    """Verify ListUpdater and IdleTabFreezer defer non-urgent startup work."""

    def setUp(self) -> None:
        self.updater_h = read(BORING / "lists" / "list_updater.h")
        self.updater_cc = read(BORING / "lists" / "list_updater.cc")
        self.freezer_h = read(BORING / "performance" / "idle_tab_freezer.h")
        self.freezer_cc = read(BORING / "performance" / "idle_tab_freezer.cc")

    def test_list_updater_defers_startup_check_and_respects_test_switch(self) -> None:
        self.assertIn("kStartupCheckDelay", self.updater_cc)
        self.assertIn("kInMemoryRecheckInterval", self.updater_cc)
        self.assertIn("bool check_scheduled_ = false;", self.updater_h)
        body = self.updater_cc.split("void ListUpdater::MaybeCheck(", 1)[1].split(
            "\n}\n", 1
        )[0]
        self.assertIn("HasSwitch(kCheckNowSwitch)", body)
        self.assertIn("PostDelayedTask(", body)
        self.assertIn("kStartupCheckDelay", body)
        self.assertIn("kInMemoryRecheckInterval", body)
        # Built-in key verification is cached once instead of hashing per tab.
        self.assertIn("bool HasBuiltInKey()", self.updater_cc)
        self.assertIn("static const bool has_key =", self.updater_cc)

    def test_idle_tab_freezer_defers_until_after_startup(self) -> None:
        passed = self.freezer_cc.split("void IdleTabFreezer::OnPassedToGraph(", 1)[
            1
        ].split("\n}\n", 1)[0]
        self.assertIn("base::TaskPriority::BEST_EFFORT", passed)
        self.assertIn("IdleTabFreezer::StartAfterStartup", passed)
        # Must NOT synchronously observe pages or trigger DownloadManager during
        # OnPassedToGraph at startup.
        self.assertNotIn("AddPageNodeObserver", passed)
        self.assertNotIn("recheck_timer_.Start", passed)

        taken = self.freezer_cc.split("void IdleTabFreezer::OnTakenFromGraph(", 1)[
            1
        ].split("\n}\n", 1)[0]
        self.assertIn("weak_factory_.InvalidateWeakPtrs();", taken)
        self.assertIn("if (started_)", taken)
        self.assertIn("UpdateRecheckTimer(", self.freezer_cc)

    def test_no_em_dashes_in_owned_startup_sources(self) -> None:
        paths = [
            BORING / "adblock" / "startup_cache.h",
            BORING / "adblock" / "startup_cache.cc",
            BORING / "adblock" / "adblock_service.h",
            BORING / "adblock" / "adblock_service.cc",
            BORING / "adblock" / "adblock_ffi.cc",
            BORING / "adblock" / "blocking_off_sites.cc",
            BORING / "adblock" / "custom_rules.cc",
            BORING / "adblock" / "cname_uncloaker.cc",
            BORING / "scam" / "scam_service.h",
            BORING / "scam" / "scam_service.cc",
            BORING / "lists" / "list_updater.h",
            BORING / "lists" / "list_updater.cc",
            BORING / "performance" / "idle_tab_freezer.h",
            BORING / "performance" / "idle_tab_freezer.cc",
        ]
        for path in paths:
            with self.subTest(path=path.name):
                self.assertNotIn("\u2014", read(path))
                self.assertIsNone(re.search(r"\\u2014|&mdash;", read(path)))


if __name__ == "__main__":
    unittest.main()
