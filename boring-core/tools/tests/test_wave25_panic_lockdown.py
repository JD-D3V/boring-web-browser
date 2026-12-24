#!/usr/bin/env python3
r"""Wave 25B tests: Emergency 1-Click Panic/Lockdown & Family Safety Audit Export.

Compiles and executes real production C++20 sources directly:
  - components/boring/command_palette/panic_lockdown.{h,cc}
  - components/boring/command_palette/command_palette_model.{h,cc}

Verifies:
  - Ordered deterministic Panic / Lockdown planner (1. drop fullscreen,
    2. mute audible tabs, 3. clear system clipboard, 4. guarded optional
    unlocked pref hardening, 5. safe session forget).
  - Strict OTR & GPO lock enforcement (NEVER mutates persistent prefs in OTR;
    NEVER overrides GPO-locked prefs or GPO-disabled forget-session).
  - Strictly zero-PII Family Safety Audit Markdown & JSON formatters (zero
    URLs, history, cookies, tokens, credentials, or file paths; canonical
    closed-allowlist aggregate safety event counts; OTR omits safety log
    counts; plain-language family checklist recommendations).
  - Command Palette searchable actions (`> panic`, `> lockdown`,
    `> safety audit`, `> family audit`) while preserving the exact 22-action
    `BuiltinActionCatalog()` invariant for Wave 20/22/23 suites.
  - Native Chromium 159 Views wiring in `boring_command_palette_popup.{h,cc}`:
    `ForSecurityDropFullscreen`, `SetAudioMuted(true)`,
    `ui::Clipboard::GetForCurrentThread()->Clear(ui::ClipboardBuffer::kCopyPaste)`,
    `IDC_BORING_FORGET_SESSION`, `ui::ScopedClipboardWriter` +
    `ui::DataTransferEndpoint` + `scw.MarkAsOffTheRecord()` when `is_otr`,
    `PrefService::IsManagedPreference`, and off-UI-thread `SafetyLogStore` read.
  - `fuzz_panic_lockdown.cc` standalone (`/W3 /WX`, >= 600 iters) AND libFuzzer
    (`/Zs /W4 /WX -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION`).
  - `gn format --dry-run` on `components/boring/command_palette/BUILD.gn`.
  - Read-only Chromium 159 `clang-cl /Zs /WX` on `panic_lockdown.cc`,
    `command_palette_model.cc`, and `boring_command_palette_popup.cc`.
  - Hygiene: zero em dashes, zero forbidden word, zero BOMs, zero zero-byte
    files, zero `std::regex`, zero network calls, zero new Chromium patches.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave25_panic_lockdown.py
"""

from __future__ import annotations

import hashlib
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
PALETTE_DIR = CORE / "components" / "boring" / "command_palette"
VIEWS_BORING = CORE / "chromium_src" / "chrome" / "browser" / "ui" / "views" / "boring"
FUZZ_DIR = TOOLS / "fuzz"

PANIC_H = PALETTE_DIR / "panic_lockdown.h"
PANIC_CC = PALETTE_DIR / "panic_lockdown.cc"
MODEL_H = PALETTE_DIR / "command_palette_model.h"
MODEL_CC = PALETTE_DIR / "command_palette_model.cc"
PALETTE_GN = PALETTE_DIR / "BUILD.gn"

POPUP_H = VIEWS_BORING / "boring_command_palette_popup.h"
POPUP_CC = VIEWS_BORING / "boring_command_palette_popup.cc"

FUZZ_CC = FUZZ_DIR / "fuzz_panic_lockdown.cc"
THIS_TEST = Path(__file__).resolve()

OWNED_FILES = (
    PANIC_H,
    PANIC_CC,
    MODEL_H,
    MODEL_CC,
    PALETTE_GN,
    POPUP_H,
    POPUP_CC,
    FUZZ_CC,
    THIS_TEST,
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
    Path(r"E:\ung-159-58\build\src\out\Default\gn.exe"),
    CHROMIUM_159_SRC / "buildtools" / "win" / "gn.exe",
)

for p in (str(TESTS), str(TOOLS)):
    if p not in sys.path:
        sys.path.insert(0, p)

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import check_connections  # noqa: E402
import patch_budget  # noqa: E402


def temp_root() -> str | None:
    return r"E:\tmp" if os.path.isdir(r"E:\tmp") else None


def find_clang_cl() -> Path | None:
    if CHROMIUM_159_CLANG_CL.is_file():
        return CHROMIUM_159_CLANG_CL
    found = shutil.which("clang-cl")
    return Path(found) if found else None


def find_gn() -> Path | None:
    for cand in CHROMIUM_159_GN_CANDIDATES:
        if cand.is_file():
            return cand
    found = shutil.which("gn")
    return Path(found) if found else None


def find_chromium_159_gen_dir() -> Path | None:
    primary = CHROMIUM_159_OUT / "gen"
    if (primary / "chrome" / "app" / "vector_icons" / "vector_icons.h").is_file():
        return None
    if (
        CHROMIUM_159_FALLBACK_GEN / "chrome" / "app" / "vector_icons" / "vector_icons.h"
    ).is_file():
        return CHROMIUM_159_FALLBACK_GEN
    return None


def materialize_probe(name: str, source: str) -> Path:
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()[:16]
    probe_dir = _probe_cache.cache_dir() / "probe_src"
    probe_dir.mkdir(parents=True, exist_ok=True)
    probe_path = probe_dir / f"{name}_{digest}.cc"
    if not probe_path.is_file():
        tmp_path = probe_dir / f"{name}_{digest}_{os.getpid()}.tmp"
        tmp_path.write_text(source, encoding="utf-8", newline="\n")
        try:
            tmp_path.replace(probe_path)
        except OSError:
            tmp_path.unlink(missing_ok=True)
            if not probe_path.is_file():
                raise
    return probe_path


WAVE25B_PROBE_SRC = r"""
#include <cstdint>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/command_palette/command_palette_model.h"
#include "components/boring/command_palette/panic_lockdown.h"

namespace cp = boring::command_palette;

namespace {

int g_failures = 0;

void Check(bool cond, const char* expr, int line) {
  if (!cond) {
    std::cerr << "FAIL line " << line << ": " << expr << "\n";
    ++g_failures;
  }
}

#define CHECK(expr) Check((expr), #expr, __LINE__)

void TestPanicLockdownPlanner() {
  // 1. Active scam emergency in regular profile: fullscreen + screaming tab +
  //    clipboard payload + open tabs -> ordered 4 emergency steps execute.
  {
    cp::PanicLockdownPosture posture;
    posture.is_otr = false;
    posture.open_tab_count = 4;
    posture.audible_tab_count = 2;
    posture.fullscreen_active = true;
    posture.gpo_locked_flags = cp::kGpoLockNone;
    posture.harden_unlocked_prefs = false;

    const cp::PanicLockdownPlan plan = cp::PlanPanicLockdown(posture);
    std::string err;
    CHECK(plan.CheckInvariants(&err));
    CHECK(plan.drop_fullscreen);
    CHECK(plan.mute_audio_tabs);
    CHECK(plan.clear_clipboard);
    CHECK(!plan.mutate_persistent_prefs);
    CHECK(plan.trigger_forget_session);
    CHECK(plan.ExecutableStepCount() == 4u);
    CHECK(plan.steps[0].kind == cp::PanicStepKind::kDropFullscreen);
    CHECK(plan.steps[1].kind == cp::PanicStepKind::kMuteAllAudioTabs);
    CHECK(plan.steps[2].kind == cp::PanicStepKind::kClearSystemClipboard);
    CHECK(plan.steps[3].kind == cp::PanicStepKind::kHardenUnlockedSafetyPrefs);
    CHECK(plan.steps[4].kind == cp::PanicStepKind::kTriggerForgetSession);
    CHECK(plan == cp::PlanPanicLockdown(posture));
  }

  // 2. OTR mode with harden_unlocked_prefs=true: NEVER mutates persistent prefs,
  //    still drops fullscreen, mutes screaming tabs, clears clipboard, and
  //    triggers forget session.
  {
    cp::PanicLockdownPosture posture;
    posture.is_otr = true;
    posture.open_tab_count = 3;
    posture.audible_tab_count = 1;
    posture.fullscreen_active = true;
    posture.harden_unlocked_prefs = true;

    const cp::PanicLockdownPlan plan = cp::PlanPanicLockdown(posture);
    std::string err;
    CHECK(plan.CheckInvariants(&err));
    CHECK(plan.is_otr);
    CHECK(plan.drop_fullscreen);
    CHECK(plan.mute_audio_tabs);
    CHECK(plan.clear_clipboard);
    CHECK(!plan.mutate_persistent_prefs);
    CHECK(plan.writable_safety_pref_mask == cp::kGpoLockNone);
    CHECK(plan.steps[3].disposition ==
          cp::PanicStepDisposition::kSkippedOffTheRecord);
    CHECK(plan.trigger_forget_session);
  }

  // 3. Partial GPO lock: writable mask excludes locked bits; forget session
  //    respects kGpoLockForgetSessionDisabled.
  {
    cp::PanicLockdownPosture posture;
    posture.is_otr = false;
    posture.open_tab_count = 2;
    posture.audible_tab_count = 0;
    posture.fullscreen_active = false;
    posture.harden_unlocked_prefs = true;
    posture.gpo_locked_flags = cp::kGpoLockStopTakeovers |
                               cp::kGpoLockNoScamBypass |
                               cp::kGpoLockForgetSessionDisabled;

    const cp::PanicLockdownPlan plan = cp::PlanPanicLockdown(posture);
    std::string err;
    CHECK(plan.CheckInvariants(&err));
    CHECK(plan.drop_fullscreen);
    CHECK(!plan.mute_audio_tabs);
    CHECK(plan.steps[1].disposition ==
          cp::PanicStepDisposition::kSkippedNotNeeded);
    CHECK(plan.clear_clipboard);
    CHECK(plan.mutate_persistent_prefs);
    CHECK((plan.writable_safety_pref_mask & cp::kGpoLockStopTakeovers) == 0u);
    CHECK((plan.writable_safety_pref_mask & cp::kGpoLockNoScamBypass) == 0u);
    CHECK((plan.writable_safety_pref_mask & cp::kGpoLockWarnScamTricks) != 0u);
    CHECK((plan.skipped_gpo_pref_mask & cp::kGpoLockStopTakeovers) != 0u);
    CHECK(!plan.trigger_forget_session);
    CHECK(plan.steps[4].disposition ==
          cp::PanicStepDisposition::kSkippedGpoLocked);
  }

  // 4. All core safety prefs GPO-locked -> step 4 skipped as GPO-locked.
  {
    cp::PanicLockdownPosture posture;
    posture.open_tab_count = 0;
    posture.audible_tab_count = 0;
    posture.fullscreen_active = false;
    posture.harden_unlocked_prefs = true;
    posture.gpo_locked_flags = cp::kCoreSafetyPrefLockMask;

    const cp::PanicLockdownPlan plan = cp::PlanPanicLockdown(posture);
    std::string err;
    CHECK(plan.CheckInvariants(&err));
    CHECK(!plan.drop_fullscreen);
    CHECK(!plan.mute_audio_tabs);
    CHECK(plan.clear_clipboard);
    CHECK(!plan.mutate_persistent_prefs);
    CHECK(plan.steps[3].disposition ==
          cp::PanicStepDisposition::kSkippedGpoLocked);
    CHECK(!plan.trigger_forget_session);
    CHECK(plan.ExecutableStepCount() == 1u);
  }
}

void TestFamilySafetyAuditZeroPiiAndFormatting() {
  // 1. Regular profile with hostile injected PII inside category_key fields.
  cp::FamilySafetyAuditInput input;
  input.is_otr = false;
  input.generated_at_utc_sec = 1766540000LL;
  input.stop_takeovers = {.enabled = true, .gpo_locked = false};
  input.warn_scam_tricks = {.enabled = true, .gpo_locked = true};
  input.no_scam_bypass = {.enabled = false, .gpo_locked = false};
  input.https_only_mode = {.enabled = false, .gpo_locked = true};
  input.hide_sponsored_results = {.enabled = true, .gpo_locked = false};
  input.skip_redirects = {.enabled = true, .gpo_locked = false};
  input.strip_tracking_params = {.enabled = true, .gpo_locked = false};
  input.fingerprint_noise = {.enabled = true, .gpo_locked = false};
  input.block_cookie_banners = {.enabled = true, .gpo_locked = false};
  input.list_updates = {.enabled = true, .gpo_locked = false};
  input.aggressive_blocking = true;
  input.blocking_level_gpo_locked = true;
  input.family_safe_mode_active = false;
  input.safety_log_available = true;
  input.safety_event_counts = {
      {"phone_scam", 3},
      {"clipboard_guard", 2},
      {"https://alice:hunter2@bank.example.invalid/pay?token=abc", 4},
      {"C:\\Users\\Alice\\Desktop\\taxes.pdf", 1},
      {"<script>alert(1)</script>", 2},
  };

  const std::string md = cp::FormatFamilySafetyAuditMarkdown(input);
  const std::string js = cp::FormatFamilySafetyAuditJson(input);

  CHECK(!md.empty());
  CHECK(!js.empty());
  CHECK(!cp::ContainsDisallowedAuditPii(md));
  CHECK(!cp::ContainsDisallowedAuditPii(js));

  // Verify Markdown content & zero-PII stripping.
  CHECK(md.find("# Boring Browser Family Safety Audit") != std::string::npos);
  CHECK(md.find("Zero URLs, zero browsing history") != std::string::npos);
  CHECK(md.find("Core protections active: 8 / 10") != std::string::npos);
  CHECK(md.find("Policy-locked controls (GPO): 3") != std::string::npos);
  CHECK(md.find("Total recorded safety interventions: 12") != std::string::npos);
  CHECK(md.find("Tech-support phone scam guards: 3") != std::string::npos);
  CHECK(md.find("Clipboard shell-command blocks: 2") != std::string::npos);
  CHECK(md.find("Other safety protections: 7") != std::string::npos);
  CHECK(md.find("Family Safe Mode") != std::string::npos);
  CHECK(md.find("Panic / Lockdown Mode") != std::string::npos);
  CHECK(md.find("2025-12-24T01:33:20Z") != std::string::npos);

  for (std::string_view leak : {"alice", "hunter2", "bank.example.invalid",
                                "token=abc", "taxes.pdf", "<script",
                                "C:\\Users"}) {
    CHECK(md.find(leak) == std::string::npos);
    CHECK(js.find(leak) == std::string::npos);
  }

  // Verify JSON fields.
  CHECK(js.find("\"schema_version\":1") != std::string::npos);
  CHECK(js.find("\"zero_pii\":true") != std::string::npos);
  CHECK(js.find("\"protections_enabled\":8") != std::string::npos);
  CHECK(js.find("\"gpo_locked_count\":3") != std::string::npos);
  CHECK(js.find("\"total_safety_events\":12") != std::string::npos);
  CHECK(js.find("\"phone_scam\":3") != std::string::npos);
  CHECK(js.find("\"other\":7") != std::string::npos);

  // 2. OTR mode strictly omits safety log counts even when supplied.
  cp::FamilySafetyAuditInput otr_in = input;
  otr_in.is_otr = true;
  const std::string otr_md = cp::FormatFamilySafetyAuditMarkdown(otr_in);
  const std::string otr_js = cp::FormatFamilySafetyAuditJson(otr_in);
  CHECK(!cp::ContainsDisallowedAuditPii(otr_md));
  CHECK(!cp::ContainsDisallowedAuditPii(otr_js));
  CHECK(otr_md.find("Omitted in private window") != std::string::npos);
  CHECK(otr_js.find("\"is_otr\":true") != std::string::npos);
  CHECK(otr_js.find("\"safety_log_available\":false") != std::string::npos);
  CHECK(otr_js.find("\"total_safety_events\":0") != std::string::npos);

  // 3. Fully hardened profile produces calm confirmation checklist item.
  cp::FamilySafetyAuditInput full_in;
  full_in.stop_takeovers.enabled = true;
  full_in.warn_scam_tricks.enabled = true;
  full_in.no_scam_bypass.enabled = true;
  full_in.https_only_mode.enabled = true;
  full_in.hide_sponsored_results.enabled = true;
  full_in.skip_redirects.enabled = true;
  full_in.strip_tracking_params.enabled = true;
  full_in.fingerprint_noise.enabled = true;
  full_in.block_cookie_banners.enabled = true;
  full_in.list_updates.enabled = true;
  full_in.family_safe_mode_active = true;
  const std::string full_md = cp::FormatFamilySafetyAuditMarkdown(full_in);
  CHECK(full_md.find("- [x] All core family safety protections are active.") !=
        std::string::npos);
}

void TestCommandPaletteSafetyActionsAndCatalogPreservation() {
  // Preserve exact Wave 20/22/23 22-action BuiltinActionCatalog invariant.
  CHECK(cp::BuiltinActionCatalog().size() == 22u);

  cp::CommandPaletteModel model;
  model.AddBuiltInActions();
  CHECK(model.AddSafetyActions() == 2u);
  CHECK(model.size() == 24u);

  const cp::SearchResponse r_panic = model.Search("> panic");
  CHECK(!r_panic.results.empty());
  CHECK(r_panic.results[0].item.kind == cp::ItemKind::kPanicLockdown);
  CHECK(r_panic.results[0].item.title == "Panic / Lockdown Mode");

  const cp::SearchResponse r_lockdown = model.Search("> lockdown");
  CHECK(!r_lockdown.results.empty());
  CHECK(r_lockdown.results[0].item.kind == cp::ItemKind::kPanicLockdown);

  const cp::SearchResponse r_safety = model.Search("> safety audit");
  CHECK(!r_safety.results.empty());
  CHECK(r_safety.results[0].item.kind == cp::ItemKind::kFamilySafetyAudit);
  CHECK(r_safety.results[0].item.title == "Copy Family Safety Audit");

  const cp::SearchResponse r_family = model.Search("> family audit");
  CHECK(!r_family.results.empty());
  CHECK(r_family.results[0].item.kind == cp::ItemKind::kFamilySafetyAudit);

  // Scoped '@', '#', '*' searches must not leak safety actions.
  for (const char* scoped : {"@", "#", "*"}) {
    const cp::SearchResponse sc = model.Search(scoped, {.max_results = 64});
    for (const cp::SearchResult& r : sc.results) {
      CHECK(r.item.kind != cp::ItemKind::kPanicLockdown);
      CHECK(r.item.kind != cp::ItemKind::kFamilySafetyAudit);
    }
  }

  std::string inv_err;
  CHECK(model.CheckInvariants(&inv_err));
}

}  // namespace

int main() {
  TestPanicLockdownPlanner();
  TestFamilySafetyAuditZeroPiiAndFormatting();
  TestCommandPaletteSafetyActionsAndCatalogPreservation();

  if (g_failures == 0) {
    cp::FamilySafetyAuditInput sample;
    sample.stop_takeovers.enabled = true;
    sample.warn_scam_tricks.enabled = true;
    sample.generated_at_utc_sec = 1766540000LL;
    sample.safety_event_counts = {{"scam_page", 1}, {"clipboard_guard", 2}};
    std::cout << cp::FormatFamilySafetyAuditJson(sample);
    return 0;
  }
  return 1;
}
"""


class Wave25BPanicLockdownCppProbeTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        probe_cc = materialize_probe("wave25b_panic_lockdown_probe", WAVE25B_PROBE_SRC)
        cls.exe = _probe_cache.build_probe(
            "wave25b_panic_lockdown_probe",
            [probe_cc, PANIC_CC, MODEL_CC],
            include_dirs=[CORE],
        )

    def test_compiled_cpp20_panic_lockdown_and_audit_runtime(self) -> None:
        assert self.exe is not None
        done = subprocess.run(
            [self.exe],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
        )
        self.assertEqual(
            done.returncode,
            0,
            f"probe failed:\nSTDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
        )
        payload = json.loads(done.stdout.strip())
        self.assertEqual(payload["schema_version"], 1)
        self.assertTrue(payload["zero_pii"])
        self.assertFalse(payload["is_otr"])
        self.assertEqual(payload["total_safety_events"], 3)
        self.assertEqual(
            payload["safety_event_counts"],
            {"scam_page": 1, "clipboard_guard": 2},
        )


class Wave25BContractsHygieneAndGnTest(unittest.TestCase):
    def test_pure_cpp20_boundaries_zero_regex_and_hygiene(self) -> None:
        em_dash_re = re.compile(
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
        forbidden_word_re = re.compile(r"\b" + "sen" + "ior\b", re.IGNORECASE)
        url_re = re.compile(r"['\"]https?://[A-Za-z0-9.-]+")

        for path in OWNED_FILES:
            with self.subTest(file=path.name):
                self.assertTrue(path.is_file(), f"Missing file: {path}")
                raw = path.read_bytes()
                self.assertGreater(len(raw), 0, f"Zero-byte file: {path}")
                self.assertFalse(
                    raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM in {path}"
                )
                text = raw.decode("utf-8")
                if path != THIS_TEST:
                    self.assertIsNone(em_dash_re.search(text), f"Em dash in {path}")
                self.assertIsNone(
                    forbidden_word_re.search(text), f"Forbidden word in {path}"
                )

        # Pure C++20 modules must have zero Chromium headers, zero std::regex,
        # and zero hardcoded remote URLs.
        for path in (PANIC_H, PANIC_CC, MODEL_H, MODEL_CC):
            text = path.read_text(encoding="utf-8")
            for forbidden in (
                '#include "base/',
                '#include "chrome/',
                '#include "content/',
                '#include "ui/',
                "#include <regex>",
                "std::regex",
            ):
                self.assertNotIn(forbidden, text, f"{forbidden} in {path.name}")
            code = "\n".join(
                ln
                for ln in text.splitlines()
                if not ln.lstrip().startswith(("//", "/*", "*"))
            )
            self.assertEqual(
                url_re.findall(code),
                [],
                f"Unexpected remote URL in {path.name}",
            )

        pal_gn = PALETTE_GN.read_text(encoding="utf-8")
        self.assertIn('"panic_lockdown.cc"', pal_gn)
        self.assertIn('"panic_lockdown.h"', pal_gn)
        self.assertIn('"//components/boring/scam:family_safety"', pal_gn)

        self.assertEqual(check_connections.check(CORE), [])
        budget = patch_budget.analyze_patch_tree(CORE / "patches")
        self.assertTrue(budget["check"]["passed"], budget["check"])
        self.assertLessEqual(budget["summary"]["active_patches"], 74)

    def test_gn_format_dry_run_clean(self) -> None:
        gn_bin = find_gn()
        if not gn_bin:
            self.skipTest("gn binary not found")
        done = subprocess.run(
            [str(gn_bin), "format", "--dry-run", str(PALETTE_GN)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(
            done.returncode,
            0,
            f"gn format --dry-run failed on {PALETTE_GN}:\n{done.stdout}\n{done.stderr}",
        )

    def test_popup_panic_lockdown_and_audit_clipboard_contracts(self) -> None:
        popup_h = POPUP_H.read_text(encoding="utf-8")
        popup_cc = POPUP_CC.read_text(encoding="utf-8")
        combined = popup_h + "\n" + popup_cc

        for needle in (
            '#include "components/boring/command_palette/panic_lockdown.h"',
            '#include "components/boring/scam/family_safe_mode.h"',
            '#include "components/boring/scam/safety_log.h"',
            '#include "ui/base/clipboard/clipboard.h"',
            '#include "ui/base/clipboard/scoped_clipboard_writer.h"',
            '#include "ui/base/data_transfer_policy/data_transfer_endpoint.h"',
            "OnTriggerPanicLockdown()",
            "OnCopyFamilySafetyAudit()",
            "ExecutePanicLockdownForBrowser(",
            "CopyFamilySafetyAuditForBrowser(",
            "model_.AddSafetyActions();",
            "cp::PlanPanicLockdown(posture)",
            "ForSecurityDropFullscreen(",
            "SetAudioMuted(true)",
            "ui::Clipboard::GetForCurrentThread()",
            "Clear(ui::ClipboardBuffer::kCopyPaste)",
            "IDC_BORING_FORGET_SESSION",
            "IsManagedPreference(",
            "ui::DataTransferEndpoint",
            "ui::ScopedClipboardWriter scw(",
            "scw.MarkAsOffTheRecord();",
            "cp::FormatFamilySafetyAuditMarkdown(",
            "EnrichFamilySafetyAuditOnWorker",
            "PostTaskAndReplyWithResult",
        ):
            self.assertIn(needle, combined, f"{needle} missing in popup")

        # Verify strict step ordering in ExecutePanicLockdownForBrowser:
        # drop fullscreen -> mute audio -> clear clipboard -> forget session.
        panic_fn = popup_cc.split(
            "BoringCommandPalettePopup::ExecutePanicLockdownForBrowser(", 1
        )[1].split("BoringCommandPalettePopup::CopyFamilySafetyAuditForBrowser(", 1)[0]
        idx_fs = panic_fn.index("ForSecurityDropFullscreen(")
        idx_mute = panic_fn.index("SetAudioMuted(true)")
        idx_clip = panic_fn.index("Clear(ui::ClipboardBuffer::kCopyPaste)")
        idx_forget = panic_fn.index("IDC_BORING_FORGET_SESSION")
        self.assertLess(idx_fs, idx_mute)
        self.assertLess(idx_mute, idx_clip)
        self.assertLess(idx_clip, idx_forget)

        # Verify OTR clipboard guard & zero UI-thread disk read in audit copy.
        audit_fn = popup_cc.split(
            "BoringCommandPalettePopup::CopyFamilySafetyAuditForBrowser(", 1
        )[1].split("void BoringCommandPalettePopup::SetQuery(", 1)[0]
        self.assertNotIn("SafetyLogStore", audit_fn)
        self.assertIn("if (input.is_otr", audit_fn)
        self.assertIn("PostTaskAndReplyWithResult", audit_fn)


class Wave25BFuzzerAndChromium159CompileTest(unittest.TestCase):
    def test_fuzz_panic_lockdown_standalone_and_libfuzzer_syntax(self) -> None:
        clang_cl = find_clang_cl()
        if not clang_cl:
            self.skipTest("clang-cl not installed")
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("VS 2022 headers not installed")
        env, _cl = _probe_cache._vcvars_env(vcvars)

        with tempfile.TemporaryDirectory(prefix="w25b_fuzz_", dir=temp_root()) as td:
            out_exe = Path(td) / "fuzz_panic_lockdown.exe"
            build_cmd = [
                str(clang_cl),
                "/nologo",
                "/std:c++20",
                "/EHsc",
                "/O2",
                "/W3",
                "/WX",
                "/DBORING_FUZZ_STANDALONE",
                "/D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH",
                f"/I{CORE}",
                str(FUZZ_CC),
                str(PANIC_CC),
                f"/Fe:{out_exe}",
                f"/Fo:{td}{os.sep}",
            ]
            built = subprocess.run(
                build_cmd,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
            self.assertEqual(
                built.returncode,
                0,
                f"Standalone fuzzer build failed:\n{built.stdout}\n{built.stderr}",
            )

            ran = subprocess.run(
                [str(out_exe), "--iters=800"],
                cwd=td,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
            self.assertEqual(
                ran.returncode,
                0,
                f"Standalone fuzzer run failed:\n{ran.stdout}\n{ran.stderr}",
            )
            self.assertIn("fuzz_panic_lockdown: OK", ran.stdout)

            # LibFuzzer mode strict /Zs /W4 /WX check.
            libfuzz_cmd = [
                str(clang_cl),
                "/nologo",
                "/Zs",
                "/std:c++20",
                "/EHsc",
                "/W4",
                "/WX",
                "/DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION",
                "/clang:-Wall",
                "/clang:-Wextra",
                "/clang:-Wexit-time-destructors",
                "/clang:-Werror",
                f"/I{CORE}",
                str(FUZZ_CC),
            ]
            lf = subprocess.run(
                libfuzz_cmd,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
            self.assertEqual(
                lf.returncode,
                0,
                f"libFuzzer /Zs /W4 /WX failed:\n{lf.stdout}\n{lf.stderr}",
            )

    def test_chromium_159_clang_cl_zs_wx_all_three_units(self) -> None:
        if not (CHROMIUM_159_OUT / "build.ninja").is_file():
            self.skipTest("Read-only Chromium 159 build tree not present")
        if not CHROMIUM_159_CLANG_CL.is_file():
            self.skipTest("Chromium 159 clang-cl.exe not present")

        fallback_gen = find_chromium_159_gen_dir()
        targets = (
            (
                PANIC_CC,
                "obj/components/boring/workspaces/workspaces/workspace_controller.obj",
            ),
            (
                MODEL_CC,
                "obj/components/boring/workspaces/workspaces/workspace_controller.obj",
            ),
            (
                POPUP_CC,
                "obj/chrome/browser/ui/views/frame/horizontal_tab_strip_region_view/boring_earlier_popup.obj",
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
                    f"Chromium 159 clang-cl /Zs /WX failed on {src.name}:\n"
                    f"STDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
                )


if __name__ == "__main__":
    unittest.main()
