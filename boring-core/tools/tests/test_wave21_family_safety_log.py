#!/usr/bin/env python3
"""Offline tests for Wave 21B: Family Safe Mode ("Extra Protection"),
Exportable Local Safety Log (`boring_safety_log.json`), and ClearFake /
SocGholish Fake Browser Update Lure Guard.

100% offline: never launches visible browser windows, never makes network
calls, and accesses E:\\ung-159-112 strictly READ-ONLY.

Covers:
  1. Compiled C++20 runtime probe for `family_safe_mode.cc` (snapshot ->
     lockdown -> revert, unset-pref ClearPref fidelity, re-enable baseline
     preservation, managed GPO pref protection before/after enable, OTR
     strictly read-only, corrupt/oversized `.corrupt.bak` quarantine, newer
     schema protection) and `safety_log.cc` (all 9 categories, <= 250
     ring-buffer eviction, PII/URL/credential/scheme stripping, atomic
     save/load/`.corrupt.bak`, strictly non-OTR isolation, sanitized JSON &
     Markdown exports with zero HTML/script injection and zero em dashes).
  2. `node --test boring-core/components/boring/scam/phone/test_fake_update_detect.js`
     plus live Node `vm` verification that `globalThis.__boringScamBundle`
     caches `phone`, `login`, and `fakeUpdate` across the t+3s second look.
  3. Interactive Node DOM harness for `protection_ui.cc`:
     - `#family-safe-mode-box` Enable/Re-apply/Revert + GPO/OTR notices
     - `#safety-log-box` event list, Clear, Export JSON/Markdown, Copy, OTR
     - Strict `innerHTML`/`insertAdjacentHTML` ban, null-guarded partial DOM,
       and zero `"Quad9"` inside `function load(s)`.
  4. `gn format --dry-run` rc=0 on `scam/BUILD.gn`, `scam/phone/BUILD.gn`,
     and `protection/BUILD.gn`; hygiene & security invariants; 0 patches
     modified.
  5. Read-only Chromium 159 `clang-cl /Zs /WX` verification on all 5
     production `.cc` files (`family_safe_mode.cc`, `safety_log.cc`,
     `phone_scam_tab_helper.cc`, `site_rules_handler.cc`, `protection_ui.cc`).

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave21_family_safety_log.py -v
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
PROTECTION_DIR = BORING / "protection"
EMBED_SCRIPTS = BORING / "assistance" / "embed_scripts.py"

FAMILY_H = SCAM_DIR / "family_safe_mode.h"
FAMILY_CC = SCAM_DIR / "family_safe_mode.cc"
SAFETY_LOG_H = SCAM_DIR / "safety_log.h"
SAFETY_LOG_CC = SCAM_DIR / "safety_log.cc"
SCAM_GN = SCAM_DIR / "BUILD.gn"

FAKE_UPDATE_JS = PHONE_DIR / "fake_update_detect.js"
FAKE_UPDATE_TEST_JS = PHONE_DIR / "test_fake_update_detect.js"
PHONE_HELPER_H = PHONE_DIR / "phone_scam_tab_helper.h"
PHONE_HELPER_CC = PHONE_DIR / "phone_scam_tab_helper.cc"
PHONE_GN = PHONE_DIR / "BUILD.gn"

PROTECTION_UI_CC = PROTECTION_DIR / "protection_ui.cc"
SITE_RULES_H = PROTECTION_DIR / "site_rules_handler.h"
SITE_RULES_CC = PROTECTION_DIR / "site_rules_handler.cc"
PROTECTION_GN = PROTECTION_DIR / "BUILD.gn"

OWNED_FILES = (
    FAMILY_H,
    FAMILY_CC,
    SAFETY_LOG_H,
    SAFETY_LOG_CC,
    SCAM_GN,
    FAKE_UPDATE_JS,
    FAKE_UPDATE_TEST_JS,
    PHONE_HELPER_H,
    PHONE_HELPER_CC,
    PHONE_GN,
    PROTECTION_UI_CC,
    SITE_RULES_H,
    SITE_RULES_CC,
    PROTECTION_GN,
)

CHROMIUM_159_SRC = Path(
    os.environ.get("BORING_CHROMIUM_SRC", r"E:\ung-159-112\build\src")
)
CHROMIUM_159_OUT = CHROMIUM_159_SRC / "out" / "Default"
CHROMIUM_159_FALLBACK_GEN = Path(r"E:\ung-159-58\build\src\out\Default\gen")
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
FORBIDDEN_WORD_RE = re.compile(r"\b" + "sen" + "ior" + r"\b", re.IGNORECASE)

for _p in (str(TESTS), str(TOOLS)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import check_connections  # noqa: E402
import page_checks  # noqa: E402
import patch_budget  # noqa: E402


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def make_temp_dir(prefix: str) -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix=prefix, dir=base)


PROBE_SOURCE = r"""
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/scam/family_safe_mode.h"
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

struct FakePref {
  bool default_val = false;
  bool user_val = false;
  bool has_user = false;
  bool managed = false;
  bool managed_val = false;
  int writes = 0;
};

class FakePrefStore : public boring::FamilySafePrefStore {
 public:
  void Register(std::string name, bool def_val) {
    FakePref p;
    p.default_val = def_val;
    prefs_[std::move(name)] = p;
  }

  void SetManaged(std::string_view name, bool val) {
    auto& p = prefs_.at(std::string(name));
    p.managed = true;
    p.managed_val = val;
  }

  void ClearManaged(std::string_view name) {
    prefs_.at(std::string(name)).managed = false;
  }

  int WriteCount(std::string_view name) const {
    return prefs_.at(std::string(name)).writes;
  }

  bool HasPref(std::string_view name) const override {
    return prefs_.contains(std::string(name));
  }

  bool IsManaged(std::string_view name) const override {
    auto it = prefs_.find(std::string(name));
    return it != prefs_.end() && it->second.managed;
  }

  bool HasUserValue(std::string_view name) const override {
    auto it = prefs_.find(std::string(name));
    return it != prefs_.end() && it->second.has_user;
  }

  bool GetBool(std::string_view name) const override {
    auto it = prefs_.find(std::string(name));
    if (it == prefs_.end()) return false;
    const FakePref& p = it->second;
    if (p.managed) return p.managed_val;
    return p.has_user ? p.user_val : p.default_val;
  }

  void SetBool(std::string_view name, bool val) override {
    auto& p = prefs_.at(std::string(name));
    if (p.managed) {
      std::cerr << "ERROR: attempted SetBool on managed pref " << name << "\n";
      ++g_failures;
      return;
    }
    p.has_user = true;
    p.user_val = val;
    ++p.writes;
  }

  void ClearUserValue(std::string_view name) override {
    auto& p = prefs_.at(std::string(name));
    if (p.managed) {
      std::cerr << "ERROR: attempted ClearUserValue on managed pref " << name
                << "\n";
      ++g_failures;
      return;
    }
    p.has_user = false;
    p.user_val = p.default_val;
    ++p.writes;
  }

 private:
  std::map<std::string, FakePref> prefs_;
};

FakePrefStore MakeDefaultPrefs() {
  FakePrefStore p;
  p.Register("boring.protection.no_scam_bypass", false);
  p.Register("boring.protection.stop_takeovers", true);
  p.Register("boring.protection.warn_scam_tricks", true);
  p.Register("https_only_mode_enabled", false);
  p.Register("boring.hide_sponsored_results", true);
  p.Register("boring.privacy.skip_redirects", true);
  return p;
}

void TestFamilySafeMode(const std::filesystem::path& root) {
  // 1. Verify exact 6 real prefs are present in GetFamilySafePrefSpecs().
  const auto specs = boring::GetFamilySafePrefSpecs();
  CHECK(specs.size() == 6);
  CHECK(boring::FindFamilySafePrefSpec("boring.protection.no_scam_bypass") != nullptr);
  CHECK(boring::FindFamilySafePrefSpec("boring.protection.stop_takeovers") != nullptr);
  CHECK(boring::FindFamilySafePrefSpec("boring.protection.warn_scam_tricks") != nullptr);
  CHECK(boring::FindFamilySafePrefSpec("https_only_mode_enabled") != nullptr);
  CHECK(boring::FindFamilySafePrefSpec("boring.hide_sponsored_results") != nullptr);
  CHECK(boring::FindFamilySafePrefSpec("boring.privacy.skip_redirects") != nullptr);

  // 2. Snapshot -> Lockdown -> Re-apply preserves baseline -> Clean Revert.
  const auto prof1 = root / "prof_regular";
  std::filesystem::create_directories(prof1);
  FakePrefStore prefs = MakeDefaultPrefs();
  // User explicitly turned warn_scam_tricks=false and stop_takeovers=false;
  // left no_scam_bypass and https_only_mode_enabled unset (defaults false).
  prefs.SetBool("boring.protection.warn_scam_tricks", false);
  prefs.SetBool("boring.protection.stop_takeovers", false);
  // Organization GPO locks boring.hide_sponsored_results to false.
  prefs.SetManaged("boring.hide_sponsored_results", false);

  boring::FamilySafeSnapshotStore store(prof1.string(), /*is_off_the_record=*/false);
  const auto before_load = store.Load();
  CHECK(before_load.status == boring::FamilySafeStoreStatus::kNotFound);

  const auto enabled = boring::EnableFamilySafeMode(store, &prefs, 1750000000LL);
  CHECK(enabled.ok());
  CHECK(enabled.skipped_managed_prefs == 1);
  CHECK(prefs.GetBool("boring.protection.no_scam_bypass") == true);
  CHECK(prefs.GetBool("boring.protection.stop_takeovers") == true);
  CHECK(prefs.GetBool("boring.protection.warn_scam_tricks") == true);
  CHECK(prefs.GetBool("https_only_mode_enabled") == true);
  CHECK(prefs.GetBool("boring.privacy.skip_redirects") == true);
  // Managed GPO pref was NEVER modified.
  CHECK(prefs.GetBool("boring.hide_sponsored_results") == false);
  CHECK(prefs.WriteCount("boring.hide_sponsored_results") == 0);
  CHECK(std::filesystem::exists(prof1 / boring::kFamilySafeModeFileName));

  // Verify live status reports active + 1 managed pref + no drift.
  const auto active_load = store.Load();
  CHECK(active_load.ok());
  CHECK(active_load.snapshot.active);
  CHECK(active_load.snapshot.enabled_at_epoch_sec == 1750000000LL);
  const auto st_active =
      boring::EvaluateFamilySafeMode(&prefs, active_load.snapshot, false, true);
  CHECK(st_active.active);
  CHECK(st_active.can_revert);
  CHECK(st_active.all_unlocked_hardened);
  CHECK(!st_active.drifted);
  CHECK(st_active.managed_prefs == 1);

  // User manually flips one switch off -> drift detected; re-applying Enable
  // re-hardens it WITHOUT overwriting the original baseline snapshot!
  prefs.SetBool("https_only_mode_enabled", false);
  const auto st_drift =
      boring::EvaluateFamilySafeMode(&prefs, active_load.snapshot, false, true);
  CHECK(st_drift.drifted);

  const auto reenabled = boring::EnableFamilySafeMode(store, &prefs, 1750000500LL);
  CHECK(reenabled.ok());
  CHECK(prefs.GetBool("https_only_mode_enabled") == true);
  CHECK(reenabled.snapshot.enabled_at_epoch_sec == 1750000000LL);

  // Suppose a second pref becomes GPO-managed AFTER Enable -> Revert must NOT
  // clobber it either!
  prefs.SetManaged("boring.privacy.skip_redirects", true);
  const int skip_writes_before_revert =
      prefs.WriteCount("boring.privacy.skip_redirects");

  const auto reverted = boring::RevertFamilySafeMode(store, &prefs);
  CHECK(reverted.ok());
  CHECK(!reverted.snapshot.active);
  // Both GPO prefs stayed untouched.
  CHECK(reverted.skipped_managed_prefs == 2);
  CHECK(prefs.WriteCount("boring.hide_sponsored_results") == 0);
  CHECK(prefs.WriteCount("boring.privacy.skip_redirects") ==
        skip_writes_before_revert);
  // Explicitly set user prefs restored to exact prior false values.
  CHECK(prefs.HasUserValue("boring.protection.warn_scam_tricks"));
  CHECK(prefs.GetBool("boring.protection.warn_scam_tricks") == false);
  CHECK(prefs.HasUserValue("boring.protection.stop_takeovers"));
  CHECK(prefs.GetBool("boring.protection.stop_takeovers") == false);
  // Originally unset default prefs cleared back to unset default (false).
  CHECK(!prefs.HasUserValue("boring.protection.no_scam_bypass"));
  CHECK(prefs.GetBool("boring.protection.no_scam_bypass") == false);
  CHECK(!prefs.HasUserValue("https_only_mode_enabled"));
  CHECK(prefs.GetBool("https_only_mode_enabled") == false);

  // 2b. GPO removed -> Re-apply -> Revert must restore the newly-unmanaged
  //     pref's prior baseline rather than leaving it permanently stuck true.
  {
    const auto prof_gpo = root / "prof_gpo_removed";
    std::filesystem::create_directories(prof_gpo);
    FakePrefStore gpo_prefs = MakeDefaultPrefs();
    gpo_prefs.SetBool("boring.hide_sponsored_results", false);
    gpo_prefs.SetManaged("boring.hide_sponsored_results", false);
    boring::FamilySafeSnapshotStore gpo_store(prof_gpo.string(), false);

    CHECK(boring::EnableFamilySafeMode(gpo_store, &gpo_prefs, 1750001000LL).ok());
    CHECK(gpo_prefs.GetBool("boring.hide_sponsored_results") == false);

    // Organization removes GPO; underlying user value is still false.
    gpo_prefs.ClearManaged("boring.hide_sponsored_results");
    CHECK(gpo_prefs.GetBool("boring.hide_sponsored_results") == false);

    // Re-applying Extra Protection captures the unmanaged baseline (false) and
    // hardens the pref to true.
    CHECK(boring::EnableFamilySafeMode(gpo_store, &gpo_prefs, 1750001100LL).ok());
    CHECK(gpo_prefs.GetBool("boring.hide_sponsored_results") == true);

    // Reverting restores boring.hide_sponsored_results back to false!
    CHECK(boring::RevertFamilySafeMode(gpo_store, &gpo_prefs).ok());
    CHECK(gpo_prefs.HasUserValue("boring.hide_sponsored_results"));
    CHECK(gpo_prefs.GetBool("boring.hide_sponsored_results") == false);
  }

  // 3. OTR mode: strictly read-only, zero disk writes, zero pref mutations.
  const auto prof_otr = root / "prof_otr";
  std::filesystem::create_directories(prof_otr);
  FakePrefStore otr_prefs = MakeDefaultPrefs();
  boring::FamilySafeSnapshotStore otr_store(prof_otr.string(),
                                            /*is_off_the_record=*/true);
  const auto otr_en = boring::EnableFamilySafeMode(otr_store, &otr_prefs, 1750000000LL);
  CHECK(otr_en.status == boring::FamilySafeStoreStatus::kReadOnlyOtr);
  CHECK(!std::filesystem::exists(prof_otr / boring::kFamilySafeModeFileName));
  CHECK(otr_prefs.GetBool("boring.protection.no_scam_bypass") == false);
  const auto otr_rev = boring::RevertFamilySafeMode(otr_store, &otr_prefs);
  CHECK(otr_rev.status == boring::FamilySafeStoreStatus::kReadOnlyOtr);

  // Corrupt JSON in OTR must NOT create .corrupt.bak.
  {
    std::ofstream bad(prof_otr / boring::kFamilySafeModeFileName, std::ios::binary);
    bad << "{not valid json";
  }
  const auto otr_bad = otr_store.Load();
  CHECK(otr_bad.status == boring::FamilySafeStoreStatus::kFallbackToDefault);
  CHECK(!std::filesystem::exists(
      prof_otr / (std::string(boring::kFamilySafeModeFileName) + ".corrupt.bak")));

  // 4. Corrupt JSON on regular profile IS quarantined to .corrupt.bak.
  const auto prof_corrupt = root / "prof_corrupt";
  std::filesystem::create_directories(prof_corrupt);
  {
    std::ofstream bad(prof_corrupt / boring::kFamilySafeModeFileName,
                      std::ios::binary);
    bad << "{corrupt!!!";
  }
  boring::FamilySafeSnapshotStore corrupt_store(prof_corrupt.string(), false);
  const auto corrupt_load = corrupt_store.Load();
  CHECK(corrupt_load.status == boring::FamilySafeStoreStatus::kFallbackToDefault);
  CHECK(std::filesystem::exists(
      prof_corrupt /
      (std::string(boring::kFamilySafeModeFileName) + ".corrupt.bak")));

  // 5. Newer schema version refuses overwrite cleanly.
  const auto prof_newer = root / "prof_newer";
  std::filesystem::create_directories(prof_newer);
  {
    std::ofstream newer(prof_newer / boring::kFamilySafeModeFileName,
                        std::ios::binary);
    newer << "{\"schema_version\":99,\"active\":true,\"enabled_at_epoch_sec\":100,"
             "\"entries\":[]}";
  }
  boring::FamilySafeSnapshotStore newer_store(prof_newer.string(), false);
  const auto newer_load = newer_store.Load();
  CHECK(newer_load.status == boring::FamilySafeStoreStatus::kNewerSchemaVersion);
  CHECK(!newer_load.can_safely_overwrite());
  FakePrefStore newer_prefs = MakeDefaultPrefs();
  CHECK(boring::EnableFamilySafeMode(newer_store, &newer_prefs).status ==
        boring::FamilySafeStoreStatus::kNewerSchemaVersion);
  CHECK(boring::RevertFamilySafeMode(newer_store, &newer_prefs).status ==
        boring::FamilySafeStoreStatus::kNewerSchemaVersion);
}

void TestSafetyLog(const std::filesystem::path& root) {
  // 1. All 9 categories round-trip cleanly.
  const std::pair<boring::SafetyEventCategory, const char*> cats[] = {
      {boring::SafetyEventCategory::kScamPage, "scam_page"},
      {boring::SafetyEventCategory::kLookalike, "lookalike"},
      {boring::SafetyEventCategory::kPhoneScam, "phone_scam"},
      {boring::SafetyEventCategory::kFakeUpdate, "fake_update"},
      {boring::SafetyEventCategory::kLoginImpersonation, "login_impersonation"},
      {boring::SafetyEventCategory::kDownloadBlock, "download_block"},
      {boring::SafetyEventCategory::kClipboardGuard, "clipboard_guard"},
      {boring::SafetyEventCategory::kNotifTrap, "notif_trap"},
      {boring::SafetyEventCategory::kQrBlock, "qr_block"},
  };
  for (const auto& [cat, name] : cats) {
    CHECK(std::string_view(boring::SafetyEventCategoryToString(cat)) == name);
    const auto parsed = boring::SafetyEventCategoryFromString(name);
    CHECK(parsed.has_value() && *parsed == cat);
    CHECK(std::string_view(boring::SafetyEventCategoryDisplayLabel(cat)).size() > 0);
  }
  CHECK(!boring::SafetyEventCategoryFromString("unknown_cat").has_value());

  // 2. Host sanitization strips queries, paths, tokens, ports, credentials, and
  //    rejects file:/data:/javascript:/mailto:/HTML/control chars.
  CHECK(boring::SanitizeSafetyLogHost(
            "https://alice:SecretPw99@Sub.Evil-Phish.Example:8443/reset?token=abc&email=bob@bank.com#frag") ==
        "sub.evil-phish.example");
  CHECK(boring::SanitizeSafetyLogHost("HTTP://PAYPA1.EXAMPLE.INVALID./login?x=1") ==
        "paypa1.example.invalid");
  CHECK(boring::SanitizeSafetyLogHost("https://[2001:DB8::1]:443/path?k=v") ==
        "[2001:db8::1]");
  CHECK(boring::SanitizeSafetyLogHost("198.51.100.7:8080/update.exe") ==
        "198.51.100.7");
  CHECK(boring::SanitizeSafetyLogHost("file:///C:/Users/Alice/Desktop/tax.pdf").empty());
  CHECK(boring::SanitizeSafetyLogHost("javascript:alert(1)").empty());
  CHECK(boring::SanitizeSafetyLogHost("data:text/html,<script>alert(1)</script>").empty());
  CHECK(boring::SanitizeSafetyLogHost("mailto:alice@example.com").empty());
  CHECK(boring::SanitizeSafetyLogHost("evil.example<script>alert(1)</script>").empty());
  CHECK(boring::SanitizeSafetyLogHost("evil.example\r\nX-Injected: 1").empty());

  // Action sanitization strips HTML, newlines, and em dashes.
  const std::string clean_act = boring::SanitizeSafetyLogAction(
      "blocked <script>alert(1)</script> \xE2\x80\x94 ok\nline2");
  CHECK(clean_act.find('<') == std::string::npos);
  CHECK(clean_act.find('>') == std::string::npos);
  CHECK(clean_act.find('\n') == std::string::npos);
  CHECK(clean_act.find("\xE2\x80\x94") == std::string::npos);

  // Deterministic UTC ISO-8601 formatting (including leap day 2024-02-29).
  CHECK(boring::FormatUtcTimestampIso8601(1704067200LL) == "2024-01-01T00:00:00Z");
  CHECK(boring::FormatUtcTimestampIso8601(1709164800LL) == "2024-02-29T00:00:00Z");

  // 3. Bounded ring buffer <= 250 entries + persistence + PII stripping.
  const auto prof_log = root / "prof_log";
  std::filesystem::create_directories(prof_log);
  boring::SafetyLogStore log_store(prof_log.string(), /*is_off_the_record=*/false);

  for (int i = 1; i <= 280; ++i) {
    const std::string raw =
        "https://user" + std::to_string(i) + ":pass@scam-" +
        std::to_string(i) + ".example.invalid/phish?token=secret_" +
        std::to_string(i);
    const auto rec = log_store.RecordEvent(
        cats[static_cast<size_t>(i % 9)].first, raw, "blocked",
        1750000000LL + i);
    CHECK(rec.ok());
    CHECK(rec.recorded_entry.origin_host ==
          "scam-" + std::to_string(i) + ".example.invalid");
  }

  const auto loaded = log_store.Load();
  CHECK(loaded.ok());
  CHECK(loaded.entries.size() == boring::kMaxSafetyLogEntries);
  CHECK(loaded.entries.front().id == 31);
  CHECK(loaded.entries.front().origin_host == "scam-31.example.invalid");
  CHECK(loaded.entries.back().id == 280);
  CHECK(loaded.entries.back().origin_host == "scam-280.example.invalid");

  // Raw file on disk must contain ZERO credentials, tokens, or paths.
  {
    std::ifstream f(prof_log / boring::kSafetyLogFileName, std::ios::binary);
    const std::string raw_disk((std::istreambuf_iterator<char>(f)),
                               std::istreambuf_iterator<char>());
    CHECK(raw_disk.find("pass@") == std::string::npos);
    CHECK(raw_disk.find("token=") == std::string::npos);
    CHECK(raw_disk.find("/phish") == std::string::npos);
    CHECK(raw_disk.find("\xE2\x80\x94") == std::string::npos);
  }

  // 4. Exports (JSON and Markdown): newest-first, zero PII, zero raw HTML,
  //    zero em dashes.
  const std::string exp_json =
      boring::ExportSafetyLogJson(loaded.entries, 1750009999LL);
  CHECK(exp_json.find("scam-280.example.invalid") <
        exp_json.find("scam-31.example.invalid"));
  CHECK(exp_json.find("token=") == std::string::npos);
  CHECK(exp_json.find("\xE2\x80\x94") == std::string::npos);
  CHECK(exp_json.find("<script") == std::string::npos);

  const std::string exp_md =
      boring::ExportSafetyLogMarkdown(loaded.entries, 1750009999LL);
  CHECK(exp_md.find("# Boring Browser Local Safety Log") != std::string::npos);
  CHECK(exp_md.find("| Time (UTC) | Category | Site | Action |") !=
        std::string::npos);
  CHECK(exp_md.find("scam-280.example.invalid") <
        exp_md.find("scam-31.example.invalid"));
  CHECK(exp_md.find("\xE2\x80\x94") == std::string::npos);
  CHECK(exp_md.find("<script") == std::string::npos);

  // Markdown / JSON export with hostile entry fields escapes cleanly.
  std::vector<boring::SafetyLogEntry> hostile;
  hostile.push_back({1, boring::SafetyEventCategory::kFakeUpdate,
                     "https://bob:pw@bad.example.invalid/?q=<script>",
                     "blocked|<img src=x>", 1750000001LL});
  const std::string h_json = boring::ExportSafetyLogJson(hostile, 1750000002LL);
  const std::string h_md = boring::ExportSafetyLogMarkdown(hostile, 1750000002LL);
  CHECK(h_json.find("<img") == std::string::npos);
  CHECK(h_json.find("bob") == std::string::npos);
  CHECK(h_md.find("<img") == std::string::npos);
  CHECK(h_md.find("bob") == std::string::npos);

  // 5. Clear empties the log atomically.
  CHECK(log_store.Clear() == boring::SafetyLogStatus::kOk);
  const auto after_clear = log_store.Load();
  CHECK(after_clear.ok());
  CHECK(after_clear.entries.empty());

  // 6. Strictly non-OTR: zero disk writes, zero .corrupt.bak.
  const auto prof_log_otr = root / "prof_log_otr";
  std::filesystem::create_directories(prof_log_otr);
  boring::SafetyLogStore otr_log(prof_log_otr.string(), /*is_off_the_record=*/true);
  CHECK(otr_log.RecordEvent(boring::SafetyEventCategory::kFakeUpdate,
                            "bad.example.invalid", "banner_shown")
            .status == boring::SafetyLogStatus::kReadOnlyOtr);
  CHECK(otr_log.Clear() == boring::SafetyLogStatus::kReadOnlyOtr);
  CHECK(otr_log.Load().status == boring::SafetyLogStatus::kReadOnlyOtr);
  CHECK(!std::filesystem::exists(prof_log_otr / boring::kSafetyLogFileName));

  // 7. Corrupt file quarantine on regular profile.
  const auto prof_log_bad = root / "prof_log_bad";
  std::filesystem::create_directories(prof_log_bad);
  {
    std::ofstream bad(prof_log_bad / boring::kSafetyLogFileName, std::ios::binary);
    bad << "NOT_JSON_AT_ALL";
  }
  boring::SafetyLogStore bad_log(prof_log_bad.string(), false);
  const auto bad_loaded = bad_log.Load();
  CHECK(bad_loaded.status == boring::SafetyLogStatus::kFallbackToDefault);
  CHECK(bad_loaded.entries.empty());
  CHECK(std::filesystem::exists(
      prof_log_bad / (std::string(boring::kSafetyLogFileName) + ".corrupt.bak")));

  // 8. Newer schema version refuses overwrite.
  const auto prof_log_new = root / "prof_log_newer";
  std::filesystem::create_directories(prof_log_new);
  {
    std::ofstream nf(prof_log_new / boring::kSafetyLogFileName, std::ios::binary);
    nf << "{\"schema_version\":42,\"next_id\":5,\"entries\":[]}";
  }
  boring::SafetyLogStore newer_log(prof_log_new.string(), false);
  CHECK(newer_log.RecordEvent(boring::SafetyEventCategory::kScamPage,
                              "bad.example.invalid", "blocked")
            .status == boring::SafetyLogStatus::kNewerSchemaVersion);
  CHECK(newer_log.Clear() == boring::SafetyLogStatus::kNewerSchemaVersion);
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    std::cerr << "missing temp dir arg\n";
    return 2;
  }
  const std::filesystem::path root(argv[1]);
  TestFamilySafeMode(root);
  TestSafetyLog(root);
  if (g_failures == 0) {
    std::cout << "WAVE21B_CPP_PROBE_OK\n";
    return 0;
  }
  return 1;
}
"""


NODE_PROTECTION_UI_HARNESS = r"""
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');

const payload = JSON.parse(fs.readFileSync(0, 'utf8'));

class FakeClassList {
  constructor(el) { this.el = el; this.set = new Set(); }
  add(...names) { names.forEach(n => this.set.add(n)); this.el.className = [...this.set].join(' '); }
  remove(...names) { names.forEach(n => this.set.delete(n)); this.el.className = [...this.set].join(' '); }
  contains(n) { return this.set.has(n); }
}

class FakeElement {
  constructor(tag, id) {
    this.tagName = String(tag || 'div').toUpperCase();
    this._id = '';
    this.children = [];
    this.parentNode = null;
    this.attrs = {};
    this.dataset = {};
    this.listeners = {};
    this.value = '';
    this.checked = false;
    this.disabled = false;
    this.hidden = false;
    this.readOnly = false;
    this.spellcheck = false;
    this._text = '';
    this.className = '';
    this.classList = new FakeClassList(this);
    if (id) this.id = id;
  }
  get id() { return this._id; }
  set id(v) {
    if (this._id && FakeElement.registry.get(this._id) === this) {
      FakeElement.registry.delete(this._id);
    }
    this._id = String(v || '');
    if (this._id) FakeElement.registry.set(this._id, this);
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
    if (this._id && FakeElement.registry.get(this._id) === this) {
      FakeElement.registry.delete(this._id);
    }
    for (const ch of this.children) ch._unregister();
  }
  setAttribute(k, v) {
    this.attrs[k] = String(v);
    if (k === 'id') this.id = v;
  }
  getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null; }
  append(...items) {
    for (const item of items) {
      if (item instanceof FakeElement) {
        item.parentNode = this;
        this.children.push(item);
      } else if (item !== undefined && item !== null) {
        this._text += String(item);
      }
    }
  }
  prepend(...items) {
    for (let i = items.length - 1; i >= 0; i--) {
      if (items[i] instanceof FakeElement) {
        items[i].parentNode = this;
        this.children.unshift(items[i]);
      }
    }
  }
  addEventListener(ev, fn) {
    (this.listeners[ev] = this.listeners[ev] || []).push(fn);
  }
  dispatch(ev, extra) {
    const e = Object.assign({ target: this, preventDefault() {} }, extra || {});
    for (const fn of (this.listeners[ev] || [])) fn(e);
  }
  click() { this.dispatch('click'); }
  focus() {}
  contains(node) {
    if (node === this) return true;
    return this.children.some(c => c.contains && c.contains(node));
  }
  querySelectorAll(sel) {
    const out = [];
    const walk = (n) => {
      for (const c of n.children || []) {
        if (sel === 'li' && c.tagName === 'LI') out.push(c);
        if (sel === 'p' && c.tagName === 'P') out.push(c);
        if (sel === 'button' && c.tagName === 'BUTTON') out.push(c);
        walk(c);
      }
    };
    walk(this);
    return out;
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
}
FakeElement.registry = new Map();

Object.defineProperty(FakeElement.prototype, 'innerHTML', {
  set() { throw new Error('innerHTML is strictly forbidden in Protection UI'); },
  get() { return ''; },
});
FakeElement.prototype.insertAdjacentHTML = function() {
  throw new Error('insertAdjacentHTML is strictly forbidden in Protection UI');
};

function runHarness(withWave21Containers) {
  FakeElement.registry.clear();
  const root = new FakeElement('div', 'root');
  const sent = [];
  let copiedText = '';

  const baseIds = [
    'scam-state', 'scam-desc', 'ads-state', 'ads-desc',
    'off-sites-state', 'off-sites-desc', 'off-sites',
    'https-state', 'https-desc', 'webrtc-state', 'webrtc-desc',
    'webstore-state', 'webstore-desc', 'lists-state', 'lists-age',
    'hide-cookies', 'regional', 'regional-lists',
    'level-standard', 'level-aggressive', 'my-filters', 'save-filters',
    'my-filters-status', 'filter-problems', 'filter-problems-list',
    'update-state', 'update-desc', 'check-update-row', 'check-update',
    'strip-params', 'skip-redirects', 'fingerprint',
    'stop-takeovers', 'warn-scam-tricks', 'no-bypass',
    'confirm-off', 'keep-on', 'turn-off', 'hide-ads',
    'connections-own', 'user-list-rows', 'user-list-address',
    'add-user-list', 'user-list-status', 'connections-apps',
    'connections-hosts', 'memory-saver', 'memory-saver-desc',
    'memory-level', 'memory-moderate', 'memory-balanced', 'memory-maximum',
    'never-sleep-state', 'never-sleep', 'status',
  ];
  for (const id of baseIds) root.append(new FakeElement('div', id));
  if (withWave21Containers) {
    root.append(new FakeElement('div', 'family-safe-mode-box'));
    root.append(new FakeElement('div', 'safety-log-box'));
  }

  const sandbox = {
    window: {},
    navigator: {
      clipboard: {
        writeText(t) { copiedText = t; return Promise.resolve(); },
      },
    },
    document: {
      activeElement: null,
      getElementById(id) { return FakeElement.registry.get(id) || null; },
      createElement(tag) { return new FakeElement(tag); },
      querySelector() { return null; },
      querySelectorAll() { return []; },
    },
    chrome: {
      send(name, args) { sent.push(JSON.parse(JSON.stringify([name, args || []]))); },
    },
    setInterval() { return 1; },
    clearInterval() {},
  };
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(payload.script, sandbox);

  const baseState = {
    scam: 'ready', ads: 'ready', offSites: [], webStore: 'on',
    listDays: 0, listUpdates: true, listUpdatesAvailable: true,
    httpsFirst: false, httpsBalanced: true,
    webrtc: 'default_public_interface_only', connections: [],
    userLists: [], apps: [],
    ai: { on: false, label: 'Off', host: '', canTurnOff: false },
    passwords: { show: false, stopped: false, canChange: false },
    folder: { available: false }, hideCookies: true, fingerprint: true,
    stripParams: true, skipRedirects: true, update: 'ready',
    updateAuto: true, version: '159.0', level: 0, customRules: '',
    memory: { available: true, on: true, level: 1, managed: false },
    neverSleep: [], stopTakeovers: true, warnScamTricks: true,
    noBypass: false, hideSponsored: true,
    familySafeMode: {
      active: false, canRevert: false, allUnlockedHardened: false,
      drifted: false, isOffTheRecord: false, newerSchemaVersion: false,
      canChange: true, totalPrefs: 6, hardenedPrefs: 4, managedPrefs: 1,
      prefs: [
        { prefName: 'boring.protection.no_scam_bypass', label: 'No way past scam warnings', currentValue: false, managed: false, hardened: false },
        { prefName: 'boring.hide_sponsored_results', label: 'Hide sponsored search ads', currentValue: false, managed: true, hardened: false },
      ],
    },
    safetyLog: {
      isOffTheRecord: false, newerSchemaVersion: false, maxEntries: 250,
      entryCount: 1, canClear: true, canExport: true,
      privacyNote: 'Hostnames only.',
      entries: [
        {
          id: 1,
          category: 'fake_update',
          categoryLabel: 'Fake browser update',
          originHost: 'evil-update.example.invalid',
          action: 'banner_shown',
          timestampUtc: '2026-12-23T12:00:00Z',
        },
      ],
    },
  };

  sandbox.window.loadProtection(baseState);
  if (!withWave21Containers) {
    // Partial DOM without Wave 21 containers stays null-safe.
    return;
  }

  // 1. Family Safe Mode card renders managed notice + Enable button works.
  assert.equal(FakeElement.registry.get('family-safe-badge').textContent, 'Off');
  assert.equal(FakeElement.registry.get('family-safe-managed-note').hidden, false);
  assert.equal(FakeElement.registry.get('family-safe-revert').hidden, true);

  FakeElement.registry.get('family-safe-enable').click();
  assert.deepEqual(sent[sent.length - 1], ['enableFamilySafeMode', []]);

  // Active state enables Revert button and fires revertFamilySafeMode.
  sandbox.window.showFamilySafeModeResult({
    ok: true,
    action: 'enable',
    changedPrefs: 2,
    skippedManagedPrefs: 1,
    state: Object.assign({}, baseState.familySafeMode, {
      active: true,
      canRevert: true,
      allUnlockedHardened: true,
      drifted: false,
      hardenedPrefs: 5,
    }),
  });
  assert.equal(FakeElement.registry.get('family-safe-badge').textContent, 'Active');
  assert.equal(FakeElement.registry.get('family-safe-revert').hidden, false);
  assert.equal(FakeElement.registry.get('family-safe-enable').disabled, true);
  assert.ok(FakeElement.registry.get('family-safe-status').textContent.includes('1 managed policy'));

  FakeElement.registry.get('family-safe-revert').click();
  assert.deepEqual(sent[sent.length - 1], ['revertFamilySafeMode', []]);

  // Busy reply without 'state' must preserve the active card UI and Revert button.
  sandbox.window.showFamilySafeModeResult({
    ok: false,
    action: 'revert',
    status: 'busy',
    changedPrefs: 0,
    skippedManagedPrefs: 0,
    error: 'Another Extra Protection update is in progress.',
  });
  assert.equal(FakeElement.registry.get('family-safe-badge').textContent, 'Active');
  assert.equal(FakeElement.registry.get('family-safe-revert').hidden, false);
  assert.ok(FakeElement.registry.get('family-safe-status').textContent.includes('in progress'));

  // OTR read-only state disables both controls and shows OTR notice.
  sandbox.window.showFamilySafeMode(Object.assign({}, baseState.familySafeMode, {
    isOffTheRecord: true,
    canChange: false,
  }));
  assert.equal(FakeElement.registry.get('family-safe-badge').textContent, 'Read-only');
  assert.equal(FakeElement.registry.get('family-safe-otr-note').hidden, false);
  assert.equal(FakeElement.registry.get('family-safe-enable').disabled, true);

  // 2. Safety Log card renders entries, exports JSON/Markdown, copies, clears,
  //    and locks down cleanly in OTR.
  assert.equal(FakeElement.registry.get('safety-log-count').textContent, '1 event');
  assert.equal(FakeElement.registry.get('safety-log-list').children.length, 1);

  FakeElement.registry.get('safety-log-export-json').click();
  assert.deepEqual(sent[sent.length - 1], ['exportSafetyLog', ['json']]);
  FakeElement.registry.get('safety-log-export-md').click();
  assert.deepEqual(sent[sent.length - 1], ['exportSafetyLog', ['markdown']]);

  sandbox.window.showSafetyLogExport({
    ok: true,
    format: 'markdown',
    filename: 'boring-safety-log.md',
    mimeType: 'text/markdown;charset=utf-8',
    content: '# Boring Browser Local Safety Log\n| 2026-12-23T12:00:00Z | Fake browser update | evil-update.example.invalid | banner_shown |\n',
    entryCount: 1,
  });
  assert.equal(FakeElement.registry.get('safety-log-export-wrap').hidden, false);
  assert.ok(FakeElement.registry.get('safety-log-export-text').value.includes('evil-update.example.invalid'));

  FakeElement.registry.get('safety-log-copy').click();
  assert.ok(copiedText.includes('evil-update.example.invalid'));

  FakeElement.registry.get('safety-log-clear').click();
  assert.deepEqual(sent[sent.length - 1], ['clearSafetyLog', []]);

  sandbox.window.showSafetyLogClearResult({
    ok: true,
    state: Object.assign({}, baseState.safetyLog, {
      entryCount: 0,
      canClear: false,
      entries: [],
    }),
  });
  assert.equal(FakeElement.registry.get('safety-log-count').textContent, 'No events');
  assert.equal(FakeElement.registry.get('safety-log-export-wrap').hidden, true);

  // OTR notice on safety log.
  sandbox.window.showSafetyLog(Object.assign({}, baseState.safetyLog, {
    isOffTheRecord: true,
    canClear: false,
    canExport: false,
    entries: [],
  }));
  assert.equal(FakeElement.registry.get('safety-log-count').textContent, 'Private window');
  assert.equal(FakeElement.registry.get('safety-log-otr-note').hidden, false);
  assert.equal(FakeElement.registry.get('safety-log-clear').disabled, true);
  assert.equal(FakeElement.registry.get('safety-log-export-json').disabled, true);
}

runHarness(false);
runHarness(true);
console.log('WAVE21B_PROTECTION_UI_OK');
"""


class Wave21BCpp20RuntimeProbeTest(unittest.TestCase):
    def test_family_safe_mode_and_safety_log_cpp20_probe(self) -> None:
        with make_temp_dir("boring-w21b-probe-") as td:
            workdir = Path(td)
            probe_cc = workdir / "wave21b_probe.cc"
            probe_cc.write_text(PROBE_SOURCE, encoding="utf-8", newline="\n")
            exe = _probe_cache.build_probe(
                "wave21b_family_safety_log_probe",
                [probe_cc, FAMILY_CC, SAFETY_LOG_CC],
                include_dirs=[CORE],
            )
            data_dir = workdir / "profiles"
            data_dir.mkdir(parents=True, exist_ok=True)
            done = subprocess.run(
                [exe, str(data_dir)],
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
            self.assertIn("WAVE21B_CPP_PROBE_OK", done.stdout)


class Wave21BFakeUpdateAndProtectionUiNodeTest(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "node is not on PATH")
    def test_fake_update_detect_node_suite_and_cached_bundle(self) -> None:
        suite = subprocess.run(
            ["node", "--test", str(FAKE_UPDATE_TEST_JS)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
        )
        self.assertEqual(suite.returncode, 0, suite.stdout + suite.stderr)

        # Verify globalThis.__boringScamBundle caches all 3 detectors
        # (phone, fakeUpdate, login) with zero recompilation on 2nd look.
        bundle_harness = textwrap.dedent(
            """\
            const fs = require('node:fs');
            const vm = require('node:vm');
            const cfg = JSON.parse(fs.readFileSync(0, 'utf8'));
            const phoneSrc = fs.readFileSync(cfg.phone, 'utf8');
            const fakeUpdateSrc = fs.readFileSync(cfg.fakeUpdate, 'utf8');
            const loginSrc = fs.readFileSync(cfg.login, 'utf8');

            const overlayEl = {
              textContent: 'Google Chrome is out of date. Critical browser update required. Download ChromeUpdate.zip.',
              innerText: 'Google Chrome is out of date. Critical browser update required. Download ChromeUpdate.zip.',
              matches: (s) => s.includes('dialog'),
              getBoundingClientRect: () => ({ width: 700, height: 400 }),
              querySelectorAll: (sel) => sel.includes('a[') ? [{
                getAttribute: (n) => n === 'href' ? '/ChromeUpdate.zip' : (n === 'download' ? 'ChromeUpdate.zip' : ''),
                hasAttribute: (n) => n === 'download',
                textContent: 'Update Chrome',
              }] : [],
            };
            const doc = {
              title: 'Blog',
              location: { hostname: 'compromised.example.invalid' },
              fullscreenElement: null,
              body: { innerText: overlayEl.innerText },
              querySelectorAll: (sel) => sel.startsWith('div') ? [overlayEl] : [],
              querySelector: () => null,
            };
            const win = {
              innerWidth: 1280,
              innerHeight: 720,
              getComputedStyle: () => ({
                display: 'block', visibility: 'visible', opacity: '1',
                position: 'fixed', zIndex: '9999',
              }),
            };
            const ctx = vm.createContext({ document: doc, window: win });

            const bootstrap = `(function() {
              var b = globalThis.__boringScamBundle || (globalThis.__boringScamBundle = {});
              if (!b.phone) { b.phone = ${phoneSrc}; }
              if (!b.fakeUpdate) { b.fakeUpdate = ${fakeUpdateSrc}; }
              if (!b.login) { b.login = ${loginSrc}; }
              return {
                phone: b.phone.scanDocument(document, window, false),
                fakeUpdate: b.fakeUpdate.scanDocument(document, window, false),
                login: b.login.extractSignals(document, window),
              };
            })()`;
            const r1 = vm.runInContext(bootstrap, ctx);
            if (!r1.fakeUpdate || !r1.fakeUpdate.lure) {
              throw new Error('Expected fakeUpdate lure detection');
            }
            const cachedRef = ctx.__boringScamBundle.fakeUpdate;

            const invoke = `(function() {
              var b = globalThis.__boringScamBundle;
              if (!b || !b.phone) return null;
              return {
                phone: b.phone.scanDocument(document, window, false),
                fakeUpdate: b.fakeUpdate ? b.fakeUpdate.scanDocument(document, window, false) : null,
                login: b.login ? b.login.extractSignals(document, window) : null,
              };
            })()`;
            const r2 = vm.runInContext(invoke, ctx);
            if (ctx.__boringScamBundle.fakeUpdate !== cachedRef) {
              throw new Error('fakeUpdate object was not cached on __boringScamBundle');
            }
            if (JSON.stringify(r1) !== JSON.stringify(r2)) {
              throw new Error('cached second look diverged');
            }
            console.log('BUNDLE_3_DETECTORS_OK');
            """
        )
        proc = subprocess.run(
            ["node", "-e", bundle_harness],
            input=json.dumps(
                {
                    "phone": str(PHONE_DIR / "phone_scam_detect.js"),
                    "fakeUpdate": str(FAKE_UPDATE_JS),
                    "login": str(SCAM_DIR / "login_impersonation_detect.js"),
                }
            ),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("BUNDLE_3_DETECTORS_OK", proc.stdout)

    @unittest.skipUnless(shutil.which("node"), "node is not on PATH")
    def test_protection_ui_family_safe_mode_and_safety_log_interactive(self) -> None:
        src = read(PROTECTION_UI_CC)
        js = page_checks.raw_string(src, "kScript")
        self.assertIsNotNone(js)
        assert js is not None
        self.assertIsNone(page_checks.js_syntax_error(js))
        proc = subprocess.run(
            ["node", "-e", NODE_PROTECTION_UI_HARNESS],
            input=json.dumps({"script": js}),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("WAVE21B_PROTECTION_UI_OK", proc.stdout)


class Wave21BContractsGnAndHygieneTest(unittest.TestCase):
    def test_wiring_contracts_hygiene_and_gn_format(self) -> None:
        # 1. Hygiene across all owned files + this test file.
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

        # 2. Pure C++20 modules must have ZERO //chrome/ or //content/ deps.
        for pure_path in (FAMILY_H, FAMILY_CC, SAFETY_LOG_H, SAFETY_LOG_CC):
            text = read(pure_path)
            self.assertNotIn('#include "chrome/', text, pure_path.name)
            self.assertNotIn('#include "content/', text, pure_path.name)

        # 3. PhoneScamTabHelper contracts: 1 IPC per Scan, cached bundle,
        #    fake_update_detect.js wired, SafetyLog logged off UI thread non-OTR.
        phone_cc = read(PHONE_HELPER_CC)
        scan_body = phone_cc.split("void PhoneScamTabHelper::Scan(", 1)[1].split(
            "scoped_refptr<base::SequencedTaskRunner> GetSafetyLogTaskRunner(", 1
        )[0]
        self.assertEqual(scan_body.count("ExecuteJavaScriptInIsolatedWorld("), 1)
        for needle in (
            "kFakeUpdateDetectScript",
            "b.fakeUpdate",
            "OnFakeUpdateScanned(",
            "GetSafetyLogTaskRunner(",
            "RecordSafetyLogEventAsync(",
            "SafetyEventCategory::kFakeUpdate",
            "SafetyEventCategory::kPhoneScam",
            "SafetyEventCategory::kLoginImpersonation",
            "context->IsOffTheRecord()",
        ):
            self.assertIn(needle, phone_cc, needle)

        # 4. Protection UI & SiteRulesHandler contracts.
        prot_cc = read(PROTECTION_UI_CC)
        prot_html = page_checks.protection_html()
        prot_js = page_checks.protection_js()
        sr_cc = read(SITE_RULES_CC)
        load_start = prot_js.index("function load(s) {")
        load_end = prot_js.index("function say(", load_start)
        self.assertNotIn("Quad9", prot_js[load_start:load_end])
        for needle in (
            '"enableFamilySafeMode"',
            '"revertFamilySafeMode"',
            '"getSafetyLog"',
            '"clearSafetyLog"',
            '"exportSafetyLog"',
            "GetFamilySafeModeTaskRunner(",
            "GetSafetyLogTaskRunner(",
        ):
            self.assertIn(needle, prot_cc, needle)
        for needle in ("family-safe-mode-box", "safety-log-box"):
            self.assertIn(needle, prot_html, needle)
        self.assertIn(
            "setTimeout(function() { URL.revokeObjectURL(url); }, 1000);",
            prot_js,
        )
        for needle in (
            '"boringFamilySafeModeGetState"',
            '"boringFamilySafeModeEnable"',
            '"boringFamilySafeModeRevert"',
            '"boringSafetyLogGetState"',
            '"boringSafetyLogClear"',
            '"boringSafetyLogExport"',
            "IsManagedPreference(",
            "GetFamilySafeModeTaskRunner(",
            "GetSafetyLogTaskRunner(",
        ):
            self.assertIn(needle, sr_cc, needle)
        for bad in ("LOG(", "DLOG(", "VLOG(", "DVLOG(", '#include "net/'):
            self.assertNotIn(bad, sr_cc, bad)

        # 5. connections.json & patch budget untouched.
        self.assertEqual(check_connections.check(CORE), [])
        budget = patch_budget.analyze_patch_tree(CORE / "patches")
        self.assertTrue(budget["check"]["passed"], budget["check"]["violations"])

        # 6. gn format --dry-run rc=0 on all 3 BUILD.gn files.
        gn_bin = (
            str(CHROMIUM_159_GN) if CHROMIUM_159_GN.is_file() else shutil.which("gn")
        )
        if gn_bin:
            for gn_file in (SCAM_GN, PHONE_GN, PROTECTION_GN):
                with self.subTest(gn=gn_file.relative_to(CORE).as_posix()):
                    res = subprocess.run(
                        [gn_bin, "format", "--dry-run", str(gn_file)],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        timeout=30,
                    )
                    self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


class Wave21BChromium159ClangClTest(unittest.TestCase):
    def test_read_only_chromium_159_clang_cl_zs_wx_on_all_5_cc_files(self) -> None:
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

        with make_temp_dir("boring-w21b-clang-") as td:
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
                    f"kFakeUpdateDetectScript={FAKE_UPDATE_JS}",
                ],
                check=True,
            )
            self.assertIn("kFakeUpdateDetectScript[]", read(phone_hdr))

            targets = (
                (FAMILY_CC, "obj/components/boring/scam/scam/lookalike_brands.obj"),
                (SAFETY_LOG_CC, "obj/components/boring/scam/scam/lookalike_brands.obj"),
                (
                    PHONE_HELPER_CC,
                    "obj/components/boring/scam/scam/lookalike_navigation_throttle.obj",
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
