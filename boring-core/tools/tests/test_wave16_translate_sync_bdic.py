#!/usr/bin/env python3
"""Wave 16C offline unit, C++20 CRDT round-trip probe, Node fast-path JS,
GPO enforcement, and patch hygiene tests for:
  1. Windows Hunspell .bdic dictionary directory (<DIR_USER_DATA>/Dictionaries
     checked first with fallback to shipped <DIR_MODULE>/Dictionaries).
  2. Translate 50-tab RAM/disk storm elimination, <50-byte <html lang>
     fast-path pre-check, OTR read-only model reuse, concurrent multi-tab
     BergamotWorkerHost jobs, and persistent boring_translate_prefs.json.
  3. Self-Hosted Sync GPO enforcement (BoringSelfHostSyncAllowed = 0),
     atomic boring-sync-birthday.json persistence, and real live-profile
     snapshot Push + 3-way LWW CRDT Pull merge.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave16_translate_sync_bdic.py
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

TRANSLATE_DIR = CORE / "components" / "boring" / "translate"
SYNC_DIR = CORE / "components" / "boring" / "sync"
FOLDER_COPY_DIR = CORE / "components" / "boring" / "folder_copy"
PROTECTION_DIR = CORE / "components" / "boring" / "protection"
VIEWS_BORING_DIR = (
    CORE / "chromium_src" / "chrome" / "browser" / "ui" / "views" / "boring"
)
SPELLCHECK_PATCH = CORE / "patches" / "spellcheck-dictionary-dir.patch"

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import _probe_cache  # noqa: E402
import check_connections  # noqa: E402

EM_DASH_RE = re.compile(r"\u2014|&mdash;|&#8212;|&#x2014;", re.IGNORECASE)
SENIOR_RE = re.compile(r"(?i)\bsenior\b")

# Real C++20 probe exercising the exact BSYNC01 + Protobuf + 3-way LWW CRDT
# Push/Pull merge flow used by SelfHostSyncClient across two independent devices.
SYNC_CRDT_PROBE_CPP = r"""
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

#include "components/boring/folder_copy/folder_sync_crypto.h"
#include "components/boring/folder_copy/folder_sync_merge.h"
#include "components/boring/folder_copy/folder_sync_service.h"
#include "components/boring/sync/self_host_sync_config.h"

namespace {

std::string Base64Encode(const std::vector<uint8_t>& data) {
  static constexpr char kTable[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((data.size() + 2) / 3) * 4);
  for (size_t i = 0; i < data.size(); i += 3) {
    const uint32_t b0 = data[i];
    const uint32_t b1 = (i + 1 < data.size()) ? data[i + 1] : 0;
    const uint32_t b2 = (i + 2 < data.size()) ? data[i + 2] : 0;
    const uint32_t n = (b0 << 16) | (b1 << 8) | b2;
    out.push_back(kTable[(n >> 18) & 63]);
    out.push_back(kTable[(n >> 12) & 63]);
    out.push_back((i + 1 < data.size()) ? kTable[(n >> 6) & 63] : '=');
    out.push_back((i + 2 < data.size()) ? kTable[n & 63] : '=');
  }
  return out;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc != 2) {
    std::cerr << "usage: probe <temp_dir>\n";
    return 2;
  }
  namespace fs = std::filesystem;
  using namespace boring::folder_copy;
  using namespace boring::sync;

  const fs::path root = fs::u8path(argv[1]);
  const std::string dev_a_state = (root / "dev_a_boring-sync-state.json").string();
  const std::string dev_b_state = (root / "dev_b_boring-sync-state.json").string();
  const std::string passphrase = "correct-horse-battery-staple-w16c";

  // Device A captures live bookmarks, settings, custom rules, and open tabs
  // without ever configuring a BYO sync folder.
  int64_t clock_a = 1766400000000LL;
  FolderSyncOptions opts_a;
  opts_a.local_state_path_utf8 = dev_a_state;
  opts_a.clock_ms = [&]() { return clock_a; };
  FolderSyncEngine dev_a(opts_a);
  dev_a.SetDeviceIdForTesting("dev-alpha");
  dev_a.UpsertBookmark("bm-1", "https://example.org/a", "Alpha v1", "bar", 0);
  dev_a.UpsertBookmark("bm-2", "https://example.org/b", "Beta v1", "bar", 1);
  dev_a.UpsertSetting("boring.adblock.level", "1");
  dev_a.UpsertCustomRule("rule-a", "||ads.example.org^");
  dev_a.SetLocalOpenTabs(
      {
          SyncOpenTab{"https://news.example.org/", "News", true, "", "", false},
          SyncOpenTab{"https://secret.example.org/", "OTR", false, "", "", true},
      },
      "Desktop A");
  if (!dev_a.SaveLocalState(dev_a_state)) {
    std::cerr << "dev_a SaveLocalState failed\n";
    return 10;
  }

  // Encrypt Device A snapshot as BSYNC01 and encode commit wire message.
  const std::string snap_a_json = SerializeSnapshot(dev_a.local_document());
  const EncryptResult enc_a = EncryptSnapshot(
      snap_a_json, passphrase, {}, kSyncVaultContextAad);
  if (!enc_a.ok() || !ParseEnvelopeHeader(enc_a.envelope).has_value()) {
    std::cerr << "EncryptSnapshot failed\n";
    return 11;
  }
  const std::string b64_a = Base64Encode(enc_a.envelope);
  const auto commit_wire = EncodeVaultCommitRequest(b64_a, "bday-001", clock_a);
  if (commit_wire.empty() || commit_wire.size() > kMaxSelfHostRequestBytes) {
    std::cerr << "EncodeVaultCommitRequest failed\n";
    return 12;
  }

  // Device B has its own local bookmark + newer edit to bm-1 + custom rule.
  int64_t clock_b = 1766400005000LL;
  FolderSyncOptions opts_b;
  opts_b.local_state_path_utf8 = dev_b_state;
  opts_b.clock_ms = [&]() { return clock_b; };
  FolderSyncEngine dev_b(opts_b);
  dev_b.SetDeviceIdForTesting("dev-beta");
  dev_b.UpsertBookmark("bm-1", "https://example.org/a", "Alpha v2 (Beta)", "bar", 0);
  dev_b.UpsertBookmark("bm-3", "https://example.org/c", "Gamma", "other", 0);
  dev_b.UpsertCustomRule("rule-b", "||tracker.example.net^");

  // Device B decrypts Device A's pulled vault and runs 3-way LWW CRDT merge.
  const DecryptResult dec_a =
      DecryptSnapshot(enc_a.envelope, passphrase, kSyncVaultContextAad);
  if (!dec_a.ok()) {
    std::cerr << "DecryptSnapshot failed\n";
    return 13;
  }
  const ParseResult parsed_a = ParseSnapshot(dec_a.plaintext);
  if (!parsed_a.ok()) {
    std::cerr << "ParseSnapshot failed\n";
    return 14;
  }
  // Verify OTR tab was stripped from synced open tabs.
  const auto tab_it = parsed_a.snapshot.device_tabs.find("dev-alpha");
  if (tab_it == parsed_a.snapshot.device_tabs.end() ||
      tab_it->second.tabs.size() != 1 ||
      tab_it->second.tabs[0].url != "https://news.example.org/") {
    std::cerr << "Open tabs sanitization failed\n";
    return 15;
  }

  MergeOptions merge_opts;
  merge_opts.enable_wipe_guard = true;
  merge_opts.force_allow_wipe = false;
  const MergeResult merged =
      MergeSnapshots(dev_b.local_document(), parsed_a.snapshot, merge_opts);
  if (!merged.ok()) {
    std::cerr << "MergeSnapshots blocked unexpectedly\n";
    return 16;
  }
  if (CountLiveBookmarks(merged.merged) != 3) {
    std::cerr << "Expected 3 merged bookmarks, got "
              << CountLiveBookmarks(merged.merged) << "\n";
    return 17;
  }
  if (merged.merged.bookmarks.at("bm-1").title != "Alpha v2 (Beta)") {
    std::cerr << "LWW conflict failed for bm-1\n";
    return 18;
  }
  if (CountLiveSettings(merged.merged) != 1 ||
      CountLiveCustomRules(merged.merged) != 2) {
    std::cerr << "Merged settings/rules count mismatch\n";
    return 19;
  }

  dev_b.SetLocalDocument(merged.merged);
  if (!dev_b.SaveLocalState(dev_b_state)) {
    std::cerr << "dev_b SaveLocalState failed\n";
    return 20;
  }

  // Reload Device B state from disk and verify persistence across restart.
  FolderSyncEngine dev_b_reloaded;
  if (!dev_b_reloaded.LoadLocalState(dev_b_state) ||
      CountLiveBookmarks(dev_b_reloaded.local_document()) != 3 ||
      CountLiveCustomRules(dev_b_reloaded.local_document()) != 2) {
    std::cerr << "Reloaded state mismatch\n";
    return 21;
  }

  // Verify accidental-wipe guard blocks a remote vault deleting >=50% of >=5 items.
  for (int i = 4; i <= 8; ++i) {
    dev_b_reloaded.UpsertBookmark("bm-" + std::to_string(i),
                                  "https://example.org/" + std::to_string(i),
                                  "Item", "bar", i);
  }
  SyncSnapshot wipe_remote = dev_b_reloaded.local_document();
  for (auto& [id, bm] : wipe_remote.bookmarks) {
    bm.deleted = true;
    bm.rev.timestamp_ms = bm.rev.timestamp_ms + 60000;
    bm.rev.counter += 10;
    bm.rev.device_id = "dev-wipe";
  }
  const MergeResult wipe_check =
      MergeSnapshots(dev_b_reloaded.local_document(), wipe_remote, merge_opts);
  if (wipe_check.status != MergeStatus::kBlockedAccidentalWipe) {
    std::cerr << "Wipe guard failed to block mass deletion\n";
    return 22;
  }

  std::cout << "CRDT_SYNC_OK bookmarks=" << CountLiveBookmarks(merged.merged)
            << " settings=" << CountLiveSettings(merged.merged)
            << " rules=" << CountLiveCustomRules(merged.merged)
            << " conflicts=" << merged.stats.conflicts_resolved << "\n";
  return 0;
}
"""


def _make_temp_dir(prefix: str) -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix=prefix, dir=base)


def _extract_cpp_function(source: str, signature_prefix: str) -> str:
    start = source.index(signature_prefix)
    brace_open = source.index("{", start)
    depth = 0
    for idx in range(brace_open, len(source)):
        ch = source[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return source[start : idx + 1]
    raise AssertionError(f"Unclosed brace for {signature_prefix}")


class Fix1SpellcheckDictionaryDirTest(unittest.TestCase):
    def test_spellcheck_patch_checks_user_data_dictionaries_first_with_shipped_fallback(
        self,
    ) -> None:
        raw = SPELLCHECK_PATCH.read_bytes()
        self.assertGreater(len(raw), 0)
        self.assertNotIn(b"\r", raw, "spellcheck-dictionary-dir.patch must be LF-only")
        text = raw.decode("utf-8")
        self.assertIsNone(EM_DASH_RE.search(text))
        self.assertIsNone(SENIOR_RE.search(text))

        # Keeps shipped <DIR_MODULE>\Dictionaries in chrome_paths.cc.
        self.assertIn("+++ b/chrome/common/chrome_paths.cc", text)
        self.assertIn("base::PathService::Get(base::DIR_MODULE, &cur)", text)

        # Patches SpellcheckHunspellDictionary::OpenDictionaryFile on Windows
        # to check <DIR_USER_DATA>\Dictionaries\<file> FIRST, then fall back to
        # <DIR_APP_DICTIONARIES> (`path`) and legacy <DIR_USER_DATA>\<file>.
        self.assertIn(
            "+++ b/chrome/browser/spellchecker/spellcheck_hunspell_dictionary.cc", text
        )
        self.assertIn('user_dir.Append(FILE_PATH_LITERAL("Dictionaries"))', text)
        self.assertIn(".Append(path.BaseName())", text)
        user_idx = text.index("if (base::PathExists(user_dict))")
        app_idx = text.index("else if (base::PathExists(path))")
        legacy_idx = text.index("else if (base::PathExists(fallback))")
        self.assertLess(user_idx, app_idx)
        self.assertLess(app_idx, legacy_idx)

    def test_installer_and_bubble_resolve_user_data_dictionaries_subdir(self) -> None:
        inst_h = (TRANSLATE_DIR / "spellcheck_pack_installer.h").read_text(
            encoding="utf-8"
        )
        inst_cc = (TRANSLATE_DIR / "spellcheck_pack_installer.cc").read_text(
            encoding="utf-8"
        )
        bubble_cc = (VIEWS_BORING_DIR / "boring_translate_bubble.cc").read_text(
            encoding="utf-8"
        )

        self.assertIn('FILE_PATH_LITERAL("Dictionaries")', inst_h)
        self.assertIn("static base::FilePath ResolveSpellcheckTargetDir(", inst_h)
        self.assertIn(
            "base::FilePath SpellcheckPackInstaller::ResolveSpellcheckTargetDir(",
            inst_cc,
        )
        self.assertIn("user_data_dir.Append(kSpellcheckDictionariesSubdir)", inst_cc)
        self.assertIn("base::CreateDirectory(target_dir)", inst_cc)
        self.assertIn('AddExtensionASCII(".part")', inst_cc)
        self.assertIn("base::ReplaceFile(part_path, final_path, nullptr)", inst_cc)
        self.assertIn("hunspell::BDict::Verify(", inst_cc)
        self.assertIn("VerifySha256Hex(", inst_cc)

        self.assertIn("SpellcheckPackInstaller::ResolveSpellcheckTargetDir(", bubble_cc)
        self.assertIn("chrome::DIR_USER_DATA", bubble_cc)


class Fix2TranslatePerfOtrConcurrentPersistTest(unittest.TestCase):
    def test_shared_model_registry_and_zero_per_tab_ctor_disk_io(self) -> None:
        th_h = (TRANSLATE_DIR / "translate_tab_helper.h").read_text(encoding="utf-8")
        th_cc = (TRANSLATE_DIR / "translate_tab_helper.cc").read_text(encoding="utf-8")

        # One process-wide NoDestructor<ModelRegistry> (zero per-tab registry_ copy).
        self.assertIn("static const ModelRegistry& SharedModelRegistry();", th_h)
        self.assertNotIn("ModelRegistry registry_;", th_h)
        self.assertIn("base::NoDestructor<ModelRegistry>", th_cc)
        self.assertIn("kDefaultPackCatalogJson", th_cc)

        # Constructor must NEVER parse JSON or post per-tab disk reads.
        ctor_body = _extract_cpp_function(
            th_cc, "TranslateTabHelper::TranslateTabHelper("
        )
        self.assertNotIn("LoadCatalogJson", ctor_body)
        self.assertNotIn("LoadModelStoreOnBackgroundThread", ctor_body)
        self.assertNotIn("PostTaskAndReplyWithResult", ctor_body)

        # Lazy fallback only when no external store and no runtime binder attached.
        lazy_body = _extract_cpp_function(
            th_cc, "void TranslateTabHelper::EnsureModelStoreLoadedLazily("
        )
        self.assertIn("external_model_store_", lazy_body)
        self.assertIn("HasRuntimeCallbacks()", lazy_body)
        self.assertIn("LoadModelStoreOnBackgroundThread", lazy_body)

        # Still strictly zero network loader references in translate_tab_helper.
        for forbidden in ("SimpleURLLoader", "URLLoaderFactory"):
            self.assertNotIn(forbidden, th_h)
            self.assertNotIn(forbidden, th_cc)

    def test_fast_path_html_lang_script_under_50_bytes_and_skips_never_sites(
        self,
    ) -> None:
        th_cc = (TRANSLATE_DIR / "translate_tab_helper.cc").read_text(encoding="utf-8")

        # Extract the exact kHtmlLangFastPathScript literal and check length < 50 bytes.
        m = re.search(
            r'kHtmlLangFastPathScript\[\]\s*=\s*u"([^"]+)"',
            th_cc,
        )
        self.assertIsNotNone(m, "kHtmlLangFastPathScript literal missing")
        assert m is not None
        fast_script = m.group(1)
        self.assertLess(len(fast_script.encode("utf-8")), 50, fast_script)
        self.assertIn("document.documentElement", fast_script)
        self.assertIn("lang", fast_script)

        # DocumentOnLoadCompleted checks never_translate_sites BEFORE any JS.
        on_load = _extract_cpp_function(
            th_cc, "void TranslateTabHelper::DocumentOnLoadCompletedInPrimaryMainFrame("
        )
        never_idx = on_load.index("bar_state_.IsSiteNeverTranslated(")
        js_idx = on_load.index("ExecuteJavaScriptInIsolatedWorld(")
        self.assertLess(never_idx, js_idx)
        self.assertIn("kHtmlLangFastPathScript", on_load)
        self.assertNotIn("GetLanguageSampleScript()", on_load)

        # OnHtmlLangPreCheck skips dom_translator.js when lang matches UI or never-list.
        precheck = _extract_cpp_function(
            th_cc, "void TranslateTabHelper::OnHtmlLangPreCheck("
        )
        self.assertIn("bar_state_.ui_lang()", precheck)
        self.assertIn("bar_state_.IsLanguageNeverTranslated(", precheck)
        self.assertIn("GetLanguageSampleScript()", precheck)

        # Execute the exact fast-path JS expression in Node against edge cases.
        node = shutil.which("node")
        if node:
            js_test = f"""
const assert = require('node:assert/strict');
function evalLang(document) {{
  return ({fast_script});
}}
assert.equal(evalLang({{ documentElement: {{ lang: 'en-US' }} }}), 'en-US');
assert.equal(evalLang({{ documentElement: {{ lang: 'fr' }} }}), 'fr');
assert.equal(evalLang({{ documentElement: {{ lang: '' }} }}), '');
assert.equal(evalLang({{ documentElement: null }}), '');
assert.equal(evalLang({{}}), '');
console.log('FAST_PATH_JS_OK');
"""
            done = subprocess.run(
                [node, "-e", js_test],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            self.assertIn("FAST_PATH_JS_OK", done.stdout)

    def test_otr_read_only_models_concurrent_jobs_map_and_persistent_never_prefs(
        self,
    ) -> None:
        host_h = (TRANSLATE_DIR / "bergamot_worker_host.h").read_text(encoding="utf-8")
        host_cc = (TRANSLATE_DIR / "bergamot_worker_host.cc").read_text(
            encoding="utf-8"
        )
        th_h = (TRANSLATE_DIR / "translate_tab_helper.h").read_text(encoding="utf-8")
        th_cc = (TRANSLATE_DIR / "translate_tab_helper.cc").read_text(encoding="utf-8")

        # Concurrent jobs map keyed by job_id (not single optional active_job_).
        self.assertIn("std::map<std::string, ActiveJob> active_jobs_;", host_h)
        self.assertNotIn("std::optional<ActiveJob> active_job_;", host_h)
        self.assertIn("std::unique_ptr<base::OneShotTimer> poll_timer;", host_h)

        translate_batches = _extract_cpp_function(
            host_cc, "void BergamotWorkerHost::TranslateBatches("
        )
        self.assertNotIn("CancelActiveJob()", translate_batches)
        self.assertNotIn("CancelAllJobs()", translate_batches)
        self.assertIn("CancelJobsForWebContents(web_contents.get())", translate_batches)
        self.assertIn("active_jobs_.emplace(job_id", translate_batches)

        # OTR read-only store_root_utf8 and TouchModel guard.
        load_bundle = _extract_cpp_function(
            host_cc,
            "LoadedRuntimeBundle BergamotWorkerHost::LoadVerifiedBundleFromDisk(",
        )
        self.assertIn("bool read_only", load_bundle)
        self.assertIn("if (!read_only)", load_bundle)
        self.assertIn("store.TouchModel(", load_bundle)

        binder_ctor = _extract_cpp_function(
            host_cc, "TranslateRuntimeBinder::TranslateRuntimeBinder("
        )
        # Must NOT guard store_root_utf8 assignment behind `!is_off_the_record_`.
        self.assertNotIn(
            "if (!is_off_the_record_ && !profile_path.empty())", binder_ctor
        )
        self.assertIn("GetModelStoreDir(profile_path).AsUTF8Unsafe()", binder_ctor)
        self.assertIn("LoadTranslatePrefsFromFile", binder_ctor)

        handle_translate = _extract_cpp_function(
            host_cc, "void TranslateRuntimeBinder::HandleRuntimeTranslate("
        )
        self.assertIn("is_off_the_record_", handle_translate)

        handle_dl = _extract_cpp_function(
            host_cc, "void TranslateRuntimeBinder::HandleExplicitModelDownload("
        )
        self.assertIn("if (is_off_the_record_ || !pack_downloader_)", handle_dl)

        # Persistent boring_translate_prefs.json (atomic write, read-only in OTR).
        self.assertIn('FILE_PATH_LITERAL("boring_translate_prefs.json")', th_h)
        self.assertIn("LoadTranslatePrefsFromFile(", th_cc)
        self.assertIn("SaveTranslatePrefsToFile(", th_cc)
        self.assertIn('AddExtensionASCII(".tmp")', th_cc)
        self.assertIn("base::ReplaceFile(tmp_path, path, nullptr)", th_cc)

        handle_never = _extract_cpp_function(
            host_cc, "void TranslateRuntimeBinder::HandleNeverTranslateChanged("
        )
        self.assertIn("if (!is_off_the_record_", handle_never)
        self.assertIn("SaveTranslatePrefsToFile(", handle_never)


class Fix3SelfHostSyncGpoAndCrdtMergeTest(unittest.TestCase):
    def test_site_rules_handler_enforces_gpo_on_all_four_self_host_sync_handlers(
        self,
    ) -> None:
        handler_cc = (PROTECTION_DIR / "site_rules_handler.cc").read_text(
            encoding="utf-8"
        )
        for fn_sig in (
            "void SiteRulesHandler::HandleSelfHostSyncSaveConfig(",
            "void SiteRulesHandler::HandleSelfHostSyncTestConnection(",
            "void SiteRulesHandler::HandleSelfHostSyncPushVault(",
            "void SiteRulesHandler::HandleSelfHostSyncPullVault(",
        ):
            body = _extract_cpp_function(handler_cc, fn_sig)
            self.assertIn(
                "IsManagedPreference(prefs::kBoringSelfHostSyncEnabled)",
                body,
                f"Missing GPO check in {fn_sig}",
            )
            self.assertIn(
                "!prefs->GetBoolean(prefs::kBoringSelfHostSyncEnabled)",
                body,
                f"Missing GPO false check in {fn_sig}",
            )

        # Defense-in-depth inside SelfHostSyncClient as well.
        client_cc = (SYNC_DIR / "self_host_sync_client.cc").read_text(encoding="utf-8")
        for fn_sig in (
            "void SelfHostSyncClient::TestConnection(",
            "void SelfHostSyncClient::PushEncryptedVault(",
            "void SelfHostSyncClient::PullEncryptedVault(",
        ):
            body = _extract_cpp_function(client_cc, fn_sig)
            self.assertIn("IsContextBlockedByPolicy(context)", body, fn_sig)

        status_body = _extract_cpp_function(
            handler_cc, "base::DictValue BuildSelfHostSyncStatusDict("
        )
        self.assertIn(
            "IsManagedPreference(prefs::kBoringSelfHostSyncEnabled)", status_body
        )
        self.assertIn('"managedDisabled"', status_body)

    def test_birthday_persistence_and_real_push_pull_crdt_wiring(self) -> None:
        client_h = (SYNC_DIR / "self_host_sync_client.h").read_text(encoding="utf-8")
        client_cc = (SYNC_DIR / "self_host_sync_client.cc").read_text(encoding="utf-8")
        build_gn = (SYNC_DIR / "BUILD.gn").read_text(encoding="utf-8")
        handler_cc = (PROTECTION_DIR / "site_rules_handler.cc").read_text(
            encoding="utf-8"
        )

        # Persistent boring-sync-birthday.json with atomic replace & reset clearing.
        self.assertIn('FILE_PATH_LITERAL("boring-sync-birthday.json")', client_h)
        self.assertIn("LoadStoreBirthday(", client_cc)
        self.assertIn("SaveStoreBirthday(", client_cc)
        self.assertIn("ClearStoreBirthday(", client_cc)
        self.assertIn('AddExtensionASCII(".tmp")', client_cc)
        self.assertIn("base::ReplaceFile(tmp_path, path, nullptr)", client_cc)

        # Live profile capture (bookmarks, settings, custom rules, non-OTR open tabs)
        # + real 3-way LWW CRDT merge + profile apply + ApplyCustomRules refresh.
        for token in (
            "CaptureLiveBrowserSnapshot(",
            "BookmarkModelFactory::GetForBrowserContext(",
            "folder_copy::SettingNames()",
            "ProfileBrowserCollection::GetForProfile(",
            "folder_copy::SanitizeSyncOpenTabs(",
            "folder_copy::FolderSyncService::Start(",
            "folder_copy::MergeSnapshots(",
            "kBlockedAccidentalWipe",
            "folder_copy::kSyncLocalStateFileName",
            "ApplyMergedDocumentToProfile(",
            "folder_copy::ParseSettingsFile(",
            "folder_copy::ApplySettings(",
        ):
            self.assertIn(
                token, client_cc, f"Missing {token!r} in self_host_sync_client.cc"
            )

        done_body = _extract_cpp_function(
            handler_cc, "void SiteRulesHandler::OnSelfHostSyncActionDone("
        )
        self.assertIn("ApplyCustomRules(context)", done_body)

        # Zero hardcoded http(s) literals in self_host_sync_client.cc.
        self.assertNotIn("https://", client_cc)
        self.assertNotIn("http://", client_cc)

        # Direct GN deps declared cleanly.
        for dep in (
            '"//chrome/browser/bookmarks"',
            '"//chrome/browser/profiles:profile"',
            '"//chrome/browser/ui/browser_window"',
            '"//chrome/browser/ui/tabs:tab_strip"',
            '"//components/bookmarks/browser"',
            '"//components/bookmarks/common"',
            '"//components/boring/folder_copy"',
            '"//crypto"',
        ):
            self.assertIn(dep, build_gn, f"Missing GN dep {dep} in sync/BUILD.gn")

    def test_cpp20_two_device_push_pull_crdt_merge_and_wipe_guard_probe(self) -> None:
        cdir = _probe_cache.cache_dir()
        src_hash = hashlib.sha256(SYNC_CRDT_PROBE_CPP.encode("utf-8")).hexdigest()[:16]
        probe_src = cdir / f"wave16c_sync_crdt_probe_{src_hash}.cc"
        if (
            not probe_src.is_file()
            or probe_src.read_text(encoding="utf-8") != SYNC_CRDT_PROBE_CPP
        ):
            probe_src.write_text(SYNC_CRDT_PROBE_CPP, encoding="utf-8", newline="\n")
        exe = _probe_cache.build_probe(
            "wave16c_sync_crdt_probe",
            [
                probe_src,
                FOLDER_COPY_DIR / "folder_sync_crypto.cc",
                FOLDER_COPY_DIR / "folder_sync_merge.cc",
                FOLDER_COPY_DIR / "folder_sync_service.cc",
                SYNC_DIR / "self_host_sync_config.cc",
            ],
            include_dirs=[CORE],
            extra_flags=("/DBORING_FOLDER_SYNC_STANDALONE",),
        )
        with _make_temp_dir("w16c-crdt-") as td:
            done = subprocess.run(
                [exe, td],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=60,
            )
            self.assertEqual(done.returncode, 0, done.stdout + "\n" + done.stderr)
            self.assertIn("CRDT_SYNC_OK bookmarks=3 settings=1 rules=2", done.stdout)


class Wave16CHygieneAndBudgetTest(unittest.TestCase):
    def test_no_em_dash_no_senior_no_zero_byte_and_connections_clean(self) -> None:
        files = [
            TRANSLATE_DIR / "translate_tab_helper.h",
            TRANSLATE_DIR / "translate_tab_helper.cc",
            TRANSLATE_DIR / "bergamot_worker_host.h",
            TRANSLATE_DIR / "bergamot_worker_host.cc",
            TRANSLATE_DIR / "spellcheck_pack_installer.h",
            TRANSLATE_DIR / "spellcheck_pack_installer.cc",
            VIEWS_BORING_DIR / "boring_translate_bubble.cc",
            SPELLCHECK_PATCH,
            SYNC_DIR / "self_host_sync_client.h",
            SYNC_DIR / "self_host_sync_client.cc",
            SYNC_DIR / "BUILD.gn",
            PROTECTION_DIR / "site_rules_handler.h",
            PROTECTION_DIR / "site_rules_handler.cc",
        ]
        for path in files:
            self.assertTrue(path.is_file(), str(path))
            self.assertGreater(path.stat().st_size, 0, str(path))
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(EM_DASH_RE.search(text), f"em dash in {path}")
            self.assertIsNone(SENIOR_RE.search(text), f"forbidden word in {path}")

        self.assertEqual(check_connections.check(CORE), [])


if __name__ == "__main__":
    unittest.main()
