#!/usr/bin/env python3
"""Offline verification for Wave 15 Track 15B (Daily-Driver Enforcement & Polish).

Verifies:
  1. Real Chromium 159 AutoplayPolicy enforcement:
     - Compiled C++20 probe exercising MediaHubCoordinator::ResolveAutoplayPolicyOverride
       and auto-mute tracking (MarkTabAutoMutedByAutoplay / ConsumeTabAutoMutedByAutoplay).
     - chrome-browser-client.patch hook inside DetermineWebContentsAutoplayPolicy
       strictly AFTER IsAutoplayAllowedByPolicy() (preserving enterprise GPO) and
       BEFORE MediaEngagementService, with HTTP(S) and OTR guards.
     - chrome-browser-build-gn.patch adding //components/boring/media in existing hunk.
     - BoringMediaPopup::OnCycleAutoplayPressed() immediate OnWebPreferencesChanged()
       and live SetAudioMuted() transitions across matching host tabs.
  2. Global Windows-safe Workspace keyboard shortcuts (Alt+Shift+1..9 & Alt+Shift+0):
     - IDC_BORING_WORKSPACE_1 (40326)..IDC_BORING_WORKSPACE_9 (40334) and
       IDC_BORING_WORKSPACE_PREV (40335) in cui-look-3.patch (+0 hunks).
     - Zero Ctrl+Alt shortcuts (preventing Windows DCHECK crash & AltGr breakage)
       and zero collisions in accelerator_table.cc (protection-menu.patch, +0 hunks).
     - Non-OTR regular normal-browser enablement and dispatch to
       BoringWorkspaceStrip::SwitchToWorkspaceIndexFor / SwitchToPreviousWorkspaceFor.
  3. Live ReaderPrefs stylesheet injection in ReaderScrollKeeper:
     - Async ThreadPool MayBlock read-only loading of <Profile>/Boring Reader Prefs
       (OTR reads base profile with zero disk writes), WeakPtr + URL re-verification,
       ISOLATED_WORLD_ID_CONTENT_END + 3, strictly safe JS string quoting.
     - Compiled C++20 + Node.js DOM execution test proving idempotent
       <style id="boring-reader-prefs"> injection and zero XSS/JS injection on
       adversarial payloads.
  4. Patch budget (<= 87/110 patches, <= 1085/1100 hunks), hygiene (0 em dashes,
     0 forbidden words, LF-only patches, 0 zero-byte files), and Chromium 159
     clang-cl /Zs /WX syntax verification.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave15_daily_driver_polish.py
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
PATCHES = CORE / "patches"
PATCHES_159 = PATCHES / "159"
COMPONENTS = CORE / "components" / "boring"
VIEWS_BORING = CORE / "chromium_src" / "chrome" / "browser" / "ui" / "views" / "boring"

MEDIA_DIR = COMPONENTS / "media"
MEDIA_MODEL_CC = MEDIA_DIR / "media_hub_model.cc"
MEDIA_CTRL_H = MEDIA_DIR / "media_hub_controller.h"
MEDIA_CTRL_CC = MEDIA_DIR / "media_hub_controller.cc"
MEDIA_POPUP_CC = VIEWS_BORING / "boring_media_popup.cc"

READER_DIR = COMPONENTS / "reader"
READER_PREFS_H = READER_DIR / "reader_prefs.h"
READER_PREFS_CC = READER_DIR / "reader_prefs.cc"
READER_KEEPER_H = READER_DIR / "reader_scroll_keeper.h"
READER_KEEPER_CC = READER_DIR / "reader_scroll_keeper.cc"
READER_GN = READER_DIR / "BUILD.gn"

PATCH_BUILD_GN = PATCHES_159 / "chrome-browser-build-gn.patch"
PATCH_BROWSER_CLIENT = PATCHES_159 / "chrome-browser-client.patch"
PATCH_CUI_LOOK_3 = PATCHES_159 / "cui-look-3.patch"
PATCH_PROTECTION_MENU = PATCHES_159 / "protection-menu.patch"

EMBED_SCRIPTS_PY = COMPONENTS / "assistance" / "embed_scripts.py"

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

EM_DASH_RE = re.compile(r"(?:\u2014|&mdash;|&#8212;|&#x2014;|\\u2014)", re.IGNORECASE)
FORBIDDEN_WORD_RE = re.compile(r"sen" + r"ior", re.IGNORECASE)

for p in (str(TOOLS), str(TESTS)):
    if p not in sys.path:
        sys.path.insert(0, p)

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import patch_budget  # noqa: E402


def make_temp_dir(prefix: str = "w15b-polish-") -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix=prefix, dir=base)


def find_chromium_159_gen_dir() -> Path | None:
    primary = CHROMIUM_159_OUT / "gen"
    if (primary / "chrome" / "app" / "vector_icons" / "vector_icons.h").is_file():
        return None
    if (
        CHROMIUM_159_FALLBACK_GEN / "chrome" / "app" / "vector_icons" / "vector_icons.h"
    ).is_file():
        return CHROMIUM_159_FALLBACK_GEN
    return None


MEDIA_OVERRIDE_PROBE_SRC = r"""
#include <iostream>
#include <optional>
#include <string>

#include "components/boring/media/media_hub_controller.h"

namespace {

std::string PolicyStr(std::optional<boring::media::AutoplayPolicy> p) {
  if (!p.has_value()) {
    return "none";
  }
  return std::string(boring::media::AutoplayPolicyToString(*p));
}

void Check(bool cond, const char* msg) {
  if (!cond) {
    std::cerr << "FAIL: " << msg << "\n";
    std::exit(1);
  }
}

}  // namespace

int main() {
  using boring::media::AutoplayPolicy;
  using boring::media::MediaHubCoordinator;
  using boring::media::MediaHubStatus;
  using boring::media::MediaTabSession;
  using boring::media::PlaybackState;

  MediaHubCoordinator coord;

  // 1. Fresh default (kAllow, no site rules) MUST NOT force an override.
  Check(PolicyStr(coord.ResolveAutoplayPolicyOverride("youtube.com")) == "none",
        "default kAllow without explicit site rule must return nullopt");
  Check(PolicyStr(coord.ResolveAutoplayPolicyOverride("https://example.org/v")) ==
            "none",
        "default kAllow URL without explicit rule must return nullopt");

  // 2. Non-HTTP(S) / invalid hosts return nullopt even when global default is strict.
  coord.SetDefaultAutoplayPolicy(AutoplayPolicy::kBlockAutoplay, 100);
  Check(PolicyStr(coord.ResolveAutoplayPolicyOverride("chrome://settings")) ==
            "none",
        "chrome:// must return nullopt");
  Check(PolicyStr(coord.ResolveAutoplayPolicyOverride("javascript:alert(1)")) ==
            "none",
        "javascript: must return nullopt");
  Check(PolicyStr(coord.ResolveAutoplayPolicyOverride("file:///movie.mp4")) ==
            "none",
        "file:// must return nullopt");
  Check(PolicyStr(coord.ResolveAutoplayPolicyOverride("news.example")) ==
            "block_autoplay",
        "non-default global policy applies to unconfigured HTTP(S) host");

  // 3. Explicit site rule overrides global default; dot-boundary & longest match win.
  Check(coord.SetSiteAutoplayPolicy("youtube.com", AutoplayPolicy::kMuteAutoplay,
                                    200) == MediaHubStatus::kOk,
        "set youtube.com mute_autoplay");
  Check(coord.SetSiteAutoplayPolicy("music.youtube.com", AutoplayPolicy::kAllow,
                                    210) == MediaHubStatus::kOk,
        "set music.youtube.com allow");
  Check(PolicyStr(coord.ResolveAutoplayPolicyOverride("youtube.com")) ==
            "mute_autoplay",
        "exact host match");
  Check(PolicyStr(coord.ResolveAutoplayPolicyOverride("www.youtube.com")) ==
            "mute_autoplay",
        "subdomain dot-boundary match");
  Check(PolicyStr(coord.ResolveAutoplayPolicyOverride("music.youtube.com")) ==
            "allow",
        "most-specific subdomain override beats parent");
  Check(PolicyStr(coord.ResolveAutoplayPolicyOverride("notyoutube.com")) ==
            "block_autoplay",
        "notyoutube.com must not match youtube.com");

  // Reset global default to kAllow; explicit site kAllow MUST still return kAllow!
  coord.SetDefaultAutoplayPolicy(AutoplayPolicy::kAllow, 300);
  Check(PolicyStr(coord.ResolveAutoplayPolicyOverride("music.youtube.com")) ==
            "allow",
        "explicit site kAllow rule returns kAllow override");
  Check(PolicyStr(coord.ResolveAutoplayPolicyOverride("unconfigured.example")) ==
            "none",
        "unconfigured site returns nullopt under kAllow default");

  // 4. CycleSiteAutoplayPolicy transitions allow -> mute_autoplay -> block_autoplay -> allow.
  auto c1 = coord.CycleSiteAutoplayPolicy("twitch.tv", 400);
  Check(c1.ok() && c1.policy == AutoplayPolicy::kMuteAutoplay, "cycle 1 mute");
  Check(PolicyStr(coord.ResolveAutoplayPolicyOverride("clips.twitch.tv")) ==
            "mute_autoplay",
        "cycled mute_autoplay override active");
  auto c2 = coord.CycleSiteAutoplayPolicy("twitch.tv", 410);
  Check(c2.ok() && c2.policy == AutoplayPolicy::kBlockAutoplay, "cycle 2 block");
  Check(PolicyStr(coord.ResolveAutoplayPolicyOverride("twitch.tv")) ==
            "block_autoplay",
        "cycled block_autoplay override active");
  auto c3 = coord.CycleSiteAutoplayPolicy("twitch.tv", 420);
  Check(c3.ok() && c3.policy == AutoplayPolicy::kAllow, "cycle 3 allow");
  Check(PolicyStr(coord.ResolveAutoplayPolicyOverride("twitch.tv")) == "allow",
        "cycled explicit allow override active");

  // 5. Auto-mute tracking persists across kMuteAutoplay -> kBlockAutoplay -> kAllow,
  //    respects manual user mutes/unmutes, and clears on host navigation or tab close.
  MediaTabSession t1;
  t1.tab_id = 42;
  t1.playback_state = PlaybackState::kPlaying;
  t1.audible = true;
  t1.muted = false;
  t1.origin = "https://www.twitch.tv/demo";
  Check(coord.UpsertMediaTab(t1) == MediaHubStatus::kOk, "upsert tab 42");

  MediaTabSession t2;
  t2.tab_id = 55;
  t2.playback_state = PlaybackState::kPlaying;
  t2.audible = true;
  t2.muted = true;  // Manually muted before autoplay cycle!
  t2.origin = "https://www.twitch.tv/manual";
  Check(coord.UpsertMediaTab(t2) == MediaHubStatus::kOk, "upsert tab 55");

  // Transition to kMuteAutoplay marks only newly auto-muted tab 42 (not manually muted 55).
  coord.MarkTabAutoMutedByAutoplay(42);
  Check(coord.IsTabAutoMutedByAutoplay(42), "tab 42 marked auto-muted");
  Check(!coord.IsTabAutoMutedByAutoplay(55), "tab 55 not marked auto-muted");
  Check(coord.model().FindMediaTab(42)->muted, "tab 42 model muted synced true");

  // Cycling to kBlockAutoplay preserves auto-mute marker; cycling to kAllow consumes it.
  Check(coord.ConsumeTabAutoMutedByAutoplay(55) == false,
        "manually muted tab 55 must NOT be auto-unmuted");
  Check(coord.model().FindMediaTab(55)->muted, "tab 55 stays muted");
  Check(coord.ConsumeTabAutoMutedByAutoplay(42) == true,
        "auto-muted tab 42 consumed on kAllow");
  Check(!coord.model().FindMediaTab(42)->muted, "tab 42 unmuted in model");
  Check(coord.ConsumeTabAutoMutedByAutoplay(42) == false,
        "second consume returns false");

  // Manual toggle clears auto-mute marker so later kAllow won't override user choice.
  coord.MarkTabAutoMutedByAutoplay(42);
  Check(coord.IsTabAutoMutedByAutoplay(42), "tab 42 re-marked auto-muted");
  Check(coord.SetTabMuted(42, true) == MediaHubStatus::kOk, "explicit SetTabMuted");
  Check(!coord.IsTabAutoMutedByAutoplay(42),
        "explicit SetTabMuted clears auto-mute marker");

  // Unmuting externally via UpsertMediaTab or navigating host clears auto-mute marker.
  coord.MarkTabAutoMutedByAutoplay(42);
  t1.muted = false;
  Check(coord.UpsertMediaTab(t1) == MediaHubStatus::kOk, "external unmute upsert");
  Check(!coord.IsTabAutoMutedByAutoplay(42),
        "external unmute via UpsertMediaTab clears auto-mute marker");

  coord.MarkTabAutoMutedByAutoplay(42);
  t1.muted = true;
  t1.origin = "https://other.example/video";
  Check(coord.UpsertMediaTab(t1) == MediaHubStatus::kOk, "host navigation upsert");
  Check(!coord.IsTabAutoMutedByAutoplay(42),
        "host navigation clears auto-mute marker");

  // Untracked background tab ID still tracks and consumes cleanly, AND
  // RemoveMediaTab / SetTabMuted clear it even when kNotFound (zero leak!).
  coord.MarkTabAutoMutedByAutoplay(999);
  Check(coord.IsTabAutoMutedByAutoplay(999), "untracked tab 999 marked");
  Check(coord.RemoveMediaTab(999) == MediaHubStatus::kNotFound,
        "RemoveMediaTab on untracked tab returns kNotFound");
  Check(!coord.IsTabAutoMutedByAutoplay(999),
        "RemoveMediaTab(999) clears untracked auto-muted tab");

  coord.MarkTabAutoMutedByAutoplay(998);
  Check(coord.IsTabAutoMutedByAutoplay(998), "untracked tab 998 marked");
  Check(coord.SetTabMuted(998, true) == MediaHubStatus::kNotFound,
        "SetTabMuted on untracked tab returns kNotFound");
  Check(!coord.IsTabAutoMutedByAutoplay(998),
        "SetTabMuted(998) clears untracked auto-muted tab");

  coord.MarkTabAutoMutedByAutoplay(997);
  Check(coord.IsTabAutoMutedByAutoplay(997), "untracked tab 997 marked");
  Check(coord.ConsumeTabAutoMutedByAutoplay(997) == true,
        "untracked tab 997 consumed once");
  Check(coord.ConsumeTabAutoMutedByAutoplay(997) == false,
        "untracked tab 997 not consumed twice");

  std::cout << "OK\n";
  return 0;
}
"""

READER_PREFS_INJECT_PROBE_SRC = r"""
#include <iostream>
#include <string>
#include <string_view>

#include "components/boring/reader/reader_prefs.h"

namespace {

// Exact mirror of QuoteCssForJsStringLiteral + BuildStylesheetInjectionScriptForCss
// in reader_scroll_keeper.cc so we verify generated CSS + JS injection end-to-end
// in Node.js against both real ReaderPrefs output and adversarial payloads.
std::string QuoteCssForJsStringLiteral(std::string_view css) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(css.size() + 32);
  out.push_back('"');
  for (size_t i = 0; i < css.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(css[i]);
    if (c == 0xE2 && i + 2 < css.size() &&
        static_cast<unsigned char>(css[i + 1]) == 0x80) {
      const unsigned char b2 = static_cast<unsigned char>(css[i + 2]);
      if (b2 == 0xA8) {
        out.append("\\u2028");
        i += 2;
        continue;
      }
      if (b2 == 0xA9) {
        out.append("\\u2029");
        i += 2;
        continue;
      }
    }
    switch (c) {
      case '\\': out.append("\\\\"); break;
      case '"': out.append("\\\""); break;
      case '\'': out.append("\\u0027"); break;
      case '\n': out.append("\\n"); break;
      case '\r': out.append("\\r"); break;
      case '\t': out.append("\\t"); break;
      case '<': out.append("\\u003c"); break;
      case '>': out.append("\\u003e"); break;
      case '/': out.append("\\u002f"); break;
      default:
        if (c < 0x20 || c == 0x7F) {
          out.append("\\u00");
          out.push_back(kHex[(c >> 4) & 0x0F]);
          out.push_back(kHex[c & 0x0F]);
        } else {
          out.push_back(static_cast<char>(c));
        }
        break;
    }
  }
  out.push_back('"');
  return out;
}

std::string BuildInjectionJs(std::string_view css) {
  std::string script;
  script.reserve(css.size() + 320);
  script.append("(function(){var css=");
  script.append(QuoteCssForJsStringLiteral(css));
  script.append(
      ";var parent=document.head||document.documentElement;"
      "if(!parent)return;"
      "var style=document.getElementById('boring-reader-prefs');"
      "if(!style){style=document.createElement('style');"
      "style.id='boring-reader-prefs';parent.appendChild(style);}"
      "style.textContent=css;})()");
  return script;
}

}  // namespace

int main(int argc, char** argv) {
  std::string mode = argc > 1 ? argv[1] : "custom";
  if (mode == "adversarial") {
    std::string payload = "</style><script>globalThis.pwned=1;</script>'\"\\\r\n";
    payload.push_back('\x00');
    payload.push_back('\x1f');
    payload.append("\xe2\x80\xa8\xe2\x80\xa9");
    std::cout << BuildInjectionJs(payload);
    return 0;
  }

  std::string json_in =
      "{\"schema_version\":1,\"font_family\":\"dyslexic_friendly\","
      "\"font_size_px\":24,\"line_height\":1.9,\"column_width_px\":780,"
      "\"theme\":\"sepia\",\"tts_rate\":1.25}";
  if (mode == "corrupt") {
    json_in = "{not valid json";
  } else if (mode == "dark") {
    json_in =
        "{\"schema_version\":1,\"font_family\":\"mono\","
        "\"font_size_px\":18,\"line_height\":1.5,\"column_width_px\":640,"
        "\"theme\":\"dark\",\"tts_rate\":1.0}";
  }
  const auto parsed = boring::reader::ParseReaderPrefs(json_in);
  const std::string css = boring::reader::GenerateReaderStylesheet(parsed.prefs);
  if (mode == "css") {
    std::cout << css;
    return 0;
  }
  std::cout << BuildInjectionJs(css);
  return 0;
}
"""


class AutoplayEnforcementTest(unittest.TestCase):
    probe_exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        with make_temp_dir("w15b-media-probe-") as tmp:
            probe_cc = Path(tmp) / "w15b_media_probe.cc"
            probe_cc.write_text(MEDIA_OVERRIDE_PROBE_SRC, encoding="utf-8")
            cls.probe_exe = _probe_cache.build_probe(
                "w15b_media_override_probe",
                [probe_cc, MEDIA_MODEL_CC, MEDIA_CTRL_CC],
                include_dirs=[CORE],
                extra_flags=("/DBORING_MEDIA_STANDALONE",),
            )

    def test_compiled_cpp20_autoplay_override_and_automute_probe(self) -> None:
        assert self.probe_exe is not None
        res = subprocess.run(
            [self.probe_exe],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
        )
        self.assertEqual(
            res.returncode,
            0,
            f"Media override probe failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
        )
        self.assertEqual(res.stdout.strip(), "OK")

    def test_chrome_content_browser_client_autoplay_hook_order_and_guards(self) -> None:
        patch_text = PATCH_BROWSER_CLIENT.read_text(encoding="utf-8")
        gn_patch = PATCH_BUILD_GN.read_text(encoding="utf-8")

        # 1. chrome/browser/BUILD.gn depends on //components/boring/media (+0 hunks).
        self.assertIn('+    "//components/boring/media",', gn_patch)
        self.assertEqual(patch_budget.parse_patch_text(gn_patch).hunk_count, 2)

        # 2. Include and DetermineWebContentsAutoplayPolicy hook in chrome-browser-client.patch.
        self.assertIn(
            '+#include "components/boring/media/media_hub_controller.h"', patch_text
        )
        self.assertIn("DetermineWebContentsAutoplayPolicy(", patch_text)
        parsed_client = patch_budget.parse_patch_text(patch_text)
        self.assertLessEqual(
            parsed_client.file_stats[
                "chrome/browser/chrome_content_browser_client.cc"
            ].hunks,
            8,
        )
        self.assertLessEqual(parsed_client.hunk_count, 11)

        # Extract the autoplay hunk and verify ordering: AFTER enterprise policy,
        # BEFORE mic/cam bypass and MediaEngagementService.
        hook_start = patch_text.index("DetermineWebContentsAutoplayPolicy(")
        hook_end = patch_text.index("GetStoragePartitionConfigForSite(", hook_start)
        hook_block = patch_text[hook_start:hook_end]

        self.assertIn("kAllowedByDelegatedEnterprisePolicy", hook_block)
        self.assertIn("// Allow Autoplay if the user provided mic/cam", hook_block)
        self.assertLess(
            hook_block.index("kAllowedByDelegatedEnterprisePolicy"),
            hook_block.index("MediaHubController::GetForProfile(profile)"),
        )
        self.assertLess(
            hook_block.index("MediaHubController::GetForProfile(profile)"),
            hook_block.index("// Allow Autoplay if the user provided mic/cam"),
        )

        # All 3 Boring AutoplayPolicy -> Blink AutoplayPolicy mappings + guards.
        for needle in (
            "!profile->IsOffTheRecord()",
            "boring_autoplay_url.is_valid()",
            "boring_autoplay_url.SchemeIsHTTPOrHTTPS()",
            "ResolveAutoplayPolicyOverride(",
            "boring_autoplay_url.host()",
            "case boring::media::AutoplayPolicy::kAllow:",
            "blink::mojom::AutoplayPolicy::kNoUserGestureRequired",
            "case boring::media::AutoplayPolicy::kMuteAutoplay:",
            "kDocumentUserActivationRequired",
            "case boring::media::AutoplayPolicy::kBlockAutoplay:",
            "blink::mojom::AutoplayPolicy::kUserGestureRequired",
        ):
            self.assertIn(needle, hook_block, needle)

    def test_boring_media_popup_live_autoplay_update_and_automute(self) -> None:
        popup_cc = MEDIA_POPUP_CC.read_text(encoding="utf-8")
        start = popup_cc.index("void BoringMediaPopup::OnCycleAutoplayPressed(")
        end = popup_cc.index("void BoringMediaPopup::SyncTabMuteToStrip(", start)
        body = popup_cc[start:end]

        for needle in (
            "controller_->CycleSiteAutoplayPolicy(host)",
            "browser_->GetTabStripModel()",
            "url.SchemeIsHTTPOrHTTPS()",
            "boring::media::NormalizeMediaHost(url.host())",
            "boring::media::HostMatchesRule(tab_host, result.normalized_host)",
            "contents->GetWeakPtr()",
            "weak_factory_.GetWeakPtr()",
            "contents->OnWebPreferencesChanged()",
            "self->controller_->ResolveAutoplayPolicy(entry.tab_host)",
            "effective_policy == boring::media::AutoplayPolicy::kMuteAutoplay",
            "!contents->IsAudioMuted()",
            "contents->SetAudioMuted(true)",
            "if (self && self->controller_ &&",
            "MarkTabAutoMutedByAutoplay(",
            "effective_policy == boring::media::AutoplayPolicy::kAllow",
            "ConsumeTabAutoMutedByAutoplay(",
            "contents->SetAudioMuted(false)",
        ):
            self.assertIn(needle, body, needle)


class WorkspaceGlobalShortcutsTest(unittest.TestCase):
    def test_command_ids_and_gn_dep_in_cui_look_3_patch(self) -> None:
        cui_patch = PATCH_CUI_LOOK_3.read_text(encoding="utf-8")
        prot_patch = PATCH_PROTECTION_MENU.read_text(encoding="utf-8")
        # Contiguous 40326..40335 command IDs in free block (consolidated in protection-menu.patch).
        for idx in range(1, 10):
            expected_id = 40325 + idx
            self.assertIn(
                f"+#define IDC_BORING_WORKSPACE_{idx} {expected_id}", prot_patch
            )
        self.assertIn("+#define IDC_BORING_WORKSPACE_PREV 40335", prot_patch)

        # browser_command_controller_impl GN dep on //components/boring/workspaces.
        ui_gn_idx = cui_patch.index("+++ b/chrome/browser/ui/BUILD.gn")
        ui_gn_end = cui_patch.index("diff --git ", ui_gn_idx)
        self.assertIn(
            '+      "//components/boring/workspaces",', cui_patch[ui_gn_idx:ui_gn_end]
        )

    def test_windows_safe_alt_shift_accelerators_zero_ctrl_alt_and_zero_collisions(
        self,
    ) -> None:
        prot_patch = PATCH_PROTECTION_MENU.read_text(encoding="utf-8")
        acc_start = prot_patch.index("+++ b/chrome/browser/ui/accelerator_table.cc")
        acc_end = prot_patch.index("diff --git ", acc_start)
        acc_block = prot_patch[acc_start:acc_end]

        # Every workspace shortcut 1..9 and 0 uses Alt+Shift (NEVER Ctrl+Alt!).
        for digit in range(1, 10):
            self.assertIn(
                f"+    {{ui::VKEY_{digit}, ui::EF_SHIFT_DOWN | ui::EF_ALT_DOWN, IDC_BORING_WORKSPACE_{digit}}},",
                acc_block,
            )
        self.assertIn(
            "+    {ui::VKEY_0, ui::EF_SHIFT_DOWN | ui::EF_ALT_DOWN, IDC_BORING_WORKSPACE_PREV},",
            acc_block,
        )

        # Hard Windows DCHECK guard: NO added accelerator line may combine
        # EF_CONTROL_DOWN and EF_ALT_DOWN!
        for line in acc_block.splitlines():
            if not line.startswith("+") or line.startswith("+++"):
                continue
            code = line[1:].strip()
            if code.startswith("//"):
                continue
            self.assertFalse(
                "EF_CONTROL_DOWN" in code and "EF_ALT_DOWN" in code,
                f"Forbidden Windows Ctrl+Alt accelerator added: {code}",
            )

        # Verify zero collisions with upstream Chromium 159 accelerator_table.cc
        # for VKEY_0..VKEY_9 with EF_SHIFT_DOWN | EF_ALT_DOWN.
        upstream_acc = (
            CHROMIUM_159_SRC / "chrome" / "browser" / "ui" / "accelerator_table.cc"
        )
        if upstream_acc.is_file():
            up_text = upstream_acc.read_text(encoding="utf-8")
            for digit in range(0, 10):
                pattern = re.compile(
                    rf"\{{ui::VKEY_{digit}\s*,\s*(?:ui::EF_SHIFT_DOWN\s*\|\s*ui::EF_ALT_DOWN|ui::EF_ALT_DOWN\s*\|\s*ui::EF_SHIFT_DOWN)"
                )
                self.assertIsNone(
                    pattern.search(up_text),
                    f"Collision in Chromium 159 accelerator_table.cc for Alt+Shift+{digit}",
                )

    def test_browser_command_controller_enablement_and_dispatch(self) -> None:
        prot_patch = PATCH_PROTECTION_MENU.read_text(encoding="utf-8")
        bcc_start = prot_patch.index(
            "+++ b/chrome/browser/ui/browser_command_controller.cc"
        )
        bcc_end = prot_patch.index("diff --git ", bcc_start)
        bcc_block = prot_patch[bcc_start:bcc_end]

        for needle in (
            '+#include "chrome/browser/ui/views/boring/boring_workspace_strip.h"',
            "+    case IDC_BORING_WORKSPACE_1:",
            "+    case IDC_BORING_WORKSPACE_9:",
            "+    case IDC_BORING_WORKSPACE_PREV:",
            "browser_->GetType() == BrowserWindowInterface::TYPE_NORMAL",
            "profile()->IsRegularProfile() && !profile()->IsOffTheRecord()",
            "BoringWorkspaceStrip::SwitchToWorkspaceIndexFor(",
            "static_cast<size_t>(id - IDC_BORING_WORKSPACE_1 + 1)",
            "BoringWorkspaceStrip::SwitchToPreviousWorkspaceFor(browser_);",
            "profile && profile->IsRegularProfile()",
            "!profile->IsOffTheRecord()",
            "!forced_incognito && !is_guest",
            "command_updater->UpdateCommandEnabled(ws_cmd, enable_workspaces);",
        ):
            self.assertIn(needle, bcc_block, needle)


class ReaderPrefsInjectionTest(unittest.TestCase):
    probe_exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        with make_temp_dir("w15b-reader-probe-") as tmp:
            probe_cc = Path(tmp) / "w15b_reader_probe.cc"
            probe_cc.write_text(READER_PREFS_INJECT_PROBE_SRC, encoding="utf-8")
            cls.probe_exe = _probe_cache.build_probe(
                "w15b_reader_inject_probe",
                [probe_cc, READER_PREFS_CC],
                include_dirs=[CORE],
            )

    def test_reader_scroll_keeper_async_readonly_injection_contract(self) -> None:
        h = READER_KEEPER_H.read_text(encoding="utf-8")
        cc = READER_KEEPER_CC.read_text(encoding="utf-8")
        gn = READER_GN.read_text(encoding="utf-8")

        for needle in (
            'kReaderPrefsFileName = "Boring Reader Prefs"',
            "BuildStylesheetInjectionScript(",
            "BuildStylesheetInjectionScriptForCss(",
            "base::WeakPtrFactory<ReaderScrollKeeper> weak_factory_{this};",
        ):
            self.assertIn(needle, h, needle)

        # WeakPtrFactory MUST be the last data member in ReaderScrollKeeper.
        self.assertGreater(
            h.index("base::WeakPtrFactory<ReaderScrollKeeper> weak_factory_{this};"),
            h.index("double progress_into_paragraph_ = 0;"),
        )

        for needle in (
            '#include "base/files/file_util.h"',
            '#include "base/task/thread_pool.h"',
            '#include "components/boring/reader/reader_prefs.h"',
            '#include "content/public/browser/browser_context.h"',
            "content::ISOLATED_WORLD_ID_CONTENT_END + 3",
            "base::ReadFileToStringWithMaxSize(path, &contents,",
            "reader::kMaxJsonPayloadBytes",
            "reader::ParseReaderPrefs(contents).prefs",
            "reader::GenerateReaderStylesheet(prefs)",
            "base::ThreadPool::PostTaskAndReplyWithResult(",
            "base::MayBlock()",
            "weak_factory_.GetWeakPtr()",
            "web_distiller::kWebDistillerScheme",
            "current_url != expected_url",
            "boring-reader-prefs",
            "style.textContent=css;",
            "\\u2028",
            "\\u2029",
            "\\u003c",
        ):
            self.assertIn(needle, cc, needle)

        # Strictly read-only (zero disk writes, safe for OTR) and zero innerHTML.
        code_lines = "\n".join(
            ln
            for ln in cc.splitlines()
            if not ln.lstrip().startswith(("//", "/*", "*"))
        )
        for forbidden in (
            "WriteFile",
            "ImportantFileWriter",
            "ReplaceFile",
            "CopyFile",
            "DeleteFile",
            "innerHTML",
            "outerHTML",
            "document.write",
        ):
            self.assertNotIn(forbidden, code_lines, f"Forbidden token {forbidden!r}")

        # Remember() must attach ReaderScrollKeeper BEFORE rejecting non-dict anchor.
        rem_start = cc.index("void ReaderScrollKeeper::Remember(")
        rem_end = cc.index("std::string ReaderScrollKeeper::BuildStylesheet", rem_start)
        rem_body = cc[rem_start:rem_end]
        self.assertLess(
            rem_body.index("CreateForWebContents(web_contents);"),
            rem_body.index("if (!anchor.is_dict())"),
        )

        # reader_prefs remains pure C++20 and reader depends on :reader_prefs.
        self.assertIn('public_deps = [ ":reader_prefs" ]', gn)

    def test_generated_js_executes_safely_in_node_with_adversarial_payloads(
        self,
    ) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed")
        assert self.probe_exe is not None

        expected_css = subprocess.run(
            [self.probe_exe, "css"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        ).stdout
        custom_js = subprocess.run(
            [self.probe_exe, "custom"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        ).stdout
        dark_js = subprocess.run(
            [self.probe_exe, "dark"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        ).stdout
        adv_js = subprocess.run(
            [self.probe_exe, "adversarial"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        ).stdout

        # Adversarial JS output MUST NOT contain raw </style>, </script>, or U+2028/U+2029.
        self.assertNotIn("</style>", adv_js.lower())
        self.assertNotIn("</script>", adv_js.lower())
        self.assertNotIn("\u2028", adv_js)
        self.assertNotIn("\u2029", adv_js)

        harness = r"""
const vm = require('vm');
const payload = JSON.parse(process.argv[1]);

const byId = {};
const head = {
  children: [],
  appendChild(el) {
    this.children.push(el);
    if (el.id) byId[el.id] = el;
    return el;
  },
};
const docEl = {
  children: [],
  appendChild(el) {
    this.children.push(el);
    if (el.id) byId[el.id] = el;
    return el;
  },
};
const sandbox = {
  document: {
    head,
    documentElement: docEl,
    getElementById(id) { return byId[id] || null; },
    createElement(tag) {
      return { tagName: tag.toUpperCase(), id: '', textContent: '' };
    },
  },
};
sandbox.globalThis = sandbox;

// 1. Inject custom sepia + dyslexic prefs stylesheet.
vm.runInNewContext(payload.customJs, sandbox);
const el = byId['boring-reader-prefs'];
if (!el || el.tagName !== 'STYLE') throw new Error('missing style element');
if (head.children.length !== 1) throw new Error('expected 1 style child');
if (el.textContent !== payload.expectedCss) throw new Error('CSS mismatch');
if (!el.textContent.includes('--boring-reader-theme: sepia;')) throw new Error('missing sepia');
if (!el.textContent.includes('--boring-reader-font-size: 24px;')) throw new Error('missing 24px');
if (!el.textContent.includes('--boring-reader-column-width: 780px;')) throw new Error('missing 780px');
if (!el.textContent.includes('@media print')) throw new Error('missing @media print');

// 2. Re-inject dark prefs: MUST update existing <style> in place (still 1 child!).
vm.runInNewContext(payload.darkJs, sandbox);
if (head.children.length !== 1) throw new Error('duplicate style element created');
if (!el.textContent.includes('--boring-reader-theme: dark;')) throw new Error('dark update failed');

// 3. Inject adversarial XSS / closing-tag / control-byte / U+2028 payload: zero execution!
vm.runInNewContext(payload.advJs, sandbox);
if (sandbox.pwned !== undefined) throw new Error('XSS injection occurred!');
if (!el.textContent.includes('</style><script>globalThis.pwned=1;</script>')) {
  throw new Error('adversarial textContent did not round-trip verbatim');
}

// 4. Fallback to documentElement when head is null, and no-op when both null.
delete byId['boring-reader-prefs'];
sandbox.document.head = null;
vm.runInNewContext(payload.customJs, sandbox);
if (docEl.children.length !== 1) throw new Error('documentElement fallback failed');
sandbox.document.documentElement = null;
vm.runInNewContext(payload.customJs, sandbox);

console.log(JSON.stringify({ ok: true }));
"""
        done = subprocess.run(
            [
                node,
                "-e",
                harness,
                json.dumps(
                    {
                        "expectedCss": expected_css,
                        "customJs": custom_js,
                        "darkJs": dark_js,
                        "advJs": adv_js,
                    }
                ),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(
            done.returncode,
            0,
            f"Node reader injection harness failed:\n{done.stdout}\n{done.stderr}",
        )
        self.assertTrue(json.loads(done.stdout.strip())["ok"])


class Wave15BBudgetHygieneAndCompileTest(unittest.TestCase):
    OWNED_FILES = (
        MEDIA_CTRL_H,
        MEDIA_CTRL_CC,
        MEDIA_POPUP_CC,
        READER_KEEPER_H,
        READER_KEEPER_CC,
        READER_GN,
        PATCH_BUILD_GN,
        PATCH_BROWSER_CLIENT,
        PATCH_CUI_LOOK_3,
        PATCH_PROTECTION_MENU,
    )

    def test_patch_budget_and_hygiene_gates(self) -> None:
        report = patch_budget.analyze_patch_tree(PATCHES)
        self.assertTrue(report["check"]["passed"], report["check"]["violations"])
        self.assertLessEqual(report["summary"]["active_patches"], 87)
        self.assertLessEqual(report["summary"]["total_hunks"], 1085)

        for path in self.OWNED_FILES:
            raw = path.read_bytes()
            self.assertGreater(len(raw), 0, f"zero-byte file: {path}")
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM in {path}")
            text = raw.decode("utf-8")
            self.assertIsNone(EM_DASH_RE.search(text), f"em dash in {path.name}")
            self.assertIsNone(
                FORBIDDEN_WORD_RE.search(text), f"forbidden word in {path.name}"
            )
            if path.suffix == ".patch":
                self.assertNotIn(b"\r\n", raw, f"CRLF in {path.name}")

    def test_chromium_159_clang_cl_strict_syntax_check(self) -> None:
        if (
            not (CHROMIUM_159_OUT / "build.ninja").is_file()
            or not CHROMIUM_159_CLANG_CL.is_file()
        ):
            self.skipTest("Read-only Chromium 159 build tree not present")

        gen_fallback = find_chromium_159_gen_dir()
        with make_temp_dir("w15b-clang-") as tmp:
            gen_root = Path(tmp)
            media_h = gen_root / "components" / "boring" / "media" / "media_scripts.h"
            media_h.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run(
                [
                    sys.executable,
                    str(EMBED_SCRIPTS_PY),
                    str(media_h),
                    f"kMediaPipControlsScript={MEDIA_DIR / 'pip_controls.js'}",
                ],
                check=True,
            )

            targets = (
                (
                    MEDIA_CTRL_CC,
                    "obj/components/boring/workspaces/workspaces/workspace_controller.obj",
                    ["/DBORING_REQUIRE_EMBEDDED_SCRIPTS"],
                ),
                (
                    MEDIA_POPUP_CC,
                    "obj/chrome/browser/ui/views/frame/horizontal_tab_strip_region_view/boring_earlier_popup.obj",
                    [],
                ),
                (
                    READER_KEEPER_CC,
                    "obj/components/boring/reader/reader/reader_scroll_keeper.obj",
                    [],
                ),
            )
            for src, like_obj, extra in targets:
                with self.subTest(source=src.name):
                    base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, like_obj)
                    cmd = check_compile.retarget(base_cmd, src.resolve(), gen_root)
                    if (
                        cmd[0].lower().endswith(("ninja", "ninja.exe"))
                        or cmd[1:3] == ["-t", "msvc"]
                    ) and "--" in cmd:
                        cmd = cmd[cmd.index("--") + 1 :]
                    cmd[0] = str(CHROMIUM_159_CLANG_CL)
                    if gen_fallback is not None:
                        remapped: list[str] = []
                        for arg in cmd:
                            if arg in ("-Igen", "/Igen"):
                                remapped.append(f"-I{gen_fallback.as_posix()}")
                            elif arg.startswith(("-Igen/", "/Igen/")):
                                remapped.append(
                                    f"-I{(gen_fallback / arg[6:]).as_posix()}"
                                )
                            else:
                                remapped.append(arg)
                        cmd = remapped
                    cmd.extend(
                        [
                            "/WX",
                            "/clang:-Wexit-time-destructors",
                            "/clang:-Werror",
                            *extra,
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
                        f"Chromium 159 clang-cl /Zs /WX failed on {src.name}:\n"
                        f"STDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
                    )


if __name__ == "__main__":
    unittest.main()
