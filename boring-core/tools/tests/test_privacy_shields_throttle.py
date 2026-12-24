#!/usr/bin/env python3
"""Offline tests for PrivacyShieldsThrottle (Chromium 159 NavigationThrottle).

Verifies:
  - Real Chromium 159 clang-cl /Zs /WX (-Wall -Wextra -Wno-unused-parameter
    -Wexit-time-destructors -Werror) compilation of privacy_shields_throttle.cc
    against Chromium 159 headers (with zero standalone guards)
  - Standalone C++20 clang-cl /Zs /WX compilation (-Wall -Wextra
    -Wexit-time-destructors -Werror) and compiled C++20 execution probe running
    the real production privacy_shields_throttle.cc + privacy_shields_v2.cc:
      * Local-Network / Private-IP Port-Scan Blocker in WillStartRequest and
        WillRedirectRequest (blocks public/opaque/subframe/redirect probes to
        loopback, RFC1918, CGNAT, IMDS metadata, IPv6 ULA/link-local/mapped,
        .local/.internal, obfuscated IPv4; allows browser omnibox/bookmarks,
        local-to-local, private-to-same-private, and exact developer allowlist;
        returns CANCEL_AND_IGNORE on prerenders and BLOCK_REQUEST otherwise)
      * Stateful Bounce-Tracker Ledger recording on primary-main-frame
        cross-site redirects (brief stateful hops recorded, grace-window purge
        planning, stateless deferral metadata, same-site / long-dwell /
        subframe / user-engaged / allowlisted exemptions)
      * Cross-Site Referer Privacy Trimmer and non-weakening ReferrerPolicy
        tightening (cross-site origin trimming, strict no-cross-site mode,
        HTTPS->HTTP downgrade strip, tracker source/dest/intermediate-hop
        strip, same-site tracking-param sanitization, never inventing referer)
  - BUILD.gn dep hygiene (privacy_shields_v2 remains strictly standalone)
  - Zero Chromium patches touched, zero network calls, zero UI-thread disk I/O,
    zero logging, zero em dashes, zero forbidden tokens, and strict
    security_audit.py green.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_privacy_shields_throttle.py
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
CORE = TESTS.parents[1]
REPO = CORE.parent
TOOLS = CORE / "tools"
PRIVACY_DIR = CORE / "components" / "boring" / "privacy"
THROTTLE_H = PRIVACY_DIR / "privacy_shields_throttle.h"
THROTTLE_CC = PRIVACY_DIR / "privacy_shields_throttle.cc"
SHIELDS_H = PRIVACY_DIR / "privacy_shields_v2.h"
SHIELDS_CC = PRIVACY_DIR / "privacy_shields_v2.cc"
PRIVACY_GN = PRIVACY_DIR / "BUILD.gn"
PATCHES_DIR = CORE / "patches"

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
LIKE_THROTTLE_OBJ = "obj/components/boring/privacy/privacy/tracking_param_throttle.obj"

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402

PROBE_SOURCE = r"""
#include <cstdint>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/privacy/privacy_shields_throttle.h"

namespace {

using boring::EvaluateShieldsNavigation;
using boring::PrivacyShieldsThrottleAction;
using boring::ShieldReferrerPolicy;
using boring::ShieldsNavigationDecision;
using boring::ShieldsNavigationInput;
using boring::TightenReferrerPolicy;
namespace priv = boring::privacy;

std::string HexDecode(std::string_view hex) {
  if (hex == "-") {
    return {};
  }
  auto val = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  std::string out;
  out.reserve(hex.size() / 2);
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    const int hi = val(hex[i]);
    const int lo = val(hex[i + 1]);
    if (hi < 0 || lo < 0) return {};
    out.push_back(static_cast<char>((hi << 4) | lo));
  }
  return out;
}

std::string HexEncode(std::string_view text) {
  if (text.empty()) {
    return "-";
  }
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(text.size() * 2);
  for (unsigned char c : text) {
    out.push_back(kHex[(c >> 4) & 0xFu]);
    out.push_back(kHex[c & 0xFu]);
  }
  return out;
}

std::string JsonEscape(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 8);
  for (unsigned char c : s) {
    switch (c) {
      case '"': out.append("\\\""); break;
      case '\\': out.append("\\\\"); break;
      case '\n': out.append("\\n"); break;
      case '\r': out.append("\\r"); break;
      case '\t': out.append("\\t"); break;
      default:
        if (c < 0x20u) {
          out.push_back('?');
        } else {
          out.push_back(static_cast<char>(c));
        }
        break;
    }
  }
  return out;
}

std::vector<std::string> SplitCsv(std::string_view s) {
  std::vector<std::string> out;
  if (s.empty()) {
    return out;
  }
  size_t pos = 0;
  while (pos <= s.size()) {
    const size_t comma = s.find(',', pos);
    const std::string_view part =
        (comma == std::string_view::npos) ? s.substr(pos)
                                          : s.substr(pos, comma - pos);
    if (!part.empty()) {
      out.emplace_back(part);
    }
    if (comma == std::string_view::npos) {
      break;
    }
    pos = comma + 1;
  }
  return out;
}

ShieldReferrerPolicy ParsePolicy(std::string_view name) {
  if (name == "always") return ShieldReferrerPolicy::kAlways;
  if (name == "default") return ShieldReferrerPolicy::kDefault;
  if (name == "no_referrer_when_downgrade")
    return ShieldReferrerPolicy::kNoReferrerWhenDowngrade;
  if (name == "never") return ShieldReferrerPolicy::kNever;
  if (name == "origin") return ShieldReferrerPolicy::kOrigin;
  if (name == "origin_when_cross_origin")
    return ShieldReferrerPolicy::kOriginWhenCrossOrigin;
  if (name == "strict_origin_when_cross_origin")
    return ShieldReferrerPolicy::kStrictOriginWhenCrossOrigin;
  if (name == "same_origin") return ShieldReferrerPolicy::kSameOrigin;
  if (name == "strict_origin") return ShieldReferrerPolicy::kStrictOrigin;
  return ShieldReferrerPolicy::kDefault;
}

std::string_view PolicyToString(ShieldReferrerPolicy policy) {
  switch (policy) {
    case ShieldReferrerPolicy::kAlways: return "always";
    case ShieldReferrerPolicy::kDefault: return "default";
    case ShieldReferrerPolicy::kNoReferrerWhenDowngrade:
      return "no_referrer_when_downgrade";
    case ShieldReferrerPolicy::kNever: return "never";
    case ShieldReferrerPolicy::kOrigin: return "origin";
    case ShieldReferrerPolicy::kOriginWhenCrossOrigin:
      return "origin_when_cross_origin";
    case ShieldReferrerPolicy::kStrictOriginWhenCrossOrigin:
      return "strict_origin_when_cross_origin";
    case ShieldReferrerPolicy::kSameOrigin: return "same_origin";
    case ShieldReferrerPolicy::kStrictOrigin: return "strict_origin";
  }
  return "default";
}

std::string_view ActionToString(PrivacyShieldsThrottleAction action) {
  switch (action) {
    case PrivacyShieldsThrottleAction::kProceed: return "proceed";
    case PrivacyShieldsThrottleAction::kBlockRequest: return "block_request";
    case PrivacyShieldsThrottleAction::kCancelAndIgnore:
      return "cancel_and_ignore";
  }
  return "proceed";
}

priv::RefererPolicyMode ParseMode(std::string_view name) {
  if (name == "no_cross_site") return priv::RefererPolicyMode::kNoCrossSiteReferer;
  if (name == "never") return priv::RefererPolicyMode::kNeverSendReferer;
  return priv::RefererPolicyMode::kStrictOriginCrossSite;
}

}  // namespace

int main() {
  priv::BounceTrackerLedger ledger;
  priv::LocalNetworkPolicy lna_policy;
  priv::RefererPolicyConfig referer_config;

  std::string line;
  while (std::getline(std::cin, line)) {
    if (line.empty()) {
      continue;
    }
    std::istringstream iss(line);
    std::string cmd;
    iss >> cmd;

    if (cmd == "RESET") {
      ledger.Clear();
      lna_policy = {};
      referer_config = {};
      std::cout << HexEncode("{\"ok\":true}") << "\n";
    } else if (cmd == "SET_LNA") {
      int enabled = 1;
      std::string allow_origins_hex;
      std::string allow_rules_hex;
      iss >> enabled >> allow_origins_hex >> allow_rules_hex;
      lna_policy = {};
      lna_policy.enabled = (enabled != 0);
      lna_policy.allowed_initiator_origins =
          SplitCsv(HexDecode(allow_origins_hex));
      for (const std::string& entry : SplitCsv(HexDecode(allow_rules_hex))) {
        const size_t sep = entry.find('|');
        priv::LocalNetworkAllowRule rule;
        if (sep == std::string::npos) {
          rule.initiator_origin = entry;
        } else {
          rule.initiator_origin = entry.substr(0, sep);
          rule.target_origin = entry.substr(sep + 1);
        }
        lna_policy.allow_rules.push_back(std::move(rule));
      }
      std::cout << HexEncode("{\"ok\":true}") << "\n";
    } else if (cmd == "SET_REF") {
      std::string mode_str;
      int strip_trackers = 1;
      int strip_params = 1;
      std::string extra_hex;
      iss >> mode_str >> strip_trackers >> strip_params >> extra_hex;
      referer_config = {};
      referer_config.mode = ParseMode(mode_str);
      referer_config.strip_on_tracker_hops = (strip_trackers != 0);
      referer_config.strip_tracking_params_same_site = (strip_params != 0);
      referer_config.extra_tracker_hosts = SplitCsv(HexDecode(extra_hex));
      std::cout << HexEncode("{\"ok\":true}") << "\n";
    } else if (cmd == "INTERACT") {
      std::string url_hex;
      int64_t ts_ms = 0;
      iss >> url_hex >> ts_ms;
      const bool ok = ledger.RecordUserInteraction(HexDecode(url_hex), ts_ms);
      std::cout << HexEncode(ok ? "{\"ok\":true}" : "{\"ok\":false}") << "\n";
    } else if (cmd == "ALLOW_BOUNCE") {
      std::string url_hex;
      iss >> url_hex;
      const bool ok = ledger.AddAllowlistedSite(HexDecode(url_hex));
      std::cout << HexEncode(ok ? "{\"ok\":true}" : "{\"ok\":false}") << "\n";
    } else if (cmd == "COLLECT") {
      int64_t now_ms = 0;
      int consume = 1;
      iss >> now_ms >> consume;
      const auto due =
          ledger.CollectSitesDueForStoragePurge(now_ms, consume != 0);
      std::ostringstream js;
      js << "{\"count\":" << due.size() << ",\"sites\":[";
      for (size_t i = 0; i < due.size(); ++i) {
        if (i > 0) js << ",";
        js << "{\"site\":\"" << JsonEscape(due[i].site)
           << "\",\"origin\":\"" << JsonEscape(due[i].registrable_origin)
           << "\",\"bounce_count\":" << due[i].bounce_count << "}";
      }
      js << "],\"pending\":" << ledger.PendingBounceCount() << "}";
      std::cout << HexEncode(js.str()) << "\n";
    } else if (cmd == "TIGHTEN") {
      std::string cur_str;
      std::string mode_str;
      iss >> cur_str >> mode_str;
      const ShieldReferrerPolicy res =
          TightenReferrerPolicy(ParsePolicy(cur_str), ParseMode(mode_str));
      std::ostringstream js;
      js << "{\"policy\":\"" << PolicyToString(res) << "\"}";
      std::cout << HexEncode(js.str()) << "\n";
    } else if (cmd == "EVAL") {
      ShieldsNavigationInput in;
      int is_redir = 0;
      int is_primary = 1;
      int is_main = 1;
      int is_prerender = 0;
      int is_renderer = 1;
      int is_history = 0;
      int has_init = 0;
      int init_opaque = 0;
      int init_webui = 0;
      int accessed_storage = 0;
      std::string target_hex;
      std::string init_hex;
      std::string prev_hex;
      std::string bounce_init_hex;
      std::string ref_url_hex;
      std::string ref_pol_str;
      int64_t now_ms = 0;
      int64_t dwell_ms = 0;
      int use_ledger = 1;
      iss >> is_redir >> is_primary >> is_main >> is_prerender >> is_renderer
          >> is_history >> has_init >> init_opaque >> init_webui >> target_hex
          >> init_hex >> prev_hex >> bounce_init_hex >> ref_url_hex
          >> ref_pol_str >> now_ms >> dwell_ms >> accessed_storage >> use_ledger;

      in.is_redirect = (is_redir != 0);
      in.is_in_primary_main_frame = (is_primary != 0);
      in.is_in_main_frame = (is_main != 0);
      in.is_in_prerendered_main_frame = (is_prerender != 0);
      in.is_renderer_initiated = (is_renderer != 0);
      in.is_history = (is_history != 0);
      in.has_initiator_origin = (has_init != 0);
      in.initiator_is_opaque = (init_opaque != 0);
      in.initiator_is_browser_webui = (init_webui != 0);
      in.target_url = HexDecode(target_hex);
      in.initiator_origin = HexDecode(init_hex);
      in.previous_hop_url = HexDecode(prev_hex);
      in.bounce_initiator_url = HexDecode(bounce_init_hex);
      in.current_referrer_url = HexDecode(ref_url_hex);
      in.current_referrer_policy = ParsePolicy(ref_pol_str);
      in.now_ms = now_ms;
      in.hop_dwell_ms = dwell_ms;
      in.hop_accessed_storage = (accessed_storage != 0);

      const ShieldsNavigationDecision dec = EvaluateShieldsNavigation(
          in, lna_policy, referer_config,
          use_ledger != 0 ? &ledger : nullptr);

      std::ostringstream js;
      js << "{\"action\":\"" << ActionToString(dec.action)
         << "\",\"evaluated_lna\":" << (dec.evaluated_lna ? "true" : "false")
         << ",\"lna_allowed\":" << (dec.lna_result.allowed ? "true" : "false")
         << ",\"lna_decision\":\""
         << priv::LocalNetworkDecisionToString(dec.lna_result.decision)
         << "\",\"evaluated_referer\":"
         << (dec.evaluated_referer ? "true" : "false")
         << ",\"should_update_referrer\":"
         << (dec.should_update_referrer ? "true" : "false")
         << ",\"updated_referrer_url\":\""
         << JsonEscape(dec.updated_referrer_url)
         << "\",\"updated_referrer_policy\":\""
         << PolicyToString(dec.updated_referrer_policy)
         << "\",\"referer_action\":\""
         << priv::RefererActionToString(dec.referer_result.action)
         << "\",\"evaluated_bounce\":"
         << (dec.evaluated_bounce ? "true" : "false")
         << ",\"bounce_outcome\":\""
         << priv::BounceRecordOutcomeToString(dec.bounce_outcome)
         << "\",\"recorded_hop_url\":\""
         << JsonEscape(dec.recorded_bounce_event.hop_url)
         << "\",\"pending_bounces\":" << ledger.PendingBounceCount() << "}";
      std::cout << HexEncode(js.str()) << "\n";
    } else {
      std::cout << HexEncode("{\"error\":\"unknown_cmd\"}") << "\n";
    }
  }
  return 0;
}
"""


def to_hex(text: str | bytes) -> str:
    raw = text.encode("utf-8") if isinstance(text, str) else text
    return raw.hex() if raw else "-"


def from_hex(text: str) -> str:
    return "" if text == "-" else bytes.fromhex(text).decode("utf-8")


def find_clang_cl() -> Path | None:
    if CHROMIUM_159_CLANG_CL.is_file():
        return CHROMIUM_159_CLANG_CL
    found = shutil.which("clang-cl")
    return Path(found) if found else None


def find_chromium_159_gen_dir() -> Path | None:
    if (
        CHROMIUM_159_FALLBACK_GEN / "base" / "debug" / "debugging_buildflags.h"
    ).is_file():
        return CHROMIUM_159_FALLBACK_GEN
    return None


def strip_c_comments(text: str) -> str:
    return "\n".join(
        ln for ln in text.splitlines() if not ln.lstrip().startswith(("//", "/*", "*"))
    )


def materialize_probe_source() -> Path:
    """Write the standalone C++20 probe source into the temp probe cache dir."""
    digest = hashlib.sha256(PROBE_SOURCE.encode("utf-8")).hexdigest()[:16]
    probe_dir = _probe_cache.cache_dir() / "probe_src"
    probe_dir.mkdir(parents=True, exist_ok=True)
    probe_path = probe_dir / f"privacy_shields_throttle_probe_{digest}.cc"
    if not probe_path.is_file():
        tmp_path = probe_dir / f"privacy_shields_throttle_probe_{digest}.tmp"
        tmp_path.write_text(PROBE_SOURCE, encoding="utf-8")
        try:
            tmp_path.replace(probe_path)
        except OSError:
            if not probe_path.is_file():
                raise
    return probe_path


class PrivacyShieldsThrottleContractTest(unittest.TestCase):
    def test_zero_em_dashes_zero_forbidden_word_zero_network_and_zero_disk_io(
        self,
    ) -> None:
        for path in (THROTTLE_H, THROTTLE_CC, PRIVACY_GN):
            self.assertTrue(path.is_file(), f"Missing file: {path}")
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, path.name)
            self.assertNotIn("&mdash;", text.lower(), path.name)
            self.assertNotIn("&#8212;", text, path.name)
            self.assertNotIn("&#x2014;", text.lower(), path.name)
        self.assertNotIn("\u2014", Path(__file__).read_text(encoding="utf-8"))

        # Forbidden legacy mode word must never appear in browser sources or GN.
        for path in (THROTTLE_H, THROTTLE_CC, PRIVACY_GN):
            self.assertNotRegex(
                path.read_text(encoding="utf-8"), r"(?i)senior", path.name
            )

        ext_https_re = re.compile(r"https://[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}")
        for path in (THROTTLE_H, THROTTLE_CC):
            code = strip_c_comments(path.read_text(encoding="utf-8"))
            self.assertIsNone(
                ext_https_re.search(code),
                f"Unexpected hardcoded https:// URL in {path.name}",
            )
            for forbidden in (
                '#include "base/files/',
                '#include "net/url_request/',
                '#include "services/network/public/cpp/',
                "SimpleURLLoader",
                "URLLoaderFactory",
                "WinHttp",
                "InternetOpen",
                "XMLHttpRequest",
                "WebSocket",
                "fetch(",
                "LOG(",
                "DLOG(",
                "VLOG(",
                "printf(",
                "fprintf(",
                "std::cout",
                "std::cerr",
                "std::ofstream",
                "std::ifstream",
                "fopen(",
                "CreateFile",
                "WriteFile",
                "SetBoolean(",
                "SetString(",
                "SetList(",
                "sqlite",
            ):
                self.assertNotIn(forbidden, code, f"{forbidden!r} in {path.name}")

    def test_build_gn_wiring_and_dep_hygiene(self) -> None:
        gn = PRIVACY_GN.read_text(encoding="utf-8")
        self.assertIn('source_set("privacy_shields_v2")', gn)
        self.assertIn('static_library("privacy")', gn)
        self.assertIn('"privacy_shields_throttle.cc"', gn)
        self.assertIn('"privacy_shields_throttle.h"', gn)
        privacy_pub_deps = (
            gn.split('static_library("privacy")', 1)[1]
            .split("public_deps", 1)[1]
            .split("]", 1)[0]
        )
        self.assertIn('":privacy_shields_v2"', privacy_pub_deps)

        # privacy_shields_v2 must remain strictly pure C++20 with zero Chromium deps.
        v2_block = gn.split('source_set("privacy_shields_v2")', 1)[1].split("}", 1)[0]
        self.assertNotIn("privacy_shields_throttle", v2_block)
        for forbidden_dep in (
            "//content/",
            "//chrome/",
            "//base",
            "//net",
            "//url",
            "//third_party/",
        ):
            self.assertNotIn(forbidden_dep, v2_block)

        # static_library("privacy") keeps all existing files and clean minimal deps.
        privacy_block = gn.split('static_library("privacy")', 1)[1].split(
            'executable("debounce_test")', 1
        )[0]
        for required in (
            '"debounce.cc"',
            '"debounce.h"',
            '"debounce_throttle.cc"',
            '"debounce_throttle.h"',
            '"privacy_shields_throttle.cc"',
            '"privacy_shields_throttle.h"',
            '"privacy_state.h"',
            '"tracking_param_throttle.cc"',
            '"tracking_param_throttle.h"',
            '"tracking_params.cc"',
            '"tracking_params.h"',
            '"//base"',
            '"//content/public/browser"',
            '"//content/public/common"',
            '"//net"',
            '"//third_party/blink/public/common"',
            '"//url"',
        ):
            self.assertIn(required, privacy_block)
        self.assertNotIn("//chrome/", privacy_block)

    def test_chromium_159_throttle_conventions_and_zero_patches(self) -> None:
        header = THROTTLE_H.read_text(encoding="utf-8")
        source = THROTTLE_CC.read_text(encoding="utf-8")

        for needle in (
            "class PrivacyShieldsThrottle : public content::NavigationThrottle",
            "static void MaybeCreateAndAdd(content::NavigationThrottleRegistry& registry);",
            "explicit PrivacyShieldsThrottle(",
            "ThrottleCheckResult WillStartRequest() override;",
            "ThrottleCheckResult WillRedirectRequest() override;",
            "const char* GetNameForLogging() override;",
            "class PrivacyShieldsContextState : public base::SupportsUserData::Data",
            "mutable base::Lock lock_;",
            "GUARDED_BY(lock_)",
        ):
            self.assertIn(needle, header)

        for needle in (
            "DCHECK_CURRENTLY_ON(content::BrowserThread::UI)",
            "registry.AddThrottle(std::make_unique<PrivacyShieldsThrottle>(registry));",
            '"BoringPrivacyShieldsThrottle"',
            "privacy::EvaluateLocalNetworkAccess(",
            "privacy::ComputePrivacyReferer(",
            "RecordRedirectHop(",
            "RecordUserInteraction(",
            "CollectSitesDueForStoragePurge(",
            "BLOCK_REQUEST, net::ERR_BLOCKED_BY_CLIENT",
            "CANCEL_AND_IGNORE",
            "handle.SetReferrer(",
            "OnCookiesAccessed(",
            "FrameReceivedUserActivation(",
        ):
            self.assertIn(needle, source)

        # ZERO new Chromium patch files added for PrivacyShieldsThrottle; it is
        # wired strictly inside existing chrome-browser-navigation-throttles.patch.
        if PATCHES_DIR.is_dir():
            for patch in PATCHES_DIR.rglob("*.patch"):
                self.assertNotIn("privacy-shields", patch.name.lower(), str(patch))
                if patch.name == "chrome-browser-navigation-throttles.patch":
                    self.assertIn(
                        "boring::PrivacyShieldsThrottle::MaybeCreateAndAdd(registry);",
                        patch.read_text(encoding="utf-8"),
                        str(patch),
                    )
                else:
                    self.assertNotIn(
                        "PrivacyShieldsThrottle",
                        patch.read_text(encoding="utf-8"),
                        str(patch),
                    )

        # Cross-check read-only Chromium 159 headers when present.
        nav_throttle_h = (
            CHROMIUM_159_SRC
            / "content"
            / "public"
            / "browser"
            / "navigation_throttle.h"
        )
        if nav_throttle_h.is_file():
            nt_text = nav_throttle_h.read_text(encoding="utf-8")
            self.assertIn(
                "explicit NavigationThrottle(NavigationThrottleRegistry& registry);",
                nt_text,
            )
            self.assertIn("virtual ThrottleCheckResult WillStartRequest();", nt_text)
            self.assertIn("virtual ThrottleCheckResult WillRedirectRequest();", nt_text)
            self.assertIn("BLOCK_REQUEST,", nt_text)
            self.assertIn("CANCEL_AND_IGNORE,", nt_text)

    def test_security_audit_stays_strictly_green(self) -> None:
        audit_script = TOOLS / "security_audit.py"
        if not audit_script.is_file():
            self.skipTest("security_audit.py not present")
        done = subprocess.run(
            [sys.executable, str(audit_script), "--repo", str(REPO), "--strict"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=180,
        )
        self.assertEqual(
            done.returncode,
            0,
            f"security_audit.py --strict failed:\n{done.stdout}\n{done.stderr}",
        )

    def test_clang_cl_strict_standalone_syntax_check(self) -> None:
        clang_cl = find_clang_cl()
        if not clang_cl:
            self.skipTest("clang-cl is not installed here")
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("Visual Studio 2022 headers are not installed here")

        env, _cl = _probe_cache._vcvars_env(vcvars)
        probe_cc = materialize_probe_source()
        for src in (THROTTLE_CC, probe_cc):
            with self.subTest(source=src.name):
                cmd = [
                    str(clang_cl),
                    "/nologo",
                    "/Zs",
                    "/std:c++20",
                    "/EHsc",
                    "/W4",
                    "/WX",
                    "/clang:-Wall",
                    "/clang:-Wextra",
                    "/clang:-Wexit-time-destructors",
                    "/clang:-Werror",
                    "/DBORING_PRIVACY_SHIELDS_THROTTLE_STANDALONE",
                    f"/I{CORE}",
                    str(src),
                ]
                done = subprocess.run(
                    cmd,
                    env=env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=120,
                )
                self.assertEqual(
                    done.returncode,
                    0,
                    f"Standalone clang-cl /Zs /WX failed on {src.name}:\n"
                    f"STDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
                )

    def test_clang_cl_strict_chromium_159_headers_syntax_check(self) -> None:
        if not (CHROMIUM_159_OUT / "build.ninja").is_file():
            self.skipTest(f"Chromium 159 build.ninja not found in {CHROMIUM_159_OUT}")
        gen_include = find_chromium_159_gen_dir()
        if (
            gen_include is None
            and not (
                CHROMIUM_159_OUT / "gen" / "base" / "debug" / "debugging_buildflags.h"
            ).is_file()
        ):
            self.skipTest("Chromium 159 generated buildflags headers not present")

        base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, LIKE_THROTTLE_OBJ)
        cmd = check_compile.retarget(base_cmd, THROTTLE_CC.resolve(), None)
        if "/" in cmd[0] or "\\" in cmd[0]:
            cmd[0] = str((CHROMIUM_159_OUT / cmd[0]).resolve())
        if gen_include is not None:
            # Keep primary E:\ung-159-112 gen/ first and chain the prebuilt
            # Chromium 159 gen/ tree behind it so partial/in-flight builds
            # never miss not-yet-generated mojom or buildflag headers.
            remapped: list[str] = []
            for arg in cmd:
                remapped.append(arg)
                if arg in ("-Igen", "/Igen"):
                    remapped.append(f"-I{gen_include.as_posix()}")
                elif arg.startswith(("-Igen/", "/Igen/")):
                    remapped.append(f"-I{(gen_include / arg[6:]).as_posix()}")
            cmd = remapped
        cmd.extend(
            [
                f"-I{CORE.as_posix()}",
                "/WX",
                "/clang:-Wall",
                "/clang:-Wextra",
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
            f"Chromium 159 clang-cl /Zs /WX failed on privacy_shields_throttle.cc:\n"
            f"STDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
        )


class PrivacyShieldsThrottleProbeBase(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        probe_cc = materialize_probe_source()
        cls.exe = _probe_cache.build_probe(
            "privacy_shields_throttle_probe",
            [probe_cc, THROTTLE_CC, SHIELDS_CC],
            include_dirs=[CORE],
            extra_flags=("/DBORING_PRIVACY_SHIELDS_THROTTLE_STANDALONE",),
        )

    def run_json_session(self, *commands: str) -> list[dict[str, object]]:
        assert self.exe is not None
        done = subprocess.run(
            [self.exe],
            input="\n".join(commands) + "\n",
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        lines = done.stdout.splitlines()
        self.assertEqual(len(lines), len(commands), lines)
        return [json.loads(from_hex(line)) for line in lines]

    @staticmethod
    def eval_cmd(
        *,
        is_redirect: bool = False,
        is_primary: bool = True,
        is_main: bool = True,
        is_prerender: bool = False,
        is_renderer: bool = True,
        is_history: bool = False,
        has_init: bool = True,
        init_opaque: bool = False,
        init_webui: bool = False,
        target: str = "https://dest.example.invalid/",
        initiator: str = "https://src.example.invalid",
        previous_hop: str = "",
        bounce_initiator: str = "",
        referrer: str = "",
        referrer_policy: str = "default",
        now_ms: int = 1_700_000_000_000,
        dwell_ms: int = 250,
        accessed_storage: bool = False,
        use_ledger: bool = True,
    ) -> str:
        return (
            f"EVAL {int(is_redirect)} {int(is_primary)} {int(is_main)} "
            f"{int(is_prerender)} {int(is_renderer)} {int(is_history)} "
            f"{int(has_init)} {int(init_opaque)} {int(init_webui)} "
            f"{to_hex(target)} {to_hex(initiator)} {to_hex(previous_hop)} "
            f"{to_hex(bounce_initiator)} {to_hex(referrer)} {referrer_policy} "
            f"{now_ms} {dwell_ms} {int(accessed_storage)} {int(use_ledger)}"
        )


class PrivacyShieldsThrottleLnaBehaviorTest(PrivacyShieldsThrottleProbeBase):
    def test_blocks_public_opaque_subframe_and_redirect_probes(self) -> None:
        blocked_targets = [
            ("http://127.0.0.1:9222/json", "blocked_public_to_loopback"),
            ("http://localhost:3000/api", "blocked_public_to_loopback"),
            ("http://sub.localhost:5173/", "blocked_public_to_loopback"),
            ("http://0.0.0.0:8000/", "blocked_public_to_loopback"),
            ("http://[::1]:8080/", "blocked_public_to_loopback"),
            ("http://[::ffff:127.0.0.1]:8080/", "blocked_public_to_loopback"),
            ("http://0177.0.0.1/", "blocked_public_to_loopback"),
            ("http://0x7f000001/", "blocked_public_to_loopback"),
            ("http://2130706433/", "blocked_public_to_loopback"),
            ("http://10.0.0.1/admin", "blocked_public_to_private"),
            ("http://172.16.0.1/", "blocked_public_to_private"),
            ("http://192.168.1.1/", "blocked_public_to_private"),
            ("http://100.64.0.1/", "blocked_public_to_private"),
            ("http://169.254.169.254/latest/meta-data/", "blocked_public_to_private"),
            (
                "http://metadata.google.internal/computeMetadata/v1/",
                "blocked_public_to_private",
            ),
            ("http://[fd12:3456:789a::1]/", "blocked_public_to_private"),
            ("http://[fe80::1]/", "blocked_public_to_private"),
            ("http://[::ffff:192.168.1.1]/", "blocked_public_to_private"),
            ("http://printer.local/", "blocked_public_to_private"),
            ("http://corp.internal/api", "blocked_public_to_private"),
            ("http://router.home.arpa/", "blocked_public_to_private"),
        ]
        cmds = ["RESET"]
        for target, _ in blocked_targets:
            cmds.append(
                self.eval_cmd(
                    target=target,
                    initiator="https://evil.example.invalid",
                    referrer="https://evil.example.invalid/scan",
                )
            )
        # Opaque origin (sandboxed iframe / data: URL) -> loopback
        cmds.append(
            self.eval_cmd(
                target="http://127.0.0.1:8080/",
                has_init=True,
                init_opaque=True,
                initiator="null",
            )
        )
        # Renderer-initiated with missing initiator (non-history) -> private
        cmds.append(
            self.eval_cmd(
                target="http://192.168.1.1/",
                has_init=False,
                initiator="",
            )
        )
        # Server redirect from omnibox-started public URL -> loopback (MUST block!)
        cmds.append(
            self.eval_cmd(
                is_redirect=True,
                is_renderer=False,
                has_init=False,
                initiator="",
                previous_hop="https://evil.example.invalid/bounce",
                target="http://127.0.0.1:9222/json",
                accessed_storage=True,
            )
        )
        # Subframe probe from public parent (even with is_renderer=False restore)
        cmds.append(
            self.eval_cmd(
                is_primary=False,
                is_main=False,
                is_renderer=False,
                has_init=True,
                initiator="https://evil.example.invalid",
                target="http://169.254.169.254/latest/meta-data/",
            )
        )
        # Prerendered main frame probe returns CANCEL_AND_IGNORE instead of error page
        cmds.append(
            self.eval_cmd(
                is_primary=False,
                is_main=True,
                is_prerender=True,
                initiator="https://evil.example.invalid",
                target="http://127.0.0.1:8080/",
            )
        )

        res = self.run_json_session(*cmds)
        for idx, (target, expected_decision) in enumerate(blocked_targets, start=1):
            row = res[idx]
            self.assertEqual(row["action"], "block_request", target)
            self.assertTrue(row["evaluated_lna"], target)
            self.assertFalse(row["lna_allowed"], target)
            self.assertEqual(row["lna_decision"], expected_decision, target)
            self.assertFalse(row["evaluated_referer"], target)

        opaque_row = res[len(blocked_targets) + 1]
        self.assertEqual(opaque_row["action"], "block_request")
        self.assertEqual(
            opaque_row["lna_decision"], "blocked_opaque_to_local_or_private"
        )

        missing_init_row = res[len(blocked_targets) + 2]
        self.assertEqual(missing_init_row["action"], "block_request")
        self.assertEqual(
            missing_init_row["lna_decision"], "blocked_opaque_to_local_or_private"
        )

        redir_row = res[len(blocked_targets) + 3]
        self.assertEqual(redir_row["action"], "block_request")
        self.assertEqual(redir_row["lna_decision"], "blocked_public_to_loopback")
        # Blocked PNA redirect must not pollute the bounce ledger.
        self.assertFalse(redir_row["evaluated_bounce"])
        self.assertEqual(redir_row["pending_bounces"], 0)

        subframe_row = res[len(blocked_targets) + 4]
        self.assertEqual(subframe_row["action"], "block_request")
        self.assertEqual(subframe_row["lna_decision"], "blocked_public_to_private")

        prerender_row = res[len(blocked_targets) + 5]
        self.assertEqual(prerender_row["action"], "cancel_and_ignore")
        self.assertEqual(prerender_row["lna_decision"], "blocked_public_to_loopback")

    def test_allows_omnibox_local_same_private_and_developer_allowlist(self) -> None:
        cmds = [
            "RESET",
            # 1. Browser omnibox/bookmark top-level navigation to localhost & router
            self.eval_cmd(
                is_renderer=False,
                has_init=False,
                initiator="",
                target="http://localhost:3000/",
            ),
            self.eval_cmd(
                is_renderer=False,
                has_init=False,
                initiator="",
                target="http://192.168.1.1/",
            ),
            # 2. Trusted chrome:// WebUI link to localhost
            self.eval_cmd(
                is_renderer=True,
                has_init=True,
                init_webui=True,
                initiator="chrome://newtab",
                target="http://localhost:5173/",
            ),
            # 3. Renderer history.back() to browser-initiated localhost entry
            self.eval_cmd(
                is_renderer=True,
                is_history=True,
                has_init=False,
                initiator="",
                target="http://127.0.0.1:8080/",
            ),
            # 4. Local-to-local and local-to-private allowed
            self.eval_cmd(
                initiator="http://localhost:3000",
                target="http://127.0.0.1:8080/api",
            ),
            self.eval_cmd(
                initiator="http://127.0.0.1:3000",
                target="http://192.168.1.50/",
            ),
            # 5. Private-to-same-private allowed (start + redirect)
            self.eval_cmd(
                initiator="http://192.168.1.10",
                target="http://192.168.1.1/status",
            ),
            self.eval_cmd(
                is_redirect=True,
                previous_hop="http://10.0.0.5/login",
                target="http://10.20.30.40/home",
            ),
            # 6. Private-to-loopback and cross-private / IMDS MUST remain blocked!
            self.eval_cmd(
                initiator="http://192.168.1.10",
                target="http://127.0.0.1:9222/",
            ),
            self.eval_cmd(
                is_redirect=True,
                previous_hop="http://192.168.1.10/r",
                target="http://169.254.169.254/latest/meta-data/",
            ),
            self.eval_cmd(
                initiator="http://192.168.1.10",
                target="http://10.0.0.1/",
            ),
            # 7. Developer allowlist (exact origin + scoped pair)
            (
                f"SET_LNA 1 {to_hex('https://ide.example.invalid')} "
                f"{to_hex('https://scoped.example.invalid|http://127.0.0.1:3000')}"
            ),
            self.eval_cmd(
                initiator="https://ide.example.invalid",
                target="http://127.0.0.1:8080/debug",
            ),
            self.eval_cmd(
                initiator="https://sub.ide.example.invalid",
                target="http://127.0.0.1:8080/debug",
            ),
            self.eval_cmd(
                initiator="https://scoped.example.invalid",
                target="http://127.0.0.1:3000/api",
            ),
            self.eval_cmd(
                initiator="https://scoped.example.invalid",
                target="http://127.0.0.1:9222/json",
            ),
            # 8. Non-network scheme skips LNA while stripping referer
            self.eval_cmd(
                initiator="https://site.example.invalid",
                target="mailto:help@example.invalid",
                referrer="https://site.example.invalid/contact",
            ),
        ]

        res = self.run_json_session(*cmds)
        # Omnibox, WebUI, history-without-initiator
        for idx in (1, 2, 3, 4):
            self.assertEqual(res[idx]["action"], "proceed", idx)
            self.assertFalse(res[idx]["evaluated_lna"], idx)

        # Local-to-local & local-to-private
        self.assertEqual(res[5]["action"], "proceed")
        self.assertEqual(res[5]["lna_decision"], "allowed_local_to_local")
        self.assertEqual(res[6]["action"], "proceed")
        self.assertEqual(res[6]["lna_decision"], "allowed_local_to_private")

        # Private-to-same-private
        self.assertEqual(res[7]["action"], "proceed")
        self.assertEqual(res[7]["lna_decision"], "allowed_private_to_same_private")
        self.assertEqual(res[8]["action"], "proceed")
        self.assertEqual(res[8]["lna_decision"], "allowed_private_to_same_private")

        # Private escalation blocks
        self.assertEqual(res[9]["action"], "block_request")
        self.assertEqual(res[9]["lna_decision"], "blocked_private_to_loopback")
        self.assertEqual(res[10]["action"], "block_request")
        self.assertEqual(res[10]["lna_decision"], "blocked_cross_private_scope")
        self.assertEqual(res[11]["action"], "block_request")
        self.assertEqual(res[11]["lna_decision"], "blocked_cross_private_scope")

        # Developer allowlist exact vs mismatch
        self.assertEqual(res[13]["action"], "proceed")
        self.assertEqual(res[13]["lna_decision"], "allowed_by_developer_allowlist")
        self.assertEqual(res[14]["action"], "block_request")
        self.assertEqual(res[14]["lna_decision"], "blocked_public_to_loopback")
        self.assertEqual(res[15]["action"], "proceed")
        self.assertEqual(res[15]["lna_decision"], "allowed_by_developer_allowlist")
        self.assertEqual(res[16]["action"], "block_request")
        self.assertEqual(res[16]["lna_decision"], "blocked_public_to_loopback")

        # Non-network mailto skips LNA and strips referer
        self.assertEqual(res[17]["action"], "proceed")
        self.assertFalse(res[17]["evaluated_lna"])
        self.assertTrue(res[17]["should_update_referrer"])
        self.assertEqual(res[17]["updated_referrer_url"], "")
        self.assertEqual(res[17]["updated_referrer_policy"], "never")


class PrivacyShieldsThrottleBounceAndRefererBehaviorTest(
    PrivacyShieldsThrottleProbeBase
):
    def test_bounce_tracker_ledger_records_and_purges_stateful_redirects(self) -> None:
        t0 = 1_700_000_000_000
        grace_ms = 45 * 60 * 1000
        cmds = [
            "RESET",
            # 1. Brief stateful cross-site bounce -> recorded!
            self.eval_cmd(
                is_redirect=True,
                previous_hop="https://click.tracker-one.invalid/r?id=1",
                bounce_initiator="https://news.example.invalid/story",
                target="https://shop.example.invalid/item",
                now_ms=t0,
                dwell_ms=120,
                accessed_storage=True,
            ),
            # 2. Stateless redirect -> ignored_stateless (metadata kept for async promotion)
            self.eval_cmd(
                is_redirect=True,
                previous_hop="https://stateless.bounce.invalid/go",
                bounce_initiator="https://news.example.invalid/story",
                target="https://shop.example.invalid/item",
                now_ms=t0 + 100,
                dwell_ms=50,
                accessed_storage=False,
            ),
            # 3. Long dwell (>= 3000 ms) -> ignored_long_dwell
            self.eval_cmd(
                is_redirect=True,
                previous_hop="https://slow.interstitial.invalid/auth",
                bounce_initiator="https://news.example.invalid/story",
                target="https://shop.example.invalid/item",
                now_ms=t0 + 200,
                dwell_ms=3500,
                accessed_storage=True,
            ),
            # 4. Same-site redirect (apex -> www) -> ignored_same_site_redirect
            self.eval_cmd(
                is_redirect=True,
                previous_hop="https://shop.example.invalid/start",
                bounce_initiator="https://news.example.invalid/story",
                target="https://www.shop.example.invalid/home",
                now_ms=t0 + 300,
                dwell_ms=40,
                accessed_storage=True,
            ),
            # 5. Subframe redirect MUST NOT pollute the bounce ledger
            self.eval_cmd(
                is_redirect=True,
                is_primary=False,
                is_main=False,
                previous_hop="https://frame.tracker-two.invalid/ad",
                bounce_initiator="https://news.example.invalid/story",
                target="https://cdn.example.invalid/banner",
                now_ms=t0 + 400,
                dwell_ms=40,
                accessed_storage=True,
            ),
            # 6. User-engaged site exempt from bounce recording
            f"INTERACT {to_hex('https://engaged.oauth.invalid/login')} {t0}",
            self.eval_cmd(
                is_redirect=True,
                previous_hop="https://sso.engaged.oauth.invalid/cb",
                bounce_initiator="https://app.example.invalid/",
                target="https://app.example.invalid/done",
                now_ms=t0 + 500,
                dwell_ms=100,
                accessed_storage=True,
            ),
            # 7. Allowlisted site exempt from bounce recording
            f"ALLOW_BOUNCE {to_hex('https://trusted.sso.invalid')}",
            self.eval_cmd(
                is_redirect=True,
                previous_hop="https://login.trusted.sso.invalid/r",
                bounce_initiator="https://work.example.invalid/",
                target="https://docs.example.invalid/",
                now_ms=t0 + 600,
                dwell_ms=80,
                accessed_storage=True,
            ),
            # 8. Before grace window expires: 0 sites due for purge
            f"COLLECT {t0 + grace_ms - 1000} 1",
            # 9. After grace window expires: tracker-one.invalid due & consumed
            f"COLLECT {t0 + grace_ms} 1",
            # 10. Second collect returns 0 (consumed once)
            f"COLLECT {t0 + grace_ms + 1000} 1",
        ]

        res = self.run_json_session(*cmds)
        self.assertEqual(res[1]["bounce_outcome"], "recorded_bounce")
        self.assertEqual(res[1]["pending_bounces"], 1)

        self.assertEqual(res[2]["bounce_outcome"], "ignored_stateless")
        self.assertEqual(
            res[2]["recorded_hop_url"], "https://stateless.bounce.invalid/go"
        )
        self.assertEqual(res[2]["pending_bounces"], 1)

        self.assertEqual(res[3]["bounce_outcome"], "ignored_long_dwell")
        self.assertEqual(res[4]["bounce_outcome"], "ignored_same_site_redirect")
        self.assertFalse(res[5]["evaluated_bounce"])
        self.assertEqual(res[7]["bounce_outcome"], "ignored_user_engaged")
        self.assertEqual(res[9]["bounce_outcome"], "ignored_allowlisted")

        self.assertEqual(res[10]["count"], 0)
        self.assertEqual(res[10]["pending"], 1)

        self.assertEqual(res[11]["count"], 1)
        sites = res[11]["sites"]
        self.assertIsInstance(sites, list)
        self.assertEqual(sites[0]["site"], "tracker-one.invalid")
        self.assertEqual(sites[0]["origin"], "https://tracker-one.invalid")
        self.assertEqual(res[11]["pending"], 0)

        self.assertEqual(res[12]["count"], 0)

    def test_referer_trimming_tracker_hop_stripping_and_policy_tightening(
        self,
    ) -> None:
        cmds = [
            "RESET",
            # 1. Cross-site trimmed to strict origin + tightened policy
            self.eval_cmd(
                initiator="https://blog.example.invalid",
                target="https://dest.other.invalid/page",
                referrer="https://blog.example.invalid/private/post?q=secret&fbclid=1#frag",
                referrer_policy="always",
            ),
            # 2. HTTPS -> HTTP downgrade strips completely even same-site
            self.eval_cmd(
                initiator="https://bank.example.invalid",
                target="http://bank.example.invalid/legacy",
                referrer="https://bank.example.invalid/account",
                referrer_policy="no_referrer_when_downgrade",
            ),
            # 3. Same-site sanitizes tracking query params while keeping benign params
            self.eval_cmd(
                initiator="https://www.example.invalid",
                target="https://www.example.invalid/next",
                referrer="https://www.example.invalid/search?q=privacy&fbclid=abc&%66bclid=xyz#top",
                referrer_policy="default",
            ),
            # 4. Redirect through known bounce tracker (t.co) strips even benign referrer
            self.eval_cmd(
                is_redirect=True,
                previous_hop="https://t.co/xyz123",
                bounce_initiator="https://news.example.invalid/story",
                target="https://shop.example.invalid/item",
                referrer="https://news.example.invalid/",
                referrer_policy="strict_origin_when_cross_origin",
            ),
            # 5. Empty referrer never invents a referrer
            self.eval_cmd(
                initiator="https://blog.example.invalid",
                target="https://dest.other.invalid/page",
                referrer="",
                referrer_policy="default",
            ),
            # 6. Existing kNever policy is preserved untouched
            self.eval_cmd(
                initiator="https://blog.example.invalid",
                target="https://dest.other.invalid/page",
                referrer="https://blog.example.invalid/secret",
                referrer_policy="never",
            ),
            # 7. Strict "no_cross_site" mode strips cross-site completely
            "SET_REF no_cross_site 1 1 -",
            self.eval_cmd(
                initiator="https://blog.example.invalid",
                target="https://dest.other.invalid/page",
                referrer="https://blog.example.invalid/post",
                referrer_policy="strict_origin_when_cross_origin",
            ),
            # 8. Strict "no_cross_site" keeps sanitized same-site referer
            self.eval_cmd(
                initiator="https://www.example.invalid",
                target="https://shop.example.invalid/cart",
                referrer="https://www.example.invalid/item?id=7&utm_source=email",
                referrer_policy="strict_origin_when_cross_origin",
            ),
            # 9. Policy tightening matrix: never weakens stricter policies
            "TIGHTEN never strict_origin",
            "TIGHTEN same_origin strict_origin",
            "TIGHTEN strict_origin strict_origin",
            "TIGHTEN origin strict_origin",
            "TIGHTEN always strict_origin",
            "TIGHTEN origin_when_cross_origin strict_origin",
            "TIGHTEN no_referrer_when_downgrade strict_origin",
            "TIGHTEN default strict_origin",
            "TIGHTEN strict_origin_when_cross_origin never",
        ]

        res = self.run_json_session(*cmds)
        self.assertTrue(res[1]["should_update_referrer"])
        self.assertEqual(
            res[1]["updated_referrer_url"], "https://blog.example.invalid/"
        )
        self.assertEqual(
            res[1]["updated_referrer_policy"], "strict_origin_when_cross_origin"
        )
        self.assertEqual(res[1]["referer_action"], "trimmed_to_origin")

        self.assertTrue(res[2]["should_update_referrer"])
        self.assertEqual(res[2]["updated_referrer_url"], "")
        self.assertEqual(res[2]["updated_referrer_policy"], "never")
        self.assertEqual(res[2]["referer_action"], "stripped_downgrade")

        self.assertTrue(res[3]["should_update_referrer"])
        self.assertEqual(
            res[3]["updated_referrer_url"],
            "https://www.example.invalid/search?q=privacy",
        )
        self.assertEqual(
            res[3]["updated_referrer_policy"], "strict_origin_when_cross_origin"
        )
        self.assertEqual(res[3]["referer_action"], "sanitized_same_site")

        self.assertTrue(res[4]["should_update_referrer"])
        self.assertEqual(res[4]["updated_referrer_url"], "")
        self.assertEqual(res[4]["updated_referrer_policy"], "never")
        self.assertEqual(res[4]["referer_action"], "stripped_tracker_hop")

        self.assertFalse(res[5]["evaluated_referer"])
        self.assertFalse(res[5]["should_update_referrer"])
        self.assertFalse(res[6]["evaluated_referer"])
        self.assertFalse(res[6]["should_update_referrer"])

        self.assertTrue(res[8]["should_update_referrer"])
        self.assertEqual(res[8]["updated_referrer_url"], "")
        self.assertEqual(res[8]["updated_referrer_policy"], "never")
        self.assertEqual(res[8]["referer_action"], "stripped_cross_site_strict")

        self.assertTrue(res[9]["should_update_referrer"])
        self.assertEqual(
            res[9]["updated_referrer_url"], "https://www.example.invalid/item?id=7"
        )
        self.assertEqual(res[9]["referer_action"], "sanitized_same_site")

        expected_policies = [
            "never",
            "same_origin",
            "strict_origin",
            "strict_origin",
            "strict_origin_when_cross_origin",
            "strict_origin_when_cross_origin",
            "strict_origin_when_cross_origin",
            "strict_origin_when_cross_origin",
            "never",
        ]
        for offset, expected in enumerate(expected_policies, start=10):
            self.assertEqual(res[offset]["policy"], expected, offset)


if __name__ == "__main__":
    unittest.main()
