#!/usr/bin/env python3
"""Offline tests for Enhanced Media Hub and Picture-in-Picture Controls.

Compiles and exercises the real production C++20 media hub model directly:
  - components/boring/media/media_hub_model.h
  - components/boring/media/media_hub_model.cc

Verifies warning-free clang-cl /Zs /WX compilation (-Wall -Wextra
-Wexit-time-destructors -Werror), clean Chromium 159 BUILD.gn source_set,
zero em dashes, zero new Chromium patches, zero network APIs, multi-tab
playback tracking, MuteAll/MuteAllExcept/RestorePreviousMuteState,
SelectPrimaryMediaTab, dot-boundary per-site autoplay and background-video
keep-alive rules, PiP preference clamping, deterministic JSON persistence and
corrupt-payload recovery, and runs the Node.js pip_controls.js test suite.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_media_pip.py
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
CORE = TESTS.parents[1]
MEDIA_DIR = CORE / "components" / "boring" / "media"
MODEL_H = MEDIA_DIR / "media_hub_model.h"
MODEL_CC = MEDIA_DIR / "media_hub_model.cc"
MEDIA_GN = MEDIA_DIR / "BUILD.gn"
PIP_JS = MEDIA_DIR / "pip_controls.js"
PIP_TEST_JS = MEDIA_DIR / "test_pip_controls.js"
PROBE_CC = TESTS / "media_probe.cc"
PATCHES_DIR = CORE / "patches"

CHROMIUM_SRC_CANDIDATES = (
    Path(r"E:\ung-159-112\build\src"),
    Path(r"E:\ung-159-58\build\src"),
)

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

import _probe_cache  # noqa: E402

INCLUDE_RE = re.compile(r'^\s*#\s*include\s+"([^"]+)"', re.MULTILINE)


def to_hex(text: str | bytes) -> str:
    raw = text.encode("utf-8") if isinstance(text, str) else text
    return raw.hex() if raw else "-"


def from_hex(text: str) -> str:
    return "" if text == "-" else bytes.fromhex(text).decode("utf-8")


def find_chromium_src() -> Path | None:
    for cand in CHROMIUM_SRC_CANDIDATES:
        if cand.is_dir():
            return cand
    return None


def find_clang_cl() -> str | None:
    for src in CHROMIUM_SRC_CANDIDATES:
        cand = (
            src
            / "third_party"
            / "llvm-build"
            / "Release+Asserts"
            / "bin"
            / "clang-cl.exe"
        )
        if cand.is_file():
            return str(cand)
    return shutil.which("clang-cl")


def make_temp_dir() -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix="boring-media-test-", dir=base)


class MediaSourceAndContractTest(unittest.TestCase):
    def test_no_em_dashes_or_network_calls_in_component_files(self) -> None:
        files = (MODEL_H, MODEL_CC, MEDIA_GN, PIP_JS, PIP_TEST_JS)
        for path in files:
            self.assertTrue(path.is_file(), f"Missing component file: {path}")
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, path.name)
            self.assertNotIn("&mdash;", text.lower(), path.name)
            self.assertNotIn("&#8212;", text, path.name)
            self.assertNotIn("&#x2014;", text.lower(), path.name)

        cpp_combined = (
            MODEL_H.read_text(encoding="utf-8")
            + "\n"
            + MODEL_CC.read_text(encoding="utf-8")
        )
        for forbidden in (
            "network::mojom",
            "SimpleURLLoader",
            "URLLoaderFactory",
            "net/url_request",
            "WinHttp",
            "InternetOpen",
        ):
            self.assertNotIn(forbidden, cpp_combined)

        js_src = PIP_JS.read_text(encoding="utf-8")
        for forbidden_re in (
            r"\bhttps?://",
            r"\bfetch\s*\(",
            r"\bXMLHttpRequest\b",
            r"\bWebSocket\b",
        ):
            self.assertIsNone(
                re.search(forbidden_re, js_src, re.IGNORECASE),
                f"Forbidden network/external pattern {forbidden_re} in pip_controls.js",
            )

    def test_zero_new_chromium_patches_for_media_or_pip(self) -> None:
        if not PATCHES_DIR.is_dir():
            return
        for patch in PATCHES_DIR.rglob("*.patch"):
            low = patch.name.lower()
            self.assertNotIn("media", low, f"Unexpected media patch: {patch}")
            self.assertNotIn("pip", low, f"Unexpected pip patch: {patch}")

    def test_build_gn_source_set_and_includes_verified_read_only(self) -> None:
        gn = MEDIA_GN.read_text(encoding="utf-8")
        self.assertIn('source_set("media")', gn)
        for token in (
            '"media_hub_model.cc"',
            '"media_hub_model.h"',
            '"pip_controls.js"',
        ):
            self.assertIn(token, gn)

        chromium_src = find_chromium_src()
        for src_file in (MODEL_H, MODEL_CC):
            text = src_file.read_text(encoding="utf-8")
            for inc in INCLUDE_RE.findall(text):
                in_core = (CORE / inc).is_file()
                in_chromium = (
                    chromium_src is not None and (chromium_src / inc).is_file()
                )
                self.assertTrue(
                    in_core or in_chromium,
                    f'Unresolved #include "{inc}" in {src_file.name}',
                )

        if chromium_src is not None:
            for dep in re.findall(r'"(//[^"]+)"', gn):
                rel = dep[2:].split(":", 1)[0]
                self.assertTrue(
                    (chromium_src / rel / "BUILD.gn").is_file(),
                    f"GN dep target missing in Chromium 159: {dep}",
                )

    def test_clang_cl_strict_warning_free_syntax_check(self) -> None:
        clang_cl = find_clang_cl()
        if not clang_cl:
            self.skipTest("clang-cl is not installed here")
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("Visual Studio 2022 headers are not installed here")

        env, _cl = _probe_cache._vcvars_env(vcvars)
        for src in (MODEL_CC, PROBE_CC):
            cmd = [
                clang_cl,
                "/nologo",
                "/Zs",
                "/WX",
                "/std:c++20",
                "/EHsc",
                f"/I{CORE}",
                "/clang:-Wall",
                "/clang:-Wextra",
                "/clang:-Wexit-time-destructors",
                "/clang:-Werror",
                str(src),
            ]
            done = subprocess.run(
                cmd,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
            )
            self.assertEqual(
                done.returncode,
                0,
                f"clang-cl /Zs /WX failed on {src.name}:\nSTDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
            )


class MediaHubProbeTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.exe = _probe_cache.build_probe(
            "media_probe",
            [PROBE_CC, MODEL_CC],
            include_dirs=[CORE],
        )

    def run_session(self, *commands: str) -> list[str]:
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
        return lines

    def upsert_cmd(
        self,
        tab_id: int,
        *,
        state: str = "playing",
        audible: int = 1,
        muted: int = 0,
        in_pip: int = 0,
        bg_keep: int = 0,
        has_video: int = 1,
        is_active: int = 0,
        updated_ms: int = 1000,
        title: str = "Sample Video",
        artist: str = "Channel",
        origin: str = "https://www.youtube.com/watch?v=1",
        host: str = "",
    ) -> str:
        return (
            f"UPSERT_TAB {tab_id} {state} {audible} {muted} {in_pip} {bg_keep} "
            f"{has_video} {is_active} {updated_ms} "
            f"{to_hex(title)} {to_hex(artist)} {to_hex(origin)} {to_hex(host)}"
        )

    def test_multi_tab_tracking_sanitization_and_primary_selection(self) -> None:
        lines = self.run_session(
            "PRIMARY",
            # Invalid tab id 0 rejected.
            self.upsert_cmd(0),
            # Tab 10: paused podcast.
            self.upsert_cmd(
                10,
                state="paused",
                audible=0,
                muted=0,
                in_pip=0,
                has_video=0,
                updated_ms=1000,
                title="  Morning\tPodcast\r\nEp 4  ",
                artist="  Host\x00Name  ",
                origin="https://Podcasts.Example.ORG:443/show",
            ),
            # Tab 20: playing video, muted.
            self.upsert_cmd(
                20,
                state="playing",
                audible=1,
                muted=1,
                in_pip=0,
                updated_ms=2000,
                title="Muted Stream",
                origin="https://twitch.tv/demo",
            ),
            # Tab 30: playing video, audible + unmuted.
            self.upsert_cmd(
                30,
                state="playing",
                audible=1,
                muted=0,
                in_pip=0,
                updated_ms=1500,
                title="Live Talk",
                origin="https://www.youtube.com/watch?v=abc",
            ),
            "PRIMARY",
            "COUNTS",
            "TAB_INFO 10",
            # Put tab 20 into PiP (playing in PiP beats non-PiP playing!).
            "SET_PIP 20 1",
            "PRIMARY",
            # Pause tab 20 in PiP -> actively playing unmuted tab 30 wins,
            # while paused PiP tab 20 still ranks ahead of paused tab 10.
            "SET_STATE 20 paused 2500",
            "PRIMARY",
            # Pause tab 30 -> paused PiP tab 20 becomes primary.
            "SET_STATE 30 paused 2600",
            "PRIMARY",
            # Remove tab 20 -> newer paused tab 30 beats older paused tab 10.
            "REMOVE_TAB 20",
            "PRIMARY",
            "CHECK",
        )
        self.assertEqual(lines[0], "0 -")
        self.assertEqual(lines[1], "invalid_tab_id")
        self.assertEqual(lines[2], "ok")
        self.assertEqual(lines[3], "ok")
        self.assertEqual(lines[4], "ok")
        self.assertEqual(lines[5], "30 30,20,10")
        self.assertEqual(lines[6], "3 3 2 1 0")

        tab10 = json.loads(from_hex(lines[7]))
        self.assertEqual(tab10["title"], "Morning Podcast Ep 4")
        self.assertEqual(tab10["artist"], "Host Name")
        self.assertEqual(tab10["host"], "podcasts.example.org")

        self.assertEqual(lines[8], "ok")
        self.assertEqual(lines[9], "20 20,30,10")
        self.assertEqual(lines[10], "ok")
        self.assertEqual(lines[11], "30 30,20,10")
        self.assertEqual(lines[12], "ok")
        self.assertEqual(lines[13], "20 20,30,10")
        self.assertEqual(lines[14], "ok")
        self.assertEqual(lines[15], "30 30,10")
        self.assertEqual(lines[16], "ok")

        # UTF-8 title truncation must never split a multi-byte character,
        # and kMaxTrackedTabs (256) must bound new insertions cleanly.
        utf8_title = "\u3042" * 100  # 300 UTF-8 bytes (> 256 cap)
        cap_cmds = [self.upsert_cmd(1, title=utf8_title), "TAB_INFO 1"]
        cap_cmds.extend(self.upsert_cmd(i) for i in range(2, 257))
        # Updating existing tab 1 at capacity must succeed; inserting 257 hits limit.
        cap_cmds.append(self.upsert_cmd(1, title="Updated At Cap"))
        cap_cmds.append(self.upsert_cmd(257))
        cap_cmds.append("CHECK")
        cap_lines = self.run_session(*cap_cmds)
        self.assertEqual(cap_lines[0], "ok")
        t1 = json.loads(from_hex(cap_lines[1]))
        self.assertLessEqual(len(t1["title"].encode("utf-8")), 256)
        self.assertEqual(t1["title"], "\u3042" * 85)
        self.assertTrue(all(x == "ok" for x in cap_lines[2:257]))
        self.assertEqual(cap_lines[257], "ok")
        self.assertEqual(cap_lines[258], "limit_reached")
        self.assertEqual(cap_lines[259], "ok")

    def test_mute_all_mute_all_except_and_undo_restore_flows(self) -> None:
        lines = self.run_session(
            # Restoring with no prior snapshot fails cleanly.
            "RESTORE_MUTE",
            # Setup 3 tabs: 1 unmuted, 2 unmuted, 3 muted.
            self.upsert_cmd(1, muted=0, updated_ms=100),
            self.upsert_cmd(2, muted=0, updated_ms=200),
            self.upsert_cmd(3, muted=1, updated_ms=300),
            # MuteAll mutes tabs 1 & 2 (2 affected) and saves {1:F, 2:F, 3:T}.
            "MUTE_ALL",
            # Second MuteAll is a no-op (0 affected) and MUST keep original snapshot!
            "MUTE_ALL",
            "TAB_INFO 1",
            "TAB_INFO 2",
            "TAB_INFO 3",
            # Restore restores {1:F, 2:F, 3:T} (2 affected) and clears snapshot.
            "RESTORE_MUTE",
            "RESTORE_MUTE",
            "TAB_INFO 1",
            "TAB_INFO 2",
            "TAB_INFO 3",
            # MuteAllExcept invalid/unknown tab fails without mutating state.
            "MUTE_ALL_EXCEPT 0",
            "MUTE_ALL_EXCEPT 999",
            # MuteAllExcept(3) unmutes tab 3 and mutes tabs 1 & 2 (3 affected).
            "MUTE_ALL_EXCEPT 3",
            "TAB_INFO 1",
            "TAB_INFO 2",
            "TAB_INFO 3",
            # Close tab 2 and add brand new unmuted tab 4 before undo restore.
            "REMOVE_TAB 2",
            self.upsert_cmd(4, muted=0, updated_ms=400),
            # Undo restores tab 1 -> unmuted, tab 3 -> muted, skips removed tab 2,
            # and leaves newly added tab 4 untouched!
            "RESTORE_MUTE",
            "TAB_INFO 1",
            "TAB_INFO 3",
            "TAB_INFO 4",
            "CHECK",
        )
        self.assertEqual(lines[0], "no_previous_mute_state 0 0 0")
        self.assertEqual(lines[4], "ok 2 3 1")
        self.assertEqual(lines[5], "ok 0 3 1")
        self.assertTrue(json.loads(from_hex(lines[6]))["muted"])
        self.assertTrue(json.loads(from_hex(lines[7]))["muted"])
        self.assertTrue(json.loads(from_hex(lines[8]))["muted"])

        self.assertEqual(lines[9], "ok 2 3 0")
        self.assertEqual(lines[10], "no_previous_mute_state 0 3 0")
        self.assertFalse(json.loads(from_hex(lines[11]))["muted"])
        self.assertFalse(json.loads(from_hex(lines[12]))["muted"])
        self.assertTrue(json.loads(from_hex(lines[13]))["muted"])

        self.assertEqual(lines[14], "invalid_tab_id 0 3 0")
        self.assertEqual(lines[15], "not_found 0 3 0")
        self.assertEqual(lines[16], "ok 3 3 1")
        self.assertTrue(json.loads(from_hex(lines[17]))["muted"])
        self.assertTrue(json.loads(from_hex(lines[18]))["muted"])
        self.assertFalse(json.loads(from_hex(lines[19]))["muted"])

        self.assertEqual(lines[22], "ok 2 3 0")
        self.assertFalse(json.loads(from_hex(lines[23]))["muted"])
        self.assertTrue(json.loads(from_hex(lines[24]))["muted"])
        self.assertFalse(json.loads(from_hex(lines[25]))["muted"])
        self.assertEqual(lines[26], "ok")

    def test_host_normalization_dot_boundary_and_per_site_rules(self) -> None:
        norm_cases = [
            ("YouTube.COM", "youtube.com"),
            ("  m.YouTube.com.  ", "m.youtube.com"),
            ("https://Music.YouTube.com:443/watch?v=123#t=10", "music.youtube.com"),
            ("http://LOCALHOST:8080/video", "localhost"),
            ("127.0.0.1:9000", "127.0.0.1"),
            ("xn--bcher-kva.example.de", "xn--bcher-kva.example.de"),
            # Rejected unsafe / malformed inputs.
            ("", ""),
            ("javascript:alert(1)", ""),
            ("file:///C:/video.mp4", ""),
            ("data:text/html,hi", ""),
            ("https://user:pass@youtube.com/watch", ""),
            ("*.youtube.com", ""),
            (".youtube.com", ""),
            ("youtube.com..", ""),
            ("a..b.com", ""),
            ("-bad.example.com", ""),
            ("bad-.example.com", ""),
            ("../etc/passwd", ""),
            ("youtube.com:99999", ""),
            ("youtube.com:abc", ""),
            ("999.0.0.1", ""),
            ("1.2.3", ""),
        ]
        norm_lines = self.run_session(
            *(f"NORMALIZE_HOST {to_hex(raw)}" for raw, _ in norm_cases)
        )
        for (raw, expected), line in zip(norm_cases, norm_lines, strict=True):
            self.assertEqual(from_hex(line), expected, f"raw={raw!r}")

        # Dot-boundary match checks (including IPv4 suffix-spoof prevention).
        match_cases = [
            ("youtube.com", "youtube.com", 1),
            ("www.youtube.com", "youtube.com", 1),
            ("a.b.youtube.com", "youtube.com", 1),
            ("notyoutube.com", "youtube.com", 0),
            ("evil-youtube.com", "youtube.com", 0),
            ("youtube.com.evil.org", "youtube.com", 0),
            ("127.0.0.1", "127.0.0.1", 1),
            ("sub.localhost", "localhost", 0),
        ]
        match_lines = self.run_session(
            *(f"HOST_MATCHES {to_hex(h)} {to_hex(r)}" for h, r, _ in match_cases)
        )
        for (h, r, exp), line in zip(match_cases, match_lines, strict=True):
            self.assertEqual(int(line), exp, f"host={h} rule={r}")

        # Per-site autoplay policy & background-video keep-alive with subdomain precedence.
        rule_lines = self.run_session(
            "SET_DEF_AUTOPLAY mute_autoplay",
            f"SET_AUTOPLAY {to_hex('YouTube.COM')} block_autoplay",
            f"SET_AUTOPLAY {to_hex('https://Music.YouTube.com/listen')} allow",
            f"SET_AUTOPLAY {to_hex('javascript:alert(1)')} allow",
            f"RESOLVE_AUTOPLAY {to_hex('https://www.youtube.com/watch?v=1')}",
            f"RESOLVE_AUTOPLAY {to_hex('music.youtube.com')}",
            f"RESOLVE_AUTOPLAY {to_hex('beta.music.youtube.com')}",
            f"RESOLVE_AUTOPLAY {to_hex('notyoutube.com')}",
            f"RESOLVE_AUTOPLAY {to_hex('youtube.com.evil.org')}",
            # Background-video keep-alive rules (parent true, subdomain override false).
            f"SET_BG_RULE {to_hex('YouTube.COM')} 1",
            f"SET_BG_RULE {to_hex('ads.youtube.com')} 0",
            f"RESOLVE_BG {to_hex('www.youtube.com')}",
            f"RESOLVE_BG {to_hex('ads.youtube.com')}",
            f"RESOLVE_BG {to_hex('notyoutube.com')}",
            # Effective background keep-alive for a tracked tab inherits site rule.
            self.upsert_cmd(
                50,
                bg_keep=0,
                origin="https://www.youtube.com/watch?v=99",
            ),
            self.upsert_cmd(
                51,
                bg_keep=0,
                origin="https://notyoutube.com/watch?v=99",
            ),
            "EFFECTIVE_BG 50",
            "EFFECTIVE_BG 51",
            "SET_TAB_BG 51 1",
            "EFFECTIVE_BG 51",
            f"REMOVE_AUTOPLAY {to_hex('music.youtube.com')}",
            f"RESOLVE_AUTOPLAY {to_hex('music.youtube.com')}",
            "CHECK",
        )
        self.assertEqual(rule_lines[1], "ok")
        self.assertEqual(rule_lines[2], "ok")
        self.assertEqual(rule_lines[3], "invalid_host")
        self.assertEqual(rule_lines[4], "block_autoplay")
        self.assertEqual(rule_lines[5], "allow")
        self.assertEqual(rule_lines[6], "allow")
        self.assertEqual(rule_lines[7], "mute_autoplay")
        self.assertEqual(rule_lines[8], "mute_autoplay")
        self.assertEqual(rule_lines[11], "1")
        self.assertEqual(rule_lines[12], "0")
        self.assertEqual(rule_lines[13], "0")
        self.assertEqual(rule_lines[16], "1")
        self.assertEqual(rule_lines[17], "0")
        self.assertEqual(rule_lines[19], "1")
        self.assertEqual(rule_lines[20], "ok")
        self.assertEqual(rule_lines[21], "block_autoplay")
        self.assertEqual(rule_lines[22], "ok")

    def test_pip_preferences_clamping_and_auto_pip_opt_in(self) -> None:
        lines = self.run_session(
            # Check clamping helper directly.
            "CLAMP_PIP -5 0.0 0.1",
            "CLAMP_PIP 4 0.01 0.49",
            "CLAMP_PIP 10 0.25 1.0",
            "CLAMP_PIP 30 0.5 2.0",
            "CLAMP_PIP 999 5.0 9.0",
            "CLAMP_PIP 15 nan inf",
            # Default model: auto_pip_on_tab_switch MUST default to false.
            self.upsert_cmd(7, state="playing", has_video=1, in_pip=0),
            self.upsert_cmd(8, state="playing", has_video=0, in_pip=0),
            self.upsert_cmd(9, state="paused", has_video=1, in_pip=0),
            "SHOULD_AUTO_PIP 7",
            # Enable opt-in auto-PiP and set clamped seek=2 (->5) and step=0.9 (->0.5).
            "SET_PIP_PREFS 2 0.9 1 1",
            "SHOULD_AUTO_PIP 7",
            "SHOULD_AUTO_PIP 8",
            "SHOULD_AUTO_PIP 9",
            # Already in PiP -> false.
            "SET_PIP 7 1",
            "SHOULD_AUTO_PIP 7",
            "CHECK",
        )
        self.assertEqual(lines[0], "5 0.05 0.50")
        self.assertEqual(lines[1], "5 0.05 0.50")
        self.assertEqual(lines[2], "10 0.25 1.00")
        self.assertEqual(lines[3], "30 0.50 2.00")
        self.assertEqual(lines[4], "30 0.50 2.00")
        self.assertEqual(lines[5], "15 0.25 1.00")
        self.assertEqual(lines[9], "0")
        self.assertEqual(lines[10], "5 0.50 1 1")
        self.assertEqual(lines[11], "1")
        self.assertEqual(lines[12], "0")
        self.assertEqual(lines[13], "0")
        self.assertEqual(lines[15], "0")
        self.assertEqual(lines[16], "ok")

    def test_deterministic_json_roundtrip_and_corrupt_payload_recovery(self) -> None:
        # 1. Insertion order must not affect serialized JSON bytes.
        a_lines = self.run_session(
            "SET_DEF_AUTOPLAY mute_autoplay",
            "SET_DEF_BG 0",
            "SET_PIP_PREFS 15 0.25 1 1",
            f"SET_AUTOPLAY {to_hex('vimeo.com')} block_autoplay",
            f"SET_AUTOPLAY {to_hex('youtube.com')} allow",
            f"SET_BG_RULE {to_hex('twitch.tv')} 1",
            f"SET_BG_RULE {to_hex('example.org')} 0",
            "SERIALIZE",
        )
        b_lines = self.run_session(
            "SET_DEF_AUTOPLAY mute_autoplay",
            "SET_DEF_BG 0",
            "SET_PIP_PREFS 15 0.25 1 1",
            f"SET_AUTOPLAY {to_hex('youtube.com')} allow",
            f"SET_AUTOPLAY {to_hex('vimeo.com')} block_autoplay",
            f"SET_BG_RULE {to_hex('example.org')} 0",
            f"SET_BG_RULE {to_hex('twitch.tv')} 1",
            "SERIALIZE",
        )
        json_a = from_hex(a_lines[-1])
        json_b = from_hex(b_lines[-1])
        self.assertEqual(json_a, json_b)

        parsed_obj = json.loads(json_a)
        self.assertEqual(parsed_obj["schema_version"], 1)
        self.assertEqual(parsed_obj["pip_preferences"]["seek_step_seconds"], 15)
        self.assertEqual(parsed_obj["pip_preferences"]["playback_rate_step"], 0.25)
        self.assertTrue(parsed_obj["pip_preferences"]["default_captions_enabled"])
        self.assertTrue(parsed_obj["pip_preferences"]["auto_pip_on_tab_switch"])

        # 2. Clean round-trip produces identical bytes and status=ok.
        rt_lines = self.run_session(f"PARSE {to_hex(json_a)}", "CHECK")
        status, rep, drop, can_ow, rt_hex = rt_lines[0].split()
        self.assertEqual((status, int(rep), int(drop), int(can_ow)), ("ok", 0, 0, 1))
        self.assertEqual(from_hex(rt_hex), json_a)
        self.assertEqual(rt_lines[1], "ok")

        # 3. Corrupt / empty / truncated / non-object / oversized / deep JSON -> fallback_to_default.
        bad_payloads = [
            "",
            "   ",
            "{not valid json",
            '{"schema_version": 1',
            "[]",
            "123",
            '"hello"',
            '{"schema_version": 1} trailing',
        ]
        bad_lines = self.run_session(
            *(f"PARSE {to_hex(p)}" for p in bad_payloads),
            f"PARSE_OVERSIZED {2 * 1024 * 1024 + 64}",
            "PARSE_DEEP 128",
        )
        for i, p in enumerate(bad_payloads):
            st, _r, _d, ow, out_hex = bad_lines[i].split()
            self.assertEqual(st, "fallback_to_default", f"payload={p!r}")
            self.assertEqual(int(ow), 1)
            default_obj = json.loads(from_hex(out_hex))
            self.assertEqual(default_obj["pip_preferences"]["seek_step_seconds"], 10)
            self.assertFalse(default_obj["pip_preferences"]["auto_pip_on_tab_switch"])
        self.assertTrue(bad_lines[len(bad_payloads)].startswith("fallback_to_default"))
        self.assertEqual(bad_lines[len(bad_payloads) + 1], "fallback_to_default")

        # 4. Partial corruption recovers valid entries while clamping/dropping bad ones.
        partial = json.dumps(
            {
                "schema_version": 1,
                "default_autoplay_policy": "mute_autoplay",
                "pip_preferences": {
                    "seek_step_seconds": 999,
                    "playback_rate_step": -5.0,
                    "default_captions_enabled": "not-a-bool",
                    "auto_pip_on_tab_switch": True,
                },
                "site_autoplay_policies": {
                    "YouTube.COM": "allow",
                    "../evil": "block_autoplay",
                    "good.example.org": "bogus_policy",
                    "vimeo.com": "block_autoplay",
                },
                "site_background_video_rules": {
                    "twitch.tv": True,
                    "javascript:alert(1)": True,
                    "badtype.example.com": "yes",
                },
            }
        )
        part_lines = self.run_session(f"PARSE {to_hex(partial)}", "CHECK")
        p_st, p_rep, p_drop, p_ow, p_hex = part_lines[0].split()
        self.assertEqual(p_st, "recovered_partial")
        self.assertGreaterEqual(int(p_rep), 4)
        self.assertEqual(int(p_drop), 4)
        self.assertEqual(int(p_ow), 1)
        recovered = json.loads(from_hex(p_hex))
        self.assertEqual(recovered["pip_preferences"]["seek_step_seconds"], 30)
        self.assertEqual(recovered["pip_preferences"]["playback_rate_step"], 0.05)
        self.assertFalse(recovered["pip_preferences"]["default_captions_enabled"])
        self.assertTrue(recovered["pip_preferences"]["auto_pip_on_tab_switch"])
        self.assertEqual(
            recovered["site_autoplay_policies"],
            {"vimeo.com": "block_autoplay", "youtube.com": "allow"},
        )
        self.assertEqual(recovered["site_background_video_rules"], {"twitch.tv": True})
        self.assertEqual(part_lines[1], "ok")

        # 5. Newer schema_version guard prevents accidental overwrite.
        newer = json.dumps(
            {
                "schema_version": 99,
                "pip_preferences": {"seek_step_seconds": 20},
            }
        )
        (newer_line,) = self.run_session(f"PARSE {to_hex(newer)}")
        n_st, _nr, _nd, n_ow, n_hex = newer_line.split()
        self.assertEqual(n_st, "newer_schema_version")
        self.assertEqual(int(n_ow), 0)
        self.assertEqual(
            json.loads(from_hex(n_hex))["pip_preferences"]["seek_step_seconds"], 20
        )

    def test_atomic_disk_save_load_and_corrupt_bak_quarantine(self) -> None:
        with make_temp_dir() as tmp:
            store_path = Path(tmp) / "Boring Media Hub"
            lines = self.run_session(
                f"LOAD_FILE {to_hex(str(store_path))} 1",
                "SET_PIP_PREFS 20 0.1 1 0",
                f"SET_AUTOPLAY {to_hex('youtube.com')} block_autoplay",
                f"SET_BG_RULE {to_hex('youtube.com')} 1",
                f"SAVE_FILE {to_hex(str(store_path))}",
                "RESET",
                f"LOAD_FILE {to_hex(str(store_path))} 1",
            )
            self.assertTrue(lines[0].startswith("not_found "))
            self.assertEqual(lines[4], "ok")
            st, rep, drop, ow, bak_hex, loaded_hex = lines[6].split()
            self.assertEqual((st, int(rep), int(drop), int(ow)), ("ok", 0, 0, 1))
            self.assertEqual(from_hex(bak_hex), "")
            loaded = json.loads(from_hex(loaded_hex))
            self.assertEqual(loaded["pip_preferences"]["seek_step_seconds"], 20)
            self.assertEqual(loaded["pip_preferences"]["playback_rate_step"], 0.1)

            # Overwrite file with truncated corrupt JSON -> quarantine `.corrupt.bak`.
            store_path.write_text("{corrupt truncated", encoding="utf-8")
            (corrupt_line,) = self.run_session(f"LOAD_FILE {to_hex(str(store_path))} 1")
            c_st, _cr, _cd, c_ow, c_bak_hex, c_loaded_hex = corrupt_line.split()
            self.assertEqual(c_st, "fallback_to_default")
            self.assertEqual(int(c_ow), 1)
            bak_path = Path(from_hex(c_bak_hex))
            self.assertTrue(bak_path.is_file())
            self.assertTrue(bak_path.name.endswith(".corrupt.bak"))
            self.assertEqual(bak_path.read_text(encoding="utf-8"), "{corrupt truncated")
            self.assertEqual(
                json.loads(from_hex(c_loaded_hex))["pip_preferences"][
                    "seek_step_seconds"
                ],
                10,
            )


class PipControlsNodeTest(unittest.TestCase):
    def test_node_pip_controls_suite(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed here")
        self.assertTrue(PIP_JS.is_file())
        self.assertTrue(PIP_TEST_JS.is_file())
        done = subprocess.run(
            [node, "--test", str(PIP_TEST_JS)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
        )
        self.assertEqual(
            done.returncode,
            0,
            f"node --test failed:\nSTDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
        )


if __name__ == "__main__":
    unittest.main()
