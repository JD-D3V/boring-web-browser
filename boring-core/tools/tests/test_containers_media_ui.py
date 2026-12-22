#!/usr/bin/env python3
"""Offline tests for MediaHubController and native Views UI for Containers & Media Hub.

Compiles and executes the real production C++20 files directly:
  - components/boring/media/media_hub_model.cc
  - components/boring/media/media_hub_controller.cc (MediaHubCoordinator)

Also verifies:
  - Active tab audio/video updates, no-op suppression, ReconcileLiveTabs, and
    ordered MediaTabRowSummary snapshots for Views
  - ToggleTabMuted, MuteAll, MuteAllExcept, and RestorePreviousMuteState undo
  - Per-site autoplay policy cycling (allow -> mute_autoplay -> block_autoplay),
    background-video keep-alive rules, and clamped PiP preferences
  - Debounced atomic persistence (`boring_media_hub.json`), startup async load
    race merging (preserving live tabs + mute undo snapshot + pre-load rule
    edits), `.corrupt.bak` quarantine, and `kNewerSchemaVersion` read-only guard
  - Native Chromium 159 Views / KeyedService / lifetime contracts in:
      * `components/boring/media/media_hub_controller.{h,cc}` & `BUILD.gn`
      * `chromium_src/chrome/browser/ui/views/boring/boring_container_badge.{h,cc}`
      * `chromium_src/chrome/browser/ui/views/boring/boring_container_menu.{h,cc}`
      * `chromium_src/chrome/browser/ui/views/boring/boring_media_popup.{h,cc}`
  - Zero em dashes, zero network calls, zero new Chromium patches, and strict
    Chromium 159 `clang-cl /Zs /WX` (`-Wall -Wextra -Wexit-time-destructors -Werror`)
    syntax verification on every new `.cc` file.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_containers_media_ui.py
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
TOOLS = CORE / "tools"
MEDIA_DIR = CORE / "components" / "boring" / "media"
VIEWS_BORING = CORE / "chromium_src" / "chrome" / "browser" / "ui" / "views" / "boring"
PATCHES_DIR = CORE / "patches"

MEDIA_MODEL_H = MEDIA_DIR / "media_hub_model.h"
MEDIA_MODEL_CC = MEDIA_DIR / "media_hub_model.cc"
MEDIA_CTRL_H = MEDIA_DIR / "media_hub_controller.h"
MEDIA_CTRL_CC = MEDIA_DIR / "media_hub_controller.cc"
MEDIA_GN = MEDIA_DIR / "BUILD.gn"

BADGE_H = VIEWS_BORING / "boring_container_badge.h"
BADGE_CC = VIEWS_BORING / "boring_container_badge.cc"
CMENU_H = VIEWS_BORING / "boring_container_menu.h"
CMENU_CC = VIEWS_BORING / "boring_container_menu.cc"
MPOPUP_H = VIEWS_BORING / "boring_media_popup.h"
MPOPUP_CC = VIEWS_BORING / "boring_media_popup.cc"

PROBE_CC = TESTS / "media_controller_probe.cc"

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

LIKE_CONTROLLER_OBJ = (
    "obj/components/boring/workspaces/workspaces/workspace_controller.obj"
)
LIKE_VIEWS_OBJ = (
    "obj/chrome/browser/ui/views/frame/horizontal_tab_strip_region_view/"
    "boring_earlier_popup.obj"
)

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402


def to_hex(text: str | bytes) -> str:
    raw = text.encode("utf-8") if isinstance(text, str) else text
    return raw.hex() if raw else "-"


def from_hex(text: str) -> str:
    return "" if text == "-" else bytes.fromhex(text).decode("utf-8")


def make_temp_dir() -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix="boring-cm-ui-test-", dir=base)


def find_clang_cl() -> Path | None:
    if CHROMIUM_159_CLANG_CL.is_file():
        return CHROMIUM_159_CLANG_CL
    found = shutil.which("clang-cl")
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


class MediaCoordinatorSession:
    """Interactive subprocess wrapper for media_controller_probe.exe."""

    def __init__(self, exe: str) -> None:
        self._proc = subprocess.Popen(
            [exe],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )

    def close(self) -> None:
        if self._proc.stdin:
            self._proc.stdin.close()
        try:
            self._proc.wait(timeout=30)
        finally:
            if self._proc.stdout:
                self._proc.stdout.close()
            if self._proc.stderr:
                self._proc.stderr.close()

    def __enter__(self) -> MediaCoordinatorSession:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def cmd(self, line: str) -> str:
        assert self._proc.stdin is not None
        assert self._proc.stdout is not None
        self._proc.stdin.write(line + "\n")
        self._proc.stdin.flush()
        out = self._proc.stdout.readline()
        if not out:
            err = self._proc.stderr.read() if self._proc.stderr else ""
            raise AssertionError(f"probe exited unexpectedly on {line!r}: {err}")
        return out.rstrip("\r\n")

    def cmd_json(self, line: str) -> dict | list:
        return json.loads(self.cmd(line))

    def init(
        self,
        store_path: Path | str = "",
        debounce_ms: int = 400,
        max_delay_ms: int = 2000,
    ) -> dict:
        res = self.cmd_json(
            f"INIT {to_hex(str(store_path))} {debounce_ms} {max_delay_ms}"
        )
        assert isinstance(res, dict)
        return res

    def load(self, now_ms: int = 1000, preserve_live: bool = True) -> dict:
        res = self.cmd_json(f"LOAD {now_ms} {int(preserve_live)}")
        assert isinstance(res, dict)
        return res

    def upsert_tab(
        self,
        tab_id: int,
        *,
        state: str = "playing",
        audible: bool = True,
        muted: bool = False,
        in_pip: bool = False,
        bg_keep: bool = False,
        has_video: bool = True,
        is_active: bool = False,
        updated_ms: int = 1000,
        title: str = "Sample Video",
        artist: str = "Channel",
        origin: str = "https://www.youtube.com/watch?v=1",
        host: str = "",
    ) -> str:
        return self.cmd(
            f"UPSERT_TAB {tab_id} {state} {int(audible)} {int(muted)} "
            f"{int(in_pip)} {int(bg_keep)} {int(has_video)} {int(is_active)} "
            f"{updated_ms} {to_hex(title)} {to_hex(artist)} "
            f"{to_hex(origin)} {to_hex(host)}"
        )

    def status(self) -> dict:
        res = self.cmd_json("STATUS")
        assert isinstance(res, dict)
        return res

    def summaries(self) -> list[dict]:
        res = self.cmd_json("SUMMARIES")
        assert isinstance(res, list)
        return res

    def dump(self) -> dict:
        return json.loads(from_hex(self.cmd("DUMP")))


class MediaHubCoordinatorProbeTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.exe = _probe_cache.build_probe(
            "media_controller_probe",
            [PROBE_CC, MEDIA_MODEL_CC, MEDIA_CTRL_CC],
            include_dirs=[CORE],
            extra_flags=("/DBORING_MEDIA_STANDALONE",),
        )

    def session(self) -> MediaCoordinatorSession:
        assert self.exe is not None
        return MediaCoordinatorSession(self.exe)

    def test_live_tab_updates_noop_suppression_and_ordered_summaries(self) -> None:
        with self.session() as s:
            s.init()
            self.assertEqual(
                s.upsert_tab(
                    10,
                    state="paused",
                    audible=False,
                    muted=False,
                    has_video=False,
                    updated_ms=1000,
                    title="Podcast Episode 1",
                    origin="https://podcasts.example.org/ep1",
                ),
                "ok",
            )
            self.assertEqual(
                s.upsert_tab(
                    20,
                    state="playing",
                    audible=True,
                    muted=False,
                    has_video=True,
                    updated_ms=2000,
                    title="Live Concert",
                    origin="https://www.youtube.com/watch?v=xyz",
                ),
                "ok",
            )

            # Volatile live tab events MUST NOT dirty persistent disk state.
            st = s.status()
            self.assertFalse(st["dirty"])
            self.assertEqual(st["persistent_revision"], 0)
            self.assertEqual(st["primary_tab_id"], 20)
            self.assertEqual(st["active_count"], 2)
            self.assertEqual(st["playing_count"], 1)
            self.assertEqual(st["audible_count"], 1)
            self.assertTrue(st["invariants_ok"])

            # Exact duplicate UpsertMediaTab and no-op setters MUST NOT bump revision.
            rev_before = st["revision"]
            self.assertEqual(
                s.upsert_tab(
                    20,
                    state="playing",
                    audible=True,
                    muted=False,
                    has_video=True,
                    updated_ms=2000,
                    title="  Live   Concert  ",
                    origin="https://www.youtube.com/watch?v=xyz",
                ),
                "ok",
            )
            self.assertEqual(s.cmd("SET_MUTED 20 0"), "ok")
            self.assertEqual(s.cmd("SET_PIP 20 0"), "ok")
            self.assertEqual(s.status()["revision"], rev_before)

            # Apply per-site autoplay & background rules and inspect row summaries.
            self.assertEqual(
                s.cmd(f"SET_AUTOPLAY {to_hex('youtube.com')} block_autoplay 2100"),
                "ok",
            )
            self.assertEqual(
                s.cmd(f"SET_BG_RULE {to_hex('youtube.com')} 1 2150"),
                "ok",
            )
            rows = s.summaries()
            self.assertEqual([r["tab_id"] for r in rows], [20, 10])
            self.assertEqual(rows[0]["host"], "www.youtube.com")
            self.assertEqual(rows[0]["effective_autoplay_policy"], "block_autoplay")
            self.assertFalse(rows[0]["has_explicit_autoplay_rule"])
            self.assertTrue(rows[0]["background_video_keep_alive"])
            self.assertEqual(rows[1]["host"], "podcasts.example.org")
            self.assertEqual(rows[1]["effective_autoplay_policy"], "allow")
            self.assertFalse(rows[1]["background_video_keep_alive"])

            # Reconcile drops closed tab 10, updates tab 20, and adds tab 30.
            rec = s.cmd(
                f"RECONCILE 2 "
                f"20 playing 1 0 1 1 2500 {to_hex('Live Concert')} "
                f"{to_hex('https://www.youtube.com/watch?v=xyz')} "
                f"30 playing 1 0 0 1 2600 {to_hex('Stream 30')} "
                f"{to_hex('https://twitch.tv/live')}"
            )
            self.assertEqual(rec, "ok 2")
            rows2 = s.summaries()
            self.assertEqual([r["tab_id"] for r in rows2], [20, 30])
            self.assertTrue(rows2[0]["in_pip"])
            self.assertTrue(s.status()["invariants_ok"])

    def test_mute_toggle_mute_all_except_and_undo_restore(self) -> None:
        with self.session() as s:
            s.init()
            s.upsert_tab(1, muted=False, updated_ms=100, title="One")
            s.upsert_tab(2, muted=False, updated_ms=200, title="Two")
            s.upsert_tab(3, muted=True, updated_ms=300, title="Three")

            # Toggle individual tab mute.
            self.assertEqual(s.cmd("TOGGLE_MUTED 1"), "ok")
            self.assertEqual(s.cmd("TOGGLE_MUTED 0"), "invalid_tab_id")
            self.assertEqual(s.cmd("TOGGLE_MUTED 999"), "not_found")
            by_id = {r["tab_id"]: r for r in s.summaries()}
            self.assertTrue(by_id[1]["muted"])
            self.assertFalse(by_id[2]["muted"])
            self.assertTrue(by_id[3]["muted"])

            # MuteAllExcept(3) unmutes tab 3 and mutes tab 2 (tab 1 already muted).
            solo = s.cmd_json("MUTE_ALL_EXCEPT 3")
            assert isinstance(solo, dict)
            self.assertTrue(solo["ok"])
            self.assertEqual(solo["affected_tabs"], 2)
            self.assertTrue(solo["can_restore"])
            by_id = {r["tab_id"]: r for r in s.summaries()}
            self.assertTrue(by_id[1]["muted"])
            self.assertTrue(by_id[2]["muted"])
            self.assertFalse(by_id[3]["muted"])

            # Repeating MuteAllExcept(3) is a no-op and preserves undo snapshot.
            rev_before = s.status()["revision"]
            solo2 = s.cmd_json("MUTE_ALL_EXCEPT 3")
            assert isinstance(solo2, dict)
            self.assertEqual(solo2["affected_tabs"], 0)
            self.assertTrue(solo2["can_restore"])
            self.assertEqual(s.status()["revision"], rev_before)

            # Restore restores {1: True, 2: False, 3: True} cleanly.
            restored = s.cmd_json("RESTORE_MUTE")
            assert isinstance(restored, dict)
            self.assertTrue(restored["ok"])
            self.assertEqual(restored["affected_tabs"], 2)
            self.assertFalse(restored["can_restore"])
            by_id = {r["tab_id"]: r for r in s.summaries()}
            self.assertTrue(by_id[1]["muted"])
            self.assertFalse(by_id[2]["muted"])
            self.assertTrue(by_id[3]["muted"])

            # Second restore fails cleanly with no_previous_mute_state.
            empty_restore = s.cmd_json("RESTORE_MUTE")
            assert isinstance(empty_restore, dict)
            self.assertEqual(empty_restore["status"], "no_previous_mute_state")

    def test_autoplay_cycling_background_rules_and_pip_preferences(self) -> None:
        with self.session() as s:
            s.init()
            # Cycle autoplay policy for youtube.com:
            # allow -> mute_autoplay -> block_autoplay -> allow.
            c1 = s.cmd_json(f"CYCLE_AUTOPLAY {to_hex('YouTube.COM')} 1000")
            c2 = s.cmd_json(f"CYCLE_AUTOPLAY {to_hex('youtube.com')} 1100")
            c3 = s.cmd_json(f"CYCLE_AUTOPLAY {to_hex('youtube.com')} 1200")
            c_bad = s.cmd_json(f"CYCLE_AUTOPLAY {to_hex('javascript:alert(1)')} 1300")
            assert isinstance(c1, dict) and isinstance(c2, dict)
            assert isinstance(c3, dict) and isinstance(c_bad, dict)
            self.assertEqual((c1["ok"], c1["policy"]), (True, "mute_autoplay"))
            self.assertEqual((c2["ok"], c2["policy"]), (True, "block_autoplay"))
            self.assertEqual((c3["ok"], c3["policy"]), (True, "allow"))
            self.assertEqual((c_bad["ok"], c_bad["status"]), (False, "invalid_host"))

            # Clamped PiP preferences + auto-PiP opt-in.
            pip = s.cmd_json("SET_PIP_PREFS 99 0.9 1 1 1400")
            assert isinstance(pip, dict)
            self.assertEqual(pip["seek_step_seconds"], 30)
            self.assertAlmostEqual(pip["playback_rate_step"], 0.5)
            self.assertTrue(pip["default_captions_enabled"])
            self.assertTrue(pip["auto_pip_on_tab_switch"])

            s.upsert_tab(7, state="playing", has_video=True, in_pip=False)
            self.assertEqual(s.cmd("SHOULD_AUTO_PIP 7"), "1")
            self.assertEqual(s.cmd("SET_AUTO_PIP 0 1500"), "0")
            self.assertEqual(s.cmd("SHOULD_AUTO_PIP 7"), "0")

            # No-op PiP setter does not increment persistent_revision.
            prev_p_rev = s.status()["persistent_revision"]
            self.assertEqual(s.cmd("SET_PIP_SEEK 30 1600"), "30")
            self.assertEqual(s.cmd("SET_PIP_CAPTIONS 1 1600"), "1")
            self.assertEqual(s.status()["persistent_revision"], prev_p_rev)

    def test_debounced_atomic_persistence_preload_merge_and_readonly_guard(
        self,
    ) -> None:
        with make_temp_dir() as tmp, self.session() as s:
            store_file = Path(tmp) / "boring_media_hub.json"
            s.init(store_file, debounce_ms=400, max_delay_ms=1000)

            loaded = s.load(now_ms=1000)
            self.assertEqual(loaded["status"], "not_found")
            self.assertFalse(loaded["dirty"])
            self.assertFalse(store_file.exists())

            # Rapid rule edits within 400ms debounce window do not hit disk yet.
            self.assertEqual(s.cmd("SET_DEF_AUTOPLAY mute_autoplay 1100"), "ok")
            self.assertEqual(
                s.cmd(f"SET_AUTOPLAY {to_hex('youtube.com')} block_autoplay 1200"),
                "ok",
            )
            self.assertEqual(
                s.cmd(f"SET_BG_RULE {to_hex('twitch.tv')} 1 1300"),
                "ok",
            )
            early = s.cmd_json("MAYBE_FLUSH 1500")
            assert isinstance(early, dict)
            self.assertTrue(early["dirty"])
            self.assertEqual(early["completed_save_count"], 0)
            self.assertFalse(store_file.exists())

            # Once debounce elapses (1300 + 400 = 1700), atomic write runs!
            due = s.cmd_json("MAYBE_FLUSH 1700")
            assert isinstance(due, dict)
            self.assertEqual(due["io_status"], "ok")
            self.assertFalse(due["dirty"])
            self.assertEqual(due["completed_save_count"], 1)
            self.assertTrue(store_file.is_file())
            snap1 = s.dump()

            # Max-delay cap flushes even under continuous 200ms edits.
            self.assertEqual(s.cmd("SET_PIP_SEEK 15 2000"), "15")
            self.assertEqual(s.cmd("SET_PIP_SEEK 20 2200"), "20")
            self.assertEqual(s.cmd("SET_PIP_SEEK 25 2500"), "25")
            self.assertEqual(s.cmd("SET_PIP_SEEK 30 2800"), "30")
            capped = s.cmd_json("MAYBE_FLUSH 3050")
            assert isinstance(capped, dict)
            self.assertFalse(capped["dirty"])
            self.assertEqual(capped["completed_save_count"], 2)
            snap2 = s.dump()
            self.assertNotEqual(snap1, snap2)

            # Startup async load race:
            # Before disk load completes, a user starts playing tab 88, mutes all,
            # AND sets a new site rule for vimeo.com. When AdoptLoadedState runs,
            # BOTH the live tab + mute undo snapshot AND the pre-load vimeo.com
            # rule MUST be preserved alongside the loaded youtube.com & twitch.tv
            # rules and seek_step_seconds=30 from disk!
            with self.session() as s2:
                s2.init(store_file, debounce_ms=400, max_delay_ms=1000)
                s2.upsert_tab(
                    88,
                    state="playing",
                    audible=True,
                    muted=False,
                    title="Startup Stream",
                    origin="https://vimeo.com/123",
                )
                s2.cmd_json("MUTE_ALL")
                self.assertEqual(
                    s2.cmd(f"SET_AUTOPLAY {to_hex('vimeo.com')} allow 4000"), "ok"
                )
                adopted = s2.cmd_json(f"ADOPT_FILE {to_hex(str(store_file))} 4100 1 1")
                assert isinstance(adopted, dict)
                self.assertEqual(adopted["status"], "ok")
                self.assertTrue(adopted["dirty"])
                self.assertEqual(adopted["active_count"], 1)
                self.assertTrue(adopted["can_restore"])
                self.assertTrue(adopted["invariants_ok"])

                merged_dump = s2.dump()
                self.assertEqual(
                    merged_dump["default_autoplay_policy"], "mute_autoplay"
                )
                self.assertEqual(
                    merged_dump["pip_preferences"]["seek_step_seconds"], 30
                )
                self.assertEqual(
                    merged_dump["site_autoplay_policies"],
                    {"vimeo.com": "allow", "youtube.com": "block_autoplay"},
                )
                self.assertEqual(
                    merged_dump["site_background_video_rules"], {"twitch.tv": True}
                )

                # External save completion clears dirty only for matching revision.
                p_rev = s2.status()["persistent_revision"]
                stale_done = s2.cmd_json(f"EXT_SAVE_DONE {p_rev - 1} 1")
                assert isinstance(stale_done, dict)
                self.assertTrue(stale_done["dirty"])
                exact_done = s2.cmd_json(f"EXT_SAVE_DONE {p_rev} 1")
                assert isinstance(exact_done, dict)
                self.assertFalse(exact_done["dirty"])

            # Newer schema version enters read-only mode and NEVER overwrites disk.
            future_payload = json.dumps(
                {
                    "schema_version": 99,
                    "default_autoplay_policy": "block_autoplay",
                    "pip_preferences": {"seek_step_seconds": 20},
                }
            )
            store_file.write_text(future_payload, encoding="utf-8")
            with self.session() as s3:
                s3.init(store_file)
                fut = s3.load(now_ms=5000)
                self.assertEqual(fut["status"], "newer_schema_version")
                self.assertTrue(fut["read_only"])
                s3.cmd(f"SET_AUTOPLAY {to_hex('example.com')} allow 5100")
                flushed = s3.cmd_json("FLUSH_NOW")
                assert isinstance(flushed, dict)
                self.assertTrue(flushed["read_only"])
                self.assertEqual(flushed["completed_save_count"], 0)
                self.assertEqual(store_file.read_text(encoding="utf-8"), future_payload)

            # Corrupt file on disk quarantines `.corrupt.bak` and recovers defaults.
            store_file.write_text("{corrupt media payload", encoding="utf-8")
            with self.session() as s4:
                s4.init(store_file)
                corrupt = s4.load(now_ms=6000)
                self.assertEqual(corrupt["status"], "fallback_to_default")
                self.assertTrue(corrupt["dirty"])
                self.assertTrue(corrupt["backup_path"].endswith(".corrupt.bak"))
                self.assertTrue(Path(corrupt["backup_path"]).is_file())


class ContainersAndMediaUiContractTest(unittest.TestCase):
    OWNED_FILES = (
        MEDIA_CTRL_H,
        MEDIA_CTRL_CC,
        MEDIA_GN,
        BADGE_H,
        BADGE_CC,
        CMENU_H,
        CMENU_CC,
        MPOPUP_H,
        MPOPUP_CC,
        PROBE_CC,
    )

    def test_zero_em_dashes_in_all_owned_files(self) -> None:
        for path in self.OWNED_FILES:
            self.assertTrue(path.is_file(), f"Missing file: {path}")
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, f"em dash found in {path.name}")
            self.assertNotIn("&mdash;", text.lower(), f"&mdash; in {path.name}")
            self.assertNotIn("&#8212;", text, f"&#8212; in {path.name}")
            self.assertNotIn("&#x2014;", text.lower(), f"&#x2014; in {path.name}")

    def test_zero_network_calls_or_new_chromium_patches(self) -> None:
        url_re = re.compile(r"['\"]https?://[A-Za-z0-9.-]+")
        forbidden_tokens = (
            '#include "net/',
            '#include "services/network/',
            "URLLoader",
            "SimpleURLLoader",
            "URLLoaderFactory",
            "winhttp",
            "wininet",
            "winsock",
        )
        for path in (
            MEDIA_CTRL_H,
            MEDIA_CTRL_CC,
            BADGE_H,
            BADGE_CC,
            CMENU_H,
            CMENU_CC,
            MPOPUP_H,
            MPOPUP_CC,
        ):
            raw = path.read_text(encoding="utf-8")
            code = "\n".join(
                ln
                for ln in raw.splitlines()
                if not ln.lstrip().startswith(("//", "/*", "*"))
            )
            for token in forbidden_tokens:
                self.assertNotIn(token, code, f"{token!r} found in {path.name}")
            self.assertEqual(
                url_re.findall(code),
                [],
                f"Unexpected hardcoded remote URL in {path.name}",
            )

        if PATCHES_DIR.is_dir():
            for patch in PATCHES_DIR.rglob("*.patch"):
                low = patch.name.lower()
                for forbidden in ("container", "media_hub", "media-hub", "pip"):
                    self.assertNotIn(
                        forbidden, low, f"Unexpected Chromium patch: {patch}"
                    )

    def test_media_build_gn_wiring_and_chromium_159_deps(self) -> None:
        gn = MEDIA_GN.read_text(encoding="utf-8")
        self.assertIn('source_set("media")', gn)
        for src in (
            '"media_hub_controller.cc"',
            '"media_hub_controller.h"',
            '"media_hub_model.cc"',
            '"media_hub_model.h"',
            '"pip_controls.js"',
        ):
            self.assertIn(src, gn, src)

        expected_deps = (
            "//base",
            "//chrome/browser/profiles:profile",
            "//components/keyed_service/content",
            "//components/keyed_service/core",
            "//content/public/browser",
        )
        for dep in expected_deps:
            self.assertIn(f'"{dep}"', gn, dep)

        if CHROMIUM_159_SRC.is_dir():
            for dep in re.findall(r'"(//[^"]+)"', gn):
                rel_dir = dep.removeprefix("//").split(":", 1)[0]
                gn_file = CHROMIUM_159_SRC / rel_dir / "BUILD.gn"
                self.assertTrue(gn_file.is_file(), f"missing GN file: {gn_file}")

    def test_chromium_159_headers_exist_for_every_include(self) -> None:
        if not CHROMIUM_159_SRC.is_dir():
            self.skipTest(f"Chromium 159 tree not present at {CHROMIUM_159_SRC}")

        include_re = re.compile(r'^\s*#\s*include\s+"([^"]+)"', re.MULTILINE)
        checked_files = (
            MEDIA_CTRL_H,
            MEDIA_CTRL_CC,
            BADGE_H,
            BADGE_CC,
            CMENU_H,
            CMENU_CC,
            MPOPUP_H,
            MPOPUP_CC,
        )
        search_roots = [
            CORE,
            CORE / "chromium_src",
            CHROMIUM_159_SRC,
            CHROMIUM_159_OUT / "gen",
        ]
        if CHROMIUM_159_FALLBACK_GEN.is_dir():
            search_roots.append(CHROMIUM_159_FALLBACK_GEN)

        for path in checked_files:
            text = path.read_text(encoding="utf-8")
            for match in include_re.finditer(text):
                inc = match.group(1)
                exists = any((root / inc).is_file() for root in search_roots)
                self.assertTrue(
                    exists,
                    f"unresolved include {inc!r} in {path.name}",
                )

    def test_controller_and_views_lifetime_and_ui_contracts(self) -> None:
        ctrl_h = MEDIA_CTRL_H.read_text(encoding="utf-8")
        ctrl_cc = MEDIA_CTRL_CC.read_text(encoding="utf-8")
        badge_h = BADGE_H.read_text(encoding="utf-8")
        badge_cc = BADGE_CC.read_text(encoding="utf-8")
        cmenu_h = CMENU_H.read_text(encoding="utf-8")
        cmenu_cc = CMENU_CC.read_text(encoding="utf-8")
        mpopup_h = MPOPUP_H.read_text(encoding="utf-8")
        mpopup_cc = MPOPUP_CC.read_text(encoding="utf-8")

        # 1. MediaHubController KeyedService + off-UI-thread atomic I/O + !loaded_ guard.
        for needle in (
            "class MediaHubCoordinator",
            "class MediaHubController : public KeyedService",
            "class MediaHubControllerFactory : public ProfileKeyedServiceFactory",
            '"boring_media_hub.json"',
            "ProfileSelections::BuildForRegularProfile()",
            "profile->IsOffTheRecord()",
            "profile->IsGuestSession()",
            "!profile->IsRegularProfile()",
            "BuildServiceInstanceForBrowserContext(",
            "base::ImportantFileWriter::WriteFileAtomically(",
            "base::ThreadPool::CreateSequencedTaskRunner(",
            "base::OneShotTimer save_timer_;",
            "if (shutdown_ || !loaded_ || coordinator_.read_only() ||",
            "if (loaded_ && coordinator_.dirty() && !coordinator_.read_only() &&",
        ):
            self.assertIn(needle, ctrl_h + ctrl_cc, needle)

        # 2. BoringContainerBadge: hidden on Personal, accessible pill + tooltip + menu.
        for needle in (
            "METADATA_HEADER(BoringContainerBadge, views::Button)",
            "BEGIN_METADATA(BoringContainerBadge)",
            "public views::ContextMenuController",
            "boring::containers::kDefaultContainerId",
            "ShouldShowForContainer(",
            "SetVisible(false);",
            "boring_ui::ShouldUseBoringGlass(",
            "SetFocusBehavior(FocusBehavior::ALWAYS)",
            "GetViewAccessibility().SetName(",
            "SetTooltipText(",
            "set_context_menu_controller(nullptr);",
            "menu_->Cancel();",
        ):
            self.assertIn(needle, badge_h + badge_cc, needle)

        # 3. BoringContainerMenu: exact items, 16px corners, SimpleMenuModel before MenuRunner.
        for needle in (
            '#include "ui/menus/simple_menu_model.h"',
            "views::MenuRunner",
            "boring_ui::kPopupCornerRadius",
            'u"Open current site in..."',
            'u"Always open this site in "',
            'u" cookies and site data"',
            'u"Manage containers"',
            "NormalizeAndValidateRuleHost(",
            "!active_container_.is_default",
            "on_closed_.Reset();",
            "weak_factory_.InvalidateWeakPtrs();",
            "if (!self || self->IsRunning()) {",
        ):
            self.assertIn(needle, cmenu_h + cmenu_cc, needle)

        self.assertLess(
            cmenu_cc.index("weak_factory_.InvalidateWeakPtrs();"),
            cmenu_cc.index("runner_->Cancel();"),
        )
        self.assertGreaterEqual(
            cmenu_cc.count(
                "active_container_.id != boring::containers::kDefaultContainerId"
            ),
            4,
        )

        self.assertLess(
            cmenu_h.index(
                "std::unique_ptr<ui::SimpleMenuModel> open_in_submenu_model_;"
            ),
            cmenu_h.index("std::unique_ptr<views::MenuRunner> runner_;"),
        )
        self.assertLess(
            cmenu_h.index("std::unique_ptr<ui::SimpleMenuModel> menu_model_;"),
            cmenu_h.index("std::unique_ptr<views::MenuRunner> runner_;"),
        )

        # 4. BoringMediaPopup: 16px opaque satin bubble, actions, BubbleDialogDelegate before Widget.
        for needle in (
            "boring_ui::kPopupCornerRadius",
            "boring_ui::kPopupCardRadius",
            "boring_ui::kPopupRowRadius",
            "boring_ui::CreateSatinPopupBackground(",
            "boring_ui::CreateTonalChipBackground(",
            'u"Focus tab"',
            'u"Mute"',
            'u"Unmute"',
            'u"Mute all others"',
            'u"Restore mutes"',
            'u"Autoplay: Allow"',
            'u"Autoplay: Mute"',
            'u"Autoplay: Block"',
            "base::ScopedObservation<boring::media::MediaHubController,",
            "base::WeakPtr<views::Widget> owner_widget_;",
            "owner_widget_.get()",
            "if (widget_ && !widget_->IsClosed()) {",
            "snapshot.emplace_back(tab_id, session.muted);",
            "base::WeakPtr<BoringMediaPopup> self = weak_factory_.GetWeakPtr();",
            "weak_factory_.InvalidateWeakPtrs();",
            "controller_observation_.Reset();",
            "widget_.reset();",
        ):
            self.assertIn(needle, mpopup_h + mpopup_cc, needle)
        self.assertNotIn("raw_ptr<views::Widget> owner_widget_", mpopup_h)

        self.assertLess(
            mpopup_h.index("std::unique_ptr<views::BubbleDialogDelegate> delegate_;"),
            mpopup_h.index("std::unique_ptr<views::Widget> widget_;"),
        )

    def test_clang_cl_strict_standalone_syntax_check(self) -> None:
        clang_cl = find_clang_cl()
        if not clang_cl:
            self.skipTest("clang-cl is not installed here")
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("Visual Studio 2022 headers are not installed here")

        env, _cl = _probe_cache._vcvars_env(vcvars)
        for src in (MEDIA_MODEL_CC, MEDIA_CTRL_CC, PROBE_CC):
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
                    "/DBORING_MEDIA_STANDALONE",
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
                    f"clang-cl /Zs failed on {src.name}:\n{done.stdout}\n{done.stderr}",
                )

    def test_clang_cl_strict_chromium_159_headers_syntax_check(self) -> None:
        if not (CHROMIUM_159_OUT / "build.ninja").is_file():
            self.skipTest(f"Chromium 159 build.ninja not found in {CHROMIUM_159_OUT}")
        gen_include = find_chromium_159_gen_dir()
        if (
            gen_include is None
            and not (
                CHROMIUM_159_OUT
                / "gen"
                / "chrome"
                / "app"
                / "vector_icons"
                / "vector_icons.h"
            ).is_file()
        ):
            self.skipTest("Chromium 159 generated headers not present")

        targets = (
            (MEDIA_CTRL_CC, LIKE_CONTROLLER_OBJ),
            (CMENU_CC, LIKE_VIEWS_OBJ),
            (BADGE_CC, LIKE_VIEWS_OBJ),
            (MPOPUP_CC, LIKE_VIEWS_OBJ),
        )
        base_cmds: dict[str, list[str]] = {}
        for src, like_obj in targets:
            with self.subTest(source=src.name):
                if like_obj not in base_cmds:
                    base_cmds[like_obj] = check_compile.ninja_command(
                        CHROMIUM_159_OUT, like_obj
                    )
                cmd = check_compile.retarget(base_cmds[like_obj], src.resolve(), None)
                if "/" in cmd[0] or "\\" in cmd[0]:
                    cmd[0] = str((CHROMIUM_159_OUT / cmd[0]).resolve())
                if gen_include is not None:
                    remapped: list[str] = []
                    for arg in cmd:
                        if arg in ("-Igen", "/Igen"):
                            remapped.append(f"-I{gen_include.as_posix()}")
                        elif arg.startswith(("-Igen/", "/Igen/")):
                            remapped.append(f"-I{(gen_include / arg[6:]).as_posix()}")
                        else:
                            remapped.append(arg)
                    cmd = remapped
                # Enforce -Wall -Wextra -Wexit-time-destructors -Werror and /WX
                # while preserving Chromium 159's own -Wno-unused-parameter and
                # -Wno-missing-field-initializers suppressions required by
                # upstream //base, //skia, and //ui/views headers.
                cmd.extend(
                    [
                        "/WX",
                        "/clang:-Wall",
                        "/clang:-Wextra",
                        "/clang:-Wno-unused-parameter",
                        "/clang:-Wno-missing-field-initializers",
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
                    f"Chromium 159 clang-cl /Zs /WX failed on {src.name}:\n"
                    f"STDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
                )


if __name__ == "__main__":
    unittest.main()
