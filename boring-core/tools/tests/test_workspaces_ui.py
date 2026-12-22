#!/usr/bin/env python3
"""Offline tests for WorkspaceCoordinator, WorkspaceController, and native Views UI.

Compiles and executes the real production C++20 files directly:
  - components/boring/workspaces/workspace_model.cc
  - components/boring/workspaces/workspace_store.cc
  - components/boring/workspaces/workspace_controller.cc (WorkspaceCoordinator)

Also validates:
  - Tab visibility filtering on workspace switch (pinned tabs stay visible
    across all workspaces; unpinned tabs partition cleanly with zero orphans)
  - Numbered shortcut switching (1..9) and MRU previous-workspace toggling
  - Moving active tabs and tab groups across workspaces + TabStrip sync
  - Safe deletion (default workspace undeletable), archive-tabs, and restore
  - Debounced atomic persistence (`boring_workspaces.json`) and reload round-trip,
    newer-schema read-only protection, and startup load/merge race safety
  - Chromium 159 Views / KeyedService / header contracts in
    `boring_workspace_strip.{h,cc}`, `boring_workspace_menu.{h,cc}`, and
    `workspace_controller.{h,cc}`
  - Zero em dashes, zero network calls, zero new patches, and warning-free
    `clang-cl /Zs` compilation.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_workspaces_ui.py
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
WS_DIR = CORE / "components" / "boring" / "workspaces"
VIEWS_BORING = CORE / "chromium_src" / "chrome" / "browser" / "ui" / "views" / "boring"

MODEL_H = WS_DIR / "workspace_model.h"
MODEL_CC = WS_DIR / "workspace_model.cc"
STORE_H = WS_DIR / "workspace_store.h"
STORE_CC = WS_DIR / "workspace_store.cc"
CTRL_H = WS_DIR / "workspace_controller.h"
CTRL_CC = WS_DIR / "workspace_controller.cc"
WS_GN = WS_DIR / "BUILD.gn"

STRIP_H = VIEWS_BORING / "boring_workspace_strip.h"
STRIP_CC = VIEWS_BORING / "boring_workspace_strip.cc"
MENU_H = VIEWS_BORING / "boring_workspace_menu.h"
MENU_CC = VIEWS_BORING / "boring_workspace_menu.cc"

PROBE_CC = TESTS / "workspace_controller_probe.cc"

CHROMIUM_159_SRC = Path(r"E:\ung-159-112\build\src")
CLANG_CL_CANDIDATES = (
    CHROMIUM_159_SRC
    / "third_party"
    / "llvm-build"
    / "Release+Asserts"
    / "bin"
    / "clang-cl.exe",
)

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

import _probe_cache  # noqa: E402


def to_hex(text: str) -> str:
    raw = text.encode("utf-8")
    return raw.hex() if raw else "-"


def from_hex(text: str) -> str:
    return "" if text == "-" else bytes.fromhex(text).decode("utf-8")


def make_temp_dir() -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix="boring-ws-ui-test-", dir=base)


def find_clang_cl() -> Path | None:
    for cand in CLANG_CL_CANDIDATES:
        if cand.is_file():
            return cand
    found = shutil.which("clang-cl")
    return Path(found) if found else None


class CoordinatorSession:
    """Interactive subprocess wrapper for workspace_controller_probe.exe."""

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

    def __enter__(self) -> CoordinatorSession:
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

    def load(self, now_ms: int = 1000, seed_starters: bool = True) -> dict:
        res = self.cmd_json(f"LOAD {now_ms} {int(seed_starters)}")
        assert isinstance(res, dict)
        return res

    def add_tab(
        self,
        tab_id: int,
        url: str,
        title: str,
        *,
        workspace_id: str = "-",
        group_id: str = "-",
        pinned: bool = False,
        insert_idx: int = -1,
        activate: bool = False,
        now_ms: int = 1000,
    ) -> str:
        return self.cmd(
            f"TAB_CREATED {tab_id} {to_hex(url)} {to_hex(title)} "
            f"{workspace_id} {group_id} {int(pinned)} {insert_idx} "
            f"{int(activate)} {now_ms}"
        )

    def switch(self, ws_id: str, now_ms: int) -> dict:
        res = self.cmd_json(f"SWITCH {ws_id} {now_ms}")
        assert isinstance(res, dict)
        return res

    def switch_index(self, one_based: int, now_ms: int) -> dict:
        res = self.cmd_json(f"SWITCH_INDEX {one_based} {now_ms}")
        assert isinstance(res, dict)
        return res

    def switch_prev(self, now_ms: int) -> dict:
        res = self.cmd_json(f"SWITCH_PREV {now_ms}")
        assert isinstance(res, dict)
        return res

    def move_tab(
        self,
        tab_id: int,
        target_ws: str,
        now_ms: int,
        insert_idx: int = -1,
    ) -> dict:
        res = self.cmd_json(f"MOVE_TAB {tab_id} {target_ws} {insert_idx} {now_ms}")
        assert isinstance(res, dict)
        return res

    def move_active_tab(
        self,
        target_ws: str,
        now_ms: int,
        fallback_tab_id: int = 0,
    ) -> dict:
        res = self.cmd_json(f"MOVE_ACTIVE_TAB {target_ws} {fallback_tab_id} {now_ms}")
        assert isinstance(res, dict)
        return res

    def move_group(self, group_id: str, target_ws: str, now_ms: int) -> dict:
        res = self.cmd_json(f"MOVE_GROUP {group_id} {target_ws} {now_ms}")
        assert isinstance(res, dict)
        return res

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


class WorkspaceCoordinatorProbeTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.exe = _probe_cache.build_probe(
            "workspace_controller_probe",
            [PROBE_CC, MODEL_CC, STORE_CC, CTRL_CC],
            include_dirs=[CORE],
            extra_flags=("/DBORING_WORKSPACES_STANDALONE",),
        )

    def session(self) -> CoordinatorSession:
        assert self.exe is not None
        return CoordinatorSession(self.exe)

    def assert_visibility_partition(self, vis: dict, all_live_tabs: set[int]) -> None:
        visible = vis["visible_tab_ids"]
        hidden = vis["hidden_tab_ids"]
        pinned = vis["pinned_visible_tab_ids"]
        # No duplicates anywhere.
        self.assertEqual(len(visible), len(set(visible)), vis)
        self.assertEqual(len(hidden), len(set(hidden)), vis)
        self.assertEqual(len(pinned), len(set(pinned)), vis)
        # Disjoint union equals every live tab (zero orphans).
        self.assertEqual(set(visible) & set(hidden), set(), vis)
        self.assertEqual(set(visible) | set(hidden), all_live_tabs, vis)
        # Every pinned tab is in visible and NEVER in hidden or tabs_to_hide.
        self.assertTrue(set(pinned).issubset(set(visible)), vis)
        self.assertEqual(set(pinned) & set(hidden), set(), vis)
        self.assertEqual(set(pinned) & set(vis["tabs_to_hide"]), set(), vis)

    def test_tab_visibility_filtering_keeps_pinned_tabs_visible(self) -> None:
        with self.session() as s:
            s.init()
            loaded = s.load(now_ms=1000, seed_starters=True)
            self.assertEqual(loaded["workspaces_count"], 3)
            self.assertTrue(loaded["invariants_ok"])

            # Personal (default): pinned 1, unpinned 2 and 3 (active = 3).
            self.assertEqual(
                s.add_tab(
                    1,
                    "https://mail.example/",
                    "Mail",
                    workspace_id="default",
                    pinned=True,
                    now_ms=1010,
                ),
                "ok",
            )
            self.assertEqual(
                s.add_tab(
                    2,
                    "https://home.example/",
                    "Home",
                    workspace_id="default",
                    now_ms=1020,
                ),
                "ok",
            )
            self.assertEqual(
                s.add_tab(
                    3,
                    "https://notes.example/",
                    "Notes",
                    workspace_id="default",
                    activate=True,
                    now_ms=1030,
                ),
                "ok",
            )

            # Work: pinned 4, unpinned 5 and 6 (active = 6).
            self.assertEqual(
                s.add_tab(
                    4,
                    "https://calendar.example/",
                    "Calendar",
                    workspace_id="work",
                    pinned=True,
                    now_ms=1040,
                ),
                "ok",
            )
            self.assertEqual(
                s.add_tab(
                    5,
                    "https://docs.example/spec",
                    "Spec",
                    workspace_id="work",
                    now_ms=1050,
                ),
                "ok",
            )
            self.assertEqual(
                s.add_tab(
                    6,
                    "https://code.example/pr",
                    "PR Review",
                    workspace_id="work",
                    activate=True,
                    now_ms=1060,
                ),
                "ok",
            )

            all_live = {1, 2, 3, 4, 5, 6}

            # Initial plan in Personal: pinned (1, 4) + Personal unpinned (2, 3).
            init_vis = s.cmd_json("VISIBILITY -")
            assert isinstance(init_vis, dict)
            self.assert_visibility_partition(init_vis, all_live)
            self.assertEqual(init_vis["pinned_visible_tab_ids"], [1, 4])
            self.assertEqual(init_vis["visible_tab_ids"], [1, 4, 2, 3])
            self.assertEqual(init_vis["hidden_tab_ids"], [5, 6])
            self.assertEqual(init_vis["tab_to_activate"], 3)

            # Switch Personal -> Work:
            # Pinned 1 & 4 stay visible (NOT hidden); 2,3 hide; 5,6 show.
            sw_work = s.switch("work", now_ms=2000)
            self.assertTrue(sw_work["ok"])
            self.assertEqual(sw_work["previous_workspace_id"], "default")
            self.assertEqual(sw_work["active_workspace_id"], "work")
            vis_work = sw_work["visibility"]
            self.assert_visibility_partition(vis_work, all_live)
            self.assertTrue(vis_work["changed"])
            self.assertEqual(vis_work["pinned_visible_tab_ids"], [1, 4])
            self.assertEqual(vis_work["visible_tab_ids"], [1, 4, 5, 6])
            self.assertEqual(vis_work["hidden_tab_ids"], [2, 3])
            self.assertEqual(vis_work["tabs_to_show"], [5, 6])
            self.assertEqual(vis_work["tabs_to_hide"], [2, 3])
            self.assertEqual(vis_work["tab_to_activate"], 6)

            for tid in (1, 4, 5, 6):
                self.assertEqual(s.cmd(f"IS_VISIBLE {tid}"), "1")
            for tid in (2, 3):
                self.assertEqual(s.cmd(f"IS_VISIBLE {tid}"), "0")

            # Switch Work -> Research (0 unpinned tabs): pinned 1 & 4 stay visible.
            sw_res = s.switch("research", now_ms=3000)
            self.assertTrue(sw_res["ok"])
            vis_res = sw_res["visibility"]
            self.assert_visibility_partition(vis_res, all_live)
            self.assertEqual(vis_res["visible_tab_ids"], [1, 4])
            self.assertEqual(vis_res["pinned_visible_tab_ids"], [1, 4])
            self.assertEqual(vis_res["tabs_to_show"], [])
            self.assertEqual(vis_res["tabs_to_hide"], [5, 6])
            self.assertEqual(vis_res["tab_to_activate"], 1)

            # Re-selecting the active workspace is a clean no-op delta.
            sw_same = s.switch("research", now_ms=3100)
            self.assertTrue(sw_same["ok"])
            self.assertFalse(sw_same["visibility"]["changed"])
            self.assertEqual(sw_same["visibility"]["tabs_to_show"], [])
            self.assertEqual(sw_same["visibility"]["tabs_to_hide"], [])
            self.assertTrue(s.status()["invariants_ok"])

    def test_mru_and_numbered_shortcut_switching(self) -> None:
        with self.session() as s:
            s.init()
            s.load(now_ms=1000, seed_starters=True)
            # Create extra workspaces up to 10 total so 1..9 and >9 are tested.
            for idx in range(4, 11):
                created = s.cmd_json(
                    f"CREATE_WS {to_hex(f'Space {idx}')} folder blue {1000 + idx} 0 ws{idx}"
                )
                assert isinstance(created, dict)
                self.assertTrue(created["ok"])

            # Index 1 -> default, Index 2 -> work, Index 9 -> ws9.
            r2 = s.switch_index(2, now_ms=2000)
            self.assertTrue(r2["ok"])
            self.assertEqual(r2["active_workspace_id"], "work")

            r9 = s.switch_index(9, now_ms=2100)
            self.assertTrue(r9["ok"])
            self.assertEqual(r9["active_workspace_id"], "ws9")

            # MRU previous toggles ws9 <-> work cleanly.
            prev1 = s.switch_prev(now_ms=2200)
            self.assertTrue(prev1["ok"])
            self.assertEqual(prev1["active_workspace_id"], "work")

            prev2 = s.switch_prev(now_ms=2300)
            self.assertTrue(prev2["ok"])
            self.assertEqual(prev2["active_workspace_id"], "ws9")

            # Index 1 switches back to default.
            r1 = s.switch_index(1, now_ms=2400)
            self.assertTrue(r1["ok"])
            self.assertEqual(r1["active_workspace_id"], "default")

            # Out-of-range shortcut indices (0 and 10) fail without mutating state.
            r0 = s.switch_index(0, now_ms=2500)
            self.assertEqual(r0["status"], "not_found")
            self.assertEqual(r0["active_workspace_id"], "default")

            r10 = s.switch_index(10, now_ms=2600)
            self.assertEqual(r10["status"], "not_found")
            self.assertEqual(r10["active_workspace_id"], "default")

            # Single-workspace model returns no_previous_workspace cleanly.
            s.init()
            s.load(now_ms=3000, seed_starters=False)
            no_prev = s.switch_prev(now_ms=3100)
            self.assertEqual(no_prev["status"], "no_previous_workspace")
            self.assertEqual(no_prev["active_workspace_id"], "default")
            self.assertTrue(s.status()["invariants_ok"])

    def test_tab_lifecycle_and_moving_tabs_and_groups_across_workspaces(self) -> None:
        with self.session() as s:
            s.init()
            s.load(now_ms=1000, seed_starters=True)

            # Create tabs in active workspace (default), reorder, update, pin/unpin.
            self.assertEqual(
                s.add_tab(10, "https://a.example/", "A", activate=True, now_ms=1010),
                "ok",
            )
            self.assertEqual(
                s.add_tab(11, "https://b.example/", "B", now_ms=1020), "ok"
            )
            self.assertEqual(
                s.add_tab(12, "https://c.example/", "C", pinned=True, now_ms=1030),
                "ok",
            )
            self.assertEqual(s.cmd("TAB_MOVED 11 0 1040"), "ok")
            self.assertEqual(
                s.cmd(
                    f"TAB_UPDATED 11 {to_hex('https://b.example/v2')} "
                    f"{to_hex('B v2')} -1 1050"
                ),
                "ok",
            )
            self.assertEqual(s.cmd("TAB_ACTIVATED 11 1060 0"), "ok default")

            # No-op TAB_UPDATED (same sanitized URL, title, and pinned state)
            # and no-op TAB_ACTIVATED must NOT bump revision or re-dirty state
            # so spinner/favicon ticks never thrash disk writes or rebuild pills.
            rev_before_noop = s.status()["revision"]
            self.assertEqual(
                s.cmd(
                    f"TAB_UPDATED 11 {to_hex('https://b.example/v2')} "
                    f"{to_hex('  B   v2  ')} 0 1070"
                ),
                "ok",
            )
            self.assertEqual(s.status()["revision"], rev_before_noop)
            self.assertEqual(s.cmd("TAB_ACTIVATED 11 1080 0"), "ok default")
            self.assertEqual(s.status()["revision"], rev_before_noop)
            # A genuine title change still increments revision cleanly.
            self.assertEqual(
                s.cmd(
                    f"TAB_UPDATED 11 {to_hex('https://b.example/v2')} "
                    f"{to_hex('B v2 edited')} -1 1090"
                ),
                "ok",
            )
            self.assertEqual(s.status()["revision"], rev_before_noop + 1)
            # Restore title back to 'B v2' before remaining assertions.
            self.assertEqual(
                s.cmd(
                    f"TAB_UPDATED 11 {to_hex('https://b.example/v2')} "
                    f"{to_hex('B v2')} -1 1095"
                ),
                "ok",
            )

            # Move active tab (11) from default -> work:
            # 11 hides immediately; tab_to_activate falls back to remaining tab 10.
            mv = s.move_active_tab("work", now_ms=1100)
            self.assertTrue(mv["ok"])
            self.assertTrue(mv["visibility"]["changed"])
            self.assertEqual(mv["visibility"]["tabs_to_hide"], [11])
            self.assertEqual(mv["visibility"]["tab_to_activate"], 10)
            self.assert_visibility_partition(mv["visibility"], {10, 11, 12})

            # Moving pinned tab (12) from default -> work keeps it visible!
            mv_pin = s.move_tab(12, "work", now_ms=1150)
            self.assertTrue(mv_pin["ok"])
            self.assertEqual(mv_pin["visibility"]["tabs_to_hide"], [])
            self.assertIn(12, mv_pin["visibility"]["pinned_visible_tab_ids"])
            self.assert_visibility_partition(mv_pin["visibility"], {10, 11, 12})

            # Create a tab group in default with two tabs and move the group
            # atomically to research.
            self.assertEqual(
                s.cmd(f"UPSERT_GROUP default grp_r {to_hex('Reading')} amber 0 1200"),
                "ok",
            )
            self.assertEqual(
                s.add_tab(
                    20,
                    "https://r1.example/",
                    "R1",
                    workspace_id="default",
                    group_id="grp_r",
                    now_ms=1210,
                ),
                "ok",
            )
            self.assertEqual(
                s.add_tab(
                    21,
                    "https://r2.example/",
                    "R2",
                    workspace_id="default",
                    group_id="grp_r",
                    now_ms=1220,
                ),
                "ok",
            )
            mv_grp = s.move_group("grp_r", "research", now_ms=1300)
            self.assertTrue(mv_grp["ok"])
            self.assertEqual(mv_grp["visibility"]["tabs_to_hide"], [20, 21])
            self.assert_visibility_partition(mv_grp["visibility"], {10, 11, 12, 20, 21})

            # Live strip reconcile adds tab 30, drops closed tab 10, zero orphans.
            rec = s.cmd(
                f"RECONCILE 1400 30 5 "
                f"11 {to_hex('https://b.example/v2')} {to_hex('B v2')} 0 "
                f"12 {to_hex('https://c.example/')} {to_hex('C')} 1 "
                f"20 {to_hex('https://r1.example/')} {to_hex('R1')} 0 "
                f"21 {to_hex('https://r2.example/')} {to_hex('R2')} 0 "
                f"30 {to_hex('https://new.example/')} {to_hex('New')} 0"
            )
            self.assertEqual(rec, "ok 5")
            st = s.status()
            self.assertTrue(st["invariants_ok"], st)
            self.assertEqual(st["total_tabs"], 5)

    def test_safe_deletion_archive_tabs_and_restore_zero_orphans(self) -> None:
        with self.session() as s:
            s.init()
            s.load(now_ms=1000, seed_starters=True)

            # Seed Personal with 1 pinned + 2 unpinned; Work with 2 unpinned.
            s.add_tab(
                1, "https://pin.example/", "Pin", workspace_id="default", pinned=True
            )
            s.add_tab(2, "https://p1.example/", "P1", workspace_id="default")
            s.add_tab(3, "https://p2.example/", "P2", workspace_id="default")
            s.add_tab(4, "https://w1.example/", "W1", workspace_id="work")
            s.add_tab(5, "https://w2.example/", "W2", workspace_id="work")

            # Default workspace can NEVER be deleted.
            del_def = s.cmd_json("DELETE_WS default move_default - 2000")
            assert isinstance(del_def, dict)
            self.assertEqual(del_def["status"], "cannot_delete_default")
            self.assertFalse(del_def["ok"])

            # Archive unpinned tabs in Personal: pinned tab 1 stays open,
            # unpinned tabs 2 & 3 archive cleanly while Personal stays intact.
            arch = s.cmd_json("ARCHIVE_TABS default 0 2100")
            assert isinstance(arch, dict)
            self.assertTrue(arch["ok"])
            self.assertEqual(arch["archived_count"], 2)
            self.assertEqual(arch["archived_tab_ids"], [2, 3])
            self.assertEqual(arch["visibility"]["pinned_visible_tab_ids"], [1])
            self.assertEqual(s.status()["total_tabs"], 3)
            self.assertEqual(s.status()["archived_count"], 2)
            self.assertTrue(s.status()["invariants_ok"])

            # Restore archived tab index 0 into research with fresh tab ID 99.
            self.assertEqual(s.cmd("RESTORE_ARCHIVED 0 research 99 2200"), "ok")
            self.assertEqual(s.status()["total_tabs"], 4)
            self.assertEqual(s.status()["archived_count"], 1)

            # Switch to Work, then delete Work with kMoveToDefault:
            # tabs 4 & 5 move cleanly to Personal, zero orphaned tabs.
            s.switch("work", now_ms=2300)
            del_work = s.cmd_json("DELETE_WS work move_default - 2400")
            assert isinstance(del_work, dict)
            self.assertTrue(del_work["ok"])
            self.assertEqual(del_work["tabs_moved"], 2)
            self.assertEqual(del_work["new_active_workspace_id"], "default")

            st = s.status()
            self.assertTrue(st["invariants_ok"], st)
            self.assertEqual(st["total_tabs"], 4)
            state = s.dump()
            by_id = {w["id"]: w for w in state["workspaces"]}
            self.assertEqual(by_id["default"]["tab_ids"], [1, 4, 5])
            self.assertEqual(by_id["research"]["tab_ids"], [99])

    def test_debounced_atomic_save_and_reload_round_trip(self) -> None:
        with make_temp_dir() as tmp, self.session() as s:
            store_file = Path(tmp) / "boring_workspaces.json"
            s.init(store_file, debounce_ms=400, max_delay_ms=1000)

            # First boot seeds Personal, Work, Research and marks dirty.
            loaded = s.load(now_ms=1000, seed_starters=True)
            self.assertEqual(loaded["status"], "not_found")
            self.assertTrue(loaded["dirty"])
            self.assertFalse(store_file.exists())

            # Rapid burst inside 400ms debounce window does NOT hit disk yet.
            s.add_tab(
                101,
                "https://work.example/1",
                "Work 1",
                workspace_id="work",
                now_ms=1100,
            )
            s.add_tab(
                102,
                "https://pin.example/",
                "Pinned",
                workspace_id="default",
                pinned=True,
                now_ms=1200,
            )
            s.switch("work", now_ms=1250)
            self.assertEqual(s.cmd("SET_ACCENT work rose 1300"), "ok")

            f_early = s.cmd_json("MAYBE_FLUSH 1500")
            assert isinstance(f_early, dict)
            self.assertTrue(f_early["dirty"])
            self.assertEqual(f_early["completed_save_count"], 0)
            self.assertFalse(store_file.exists())

            # Once 400ms elapse after last edit (1300 + 400 = 1700), save writes!
            f_due = s.cmd_json("MAYBE_FLUSH 1700")
            assert isinstance(f_due, dict)
            self.assertEqual(f_due["io_status"], "ok")
            self.assertFalse(f_due["dirty"])
            self.assertEqual(f_due["completed_save_count"], 1)
            self.assertTrue(store_file.is_file())
            saved_snapshot = s.dump()

            # Max-delay cap forces flush even under continuous edits every 200ms.
            self.assertEqual(s.cmd(f"RENAME_WS research {to_hex('Labs')} 2000"), "ok")
            self.assertEqual(s.cmd("SET_ACCENT research violet 2200"), "ok")
            self.assertEqual(s.cmd("SET_ACCENT research teal 2500"), "ok")
            self.assertEqual(s.cmd("SET_ACCENT research green 2800"), "ok")
            f_cap = s.cmd_json("MAYBE_FLUSH 3050")
            assert isinstance(f_cap, dict)
            self.assertFalse(f_cap["dirty"])
            self.assertEqual(f_cap["completed_save_count"], 2)
            final_snapshot = s.dump()

            # Fresh coordinator reloads exact JSON from disk identically.
            with self.session() as s2:
                s2.init(store_file, debounce_ms=400, max_delay_ms=1000)
                reloaded = s2.load(now_ms=4000, seed_starters=True)
                self.assertEqual(reloaded["status"], "ok")
                self.assertFalse(reloaded["dirty"])
                self.assertTrue(reloaded["invariants_ok"])
                self.assertEqual(s2.dump(), final_snapshot)
                self.assertNotEqual(saved_snapshot, final_snapshot)

                # Startup load/merge race: a live tab created before disk load
                # completes is preserved when AdoptLoadedState merges it in.
                s2.init(store_file)
                self.assertEqual(
                    s2.add_tab(
                        555,
                        "https://startup.example/",
                        "Startup Tab",
                        workspace_id="default",
                        now_ms=4100,
                    ),
                    "ok",
                )
                merged = s2.cmd_json(f"ADOPT_MERGE {to_hex(str(store_file))} 4200")
                assert isinstance(merged, dict)
                self.assertTrue(merged["invariants_ok"])
                self.assertEqual(merged["total_tabs"], 3)
                tab_ids = {t["id"] for t in s2.dump()["tabs"]}
                self.assertEqual(tab_ids, {101, 102, 555})

            # Newer-schema file on disk enters read_only mode and is NEVER
            # overwritten on FlushNow.
            future_payload = json.dumps(
                {
                    "schema_version": 99,
                    "active_workspace_id": "default",
                    "mru_stack": ["default"],
                    "workspaces": [
                        {
                            "id": "default",
                            "name": "Personal",
                            "icon_id": "home",
                            "accent_id": "indigo",
                            "is_default": True,
                            "tab_ids": [],
                            "group_ids": [],
                        }
                    ],
                    "tabs": [],
                    "groups": [],
                    "archived_tabs": [],
                }
            )
            store_file.write_text(future_payload, encoding="utf-8")
            with self.session() as s3:
                s3.init(store_file)
                fut = s3.load(now_ms=5000, seed_starters=True)
                self.assertEqual(fut["status"], "newer_schema_version")
                self.assertTrue(fut["read_only"])
                s3.add_tab(777, "https://ro.example/", "RO", now_ms=5100)
                flushed = s3.cmd_json("FLUSH_NOW")
                assert isinstance(flushed, dict)
                self.assertTrue(flushed["read_only"])
                self.assertEqual(flushed["completed_save_count"], 0)
                self.assertEqual(store_file.read_text(encoding="utf-8"), future_payload)

    def test_workspace_pill_summaries_for_views(self) -> None:
        with self.session() as s:
            s.init()
            s.load(now_ms=1000, seed_starters=True)
            s.add_tab(1, "https://p.example/", "P", workspace_id="default", pinned=True)
            s.add_tab(2, "https://u.example/", "U", workspace_id="default")
            s.add_tab(3, "https://w.example/", "W", workspace_id="work")
            s.switch("work", now_ms=1500)
            self.assertEqual(s.cmd("SET_ACCENT work coral 1600"), "ok")

            pills = s.summaries()
            self.assertEqual([p["id"] for p in pills], ["default", "work", "research"])
            self.assertEqual(pills[0]["tab_count"], 2)
            self.assertEqual(pills[0]["pinned_tab_count"], 1)
            self.assertEqual(pills[0]["unpinned_tab_count"], 1)
            self.assertTrue(pills[0]["is_default"])
            self.assertFalse(pills[0]["is_active"])
            self.assertEqual(pills[1]["accent_id"], "coral")
            self.assertEqual(pills[1]["accent_hex"], "#c2410c")
            self.assertEqual(pills[1]["tab_count"], 1)
            self.assertTrue(pills[1]["is_active"])
            self.assertEqual(pills[1]["display_index"], 1)
            self.assertEqual(pills[2]["tab_count"], 0)


class WorkspacesUiContractTest(unittest.TestCase):
    OWNED_SOURCE_FILES = (
        MODEL_H,
        MODEL_CC,
        STORE_H,
        STORE_CC,
        CTRL_H,
        CTRL_CC,
        WS_GN,
        STRIP_H,
        STRIP_CC,
        MENU_H,
        MENU_CC,
        PROBE_CC,
    )

    def test_zero_em_dashes_in_all_workspace_and_ui_files(self) -> None:
        for path in self.OWNED_SOURCE_FILES:
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, f"em dash found in {path.name}")
            self.assertNotIn("&mdash;", text.lower(), f"&mdash; in {path.name}")
            self.assertNotIn("&#8212;", text.lower(), f"&#8212; in {path.name}")
            self.assertNotIn("&#x2014;", text.lower(), f"&#x2014; in {path.name}")

    def test_build_gn_wiring_and_chromium_159_deps(self) -> None:
        gn = WS_GN.read_text(encoding="utf-8")
        self.assertIn('static_library("workspaces")', gn)
        for src in (
            '"workspace_controller.cc"',
            '"workspace_controller.h"',
            '"workspace_model.cc"',
            '"workspace_model.h"',
            '"workspace_store.cc"',
            '"workspace_store.h"',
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

        # Verify every declared GN dep directory exists in Chromium 159 when available.
        if CHROMIUM_159_SRC.is_dir():
            for dep in expected_deps:
                rel_dir = dep.removeprefix("//").split(":", 1)[0]
                gn_file = CHROMIUM_159_SRC / rel_dir / "BUILD.gn"
                self.assertTrue(gn_file.is_file(), f"missing GN file: {gn_file}")

    def test_chromium_159_headers_exist_for_every_include(self) -> None:
        if not CHROMIUM_159_SRC.is_dir():
            self.skipTest(f"Chromium 159 tree not present at {CHROMIUM_159_SRC}")

        include_re = re.compile(r'^\s*#\s*include\s+"([^"]+)"', re.MULTILINE)
        checked_files = (CTRL_H, CTRL_CC, STRIP_H, STRIP_CC, MENU_H, MENU_CC)
        # Generated headers produced by Chromium build targets.
        generated_headers = {
            "chrome/app/vector_icons/vector_icons.h",
            "ui/accessibility/ax_enums.mojom.h",
            "ui/base/mojom/dialog_button.mojom.h",
            "ui/base/mojom/menu_source_type.mojom.h",
            "ui/base/mojom/menu_source_type.mojom-forward.h",
        }
        search_roots = (
            CORE,
            CORE / "chromium_src",
            CHROMIUM_159_SRC,
        )

        for path in checked_files:
            text = path.read_text(encoding="utf-8")
            for match in include_re.finditer(text):
                inc = match.group(1)
                if inc in generated_headers:
                    continue
                exists = any((root / inc).is_file() for root in search_roots)
                self.assertTrue(
                    exists,
                    f"unresolved include {inc!r} in {path.name}",
                )

    def test_chromium_159_views_and_lifetime_contracts(self) -> None:
        ctrl_h = CTRL_H.read_text(encoding="utf-8")
        ctrl_cc = CTRL_CC.read_text(encoding="utf-8")
        strip_h = STRIP_H.read_text(encoding="utf-8")
        strip_cc = STRIP_CC.read_text(encoding="utf-8")
        menu_h = MENU_H.read_text(encoding="utf-8")
        menu_cc = MENU_CC.read_text(encoding="utf-8")

        # KeyedService + ProfileKeyedServiceFactory + atomic off-UI-thread I/O.
        for needle in (
            "class WorkspaceCoordinator",
            "class WorkspaceController : public KeyedService",
            "class WorkspaceControllerFactory : public ProfileKeyedServiceFactory",
            "boring_workspaces.json",
            "ProfileSelections::BuildForRegularProfile()",
            "BuildServiceInstanceForBrowserContext(",
            "base::ImportantFileWriter::WriteFileAtomically(",
            "base::ThreadPool::CreateSequencedTaskRunner(",
            "base::OneShotTimer save_timer_;",
        ):
            self.assertIn(needle, ctrl_h + ctrl_cc, needle)

        # Native Chromium 159 Views strip & menu contracts.
        for needle in (
            "METADATA_HEADER(BoringWorkspacePillButton, views::Button)",
            "BEGIN_METADATA(BoringWorkspacePillButton)",
            "METADATA_HEADER(BoringWorkspaceStrip, views::View)",
            "BEGIN_METADATA(BoringWorkspaceStrip)",
            "public views::ContextMenuController",
            "public TabStripModelObserver",
            "boring_ui::ShouldUseBoringGlass(",
            "boring_ui::GlassShelfTileColor(",
            "boring_ui::GlassSpecularColor(",
            "kColorBoringShelfTile",
            "kColorBoringShelfText",
            "kColorBoringShelfHeading",
            "kColorBoringShelfRowHover",
            "SetFocusBehavior(FocusBehavior::ALWAYS)",
            "GetViewAccessibility().SetName(",
            "SetTooltipText(",
            "SwitchToWorkspaceIndex(",
            "SwitchToPreviousWorkspace(",
        ):
            self.assertIn(needle, strip_h + strip_cc, needle)

        # Context menu required items, 16px opaque popup style, and default-delete guard.
        for needle in (
            '#include "ui/menus/simple_menu_model.h"',
            "views::MenuRunner",
            "boring_ui::kPopupCornerRadius",
            "boring_ui::CreateSatinPopupBackground(",
            'u"Rename"',
            'u"Change color"',
            'u"Move current tab here"',
            'u"Archive tabs"',
            'u"Delete workspace"',
            "!target_workspace_.is_default",
        ):
            self.assertIn(needle, menu_h + menu_cc, needle)

        # Safe Views lifetime ordering:
        # 1. Menu models declared before MenuRunner in BoringWorkspaceMenu.
        self.assertLess(
            menu_h.index("std::unique_ptr<ui::SimpleMenuModel> menu_model_;"),
            menu_h.index("std::unique_ptr<views::MenuRunner> runner_;"),
        )
        # 2. BubbleDialogDelegate declared before Widget in BoringWorkspaceNamePopup.
        self.assertLess(
            menu_h.index("std::unique_ptr<views::BubbleDialogDelegate> delegate_;"),
            menu_h.index("std::unique_ptr<views::Widget> widget_;"),
        )
        # 3. Strip detaches observers and context menu controllers in teardown,
        #    and aggregates live tabs across all strips sharing the profile
        #    controller so opening Window 2 never prunes Window 1's tabs.
        self.assertIn("tab_strip_model_->RemoveObserver(this);", strip_cc)
        self.assertIn("DetachChildReferences();", strip_cc)
        self.assertIn("pill->set_context_menu_controller(nullptr);", strip_cc)
        self.assertIn("for (const auto& [window, strip] : Strips())", strip_cc)
        self.assertIn("strip->controller_ == controller_", strip_cc)
        # 4. Pre-load save guard on DispatchSaveNow & Shutdown, plus revision
        #    gating on OnTabUpdated / OnTabActivated to prevent UI thrash.
        self.assertIn(
            "if (shutdown_ || !loaded_ || coordinator_.read_only() ||",
            ctrl_cc,
        )
        self.assertIn("if (loaded_ && coordinator_.dirty() &&", ctrl_cc)
        self.assertGreaterEqual(
            ctrl_cc.count("coordinator_.revision() != before_rev"), 3
        )

    def test_zero_network_calls_in_workspace_controller_and_ui(self) -> None:
        combined = "".join(
            p.read_text(encoding="utf-8")
            for p in (CTRL_H, CTRL_CC, STRIP_H, STRIP_CC, MENU_H, MENU_CC)
        )
        for bad in (
            '#include "net/',
            '#include "services/network/',
            "URLLoader",
            "SimpleURLLoader",
            "winhttp",
            "wininet",
            "winsock",
        ):
            self.assertNotIn(bad, combined, f"unexpected network token {bad!r}")

    def test_clang_cl_syntax_check_warning_free(self) -> None:
        clang_cl = find_clang_cl()
        if not clang_cl:
            self.skipTest("clang-cl is not installed here")
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("Visual Studio 2022 is not installed here")

        env, _cl = _probe_cache._vcvars_env(vcvars)
        targets = (MODEL_CC, STORE_CC, CTRL_CC, PROBE_CC)
        for src in targets:
            cmd = [
                str(clang_cl),
                "/Zs",
                "/nologo",
                "/std:c++20",
                "/EHsc",
                "/W4",
                "/WX",
                "/clang:-Wall",
                "/clang:-Wextra",
                "/clang:-Wexit-time-destructors",
                "/clang:-Werror",
                "/DBORING_WORKSPACES_STANDALONE",
                f"/I{CORE}",
                str(src),
            ]
            res = subprocess.run(
                cmd,
                env=env,
                capture_output=True,
                text=True,
                timeout=120,
            )
            self.assertEqual(
                res.returncode,
                0,
                f"clang-cl /Zs failed on {src.name}:\n{res.stdout}\n{res.stderr}",
            )


if __name__ == "__main__":
    unittest.main()
