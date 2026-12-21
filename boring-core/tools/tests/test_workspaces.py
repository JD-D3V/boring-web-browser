#!/usr/bin/env python3
"""Offline unit tests for the patch-free C++ Workspace state model & JSON store.

Compiles and executes the real production C++20 files directly:
  - components/boring/workspaces/workspace_model.cc
  - components/boring/workspaces/workspace_store.cc

Exercises:
  - Default + starter workspaces (Personal, Work, Research) & icon/accent IDs
  - Workspace creation, renaming, appearance updates, display reordering, bounds
  - Active-workspace switching, MRU switch stack, previous-workspace toggling,
    and cyclic Side Rail display navigation
  - Ordered tab & tab-group membership tracking, cross-workspace tab/group moves,
    and active-tab restoration
  - Safe deletion (refuses default deletion; never orphans tabs under
    kMoveToDefault, kMoveToTarget, or kArchiveTabs + archived tab restoration)
  - Deterministic byte-for-byte JSON serialization
  - Corrupt/truncated/oversized/partially-damaged JSON recovery + newer schema
    guard + atomic file save/load with `.corrupt.bak` quarantine

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_workspaces.py
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
CORE = TESTS.parents[1]
WS_DIR = CORE / "components" / "boring" / "workspaces"
MODEL_CC = WS_DIR / "workspace_model.cc"
MODEL_H = WS_DIR / "workspace_model.h"
STORE_CC = WS_DIR / "workspace_store.cc"
STORE_H = WS_DIR / "workspace_store.h"
WS_GN = WS_DIR / "BUILD.gn"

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
    return tempfile.TemporaryDirectory(prefix="boring-workspaces-test-", dir=base)


class WorkspacesSourceTest(unittest.TestCase):
    def test_no_em_dashes_in_component_files(self) -> None:
        for path in (MODEL_H, MODEL_CC, STORE_H, STORE_CC, WS_GN):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, path.name)
            self.assertNotIn("&mdash;", text.lower(), path.name)

    def test_build_gn_declares_static_library(self) -> None:
        gn = WS_GN.read_text(encoding="utf-8")
        self.assertIn('static_library("workspaces")', gn)
        for src in (
            '"workspace_model.cc"',
            '"workspace_model.h"',
            '"workspace_store.cc"',
            '"workspace_store.h"',
        ):
            self.assertIn(src, gn)


class WorkspacesProbeTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.exe = _probe_cache.build_probe(
            "workspaces_probe",
            [TESTS / "workspaces_probe.cc", MODEL_CC, STORE_CC],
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

    def test_default_and_starter_workspaces_and_appearance(self) -> None:
        lines = self.run_session(
            "STARTER 1000",
            f"CREATE_WS {to_hex('  Side   Project  ')} unknown-icon bogus-accent 1010 -",
            f"RENAME_WS side-project {to_hex('Open Source')}",
            "APPEARANCE side-project code teal",
            "REORDER_WS side-project 1",
            "CHECK",
            "DUMP",
        )
        self.assertEqual(lines[0], "ok 3")
        self.assertEqual(lines[1], "ok side-project")
        self.assertEqual(lines[2], "ok")
        self.assertEqual(lines[3], "ok")
        self.assertEqual(lines[4], "ok")
        self.assertEqual(lines[5], "OK")

        state = json.loads(from_hex(lines[6]))
        self.assertEqual(state["schema_version"], 1)
        self.assertEqual(state["active_workspace_id"], "default")
        self.assertEqual(
            [w["id"] for w in state["workspaces"]],
            ["default", "side-project", "work", "research"],
        )
        by_id = {w["id"]: w for w in state["workspaces"]}
        self.assertEqual(by_id["default"]["name"], "Personal")
        self.assertTrue(by_id["default"]["is_default"])
        self.assertEqual(by_id["default"]["icon_id"], "home")
        self.assertEqual(by_id["default"]["accent_id"], "indigo")
        self.assertEqual(by_id["side-project"]["name"], "Open Source")
        self.assertEqual(by_id["side-project"]["icon_id"], "code")
        self.assertEqual(by_id["side-project"]["accent_id"], "teal")
        self.assertEqual(by_id["work"]["icon_id"], "briefcase")
        self.assertEqual(by_id["research"]["accent_id"], "amber")

    def test_mru_switch_stack_and_cyclic_navigation(self) -> None:
        lines = self.run_session(
            "STARTER 1000",
            "SWITCH work 2000",
            "SWITCH research 3000",
            "SWITCH_PREV 4000",  # should toggle back to work
            "SWITCH_PREV 5000",  # should toggle back to research
            "SWITCH_DELTA 1 6000",  # research (idx 2) + 1 wraps to default (idx 0)
            "SWITCH_DELTA -1 7000",  # default (idx 0) - 1 wraps to research (idx 2)
            "CHECK",
            "DUMP",
        )
        self.assertEqual(lines[1], "ok")
        self.assertEqual(lines[2], "ok")
        self.assertEqual(lines[3], "ok work")
        self.assertEqual(lines[4], "ok research")
        self.assertEqual(lines[5], "ok default")
        self.assertEqual(lines[6], "ok research")
        self.assertEqual(lines[7], "OK")

        state = json.loads(from_hex(lines[8]))
        self.assertEqual(state["active_workspace_id"], "research")
        self.assertEqual(state["mru_stack"], ["research", "default", "work"])

        # Switching to unknown workspace fails without mutating MRU.
        bad = self.run_session("RESET", "SWITCH_PREV 100", "SWITCH missing 200")
        self.assertEqual(bad[1], "no_previous_workspace default")
        self.assertEqual(bad[2], "not_found")

    def test_ordered_tabs_groups_and_cross_workspace_moves(self) -> None:
        lines = self.run_session(
            "STARTER 1000",
            f"UPSERT_GROUP work grp_docs {to_hex('Docs')} blue 0",
            f"ADD_TAB work 101 {to_hex('https://user:pass@docs.example.org/a')} {to_hex('Doc A')} grp_docs 0 -1",
            f"ADD_TAB work 102 {to_hex('https://docs.example.org/b')} {to_hex('Doc B')} grp_docs 0 -1",
            f"ADD_TAB work 103 {to_hex('https://mail.example.org/')} {to_hex('Mail')} - 1 0",
            "SET_ACTIVE_TAB work 102",
            "REORDER_TAB work 103 2",
            # Cross-workspace group assignment must be rejected.
            f"ADD_TAB default 201 {to_hex('https://news.example.org/')} {to_hex('News')} grp_docs 0 -1",
            f"ADD_TAB default 201 {to_hex('https://news.example.org/')} {to_hex('News')} - 0 -1",
            "ASSIGN_GROUP 201 grp_docs",
            # Moving an entire group moves its member tabs atomically in order.
            "MOVE_GROUP grp_docs research",
            # Moving a single tab to another workspace leaves no duplicates.
            "MOVE_TAB 103 default 0",
            "CHECK",
            "DUMP",
        )
        self.assertEqual(lines[1], "ok")
        self.assertEqual(lines[2], "ok")
        self.assertEqual(lines[3], "ok")
        self.assertEqual(lines[4], "ok")
        self.assertEqual(lines[5], "ok")
        self.assertEqual(lines[6], "ok")
        self.assertEqual(lines[7], "group_workspace_mismatch")
        self.assertEqual(lines[8], "ok")
        self.assertEqual(lines[9], "group_workspace_mismatch")
        self.assertEqual(lines[10], "ok")
        self.assertEqual(lines[11], "ok")
        self.assertEqual(lines[12], "OK")

        state = json.loads(from_hex(lines[13]))
        by_id = {w["id"]: w for w in state["workspaces"]}
        self.assertEqual(by_id["work"]["tab_ids"], [])
        self.assertEqual(by_id["work"]["group_ids"], [])
        self.assertEqual(by_id["work"]["active_tab_id"], 0)
        self.assertEqual(by_id["research"]["group_ids"], ["grp_docs"])
        self.assertEqual(by_id["research"]["tab_ids"], [101, 102])
        self.assertEqual(by_id["default"]["tab_ids"], [103, 201])
        tabs = {t["id"]: t for t in state["tabs"]}
        # Credentials must be stripped from stored tab URLs.
        self.assertEqual(tabs[101]["url"], "https://docs.example.org/a")
        self.assertEqual(tabs[101]["group_id"], "grp_docs")
        self.assertEqual(tabs[102]["group_id"], "grp_docs")
        self.assertEqual(tabs[103]["group_id"], "")

    def test_safe_deletion_never_orphans_tabs(self) -> None:
        # 1. Default workspace can NEVER be deleted.
        # 2. Delete with kMoveToDefault moves groups and tabs cleanly into default.
        # 3. Delete with kMoveToTarget validates target and moves tabs cleanly.
        # 4. Delete with kArchiveTabs archives tabs & allows clean restoration.
        lines = self.run_session(
            "STARTER 1000",
            f"CREATE_WS {to_hex('Temp')} flask rose 1010 temp",
            f"UPSERT_GROUP work grp_w {to_hex('Sprint')} teal 0",
            f"ADD_TAB work 10 {to_hex('https://a.example.org/')} {to_hex('A')} grp_w 0 -1",
            f"ADD_TAB work 11 {to_hex('https://b.example.org/')} {to_hex('B')} - 0 -1",
            f"ADD_TAB research 20 {to_hex('https://r.example.org/')} {to_hex('R')} - 0 -1",
            f"ADD_TAB temp 30 {to_hex('https://t.example.org/')} {to_hex('T')} - 0 -1",
            "SWITCH work 2000",
            # Cannot delete default.
            "DELETE_WS default move_default - 2100",
            # Invalid move target (self or missing) rejected cleanly.
            "DELETE_WS work move_target work 2100",
            "DELETE_WS work move_target missing 2100",
            # Delete active 'work' -> moves tabs + group to default, activates next MRU.
            "DELETE_WS work move_default - 2200",
            "CHECK",
            # Delete 'research' -> moves tab to 'temp'.
            "DELETE_WS research move_target temp 2300",
            "CHECK",
            # Delete 'temp' -> archives both tabs (30 and 20).
            "DELETE_WS temp archive - 2400",
            "CHECK",
            # Restore archived tab index 0 back to default with fresh tab id 99.
            "RESTORE_ARCHIVED 0 default 99",
            "CHECK",
            "DUMP",
        )
        self.assertTrue(lines[8].startswith("cannot_delete_default "))
        self.assertTrue(lines[9].startswith("invalid_target_workspace "))
        self.assertTrue(lines[10].startswith("invalid_target_workspace "))
        self.assertEqual(lines[11], "ok default 2 0 1 0")
        self.assertEqual(lines[12], "OK")
        self.assertEqual(lines[13], "ok default 1 0 0 0")
        self.assertEqual(lines[14], "OK")
        self.assertEqual(lines[15], "ok default 0 2 0 0")
        self.assertEqual(lines[16], "OK")
        self.assertEqual(lines[17], "ok")
        self.assertEqual(lines[18], "OK")

        state = json.loads(from_hex(lines[19]))
        self.assertEqual([w["id"] for w in state["workspaces"]], ["default"])
        ws_def = state["workspaces"][0]
        self.assertEqual(ws_def["tab_ids"], [10, 11, 99])
        self.assertEqual(ws_def["group_ids"], ["grp_w"])
        self.assertEqual(len(state["archived_tabs"]), 1)
        self.assertEqual(state["archived_tabs"][0]["url"], "https://r.example.org/")

    def test_deterministic_json_round_trip(self) -> None:
        lines = self.run_session(
            "STARTER 1000",
            f"UPSERT_GROUP work g1 {to_hex('Alpha')} indigo 1",
            f"ADD_TAB default 5 {to_hex('https://example.org/p')} {to_hex('Home')} - 1 -1",
            f"ADD_TAB work 2 {to_hex('https://example.org/w')} {to_hex('Work')} g1 0 -1",
            "SWITCH work 2000",
            "DUMP",
            "DUMP",
        )
        raw1 = from_hex(lines[5])
        raw2 = from_hex(lines[6])
        # Byte-for-byte deterministic output.
        self.assertEqual(raw1, raw2)

        # Round-trip through PARSE returns status=ok and identical JSON bytes.
        (parsed_line,) = self.run_session(f"PARSE {to_hex(raw1)}")
        status, repaired, dropped, can_ow, inv, dumped_hex = parsed_line.split(" ")
        self.assertEqual(status, "ok")
        self.assertEqual((repaired, dropped, can_ow, inv), ("0", "0", "1", "1"))
        self.assertEqual(from_hex(dumped_hex), raw1)

    def test_corrupt_and_partially_damaged_json_recovery(self) -> None:
        # 1. Completely corrupt / truncated / non-object JSON -> clean default fallback.
        for bad_json in (
            "",
            "not json at all",
            '{"schema_version": 1, "workspaces": [',
            "[]",
            "42",
            '{"schema_version": 0, "workspaces": []}',
            "[" * 40 + "]" * 40,
        ):
            with self.subTest(bad_json=bad_json[:32]):
                (line,) = self.run_session(f"PARSE {to_hex(bad_json)}")
                status, _rep, _drop, can_ow, inv, dumped_hex = line.split(" ")
                self.assertEqual(status, "fallback_to_default")
                self.assertEqual((can_ow, inv), ("1", "1"))
                state = json.loads(from_hex(dumped_hex))
                self.assertEqual(state["active_workspace_id"], "default")
                self.assertEqual(len(state["workspaces"]), 1)

        # 2. Partially corrupted payload: missing default flag, invalid icon/accent,
        #    duplicate tab ownership, orphaned tab in `tabs`, cross-workspace group
        #    reference, invalid active_workspace_id, and broken MRU entries.
        damaged = {
            "schema_version": 1,
            "active_workspace_id": "ghost",
            "mru_stack": ["ghost", "work", "work"],
            "workspaces": [
                {
                    "id": "work",
                    "name": "  Work\n\t ",
                    "icon_id": "invalid_icon",
                    "accent_id": "neon_rainbow",
                    "is_default": False,
                    "active_tab_id": 999,
                    "tab_ids": [1, 2, 404],
                    "group_ids": ["grp1"],
                },
                {
                    "id": "research",
                    "name": "Research",
                    "icon_id": "book",
                    "accent_id": "amber",
                    "is_default": False,
                    "active_tab_id": 2,
                    "tab_ids": [2, 3],  # tab 2 duplicated!
                    "group_ids": [],
                },
                {
                    "id": "bad id with spaces",
                    "name": "Bad",
                },
            ],
            "tabs": [
                {
                    "id": 1,
                    "url": "https://a.example.org/",
                    "title": "A",
                    "group_id": "grp1",
                    "pinned": False,
                },
                {
                    "id": 2,
                    "url": "https://b.example.org/",
                    "title": "B",
                    "group_id": "grp1",
                    "pinned": False,
                },
                {
                    "id": 3,
                    "url": "javascript:alert(1)",  # unsafe scheme sanitized
                    "title": "C",
                    "group_id": "grp1",  # group belongs to work, not research!
                    "pinned": False,
                },
                {
                    "id": 77,  # orphaned tab not in any workspace!
                    "url": "https://orphan.example.org/",
                    "title": "Orphan Saved",
                    "group_id": "missing_grp",
                    "pinned": False,
                },
            ],
            "groups": [
                {
                    "id": "grp1",
                    "title": "Group One",
                    "color_id": "teal",
                    "collapsed": False,
                }
            ],
            "archived_tabs": [],
        }
        (line,) = self.run_session(f"PARSE {to_hex(json.dumps(damaged))}")
        status, repaired, dropped, can_ow, inv, dumped_hex = line.split(" ")
        self.assertEqual(status, "recovered_partial")
        self.assertGreater(int(repaired), 0)
        self.assertGreater(int(dropped), 0)
        self.assertEqual((can_ow, inv), ("1", "1"))

        recovered = json.loads(from_hex(dumped_hex))
        by_id = {w["id"]: w for w in recovered["workspaces"]}
        # Default workspace was created and salvaged the orphaned tab 77!
        self.assertIn("default", by_id)
        self.assertTrue(by_id["default"]["is_default"])
        self.assertEqual(by_id["default"]["tab_ids"], [77])
        # Tab 2 stayed in 'work' and was deduplicated from 'research'.
        self.assertEqual(by_id["work"]["tab_ids"], [1, 2])
        self.assertEqual(by_id["research"]["tab_ids"], [3])
        tabs = {t["id"]: t for t in recovered["tabs"]}
        self.assertEqual(tabs[3]["url"], "")  # javascript: stripped
        self.assertEqual(tabs[3]["group_id"], "")  # cross-workspace group cleared
        self.assertEqual(tabs[77]["url"], "https://orphan.example.org/")

        # 3. Future schema version is read safely and flagged can_safely_overwrite=0.
        future = {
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
        (future_line,) = self.run_session(f"PARSE {to_hex(json.dumps(future))}")
        f_status, _r, _d, f_can_ow, f_inv, _hex = future_line.split(" ")
        self.assertEqual(f_status, "newer_schema_version")
        self.assertEqual(f_can_ow, "0")
        self.assertEqual(f_inv, "1")

    def test_atomic_disk_save_load_and_corrupt_quarantine(self) -> None:
        with make_temp_dir() as tmp:
            store_path = Path(tmp) / "Boring Workspaces"
            p_hex = to_hex(str(store_path))

            # Missing file returns not_found with clean default model.
            (missing_line,) = self.run_session(f"LOAD_FILE {p_hex} 1")
            self.assertTrue(missing_line.startswith("not_found "), missing_line)

            # Save starter model with tabs atomically and reload cleanly.
            lines = self.run_session(
                "STARTER 5000",
                f"ADD_TAB work 42 {to_hex('https://example.org/work')} {to_hex('Task')} - 0 -1",
                "SWITCH work 5100",
                f"SAVE_FILE {p_hex}",
                "RESET",
                f"LOAD_FILE {p_hex} 1",
            )
            self.assertEqual(lines[3], "ok")
            load_parts = lines[5].split(" ")
            self.assertEqual(load_parts[0], "ok")
            self.assertEqual(load_parts[4], "1")
            self.assertEqual(load_parts[5], "-")  # no corrupt backup created
            reloaded = json.loads(from_hex(load_parts[6]))
            self.assertEqual(reloaded["active_workspace_id"], "work")
            self.assertEqual([t["id"] for t in reloaded["tabs"]], [42])

            # Corrupt file on disk -> fallback_to_default + .corrupt.bak quarantined!
            store_path.write_text("{corrupt truncated json", encoding="utf-8")
            (corrupt_line,) = self.run_session(f"LOAD_FILE {p_hex} 1")
            c_parts = corrupt_line.split(" ")
            self.assertEqual(c_parts[0], "fallback_to_default")
            self.assertEqual(c_parts[4], "1")
            bak_path = Path(from_hex(c_parts[5]))
            self.assertTrue(bak_path.is_file(), bak_path)
            self.assertEqual(
                bak_path.read_text(encoding="utf-8"), "{corrupt truncated json"
            )


if __name__ == "__main__":
    unittest.main()
