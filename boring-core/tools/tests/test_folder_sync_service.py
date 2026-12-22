#!/usr/bin/env python3
"""Offline two-device simulation & source-contract tests for FolderSyncService.

Compiles the real production C++ files:
  - components/boring/folder_copy/folder_sync_crypto.cc (standalone CNG backend)
  - components/boring/folder_copy/folder_sync_merge.cc
  - components/boring/folder_copy/folder_sync_service.cc (FolderSyncEngine)

Simulates two independent devices sharing one sync folder and verifies:
  - Disabled / locked / unlocked lifecycle and passphrase hygiene
  - Initial bootstrap and two-device concurrent edits converging identically
  - Deletion tombstones propagating cleanly without resurrection + pruning
  - Offline edits on both devices + reconnect CRDT merge
  - Wrong passphrase rejection leaving vault and .bak untouched
  - Corrupt / truncated / bit-flipped / missing primary vault automatic
    recovery from rolling backup (.bak) + RecoverAndMergePayload()
  - Accidental-wipe guard block + explicit force_allow_wipe=True override
  - Passphrase rotation with fresh random salt/nonce, rolling .bak, and
    rejection of retired passphrases
  - Lock-free optimistic concurrency control (mtime/size/SHA-256 check) with
    deterministic mid-cycle concurrent write injection and bounded retries
  - Zero plaintext leak on disk (vault + .bak never contain URLs, titles,
    adblock rules, or passphrases; local state never contains passphrases)
  - Persistent random device_id and audit metadata across simulated restarts
  - Zero network calls, zero em dashes, BUILD.gn wiring, and Chromium 159
    adapter source contracts.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_folder_sync_service.py
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
CORE = TESTS.parents[1]
FOLDER_COPY = CORE / "components" / "boring" / "folder_copy"
CRYPTO_CC = FOLDER_COPY / "folder_sync_crypto.cc"
MERGE_CC = FOLDER_COPY / "folder_sync_merge.cc"
SERVICE_CC = FOLDER_COPY / "folder_sync_service.cc"
SERVICE_H = FOLDER_COPY / "folder_sync_service.h"

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

import _probe_cache  # noqa: E402

FAST_ITERS = 1000
VAULT_NAME = "boring-sync.vault"
BACKUP_NAME = "boring-sync.vault.bak"


def to_hex(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return raw.hex() if raw else "-"


def from_hex(text: str) -> bytes:
    return b"" if text == "-" else bytes.fromhex(text)


def make_temp_dir() -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix="boring-folder-sync-svc-test-", dir=base)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class ProbeSession:
    """Interactive persistent subprocess driving folder_sync_service_probe.exe."""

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

    def __enter__(self) -> ProbeSession:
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

    def create(
        self,
        name: str,
        *,
        iters: int = FAST_ITERS,
        state_path: Path | None = None,
        min_live: int = 5,
        max_drop: float = 0.50,
        max_retries: int = 4,
    ) -> str:
        res = self.cmd(
            f"CREATE {name} {iters} {to_hex(str(state_path) if state_path else '')} "
            f"{min_live} {max_drop} {max_retries}"
        )
        ok, dev_hex = res.split(" ", 1)
        assert ok == "OK", res
        return from_hex(dev_hex).decode("utf-8")

    def create_ex(
        self,
        name: str,
        *,
        iters: int = FAST_ITERS,
        state_path: Path | None = None,
        min_live: int = 5,
        max_drop: float = 0.50,
        max_retries: int = 4,
        expiry_ms: int = 14 * 24 * 60 * 60 * 1000,
    ) -> str:
        res = self.cmd(
            f"CREATE_EX {name} {iters} "
            f"{to_hex(str(state_path) if state_path else '')} "
            f"{min_live} {max_drop} {max_retries} {expiry_ms}"
        )
        ok, dev_hex = res.split(" ", 1)
        assert ok == "OK", res
        return from_hex(dev_hex).decode("utf-8")

    def set_clock(self, name: str, ts_ms: int) -> None:
        assert self.cmd(f"SET_CLOCK {name} {ts_ms}") == "OK"

    def set_device_id(self, name: str, dev_id: str) -> str:
        res = self.cmd(f"SET_DEVICE_ID {name} {to_hex(dev_id)}")
        ok, dev_hex = res.split(" ", 1)
        assert ok == "OK", res
        return from_hex(dev_hex).decode("utf-8")

    def set_folder(self, name: str, folder: Path | str) -> dict:
        return json.loads(self.cmd(f"SET_FOLDER {name} {to_hex(str(folder))}"))

    def set_pass(self, name: str, passphrase: str) -> tuple[bool, dict]:
        res = self.cmd(f"SET_PASS {name} {to_hex(passphrase)}")
        tag, payload = res.split(" ", 1)
        return tag == "OK", json.loads(payload)

    def lock(self, name: str) -> dict:
        return json.loads(self.cmd(f"LOCK {name}"))

    def is_unlocked(self, name: str) -> bool:
        return self.cmd(f"IS_UNLOCKED {name}") == "1"

    def upsert_bm(
        self,
        name: str,
        bid: str,
        url: str,
        title: str,
        folder: str = "bar",
        pos: int = 0,
    ) -> bool:
        return (
            self.cmd(
                f"UPSERT_BM {name} {to_hex(bid)} {to_hex(url)} {to_hex(title)} "
                f"{to_hex(folder)} {pos}"
            )
            == "OK"
        )

    def delete_bm(self, name: str, bid: str) -> bool:
        return self.cmd(f"DELETE_BM {name} {to_hex(bid)}") == "OK"

    def upsert_setting(self, name: str, key: str, value_json: str) -> bool:
        return (
            self.cmd(f"UPSERT_SETTING {name} {to_hex(key)} {to_hex(value_json)}")
            == "OK"
        )

    def delete_setting(self, name: str, key: str) -> bool:
        return self.cmd(f"DELETE_SETTING {name} {to_hex(key)}") == "OK"

    def upsert_rule(self, name: str, rid: str, rule_text: str) -> bool:
        return self.cmd(f"UPSERT_RULE {name} {to_hex(rid)} {to_hex(rule_text)}") == "OK"

    def delete_rule(self, name: str, rid: str) -> bool:
        return self.cmd(f"DELETE_RULE {name} {to_hex(rid)}") == "OK"

    def set_open_tabs(
        self,
        name: str,
        tabs: list[dict],
        *,
        device_label: str = "",
    ) -> bool:
        parts = [f"SET_OPEN_TABS {name} {to_hex(device_label)} {len(tabs)}"]
        for t in tabs:
            parts.append(
                f"{to_hex(t['url'])} {to_hex(t.get('title', ''))} "
                f"{int(bool(t.get('pinned', False)))} "
                f"{to_hex(t.get('workspace_id', ''))} "
                f"{to_hex(t.get('workspace_name', ''))} "
                f"{int(bool(t.get('off_the_record', False)))}"
            )
        return self.cmd(" ".join(parts)) == "OK"

    def clear_open_tabs(self, name: str) -> bool:
        return self.cmd(f"CLEAR_OPEN_TABS {name}") == "OK"

    def get_remote_tabs(self, name: str) -> list[dict]:
        raw = from_hex(self.cmd(f"GET_REMOTE_TABS {name}")).decode("utf-8")
        return json.loads(raw)

    def prune_expired_tabs(
        self, name: str, cutoff_ms: int, *, preserve_local: bool = True
    ) -> int:
        return int(
            self.cmd(f"PRUNE_EXPIRED_TABS {name} {cutoff_ms} {int(preserve_local)}")
        )

    def prune(self, name: str, cutoff_ms: int) -> int:
        return int(self.cmd(f"PRUNE {name} {cutoff_ms}"))

    def sync(self, name: str, *, force_allow_wipe: bool = False) -> dict:
        return json.loads(self.cmd(f"SYNC {name} {int(force_allow_wipe)}"))

    def rotate(self, name: str, new_pass: str) -> dict:
        return json.loads(self.cmd(f"ROTATE {name} {to_hex(new_pass)}"))

    def rotate2(self, name: str, cur_pass: str, new_pass: str) -> dict:
        return json.loads(
            self.cmd(f"ROTATE2 {name} {to_hex(cur_pass)} {to_hex(new_pass)}")
        )

    def get_doc(self, name: str) -> dict:
        raw = from_hex(self.cmd(f"GET_DOC {name}")).decode("utf-8")
        return json.loads(raw)

    def arm_mid_write_race(
        self,
        victim: str,
        intruder: str,
        times: int,
        bm_id: str,
        bm_url: str,
        bm_title: str,
    ) -> None:
        res = self.cmd(
            f"ARM_MID_WRITE_RACE {victim} {intruder} {times} "
            f"{to_hex(bm_id)} {to_hex(bm_url)} {to_hex(bm_title)}"
        )
        assert res == "OK", res

    def clear_hook(self, name: str) -> None:
        assert self.cmd(f"CLEAR_HOOK {name}") == "OK"

    def write_raw_encrypted(
        self, path: Path, passphrase: str, plaintext: str, *, iters: int = FAST_ITERS
    ) -> None:
        res = self.cmd(
            f"WRITE_RAW_ENCRYPTED_PAYLOAD {to_hex(str(path))} {iters} "
            f"{to_hex(passphrase)} {to_hex(plaintext)}"
        )
        assert res == "OK", res


class FolderSyncServiceSimulationTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.exe = _probe_cache.build_probe(
            "folder_sync_service_probe",
            [TESTS / "folder_sync_service_probe.cc", CRYPTO_CC, MERGE_CC, SERVICE_CC],
            include_dirs=[CORE],
            extra_flags=("/DBORING_FOLDER_SYNC_STANDALONE",),
        )

    def session(self) -> ProbeSession:
        assert self.exe is not None
        return ProbeSession(self.exe)

    def assert_clean_status_text(self, status: dict, *forbidden_secrets: str) -> None:
        msg = status["message"]
        self.assertTrue(msg, status)
        self.assertNotIn("\u2014", msg)
        for secret in forbidden_secrets:
            if secret:
                self.assertNotIn(secret, msg)

    def test_disabled_locked_unlocked_lifecycle(self) -> None:
        with make_temp_dir() as tmp, self.session() as s:
            folder = Path(tmp) / "shared"
            folder.mkdir()

            dev_id = s.create("a")
            self.assertRegex(dev_id, r"^dev-[0-9a-f]{32}$")
            self.assertFalse(s.is_unlocked("a"))

            # Disabled before picking a folder.
            st_disabled = s.sync("a")
            self.assertEqual(st_disabled["state"], "disabled")
            self.assertFalse(st_disabled["ok"])
            self.assert_clean_status_text(st_disabled)

            # Empty passphrase rejected cleanly.
            ok_empty, _ = s.set_pass("a", "")
            self.assertFalse(ok_empty)
            self.assertFalse(s.is_unlocked("a"))

            # Setting folder without passphrase enters locked state.
            st_set = s.set_folder("a", folder)
            self.assertEqual(st_set["state"], "locked")
            st_locked = s.sync("a")
            self.assertEqual(st_locked["state"], "locked")
            self.assertFalse(st_locked["ok"])
            self.assert_clean_status_text(st_locked)
            self.assertEqual(list(folder.iterdir()), [])

            # Unlocking allows sync; locking scrubs passphrase and blocks again.
            secret = "unlock-secret-phrase-77"
            ok_pass, _ = s.set_pass("a", secret)
            self.assertTrue(ok_pass)
            self.assertTrue(s.is_unlocked("a"))
            st_sync = s.sync("a")
            self.assertEqual(st_sync["state"], "synced")
            self.assertTrue(st_sync["ok"])
            self.assert_clean_status_text(st_sync, secret)
            self.assertTrue((folder / VAULT_NAME).is_file())

            st_lock = s.lock("a")
            self.assertEqual(st_lock["state"], "locked")
            self.assertFalse(s.is_unlocked("a"))
            self.assertEqual(s.sync("a")["state"], "locked")

            # Clearing folder disables sync again.
            st_off = s.set_folder("a", "")
            self.assertEqual(st_off["state"], "disabled")

    def test_two_device_bootstrap_and_concurrent_edits_converge_identically(
        self,
    ) -> None:
        with make_temp_dir() as tmp, self.session() as s:
            folder = Path(tmp) / "cloud"
            folder.mkdir()
            passphrase = "two-device-shared-passphrase"

            s.create("a")
            s.create("b")
            s.set_device_id("a", "dev-laptop")
            s.set_device_id("b", "dev-desktop")
            s.set_folder("a", folder)
            s.set_folder("b", folder)
            self.assertTrue(s.set_pass("a", passphrase)[0])
            self.assertTrue(s.set_pass("b", passphrase)[0])

            # 1. Device A bootstraps the folder with bookmarks, settings, and rules.
            s.set_clock("a", 1000)
            self.assertTrue(
                s.upsert_bm("a", "bm-1", "https://shared.example/", "Shared v1", "bar")
            )
            self.assertTrue(
                s.upsert_setting("a", "boring.protection.stop_takeovers", "true")
            )
            self.assertTrue(s.upsert_rule("a", "r-1", "||ads-one.example^"))

            st_a1 = s.sync("a")
            self.assertEqual(st_a1["state"], "synced")
            self.assertTrue(st_a1["wrote_remote_vault"])
            self.assertFalse(st_a1["remote_changed_local"])
            self.assertEqual(
                st_a1["audit"]["last_remote_hash"],
                sha256_hex((folder / VAULT_NAME).read_bytes()),
            )
            self.assertEqual([p.name for p in folder.iterdir()], [VAULT_NAME])

            # 2. Device B joins and absorbs Device A's bootstrap state.
            s.set_clock("b", 1100)
            st_b1 = s.sync("b")
            self.assertEqual(st_b1["state"], "merged_remote_changes")
            self.assertTrue(st_b1["remote_changed_local"])
            self.assertFalse(st_b1["wrote_remote_vault"])
            self.assertEqual(st_b1["merged_items"], 3)

            # Re-syncing with no changes is a quiet no-op (no disk write).
            st_b_noop = s.sync("b")
            self.assertEqual(st_b_noop["state"], "synced")
            self.assertFalse(st_b_noop["wrote_remote_vault"])
            self.assertFalse(st_b_noop["remote_changed_local"])

            # 3. Concurrent edits on both devices (disjoint + conflicting keys).
            s.set_clock("a", 2000)
            self.assertTrue(
                s.upsert_bm("a", "bm-a", "https://laptop.example/", "Laptop", "bar")
            )
            self.assertTrue(
                s.upsert_bm("a", "bm-1", "https://shared.example/a", "Shared A", "bar")
            )
            self.assertTrue(s.upsert_setting("a", "boring.adblock.level", "0"))
            self.assertTrue(s.upsert_rule("a", "r-a", "||laptop-track.example^"))

            s.set_clock("b", 2500)  # B's conflicting edits are strictly newer.
            self.assertTrue(
                s.upsert_bm("b", "bm-b", "https://desktop.example/", "Desktop", "other")
            )
            self.assertTrue(
                s.upsert_bm("b", "bm-1", "https://shared.example/b", "Shared B", "bar")
            )
            self.assertTrue(s.upsert_setting("b", "boring.adblock.level", "1"))
            self.assertTrue(s.upsert_rule("b", "r-b", "||desktop-track.example^"))

            # Device A writes first -> creates rolling .bak from previous vault.
            prev_vault = (folder / VAULT_NAME).read_bytes()
            st_a2 = s.sync("a")
            self.assertEqual(st_a2["state"], "synced")
            self.assertTrue(st_a2["wrote_remote_vault"])
            self.assertEqual((folder / BACKUP_NAME).read_bytes(), prev_vault)

            # Device B merges A's edits and writes combined state.
            st_b2 = s.sync("b")
            self.assertEqual(st_b2["state"], "merged_remote_changes")
            self.assertTrue(st_b2["wrote_remote_vault"])
            self.assertEqual(st_b2["conflicts_resolved"], 2)

            # Device A pulls B's merged state -> exact convergence!
            st_a3 = s.sync("a")
            self.assertEqual(st_a3["state"], "merged_remote_changes")
            self.assertFalse(st_a3["wrote_remote_vault"])

            doc_a = s.get_doc("a")
            doc_b = s.get_doc("b")
            self.assertEqual(doc_a["bookmarks"], doc_b["bookmarks"])
            self.assertEqual(doc_a["settings"], doc_b["settings"])
            self.assertEqual(doc_a["custom_rules"], doc_b["custom_rules"])
            self.assertEqual(doc_a["device_revisions"], doc_b["device_revisions"])

            bms = {b["id"]: b for b in doc_a["bookmarks"]}
            self.assertEqual(set(bms.keys()), {"bm-1", "bm-a", "bm-b"})
            self.assertEqual(bms["bm-1"]["title"], "Shared B")
            self.assertEqual(bms["bm-1"]["url"], "https://shared.example/b")

            settings = {x["key"]: x["value"] for x in doc_a["settings"]}
            self.assertEqual(settings["boring.adblock.level"], "1")
            self.assertEqual(settings["boring.protection.stop_takeovers"], "true")

            rules = {r["id"]: r["rule"] for r in doc_a["custom_rules"]}
            self.assertEqual(
                rules,
                {
                    "r-1": "||ads-one.example^",
                    "r-a": "||laptop-track.example^",
                    "r-b": "||desktop-track.example^",
                },
            )

    def test_deletion_tombstones_propagate_cleanly_without_resurrection(self) -> None:
        with make_temp_dir() as tmp, self.session() as s:
            folder = Path(tmp) / "cloud"
            folder.mkdir()
            pw = "tombstone-passphrase"

            for dev in ("a", "b", "c"):
                s.create(dev)
                s.set_folder(dev, folder)
                s.set_pass(dev, pw)

            s.set_clock("a", 1000)
            s.upsert_bm("a", "bm-del", "https://delete-me.example/", "Delete Me")
            s.upsert_bm("a", "bm-keep", "https://keep-me.example/", "Keep Me")
            s.upsert_setting("a", "boring.hide_sponsored_results", "true")
            s.upsert_rule("a", "r-del", "||obsolete.example^")
            s.sync("a")
            s.sync("b")
            s.sync("c")  # C stays offline with stale pre-deletion copy.

            # Device B deletes bookmark, setting, and custom rule at t=2000.
            s.set_clock("b", 2000)
            self.assertTrue(s.delete_bm("b", "bm-del"))
            self.assertTrue(s.delete_setting("b", "boring.hide_sponsored_results"))
            self.assertTrue(s.delete_rule("b", "r-del"))
            st_b = s.sync("b")
            self.assertEqual(st_b["state"], "synced")

            # Device A receives all three tombstones cleanly.
            s.set_clock("a", 2100)
            st_a = s.sync("a")
            self.assertEqual(st_a["state"], "merged_remote_changes")
            self.assertEqual(st_a["tombstones_applied"], 3)

            doc_a = s.get_doc("a")
            by_bm = {b["id"]: b for b in doc_a["bookmarks"]}
            self.assertTrue(by_bm["bm-del"]["deleted"])
            self.assertFalse(by_bm["bm-keep"]["deleted"])
            self.assertTrue(doc_a["settings"][0]["deleted"])
            self.assertTrue(doc_a["custom_rules"][0]["deleted"])

            # Stale Device C reconnects: tombstones prevent resurrection!
            s.set_clock("c", 2200)
            st_c = s.sync("c")
            self.assertEqual(st_c["state"], "merged_remote_changes")
            self.assertEqual(st_c["tombstones_applied"], 3)
            doc_c = s.get_doc("c")
            self.assertEqual(doc_c["bookmarks"], doc_a["bookmarks"])
            self.assertEqual(doc_c["settings"], doc_a["settings"])
            self.assertEqual(doc_c["custom_rules"], doc_a["custom_rules"])

            # Pruning tombstones strictly older than t=2500 removes the 3 tombstones.
            pruned = s.prune("a", 2500)
            self.assertEqual(pruned, 3)
            doc_pruned = s.get_doc("a")
            self.assertEqual([b["id"] for b in doc_pruned["bookmarks"]], ["bm-keep"])
            self.assertEqual(doc_pruned["settings"], [])
            self.assertEqual(doc_pruned["custom_rules"], [])

    def test_offline_edits_and_reconnect_merge(self) -> None:
        with make_temp_dir() as tmp, self.session() as s:
            folder = Path(tmp) / "cloud"
            folder.mkdir()
            pw = "offline-reconnect-pass"

            s.create("a")
            s.create("b")
            s.set_folder("a", folder)
            s.set_folder("b", folder)
            s.set_pass("a", pw)
            s.set_pass("b", pw)

            s.set_clock("a", 1000)
            s.upsert_bm("a", "bm-base", "https://base.example/", "Base")
            s.upsert_rule("a", "r-base", "||base-ad.example^")
            s.sync("a")
            s.sync("b")

            # Both devices go offline (point temporarily to disconnected / no sync).
            s.set_clock("a", 3000)
            s.upsert_bm("a", "bm-off-a1", "https://offline-a1.example/", "Off A1")
            s.upsert_bm("a", "bm-off-a2", "https://offline-a2.example/", "Off A2")
            s.delete_rule("a", "r-base")
            s.upsert_setting("a", "boring.fingerprint_noise", "false")

            s.set_clock("b", 4000)
            s.upsert_bm("b", "bm-off-b1", "https://offline-b1.example/", "Off B1")
            s.upsert_bm("b", "bm-base", "https://base.example/v2", "Base Updated")
            s.upsert_rule("b", "r-off-b", "||offline-b.example^")

            # Reconnect sequence: A syncs -> B syncs -> A syncs.
            self.assertEqual(s.sync("a")["state"], "synced")
            self.assertEqual(s.sync("b")["state"], "merged_remote_changes")
            self.assertEqual(s.sync("a")["state"], "merged_remote_changes")

            doc_a = s.get_doc("a")
            doc_b = s.get_doc("b")
            self.assertEqual(doc_a["bookmarks"], doc_b["bookmarks"])
            self.assertEqual(doc_a["settings"], doc_b["settings"])
            self.assertEqual(doc_a["custom_rules"], doc_b["custom_rules"])

            live_bms = {b["id"]: b for b in doc_a["bookmarks"] if not b["deleted"]}
            self.assertEqual(
                set(live_bms.keys()),
                {"bm-base", "bm-off-a1", "bm-off-a2", "bm-off-b1"},
            )
            self.assertEqual(live_bms["bm-base"]["title"], "Base Updated")
            live_rules = {r["id"] for r in doc_a["custom_rules"] if not r["deleted"]}
            self.assertEqual(live_rules, {"r-off-b"})

    def test_wrong_passphrase_rejection_leaves_vault_untouched(self) -> None:
        with make_temp_dir() as tmp, self.session() as s:
            folder = Path(tmp) / "cloud"
            folder.mkdir()

            s.create("a")
            s.create("b")
            s.set_folder("a", folder)
            s.set_folder("b", folder)
            s.set_pass("a", "correct-passphrase")

            # Two syncs so both primary vault and rolling .bak exist.
            s.set_clock("a", 1000)
            s.upsert_bm("a", "bm-1", "https://one.example/", "One")
            s.sync("a")
            s.set_clock("a", 2000)
            s.upsert_bm("a", "bm-2", "https://two.example/", "Two")
            s.sync("a")

            vault_path = folder / VAULT_NAME
            bak_path = folder / BACKUP_NAME
            vault_before = vault_path.read_bytes()
            bak_before = bak_path.read_bytes()

            # Device B attempts sync with wrong passphrase.
            wrong = "totally-wrong-passphrase"
            s.set_pass("b", wrong)
            s.set_clock("b", 3000)
            s.upsert_bm("b", "bm-local", "https://local.example/", "Local B")
            st_wrong = s.sync("b")

            self.assertEqual(st_wrong["state"], "wrong_passphrase")
            self.assertFalse(st_wrong["ok"])
            self.assertFalse(st_wrong["wrote_remote_vault"])
            self.assert_clean_status_text(st_wrong, wrong)
            # Vault and rolling backup must remain byte-for-byte untouched!
            self.assertEqual(vault_path.read_bytes(), vault_before)
            self.assertEqual(bak_path.read_bytes(), bak_before)

            # Entering the right passphrase unlocks and merges cleanly.
            s.set_pass("b", "correct-passphrase")
            st_ok = s.sync("b")
            self.assertEqual(st_ok["state"], "merged_remote_changes")
            self.assertTrue(st_ok["ok"])
            live_ids = {
                b["id"] for b in s.get_doc("b")["bookmarks"] if not b["deleted"]
            }
            self.assertEqual(live_ids, {"bm-1", "bm-2", "bm-local"})

    def test_corrupt_primary_vault_automatic_recovery_from_backup(self) -> None:
        with make_temp_dir() as tmp, self.session() as s:
            folder = Path(tmp) / "cloud"
            folder.mkdir()
            pw = "backup-recovery-pass"
            vault_path = folder / VAULT_NAME
            bak_path = folder / BACKUP_NAME

            s.create("a")
            s.create("b")
            s.set_folder("a", folder)
            s.set_folder("b", folder)
            s.set_pass("a", pw)
            s.set_pass("b", pw)

            # Create v1 -> v2 so .bak holds valid v1 and primary holds v2.
            s.set_clock("a", 1000)
            s.upsert_bm("a", "bm-1", "https://one.example/", "One")
            s.upsert_rule("a", "r-1", "||ads-one.example^")
            s.sync("a")

            s.set_clock("a", 2000)
            s.upsert_bm("a", "bm-2", "https://two.example/", "Two")
            s.sync("a")
            self.assertTrue(bak_path.is_file())

            # Subcase 1: Primary truncated inside header (20 bytes).
            good_bak = bak_path.read_bytes()
            vault_path.write_bytes(vault_path.read_bytes()[:20])
            s.set_clock("b", 2500)
            s.upsert_bm("b", "bm-b", "https://from-b.example/", "From B")
            st1 = s.sync("b")
            self.assertEqual(st1["state"], "recovered_from_backup")
            self.assertTrue(st1["ok"])
            self.assertTrue(st1["recovered_from_backup"])
            self.assertTrue(st1["wrote_remote_vault"])
            self.assertEqual(st1["audit"]["backup_recovery_count"], 1)
            self.assert_clean_status_text(st1, pw)
            # Recovery must never clobber the valid .bak with corrupt primary bytes.
            self.assertEqual(bak_path.read_bytes(), good_bak)
            # Recovered data includes .bak's bm-1 + r-1 AND B's local bm-b.
            live_ids = {
                b["id"] for b in s.get_doc("b")["bookmarks"] if not b["deleted"]
            }
            self.assertIn("bm-1", live_ids)
            self.assertIn("bm-b", live_ids)

            # Next normal sync rolls the healed primary into .bak.
            s.set_clock("a", 3000)
            st_heal = s.sync("a")
            self.assertEqual(st_heal["state"], "merged_remote_changes")
            self.assertTrue(st_heal["wrote_remote_vault"])
            self.assertEqual(
                {b["id"] for b in s.get_doc("a")["bookmarks"] if not b["deleted"]},
                {"bm-1", "bm-2", "bm-b"},
            )

            # Subcase 2: Primary truncated mid-ciphertext (120 bytes > min header).
            raw_now = vault_path.read_bytes()
            self.assertGreater(len(raw_now), 140)
            vault_path.write_bytes(raw_now[:120])
            st2 = s.sync("b")
            self.assertEqual(st2["state"], "recovered_from_backup")
            self.assertEqual(st2["audit"]["backup_recovery_count"], 2)

            # Subcase 3: Primary overwritten with non-vault garbage.
            vault_path.write_bytes(b"PARTIAL_CLOUD_SYNC_GARBAGE")
            st3 = s.sync("b")
            self.assertEqual(st3["state"], "recovered_from_backup")

            # Subcase 4: Single-bit flip in ciphertext/auth tag.
            flipped = bytearray(vault_path.read_bytes())
            flipped[-3] ^= 0x01
            vault_path.write_bytes(bytes(flipped))
            st4 = s.sync("b")
            self.assertEqual(st4["state"], "recovered_from_backup")

            # Subcase 5: Primary deleted completely while .bak still exists.
            vault_path.unlink()
            st5 = s.sync("b")
            self.assertEqual(st5["state"], "recovered_from_backup")
            self.assertTrue(vault_path.is_file())

            # Subcase 6: Valid AEAD envelope wrapping truncated JSON payload
            # exercises RecoverAndMergePayload() salvage + .bak fold-in.
            truncated_json = (
                '{"schema_version":1,"origin_device_id":"dev-x",'
                '"snapshot_revision":9,"updated_at_ms":5000,'
                '"device_revisions":{"dev-x":9},"bookmarks":['
                '{"id":"bm-salvaged","url":"https://salvaged.example/",'
                '"title":"Salvaged","folder":"bar","pos":0,"deleted":false,'
                '"rev":{"ts":5000,"c":9,"dev":"dev-x"}},'
                '{"id":"bm-cut","url":"https://cut'
            )
            s.write_raw_encrypted(vault_path, pw, truncated_json)
            st6 = s.sync("b")
            self.assertEqual(st6["state"], "recovered_from_backup")
            live_after_salvage = {
                b["id"] for b in s.get_doc("b")["bookmarks"] if not b["deleted"]
            }
            self.assertIn("bm-salvaged", live_after_salvage)
            self.assertIn("bm-1", live_after_salvage)
            self.assertNotIn("bm-cut", live_after_salvage)

    def test_accidental_wipe_block_and_explicit_override(self) -> None:
        with make_temp_dir() as tmp, self.session() as s:
            folder = Path(tmp) / "cloud"
            folder.mkdir()
            pw = "wipe-guard-passphrase"

            s.create("a", min_live=5, max_drop=0.50)
            s.create("b", min_live=5, max_drop=0.50)
            s.set_folder("a", folder)
            s.set_folder("b", folder)
            s.set_pass("a", pw)
            s.set_pass("b", pw)

            # Seed 10 bookmarks and sync to both devices.
            s.set_clock("a", 1000)
            for i in range(1, 11):
                self.assertTrue(
                    s.upsert_bm(
                        "a", f"bm-{i:02d}", f"https://site{i}.example/", f"Site {i}"
                    )
                )
            self.assertEqual(s.sync("a")["state"], "synced")
            self.assertEqual(s.sync("b")["state"], "merged_remote_changes")

            # Device B wipes 8 of 10 bookmarks (80% drop) and pushes to vault.
            s.set_clock("b", 2000)
            for i in range(1, 9):
                self.assertTrue(s.delete_bm("b", f"bm-{i:02d}"))
            self.assertEqual(s.sync("b")["state"], "synced")

            vault_before = (folder / VAULT_NAME).read_bytes()
            bak_before = (folder / BACKUP_NAME).read_bytes()

            # Device A's normal sync MUST block the accidental wipe!
            st_blocked = s.sync("a", force_allow_wipe=False)
            self.assertEqual(st_blocked["state"], "blocked_accidental_wipe")
            self.assertFalse(st_blocked["ok"])
            self.assertTrue(st_blocked["wipe_guard_triggered"])
            self.assertFalse(st_blocked["wrote_remote_vault"])
            self.assertEqual(st_blocked["local_live_bookmarks"], 10)
            self.assertEqual(st_blocked["merged_live_bookmarks"], 2)
            self.assert_clean_status_text(st_blocked, pw)

            # Device A retains all 10 live bookmarks AND disk vault is untouched.
            live_a_blocked = [
                b for b in s.get_doc("a")["bookmarks"] if not b["deleted"]
            ]
            self.assertEqual(len(live_a_blocked), 10)
            self.assertEqual((folder / VAULT_NAME).read_bytes(), vault_before)
            self.assertEqual((folder / BACKUP_NAME).read_bytes(), bak_before)

            # Explicit override force_allow_wipe=True applies the wipe cleanly.
            st_forced = s.sync("a", force_allow_wipe=True)
            self.assertEqual(st_forced["state"], "merged_remote_changes")
            self.assertTrue(st_forced["ok"])
            self.assertFalse(st_forced["wipe_guard_triggered"])
            live_a_after = [
                b["id"] for b in s.get_doc("a")["bookmarks"] if not b["deleted"]
            ]
            self.assertEqual(live_a_after, ["bm-09", "bm-10"])

    def test_passphrase_rotation_fresh_salt_nonce_and_old_pass_rejected(self) -> None:
        with make_temp_dir() as tmp, self.session() as s:
            folder = Path(tmp) / "cloud"
            folder.mkdir()
            old_pw = "initial-passphrase-alpha"
            new_pw = "rotated-passphrase-omega"

            s.create("a")
            s.create("b")
            s.set_folder("a", folder)
            s.set_folder("b", folder)
            s.set_pass("a", old_pw)
            s.set_pass("b", old_pw)

            s.set_clock("a", 1000)
            s.upsert_bm("a", "bm-1", "https://rotate.example/", "Rotate Test")
            s.sync("a")
            s.sync("b")

            vault_path = folder / VAULT_NAME
            bak_path = folder / BACKUP_NAME
            old_vault = vault_path.read_bytes()
            old_salt = old_vault[24:40]
            old_nonce = old_vault[40:52]

            # 2-arg rotation with wrong current passphrase fails cleanly.
            st_bad_cur = s.rotate2("a", "wrong-old-pass", new_pw)
            self.assertEqual(st_bad_cur["state"], "wrong_passphrase")
            self.assertEqual(vault_path.read_bytes(), old_vault)

            # Rotate passphrase on Device A.
            s.set_clock("a", 2000)
            st_rot = s.rotate("a", new_pw)
            self.assertEqual(st_rot["state"], "synced")
            self.assertTrue(st_rot["ok"])
            self.assertTrue(st_rot["wrote_remote_vault"])
            self.assert_clean_status_text(st_rot, old_pw, new_pw)

            new_vault = vault_path.read_bytes()
            new_bak = bak_path.read_bytes()
            self.assertEqual(new_vault[:8], b"BSYNC01\x00")
            self.assertEqual(new_bak[:8], b"BSYNC01\x00")
            # Fresh random salt & nonce distinct from pre-rotation AND from .bak.
            self.assertNotEqual(new_vault[24:40], old_salt)
            self.assertNotEqual(new_vault[40:52], old_nonce)
            self.assertNotEqual(new_vault[24:40], new_bak[24:40])
            self.assertNotEqual(new_vault[40:52], new_bak[40:52])

            # Device B still using old passphrase MUST fail and NOT clobber vault!
            st_b_old = s.sync("b")
            self.assertEqual(st_b_old["state"], "wrong_passphrase")
            self.assertFalse(st_b_old["wrote_remote_vault"])
            self.assertEqual(vault_path.read_bytes(), new_vault)
            self.assertEqual(bak_path.read_bytes(), new_bak)

            # Device B switches to new passphrase and syncs cleanly.
            s.set_pass("b", new_pw)
            s.set_clock("b", 2500)
            s.upsert_bm("b", "bm-2", "https://post-rotate.example/", "Post Rotate")
            st_b_new = s.sync("b")
            self.assertTrue(st_b_new["ok"])
            self.assertEqual(
                {b["id"] for b in s.get_doc("b")["bookmarks"] if not b["deleted"]},
                {"bm-1", "bm-2"},
            )

            # Even if primary is corrupted right after rotation, .bak recovers
            # under the rotated passphrase.
            vault_path.write_bytes(b"CORRUPT_AFTER_ROTATE")
            st_rec = s.sync("a")
            self.assertEqual(st_rec["state"], "recovered_from_backup")
            self.assertTrue(st_rec["ok"])

    def test_lock_free_concurrent_mid_cycle_write_retries_without_clobber(
        self,
    ) -> None:
        with make_temp_dir() as tmp, self.session() as s:
            folder = Path(tmp) / "cloud"
            folder.mkdir()
            pw = "concurrency-pass"

            s.create("a", max_retries=4)
            s.create("b", max_retries=4)
            s.set_folder("a", folder)
            s.set_folder("b", folder)
            s.set_pass("a", pw)
            s.set_pass("b", pw)

            s.set_clock("a", 1000)
            s.upsert_bm("a", "bm-init", "https://init.example/", "Init")
            s.sync("a")
            s.sync("b")

            # Device A prepares an edit, but Device B sneaks a write into the
            # shared folder right before Device A's pre-write fingerprint check.
            s.set_clock("a", 2000)
            s.set_clock("b", 2000)
            s.upsert_bm("a", "bm-from-a", "https://from-a.example/", "From A")
            s.arm_mid_write_race(
                "a",
                "b",
                1,
                "bm-race-b",
                "https://race-b.example/",
                "Race B",
            )

            st_a = s.sync("a")
            self.assertEqual(st_a["state"], "merged_remote_changes")
            self.assertTrue(st_a["ok"])
            self.assertTrue(st_a["wrote_remote_vault"])
            self.assertEqual(st_a["concurrent_retries"], 1)
            self.assertEqual(st_a["audit"]["concurrent_retry_count"], 1)

            # Both Device A's edit AND Device B's mid-cycle write survived!
            live_a = {b["id"] for b in s.get_doc("a")["bookmarks"] if not b["deleted"]}
            self.assertEqual(live_a, {"bm-init", "bm-from-a", "bm-race-b"})

            # Device B syncs and converges identically.
            s.clear_hook("a")
            self.assertEqual(s.sync("b")["state"], "merged_remote_changes")
            self.assertEqual(s.get_doc("a")["bookmarks"], s.get_doc("b")["bookmarks"])

            # Bounded retry exhaustion: intruder keeps changing vault every attempt.
            s.create("c", max_retries=2)
            s.set_folder("c", folder)
            s.set_pass("c", pw)
            s.set_clock("c", 5000)
            s.upsert_bm("c", "bm-from-c", "https://from-c.example/", "From C")
            s.arm_mid_write_race(
                "c",
                "b",
                5,
                "bm-storm",
                "https://storm.example/",
                "Storm",
            )
            st_exhaust = s.sync("c")
            self.assertEqual(st_exhaust["state"], "io_error")
            self.assertFalse(st_exhaust["ok"])
            self.assertFalse(st_exhaust["wrote_remote_vault"])
            self.assertEqual(st_exhaust["concurrent_retries"], 3)
            self.assert_clean_status_text(st_exhaust, pw)

            # Device B's storm writes were NOT clobbered by C.
            s.clear_hook("c")
            self.assertEqual(s.sync("a")["state"], "merged_remote_changes")
            live_after = {
                b["id"] for b in s.get_doc("a")["bookmarks"] if not b["deleted"]
            }
            self.assertIn("bm-storm-2", live_after)
            self.assertNotIn("bm-from-c", live_after)

    def test_zero_plaintext_leak_on_disk_and_input_validation(self) -> None:
        with make_temp_dir() as tmp, self.session() as s:
            root = Path(tmp)
            folder = root / "cloud"
            profile_dir = root / "profile"
            folder.mkdir()
            profile_dir.mkdir()
            state_file = profile_dir / "boring-sync-state.json"

            secret_pw = "ZeroLeakPassphraseCanary#991"
            secret_url = "https://canary-private-bank-8421.example/vault-check"
            secret_title = "CanaryBookmarkTitleXYZ991"
            secret_rule = "||canary-ad-tracker-8421.example^$third-party"
            secret_setting = "boring.protection.stop_takeovers"

            s.create("a", state_path=state_file)
            s.set_folder("a", folder)
            s.set_pass("a", secret_pw)

            # Dangerous bookmark URLs and sensitive setting keys are rejected.
            self.assertFalse(s.upsert_bm("a", "bad-js", "javascript:alert(1)", "Evil"))
            self.assertFalse(
                s.upsert_bm("a", "bad-file", "file:///c:/windows/win.ini", "File")
            )
            self.assertFalse(
                s.upsert_bm("a", "bad-chrome", "chrome://settings", "Chrome")
            )
            for sensitive_key in (
                "boring.user.password",
                "session_cookie_store",
                "oauth_access_token",
                "ai.api_key",
                "vault_secret",
                "boring.passport.known_sites",
            ):
                self.assertFalse(
                    s.upsert_setting("a", sensitive_key, '"nope"'), sensitive_key
                )

            # Add canary data and sync twice so both vault and .bak are written.
            s.set_clock("a", 1000)
            self.assertTrue(s.upsert_bm("a", "bm-canary", secret_url, secret_title))
            self.assertTrue(s.upsert_rule("a", "r-canary", secret_rule))
            self.assertTrue(s.upsert_setting("a", secret_setting, "true"))
            self.assertEqual(s.sync("a")["state"], "synced")

            s.set_clock("a", 2000)
            self.assertTrue(
                s.upsert_bm(
                    "a", "bm-canary-2", "https://second-canary.example/", "SecondCanary"
                )
            )
            self.assertEqual(s.sync("a")["state"], "synced")

            # Raw vault and .bak bytes must NEVER contain any plaintext canary.
            for fname in (VAULT_NAME, BACKUP_NAME):
                raw = (folder / fname).read_bytes()
                self.assertTrue(raw.startswith(b"BSYNC01\x00"), fname)
                for needle in (
                    secret_pw.encode("utf-8"),
                    secret_url.encode("utf-8"),
                    b"canary-private-bank-8421",
                    secret_title.encode("utf-8"),
                    secret_rule.encode("utf-8"),
                    b"canary-ad-tracker-8421",
                    secret_setting.encode("utf-8"),
                    b"SecondCanary",
                    b"schema_version",
                ):
                    self.assertNotIn(needle, raw, f"leak {needle!r} in {fname}")

            # Profile-local state file must NEVER contain the passphrase!
            state_raw = state_file.read_bytes()
            self.assertNotIn(secret_pw.encode("utf-8"), state_raw)
            self.assertNotIn(b"passphrase", state_raw.lower())

    def test_persistent_device_id_and_audit_metadata_across_restart(self) -> None:
        with make_temp_dir() as tmp, self.session() as s:
            root = Path(tmp)
            folder = root / "cloud"
            profile_dir = root / "profile"
            folder.mkdir()
            profile_dir.mkdir()
            state_file = profile_dir / "boring-sync-state.json"
            pw = "restart-persistence-pass"

            dev_id_1 = s.create("a", state_path=state_file)
            s.set_folder("a", folder)
            s.set_pass("a", pw)
            s.set_clock("a", 10000)
            s.upsert_bm("a", "bm-1", "https://one.example/", "One")
            s.upsert_bm("a", "bm-2", "https://two.example/", "Two")
            s.delete_bm("a", "bm-2")
            st1 = s.sync("a")
            self.assertEqual(st1["state"], "synced")
            self.assertEqual(st1["audit"]["device_id"], dev_id_1)
            self.assertEqual(st1["audit"]["last_sync_time_ms"], 10000)
            self.assertEqual(st1["audit"]["sync_count"], 1)
            self.assertEqual(
                st1["audit"]["last_remote_hash"],
                sha256_hex((folder / VAULT_NAME).read_bytes()),
            )

            # Simulate browser restart: new FolderSyncEngine loads state_file.
            dev_id_2 = s.create("a_restarted", state_path=state_file)
            self.assertEqual(dev_id_2, dev_id_1)
            # Restarted engine must NOT have persisted the passphrase!
            self.assertFalse(s.is_unlocked("a_restarted"))

            # Tombstone and audit metadata survived restart cleanly.
            doc_restarted = s.get_doc("a_restarted")
            by_id = {b["id"]: b for b in doc_restarted["bookmarks"]}
            self.assertFalse(by_id["bm-1"]["deleted"])
            self.assertTrue(by_id["bm-2"]["deleted"])

            s.set_folder("a_restarted", folder)
            self.assertEqual(s.sync("a_restarted")["state"], "locked")
            s.set_pass("a_restarted", pw)
            s.set_clock("a_restarted", 12000)
            st2 = s.sync("a_restarted")
            self.assertEqual(st2["state"], "synced")
            self.assertEqual(st2["audit"]["device_id"], dev_id_1)
            self.assertEqual(st2["audit"]["sync_count"], 2)

    def test_io_error_missing_folder_corrupt_without_backup_and_future_version(
        self,
    ) -> None:
        with make_temp_dir() as tmp, self.session() as s:
            root = Path(tmp)
            missing_dir = root / "does-not-exist"
            pw = "edge-cases-pass"

            s.create("a")
            s.set_folder("a", missing_dir)
            s.set_pass("a", pw)
            st_missing = s.sync("a")
            self.assertEqual(st_missing["state"], "io_error")
            self.assertFalse(st_missing["ok"])
            self.assert_clean_status_text(st_missing, pw)

            # Corrupt primary vault with NO .bak must fail with io_error and
            # leave the damaged file untouched (refuse blind overwrite).
            folder = root / "cloud"
            folder.mkdir()
            vault_path = folder / VAULT_NAME
            corrupt_bytes = b"HALF_WRITTEN_NO_BACKUP"
            vault_path.write_bytes(corrupt_bytes)
            s.set_folder("a", folder)
            st_no_bak = s.sync("a")
            self.assertEqual(st_no_bak["state"], "io_error")
            self.assertFalse(st_no_bak["wrote_remote_vault"])
            self.assertEqual(vault_path.read_bytes(), corrupt_bytes)

            # Future schema version inside a valid AEAD vault must NOT be
            # clobbered by an older browser.
            future_json = json.dumps({"schema_version": 99, "bookmarks": []})
            s.write_raw_encrypted(vault_path, pw, future_json)
            future_bytes = vault_path.read_bytes()
            st_future = s.sync("a")
            self.assertEqual(st_future["state"], "io_error")
            self.assertFalse(st_future["wrote_remote_vault"])
            self.assertEqual(vault_path.read_bytes(), future_bytes)

            # Valid AEAD vault containing mixed safe + unsafe items sanitizes
            # out dangerous items and rewrites the cleaned vault cleanly.
            mixed_json = json.dumps(
                {
                    "schema_version": 1,
                    "origin_device_id": "dev-rogue",
                    "snapshot_revision": 3,
                    "updated_at_ms": 5000,
                    "device_revisions": {"dev-rogue": 3},
                    "bookmarks": [
                        {
                            "id": "bm-safe",
                            "url": "https://safe-item.example/",
                            "title": "Safe",
                            "folder": "bar",
                            "pos": 0,
                            "deleted": False,
                            "rev": {"ts": 5000, "c": 1, "dev": "dev-rogue"},
                        },
                        {
                            "id": "bm-evil",
                            "url": "javascript:alert(1)",
                            "title": "Evil",
                            "folder": "bar",
                            "pos": 1,
                            "deleted": False,
                            "rev": {"ts": 5000, "c": 2, "dev": "dev-rogue"},
                        },
                    ],
                    "settings": [
                        {
                            "key": "boring.user.password",
                            "value": '"leaked"',
                            "deleted": False,
                            "rev": {"ts": 5000, "c": 3, "dev": "dev-rogue"},
                        }
                    ],
                    "custom_rules": [],
                }
            )
            s.write_raw_encrypted(vault_path, pw, mixed_json)
            st_sanitized = s.sync("a")
            self.assertEqual(st_sanitized["state"], "merged_remote_changes")
            self.assertTrue(st_sanitized["wrote_remote_vault"])
            doc_a = s.get_doc("a")
            self.assertEqual([b["id"] for b in doc_a["bookmarks"]], ["bm-safe"])
            self.assertEqual(doc_a["settings"], [])

    def test_two_device_encrypted_open_tab_sync_isolation_and_privacy(self) -> None:
        with make_temp_dir() as tmp, self.session() as s:
            root = Path(tmp)
            folder = root / "cloud"
            folder.mkdir()
            pw = "open-tabs-encrypted-passphrase"

            s.create("a")
            s.create("b")
            s.set_device_id("a", "dev-laptop")
            s.set_device_id("b", "dev-desktop")
            s.set_folder("a", folder)
            s.set_folder("b", folder)
            s.set_pass("a", pw)
            s.set_pass("b", pw)

            # Seed bookmarks so wipe-guard is armed (6 bookmarks >= min_live=5).
            s.set_clock("a", 1000)
            for i in range(1, 7):
                self.assertTrue(
                    s.upsert_bm(
                        "a", f"bm-{i}", f"https://bm{i}.example.invalid/", f"BM {i}"
                    )
                )

            # Device A sets open tabs containing:
            #   - pinned workspace tab
            #   - URL with embedded credentials (must be stripped!)
            #   - internal chrome:// and file:// tabs (must be dropped!)
            #   - OTR/incognito tab (STRICTLY NEVER synced!)
            self.assertTrue(
                s.set_open_tabs(
                    "a",
                    [
                        {
                            "url": "https://docs-canary-a1.example.invalid/handbook",
                            "title": "Team\tHandbook\r\n",
                            "pinned": True,
                            "workspace_id": "work",
                            "workspace_name": "Work",
                        },
                        {
                            "url": "https://alice:SuperSecretCred99@portal-canary.example.invalid/home",
                            "title": "Portal Home",
                            "pinned": False,
                            "workspace_id": "work",
                            "workspace_name": "Work",
                        },
                        {"url": "chrome://settings", "title": "Settings"},
                        {"url": "file:///c:/users/jd/private.txt", "title": "Local"},
                        {
                            "url": "https://incognito-only-canary.example.invalid/secret",
                            "title": "IncognitoSecretTitle",
                            "off_the_record": True,
                        },
                    ],
                    device_label="Work Laptop",
                )
            )

            # Device B sets its own distinct open tabs.
            s.set_clock("b", 1500)
            self.assertTrue(
                s.set_open_tabs(
                    "b",
                    [
                        {
                            "url": "https://research-canary-b1.example.invalid/paper",
                            "title": "Research Paper",
                            "pinned": False,
                            "workspace_id": "research",
                            "workspace_name": "Research",
                        },
                        {
                            "url": "https://news-canary-b2.example.invalid/today",
                            "title": "Daily News",
                            "pinned": True,
                            "workspace_id": "default",
                            "workspace_name": "Personal",
                        },
                    ],
                    device_label="Home Desktop",
                )
            )

            # Sync A -> B -> A so both vault and .bak are written and converged.
            st_a1 = s.sync("a")
            self.assertEqual(st_a1["state"], "synced")
            self.assertTrue(st_a1["wrote_remote_vault"])

            st_b1 = s.sync("b")
            self.assertEqual(st_b1["state"], "merged_remote_changes")
            self.assertTrue(st_b1["wrote_remote_vault"])
            self.assertEqual(st_b1["remote_device_count"], 1)
            self.assertEqual(st_b1["remote_open_tab_count"], 2)

            st_a2 = s.sync("a")
            self.assertEqual(st_a2["state"], "merged_remote_changes")
            self.assertFalse(st_a2["wrote_remote_vault"])
            self.assertEqual(st_a2["remote_device_count"], 1)
            self.assertEqual(st_a2["remote_open_tab_count"], 2)

            # Device B sees ONLY Device A's sanitized non-OTR tabs.
            remote_for_b = s.get_remote_tabs("b")
            self.assertEqual(len(remote_for_b), 1)
            self.assertEqual(remote_for_b[0]["device_id"], "dev-laptop")
            self.assertEqual(remote_for_b[0]["device_label"], "Work Laptop")
            self.assertEqual(
                remote_for_b[0]["tabs"],
                [
                    {
                        "url": "https://docs-canary-a1.example.invalid/handbook",
                        "title": "Team Handbook",
                        "pinned": True,
                        "workspace_id": "work",
                        "workspace_name": "Work",
                    },
                    {
                        "url": "https://portal-canary.example.invalid/home",
                        "title": "Portal Home",
                        "pinned": False,
                        "workspace_id": "work",
                        "workspace_name": "Work",
                    },
                ],
            )

            # Device A sees ONLY Device B's tabs (never its own).
            remote_for_a = s.get_remote_tabs("a")
            self.assertEqual(len(remote_for_a), 1)
            self.assertEqual(remote_for_a[0]["device_id"], "dev-desktop")
            self.assertEqual(remote_for_a[0]["device_label"], "Home Desktop")
            self.assertEqual(
                [t["url"] for t in remote_for_a[0]["tabs"]],
                [
                    "https://research-canary-b1.example.invalid/paper",
                    "https://news-canary-b2.example.invalid/today",
                ],
            )

            # Device A closing ALL of its tabs NEVER overwrites Device B's tabs
            # and NEVER triggers accidental-wipe guard!
            s.set_clock("a", 3000)
            self.assertTrue(s.set_open_tabs("a", []))
            st_a_close = s.sync("a")
            self.assertEqual(st_a_close["state"], "synced")
            self.assertFalse(st_a_close["wipe_guard_triggered"])

            s.set_clock("b", 3100)
            st_b_after = s.sync("b")
            self.assertEqual(st_b_after["state"], "merged_remote_changes")
            self.assertFalse(st_b_after["wipe_guard_triggered"])
            # Device A now has 0 tabs -> omitted from B's remote open tabs.
            self.assertEqual(s.get_remote_tabs("b"), [])
            # Device B's own tabs survived untouched on A!
            self.assertEqual(len(s.get_remote_tabs("a")), 1)
            self.assertEqual(len(s.get_remote_tabs("a")[0]["tabs"]), 2)

            # ZERO plaintext leak on disk in both boring-sync.vault and .bak!
            for fname in (VAULT_NAME, BACKUP_NAME):
                raw = (folder / fname).read_bytes()
                self.assertTrue(raw.startswith(b"BSYNC01\x00"), fname)
                for needle in (
                    pw.encode("utf-8"),
                    b"docs-canary-a1",
                    b"portal-canary",
                    b"SuperSecretCred99",
                    b"incognito-only-canary",
                    b"IncognitoSecretTitle",
                    b"research-canary-b1",
                    b"news-canary-b2",
                    b"Work Laptop",
                    b"Home Desktop",
                    b"device_tabs",
                ):
                    self.assertNotIn(
                        needle, raw, f"plaintext leak {needle!r} in {fname}"
                    )

    def test_open_tab_sync_v1_compat_tombstones_and_expiry(self) -> None:
        with make_temp_dir() as tmp, self.session() as s:
            folder = Path(tmp) / "cloud"
            folder.mkdir()
            pw = "tabs-expiry-passphrase"
            vault_path = folder / VAULT_NAME

            # 1. Seed a legacy v1 vault omitting "device_tabs".
            v1_payload = json.dumps(
                {
                    "schema_version": 1,
                    "origin_device_id": "dev-legacy",
                    "snapshot_revision": 1,
                    "updated_at_ms": 1000,
                    "device_revisions": {"dev-legacy": 1},
                    "bookmarks": [
                        {
                            "id": "bm-v1",
                            "url": "https://legacy.example.invalid/",
                            "title": "Legacy",
                            "folder": "bar",
                            "pos": 0,
                            "deleted": False,
                            "rev": {"ts": 1000, "c": 1, "dev": "dev-legacy"},
                        }
                    ],
                    "settings": [],
                    "custom_rules": [],
                }
            )
            s.write_raw_encrypted(vault_path, pw, v1_payload)

            # Create two devices with 60s expiry window for deterministic test.
            s.create_ex("a", expiry_ms=60_000)
            s.create_ex("b", expiry_ms=60_000)
            s.create_ex("c", expiry_ms=60_000)
            s.set_device_id("a", "dev-a")
            s.set_device_id("b", "dev-b")
            s.set_device_id("c", "dev-c")
            for dev in ("a", "b", "c"):
                s.set_folder(dev, folder)
                s.set_pass(dev, pw)

            base_ts = 1_700_000_000_000
            s.set_clock("a", base_ts)
            s.set_open_tabs(
                "a",
                [{"url": "https://a.example.invalid/", "title": "A"}],
                device_label="Device A",
            )
            st_a = s.sync("a")
            self.assertEqual(st_a["state"], "merged_remote_changes")
            self.assertEqual([b["id"] for b in s.get_doc("a")["bookmarks"]], ["bm-v1"])

            s.set_clock("b", base_ts + 1000)
            s.set_open_tabs(
                "b",
                [{"url": "https://b.example.invalid/", "title": "B"}],
                device_label="Device B",
            )
            self.assertEqual(s.sync("b")["state"], "merged_remote_changes")
            self.assertEqual(len(s.get_remote_tabs("b")), 1)

            # Device C syncs to capture stale copy, then goes offline.
            s.set_clock("c", base_ts + 2000)
            self.assertEqual(s.sync("c")["state"], "merged_remote_changes")
            self.assertEqual(len(s.get_remote_tabs("c")), 2)

            # 2. Device A tombstones its open tabs; stale Device C cannot
            #    resurrect them when reconnecting.
            s.set_clock("a", base_ts + 5000)
            self.assertTrue(s.clear_open_tabs("a"))
            self.assertEqual(s.sync("a")["state"], "merged_remote_changes")

            s.set_clock("c", base_ts + 6000)
            self.assertEqual(s.sync("c")["state"], "merged_remote_changes")
            self.assertEqual(
                [d["device_id"] for d in s.get_remote_tabs("c")], ["dev-b"]
            )

            # 3. Advance clock past the 60s expiry window: vanished Device B
            #    automatically expires cleanly during Device C's sync!
            s.set_clock("c", base_ts + 120_000)
            s.set_open_tabs(
                "c",
                [{"url": "https://c-fresh.example.invalid/", "title": "C Fresh"}],
                device_label="Device C",
            )
            st_c_exp = s.sync("c")
            self.assertTrue(st_c_exp["ok"])
            self.assertTrue(st_c_exp["wrote_remote_vault"])
            # Device B (last updated at base_ts + 1000) expired; only C remains.
            self.assertEqual(s.get_remote_tabs("c"), [])
            doc_c = s.get_doc("c")
            self.assertEqual([d["device_id"] for d in doc_c["device_tabs"]], ["dev-c"])


class FolderSyncServiceSourceContractTest(unittest.TestCase):
    def test_build_gn_wires_service_and_keeps_legacy_folder_copy(self) -> None:
        gn = (FOLDER_COPY / "BUILD.gn").read_text(encoding="utf-8")
        for needle in (
            '"folder_copy.cc"',
            '"folder_copy.h"',
            '"folder_copy_settings.cc"',
            '"folder_copy_settings.h"',
            '"folder_sync_crypto.cc"',
            '"folder_sync_crypto.h"',
            '"folder_sync_merge.cc"',
            '"folder_sync_merge.h"',
            '"folder_sync_service.cc"',
            '"folder_sync_service.h"',
        ):
            self.assertIn(needle, gn, needle)

    def test_zero_network_calls_in_folder_sync_service(self) -> None:
        combined = SERVICE_H.read_text(encoding="utf-8") + SERVICE_CC.read_text(
            encoding="utf-8"
        )
        forbidden = (
            '#include "net/',
            '#include "services/network/',
            "URLLoader",
            "SimpleURLLoader",
            "winhttp",
            "wininet",
            "winsock",
            "HttpRequest",
        )
        for bad in forbidden:
            self.assertNotIn(bad, combined, f"unexpected network token {bad!r}")

    def test_zero_em_dashes_anywhere_in_folder_copy(self) -> None:
        for path in FOLDER_COPY.iterdir():
            if path.is_file():
                text = path.read_text(encoding="utf-8")
                self.assertNotIn("\u2014", text, str(path))

    def test_passphrase_hygiene_and_chromium_159_contracts(self) -> None:
        h = SERVICE_H.read_text(encoding="utf-8")
        cc = SERVICE_CC.read_text(encoding="utf-8")
        for needle in (
            "class FolderSyncEngine",
            "class FolderSyncService",
            "kSyncVaultFileName",
            "kSyncVaultBackupFileName",
            "SyncState::kDisabled",
            "SyncState::kLocked",
            "SyncState::kSynced",
            "SyncState::kMergedRemoteChanges",
            "SyncState::kBlockedAccidentalWipe",
            "SyncState::kWrongPassphrase",
            "SyncState::kRecoveredFromBackup",
            "SyncState::kIoError",
            "SetPassphrase(",
            "Lock(",
            "RotatePassphrase(",
            "SyncNow(",
            "SetLocalOpenTabs(",
            "ClearLocalOpenTabs(",
            "GetRemoteDeviceTabs(",
            "SanitizeSyncOpenTabs(",
            "IsOffTheRecord(",
        ):
            self.assertIn(needle, h + cc, needle)

        for chromium_needle in (
            "OPENSSL_cleanse(",
            "SecureZeroMemory(",
            "ScopedSecretString",
            "crypto::hash::Sha256(",
            "base::HexEncodeLower(",
            "base::OnTaskRunnerDeleter(",
            "BookmarkModelFactory::GetForBrowserContext(",
            "NodeTypeForUuidLookup::",
            "kLocalOrSyncableNodes",
            "ParseSettingsFile(",
            "ApplySettings(",
        ):
            self.assertIn(chromium_needle, cc, chromium_needle)

        # UiState() and SaveLocalState() must never serialize a passphrase key.
        ui_match = re.search(
            r"base::DictValue FolderSyncService::UiState\(\) const \{(.*?)\n\}",
            cc,
            re.DOTALL,
        )
        self.assertIsNotNone(ui_match)
        self.assertNotIn("passphrase", ui_match.group(1).lower())

        save_match = re.search(
            r"bool FolderSyncEngine::SaveLocalState\([^)]*\) const \{(.*?)\n\}",
            cc,
            re.DOTALL,
        )
        self.assertIsNotNone(save_match)
        self.assertNotIn("passphrase_", save_match.group(1))


if __name__ == "__main__":
    unittest.main()
