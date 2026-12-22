#!/usr/bin/env python3
"""Offline unit tests for encrypted BYO-folder sync crypto and CRDT merge core.

Compiles the real production C++ files:
  - components/boring/folder_copy/folder_sync_crypto.cc (with standalone CNG backend)
  - components/boring/folder_copy/folder_sync_merge.cc

Exercises round-trip encrypt/decrypt, wrong passphrase, context AAD mismatch,
bit-flip tampering across every header/ciphertext/tag byte, truncation, KDF
bounds DoS protection, atomic temp-file writes, concurrent two-device CRDT
edits, deletion tombstones, conflict determinism (commutativity, associativity,
idempotence), accidental-wipe guard, and corrupt/truncated payload recovery.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_folder_sync.py
"""

from __future__ import annotations

import json
import os
import struct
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

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

import _probe_cache  # noqa: E402

HEADER_SIZE = 52
TAG_SIZE = 16
FAST_ITERS = 1000


def to_hex(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return raw.hex() if raw else "-"


def from_hex(text: str) -> bytes:
    return b"" if text == "-" else bytes.fromhex(text)


def make_temp_dir() -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix="boring-folder-sync-test-", dir=base)


def make_snapshot(
    *,
    origin: str = "dev-a",
    rev: int = 1,
    updated_at: int = 1000,
    device_revs: dict[str, int] | None = None,
    bookmarks: list[dict] | None = None,
    settings: list[dict] | None = None,
    rules: list[dict] | None = None,
    device_tabs: list[dict] | None = None,
) -> dict:
    snap: dict = {
        "schema_version": 1,
        "origin_device_id": origin,
        "snapshot_revision": rev,
        "updated_at_ms": updated_at,
        "device_revisions": device_revs or {origin: rev},
        "bookmarks": bookmarks or [],
        "settings": settings or [],
        "custom_rules": rules or [],
    }
    if device_tabs is not None:
        snap["device_tabs"] = device_tabs
    return snap


def open_tab(
    url: str = "https://example.invalid/",
    title: str = "Example",
    *,
    pinned: bool = False,
    workspace_id: str = "",
    workspace_name: str = "",
    extra: dict | None = None,
) -> dict:
    item: dict = {
        "url": url,
        "title": title,
        "pinned": pinned,
        "workspace_id": workspace_id,
        "workspace_name": workspace_name,
    }
    if extra:
        item.update(extra)
    return item


def device_tab_set(
    device_id: str,
    tabs: list[dict] | None = None,
    *,
    label: str = "My Device",
    updated_at: int = 1000,
    deleted: bool = False,
    ts: int | None = None,
    c: int = 1,
    dev: str | None = None,
) -> dict:
    eff_ts = updated_at if ts is None else ts
    return {
        "device_id": device_id,
        "device_label": "" if deleted else label,
        "updated_at_ms": updated_at,
        "deleted": deleted,
        "rev": {"ts": eff_ts, "c": c, "dev": dev or device_id},
        "tabs": [] if deleted else (tabs or []),
    }


def bm(
    bid: str,
    url: str = "https://example.org/",
    title: str = "Example",
    *,
    folder: str = "Bookmarks bar",
    pos: int = 0,
    deleted: bool = False,
    ts: int = 1000,
    c: int = 1,
    dev: str = "dev-a",
) -> dict:
    return {
        "id": bid,
        "url": "" if deleted else url,
        "title": "" if deleted else title,
        "folder": "" if deleted else folder,
        "pos": pos,
        "deleted": deleted,
        "rev": {"ts": ts, "c": c, "dev": dev},
    }


def setting(
    key: str,
    value: str = "true",
    *,
    deleted: bool = False,
    ts: int = 1000,
    c: int = 1,
    dev: str = "dev-a",
) -> dict:
    return {
        "key": key,
        "value": "" if deleted else value,
        "deleted": deleted,
        "rev": {"ts": ts, "c": c, "dev": dev},
    }


def rule(
    rid: str,
    text: str = "||ads.example^",
    *,
    deleted: bool = False,
    ts: int = 1000,
    c: int = 1,
    dev: str = "dev-a",
) -> dict:
    return {
        "id": rid,
        "rule": "" if deleted else text,
        "deleted": deleted,
        "rev": {"ts": ts, "c": c, "dev": dev},
    }


class FolderSyncProbeTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.exe = _probe_cache.build_probe(
            "folder_sync_probe",
            [TESTS / "folder_sync_probe.cc", CRYPTO_CC, MERGE_CC],
            include_dirs=[CORE],
            extra_flags=("/DBORING_FOLDER_SYNC_STANDALONE",),
        )

    def ask(self, *commands: str) -> list[str]:
        assert self.exe is not None
        done = subprocess.run(
            [self.exe],
            input="\n".join(commands) + "\n",
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        lines = done.stdout.splitlines()
        self.assertEqual(len(lines), len(commands), lines)
        return lines

    def encrypt(
        self,
        plaintext: bytes | str,
        passphrase: str,
        *,
        iterations: int = FAST_ITERS,
        aad: str = "",
    ) -> tuple[str, bytes]:
        (line,) = self.ask(
            f"ENCRYPT {iterations} {to_hex(passphrase)} {to_hex(aad)} "
            f"{to_hex(plaintext)}"
        )
        status, val = line.split(" ", 1)
        if status == "OK":
            return "ok", from_hex(val)
        return val, b""

    def decrypt(
        self, envelope: bytes, passphrase: str, *, aad: str = ""
    ) -> tuple[str, bytes]:
        (line,) = self.ask(
            f"DECRYPT {to_hex(passphrase)} {to_hex(aad)} {to_hex(envelope)}"
        )
        status, val = line.split(" ", 1)
        if status == "OK":
            return "ok", from_hex(val)
        return val, b""

    def merge(
        self,
        local: dict,
        remote: dict,
        *,
        enable_guard: bool = True,
        force_wipe: bool = False,
        min_live: int = 5,
        max_drop: float = 0.50,
    ) -> tuple[str, dict[str, int], dict]:
        (line,) = self.ask(
            f"MERGE {int(enable_guard)} {int(force_wipe)} {min_live} {max_drop} "
            f"{to_hex(json.dumps(local))} {to_hex(json.dumps(remote))}"
        )
        parts = line.split(" ")
        self.assertEqual(len(parts), 9, line)
        stats = {
            "local_bm": int(parts[1]),
            "merged_bm": int(parts[2]),
            "local_rules": int(parts[3]),
            "merged_rules": int(parts[4]),
            "conflicts": int(parts[5]),
            "tombstones": int(parts[6]),
            "wipe_triggered": int(parts[7]),
        }
        return parts[0], stats, json.loads(from_hex(parts[8]).decode("utf-8"))

    def merge_expiry(
        self,
        local: dict,
        remote: dict,
        *,
        enable_guard: bool = True,
        force_wipe: bool = False,
        min_live: int = 5,
        max_drop: float = 0.50,
        expiry_cutoff: int = 0,
    ) -> tuple[str, dict[str, int], dict]:
        (line,) = self.ask(
            f"MERGE_EXPIRY {int(enable_guard)} {int(force_wipe)} {min_live} "
            f"{max_drop} {expiry_cutoff} "
            f"{to_hex(json.dumps(local))} {to_hex(json.dumps(remote))}"
        )
        parts = line.split(" ")
        self.assertEqual(len(parts), 10, line)
        stats = {
            "local_bm": int(parts[1]),
            "merged_bm": int(parts[2]),
            "local_dev_tabs": int(parts[3]),
            "merged_dev_tabs": int(parts[4]),
            "expired_pruned": int(parts[5]),
            "conflicts": int(parts[6]),
            "tombstones": int(parts[7]),
            "wipe_triggered": int(parts[8]),
        }
        return parts[0], stats, json.loads(from_hex(parts[9]).decode("utf-8"))

    def recover(
        self,
        local: dict,
        remote_raw: bytes | str,
        *,
        enable_guard: bool = True,
        force_wipe: bool = False,
    ) -> tuple[str, str, str, int, int, dict]:
        (line,) = self.ask(
            f"RECOVER {int(enable_guard)} {int(force_wipe)} "
            f"{to_hex(json.dumps(local))} {to_hex(remote_raw)}"
        )
        parts = line.split(" ")
        self.assertEqual(len(parts), 6, line)
        return (
            parts[0],
            parts[1],
            parts[2],
            int(parts[3]),
            int(parts[4]),
            json.loads(from_hex(parts[5]).decode("utf-8")),
        )

    # --- Crypto envelope tests -------------------------------------------

    def test_encrypt_decrypt_round_trip_and_random_salt_nonce(self) -> None:
        samples = [
            b"",
            b"hello world",
            json.dumps(make_snapshot(bookmarks=[bm("b1")])).encode("utf-8"),
            bytes(range(256)) * 32,
        ]
        for payload in samples:
            err, env = self.encrypt(
                payload, "correct horse battery staple", aad="sync-v1"
            )
            self.assertEqual(err, "ok")
            self.assertEqual(len(env), HEADER_SIZE + len(payload) + TAG_SIZE)
            self.assertEqual(env[:8], b"BSYNC01\x00")
            err2, plain = self.decrypt(
                env, "correct horse battery staple", aad="sync-v1"
            )
            self.assertEqual(err2, "ok")
            self.assertEqual(plain, payload)

        # Encrypting the same plaintext twice produces fresh random salt + nonce.
        err_a, env_a = self.encrypt(b"same data", "passphrase-123")
        err_b, env_b = self.encrypt(b"same data", "passphrase-123")
        self.assertEqual((err_a, err_b), ("ok", "ok"))
        self.assertNotEqual(env_a[24:40], env_b[24:40])  # salt
        self.assertNotEqual(env_a[40:52], env_b[40:52])  # nonce
        self.assertNotEqual(env_a[52:], env_b[52:])

    def test_default_production_iterations_round_trip(self) -> None:
        err, env = self.encrypt(b'{"ok":true}', "strong-passphrase", iterations=600000)
        self.assertEqual(err, "ok")
        (hdr_line,) = self.ask(f"PARSE_HEADER {to_hex(env)}")
        parts = hdr_line.split(" ")
        self.assertEqual(parts[:7], ["OK", "1", "1", "1", "600000", "0", "0"])
        err2, plain = self.decrypt(env, "strong-passphrase")
        self.assertEqual(err2, "ok")
        self.assertEqual(plain, b'{"ok":true}')

    def test_wrong_passphrase_and_wrong_context_aad_fail(self) -> None:
        err, env = self.encrypt(b"secret snapshot", "right-pass", aad="bookmarks")
        self.assertEqual(err, "ok")

        err_wrong, plain_wrong = self.decrypt(env, "wrong-pass", aad="bookmarks")
        self.assertEqual(err_wrong, "auth_failed")
        self.assertEqual(plain_wrong, b"")

        err_aad, plain_aad = self.decrypt(env, "right-pass", aad="settings")
        self.assertEqual(err_aad, "auth_failed")
        self.assertEqual(plain_aad, b"")

        err_empty, _ = self.encrypt(b"data", "")
        self.assertEqual(err_empty, "empty_passphrase")

    def test_bit_flip_tampering_rejected_everywhere(self) -> None:
        payload = b"important synced bookmarks payload"
        err, env = self.encrypt(payload, "tamper-pass", aad="sync")
        self.assertEqual(err, "ok")

        # Flip one bit in every sensitive region: magic, version, kdf, cipher,
        # iterations, param2, flags, salt, nonce, ciphertext, and auth tag.
        offsets = [
            0,  # magic
            9,  # version
            10,  # kdf id
            11,  # cipher id
            15,  # pbkdf2 iterations (low bit)
            19,  # kdf param2
            23,  # flags
            24,  # salt start
            39,  # salt end
            40,  # nonce start
            51,  # nonce end
            HEADER_SIZE,  # ciphertext first byte
            HEADER_SIZE + len(payload) // 2,  # ciphertext middle
            len(env) - TAG_SIZE - 1,  # ciphertext last byte
            len(env) - TAG_SIZE,  # tag first byte
            len(env) - 1,  # tag last byte
        ]
        for off in offsets:
            mutated = bytearray(env)
            mutated[off] ^= 0x01
            dec_err, plain = self.decrypt(bytes(mutated), "tamper-pass", aad="sync")
            self.assertNotEqual(dec_err, "ok", f"tamper at offset {off} was accepted")
            self.assertEqual(plain, b"")

    def test_truncation_and_header_dos_bounds_rejected(self) -> None:
        err, env = self.encrypt(b"payload bytes here", "trunc-pass")
        self.assertEqual(err, "ok")

        for cut in (
            0,
            4,
            8,
            24,
            HEADER_SIZE - 1,
            HEADER_SIZE,
            HEADER_SIZE + TAG_SIZE - 1,
            len(env) - 1,
        ):
            dec_err, plain = self.decrypt(env[:cut], "trunc-pass")
            self.assertNotEqual(dec_err, "ok", f"truncated len {cut} succeeded")
            self.assertEqual(plain, b"")

        # Out-of-range iteration counts are rejected before running KDF.
        err_low, _ = self.encrypt(b"x", "pass", iterations=500)
        self.assertEqual(err_low, "invalid_parameters")
        err_high, _ = self.encrypt(b"x", "pass", iterations=5_000_000)
        self.assertEqual(err_high, "invalid_parameters")

        # Forged header with huge PBKDF2 cost fails instantly at ParseEnvelopeHeader.
        forged = bytearray(env)
        struct.pack_into(">I", forged, 12, 999_999_999)
        dec_err, _ = self.decrypt(bytes(forged), "trunc-pass")
        self.assertEqual(dec_err, "invalid_header")

        # Forged unsupported version fails cleanly.
        future = bytearray(env)
        struct.pack_into(">H", future, 8, 99)
        dec_err, _ = self.decrypt(bytes(future), "trunc-pass")
        self.assertEqual(dec_err, "unsupported_version")

    def test_atomic_file_write_and_bounded_read(self) -> None:
        with make_temp_dir() as tmp:
            root = Path(tmp)
            target = root / "boring-sync.bsync"

            (w1,) = self.ask(
                f"WRITE_FILE {to_hex(str(target))} {FAST_ITERS} "
                f"{to_hex('file-pass')} {to_hex('v1')} {to_hex('first snapshot')}"
            )
            self.assertEqual(w1, "ok")
            # No leftover sibling temp files.
            self.assertEqual([p.name for p in root.iterdir()], ["boring-sync.bsync"])

            (r1,) = self.ask(
                f"READ_FILE {to_hex(str(target))} {to_hex('file-pass')} {to_hex('v1')}"
            )
            self.assertEqual(r1, f"OK {to_hex('first snapshot')}")

            # Atomic overwrite replaces contents cleanly with zero temp leftovers.
            (w2,) = self.ask(
                f"WRITE_FILE {to_hex(str(target))} {FAST_ITERS} "
                f"{to_hex('file-pass')} {to_hex('v1')} {to_hex('second snapshot')}"
            )
            self.assertEqual(w2, "ok")
            self.assertEqual([p.name for p in root.iterdir()], ["boring-sync.bsync"])
            (r2,) = self.ask(
                f"READ_FILE {to_hex(str(target))} {to_hex('file-pass')} {to_hex('v1')}"
            )
            self.assertEqual(r2, f"OK {to_hex('second snapshot')}")

            # Writing to missing parent directory fails cleanly.
            missing_target = root / "no-such-dir" / "sync.bsync"
            (w_bad,) = self.ask(
                f"WRITE_FILE {to_hex(str(missing_target))} {FAST_ITERS} "
                f"{to_hex('file-pass')} {to_hex('v1')} {to_hex('data')}"
            )
            self.assertEqual(w_bad, "io_failed")

            # Bounded read rejects oversized files cleanly.
            (too_big,) = self.ask(f"READ_BOUNDED {to_hex(str(target))} 10")
            self.assertEqual(too_big, "ERR")

            # Corrupting the on-disk file fails authentication without crash.
            raw = bytearray(target.read_bytes())
            raw[-1] ^= 0xFF
            target.write_bytes(bytes(raw))
            (r_bad,) = self.ask(
                f"READ_FILE {to_hex(str(target))} {to_hex('file-pass')} {to_hex('v1')}"
            )
            self.assertEqual(r_bad, "ERR auth_failed")

    # --- CRDT / LWW merge engine tests -----------------------------------

    def test_cpp_self_test_crdt_laws_and_validators(self) -> None:
        (out,) = self.ask("SELF_TEST")
        self.assertEqual(out, "OK")

    def test_concurrent_two_device_edits_merge_cleanly(self) -> None:
        dev_a = make_snapshot(
            origin="laptop",
            rev=2,
            updated_at=2000,
            device_revs={"laptop": 2},
            bookmarks=[
                bm(
                    "b-shared",
                    "https://shared.example/",
                    "Shared",
                    ts=1000,
                    c=1,
                    dev="laptop",
                ),
                bm(
                    "b-laptop",
                    "https://laptop.example/",
                    "Laptop",
                    ts=2000,
                    c=2,
                    dev="laptop",
                ),
            ],
            settings=[
                setting(
                    "boring.protection.stop_takeovers",
                    "true",
                    ts=2000,
                    c=2,
                    dev="laptop",
                ),
            ],
            rules=[
                rule("r-laptop", "||tracker-a.example^", ts=2000, c=2, dev="laptop"),
            ],
        )
        dev_b = make_snapshot(
            origin="desktop",
            rev=3,
            updated_at=2500,
            device_revs={"desktop": 3, "laptop": 1},
            bookmarks=[
                bm(
                    "b-shared",
                    "https://shared.example/",
                    "Shared",
                    ts=1000,
                    c=1,
                    dev="laptop",
                ),
                bm(
                    "b-desktop",
                    "https://desktop.example/",
                    "Desktop",
                    ts=2500,
                    c=3,
                    dev="desktop",
                ),
            ],
            settings=[
                setting("boring.blocking_level", "1", ts=2500, c=3, dev="desktop"),
            ],
            rules=[
                rule("r-desktop", "||tracker-b.example^", ts=2500, c=3, dev="desktop"),
            ],
        )

        status_ab, stats_ab, merged_ab = self.merge(dev_a, dev_b)
        status_ba, _, merged_ba = self.merge(dev_b, dev_a)
        self.assertEqual(status_ab, "ok")
        self.assertEqual(status_ba, "ok")
        self.assertEqual(merged_ab, merged_ba)
        self.assertEqual(stats_ab["conflicts"], 0)
        self.assertEqual(merged_ab["device_revisions"], {"desktop": 3, "laptop": 2})
        self.assertEqual(
            [b["id"] for b in merged_ab["bookmarks"]],
            ["b-desktop", "b-laptop", "b-shared"],
        )
        self.assertEqual(
            [s["key"] for s in merged_ab["settings"]],
            ["boring.blocking_level", "boring.protection.stop_takeovers"],
        )
        self.assertEqual(
            [r["id"] for r in merged_ab["custom_rules"]],
            ["r-desktop", "r-laptop"],
        )

    def test_conflict_determinism_timestamp_counter_and_device_tiebreak(self) -> None:
        # 1. Newer timestamp wins.
        # 2. Equal timestamp -> higher counter wins.
        # 3. Equal timestamp & counter -> lexicographically higher device_id wins.
        a = make_snapshot(
            origin="dev-a",
            rev=5,
            updated_at=5000,
            device_revs={"dev-a": 5},
            bookmarks=[
                bm("k-ts", "https://old.example/", "Old", ts=1000, c=9, dev="dev-z"),
                bm(
                    "k-cnt",
                    "https://low-cnt.example/",
                    "Low",
                    ts=2000,
                    c=2,
                    dev="dev-z",
                ),
                bm(
                    "k-dev",
                    "https://dev-a.example/",
                    "From A",
                    ts=3000,
                    c=4,
                    dev="dev-a",
                ),
            ],
        )
        b = make_snapshot(
            origin="dev-b",
            rev=5,
            updated_at=5000,
            device_revs={"dev-b": 5},
            bookmarks=[
                bm("k-ts", "https://new.example/", "New", ts=1001, c=1, dev="dev-a"),
                bm(
                    "k-cnt",
                    "https://high-cnt.example/",
                    "High",
                    ts=2000,
                    c=3,
                    dev="dev-a",
                ),
                bm(
                    "k-dev",
                    "https://dev-b.example/",
                    "From B",
                    ts=3000,
                    c=4,
                    dev="dev-b",
                ),
            ],
        )
        s1, stats1, m1 = self.merge(a, b)
        s2, stats2, m2 = self.merge(b, a)
        self.assertEqual((s1, s2), ("ok", "ok"))
        self.assertEqual(m1, m2)
        self.assertEqual(stats1["conflicts"], 3)
        self.assertEqual(stats2["conflicts"], 3)
        by_id = {x["id"]: x["title"] for x in m1["bookmarks"]}
        self.assertEqual(
            by_id,
            {"k-ts": "New", "k-cnt": "High", "k-dev": "From B"},
        )

    def test_deletion_tombstones_prevent_resurrection_and_prune(self) -> None:
        # Device A has a live bookmark and live rule at ts=1000.
        dev_a = make_snapshot(
            origin="dev-a",
            rev=1,
            updated_at=1000,
            bookmarks=[
                bm("b1", "https://gone.example/", "Gone", ts=1000, c=1, dev="dev-a")
            ],
            rules=[rule("r1", "||old.example^", ts=1000, c=1, dev="dev-a")],
        )
        # Device B deletes both with ts=2000 tombstones.
        dev_b = make_snapshot(
            origin="dev-b",
            rev=2,
            updated_at=2000,
            bookmarks=[bm("b1", deleted=True, ts=2000, c=2, dev="dev-b")],
            rules=[rule("r1", deleted=True, ts=2000, c=2, dev="dev-b")],
        )

        status, stats, merged = self.merge(dev_a, dev_b)
        self.assertEqual(status, "ok")
        self.assertEqual(stats["tombstones"], 2)
        self.assertTrue(merged["bookmarks"][0]["deleted"])
        self.assertTrue(merged["custom_rules"][0]["deleted"])

        # Re-merging with the stale Device A snapshot does NOT resurrect b1 or r1.
        status2, _, merged2 = self.merge(merged, dev_a)
        self.assertEqual(status2, "ok")
        self.assertEqual(merged2, merged)

        # Re-creating b1 at a newer timestamp (ts=3000) supersedes the tombstone.
        recreate = make_snapshot(
            origin="dev-a",
            rev=3,
            updated_at=3000,
            bookmarks=[
                bm("b1", "https://back.example/", "Back", ts=3000, c=3, dev="dev-a")
            ],
        )
        status3, _, merged3 = self.merge(merged, recreate)
        self.assertEqual(status3, "ok")
        self.assertFalse(merged3["bookmarks"][0]["deleted"])
        self.assertEqual(merged3["bookmarks"][0]["url"], "https://back.example/")

        # PruneTombstones drops tombstones strictly older than cutoff (2500) and
        # preserves live items.
        (prune_line,) = self.ask(f"PRUNE 2500 {to_hex(json.dumps(merged3))}")
        removed_str, pruned_hex = prune_line.split(" ", 1)
        pruned = json.loads(from_hex(pruned_hex).decode("utf-8"))
        self.assertEqual(int(removed_str), 1)  # r1 tombstone removed; b1 is live
        self.assertEqual(len(pruned["bookmarks"]), 1)
        self.assertEqual(len(pruned["custom_rules"]), 0)

    def test_accidental_wipe_guard_blocks_catastrophic_drop_unless_forced(self) -> None:
        local_bms = [
            bm(
                f"b{i:02d}",
                f"https://site{i}.example/",
                f"Site {i}",
                ts=1000,
                c=i,
                dev="dev-a",
            )
            for i in range(1, 11)
        ]
        local = make_snapshot(
            origin="dev-a", rev=10, updated_at=1000, bookmarks=local_bms
        )

        # Remote tries to wipe 8 out of 10 bookmarks (80% drop >= 50% threshold).
        remote_wipe = make_snapshot(
            origin="dev-b",
            rev=20,
            updated_at=2000,
            bookmarks=[
                bm(f"b{i:02d}", deleted=True, ts=2000, c=10 + i, dev="dev-b")
                for i in range(1, 9)
            ],
        )

        # Blocked by default: local state preserved completely untouched.
        status, stats, result = self.merge(local, remote_wipe)
        self.assertEqual(status, "blocked_accidental_wipe")
        self.assertEqual(stats["wipe_triggered"], 1)
        self.assertEqual(stats["local_bm"], 10)
        self.assertEqual(stats["merged_bm"], 2)
        self.assertEqual(result, local)

        # Normal small deletion (3 of 10 = 30% < 50%) is allowed.
        remote_normal = make_snapshot(
            origin="dev-b",
            rev=15,
            updated_at=2000,
            bookmarks=[
                bm(f"b{i:02d}", deleted=True, ts=2000, c=10 + i, dev="dev-b")
                for i in range(1, 4)
            ],
        )
        status_ok, stats_ok, merged_ok = self.merge(local, remote_normal)
        self.assertEqual(status_ok, "ok")
        self.assertEqual(stats_ok["merged_bm"], 7)
        self.assertEqual(sum(1 for b in merged_ok["bookmarks"] if not b["deleted"]), 7)

        # Explicit force_allow_wipe=True permits the catastrophic wipe.
        status_forced, stats_forced, forced = self.merge(
            local, remote_wipe, force_wipe=True
        )
        self.assertEqual(status_forced, "ok")
        self.assertEqual(stats_forced["wipe_triggered"], 0)
        self.assertEqual(sum(1 for b in forced["bookmarks"] if not b["deleted"]), 2)

        # Small profile (< min_live=5) does not trigger false alarm.
        small_local = make_snapshot(bookmarks=local_bms[:3])
        small_wipe = make_snapshot(
            bookmarks=[
                bm(f"b{i:02d}", deleted=True, ts=2000, c=i, dev="dev-b")
                for i in range(1, 4)
            ]
        )
        status_small, _, merged_small = self.merge(small_local, small_wipe)
        self.assertEqual(status_small, "ok")
        self.assertEqual(
            sum(1 for b in merged_small["bookmarks"] if not b["deleted"]), 0
        )

    def test_corrupt_and_truncated_payload_recovery(self) -> None:
        local = make_snapshot(
            origin="dev-a",
            rev=2,
            updated_at=1000,
            bookmarks=[
                bm(
                    "local-1",
                    "https://local.example/",
                    "Local",
                    ts=1000,
                    c=1,
                    dev="dev-a",
                )
            ],
        )

        # 1. Empty / random garbage / unsupported version fall back to local untouched.
        for bad, expected_parse in (
            (b"", "empty"),
            (b"\x00\xffnot-json-at-all", "corrupt"),
            (
                json.dumps({"schema_version": 99, "bookmarks": []}).encode("utf-8"),
                "unsupported_version",
            ),
        ):
            rec_st, parse_st, _, salvaged, _, snap = self.recover(local, bad)
            self.assertEqual(rec_st, "fallback_to_local", expected_parse)
            self.assertEqual(parse_st, expected_parse)
            self.assertEqual(salvaged, 0)
            self.assertEqual(snap, local)

        # 2. Truncated future-schema payload must NOT salvage entries.
        future_trunc = '{"schema_version":99,"bookmarks":[{"id":"x","url":"https://x.test/","title":"X","folder":"","pos":0,"deleted":false,"rev":{"ts":5,"c":1,"dev":"d"}}'
        rec_f, parse_f, _, salvaged_f, _, snap_f = self.recover(local, future_trunc)
        self.assertEqual(rec_f, "fallback_to_local")
        self.assertEqual(parse_f, "unsupported_version")
        self.assertEqual(salvaged_f, 0)
        self.assertEqual(snap_f, local)

        # 3. Truncated valid v1 payload salvages complete entries before cutoff
        #    and merges them non-destructively onto local.
        remote_full = make_snapshot(
            origin="dev-b",
            rev=4,
            updated_at=2000,
            bookmarks=[
                bm("rem-1", "https://one.example/", "One", ts=2000, c=1, dev="dev-b"),
                bm("rem-2", "https://two.example/", "Two", ts=2000, c=2, dev="dev-b"),
                bm(
                    "rem-3",
                    "https://three.example/",
                    "Three",
                    ts=2000,
                    c=3,
                    dev="dev-b",
                ),
            ],
        )
        serialized = json.dumps(remote_full, separators=(",", ":"))
        cut_at = serialized.index('"rem-3"') + 12  # truncates mid-third bookmark
        rec_t, parse_t, merge_t, salvaged_t, discarded_t, snap_t = self.recover(
            local, serialized[:cut_at]
        )
        self.assertEqual(rec_t, "recovered_partial")
        self.assertEqual(parse_t, "truncated")
        self.assertEqual(merge_t, "ok")
        self.assertEqual(salvaged_t, 2)
        self.assertGreaterEqual(discarded_t, 1)
        self.assertEqual(
            [b["id"] for b in snap_t["bookmarks"]],
            ["local-1", "rem-1", "rem-2"],
        )

        # 4. Valid JSON containing dangerous/blocked items drops them and keeps valid items.
        mixed_remote = make_snapshot(
            origin="dev-b",
            rev=5,
            updated_at=3000,
            bookmarks=[
                bm("ok-bm", "https://safe.example/", "Safe", ts=3000, c=1, dev="dev-b"),
                bm("evil-js", "javascript:alert(1)", "Evil", ts=3000, c=2, dev="dev-b"),
            ],
            settings=[
                setting(
                    "boring.protection.stop_takeovers",
                    "true",
                    ts=3000,
                    c=3,
                    dev="dev-b",
                ),
                setting("boring.saved_passwords", "secret", ts=3000, c=4, dev="dev-b"),
            ],
        )
        rec_m, parse_m, _, salvaged_m, discarded_m, snap_m = self.recover(
            local, json.dumps(mixed_remote)
        )
        self.assertEqual(rec_m, "recovered_partial")
        self.assertEqual(parse_m, "ok")
        self.assertEqual(salvaged_m, 2)
        self.assertEqual(discarded_m, 2)
        self.assertEqual([b["id"] for b in snap_m["bookmarks"]], ["local-1", "ok-bm"])
        self.assertEqual(
            [s["key"] for s in snap_m["settings"]],
            ["boring.protection.stop_takeovers"],
        )

    # --- Per-device encrypted open-tab sync & privacy tests --------------

    def test_v1_vault_backwards_compatibility_omits_and_parses_device_tabs(
        self,
    ) -> None:
        # Legacy v1 vault omits "device_tabs" completely.
        v1 = make_snapshot(
            origin="dev-legacy",
            rev=2,
            updated_at=1000,
            bookmarks=[
                bm("b1", "https://v1.example/", "V1", ts=1000, c=1, dev="dev-legacy")
            ],
        )
        self.assertNotIn("device_tabs", v1)
        (parse_line,) = self.ask(f"PARSE {to_hex(json.dumps(v1))}")
        p_status, skipped, out_hex = parse_line.split(" ", 2)
        self.assertEqual(p_status, "ok")
        self.assertEqual(int(skipped), 0)
        round_tripped = json.loads(from_hex(out_hex).decode("utf-8"))
        self.assertEqual(round_tripped, v1)
        self.assertNotIn("device_tabs", round_tripped)

        # Merging a legacy v1 snapshot with a snapshot carrying device_tabs
        # upgrades smoothly without losing v1 bookmarks.
        v1_plus_tabs = make_snapshot(
            origin="dev-modern",
            rev=3,
            updated_at=2000,
            device_tabs=[
                device_tab_set(
                    "dev-modern",
                    [
                        open_tab(
                            "https://tabs.example.invalid/doc",
                            "Docs",
                            pinned=True,
                            workspace_id="work",
                            workspace_name="Work",
                        )
                    ],
                    label="Work Laptop",
                    updated_at=2000,
                    c=3,
                )
            ],
        )
        st1, _, m1 = self.merge(v1, v1_plus_tabs)
        st2, _, m2 = self.merge(v1_plus_tabs, v1)
        self.assertEqual((st1, st2), ("ok", "ok"))
        self.assertEqual(m1, m2)
        self.assertEqual([b["id"] for b in m1["bookmarks"]], ["b1"])
        self.assertEqual(len(m1["device_tabs"]), 1)
        self.assertEqual(m1["device_tabs"][0]["device_id"], "dev-modern")
        self.assertTrue(m1["device_tabs"][0]["tabs"][0]["pinned"])
        self.assertEqual(m1["device_tabs"][0]["tabs"][0]["workspace_id"], "work")
        self.assertEqual(m1["device_tabs"][0]["tabs"][0]["workspace_name"], "Work")

    def test_open_tab_sanitization_strips_credentials_and_drops_otr_and_bad_urls(
        self,
    ) -> None:
        # Credential stripping + lowercase scheme/host + preserving query '@'.
        good_cases = [
            (
                "HTTPS://alice:hunter2@Portal.Example.Invalid:8443/app?email=bob@x.invalid#s",
                "https://portal.example.invalid:8443/app?email=bob@x.invalid#s",
            ),
            (
                "http://user:pw@extra@Sub.Example.Invalid/path",
                "http://sub.example.invalid/path",
            ),
            (
                "https://u:p@[2001:DB8::1]:8443/v6",
                "https://[2001:db8::1]:8443/v6",
            ),
        ]
        for raw, expected in good_cases:
            (line,) = self.ask(f"SANITIZE_URL {to_hex(raw)}")
            self.assertTrue(line.startswith("OK "), f"{raw!r} -> {line!r}")
            cleaned = from_hex(line.split(" ", 1)[1]).decode("utf-8")
            self.assertEqual(cleaned, expected)

        bad_urls = [
            "",
            "chrome://settings",
            "chrome-extension://nngceckbapebfimnlniiiahkandclblb/popup.html",
            "about:blank",
            "file:///c:/windows/win.ini",
            "javascript:alert(1)",
            "data:text/html,<h1>x</h1>",
            "ftp://files.example.invalid/pub",
            "view-source:https://example.invalid/",
            "https://user:pass\\@evil.invalid/",
            "https://user:pass@/no-host",
            "https://example.invalid:99999/badport",
            "https://bad host.invalid/",
            "https://example.invalid/a\r\nb",
            "https://example.invalid/" + ("a" * 2100),
        ]
        for bad in bad_urls:
            (line,) = self.ask(f"SANITIZE_URL {to_hex(bad)}")
            self.assertEqual(line, "REJECT", f"expected reject for {bad!r}")

        # OTR/incognito tab strictly rejected; normal tab sanitized.
        (otr_res,) = self.ask(
            f"SANITIZE_TAB {to_hex('https://private.example.invalid/')} "
            f"{to_hex('Private')} 0 {to_hex('w')} {to_hex('Work')} 1"
        )
        self.assertEqual(otr_res, "REJECT")

        (ok_tab,) = self.ask(
            f"SANITIZE_TAB {to_hex('https://user:secret@docs.example.invalid/p')} "
            f"{to_hex('  Line1\r\n\tLine2\x07  ')} 1 "
            f"{to_hex(' work ')} {to_hex('  Work\nSpace  ')} 0"
        )
        parts = ok_tab.split(" ")
        self.assertEqual(parts[0], "OK", ok_tab)
        self.assertEqual(
            from_hex(parts[1]).decode("utf-8"), "https://docs.example.invalid/p"
        )
        self.assertEqual(from_hex(parts[2]).decode("utf-8"), "Line1 Line2")
        self.assertEqual(parts[3], "1")
        self.assertEqual(from_hex(parts[4]).decode("utf-8"), "work")
        self.assertEqual(from_hex(parts[5]).decode("utf-8"), "Work Space")

        # JSON payloads smuggling OTR flags or disallowed URLs drop them cleanly.
        dirty = make_snapshot(
            origin="dev-a",
            rev=1,
            updated_at=2000,
            device_tabs=[
                device_tab_set(
                    "dev-a",
                    [
                        open_tab(
                            "https://u:pw@clean.example.invalid/ok",
                            "Clean\nTitle",
                            pinned=True,
                        ),
                        open_tab(
                            "https://otr1.example.invalid/",
                            "OTR 1",
                            extra={"off_the_record": True},
                        ),
                        open_tab(
                            "https://otr2.example.invalid/",
                            "OTR 2",
                            extra={"incognito": True},
                        ),
                        open_tab(
                            "https://otr3.example.invalid/",
                            "OTR 3",
                            extra={"otr": True},
                        ),
                        open_tab("chrome://settings", "Settings"),
                        open_tab("file:///c:/secret.txt", "Secret File"),
                    ],
                    label="  My\tLaptop\r\n",
                    updated_at=2000,
                    c=1,
                )
            ],
        )
        (parse_line,) = self.ask(f"PARSE {to_hex(json.dumps(dirty))}")
        p_status, skipped, out_hex = parse_line.split(" ", 2)
        self.assertEqual(p_status, "ok")
        self.assertEqual(int(skipped), 5)
        parsed = json.loads(from_hex(out_hex).decode("utf-8"))
        self.assertEqual(len(parsed["device_tabs"]), 1)
        dev = parsed["device_tabs"][0]
        self.assertEqual(dev["device_label"], "My Laptop")
        self.assertEqual(len(dev["tabs"]), 1)
        self.assertEqual(dev["tabs"][0]["url"], "https://clean.example.invalid/ok")
        self.assertEqual(dev["tabs"][0]["title"], "Clean Title")
        self.assertNotIn("u:pw", from_hex(out_hex).decode("utf-8"))
        self.assertNotIn("otr1", from_hex(out_hex).decode("utf-8"))

    def test_device_tabs_lww_per_device_isolation_and_bounds(self) -> None:
        # Device A updates its own tabs while Device B updates its own tabs:
        # neither device EVER overwrites the other's open-tab set.
        snap_a = make_snapshot(
            origin="dev-a",
            rev=5,
            updated_at=5000,
            device_revs={"dev-a": 5, "dev-b": 1},
            device_tabs=[
                device_tab_set(
                    "dev-a",
                    [open_tab("https://a-new.example.invalid/", "A New", pinned=True)],
                    label="Laptop A",
                    updated_at=5000,
                    c=5,
                ),
                device_tab_set(
                    "dev-b",
                    [open_tab("https://b-old.example.invalid/", "B Old")],
                    label="Desktop B",
                    updated_at=1000,
                    c=1,
                ),
            ],
        )
        snap_b = make_snapshot(
            origin="dev-b",
            rev=4,
            updated_at=4500,
            device_revs={"dev-a": 1, "dev-b": 4},
            device_tabs=[
                device_tab_set(
                    "dev-a",
                    [open_tab("https://a-old.example.invalid/", "A Old")],
                    label="Laptop A",
                    updated_at=1000,
                    c=1,
                ),
                device_tab_set(
                    "dev-b",
                    [
                        open_tab("https://b-new-1.example.invalid/", "B New 1"),
                        open_tab("https://b-new-2.example.invalid/", "B New 2"),
                    ],
                    label="Desktop B",
                    updated_at=4500,
                    c=4,
                ),
            ],
        )

        st_ab, stats_ab, m_ab = self.merge(snap_a, snap_b)
        st_ba, _, m_ba = self.merge(snap_b, snap_a)
        self.assertEqual((st_ab, st_ba), ("ok", "ok"))
        self.assertEqual(m_ab, m_ba)
        self.assertEqual(stats_ab["conflicts"], 2)
        by_dev = {d["device_id"]: d for d in m_ab["device_tabs"]}
        self.assertEqual(set(by_dev.keys()), {"dev-a", "dev-b"})
        self.assertEqual(
            [t["url"] for t in by_dev["dev-a"]["tabs"]],
            ["https://a-new.example.invalid/"],
        )
        self.assertEqual(
            [t["url"] for t in by_dev["dev-b"]["tabs"]],
            [
                "https://b-new-1.example.invalid/",
                "https://b-new-2.example.invalid/",
            ],
        )

        # Bounded tabs per device (kMaxSyncedTabsPerDevice = 100).
        many_tabs = [
            open_tab(f"https://tab{i:03d}.example.invalid/", f"Tab {i}")
            for i in range(120)
        ]
        oversized_tabs = make_snapshot(
            origin="dev-many",
            rev=1,
            updated_at=1000,
            device_tabs=[device_tab_set("dev-many", many_tabs, updated_at=1000)],
        )
        (p_line,) = self.ask(f"PARSE {to_hex(json.dumps(oversized_tabs))}")
        p_st, skipped, p_hex = p_line.split(" ", 2)
        self.assertEqual(p_st, "ok")
        self.assertEqual(int(skipped), 20)
        parsed_many = json.loads(from_hex(p_hex).decode("utf-8"))
        self.assertEqual(len(parsed_many["device_tabs"][0]["tabs"]), 100)

        # Bounded synced devices (kMaxSyncedDevices = 16), keeping 16 freshest
        # commutatively across merge.
        devs_1 = [
            device_tab_set(
                f"dev-{i:02d}",
                [open_tab(f"https://d{i}.example.invalid/", f"D{i}")],
                updated_at=1000 + i * 100,
                c=1,
            )
            for i in range(10)
        ]
        devs_2 = [
            device_tab_set(
                f"dev-{i:02d}",
                [open_tab(f"https://d{i}.example.invalid/", f"D{i}")],
                updated_at=1000 + i * 100,
                c=1,
            )
            for i in range(10, 20)
        ]
        s1 = make_snapshot(origin="dev-09", rev=1, updated_at=1900, device_tabs=devs_1)
        s2 = make_snapshot(origin="dev-19", rev=1, updated_at=2900, device_tabs=devs_2)
        _, _, capped_12 = self.merge(s1, s2)
        _, _, capped_21 = self.merge(s2, s1)
        self.assertEqual(capped_12, capped_21)
        kept_ids = [d["device_id"] for d in capped_12["device_tabs"]]
        self.assertEqual(len(kept_ids), 16)
        self.assertEqual(kept_ids, [f"dev-{i:02d}" for i in range(4, 20)])

    def test_device_tabs_tombstones_expiry_and_wipe_guard_isolation(self) -> None:
        # 1. Closing 50 open tabs (50 -> 0) and expiring 8 vanished devices MUST
        #    NEVER trigger accidental-wipe guard!
        many_devs = [
            device_tab_set(
                f"vanished-{i:02d}",
                [open_tab(f"https://v{i}.example.invalid/", f"V{i}") for _ in range(5)],
                updated_at=1000 + i,
                c=1,
            )
            for i in range(8)
        ]
        local_tabs = make_snapshot(
            origin="dev-a",
            rev=10,
            updated_at=5000,
            bookmarks=[
                bm(f"b{i}", f"https://bm{i}.example.invalid/", f"BM {i}", ts=1000, c=i)
                for i in range(6)
            ],
            device_tabs=[
                device_tab_set(
                    "dev-a",
                    [
                        open_tab(f"https://a{i}.example.invalid/", f"A{i}")
                        for i in range(50)
                    ],
                    updated_at=5000,
                    c=5,
                ),
                *many_devs,
            ],
        )
        remote_closed = make_snapshot(
            origin="dev-a",
            rev=11,
            updated_at=9000,
            device_tabs=[
                device_tab_set("dev-a", [], updated_at=9000, c=6),
            ],
        )
        st, stats, merged = self.merge_expiry(
            local_tabs, remote_closed, expiry_cutoff=5000
        )
        self.assertEqual(st, "ok")
        self.assertEqual(stats["wipe_triggered"], 0)
        self.assertEqual(stats["expired_pruned"], 8)
        self.assertEqual(stats["merged_bm"], 6)
        self.assertEqual([d["device_id"] for d in merged["device_tabs"]], ["dev-a"])
        self.assertEqual(merged["device_tabs"][0]["tabs"], [])

        # 2. Conversely, having 50 live open tabs MUST NOT mask a bookmark wipe!
        remote_bm_wipe = make_snapshot(
            origin="dev-b",
            rev=20,
            updated_at=9500,
            bookmarks=[
                bm(f"b{i}", deleted=True, ts=9500, c=20 + i, dev="dev-b")
                for i in range(5)
            ],
        )
        st_w, stats_w, _ = self.merge(local_tabs, remote_bm_wipe)
        self.assertEqual(st_w, "blocked_accidental_wipe")
        self.assertEqual(stats_w["wipe_triggered"], 1)

        # 3. Device tombstone prevents resurrection and PruneTombstones cleans it.
        tomb_snap = make_snapshot(
            origin="dev-a",
            rev=12,
            updated_at=10000,
            device_tabs=[
                device_tab_set("dev-a", deleted=True, updated_at=10000, ts=10000, c=7)
            ],
        )
        st_t, stats_t, merged_t = self.merge(merged, tomb_snap)
        self.assertEqual(st_t, "ok")
        self.assertEqual(stats_t["tombstones"], 1)
        self.assertTrue(merged_t["device_tabs"][0]["deleted"])

        (prune_line,) = self.ask(f"PRUNE 12000 {to_hex(json.dumps(merged_t))}")
        removed_s, pruned_hex = prune_line.split(" ", 1)
        self.assertEqual(int(removed_s), 1)
        pruned = json.loads(from_hex(pruned_hex).decode("utf-8"))
        self.assertNotIn("device_tabs", pruned)

        # 4. PruneExpiredDeviceTabs preserves specified local device while
        #    pruning stale remote devices.
        (exp_line,) = self.ask(
            f"PRUNE_EXPIRED_TABS 6000 {to_hex('dev-a')} {to_hex(json.dumps(local_tabs))}"
        )
        exp_removed, exp_hex = exp_line.split(" ", 1)
        self.assertEqual(int(exp_removed), 8)
        exp_snap = json.loads(from_hex(exp_hex).decode("utf-8"))
        self.assertEqual([d["device_id"] for d in exp_snap["device_tabs"]], ["dev-a"])

    def test_device_tabs_truncated_payload_salvage(self) -> None:
        local = make_snapshot(origin="dev-local", rev=1, updated_at=1000)
        remote = make_snapshot(
            origin="dev-r",
            rev=2,
            updated_at=2000,
            device_tabs=[
                device_tab_set(
                    "dev-good",
                    [
                        open_tab("https://salvaged-tab.example.invalid/", "Good Tab"),
                        open_tab(
                            "https://otr-drop.example.invalid/",
                            "OTR",
                            extra={"off_the_record": True},
                        ),
                    ],
                    label="Good Device",
                    updated_at=2000,
                    c=1,
                ),
                device_tab_set(
                    "dev-cut",
                    [open_tab("https://cut.example.invalid/", "Cut")],
                    label="Cut Device",
                    updated_at=2000,
                    c=2,
                ),
            ],
        )
        raw = json.dumps(remote, separators=(",", ":"))
        cut_at = raw.index('"dev-cut"') + 12
        rec_st, parse_st, merge_st, salvaged, discarded, snap = self.recover(
            local, raw[:cut_at]
        )
        self.assertEqual(rec_st, "recovered_partial")
        self.assertEqual(parse_st, "truncated")
        self.assertEqual(merge_st, "ok")
        self.assertEqual(salvaged, 1)
        self.assertGreaterEqual(discarded, 2)
        self.assertEqual([d["device_id"] for d in snap["device_tabs"]], ["dev-good"])
        self.assertEqual(
            [t["url"] for t in snap["device_tabs"][0]["tabs"]],
            ["https://salvaged-tab.example.invalid/"],
        )


class FolderSyncSourceContractTest(unittest.TestCase):
    def test_boringssl_and_chromium_headers_wired(self) -> None:
        cc = CRYPTO_CC.read_text(encoding="utf-8")
        for needle in (
            "third_party/boringssl/src/include/openssl/aead.h",
            "third_party/boringssl/src/include/openssl/digest.h",
            "third_party/boringssl/src/include/openssl/evp.h",
            "third_party/boringssl/src/include/openssl/mem.h",
            "third_party/boringssl/src/include/openssl/rand.h",
            "base/files/important_file_writer.h",
            "EVP_aead_aes_256_gcm()",
            "EVP_aead_chacha20_poly1305()",
            "PKCS5_PBKDF2_HMAC(",
            "EVP_PBE_scrypt(",
            "OPENSSL_cleanse(",
            "RAND_bytes(",
            "ImportantFileWriter::WriteFileAtomically(",
        ):
            self.assertIn(needle, cc, needle)

    def test_build_gn_wires_sync_sources_and_crypto_deps(self) -> None:
        gn = (FOLDER_COPY / "BUILD.gn").read_text(encoding="utf-8")
        for needle in (
            '"folder_sync_crypto.cc"',
            '"folder_sync_crypto.h"',
            '"folder_sync_merge.cc"',
            '"folder_sync_merge.h"',
            '"//crypto"',
            '"//third_party/boringssl"',
        ):
            self.assertIn(needle, gn, needle)

    def test_no_em_dashes_in_folder_copy(self) -> None:
        for path in FOLDER_COPY.iterdir():
            if path.is_file():
                self.assertNotIn("\u2014", path.read_text(encoding="utf-8"), str(path))


if __name__ == "__main__":
    unittest.main()
