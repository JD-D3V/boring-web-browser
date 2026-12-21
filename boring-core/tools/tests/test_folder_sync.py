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
) -> dict:
    return {
        "schema_version": 1,
        "origin_device_id": origin,
        "snapshot_revision": rev,
        "updated_at_ms": updated_at,
        "device_revisions": device_revs or {origin: rev},
        "bookmarks": bookmarks or [],
        "settings": settings or [],
        "custom_rules": rules or [],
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
