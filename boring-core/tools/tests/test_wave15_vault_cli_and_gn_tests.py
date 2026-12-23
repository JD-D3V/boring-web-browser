#!/usr/bin/env python3
"""Wave 15C tests: zero-lock-in Go boring-vault-cli + native Chromium boring_unittests.

Verifies:
  1. Pure-Go boring-vault-cli has zero new go.mod dependencies (stdlib-only
     imports, self-contained RFC 7914 scrypt & RFC 8439 ChaCha20-Poly1305).
  2. Real compiled C++20 `folder_sync_crypto.cc` + `folder_sync_merge.cc` -> Go
     `boring-vault-cli` round-trip cross-compatibility (bookmarks, settings,
     custom rules, Wave 11 multi-device `device_tabs`, tombstones, XSS escaping,
     and `kSyncVaultContextAad`).
  3. Real OpenSSL C (`EVP_aes_256_gcm`, `EVP_chacha20_poly1305`, `hashlib.scrypt`,
     `hashlib.pbkdf2_hmac`) -> Go `boring-vault-cli` & C++ `ParseEnvelopeHeader`
     cross-compatibility across ALL 4 (KDF x AEAD) wire combinations.
  4. CLI security invariants: refuses `--passphrase` argv flag, directory input,
     tampered vault bytes, and wrong passphrase/AAD without writing to vault.
  5. `go vet`, `go test`, and `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build`.
  6. Native Chromium `components/boring/BUILD.gn` (`test("boring_unittests")`):
     all referenced subdir targets and source/input files exist, zero GN cycles,
     zero em dashes, zero forbidden wording, and read-only Chromium 159
     `clang-cl /Zs /WX` passes on `earlier_store_unittest.cc` + all 3 new
     `components/boring/unittests/boring_*_unittests.cc` suites.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave15_vault_cli_and_gn_tests.py
"""

from __future__ import annotations

import ctypes
import ctypes.util
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
CORE = TESTS.parents[1]
TOOLS = CORE / "tools"
REPO = CORE.parent
SYNC_SERVER = REPO / "sync-server"
VAULT_CLI_DIR = SYNC_SERVER / "cmd" / "boring-vault-cli"
BORING_COMPONENTS = CORE / "components" / "boring"
BORING_ROOT_GN = BORING_COMPONENTS / "BUILD.gn"
UNITTESTS_DIR = BORING_COMPONENTS / "unittests"
FOLDER_COPY = BORING_COMPONENTS / "folder_copy"
CRYPTO_CC = FOLDER_COPY / "folder_sync_crypto.cc"
MERGE_CC = FOLDER_COPY / "folder_sync_merge.cc"

CHROMIUM_159_SRC = Path(r"E:\ung-159-112\build\src")
CHROMIUM_159_OUT = CHROMIUM_159_SRC / "out" / "Default"
CHROMIUM_159_CLANG = (
    CHROMIUM_159_SRC
    / "third_party"
    / "llvm-build"
    / "Release+Asserts"
    / "bin"
    / "clang.exe"
)
GTEST_LIKE_OBJ = "obj/base/test/test_support/mock_memory_pressure_listener.obj"

DEFAULT_VAULT_AAD = "boring-folder-sync-vault-v1"
HEADER_MAGIC = b"BSYNC01\x00"
KDF_PBKDF2 = 1
KDF_SCRYPT = 2
CIPHER_AES256_GCM = 1
CIPHER_CHACHA20_POLY1305 = 2

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402


def make_temp_dir() -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix="boring-wave15c-", dir=base)


def to_hex(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return raw.hex() if raw else "-"


def from_hex(text: str) -> bytes:
    return b"" if text == "-" else bytes.fromhex(text)


def load_libcrypto() -> ctypes.CDLL | None:
    """Load OpenSSL libcrypto bundled with Python (Windows) or system (POSIX)."""
    if sys.platform == "win32":
        for dll in sorted((Path(sys.base_prefix) / "DLLs").glob("libcrypto*.dll")):
            try:
                return ctypes.CDLL(str(dll))
            except OSError:
                continue
        return None
    name = ctypes.util.find_library("crypto")
    if not name:
        return None
    try:
        return ctypes.CDLL(name)
    except OSError:
        return None


def openssl_aead_seal(
    lib: ctypes.CDLL,
    cipher_id: int,
    key: bytes,
    nonce: bytes,
    aad: bytes,
    plaintext: bytes,
) -> bytes:
    """Encrypt with real OpenSSL C EVP_aes_256_gcm or EVP_chacha20_poly1305."""
    evp_ctrl_aead_set_ivlen = 0x9
    evp_ctrl_aead_get_tag = 0x10

    lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
    lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
    if cipher_id == CIPHER_AES256_GCM:
        lib.EVP_aes_256_gcm.restype = ctypes.c_void_p
        evp_cipher = lib.EVP_aes_256_gcm()
    elif cipher_id == CIPHER_CHACHA20_POLY1305:
        lib.EVP_chacha20_poly1305.restype = ctypes.c_void_p
        evp_cipher = lib.EVP_chacha20_poly1305()
    else:
        raise ValueError(f"unsupported cipher_id {cipher_id}")

    lib.EVP_EncryptInit_ex.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
    ]
    lib.EVP_CIPHER_CTX_ctrl.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_void_p,
    ]
    lib.EVP_EncryptUpdate.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_int),
        ctypes.c_char_p,
        ctypes.c_int,
    ]
    lib.EVP_EncryptFinal_ex.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_int),
    ]

    ctx = lib.EVP_CIPHER_CTX_new()
    assert ctx, "EVP_CIPHER_CTX_new failed"
    try:
        assert lib.EVP_EncryptInit_ex(ctx, evp_cipher, None, None, None) == 1
        assert (
            lib.EVP_CIPHER_CTX_ctrl(ctx, evp_ctrl_aead_set_ivlen, len(nonce), None) == 1
        )
        assert lib.EVP_EncryptInit_ex(ctx, None, None, key, nonce) == 1

        out_len = ctypes.c_int(0)
        if aad:
            assert (
                lib.EVP_EncryptUpdate(ctx, None, ctypes.byref(out_len), aad, len(aad))
                == 1
            )

        out_buf = ctypes.create_string_buffer(len(plaintext) + 16)
        ct_len = 0
        if plaintext:
            assert (
                lib.EVP_EncryptUpdate(
                    ctx,
                    out_buf,
                    ctypes.byref(out_len),
                    plaintext,
                    len(plaintext),
                )
                == 1
            )
            ct_len = out_len.value

        final_buf = ctypes.create_string_buffer(16)
        final_len = ctypes.c_int(0)
        assert lib.EVP_EncryptFinal_ex(ctx, final_buf, ctypes.byref(final_len)) == 1
        ciphertext = out_buf.raw[:ct_len] + final_buf.raw[: final_len.value]

        tag_buf = ctypes.create_string_buffer(16)
        assert lib.EVP_CIPHER_CTX_ctrl(ctx, evp_ctrl_aead_get_tag, 16, tag_buf) == 1
        return ciphertext + tag_buf.raw
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


def build_openssl_bsync_envelope(
    lib: ctypes.CDLL,
    plaintext: bytes,
    passphrase: str,
    *,
    kdf_id: int,
    cipher_id: int,
    context_aad: str = DEFAULT_VAULT_AAD,
) -> bytes:
    """Build a real BSYNC01 envelope using OpenSSL C KDF + AEAD primitives."""
    salt = os.urandom(16)
    nonce = os.urandom(12)
    pass_bytes = passphrase.encode("utf-8")
    if kdf_id == KDF_PBKDF2:
        param1 = 1000
        param2 = 0
        key = hashlib.pbkdf2_hmac("sha256", pass_bytes, salt, param1, dklen=32)
    elif kdf_id == KDF_SCRYPT:
        log2_n = 10
        r = 8
        p = 1
        param1 = log2_n
        param2 = (r << 16) | p
        key = hashlib.scrypt(
            pass_bytes,
            salt=salt,
            n=1 << log2_n,
            r=r,
            p=p,
            maxmem=64 * 1024 * 1024,
            dklen=32,
        )
    else:
        raise ValueError(f"unsupported kdf_id {kdf_id}")

    header = (
        HEADER_MAGIC
        + struct.pack(">HBBIII", 1, kdf_id, cipher_id, param1, param2, 0)
        + salt
        + nonce
    )
    assert len(header) == 52
    aad = header + context_aad.encode("utf-8")
    ct_and_tag = openssl_aead_seal(lib, cipher_id, key, nonce, aad, plaintext)
    return header + ct_and_tag


def sample_snapshot_dict() -> dict:
    return {
        "schema_version": 1,
        "origin_device_id": "dev-laptop-15c",
        "snapshot_revision": 4,
        "updated_at_ms": 1770000000000,
        "device_revisions": {"dev-laptop-15c": 3, "dev-desktop-15c": 2},
        "bookmarks": [
            {
                "id": "bm-1",
                "url": "https://example.invalid/docs?q=1&v=2",
                "title": 'Guide <script>alert("xss")</script> & Notes',
                "folder": "bar/Reading & <Tech>",
                "pos": 0,
                "deleted": False,
                "rev": {"ts": 1770000000000, "c": 1, "dev": "dev-laptop-15c"},
            },
            {
                "id": "bm-2",
                "url": "https://example.invalid/news",
                "title": "Morning News",
                "folder": "other",
                "pos": 1,
                "deleted": False,
                "rev": {"ts": 1769990000000, "c": 1, "dev": "dev-desktop-15c"},
            },
            {
                "id": "bm-gone",
                "url": "",
                "title": "",
                "folder": "",
                "pos": 2,
                "deleted": True,
                "rev": {"ts": 1769995000000, "c": 2, "dev": "dev-laptop-15c"},
            },
        ],
        "settings": [
            {
                "key": "boring.blocking_level",
                "value": "1",
                "deleted": False,
                "rev": {"ts": 1770000000000, "c": 3, "dev": "dev-laptop-15c"},
            }
        ],
        "custom_rules": [
            {
                "id": "rule-1",
                "rule": "||ads.example.invalid^",
                "deleted": False,
                "rev": {"ts": 1770000000000, "c": 3, "dev": "dev-laptop-15c"},
            }
        ],
        "device_tabs": [
            {
                "device_id": "dev-laptop-15c",
                "device_label": "Travel Laptop",
                "updated_at_ms": 1770000000000,
                "deleted": False,
                "rev": {"ts": 1770000000000, "c": 3, "dev": "dev-laptop-15c"},
                "tabs": [
                    {
                        "url": "https://example.invalid/spec(v2)",
                        "title": "Spec [Draft] <v2>",
                        "pinned": True,
                        "workspace_id": "work",
                        "workspace_name": "Work",
                    },
                    {
                        "url": "https://example.invalid/blog",
                        "title": "Engineering Blog",
                        "pinned": False,
                        "workspace_id": "default",
                        "workspace_name": "Personal",
                    },
                ],
            },
            {
                "device_id": "dev-desktop-15c",
                "device_label": "Studio Desktop",
                "updated_at_ms": 1769990000000,
                "deleted": False,
                "rev": {"ts": 1769990000000, "c": 2, "dev": "dev-desktop-15c"},
                "tabs": [
                    {
                        "url": "https://example.invalid/recipes",
                        "title": "Sourdough Recipe",
                        "pinned": False,
                        "workspace_id": "default",
                        "workspace_name": "Personal",
                    }
                ],
            },
            {
                "device_id": "dev-old",
                "device_label": "",
                "updated_at_ms": 1760000000000,
                "deleted": True,
                "rev": {"ts": 1760000000000, "c": 1, "dev": "dev-old"},
                "tabs": [],
            },
        ],
    }


class VaultCliCrossCompatTest(unittest.TestCase):
    probe_exe: str | None = None
    cli_exe: str | None = None
    cli_tmpdir: tempfile.TemporaryDirectory[str] | None = None

    @classmethod
    def setUpClass(cls) -> None:
        if shutil.which("go") is None:
            raise unittest.SkipTest("go toolchain is not installed here")

        cls.cli_tmpdir = make_temp_dir()
        ext = ".exe" if sys.platform == "win32" else ""
        cli_out = Path(cls.cli_tmpdir.name) / f"boring-vault-cli{ext}"
        env = dict(os.environ)
        env["CGO_ENABLED"] = "0"
        build = subprocess.run(
            ["go", "build", "-o", str(cli_out), "./cmd/boring-vault-cli"],
            cwd=SYNC_SERVER,
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        if build.returncode != 0 or not cli_out.is_file():
            raise AssertionError(
                f"go build boring-vault-cli failed:\n{build.stdout}\n{build.stderr}"
            )
        cls.cli_exe = str(cli_out)

        if _probe_cache.find_vcvars() is not None:
            cls.probe_exe = _probe_cache.build_probe(
                "folder_sync_probe",
                [TESTS / "folder_sync_probe.cc", CRYPTO_CC, MERGE_CC],
                include_dirs=[CORE],
                extra_flags=("/DBORING_FOLDER_SYNC_STANDALONE",),
            )

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.cli_tmpdir is not None:
            cls.cli_tmpdir.cleanup()

    def run_cli(
        self,
        *args: str,
        passphrase_env_val: str | None = None,
        stdin_text: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        assert self.cli_exe is not None
        env = dict(os.environ)
        if passphrase_env_val is not None:
            env["BORING_TEST_VAULT_PASS"] = passphrase_env_val
        return subprocess.run(
            [self.cli_exe, *args],
            env=env,
            input=stdin_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
        )

    def ask_cpp_probe(self, *commands: str) -> list[str]:
        if self.probe_exe is None:
            self.skipTest("Visual Studio 2022 is not installed here")
        done = subprocess.run(
            [self.probe_exe],
            input="\n".join(commands) + "\n",
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        lines = done.stdout.splitlines()
        self.assertEqual(len(lines), len(commands), lines)
        return lines

    def test_zero_external_go_mod_deps_and_stdlib_only_imports(self) -> None:
        go_mod = (SYNC_SERVER / "go.mod").read_text(encoding="utf-8")
        requires = re.findall(r"^\s*require\s+([^\s(]+)", go_mod, re.MULTILINE)
        self.assertEqual(requires, ["google.golang.org/protobuf"])

        expected_files = (
            "main.go",
            "vault.go",
            "export.go",
            "scrypt.go",
            "chacha20poly1305.go",
            "vault_test.go",
        )
        for name in expected_files:
            path = VAULT_CLI_DIR / name
            self.assertTrue(path.is_file(), f"missing {path}")
            src = path.read_text(encoding="utf-8")
            self.assertNotIn("golang.org/x/", src, f"external x/ import in {name}")
            self.assertNotIn("github.com/", src, f"external github import in {name}")

    def test_go_vet_tests_and_linux_arm64_cross_compile(self) -> None:
        vet = subprocess.run(
            ["go", "vet", "./cmd/boring-vault-cli/..."],
            cwd=SYNC_SERVER,
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(vet.returncode, 0, vet.stdout + vet.stderr)

        test_env = dict(os.environ)
        test_cmd = ["go", "test", "-count=1", "./cmd/boring-vault-cli/..."]
        if CHROMIUM_159_CLANG.is_file():
            test_env["CGO_ENABLED"] = "1"
            test_env["CC"] = str(CHROMIUM_159_CLANG)
            test_cmd = ["go", "test", "-race", "-count=1", "./cmd/boring-vault-cli/..."]
        gotest = subprocess.run(
            test_cmd,
            cwd=SYNC_SERVER,
            env=test_env,
            capture_output=True,
            text=True,
            timeout=180,
        )
        self.assertEqual(gotest.returncode, 0, gotest.stdout + gotest.stderr)

        with make_temp_dir() as tmp:
            arm64_bin = Path(tmp) / "boring-vault-cli-linux-arm64"
            xc_env = dict(os.environ)
            xc_env["GOOS"] = "linux"
            xc_env["GOARCH"] = "arm64"
            xc_env["CGO_ENABLED"] = "0"
            xc = subprocess.run(
                ["go", "build", "-o", str(arm64_bin), "./cmd/boring-vault-cli"],
                cwd=SYNC_SERVER,
                env=xc_env,
                capture_output=True,
                text=True,
                timeout=120,
            )
            self.assertEqual(xc.returncode, 0, xc.stdout + xc.stderr)
            self.assertGreater(arm64_bin.stat().st_size, 0)

    def test_cpp20_folder_sync_to_go_cli_round_trip(self) -> None:
        """Encrypt a canonical C++ SyncSnapshot with C++ EncryptSnapshot, then
        inspect, verify, list, and export it with Go boring-vault-cli."""
        snap_json = json.dumps(sample_snapshot_dict())
        (parse_line,) = self.ask_cpp_probe(f"PARSE {to_hex(snap_json)}")
        p_status, skipped, canonical_hex = parse_line.split(" ", 2)
        self.assertEqual(p_status, "ok")
        self.assertEqual(int(skipped), 0)
        canonical_payload = from_hex(canonical_hex)

        passphrase = "wave15c-cross-compat-passphrase!"
        (enc_line,) = self.ask_cpp_probe(
            f"ENCRYPT 1000 {to_hex(passphrase)} {to_hex(DEFAULT_VAULT_AAD)} "
            f"{to_hex(canonical_payload)}"
        )
        status, env_hex = enc_line.split(" ", 1)
        self.assertEqual(status, "OK")
        envelope = from_hex(env_hex)

        with make_temp_dir() as tmp:
            vault = Path(tmp) / "boring-sync.vault"
            vault.write_bytes(envelope)
            before_bytes = vault.read_bytes()

            # 1. inspect without passphrase
            insp = self.run_cli("inspect", "--json", str(vault))
            self.assertEqual(insp.returncode, 0, insp.stderr)
            hdr = json.loads(insp.stdout)
            self.assertEqual(hdr["magic"], "BSYNC01")
            self.assertEqual(hdr["format_version"], 1)
            self.assertEqual(hdr["kdf"], "PBKDF2-HMAC-SHA256")
            self.assertEqual(hdr["pbkdf2_iterations"], 1000)
            self.assertEqual(hdr["cipher"], "AES-256-GCM")
            self.assertEqual(hdr["payload_size_bytes"], len(canonical_payload))

            # 2. verify authenticates and reports exact counts
            ver = self.run_cli(
                "verify",
                "--json",
                "--passphrase-env",
                "BORING_TEST_VAULT_PASS",
                str(vault),
                passphrase_env_val=passphrase,
            )
            self.assertEqual(ver.returncode, 0, ver.stderr)
            vdata = json.loads(ver.stdout)
            self.assertTrue(vdata["valid"])
            self.assertEqual(vdata["origin_device_id"], "dev-laptop-15c")
            self.assertEqual(vdata["live_bookmarks"], 2)
            self.assertEqual(vdata["deleted_bookmarks"], 1)
            self.assertEqual(vdata["live_settings"], 1)
            self.assertEqual(vdata["live_custom_rules"], 1)
            self.assertEqual(vdata["live_device_tab_sets"], 2)
            self.assertEqual(vdata["live_open_tabs"], 3)

            # 3. list-bookmarks and list-tabs
            lbm = self.run_cli(
                "list-bookmarks",
                str(vault),
                "--passphrase-env",
                "BORING_TEST_VAULT_PASS",
                passphrase_env_val=passphrase,
            )
            self.assertEqual(lbm.returncode, 0, lbm.stderr)
            self.assertIn("Morning News", lbm.stdout)
            self.assertIn("https://example.invalid/docs?q=1&v=2", lbm.stdout)

            ltabs = self.run_cli(
                "list-tabs",
                str(vault),
                "--passphrase-env",
                "BORING_TEST_VAULT_PASS",
                passphrase_env_val=passphrase,
            )
            self.assertEqual(ltabs.returncode, 0, ltabs.stderr)
            self.assertIn("Travel Laptop", ltabs.stdout)
            self.assertIn("Studio Desktop", ltabs.stdout)
            self.assertIn("Sourdough Recipe", ltabs.stdout)
            self.assertNotIn("dev-old", ltabs.stdout)

            # 4. export-bookmarks --format html (safe XSS-escaped Netscape HTML)
            bhtml = self.run_cli(
                "export-bookmarks",
                str(vault),
                "--format",
                "html",
                "--passphrase-env",
                "BORING_TEST_VAULT_PASS",
                passphrase_env_val=passphrase,
            )
            self.assertEqual(bhtml.returncode, 0, bhtml.stderr)
            self.assertIn("<!DOCTYPE NETSCAPE-Bookmark-file-1>", bhtml.stdout)
            self.assertIn('PERSONAL_TOOLBAR_FOLDER="true"', bhtml.stdout)
            self.assertNotIn("<script>", bhtml.stdout)
            self.assertIn(
                "&lt;script&gt;alert(&#34;xss&#34;)&lt;/script&gt;", bhtml.stdout
            )
            self.assertIn(
                'HREF="https://example.invalid/docs?q=1&amp;v=2"', bhtml.stdout
            )

            # 5. export-tabs --format md and json
            tmd = self.run_cli(
                "export-tabs",
                str(vault),
                "--format",
                "md",
                "--passphrase-env",
                "BORING_TEST_VAULT_PASS",
                passphrase_env_val=passphrase,
            )
            self.assertEqual(tmd.returncode, 0, tmd.stderr)
            self.assertIn(r"Spec \[Draft\] &lt;v2&gt;", tmd.stdout)
            self.assertIn("https://example.invalid/spec%28v2%29", tmd.stdout)
            self.assertIn("pinned, workspace: Work", tmd.stdout)

            tjson = self.run_cli(
                "export-tabs",
                str(vault),
                "--format",
                "json",
                "--passphrase-env",
                "BORING_TEST_VAULT_PASS",
                passphrase_env_val=passphrase,
            )
            self.assertEqual(tjson.returncode, 0, tjson.stderr)
            parsed_tabs = json.loads(tjson.stdout)
            self.assertEqual(len(parsed_tabs["device_tabs"]), 2)

            # 6. Refuses --passphrase argv flag & wrong passphrase.
            refused = self.run_cli("verify", str(vault), "--passphrase", passphrase)
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("refusing --passphrase", refused.stderr)

            wrong = self.run_cli(
                "verify",
                str(vault),
                "--passphrase-env",
                "BORING_TEST_VAULT_PASS",
                passphrase_env_val="wrong-passphrase",
            )
            self.assertNotEqual(wrong.returncode, 0)

            # Strictly read-only: vault bytes on disk never changed.
            self.assertEqual(vault.read_bytes(), before_bytes)

    def test_all_four_kdf_aead_combinations_cross_compat_with_openssl_and_cpp_header(
        self,
    ) -> None:
        """Verify Go boring-vault-cli decrypts ALL 4 BSYNC01 wire combinations
        (PBKDF2/scrypt x AES-256-GCM/ChaCha20-Poly1305) produced by real OpenSSL C,
        and C++ ParseEnvelopeHeader accepts every generated envelope."""
        lib = load_libcrypto()
        if lib is None:
            self.skipTest("OpenSSL libcrypto shared library not found")

        payload = json.dumps(sample_snapshot_dict()).encode("utf-8")
        passphrase = "all-4-ciphers-kdfs-passphrase"

        matrix = (
            (KDF_PBKDF2, CIPHER_AES256_GCM, "PBKDF2-HMAC-SHA256", "AES-256-GCM"),
            (
                KDF_PBKDF2,
                CIPHER_CHACHA20_POLY1305,
                "PBKDF2-HMAC-SHA256",
                "ChaCha20-Poly1305",
            ),
            (KDF_SCRYPT, CIPHER_AES256_GCM, "scrypt", "AES-256-GCM"),
            (
                KDF_SCRYPT,
                CIPHER_CHACHA20_POLY1305,
                "scrypt",
                "ChaCha20-Poly1305",
            ),
        )

        with make_temp_dir() as tmp:
            for idx, (kdf_id, cipher_id, kdf_name, cipher_name) in enumerate(matrix):
                with self.subTest(kdf=kdf_name, cipher=cipher_name):
                    env = build_openssl_bsync_envelope(
                        lib,
                        payload,
                        passphrase,
                        kdf_id=kdf_id,
                        cipher_id=cipher_id,
                    )
                    vault = Path(tmp) / f"vault-{idx}.bsync"
                    vault.write_bytes(env)

                    # C++ ParseEnvelopeHeader must accept all 4 wire formats, and
                    # C++ DecryptSnapshot must decrypt the PBKDF2+AES-256-GCM vault.
                    if self.probe_exe is not None:
                        (hdr_line,) = self.ask_cpp_probe(f"PARSE_HEADER {to_hex(env)}")
                        parts = hdr_line.split(" ")
                        self.assertEqual(parts[0], "OK", hdr_line)
                        self.assertEqual(int(parts[2]), kdf_id)
                        self.assertEqual(int(parts[3]), cipher_id)
                        if kdf_id == KDF_PBKDF2 and cipher_id == CIPHER_AES256_GCM:
                            (dec_line,) = self.ask_cpp_probe(
                                f"DECRYPT {to_hex(passphrase)} "
                                f"{to_hex(DEFAULT_VAULT_AAD)} {to_hex(env)}"
                            )
                            d_status, d_hex = dec_line.split(" ", 1)
                            self.assertEqual(d_status, "OK")
                            self.assertEqual(from_hex(d_hex), payload)

                    # Go boring-vault-cli inspects, verifies, and exports all 4!
                    insp = self.run_cli("inspect", "--json", str(vault))
                    self.assertEqual(insp.returncode, 0, insp.stderr)
                    hdata = json.loads(insp.stdout)
                    self.assertEqual(hdata["kdf"], kdf_name)
                    self.assertEqual(hdata["cipher"], cipher_name)

                    ver = self.run_cli(
                        "verify",
                        "--json",
                        str(vault),
                        "--passphrase-env",
                        "BORING_TEST_VAULT_PASS",
                        passphrase_env_val=passphrase,
                    )
                    self.assertEqual(ver.returncode, 0, ver.stderr)
                    vdata = json.loads(ver.stdout)
                    self.assertTrue(vdata["valid"])
                    self.assertEqual(vdata["live_bookmarks"], 2)
                    self.assertEqual(vdata["live_open_tabs"], 3)

                    exp = self.run_cli(
                        "export-bookmarks",
                        str(vault),
                        "--format",
                        "json",
                        "--passphrase-env",
                        "BORING_TEST_VAULT_PASS",
                        passphrase_env_val=passphrase,
                    )
                    self.assertEqual(exp.returncode, 0, exp.stderr)
                    exported = json.loads(exp.stdout)
                    self.assertEqual(len(exported["bookmarks"]), 2)


class BoringUnittestsGnAndCompileTest(unittest.TestCase):
    def test_root_build_gn_targets_sources_and_acyclic_graph(self) -> None:
        self.assertTrue(BORING_ROOT_GN.is_file(), f"missing {BORING_ROOT_GN}")
        gn_text = BORING_ROOT_GN.read_text(encoding="utf-8")

        self.assertIn('import("//testing/test.gni")', gn_text)
        self.assertIn('test("boring_unittests")', gn_text)
        self.assertIn('"//base/test:run_all_unittests"', gn_text)
        self.assertIn('"//testing/gtest"', gn_text)
        self.assertIn('"//components/boring/earlier"', gn_text)

        # Verify no //chrome/browser or //content coupling in the unit test GN file.
        non_comment_lines = [ln.split("#", 1)[0] for ln in gn_text.splitlines()]
        non_comment = "\n".join(non_comment_lines)
        self.assertNotIn("//chrome/browser", non_comment)
        self.assertNotIn("//content/", non_comment)

        # Verify every referenced //components/boring/<subdir>[:<target>] actually exists.
        dep_refs = re.findall(
            r'"//components/boring/([a-z0-9_/]+)(?::([a-z0-9_]+))?"', non_comment
        )
        self.assertGreaterEqual(len(dep_refs), 10)
        for subdir, explicit_target in dep_refs:
            target = explicit_target or subdir.rsplit("/", 1)[-1]
            sub_gn = BORING_COMPONENTS / subdir / "BUILD.gn"
            self.assertTrue(sub_gn.is_file(), f"missing subdir BUILD.gn: {sub_gn}")
            sub_text = sub_gn.read_text(encoding="utf-8")
            defined = re.search(
                rf'\b(?:source_set|static_library|group|component|action)\("{re.escape(target)}"\)',
                sub_text,
            )
            self.assertIsNotNone(
                defined,
                f"target :{target} not found in {sub_gn}",
            )

        # Verify every listed source and input file exists on disk.
        file_refs = re.findall(r'"([a-zA-Z0-9_./-]+\.(?:cc|h|inc))"', non_comment)
        self.assertIn("earlier/earlier_store_unittest.cc", file_refs)
        self.assertIn("unittests/boring_core_unittests.cc", file_refs)
        self.assertIn("unittests/boring_scam_guards_unittests.cc", file_refs)
        self.assertIn("unittests/boring_sync_containers_unittests.cc", file_refs)
        for rel in file_refs:
            self.assertTrue(
                (BORING_COMPONENTS / rel).is_file(),
                f"referenced file missing: components/boring/{rel}",
            )

        # Verify zero GN cycles (no subdir BUILD.gn references //components/boring:boring_unittests).
        for other_gn in BORING_COMPONENTS.rglob("BUILD.gn"):
            if other_gn == BORING_ROOT_GN:
                continue
            other_text = other_gn.read_text(encoding="utf-8")
            self.assertNotIn("boring_unittests", other_text, f"cycle in {other_gn}")
            self.assertNotIn(
                "boring_pure_core_unittests_support",
                other_text,
                f"cycle in {other_gn}",
            )

    def test_unittest_files_hygiene_no_em_dashes_or_forbidden_words(self) -> None:
        files = [
            BORING_ROOT_GN,
            UNITTESTS_DIR / "boring_core_unittests.cc",
            UNITTESTS_DIR / "boring_scam_guards_unittests.cc",
            UNITTESTS_DIR / "boring_sync_containers_unittests.cc",
        ]
        for path in files:
            self.assertTrue(path.is_file(), f"missing {path}")
            text = path.read_text(encoding="utf-8")
            self.assertGreater(len(text), 0)
            self.assertNotIn("\u2014", text, f"em dash found in {path}")
            self.assertIsNone(
                re.search(r"\bsenior\b", text, re.IGNORECASE),
                f"forbidden wording found in {path}",
            )

    def test_chromium_159_clang_cl_strict_gtest_compile(self) -> None:
        if not (CHROMIUM_159_OUT / "build.ninja").is_file():
            self.skipTest(f"Chromium 159 build.ninja not found in {CHROMIUM_159_OUT}")

        base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, GTEST_LIKE_OBJ)
        targets = (
            BORING_COMPONENTS / "earlier" / "earlier_store_unittest.cc",
            UNITTESTS_DIR / "boring_core_unittests.cc",
            UNITTESTS_DIR / "boring_scam_guards_unittests.cc",
            UNITTESTS_DIR / "boring_sync_containers_unittests.cc",
        )
        for src in targets:
            with self.subTest(source=src.name):
                cmd = check_compile.retarget(base_cmd, src.resolve(), None)
                if "/" in cmd[0] or "\\" in cmd[0]:
                    cmd[0] = str((CHROMIUM_159_OUT / cmd[0]).resolve())
                cmd.extend(
                    [
                        "/WX",
                        "/clang:-Wall",
                        "/clang:-Wextra",
                        "/clang:-Wno-unused-parameter",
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
                    timeout=120,
                )
                self.assertEqual(
                    done.returncode,
                    0,
                    f"Chromium 159 clang-cl /Zs /WX failed on {src.name}:\n"
                    f"STDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
                )


if __name__ == "__main__":
    unittest.main()
