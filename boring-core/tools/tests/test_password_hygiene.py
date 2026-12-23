#!/usr/bin/env python3
"""Offline tests for Password Hygiene Auditor & Opt-In k-Anonymity Breach Checker.

Compiles and executes the real production C++20 files directly:
  - components/boring/password_hygiene/password_strength.cc
  - components/boring/password_hygiene/hibp_k_anon.cc

Verifies:
  - Zero em dashes, zero forbidden mode wording, zero automatic network calls,
    zero plaintext logging/persistence, clean BUILD.gn (`//third_party/boringssl`),
    strict `security_audit.py --repo . --strict`, and `check_connections.py`
  - Warning-free clang-cl /Zs /WX (-Wall -Wextra -Wexit-time-destructors -Werror)
    both standalone AND against real Chromium 159 headers with BoringSSL
  - Offline password strength auditor: length, character classes, UTF-8 handling,
    Shannon & effective entropy, keyboard walks, sequential patterns, repeated
    substrings, calendar years/dates, embedded username/email/site-host
    (including leetspeak & reversed matches), common breached passwords table,
    5-tier strength ratings, plain-language tips (zero secret echoing), and
    bounded analysis on oversized inputs
  - Cross-site password reuse detector: RFC 2104 domain-separated HMAC-SHA256
    keyed grouping matching Python hashlib/hmac, unlinkable across distinct
    session keys, deduplicated site lists, ephemeral CSPRNG keys, Reset()
    scrubbing, and bounded entry cap
  - Opt-in k-Anonymity SHA-1 Range Breach Checker:
    * Compile-time & runtime `kAllowAutomaticBreachChecks = false`
    * Strict explicit-user-click + confirmed-gesture gate rejecting automatic,
      autofill, sync, and unconfirmed triggers
    * FIPS 180-4 SHA-1 verification against Python `hashlib.sha1`
    * Strict `https://api.pwnedpasswords.com/range/<5HEX>` URL + `Add-Padding: true`
      header + no cookies/referrer, never exposing full hash or plaintext
    * Constant-time 35-hex-char suffix matching, padded `:0` immunity,
      duplicate-line resilience, malformed-line skipping, size/line bounds,
      and RAII `ScopedBreachCheckSession` scrubbing on completion/move/failure

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_password_hygiene.py
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from typing import Any

TESTS = Path(__file__).resolve().parent
CORE = TESTS.parents[1]
REPO = CORE.parent
TOOLS = CORE / "tools"
PH_DIR = CORE / "components" / "boring" / "password_hygiene"
STRENGTH_H = PH_DIR / "password_strength.h"
STRENGTH_CC = PH_DIR / "password_strength.cc"
HIBP_H = PH_DIR / "hibp_k_anon.h"
HIBP_CC = PH_DIR / "hibp_k_anon.cc"
PH_GN = PH_DIR / "BUILD.gn"
PROBE_CC = TESTS / "password_hygiene_probe.cc"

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
# Target with //third_party/boringssl include dir so real OPENSSL_cleanse,
# CRYPTO_memcmp, SHA1, SHA256, and RAND_bytes compile against Chromium 159's
# BoringSSL headers during read-only /Zs /WX check.
LIKE_BORINGSSL_OBJ = "obj/components/boring/translate/translate_core/model_store.obj"

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import check_connections  # noqa: E402


def to_hex(data: str | bytes) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return raw.hex() if raw else "-"


def from_hex(text: str) -> str:
    return "" if text == "-" else bytes.fromhex(text).decode("utf-8")


def find_clang_cl() -> Path | None:
    if CHROMIUM_159_CLANG_CL.is_file():
        return CHROMIUM_159_CLANG_CL
    found = shutil.which("clang-cl")
    return Path(found) if found else None


def find_chromium_159_gen_dir() -> Path | None:
    primary = CHROMIUM_159_OUT / "gen"
    if (primary / "base" / "debug" / "debugging_buildflags.h").is_file():
        return None
    if (
        CHROMIUM_159_FALLBACK_GEN / "base" / "debug" / "debugging_buildflags.h"
    ).is_file():
        return CHROMIUM_159_FALLBACK_GEN
    return None


def strip_c_comments(text: str) -> str:
    return "\n".join(
        ln for ln in text.splitlines() if not ln.lstrip().startswith(("//", "/*", "*"))
    )


class PasswordHygieneContractTest(unittest.TestCase):
    def test_zero_em_dashes_no_forbidden_words_and_no_network_or_logging(self) -> None:
        all_files = (STRENGTH_H, STRENGTH_CC, HIBP_H, HIBP_CC, PH_GN, PROBE_CC)
        for path in all_files:
            self.assertTrue(path.is_file(), f"Missing file: {path}")
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, path.name)
            self.assertNotIn("&mdash;", text.lower(), path.name)
            self.assertNotIn("&#8212;", text, path.name)
            self.assertNotIn("&#x2014;", text.lower(), path.name)
        self.assertNotIn("\u2014", Path(__file__).read_text(encoding="utf-8"))

        # Never use the retired mode name anywhere under components/boring/.
        for path in (STRENGTH_H, STRENGTH_CC, HIBP_H, HIBP_CC, PH_GN):
            self.assertNotRegex(
                path.read_text(encoding="utf-8"), r"(?i)senior", path.name
            )

        # Production files must contain zero network clients, logging, disk IO,
        # or pref persistence.
        for path in (STRENGTH_H, STRENGTH_CC, HIBP_H, HIBP_CC):
            code = strip_c_comments(path.read_text(encoding="utf-8"))
            for forbidden in (
                '#include "net/',
                '#include "services/network/',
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
                "DVLOG(",
                "printf(",
                "fprintf(",
                "std::cout",
                "std::cerr",
                "OutputDebugString",
                "std::ofstream",
                "fopen(",
                "CreateFile",
                "PrefService",
                "boring.password",
            ):
                self.assertNotIn(forbidden, code, f"{forbidden!r} in {path.name}")

        # Offline password_strength.{h,cc} and hibp_k_anon.cc must have zero
        # hardcoded https:// URLs; only hibp_k_anon.h declares the single
        # opt-in HIBP range endpoint base.
        https_re = re.compile(r"https://([A-Za-z0-9.-]+)")
        for path in (STRENGTH_H, STRENGTH_CC, HIBP_CC):
            code = strip_c_comments(path.read_text(encoding="utf-8"))
            self.assertEqual(
                https_re.findall(code),
                [],
                f"Unexpected https:// URL in {path.name}",
            )

        hibp_h_code = strip_c_comments(HIBP_H.read_text(encoding="utf-8"))
        self.assertEqual(https_re.findall(hibp_h_code), ["api.pwnedpasswords.com"])
        self.assertIn("kAllowAutomaticBreachChecks = false;", hibp_h_code)
        for path in (STRENGTH_H, STRENGTH_CC, HIBP_H, HIBP_CC):
            code = strip_c_comments(path.read_text(encoding="utf-8"))
            self.assertIsNone(
                re.search(r"\bkAllowAutomaticBreachChecks\s*=\s*true\b", code),
                path.name,
            )

    def test_cleanse_crypto_and_build_gn_wiring(self) -> None:
        strength_code = strip_c_comments(STRENGTH_CC.read_text(encoding="utf-8"))
        self.assertIn("OPENSSL_cleanse(", strength_code)
        self.assertIn("SecureZeroMemory(", strength_code)
        self.assertIn("std::atomic_signal_fence(", strength_code)
        self.assertIn("CRYPTO_memcmp(", strength_code)
        self.assertIn("third_party/boringssl/src/include/openssl/mem.h", strength_code)
        self.assertIn("third_party/boringssl/src/include/openssl/sha2.h", strength_code)
        self.assertIn("third_party/boringssl/src/include/openssl/rand.h", strength_code)

        hibp_code = strip_c_comments(HIBP_CC.read_text(encoding="utf-8"))
        self.assertIn("third_party/boringssl/src/include/openssl/mem.h", hibp_code)
        self.assertIn("third_party/boringssl/src/include/openssl/sha.h", hibp_code)
        self.assertIn("CleanseMemory(", hibp_code)
        self.assertIn("ConstantTimeEquals(", hibp_code)

        gn = PH_GN.read_text(encoding="utf-8")
        self.assertIn('source_set("password_hygiene")', gn)
        pure_target = gn.split('source_set("password_hygiene")', 1)[1].split(
            "\n}\n", 1
        )[0]
        for expected in (
            '"hibp_k_anon.cc"',
            '"hibp_k_anon.h"',
            '"password_strength.cc"',
            '"password_strength.h"',
            '"//third_party/boringssl"',
        ):
            self.assertIn(expected, pure_target)
        for forbidden_dep in ("//content/", "//chrome/", "//net", "//base"):
            self.assertNotIn(forbidden_dep, pure_target)
        for forbidden_all in ("//content/", "//chrome/"):
            self.assertNotIn(forbidden_all, gn)

        if CHROMIUM_159_SRC.is_dir():
            for dep in re.findall(r'"(//[^"]+)"', gn):
                rel = dep[2:].split(":", 1)[0]
                self.assertTrue(
                    (CHROMIUM_159_SRC / rel / "BUILD.gn").is_file(),
                    f"GN dep target missing in Chromium 159: {dep}",
                )

    def test_security_audit_and_connections_stay_strictly_green(self) -> None:
        self.assertEqual(check_connections.check(CORE), [])

        audit_script = TOOLS / "security_audit.py"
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
        for src in (STRENGTH_CC, HIBP_CC, PROBE_CC):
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
                    f"clang-cl /Zs /WX failed on {src.name}:\n"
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

        base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, LIKE_BORINGSSL_OBJ)
        for src in (STRENGTH_CC, HIBP_CC):
            with self.subTest(source=src.name):
                cmd = check_compile.retarget(base_cmd, src.resolve(), None)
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
                # Include workspace boring-core read-only without mutating
                # E:\ung*, and require real BoringSSL headers.
                cmd.extend(
                    [
                        f"-I{CORE.as_posix()}",
                        "/DBORING_PASSWORD_HYGIENE_REQUIRE_BORINGSSL",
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
                    timeout=120,
                )
                self.assertEqual(
                    done.returncode,
                    0,
                    f"Chromium 159 clang-cl /Zs /WX failed on {src.name}:\n"
                    f"STDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
                )


class PasswordHygieneProbeBase(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.exe = _probe_cache.build_probe(
            "password_hygiene_probe",
            [PROBE_CC, STRENGTH_CC, HIBP_CC],
            include_dirs=[CORE],
        )

    def run_session(self, *commands: str) -> list[str]:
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

    def audit_pw(
        self,
        password: str,
        *,
        username: str = "",
        email: str = "",
        site_host: str = "",
        extra: str = "",
    ) -> dict[str, Any]:
        (line,) = self.run_session(
            f"AUDIT {to_hex(password)} {to_hex(username)} {to_hex(email)} "
            f"{to_hex(site_host)} {to_hex(extra)}"
        )
        res: dict[str, Any] = json.loads(from_hex(line))
        self.assertNotIn("\u2014", res["summary"])
        for tip in res["tips"]:
            self.assertNotIn("\u2014", tip)
        # Never echo any plaintext password (>= 4 chars) in summary or tips.
        if len(password) >= 4:
            combined = res["summary"] + " " + " ".join(res["tips"])
            self.assertNotIn(password, combined)
        return res


class PasswordStrengthProbeTest(PasswordHygieneProbeBase):
    def test_empty_and_common_breached_passwords(self) -> None:
        empty = self.audit_pw("")
        self.assertEqual(empty["strength"], "very_weak")
        self.assertIn("empty", empty["findings"])
        self.assertEqual(empty["shannon_bits"], 0.0)
        self.assertEqual(empty["effective_bits"], 0.0)
        self.assertTrue(empty["tips"])

        common_cases = [
            "password",
            "PASSWORD",
            "123456",
            "qwerty",
            "letmein",
            "admin123",
            "iloveyou",
            "hunter2",
            "P@ssw0rd!",
            "Password2024!",
            "1etmein",
            "!admin123",
            "Summer2024!",
        ]
        cmds = [f"AUDIT {to_hex(pw)} - - - -" for pw in common_cases]
        cmds.extend(
            [
                f"IS_COMMON {to_hex('password')}",
                f"IS_COMMON {to_hex('PASSWORD')}",
                f"IS_COMMON {to_hex('X9#kP2$mQ7!vL4@w')}",
            ]
        )
        lines = self.run_session(*cmds)
        for idx, pw in enumerate(common_cases):
            res = json.loads(from_hex(lines[idx]))
            self.assertEqual(res["strength"], "very_weak", f"{pw!r}: {res}")
            self.assertTrue(res["matched_common"], f"{pw!r}: {res}")
            self.assertIn("common_breached_password", res["findings"], pw)
            self.assertLessEqual(res["effective_bits"], 20.0, pw)
            combined = res["summary"] + " " + " ".join(res["tips"])
            self.assertNotIn("\u2014", combined)
            if pw.lower() != "password":
                self.assertNotIn(pw, combined)

        self.assertEqual(lines[len(common_cases) :], ["1", "1", "0"])

    def test_keyboard_walks_sequences_repeats_and_dates(self) -> None:
        walks = [
            "qwerty99",
            "asdf!9k",
            "zxcvbn!Q",
            "123456!Q",
            "ytrewq!9",
            "!@#$%^ab",
            "1qaz2wsx",
            "qazwsx99",
            "1q2w3e4r",
            "lkjhgf9!",
        ]
        for pw in walks:
            res = self.audit_pw(pw)
            self.assertTrue(res["keyboard_walk"], f"Missed walk: {pw!r} -> {res}")
            self.assertIn("keyboard_walk", res["findings"], pw)

        sequences = ["abcdefgh9!", "zyxwvuts9!", "01234567!k", "98765432!k"]
        for pw in sequences:
            res = self.audit_pw(pw)
            self.assertTrue(res["sequential"], f"Missed sequence: {pw!r} -> {res}")
            self.assertIn("sequential_pattern", res["findings"], pw)

        repeats = [
            "aaaaaaaaaaaa",
            "111111111111",
            "abcabcabc",
            "12121212",
            "blue9#blue",
            "lantern-lantern",
        ]
        for pw in repeats:
            res = self.audit_pw(pw)
            self.assertTrue(res["repeated"], f"Missed repeat: {pw!r} -> {res}")
            self.assertIn("repeated_characters_or_substring", res["findings"], pw)

        all_a = self.audit_pw("aaaaaaaaaaaa")
        self.assertEqual(all_a["shannon_bits"], 0.0)
        self.assertEqual(all_a["strength"], "very_weak")
        self.assertLessEqual(all_a["effective_bits"], 6.0)

        # Regression: repeating a weak/common pattern many times must NEVER
        # inflate effective_bits or promote strength to strong/very_strong.
        repeated_weak_cases = [
            ("passwordpasswordpasswordpassword", True),
            ("P@ssw0rdP@ssw0rdP@ssw0rdP@ssw0rd", True),
            ("12341234123412341234123412341234", True),
            ("qwertyqwertyqwertyqwertyqwerty", True),
            ("a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1", False),
            ("abcdabcdabcdabcdabcdabcdabcd", False),
            ("x9!x9!x9!x9!x9!x9!x9!x9!x9!x9!", False),
        ]
        for pw, expect_common in repeated_weak_cases:
            res = self.audit_pw(pw)
            self.assertEqual(
                res["strength"], "very_weak", f"Inflated repeat: {pw!r} -> {res}"
            )
            self.assertLess(
                res["effective_bits"], 28.0, f"Inflated bits: {pw!r} -> {res}"
            )
            self.assertTrue(res["repeated"], f"Missed repeat: {pw!r} -> {res}")
            if expect_common:
                self.assertTrue(
                    res["matched_common"], f"Missed common base: {pw!r} -> {res}"
                )

        # Non-common 8-char unit repeated 4x and chained weak patterns must
        # stay capped at <= weak (never strong/very_strong).
        for capped_pw in (
            "k9mP2vQ8k9mP2vQ8k9mP2vQ8k9mP2vQ8",
            "1234-qwerty-asdf-zxcv-2024-abcd",
        ):
            res = self.audit_pw(capped_pw)
            self.assertIn(
                res["strength"], ("very_weak", "weak"), f"{capped_pw!r} -> {res}"
            )

        dates = [
            "MyDog2024!",
            "vault_1998_ok",
            "2025-12-25_key",
            "12/31/99_box",
            "19950714!k",
            "07141995!k",
            "jan2025_box",
            "march24!box",
        ]
        for pw in dates:
            res = self.audit_pw(pw)
            self.assertTrue(res["calendar_date"], f"Missed date: {pw!r} -> {res}")
            self.assertIn("calendar_date_or_year", res["findings"], pw)

    def test_embedded_username_email_and_site_host_context(self) -> None:
        # Username (exact, leetspeak, reversed)
        for pw in ("alice_9xK!2m", "@l1ce_9xK!2m", "ecila_9xK!2m"):
            res = self.audit_pw(pw, username="alice")
            self.assertTrue(res["personal_info"], f"{pw!r}: {res}")
            self.assertIn("contains_username_or_email", res["findings"], pw)
            self.assertNotIn("alice", res["summary"].lower())

        # Email local part and custom domain label
        for pw in ("smith_9xK!2m", "acmecorp_9xK!2m"):
            res = self.audit_pw(pw, email="j.smith@acmecorp.invalid")
            self.assertTrue(res["personal_info"], f"{pw!r}: {res}")
            self.assertIn("contains_username_or_email", res["findings"], pw)

        # Site host (including full URL input and leetspeak)
        for pw in ("MyBank_9xK!2m", "myb@nk_9xK!2m"):
            res = self.audit_pw(pw, site_host="https://www.mybank.co.uk/login")
            self.assertTrue(res["personal_info"], f"{pw!r}: {res}")
            self.assertIn("contains_site_host", res["findings"], pw)
            self.assertNotEqual(res["strength"], "very_strong")

        # Heavy personal + site + year combo must drop to very_weak
        combo = self.audit_pw(
            "alice_mybank2026",
            username="alice",
            site_host="mybank.invalid",
        )
        self.assertEqual(combo["strength"], "very_weak")
        self.assertIn("contains_username_or_email", combo["findings"])
        self.assertIn("contains_site_host", combo["findings"])
        self.assertIn("calendar_date_or_year", combo["findings"])

        # Unrelated strong password must NOT false-positive on generic host labels
        clean = self.audit_pw(
            "X9#kP2$mQ7!vL4@w",
            username="alice",
            email="alice@bank.invalid",
            site_host="https://www.bank.com/login",
        )
        self.assertFalse(clean["personal_info"])
        self.assertEqual(clean["strength"], "very_strong")

    def test_strength_tiers_passphrases_unicode_and_oversized_bounds(self) -> None:
        # Very weak
        self.assertEqual(self.audit_pw("aB1!")["strength"], "very_weak")
        # Weak (6-char mixed or 10-char single class or short+year)
        self.assertEqual(self.audit_pw("s7#K2m")["strength"], "weak")
        self.assertEqual(self.audit_pw("simpleword")["strength"], "weak")
        self.assertEqual(self.audit_pw("MyDog2024!")["strength"], "weak")
        # Fair (9-char high-diversity mixed)
        fair = self.audit_pw("k8M!p2Q#r")
        self.assertEqual(fair["strength"], "fair")
        # Strong (12-char mixed alnum)
        strong = self.audit_pw("k9mP2vQ8xR4n")
        self.assertEqual(strong["strength"], "strong")
        self.assertGreaterEqual(strong["effective_bits"], 62.0)
        # Very strong random 16-char password
        vstrong = self.audit_pw("X9#kP2$mQ7!vL4@w")
        self.assertEqual(vstrong["strength"], "very_strong")
        self.assertGreaterEqual(vstrong["effective_bits"], 90.0)
        self.assertEqual(vstrong["class_count"], 4)
        self.assertEqual(vstrong["tips"], [])
        # Very strong multi-word passphrase with zero false-positive flags
        phrase = self.audit_pw("timber-copper-lantern-velvet")
        self.assertEqual(phrase["strength"], "very_strong")
        self.assertFalse(phrase["matched_common"])
        self.assertFalse(phrase["keyboard_walk"])
        self.assertFalse(phrase["sequential"])
        self.assertFalse(phrase["repeated"])
        self.assertFalse(phrase["calendar_date"])

        # UTF-8 multi-byte password counted by code points, not raw bytes
        uni = self.audit_pw("K9#\u00e9\u6771\u4eac\U0001f512mQ7!vL4")
        self.assertGreaterEqual(uni["non_ascii"], 4)
        self.assertGreater(uni["byte_length"], uni["length"])
        self.assertIn(uni["strength"], ("strong", "very_strong"))

        # Oversized password (>1024 bytes) stays bounded and sets input_truncated
        (huge_line,) = self.run_session("AUDIT_OVERSIZED 4096")
        huge = json.loads(from_hex(huge_line))
        self.assertTrue(huge["input_truncated"])
        self.assertEqual(huge["byte_length"], 4096)
        self.assertEqual(huge["length"], 1024)


class PasswordReuseProbeTest(PasswordHygieneProbeBase):
    def test_keyed_hmac_tag_matches_python_hmac_and_unlinkable_across_keys(
        self,
    ) -> None:
        key_a = bytes.fromhex(
            "00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f"
        )
        key_b = bytes.fromhex(
            "ffeeddccbbaa99887766554433221100f0e1d2c3b4a5968778695a4b3c2d1e0f"
        )
        samples = [b"", b"abc", b"X9#kP2$mQ7!vL4@w", b"a" * 128]
        cmds = [
            *(f"KEYED_TAG {key_a.hex()} {to_hex(s)}" for s in samples),
            f"KEYED_TAG {key_b.hex()} {to_hex(b'X9#kP2$mQ7!vL4@w')}",
            "EPHEMERAL_KEYS",
        ]
        lines = self.run_session(*cmds)
        domain = b"boring-hygiene-reuse-v1:"
        for i, s in enumerate(samples):
            expected = hmac.new(key_a, domain + s, hashlib.sha256).hexdigest()
            self.assertEqual(lines[i], expected)
        expected_b = hmac.new(
            key_b, domain + b"X9#kP2$mQ7!vL4@w", hashlib.sha256
        ).hexdigest()
        self.assertEqual(lines[len(samples)], expected_b)
        self.assertNotEqual(lines[2], lines[len(samples)])
        self.assertEqual(lines[-1], "1 1 1")

    def test_cross_site_reuse_grouping_dedup_reset_and_cap(self) -> None:
        key_a = "11" * 32
        key_b = "22" * 32
        secret_shared_1 = "SharedPass!99Alpha"
        secret_shared_2 = "SecondReuse#77Beta"
        secret_unique = "UniqueOnly$44Gamma"

        entries = [
            ("shop.invalid", secret_shared_1),
            ("mail.invalid", secret_shared_1),
            ("bank.invalid", secret_shared_1),
            # Duplicate same site + same password -> deduplicated within group
            ("mail.invalid", secret_shared_1),
            ("forum.invalid", secret_shared_2),
            ("cloud.invalid", secret_shared_2),
            ("vault.invalid", secret_unique),
            # Same site twice with unique password -> NOT cross-site reuse
            ("vault.invalid", secret_unique),
            # Empty site / empty password -> rejected
            ("", "ignored"),
            ("empty-pw.invalid", ""),
        ]
        pair_args = " ".join(f"{to_hex(s)} {to_hex(p)}" for s, p in entries)
        lines = self.run_session(
            f"REUSE_SESSION {key_a} {len(entries)} {pair_args}",
            f"REUSE_SESSION {key_b} {len(entries)} {pair_args}",
            f"REUSE_SESSION {key_a} 2 {to_hex('a.invalid')} {to_hex('UniqA!123456')} "
            f"{to_hex('b.invalid')} {to_hex('UniqB!654321')}",
            "REUSE_CAP_TEST",
        )

        rep_a = json.loads(from_hex(lines[0]))
        rep_b = json.loads(from_hex(lines[1]))
        rep_clean = json.loads(from_hex(lines[2]))

        self.assertEqual(rep_a["added"], 8)
        self.assertFalse(rep_a["after_reset_add"])
        self.assertEqual(rep_a["total_entries"], 8)
        self.assertEqual(rep_a["unique_passwords"], 3)
        self.assertEqual(rep_a["reused_group_count"], 2)
        self.assertEqual(rep_a["affected_site_count"], 5)
        self.assertNotIn("\u2014", rep_a["summary"])

        # Exact sorted site lists and zero plaintext leakage anywhere in JSON
        raw_json_a = from_hex(lines[0])
        for secret in (secret_shared_1, secret_shared_2, secret_unique):
            self.assertNotIn(secret, raw_json_a)

        self.assertEqual(
            [g["sites"] for g in rep_a["groups"]],
            [
                ["bank.invalid", "mail.invalid", "shop.invalid"],
                ["cloud.invalid", "forum.invalid"],
            ],
        )
        # Distinct session keys produce distinct group IDs for identical sites
        self.assertEqual(
            [g["sites"] for g in rep_a["groups"]],
            [g["sites"] for g in rep_b["groups"]],
        )
        self.assertNotEqual(
            [g["group_id"] for g in rep_a["groups"]],
            [g["group_id"] for g in rep_b["groups"]],
        )

        # No reuse case
        self.assertEqual(rep_clean["reused_group_count"], 0)
        self.assertEqual(rep_clean["affected_site_count"], 0)
        self.assertEqual(rep_clean["groups"], [])
        self.assertIn("No reused passwords", rep_clean["summary"])

        # Bounded cap enforced
        self.assertEqual(lines[3], "4096 4096")


class HibpKAnonProbeTest(PasswordHygieneProbeBase):
    def test_sha1_matches_hashlib_across_boundaries(self) -> None:
        samples = [
            b"",
            b"abc",
            b"password",
            b"a" * 55,
            b"a" * 56,
            b"a" * 63,
            b"a" * 64,
            b"a" * 65,
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "P@ssw0rd-\u6771\u4eac-\U0001f512".encode(),
        ]
        lines = self.run_session(*(f"SHA1 {to_hex(s)}" for s in samples))
        for idx, sample in enumerate(samples):
            expected = hashlib.sha1(sample).hexdigest().upper()
            self.assertEqual(lines[idx], expected, f"SHA-1 mismatch len={len(sample)}")

    def test_opt_in_gate_url_pinning_and_zero_leakage(self) -> None:
        pw = "password"
        full_sha1 = hashlib.sha1(pw.encode("utf-8")).hexdigest().upper()
        prefix = full_sha1[:5]
        suffix = full_sha1[5:]
        self.assertEqual(prefix, "5BAA6")
        self.assertEqual(suffix, "1E4C9B93F3F0682250B6CF8331B7EE68FD8")

        # Also test with a distinct secret to prove plaintext never appears in
        # request URL, headers, or detail.
        distinct_pw = "MySecretVaultPass!42"
        distinct_sha1 = hashlib.sha1(distinct_pw.encode("utf-8")).hexdigest().upper()
        distinct_prefix = distinct_sha1[:5]
        distinct_suffix = distinct_sha1[5:]

        # Compile-time constants + consent gates + URL validation
        cmds = [
            "CONSTANTS",
            f"BUILD_RANGE none 0 0 {to_hex(pw)}",
            f"BUILD_RANGE auto 1 0 {to_hex(pw)}",
            f"BUILD_RANGE autofill 1 0 {to_hex(pw)}",
            f"BUILD_RANGE sync 1 0 {to_hex(pw)}",
            f"BUILD_RANGE click 0 0 {to_hex(pw)}",
            f"BUILD_RANGE click 1 1 {to_hex(pw)}",
            f"BUILD_RANGE click 1 0 {to_hex('')}",
            "BUILD_RANGE_LEN 5000",
            f"BUILD_RANGE click 1 0 {to_hex(pw)}",
            f"BUILD_RANGE click 1 0 {to_hex(distinct_pw)}",
            # Strict HIBP range URL validator
            f"VALID_HIBP_URL {to_hex(f'https://api.pwnedpasswords.com/range/{prefix}')}",
            f"VALID_HIBP_URL {to_hex(f'https://api.pwnedpasswords.com/range/{prefix.lower()}')}",
            f"VALID_HIBP_URL {to_hex(f'https://api.pwnedpasswords.com/range/{full_sha1}')}",
            f"VALID_HIBP_URL {to_hex('https://api.pwnedpasswords.com/range/5BAA')}",
            f"VALID_HIBP_URL {to_hex('https://api.pwnedpasswords.com/range/5BAA60')}",
            f"VALID_HIBP_URL {to_hex('http://api.pwnedpasswords.com/range/5BAA6')}",
            f"VALID_HIBP_URL {to_hex('https://evil.invalid/range/5BAA6')}",
            f"VALID_HIBP_URL {to_hex('https://api.pwnedpasswords.com/range/5BAA6?x=1')}",
            f"VALID_HIBP_URL {to_hex('https://api.pwnedpasswords.com:443/range/5BAA6')}",
        ]
        lines = self.run_session(*cmds)

        # kAllowAutomaticBreachChecks == 0 (false)
        self.assertEqual(lines[0], "0 5 35 524288 4096")

        expected_errors = [
            "explicit_user_click_required",
            "automatic_checks_forbidden",
            "automatic_checks_forbidden",
            "automatic_checks_forbidden",
            "explicit_user_click_required",
            "automatic_checks_forbidden",
            "empty_password",
            "password_too_long",
        ]
        for idx, exp_err in enumerate(expected_errors, start=1):
            res = json.loads(from_hex(lines[idx]))
            self.assertFalse(res["ok"], res)
            self.assertEqual(res["error"], exp_err, res)
            self.assertEqual(res["url"], "")
            self.assertEqual(res["prefix_hex"], "")
            self.assertNotIn("\u2014", res["detail"])

        good = json.loads(from_hex(lines[9]))
        self.assertTrue(good["ok"])
        self.assertEqual(good["error"], "ok")
        self.assertEqual(good["prefix_hex"], prefix)
        self.assertEqual(good["url"], f"https://api.pwnedpasswords.com/range/{prefix}")
        self.assertEqual(good["headers"], [{"name": "Add-Padding", "value": "true"}])
        self.assertFalse(good["send_cookies"])
        self.assertFalse(good["send_referrer"])
        # Privacy: NEVER expose ANY of the 35-char suffix or full SHA-1!
        serialized_good = from_hex(lines[9])
        self.assertNotIn(suffix, serialized_good)
        self.assertNotIn(suffix[:8], serialized_good)
        self.assertNotIn(full_sha1, serialized_good)

        good_distinct = json.loads(from_hex(lines[10]))
        self.assertTrue(good_distinct["ok"])
        self.assertEqual(good_distinct["prefix_hex"], distinct_prefix)
        self.assertEqual(
            good_distinct["url"],
            f"https://api.pwnedpasswords.com/range/{distinct_prefix}",
        )
        serialized_distinct = from_hex(lines[10])
        self.assertNotIn(distinct_pw, serialized_distinct)
        self.assertNotIn(distinct_suffix, serialized_distinct)
        self.assertNotIn(distinct_suffix[:8], serialized_distinct)
        self.assertNotIn(distinct_sha1, serialized_distinct)

        # URL validator verdicts
        self.assertEqual(lines[11:], ["1", "0", "0", "0", "0", "0", "0", "0", "0"])

    def test_padded_range_parsing_constant_time_and_malformed_handling(self) -> None:
        pw = "password"
        full_sha1 = hashlib.sha1(pw.encode("utf-8")).hexdigest().upper()
        suffix = full_sha1[5:]
        other_a = "00000000000000000000000000000000001"
        other_b = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE"

        # 1. Breached response with CRLF, padded :0 entries, and real count
        breached_body = f"{other_a}:0\r\n{suffix}:9545824\r\n{other_b}:12\r\n\r\n"
        # 2. Lowercase hex in response (still matches)
        lower_body = f"{other_a.lower()}:0\n{suffix.lower()}:42\n"
        # 3. Padded :0 entry for the EXACT target suffix MUST NOT report breached!
        padded_target_only = f"{other_a}:7\r\n{suffix}:0\r\n{other_b}:0\r\n"
        # 4. Duplicate target lines: padded :0 + real :42 (in both orders) -> breached=42!
        dup_zero_first = f"{suffix}:0\r\n{suffix}:42\r\n"
        dup_real_first = f"{suffix}:42\r\n{suffix}:0\r\n"
        # 5. Clean non-matching response
        clean_body = f"{other_a}:19\r\n{other_b}:0\r\n"
        # 6. Mixed malformed lines (short suffix, 36-char suffix, non-hex, missing colon,
        #    negative count, leading zero 00/05, uint64 overflow, embedded NUL, bare CR)
        mixed_malformed = (
            "SHORT:12\r\n"
            f"{suffix}A:12\r\n"
            "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ:5\r\n"
            f"{suffix}123\r\n"
            f"{suffix}:-5\r\n"
            f"{suffix}:00\r\n"
            f"{suffix}:05\r\n"
            f"{suffix}:9999999999999999999999999\r\n"
            f"{suffix[:10]}\x00{suffix[11:]}:9\r\n"
            f"{suffix}:12\r34\r\n"
            f"{other_a}:0\r\n"
            f"{other_b}:3\r\n"
        )
        # 7. All-malformed HTML error page -> malformed_response
        html_error = "<html><body>503 Service Unavailable</body></html>\r\n"

        lines = self.run_session(
            f"EVAL_RANGE click 1 0 {to_hex(pw)} {to_hex(breached_body)}",
            f"EVAL_RANGE click 1 0 {to_hex(pw)} {to_hex(lower_body)}",
            f"EVAL_RANGE click 1 0 {to_hex(pw)} {to_hex(padded_target_only)}",
            f"EVAL_RANGE click 1 0 {to_hex(pw)} {to_hex(dup_zero_first)}",
            f"EVAL_RANGE click 1 0 {to_hex(pw)} {to_hex(dup_real_first)}",
            f"EVAL_RANGE click 1 0 {to_hex(pw)} {to_hex(clean_body)}",
            f"EVAL_RANGE click 1 0 {to_hex(pw)} {to_hex(mixed_malformed)}",
            f"EVAL_RANGE click 1 0 {to_hex(pw)} {to_hex(html_error)}",
            f"EVAL_RANGE click 1 0 {to_hex(pw)} -",
            f"EVAL_RANGE auto 1 0 {to_hex(pw)} {to_hex(breached_body)}",
            "EVAL_RANGE_OVERSIZED 600000",
            "EVAL_RANGE_TOO_MANY_LINES 4100",
            f"SESSION_LIFECYCLE {to_hex(pw)} {to_hex(breached_body)}",
            f"CLEANSE_AND_CT_TEST {to_hex('TopSecret#2026!')}",
        )

        r_breached = json.loads(from_hex(lines[0]))
        self.assertTrue(r_breached["ok"])
        self.assertTrue(r_breached["breached"])
        self.assertEqual(r_breached["breach_count"], 9545824)
        self.assertEqual(r_breached["lines_parsed"], 3)
        self.assertEqual(r_breached["padded_ignored"], 1)
        self.assertEqual(r_breached["malformed_skipped"], 0)
        self.assertNotIn("\u2014", r_breached["summary"])
        self.assertNotIn(suffix, r_breached["summary"])
        self.assertNotIn(full_sha1, r_breached["summary"])

        r_lower = json.loads(from_hex(lines[1]))
        self.assertTrue(r_lower["ok"])
        self.assertTrue(r_lower["breached"])
        self.assertEqual(r_lower["breach_count"], 42)

        r_padded = json.loads(from_hex(lines[2]))
        self.assertTrue(r_padded["ok"])
        self.assertFalse(r_padded["breached"])
        self.assertEqual(r_padded["breach_count"], 0)
        self.assertEqual(r_padded["padded_ignored"], 2)

        r_dup1 = json.loads(from_hex(lines[3]))
        self.assertTrue(r_dup1["ok"])
        self.assertTrue(r_dup1["breached"])
        self.assertEqual(r_dup1["breach_count"], 42)

        r_dup2 = json.loads(from_hex(lines[4]))
        self.assertTrue(r_dup2["ok"])
        self.assertTrue(r_dup2["breached"])
        self.assertEqual(r_dup2["breach_count"], 42)

        r_clean = json.loads(from_hex(lines[5]))
        self.assertTrue(r_clean["ok"])
        self.assertFalse(r_clean["breached"])
        self.assertEqual(r_clean["breach_count"], 0)
        self.assertEqual(r_clean["lines_parsed"], 2)
        self.assertEqual(r_clean["padded_ignored"], 1)

        r_mixed = json.loads(from_hex(lines[6]))
        self.assertTrue(r_mixed["ok"])
        self.assertFalse(r_mixed["breached"])
        self.assertEqual(r_mixed["lines_parsed"], 2)
        self.assertEqual(r_mixed["padded_ignored"], 1)
        self.assertEqual(r_mixed["malformed_skipped"], 10)

        r_html = json.loads(from_hex(lines[7]))
        self.assertFalse(r_html["ok"])
        self.assertEqual(r_html["error"], "malformed_response")

        r_empty = json.loads(from_hex(lines[8]))
        self.assertFalse(r_empty["ok"])
        self.assertEqual(r_empty["error"], "response_empty")

        r_auto = json.loads(from_hex(lines[9]))
        self.assertFalse(r_auto["ok"])
        self.assertEqual(r_auto["error"], "automatic_checks_forbidden")

        r_big = json.loads(from_hex(lines[10]))
        self.assertFalse(r_big["ok"])
        self.assertEqual(r_big["error"], "response_too_large")

        r_lines = json.loads(from_hex(lines[11]))
        self.assertFalse(r_lines["ok"])
        self.assertEqual(r_lines["error"], "too_many_lines")

        lifecycle = json.loads(from_hex(lines[12]))
        self.assertEqual(lifecycle["bad_err"], "automatic_checks_forbidden")
        self.assertTrue(lifecycle["cleared_on_fail"])
        self.assertEqual(lifecycle["start_err"], "ok")
        self.assertEqual(lifecycle["url"], "https://api.pwnedpasswords.com/range/5BAA6")
        self.assertTrue(lifecycle["active_after_start"])
        self.assertTrue(lifecycle["src_inactive_after_move"])
        self.assertTrue(lifecycle["dst_active_after_move"])
        self.assertTrue(lifecycle["inactive_after_complete"])
        self.assertTrue(lifecycle["first"]["ok"])
        self.assertTrue(lifecycle["first"]["breached"])
        self.assertEqual(lifecycle["first"]["breach_count"], 9545824)
        self.assertFalse(lifecycle["second"]["ok"])
        self.assertEqual(lifecycle["second"]["error"], "session_inactive")

        # Memory scrubbing & constant-time comparison checks
        self.assertEqual(lines[13], "1 1 1 1 1 1")


if __name__ == "__main__":
    unittest.main()
