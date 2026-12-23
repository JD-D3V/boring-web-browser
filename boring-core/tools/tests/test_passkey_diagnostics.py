#!/usr/bin/env python3
"""Offline tests for Passkey / Windows Hello & Password-Manager Health Diagnostics.

Compiles and executes the real production C++20 file directly:
  - components/boring/password_hygiene/passkey_diagnostics.cc

Verifies:
  - Zero em dashes, zero forbidden mode wording, zero network calls, zero
    secret/vault reads, zero logging, clean BUILD.gn, strict security_audit.py,
    and check_connections.py
  - Safe Windows webauthn.dll dynamic probe via
    LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32) +
    WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable
  - Exact 1-to-1 match of Bitwarden, 1Password, KeePassXC-Browser, and Proton
    Pass extension IDs against protection/apps_data.h (read-only)
  - Warning-free clang-cl /Zs /WX (-Wall -Wextra -Wexit-time-destructors -Werror)
    both standalone AND against Chromium 159 headers
  - Pure C++20 policy engine covering Windows Hello states, WebAuthn disabled,
    all 4 password managers, KeePassXC required native host states (ready,
    missing, invalid manifest/executable/origin, blocked by allowlist),
    optional native hosts (Bitwarden, 1Password), duplicate external manager
    conflicts, built-in + external prompt conflicts, disabled managers, bounds,
    and calm plain-language actionable health checks.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_passkey_diagnostics.py
"""

from __future__ import annotations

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
DIAG_H = PH_DIR / "passkey_diagnostics.h"
DIAG_CC = PH_DIR / "passkey_diagnostics.cc"
PH_GN = PH_DIR / "BUILD.gn"
APPS_DATA_H = CORE / "components" / "boring" / "protection" / "apps_data.h"
PROBE_CC = TESTS / "passkey_diag_probe.cc"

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
LIKE_BORINGSSL_OBJ = "obj/components/boring/translate/translate_core/model_store.obj"

BITWARDEN_ID = "nngceckbapebfimnlniiiahkandclblb"
ONEPASSWORD_ID = "aeblfdkhhhdcdjpifhhbdiojplfjncoa"
KEEPASSXC_ID = "oboonakemofpalcgghocfoadofidjkkk"
PROTONPASS_ID = "ghmbeldphafepmbegfdlkpapadhbakde"

KEEPASSXC_HOST = "org.keepassxc.keepassxc_browser"
BITWARDEN_HOST = "com.8bit.bitwarden"
ONEPASSWORD_HOST = "com.1password.1password"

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


class PasskeyDiagnosticsContractTest(unittest.TestCase):
    def test_zero_em_dashes_forbidden_words_network_or_secret_reads(self) -> None:
        for path in (DIAG_H, DIAG_CC, PH_GN, PROBE_CC):
            self.assertTrue(path.is_file(), f"Missing file: {path}")
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, path.name)
            self.assertNotIn("&mdash;", text.lower(), path.name)
            self.assertNotIn("&#8212;", text, path.name)
            self.assertNotIn("&#x2014;", text.lower(), path.name)
        self.assertNotIn("\u2014", Path(__file__).read_text(encoding="utf-8"))

        for path in (DIAG_H, DIAG_CC, PH_GN):
            self.assertNotRegex(
                path.read_text(encoding="utf-8"), r"(?i)senior", path.name
            )

        for path in (DIAG_H, DIAG_CC):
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
                "std::ifstream",
                "std::ofstream",
                "fopen(",
                "CreateFile",
                "CryptUnprotectData",
                "CredRead",
                "Login Data",
                "PrefService",
                "boring.password",
                "https://",
                "http://",
            ):
                self.assertNotIn(forbidden, code, f"{forbidden!r} in {path.name}")

    def test_safe_system32_webauthn_probe_and_build_gn_wiring(self) -> None:
        cc = strip_c_comments(DIAG_CC.read_text(encoding="utf-8"))
        for required in (
            "LoadLibraryExW(",
            'L"webauthn.dll"',
            "LOAD_LIBRARY_SEARCH_SYSTEM32",
            "WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable",
            "WebAuthNGetApiVersionNumber",
            "FreeLibrary(",
        ):
            self.assertIn(required, cc, required)
        # Never use unsafe bare LoadLibraryW/LoadLibraryA (DLL hijacking risk).
        self.assertNotIn("LoadLibraryW(", cc)
        self.assertNotIn("LoadLibraryA(", cc)

        gn = PH_GN.read_text(encoding="utf-8")
        pure_target = gn.split('source_set("password_hygiene")', 1)[1].split(
            "\n}\n", 1
        )[0]
        for expected in (
            '"passkey_diagnostics.cc"',
            '"passkey_diagnostics.h"',
            '"hibp_k_anon.cc"',
            '"password_strength.cc"',
            '"//third_party/boringssl"',
        ):
            self.assertIn(expected, pure_target, expected)
        for forbidden_dep in ("//content/", "//chrome/", "//net", "//base"):
            self.assertNotIn(forbidden_dep, pure_target, forbidden_dep)
        for forbidden_all in ("//content/", "//chrome/"):
            self.assertNotIn(forbidden_all, gn, forbidden_all)

    def test_extension_ids_match_apps_data_h_read_only(self) -> None:
        apps_text = APPS_DATA_H.read_text(encoding="utf-8")
        apps_pm_ids = set(
            re.findall(
                r'\{"([a-p]{32})",\s*AddonGroup::kPasswordManager\b',
                apps_text,
            )
        )
        self.assertEqual(
            apps_pm_ids,
            {BITWARDEN_ID, ONEPASSWORD_ID, KEEPASSXC_ID, PROTONPASS_ID},
        )
        diag_h = DIAG_H.read_text(encoding="utf-8")
        for ext_id in apps_pm_ids:
            self.assertIn(f'"{ext_id}"', diag_h, ext_id)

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
        for src in (DIAG_CC, PROBE_CC):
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
        cmd = check_compile.retarget(base_cmd, DIAG_CC.resolve(), None)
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
            timeout=120,
        )
        self.assertEqual(
            done.returncode,
            0,
            f"Chromium 159 clang-cl /Zs /WX failed on {DIAG_CC.name}:\n"
            f"STDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
        )


class PasskeyDiagnosticsProbeTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.exe = _probe_cache.build_probe(
            "passkey_diag_probe",
            [PROBE_CC, DIAG_CC],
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

    def assert_clean_report_copy(self, report: dict[str, Any]) -> None:
        texts = [report["summary"]]
        for chk in report["checks"]:
            texts.extend([chk["title"], chk["detail"], chk["action"]])
        for text in texts:
            self.assertNotIn("\u2014", text)
            self.assertNotRegex(text, r"(?i)senior")
        self.assertTrue(report["summary"])

    def eval_health(
        self,
        *,
        platform_state: str = "available",
        dll_loaded: bool = True,
        uvpa_avail: bool = True,
        api_ver: int = 6,
        status_code: int = 0,
        webauthn_enabled: bool = True,
        builtin_save: bool = False,
        builtin_autofill: bool = False,
        extensions: list[tuple[str, str, bool]] | None = None,
        native_hosts: list[tuple[str, bool, bool, bool, list[str]]] | None = None,
    ) -> dict[str, Any]:
        exts = extensions or []
        hosts = native_hosts or []
        parts = [
            "EVAL",
            platform_state,
            str(int(dll_loaded)),
            str(int(uvpa_avail)),
            str(api_ver),
            str(status_code),
            str(int(webauthn_enabled)),
            str(int(builtin_save)),
            str(int(builtin_autofill)),
            str(len(exts)),
        ]
        for eid, ename, enabled in exts:
            parts.extend([to_hex(eid), to_hex(ename), str(int(enabled))])
        parts.append(str(len(hosts)))
        for hname, m_ok, exe_ok, allowed, origins in hosts:
            parts.extend(
                [
                    to_hex(hname),
                    str(int(m_ok)),
                    str(int(exe_ok)),
                    str(int(allowed)),
                    str(len(origins)),
                    *(to_hex(o) for o in origins),
                ]
            )
        (line,) = self.run_session(" ".join(parts))
        rep: dict[str, Any] = json.loads(from_hex(line))
        self.assert_clean_report_copy(rep)
        return rep

    def test_catalog_lookup_and_live_windows_webauthn_probe(self) -> None:
        lines = self.run_session(
            "CATALOG",
            f"FIND {to_hex(BITWARDEN_ID)}",
            f"FIND {to_hex(ONEPASSWORD_ID.upper())}",
            f"FIND {to_hex('  ' + KEEPASSXC_ID + '  ')}",
            f"FIND {to_hex(PROTONPASS_ID)}",
            f"FIND {to_hex('zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz')}",
            "PROBE_LOCAL",
        )
        catalog = json.loads(from_hex(lines[0]))
        self.assertEqual(len(catalog), 4)
        self.assertEqual(
            {c["extension_id"] for c in catalog},
            {BITWARDEN_ID, ONEPASSWORD_ID, KEEPASSXC_ID, PROTONPASS_ID},
        )
        by_id = {c["id"]: c for c in catalog}
        self.assertEqual(by_id["keepassxc"]["native_host_requirement"], "required")
        self.assertEqual(by_id["keepassxc"]["native_host_name"], KEEPASSXC_HOST)
        self.assertEqual(by_id["bitwarden"]["native_host_requirement"], "optional")
        self.assertEqual(by_id["bitwarden"]["native_host_name"], BITWARDEN_HOST)
        self.assertEqual(by_id["1password"]["native_host_requirement"], "optional")
        self.assertEqual(by_id["proton_pass"]["native_host_requirement"], "none")

        self.assertEqual(
            lines[1:6],
            [
                "FOUND bitwarden",
                "FOUND 1password",
                "FOUND keepassxc",
                "FOUND proton_pass",
                "NONE",
            ],
        )

        # Real live Windows System32 webauthn.dll probe completes silently
        # with valid state invariants (never prompts or crashes).
        probe = json.loads(from_hex(lines[6]))
        self.assertIn(
            probe["state"],
            (
                "available",
                "not_configured",
                "dll_unavailable",
                "api_unavailable",
                "probe_failed",
                "unsupported_platform",
            ),
        )
        if probe["state"] == "available":
            self.assertTrue(probe["webauthn_dll_loaded"])
            self.assertTrue(probe["user_verifying_available"])
            self.assertEqual(probe["status_code"], 0)
        elif probe["state"] == "not_configured":
            self.assertTrue(probe["webauthn_dll_loaded"])
            self.assertFalse(probe["user_verifying_available"])

    def test_healthy_single_manager_configurations_and_builtin_only(self) -> None:
        # 1. Bitwarden standalone + Windows Hello ready + built-in off.
        rep_bw = self.eval_health(
            extensions=[(BITWARDEN_ID, "Bitwarden", True)],
        )
        self.assertEqual(rep_bw["overall_status"], "healthy")
        self.assertTrue(rep_bw["passkeys_ready"])
        self.assertTrue(rep_bw["platform_authenticator_ready"])
        self.assertFalse(rep_bw["has_conflicting_managers"])
        self.assertFalse(rep_bw["has_native_host_issue"])
        self.assertEqual(
            [c["code"] for c in rep_bw["checks"]],
            ["windows_hello_ready", "external_manager_ready"],
        )

        # 2. 1Password + Windows Hello ready + built-in off.
        rep_1p = self.eval_health(
            extensions=[(ONEPASSWORD_ID, "1Password", True)],
        )
        self.assertEqual(rep_1p["overall_status"], "healthy")
        self.assertTrue(rep_1p["managers"][0]["ready"])

        # 3. Proton Pass + Windows Hello ready + built-in off.
        rep_pp = self.eval_health(
            extensions=[(PROTONPASS_ID, "Proton Pass", True)],
        )
        self.assertEqual(rep_pp["overall_status"], "healthy")
        self.assertEqual(rep_pp["managers"][0]["native_host_state"], "not_applicable")
        self.assertTrue(rep_pp["managers"][0]["ready"])

        # 4. KeePassXC-Browser + valid, allowed native host + built-in off.
        rep_kp = self.eval_health(
            extensions=[(KEEPASSXC_ID, "KeePassXC-Browser", True)],
            native_hosts=[(KEEPASSXC_HOST, True, True, True, [KEEPASSXC_ID])],
        )
        self.assertEqual(rep_kp["overall_status"], "healthy")
        self.assertFalse(rep_kp["has_native_host_issue"])
        self.assertEqual(rep_kp["managers"][0]["native_host_state"], "ready")
        self.assertTrue(rep_kp["managers"][0]["ready"])
        self.assertIn(
            "local desktop helper is connected", rep_kp["checks"][1]["detail"]
        )

        # 5. Built-in browser password manager only + Windows Hello ready.
        rep_builtin = self.eval_health(builtin_save=True, builtin_autofill=True)
        self.assertEqual(rep_builtin["overall_status"], "healthy")
        self.assertFalse(rep_builtin["has_active_external_manager"])
        self.assertFalse(rep_builtin["has_conflicting_managers"])
        self.assertEqual(
            [c["code"] for c in rep_builtin["checks"]],
            ["windows_hello_ready", "built_in_manager_only"],
        )

    def test_keepassxc_native_messaging_failure_modes(self) -> None:
        # 1. Missing org.keepassxc.keepassxc_browser host -> action_required.
        rep_missing = self.eval_health(
            extensions=[(KEEPASSXC_ID, "KeePassXC-Browser", True)],
            native_hosts=[],
        )
        self.assertEqual(rep_missing["overall_status"], "action_required")
        self.assertTrue(rep_missing["has_native_host_issue"])
        self.assertFalse(rep_missing["managers"][0]["ready"])
        self.assertEqual(rep_missing["managers"][0]["native_host_state"], "missing")
        codes = [c["code"] for c in rep_missing["checks"]]
        self.assertIn("missing_required_native_host", codes)

        # 2. Manifest invalid / executable missing / wrong allowed_origins.
        for label, host_tuple in (
            ("bad_manifest", (KEEPASSXC_HOST, False, True, True, [KEEPASSXC_ID])),
            ("missing_exe", (KEEPASSXC_HOST, True, False, True, [KEEPASSXC_ID])),
            ("wrong_origin", (KEEPASSXC_HOST, True, True, True, [BITWARDEN_ID])),
            ("empty_origins", (KEEPASSXC_HOST, True, True, True, [])),
        ):
            with self.subTest(case=label):
                rep_inv = self.eval_health(
                    extensions=[(KEEPASSXC_ID, "KeePassXC-Browser", True)],
                    native_hosts=[host_tuple],
                )
                self.assertEqual(rep_inv["overall_status"], "action_required")
                self.assertTrue(rep_inv["has_native_host_issue"])
                self.assertEqual(
                    rep_inv["managers"][0]["native_host_state"], "manifest_invalid"
                )
                self.assertIn(
                    "native_host_manifest_invalid",
                    [c["code"] for c in rep_inv["checks"]],
                )

        # 3. Registered + valid manifest, but blocked by browser allowlist.
        rep_blocked = self.eval_health(
            extensions=[(KEEPASSXC_ID, "KeePassXC-Browser", True)],
            native_hosts=[(KEEPASSXC_HOST, True, True, False, [KEEPASSXC_ID])],
        )
        self.assertEqual(rep_blocked["overall_status"], "action_required")
        self.assertTrue(rep_blocked["has_native_host_issue"])
        self.assertEqual(
            rep_blocked["managers"][0]["native_host_state"], "blocked_by_allowlist"
        )
        self.assertIn(
            "native_host_blocked_by_allowlist",
            [c["code"] for c in rep_blocked["checks"]],
        )

        # 4. Two host entries for KeePassXC (broken HKLM + good HKCU) -> ready!
        rep_best = self.eval_health(
            extensions=[(KEEPASSXC_ID, "KeePassXC-Browser", True)],
            native_hosts=[
                (KEEPASSXC_HOST, False, False, False, []),
                (KEEPASSXC_HOST, True, True, True, [KEEPASSXC_ID]),
            ],
        )
        self.assertEqual(rep_best["overall_status"], "healthy")
        self.assertFalse(rep_best["has_native_host_issue"])
        self.assertTrue(rep_best["managers"][0]["ready"])

        # 5. Optional Bitwarden native host blocked -> stays ready, emits info.
        rep_bw_opt = self.eval_health(
            extensions=[(BITWARDEN_ID, "Bitwarden", True)],
            native_hosts=[(BITWARDEN_HOST, True, True, False, [BITWARDEN_ID])],
        )
        self.assertEqual(rep_bw_opt["overall_status"], "info")
        self.assertFalse(rep_bw_opt["has_native_host_issue"])
        self.assertTrue(rep_bw_opt["managers"][0]["ready"])
        self.assertIn(
            "optional_native_host_blocked",
            [c["code"] for c in rep_bw_opt["checks"]],
        )

    def test_duplicate_and_conflicting_password_managers(self) -> None:
        # 1. Built-in password prompt + Bitwarden both active -> conflict warning.
        rep_bi = self.eval_health(
            builtin_save=True,
            builtin_autofill=False,
            extensions=[(BITWARDEN_ID, "Bitwarden", True)],
        )
        self.assertEqual(rep_bi["overall_status"], "warning")
        self.assertTrue(rep_bi["has_conflicting_managers"])
        self.assertIn(
            "built_in_and_external_conflict",
            [c["code"] for c in rep_bi["checks"]],
        )

        # 2. Built-in autofill alone + 1Password -> still flagged as conflict.
        rep_af = self.eval_health(
            builtin_save=False,
            builtin_autofill=True,
            extensions=[(ONEPASSWORD_ID, "1Password", True)],
        )
        self.assertTrue(rep_af["has_conflicting_managers"])
        self.assertIn(
            "built_in_and_external_conflict",
            [c["code"] for c in rep_af["checks"]],
        )

        # 3. Duplicate external managers (Bitwarden + 1Password) -> warning.
        rep_dup = self.eval_health(
            builtin_save=False,
            builtin_autofill=False,
            extensions=[
                (BITWARDEN_ID, "Bitwarden", True),
                (ONEPASSWORD_ID, "1Password", True),
            ],
        )
        self.assertEqual(rep_dup["overall_status"], "warning")
        self.assertTrue(rep_dup["has_conflicting_managers"])
        self.assertEqual(rep_dup["active_external_manager_count"], 2)
        dup_check = next(
            c for c in rep_dup["checks"] if c["code"] == "duplicate_external_managers"
        )
        self.assertIn("Bitwarden and 1Password are both enabled", dup_check["detail"])

        # 4. Three external managers + built-in -> BOTH conflict checks emitted.
        rep_triple = self.eval_health(
            builtin_save=True,
            builtin_autofill=True,
            extensions=[
                (BITWARDEN_ID, "Bitwarden", True),
                (ONEPASSWORD_ID, "1Password", True),
                (PROTONPASS_ID, "Proton Pass", True),
            ],
        )
        codes = [c["code"] for c in rep_triple["checks"]]
        self.assertIn("duplicate_external_managers", codes)
        self.assertIn("built_in_and_external_conflict", codes)
        dup3 = next(
            c
            for c in rep_triple["checks"]
            if c["code"] == "duplicate_external_managers"
        )
        self.assertIn(
            "Bitwarden, 1Password, and Proton Pass are all enabled", dup3["detail"]
        )

        # 5. One enabled + one DISABLED external manager -> ZERO conflict!
        rep_one_disabled = self.eval_health(
            builtin_save=False,
            builtin_autofill=False,
            extensions=[
                (BITWARDEN_ID, "Bitwarden", True),
                (ONEPASSWORD_ID, "1Password", False),
            ],
        )
        self.assertEqual(rep_one_disabled["overall_status"], "healthy")
        self.assertFalse(rep_one_disabled["has_conflicting_managers"])
        self.assertEqual(rep_one_disabled["active_external_manager_count"], 1)

    def test_windows_hello_states_webauthn_policy_disabled_and_bounds(self) -> None:
        # 1. Windows Hello not configured with NO external manager -> warning.
        rep_no_pin = self.eval_health(
            platform_state="not_configured",
            dll_loaded=True,
            uvpa_avail=False,
            api_ver=4,
            builtin_save=True,
        )
        self.assertEqual(rep_no_pin["overall_status"], "warning")
        self.assertFalse(rep_no_pin["platform_authenticator_ready"])
        self.assertFalse(rep_no_pin["passkeys_ready"])
        self.assertIn(
            "windows_hello_not_configured", [c["code"] for c in rep_no_pin["checks"]]
        )

        # 2. Windows Hello not configured WITH ready Bitwarden -> info, passkeys ready!
        rep_bw_pin = self.eval_health(
            platform_state="not_configured",
            dll_loaded=True,
            uvpa_avail=False,
            api_ver=4,
            extensions=[(BITWARDEN_ID, "Bitwarden", True)],
        )
        self.assertEqual(rep_bw_pin["overall_status"], "info")
        self.assertFalse(rep_bw_pin["platform_authenticator_ready"])
        self.assertTrue(rep_bw_pin["passkeys_ready"])

        # 3. WebAuthn disabled by browser policy -> warning & passkeys_ready=False.
        rep_pol = self.eval_health(
            webauthn_enabled=False,
            extensions=[(BITWARDEN_ID, "Bitwarden", True)],
        )
        self.assertEqual(rep_pol["overall_status"], "warning")
        self.assertFalse(rep_pol["passkeys_ready"])
        self.assertFalse(rep_pol["platform_authenticator_ready"])
        self.assertIn(
            "passkeys_policy_disabled", [c["code"] for c in rep_pol["checks"]]
        )

        # 4. DLL unavailable, probe failed, unsupported OS, and no manager active.
        for st_name, expected_code in (
            ("dll_unavailable", "windows_hello_unavailable"),
            ("api_unavailable", "windows_hello_unavailable"),
            ("probe_failed", "windows_hello_probe_error"),
            ("unsupported_platform", "windows_hello_unsupported_os"),
        ):
            with self.subTest(state=st_name):
                rep = self.eval_health(
                    platform_state=st_name,
                    dll_loaded=False,
                    uvpa_avail=False,
                    api_ver=0,
                    builtin_save=False,
                    builtin_autofill=False,
                    extensions=[(PROTONPASS_ID, "Proton Pass", False)],
                )
                codes = [c["code"] for c in rep["checks"]]
                self.assertIn(expected_code, codes)
                self.assertIn("no_active_password_manager", codes)
                self.assertIn("installed_manager_disabled", codes)

        # 5. Bounds test (300 extensions, 150 native hosts) stays bounded and healthy.
        (bounds_line,) = self.run_session("BOUNDS_TEST")
        bounds_rep = json.loads(from_hex(bounds_line))
        self.assert_clean_report_copy(bounds_rep)
        self.assertEqual(bounds_rep["overall_status"], "healthy")
        self.assertEqual(bounds_rep["active_external_manager_count"], 1)
        self.assertTrue(bounds_rep["managers"][0]["ready"])


if __name__ == "__main__":
    unittest.main()
