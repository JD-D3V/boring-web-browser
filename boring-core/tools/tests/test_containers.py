#!/usr/bin/env python3
"""Offline tests for Cookie Containers / Isolated Browsing Contexts.

Compiles and executes the real production C++20 files directly:
  - components/boring/containers/container_model.cc
  - components/boring/containers/container_store.cc
  - components/boring/containers/container_partition_router.cc
    (with BORING_CONTAINERS_STANDALONE for offline execution, plus full
    Chromium 159 clang-cl /Zs /WX verification without standalone guard)

Exercises:
  - Default presets (Personal default/undeletable, Work, Banking, Shopping)
  - Custom container CRUD, validated accent color & icon IDs, and bounds
  - Site-to-container auto-open rules: lowercase ASCII/punycode normalization,
    wildcard/invalid-host rejection, exact + dot-boundary subdomain matching,
    and longest/most-specific host conflict resolution
  - Strict partition-name building (`boring_container` domain + sanitized
    lowercase [a-z0-9_-] partition ID, zero collision with Chromium default /
    extension / app partitions) and default-container non-isolation
  - Safe container deletion (refuses default, removes site rules, reports
    affected tab & partition cleanup info)
  - Deterministic byte-for-byte JSON serialization & atomic disk persistence
    (`<profile>/boring_containers.json`)
  - Partial-corruption salvage, `.corrupt.bak` quarantine, and
    `kNewerSchemaVersion` read-only guard
  - Zero em dashes, zero automatic network calls, zero new Chromium patches,
    GN target integrity, and strict `clang-cl /Zs /WX` checks

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_containers.py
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
CONTAINERS_DIR = CORE / "components" / "boring" / "containers"
MODEL_H = CONTAINERS_DIR / "container_model.h"
MODEL_CC = CONTAINERS_DIR / "container_model.cc"
STORE_H = CONTAINERS_DIR / "container_store.h"
STORE_CC = CONTAINERS_DIR / "container_store.cc"
PROXY_H = CONTAINERS_DIR / "container_proxy.h"
PROXY_CC = CONTAINERS_DIR / "container_proxy.cc"
ROUTER_H = CONTAINERS_DIR / "container_partition_router.h"
ROUTER_CC = CONTAINERS_DIR / "container_partition_router.cc"
CONTAINERS_GN = CONTAINERS_DIR / "BUILD.gn"
PROBE_CC = TESTS / "containers_probe.cc"
PATCHES_DIR = CORE / "patches"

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
LIKE_TRANSLATE_OBJ = (
    "obj/components/boring/translate/translate/translate_tab_helper.obj"
)

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402

PARTITION_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")


def to_hex(text: str | bytes) -> str:
    raw = text.encode("utf-8") if isinstance(text, str) else text
    return raw.hex() if raw else "-"


def from_hex(text: str) -> str:
    return "" if text == "-" else bytes.fromhex(text).decode("utf-8")


def make_temp_dir() -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix="boring-containers-test-", dir=base)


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


class ContainersSourceAndContractTest(unittest.TestCase):
    def test_no_em_dashes_in_component_and_probe_files(self) -> None:
        files = (
            MODEL_H,
            MODEL_CC,
            STORE_H,
            STORE_CC,
            PROXY_H,
            PROXY_CC,
            ROUTER_H,
            ROUTER_CC,
            CONTAINERS_GN,
            PROBE_CC,
        )
        for path in files:
            self.assertTrue(path.is_file(), f"Missing file: {path}")
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, path.name)
            self.assertNotIn("&mdash;", text.lower(), path.name)
            self.assertNotIn("&#8212;", text, path.name)
            self.assertNotIn("&#x2014;", text.lower(), path.name)

    def test_zero_chromium_patches_for_containers(self) -> None:
        if not PATCHES_DIR.is_dir():
            return
        for patch in PATCHES_DIR.rglob("*.patch"):
            self.assertNotIn(
                "container",
                patch.name.lower(),
                f"Unexpected container patch: {patch}",
            )

    def test_zero_automatic_network_calls(self) -> None:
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
            "XMLHttpRequest",
            "WebSocket(",
            "fetch(",
        )
        for path in (
            MODEL_H,
            MODEL_CC,
            STORE_H,
            STORE_CC,
            PROXY_H,
            PROXY_CC,
            ROUTER_H,
            ROUTER_CC,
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

    def test_build_gn_targets_and_chromium_159_deps(self) -> None:
        gn = CONTAINERS_GN.read_text(encoding="utf-8")
        self.assertIn('source_set("containers_core")', gn)
        self.assertIn('source_set("containers")', gn)

        for src in (
            '"container_model.cc"',
            '"container_model.h"',
            '"container_proxy.cc"',
            '"container_proxy.h"',
            '"container_store.cc"',
            '"container_store.h"',
            '"container_partition_router.cc"',
            '"container_partition_router.h"',
        ):
            self.assertIn(src, gn)

        # containers_core MUST remain pure C++20 with zero //content/ deps.
        core_block = gn.split('source_set("containers_core")', 1)[1].split(
            'source_set("containers")', 1
        )[0]
        self.assertNotIn("//content/", core_block)
        self.assertNotIn("//chrome/", core_block)

        containers_block = gn.split('source_set("containers")', 1)[1]
        for dep in (
            '":containers_core"',
            '"//base"',
            '"//content/public/browser"',
            '"//url"',
            '"//third_party/blink/public/common"',
        ):
            self.assertIn(dep, containers_block)

        # Read-only check that every Chromium 159 GN dep resolves to a BUILD.gn.
        if CHROMIUM_159_SRC.is_dir():
            for dep in re.findall(r'"(//[^"]+)"', gn):
                rel = dep[2:].split(":", 1)[0]
                self.assertTrue(
                    (CHROMIUM_159_SRC / rel / "BUILD.gn").is_file(),
                    f"GN dep target missing in Chromium 159: {dep}",
                )

    def test_chromium_159_storage_partition_api_contracts(self) -> None:
        router_h = ROUTER_H.read_text(encoding="utf-8")
        router_cc = ROUTER_CC.read_text(encoding="utf-8")

        for sym in (
            "CreateContainerPartitionConfig(",
            "ResolveStoragePartitionConfigForUrl(",
            "ClearContainerStorageData(",
        ):
            self.assertIn(sym, router_h)
            self.assertIn(sym, router_cc)

        for api in (
            "content::StoragePartitionConfig::CreateDefault(",
            "content::StoragePartitionConfig::Create(",
            "browser_context->GetStoragePartition(",
            "partition->ClearData(",
            "content::StoragePartition::REMOVE_DATA_MASK_SHADER_CACHE",
            "blink::StorageKey()",
            "url.SchemeIsHTTPOrHTTPS()",
            "url.HostNoBracketsPiece()",
            "browser_context->IsOffTheRecord()",
        ):
            self.assertIn(api, router_cc, f"Missing expected Chromium 159 API: {api}")

        # Verify read-only against real Chromium 159 public headers when present.
        if CHROMIUM_159_SRC.is_dir():
            spc_h = (
                CHROMIUM_159_SRC
                / "content"
                / "public"
                / "browser"
                / "storage_partition_config.h"
            ).read_text(encoding="utf-8")
            self.assertIn("static StoragePartitionConfig CreateDefault(", spc_h)
            self.assertIn("static StoragePartitionConfig Create(", spc_h)

            bc_h = (
                CHROMIUM_159_SRC
                / "content"
                / "public"
                / "browser"
                / "browser_context.h"
            ).read_text(encoding="utf-8")
            self.assertIn("StoragePartition* GetStoragePartition(", bc_h)

            sp_h = (
                CHROMIUM_159_SRC
                / "content"
                / "public"
                / "browser"
                / "storage_partition.h"
            ).read_text(encoding="utf-8")
            self.assertIn("virtual void ClearData(uint32_t remove_mask,", sp_h)
            self.assertIn("REMOVE_DATA_MASK_SHADER_CACHE", sp_h)

            gurl_h = (CHROMIUM_159_SRC / "url" / "gurl.h").read_text(encoding="utf-8")
            self.assertIn("HostNoBracketsPiece()", gurl_h)
            self.assertIn("SchemeIsHTTPOrHTTPS()", gurl_h)

    def test_clang_cl_strict_standalone_syntax_check(self) -> None:
        clang_cl = find_clang_cl()
        if not clang_cl:
            self.skipTest("clang-cl is not installed here")
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("Visual Studio 2022 headers are not installed here")

        env, _cl = _probe_cache._vcvars_env(vcvars)
        for src in (PROXY_CC, MODEL_CC, STORE_CC, ROUTER_CC, PROBE_CC):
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
                    "/DBORING_CONTAINERS_STANDALONE",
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
                CHROMIUM_159_OUT / "gen" / "base" / "debug" / "debugging_buildflags.h"
            ).is_file()
        ):
            self.skipTest("Chromium 159 generated buildflags headers not present")

        base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, LIKE_TRANSLATE_OBJ)
        for src in (PROXY_CC, MODEL_CC, STORE_CC, ROUTER_CC):
            with self.subTest(source=src.name):
                cmd = check_compile.retarget(base_cmd, src.resolve(), None)
                if "/" in cmd[0] or "\\" in cmd[0]:
                    cmd[0] = str((CHROMIUM_159_OUT / cmd[0]).resolve())
                if gen_include is not None:
                    # Map `-Igen` and `-Igen/...` to the prebuilt Chromium 159
                    # generated header tree while keeping all source headers on
                    # E:\ung-159-112\build\src (read-only).
                    remapped: list[str] = []
                    for arg in cmd:
                        if arg == "-Igen" or arg == "/Igen":
                            remapped.append(f"-I{gen_include.as_posix()}")
                        elif arg.startswith(("-Igen/", "/Igen/")):
                            remapped.append(f"-I{(gen_include / arg[6:]).as_posix()}")
                        else:
                            remapped.append(arg)
                    cmd = remapped
                # Enforce -Wall -Wextra -Wexit-time-destructors -Werror and /WX
                # while preserving Chromium 159's own -Wno-unused-parameter
                # suppression needed by upstream //base headers.
                cmd.extend(
                    [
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


class ContainersProbeTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.exe = _probe_cache.build_probe(
            "containers_probe",
            [PROBE_CC, PROXY_CC, MODEL_CC, STORE_CC, ROUTER_CC],
            include_dirs=[CORE],
            extra_flags=("/DBORING_CONTAINERS_STANDALONE",),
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

    def test_default_presets_and_registries(self) -> None:
        lines = self.run_session(
            "RESET",
            "CHECK",
            "PRESETS 1000",
            "CHECK",
            "ACCENT_HEX green",
            "ACCENT_HEX unknown",
            "DUMP",
        )
        self.assertEqual(lines[0], "ok 1")
        self.assertEqual(lines[1], "OK")
        self.assertEqual(lines[2], "ok 4")
        self.assertEqual(lines[3], "OK")
        self.assertEqual(lines[4], "#15803d")
        self.assertEqual(lines[5], "#4f46e5")

        state = json.loads(from_hex(lines[6]))
        self.assertEqual(state["schema_version"], 2)
        self.assertEqual(
            [c["id"] for c in state["containers"]],
            ["default", "work", "banking", "shopping"],
        )
        by_id = {c["id"]: c for c in state["containers"]}
        self.assertEqual(by_id["default"]["name"], "Personal")
        self.assertTrue(by_id["default"]["is_default"])
        self.assertEqual(by_id["default"]["icon_id"], "home")
        self.assertEqual(by_id["default"]["accent_id"], "indigo")

        self.assertEqual(by_id["work"]["name"], "Work")
        self.assertFalse(by_id["work"]["is_default"])
        self.assertEqual(by_id["work"]["icon_id"], "briefcase")
        self.assertEqual(by_id["work"]["accent_id"], "teal")

        self.assertEqual(by_id["banking"]["name"], "Banking")
        self.assertFalse(by_id["banking"]["is_default"])
        self.assertEqual(by_id["banking"]["icon_id"], "bank")
        self.assertEqual(by_id["banking"]["accent_id"], "green")

        self.assertEqual(by_id["shopping"]["name"], "Shopping")
        self.assertFalse(by_id["shopping"]["is_default"])
        self.assertEqual(by_id["shopping"]["icon_id"], "shopping")
        self.assertEqual(by_id["shopping"]["accent_id"], "amber")

    def test_custom_container_crud_and_appearance_validation(self) -> None:
        lines = self.run_session(
            "PRESETS 1000",
            # Empty icon/accent use defaults; whitespace cleaned; slug generated.
            f"CREATE {to_hex('  Side   Project!  ')} - - 1010 -",
            # Duplicate name disambiguates with -2; uppercase valid icon/accent fold.
            f"CREATE {to_hex('Side Project')} CODE Teal 1020 -",
            # Explicit valid ID succeeds.
            f"CREATE {to_hex('Client Portal')} lock violet 1030 client_portal-1",
            # Invalid name, icon, accent, and IDs rejected cleanly.
            f"CREATE {to_hex('   ')} code teal 1040 -",
            f"CREATE {to_hex('Bad Icon')} bogus_icon teal 1040 -",
            f"CREATE {to_hex('Bad Accent')} code neon_pink 1040 -",
            f"CREATE {to_hex('Bad ID')} code teal 1040 BadUpperCase",
            f"CREATE {to_hex('Bad ID 2')} code teal 1040 -leading-dash",
            f"CREATE {to_hex('Bad ID 3')} code teal 1040 ../escape",
            f"CREATE {to_hex('Dup Default')} code teal 1040 default",
            f"CREATE {to_hex('Dup Work')} code teal 1040 work",
            # Rename, appearance update, atomic full update, and reorder.
            f"RENAME side-project {to_hex('Open Source')} 1050",
            f"RENAME side-project {to_hex('  ')} 1055",
            "APPEARANCE side-project invalid_icon coral 1060",
            "APPEARANCE side-project globe invalid_accent 1061",
            "APPEARANCE side-project globe coral 1062",
            f"UPDATE client_portal-1 {to_hex('Enterprise Client')} shield rose 1070",
            f"UPDATE client_portal-1 {to_hex('Should Not Apply')} bad_icon blue 1071",
            "REORDER side-project 1",
            "CHECK",
            "DUMP",
        )
        self.assertEqual(lines[1], "ok side-project")
        self.assertEqual(lines[2], "ok side-project-2")
        self.assertEqual(lines[3], "ok client_portal-1")
        self.assertEqual(lines[4], "invalid_name -")
        self.assertEqual(lines[5], "invalid_icon -")
        self.assertEqual(lines[6], "invalid_accent -")
        self.assertEqual(lines[7], "invalid_id -")
        self.assertEqual(lines[8], "invalid_id -")
        self.assertEqual(lines[9], "invalid_id -")
        self.assertEqual(lines[10], "already_exists -")
        self.assertEqual(lines[11], "already_exists -")
        self.assertEqual(lines[12], "ok")
        self.assertEqual(lines[13], "invalid_name")
        self.assertEqual(lines[14], "invalid_icon")
        self.assertEqual(lines[15], "invalid_accent")
        self.assertEqual(lines[16], "ok")
        self.assertEqual(lines[17], "ok")
        self.assertEqual(lines[18], "invalid_icon")
        self.assertEqual(lines[19], "ok")
        self.assertEqual(lines[20], "OK")

        state = json.loads(from_hex(lines[21]))
        self.assertEqual(
            [c["id"] for c in state["containers"]],
            [
                "default",
                "side-project",
                "work",
                "banking",
                "shopping",
                "side-project-2",
                "client_portal-1",
            ],
        )
        by_id = {c["id"]: c for c in state["containers"]}
        self.assertEqual(by_id["side-project"]["name"], "Open Source")
        self.assertEqual(by_id["side-project"]["icon_id"], "globe")
        self.assertEqual(by_id["side-project"]["accent_id"], "coral")
        self.assertEqual(by_id["side-project-2"]["icon_id"], "code")
        self.assertEqual(by_id["side-project-2"]["accent_id"], "teal")
        # Atomic UPDATE rejection must not have changed name/icon/accent.
        self.assertEqual(by_id["client_portal-1"]["name"], "Enterprise Client")
        self.assertEqual(by_id["client_portal-1"]["icon_id"], "shield")
        self.assertEqual(by_id["client_portal-1"]["accent_id"], "rose")

        # Verify kMaxContainers (64) cap is enforced cleanly.
        cap_cmds = ["RESET"]
        for i in range(63):
            cap_cmds.append(f"CREATE {to_hex(f'Item {i}')} folder blue {2000 + i} -")
        cap_cmds.append(f"CREATE {to_hex('Overflow')} folder blue 3000 -")
        cap_cmds.append("CHECK")
        cap_lines = self.run_session(*cap_cmds)
        self.assertTrue(cap_lines[-3].startswith("ok "))
        self.assertEqual(cap_lines[-2], "limit_reached -")
        self.assertEqual(cap_lines[-1], "OK")

    def test_site_auto_open_host_validation_and_specificity(self) -> None:
        # 1. Host normalization and strict rejection of wildcards/invalid hosts.
        valid_cases = [
            ("bank.example", "bank.example"),
            ("BANK.EXAMPLE", "bank.example"),
            ("  Login.Bank.Example.  ", "login.bank.example"),
            ("XN--BCHER-KVA.EXAMPLE", "xn--bcher-kva.example"),
            ("sub.xn--bcher-kva.xn--p1ai", "sub.xn--bcher-kva.xn--p1ai"),
            ("a-1.b-2.co.uk", "a-1.b-2.co.uk"),
        ]
        invalid_hosts = [
            "",
            "   ",
            ".",
            "..",
            "com",
            "localhost",
            "*.bank.example",
            "bank.*",
            ".bank.example",
            "bank..example",
            "bank.example..",
            "-bank.example",
            "bank-.example",
            "bank example.com",
            "https://bank.example",
            "bank.example/login",
            "bank.example:8443",
            "user@bank.example",
            "b\u00fccher.example",
            "xn--.example",
            "127.0.0.1",
            "[::1]",
            "bank.123",
            f"{'a' * 64}.example",
            ".".join(["a" * 50] * 6) + ".com",
        ]
        norm_cmds = [f"NORM_HOST {to_hex(raw)}" for raw, _ in valid_cases] + [
            f"NORM_HOST {to_hex(bad)}" for bad in invalid_hosts
        ]
        norm_lines = self.run_session(*norm_cmds)
        for idx, (raw, expected) in enumerate(valid_cases):
            self.assertEqual(norm_lines[idx], f"valid {expected}", raw)
        offset = len(valid_cases)
        for idx, bad in enumerate(invalid_hosts):
            self.assertEqual(norm_lines[offset + idx], "invalid -", repr(bad))

        # 2. Specificity & dot-boundary conflict resolution:
        #    login.bank.example (work) vs bank.example (banking) vs notbank.example (default).
        lines = self.run_session(
            "PRESETS 1000",
            f"SET_RULE {to_hex('Bank.Example.')} banking 1 1010",
            f"SET_RULE {to_hex('LOGIN.BANK.EXAMPLE')} work 1 1020",
            f"SET_RULE {to_hex('help.bank.example')} default 0 1030",
            f"SET_RULE {to_hex('*.bank.example')} banking 1 1040",
            f"SET_RULE {to_hex('shop.example')} missing_container 1 1050",
            f"SET_RULE {to_hex('xn--bcher-kva.example')} shopping 1 1060",
            f"MATCH_HOST {to_hex('bank.example')}",
            f"MATCH_HOST {to_hex('portal.bank.example')}",
            f"MATCH_HOST {to_hex('login.bank.example')}",
            f"MATCH_HOST {to_hex('sso.login.bank.example')}",
            f"MATCH_HOST {to_hex('notbank.example')}",
            f"MATCH_HOST {to_hex('mybank.example')}",
            f"MATCH_HOST {to_hex('help.bank.example')}",
            f"MATCH_HOST {to_hex('docs.help.bank.example')}",
            f"MATCH_HOST {to_hex('SUB.XN--BCHER-KVA.EXAMPLE.')}",
            f"REMOVE_RULE {to_hex('login.bank.example')}",
            f"MATCH_HOST {to_hex('login.bank.example')}",
            "CHECK",
        )
        self.assertEqual(lines[1], "ok")
        self.assertEqual(lines[2], "ok")
        self.assertEqual(lines[3], "ok")
        self.assertEqual(lines[4], "invalid_host")
        self.assertEqual(lines[5], "not_found")
        self.assertEqual(lines[6], "ok")
        # Exact bank.example -> banking
        self.assertEqual(lines[7], "banking 1 bank.example 1")
        # Subdomain portal.bank.example -> banking
        self.assertEqual(lines[8], "banking 1 bank.example 0")
        # More specific login.bank.example -> work beats bank.example!
        self.assertEqual(lines[9], "work 1 login.bank.example 1")
        # Deep subdomain sso.login.bank.example -> longest host login.bank.example!
        self.assertEqual(lines[10], "work 1 login.bank.example 0")
        # Dot-boundary guard: notbank.example & mybank.example stay default!
        self.assertEqual(lines[11], "default 0 - 0")
        self.assertEqual(lines[12], "default 0 - 0")
        # Exact-only override help.bank.example -> default; child falls back to bank.example.
        self.assertEqual(lines[13], "default 1 help.bank.example 1")
        self.assertEqual(lines[14], "banking 1 bank.example 0")
        # Punycode subdomain match.
        self.assertEqual(lines[15], "shopping 1 xn--bcher-kva.example 0")
        # After removing login.bank.example rule, login.bank.example falls back to bank.example.
        self.assertEqual(lines[16], "ok")
        self.assertEqual(lines[17], "banking 1 bank.example 0")
        self.assertEqual(lines[18], "OK")

    def test_partition_isolation_sanitization_and_default_non_isolation(self) -> None:
        lines = self.run_session(
            "PRESETS 1000",
            f"SET_RULE {to_hex('bank.example')} banking 1 1010",
            f"SET_RULE {to_hex('login.bank.example')} work 1 1020",
            # Verify reserved Chromium domain checks.
            f"RESERVED_DOMAIN {to_hex('boring_container')}",
            f"RESERVED_DOMAIN {to_hex('')}",
            f"RESERVED_DOMAIN {to_hex('abcdefghijklmnopabcdefghijklmnop')}",
            f"RESERVED_DOMAIN {to_hex('iwa-abc123')}",
            f"RESERVED_DOMAIN {to_hex('isolated-app-xyz')}",
            f"RESERVED_DOMAIN {to_hex('chrome')}",
            f"RESERVED_DOMAIN {to_hex('devtools')}",
            f"RESERVED_DOMAIN {to_hex('guest')}",
            f"RESERVED_DOMAIN {to_hex('def')}",
            f"RESERVED_DOMAIN {to_hex('default')}",
            # Default container MUST remain standard non-isolated partition.
            f"BUILD_PART {to_hex('default')}",
            f"BUILD_PART {to_hex('DEFAULT')}",
            f"BUILD_PART {to_hex('--default--')}",
            f"BUILD_PART {to_hex('')}",
            f"BUILD_PART {to_hex('!!!')}",
            f"BUILD_MODEL_PART {to_hex('default')}",
            f"BUILD_MODEL_PART {to_hex('nonexistent')}",
            # Distinct isolated partitions for Work, Banking, Shopping.
            f"BUILD_MODEL_PART {to_hex('work')}",
            f"BUILD_MODEL_PART {to_hex('banking')}",
            f"BUILD_MODEL_PART {to_hex('shopping')}",
            # Strict sanitization into lowercase [a-z0-9_-].
            f"SANITIZE_PART {to_hex('My Bank! #2 / Prod')}",
            f"SANITIZE_PART {to_hex('../../../etc/passwd')}",
            f"SANITIZE_PART {to_hex('  __Work_Space__  ')}",
            f"SANITIZE_PART {to_hex('A' * 80)}",
            f"SANITIZE_PART {to_hex('default')}",
            f"SANITIZE_PART {to_hex('___---___')}",
            # Distinct valid container IDs must map injectively without collision.
            f"SANITIZE_PART {to_hex('team_a')}",
            f"SANITIZE_PART {to_hex('team__a')}",
            # URL routing (HTTP/HTTPS isolated vs non-HTTP(S) always default).
            f"ROUTE_URL {to_hex('https://login.bank.example/auth')} -",
            f"ROUTE_URL {to_hex('https://user:pass@portal.bank.example:8443/acct?q=1')} -",
            f"ROUTE_URL {to_hex('https://notbank.example/')} -",
            f"ROUTE_URL {to_hex('https://unmatched.example/')} work",
            f"ROUTE_URL {to_hex('https://portal.bank.example/')} work",
            f"ROUTE_URL {to_hex('chrome://settings/containers')} banking",
            f"ROUTE_URL {to_hex('about:blank')} banking",
            f"ROUTE_URL {to_hex('file:///C:/bank.example')} banking",
            f"ROUTE_URL {to_hex('javascript:alert(1)')} banking",
            f"ROUTE_URL {to_hex('data:text/html,hello')} banking",
            f"ROUTE_URL {to_hex('https://[::1]:8080/')} banking",
        )
        # Reserved domain assertions.
        self.assertEqual(lines[3], "0")  # boring_container is NOT reserved
        for idx in range(4, 13):
            self.assertEqual(lines[idx], "1", f"expected reserved at line {idx}")

        # Default non-isolation assertions.
        for idx in range(13, 20):
            self.assertEqual(
                lines[idx],
                "1 - - default 0 -",
                f"expected default partition at line {idx}",
            )

        # Isolated container descriptors.
        self.assertEqual(lines[20], "0 boring_container work work 0 -")
        self.assertEqual(lines[21], "0 boring_container banking banking 0 -")
        self.assertEqual(lines[22], "0 boring_container shopping shopping 0 -")

        # Partition ID sanitization assertions.
        self.assertEqual(lines[23], "my-bank-2-prod 1")
        self.assertEqual(lines[24], "etc-passwd 1")
        self.assertEqual(lines[25], "work_space 1")
        self.assertEqual(lines[26], f"{'a' * 48} 1")
        self.assertEqual(lines[27], "- 0")
        self.assertEqual(lines[28], "- 0")
        self.assertEqual(lines[29], "team_a 1")
        self.assertEqual(lines[30], "team__a 1")
        self.assertNotEqual(lines[29], lines[30])
        for idx in (23, 24, 25, 26, 29, 30):
            part_id = lines[idx].split(" ")[0]
            self.assertRegex(part_id, PARTITION_ID_RE)

        # URL routing assertions.
        self.assertEqual(lines[31], "0 boring_container work work 1 login.bank.example")
        self.assertEqual(lines[32], "0 boring_container banking banking 1 bank.example")
        self.assertEqual(lines[33], "1 - - default 0 -")
        self.assertEqual(lines[34], "0 boring_container work work 0 -")
        self.assertEqual(lines[35], "0 boring_container banking banking 1 bank.example")
        for idx in range(36, 42):
            self.assertEqual(
                lines[idx],
                "1 - - default 0 -",
                f"non-HTTP(S) / IPv6 URL must stay default at line {idx}",
            )

    def test_safe_deletion_rule_cleanup_and_tab_partition_info(self) -> None:
        lines = self.run_session(
            "PRESETS 1000",
            f"SET_RULE {to_hex('bank.example')} banking 1 1010",
            f"SET_RULE {to_hex('cards.bank.example')} banking 1 1015",
            f"SET_RULE {to_hex('corp.example')} work 1 1020",
            "ASSIGN_TAB 101 banking",
            "ASSIGN_TAB 102 banking",
            "ASSIGN_TAB 201 work",
            "ASSIGN_TAB 0 banking",
            "ASSIGN_TAB 301 missing",
            # Cannot delete default container or missing container.
            "DELETE default",
            "DELETE nonexistent",
            # Deleting banking cleans up its rules, reports tabs + partition cleanup.
            "DELETE banking",
            "CHECK",
            "TAB_OWNER 101",
            "TAB_OWNER 102",
            "TAB_OWNER 201",
            f"MATCH_HOST {to_hex('bank.example')}",
            f"MATCH_HOST {to_hex('cards.bank.example')}",
            f"MATCH_HOST {to_hex('corp.example')}",
            f"ROUTE_URL {to_hex('https://bank.example/')} -",
            "DUMP",
        )
        self.assertEqual(lines[4], "ok")
        self.assertEqual(lines[5], "ok")
        self.assertEqual(lines[6], "ok")
        self.assertEqual(lines[7], "invalid_tab_id")
        self.assertEqual(lines[8], "not_found")
        self.assertEqual(lines[9], "cannot_delete_default - - 0 0 - - -")
        self.assertEqual(lines[10], "not_found - - 0 0 - - -")
        self.assertEqual(
            lines[11],
            "ok banking banking 1 2 bank.example,cards.bank.example 101,102 default",
        )
        self.assertEqual(lines[12], "OK")
        self.assertEqual(lines[13], "default")
        self.assertEqual(lines[14], "default")
        self.assertEqual(lines[15], "work")
        self.assertEqual(lines[16], "default 0 - 0")
        self.assertEqual(lines[17], "default 0 - 0")
        self.assertEqual(lines[18], "work 1 corp.example 1")
        self.assertEqual(lines[19], "1 - - default 0 -")

        state = json.loads(from_hex(lines[20]))
        self.assertEqual(
            [c["id"] for c in state["containers"]],
            ["default", "work", "shopping"],
        )
        self.assertEqual(
            [r["host"] for r in state["site_rules"]],
            ["corp.example"],
        )

    def test_deterministic_json_and_atomic_save_reload(self) -> None:
        lines = self.run_session(
            "PRESETS 5000",
            f"CREATE {to_hex('Research Lab')} flask violet 5010 research",
            f"SET_RULE {to_hex('papers.example')} research 1 5020",
            f"SET_RULE {to_hex('bank.example')} banking 1 5030",
            f"SET_RULE {to_hex('login.bank.example')} work 0 5040",
            "DUMP",
            "DUMP",
        )
        raw1 = from_hex(lines[5])
        raw2 = from_hex(lines[6])
        self.assertEqual(raw1, raw2)
        self.assertTrue(raw1.endswith("\n"))

        # Exact round-trip through PARSE produces byte-for-byte identical JSON.
        (parsed_line,) = self.run_session(f"PARSE {to_hex(raw1)}")
        status, ver, rep, drop, can_ow, inv, dumped_hex = parsed_line.split(" ")
        self.assertEqual(status, "ok")
        self.assertEqual((ver, rep, drop, can_ow, inv), ("2", "0", "0", "1", "1"))
        self.assertEqual(from_hex(dumped_hex), raw1)

        with make_temp_dir() as tmp:
            profile_dir = Path(tmp) / "Profile 1"
            (path_hex,) = self.run_session(f"PROFILE_PATH {to_hex(str(profile_dir))}")
            store_path = Path(from_hex(path_hex))
            self.assertEqual(store_path.name, "boring_containers.json")
            self.assertEqual(store_path.parent, profile_dir)
            p_hex = to_hex(str(store_path))

            # Missing store file seeds the four default presets cleanly.
            (missing_line,) = self.run_session(f"LOAD_FILE {p_hex} 1 1 6000")
            m_parts = missing_line.split(" ")
            self.assertEqual(m_parts[0], "not_found")
            self.assertEqual(m_parts[4], "1")
            self.assertEqual(m_parts[5], "1")
            self.assertEqual(m_parts[6], "-")
            seeded = json.loads(from_hex(m_parts[7]))
            self.assertEqual(
                [c["id"] for c in seeded["containers"]],
                ["default", "work", "banking", "shopping"],
            )

            # Atomic save + reload round-trip.
            io_lines = self.run_session(
                "PRESETS 7000",
                f"CREATE {to_hex('Finance')} card green 7010 finance",
                f"SET_RULE {to_hex('tax.example')} finance 1 7020",
                f"SAVE_FILE {p_hex} 1",
                "RESET",
                f"LOAD_FILE {p_hex} 1 0 7030",
            )
            self.assertEqual(io_lines[3], "ok")
            self.assertTrue(store_path.is_file())
            # No temp files or corrupt backup left behind.
            leftovers = [p.name for p in profile_dir.iterdir()]
            self.assertEqual(leftovers, ["boring_containers.json"])

            l_parts = io_lines[5].split(" ")
            self.assertEqual(l_parts[0], "ok")
            self.assertEqual(l_parts[1], "2")
            self.assertEqual(l_parts[2], "0")
            self.assertEqual(l_parts[3], "0")
            self.assertEqual(l_parts[4], "1")
            self.assertEqual(l_parts[5], "1")
            self.assertEqual(l_parts[6], "-")
            reloaded = json.loads(from_hex(l_parts[7]))
            self.assertIn("finance", [c["id"] for c in reloaded["containers"]])
            self.assertEqual(
                reloaded["site_rules"],
                [
                    {
                        "host": "tax.example",
                        "container_id": "finance",
                        "include_subdomains": True,
                        "created_at_ms": 7020,
                    }
                ],
            )

    def test_corrupt_json_salvage_and_corrupt_bak_quarantine(self) -> None:
        # 1. Unparseable / truncated / deeply nested / bad-version payloads fall back cleanly.
        for bad_json in (
            "",
            "not json at all",
            '{"schema_version": 1, "containers": [',
            "[]",
            "42",
            '{"schema_version": 0, "containers": []}',
            '{"schema_version": 1}',
            "[" * 40 + "]" * 40,
        ):
            with self.subTest(bad_json=bad_json[:32]):
                (line,) = self.run_session(f"PARSE {to_hex(bad_json)}")
                status, _ver, _rep, _drop, can_ow, inv, dumped_hex = line.split(" ")
                self.assertEqual(status, "fallback_to_default")
                self.assertEqual((can_ow, inv), ("1", "1"))
                state = json.loads(from_hex(dumped_hex))
                self.assertEqual([c["id"] for c in state["containers"]], ["default"])
                self.assertTrue(state["containers"][0]["is_default"])

        # 2. Partial corruption salvage: missing default, duplicate IDs, invalid IDs,
        #    invalid icon/accent, blank name, bogus is_default, uppercase/duplicate/
        #    wildcard/dangling site rules.
        damaged = {
            "schema_version": 1,
            "containers": [
                {
                    "id": "work",
                    "name": "  Work\n\t ",
                    "icon_id": "invalid_icon",
                    "accent_id": "neon_rainbow",
                    "is_default": True,  # bogus is_default on non-default!
                },
                {
                    "id": "work",  # duplicate ID -> dropped
                    "name": "Duplicate Work",
                    "icon_id": "briefcase",
                    "accent_id": "teal",
                    "is_default": False,
                },
                {
                    "id": "banking",
                    "name": "   ",  # blank name -> repaired to id
                    "icon_id": "bank",
                    "accent_id": "green",
                    "is_default": False,
                },
                {
                    "id": "bad id with spaces",  # invalid ID -> dropped
                    "name": "Bad",
                },
                12345,  # non-object -> dropped
            ],
            "site_rules": [
                {
                    "host": "BANK.EXAMPLE.",  # normalized & salvaged
                    "container_id": "banking",
                    "include_subdomains": True,
                },
                {
                    "host": "bank.example",  # duplicate after normalization -> dropped
                    "container_id": "work",
                    "include_subdomains": True,
                },
                {
                    "host": "*.bank.example",  # wildcard -> dropped
                    "container_id": "banking",
                    "include_subdomains": True,
                },
                {
                    "host": "ghost.example",  # dangling container -> dropped
                    "container_id": "missing_container",
                    "include_subdomains": True,
                },
                {
                    "host": "corp.example",  # missing include_subdomains -> repaired to true
                    "container_id": "work",
                },
                "not-an-object",
            ],
        }
        damaged_text = json.dumps(damaged)
        (line,) = self.run_session(f"PARSE {to_hex(damaged_text)}")
        status, ver, rep, drop, can_ow, inv, dumped_hex = line.split(" ")
        self.assertEqual(status, "recovered_partial")
        self.assertEqual(ver, "1")
        self.assertGreater(int(rep), 0)
        self.assertGreater(int(drop), 0)
        self.assertEqual((can_ow, inv), ("1", "1"))

        recovered = json.loads(from_hex(dumped_hex))
        self.assertEqual(
            [c["id"] for c in recovered["containers"]],
            ["default", "work", "banking"],
        )
        by_id = {c["id"]: c for c in recovered["containers"]}
        self.assertTrue(by_id["default"]["is_default"])
        self.assertEqual(by_id["default"]["name"], "Personal")
        self.assertFalse(by_id["work"]["is_default"])
        self.assertEqual(by_id["work"]["name"], "Work")
        self.assertEqual(by_id["work"]["icon_id"], "folder")
        self.assertEqual(by_id["work"]["accent_id"], "indigo")
        self.assertEqual(by_id["banking"]["name"], "banking")

        rules = {r["host"]: r for r in recovered["site_rules"]}
        self.assertEqual(sorted(rules), ["bank.example", "corp.example"])
        self.assertEqual(rules["bank.example"]["container_id"], "banking")
        self.assertEqual(rules["corp.example"]["container_id"], "work")
        self.assertTrue(rules["corp.example"]["include_subdomains"])

        # 3. On-disk quarantine: both partially damaged and fully corrupt files
        #    are copied to `<path>.corrupt.bak` with exact original bytes.
        with make_temp_dir() as tmp:
            store_path = Path(tmp) / "boring_containers.json"
            p_hex = to_hex(str(store_path))

            store_path.write_text(damaged_text, encoding="utf-8")
            (partial_line,) = self.run_session(f"LOAD_FILE {p_hex} 1 0 8000")
            p_parts = partial_line.split(" ")
            self.assertEqual(p_parts[0], "recovered_partial")
            self.assertEqual(p_parts[4], "1")
            self.assertEqual(p_parts[5], "1")
            bak_path = Path(from_hex(p_parts[6]))
            self.assertEqual(bak_path.name, "boring_containers.json.corrupt.bak")
            self.assertTrue(bak_path.is_file())
            self.assertEqual(bak_path.read_text(encoding="utf-8"), damaged_text)

            corrupt_raw = "{corrupt truncated json"
            store_path.write_text(corrupt_raw, encoding="utf-8")
            (corrupt_line,) = self.run_session(f"LOAD_FILE {p_hex} 1 0 8010")
            c_parts = corrupt_line.split(" ")
            self.assertEqual(c_parts[0], "fallback_to_default")
            self.assertEqual(c_parts[4], "1")
            self.assertEqual(c_parts[5], "1")
            bak_path2 = Path(from_hex(c_parts[6]))
            self.assertTrue(bak_path2.is_file())
            self.assertEqual(bak_path2.read_text(encoding="utf-8"), corrupt_raw)

    def test_future_schema_read_only_guard(self) -> None:
        future = {
            "schema_version": 99,
            "future_sync_epoch": 42,
            "containers": [
                {
                    "id": "default",
                    "name": "Personal",
                    "icon_id": "home",
                    "accent_id": "indigo",
                    "is_default": True,
                    "future_field": "keep-me-on-disk",
                },
                {
                    "id": "vault",
                    "name": "Vault",
                    "icon_id": "lock",
                    "accent_id": "violet",
                    "is_default": False,
                },
            ],
            "site_rules": [
                {
                    "host": "vault.example",
                    "container_id": "vault",
                    "include_subdomains": True,
                }
            ],
        }
        future_raw = json.dumps(future, indent=2)

        # In-memory PARSE returns newer_schema_version & can_safely_overwrite=0.
        (parsed_line,) = self.run_session(f"PARSE {to_hex(future_raw)}")
        status, ver, _rep, _drop, can_ow, inv, dumped_hex = parsed_line.split(" ")
        self.assertEqual(status, "newer_schema_version")
        self.assertEqual(ver, "99")
        self.assertEqual(can_ow, "0")
        self.assertEqual(inv, "1")
        parsed_state = json.loads(from_hex(dumped_hex))
        self.assertEqual(
            [c["id"] for c in parsed_state["containers"]], ["default", "vault"]
        )
        self.assertEqual(parsed_state["site_rules"][0]["host"], "vault.example")

        # On-disk load sets read-only guard, does NOT quarantine as corrupt,
        # and guarded save refuses to overwrite the future-schema file!
        with make_temp_dir() as tmp:
            store_path = Path(tmp) / "boring_containers.json"
            store_path.write_text(future_raw, encoding="utf-8")
            p_hex = to_hex(str(store_path))

            lines = self.run_session(
                f"LOAD_FILE {p_hex} 1 0 9000",
                f"SAVE_FILE {p_hex} 0",
            )
            l_parts = lines[0].split(" ")
            self.assertEqual(l_parts[0], "newer_schema_version")
            self.assertEqual(l_parts[1], "99")
            self.assertEqual(l_parts[4], "0")
            self.assertEqual(l_parts[5], "1")
            self.assertEqual(l_parts[6], "-")  # NOT quarantined as corrupt!
            self.assertFalse(
                (Path(tmp) / "boring_containers.json.corrupt.bak").exists()
            )

            self.assertEqual(lines[1], "newer_schema_version")
            # File on disk remains byte-for-byte untouched!
            self.assertEqual(store_path.read_text(encoding="utf-8"), future_raw)


if __name__ == "__main__":
    unittest.main()
