#!/usr/bin/env python3
"""Offline tests for Privacy Shields v2.

Compiles and executes the real production C++20 file directly:
  - components/boring/privacy/privacy_shields_v2.cc

Verifies:
  - Zero em dashes, zero network calls, zero logging/persistence, zero
    Chromium patches touched, untouched debounce/tracking_param files, and
    clean privacy/BUILD.gn wiring (`source_set("privacy_shields_v2")`)
  - Warning-free clang-cl /Zs /WX (-Wall -Wextra -Wexit-time-destructors -Werror)
    both standalone AND against real Chromium 159 headers
  - Local-Network / Private-IP Port-Scan Blocker (`EvaluateLocalNetworkAccess`):
      * Blocks public/opaque sites probing 127.0.0.0/8, localhost, *.localhost,
        0.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16,
        100.64.0.0/10, IPv6 ::1, ::, fc00::/7, fe80::/10, IPv4-mapped IPv6
        (::ffff:127.0.0.1, ::ffff:7f00:1, ::ffff:192.168.1.1, ::ffff:c0a8:101),
        .local / .internal / metadata.google.internal, plus octal, hex, decimal,
        and shorthand obfuscated IPv4 literals
      * Allows public targets (including CIDR boundaries), local-to-local,
        private-to-same-private (blocking cross-private/metadata and
        private-to-loopback escalation), and strict per-origin developer
        allowlist entries
  - Cross-Site Referer Privacy Trimmer (`ComputePrivacyReferer`):
      * Cross-site trimmed to strict origin ("https://origin/"), respecting
        multi-label public suffixes & private hosting PSL entries
      * HTTPS -> HTTP downgrade strips referer completely (even same-site)
      * Known bounce-tracker / ad-network hops (source or destination) strip
        referer completely
      * Non-HTTP(S) sources (file:, chrome:, data:, blob:, about:, ftp:) and
        non-HTTP(S) destinations strip referer completely
      * Same-site strips credentials, fragments, and tracking query params
        (including percent-encoded %66bclid) while keeping benign params
      * Strict "No cross-site referer" mode strips all cross-site referers
        while preserving sanitized same-site referers
  - Stateful Bounce-Tracker Purge Planner (`BounceTrackerLedger`):
      * Bounded ledger (`kMaxTrackedSites = 1024`) with deterministic LRU
        eviction under adversarial flood
      * Identifies brief (< 3s) stateful cross-site redirect intermediaries
      * Deduplicates subdomains to eTLD+1 / registrable origins without letting
        repeat bounces reset the 45-minute grace timer
      * Exempts long dwell (>= 3s), stateless hops, same-site redirects,
        user-engaged sites, and user-allowlisted sites
      * Cleanly expires stale interaction stamps after interaction TTL

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_privacy_shields_v2.py
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
CORE = TESTS.parents[1]
REPO = CORE.parent
TOOLS = CORE / "tools"
PRIVACY_DIR = CORE / "components" / "boring" / "privacy"
SHIELDS_H = PRIVACY_DIR / "privacy_shields_v2.h"
SHIELDS_CC = PRIVACY_DIR / "privacy_shields_v2.cc"
PRIVACY_GN = PRIVACY_DIR / "BUILD.gn"
PROBE_CC = TESTS / "privacy_shields_v2_probe.cc"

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
LIKE_PRIVACY_OBJ = "obj/components/boring/privacy/privacy/tracking_params.obj"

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


class PrivacyShieldsV2ContractTest(unittest.TestCase):
    def test_zero_em_dashes_zero_network_and_zero_forbidden_tokens(self) -> None:
        for path in (SHIELDS_H, SHIELDS_CC, PRIVACY_GN, PROBE_CC):
            self.assertTrue(path.is_file(), f"Missing file: {path}")
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, path.name)
            self.assertNotIn("&mdash;", text.lower(), path.name)
            self.assertNotIn("&#8212;", text, path.name)
            self.assertNotIn("&#x2014;", text.lower(), path.name)
        self.assertNotIn("\u2014", Path(__file__).read_text(encoding="utf-8"))

        ext_https_re = re.compile(r"https://[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}")
        for path in (SHIELDS_H, SHIELDS_CC):
            code = strip_c_comments(path.read_text(encoding="utf-8"))
            self.assertIsNone(
                ext_https_re.search(code),
                f"Unexpected hardcoded https:// URL in {path.name}",
            )
            for forbidden in (
                '#include "net/',
                '#include "services/network/',
                '#include "base/',
                '#include "url/',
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
                "printf(",
                "fprintf(",
                "std::cout",
                "std::cerr",
                "std::ofstream",
                "fopen(",
                "CreateFile",
                "PrefService",
            ):
                self.assertNotIn(forbidden, code, f"{forbidden!r} in {path.name}")

    def test_build_gn_wiring_and_pure_source_set(self) -> None:
        gn = PRIVACY_GN.read_text(encoding="utf-8")
        self.assertIn('source_set("privacy_shields_v2")', gn)
        self.assertIn('"privacy_shields_v2.cc"', gn)
        self.assertIn('"privacy_shields_v2.h"', gn)
        privacy_pub_deps = (
            gn.split('static_library("privacy")', 1)[1]
            .split("public_deps", 1)[1]
            .split("]", 1)[0]
        )
        self.assertIn('":privacy_shields_v2"', privacy_pub_deps)

        block = gn.split('source_set("privacy_shields_v2")', 1)[1].split("}", 1)[0]
        for forbidden_dep in (
            "//content/",
            "//chrome/",
            "//base",
            "//net",
            "//url",
            "//third_party/",
        ):
            self.assertNotIn(forbidden_dep, block)

        # Existing privacy files remain listed untouched in static_library("privacy").
        for existing in (
            "debounce.cc",
            "debounce.h",
            "tracking_params.cc",
            "tracking_params.h",
            "privacy_state.h",
        ):
            self.assertIn(f'"{existing}"', gn)

    def test_security_audit_stays_strictly_green(self) -> None:
        audit_script = TOOLS / "security_audit.py"
        if not audit_script.is_file():
            self.skipTest("security_audit.py not present")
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
        for src in (SHIELDS_CC, PROBE_CC):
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

        base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, LIKE_PRIVACY_OBJ)
        cmd = check_compile.retarget(base_cmd, SHIELDS_CC.resolve(), None)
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
            f"Chromium 159 clang-cl /Zs /WX failed on privacy_shields_v2.cc:\n"
            f"STDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
        )


class PrivacyShieldsV2ProbeBase(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.exe = _probe_cache.build_probe(
            "privacy_shields_v2_probe",
            [PROBE_CC, SHIELDS_CC],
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

    def run_json_session(self, *commands: str) -> list[dict[str, object]]:
        return [json.loads(from_hex(line)) for line in self.run_session(*commands)]


class LocalNetworkAccessTest(PrivacyShieldsV2ProbeBase):
    def test_blocks_all_loopback_private_cgnat_metadata_ipv6_and_mdns_targets(
        self,
    ) -> None:
        public_origin = "https://shop.example.invalid/checkout"
        blocked_targets = [
            # Loopback IPv4 & hostnames
            ("http://127.0.0.1:9222/json", "loopback", "loopback_ipv4", "127.0.0.1"),
            ("http://127.255.255.254/", "loopback", "loopback_ipv4", "127.255.255.254"),
            ("ws://127.0.0.1:8080/ws", "loopback", "loopback_ipv4", "127.0.0.1"),
            ("http://localhost:3000/", "loopback", "loopback_hostname", "localhost"),
            ("http://LOCALHOST./api", "loopback", "loopback_hostname", "localhost"),
            (
                "http://dev.localhost:5173/",
                "loopback",
                "loopback_hostname",
                "dev.localhost",
            ),
            (
                "https://a.b.localhost/x",
                "loopback",
                "loopback_hostname",
                "a.b.localhost",
            ),
            # Unspecified 0.0.0.0/8 (0.0.0.0-day)
            ("http://0.0.0.0:8000/", "loopback", "unspecified_ipv4", "0.0.0.0"),
            ("http://0.12.34.56/", "loopback", "unspecified_ipv4", "0.12.34.56"),
            # RFC 1918 private ranges
            ("http://10.0.0.1/", "private", "private_rfc1918", "10.0.0.1"),
            ("http://10.255.255.254/", "private", "private_rfc1918", "10.255.255.254"),
            ("http://172.16.0.1/", "private", "private_rfc1918", "172.16.0.1"),
            ("http://172.31.255.254/", "private", "private_rfc1918", "172.31.255.254"),
            ("http://192.168.0.1/", "private", "private_rfc1918", "192.168.0.1"),
            (
                "http://192.168.1.254:8443/",
                "private",
                "private_rfc1918",
                "192.168.1.254",
            ),
            # Cloud metadata & link-local 169.254.0.0/16
            (
                "http://169.254.169.254/latest/meta-data/",
                "private",
                "link_local_metadata",
                "169.254.169.254",
            ),
            ("http://169.254.0.1/", "private", "link_local_metadata", "169.254.0.1"),
            # CGNAT 100.64.0.0/10
            ("http://100.64.0.1/", "private", "carrier_grade_nat", "100.64.0.1"),
            (
                "http://100.127.255.254/",
                "private",
                "carrier_grade_nat",
                "100.127.255.254",
            ),
            # IPv6 loopback, unspecified, ULA fc00::/7, link-local fe80::/10
            ("http://[::1]:8080/", "loopback", "loopback_ipv6", "[::1]"),
            (
                "http://[0:0:0:0:0:0:0:1]/",
                "loopback",
                "loopback_ipv6",
                "[::1]",
            ),
            ("http://[::]:8080/", "loopback", "unspecified_ipv6", "[::]"),
            ("http://[fc00::1]/", "private", "unique_local_ipv6", "[fc00::1]"),
            (
                "http://[fd12:3456:789a::1]/",
                "private",
                "unique_local_ipv6",
                "[fd12:3456:789a::1]",
            ),
            ("http://[fe80::1]/", "private", "link_local_ipv6", "[fe80::1]"),
            (
                "http://[fe80::1%25eth0]/",
                "private",
                "link_local_ipv6",
                "[fe80::1]",
            ),
            ("http://[febf:ffff::1]/", "private", "link_local_ipv6", "[febf:ffff::1]"),
            # IPv4-mapped IPv6 (both dotted-quad and hex forms)
            (
                "http://[::ffff:127.0.0.1]:8080/",
                "loopback",
                "ipv4_mapped_loopback",
                "[::ffff:7f00:1]",
            ),
            (
                "http://[::ffff:7f00:1]/",
                "loopback",
                "ipv4_mapped_loopback",
                "[::ffff:7f00:1]",
            ),
            (
                "http://[::ffff:0.0.0.0]/",
                "loopback",
                "ipv4_mapped_loopback",
                "[::ffff:0:0]",
            ),
            (
                "http://[::ffff:192.168.1.1]/",
                "private",
                "ipv4_mapped_private",
                "[::ffff:c0a8:101]",
            ),
            (
                "http://[::ffff:c0a8:0101]/",
                "private",
                "ipv4_mapped_private",
                "[::ffff:c0a8:101]",
            ),
            (
                "http://[::ffff:10.0.0.1]/",
                "private",
                "ipv4_mapped_private",
                "[::ffff:a00:1]",
            ),
            (
                "http://[::ffff:169.254.169.254]/",
                "private",
                "ipv4_mapped_private",
                "[::ffff:a9fe:a9fe]",
            ),
            (
                "http://[::ffff:100.64.0.1]/",
                "private",
                "ipv4_mapped_private",
                "[::ffff:6440:1]",
            ),
            # NAT64, RFC 8215 local-use NAT64, deprecated IPv4-compatible ::/96,
            # deprecated site-local fec0::/10, and 6to4 IPv6
            (
                "http://[64:ff9b::127.0.0.1]/",
                "loopback",
                "ipv4_mapped_loopback",
                "[64:ff9b::7f00:1]",
            ),
            (
                "http://[64:ff9b:1::127.0.0.1]/",
                "loopback",
                "ipv4_mapped_loopback",
                "[64:ff9b:1::7f00:1]",
            ),
            (
                "http://[64:ff9b:1::192.168.1.1]/",
                "private",
                "ipv4_mapped_private",
                "[64:ff9b:1::c0a8:101]",
            ),
            (
                "http://[64:ff9b:1::1]/",
                "loopback",
                "ipv4_mapped_loopback",
                "[64:ff9b:1::1]",
            ),
            (
                "http://[64:ff9b:1::93.184.216.34]/",
                "private",
                "ipv4_mapped_private",
                "[64:ff9b:1::5db8:d822]",
            ),
            (
                "http://[::127.0.0.1]/",
                "loopback",
                "ipv4_mapped_loopback",
                "[::7f00:1]",
            ),
            (
                "http://[::192.168.1.1]/",
                "private",
                "ipv4_mapped_private",
                "[::c0a8:101]",
            ),
            (
                "http://[::169.254.169.254]/",
                "private",
                "ipv4_mapped_private",
                "[::a9fe:a9fe]",
            ),
            (
                "http://[fec0::1]/",
                "private",
                "unique_local_ipv6",
                "[fec0::1]",
            ),
            (
                "http://[2002:7f00:0001::1]/",
                "loopback",
                "ipv4_mapped_loopback",
                "[2002:7f00:1::1]",
            ),
            # mDNS .local & intranet .internal / cloud metadata hostnames
            (
                "http://printer.local/",
                "private",
                "mdns_local_hostname",
                "printer.local",
            ),
            ("http://my-nas.local./", "private", "mdns_local_hostname", "my-nas.local"),
            (
                "http://corp.internal/api",
                "private",
                "intranet_internal_hostname",
                "corp.internal",
            ),
            (
                "http://metadata.google.internal/computeMetadata/v1/",
                "private",
                "link_local_metadata",
                "metadata.google.internal",
            ),
            (
                "http://router.home.arpa/",
                "private",
                "intranet_internal_hostname",
                "router.home.arpa",
            ),
            (
                "http://intranet/admin",
                "private",
                "intranet_internal_hostname",
                "intranet",
            ),
            # Authority spoofing: userinfo & backslash
            (
                "http://trusted.example.invalid@127.0.0.1:8080/",
                "loopback",
                "loopback_ipv4",
                "127.0.0.1",
            ),
            (
                "http://127.0.0.1\\@trusted.example.invalid/",
                "loopback",
                "loopback_ipv4",
                "127.0.0.1",
            ),
        ]

        cmds = [
            f"LNA 1 - - {to_hex(public_origin)} {to_hex(target)}"
            for target, *_ in blocked_targets
        ]
        results = self.run_json_session(*cmds)
        for idx, (target, exp_space, exp_class, exp_canon) in enumerate(
            blocked_targets
        ):
            res = results[idx]
            self.assertFalse(res["allowed"], f"MUST block {target}: {res}")
            self.assertEqual(res["initiator_space"], "public", target)
            self.assertEqual(res["target_space"], exp_space, target)
            self.assertEqual(res["target_classification"], exp_class, target)
            self.assertEqual(res["canonical_target_host"], exp_canon, target)
            self.assertNotIn("\u2014", str(res["reason_detail"]))

    def test_blocks_octal_hex_decimal_and_shorthand_obfuscated_ipv4(self) -> None:
        public_origin = "https://scanner.example.invalid/"
        obfuscated_cases = [
            # Octal
            ("http://0177.0.0.1/", "127.0.0.1", "loopback"),
            ("http://0177.00.00.01:8080/", "127.0.0.1", "loopback"),
            ("http://017700000001/", "127.0.0.1", "loopback"),
            ("http://012.0.0.1/", "10.0.0.1", "private"),
            ("http://0254.020.0.1/", "172.16.0.1", "private"),
            ("http://0300.0250.0.1/", "192.168.0.1", "private"),
            ("http://0251.0376.0251.0376/", "169.254.169.254", "private"),
            ("http://0144.0100.0.1/", "100.64.0.1", "private"),
            # Hex
            ("http://0x7f000001/", "127.0.0.1", "loopback"),
            ("http://0X7F.0x00.0x00.0x01/", "127.0.0.1", "loopback"),
            ("http://0x0/", "0.0.0.0", "loopback"),
            ("http://0x0a000001/", "10.0.0.1", "private"),
            ("http://0xc0a80101/", "192.168.1.1", "private"),
            ("http://0xa9fea9fe/", "169.254.169.254", "private"),
            ("http://0x64400001/", "100.64.0.1", "private"),
            # Decimal 32-bit integer
            ("http://2130706433/", "127.0.0.1", "loopback"),
            ("http://0/", "0.0.0.0", "loopback"),
            ("http://167772161/", "10.0.0.1", "private"),
            ("http://2886729729/", "172.16.0.1", "private"),
            ("http://3232235777/", "192.168.1.1", "private"),
            ("http://2852039166/", "169.254.169.254", "private"),
            ("http://1681915905/", "100.64.0.1", "private"),
            # Shorthand & mixed radix & trailing dot
            ("http://127.1/", "127.0.0.1", "loopback"),
            ("http://127.0.1/", "127.0.0.1", "loopback"),
            ("http://0x7f.1/", "127.0.0.1", "loopback"),
            ("http://0177.1/", "127.0.0.1", "loopback"),
            ("http://10.1/", "10.0.0.1", "private"),
            ("http://192.168.257/", "192.168.1.1", "private"),
            ("http://127.0.0.1./", "127.0.0.1", "loopback"),
        ]
        cmds = [
            f"LNA 1 - - {to_hex(public_origin)} {to_hex(target)}"
            for target, _, _ in obfuscated_cases
        ]
        # Malformed octal / overflow IPv4 must fail closed (invalid target), not public!
        malformed_targets = [
            "http://08.0.0.1/",
            "http://256.0.0.1/",
            "http://99999999999/",
            "http://[::1::2]/",
            "http://[::ffff:999.0.0.1]/",
        ]
        cmds.extend(
            f"LNA 1 - - {to_hex(public_origin)} {to_hex(t)}" for t in malformed_targets
        )

        results = self.run_json_session(*cmds)
        for idx, (target, exp_ip, exp_space) in enumerate(obfuscated_cases):
            res = results[idx]
            self.assertFalse(res["allowed"], f"MUST block obfuscated {target}: {res}")
            self.assertEqual(res["canonical_target_host"], exp_ip, target)
            self.assertEqual(res["target_space"], exp_space, target)
            self.assertTrue(res["target_was_obfuscated_ipv4"], target)

        for idx, target in enumerate(malformed_targets, start=len(obfuscated_cases)):
            res = results[idx]
            self.assertFalse(res["allowed"], target)
            self.assertEqual(res["decision"], "blocked_invalid_target", target)

    def test_allows_public_boundaries_local_to_local_private_to_same_private_and_allowlist(
        self,
    ) -> None:
        # 1. Public targets including exact CIDR edges & dot-boundary lookalikes
        public_targets = [
            "https://api.example.invalid/v1",
            "https://localhost.example.invalid/",
            "https://notlocalhost.invalid/",
            "https://local.example.invalid/",
            "https://internal.example.invalid/",
            "http://172.15.255.255/",
            "http://172.32.0.0/",
            "http://100.63.255.255/",
            "http://100.128.0.0/",
            "http://169.253.255.255/",
            "http://169.255.0.0/",
            "http://192.167.255.255/",
            "http://192.169.0.0/",
            "http://126.255.255.255/",
            "http://128.0.0.1/",
            "http://9.255.255.255/",
            "http://11.0.0.1/",
            "http://134744072/",  # 8.8.8.8 decimal
            "http://[2001:db8::1]/",
            "http://[fe7f::1]/",
            "http://[::ffff:93.184.216.34]/",
        ]
        cmds = [
            f"LNA 1 - - {to_hex('https://app.example.invalid/')} {to_hex(t)}"
            for t in public_targets
        ]
        pub_results = self.run_json_session(*cmds)
        for idx, t in enumerate(public_targets):
            self.assertTrue(pub_results[idx]["allowed"], f"FP on public {t}")
            self.assertEqual(pub_results[idx]["decision"], "allowed_public_target", t)

        # 2. Local-to-local, private-to-same-private, and privilege escalation blocks
        matrix = [
            # Local-to-local ALLOWED
            (
                "http://localhost:3000",
                "http://127.0.0.1:8080/api",
                True,
                "allowed_local_to_local",
            ),
            (
                "http://dev.localhost:5173",
                "http://[::1]:4000/",
                True,
                "allowed_local_to_local",
            ),
            (
                "http://127.0.0.1:3000",
                "http://localhost:9000/",
                True,
                "allowed_local_to_local",
            ),
            # Local-to-private ALLOWED
            (
                "http://localhost:3000",
                "http://192.168.1.50:8080/",
                True,
                "allowed_local_to_private",
            ),
            # Private-to-same-private ALLOWED
            (
                "http://192.168.1.10:3000",
                "http://192.168.1.1/api",
                True,
                "allowed_private_to_same_private",
            ),
            (
                "http://192.168.1.10/",
                "http://[::ffff:192.168.1.20]/",
                True,
                "allowed_private_to_same_private",
            ),
            (
                "http://10.0.0.5/",
                "http://10.20.30.40/",
                True,
                "allowed_private_to_same_private",
            ),
            (
                "http://172.16.0.5/",
                "http://172.20.0.10/",
                True,
                "allowed_private_to_same_private",
            ),
            (
                "http://100.64.0.5/",
                "http://100.100.1.2/",
                True,
                "allowed_private_to_same_private",
            ),
            (
                "http://[fd12:3456:789a::1]/",
                "http://[fd12:3456:789a::2]/",
                True,
                "allowed_private_to_same_private",
            ),
            (
                "http://printer.local/",
                "http://scanner.local/",
                True,
                "allowed_private_to_same_private",
            ),
            (
                "http://portal.corp.internal/",
                "http://api.corp.internal/",
                True,
                "allowed_private_to_same_private",
            ),
            # Private-to-loopback MUST BE BLOCKED!
            (
                "http://192.168.1.10/",
                "http://127.0.0.1:9222/",
                False,
                "blocked_private_to_loopback",
            ),
            (
                "http://10.0.0.5/",
                "http://localhost:8080/",
                False,
                "blocked_private_to_loopback",
            ),
            (
                "http://printer.local/",
                "http://0.0.0.0:8000/",
                False,
                "blocked_private_to_loopback",
            ),
            # Cross-private / cloud metadata isolation MUST BE BLOCKED!
            (
                "http://192.168.1.10/",
                "http://169.254.169.254/latest/meta-data/",
                False,
                "blocked_cross_private_scope",
            ),
            (
                "http://10.0.0.5/",
                "http://169.254.169.254/",
                False,
                "blocked_cross_private_scope",
            ),
            (
                "http://192.168.1.10/",
                "http://10.0.0.1/",
                False,
                "blocked_cross_private_scope",
            ),
            (
                "http://app.corp.internal/",
                "http://metadata.google.internal/",
                False,
                "blocked_cross_private_scope",
            ),
            (
                "http://[fd11:0000:0001::1]/",
                "http://[fd22:0000:0002::1]/",
                False,
                "blocked_cross_private_scope",
            ),
            # Blob and opaque initiators MUST BE BLOCKED!
            (
                "blob:https://evil.example.invalid/550e8400-e29b-41d4-a716-446655440000",
                "http://127.0.0.1:8080/",
                False,
                "blocked_public_to_loopback",
            ),
            (
                "data:text/html,hello",
                "http://127.0.0.1:8080/",
                False,
                "blocked_opaque_to_local_or_private",
            ),
            (
                "about:blank",
                "http://192.168.1.1/",
                False,
                "blocked_opaque_to_local_or_private",
            ),
            ("null", "http://127.0.0.1/", False, "blocked_opaque_to_local_or_private"),
            # Backslash authority confusion MUST fail closed in both initiator & target!
            (
                "http://localhost\\@evil.example.invalid/",
                "http://127.0.0.1:9222/",
                False,
                "blocked_opaque_to_local_or_private",
            ),
            (
                "https://evil.example.invalid/",
                "http://evil.example.invalid\\@127.0.0.1/",
                False,
                "blocked_invalid_target",
            ),
            (
                "https://evil.example.invalid/",
                "http://127.0.0.1\\@evil.example.invalid/",
                False,
                "blocked_public_to_loopback",
            ),
            (
                "http://localhost:3000/",
                "http://127.0.0.1\\@evil.example.invalid/",
                False,
                "blocked_invalid_target",
            ),
        ]
        res_matrix = self.run_json_session(
            *(f"LNA 1 - - {to_hex(init)} {to_hex(tgt)}" for init, tgt, _, _ in matrix)
        )
        for idx, (init, tgt, exp_allow, exp_dec) in enumerate(matrix):
            self.assertEqual(res_matrix[idx]["allowed"], exp_allow, f"{init} -> {tgt}")
            self.assertEqual(res_matrix[idx]["decision"], exp_dec, f"{init} -> {tgt}")

        # 3. Per-origin developer allowlist (exact scheme + host + port)
        allow_csv = to_hex(
            "https://ide.example.invalid,https://studio.example.invalid:8443"
        )
        allow_pair_csv = to_hex("https://scoped.example.invalid|http://127.0.0.1:3000")
        allow_cases = [
            # Exact origin match (default port 443 normalized, uppercase host)
            (
                1,
                allow_csv,
                "-",
                "https://IDE.Example.Invalid:443/app",
                "http://127.0.0.1:8080/",
                True,
                "allowed_by_developer_allowlist",
            ),
            (
                1,
                allow_csv,
                "-",
                "https://studio.example.invalid:8443/run",
                "http://192.168.1.50/",
                True,
                "allowed_by_developer_allowlist",
            ),
            # Scheme/port/subdomain mismatch MUST stay blocked!
            (
                1,
                allow_csv,
                "-",
                "http://ide.example.invalid/app",
                "http://127.0.0.1:8080/",
                False,
                "blocked_public_to_loopback",
            ),
            (
                1,
                allow_csv,
                "-",
                "https://ide.example.invalid:8443/app",
                "http://127.0.0.1:8080/",
                False,
                "blocked_public_to_loopback",
            ),
            (
                1,
                allow_csv,
                "-",
                "https://sub.ide.example.invalid/app",
                "http://127.0.0.1:8080/",
                False,
                "blocked_public_to_loopback",
            ),
            (
                1,
                allow_csv,
                "-",
                "https://evil-ide.example.invalid/app",
                "http://127.0.0.1:8080/",
                False,
                "blocked_public_to_loopback",
            ),
            # Scoped initiator->target pair allows ONLY that target origin!
            (
                1,
                "-",
                allow_pair_csv,
                "https://scoped.example.invalid/dev",
                "http://127.0.0.1:3000/api",
                True,
                "allowed_by_developer_allowlist",
            ),
            (
                1,
                "-",
                allow_pair_csv,
                "https://scoped.example.invalid/dev",
                "http://127.0.0.1:9222/json",
                False,
                "blocked_public_to_loopback",
            ),
            (
                1,
                "-",
                allow_pair_csv,
                "https://scoped.example.invalid/dev",
                "http://169.254.169.254/",
                False,
                "blocked_public_to_private",
            ),
            # Backslash-confused initiator MUST NOT match developer allowlist!
            (
                1,
                allow_csv,
                "-",
                "https://ide.example.invalid\\@evil.invalid/app",
                "http://127.0.0.1:8080/",
                False,
                "blocked_opaque_to_local_or_private",
            ),
            # Policy disabled allows local target explicitly
            (
                0,
                "-",
                "-",
                "https://shop.example.invalid/",
                "http://127.0.0.1:8080/",
                True,
                "allowed_policy_disabled",
            ),
        ]
        res_allow = self.run_json_session(
            *(
                f"LNA {en} {ao} {ap} {to_hex(init)} {to_hex(tgt)}"
                for en, ao, ap, init, tgt, _, _ in allow_cases
            )
        )
        for idx, (_, _, _, init, tgt, exp_allow, exp_dec) in enumerate(allow_cases):
            self.assertEqual(res_allow[idx]["allowed"], exp_allow, f"{init} -> {tgt}")
            self.assertEqual(res_allow[idx]["decision"], exp_dec, f"{init} -> {tgt}")


class RefererPrivacyTrimmerTest(PrivacyShieldsV2ProbeBase):
    def test_cross_site_strict_origin_and_no_cross_site_mode(self) -> None:
        cases = [
            # Standard cross-site -> strict origin
            (
                "strict_origin",
                "https://alice:secret@Blog.Example.Invalid:443/private/post/42?q=health&fbclid=1#section",
                "https://news.other.invalid/story",
                "https://blog.example.invalid/",
                "trimmed_to_origin",
                False,
            ),
            # Non-default port preserved on cross-site origin
            (
                "strict_origin",
                "https://app.example.invalid:8443/account/settings?tab=billing",
                "https://docs.other.invalid/",
                "https://app.example.invalid:8443/",
                "trimmed_to_origin",
                False,
            ),
            # Multi-label public suffix: alpha.co.uk -> beta.co.uk is CROSS-SITE!
            (
                "strict_origin",
                "https://alpha.co.uk/private/invoice?id=9",
                "https://beta.co.uk/page",
                "https://alpha.co.uk/",
                "trimmed_to_origin",
                False,
            ),
            # Shared-hosting PSL: alice.github.io -> bob.github.io is CROSS-SITE!
            (
                "strict_origin",
                "https://alice.github.io/draft/notes",
                "https://bob.github.io/",
                "https://alice.github.io/",
                "trimmed_to_origin",
                False,
            ),
            # HTTP -> HTTPS upgrade cross-site: origin allowed in default mode
            (
                "strict_origin",
                "http://legacy.example.invalid:80/secret/path?k=1",
                "https://secure.other.invalid/",
                "http://legacy.example.invalid/",
                "trimmed_to_origin",
                False,
            ),
            # HTTP -> HTTPS scheme upgrade on same domain is schemefully cross-site
            (
                "strict_origin",
                "http://same-site.invalid/private/page?k=1",
                "https://same-site.invalid/next",
                "http://same-site.invalid/",
                "trimmed_to_origin",
                False,
            ),
            (
                "no_cross_site",
                "http://same-site.invalid/private/page?k=1",
                "https://same-site.invalid/next",
                "",
                "stripped_cross_site_strict",
                False,
            ),
            # Strict "No cross-site referer" mode strips cross-site completely!
            (
                "no_cross_site",
                "https://blog.example.invalid/post/42",
                "https://other.invalid/page",
                "",
                "stripped_cross_site_strict",
                False,
            ),
            # Strict "No cross-site referer" STILL preserves sanitized same-site!
            (
                "no_cross_site",
                "https://www.example.invalid/search?q=privacy&fbclid=abc#top",
                "https://shop.example.invalid/cart",
                "https://www.example.invalid/search?q=privacy",
                "sanitized_same_site",
                True,
            ),
            # Never send referer mode strips even same-site
            (
                "never",
                "https://www.example.invalid/a",
                "https://www.example.invalid/b",
                "",
                "stripped_by_policy",
                False,
            ),
        ]
        results = self.run_json_session(
            *(
                f"REFERER {mode} 1 1 - {to_hex(src)} {to_hex(dst)}"
                for mode, src, dst, *_ in cases
            )
        )
        for idx, (_, src, dst, exp_ref, exp_act, exp_same) in enumerate(cases):
            res = results[idx]
            self.assertEqual(res["referer"], exp_ref, f"{src} -> {dst}: {res}")
            self.assertEqual(res["action"], exp_act, f"{src} -> {dst}: {res}")
            self.assertEqual(res["is_same_site"], exp_same, f"{src} -> {dst}: {res}")

        # Verify credentials, fragment, and path/query flags on case 0
        self.assertTrue(results[0]["stripped_credentials"])
        self.assertTrue(results[0]["stripped_fragment"])
        self.assertTrue(results[0]["stripped_path_and_query"])

    def test_downgrade_tracker_hops_non_http_and_injection_strip_completely(
        self,
    ) -> None:
        cases = [
            # HTTPS -> HTTP downgrade (cross-site AND same-site!)
            (
                "-",
                "https://bank.example.invalid/account/balance",
                "http://other.invalid/banner",
                "stripped_downgrade",
            ),
            (
                "-",
                "https://bank.example.invalid/account/balance",
                "http://bank.example.invalid/legacy",
                "stripped_downgrade",
            ),
            # Known bounce-tracker / ad-network hops (source OR destination)
            (
                "-",
                "https://l.facebook.com/l.php?u=https%3A%2F%2Fnews.example.invalid",
                "https://news.example.invalid/article",
                "stripped_tracker_hop",
            ),
            (
                "-",
                "https://adclick.g.doubleclick.net/aclk?sa=L",
                "https://shop.example.invalid/item",
                "stripped_tracker_hop",
            ),
            (
                "-",
                "https://news.example.invalid/medical-guide",
                "https://pagead2.googlesyndication.com/pagead/js",
                "stripped_tracker_hop",
            ),
            (
                "-",
                "https://news.example.invalid/story",
                "https://t.co/xyz123",
                "stripped_tracker_hop",
            ),
            # Custom extra tracker host (dot-boundary matched)
            (
                to_hex("bounce.custom-ad.invalid"),
                "https://click.bounce.custom-ad.invalid/r",
                "https://shop.example.invalid/",
                "stripped_tracker_hop",
            ),
            # Non-HTTP(S) sources
            (
                "-",
                "file:///C:/Users/Alice/Desktop/taxes.html",
                "https://example.invalid/",
                "stripped_non_http_source",
            ),
            (
                "-",
                "chrome://settings/passwords",
                "https://example.invalid/",
                "stripped_non_http_source",
            ),
            (
                "-",
                "chrome-extension://abcdefghijklmnop/popup.html",
                "https://example.invalid/",
                "stripped_non_http_source",
            ),
            (
                "-",
                "about:blank",
                "https://example.invalid/",
                "stripped_non_http_source",
            ),
            (
                "-",
                "data:text/html,<h1>hi</h1>",
                "https://example.invalid/",
                "stripped_non_http_source",
            ),
            (
                "-",
                "blob:https://app.example.invalid/550e8400-e29b-41d4-a716-446655440000",
                "https://example.invalid/",
                "stripped_non_http_source",
            ),
            (
                "-",
                "ftp://files.example.invalid/pub/a.txt",
                "https://example.invalid/",
                "stripped_non_http_source",
            ),
            # Non-HTTP(S) destinations
            (
                "-",
                "https://example.invalid/contact",
                "mailto:help@example.invalid",
                "stripped_non_http_destination",
            ),
            # CRLF, NUL, percent-encoded CRLF, authority backslash injection
            (
                "-",
                "https://example.invalid/a\r\nX-Evil: 1",
                "https://example.invalid/b",
                "stripped_invalid_or_unsafe",
            ),
            (
                "-",
                "https://example.invalid/a%0d%0aX-Evil:1",
                "https://example.invalid/b",
                "stripped_invalid_or_unsafe",
            ),
            (
                "-",
                "https://evil.invalid\\@example.invalid/a",
                "https://example.invalid/b",
                "stripped_invalid_or_unsafe",
            ),
        ]
        results = self.run_json_session(
            *(
                f"REFERER strict_origin 1 1 {extra} {to_hex(src)} {to_hex(dst)}"
                for extra, src, dst, _ in cases
            )
        )
        for idx, (_, src, dst, exp_act) in enumerate(cases):
            self.assertEqual(results[idx]["referer"], "", f"{src} -> {dst}")
            self.assertEqual(results[idx]["action"], exp_act, f"{src} -> {dst}")

        self.assertTrue(results[0]["is_downgrade"])
        self.assertTrue(results[1]["is_downgrade"])
        self.assertTrue(results[2]["matched_tracker_hop"])

    def test_same_site_sanitizes_credentials_fragments_and_tracking_params(
        self,
    ) -> None:
        cases = [
            # Clean same-site kept verbatim
            (
                "https://shop.example.invalid/items?cat=books&page=2",
                "https://shop.example.invalid/item/42",
                "https://shop.example.invalid/items?cat=books&page=2",
                "kept_same_site",
                False,
                False,
                0,
            ),
            # Subdomain same-site strips creds, fragment, and tracking params
            # (including percent-encoded %66bclid and UTM_SOURCE)
            (
                "https://alice:pw123@News.Example.Co.Uk:443/story/9"
                "?q=climate&fbclid=IwAR1&gclid=Cj0&%66bclid=enc&UTM_SOURCE=mail"
                "&page=3#comments",
                "https://sport.example.co.uk/scores",
                "https://news.example.co.uk/story/9?q=climate&page=3",
                "sanitized_same_site",
                True,
                True,
                4,
            ),
            # All query params stripped -> no trailing '?'
            (
                "https://docs.example.invalid/guide?fbclid=1&utm_campaign=launch&mc_eid=9#top",
                "https://docs.example.invalid/next",
                "https://docs.example.invalid/guide",
                "sanitized_same_site",
                False,
                True,
                3,
            ),
            # '@' in path is NOT credentials
            (
                "https://docs.example.invalid/@author/manual?gclid=1&lang=en",
                "https://docs.example.invalid/@author/toc",
                "https://docs.example.invalid/@author/manual?lang=en",
                "sanitized_same_site",
                False,
                False,
                1,
            ),
        ]
        results = self.run_json_session(
            *(
                f"REFERER strict_origin 1 1 - {to_hex(src)} {to_hex(dst)}"
                for src, dst, *_ in cases
            )
        )
        for idx, (
            _src,
            _dst,
            exp_ref,
            exp_act,
            exp_cred,
            exp_frag,
            exp_stripped,
        ) in enumerate(cases):
            res = results[idx]
            self.assertEqual(res["referer"], exp_ref, f"case {idx}: {res}")
            self.assertEqual(res["action"], exp_act, f"case {idx}: {res}")
            self.assertTrue(res["is_same_site"], f"case {idx}")
            self.assertEqual(res["stripped_credentials"], exp_cred, f"case {idx}")
            self.assertEqual(res["stripped_fragment"], exp_frag, f"case {idx}")
            self.assertEqual(
                res["stripped_tracking_params"], exp_stripped, f"case {idx}"
            )

        # Dot-boundary check on tracker host helper (no substring false positives!)
        check_lines = self.run_session(
            f"IS_TRACKER_HOST {to_hex('doubleclick.net')}",
            f"IS_TRACKER_HOST {to_hex('adclick.g.doubleclick.net')}",
            f"IS_TRACKER_HOST {to_hex('notdoubleclick.net')}",
            f"IS_TRACKER_HOST {to_hex('doubleclick.net.example.invalid')}",
            f"IS_TRACKER_PARAM {to_hex('fbclid')}",
            f"IS_TRACKER_PARAM {to_hex('%66bclid')}",
            f"IS_TRACKER_PARAM {to_hex('utm_medium')}",
            f"IS_TRACKER_PARAM {to_hex('page')}",
        )
        self.assertEqual(check_lines, ["1", "1", "0", "0", "1", "1", "1", "0"])

    def test_etld1_registrable_domain_extraction(self) -> None:
        cases = [
            ("https://a.b.example.invalid/path", "example.invalid"),
            ("https://news.bbc.co.uk./sport", "bbc.co.uk"),
            ("https://sub.alice.github.io/blog", "alice.github.io"),
            ("https://co.uk/", ""),
            ("https://github.io/", ""),
            ("https://127.0.0.1:8080/", "127.0.0.1"),
            ("https://[::1]:8443/", "[::1]"),
            ("localhost", "localhost"),
        ]
        lines = self.run_session(*(f"ETLD1 {to_hex(raw)}" for raw, _ in cases))
        for idx, (raw, expected) in enumerate(cases):
            self.assertEqual(from_hex(lines[idx]), expected, raw)


class BounceTrackerLedgerTest(PrivacyShieldsV2ProbeBase):
    def test_bounce_detection_deduplication_grace_window_and_anti_reset(self) -> None:
        grace_ms = 45 * 60 * 1000  # 45 minutes
        ttl_ms = 45 * 24 * 60 * 60 * 1000  # 45 days
        results = self.run_json_session(
            f"LEDGER_INIT 3000 {grace_ms} {ttl_ms} 1024",
            # Stateful brief bounce (< 3s) on subdomain a.tracker.co.uk at t=1000
            f"LEDGER_HOP 1000 150 1 0 1 {to_hex('https://news-site.invalid/')} "
            f"{to_hex('https://a.tracker.co.uk/redir')} {to_hex('https://shop-store.invalid/')}",
            # Second bounce on subdomain b.tracker.co.uk at t=40m: must dedup & NOT reset grace!
            f"LEDGER_HOP {1000 + 40 * 60 * 1000} 2999 1 0 1 {to_hex('https://blog-site.invalid/')} "
            f"{to_hex('https://b.tracker.co.uk/jump')} {to_hex('https://merchant-site.invalid/')}",
            # Boundary dwell == 3000ms (NOT < 3s) -> ignored_long_dwell
            f"LEDGER_HOP 2000 3000 1 0 1 {to_hex('https://news-site.invalid/')} "
            f"{to_hex('https://slow-hop.invalid/')} {to_hex('https://shop-store.invalid/')}",
            # Stateless redirect -> ignored_stateless
            f"LEDGER_HOP 2000 50 0 0 1 {to_hex('https://news-site.invalid/')} "
            f"{to_hex('https://stateless-hop.invalid/')} {to_hex('https://shop-store.invalid/')}",
            # Same-site redirect (apex -> www) -> ignored_same_site_redirect
            f"LEDGER_HOP 2000 20 1 0 1 {to_hex('https://news-site.invalid/')} "
            f"{to_hex('https://shop-store.invalid/')} {to_hex('https://www.shop-store.invalid/home')}",
            # First-party outbound redirect (initiator_site == hop_site) -> ignored_same_site_redirect
            f"LEDGER_HOP 2000 20 1 0 1 {to_hex('https://site-a.invalid/page')} "
            f"{to_hex('https://out.site-a.invalid/go')} {to_hex('https://site-b.invalid/')}",
            # Empty initiator_url (e.g. link clicked from email app) STILL eligible for bounce detection!
            f"LEDGER_HOP 1000 120 1 0 1 - "
            f"{to_hex('https://click.mail-bounce.invalid/r')} {to_hex('https://shop-store.invalid/')}",
            # Non-redirect navigation -> ignored_not_redirect
            f"LEDGER_HOP 2000 20 1 0 0 {to_hex('https://news-site.invalid/')} "
            f"{to_hex('https://direct-hop.invalid/')} {to_hex('https://shop-store.invalid/')}",
            # Negative dwell, bare public suffix, and non-HTTP(S) hop -> ignored_invalid
            f"LEDGER_HOP 2000 -5 1 0 1 {to_hex('https://news-site.invalid/')} "
            f"{to_hex('https://bad-dwell.invalid/')} {to_hex('https://shop-store.invalid/')}",
            f"LEDGER_HOP 2000 100 1 0 1 {to_hex('https://news-site.invalid/')} "
            f"{to_hex('https://co.uk/')} {to_hex('https://shop-store.invalid/')}",
            f"LEDGER_HOP 2000 100 1 0 1 {to_hex('https://news-site.invalid/')} "
            f"{to_hex('about:blank')} {to_hex('https://shop-store.invalid/')}",
            # Direct user interaction flag on RedirectHopEvent -> ignored_user_engaged
            f"LEDGER_HOP 2000 100 1 1 1 {to_hex('https://news-site.invalid/')} "
            f"{to_hex('https://captcha-gate.invalid/')} {to_hex('https://shop-store.invalid/')}",
            # 1 ms BEFORE grace window expires -> empty
            f"LEDGER_COLLECT {1000 + grace_ms - 1} 1",
            # Non-destructive peek at exact grace window -> 1 deduplicated candidate
            f"LEDGER_COLLECT {1000 + grace_ms} 0",
            # Destructive collect at exact grace window -> consumes pending bounce
            f"LEDGER_COLLECT {1000 + grace_ms} 1",
            # Subsequent collect -> empty (no duplicate purge)
            f"LEDGER_COLLECT {1000 + grace_ms + 5000} 1",
        )

        self.assertEqual(results[1]["outcome"], "recorded_bounce")
        self.assertEqual(results[1]["tracked_count"], 1)
        self.assertEqual(results[2]["outcome"], "recorded_bounce")
        self.assertEqual(
            results[2]["tracked_count"], 1
        )  # deduplicated to tracker.co.uk!
        self.assertEqual(results[3]["outcome"], "ignored_long_dwell")
        self.assertEqual(results[4]["outcome"], "ignored_stateless")
        self.assertEqual(results[5]["outcome"], "ignored_same_site_redirect")
        self.assertEqual(results[6]["outcome"], "ignored_same_site_redirect")
        self.assertEqual(results[7]["outcome"], "recorded_bounce")
        self.assertEqual(results[7]["tracked_count"], 2)
        self.assertEqual(results[8]["outcome"], "ignored_not_redirect")
        self.assertEqual(results[9]["outcome"], "ignored_invalid")
        self.assertEqual(results[10]["outcome"], "ignored_invalid")
        self.assertEqual(results[11]["outcome"], "ignored_invalid")
        self.assertEqual(results[12]["outcome"], "ignored_user_engaged")

        self.assertEqual(results[13]["candidates"], [])

        peek = results[14]["candidates"]
        self.assertEqual(len(peek), 2)
        self.assertEqual(peek[0]["site"], "mail-bounce.invalid")
        self.assertEqual(peek[0]["registrable_origin"], "https://mail-bounce.invalid")
        self.assertEqual(peek[1]["site"], "tracker.co.uk")
        self.assertEqual(peek[1]["registrable_origin"], "https://tracker.co.uk")
        self.assertEqual(peek[1]["first_bounce_ms"], 1000)
        self.assertEqual(peek[1]["last_bounce_ms"], 1000 + 40 * 60 * 1000)
        self.assertEqual(peek[1]["bounce_count"], 2)
        self.assertEqual(results[14]["pending_count"], 2)

        collected = results[15]["candidates"]
        self.assertEqual(len(collected), 2)
        self.assertEqual(
            [c["site"] for c in collected], ["mail-bounce.invalid", "tracker.co.uk"]
        )
        self.assertEqual(results[15]["pending_count"], 0)
        # captcha-gate.invalid interaction stamp stays tracked until TTL expires
        self.assertEqual(results[15]["tracked_count"], 1)

        self.assertEqual(results[16]["candidates"], [])

    def test_user_interaction_cancels_purge_and_expires_cleanly_after_ttl(self) -> None:
        grace_ms = 45 * 60 * 1000
        ttl_ms = 10 * 24 * 60 * 60 * 1000  # 10 days for crisp test math
        t0 = 1_000_000

        results = self.run_json_session(
            f"LEDGER_INIT 3000 {grace_ms} {ttl_ms} 1024",
            # 1. User interacts with login.sso-auth.invalid at t0
            f"LEDGER_INTERACT {t0} {to_hex('https://login.sso-auth.invalid/')}",
            # 2. Stateful bounce on auth.sso-auth.invalid before TTL -> ignored_user_engaged
            f"LEDGER_HOP {t0 + 60_000} 200 1 0 1 {to_hex('https://app-client.invalid/')} "
            f"{to_hex('https://auth.sso-auth.invalid/cb')} {to_hex('https://app-client.invalid/home')}",
            # 3. Bounce FIRST on pay-gw.invalid at t0, then user engages during grace window
            f"LEDGER_HOP {t0} 250 1 0 1 {to_hex('https://shop-store.invalid/')} "
            f"{to_hex('https://checkout.pay-gw.invalid/go')} {to_hex('https://shop-store.invalid/done')}",
            f"LEDGER_INTERACT {t0 + 10 * 60 * 1000} {to_hex('https://pay-gw.invalid/receipt')}",
            # Collect after grace window -> neither sso-auth nor pay-gw is purged!
            f"LEDGER_COLLECT {t0 + grace_ms + 1000} 1",
            # 4. Advance past interaction TTL (t0 + ttl_ms): sso-auth interaction expires cleanly!
            f"LEDGER_EXPIRE {t0 + ttl_ms}",
            f"LEDGER_STATUS {t0 + ttl_ms} {to_hex('https://sso-auth.invalid/')}",
            # Now a new stateful bounce on auth.sso-auth.invalid IS recorded!
            f"LEDGER_HOP {t0 + ttl_ms + 1000} 120 1 0 1 {to_hex('https://news-site.invalid/')} "
            f"{to_hex('https://auth.sso-auth.invalid/track')} {to_hex('https://shop-store.invalid/')}",
            f"LEDGER_COLLECT {t0 + ttl_ms + 1000 + grace_ms} 1",
            # 5. Allowlist exempts and cancels pending bounce immediately
            f"LEDGER_HOP {t0 + ttl_ms + 2000} 100 1 0 1 {to_hex('https://a.invalid/')} "
            f"{to_hex('https://sub.corp-id.invalid/go')} {to_hex('https://b.invalid/')}",
            f"LEDGER_ALLOW_ADD {to_hex('https://corp-id.invalid/')}",
            f"LEDGER_HOP {t0 + ttl_ms + 3000} 100 1 0 1 {to_hex('https://a.invalid/')} "
            f"{to_hex('https://login.corp-id.invalid/go')} {to_hex('https://b.invalid/')}",
            f"LEDGER_COLLECT {t0 + ttl_ms + 3000 + grace_ms} 1",
            f"LEDGER_ALLOW_REMOVE {to_hex('corp-id.invalid')}",
            f"LEDGER_HOP {t0 + ttl_ms + 4000} 100 1 0 1 {to_hex('https://a.invalid/')} "
            f"{to_hex('https://login.corp-id.invalid/go')} {to_hex('https://b.invalid/')}",
        )

        self.assertTrue(results[1]["recorded"])
        self.assertEqual(results[2]["outcome"], "ignored_user_engaged")
        self.assertEqual(results[3]["outcome"], "recorded_bounce")
        self.assertTrue(results[4]["recorded"])
        self.assertEqual(results[4]["pending_count"], 0)
        self.assertEqual(results[5]["candidates"], [])

        # sso-auth expired at t0 + ttl_ms (pay-gw was touched at t0 + 10m so still active)
        self.assertEqual(results[6]["expired_count"], 1)
        self.assertFalse(results[7]["has_interaction"])

        # Expired sso-auth now gets caught and purged after grace window
        self.assertEqual(results[8]["outcome"], "recorded_bounce")
        self.assertEqual(len(results[9]["candidates"]), 1)
        self.assertEqual(results[9]["candidates"][0]["site"], "sso-auth.invalid")

        # Allowlist cancels pending bounce and blocks future recording until removed
        self.assertEqual(results[10]["outcome"], "recorded_bounce")
        self.assertTrue(results[11]["added"])
        self.assertEqual(results[11]["pending_count"], 0)
        self.assertEqual(results[12]["outcome"], "ignored_allowlisted")
        self.assertEqual(results[13]["candidates"], [])
        self.assertTrue(results[14]["removed"])
        self.assertEqual(results[15]["outcome"], "recorded_bounce")

    def test_bounded_ledger_cap_1024_and_clock_skew_safety(self) -> None:
        grace_ms = 45 * 60 * 1000
        ttl_ms = 45 * 24 * 60 * 60 * 1000
        # Caller asking for 999999 must be clamped to kMaxTrackedSites = 1024.
        results = self.run_json_session(
            f"LEDGER_INIT 3000 {grace_ms} {ttl_ms} 999999",
            # Flood 1500 distinct bounce tracker domains!
            "LEDGER_FLOOD 1500 10000 100",
            # Clock moving backwards (now_ms < first_bounce_ms) must NEVER purge or underflow!
            "LEDGER_COLLECT 5000 1",
            # After grace window elapses for all 1024 survivors, collect returns 1024 deduplicated entries!
            f"LEDGER_COLLECT {10000 + 1500 * 1000 + grace_ms} 1",
        )

        self.assertEqual(results[0]["max_tracked_sites"], 1024)
        self.assertEqual(results[1]["recorded_count"], 1500)
        self.assertEqual(results[1]["tracked_count"], 1024)
        self.assertEqual(results[1]["max_observed_tracked"], 1024)
        self.assertEqual(results[2]["candidates"], [])
        self.assertEqual(len(results[3]["candidates"]), 1024)
        self.assertEqual(results[3]["tracked_count"], 0)
        self.assertEqual(results[3]["pending_count"], 0)
        # Verify strictly sorted & unique sites
        sites = [c["site"] for c in results[3]["candidates"]]
        self.assertEqual(sites, sorted(set(sites)))


if __name__ == "__main__":
    unittest.main()
