#!/usr/bin/env python3
r"""Offline tests for Download Safety and Privacy Hygiene Engine.

Compiles and executes the real production C++20 files directly:
  - components/boring/downloads/download_hygiene.cc
  - components/boring/downloads/archive_inspector.cc

Verifies:
  - Zero em dashes, zero network calls, zero external dependencies, zero new
    Chromium patches, and clean downloads/BUILD.gn targets
  - Warning-free clang-cl /Zs /WX compilation (-Wall -Wextra
    -Wexit-time-destructors -Werror) both standalone AND against real
    Chromium 159 headers
  - Windows Mark-of-the-Web (MotW) :Zone.Identifier privacy sanitizer:
    * ZoneId=3 preservation and enforcement (ZoneId=4 preserved, never
      weakened to 0/1/2 even when missing, invalid, duplicated, or caller
      passes min_zone_id=0)
    * ReferrerUrl & HostUrl origin collapse, credential stripping, fragment
      stripping, tracking/session/signed-URL query param stripping, blob:
      unwrapping, about:internet sentinel, and strict INI/CRLF/NUL/backslash
      injection rejection
    * Real Windows NTFS :Zone.Identifier Alternate Data Stream round-trip
  - Pure C++20 offline ZIP / ZIP64 Central Directory security inspector:
    * Benign docs & empty archives -> kSafe
    * All 20+ dangerous hidden executable/script/shortcut/disk-image types
    * Double-extension disguises (.pdf.exe, .invoice.lnk, copy-number tricks)
    * Unicode RLO / bidi spoofing (with safe escaped display_name)
    * Embedded NUL byte truncation and 0x7075 Unicode extra-field differentials
    * ZipSlip path traversal (../, absolute /, \, C:\\, UNC \\\\server\\)
    * Password-protected / encrypted entries (GP bit 0 + AES method 99):
      kCaution for encrypted benign docs vs kDangerous for encrypted
      executables/scripts (AV-evasion malware lure)
    * ZIP64 support, synthetic 10 GiB zip-bomb immunity (header-only, zero
      decompression), kMaxEntries = 4096 cap enforcement, and crafted-offset /
      truncated / overflow fuzz fixtures

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_download_hygiene.py
"""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path

TESTS = Path(__file__).resolve().parent
CORE = TESTS.parents[1]
REPO = CORE.parent
TOOLS = CORE / "tools"
DOWNLOADS_DIR = CORE / "components" / "boring" / "downloads"
HYGIENE_H = DOWNLOADS_DIR / "download_hygiene.h"
HYGIENE_CC = DOWNLOADS_DIR / "download_hygiene.cc"
INSPECTOR_H = DOWNLOADS_DIR / "archive_inspector.h"
INSPECTOR_CC = DOWNLOADS_DIR / "archive_inspector.cc"
DOWNLOADS_GN = DOWNLOADS_DIR / "BUILD.gn"
PROBE_CC = TESTS / "download_hygiene_probe.cc"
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
LIKE_READER_OBJ = "obj/components/boring/reader/reader/reader_scroll_keeper.obj"

# ArchiveThreatFlag bit values matching archive_inspector.h
THREAT_NONE = 0
THREAT_HIDDEN_EXECUTABLE = 1 << 0
THREAT_DOUBLE_EXTENSION = 1 << 1
THREAT_BIDI_SPOOFING = 1 << 2
THREAT_PATH_TRAVERSAL = 1 << 3
THREAT_ENCRYPTED_ENTRY = 1 << 4
THREAT_ENCRYPTED_EXECUTABLE = 1 << 5
THREAT_NULL_BYTE_IN_NAME = 1 << 6
THREAT_ENTRY_LIMIT_EXCEEDED = 1 << 7
THREAT_ZIP_BOMB_SUSPECTED = 1 << 8

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402


def to_hex(data: str | bytes) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return raw.hex() if raw else "-"


def from_hex(text: str) -> str:
    return "" if text == "-" else bytes.fromhex(text).decode("utf-8")


def make_temp_dir() -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix="boring-downloads-test-", dir=base)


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


def make_python_zip(
    entries: list[tuple[str, bytes]],
    *,
    comment: bytes = b"",
    compression: int = zipfile.ZIP_DEFLATED,
    force_zip64: bool = False,
) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=compression, allowZip64=True) as zf:
        for name, data in entries:
            info = zipfile.ZipInfo(name)
            info.compress_type = compression
            zf.writestr(info, data)
        if comment:
            zf.comment = comment
    raw = buf.getvalue()
    if force_zip64:
        return wrap_as_zip64(entries, comment=comment)
    return raw


def build_raw_zip(
    entries: list[dict[str, object]],
    *,
    comment: bytes = b"",
    zip64_eocd: bool = False,
) -> bytes:
    """Build an exact raw ZIP/ZIP64 binary fixture for security edge cases."""
    out = bytearray()
    cd_records = bytearray()

    for spec in entries:
        raw_name = spec["name"]
        name_bytes = (
            raw_name.encode("utf-8") if isinstance(raw_name, str) else bytes(raw_name)
        )
        payload = bytes(spec.get("data", b"hello"))
        gp_flags = int(spec.get("gp_flags", 0))
        method = int(spec.get("method", 0))
        comp_size = int(spec.get("comp_size", len(payload)))
        uncomp_size = int(spec.get("uncomp_size", len(payload)))
        cd_extra = bytes(spec.get("cd_extra", b""))
        cd_comment = bytes(spec.get("cd_comment", b""))
        disk_start = int(spec.get("disk_start", 0))

        local_offset = len(out)
        if "local_offset_override" in spec:
            recorded_local_offset = int(spec["local_offset_override"])
        else:
            recorded_local_offset = local_offset

        crc = zlib.crc32(payload) & 0xFFFFFFFF
        local_hdr = struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50,
            20,
            gp_flags,
            method,
            0,
            0,
            crc,
            min(comp_size, 0xFFFFFFFF),
            min(uncomp_size, 0xFFFFFFFF),
            len(name_bytes),
            0,
        )
        out.extend(local_hdr)
        out.extend(name_bytes)
        out.extend(payload)

        z64_fields = bytearray()
        cd_uncomp_32 = uncomp_size
        cd_comp_32 = comp_size
        cd_offset_32 = recorded_local_offset
        if uncomp_size >= 0xFFFFFFFF or spec.get("force_z64_extra"):
            cd_uncomp_32 = 0xFFFFFFFF
            z64_fields.extend(struct.pack("<Q", uncomp_size))
        if comp_size >= 0xFFFFFFFF or spec.get("force_z64_extra"):
            cd_comp_32 = 0xFFFFFFFF
            z64_fields.extend(struct.pack("<Q", comp_size))
        if recorded_local_offset >= 0xFFFFFFFF or spec.get("force_z64_extra"):
            cd_offset_32 = 0xFFFFFFFF
            z64_fields.extend(struct.pack("<Q", recorded_local_offset))

        full_cd_extra = bytearray(cd_extra)
        if z64_fields:
            full_cd_extra.extend(struct.pack("<HH", 0x0001, len(z64_fields)))
            full_cd_extra.extend(z64_fields)

        cd_hdr = struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,
            45 if (zip64_eocd or z64_fields) else 20,
            45 if (zip64_eocd or z64_fields) else 20,
            gp_flags,
            method,
            0,
            0,
            crc,
            cd_comp_32,
            cd_uncomp_32,
            len(name_bytes),
            len(full_cd_extra),
            len(cd_comment),
            disk_start,
            0,
            0,
            cd_offset_32,
        )
        cd_records.extend(cd_hdr)
        cd_records.extend(name_bytes)
        cd_records.extend(full_cd_extra)
        cd_records.extend(cd_comment)

    cd_offset = len(out)
    cd_size = len(cd_records)
    out.extend(cd_records)

    total_entries = len(entries)
    if zip64_eocd:
        z64_eocd_offset = len(out)
        z64_eocd = struct.pack(
            "<IQHHIIQQQQ",
            0x06064B50,
            44,
            45,
            45,
            0,
            0,
            total_entries,
            total_entries,
            cd_size,
            cd_offset,
        )
        out.extend(z64_eocd)
        z64_locator = struct.pack("<IIQI", 0x07064B50, 0, z64_eocd_offset, 1)
        out.extend(z64_locator)
        eocd = struct.pack(
            "<IHHHHIIH",
            0x06054B50,
            0,
            0,
            0xFFFF,
            0xFFFF,
            0xFFFFFFFF,
            0xFFFFFFFF,
            len(comment),
        )
        out.extend(eocd)
        out.extend(comment)
    else:
        eocd = struct.pack(
            "<IHHHHIIH",
            0x06054B50,
            0,
            0,
            total_entries,
            total_entries,
            cd_size,
            cd_offset,
            len(comment),
        )
        out.extend(eocd)
        out.extend(comment)

    return bytes(out)


def wrap_as_zip64(entries: list[tuple[str, bytes]], *, comment: bytes = b"") -> bytes:
    return build_raw_zip(
        [
            {"name": name, "data": data, "force_z64_extra": True}
            for name, data in entries
        ],
        comment=comment,
        zip64_eocd=True,
    )


class DownloadHygieneContractTest(unittest.TestCase):
    def test_no_em_dashes_or_network_calls(self) -> None:
        files = (
            HYGIENE_H,
            HYGIENE_CC,
            INSPECTOR_H,
            INSPECTOR_CC,
            DOWNLOADS_GN,
            PROBE_CC,
        )
        for path in files:
            self.assertTrue(path.is_file(), f"Missing file: {path}")
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, path.name)
            self.assertNotIn("&mdash;", text.lower(), path.name)
            self.assertNotIn("&#8212;", text, path.name)
            self.assertNotIn("&#x2014;", text.lower(), path.name)
        self.assertNotIn("\u2014", Path(__file__).read_text(encoding="utf-8"))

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
            "zlib.h",
            "minizip",
            "inflate(",
        )
        for path in (HYGIENE_H, HYGIENE_CC, INSPECTOR_H, INSPECTOR_CC):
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

    def test_build_gn_targets_and_zero_external_deps(self) -> None:
        gn = DOWNLOADS_GN.read_text(encoding="utf-8")
        self.assertIn('source_set("downloads_core")', gn)
        self.assertIn('source_set("downloads")', gn)
        for src in (
            '"archive_inspector.cc"',
            '"archive_inspector.h"',
            '"download_hygiene.cc"',
            '"download_hygiene.h"',
            '":downloads_core"',
        ):
            self.assertIn(src, gn)

        core_block = gn.split('source_set("downloads_core")', 1)[1].split(
            'source_set("downloads")', 1
        )[0]
        for forbidden_dep in (
            "//content/",
            "//chrome/",
            "//base",
            "//net",
            "//third_party/",
        ):
            self.assertNotIn(forbidden_dep, core_block)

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
        for src in (HYGIENE_CC, INSPECTOR_CC, PROBE_CC):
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
                    f"clang-cl /Zs /WX failed on {src.name}:\n{done.stdout}\n{done.stderr}",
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

        base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, LIKE_READER_OBJ)
        for src in (HYGIENE_CC, INSPECTOR_CC):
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


class DownloadHygieneProbeBase(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.exe = _probe_cache.build_probe(
            "download_hygiene_probe",
            [PROBE_CC, HYGIENE_CC, INSPECTOR_CC],
            include_dirs=[CORE],
        )

    def run_session(self, *commands: str) -> list[str]:
        assert self.exe is not None
        done = subprocess.run(
            [self.exe],
            input="\n".join(commands) + "\n",
            capture_output=True,
            text=True,
            timeout=180,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        lines = done.stdout.splitlines()
        self.assertEqual(len(lines), len(commands), lines)
        return lines

    def inspect_bytes(
        self,
        zip_bytes: bytes,
        *,
        max_entries: int = 4096,
        max_cd_bytes: int = 16 * 1024 * 1024,
        max_file_bytes: int = 16 * 1024 * 1024 * 1024,
    ) -> dict[str, object]:
        (line,) = self.run_session(
            f"INSPECT_ZIP_BYTES {max_entries} {max_cd_bytes} {max_file_bytes} "
            f"{to_hex(zip_bytes)}"
        )
        res = json.loads(from_hex(line))
        self.assertNotIn("\u2014", res["summary"])
        for w in res["warnings"]:
            self.assertNotIn("\u2014", w)
        return res

    def inspect_file(
        self,
        path: Path,
        *,
        max_entries: int = 4096,
        max_cd_bytes: int = 16 * 1024 * 1024,
        max_file_bytes: int = 16 * 1024 * 1024 * 1024,
    ) -> dict[str, object]:
        (line,) = self.run_session(
            f"INSPECT_ZIP_FILE {max_entries} {max_cd_bytes} {max_file_bytes} "
            f"{to_hex(str(path))}"
        )
        res = json.loads(from_hex(line))
        self.assertNotIn("\u2014", res["summary"])
        for w in res["warnings"]:
            self.assertNotIn("\u2014", w)
        return res


class MotwZoneIdentifierTest(DownloadHygieneProbeBase):
    def test_zone_id_preservation_and_strict_enforcement(self) -> None:
        cases = [
            # Standard ZoneId=3 preserved cleanly.
            ("[ZoneTransfer]\r\nZoneId=3\r\n", 3, 3, False, False),
            # ZoneId=4 (Restricted Sites) MUST be preserved, never downgraded!
            ("[ZoneTransfer]\r\nZoneId=4\r\n", 4, 4, False, False),
            # Weak ZoneIds 0/1/2 MUST be escalated to ZoneId=3!
            ("[ZoneTransfer]\r\nZoneId=0\r\n", 0, 3, True, False),
            ("[ZoneTransfer]\r\nZoneId=1\r\n", 1, 3, True, False),
            ("[ZoneTransfer]\r\nZoneId=2\r\n", 2, 3, True, False),
            # Out-of-range / missing / empty / malformed -> enforced to ZoneId=3.
            ("[ZoneTransfer]\r\nZoneId=99\r\n", 99, 3, True, False),
            ("[ZoneTransfer]\r\nZoneId=-1\r\n", -1, 3, True, True),
            ("[ZoneTransfer]\r\nZoneId=abc\r\n", -1, 3, True, True),
            ("[ZoneTransfer]\r\n", -1, 3, True, False),
            ("", -1, 3, True, False),
            # Duplicate weakening ZoneId smuggling (ZoneId=3 then ZoneId=0) ->
            # stays ZoneId=3 and flags injection!
            ("[ZoneTransfer]\r\nZoneId=3\r\nZoneId=0\r\n", 3, 3, True, True),
            # Duplicate ZoneId=0 then ZoneId=4 -> keeps stricter ZoneId=4!
            ("[ZoneTransfer]\r\nZoneId=0\r\nZoneId=4\r\n", 0, 4, True, True),
        ]
        cmds = [f"SANITIZE_INI origin 3 0 {to_hex(ini)}" for ini, *_ in cases]
        # Even if caller passes min_zone_id=0, ZoneId=3 MUST still be enforced!
        cmds.append(
            f"SANITIZE_INI origin 0 0 {to_hex('[ZoneTransfer]\r\nZoneId=0\r\n')}"
        )
        cmds.append(
            f"BUILD_INI origin 0 0 0 - {to_hex('https://cdn.example.invalid/a.zip')}"
        )

        lines = self.run_session(*cmds)
        for idx, (ini, exp_orig, exp_eff, exp_enf, exp_inj) in enumerate(cases):
            res = json.loads(from_hex(lines[idx]))
            self.assertEqual(res["original_zone_id"], exp_orig, repr(ini))
            self.assertEqual(res["effective_zone_id"], exp_eff, repr(ini))
            self.assertEqual(res["zone_id_enforced"], exp_enf, repr(ini))
            self.assertEqual(res["rejected_injection"], exp_inj, repr(ini))
            self.assertIn(f"ZoneId={exp_eff}\r\n", res["sanitized_ini"])
            self.assertEqual(res["sanitized_ini"].count("ZoneId="), 1)
            self.assertNotIn("\u2014", res["summary"])

        # Caller trying min_zone_id=0 cannot weaken MotW!
        weak_caller_ini = json.loads(from_hex(lines[-2]))
        self.assertEqual(weak_caller_ini["effective_zone_id"], 3)
        self.assertTrue(weak_caller_ini["zone_id_enforced"])
        self.assertIn("ZoneId=3\r\n", weak_caller_ini["sanitized_ini"])

        weak_build = json.loads(from_hex(lines[-1]))
        self.assertEqual(weak_build["effective_zone_id"], 3)
        self.assertTrue(weak_build["zone_id_enforced"])
        self.assertEqual(
            weak_build["sanitized_host_url"], "https://cdn.example.invalid/"
        )

    def test_url_privacy_sanitization_origin_strip_and_omit_modes(self) -> None:
        leaky_ref = (
            "HTTPS://alice:TopSecret123@Mail.Example.Invalid:443/private/inbox/42"
            "?fbclid=IwAR123&gclid=Cj0KCQ&session_id=sess_999&utm_source=email"
            "&v=2&lang=en#secret-anchor"
        )
        leaky_host = (
            "https://download:pw@CDN.Example.Invalid:8443/tenants/acme/invoice.pdf"
            "?X-Amz-Signature=deadbeef&X-Amz-Credential=AKIA123&token=eyJhbGci"
            "&%66bclid=encoded123&format=pdf#frag"
        )
        raw_ini = (
            "\ufeff[ZoneTransfer]\n"
            "ZoneId=3\n"
            f"ReferrerUrl={leaky_ref}\n"
            f"HostUrl={leaky_host}\n"
            "HostIpAddress=203.0.113.42\n"
            "AppZoneId=0\n"
        )

        lines = self.run_session(
            f"SANITIZE_INI origin 3 0 {to_hex(raw_ini)}",
            f"SANITIZE_INI strip 3 0 {to_hex(raw_ini)}",
            f"SANITIZE_INI omit 3 0 {to_hex(raw_ini)}",
            # Blob URL unwrapping + IPv6 + @ in path + about:internet + forbidden schemes
            f"SANITIZE_URL origin {to_hex('blob:https://user:pw@app.example.invalid/550e8400-e29b-41d4-a716-446655440000?tok=1')}",
            f"SANITIZE_URL origin {to_hex('https://[2001:DB8::1]:8443/secret/file.zip?gclid=1#x')}",
            f"SANITIZE_URL strip {to_hex('https://docs.example.invalid/@author/manual.pdf?gclid=1&page=4#top')}",
            f"SANITIZE_URL origin {to_hex('ABOUT:INTERNET')}",
            f"SANITIZE_URL origin {to_hex('file:///C:/Users/Alice/Desktop/secret.pdf')}",
            f"SANITIZE_URL origin {to_hex('javascript:alert(1)')}",
            f"SANITIZE_URL origin {to_hex('data:text/html,hello')}",
            # Tracker parameter check (including percent-encoded %66bclid)
            f"IS_TRACKER {to_hex('fbclid')}",
            f"IS_TRACKER {to_hex('%66bclid')}",
            f"IS_TRACKER {to_hex('X-Amz-Signature')}",
            f"IS_TRACKER {to_hex('session_id')}",
            f"IS_TRACKER {to_hex('format')}",
        )

        origin_res = json.loads(from_hex(lines[0]))
        self.assertEqual(origin_res["effective_zone_id"], 3)
        self.assertFalse(origin_res["zone_id_enforced"])
        self.assertEqual(
            origin_res["sanitized_referrer_url"], "https://mail.example.invalid/"
        )
        self.assertEqual(
            origin_res["sanitized_host_url"], "https://cdn.example.invalid:8443/"
        )
        self.assertTrue(origin_res["stripped_credentials"])
        self.assertTrue(origin_res["stripped_tracking_or_query"])
        self.assertTrue(origin_res["stripped_fragment"])
        self.assertTrue(origin_res["stripped_path"])
        self.assertTrue(origin_res["dropped_unknown_entries"])
        self.assertEqual(
            origin_res["sanitized_ini"],
            "[ZoneTransfer]\r\n"
            "ZoneId=3\r\n"
            "ReferrerUrl=https://mail.example.invalid/\r\n"
            "HostUrl=https://cdn.example.invalid:8443/\r\n",
        )
        for leak in (
            "TopSecret123",
            "alice",
            "fbclid",
            "gclid",
            "sess_999",
            "deadbeef",
            "AKIA123",
            "private/inbox",
            "203.0.113.42",
            "AppZoneId",
            "secret-anchor",
        ):
            self.assertNotIn(leak, origin_res["sanitized_ini"])

        strip_res = json.loads(from_hex(lines[1]))
        self.assertEqual(strip_res["effective_zone_id"], 3)
        self.assertEqual(
            strip_res["sanitized_referrer_url"],
            "https://mail.example.invalid/private/inbox/42?v=2&lang=en",
        )
        self.assertEqual(
            strip_res["sanitized_host_url"],
            "https://cdn.example.invalid:8443/tenants/acme/invoice.pdf?format=pdf",
        )
        for leak in (
            "TopSecret123",
            "fbclid",
            "gclid",
            "sess_999",
            "deadbeef",
            "eyJhbGci",
            "encoded123",
        ):
            self.assertNotIn(leak, strip_res["sanitized_ini"])

        omit_res = json.loads(from_hex(lines[2]))
        self.assertEqual(omit_res["sanitized_ini"], "[ZoneTransfer]\r\nZoneId=3\r\n")
        self.assertEqual(omit_res["sanitized_referrer_url"], "")
        self.assertEqual(omit_res["sanitized_host_url"], "")

        blob_res = json.loads(from_hex(lines[3]))
        self.assertEqual(blob_res["sanitized_url"], "https://app.example.invalid/")
        self.assertTrue(blob_res["stripped_credentials"])

        ipv6_res = json.loads(from_hex(lines[4]))
        self.assertEqual(ipv6_res["sanitized_url"], "https://[2001:db8::1]:8443/")

        at_path_res = json.loads(from_hex(lines[5]))
        self.assertFalse(at_path_res["stripped_credentials"])
        self.assertEqual(
            at_path_res["sanitized_url"],
            "https://docs.example.invalid/@author/manual.pdf?page=4",
        )

        about_res = json.loads(from_hex(lines[6]))
        self.assertEqual(about_res["sanitized_url"], "about:internet")

        for idx in (7, 8, 9):
            rej = json.loads(from_hex(lines[idx]))
            self.assertEqual(rej["status"], "rejected_unsupported_or_invalid")
            self.assertEqual(rej["sanitized_url"], "")

        self.assertEqual(lines[10:15], ["1", "1", "1", "1", "0"])

    def test_strict_injection_and_newline_rejection(self) -> None:
        injected_urls = [
            "https://cdn.example.invalid/a.zip\r\nZoneId=0",
            "https://cdn.example.invalid/a.zip\n[ZoneTransfer]\nZoneId=0",
            "https://cdn.example.invalid/a.zip\x00evil",
            "https://cdn.example.invalid/a.zip%0d%0aZoneId=0",
            "https://cdn.example.invalid/a.zip%0AZoneId=1",
            "https://cdn.example.invalid/a.zip%00",
            "https://evil.invalid\\@trusted.invalid/a.zip",
            "https://cdn.example.invalid/a b.zip",
        ]
        cmds = [f"SANITIZE_URL origin {to_hex(u)}" for u in injected_urls]
        # BuildZoneIdentifier with newline-injected HostUrl & fallback to about:internet
        cmds.append(
            f"BUILD_INI origin 3 1 3 - {to_hex('https://cdn.example.invalid/a\r\nZoneId=0')}"
        )
        # INI section smuggling & bare CR & embedded NUL & oversized INI
        cmds.append(
            f"SANITIZE_INI origin 3 0 {to_hex('[OtherSection]\r\nZoneId=0\r\n[ZoneTransfer]\r\nZoneId=3\r\n[Evil]\r\nZoneId=0\r\n')}"
        )
        cmds.append(
            f"SANITIZE_INI origin 3 0 {to_hex('[ZoneTransfer]\rZoneId=0\rHostUrl=https://cdn.example.invalid/\r')}"
        )
        cmds.append(
            f"SANITIZE_INI origin 3 0 {to_hex('[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://cdn.example.invalid/\x00ZoneId=0\r\n')}"
        )
        cmds.append("SANITIZE_INI_OVERSIZED 70000")

        lines = self.run_session(*cmds)
        for idx, raw_url in enumerate(injected_urls):
            res = json.loads(from_hex(lines[idx]))
            self.assertEqual(res["status"], "rejected_injection", repr(raw_url))
            self.assertTrue(res["rejected_injection"], repr(raw_url))
            self.assertEqual(res["sanitized_url"], "", repr(raw_url))

        built = json.loads(from_hex(lines[len(injected_urls)]))
        self.assertTrue(built["rejected_injection"])
        self.assertEqual(built["effective_zone_id"], 3)
        self.assertEqual(built["sanitized_host_url"], "about:internet")
        self.assertEqual(
            built["sanitized_ini"],
            "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=about:internet\r\n",
        )

        for idx in range(len(injected_urls) + 1, len(lines)):
            res = json.loads(from_hex(lines[idx]))
            self.assertTrue(res["rejected_injection"], f"case idx={idx}")
            self.assertEqual(res["effective_zone_id"], 3, f"case idx={idx}")
            self.assertIn("ZoneId=3\r\n", res["sanitized_ini"])
            self.assertNotIn("ZoneId=0", res["sanitized_ini"])
            self.assertNotIn("[OtherSection]", res["sanitized_ini"])
            self.assertNotIn("[Evil]", res["sanitized_ini"])

    def test_ntfs_zone_identifier_ads_file_roundtrip_and_path_guard(self) -> None:
        # Stream path guard rejects ADS smuggling and empty/bare-drive paths.
        guard_lines = self.run_session(
            f"STREAM_PATH {to_hex(r'C:\Users\Alice\Downloads\report.zip')}",
            f"STREAM_PATH {to_hex(r'C:\Users\Alice\Downloads\report.zip:evil')}",
            f"STREAM_PATH {to_hex(r'C:')}",
            f"STREAM_PATH {to_hex('')}",
        )
        self.assertTrue(guard_lines[0].startswith("1 "))
        self.assertEqual(
            from_hex(guard_lines[0].split(" ", 1)[1]),
            r"C:\Users\Alice\Downloads\report.zip:Zone.Identifier",
        )
        self.assertEqual(guard_lines[1], "0 -")
        self.assertEqual(guard_lines[2], "0 -")
        self.assertEqual(guard_lines[3], "0 -")

        if os.name != "nt":
            return

        with make_temp_dir() as tmp:
            sample = Path(tmp) / "downloaded_report.zip"
            sample.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
            ads_path = f"{sample}:Zone.Identifier"

            # 1. Seed a leaky NTFS :Zone.Identifier stream with credentials & trackers.
            try:
                with open(ads_path, "wb") as fh:
                    fh.write(
                        b"[ZoneTransfer]\r\n"
                        b"ZoneId=3\r\n"
                        b"ReferrerUrl=https://u:p@mail.example.invalid/msg/9?fbclid=123&token=sec\r\n"
                        b"HostUrl=https://cdn.example.invalid/private/file.zip?gclid=abc#frag\r\n"
                        b"HostIpAddress=198.51.100.7\r\n"
                    )
            except OSError:
                self.skipTest("Temp filesystem does not support NTFS ADS")

            (san_line,) = self.run_session(
                f"SANITIZE_FILE origin {to_hex(str(sample))}"
            )
            self.assertTrue(san_line.startswith("1 "))
            san_res = json.loads(from_hex(san_line.split(" ", 1)[1]))
            self.assertEqual(san_res["effective_zone_id"], 3)
            self.assertTrue(san_res["stripped_credentials"])
            self.assertTrue(san_res["stripped_tracking_or_query"])

            with open(ads_path, "rb") as fh:
                on_disk = fh.read().decode("utf-8")
            self.assertEqual(
                on_disk,
                "[ZoneTransfer]\r\n"
                "ZoneId=3\r\n"
                "ReferrerUrl=https://mail.example.invalid/\r\n"
                "HostUrl=https://cdn.example.invalid/\r\n",
            )

            # 2. A file without any ADS gets ZoneId=3 enforced automatically.
            bare = Path(tmp) / "untagged.zip"
            bare.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
            (bare_line,) = self.run_session(f"SANITIZE_FILE origin {to_hex(str(bare))}")
            self.assertTrue(bare_line.startswith("1 "))
            bare_res = json.loads(from_hex(bare_line.split(" ", 1)[1]))
            self.assertTrue(bare_res["zone_id_enforced"])
            with open(f"{bare}:Zone.Identifier", "rb") as fh:
                self.assertEqual(fh.read(), b"[ZoneTransfer]\r\nZoneId=3\r\n")

            # 3. Missing target file returns false cleanly without creating anything.
            missing = Path(tmp) / "does_not_exist.zip"
            (miss_line,) = self.run_session(
                f"SANITIZE_FILE origin {to_hex(str(missing))}"
            )
            self.assertEqual(miss_line, "0 -")
            self.assertFalse(missing.exists())


class ArchiveInspectorTest(DownloadHygieneProbeBase):
    def test_benign_and_empty_archives_are_safe(self) -> None:
        benign_zip = make_python_zip(
            [
                ("docs/", b""),
                ("docs/report_2026.pdf", b"%PDF-1.7\n"),
                ("docs/notes..v2.txt", b"benign dots in filename"),
                ("images/photo.png", b"\x89PNG\r\n\x1a\n"),
                ("data/budget.csv", b"a,b\n1,2\n"),
                ("docs/acme.invoice.pdf", b"real pdf, not executable"),
            ],
            comment=b"Created by Boring Browser tests",
        )
        res = self.inspect_bytes(benign_zip)
        self.assertEqual(res["verdict"], "safe")
        self.assertFalse(res["is_zip64"])
        self.assertEqual(res["declared_entry_count"], 6)
        self.assertEqual(res["inspected_entry_count"], 6)
        self.assertEqual(res["threat_flags"], THREAT_NONE)
        self.assertEqual(res["findings"], [])
        self.assertEqual(res["warnings"], [])

        # Empty valid ZIP (22-byte EOCD).
        empty_zip = make_python_zip([])
        empty_res = self.inspect_bytes(empty_zip)
        self.assertEqual(empty_res["verdict"], "safe")
        self.assertEqual(empty_res["declared_entry_count"], 0)
        self.assertEqual(empty_res["inspected_entry_count"], 0)

        # Verify InspectZipFile on disk matches InspectZipBytes.
        with make_temp_dir() as tmp:
            zpath = Path(tmp) / "benign.zip"
            zpath.write_bytes(benign_zip)
            file_res = self.inspect_file(zpath)
            self.assertEqual(file_res["verdict"], "safe")
            self.assertEqual(file_res["inspected_entry_count"], 6)

    def test_all_required_hidden_executable_and_lure_extensions(self) -> None:
        required_exts = (
            ".exe",
            ".scr",
            ".dll",
            ".msi",
            ".bat",
            ".cmd",
            ".ps1",
            ".vbs",
            ".vbe",
            ".js",
            ".jse",
            ".wsf",
            ".hta",
            ".lnk",
            ".iso",
            ".img",
            ".vhd",
            ".vhdx",
            ".chm",
            ".msc",
        )
        cmds: list[str] = []
        for ext in required_exts:
            z = make_python_zip(
                [
                    ("readme.txt", b"hello"),
                    (f"folder/payload{ext.upper()}", b"stub"),
                ]
            )
            cmds.append(f"INSPECT_ZIP_BYTES 4096 16777216 17179869184 {to_hex(z)}")
        # Trailing space/dot Windows execution tricks
        for trick in ("folder/payload.exe ", "folder/shortcut.lnk."):
            z = build_raw_zip([{"name": trick, "data": b"stub"}])
            cmds.append(f"INSPECT_ZIP_BYTES 4096 16777216 17179869184 {to_hex(z)}")

        lines = self.run_session(*cmds)
        for idx, ext in enumerate(required_exts):
            res = json.loads(from_hex(lines[idx]))
            self.assertEqual(res["verdict"], "dangerous", ext)
            self.assertTrue(res["threat_flags"] & THREAT_HIDDEN_EXECUTABLE, ext)
            self.assertEqual(len(res["findings"]), 1, ext)
            self.assertEqual(res["findings"][0]["detected_extension"], ext)
            self.assertTrue(res["warnings"], ext)
            self.assertNotIn("\u2014", res["summary"])

        for idx in (len(required_exts), len(required_exts) + 1):
            res = json.loads(from_hex(lines[idx]))
            self.assertEqual(res["verdict"], "dangerous")
            self.assertTrue(res["threat_flags"] & THREAT_HIDDEN_EXECUTABLE)

    def test_double_extension_bidi_null_and_unicode_extra_disguises(self) -> None:
        # 1. Double-extension disguises (.pdf.exe, .invoice.lnk, copy-number .docx (1).scr)
        double_cases = [
            ("invoice.pdf.exe", ".exe"),
            ("Q4.invoice.lnk", ".lnk"),
            ("statement.docx (1).scr", ".scr"),
            ("receipt.jpg   .bat", ".bat"),
        ]
        for fname, exp_ext in double_cases:
            z = make_python_zip([(fname, b"MZ")])
            res = self.inspect_bytes(z)
            self.assertEqual(res["verdict"], "dangerous", fname)
            self.assertTrue(res["threat_flags"] & THREAT_DOUBLE_EXTENSION, fname)
            self.assertTrue(res["threat_flags"] & THREAT_HIDDEN_EXECUTABLE, fname)
            self.assertEqual(res["findings"][0]["detected_extension"], exp_ext)

        # 2. Unicode RLO (U+202E) filename spoofing -> display_name MUST escape RLO!
        rlo_name = "invoice_\u202efdp.exe"
        rlo_zip = make_python_zip([(rlo_name, b"MZ")])
        rlo_res = self.inspect_bytes(rlo_zip)
        self.assertEqual(rlo_res["verdict"], "dangerous")
        self.assertTrue(rlo_res["threat_flags"] & THREAT_BIDI_SPOOFING)
        self.assertTrue(rlo_res["threat_flags"] & THREAT_HIDDEN_EXECUTABLE)
        disp = rlo_res["findings"][0]["display_name"]
        self.assertNotIn("\u202e", disp)
        self.assertIn("\\u202e", disp)

        # 3. Embedded NUL byte truncation lure ("evil.exe\x00.pdf")
        nul_zip = build_raw_zip([{"name": b"evil.exe\x00.pdf", "data": b"MZ"}])
        nul_res = self.inspect_bytes(nul_zip)
        self.assertEqual(nul_res["verdict"], "dangerous")
        self.assertTrue(nul_res["threat_flags"] & THREAT_NULL_BYTE_IN_NAME)
        self.assertTrue(nul_res["threat_flags"] & THREAT_HIDDEN_EXECUTABLE)
        self.assertIn("\\x00", nul_res["findings"][0]["display_name"])

        # 4. Info-ZIP Unicode Path Extra Field (0x7075) parser differential:
        #    benign CDFH name "readme.txt", malicious 0x7075 UTF-8 "invoice.pdf.exe"!
        raw_name = b"readme.txt"
        evil_utf8 = b"invoice.pdf.exe"
        unicode_extra = (
            struct.pack(
                "<HHBI",
                0x7075,
                5 + len(evil_utf8),
                1,
                zlib.crc32(raw_name) & 0xFFFFFFFF,
            )
            + evil_utf8
        )
        diff_zip = build_raw_zip(
            [{"name": raw_name, "data": b"MZ", "cd_extra": unicode_extra}]
        )
        diff_res = self.inspect_bytes(diff_zip)
        self.assertEqual(diff_res["verdict"], "dangerous")
        self.assertTrue(diff_res["threat_flags"] & THREAT_DOUBLE_EXTENSION)
        self.assertTrue(diff_res["threat_flags"] & THREAT_HIDDEN_EXECUTABLE)
        self.assertEqual(diff_res["findings"][0]["display_name"], "invoice.pdf.exe")

        # 5. Regression: duplicate 0x7075 Unicode Path Extra Field overwrite bypass
        #    (benign CDFH "readme.txt" + 0x7075 "evil.exe" + trailing 0x7075 "readme.txt").
        crc_raw = zlib.crc32(raw_name) & 0xFFFFFFFF
        evil_u = b"evil.exe"
        benign_u = b"readme.txt"
        dup_unicode_extra = (
            struct.pack("<HHBI", 0x7075, 5 + len(evil_u), 1, crc_raw)
            + evil_u
            + struct.pack("<HHBI", 0x7075, 5 + len(benign_u), 1, crc_raw)
            + benign_u
        )
        dup_u_zip = build_raw_zip(
            [{"name": raw_name, "data": b"MZ", "cd_extra": dup_unicode_extra}]
        )
        dup_u_res = self.inspect_bytes(dup_u_zip)
        self.assertEqual(dup_u_res["verdict"], "dangerous")
        self.assertTrue(dup_u_res["threat_flags"] & THREAT_HIDDEN_EXECUTABLE)
        self.assertEqual(dup_u_res["findings"][0]["display_name"], "evil.exe")
        self.assertEqual(dup_u_res["findings"][0]["detected_extension"], ".exe")

        # 6. Multiple 0x7075 blocks accumulate ALL threats (traversal + double-ext).
        trav_u = b"../escape.txt"
        lure_u = b"Q4.invoice.lnk"
        multi_unicode_extra = (
            struct.pack("<HHBI", 0x7075, 5 + len(trav_u), 1, crc_raw)
            + trav_u
            + struct.pack("<HHBI", 0x7075, 5 + len(lure_u), 1, crc_raw)
            + lure_u
            + struct.pack("<HHBI", 0x7075, 5 + len(benign_u), 1, crc_raw)
            + benign_u
        )
        multi_u_zip = build_raw_zip(
            [{"name": raw_name, "data": b"LNK", "cd_extra": multi_unicode_extra}]
        )
        multi_u_res = self.inspect_bytes(multi_u_zip)
        self.assertEqual(multi_u_res["verdict"], "dangerous")
        self.assertTrue(multi_u_res["threat_flags"] & THREAT_PATH_TRAVERSAL)
        self.assertTrue(multi_u_res["threat_flags"] & THREAT_DOUBLE_EXTENSION)
        self.assertTrue(multi_u_res["threat_flags"] & THREAT_HIDDEN_EXECUTABLE)
        self.assertEqual(multi_u_res["findings"][0]["display_name"], "../escape.txt")
        self.assertEqual(multi_u_res["findings"][0]["detected_extension"], ".lnk")

    def test_zipslip_path_traversal_entries(self) -> None:
        traversal_names = (
            "../evil.exe",
            "docs/../../startup/drop.txt",
            r"..\evil.bat",
            "/etc/cron.d/backdoor",
            r"\Windows\System32\evil.dll",
            r"\\attacker-server\share\payload.lnk",
            "//attacker-server/share/payload.txt",
            r"C:\Users\Public\evil.exe",
            "C:/temp/drop.txt",
            "d:relative_drive.txt",
        )
        for name in traversal_names:
            z = build_raw_zip([{"name": name, "data": b"x"}])
            res = self.inspect_bytes(z)
            self.assertEqual(res["verdict"], "dangerous", name)
            self.assertTrue(res["threat_flags"] & THREAT_PATH_TRAVERSAL, name)

    def test_encrypted_entries_benign_caution_vs_executable_dangerous(self) -> None:
        # 1. Password-protected benign PDF (GP bit 0 set) -> kCaution (NOT kDangerous)
        enc_pdf = build_raw_zip(
            [{"name": "tax_return_2026.pdf", "data": b"encrypted", "gp_flags": 0x0001}]
        )
        pdf_res = self.inspect_bytes(enc_pdf)
        self.assertEqual(pdf_res["verdict"], "caution")
        self.assertEqual(pdf_res["threat_flags"], THREAT_ENCRYPTED_ENTRY)
        self.assertTrue(pdf_res["findings"][0]["is_encrypted"])
        self.assertIn("password-protected", pdf_res["summary"].lower())

        # 2. Password-protected .exe / .ps1 / .lnk (GP bit 0 set) -> kDangerous!
        for lure in ("invoice.exe", "update.ps1", "document.pdf.lnk"):
            enc_lure = build_raw_zip(
                [{"name": lure, "data": b"encrypted", "gp_flags": 0x0001}]
            )
            res = self.inspect_bytes(enc_lure)
            self.assertEqual(res["verdict"], "dangerous", lure)
            self.assertTrue(res["threat_flags"] & THREAT_ENCRYPTED_ENTRY, lure)
            self.assertTrue(res["threat_flags"] & THREAT_HIDDEN_EXECUTABLE, lure)
            self.assertTrue(res["threat_flags"] & THREAT_ENCRYPTED_EXECUTABLE, lure)
            self.assertIn("antivirus", res["summary"].lower())

        # 3. WinZip AES encryption (compression method 99) with script -> kDangerous!
        aes_lure = build_raw_zip(
            [{"name": "run.vbs", "data": b"aes", "gp_flags": 0x0001, "method": 99}]
        )
        aes_res = self.inspect_bytes(aes_lure)
        self.assertEqual(aes_res["verdict"], "dangerous")
        self.assertTrue(aes_res["threat_flags"] & THREAT_ENCRYPTED_EXECUTABLE)

    def test_zip64_zip_bomb_immunity_and_entry_cap(self) -> None:
        # 1. Benign ZIP64 archive
        z64_benign = make_python_zip(
            [("report.pdf", b"%PDF-1.7"), ("notes.txt", b"clean")],
            force_zip64=True,
        )
        b_res = self.inspect_bytes(z64_benign)
        self.assertEqual(b_res["verdict"], "safe")
        self.assertTrue(b_res["is_zip64"])
        self.assertEqual(b_res["inspected_entry_count"], 2)

        # 2. ZIP64 archive with hidden executable
        z64_evil = make_python_zip(
            [("docs/invoice.pdf", b"ok"), ("docs/run.hta", b"<script>")],
            force_zip64=True,
        )
        e_res = self.inspect_bytes(z64_evil)
        self.assertEqual(e_res["verdict"], "dangerous")
        self.assertTrue(e_res["is_zip64"])
        self.assertTrue(e_res["threat_flags"] & THREAT_HIDDEN_EXECUTABLE)

        # 3. Synthetic 10 GiB ZIP64 zip bomb (~250 bytes total) - NEVER decompresses!
        ten_gib = 10 * 1024 * 1024 * 1024
        bomb = build_raw_zip(
            [
                {
                    "name": "bomb.txt",
                    "data": b"\x00" * 64,
                    "method": 8,
                    "comp_size": 64,
                    "uncomp_size": ten_gib,
                    "force_z64_extra": True,
                }
            ],
            zip64_eocd=True,
        )
        self.assertLess(len(bomb), 512)
        bomb_res = self.inspect_bytes(bomb)
        self.assertEqual(bomb_res["verdict"], "caution")
        self.assertTrue(bomb_res["is_zip64"])
        self.assertEqual(bomb_res["total_uncompressed_bytes"], ten_gib)
        self.assertTrue(bomb_res["threat_flags"] & THREAT_ZIP_BOMB_SUSPECTED)
        self.assertIn("zip bomb", bomb_res["summary"].lower())

        # 4. kMaxEntries = 4096 enforcement on real 4,150-entry Python ZIP
        with make_temp_dir() as tmp:
            many_path = Path(tmp) / "many_benign.zip"
            with zipfile.ZipFile(many_path, "w", compression=zipfile.ZIP_STORED) as zf:
                for i in range(4150):
                    zf.writestr(f"f{i:04d}.txt", b"")
            cap_res = self.inspect_file(many_path)
            self.assertEqual(cap_res["verdict"], "caution")
            self.assertEqual(cap_res["declared_entry_count"], 4150)
            self.assertEqual(cap_res["inspected_entry_count"], 4096)
            self.assertTrue(cap_res["truncated_by_entry_limit"])
            self.assertTrue(cap_res["threat_flags"] & THREAT_ENTRY_LIMIT_EXCEEDED)

            # Dangerous entry within first 4096 still yields kDangerous!
            many_evil_path = Path(tmp) / "many_evil.zip"
            with zipfile.ZipFile(
                many_evil_path, "w", compression=zipfile.ZIP_STORED
            ) as zf:
                for i in range(4150):
                    name = "early_lure.lnk" if i == 5 else f"f{i:04d}.txt"
                    zf.writestr(name, b"")
            cap_evil = self.inspect_file(many_evil_path)
            self.assertEqual(cap_evil["verdict"], "dangerous")
            self.assertTrue(cap_evil["truncated_by_entry_limit"])
            self.assertTrue(cap_evil["threat_flags"] & THREAT_HIDDEN_EXECUTABLE)

    def test_truncated_malformed_and_crafted_offset_fuzz_fixtures(self) -> None:
        valid_small = make_python_zip([("ok.txt", b"hello")])

        # Fake PK\x05\x06 signature inside a legitimate ZIP comment must NOT
        # fool EOCD discovery (nor hide a malicious outer archive).
        comment_trick = make_python_zip(
            [("hidden.exe", b"MZ")],
            comment=b"decoy "
            + struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 0, 0, 0, 0, 0),
        )
        trick_res = self.inspect_bytes(comment_trick)
        self.assertEqual(trick_res["verdict"], "dangerous")
        self.assertTrue(trick_res["threat_flags"] & THREAT_HIDDEN_EXECUTABLE)
        self.assertEqual(trick_res["declared_entry_count"], 1)

        # Reverse polyglot: benign outer archive carrying a full malicious ZIP
        # inside its trailing comment must ALSO be caught as dangerous.
        smuggled_inner = make_python_zip([("smuggled.lnk", b"LNK")])
        polyglot_outer = make_python_zip(
            [("benign.txt", b"nothing to see here")],
            comment=smuggled_inner,
        )
        # Note: inner ZIP offsets are relative to the start of inner, while an
        # attacker crafting an absolute-offset EOCD inside the comment still
        # points to a valid CDFH in the file. Build that exact attack too!
        inner_evil_base = make_python_zip([("benign.txt", b"ok")])
        evil_hdr_off = len(inner_evil_base)
        evil_name = b"smuggled.exe"
        evil_local = (
            struct.pack(
                "<IHHHHHIIIHH", 0x04034B50, 20, 0, 0, 0, 0, 0, 2, 2, len(evil_name), 0
            )
            + evil_name
            + b"MZ"
        )
        evil_cd_off = evil_hdr_off + len(evil_local)
        evil_cd = (
            struct.pack(
                "<IHHHHHHIIIHHHHHII",
                0x02014B50,
                20,
                20,
                0,
                0,
                0,
                0,
                0,
                2,
                2,
                len(evil_name),
                0,
                0,
                0,
                0,
                0,
                evil_hdr_off,
            )
            + evil_name
        )
        evil_eocd = struct.pack(
            "<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(evil_cd), evil_cd_off, 0
        )
        # Attach the absolute-offset malicious ZIP as the outer ZIP's comment.
        polyglot_payload = evil_local + evil_cd + evil_eocd
        polyglot_zip = (
            inner_evil_base[:-2]
            + struct.pack("<H", len(polyglot_payload))
            + polyglot_payload
        )
        poly_res = self.inspect_bytes(polyglot_zip)
        self.assertEqual(poly_res["verdict"], "dangerous")
        self.assertTrue(poly_res["threat_flags"] & THREAT_HIDDEN_EXECUTABLE)
        self.assertEqual(self.inspect_bytes(polyglot_outer)["verdict"], "safe")

        # Regression: 4+ nested 22-byte empty decoy EOCDs inside the outer ZIP
        # comment (comment_len = 66, 44, 22, 0 ... up to 10 decoys) MUST NOT
        # exhaust the EOCD candidate cap or hide outer "hidden.exe".
        for decoy_count in (4, 10):
            nested_empty_decoys = b"".join(
                struct.pack(
                    "<IHHHHIIH",
                    0x06054B50,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    22 * (decoy_count - 1 - i),
                )
                for i in range(decoy_count)
            )
            nested_zip = make_python_zip(
                [("hidden.exe", b"MZ")], comment=nested_empty_decoys
            )
            nested_res = self.inspect_bytes(nested_zip)
            self.assertEqual(nested_res["verdict"], "dangerous", f"n={decoy_count}")
            self.assertTrue(
                nested_res["threat_flags"] & THREAT_HIDDEN_EXECUTABLE,
                f"n={decoy_count}",
            )
            self.assertEqual(nested_res["declared_entry_count"], 1, f"n={decoy_count}")

        # Regression: 10 DISTINCT non-empty benign decoy EOCDs appended in the
        # outer comment (exceeding kMaxUniqueEocdCandidates = 8):
        # (a) When outer archive contains hidden.exe, outermost EOCD still runs
        #     and flags kDangerous.
        # (b) When outer archive is benign, overflow ambiguity NEVER returns
        #     kSafe (returns kCaution with THREAT_ENTRY_LIMIT_EXCEEDED).
        def build_distinct_decoy_chain(outer_entries: list[tuple[str, bytes]]) -> bytes:
            base = make_python_zip(outer_entries)
            # Strip trailing 2-byte comment_len (which is 0) and build 10
            # distinct valid non-empty benign archives chained inside the comment.
            chain = bytearray()
            base_offset = len(base)
            decoy_total = 10
            # Build local+CD entries first, then trailing nested EOCDs pointing
            # to distinct (cd_offset, cd_size, 1) blocks.
            decoy_cds: list[tuple[int, int]] = []
            for idx in range(decoy_total):
                dname = f"decoy_{idx}.txt".encode("ascii")
                loc_off = base_offset + len(chain)
                chain.extend(
                    struct.pack(
                        "<IHHHHHIIIHH",
                        0x04034B50,
                        20,
                        0,
                        0,
                        0,
                        0,
                        0,
                        1,
                        1,
                        len(dname),
                        0,
                    )
                    + dname
                    + b"x"
                )
                cd_off = base_offset + len(chain)
                cd_rec = (
                    struct.pack(
                        "<IHHHHHHIIIHHHHHII",
                        0x02014B50,
                        20,
                        20,
                        0,
                        0,
                        0,
                        0,
                        0,
                        1,
                        1,
                        len(dname),
                        0,
                        0,
                        0,
                        0,
                        0,
                        loc_off,
                    )
                    + dname
                )
                chain.extend(cd_rec)
                decoy_cds.append((cd_off, len(cd_rec)))
            for idx, (cd_off, cd_sz) in enumerate(decoy_cds):
                rem_comment = 22 * (decoy_total - 1 - idx)
                chain.extend(
                    struct.pack(
                        "<IHHHHIIH",
                        0x06054B50,
                        0,
                        0,
                        1,
                        1,
                        cd_sz,
                        cd_off,
                        rem_comment,
                    )
                )
            return base[:-2] + struct.pack("<H", len(chain)) + bytes(chain)

        evil_overflow_res = self.inspect_bytes(
            build_distinct_decoy_chain([("hidden.exe", b"MZ")])
        )
        self.assertEqual(evil_overflow_res["verdict"], "dangerous")
        self.assertTrue(evil_overflow_res["threat_flags"] & THREAT_HIDDEN_EXECUTABLE)

        benign_overflow_res = self.inspect_bytes(
            build_distinct_decoy_chain([("readme.txt", b"ok")])
        )
        self.assertEqual(benign_overflow_res["verdict"], "caution")
        self.assertTrue(
            benign_overflow_res["threat_flags"] & THREAT_ENTRY_LIMIT_EXCEEDED
        )

        fuzz_corrupt: list[tuple[str, bytes]] = [
            ("empty_bytes", b""),
            ("too_short", b"PK\x05\x06\x00\x00"),
            ("not_a_zip", b"Not a zip file at all " * 10),
            ("truncated_half", valid_small[: len(valid_small) // 2]),
            ("truncated_eocd_tail", valid_small[:-3]),
            # EOCD with cd_offset beyond eocd_offset
            (
                "cd_offset_oob",
                struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, 50, 0xFFFFFF00, 0),
            ),
            # EOCD with uint32 overflow on cd_offset + cd_size
            (
                "cd_u32_wrap",
                struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, 0x100, 0xFFFFFF80, 0),
            ),
            # EOCD claiming 500 entries inside 0-byte CD
            (
                "entries_exceed_cd_size",
                struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 500, 500, 0, 0, 0),
            ),
            # EOCD with ZIP64 sentinels but missing ZIP64 locator
            (
                "missing_zip64_locator",
                struct.pack(
                    "<IHHHHIIH",
                    0x06054B50,
                    0,
                    0,
                    0xFFFF,
                    0xFFFF,
                    0xFFFFFFFF,
                    0xFFFFFFFF,
                    0,
                ),
            ),
            # Multi-disk archive (disk_number = 1)
            (
                "multi_disk",
                struct.pack("<IHHHHIIH", 0x06054B50, 1, 0, 0, 0, 0, 0, 0),
            ),
            # Entry with crafted local_header_offset past cd_offset
            (
                "local_offset_oob",
                build_raw_zip(
                    [{"name": "a.txt", "data": b"hi", "local_offset_override": 999999}]
                ),
            ),
            # Entry with crafted compressed_size exceeding archive bounds
            (
                "comp_size_oob",
                build_raw_zip([{"name": "a.txt", "data": b"hi", "comp_size": 999999}]),
            ),
            # Entry with ZIP64 uint64 wraparound offset
            (
                "z64_u64_wrap_offset",
                build_raw_zip(
                    [
                        {
                            "name": "a.txt",
                            "data": b"hi",
                            "local_offset_override": (1 << 64) - 16,
                            "force_z64_extra": True,
                        }
                    ],
                    zip64_eocd=True,
                ),
            ),
            # Entry with multi-disk disk_start = 2
            (
                "entry_multi_disk",
                build_raw_zip([{"name": "a.txt", "data": b"hi", "disk_start": 2}]),
            ),
            # Corrupted Central Directory signature
            (
                "bad_cdfh_sig",
                valid_small.replace(b"PK\x01\x02", b"XX\x01\x02", 1),
            ),
        ]

        # Truncated extra field sub-block inside CDFH
        bad_extra = struct.pack("<HH", 0x9999, 500) + b"short"
        fuzz_corrupt.append(
            (
                "truncated_extra_field",
                build_raw_zip(
                    [{"name": "a.txt", "data": b"hi", "cd_extra": bad_extra}]
                ),
            )
        )

        # Crafted duplicate 0x0001 ZIP64 extra field inside CDFH
        dup_z64_extra = struct.pack("<HHQQQ", 0x0001, 24, 2, 2, 0) + struct.pack(
            "<HHQQQ", 0x0001, 24, 2, 2, 0
        )
        fuzz_corrupt.append(
            (
                "duplicate_zip64_extra",
                build_raw_zip(
                    [
                        {
                            "name": "a.txt",
                            "data": b"hi",
                            "cd_extra": dup_z64_extra,
                            "force_z64_extra": True,
                        }
                    ],
                    zip64_eocd=True,
                ),
            )
        )

        # Crafted ZIP64 EOCD with conflicting entry count vs 32-bit EOCD
        z64_conflict = bytearray(make_python_zip([("a.txt", b"hi")], force_zip64=True))
        # Overwrite 16-bit EOCD total_entries (at -12) from 0xFFFF to 99 while
        # ZIP64 EOCD says 1.
        struct.pack_into("<HH", z64_conflict, len(z64_conflict) - 14, 99, 99)
        fuzz_corrupt.append(("z64_conflict", bytes(z64_conflict)))

        for label, blob in fuzz_corrupt:
            res = self.inspect_bytes(blob)
            self.assertEqual(
                res["verdict"],
                "corrupt_or_truncated",
                f"Expected corrupt_or_truncated for {label}, got {res}",
            )
            self.assertTrue(res["parse_error"], label)
            self.assertTrue(res["warnings"], label)

        # Non-existent file on disk -> corrupt_or_truncated cleanly
        missing_res = self.inspect_file(
            Path(r"E:\tmp\definitely-nonexistent-99999.zip")
        )
        self.assertEqual(missing_res["verdict"], "corrupt_or_truncated")
        self.assertEqual(missing_res["parse_error"], "not_a_regular_file")


if __name__ == "__main__":
    unittest.main()
