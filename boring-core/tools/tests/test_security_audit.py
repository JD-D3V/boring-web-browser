#!/usr/bin/env python3
"""Comprehensive offline unit tests for boring-core/tools/security_audit.py.

Uses synthetic in-memory and temp-file PE32/PE32+ buffers, temp source trees,
and the live repository (read-only). Never touches E:\\ung* binaries, never runs
ninja/gn, and never launches any browser window.

Usage:
  pytest -n auto boring-core/tools/tests/test_security_audit.py
"""

from __future__ import annotations

import contextlib
import io
import json
import re
import shutil
import struct
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from typing import Any

TOOLS = Path(__file__).resolve().parents[1]
REPO = Path(__file__).resolve().parents[3]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import security_audit as sa  # noqa: E402

EM_DASH_RE = re.compile(r"(?:\u2014|&mdash;|&#8212;|&#x2014;)", re.IGNORECASE)

ALL_HARDENED_DLL_CHARS = (
    sa.IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA
    | sa.IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
    | sa.IMAGE_DLLCHARACTERISTICS_NX_COMPAT
    | sa.IMAGE_DLLCHARACTERISTICS_GUARD_CF
)


def build_synthetic_pe(
    *,
    is_pe64: bool = True,
    machine: int | None = None,
    dll_characteristics: int = ALL_HARDENED_DLL_CHARS,
    include_load_config: bool = True,
    guard_flags: int = (
        sa.IMAGE_GUARD_CF_INSTRUMENTED
        | sa.IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT
        | sa.IMAGE_GUARD_CF_LONGJUMP_TABLE_PRESENT
    ),
    guard_cf_function_count: int = 1234,
    security_cookie: int = 0x140010000,
    cet_compat: bool = True,
    ex_dll_chars: int | None = None,
    authenticode: str = "unsigned",  # "unsigned" | "signed" | "malformed" | "non_pkcs7"
    e_lfanew: int = 0x80,
    raw_num_rva: int = 16,
    malformed_load_config_rva: bool = False,
    debug_via_rva_only: bool = False,
) -> bytes:
    """Build a spec-compliant synthetic PE32+ or PE32 binary for offline tests."""
    if machine is None:
        machine = 0x8664 if is_pe64 else 0x014C

    opt_magic = sa.PE32PLUS_MAGIC if is_pe64 else sa.PE32_MAGIC
    opt_size = (112 + 16 * 8) if is_pe64 else (96 + 16 * 8)
    sec_raw_ptr = 0x400
    sec_vaddr = 0x1000

    # Build .rdata section payload containing Load Config + Debug Dir + ExDllChars
    rdata = bytearray(0x400)

    # 1. Load Config at rdata offset 0x000 (RVA 0x1000)
    lc_rva = 0
    lc_size = 0
    if malformed_load_config_rva:
        lc_rva = 0x999000  # unmapped RVA
        lc_size = 320
    elif include_load_config:
        lc_rva = sec_vaddr + 0x000
        lc_size = 320 if is_pe64 else 160
        struct.pack_into("<I", rdata, 0x000, lc_size)
        if is_pe64:
            struct.pack_into("<Q", rdata, 0x58, security_cookie)
            struct.pack_into("<Q", rdata, 0x88, guard_cf_function_count)
            struct.pack_into("<I", rdata, 0x90, guard_flags)
        else:
            struct.pack_into("<I", rdata, 0x3C, security_cookie & 0xFFFFFFFF)
            struct.pack_into("<I", rdata, 0x54, guard_cf_function_count)
            struct.pack_into("<I", rdata, 0x58, guard_flags)

    # 2. Debug Directory at rdata offset 0x200 (RVA 0x1200)
    #    Include a CodeView entry (type 2) + optional EX_DLLCHARACTERISTICS (type 20)
    dbg_rva = sec_vaddr + 0x200
    ex_val = (
        ex_dll_chars
        if ex_dll_chars is not None
        else (sa.IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT if cet_compat else 0)
    )
    dbg_entries = bytearray()
    # Entry 0: CodeView (type 2) - ensures parser skips unrelated debug records
    dbg_entries += struct.pack("<IIHHIIII", 0, 0, 0, 0, 2, 16, 0, 0)
    if cet_compat or ex_dll_chars is not None:
        ex_rdata_off = 0x300
        struct.pack_into("<I", rdata, ex_rdata_off, ex_val)
        ex_rva = sec_vaddr + ex_rdata_off
        ex_file_off = 0 if debug_via_rva_only else (sec_raw_ptr + ex_rdata_off)
        dbg_entries += struct.pack(
            "<IIHHIIII",
            0,
            0,
            0,
            0,
            sa.IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS,
            4,
            ex_rva,
            ex_file_off,
        )
    rdata[0x200 : 0x200 + len(dbg_entries)] = dbg_entries
    dbg_size = len(dbg_entries)

    # 3. Optional Authenticode Security Directory appended after .rdata
    cert_blob = b""
    sec_dir_off = 0
    sec_dir_size = 0
    end_of_rdata = sec_raw_ptr + len(rdata)
    if authenticode == "signed":
        payload = b"\x30\x82\x00\x20" + (b"\xaa" * 32)
        dw_length = 8 + len(payload)
        cert_blob = (
            struct.pack("<IHH", dw_length, 0x0200, sa.WIN_CERT_TYPE_PKCS_SIGNED_DATA)
            + payload
        )
        sec_dir_off = end_of_rdata
        sec_dir_size = len(cert_blob)
    elif authenticode == "non_pkcs7":
        payload = b"\x00" * 16
        dw_length = 8 + len(payload)
        cert_blob = struct.pack("<IHH", dw_length, 0x0200, 0x0001) + payload
        sec_dir_off = end_of_rdata
        sec_dir_size = len(cert_blob)
    elif authenticode == "malformed":
        sec_dir_off = end_of_rdata
        sec_dir_size = 4096  # extends past EOF

    # Assemble full PE buffer
    buf = bytearray(end_of_rdata)
    # DOS header
    buf[0:2] = sa.DOS_MAGIC
    struct.pack_into("<I", buf, 0x3C, e_lfanew)

    # PE signature + COFF header
    buf[e_lfanew : e_lfanew + 4] = sa.PE_SIGNATURE
    struct.pack_into(
        "<HHIIIHH",
        buf,
        e_lfanew + 4,
        machine,
        1,  # NumberOfSections
        0,  # TimeDateStamp
        0,  # PointerToSymbolTable
        0,  # NumberOfSymbols
        opt_size,
        0x0022,  # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
    )

    # Optional Header
    opt_off = e_lfanew + 24
    struct.pack_into("<H", buf, opt_off, opt_magic)
    struct.pack_into("<H", buf, opt_off + 70, dll_characteristics)
    num_rva_off = opt_off + (108 if is_pe64 else 92)
    dd_off = opt_off + (112 if is_pe64 else 96)
    struct.pack_into("<I", buf, num_rva_off, raw_num_rva)

    # Populate Data Directories
    struct.pack_into(
        "<II",
        buf,
        dd_off + sa.IMAGE_DIRECTORY_ENTRY_SECURITY * 8,
        sec_dir_off,
        sec_dir_size,
    )
    struct.pack_into(
        "<II",
        buf,
        dd_off + sa.IMAGE_DIRECTORY_ENTRY_DEBUG * 8,
        dbg_rva,
        dbg_size,
    )
    struct.pack_into(
        "<II",
        buf,
        dd_off + sa.IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG * 8,
        lc_rva,
        lc_size,
    )

    # Section Header (.rdata)
    sec_hdr_off = opt_off + opt_size
    buf[sec_hdr_off : sec_hdr_off + 8] = b".rdata\x00\x00"
    struct.pack_into(
        "<IIII",
        buf,
        sec_hdr_off + 8,
        len(rdata),  # VirtualSize
        sec_vaddr,  # VirtualAddress
        len(rdata),  # SizeOfRawData
        sec_raw_ptr,  # PointerToRawData
    )

    # Section body + optional cert blob
    buf[sec_raw_ptr : sec_raw_ptr + len(rdata)] = rdata
    buf.extend(cert_blob)
    return bytes(buf)


def create_minimal_clean_repo(root: Path) -> Path:
    """Create a minimal synthetic repo tree that passes every source audit check."""
    core = root / "boring-core"
    comp = core / "components" / "boring"

    (comp / "protection").mkdir(parents=True)
    (comp / "lists").mkdir(parents=True)
    (comp / "scam").mkdir(parents=True)
    (comp / "update").mkdir(parents=True)
    (comp / "passport").mkdir(parents=True)
    (comp / "folder_copy").mkdir(parents=True)
    (comp / "ai").mkdir(parents=True)
    (comp / "translate").mkdir(parents=True)
    (comp / "drm_handoff").mkdir(parents=True)
    (comp / "core").mkdir(parents=True)
    (comp / "newtab").mkdir(parents=True)
    (core / "tools").mkdir(parents=True)
    (core / "patches").mkdir(parents=True)

    connections = {
        "connections": [
            {
                "id": "secure_dns",
                "label": "Secure DNS",
                "hosts": ["dns.quad9.net"],
                "why": "Private DNS.",
                "switch": {"kind": "local_state", "pref": "dns_over_https.mode"},
                "scenario": "idle",
                "code": ["components/boring/scam/quad9_block_checker.cc"],
            },
            {
                "id": "blocking_lists",
                "label": "Blocking lists",
                "hosts": ["github.com"],
                "why": "Weekly list updates.",
                "switch": {"kind": "profile", "pref": "boring.list_updates"},
                "scenario": "lists",
                "code": ["components/boring/lists/list_updater.cc"],
            },
            {
                "id": "browser_updates",
                "label": "Browser updates",
                "hosts": ["jd-d3v.github.io"],
                "why": "Daily update check.",
                "switch": {"kind": "updater"},
                "scenario": "idle",
                "code": ["components/boring/update/browser_updater.cc"],
            },
        ],
        "user_connections": [
            {
                "id": "registry_date",
                "label": "Check registration date",
                "why": "Only when you press it.",
                "hosts_file": "components/boring/passport/rdap_bootstrap.inc",
                "code": ["components/boring/passport/registry_check.cc"],
            }
        ],
    }
    (comp / "protection" / "connections.json").write_text(
        json.dumps(connections, indent=2), encoding="utf-8"
    )
    (comp / "passport" / "rdap_bootstrap.inc").write_text(
        '{"com", "https://rdap.verisign.com/com/v1/"},\n', encoding="utf-8"
    )
    (comp / "passport" / "registry_check.cc").write_text(
        "// RDAP lookup\n", encoding="utf-8"
    )
    (comp / "scam" / "quad9_block_checker.cc").write_text(
        'constexpr char kUrl[] = "https://dns.quad9.net/dns-query";\n',
        encoding="utf-8",
    )
    (comp / "lists" / "list_updater.cc").write_text(
        'constexpr char kUrl[] = "https://github.com/JD-D3V/boring-web-browser/releases";\n',
        encoding="utf-8",
    )
    (comp / "update" / "browser_updater.cc").write_text(
        'constexpr char kAppcast[] = "https://jd-d3v.github.io/boring-web-browser/appcast.xml";\n',
        encoding="utf-8",
    )
    (comp / "newtab" / "newtab_ui.cc").write_text(
        'constexpr char kSearch[] = "https://duckduckgo.com/?q={searchTerms}";\n',
        encoding="utf-8",
    )
    (comp / "core" / "boring_prefs.h").write_text(
        'inline constexpr char kBoringFolderSyncEnabled[] = "boring.folder_sync.enabled";\n',
        encoding="utf-8",
    )
    (comp / "folder_copy" / "folder_sync_crypto.cc").write_text(
        "void Wipe(uint8_t* p, size_t n) { OPENSSL_cleanse(p, n); }\n",
        encoding="utf-8",
    )
    (comp / "folder_copy" / "folder_sync_service.cc").write_text(
        "void Wipe(std::string* s) { ::SecureZeroMemory(s->data(), s->size()); }\n",
        encoding="utf-8",
    )
    (comp / "protection" / "site_rules_handler.cc").write_text(
        "void Cleanse(std::string* s) { OPENSSL_cleanse(s->data(), s->size()); }\n",
        encoding="utf-8",
    )
    (comp / "ai" / "ai_prefs.cc").write_text(
        "void Enc() { ::CryptProtectData(nullptr, nullptr, nullptr, nullptr, nullptr, 0, nullptr); "
        "::SecureZeroMemory(nullptr, 0); }\n",
        encoding="utf-8",
    )
    (comp / "translate" / "model_store.h").write_text(
        "inline constexpr bool kAllowAutomaticModelDownloads = false;\n",
        encoding="utf-8",
    )
    (comp / "drm_handoff" / "drm_handoff.h").write_text(
        "struct HandoffDecision { bool auto_launch_allowed = false; };\n",
        encoding="utf-8",
    )
    return root


class _BoundedTrackingStream:
    """Sparse virtual BinaryIO claiming a huge file size while tracking total reads."""

    def __init__(self, prefix: bytes, total_size: int) -> None:
        self._prefix = prefix
        self._size = total_size
        self._pos = 0
        self.total_bytes_read = 0

    def seek(self, offset: int, whence: int = 0) -> int:
        if whence == 0:
            self._pos = offset
        elif whence == 1:
            self._pos += offset
        elif whence == 2:
            self._pos = self._size + offset
        return self._pos

    def read(self, n: int = -1) -> bytes:
        if n < 0:
            raise AssertionError("Unbounded read() called on PE stream")
        self.total_bytes_read += n
        if self._pos >= self._size:
            return b""
        end = min(self._pos + n, self._size)
        out = bytearray(end - self._pos)
        if self._pos < len(self._prefix):
            copy_end = min(end, len(self._prefix))
            out[: copy_end - self._pos] = self._prefix[self._pos : copy_end]
        self._pos = end
        return bytes(out)


class TestPEHardeningParser(unittest.TestCase):
    def _check_map(self, evaluated: dict[str, Any]) -> dict[str, dict[str, Any]]:
        return {c["id"].split(".")[-1]: c for c in evaluated["checks"]}

    def test_fully_hardened_signed_pe32plus_passes_all_checks(self) -> None:
        raw = build_synthetic_pe(authenticode="signed", cet_compat=True)
        parsed = sa.parse_pe_bytes(raw, name="chrome.exe")
        evaluated = sa.evaluate_pe_info(parsed)
        checks = self._check_map(evaluated)

        self.assertEqual(parsed["format"], "PE32+")
        self.assertEqual(parsed["machine"], "x64 (AMD64)")
        self.assertEqual(evaluated["status"], "pass")
        for key in (
            "dynamic_base",
            "high_entropy_va",
            "nx_compat",
            "guard_cf",
            "cet_compat",
            "authenticode",
        ):
            self.assertEqual(checks[key]["status"], "pass", key)
        self.assertEqual(parsed["load_config"]["guard_cf_function_count"], 1234)
        self.assertTrue(parsed["load_config"]["has_security_cookie"])
        self.assertTrue(parsed["mitigations"]["authenticode_present"])

    def test_unsigned_hardened_pe32plus_reports_honest_unsigned_warn(self) -> None:
        raw = build_synthetic_pe(authenticode="unsigned", cet_compat=True)
        evaluated = sa.evaluate_pe_info(sa.parse_pe_bytes(raw, name="chrome.dll"))
        checks = self._check_map(evaluated)

        self.assertEqual(evaluated["status"], "warn")
        self.assertEqual(checks["dynamic_base"]["status"], "pass")
        self.assertEqual(checks["high_entropy_va"]["status"], "pass")
        self.assertEqual(checks["nx_compat"]["status"], "pass")
        self.assertEqual(checks["guard_cf"]["status"], "pass")
        self.assertEqual(checks["cet_compat"]["status"], "pass")
        self.assertEqual(checks["authenticode"]["status"], "warn")
        self.assertIn("Unsigned", checks["authenticode"]["detail"])

    def test_missing_dynamic_base_aslr_fails(self) -> None:
        flags = ALL_HARDENED_DLL_CHARS & ~sa.IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
        raw = build_synthetic_pe(dll_characteristics=flags, authenticode="signed")
        evaluated = sa.evaluate_pe_info(sa.parse_pe_bytes(raw, name="chrome.exe"))
        checks = self._check_map(evaluated)

        self.assertEqual(evaluated["status"], "fail")
        self.assertEqual(checks["dynamic_base"]["status"], "fail")
        self.assertEqual(checks["high_entropy_va"]["status"], "pass")
        self.assertEqual(checks["nx_compat"]["status"], "pass")
        self.assertEqual(checks["guard_cf"]["status"], "pass")

    def test_missing_high_entropy_va_fails_on_pe32plus(self) -> None:
        flags = ALL_HARDENED_DLL_CHARS & ~sa.IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA
        raw = build_synthetic_pe(dll_characteristics=flags, authenticode="signed")
        evaluated = sa.evaluate_pe_info(sa.parse_pe_bytes(raw, name="chrome.dll"))
        checks = self._check_map(evaluated)

        self.assertEqual(evaluated["status"], "fail")
        self.assertEqual(checks["high_entropy_va"]["status"], "fail")
        self.assertEqual(checks["dynamic_base"]["status"], "pass")

    def test_missing_nx_compat_dep_fails(self) -> None:
        flags = ALL_HARDENED_DLL_CHARS & ~sa.IMAGE_DLLCHARACTERISTICS_NX_COMPAT
        raw = build_synthetic_pe(dll_characteristics=flags, authenticode="signed")
        evaluated = sa.evaluate_pe_info(sa.parse_pe_bytes(raw, name="chrome_elf.dll"))
        checks = self._check_map(evaluated)

        self.assertEqual(evaluated["status"], "fail")
        self.assertEqual(checks["nx_compat"]["status"], "fail")

    def test_missing_guard_cf_fails_with_rust_hint_for_boring_adblock(self) -> None:
        flags = ALL_HARDENED_DLL_CHARS & ~sa.IMAGE_DLLCHARACTERISTICS_GUARD_CF
        raw = build_synthetic_pe(
            dll_characteristics=flags,
            guard_flags=sa.IMAGE_GUARD_CF_INSTRUMENTED,
            guard_cf_function_count=0,
            cet_compat=False,
            authenticode="unsigned",
        )
        evaluated = sa.evaluate_pe_info(
            sa.parse_pe_bytes(raw, name="boring_adblock.dll")
        )
        checks = self._check_map(evaluated)

        self.assertEqual(evaluated["status"], "fail")
        self.assertEqual(checks["guard_cf"]["status"], "fail")
        self.assertIn("control-flow-guard=checks", checks["guard_cf"]["detail"])
        self.assertEqual(checks["cet_compat"]["status"], "info")

    def test_guard_cf_header_without_load_config_instrumentation_warns(self) -> None:
        raw = build_synthetic_pe(
            dll_characteristics=ALL_HARDENED_DLL_CHARS,
            guard_flags=0,
            guard_cf_function_count=0,
            authenticode="signed",
        )
        evaluated = sa.evaluate_pe_info(sa.parse_pe_bytes(raw, name="chrome.exe"))
        checks = self._check_map(evaluated)
        self.assertEqual(checks["guard_cf"]["status"], "warn")
        self.assertIn("IMAGE_GUARD_CF_INSTRUMENTED", checks["guard_cf"]["detail"])

    def test_malformed_load_config_rva_warns_without_crashing(self) -> None:
        raw = build_synthetic_pe(
            malformed_load_config_rva=True,
            authenticode="signed",
        )
        parsed = sa.parse_pe_bytes(raw, name="chrome.exe")
        evaluated = sa.evaluate_pe_info(parsed)
        checks = self._check_map(evaluated)
        self.assertTrue(parsed["load_config"]["malformed"])
        self.assertEqual(checks["guard_cf"]["status"], "warn")

    def test_debug_directory_rva_fallback_detects_cet_compat(self) -> None:
        raw = build_synthetic_pe(
            cet_compat=True,
            debug_via_rva_only=True,
            authenticode="signed",
        )
        parsed = sa.parse_pe_bytes(raw, name="chrome.exe")
        self.assertTrue(parsed["mitigations"]["cet_compat"])

    def test_malformed_security_directory_fails_authenticode_check(self) -> None:
        raw = build_synthetic_pe(authenticode="malformed")
        evaluated = sa.evaluate_pe_info(sa.parse_pe_bytes(raw, name="chrome.exe"))
        checks = self._check_map(evaluated)
        self.assertEqual(checks["authenticode"]["status"], "fail")
        self.assertEqual(evaluated["status"], "fail")

        # Also catch WIN_CERTIFICATE dwLength > Security Directory size
        signed = bytearray(build_synthetic_pe(authenticode="signed"))
        dd_off = 0x80 + 24 + 112
        sec_off, sec_sz = struct.unpack_from(
            "<II", signed, dd_off + sa.IMAGE_DIRECTORY_ENTRY_SECURITY * 8
        )
        struct.pack_into("<I", signed, sec_off, sec_sz + 64)
        eval2 = sa.evaluate_pe_info(sa.parse_pe_bytes(signed, name="chrome.exe"))
        checks2 = self._check_map(eval2)
        self.assertEqual(checks2["authenticode"]["status"], "fail")

    def test_pe32_32bit_and_arm64_pe32plus_support(self) -> None:
        pe32_flags = (
            sa.IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
            | sa.IMAGE_DLLCHARACTERISTICS_NX_COMPAT
            | sa.IMAGE_DLLCHARACTERISTICS_GUARD_CF
        )
        raw32 = build_synthetic_pe(
            is_pe64=False, dll_characteristics=pe32_flags, authenticode="signed"
        )
        parsed32 = sa.parse_pe_bytes(raw32, name="legacy.dll")
        eval32 = sa.evaluate_pe_info(parsed32)
        checks32 = self._check_map(eval32)
        self.assertEqual(parsed32["format"], "PE32")
        self.assertEqual(checks32["high_entropy_va"]["status"], "info")
        self.assertEqual(eval32["status"], "pass")

        raw_arm64 = build_synthetic_pe(
            is_pe64=True, machine=0xAA64, authenticode="signed"
        )
        parsed_arm64 = sa.parse_pe_bytes(raw_arm64, name="chrome.exe")
        self.assertEqual(parsed_arm64["machine"], "ARM64 (AArch64)")

    def test_bounded_reads_never_read_large_binary_body(self) -> None:
        prefix = build_synthetic_pe(authenticode="unsigned", cet_compat=True)
        fake_512mb = 512 * 1024 * 1024
        stream = _BoundedTrackingStream(prefix, fake_512mb)
        parsed = sa.parse_pe_stream(stream, fake_512mb, name="huge.dll")  # type: ignore[arg-type]
        self.assertTrue(parsed["valid_pe"])
        self.assertTrue(parsed["mitigations"]["guard_cf"])
        self.assertTrue(parsed["mitigations"]["cet_compat"])
        self.assertLess(stream.total_bytes_read, 4096)


class TestMalformedAndTruncatedPE(unittest.TestCase):
    def test_rejects_empty_and_truncated_dos_headers(self) -> None:
        for payload in (b"", b"MZ", b"MZ" + b"\x00" * 30):
            with self.subTest(size=len(payload)), self.assertRaises(sa.PEFormatError):
                sa.parse_pe_bytes(payload)

    def test_rejects_non_mz_magic(self) -> None:
        with self.assertRaises(sa.PEFormatError):
            sa.parse_pe_bytes(b"\x7fELF" + b"\x00" * 256)

    def test_rejects_bad_e_lfanew_values(self) -> None:
        for bad_off in (0, 32, 0x2000, sa.MAX_PE_HEADER_OFFSET + 64):
            buf = bytearray(256)
            buf[0:2] = sa.DOS_MAGIC
            struct.pack_into("<I", buf, 0x3C, bad_off)
            with self.subTest(e_lfanew=bad_off), self.assertRaises(sa.PEFormatError):
                sa.parse_pe_bytes(buf)

    def test_rejects_bad_pe_signature(self) -> None:
        buf = bytearray(build_synthetic_pe())
        buf[0x80:0x84] = b"NOPE"
        with self.assertRaises(sa.PEFormatError):
            sa.parse_pe_bytes(buf)

    def test_rejects_invalid_optional_header_magic(self) -> None:
        buf = bytearray(build_synthetic_pe())
        struct.pack_into("<H", buf, 0x80 + 24, 0x0999)
        with self.assertRaises(sa.PEFormatError):
            sa.parse_pe_bytes(buf)

    def test_rejects_truncated_optional_header_and_section_table(self) -> None:
        valid = build_synthetic_pe()
        # Truncate mid-optional-header
        with self.assertRaises(sa.PEFormatError):
            sa.parse_pe_bytes(valid[: 0x80 + 80])
        # Truncate mid-section-table
        with self.assertRaises(sa.PEFormatError):
            sa.parse_pe_bytes(valid[: 0x80 + 24 + 240 + 10])

    def test_rejects_excessive_section_count(self) -> None:
        buf = bytearray(build_synthetic_pe())
        struct.pack_into("<H", buf, 0x80 + 6, sa.MAX_SECTIONS + 50)
        with self.assertRaises(sa.PEFormatError):
            sa.parse_pe_bytes(buf)

    def test_clamps_huge_number_of_rva_and_sizes_safely(self) -> None:
        raw = build_synthetic_pe(raw_num_rva=0xFFFFFFFF, authenticode="signed")
        parsed = sa.parse_pe_bytes(raw, name="clamped.exe")
        self.assertTrue(parsed["valid_pe"])
        self.assertTrue(parsed["mitigations"]["guard_cf"])

    def test_audit_pe_directory_reports_missing_and_corrupt_binaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pe-audit-") as td:
            out_dir = Path(td)
            (out_dir / "chrome.exe").write_bytes(
                build_synthetic_pe(authenticode="signed")
            )
            (out_dir / "chrome.dll").write_bytes(b"corrupt-not-a-pe")
            # chrome_elf.dll and boring_adblock.dll deliberately absent
            section, checks = sa.audit_pe_directory(out_dir)

        by_name = {b["name"]: b for b in section["binaries"]}
        self.assertEqual(by_name["chrome.exe"]["status"], "pass")
        self.assertEqual(by_name["chrome.dll"]["status"], "fail")
        self.assertFalse(by_name["chrome.dll"]["valid_pe"])
        self.assertFalse(by_name["chrome_elf.dll"]["present"])
        self.assertFalse(by_name["boring_adblock.dll"]["present"])
        self.assertTrue(any(c.status == "fail" for c in checks))


class TestSandboxFlagAudit(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="sandbox-audit-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        create_minimal_clean_repo(self.tmp)
        self.core = self.tmp / "boring-core"

    def test_clean_tree_passes_with_zero_findings(self) -> None:
        section, checks = sa.audit_sandbox_flags(self.core)
        self.assertEqual(section["status"], "pass")
        self.assertEqual(section["findings"], [])
        self.assertEqual(checks[0].status, "pass")

    def test_detects_forbidden_flags_across_file_types(self) -> None:
        (self.core / "components" / "boring" / "core" / "bad.cc").write_text(
            'const char* a = "--no-sandbox";\n'
            "cmd.AppendSwitch(switches::kNoSandbox);\n"
            'const char* b = "--disable-gpu-sandbox";\n'
            'const char* c = "--disable-seccomp-filter-sandbox";\n',
            encoding="utf-8",
        )
        (self.core / "tools" / "launch_bad.py").write_text(
            'ARGS = ["--no-sandbox"]\n', encoding="utf-8"
        )
        (self.core / "patches" / "bad.patch").write_text(
            "--- a/foo.cc\n+++ b/foo.cc\n"
            "@@ -1,2 +1,3 @@\n"
            "-  // old --no-sandbox removed\n"
            '+  cmd.AppendSwitch("--no-sandbox");\n'
            '+#define kSneakyFlag "--disable-gpu-sandbox"\n',
            encoding="utf-8",
        )

        section, checks = sa.audit_sandbox_flags(self.core)
        self.assertEqual(section["status"], "fail")
        self.assertEqual(checks[0].status, "fail")
        flags_found = {f["flag"] for f in section["findings"]}
        self.assertEqual(
            flags_found,
            {"--no-sandbox", "kNoSandbox", "disable-gpu-sandbox", "disable-seccomp"},
        )
        files_found = {f["file"] for f in section["findings"]}
        self.assertIn("boring-core/components/boring/core/bad.cc", files_found)
        self.assertIn("boring-core/tools/launch_bad.py", files_found)
        self.assertIn("boring-core/patches/bad.patch", files_found)

    def test_ignores_comments_tests_removed_patch_lines_and_allowlist(self) -> None:
        (self.core / "components" / "boring" / "core" / "comments.cc").write_text(
            "// Never pass --no-sandbox or kNoSandbox.\n"
            "/* Block comment mentioning\n"
            "   --disable-gpu-sandbox and --disable-seccomp */\n"
            'const char* ok = "--no-sandbox";  // security-audit: allow-sandbox-flag\n',
            encoding="utf-8",
        )
        (self.core / "tools" / "doc.py").write_text(
            "# Never launch with --no-sandbox or --disable-gpu-sandbox\n",
            encoding="utf-8",
        )
        (self.core / "patches" / "remove_only.patch").write_text(
            "--- a/foo.cc\n+++ b/foo.cc\n"
            '-  cmd.AppendSwitch("--no-sandbox");\n'
            "+  // removed --no-sandbox safely\n",
            encoding="utf-8",
        )
        tests_dir = self.core / "tools" / "tests"
        tests_dir.mkdir(parents=True, exist_ok=True)
        (tests_dir / "test_dummy.py").write_text(
            'BAD = "--no-sandbox"\n', encoding="utf-8"
        )
        (self.core / "components" / "boring" / "core" / "foo_unittest.cc").write_text(
            "EXPECT_FALSE(cmd.HasSwitch(switches::kNoSandbox));\n", encoding="utf-8"
        )

        section, checks = sa.audit_sandbox_flags(self.core)
        self.assertEqual(section["findings"], [])
        self.assertEqual(section["status"], "pass")
        self.assertEqual(checks[0].status, "pass")


class TestExternalUrlAudit(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="url-audit-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        create_minimal_clean_repo(self.tmp)
        self.core = self.tmp / "boring-core"
        self.comp = self.core / "components" / "boring"

    def test_clean_tree_passes_url_cross_check(self) -> None:
        section, checks = sa.audit_external_urls(self.core)
        self.assertEqual(section["status"], "pass")
        self.assertEqual(section["undocumented_findings"], [])
        self.assertTrue(all(c.status == "pass" for c in checks))

    def test_detects_undocumented_endpoint_in_new_component_file(self) -> None:
        (self.comp / "core" / "telemetry.cc").write_text(
            'constexpr char kPing[] = "https://tracker.example.net/v1/ping";\n',
            encoding="utf-8",
        )
        section, checks = sa.audit_external_urls(self.core)
        self.assertEqual(section["status"], "fail")
        self.assertEqual(len(section["undocumented_findings"]), 1)
        hit = section["undocumented_findings"][0]
        self.assertEqual(hit["host"], "tracker.example.net")
        self.assertEqual(hit["line"], 1)
        self.assertTrue(any(c.status == "fail" for c in checks))

    def test_detects_undocumented_host_in_claimed_and_allowlisted_files(self) -> None:
        with (self.comp / "lists" / "list_updater.cc").open("a", encoding="utf-8") as f:
            f.write('constexpr char kSneaky[] = "https://evil.example.org/lists";\n')
        with (self.comp / "newtab" / "newtab_ui.cc").open("a", encoding="utf-8") as f:
            f.write(
                'const char* kRaw = R"HTML(<a href="https://beacon.example.com/x">)HTML";\n'
            )

        section, _checks = sa.audit_external_urls(self.core)
        hosts = {f["host"] for f in section["undocumented_findings"]}
        self.assertEqual(hosts, {"evil.example.org", "beacon.example.com"})

    def test_ignores_commented_urls_and_catches_http_rdap_entry(self) -> None:
        (self.comp / "core" / "docs_only.cc").write_text(
            "// Reference: https://not-a-phone-home.example.org/spec\n"
            "/* Also see https://block-comment.example.org/doc */\n",
            encoding="utf-8",
        )
        section, _checks = sa.audit_external_urls(self.core)
        self.assertEqual(section["undocumented_findings"], [])

        # Inject insecure http:// into RDAP hosts_file
        (self.comp / "passport" / "rdap_bootstrap.inc").write_text(
            '{"com", "http://rdap.insecure.example/com/v1/"},\n', encoding="utf-8"
        )
        section2, checks2 = sa.audit_external_urls(self.core)
        self.assertEqual(section2["status"], "fail")
        self.assertFalse(section2["rdap_all_https"])
        self.assertTrue(
            any(
                c.id == "source.connections_manifest" and c.status == "fail"
                for c in checks2
            )
        )


class TestCryptoAndHygieneAudit(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="crypto-audit-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        create_minimal_clean_repo(self.tmp)
        self.core = self.tmp / "boring-core"
        self.comp = self.core / "components" / "boring"

    def test_clean_invariants_pass(self) -> None:
        section, checks = sa.audit_crypto_and_hygiene(self.core)
        self.assertEqual(section["status"], "pass")
        self.assertTrue(all(c.status == "pass" for c in checks))

    def test_detects_plaintext_passphrase_pref(self) -> None:
        with (self.comp / "core" / "boring_prefs.h").open("a", encoding="utf-8") as f:
            f.write('inline constexpr char kBad[] = "boring.folder_sync.passphrase";\n')
        _section, checks = sa.audit_crypto_and_hygiene(self.core)
        by_id = {c.id: c for c in checks}
        self.assertEqual(
            by_id["source.crypto.no_plaintext_passphrase_prefs"].status, "fail"
        )

    def test_detects_missing_cleanse_in_sync_crypto_and_ui(self) -> None:
        (self.comp / "folder_copy" / "folder_sync_crypto.cc").write_text(
            "// OPENSSL_cleanse(p, n); commented out!\nvoid Wipe() {}\n",
            encoding="utf-8",
        )
        (self.comp / "protection" / "site_rules_handler.cc").write_text(
            "void Cleanse(std::string* s) { s->clear(); }\n", encoding="utf-8"
        )
        _section, checks = sa.audit_crypto_and_hygiene(self.core)
        by_id = {c.id: c for c in checks}
        self.assertEqual(by_id["source.crypto.sync_crypto_cleanse"].status, "fail")
        self.assertEqual(by_id["source.crypto.sync_ui_cleanse"].status, "fail")

    def test_detects_translate_auto_download_and_drm_auto_launch_regressions(
        self,
    ) -> None:
        (self.comp / "translate" / "model_store.h").write_text(
            "inline constexpr bool kAllowAutomaticModelDownloads = true;\n",
            encoding="utf-8",
        )
        (self.comp / "drm_handoff" / "drm_handoff.cc").write_text(
            "void Bad(HandoffDecision* d) { d->auto_launch_allowed = true; }\n",
            encoding="utf-8",
        )
        _section, checks = sa.audit_crypto_and_hygiene(self.core)
        by_id = {c.id: c for c in checks}
        self.assertEqual(
            by_id["source.privacy.translate_no_auto_downloads"].status, "fail"
        )
        self.assertEqual(by_id["source.privacy.drm_no_auto_launch"].status, "fail")


class TestArgsGnAudit(unittest.TestCase):
    def _audit_text(self, text: str) -> tuple[dict[str, Any], dict[str, sa.AuditCheck]]:
        with tempfile.TemporaryDirectory(prefix="argsgn-audit-") as td:
            p = Path(td) / "args.gn"
            p.write_text(text, encoding="utf-8")
            section, checks = sa.audit_args_gn(p)
        return section, {c.id: c for c in checks}

    def test_ideal_release_args_gn_passes_cleanly(self) -> None:
        section, checks = self._audit_text(
            "is_debug=false\n"
            "is_official_build=true\n"
            "chrome_pgo_phase=2\n"
            'target_cpu="x64"\n'
            "is_component_build=false\n"
            "dcheck_always_on=false\n"
            "pdf_enable_xfa=false\n"
            "enable_reporting=false\n"
            'google_api_key=""\n'
        )
        self.assertEqual(section["overrides"], [])
        self.assertTrue(all(c.status == "pass" for c in checks.values()))

    def test_flags_weak_dev_settings_and_trailing_pgo_override(self) -> None:
        section, checks = self._audit_text(
            "chrome_pgo_phase=2\n"
            "is_debug=true\n"
            "enable_nacl=true\n"
            "is_official_build=false\n"
            "chrome_pgo_phase=0\n"
            'target_cpu="x86"\n'
            "is_component_build=true\n"
            "dcheck_always_on=true\n"
            "pdf_enable_xfa=true\n"
            "is_cfi=false\n"
        )
        self.assertEqual(checks["args_gn.is_debug"].status, "fail")
        self.assertEqual(checks["args_gn.enable_nacl"].status, "fail")
        self.assertEqual(checks["args_gn.is_official_build"].status, "warn")
        self.assertEqual(checks["args_gn.chrome_pgo_phase"].status, "warn")
        self.assertIn("L1=2 -> L5=0", checks["args_gn.chrome_pgo_phase"].detail)
        self.assertEqual(checks["args_gn.target_cpu"].status, "warn")
        self.assertEqual(checks["args_gn.weak_dev_settings"].status, "fail")
        self.assertEqual(len(section["overrides"]), 1)
        self.assertEqual(section["overrides"][0]["key"], "chrome_pgo_phase")

    def test_pgo_phase_1_instrumentation_build_fails(self) -> None:
        _section, checks = self._audit_text(
            "is_debug=false\n"
            "is_official_build=true\n"
            "chrome_pgo_phase=1\n"
            'target_cpu="arm64"\n'
        )
        self.assertEqual(checks["args_gn.chrome_pgo_phase"].status, "fail")
        self.assertEqual(checks["args_gn.target_cpu"].status, "pass")


class TestLiveRepoAndCLI(unittest.TestCase):
    def test_live_repo_passes_cleanly_even_in_strict_mode(self) -> None:
        report = sa.run_audit(repo=REPO, strict=True)
        summary = report["summary"]
        self.assertTrue(summary["overall_ok"], report["checks"])
        self.assertEqual(summary["overall_status"], "pass")
        self.assertEqual(summary["failed"], 0)
        self.assertEqual(summary["warned"], 0)
        self.assertGreaterEqual(summary["passed"], 10)
        self.assertEqual(report["source_audit"]["sandbox_flags"]["findings"], [])
        self.assertEqual(
            report["source_audit"]["external_urls"]["undocumented_findings"], []
        )
        md = sa.render_markdown(report)
        self.assertNotRegex(md, EM_DASH_RE)
        self.assertIn("# Boring Browser Security & Binary Hardening Audit", md)

    def test_cli_json_markdown_and_strict_mode_with_synthetic_out_dir(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cli-audit-") as td:
            root = Path(td)
            repo_dir = create_minimal_clean_repo(root / "repo")
            out_dir = root / "out"
            out_dir.mkdir()
            for name in sa.TARGET_BINARIES:
                (out_dir / name).write_bytes(
                    build_synthetic_pe(authenticode="unsigned", cet_compat=True)
                )
            (out_dir / "args.gn").write_text(
                "is_debug=false\nis_official_build=true\nchrome_pgo_phase=2\n"
                'target_cpu="x64"\nis_component_build=false\ndcheck_always_on=false\n',
                encoding="utf-8",
            )

            json_file = root / "report.json"
            md_file = root / "report.md"

            # Unsigned binaries -> WARN: passes non-strict, fails --strict
            rc_normal = sa.main(
                [
                    "--repo",
                    str(repo_dir),
                    "--out-dir",
                    str(out_dir),
                    "--json",
                    str(json_file),
                    "--markdown",
                    str(md_file),
                ]
            )
            self.assertEqual(rc_normal, 0)
            payload = json.loads(json_file.read_text(encoding="utf-8"))
            self.assertEqual(payload["schema_version"], sa.SCHEMA_VERSION)
            self.assertEqual(payload["summary"]["failed"], 0)
            self.assertEqual(payload["summary"]["warned"], 4)
            self.assertTrue(payload["pe_hardening"]["evaluated"])
            self.assertTrue(payload["args_gn_audit"]["evaluated"])
            md_text = md_file.read_text(encoding="utf-8")
            self.assertIn("boring_adblock.dll", md_text)
            self.assertNotRegex(md_text, EM_DASH_RE)

            stdout_buf = io.StringIO()
            with contextlib.redirect_stdout(stdout_buf):
                rc_strict = sa.main(
                    [
                        "--repo",
                        str(repo_dir),
                        "--out-dir",
                        str(out_dir),
                        "--json",
                        "--strict",
                    ]
                )
            self.assertEqual(rc_strict, 1)
            strict_payload = json.loads(stdout_buf.getvalue())
            self.assertFalse(strict_payload["summary"]["overall_ok"])

            # Now sign all 4 synthetic binaries -> passes even in --strict mode!
            for name in sa.TARGET_BINARIES:
                (out_dir / name).write_bytes(
                    build_synthetic_pe(authenticode="signed", cet_compat=True)
                )
            stdout_md = io.StringIO()
            with contextlib.redirect_stdout(stdout_md):
                rc_signed_strict = sa.main(
                    [
                        "--repo",
                        str(repo_dir),
                        "--out-dir",
                        str(out_dir),
                        "--markdown",
                        "--strict",
                    ]
                )
            self.assertEqual(rc_signed_strict, 0)
            self.assertIn("Overall Verdict:** `PASS`", stdout_md.getvalue())

    def test_rust_cargo_config_enables_windows_pe_hardening(self) -> None:
        cfg_path = REPO / "boring-core" / "rust" / ".cargo" / "config.toml"
        raw_text = cfg_path.read_text(encoding="utf-8")
        self.assertNotRegex(raw_text, EM_DASH_RE)

        parsed = tomllib.loads(raw_text)
        targets = parsed.get("target", {})

        def _c_flags(triple: str) -> list[str]:
            flags = targets.get(triple, {}).get("rustflags", [])
            self.assertIsInstance(flags, list, triple)
            collected: list[str] = []
            idx = 0
            while idx < len(flags):
                tok = str(flags[idx])
                if tok == "-C" and idx + 1 < len(flags):
                    collected.append(str(flags[idx + 1]))
                    idx += 2
                elif tok.startswith("-C"):
                    collected.append(tok[2:].lstrip("="))
                    idx += 1
                else:
                    collected.append(tok)
                    idx += 1
            return collected

        x64_flags = _c_flags("x86_64-pc-windows-msvc")
        self.assertIn("target-feature=+crt-static", x64_flags)
        self.assertIn("control-flow-guard=checks", x64_flags)
        self.assertIn("link-arg=/CETCOMPAT", x64_flags)

        arm64_flags = _c_flags("aarch64-pc-windows-msvc")
        self.assertIn("target-feature=+crt-static", arm64_flags)
        self.assertIn("control-flow-guard=checks", arm64_flags)
        self.assertFalse(
            any("cetcompat" in flag.lower() for flag in arm64_flags),
            f"/CETCOMPAT is x86/x64-only and must not be set on ARM64: {arm64_flags}",
        )

    def test_cli_returns_exit_2_on_missing_paths(self) -> None:
        stderr_buf = io.StringIO()
        with contextlib.redirect_stderr(stderr_buf):
            rc = sa.main(["--out-dir", str(REPO / "does-not-exist-xyz")])
        self.assertEqual(rc, 2)
        self.assertIn("does not exist", stderr_buf.getvalue())

        stderr_buf2 = io.StringIO()
        with contextlib.redirect_stderr(stderr_buf2):
            rc2 = sa.main(["--args-gn", str(REPO / "no-such-args.gn")])
        self.assertEqual(rc2, 2)
        self.assertIn("does not exist", stderr_buf2.getvalue())


if __name__ == "__main__":
    unittest.main()
