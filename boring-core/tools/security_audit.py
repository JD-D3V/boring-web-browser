#!/usr/bin/env python3
r"""Privacy Guides & Binary Hardening Security Audit Tool for Boring Browser.

Stdlib-only offline/read-only auditor that verifies:
  1. Windows PE Binary Hardening (pure-Python PE32/PE32+ header, Load Config,
     Debug Extended DLL Characteristics, and Authenticode Security Directory
     parser using bounded reads only - never reads whole binaries):
       - chrome.exe, chrome.dll, chrome_elf.dll, boring_adblock.dll
       - IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE (ASLR)
       - IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA (64-bit high-entropy ASLR)
       - IMAGE_DLLCHARACTERISTICS_NX_COMPAT (DEP)
       - IMAGE_DLLCHARACTERISTICS_GUARD_CF (Control Flow Guard + Load Config)
       - IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT (Shadow Stack, informational)
       - Authenticode Security Directory presence (honest unsigned vs signed)
  2. Sandbox & Privacy Source Audit:
       - Forbidden sandbox-weakening flags across boring-core/ outside tests
         and comments (--no-sandbox, kNoSandbox, disable-gpu-sandbox,
         disable-seccomp, disable-site-isolation, disable-web-security)
       - Hardcoded external https:// URLs in boring-core/components/boring/
         cross-checked against protection/connections.json
       - Crypto & secret-hygiene invariants (no plaintext passphrase prefs,
         OPENSSL_cleanse / SecureZeroMemory in sync crypto & UI + AI DPAPI,
         kAllowAutomaticModelDownloads = false in translate,
         auto_launch_allowed = false in DRM handoff)
  3. Build Config (args.gn) Audit:
       - is_debug=false, enable_nacl=false (or absent), is_official_build,
         chrome_pgo_phase (including trailing override detection), target_cpu,
         and weak dev-only / privacy-weakening flags.

Usage:
  python boring-core/tools/security_audit.py --markdown
  python boring-core/tools/security_audit.py \
      --out-dir E:\ung-159-58\build\src\out\Default \
      --args-gn E:\ung-159-112\build\src\out\Default\args.gn \
      --markdown
  python boring-core/tools/security_audit.py --repo . --json --strict
"""

from __future__ import annotations

import argparse
import io
import json
import os
import re
import struct
import sys
import tokenize
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, BinaryIO

SCHEMA_VERSION = 1

DEFAULT_REPO = Path(__file__).resolve().parents[2]

TARGET_BINARIES: tuple[str, ...] = (
    "chrome.exe",
    "chrome.dll",
    "chrome_elf.dll",
    "boring_adblock.dll",
)

# PE / COFF constants (Microsoft PE Format specification)
DOS_MAGIC = b"MZ"
PE_SIGNATURE = b"PE\x00\x00"
PE32_MAGIC = 0x010B
PE32PLUS_MAGIC = 0x020B

MACHINE_NAMES: dict[int, str] = {
    0x014C: "x86 (I386)",
    0x8664: "x64 (AMD64)",
    0xAA64: "ARM64 (AArch64)",
}

# OptionalHeader.DllCharacteristics flags
IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA = 0x0020
IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040
IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY = 0x0080
IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x0100
IMAGE_DLLCHARACTERISTICS_NO_ISOLATION = 0x0200
IMAGE_DLLCHARACTERISTICS_NO_SEH = 0x0400
IMAGE_DLLCHARACTERISTICS_NO_BIND = 0x0800
IMAGE_DLLCHARACTERISTICS_APPCONTAINER = 0x1000
IMAGE_DLLCHARACTERISTICS_GUARD_CF = 0x4000
IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE = 0x8000

# Data directory indices
IMAGE_DIRECTORY_ENTRY_SECURITY = 4  # VirtualAddress is a FILE OFFSET
IMAGE_DIRECTORY_ENTRY_DEBUG = 6
IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG = 10

# Debug directory types and Extended DLL characteristics flags
IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS = 20
IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT = 0x0001
IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT_STRICT_MODE = 0x0002
IMAGE_DLLCHARACTERISTICS_EX_FORWARD_CFI_COMPAT = 0x0040

# Load Config GuardFlags bits
IMAGE_GUARD_CF_INSTRUMENTED = 0x00000100
IMAGE_GUARD_CFW_INSTRUMENTED = 0x00000200
IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT = 0x00000400
IMAGE_GUARD_SECURITY_COOKIE_UNUSED = 0x00000800
IMAGE_GUARD_CF_EXPORT_SUPPRESSION_INFO_PRESENT = 0x00004000
IMAGE_GUARD_CF_LONGJUMP_TABLE_PRESENT = 0x00010000
IMAGE_GUARD_EH_CONTINUATION_TABLE_PRESENT = 0x00400000
IMAGE_GUARD_XFG_ENABLED = 0x00800000

# WIN_CERTIFICATE type for Authenticode PKCS#7 SignedData
WIN_CERT_TYPE_PKCS_SIGNED_DATA = 0x0002

# Bounded-read limits so malformed or multi-hundred-MB PEs stay fast & safe
MAX_PE_HEADER_OFFSET = 16 * 1024 * 1024
MAX_OPTIONAL_HEADER_SIZE = 65536
MAX_SECTIONS = 256
MAX_DATA_DIRECTORIES = 16
MAX_DEBUG_DIRECTORY_BYTES = 16384
MAX_LOAD_CONFIG_BYTES = 1024

# Source scan constants
SANDBOX_SCAN_ROOTS: tuple[str, ...] = (
    "components",
    "chromium_src",
    "patches",
    "rust",
    "tools",
    "branding",
)

SANDBOX_TEXT_SUFFIXES: frozenset[str] = frozenset(
    {
        ".cc",
        ".cpp",
        ".cxx",
        ".c",
        ".h",
        ".hpp",
        ".mm",
        ".m",
        ".py",
        ".js",
        ".ts",
        ".rs",
        ".gn",
        ".gni",
        ".patch",
        ".bat",
        ".cmd",
        ".ps1",
        ".sh",
        ".json",
        ".toml",
        ".xml",
        ".grd",
        ".grdp",
        ".html",
    }
)

SANDBOX_ALLOWLIST_MARKER = "security-audit: allow-sandbox-flag"

FORBIDDEN_SANDBOX_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("--no-sandbox", re.compile(r"--no-sandbox\b", re.IGNORECASE)),
    ("kNoSandbox", re.compile(r"\bkNoSandbox\b")),
    ("disable-gpu-sandbox", re.compile(r"disable-gpu-sandbox\b", re.IGNORECASE)),
    (
        "disable-seccomp",
        re.compile(r"disable-seccomp(?:-[a-z0-9-]+)?\b", re.IGNORECASE),
    ),
    (
        "disable-site-isolation",
        re.compile(r"disable-site-isolation(?:-[a-z0-9-]+)?\b", re.IGNORECASE),
    ),
    ("disable-web-security", re.compile(r"disable-web-security\b", re.IGNORECASE)),
)

# Combined fast pre-filter: stripping comments can only remove matches, never
# create them, so files that do not match this pre-filter need no comment parse.
COMBINED_SANDBOX_PREFILTER_RE = re.compile(
    r"--no-sandbox\b|\bkNoSandbox\b|disable-gpu-sandbox\b|"
    r"disable-seccomp|disable-site-isolation|disable-web-security\b",
    re.IGNORECASE,
)

# Regex tokenizer for stripping C/C++/JS/Rust comments while preserving string
# literals (including C++ raw strings R"delim(...)delim") and exact line counts.
_C_COMMENT_OR_STRING_RE = re.compile(
    r'(?<![A-Za-z0-9_])R"([^ \t\r\n()\\]{0,16})\(.*?\)\1"'
    r'|"(?:\\.|[^"\\\n])*"'
    r"|(?<![A-Za-z0-9_])'(?:\\.|[^'\\\n])*'"
    r"|//[^\n]*"
    r"|/\*.*?\*/",
    re.DOTALL,
)

URL_SCAN_SUFFIXES: frozenset[str] = frozenset(
    {".cc", ".h", ".mm", ".js", ".ts", ".html"}
)

URL_SKIP_SEGMENTS: frozenset[str] = frozenset(
    {"chromium-web-store", "third_party", "notices"}
)

URL_SKIP_RELATIVE_PATHS: frozenset[str] = frozenset(
    {
        "protection/connections_data.h",
        "protection/connections.json",
        "passport/rdap_bootstrap.inc",
        "privacy/debounce_brave.inc",
    }
)

# Non-routable / loopback hosts ignored during external HTTPS endpoint audit.
# Note: example.com / example.net are intentionally NOT ignored here so
# synthetic regression tests using those domains are caught as undocumented.
NON_ROUTABLE_HOSTS: frozenset[str] = frozenset(
    {"localhost", "127.0.0.1", "::1", "example.invalid"}
)

# File-pinned hosts for strictly user-clicked UI navigation links or
# user-configured BYO-API-key actions (never automatic background requests).
# Adding any other host even inside these files still fails the audit.
USER_ACTION_URL_ALLOWLIST: dict[str, frozenset[str]] = {
    "accounts/accounts_rules.cc": frozenset(
        {
            "account.proton.me",
            "accounts.google.com",
            "calendar.google.com",
            "calendar.proton.me",
            "calendar.yahoo.com",
            "drive.google.com",
            "drive.proton.me",
            "login.live.com",
            "login.yahoo.com",
            "mail.google.com",
            "mail.proton.me",
            "mail.yahoo.com",
            "onedrive.live.com",
            "outlook.live.com",
            "www.icloud.com",
        }
    ),
    "ai/ai_summary_service.cc": frozenset(
        {
            "api.groq.com",
            "api.openai.com",
            "generativelanguage.googleapis.com",
            "openrouter.ai",
        }
    ),
    "assistance/gemini_adapter.js": frozenset(
        {
            "accounts.google.com",
            "gemini.google.com",
        }
    ),
    "importer/extension_inventory.cc": frozenset(
        {
            "chromewebstore.google.com",
        }
    ),
    "newtab/newtab_ui.cc": frozenset(
        {
            "duckduckgo.com",
            "gemini.google.com",
            "www.google.com",
            "www.wikipedia.org",
        }
    ),
    "password_hygiene/hibp_k_anon.h": frozenset(
        {
            "api.pwnedpasswords.com",
        }
    ),
}

HTTPS_URL_RE = re.compile(
    r"https://([A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)(?::\d+)?(?:/[^\s\"'<>`\\]*)?",
    re.IGNORECASE,
)

SCHEME_URL_RE = re.compile(r"[\"']([a-z][a-z0-9+.-]*)://", re.IGNORECASE)

PREF_KEY_RE = re.compile(r'"(boring\.[a-z0-9_.]+)"', re.IGNORECASE)

FORBIDDEN_SECRET_PREF_TOKENS: tuple[str, ...] = (
    "passphrase",
    "password",
    "secret",
    "private_key",
    "master_key",
    "sync_key",
    "vault_key",
    "derived_key",
    "plaintext",
)

GN_ASSIGN_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*$")


class AuditConfigError(ValueError):
    """Raised when CLI paths or configuration cannot be resolved."""


class PEFormatError(ValueError):
    """Raised when a binary is truncated, corrupted, or not a valid PE file."""


@dataclass(frozen=True)
class AuditCheck:
    """One atomic audit check outcome."""

    id: str
    category: str
    name: str
    status: str  # "pass" | "warn" | "fail" | "info"
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "category": self.category,
            "name": self.name,
            "status": self.status,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class PESection:
    """Minimal PE section header entry for RVA-to-file-offset translation."""

    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_pointer: int


# ---------------------------------------------------------------------------
# 1. Pure-Python Bounded PE32 / PE32+ Header, Load Config & Authenticode Parser
# ---------------------------------------------------------------------------


def _read_exact_at(
    stream: BinaryIO, offset: int, length: int, file_size: int, label: str
) -> bytes:
    """Read exactly `length` bytes at `offset`, enforcing file bounds."""
    if offset < 0 or length < 0 or offset + length > file_size:
        raise PEFormatError(
            f"{label}: range [{offset}, {offset + length}) exceeds file size {file_size}"
        )
    stream.seek(offset)
    data = stream.read(length)
    if len(data) != length:
        raise PEFormatError(
            f"{label}: expected {length} bytes at offset {offset}, got {len(data)}"
        )
    return data


def _rva_to_file_offset(
    rva: int, sections: Sequence[PESection], file_size: int
) -> int | None:
    """Translate a PE RVA to a raw file offset using section headers."""
    if rva <= 0:
        return None
    for sec in sections:
        mapped_span = max(sec.virtual_size, sec.raw_size)
        if mapped_span <= 0:
            continue
        if sec.virtual_address <= rva < sec.virtual_address + mapped_span:
            delta = rva - sec.virtual_address
            if delta >= sec.raw_size:
                return None
            file_off = sec.raw_pointer + delta
            if 0 <= file_off < file_size:
                return file_off
            return None
    return None


def _parse_security_directory(
    stream: BinaryIO,
    sec_offset: int,
    sec_size: int,
    file_size: int,
) -> dict[str, Any]:
    """Inspect PE Data Directory[4] (Authenticode Certificate Table).

    Per the PE/COFF spec, Security Directory's VirtualAddress field is a raw
    file offset rather than an RVA.
    """
    if sec_offset == 0 or sec_size == 0:
        return {
            "present": False,
            "status": "unsigned",
            "file_offset": 0,
            "size": 0,
            "cert_revision": None,
            "cert_type": None,
            "detail": "Unsigned (Security Directory absent)",
        }

    if sec_offset < 64 or sec_size < 8 or sec_offset + sec_size > file_size:
        return {
            "present": False,
            "status": "malformed",
            "file_offset": sec_offset,
            "size": sec_size,
            "cert_revision": None,
            "cert_type": None,
            "detail": (
                f"Malformed Security Directory (offset={sec_offset}, "
                f"size={sec_size}, file_size={file_size})"
            ),
        }

    cert_hdr = _read_exact_at(
        stream, sec_offset, 8, file_size, "WIN_CERTIFICATE header"
    )
    dw_length, w_revision, w_cert_type = struct.unpack("<IHH", cert_hdr)
    if dw_length < 8 or dw_length > sec_size or sec_offset + dw_length > file_size:
        return {
            "present": False,
            "status": "malformed",
            "file_offset": sec_offset,
            "size": sec_size,
            "cert_revision": w_revision,
            "cert_type": w_cert_type,
            "detail": (
                f"Malformed WIN_CERTIFICATE (dwLength={dw_length}, "
                f"offset={sec_offset}, file_size={file_size})"
            ),
        }

    if w_cert_type == WIN_CERT_TYPE_PKCS_SIGNED_DATA:
        return {
            "present": True,
            "status": "signed_unverified",
            "file_offset": sec_offset,
            "size": sec_size,
            "cert_revision": w_revision,
            "cert_type": w_cert_type,
            "detail": (
                f"Authenticode PKCS#7 blob present ({sec_size} bytes; "
                "trust chain verified externally via WinVerifyTrust / SignPath)"
            ),
        }

    return {
        "present": True,
        "status": "non_pkcs7_certificate",
        "file_offset": sec_offset,
        "size": sec_size,
        "cert_revision": w_revision,
        "cert_type": w_cert_type,
        "detail": (
            f"Security Directory present ({sec_size} bytes) with non-PKCS#7 "
            f"certificate type 0x{w_cert_type:04x}"
        ),
    }


def _parse_extended_dll_characteristics(
    stream: BinaryIO,
    dbg_rva: int,
    dbg_size: int,
    sections: Sequence[PESection],
    file_size: int,
) -> dict[str, Any]:
    """Parse IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS (type 20) for CET_COMPAT."""
    result: dict[str, Any] = {
        "present": False,
        "value": 0,
        "hex": "0x00000000",
        "cet_compat": False,
        "cet_compat_strict": False,
        "forward_cfi_compat": False,
    }
    if dbg_rva == 0 or dbg_size < 28:
        return result

    dbg_off = _rva_to_file_offset(dbg_rva, sections, file_size)
    if dbg_off is None:
        return result

    bounded = min(dbg_size, MAX_DEBUG_DIRECTORY_BYTES, file_size - dbg_off)
    if bounded < 28:
        return result

    raw = _read_exact_at(stream, dbg_off, bounded, file_size, "Debug Directory")
    entry_count = bounded // 28
    for idx in range(entry_count):
        (
            _chars,
            _ts,
            _maj,
            _min,
            dbg_type,
            size_of_data,
            addr_of_raw,
            ptr_to_raw,
        ) = struct.unpack_from("<IIHHIIII", raw, idx * 28)
        if dbg_type != IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS or size_of_data < 4:
            continue
        ex_off = (
            ptr_to_raw
            if ptr_to_raw > 0
            else _rva_to_file_offset(addr_of_raw, sections, file_size)
        )
        if ex_off is None or ex_off + 4 > file_size:
            continue
        ex_bytes = _read_exact_at(
            stream, ex_off, 4, file_size, "Extended DLL Characteristics"
        )
        ex_val = struct.unpack("<I", ex_bytes)[0]
        result["present"] = True
        result["value"] = ex_val
        result["hex"] = f"0x{ex_val:08x}"
        result["cet_compat"] = bool(ex_val & IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT)
        result["cet_compat_strict"] = bool(
            ex_val & IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT_STRICT_MODE
        )
        result["forward_cfi_compat"] = bool(
            ex_val & IMAGE_DLLCHARACTERISTICS_EX_FORWARD_CFI_COMPAT
        )
        break
    return result


def _parse_load_config(
    stream: BinaryIO,
    lc_rva: int,
    lc_size: int,
    is_pe64: bool,
    sections: Sequence[PESection],
    file_size: int,
) -> dict[str, Any]:
    """Parse bounded IMAGE_LOAD_CONFIG_DIRECTORY64/32 for Guard CF metadata."""
    result: dict[str, Any] = {
        "present": False,
        "malformed": False,
        "size": 0,
        "has_security_cookie": False,
        "guard_flags": None,
        "guard_flags_hex": None,
        "guard_cf_instrumented": False,
        "guard_cf_function_table_present": False,
        "guard_cf_function_count": None,
        "guard_cf_longjump_present": False,
    }
    if lc_rva == 0 or lc_size == 0:
        return result

    lc_off = _rva_to_file_offset(lc_rva, sections, file_size)
    if lc_off is None or lc_off + 4 > file_size:
        result["malformed"] = True
        return result

    read_len = min(max(lc_size, 4), MAX_LOAD_CONFIG_BYTES, file_size - lc_off)
    if read_len < 4:
        result["malformed"] = True
        return result

    raw = _read_exact_at(stream, lc_off, read_len, file_size, "Load Config Directory")
    struct_size = struct.unpack_from("<I", raw, 0)[0]
    if struct_size < 4:
        result["malformed"] = True
        return result

    effective_len = min(struct_size, len(raw))
    result["present"] = True
    result["size"] = struct_size

    cookie_off = 0x58 if is_pe64 else 0x3C
    cookie_fmt = "<Q" if is_pe64 else "<I"
    cookie_sz = 8 if is_pe64 else 4
    if effective_len >= cookie_off + cookie_sz:
        cookie = struct.unpack_from(cookie_fmt, raw, cookie_off)[0]
        result["has_security_cookie"] = cookie != 0

    cf_count_off = 0x88 if is_pe64 else 0x54
    cf_count_fmt = "<Q" if is_pe64 else "<I"
    cf_count_sz = 8 if is_pe64 else 4
    if effective_len >= cf_count_off + cf_count_sz:
        result["guard_cf_function_count"] = struct.unpack_from(
            cf_count_fmt, raw, cf_count_off
        )[0]

    gf_off = 0x90 if is_pe64 else 0x58
    if effective_len >= gf_off + 4:
        gflags = struct.unpack_from("<I", raw, gf_off)[0]
        result["guard_flags"] = gflags
        result["guard_flags_hex"] = f"0x{gflags:08x}"
        result["guard_cf_instrumented"] = bool(gflags & IMAGE_GUARD_CF_INSTRUMENTED)
        result["guard_cf_function_table_present"] = bool(
            gflags & IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT
        )
        result["guard_cf_longjump_present"] = bool(
            gflags & IMAGE_GUARD_CF_LONGJUMP_TABLE_PRESENT
        )

    return result


def parse_pe_stream(
    stream: BinaryIO,
    file_size: int,
    *,
    name: str = "<memory>",
    path: str | None = None,
) -> dict[str, Any]:
    """Parse PE32/PE32+ security hardening headers using strictly bounded reads."""
    if file_size < 64:
        raise PEFormatError(
            f"file too small for DOS header ({file_size} bytes, minimum 64)"
        )

    dos = _read_exact_at(stream, 0, 64, file_size, "DOS header")
    if dos[:2] != DOS_MAGIC:
        raise PEFormatError(f"invalid DOS magic {dos[:2]!r} (expected b'MZ')")

    e_lfanew = struct.unpack_from("<I", dos, 0x3C)[0]
    if e_lfanew < 64 or e_lfanew > MAX_PE_HEADER_OFFSET:
        raise PEFormatError(
            f"invalid PE header offset e_lfanew=0x{e_lfanew:x} "
            f"(allowed [0x40, 0x{MAX_PE_HEADER_OFFSET:x}])"
        )
    if e_lfanew + 24 > file_size:
        raise PEFormatError(
            f"truncated PE/COFF header at e_lfanew=0x{e_lfanew:x} "
            f"(file_size={file_size})"
        )

    pe_coff = _read_exact_at(stream, e_lfanew, 24, file_size, "PE/COFF header")
    if pe_coff[:4] != PE_SIGNATURE:
        raise PEFormatError(
            f"invalid PE signature {pe_coff[:4]!r} at 0x{e_lfanew:x} "
            "(expected b'PE\\x00\\x00')"
        )

    (
        machine,
        num_sections,
        _timestamp,
        _ptr_sym,
        _num_sym,
        opt_size,
        _characteristics,
    ) = struct.unpack_from("<HHIIIHH", pe_coff, 4)

    if opt_size < 96 or opt_size > MAX_OPTIONAL_HEADER_SIZE:
        raise PEFormatError(
            f"invalid SizeOfOptionalHeader={opt_size} "
            f"(allowed [96, {MAX_OPTIONAL_HEADER_SIZE}])"
        )
    opt_offset = e_lfanew + 24
    if opt_offset + opt_size > file_size:
        raise PEFormatError(
            f"truncated Optional Header (offset={opt_offset}, size={opt_size}, "
            f"file_size={file_size})"
        )

    opt = _read_exact_at(stream, opt_offset, opt_size, file_size, "Optional Header")
    opt_magic = struct.unpack_from("<H", opt, 0)[0]
    if opt_magic == PE32PLUS_MAGIC:
        is_pe64 = True
        pe_format = "PE32+"
        min_opt_for_rva = 112
        num_rva_off = 108
        dd_off = 112
    elif opt_magic == PE32_MAGIC:
        is_pe64 = False
        pe_format = "PE32"
        min_opt_for_rva = 96
        num_rva_off = 92
        dd_off = 96
    else:
        raise PEFormatError(
            f"unsupported Optional Header magic 0x{opt_magic:04x} "
            "(expected 0x020b PE32+ or 0x010b PE32)"
        )

    if opt_size < min_opt_for_rva:
        raise PEFormatError(
            f"truncated {pe_format} Optional Header ({opt_size} bytes, "
            f"need >= {min_opt_for_rva})"
        )

    dll_chars = struct.unpack_from("<H", opt, 70)[0]
    raw_num_rva = struct.unpack_from("<I", opt, num_rva_off)[0]
    max_fitting_dirs = (opt_size - dd_off) // 8
    num_dirs = min(raw_num_rva, MAX_DATA_DIRECTORIES, max_fitting_dirs)

    data_dirs: list[tuple[int, int]] = []
    for idx in range(num_dirs):
        rva, size = struct.unpack_from("<II", opt, dd_off + idx * 8)
        data_dirs.append((rva, size))

    if num_sections > MAX_SECTIONS:
        raise PEFormatError(
            f"excessive NumberOfSections={num_sections} (max {MAX_SECTIONS})"
        )
    sec_table_off = opt_offset + opt_size
    sec_table_size = num_sections * 40
    if sec_table_off + sec_table_size > file_size:
        raise PEFormatError(
            f"truncated section table ({num_sections} sections at "
            f"0x{sec_table_off:x}, file_size={file_size})"
        )

    sections: list[PESection] = []
    if sec_table_size > 0:
        sec_raw = _read_exact_at(
            stream, sec_table_off, sec_table_size, file_size, "Section Table"
        )
        for idx in range(num_sections):
            base = idx * 40
            raw_name = sec_raw[base : base + 8].split(b"\x00", 1)[0]
            sec_name = raw_name.decode("ascii", errors="replace")
            vsize, vaddr, raw_size, raw_ptr = struct.unpack_from(
                "<IIII", sec_raw, base + 8
            )
            sections.append(
                PESection(
                    name=sec_name,
                    virtual_size=vsize,
                    virtual_address=vaddr,
                    raw_size=raw_size,
                    raw_pointer=raw_ptr,
                )
            )

    sec_dir = (
        data_dirs[IMAGE_DIRECTORY_ENTRY_SECURITY]
        if len(data_dirs) > IMAGE_DIRECTORY_ENTRY_SECURITY
        else (0, 0)
    )
    dbg_dir = (
        data_dirs[IMAGE_DIRECTORY_ENTRY_DEBUG]
        if len(data_dirs) > IMAGE_DIRECTORY_ENTRY_DEBUG
        else (0, 0)
    )
    lc_dir = (
        data_dirs[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG]
        if len(data_dirs) > IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG
        else (0, 0)
    )

    authenticode = _parse_security_directory(stream, sec_dir[0], sec_dir[1], file_size)
    ext_dll_chars = _parse_extended_dll_characteristics(
        stream, dbg_dir[0], dbg_dir[1], sections, file_size
    )
    load_config = _parse_load_config(
        stream, lc_dir[0], lc_dir[1], is_pe64, sections, file_size
    )

    dynamic_base = bool(dll_chars & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE)
    high_entropy_va = bool(dll_chars & IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA)
    nx_compat = bool(dll_chars & IMAGE_DLLCHARACTERISTICS_NX_COMPAT)
    guard_cf = bool(dll_chars & IMAGE_DLLCHARACTERISTICS_GUARD_CF)
    cet_compat = bool(ext_dll_chars["cet_compat"])

    return {
        "name": name,
        "path": path,
        "present": True,
        "valid_pe": True,
        "error": None,
        "file_size": file_size,
        "format": pe_format,
        "is_pe64": is_pe64,
        "machine_raw": machine,
        "machine": MACHINE_NAMES.get(machine, f"0x{machine:04x}"),
        "dll_characteristics": dll_chars,
        "dll_characteristics_hex": f"0x{dll_chars:04x}",
        "mitigations": {
            "dynamic_base": dynamic_base,
            "high_entropy_va": high_entropy_va,
            "nx_compat": nx_compat,
            "guard_cf": guard_cf,
            "cet_compat": cet_compat,
            "authenticode_present": bool(authenticode["present"]),
        },
        "load_config": load_config,
        "extended_dll_characteristics": ext_dll_chars,
        "authenticode": authenticode,
    }


def parse_pe_bytes(
    data: bytes | bytearray, *, name: str = "<memory>"
) -> dict[str, Any]:
    """Parse an in-memory PE32/PE32+ buffer."""
    return parse_pe_stream(io.BytesIO(data), len(data), name=name)


def parse_pe_file(path: Path) -> dict[str, Any]:
    """Parse a PE32/PE32+ file on disk using bounded reads only."""
    file_size = path.stat().st_size
    with path.open("rb") as handle:
        return parse_pe_stream(handle, file_size, name=path.name, path=str(path))


def evaluate_pe_info(pe_info: Mapping[str, Any]) -> dict[str, Any]:
    """Evaluate security hardening posture checks for a parsed PE descriptor."""
    name = str(pe_info["name"])
    slug = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")
    checks: list[AuditCheck] = []

    mit = pe_info["mitigations"]
    lc = pe_info["load_config"]
    auth = pe_info["authenticode"]
    is_pe64 = bool(pe_info["is_pe64"])

    # 1. DYNAMIC_BASE (ASLR)
    aslr_ok = bool(mit["dynamic_base"])
    checks.append(
        AuditCheck(
            id=f"pe.{slug}.dynamic_base",
            category="pe_hardening",
            name=f"{name}: DYNAMIC_BASE (ASLR)",
            status="pass" if aslr_ok else "fail",
            detail=(
                "IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE (0x0040) set"
                if aslr_ok
                else "Missing IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE (ASLR disabled)"
            ),
        )
    )

    # 2. HIGH_ENTROPY_VA (64-bit ASLR)
    heva_ok = bool(mit["high_entropy_va"])
    if is_pe64:
        checks.append(
            AuditCheck(
                id=f"pe.{slug}.high_entropy_va",
                category="pe_hardening",
                name=f"{name}: HIGH_ENTROPY_VA (64-bit ASLR)",
                status="pass" if heva_ok else "fail",
                detail=(
                    "IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA (0x0020) set"
                    if heva_ok
                    else (
                        "Missing IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA "
                        "(64-bit high-entropy ASLR disabled)"
                    )
                ),
            )
        )
    else:
        checks.append(
            AuditCheck(
                id=f"pe.{slug}.high_entropy_va",
                category="pe_hardening",
                name=f"{name}: HIGH_ENTROPY_VA (64-bit ASLR)",
                status="info",
                detail="Not applicable to 32-bit PE32 binary",
            )
        )

    # 3. NX_COMPAT (DEP)
    nx_ok = bool(mit["nx_compat"])
    checks.append(
        AuditCheck(
            id=f"pe.{slug}.nx_compat",
            category="pe_hardening",
            name=f"{name}: NX_COMPAT (DEP)",
            status="pass" if nx_ok else "fail",
            detail=(
                "IMAGE_DLLCHARACTERISTICS_NX_COMPAT (0x0100) set"
                if nx_ok
                else "Missing IMAGE_DLLCHARACTERISTICS_NX_COMPAT (DEP disabled)"
            ),
        )
    )

    # 4. GUARD_CF (Control Flow Guard + Load Config corroboration)
    cfg_flag = bool(mit["guard_cf"])
    lc_present = bool(lc["present"])
    lc_malformed = bool(lc.get("malformed"))
    lc_cf_inst = bool(lc["guard_cf_instrumented"])
    lc_cf_tbl = bool(lc["guard_cf_function_table_present"])
    lc_cf_cnt = lc["guard_cf_function_count"]

    if cfg_flag:
        if lc_malformed:
            cfg_status = "warn"
            cfg_detail = (
                "IMAGE_DLLCHARACTERISTICS_GUARD_CF (0x4000) set, "
                "but Load Config Directory is unreadable/malformed"
            )
        elif lc_present and lc["guard_flags"] is not None and not lc_cf_inst:
            cfg_status = "warn"
            cfg_detail = (
                "IMAGE_DLLCHARACTERISTICS_GUARD_CF (0x4000) set, "
                f"but Load Config GuardFlags ({lc['guard_flags_hex']}) lacks "
                "IMAGE_GUARD_CF_INSTRUMENTED"
            )
        elif lc_present and lc["guard_flags"] is not None:
            tbl_note = (
                f", GuardCFFunctionTable={lc_cf_cnt} entries"
                if lc_cf_tbl and lc_cf_cnt is not None
                else ""
            )
            cfg_status = "pass"
            cfg_detail = (
                "IMAGE_DLLCHARACTERISTICS_GUARD_CF (0x4000) set; "
                f"Load Config GuardFlags={lc['guard_flags_hex']}{tbl_note}"
            )
        else:
            cfg_status = "pass"
            cfg_detail = "IMAGE_DLLCHARACTERISTICS_GUARD_CF (0x4000) set"
    else:
        cfg_status = "fail"
        lc_note = ""
        if lc_present and lc["guard_flags"] is not None:
            lc_note = (
                f" (Load Config GuardFlags={lc['guard_flags_hex']}, "
                f"GuardCFFunctionCount={lc_cf_cnt})"
            )
        hint = (
            "; enable Rust '-C control-flow-guard=checks' in cargo rustflags"
            if name.lower() == "boring_adblock.dll"
            else ""
        )
        cfg_detail = (
            f"Missing IMAGE_DLLCHARACTERISTICS_GUARD_CF (CFG disabled){lc_note}{hint}"
        )

    checks.append(
        AuditCheck(
            id=f"pe.{slug}.guard_cf",
            category="pe_hardening",
            name=f"{name}: GUARD_CF (Control Flow Guard)",
            status=cfg_status,
            detail=cfg_detail,
        )
    )

    # 5. CET_COMPAT (Intel/AMD Shadow Stack - informational/hardening check)
    cet_ok = bool(mit["cet_compat"])
    ext_hex = pe_info["extended_dll_characteristics"]["hex"]
    checks.append(
        AuditCheck(
            id=f"pe.{slug}.cet_compat",
            category="pe_hardening",
            name=f"{name}: CET_COMPAT (Shadow Stack)",
            status="pass" if cet_ok else "info",
            detail=(
                f"IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT set ({ext_hex})"
                if cet_ok
                else (
                    "CET_COMPAT not set in Debug Extended DLL Characteristics "
                    "(informational hardening check)"
                )
            ),
        )
    )

    # 6. Authenticode Security Directory (honest unsigned vs signed)
    auth_status_code = auth["status"]
    if auth_status_code == "signed_unverified":
        auth_check_status = "pass"
    elif auth_status_code == "malformed":
        auth_check_status = "fail"
    else:
        # Unsigned or non-PKCS7: honestly reported as warn (strict fails on warn)
        auth_check_status = "warn"

    checks.append(
        AuditCheck(
            id=f"pe.{slug}.authenticode",
            category="pe_hardening",
            name=f"{name}: Authenticode Security Directory",
            status=auth_check_status,
            detail=str(auth["detail"]),
        )
    )

    bin_status = _aggregate_status(checks)
    out = dict(pe_info)
    out["checks"] = [c.to_dict() for c in checks]
    out["status"] = bin_status
    return out


def audit_pe_directory(
    out_dir: Path,
    *,
    binaries: Sequence[str] = TARGET_BINARIES,
) -> tuple[dict[str, Any], list[AuditCheck]]:
    """Audit compiled Windows PE binaries in `out_dir` using bounded reads."""
    results: list[dict[str, Any]] = []
    all_checks: list[AuditCheck] = []

    for filename in binaries:
        bin_path = out_dir / filename
        slug = re.sub(r"[^a-z0-9]+", "_", filename.lower()).strip("_")
        if not bin_path.is_file():
            chk = AuditCheck(
                id=f"pe.{slug}.present",
                category="pe_hardening",
                name=f"{filename}: Binary presence",
                status="fail",
                detail=f"Expected binary not found at {bin_path}",
            )
            all_checks.append(chk)
            results.append(
                {
                    "name": filename,
                    "path": str(bin_path),
                    "present": False,
                    "valid_pe": False,
                    "error": f"file not found: {bin_path}",
                    "file_size": 0,
                    "format": None,
                    "is_pe64": False,
                    "machine_raw": None,
                    "machine": None,
                    "dll_characteristics": None,
                    "dll_characteristics_hex": None,
                    "mitigations": {
                        "dynamic_base": False,
                        "high_entropy_va": False,
                        "nx_compat": False,
                        "guard_cf": False,
                        "cet_compat": False,
                        "authenticode_present": False,
                    },
                    "load_config": {"present": False},
                    "extended_dll_characteristics": {"present": False},
                    "authenticode": {
                        "present": False,
                        "status": "missing",
                        "detail": "Binary missing",
                    },
                    "checks": [chk.to_dict()],
                    "status": "fail",
                }
            )
            continue

        try:
            pe_info = parse_pe_file(bin_path)
        except (PEFormatError, OSError) as exc:
            chk = AuditCheck(
                id=f"pe.{slug}.parse",
                category="pe_hardening",
                name=f"{filename}: PE header parse",
                status="fail",
                detail=f"Invalid or unreadable PE binary: {exc}",
            )
            all_checks.append(chk)
            results.append(
                {
                    "name": filename,
                    "path": str(bin_path),
                    "present": True,
                    "valid_pe": False,
                    "error": str(exc),
                    "file_size": bin_path.stat().st_size if bin_path.exists() else 0,
                    "format": None,
                    "is_pe64": False,
                    "machine_raw": None,
                    "machine": None,
                    "dll_characteristics": None,
                    "dll_characteristics_hex": None,
                    "mitigations": {
                        "dynamic_base": False,
                        "high_entropy_va": False,
                        "nx_compat": False,
                        "guard_cf": False,
                        "cet_compat": False,
                        "authenticode_present": False,
                    },
                    "load_config": {"present": False},
                    "extended_dll_characteristics": {"present": False},
                    "authenticode": {
                        "present": False,
                        "status": "unreadable",
                        "detail": str(exc),
                    },
                    "checks": [chk.to_dict()],
                    "status": "fail",
                }
            )
            continue

        evaluated = evaluate_pe_info(pe_info)
        results.append(evaluated)
        for cdict in evaluated["checks"]:
            all_checks.append(AuditCheck(**cdict))

    section = {
        "evaluated": True,
        "out_dir": str(out_dir),
        "binaries": results,
    }
    return section, all_checks


# ---------------------------------------------------------------------------
# 2. Comment Stripping Helpers (Preserve Line Numbers & String Literals)
# ---------------------------------------------------------------------------


def _strip_c_like_comments(text: str) -> str:
    """Strip // and /* ... */ comments while preserving strings and line counts.

    Handles C++ raw string literals R"delim(...)delim", double-quoted strings,
    char literals (ignoring C++14 digit separators like 1'000), and multi-line
    block comments without shifting line numbers.
    """

    def _repl(match: re.Match[str]) -> str:
        tok = match.group(0)
        if tok.startswith("//"):
            return ""
        if tok.startswith("/*"):
            return "\n" * tok.count("\n")
        return tok

    return _C_COMMENT_OR_STRING_RE.sub(_repl, text)


def _strip_hash_comments_line(line: str) -> str:
    """Strip `# ...` comments outside quoted strings on a single line."""
    in_quote: str | None = None
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_quote:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
        else:
            if ch in ('"', "'"):
                in_quote = ch
            elif ch == "#":
                return line[:i]
        i += 1
    return line


def _strip_python_comments(text: str) -> str:
    """Strip `#` comments from Python source while preserving line numbers."""
    lines = text.splitlines(keepends=True)
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(text).readline))
    except (tokenize.TokenError, IndentationError):
        return "\n".join(_strip_hash_comments_line(ln) for ln in text.splitlines())

    comment_spans: dict[int, list[tuple[int, int]]] = {}
    for tok in tokens:
        if tok.type == tokenize.COMMENT:
            row, start_col = tok.start
            _end_row, end_col = tok.end
            comment_spans.setdefault(row, []).append((start_col, end_col))

    cleaned: list[str] = []
    for row_idx, raw_line in enumerate(lines, 1):
        spans = comment_spans.get(row_idx)
        if not spans:
            cleaned.append(raw_line)
            continue
        chars = list(raw_line)
        for start_col, end_col in spans:
            for col in range(start_col, min(end_col, len(chars))):
                if chars[col] not in ("\r", "\n"):
                    chars[col] = " "
        cleaned.append("".join(chars))
    return "".join(cleaned)


def _strip_comments_for_file(text: str, suffix: str) -> str:
    """Strip comments according to file type while preserving line numbers."""
    low = suffix.lower()
    if low in (
        ".cc",
        ".cpp",
        ".cxx",
        ".c",
        ".h",
        ".hpp",
        ".mm",
        ".m",
        ".js",
        ".ts",
        ".rs",
    ):
        return _strip_c_like_comments(text)
    if low == ".py":
        return _strip_python_comments(text)
    if low in (".gn", ".gni", ".sh", ".ps1", ".toml"):
        return "\n".join(_strip_hash_comments_line(ln) for ln in text.splitlines())
    if low in (".bat", ".cmd"):
        out: list[str] = []
        for ln in text.splitlines():
            stripped = ln.lstrip()
            low_s = stripped.lower()
            if low_s.startswith("rem ") or low_s == "rem" or stripped.startswith("::"):
                out.append("")
            else:
                out.append(ln)
        return "\n".join(out)
    if low in (".html", ".xml", ".grd", ".grdp"):
        return re.sub(
            r"<!--.*?-->",
            lambda m: "\n" * m.group(0).count("\n"),
            text,
            flags=re.DOTALL,
        )
    return text


def _is_test_source_path(rel_posix: str) -> bool:
    """Return True if a path relative to boring-core/ is a test file."""
    parts = rel_posix.split("/")
    name = parts[-1]
    if len(parts) >= 2 and parts[0] == "tools" and parts[1] == "tests":
        return True
    if name.startswith("test_") and name.endswith((".py", ".js", ".ts")):
        return True
    return name.endswith(("_test.cc", "_unittest.cc", "_browsertest.cc", "_test.rs"))


# ---------------------------------------------------------------------------
# 3. Sandbox & Privacy Source Audit
# ---------------------------------------------------------------------------


def _iter_files(root: Path, *, skip_dirs: frozenset[str]) -> Iterator[Path]:
    """Yield files under `root` in deterministic order, pruning `skip_dirs`."""
    if not root.is_dir():
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs)
        base = Path(dirpath)
        for filename in sorted(filenames):
            yield base / filename


SANDBOX_SKIP_DIRS: frozenset[str] = frozenset(
    {".pristine", "target", "__pycache__", ".git"}
)


def audit_sandbox_flags(boring_core: Path) -> tuple[dict[str, Any], list[AuditCheck]]:
    """Scan boring-core/ for forbidden sandbox-weakening flags outside tests/comments."""
    findings: list[dict[str, Any]] = []
    files_scanned = 0

    for root_name in SANDBOX_SCAN_ROOTS:
        root_dir = boring_core / root_name
        for path in _iter_files(root_dir, skip_dirs=SANDBOX_SKIP_DIRS):
            if path.suffix.lower() not in SANDBOX_TEXT_SUFFIXES:
                continue
            rel = path.relative_to(boring_core).as_posix()
            if _is_test_source_path(rel):
                continue
            # Exclude this audit script itself (defines the forbidden flag regexes).
            if rel == "tools/security_audit.py":
                continue

            files_scanned += 1
            raw_text = path.read_text(encoding="utf-8", errors="replace")
            if not COMBINED_SANDBOX_PREFILTER_RE.search(raw_text):
                continue
            raw_lines = raw_text.splitlines()

            if path.suffix.lower() == ".patch":
                target_suffix = ".cc"
                for lineno, raw_ln in enumerate(raw_lines, 1):
                    if raw_ln.startswith("+++ "):
                        patched = raw_ln[4:].strip().split("\t", 1)[0]
                        target_suffix = Path(patched).suffix.lower() or ".cc"
                        continue
                    if not raw_ln.startswith("+"):
                        continue
                    if SANDBOX_ALLOWLIST_MARKER in raw_ln:
                        continue
                    added = raw_ln[1:]
                    if target_suffix in (".py", ".gn", ".gni", ".sh", ".ps1", ".toml"):
                        cleaned_ln = _strip_hash_comments_line(added)
                    else:
                        cleaned_ln = _strip_c_like_comments(added)
                    for flag_name, pattern in FORBIDDEN_SANDBOX_PATTERNS:
                        if pattern.search(cleaned_ln):
                            findings.append(
                                {
                                    "file": f"boring-core/{rel}",
                                    "line": lineno,
                                    "flag": flag_name,
                                    "snippet": added.strip()[:140],
                                }
                            )
                continue

            cleaned_text = _strip_comments_for_file(raw_text, path.suffix)
            cleaned_lines = cleaned_text.splitlines()
            for lineno, cleaned_ln in enumerate(cleaned_lines, 1):
                raw_ln = raw_lines[lineno - 1] if lineno - 1 < len(raw_lines) else ""
                if SANDBOX_ALLOWLIST_MARKER in raw_ln:
                    continue
                for flag_name, pattern in FORBIDDEN_SANDBOX_PATTERNS:
                    if pattern.search(cleaned_ln):
                        findings.append(
                            {
                                "file": f"boring-core/{rel}",
                                "line": lineno,
                                "flag": flag_name,
                                "snippet": raw_ln.strip()[:140],
                            }
                        )

    status = "pass" if not findings else "fail"
    if findings:
        sample = ", ".join(
            f"{f['file']}:{f['line']} ({f['flag']})" for f in findings[:5]
        )
        extra = f" (+{len(findings) - 5} more)" if len(findings) > 5 else ""
        detail = f"Found {len(findings)} forbidden sandbox-weakening flag(s): {sample}{extra}"
    else:
        detail = (
            f"Scanned {files_scanned} non-test files under boring-core/; "
            "0 forbidden sandbox-weakening flags found"
        )

    check = AuditCheck(
        id="source.sandbox_flags",
        category="source_sandbox",
        name="No sandbox-weakening flags in boring-core/",
        status=status,
        detail=detail,
    )
    section = {
        "status": status,
        "files_scanned": files_scanned,
        "findings": findings,
    }
    return section, [check]


def _load_connections_manifest(
    boring_core: Path,
) -> tuple[
    set[str],
    dict[str, tuple[str, set[str]]],
    set[str],
    bool,
    list[str],
]:
    """Load protection/connections.json and its optional RDAP hosts_file.

    Returns:
      - all_documented_hosts: hosts from `connections[].hosts`
      - file_owners: mapping `rel_under_components_boring -> (entry_id, allowed_hosts)`
      - rdap_hosts: hosts from `user_connections[].hosts_file`
      - rdap_all_https: True if every hosts_file contains https:// URLs only
      - errors: manifest structural errors
    """
    manifest_path = (
        boring_core / "components" / "boring" / "protection" / "connections.json"
    )
    if not manifest_path.is_file():
        return (
            set(),
            {},
            set(),
            False,
            [f"connections.json not found at {manifest_path}"],
        )

    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return set(), {}, set(), False, [f"failed to parse connections.json: {exc}"]

    if not isinstance(data, dict) or not isinstance(data.get("connections"), list):
        return (
            set(),
            {},
            set(),
            False,
            ["connections.json missing top-level 'connections' list"],
        )

    all_hosts: set[str] = set()
    file_owners: dict[str, tuple[str, set[str]]] = {}
    rdap_hosts: set[str] = set()
    rdap_all_https = True
    errors: list[str] = []

    prefix = "components/boring/"

    for entry in data.get("connections", []):
        if not isinstance(entry, dict):
            continue
        eid = str(entry.get("id", "?"))
        entry_hosts = {str(h).lower() for h in entry.get("hosts", []) if h}
        all_hosts.update(entry_hosts)
        for code_rel in entry.get("code", []):
            norm = str(code_rel).replace("\\", "/")
            if norm.startswith(prefix):
                file_owners[norm[len(prefix) :]] = (eid, entry_hosts)

    for entry in data.get("user_connections", []):
        if not isinstance(entry, dict):
            continue
        eid = str(entry.get("id", "?"))
        entry_hosts = {str(h).lower() for h in entry.get("hosts", []) if h}
        for code_rel in entry.get("code", []):
            norm = str(code_rel).replace("\\", "/")
            if norm.startswith(prefix):
                rel_key = norm[len(prefix) :]
                if rel_key in file_owners:
                    prev_id, prev_hosts = file_owners[rel_key]
                    file_owners[rel_key] = (prev_id, prev_hosts | entry_hosts)
                else:
                    file_owners[rel_key] = (eid, entry_hosts)
        hosts_file_rel = entry.get("hosts_file")
        if hosts_file_rel:
            hf_path = boring_core / str(hosts_file_rel)
            if not hf_path.is_file():
                rdap_all_https = False
                errors.append(
                    f"user_connections.{eid}: hosts_file {hosts_file_rel!r} missing"
                )
                continue
            hf_text = hf_path.read_text(encoding="utf-8", errors="replace")
            schemes = {m.lower() for m in SCHEME_URL_RE.findall(hf_text)}
            if schemes != {"https"}:
                rdap_all_https = False
                errors.append(
                    f"user_connections.{eid}: {hosts_file_rel} must contain https:// "
                    f"URLs only, found {sorted(schemes) or 'none'}"
                )
            for match in HTTPS_URL_RE.finditer(hf_text):
                host = match.group(1).lower()
                if "." in host:
                    rdap_hosts.add(host)

    return all_hosts, file_owners, rdap_hosts, rdap_all_https, errors


def audit_external_urls(boring_core: Path) -> tuple[dict[str, Any], list[AuditCheck]]:
    """Scan boring-core/components/boring/ for hardcoded external https:// URLs
    and cross-check every runtime host against protection/connections.json."""
    (
        documented_hosts,
        file_owners,
        rdap_hosts,
        rdap_all_https,
        manifest_errors,
    ) = _load_connections_manifest(boring_core)

    components_root = boring_core / "components" / "boring"
    files_scanned = 0
    documented_hits: list[dict[str, Any]] = []
    user_action_hits: list[dict[str, Any]] = []
    undocumented_findings: list[dict[str, Any]] = []

    if components_root.is_dir():
        for path in _iter_files(components_root, skip_dirs=URL_SKIP_SEGMENTS):
            if path.suffix.lower() not in URL_SCAN_SUFFIXES:
                continue
            rel = path.relative_to(components_root).as_posix()
            if rel in URL_SKIP_RELATIVE_PATHS:
                continue
            if _is_test_source_path(f"components/boring/{rel}"):
                continue

            files_scanned += 1
            raw_text = path.read_text(encoding="utf-8", errors="replace")
            if not HTTPS_URL_RE.search(raw_text):
                continue
            cleaned = _strip_comments_for_file(raw_text, path.suffix)

            owner = file_owners.get(rel)
            user_allow = USER_ACTION_URL_ALLOWLIST.get(rel, frozenset())

            for lineno, line in enumerate(cleaned.splitlines(), 1):
                for match in HTTPS_URL_RE.finditer(line):
                    host = match.group(1).lower()
                    url = match.group(0)
                    # Skip placeholder ellipsis or bare scheme prefixes without a real host
                    if "." not in host and host != "localhost":
                        continue
                    if host in NON_ROUTABLE_HOSTS:
                        continue

                    if owner is not None:
                        owner_id, owner_hosts = owner
                        if host in owner_hosts:
                            documented_hits.append(
                                {
                                    "file": f"boring-core/components/boring/{rel}",
                                    "line": lineno,
                                    "host": host,
                                    "connection_id": owner_id,
                                }
                            )
                        else:
                            undocumented_findings.append(
                                {
                                    "file": f"boring-core/components/boring/{rel}",
                                    "line": lineno,
                                    "host": host,
                                    "url": url,
                                    "reason": (
                                        f"host {host!r} is not listed under "
                                        f"connections.json entry {owner_id!r}"
                                    ),
                                }
                            )
                    elif host in documented_hosts:
                        documented_hits.append(
                            {
                                "file": f"boring-core/components/boring/{rel}",
                                "line": lineno,
                                "host": host,
                                "connection_id": "connections.json",
                            }
                        )
                    elif host in user_allow:
                        user_action_hits.append(
                            {
                                "file": f"boring-core/components/boring/{rel}",
                                "line": lineno,
                                "host": host,
                            }
                        )
                    else:
                        undocumented_findings.append(
                            {
                                "file": f"boring-core/components/boring/{rel}",
                                "line": lineno,
                                "host": host,
                                "url": url,
                                "reason": (
                                    f"host {host!r} is not declared in "
                                    "protection/connections.json"
                                ),
                            }
                        )

    checks: list[AuditCheck] = []

    if manifest_errors:
        checks.append(
            AuditCheck(
                id="source.connections_manifest",
                category="source_urls",
                name="protection/connections.json & RDAP hosts_file integrity",
                status="fail",
                detail="; ".join(manifest_errors),
            )
        )
    else:
        checks.append(
            AuditCheck(
                id="source.connections_manifest",
                category="source_urls",
                name="protection/connections.json & RDAP hosts_file integrity",
                status="pass",
                detail=(
                    f"{len(documented_hosts)} documented background host(s); "
                    f"{len(rdap_hosts)} on-demand HTTPS RDAP registry host(s)"
                ),
            )
        )

    if undocumented_findings:
        sample = ", ".join(
            f"{f['host']} ({f['file']}:{f['line']})" for f in undocumented_findings[:5]
        )
        extra = (
            f" (+{len(undocumented_findings) - 5} more)"
            if len(undocumented_findings) > 5
            else ""
        )
        url_status = "fail"
        url_detail = (
            f"Found {len(undocumented_findings)} undocumented external HTTPS "
            f"endpoint(s): {sample}{extra}"
        )
    else:
        url_status = "pass"
        distinct_doc = sorted({h["host"] for h in documented_hits})
        distinct_user = sorted({h["host"] for h in user_action_hits})
        url_detail = (
            f"Scanned {files_scanned} files in components/boring/; "
            f"0 undocumented hosts ({len(distinct_doc)} connections.json host(s), "
            f"{len(distinct_user)} user-clicked/BYO-key allowlisted host(s))"
        )

    checks.append(
        AuditCheck(
            id="source.external_https_urls",
            category="source_urls",
            name="External https:// URLs cross-checked against connections.json",
            status=url_status,
            detail=url_detail,
        )
    )

    overall = _aggregate_status(checks)
    section = {
        "status": overall,
        "files_scanned": files_scanned,
        "connections_json_hosts": sorted(documented_hosts),
        "rdap_hosts_count": len(rdap_hosts),
        "rdap_all_https": rdap_all_https,
        "documented_hits": documented_hits,
        "user_action_hits": user_action_hits,
        "undocumented_findings": undocumented_findings,
        "manifest_errors": manifest_errors,
    }
    return section, checks


def audit_crypto_and_hygiene(
    boring_core: Path,
) -> tuple[dict[str, Any], list[AuditCheck]]:
    """Verify crypto, secret-cleansing, translate, and DRM handoff invariants."""
    components = boring_core / "components" / "boring"
    checks: list[AuditCheck] = []

    # 1. No plaintext passphrase / secret prefs registered
    secret_pref_hits: list[str] = []
    if components.is_dir():
        for path in _iter_files(components, skip_dirs=URL_SKIP_SEGMENTS):
            if path.suffix.lower() not in (".h", ".cc", ".mm"):
                continue
            rel = path.relative_to(components).as_posix()
            if _is_test_source_path(f"components/boring/{rel}"):
                continue
            raw_text = path.read_text(encoding="utf-8", errors="replace")
            if not PREF_KEY_RE.search(raw_text):
                continue
            cleaned = _strip_c_like_comments(raw_text)
            for match in PREF_KEY_RE.finditer(cleaned):
                pref_key = match.group(1)
                low_key = pref_key.lower()
                if any(tok in low_key for tok in FORBIDDEN_SECRET_PREF_TOKENS):
                    secret_pref_hits.append(f"{pref_key} ({rel})")

    if secret_pref_hits:
        checks.append(
            AuditCheck(
                id="source.crypto.no_plaintext_passphrase_prefs",
                category="source_crypto",
                name="No plaintext passphrase or secret prefs registered",
                status="fail",
                detail=(
                    f"Forbidden secret-like pref key(s): "
                    f"{', '.join(sorted(set(secret_pref_hits)))}"
                ),
            )
        )
    else:
        checks.append(
            AuditCheck(
                id="source.crypto.no_plaintext_passphrase_prefs",
                category="source_crypto",
                name="No plaintext passphrase or secret prefs registered",
                status="pass",
                detail="Zero passphrase/password/secret/vault_key prefs found in components/boring/",
            )
        )

    # 2. Memory cleansing (OPENSSL_cleanse / SecureZeroMemory) in sync crypto, sync UI & AI DPAPI
    cleanse_targets: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
        (
            "source.crypto.sync_crypto_cleanse",
            "Sync crypto scrubs key/passphrase buffers",
            "folder_copy/folder_sync_crypto.cc",
            ("OPENSSL_cleanse(", "SecureZeroMemory("),
        ),
        (
            "source.crypto.sync_service_cleanse",
            "Sync service scrubs in-memory passphrases",
            "folder_copy/folder_sync_service.cc",
            ("OPENSSL_cleanse(", "SecureZeroMemory("),
        ),
        (
            "source.crypto.sync_ui_cleanse",
            "Sync WebUI handler scrubs secret input buffers",
            "protection/site_rules_handler.cc",
            ("OPENSSL_cleanse(", "SecureZeroMemory("),
        ),
        (
            "source.crypto.ai_key_dpapi_cleanse",
            "AI API key pref uses DPAPI + SecureZeroMemory",
            "ai/ai_prefs.cc",
            ("SecureZeroMemory(", "OPENSSL_cleanse("),
        ),
    )

    for check_id, check_name, rel_path, markers in cleanse_targets:
        target = components / rel_path
        if not target.is_file():
            checks.append(
                AuditCheck(
                    id=check_id,
                    category="source_crypto",
                    name=check_name,
                    status="fail",
                    detail=f"Expected file missing: boring-core/components/boring/{rel_path}",
                )
            )
            continue
        cleaned = _strip_c_like_comments(
            target.read_text(encoding="utf-8", errors="replace")
        )
        found = [m.rstrip("(") for m in markers if m in cleaned]
        extra_ok = True
        extra_note = ""
        if rel_path == "ai/ai_prefs.cc":
            if "CryptProtectData(" not in cleaned:
                extra_ok = False
                extra_note = " (missing CryptProtectData DPAPI protection)"
            else:
                extra_note = " + CryptProtectData"
        if found and extra_ok:
            checks.append(
                AuditCheck(
                    id=check_id,
                    category="source_crypto",
                    name=check_name,
                    status="pass",
                    detail=(f"{rel_path} uses {', '.join(found)}{extra_note}"),
                )
            )
        else:
            checks.append(
                AuditCheck(
                    id=check_id,
                    category="source_crypto",
                    name=check_name,
                    status="fail",
                    detail=(
                        f"{rel_path} missing required secret cleansing "
                        f"({' / '.join(m.rstrip('(') for m in markers)}){extra_note}"
                    ),
                )
            )

    # 3. kAllowAutomaticModelDownloads = false in translate
    translate_dir = components / "translate"
    model_store_h = translate_dir / "model_store.h"
    if not model_store_h.is_file():
        checks.append(
            AuditCheck(
                id="source.privacy.translate_no_auto_downloads",
                category="source_crypto",
                name="Translate forbids automatic model downloads",
                status="fail",
                detail="Missing boring-core/components/boring/translate/model_store.h",
            )
        )
    else:
        hdr_clean = _strip_c_like_comments(
            model_store_h.read_text(encoding="utf-8", errors="replace")
        )
        has_false = bool(
            re.search(r"\bkAllowAutomaticModelDownloads\s*=\s*false\s*;", hdr_clean)
        )
        true_violations: list[str] = []
        for p in sorted(translate_dir.rglob("*")):
            if not p.is_file() or p.suffix.lower() not in (".h", ".cc"):
                continue
            rel = p.relative_to(components).as_posix()
            if _is_test_source_path(f"components/boring/{rel}"):
                continue
            c = _strip_c_like_comments(p.read_text(encoding="utf-8", errors="replace"))
            if re.search(r"\bkAllowAutomaticModelDownloads\s*=\s*true\b", c):
                true_violations.append(rel)
        if has_false and not true_violations:
            checks.append(
                AuditCheck(
                    id="source.privacy.translate_no_auto_downloads",
                    category="source_crypto",
                    name="Translate forbids automatic model downloads",
                    status="pass",
                    detail="translate/model_store.h pins kAllowAutomaticModelDownloads = false",
                )
            )
        else:
            reason = (
                f"kAllowAutomaticModelDownloads set to true in {', '.join(true_violations)}"
                if true_violations
                else "translate/model_store.h does not declare kAllowAutomaticModelDownloads = false;"
            )
            checks.append(
                AuditCheck(
                    id="source.privacy.translate_no_auto_downloads",
                    category="source_crypto",
                    name="Translate forbids automatic model downloads",
                    status="fail",
                    detail=reason,
                )
            )

    # 4. auto_launch_allowed = false in DRM handoff
    drm_dir = components / "drm_handoff"
    drm_h = drm_dir / "drm_handoff.h"
    if not drm_h.is_file():
        checks.append(
            AuditCheck(
                id="source.privacy.drm_no_auto_launch",
                category="source_crypto",
                name="DRM handoff forbids automatic browser launch",
                status="fail",
                detail="Missing boring-core/components/boring/drm_handoff/drm_handoff.h",
            )
        )
    else:
        drm_h_clean = _strip_c_like_comments(
            drm_h.read_text(encoding="utf-8", errors="replace")
        )
        has_false_default = bool(
            re.search(r"\bauto_launch_allowed\s*=\s*false\s*;", drm_h_clean)
        )
        drm_true_violations: list[str] = []
        for p in sorted(drm_dir.rglob("*")):
            if not p.is_file() or p.suffix.lower() not in (".h", ".cc"):
                continue
            rel = p.relative_to(components).as_posix()
            if _is_test_source_path(f"components/boring/{rel}"):
                continue
            c = _strip_c_like_comments(p.read_text(encoding="utf-8", errors="replace"))
            if re.search(r"\bauto_launch_allowed\s*=\s*true\b", c):
                drm_true_violations.append(rel)
        if has_false_default and not drm_true_violations:
            checks.append(
                AuditCheck(
                    id="source.privacy.drm_no_auto_launch",
                    category="source_crypto",
                    name="DRM handoff forbids automatic browser launch",
                    status="pass",
                    detail="drm_handoff/drm_handoff.h pins auto_launch_allowed = false (never set true)",
                )
            )
        else:
            reason = (
                f"auto_launch_allowed set to true in {', '.join(drm_true_violations)}"
                if drm_true_violations
                else "drm_handoff/drm_handoff.h does not declare auto_launch_allowed = false;"
            )
            checks.append(
                AuditCheck(
                    id="source.privacy.drm_no_auto_launch",
                    category="source_crypto",
                    name="DRM handoff forbids automatic browser launch",
                    status="fail",
                    detail=reason,
                )
            )

    section = {
        "status": _aggregate_status(checks),
        "checks": [c.to_dict() for c in checks],
    }
    return section, checks


# ---------------------------------------------------------------------------
# 4. Build Config (args.gn) Audit
# ---------------------------------------------------------------------------


def _parse_gn_value(raw: str) -> Any:
    """Parse a scalar GN literal (bool, int, quoted string, or raw expression)."""
    val = raw.strip()
    if val == "true":
        return True
    if val == "false":
        return False
    if re.fullmatch(r"-?\d+", val):
        return int(val)
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        return val[1:-1]
    return val


def parse_args_gn(text: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Parse GN args.gn preserving last-assignment-wins semantics and overrides."""
    effective: dict[str, Any] = {}
    history: dict[str, list[dict[str, Any]]] = {}

    for lineno, raw_line in enumerate(text.splitlines(), 1):
        cleaned = _strip_hash_comments_line(raw_line).strip()
        if not cleaned:
            continue
        match = GN_ASSIGN_RE.match(cleaned)
        if not match:
            continue
        key = match.group(1)
        val = _parse_gn_value(match.group(2))
        effective[key] = val
        history.setdefault(key, []).append({"line": lineno, "value": val})

    overrides = [
        {"key": key, "assignments": entries}
        for key, entries in history.items()
        if len(entries) > 1
    ]
    return effective, overrides


def audit_args_gn(args_gn_path: Path) -> tuple[dict[str, Any], list[AuditCheck]]:
    """Audit a Chromium args.gn file for release security & hardening posture."""
    text = args_gn_path.read_text(encoding="utf-8", errors="replace")
    effective, overrides = parse_args_gn(text)
    override_by_key = {o["key"]: o["assignments"] for o in overrides}
    checks: list[AuditCheck] = []

    # 1. is_debug == false
    if "is_debug" not in effective:
        checks.append(
            AuditCheck(
                id="args_gn.is_debug",
                category="args_gn",
                name="args.gn: is_debug=false",
                status="warn",
                detail="is_debug not explicitly set (recommended: is_debug=false)",
            )
        )
    elif effective["is_debug"] is False:
        checks.append(
            AuditCheck(
                id="args_gn.is_debug",
                category="args_gn",
                name="args.gn: is_debug=false",
                status="pass",
                detail="is_debug=false",
            )
        )
    else:
        checks.append(
            AuditCheck(
                id="args_gn.is_debug",
                category="args_gn",
                name="args.gn: is_debug=false",
                status="fail",
                detail=(
                    f"is_debug={effective['is_debug']!r} "
                    "(dev-only debug or invalid setting weakens security & performance)"
                ),
            )
        )

    # 2. enable_nacl == false or absent
    enable_nacl = effective.get("enable_nacl")
    if enable_nacl is None:
        checks.append(
            AuditCheck(
                id="args_gn.enable_nacl",
                category="args_gn",
                name="args.gn: enable_nacl=false (or absent)",
                status="pass",
                detail="enable_nacl absent (disabled by default in modern Chromium)",
            )
        )
    elif enable_nacl is False:
        checks.append(
            AuditCheck(
                id="args_gn.enable_nacl",
                category="args_gn",
                name="args.gn: enable_nacl=false (or absent)",
                status="pass",
                detail="enable_nacl=false",
            )
        )
    else:
        checks.append(
            AuditCheck(
                id="args_gn.enable_nacl",
                category="args_gn",
                name="args.gn: enable_nacl=false (or absent)",
                status="fail",
                detail=f"enable_nacl={enable_nacl!r} (legacy NaCl attack surface enabled)",
            )
        )

    # 3. is_official_build
    is_official = effective.get("is_official_build")
    if is_official is True:
        checks.append(
            AuditCheck(
                id="args_gn.is_official_build",
                category="args_gn",
                name="args.gn: is_official_build=true",
                status="pass",
                detail="is_official_build=true (release hardening & optimizations active)",
            )
        )
    else:
        checks.append(
            AuditCheck(
                id="args_gn.is_official_build",
                category="args_gn",
                name="args.gn: is_official_build=true",
                status="warn",
                detail=(
                    f"is_official_build={is_official!r} "
                    "(non-official/dev build lacks full release hardening)"
                ),
            )
        )

    # 4. chrome_pgo_phase
    pgo_phase = effective.get("chrome_pgo_phase")
    pgo_override_note = ""
    if "chrome_pgo_phase" in override_by_key:
        chain = " -> ".join(
            f"L{a['line']}={a['value']}" for a in override_by_key["chrome_pgo_phase"]
        )
        pgo_override_note = f" (overridden across lines: {chain})"

    if pgo_phase == 2:
        checks.append(
            AuditCheck(
                id="args_gn.chrome_pgo_phase",
                category="args_gn",
                name="args.gn: chrome_pgo_phase",
                status="pass",
                detail=f"chrome_pgo_phase=2 (PGO optimization enabled){pgo_override_note}",
            )
        )
    elif pgo_phase == 0:
        checks.append(
            AuditCheck(
                id="args_gn.chrome_pgo_phase",
                category="args_gn",
                name="args.gn: chrome_pgo_phase",
                status="warn",
                detail=f"chrome_pgo_phase=0 (PGO disabled){pgo_override_note}",
            )
        )
    elif pgo_phase == 1:
        checks.append(
            AuditCheck(
                id="args_gn.chrome_pgo_phase",
                category="args_gn",
                name="args.gn: chrome_pgo_phase",
                status="fail",
                detail=(
                    f"chrome_pgo_phase=1 (PGO instrumentation build - must not ship)"
                    f"{pgo_override_note}"
                ),
            )
        )
    elif pgo_phase is None:
        checks.append(
            AuditCheck(
                id="args_gn.chrome_pgo_phase",
                category="args_gn",
                name="args.gn: chrome_pgo_phase",
                status="info",
                detail="chrome_pgo_phase not set (uses Chromium default)",
            )
        )
    else:
        checks.append(
            AuditCheck(
                id="args_gn.chrome_pgo_phase",
                category="args_gn",
                name="args.gn: chrome_pgo_phase",
                status="fail",
                detail=f"Invalid chrome_pgo_phase={pgo_phase!r}{pgo_override_note}",
            )
        )

    # 5. target_cpu
    target_cpu = effective.get("target_cpu")
    if target_cpu in ("x64", "arm64"):
        checks.append(
            AuditCheck(
                id="args_gn.target_cpu",
                category="args_gn",
                name="args.gn: target_cpu",
                status="pass",
                detail=f'target_cpu="{target_cpu}" (64-bit desktop target)',
            )
        )
    elif target_cpu == "x86":
        checks.append(
            AuditCheck(
                id="args_gn.target_cpu",
                category="args_gn",
                name="args.gn: target_cpu",
                status="warn",
                detail='target_cpu="x86" (32-bit target lacks 64-bit high-entropy ASLR)',
            )
        )
    elif target_cpu is None:
        checks.append(
            AuditCheck(
                id="args_gn.target_cpu",
                category="args_gn",
                name="args.gn: target_cpu",
                status="info",
                detail="target_cpu not set (defaults to host architecture)",
            )
        )
    else:
        checks.append(
            AuditCheck(
                id="args_gn.target_cpu",
                category="args_gn",
                name="args.gn: target_cpu",
                status="warn",
                detail=f"Unexpected target_cpu={target_cpu!r}",
            )
        )

    # 6. Weak dev-only and attack-surface flags
    weak_fails: list[str] = []
    weak_warns: list[str] = []

    if effective.get("is_component_build") is True:
        weak_fails.append("is_component_build=true (dev component build)")
    if effective.get("dcheck_always_on") is True:
        weak_fails.append("dcheck_always_on=true (dev DCHECKs enabled)")
    if effective.get("is_cfi") is False:
        weak_fails.append("is_cfi=false (Control Flow Integrity explicitly disabled)")
    if effective.get("pdf_enable_xfa") is True:
        weak_fails.append("pdf_enable_xfa=true (high-risk PDFium XFA enabled)")

    for san in ("is_asan", "is_msan", "is_tsan", "is_ubsan"):
        if effective.get(san) is True:
            weak_warns.append(f"{san}=true (dev sanitizer enabled)")
    if effective.get("enable_dangling_raw_ptr_checks") is True:
        weak_warns.append("enable_dangling_raw_ptr_checks=true (dev diagnostic)")
    if effective.get("symbol_level") == 2:
        weak_warns.append("symbol_level=2 (full dev debug symbols)")
    for priv_flag in ("enable_reporting", "enable_mdns", "enable_remoting"):
        if effective.get(priv_flag) is True:
            weak_warns.append(
                f"{priv_flag}=true (expected false for privacy/surface trim)"
            )
    if effective.get("use_official_google_api_keys") is True:
        weak_warns.append("use_official_google_api_keys=true")
    for gkey in (
        "google_api_key",
        "google_default_client_id",
        "google_default_client_secret",
    ):
        val = effective.get(gkey)
        if isinstance(val, str) and val.strip():
            weak_warns.append(f"{gkey} is non-empty")

    if weak_fails:
        checks.append(
            AuditCheck(
                id="args_gn.weak_dev_settings",
                category="args_gn",
                name="args.gn: No weak dev-only or unsafe settings",
                status="fail",
                detail="; ".join(weak_fails + weak_warns),
            )
        )
    elif weak_warns:
        checks.append(
            AuditCheck(
                id="args_gn.weak_dev_settings",
                category="args_gn",
                name="args.gn: No weak dev-only or unsafe settings",
                status="warn",
                detail="; ".join(weak_warns),
            )
        )
    else:
        highlights: list[str] = []
        for k in (
            "is_component_build",
            "dcheck_always_on",
            "pdf_enable_xfa",
            "enable_reporting",
            "v8_drumbrake_bounds_checks",
        ):
            if k in effective:
                highlights.append(f"{k}={str(effective[k]).lower()}")
        suffix = f" ({', '.join(highlights)})" if highlights else ""
        checks.append(
            AuditCheck(
                id="args_gn.weak_dev_settings",
                category="args_gn",
                name="args.gn: No weak dev-only or unsafe settings",
                status="pass",
                detail=f"No weak dev-only flags detected{suffix}",
            )
        )

    section = {
        "evaluated": True,
        "path": str(args_gn_path),
        "effective_args": effective,
        "overrides": overrides,
        "checks": [c.to_dict() for c in checks],
    }
    return section, checks


# ---------------------------------------------------------------------------
# 5. Orchestration & Report Rendering
# ---------------------------------------------------------------------------


def _aggregate_status(checks: Sequence[AuditCheck]) -> str:
    statuses = {c.status for c in checks}
    if "fail" in statuses:
        return "fail"
    if "warn" in statuses:
        return "warn"
    return "pass"


def resolve_boring_core(repo: Path) -> Path:
    """Resolve `boring-core` directory from a repo root or boring-core path."""
    if (repo / "boring-core" / "components" / "boring").is_dir():
        return repo / "boring-core"
    if (repo / "components" / "boring").is_dir():
        return repo
    raise AuditConfigError(
        f"Could not find boring-core/components/boring under --repo {repo}"
    )


def run_audit(
    *,
    repo: Path = DEFAULT_REPO,
    out_dir: Path | None = None,
    args_gn: Path | None = None,
    strict: bool = False,
) -> dict[str, Any]:
    """Execute the full configured security audit and return a JSON-serializable report."""
    repo_resolved = repo.resolve()
    boring_core = resolve_boring_core(repo_resolved)

    resolved_out_dir: Path | None = None
    if out_dir is not None:
        if not out_dir.is_dir():
            raise AuditConfigError(
                f"--out-dir does not exist or is not a directory: {out_dir}"
            )
        resolved_out_dir = out_dir.resolve()

    resolved_args_gn: Path | None = None
    if args_gn is not None:
        if not args_gn.is_file():
            raise AuditConfigError(f"--args-gn file does not exist: {args_gn}")
        resolved_args_gn = args_gn.resolve()
    elif resolved_out_dir is not None:
        candidate = resolved_out_dir / "args.gn"
        if candidate.is_file():
            resolved_args_gn = candidate

    all_checks: list[AuditCheck] = []

    if resolved_out_dir is not None:
        pe_section, pe_checks = audit_pe_directory(resolved_out_dir)
        all_checks.extend(pe_checks)
    else:
        pe_section = {"evaluated": False, "out_dir": None, "binaries": []}

    sandbox_section, sandbox_checks = audit_sandbox_flags(boring_core)
    url_section, url_checks = audit_external_urls(boring_core)
    crypto_section, crypto_checks = audit_crypto_and_hygiene(boring_core)
    all_checks.extend(sandbox_checks)
    all_checks.extend(url_checks)
    all_checks.extend(crypto_checks)

    if resolved_args_gn is not None:
        args_section, args_checks = audit_args_gn(resolved_args_gn)
        all_checks.extend(args_checks)
    else:
        args_section = {
            "evaluated": False,
            "path": None,
            "effective_args": {},
            "overrides": [],
            "checks": [],
        }

    passed = sum(1 for c in all_checks if c.status == "pass")
    warned = sum(1 for c in all_checks if c.status == "warn")
    failed = sum(1 for c in all_checks if c.status == "fail")
    info = sum(1 for c in all_checks if c.status == "info")
    overall_status = _aggregate_status(all_checks)
    overall_ok = (failed == 0 and warned == 0) if strict else (failed == 0)

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "strict": strict,
        "targets": {
            "repo": str(repo_resolved),
            "boring_core": str(boring_core),
            "out_dir": str(resolved_out_dir) if resolved_out_dir else None,
            "args_gn": str(resolved_args_gn) if resolved_args_gn else None,
        },
        "summary": {
            "overall_status": overall_status,
            "overall_ok": overall_ok,
            "passed": passed,
            "warned": warned,
            "failed": failed,
            "info": info,
            "total": len(all_checks),
        },
        "pe_hardening": pe_section,
        "source_audit": {
            "evaluated": True,
            "sandbox_flags": sandbox_section,
            "external_urls": url_section,
            "crypto_and_hygiene": crypto_section,
        },
        "args_gn_audit": args_section,
        "checks": [c.to_dict() for c in all_checks],
    }


def _badge(status: str) -> str:
    return {
        "pass": "PASS",
        "warn": "WARN",
        "fail": "FAIL",
        "info": "INFO",
    }.get(status, status.upper())


def _bool_cell(val: bool, *, fail_if_false: bool = True) -> str:
    if val:
        return "PASS"
    return "FAIL" if fail_if_false else "NO (INFO)"


def render_markdown(report: Mapping[str, Any]) -> str:
    """Render an audit report as clean GitHub-Flavored Markdown."""
    summary = report["summary"]
    targets = report["targets"]
    lines: list[str] = [
        "# Boring Browser Security & Binary Hardening Audit",
        "",
        f"- **Overall Verdict:** `{_badge(summary['overall_status'])}` "
        f"({'OK' if summary['overall_ok'] else 'FAILED'}"
        f"{', strict mode' if report['strict'] else ''})",
        f"- **Checks:** {summary['passed']} passed, {summary['warned']} warned, "
        f"{summary['failed']} failed, {summary['info']} info ({summary['total']} total)",
        f"- **Repo:** `{targets['repo']}`",
    ]
    if targets["out_dir"]:
        lines.append(f"- **Build Out Dir:** `{targets['out_dir']}`")
    if targets["args_gn"]:
        lines.append(f"- **args.gn:** `{targets['args_gn']}`")
    lines.append("")

    # Section 1: PE Binary Hardening
    pe = report["pe_hardening"]
    lines.append("## 1. Windows PE Binary Hardening")
    lines.append("")
    if not pe["evaluated"]:
        lines.append("_Skipped (no `--out-dir` provided)._")
        lines.append("")
    else:
        lines.append(
            "| Binary | Arch | ASLR | High-Entropy VA | DEP (NX) | CFG (Header / LoadConfig) "
            "| CET Shadow Stack | Authenticode | Status |"
        )
        lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
        notes: list[str] = []
        for b in pe["binaries"]:
            if not b["present"]:
                lines.append(
                    f"| `{b['name']}` | - | FAIL | FAIL | FAIL | FAIL | - | - | FAIL |"
                )
                notes.append(f"- `{b['name']}`: {b['error']}")
                continue
            if not b["valid_pe"]:
                lines.append(
                    f"| `{b['name']}` | invalid | FAIL | FAIL | FAIL | FAIL | - | - | FAIL |"
                )
                notes.append(f"- `{b['name']}`: {b['error']}")
                continue

            mit = b["mitigations"]
            lc = b["load_config"]
            auth = b["authenticode"]

            aslr_cell = _bool_cell(mit["dynamic_base"])
            heva_cell = (
                _bool_cell(mit["high_entropy_va"]) if b["is_pe64"] else "N/A (PE32)"
            )
            nx_cell = _bool_cell(mit["nx_compat"])

            if mit["guard_cf"]:
                cf_cnt = lc.get("guard_cf_function_count")
                if (
                    lc.get("present")
                    and lc.get("guard_cf_function_table_present")
                    and cf_cnt is not None
                ):
                    cfg_cell = f"PASS ({cf_cnt:,} fns)"
                else:
                    cfg_cell = "PASS"
            else:
                cfg_cell = "FAIL"

            cet_cell = "PASS" if mit["cet_compat"] else "NO (INFO)"
            if auth["status"] == "signed_unverified":
                auth_cell = f"PRESENT ({auth['size']:,} B)"
            elif auth["status"] == "unsigned":
                auth_cell = "UNSIGNED (WARN)"
            else:
                auth_cell = f"{auth['status'].upper()} (FAIL)"

            lines.append(
                f"| `{b['name']}` | {b['machine']} | {aslr_cell} | {heva_cell} | "
                f"{nx_cell} | {cfg_cell} | {cet_cell} | {auth_cell} | {_badge(b['status'])} |"
            )
            for chk in b["checks"]:
                if chk["status"] in ("fail", "warn"):
                    notes.append(
                        f"- **{_badge(chk['status'])}** `{chk['name']}`: {chk['detail']}"
                    )
        lines.append("")
        if notes:
            lines.append("### PE Findings & Notes")
            lines.append("")
            lines.extend(notes)
            lines.append("")

    # Section 2: Sandbox & Privacy Source Audit
    src = report["source_audit"]
    lines.append("## 2. Sandbox, Network & Crypto Source Audit")
    lines.append("")
    lines.append("| Check | Status | Details |")
    lines.append("| --- | --- | --- |")
    for chk in report["checks"]:
        if chk["category"] in ("source_sandbox", "source_urls", "source_crypto"):
            detail_escaped = chk["detail"].replace("|", "\\|")
            lines.append(
                f"| {chk['name']} | {_badge(chk['status'])} | {detail_escaped} |"
            )
    lines.append("")

    sb_findings = src["sandbox_flags"]["findings"]
    if sb_findings:
        lines.append("### Forbidden Sandbox Flag Findings")
        lines.append("")
        for item in sb_findings:
            lines.append(
                f"- `{item['file']}:{item['line']}` (`{item['flag']}`): `{item['snippet']}`"
            )
        lines.append("")

    url_findings = src["external_urls"]["undocumented_findings"]
    if url_findings:
        lines.append("### Undocumented External HTTPS Endpoints")
        lines.append("")
        for item in url_findings:
            lines.append(
                f"- `{item['file']}:{item['line']}` -> `{item['host']}` (`{item['url']}`): {item['reason']}"
            )
        lines.append("")

    # Section 3: Build Config (args.gn)
    gn = report["args_gn_audit"]
    lines.append("## 3. Build Config (`args.gn`) Audit")
    lines.append("")
    if not gn["evaluated"]:
        lines.append("_Skipped (no `--args-gn` or `<out-dir>/args.gn` provided)._")
        lines.append("")
    else:
        lines.append("| Setting Check | Status | Details |")
        lines.append("| --- | --- | --- |")
        for chk in gn["checks"]:
            detail_escaped = chk["detail"].replace("|", "\\|")
            lines.append(
                f"| {chk['name']} | {_badge(chk['status'])} | {detail_escaped} |"
            )
        lines.append("")
        if gn["overrides"]:
            lines.append("### Overridden `args.gn` Keys (Last Assignment Wins)")
            lines.append("")
            for ov in gn["overrides"]:
                chain = " -> ".join(
                    f"L{a['line']}=`{a['value']}`" for a in ov["assignments"]
                )
                lines.append(f"- `{ov['key']}`: {chain}")
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _write_or_print(content: str, target: str) -> None:
    if target == "-":
        sys.stdout.write(content)
    else:
        out_path = Path(target)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(content, encoding="utf-8", newline="\n")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Audit Boring Browser compiled PE binaries, args.gn, and boring-core/ "
            "source against desktop-browser security & privacy standards."
        )
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Chromium build output directory containing chrome.exe/chrome.dll/chrome_elf.dll/boring_adblock.dll",
    )
    parser.add_argument(
        "--repo",
        type=Path,
        default=DEFAULT_REPO,
        help="Path to the boring-web-browser repository root (default: auto-detected)",
    )
    parser.add_argument(
        "--args-gn",
        type=Path,
        default=None,
        help="Optional explicit path to args.gn (defaults to <out-dir>/args.gn when --out-dir is given)",
    )
    parser.add_argument(
        "--json",
        nargs="?",
        const="-",
        default=None,
        dest="json_out",
        metavar="PATH",
        help="Emit JSON report to stdout (if no PATH given) or write to PATH",
    )
    parser.add_argument(
        "--markdown",
        nargs="?",
        const="-",
        default=None,
        dest="markdown_out",
        metavar="PATH",
        help="Emit Markdown report to stdout (if no PATH given) or write to PATH",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Treat warnings (e.g. unsigned binaries, PGO disabled) as failures",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(sys.argv[1:] if argv is None else list(argv))
    try:
        report = run_audit(
            repo=args.repo,
            out_dir=args.out_dir,
            args_gn=args.args_gn,
            strict=args.strict,
        )
    except (AuditConfigError, OSError) as exc:
        print(f"security_audit: {exc}", file=sys.stderr)
        return 2

    if args.json_out is not None:
        _write_or_print(json.dumps(report, indent=2) + "\n", args.json_out)
    if args.markdown_out is not None:
        _write_or_print(render_markdown(report), args.markdown_out)
    if args.json_out is None and args.markdown_out is None:
        sys.stdout.write(render_markdown(report))

    return 0 if report["summary"]["overall_ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
