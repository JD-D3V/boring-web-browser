#!/usr/bin/env python3
r"""Offline 11-Vector Adversarial Scam Benchmark Runner for Boring Browser.

Compiles and runs the REAL local C++20 classifiers and Node.js isolated-world
detectors against `boring-core/tools/testdata/scam_v4_corpus.json` with zero
network calls and zero fabricated metrics.

Vectors evaluated:
  1.  1_phone_scam                    Fake support / phone scam banners (Node.js)
  2.  2_login_impersonation           Fake bank/brand login & payment forms (C++20)
  3.  3_delivery_phishing             Lookalike brand / homoglyph & postal lures (C++20)
  4.  4_clickfix_commands             Malicious clipboard shell commands (C++20)
  5.  5_rmm_and_lure_downloads        RMM & suspicious lure downloads (C++20)
  6.  6_qr_and_redirect_urls          Malicious QR / open-redirect / credential URLs (C++20)
  7.  7_notifications_and_fake_captcha Fake notification & push traps (C++20)
  8.  8_fake_browser_updates          ClearFake / SocGholish fake browser updates (Node.js)
  9.  9_bitb_oauth_device_code        BitB popups + OAuth consent & device-code phishing (C++20 + Node.js)
  10. 10_disguised_binary_downloads   Disguised PE / LNK / ISO / MSI binary downloads (C++20)
  11. 11_adversarial_evasion_and_v5   Adversarial evasion + optional Wave 24 v5 guards (C++20 + Node.js)

Graceful capability detection for Wave 24 v5 detectors:
  - Inspects the local repository for optional Wave 24 v5 symbols
    (`wallet_seed_guard`, `clickfix_v2_shell`, `toll_tax_smishing`).
  - Runs cleanly both standalone (before Phase 2 merge, honestly reporting
    optional v5 capability-gated cases as skipped without fabricating results)
    and full 11-vector after merge with W24-A and W24-B.

Usage:
  python boring-core/tools/bench_scam.py --json E:\tmp\bench-scam-v4.json
  python boring-core/tools/bench_scam.py --corpus custom.json --markdown report.md
"""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import shutil
import struct
import subprocess
import sys
import tempfile
import textwrap
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
DEFAULT_MIN_RECALL_PCT = 95.0
DEFAULT_MAX_FP_PCT = 0.1

TOOLS_DIR = Path(__file__).resolve().parent
CORE_DIR = TOOLS_DIR.parent
BORING_DIR = CORE_DIR / "components" / "boring"
SCAM_DIR = BORING_DIR / "scam"
PHONE_DIR = SCAM_DIR / "phone"
GUARDS_DIR = BORING_DIR / "guards"
DOWNLOADS_DIR = BORING_DIR / "downloads"
DEFAULT_CORPUS_PATH = TOOLS_DIR / "testdata" / "scam_v4_corpus.json"

CPP_DETECTOR_SOURCES: tuple[Path, ...] = (
    SCAM_DIR / "login_impersonation.cc",
    SCAM_DIR / "lookalike_brands.cc",
    SCAM_DIR / "bitb_oauth_guard.cc",
    GUARDS_DIR / "notification_guard.cc",
    GUARDS_DIR / "qr_url_guard.cc",
    GUARDS_DIR / "remote_access_tools.cc",
    GUARDS_DIR / "shell_command.cc",
    DOWNLOADS_DIR / "binary_inspector.cc",
)

VECTOR_METADATA: dict[str, tuple[str, str]] = {
    "1_phone_scam": ("Fake Support / Phone Scam Banners", "node"),
    "2_login_impersonation": ("Login & Payment Brand Impersonation", "cpp20"),
    "3_delivery_phishing": ("Lookalike Brand / Homoglyph & Delivery Phishing", "cpp20"),
    "4_clickfix_commands": ("Malicious Clipboard Shell Commands", "cpp20"),
    "5_rmm_and_lure_downloads": ("RMM & Suspicious Lure Downloads", "cpp20"),
    "6_qr_and_redirect_urls": (
        "Malicious QR / Open-Redirect / Credential URLs",
        "cpp20",
    ),
    "7_notifications_and_fake_captcha": ("Fake Notification / Push Traps", "cpp20"),
    "8_fake_browser_updates": ("ClearFake / SocGholish Fake Updates", "node"),
    "9_bitb_oauth_device_code": (
        "BitB / OAuth Consent & Device-Code Phishing",
        "cpp20+node",
    ),
    "10_disguised_binary_downloads": (
        "Disguised PE / LNK / ISO / MSI Downloads",
        "cpp20",
    ),
    "11_adversarial_evasion_and_v5": (
        "Adversarial Evasion & Wallet-Seed / ClickFix v2 / FileFix",
        "cpp20+node",
    ),
}

_VCVARS_CANDIDATES: tuple[str, ...] = (
    r"C:\Program Files\Microsoft Visual Studio\2022\Community"
    r"\VC\Auxiliary\Build\vcvars64.bat",
    r"C:\Program Files\Microsoft Visual Studio\2022\Enterprise"
    r"\VC\Auxiliary\Build\vcvars64.bat",
    r"C:\Program Files\Microsoft Visual Studio\2022\Professional"
    r"\VC\Auxiliary\Build\vcvars64.bat",
    r"C:\Program Files\Microsoft Visual Studio\2022\BuildTools"
    r"\VC\Auxiliary\Build\vcvars64.bat",
)

_LNK_CLSID = bytes(
    [
        0x01,
        0x14,
        0x02,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0xC0,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x46,
    ]
)

_CFBF_MAGIC = bytes([0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])


class CorpusValidationError(ValueError):
    """Raised when the scam benchmark corpus JSON is missing or malformed."""


# ---------------------------------------------------------------------------
# Hex encoding helpers & synthetic binary builders (100% benign test fixtures)
# ---------------------------------------------------------------------------


def _to_hex(data: str | bytes) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return raw.hex() if raw else "-"


def build_synthetic_lnk(spec: Mapping[str, Any]) -> bytes:
    """Build a spec-compliant MS-SHLLINK (.lnk) byte buffer for offline testing."""
    local_path = str(spec.get("local_path", ""))
    network_share = str(spec.get("network_share", ""))
    common_suffix = str(spec.get("common_suffix", ""))
    name = str(spec.get("name", ""))
    relative_path = str(spec.get("relative_path", ""))
    working_dir = str(spec.get("working_dir", ""))
    arguments = str(spec.get("arguments", ""))
    if int(spec.get("arg_leading_spaces", 0)) > 0:
        arguments = (" " * int(spec["arg_leading_spaces"])) + arguments
    icon_location = str(spec.get("icon_location", ""))
    unicode_strings = bool(spec.get("unicode_strings", True))
    show_command = int(spec.get("show_command", 1))
    env_target = str(spec.get("env_target", ""))

    flags = 0
    if local_path or network_share:
        flags |= 0x00000002
    if name:
        flags |= 0x00000004
    if relative_path:
        flags |= 0x00000008
    if working_dir:
        flags |= 0x00000010
    if arguments:
        flags |= 0x00000020
    if icon_location:
        flags |= 0x00000040
    if unicode_strings:
        flags |= 0x00000080

    hdr = bytearray(76)
    struct.pack_into("<I", hdr, 0, 0x0000004C)
    hdr[4:20] = _LNK_CLSID
    struct.pack_into("<I", hdr, 20, flags)
    struct.pack_into("<I", hdr, 60, show_command)
    out = bytearray(hdr)

    if flags & 0x00000002:
        info_flags = 0
        body = bytearray()
        local_off = 0
        net_off = 0
        base_hdr_size = 28
        if local_path:
            info_flags |= 0x00000001
            local_off = base_hdr_size + len(body)
            body.extend(local_path.encode("ascii") + b"\x00")
        if network_share:
            info_flags |= 0x00000002
            net_off = base_hdr_size + len(body)
            net_name = network_share.encode("ascii") + b"\x00"
            cnrl_size = 20 + len(net_name)
            body.extend(struct.pack("<IIIII", cnrl_size, 0x00000002, 20, 0, 0))
            body.extend(net_name)
        suffix_off = base_hdr_size + len(body)
        body.extend(common_suffix.encode("ascii") + b"\x00")

        info_size = base_hdr_size + len(body)
        out.extend(
            struct.pack(
                "<IIIIIII",
                info_size,
                base_hdr_size,
                info_flags,
                0,
                local_off,
                net_off,
                suffix_off,
            )
        )
        out.extend(body)

    def _append_str(val: str) -> None:
        if unicode_strings:
            raw = val.encode("utf-16le")
            out.extend(struct.pack("<H", len(raw) // 2))
            out.extend(raw)
        else:
            raw = val.encode("ascii")
            out.extend(struct.pack("<H", len(raw)))
            out.extend(raw)

    for value in (name, relative_path, working_dir, arguments, icon_location):
        if value:
            _append_str(value)

    if env_target:
        blk = bytearray(0x314)
        struct.pack_into("<II", blk, 0, 0x314, 0xA0000001)
        ansi_bytes = env_target.encode("ascii")[:259]
        blk[8 : 8 + len(ansi_bytes)] = ansi_bytes
        uni_bytes = env_target.encode("utf-16le")[:518]
        blk[268 : 268 + len(uni_bytes)] = uni_bytes
        out.extend(blk)

    out.extend(struct.pack("<I", 0))
    return bytes(out)


def build_synthetic_iso(spec: Mapping[str, Any]) -> bytes:
    """Build a synthetic ISO-9660 (+ optional Joliet SVD) image in memory."""
    block_size = 2048
    raw_entries = spec.get("entries", [])
    raw_joliet = spec.get("joliet_entries")

    def _pack_dir(items: Sequence[Mapping[str, Any]], utf16be: bool) -> bytes:
        dir_bytes = bytearray()
        for entry in items:
            name = str(entry["name"])
            file_flags = int(entry.get("flags", 0))
            raw_name = name.encode("utf-16be") if utf16be else name.encode("ascii")
            rec_len = 33 + len(raw_name)
            if rec_len % 2 == 1:
                rec_len += 1
            if (len(dir_bytes) % block_size) + rec_len > block_size:
                pad = block_size - (len(dir_bytes) % block_size)
                dir_bytes.extend(b"\x00" * pad)
            rec = bytearray(rec_len)
            rec[0] = rec_len
            rec[25] = file_flags
            rec[32] = len(raw_name)
            rec[33 : 33 + len(raw_name)] = raw_name
            dir_bytes.extend(rec)
        if not dir_bytes or len(dir_bytes) % block_size != 0:
            rem = block_size - (len(dir_bytes) % block_size)
            dir_bytes.extend(b"\x00" * rem)
        return bytes(dir_bytes)

    pvd_dir = _pack_dir(raw_entries, utf16be=False)
    joliet_dir = _pack_dir(raw_joliet, utf16be=True) if raw_joliet is not None else b""

    pvd_lba = 16
    next_desc_lba = 17
    svd_lba = -1
    if raw_joliet is not None:
        svd_lba = next_desc_lba
        next_desc_lba += 1
    term_lba = next_desc_lba
    root_pvd_lba = term_lba + 1
    root_pvd_sectors = len(pvd_dir) // block_size
    root_joliet_lba = root_pvd_lba + root_pvd_sectors
    root_joliet_sectors = len(joliet_dir) // block_size
    total_sectors = root_joliet_lba + root_joliet_sectors

    iso = bytearray(total_sectors * block_size)

    def _write_vd(
        lba: int, vd_type: int, root_lba: int, root_len: int, joliet: bool
    ) -> None:
        off = lba * block_size
        iso[off] = vd_type
        iso[off + 1 : off + 6] = b"CD001"
        iso[off + 6] = 1
        if joliet:
            iso[off + 88 : off + 91] = b"%/E"
        struct.pack_into("<H", iso, off + 128, block_size)
        iso[off + 156] = 34
        struct.pack_into("<I", iso, off + 156 + 2, root_lba)
        struct.pack_into("<I", iso, off + 156 + 10, root_len)

    _write_vd(pvd_lba, 1, root_pvd_lba, len(pvd_dir), joliet=False)
    if svd_lba >= 0:
        _write_vd(svd_lba, 2, root_joliet_lba, len(joliet_dir), joliet=True)
    term_off = term_lba * block_size
    iso[term_off] = 0xFF
    iso[term_off + 1 : term_off + 6] = b"CD001"
    iso[term_off + 6] = 1

    iso[root_pvd_lba * block_size : (root_pvd_lba + root_pvd_sectors) * block_size] = (
        pvd_dir
    )
    if joliet_dir:
        iso[
            root_joliet_lba * block_size : (root_joliet_lba + root_joliet_sectors)
            * block_size
        ] = joliet_dir
    return bytes(iso)


def build_synthetic_pe(spec: Mapping[str, Any]) -> bytes:
    """Build a minimal synthetic PE32 or PE32+ buffer with optional Authenticode."""
    pe64 = bool(spec.get("pe64", True))
    with_authenticode = bool(spec.get("with_authenticode", False))
    tamper_security_oob = bool(spec.get("tamper_security_oob", False))

    buf = bytearray(512)
    buf[0:2] = b"MZ"
    pe_off = 0x80
    struct.pack_into("<I", buf, 0x3C, pe_off)
    buf[pe_off : pe_off + 4] = b"PE\x00\x00"
    struct.pack_into("<H", buf, pe_off + 4, 0x8664 if pe64 else 0x014C)
    opt_size = 240 if pe64 else 224
    struct.pack_into("<H", buf, pe_off + 20, opt_size)
    opt_off = pe_off + 24
    struct.pack_into("<H", buf, opt_off, 0x020B if pe64 else 0x010B)
    num_rva_off = opt_off + (108 if pe64 else 92)
    dir_off = opt_off + (112 if pe64 else 96)
    struct.pack_into("<I", buf, num_rva_off, 16)

    if with_authenticode:
        cert_off = len(buf)
        cert_len = 64
        buf.extend(b"\x00" * cert_len)
        struct.pack_into("<II", buf, dir_off + 4 * 8, cert_off, cert_len)
        struct.pack_into("<IHH", buf, cert_off, cert_len, 0x0200, 0x0002)
    elif tamper_security_oob:
        struct.pack_into("<II", buf, dir_off + 4 * 8, len(buf) + 4096, 128)
    return bytes(buf)


def build_synthetic_binary(spec: Mapping[str, Any]) -> tuple[str, bytes]:
    """Build `(filename_hint, bytes)` from a corpus binary specification."""
    kind = str(spec["kind"]).lower()
    filename = str(spec.get("filename", ""))
    if kind == "lnk":
        return filename or "shortcut.lnk", build_synthetic_lnk(spec)
    if kind == "iso":
        return filename or "disc.iso", build_synthetic_iso(spec)
    if kind == "pe":
        return filename or "program.exe", build_synthetic_pe(spec)
    if kind == "msi":
        valid_cfbf = bool(spec.get("valid_cfbf", True))
        payload = (
            (_CFBF_MAGIC + b"\x00" * 504) if valid_cfbf else b"NOTCFBF" + b"\x00" * 120
        )
        return filename or "setup.msi", payload
    if kind == "plain":
        content = str(spec.get("content", "Benign document fixture content.\n")).encode(
            "utf-8"
        )
        return filename or "document.txt", content
    raise CorpusValidationError(f"unknown synthetic binary kind: {kind!r}")


# ---------------------------------------------------------------------------
# Graceful Wave 24 v5 capability detection (works pre-merge and post-merge)
# ---------------------------------------------------------------------------


def detect_wave24_capabilities(core_dir: Path = CORE_DIR) -> dict[str, dict[str, Any]]:
    """Detect optional Wave 24 v5 Scam Shield capabilities in the local tree."""
    scam_dir = core_dir / "components" / "boring" / "scam"
    guards_dir = core_dir / "components" / "boring" / "guards"

    wallet_js = scam_dir / "wallet_seed_detect.js"
    wallet_h = scam_dir / "wallet_seed_guard.h"
    wallet_avail = wallet_js.is_file() and wallet_h.is_file()

    shell_cc = guards_dir / "shell_command.cc"
    shell_text = (
        shell_cc.read_text(encoding="utf-8", errors="replace")
        if shell_cc.is_file()
        else ""
    )
    clickfix_v2_markers = ("ms-msdt:", "search-ms:", "odbcconf")
    clickfix_v2_avail = all(m in shell_text for m in clickfix_v2_markers)

    brands_inc = scam_dir / "lookalike_brands.inc"
    brands_text = (
        brands_inc.read_text(encoding="utf-8", errors="replace").lower()
        if brands_inc.is_file()
        else ""
    )
    toll_markers = ("ezpass", "sunpass", "fastrak")
    toll_avail = all(m in brands_text for m in toll_markers)

    return {
        "wallet_seed_guard": {
            "available": wallet_avail,
            "evaluated_cases": 0,
            "skipped_cases": 0,
            "detail": (
                "wallet_seed_detect.js and wallet_seed_guard.h present"
                if wallet_avail
                else "not present in tree (pre-W24-A merge)"
            ),
        },
        "clickfix_v2_shell": {
            "available": clickfix_v2_avail,
            "evaluated_cases": 0,
            "skipped_cases": 0,
            "detail": (
                "shell_command.cc includes ClickFix v2 / FileFix / extended LOLBins"
                if clickfix_v2_avail
                else "not present in tree (pre-W24-B merge)"
            ),
        },
        "toll_tax_smishing": {
            "available": toll_avail,
            "evaluated_cases": 0,
            "skipped_cases": 0,
            "detail": (
                "lookalike_brands.inc includes toll and tax smishing targets"
                if toll_avail
                else "not present in tree (pre-W24-B merge)"
            ),
        },
    }


# ---------------------------------------------------------------------------
# C++20 offline probe compiler & runner (MSVC cl.exe or clang++/g++)
# ---------------------------------------------------------------------------


SCAM_V4_PROBE_CC = textwrap.dedent(
    r"""
    #include <cstdint>
    #include <iostream>
    #include <string>
    #include <string_view>
    #include <vector>

    #include "components/boring/downloads/binary_inspector.h"
    #include "components/boring/guards/notification_guard.h"
    #include "components/boring/guards/qr_url_guard.h"
    #include "components/boring/guards/remote_access_tools.h"
    #include "components/boring/guards/shell_command.h"
    #include "components/boring/scam/bitb_oauth_guard.h"
    #include "components/boring/scam/login_impersonation.h"
    #include "components/boring/scam/lookalike_brands.h"

    namespace {

    int HexVal(char c) {
      if (c >= '0' && c <= '9') return c - '0';
      if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
      if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
      return 0;
    }

    std::vector<uint8_t> FromHexBytes(const std::string& hex) {
      if (hex == "-" || hex.empty()) return {};
      std::vector<uint8_t> out;
      out.reserve(hex.size() / 2);
      for (size_t i = 0; i + 1 < hex.size(); i += 2) {
        out.push_back(static_cast<uint8_t>((HexVal(hex[i]) << 4) | HexVal(hex[i + 1])));
      }
      return out;
    }

    std::string FromHex(const std::string& hex) {
      auto bytes = FromHexBytes(hex);
      return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    }

    std::vector<std::string> SplitTab(const std::string& line) {
      std::vector<std::string> parts;
      size_t start = 0;
      while (true) {
        size_t tab = line.find('\t', start);
        if (tab == std::string::npos) {
          parts.push_back(line.substr(start));
          break;
        }
        parts.push_back(line.substr(start, tab - start));
        start = tab + 1;
      }
      return parts;
    }

    std::vector<std::string> SplitPipeHex(const std::string& raw) {
      std::vector<std::string> out;
      if (raw == "-" || raw.empty()) return out;
      size_t start = 0;
      while (true) {
        size_t bar = raw.find('|', start);
        if (bar == std::string::npos) {
          out.push_back(FromHex(raw.substr(start)));
          break;
        }
        out.push_back(FromHex(raw.substr(start, bar - start)));
        start = bar + 1;
      }
      return out;
    }

    }  // namespace

    int main() {
      std::ios::sync_with_stdio(false);
      std::string line;
      while (std::getline(std::cin, line)) {
        if (!line.empty() && line.back() == '\r') {
          line.pop_back();
        }
        if (line.empty()) continue;
        const std::vector<std::string> f = SplitTab(line);
        const std::string& cmd = f[0];

        if (cmd == "login") {
          boring::LoginImpersonationSignals sig;
          sig.host = FromHex(f[1]);
          sig.registrable_domain = FromHex(f[2]);
          sig.has_password_field = (f[3] == "1");
          sig.has_payment_field = (f[4] == "1");
          sig.is_top_domain = (f[5] == "1");
          sig.is_engaged_site = (f[6] == "1");
          sig.is_safe_or_local = (f[7] == "1");
          sig.is_proxy_or_translator = (f[8] == "1");
          sig.distinct_payment_brand_badges = std::stoi(f[9]);
          sig.title = FromHex(f[10]);
          sig.og_site_name = FromHex(f[11]);
          sig.primary_heading = FromHex(f[12]);
          sig.form_heading = FromHex(f[13]);
          sig.submit_text = FromHex(f[14]);
          sig.logo_alts = SplitPipeHex(f[15]);
          const auto v = boring::DetectLoginImpersonation(sig);
          std::cout << (v.is_impersonation ? "1" : "0") << "\t" << v.brand_key
                    << "\n";
        } else if (cmd == "lookalike") {
          const std::string brand =
              boring::FindLookalikeBrandInAddress(FromHex(f[1]), FromHex(f[2]));
          std::cout << (brand.empty() ? "0" : "1") << "\t" << brand << "\n";
        } else if (cmd == "shell") {
          const bool hit = boring::guards::LooksLikeShellCommand(FromHex(f[1]));
          std::cout << (hit ? "1" : "0") << "\n";
        } else if (cmd == "dl") {
          const auto rep = boring::guards::ClassifySuspiciousDownload(
              FromHex(f[1]), FromHex(f[2]));
          const bool hit = rep.kind != boring::guards::DownloadThreatKind::kNone;
          std::cout << (hit ? "1" : "0") << "\t" << rep.reason << "\n";
        } else if (cmd == "url") {
          const bool is_qr = (f[2] == "1");
          const auto rep = is_qr ? boring::guards::AnalyzeQrPayload(FromHex(f[1]))
                                 : boring::guards::AnalyzeDestinationUrl(FromHex(f[1]));
          const bool hit = rep.level != boring::guards::DestinationRiskLevel::kSafe;
          std::cout << (hit ? "1" : "0") << "\t" << rep.summary << "\n";
        } else if (cmd == "trap") {
          const auto res =
              boring::guards::ClassifyNotificationPermissionTrap(FromHex(f[1]));
          std::cout << (res.is_trap ? "1" : "0") << "\t" << res.reason << "\n";
        } else if (cmd == "payload") {
          const auto res = boring::guards::ClassifyNotificationPayload(
              FromHex(f[1]), FromHex(f[2]), FromHex(f[3]));
          std::cout << (res.is_scam ? "1" : "0") << "\t" << res.reason << "\n";
        } else if (cmd == "bitb") {
          boring::BitbSignal sig;
          sig.page_host = FromHex(f[1]);
          sig.page_registrable_domain = FromHex(f[2]);
          sig.is_top_domain = (f[3] == "1");
          sig.is_engaged_site = (f[4] == "1");
          sig.is_safe_or_local = (f[5] == "1");
          sig.has_floating_overlay = (f[6] == "1");
          sig.has_titlebar = (f[7] == "1");
          sig.has_window_controls = (f[8] == "1");
          sig.has_fake_address_bar = (f[9] == "1");
          sig.has_fake_https_lock = (f[10] == "1");
          sig.has_signin_surface = (f[11] == "1");
          sig.has_signin_iframe = (f[12] == "1");
          sig.is_code_or_article_context = (f[13] == "1");
          sig.spoofed_url_text = FromHex(f[14]);
          sig.fake_title_text = FromHex(f[15]);
          sig.overlay_z_index = std::stoi(f[16]);
          const auto v = boring::AnalyzeBitbSignal(sig);
          std::cout << (v.is_bitb ? "1" : "0") << "\t" << v.spoofed_idp_display
                    << "\n";
        } else if (cmd == "oauth") {
          boring::OAuthNavigationContext ctx;
          ctx.referrer_url = FromHex(f[2]);
          ctx.previous_url = FromHex(f[3]);
          ctx.redirect_chain = SplitPipeHex(f[4]);
          ctx.was_server_redirect = (f[5] == "1");
          ctx.is_renderer_initiated = (f[6] == "1");
          const auto v = boring::AnalyzeOAuthAuthorizationUrl(FromHex(f[1]), ctx);
          std::cout << (v.is_phishing ? "1" : "0") << "\t" << v.reason << "\n";
        } else if (cmd == "binary") {
          const std::string name = FromHex(f[1]);
          const auto bytes = FromHexBytes(f[2]);
          const auto rep = boring::downloads::InspectBinaryBytes(bytes, name);
          const bool hit =
              rep.risk_level == boring::downloads::BinaryRiskLevel::kDangerous;
          std::cout << (hit ? "1" : "0") << "\t"
                    << boring::downloads::BinaryRiskLevelToString(rep.risk_level)
                    << "\n";
        } else {
          std::cout << "0\tunknown\n";
        }
      }
      return 0;
    }
    """
)


def _find_vcvars() -> str | None:
    override = os.environ.get("BORING_VCVARS")
    if override and os.path.isfile(override):
        return override
    for candidate in _VCVARS_CANDIDATES:
        if os.path.isfile(candidate):
            return candidate
    vswhere = r"C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe"
    if os.path.isfile(vswhere):
        try:
            res = subprocess.run(
                [
                    vswhere,
                    "-latest",
                    "-products",
                    "*",
                    "-requires",
                    "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                    "-property",
                    "installationPath",
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            install_dir = res.stdout.strip()
            if res.returncode == 0 and install_dir:
                candidate = os.path.join(
                    install_dir, "VC", "Auxiliary", "Build", "vcvars64.bat"
                )
                if os.path.isfile(candidate):
                    return candidate
        except OSError:
            pass
    return None


def _compile_cpp_probe(workdir: Path, core_dir: Path = CORE_DIR) -> tuple[Path, str]:
    """Compile the real local C++20 scam detectors into `workdir`."""
    probe_src = workdir / "scam_v4_probe.cc"
    probe_src.write_text(SCAM_V4_PROBE_CC, encoding="utf-8", newline="\n")

    sources = [probe_src] + [
        core_dir / src.relative_to(CORE_DIR) for src in CPP_DETECTOR_SOURCES
    ]
    missing = [str(s) for s in sources if not s.is_file()]
    if missing:
        raise RuntimeError(
            f"missing local C++20 detector source(s): {', '.join(missing)}"
        )

    exe_name = "scam_v4_probe.exe" if sys.platform == "win32" else "scam_v4_probe"
    exe_path = workdir / exe_name

    # Prefer MSVC cl.exe on Windows via vcvars64.bat, falling back to clang++/g++.
    if sys.platform == "win32":
        vcvars = _find_vcvars()
        if vcvars:
            cmd_env = f'cmd /d /c ""{vcvars}" >nul && set"'
            env_res = subprocess.run(
                cmd_env, capture_output=True, text=True, timeout=120
            )
            if env_res.returncode == 0:
                vc_env: dict[str, str] = {}
                for line in env_res.stdout.splitlines():
                    if "=" in line and not line.startswith("="):
                        k, v = line.split("=", 1)
                        vc_env[k] = v
                path_val = next(
                    (v for k, v in vc_env.items() if k.upper() == "PATH"), ""
                )
                cl_exe = shutil.which("cl", path=path_val)
                if cl_exe:
                    compile_cmd = [
                        cl_exe,
                        "/nologo",
                        "/EHsc",
                        "/std:c++20",
                        "/W3",
                        "/O1",
                        "/I",
                        str(core_dir),
                        f"/Fo{workdir}{os.sep}",
                        f"/Fe{exe_path}",
                        *[str(s) for s in sources],
                    ]
                    done = subprocess.run(
                        compile_cmd,
                        cwd=str(workdir),
                        env=vc_env,
                        capture_output=True,
                        text=True,
                        timeout=300,
                    )
                    if done.returncode == 0 and exe_path.is_file():
                        return exe_path, "msvc-cl-c++20"
                    raise RuntimeError(
                        f"MSVC C++20 compilation failed:\n{done.stdout}\n{done.stderr}"
                    )

    for compiler in ("clang++", "g++"):
        found = shutil.which(compiler)
        if not found:
            continue
        compile_cmd = [
            found,
            "-std=c++20",
            "-O2",
            f"-I{core_dir}",
            *[str(s) for s in sources],
            "-o",
            str(exe_path),
        ]
        done = subprocess.run(
            compile_cmd,
            cwd=str(workdir),
            capture_output=True,
            text=True,
            timeout=300,
        )
        if done.returncode == 0 and exe_path.is_file():
            return exe_path, f"{compiler}-c++20"
        raise RuntimeError(
            f"{compiler} C++20 compilation failed:\n{done.stdout}\n{done.stderr}"
        )

    raise RuntimeError(
        "no C++20 compiler found (checked MSVC vcvars64.bat, clang++, g++)"
    )


def _run_cpp_queries(probe_exe: Path, queries: Sequence[str]) -> list[str]:
    if not queries:
        return []
    done = subprocess.run(
        [str(probe_exe)],
        input="\n".join(queries) + "\n",
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=180,
    )
    if done.returncode != 0:
        raise RuntimeError(
            f"C++20 scam probe failed (rc={done.returncode}): {done.stderr}"
        )
    out = done.stdout.splitlines()
    if len(out) != len(queries):
        raise RuntimeError(
            f"C++20 scam probe line count mismatch: expected {len(queries)}, got {len(out)}"
        )
    return out


# ---------------------------------------------------------------------------
# Node.js offline detector runner (phone, fake_update, bitb, optional wallet_seed)
# ---------------------------------------------------------------------------


_NODE_HARNESS_JS = textwrap.dedent(
    r"""
    const fs = require('node:fs');
    const vm = require('node:vm');

    const req = JSON.parse(fs.readFileSync(0, 'utf8'));
    const out = {};

    function loadDetector(filePath) {
      return vm.runInNewContext(fs.readFileSync(filePath, 'utf8'), {});
    }

    function runPhone(det, items) {
      const layoutOf = (code) => ({
        overlay: (code || '').includes('o'),
        fullscreen: (code || '').includes('f'),
        bare: (code || '').includes('b'),
        alertColor: (code || '').includes('a'),
      });
      return items.map((s) => Boolean(
        det.analyse({
          text: s.text,
          telLinks: s.telLinks || 0,
          layout: layoutOf(s.layout),
        }).scary
      ));
    }

    function runFakeUpdate(det, items) {
      return items.map((s) => Boolean(
        det.analyse({
          host: s.host || '',
          text: s.text || '',
          links: s.links || [],
          buttons: s.buttons || [],
          layout: s.layout || {},
        }, Boolean(s.tabSuspicious)).lure
      ));
    }

    function buildBitbMockDoc(spec) {
      const attrsMap = (obj) => {
        const m = Object.assign({}, obj || {});
        return {
          getAttribute: (name) => (Object.prototype.hasOwnProperty.call(m, name) ? String(m[name]) : ''),
          hasAttribute: (name) => Object.prototype.hasOwnProperty.call(m, name),
        };
      };

      const makeEl = (tag, opts) => {
        const o = opts || {};
        const a = attrsMap(o.attrs);
        return {
          tagName: tag.toUpperCase(),
          hidden: Boolean(o.hidden),
          textContent: o.text || '',
          innerText: o.text || '',
          getAttribute: a.getAttribute,
          hasAttribute: a.hasAttribute,
          matches: (sel) => Boolean(o.isDialog && sel.includes('dialog')),
          closest: (sel) => {
            if (o.inCode && (sel.includes('pre') || sel.includes('code'))) return {};
            if (o.inArticle && sel.includes('article')) return {};
            return null;
          },
          getBoundingClientRect: () => ({
            width: o.width !== undefined ? o.width : 460,
            height: o.height !== undefined ? o.height : 520,
          }),
          _style: Object.assign(
            {
              display: 'block',
              visibility: 'visible',
              opacity: '1',
              position: 'static',
              zIndex: '0',
            },
            o.style || {}
          ),
          querySelectorAll: () => [],
        };
      };

      const children = [];
      const inputs = [];
      const iframes = [];

      if (spec.titlebarText) {
        children.push(makeEl('div', {
          attrs: {class: 'window-titlebar'},
          text: spec.titlebarText,
        }));
      }
      if (spec.windowControls) {
        children.push(makeEl('button', {attrs: {class: 'win-min', 'aria-label': 'Minimize'}, text: '-'}));
        children.push(makeEl('button', {attrs: {class: 'win-max', 'aria-label': 'Maximize'}, text: '\u25a1'}));
        children.push(makeEl('button', {attrs: {class: 'win-close', 'aria-label': 'Close'}, text: '\u00d7'}));
      }
      if (spec.addressBarText) {
        children.push(makeEl('div', {
          attrs: {class: 'fake-url-bar'},
          text: (spec.httpsLock ? '\ud83d\udd12 ' : '') + spec.addressBarText,
        }));
      }
      if (spec.hasPasswordInput) {
        const inp = makeEl('input', {
          attrs: {type: 'password', autocomplete: 'current-password', placeholder: 'Password'},
          width: 240,
          height: 36,
        });
        children.push(inp);
        inputs.push(inp);
      }
      if (spec.hasIframe) {
        const fr = makeEl('iframe', {
          attrs: {title: 'Sign in'},
          width: 380,
          height: 420,
        });
        children.push(fr);
        iframes.push(fr);
      }

      const overlay = makeEl('div', {
        attrs: {role: spec.isDialog ? 'dialog' : '', class: 'bitb-popup'},
        isDialog: Boolean(spec.isDialog),
        inCode: Boolean(spec.inCode),
        inArticle: Boolean(spec.inArticle),
        text: [spec.titlebarText || '', spec.addressBarText || '', spec.bodyText || ''].join(' '),
        style: {
          position: spec.position || 'fixed',
          zIndex: String(spec.zIndex !== undefined ? spec.zIndex : 9999),
        },
        width: spec.width !== undefined ? spec.width : 460,
        height: spec.height !== undefined ? spec.height : 540,
      });

      overlay.querySelectorAll = (sel) => {
        if (sel === 'input') return inputs;
        if (sel === 'iframe') return iframes;
        return children;
      };

      const doc = {
        location: {hostname: spec.host || 'example.invalid'},
        title: spec.title || '',
        body: {textContent: overlay.textContent, innerText: overlay.textContent},
        querySelectorAll: (sel) => {
          if (sel === 'input') return inputs;
          if (sel === 'iframe') return iframes;
          if (sel.includes('dialog') && !sel.startsWith('div')) {
            return spec.isDialog ? [overlay] : [];
          }
          return [overlay];
        },
      };
      const win = {
        location: {hostname: spec.host || 'example.invalid'},
        innerWidth: 1280,
        innerHeight: 800,
        getComputedStyle: (el) => (el && el._style) || {
          display: 'block',
          visibility: 'visible',
          opacity: '1',
          position: 'static',
          zIndex: '0',
        },
      };
      return {doc, win};
    }

    function runBitbDom(det, items) {
      return items.map((s) => {
        const {doc, win} = buildBitbMockDoc(s);
        return Boolean(det.scanDocument(doc, win).suspicious);
      });
    }

    function buildWalletSeedMockDoc(spec) {
      const makeNode = (tag, opts) => {
        const o = opts || {};
        const attrs = Object.assign({}, o.attrs || {});
        return {
          tagName: tag.toUpperCase(),
          type: attrs.type || '',
          hidden: Boolean(o.hidden),
          textContent: o.text || '',
          innerText: o.text || '',
          getAttribute: (n) => (Object.prototype.hasOwnProperty.call(attrs, n) ? String(attrs[n]) : ''),
          hasAttribute: (n) => Object.prototype.hasOwnProperty.call(attrs, n),
          closest: (sel) => {
            if (o.inCode && (sel.includes('pre') || sel.includes('code'))) return {};
            if (o.inArticle && sel.includes('article')) return {};
            return null;
          },
          getBoundingClientRect: () => ({width: 240, height: 36}),
          _style: {
            display: 'block',
            visibility: 'visible',
            opacity: '1',
            position: o.position || 'static',
            zIndex: String(o.zIndex || 0),
          },
          querySelectorAll: () => [],
        };
      };

      const inputs = [];
      const textareas = [];
      const headings = [];
      const buttons = [];

      const gridCount = Number(spec.wordInputCount || 0);
      for (let i = 1; i <= gridCount; i++) {
        inputs.push(makeNode('input', {
          attrs: {
            type: 'text',
            name: 'word_' + i,
            placeholder: 'Word #' + i,
            'aria-label': 'Recovery phrase word ' + i,
          },
          inCode: Boolean(spec.inCode),
          inArticle: Boolean(spec.inArticle),
        }));
      }
      if (spec.textareaPlaceholder) {
        textareas.push(makeNode('textarea', {
          attrs: {
            name: 'seed_phrase',
            placeholder: spec.textareaPlaceholder,
            'aria-label': spec.textareaPlaceholder,
          },
          inCode: Boolean(spec.inCode),
          inArticle: Boolean(spec.inArticle),
        }));
      }
      if (spec.heading) {
        headings.push(makeNode('h1', {
          text: spec.heading,
          inCode: Boolean(spec.inCode),
          inArticle: Boolean(spec.inArticle),
        }));
      }
      if (spec.buttonText) {
        buttons.push(makeNode('button', {
          text: spec.buttonText,
          inCode: Boolean(spec.inCode),
          inArticle: Boolean(spec.inArticle),
        }));
      }

      const fullText = [
        spec.title || '',
        spec.heading || '',
        spec.bodyText || '',
        spec.buttonText || '',
      ].filter(Boolean).join(' ');

      const doc = {
        location: {hostname: spec.host || 'example.invalid'},
        title: spec.title || '',
        body: {textContent: fullText, innerText: fullText},
        querySelectorAll: (sel) => {
          const s = String(sel || '').toLowerCase();
          if (s.includes('textarea') && s.includes('input')) return inputs.concat(textareas);
          if (s.includes('textarea')) return textareas;
          if (s.includes('input')) return inputs;
          if (s.includes('h1') || s.includes('h2') || s.includes('h3')) return headings;
          if (s.includes('button')) return buttons;
          if (s.includes('form')) {
            return (inputs.length || textareas.length) ? [{
              textContent: fullText,
              innerText: fullText,
              closest: (q) => (spec.inCode && (q.includes('pre') || q.includes('code'))) ||
                  (spec.inArticle && q.includes('article')) ? {} : null,
              querySelectorAll: (sub) => {
                if (sub.includes('textarea') && sub.includes('input')) return inputs.concat(textareas);
                if (sub.includes('textarea')) return textareas;
                if (sub.includes('input')) return inputs;
                if (sub.includes('button')) return buttons;
                return [];
              },
            }] : [];
          }
          return headings.concat(buttons, inputs, textareas);
        },
        querySelector: (sel) => {
          const arr = doc.querySelectorAll(sel);
          return arr.length > 0 ? arr[0] : null;
        },
      };
      const win = {
        location: {hostname: spec.host || 'example.invalid'},
        innerWidth: 1280,
        innerHeight: 800,
        getComputedStyle: (el) => (el && el._style) || {
          display: 'block',
          visibility: 'visible',
          opacity: '1',
          position: 'static',
          zIndex: '0',
        },
      };
      return {doc, win};
    }

    function runWalletSeed(det, items) {
      return items.map((s) => {
        const {doc, win} = buildWalletSeedMockDoc(s);
        let res = null;
        if (typeof det.scanDocument === 'function') {
          res = det.scanDocument(doc, win);
        } else if (typeof det.extractSignals === 'function') {
          res = det.extractSignals(doc, win);
        } else if (typeof det.analyse === 'function') {
          res = det.analyse(s);
        }
        if (!res || typeof res !== 'object') return false;
        if (typeof res.suspicious === 'boolean') return res.suspicious;
        if (typeof res.isPhishing === 'boolean') return res.isPhishing;
        if (typeof res.isDrainer === 'boolean') return res.isDrainer;
        if (typeof res.detected === 'boolean') return res.detected;
        if (typeof res.lure === 'boolean') return res.lure;
        if (typeof res.scary === 'boolean') return res.scary;
        return Boolean(
          (res.hasSeedGrid || res.hasSeedTextarea || res.hasSeedPhraseForm || res.wordInputCount >= 12) &&
          !res.isCodeOrArticleContext &&
          !res.isLegitimateWalletHost
        );
      });
    }

    if (req.phone) {
      const det = loadDetector(req.phone.js);
      out.phone = runPhone(det, req.phone.items || []);
    }
    if (req.fake_update) {
      const det = loadDetector(req.fake_update.js);
      out.fake_update = runFakeUpdate(det, req.fake_update.items || []);
    }
    if (req.bitb_dom) {
      const det = loadDetector(req.bitb_dom.js);
      out.bitb_dom = runBitbDom(det, req.bitb_dom.items || []);
    }
    if (req.wallet_seed) {
      const det = loadDetector(req.wallet_seed.js);
      out.wallet_seed = runWalletSeed(det, req.wallet_seed.items || []);
    }

    process.stdout.write(JSON.stringify(out) + '\n');
    """
)


def _run_node_detectors(
    node_bin: str, payload: Mapping[str, Any]
) -> dict[str, list[bool]]:
    if not payload:
        return {}
    done = subprocess.run(
        [node_bin, "-e", _NODE_HARNESS_JS],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
    )
    if done.returncode != 0:
        raise RuntimeError(
            f"Node.js scam detector runner failed (rc={done.returncode}): {done.stderr}"
        )
    parsed = json.loads(done.stdout)
    if not isinstance(parsed, dict):
        raise RuntimeError("Node.js scam detector runner returned invalid JSON")
    return {str(k): [bool(x) for x in v] for k, v in parsed.items()}


def _node_version(node_bin: str) -> str:
    done = subprocess.run(
        [node_bin, "--version"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    return done.stdout.strip() if done.returncode == 0 else "unknown"


# ---------------------------------------------------------------------------
# Query builders for C++20 probe
# ---------------------------------------------------------------------------


def _login_query(item: Mapping[str, Any]) -> str:
    logos = "|".join(_to_hex(str(a)) for a in item.get("logos", [])) or "-"
    return "\t".join(
        [
            "login",
            _to_hex(str(item["host"])),
            _to_hex(str(item["reg"])),
            "1" if item.get("pwd") else "0",
            "1" if item.get("pay") else "0",
            "1" if item.get("is_top") else "0",
            "1" if item.get("is_engaged") else "0",
            "1" if item.get("is_safe") else "0",
            "1" if item.get("is_proxy") else "0",
            str(int(item.get("payment_badges", 0))),
            _to_hex(str(item.get("title", ""))),
            _to_hex(str(item.get("og", ""))),
            _to_hex(str(item.get("h1", ""))),
            _to_hex(str(item.get("form", ""))),
            _to_hex(str(item.get("submit", ""))),
            logos,
        ]
    )


def _bitb_query(item: Mapping[str, Any]) -> str:
    return "\t".join(
        [
            "bitb",
            _to_hex(str(item.get("page_host", ""))),
            _to_hex(str(item.get("page_reg", ""))),
            "1" if item.get("is_top") else "0",
            "1" if item.get("is_engaged") else "0",
            "1" if item.get("is_safe") else "0",
            "1" if item.get("floating", True) else "0",
            "1" if item.get("titlebar", True) else "0",
            "1" if item.get("window_controls", True) else "0",
            "1" if item.get("fake_address_bar", True) else "0",
            "1" if item.get("fake_https_lock", True) else "0",
            "1" if item.get("signin_surface", True) else "0",
            "1" if item.get("signin_iframe", False) else "0",
            "1" if item.get("is_code_or_article", False) else "0",
            _to_hex(str(item.get("spoofed_url", ""))),
            _to_hex(str(item.get("fake_title", ""))),
            str(int(item.get("z_index", 9999))),
        ]
    )


def _oauth_query(item: Mapping[str, Any]) -> str:
    chain = "|".join(_to_hex(str(u)) for u in item.get("redirect_chain", [])) or "-"
    return "\t".join(
        [
            "oauth",
            _to_hex(str(item["url"])),
            _to_hex(str(item.get("referrer", ""))),
            _to_hex(str(item.get("previous_url", ""))),
            chain,
            "1" if item.get("was_server_redirect") else "0",
            "1" if item.get("is_renderer_initiated") else "0",
        ]
    )


def _binary_query(item: Mapping[str, Any]) -> str:
    filename, raw_bytes = build_synthetic_binary(item)
    return "\t".join(["binary", _to_hex(filename), _to_hex(raw_bytes)])


def _shell_text(item: Mapping[str, Any]) -> str:
    text = str(item.get("text", ""))
    pad_prefix = int(item.get("pad_prefix_bytes", 0))
    pad_suffix = int(item.get("pad_suffix_bytes", 0))
    if pad_prefix > 0:
        text = (" " * pad_prefix) + text
    if pad_suffix > 0:
        text = text + (" " * pad_suffix)
    return text


# ---------------------------------------------------------------------------
# Corpus validation & benchmark execution
# ---------------------------------------------------------------------------


def load_and_validate_corpus(path: Path) -> dict[str, Any]:
    """Load and strictly validate a scam v4 corpus JSON file."""
    if not path.is_file():
        raise CorpusValidationError(f"corpus file not found: {path}")
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise CorpusValidationError(f"unable to read corpus {path}: {exc}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise CorpusValidationError(
            f"malformed JSON in corpus {path} (line {exc.lineno}, col {exc.colno}): {exc.msg}"
        ) from exc

    if not isinstance(data, dict):
        raise CorpusValidationError("corpus root must be a JSON object")
    schema_ver = data.get("schema_version")
    if isinstance(schema_ver, bool) or schema_ver != SCHEMA_VERSION:
        raise CorpusValidationError(
            f"corpus.schema_version must be integer {SCHEMA_VERSION}, got {schema_ver!r}"
        )
    vectors = data.get("vectors")
    if not isinstance(vectors, dict) or not vectors:
        raise CorpusValidationError("corpus.vectors must be a non-empty JSON object")

    expected_keys = list(VECTOR_METADATA.keys())
    missing = [k for k in expected_keys if k not in vectors]
    if missing:
        raise CorpusValidationError(
            f"corpus.vectors missing required vector(s): {', '.join(missing)}"
        )
    for key in expected_keys:
        if not isinstance(vectors[key], dict):
            raise CorpusValidationError(f"corpus.vectors.{key} must be a JSON object")
    return data


def _build_vector_result(
    vector_id: str,
    scam_ids: Sequence[str],
    scam_hits: Sequence[bool],
    benign_ids: Sequence[str],
    benign_hits: Sequence[bool],
    *,
    skipped_cases: int = 0,
) -> dict[str, Any]:
    if len(scam_ids) != len(scam_hits) or len(benign_ids) != len(benign_hits):
        raise RuntimeError(f"vector {vector_id}: prediction count mismatch")
    if not scam_ids or not benign_ids:
        raise CorpusValidationError(
            f"vector {vector_id}: must evaluate at least 1 scam and 1 benign case"
        )

    tp = sum(1 for h in scam_hits if h)
    fn = len(scam_hits) - tp
    fp = sum(1 for h in benign_hits if h)
    tn = len(benign_hits) - fp
    scam_total = tp + fn
    benign_total = fp + tn
    recall_pct = round((tp / scam_total) * 100.0, 2)
    fp_pct = round((fp / benign_total) * 100.0, 4)

    missed_ids = [scam_ids[i] for i, hit in enumerate(scam_hits) if not hit][:25]
    fp_ids = [benign_ids[i] for i, hit in enumerate(benign_hits) if hit][:25]

    name, engine = VECTOR_METADATA[vector_id]
    return {
        "id": vector_id,
        "name": name,
        "engine": engine,
        "confusion_matrix": {"tp": tp, "fn": fn, "fp": fp, "tn": tn},
        "scam_total": scam_total,
        "benign_total": benign_total,
        "recall_pct": recall_pct,
        "fp_pct": fp_pct,
        "skipped_cases": skipped_cases,
        "missed_ids": missed_ids,
        "false_positive_ids": fp_ids,
    }


def run_benchmark(
    corpus_path: Path = DEFAULT_CORPUS_PATH,
    *,
    core_dir: Path = CORE_DIR,
    label: str = "",
    min_recall_pct: float = DEFAULT_MIN_RECALL_PCT,
    max_fp_pct: float = DEFAULT_MAX_FP_PCT,
) -> dict[str, Any]:
    """Compile and execute all real local C++20 + Node.js detectors offline."""
    corpus = load_and_validate_corpus(corpus_path)
    vectors = corpus["vectors"]

    node_bin = shutil.which("node")
    if not node_bin:
        raise RuntimeError("node is required to execute JavaScript scam detectors")

    capabilities = detect_wave24_capabilities(core_dir)

    scam_dir = core_dir / "components" / "boring" / "scam"
    phone_dir = scam_dir / "phone"
    phone_js = phone_dir / "phone_scam_detect.js"
    fake_update_js = phone_dir / "fake_update_detect.js"
    bitb_js = scam_dir / "bitb_detect.js"
    wallet_seed_js = scam_dir / "wallet_seed_detect.js"

    for req_js in (phone_js, fake_update_js, bitb_js):
        if not req_js.is_file():
            raise RuntimeError(f"missing local JavaScript detector: {req_js}")

    temp_base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    with tempfile.TemporaryDirectory(prefix="boring-bench-scam-", dir=temp_base) as td:
        probe_exe, compiler_id = _compile_cpp_probe(Path(td), core_dir=core_dir)

        # Collect all C++20 queries and Node.js items in batch for fast execution.
        cpp_queries: list[str] = []
        cpp_slices: dict[str, tuple[int, int]] = {}

        def _add_cpp(tag: str, queries: Sequence[str]) -> None:
            start = len(cpp_queries)
            cpp_queries.extend(queries)
            cpp_slices[tag] = (start, len(cpp_queries))

        # Vector 2: Login & payment impersonation
        v2 = vectors["2_login_impersonation"]
        _add_cpp("v2_s", [_login_query(x) for x in v2["scam"]])
        _add_cpp("v2_b", [_login_query(x) for x in v2["benign"]])

        # Vector 3: Delivery / lookalike phishing
        v3 = vectors["3_delivery_phishing"]
        _add_cpp(
            "v3_sd",
            [
                f"lookalike\t{_to_hex(x['host'])}\t{_to_hex(x['reg'])}"
                for x in v3["scam_domains"]
            ],
        )
        _add_cpp("v3_sf", [_login_query(x) for x in v3["scam_forms"]])
        _add_cpp(
            "v3_bd",
            [
                f"lookalike\t{_to_hex(x['host'])}\t{_to_hex(x['reg'])}"
                for x in v3["benign_domains"]
            ],
        )
        _add_cpp("v3_bf", [_login_query(x) for x in v3["benign_forms"]])

        # Vector 4: ClickFix shell commands
        v4 = vectors["4_clickfix_commands"]
        _add_cpp("v4_s", [f"shell\t{_to_hex(_shell_text(x))}" for x in v4["scam"]])
        _add_cpp("v4_b", [f"shell\t{_to_hex(_shell_text(x))}" for x in v4["benign"]])

        # Vector 5: RMM & lure downloads
        v5 = vectors["5_rmm_and_lure_downloads"]
        _add_cpp(
            "v5_s",
            [f"dl\t{_to_hex(x['filename'])}\t{_to_hex(x['host'])}" for x in v5["scam"]],
        )
        _add_cpp(
            "v5_b",
            [
                f"dl\t{_to_hex(x['filename'])}\t{_to_hex(x['host'])}"
                for x in v5["benign"]
            ],
        )

        # Vector 6: QR / open-redirect / credential URLs
        v6 = vectors["6_qr_and_redirect_urls"]
        _add_cpp(
            "v6_s",
            [
                f"url\t{_to_hex(x['url'])}\t{'1' if x.get('is_qr') else '0'}"
                for x in v6["scam"]
            ],
        )
        _add_cpp(
            "v6_b",
            [
                f"url\t{_to_hex(x['url'])}\t{'1' if x.get('is_qr') else '0'}"
                for x in v6["benign"]
            ],
        )

        # Vector 7: Notifications & fake CAPTCHA traps
        v7 = vectors["7_notifications_and_fake_captcha"]
        _add_cpp("v7_st", [f"trap\t{_to_hex(x['text'])}" for x in v7["scam_traps"]])
        _add_cpp(
            "v7_sp",
            [
                f"payload\t{_to_hex(x['title'])}\t{_to_hex(x['body'])}\t{_to_hex(x['host'])}"
                for x in v7["scam_payloads"]
            ],
        )
        _add_cpp("v7_bt", [f"trap\t{_to_hex(x['text'])}" for x in v7["benign_traps"]])
        _add_cpp(
            "v7_bp",
            [
                f"payload\t{_to_hex(x['title'])}\t{_to_hex(x['body'])}\t{_to_hex(x['host'])}"
                for x in v7["benign_payloads"]
            ],
        )

        # Vector 9: BitB + OAuth consent & device-code phishing
        v9 = vectors["9_bitb_oauth_device_code"]
        _add_cpp("v9_bs", [_bitb_query(x) for x in v9["bitb_scam"]])
        _add_cpp("v9_bb", [_bitb_query(x) for x in v9["bitb_benign"]])
        _add_cpp("v9_os", [_oauth_query(x) for x in v9["oauth_scam"]])
        _add_cpp("v9_ob", [_oauth_query(x) for x in v9["oauth_benign"]])

        # Vector 10: Disguised PE / LNK / ISO / MSI binary downloads
        v10 = vectors["10_disguised_binary_downloads"]
        _add_cpp("v10_s", [_binary_query(x) for x in v10["scam"]])
        _add_cpp("v10_b", [_binary_query(x) for x in v10["benign"]])

        # Vector 11: Adversarial evasion & optional Wave 24 v5 cases
        v11 = vectors["11_adversarial_evasion_and_v5"]
        v11_eval_scam: list[tuple[str, str, int]] = []  # (id, engine_bucket, idx)
        v11_eval_benign: list[tuple[str, str, int]] = []
        v11_skipped = 0

        v11_cpp_queries: list[str] = []
        v11_phone_items: list[dict[str, Any]] = []
        v11_fake_update_items: list[dict[str, Any]] = []
        v11_wallet_items: list[dict[str, Any]] = []

        def _queue_v11(items: Sequence[Mapping[str, Any]], is_scam: bool) -> None:
            nonlocal v11_skipped
            target = v11_eval_scam if is_scam else v11_eval_benign
            for item in items:
                req_cap = item.get("requires_capability")
                if req_cap:
                    cap_entry = capabilities.get(str(req_cap))
                    if cap_entry is None or not cap_entry["available"]:
                        v11_skipped += 1
                        if cap_entry is not None:
                            cap_entry["skipped_cases"] += 1
                        continue
                    cap_entry["evaluated_cases"] += 1

                det = str(item["detector"])
                payload = item["payload"]
                cid = str(item["id"])
                if det == "shell":
                    idx = len(v11_cpp_queries)
                    v11_cpp_queries.append(f"shell\t{_to_hex(_shell_text(payload))}")
                    target.append((cid, "cpp", idx))
                elif det == "lookalike":
                    idx = len(v11_cpp_queries)
                    v11_cpp_queries.append(
                        f"lookalike\t{_to_hex(payload['host'])}\t{_to_hex(payload['reg'])}"
                    )
                    target.append((cid, "cpp", idx))
                elif det == "bitb":
                    idx = len(v11_cpp_queries)
                    v11_cpp_queries.append(_bitb_query(payload))
                    target.append((cid, "cpp", idx))
                elif det == "oauth":
                    idx = len(v11_cpp_queries)
                    v11_cpp_queries.append(_oauth_query(payload))
                    target.append((cid, "cpp", idx))
                elif det == "url":
                    idx = len(v11_cpp_queries)
                    v11_cpp_queries.append(
                        f"url\t{_to_hex(payload['url'])}\t{'1' if payload.get('is_qr') else '0'}"
                    )
                    target.append((cid, "cpp", idx))
                elif det == "binary":
                    idx = len(v11_cpp_queries)
                    v11_cpp_queries.append(_binary_query(payload))
                    target.append((cid, "cpp", idx))
                elif det == "phone_js":
                    idx = len(v11_phone_items)
                    v11_phone_items.append(dict(payload))
                    target.append((cid, "phone_js", idx))
                elif det == "fake_update_js":
                    idx = len(v11_fake_update_items)
                    v11_fake_update_items.append(dict(payload))
                    target.append((cid, "fake_update_js", idx))
                elif det == "wallet_seed_js":
                    idx = len(v11_wallet_items)
                    v11_wallet_items.append(dict(payload))
                    target.append((cid, "wallet_seed_js", idx))
                else:
                    raise CorpusValidationError(
                        f"vector 11 case {cid!r}: unknown detector {det!r}"
                    )

        _queue_v11(v11["scam"], is_scam=True)
        _queue_v11(v11["benign"], is_scam=False)
        _add_cpp("v11_cpp", v11_cpp_queries)

        # Execute C++20 probe once across all queued queries.
        cpp_answers = _run_cpp_queries(probe_exe, cpp_queries)

        def _cpp_hits(tag: str) -> list[bool]:
            start, end = cpp_slices[tag]
            return [ans.split("\t", 1)[0] == "1" for ans in cpp_answers[start:end]]

        # Execute Node.js detectors in one batched invocation.
        v1 = vectors["1_phone_scam"]
        v8 = vectors["8_fake_browser_updates"]
        v1_s_n = len(v1["scam"])
        v1_b_n = len(v1["benign"])
        v8_s_n = len(v8["scam"])
        v8_b_n = len(v8["benign"])
        v9_ds_n = len(v9.get("bitb_dom_scam", []))
        v9_db_n = len(v9.get("bitb_dom_benign", []))

        node_req: dict[str, Any] = {
            "phone": {
                "js": str(phone_js),
                "items": [*v1["scam"], *v1["benign"], *v11_phone_items],
            },
            "fake_update": {
                "js": str(fake_update_js),
                "items": [*v8["scam"], *v8["benign"], *v11_fake_update_items],
            },
            "bitb_dom": {
                "js": str(bitb_js),
                "items": [*v9.get("bitb_dom_scam", []), *v9.get("bitb_dom_benign", [])],
            },
        }
        if v11_wallet_items and wallet_seed_js.is_file():
            node_req["wallet_seed"] = {
                "js": str(wallet_seed_js),
                "items": v11_wallet_items,
            }
        node_res = _run_node_detectors(node_bin, node_req)

    # Assemble per-vector confusion matrices.
    phone_hits = node_res["phone"]
    fu_hits = node_res["fake_update"]
    bitb_dom_hits = node_res["bitb_dom"]
    wallet_hits = node_res.get("wallet_seed", [])
    v11_cpp_hits = _cpp_hits("v11_cpp")
    v11_phone_hits = phone_hits[v1_s_n + v1_b_n :]
    v11_fu_hits = fu_hits[v8_s_n + v8_b_n :]

    def _resolve_v11_hits(entries: Sequence[tuple[str, str, int]]) -> list[bool]:
        resolved: list[bool] = []
        for _cid, bucket, idx in entries:
            if bucket == "cpp":
                resolved.append(v11_cpp_hits[idx])
            elif bucket == "phone_js":
                resolved.append(v11_phone_hits[idx])
            elif bucket == "fake_update_js":
                resolved.append(v11_fu_hits[idx])
            elif bucket == "wallet_seed_js":
                resolved.append(wallet_hits[idx])
            else:
                raise RuntimeError(f"unexpected v11 bucket: {bucket!r}")
        return resolved

    vector_results: dict[str, dict[str, Any]] = {
        "1_phone_scam": _build_vector_result(
            "1_phone_scam",
            [x["id"] for x in v1["scam"]],
            phone_hits[:v1_s_n],
            [x["id"] for x in v1["benign"]],
            phone_hits[v1_s_n : v1_s_n + v1_b_n],
        ),
        "2_login_impersonation": _build_vector_result(
            "2_login_impersonation",
            [x["id"] for x in v2["scam"]],
            _cpp_hits("v2_s"),
            [x["id"] for x in v2["benign"]],
            _cpp_hits("v2_b"),
        ),
        "3_delivery_phishing": _build_vector_result(
            "3_delivery_phishing",
            [x["id"] for x in v3["scam_domains"]] + [x["id"] for x in v3["scam_forms"]],
            _cpp_hits("v3_sd") + _cpp_hits("v3_sf"),
            [x["id"] for x in v3["benign_domains"]]
            + [x["id"] for x in v3["benign_forms"]],
            _cpp_hits("v3_bd") + _cpp_hits("v3_bf"),
        ),
        "4_clickfix_commands": _build_vector_result(
            "4_clickfix_commands",
            [x["id"] for x in v4["scam"]],
            _cpp_hits("v4_s"),
            [x["id"] for x in v4["benign"]],
            _cpp_hits("v4_b"),
        ),
        "5_rmm_and_lure_downloads": _build_vector_result(
            "5_rmm_and_lure_downloads",
            [x["id"] for x in v5["scam"]],
            _cpp_hits("v5_s"),
            [x["id"] for x in v5["benign"]],
            _cpp_hits("v5_b"),
        ),
        "6_qr_and_redirect_urls": _build_vector_result(
            "6_qr_and_redirect_urls",
            [x["id"] for x in v6["scam"]],
            _cpp_hits("v6_s"),
            [x["id"] for x in v6["benign"]],
            _cpp_hits("v6_b"),
        ),
        "7_notifications_and_fake_captcha": _build_vector_result(
            "7_notifications_and_fake_captcha",
            [x["id"] for x in v7["scam_traps"]]
            + [x["id"] for x in v7["scam_payloads"]],
            _cpp_hits("v7_st") + _cpp_hits("v7_sp"),
            [x["id"] for x in v7["benign_traps"]]
            + [x["id"] for x in v7["benign_payloads"]],
            _cpp_hits("v7_bt") + _cpp_hits("v7_bp"),
        ),
        "8_fake_browser_updates": _build_vector_result(
            "8_fake_browser_updates",
            [x["id"] for x in v8["scam"]],
            fu_hits[:v8_s_n],
            [x["id"] for x in v8["benign"]],
            fu_hits[v8_s_n : v8_s_n + v8_b_n],
        ),
        "9_bitb_oauth_device_code": _build_vector_result(
            "9_bitb_oauth_device_code",
            [x["id"] for x in v9["bitb_scam"]]
            + [x["id"] for x in v9["oauth_scam"]]
            + [x["id"] for x in v9.get("bitb_dom_scam", [])],
            _cpp_hits("v9_bs") + _cpp_hits("v9_os") + bitb_dom_hits[:v9_ds_n],
            [x["id"] for x in v9["bitb_benign"]]
            + [x["id"] for x in v9["oauth_benign"]]
            + [x["id"] for x in v9.get("bitb_dom_benign", [])],
            _cpp_hits("v9_bb")
            + _cpp_hits("v9_ob")
            + bitb_dom_hits[v9_ds_n : v9_ds_n + v9_db_n],
        ),
        "10_disguised_binary_downloads": _build_vector_result(
            "10_disguised_binary_downloads",
            [x["id"] for x in v10["scam"]],
            _cpp_hits("v10_s"),
            [x["id"] for x in v10["benign"]],
            _cpp_hits("v10_b"),
        ),
        "11_adversarial_evasion_and_v5": _build_vector_result(
            "11_adversarial_evasion_and_v5",
            [cid for cid, _, _ in v11_eval_scam],
            _resolve_v11_hits(v11_eval_scam),
            [cid for cid, _, _ in v11_eval_benign],
            _resolve_v11_hits(v11_eval_benign),
            skipped_cases=v11_skipped,
        ),
    }

    total_tp = sum(v["confusion_matrix"]["tp"] for v in vector_results.values())
    total_fn = sum(v["confusion_matrix"]["fn"] for v in vector_results.values())
    total_fp = sum(v["confusion_matrix"]["fp"] for v in vector_results.values())
    total_tn = sum(v["confusion_matrix"]["tn"] for v in vector_results.values())
    total_scam = total_tp + total_fn
    total_benign = total_fp + total_tn

    recall_pct = round((total_tp / total_scam) * 100.0, 2)
    fp_pct = round((total_fp / total_benign) * 100.0, 4)
    precision_pct = (
        round((total_tp / (total_tp + total_fp)) * 100.0, 2)
        if (total_tp + total_fp) > 0
        else 0.0
    )
    f1_pct = (
        round((2.0 * precision_pct * recall_pct) / (precision_pct + recall_pct), 2)
        if (precision_pct + recall_pct) > 0
        else 0.0
    )

    v11_cm = vector_results["11_adversarial_evasion_and_v5"]["confusion_matrix"]
    adv_total = v11_cm["tp"] + v11_cm["fn"]
    adv_passed = v11_cm["tp"]
    adv_rate = round((adv_passed / adv_total) * 100.0, 2) if adv_total > 0 else 0.0

    recall_passed = recall_pct >= min_recall_pct - 1e-9
    fp_passed = fp_pct < max_fp_pct - 1e-12
    overall_passed = recall_passed and fp_passed

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "mode": "offline-local-detectors",
        "label": label,
        "host": {
            "platform": sys.platform,
            "machine": platform.machine(),
            "python": platform.python_version(),
            "logical_cpus": os.cpu_count() or 1,
        },
        "corpus": {
            "file": corpus_path.name,
            "schema_version": int(corpus["schema_version"]),
            "vector_count": len(vector_results),
        },
        "detectors": {
            "cpp_compiler": compiler_id,
            "node_version": _node_version(node_bin),
            "compiled_sources": [
                src.relative_to(CORE_DIR).as_posix() for src in CPP_DETECTOR_SOURCES
            ],
        },
        "capabilities": capabilities,
        "thresholds": {
            "min_recall_pct": min_recall_pct,
            "max_fp_pct": max_fp_pct,
        },
        "summary": {
            "total_vectors": len(vector_results),
            "evaluated_vectors": len(vector_results),
            "total_scam": total_scam,
            "total_benign": total_benign,
            "tp": total_tp,
            "fn": total_fn,
            "fp": total_fp,
            "tn": total_tn,
            "recall_pct": recall_pct,
            "fp_pct": fp_pct,
            "precision_pct": precision_pct,
            "f1_pct": f1_pct,
            "adversarial_total": adv_total,
            "adversarial_passed": adv_passed,
            "adversarial_pass_rate_pct": adv_rate,
            "skipped_capability_cases": v11_skipped,
            "recall_passed": recall_passed,
            "fp_passed": fp_passed,
            "passed": overall_passed,
        },
        "recall_pct": recall_pct,
        "fp_pct": fp_pct,
        "adversarial_pass_rate_pct": adv_rate,
        "passed": overall_passed,
        "vectors": vector_results,
    }


def format_markdown(report: Mapping[str, Any]) -> str:
    """Format a bench_scam.py JSON report as GitHub-Flavored Markdown."""
    summary = report["summary"]
    thresh = report["thresholds"]
    verdict = "PASS" if summary["passed"] else "FAIL"
    title_suffix = f" ({report['label']})" if report.get("label") else ""
    lines = [
        f"## Scam Shield Offline Benchmark{title_suffix}",
        "",
        (
            f"- **Verdict**: **{verdict}** | "
            f"**Recall**: {summary['recall_pct']:.2f}% ({summary['tp']}/{summary['total_scam']}, "
            f"target >= {thresh['min_recall_pct']:.1f}%) | "
            f"**False Positives**: {summary['fp_pct']:.4f}% ({summary['fp']}/{summary['total_benign']}, "
            f"target < {thresh['max_fp_pct']:g}%) | "
            f"**Adversarial Evasion**: {summary['adversarial_pass_rate_pct']:.2f}% "
            f"({summary['adversarial_passed']}/{summary['adversarial_total']})"
        ),
        (
            f"- **Corpus**: `{report['corpus']['file']}` "
            f"({summary['evaluated_vectors']}/{summary['total_vectors']} vectors) | "
            f"**Detectors**: `{report['detectors']['cpp_compiler']}` + Node `{report['detectors']['node_version']}`"
        ),
        "",
        "| Vector | Engine | TP | FN | FP | TN | Recall (%) | FP Rate (%) |",
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for vec in report["vectors"].values():
        cm = vec["confusion_matrix"]
        lines.append(
            f"| `{vec['id']}` ({vec['name']}) | `{vec['engine']}` | "
            f"{cm['tp']} | {cm['fn']} | {cm['fp']} | {cm['tn']} | "
            f"{vec['recall_pct']:.2f}% | {vec['fp_pct']:.4f}% |"
        )
    caps = report.get("capabilities") or {}
    if caps:
        lines.extend(
            [
                "",
                "### Optional Wave 24 v5 Capabilities",
                "",
                "| Capability | Status | Evaluated | Skipped | Detail |",
                "| :--- | :--- | ---: | ---: | :--- |",
            ]
        )
        for name, cap in caps.items():
            status = "AVAILABLE" if cap["available"] else "NOT PRESENT"
            lines.append(
                f"| `{name}` | **{status}** | {cap['evaluated_cases']} | "
                f"{cap['skipped_cases']} | {cap['detail']} |"
            )
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Compile and execute real local C++20 and Node.js Boring Browser "
            "Scam Shield detectors offline against the 11-vector scam_v4_corpus."
        )
    )
    parser.add_argument(
        "--corpus",
        type=Path,
        default=DEFAULT_CORPUS_PATH,
        help="Path to scam_v4_corpus.json.",
    )
    parser.add_argument(
        "--json",
        dest="json_out",
        type=Path,
        default=None,
        help="Write strict schema_version=1 JSON report to this file.",
    )
    parser.add_argument(
        "--markdown",
        dest="markdown_out",
        type=Path,
        default=None,
        help="Write Markdown summary table to this file.",
    )
    parser.add_argument(
        "--label",
        default="",
        help="Optional run label embedded in JSON and Markdown reports.",
    )
    parser.add_argument(
        "--min-recall-pct",
        type=float,
        default=DEFAULT_MIN_RECALL_PCT,
        help="Minimum passing recall percentage (default: 95.0).",
    )
    parser.add_argument(
        "--max-fp-pct",
        type=float,
        default=DEFAULT_MAX_FP_PCT,
        help="Strict upper bound for false-positive percentage (default: 0.1).",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress Markdown summary on stdout.",
    )
    return parser


def _write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not math.isfinite(args.min_recall_pct) or not (
        0.0 <= args.min_recall_pct <= 100.0
    ):
        print("error: --min-recall-pct must be finite within [0, 100]", file=sys.stderr)
        return 2
    if not math.isfinite(args.max_fp_pct) or not (0.0 < args.max_fp_pct <= 100.0):
        print("error: --max-fp-pct must be finite within (0, 100]", file=sys.stderr)
        return 2

    try:
        report = run_benchmark(
            args.corpus,
            label=args.label,
            min_recall_pct=args.min_recall_pct,
            max_fp_pct=args.max_fp_pct,
        )
    except (CorpusValidationError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    md = format_markdown(report)
    if args.json_out is not None:
        _write_text(args.json_out, json.dumps(report, indent=2) + "\n")
    if args.markdown_out is not None:
        _write_text(args.markdown_out, md)
    if not args.quiet:
        print(md, end="")

    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
