#!/usr/bin/env python3
"""Offline unit, C++20 runtime probe, Go sync-server wire-interop, Node DOM,
and security/hygiene contract tests for Wave 14 Track 14C:
  - Always-On Windows Firefox Discovery (standard + MSIX Store + HKCU/HKLM)
  - CSV Password Import Bridge + Read-Only Extension Migration Assistant
  - Local-Only Self-Hosted Sync Setup & Windows DPAPI Client (BSYNC01)

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave14_importer_sync.py
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
REPO = CORE.parent
BORING = CORE / "components" / "boring"
IMPORTER = BORING / "importer"
SYNC = BORING / "sync"
PROTECTION = BORING / "protection"
WELCOME = BORING / "welcome"
PATCHES_159 = CORE / "patches" / "159"
SYNC_SERVER_DIR = REPO / "sync-server"
SELF_HOST_DOC = REPO / "docs" / "portfolio" / "SELF_HOST_SYNC.md"

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import _probe_cache  # noqa: E402
import page_checks  # noqa: E402

PROBE_CPP = r"""
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/importer/chromium_profile_rules.h"
#include "components/boring/importer/extension_inventory.h"
#include "components/boring/importer/firefox_profile_discovery.h"
#include "components/boring/sync/self_host_sync_config.h"

namespace {

namespace fs = std::filesystem;

class DiskFirefoxFs : public boring::FirefoxDiscoveryFs {
 public:
  bool DirectoryExists(std::string_view path) const override {
    std::error_code ec;
    return fs::is_directory(fs::u8path(std::string(path)), ec) && !ec;
  }

  bool FileExists(std::string_view path) const override {
    std::error_code ec;
    return fs::is_regular_file(fs::u8path(std::string(path)), ec) && !ec;
  }

  bool ReadTextFile(std::string_view path,
                    size_t max_bytes,
                    std::string* out) const override {
    if (!out) {
      return false;
    }
    out->clear();
    std::error_code ec;
    const fs::path p = fs::u8path(std::string(path));
    if (!fs::is_regular_file(p, ec) || ec) {
      return false;
    }
    const auto sz = fs::file_size(p, ec);
    if (ec || sz > max_bytes) {
      return false;
    }
    std::ifstream in(p, std::ios::binary);
    if (!in) {
      return false;
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    *out = ss.str();
    return out->size() <= max_bytes;
  }

  std::vector<std::string> ListSubdirectories(
      std::string_view dir) const override {
    std::vector<std::string> out;
    std::error_code ec;
    const fs::path p = fs::u8path(std::string(dir));
    if (!fs::is_directory(p, ec) || ec) {
      return out;
    }
    for (const auto& entry : fs::directory_iterator(p, ec)) {
      if (ec) {
        break;
      }
      std::error_code type_ec;
      if (entry.is_directory(type_ec) && !type_ec) {
        const auto u8 = entry.path().filename().u8string();
        out.emplace_back(reinterpret_cast<const char*>(u8.data()), u8.size());
      }
    }
    return out;
  }
};

std::string HexEncode(const std::vector<uint8_t>& data) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(data.size() * 2);
  for (uint8_t b : data) {
    out.push_back(kHex[b >> 4]);
    out.push_back(kHex[b & 0x0F]);
  }
  return out;
}

std::vector<uint8_t> HexDecode(std::string_view hex) {
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  std::vector<uint8_t> out;
  if (hex.size() % 2 != 0) return out;
  out.reserve(hex.size() / 2);
  for (size_t i = 0; i < hex.size(); i += 2) {
    const int hi = nibble(hex[i]);
    const int lo = nibble(hex[i + 1]);
    if (hi < 0 || lo < 0) return {};
    out.push_back(static_cast<uint8_t>((hi << 4) | lo));
  }
  return out;
}

std::string JsonEscape(std::string_view s) {
  std::string out;
  out.push_back('"');
  for (unsigned char c : s) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (c < 0x20) {
          char buf[8];
          std::snprintf(buf, sizeof(buf), "\\u%04x", c);
          out += buf;
        } else {
          out.push_back(static_cast<char>(c));
        }
        break;
    }
  }
  out.push_back('"');
  return out;
}

std::string ReadWholeFile(const std::string& path) {
  std::ifstream in(fs::u8path(path), std::ios::binary);
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    std::cerr << "missing command\n";
    return 2;
  }
  const std::string_view cmd = argv[1];

  if (cmd == "ff_discover" && argc == 4) {
    DiskFirefoxFs disk_fs;
    const auto profiles =
        boring::DiscoverFirefoxProfiles(argv[2], argv[3], disk_fs);
    std::cout << "[";
    for (size_t i = 0; i < profiles.size(); ++i) {
      if (i > 0) std::cout << ",";
      const auto& p = profiles[i];
      std::cout << "{"
                << "\"name\":" << JsonEscape(p.profile_name) << ","
                << "\"path\":" << JsonEscape(p.profile_path) << ","
                << "\"folder\":" << JsonEscape(p.folder_name) << ","
                << "\"store\":" << (p.is_store_package ? "true" : "false") << ","
                << "\"default\":" << (p.is_default ? "true" : "false") << ","
                << "\"places\":" << (p.has_places ? "true" : "false") << ","
                << "\"logins\":" << (p.has_logins ? "true" : "false") << ","
                << "\"index\":" << p.section_index
                << "}";
    }
    std::cout << "]\n";
    return 0;
  }

  if (cmd == "ff_safe_rel" && argc == 3) {
    std::cout << (boring::IsSafeFirefoxRelativePath(argv[2]) ? "1\n" : "0\n");
    return 0;
  }

  if (cmd == "ff_safe_abs" && argc == 3) {
    std::cout << (boring::IsSafeFirefoxAbsolutePath(argv[2]) ? "1\n" : "0\n");
    return 0;
  }

  if (cmd == "ext_cws_url" && argc == 3) {
    std::cout << (boring::IsValidChromeWebStoreId(argv[2]) ? "1|" : "0|")
              << boring::BuildChromeWebStoreUrl(argv[2]) << "\n";
    return 0;
  }

  if (cmd == "ext_parse_chromium" && argc == 5) {
    const std::string json = ReadWholeFile(argv[2]);
    auto recs = boring::ParseChromiumPreferencesExtensions(json, argv[3], argv[4]);
    recs = boring::DeduplicateExtensionInventory(std::move(recs));
    std::cout << "{\"readOnly\":" << (boring::kExtensionMigrationReadOnly ? "true" : "false")
              << ",\"autoInstall\":" << (boring::kExtensionAutoInstallAllowed ? "true" : "false")
              << ",\"items\":[";
    for (size_t i = 0; i < recs.size(); ++i) {
      if (i > 0) std::cout << ",";
      const auto& r = recs[i];
      std::cout << "{"
                << "\"id\":" << JsonEscape(r.id) << ","
                << "\"name\":" << JsonEscape(r.name) << ","
                << "\"browser\":" << JsonEscape(r.browser_name) << ","
                << "\"profile\":" << JsonEscape(r.profile_label) << ","
                << "\"disposition\":" << JsonEscape(boring::ExtensionDispositionToString(r.disposition)) << ","
                << "\"builtInNote\":" << JsonEscape(r.built_in_note) << ","
                << "\"storeUrl\":" << JsonEscape(r.store_url)
                << "}";
    }
    std::cout << "]}\n";
    return 0;
  }

  if (cmd == "ext_parse_firefox" && argc == 4) {
    const std::string json = ReadWholeFile(argv[2]);
    auto recs = boring::ParseFirefoxExtensionsJson(json, argv[3]);
    recs = boring::DeduplicateExtensionInventory(std::move(recs));
    std::cout << "[";
    for (size_t i = 0; i < recs.size(); ++i) {
      if (i > 0) std::cout << ",";
      const auto& r = recs[i];
      std::cout << "{"
                << "\"id\":" << JsonEscape(r.id) << ","
                << "\"name\":" << JsonEscape(r.name) << ","
                << "\"fromFirefox\":" << (r.from_firefox ? "true" : "false") << ","
                << "\"disposition\":" << JsonEscape(boring::ExtensionDispositionToString(r.disposition)) << ","
                << "\"builtInNote\":" << JsonEscape(r.built_in_note) << ","
                << "\"storeUrl\":" << JsonEscape(r.store_url)
                << "}";
    }
    std::cout << "]\n";
    return 0;
  }

  if (cmd == "sync_validate_url" && argc == 3) {
    const auto r = boring::sync::ValidateSelfHostSyncUrl(argv[2]);
    std::cout << "{"
              << "\"valid\":" << (r.valid ? "true" : "false") << ","
              << "\"loopback\":" << (r.is_loopback ? "true" : "false") << ","
              << "\"base\":" << JsonEscape(r.normalized_base_url) << ","
              << "\"healthz\":" << JsonEscape(r.healthz_url) << ","
              << "\"command\":" << JsonEscape(r.command_url) << ","
              << "\"host\":" << JsonEscape(r.host) << ","
              << "\"error\":" << JsonEscape(r.error)
              << "}\n";
    return 0;
  }

  if (cmd == "sync_validate_token" && argc == 3) {
    const auto r = boring::sync::ValidateBearerToken(argv[2]);
    std::cout << "{"
              << "\"valid\":" << (r.valid ? "true" : "false") << ","
              << "\"error\":" << JsonEscape(r.error)
              << "}\n";
    return 0;
  }

  if (cmd == "sync_parse_healthz" && argc == 4) {
    const int status = std::stoi(argv[2]);
    std::cout << (boring::sync::ParseHealthzResponse(status, argv[3]) ? "1\n" : "0\n");
    return 0;
  }

  if (cmd == "sync_encode_commit" && argc == 5) {
    const auto wire = boring::sync::EncodeVaultCommitRequest(
        argv[2], argv[3], std::stoll(argv[4]));
    std::cout << HexEncode(wire) << "\n";
    return 0;
  }

  if (cmd == "sync_encode_get_updates" && argc == 3) {
    const auto wire = boring::sync::EncodeVaultGetUpdatesRequest(argv[2]);
    std::cout << HexEncode(wire) << "\n";
    return 0;
  }

  if (cmd == "sync_decode_response" && argc == 3) {
    const auto wire = HexDecode(argv[2]);
    const auto r = boring::sync::DecodeVaultSyncResponse(wire);
    std::cout << "{"
              << "\"ok\":" << (r.ok ? "true" : "false") << ","
              << "\"errorCode\":" << r.error_code << ","
              << "\"birthdayMismatch\":" << (r.birthday_mismatch ? "true" : "false") << ","
              << "\"errorMessage\":" << JsonEscape(r.error_message) << ","
              << "\"birthday\":" << JsonEscape(r.store_birthday) << ","
              << "\"commitSuccess\":" << (r.commit_success ? "true" : "false") << ","
              << "\"committedVersion\":" << r.committed_version << ","
              << "\"hasVault\":" << (r.has_vault ? "true" : "false") << ","
              << "\"vaultVersion\":" << r.vault_version << ","
              << "\"vaultBlob\":" << JsonEscape(r.vault_blob_base64)
              << "}\n";
    return 0;
  }

  std::cerr << "unknown command: " << cmd << "\n";
  return 2;
}
"""


def make_temp_dir(prefix: str) -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix=prefix, dir=base)


def build_wave14_probe() -> str:
    cdir = _probe_cache.cache_dir()
    src_hash = hashlib.sha256(PROBE_CPP.encode("utf-8")).hexdigest()[:16]
    probe_src = cdir / f"wave14_importer_sync_probe_{src_hash}.cc"
    if not probe_src.is_file() or probe_src.read_text(encoding="utf-8") != PROBE_CPP:
        probe_src.write_text(PROBE_CPP, encoding="utf-8", newline="\n")
    return _probe_cache.build_probe(
        "wave14_importer_sync_probe",
        [
            probe_src,
            IMPORTER / "chromium_profile_rules.cc",
            IMPORTER / "firefox_profile_discovery.cc",
            IMPORTER / "extension_inventory.cc",
            SYNC / "self_host_sync_config.cc",
        ],
        include_dirs=[CORE],
        extra_flags=("/DBORING_IMPORTER_STANDALONE",),
    )


def run_probe(exe: str, *args: str) -> str:
    done = subprocess.run(
        [exe, *args],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if done.returncode != 0:
        raise AssertionError(
            f"probe {args[0]} failed (rc={done.returncode}):\n{done.stderr}"
        )
    return done.stdout.strip()


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class Wave14CppProbeTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.exe = build_wave14_probe()

    def test_firefox_discovery_standard_msix_non_contiguous_and_traversal(self) -> None:
        assert self.exe is not None
        with make_temp_dir("w14c-ff-") as td:
            root = Path(td)
            roaming = root / "Roaming"
            local = root / "Local"

            # Standard Firefox profiles.ini with UTF-8 BOM, CRLF, non-contiguous
            # Profile0 / Profile2 / Profile9, Default=1 on Profile2, traversal
            # attempt, UNC attempt, empty dir without sqlite/logins, and safe
            # local absolute path.
            std_base = roaming / "Mozilla" / "Firefox"
            p0 = std_base / "Profiles" / "aaa.first"
            p2 = std_base / "Profiles" / "bbb.default-release"
            p_empty = std_base / "Profiles" / "ccc.empty"
            p_abs = root / "CustomFirefoxWork"
            for d in (p0, p2, p_empty, p_abs):
                d.mkdir(parents=True, exist_ok=True)
            (p0 / "places.sqlite").write_bytes(b"SQLite format 3\x00")
            (p2 / "places.sqlite").write_bytes(b"SQLite format 3\x00")
            (p2 / "logins.json").write_text('{"logins":[]}', encoding="utf-8")
            (p_abs / "logins.json").write_text('{"logins":[]}', encoding="utf-8")

            ini_text = (
                "\ufeff[General]\r\nStartWithLastProfile=1\r\n\r\n"
                "[Profile0]\r\nName=alpha\r\nIsRelative=1\r\n"
                "Path=Profiles/aaa.first\r\n\r\n"
                "[Profile2]\r\nName=default-release\r\nIsRelative=1\r\n"
                "Path=Profiles/bbb.default-release\r\nDefault=1\r\n\r\n"
                "[Profile4]\r\nName=empty-unused\r\nIsRelative=1\r\n"
                "Path=Profiles/ccc.empty\r\n\r\n"
                "[Profile5]\r\nName=traversal\r\nIsRelative=1\r\n"
                "Path=../../outside\r\n\r\n"
                "[Profile6]\r\nName=unc-evil\r\nIsRelative=0\r\n"
                r"Path=\\evil.example\share\firefox" + "\r\n\r\n"
                "[Profile9]\r\nName=Work Custom\r\nIsRelative=0\r\n"
                f"Path={p_abs}\r\n"
            )
            (std_base / "profiles.ini").write_bytes(ini_text.encode("utf-8"))

            # Microsoft Store MSIX Firefox package
            msix_base = (
                local
                / "Packages"
                / "Mozilla.Firefox_n80bbvh6b1yt2"
                / "LocalCache"
                / "Roaming"
                / "Mozilla"
                / "Firefox"
            )
            msix_prof = msix_base / "Profiles" / "msix123.default-release"
            msix_prof.mkdir(parents=True, exist_ok=True)
            (msix_prof / "places.sqlite").write_bytes(b"SQLite format 3\x00")
            (msix_base / "profiles.ini").write_text(
                "[Profile0]\nName=default-release\nIsRelative=1\n"
                "Path=Profiles/msix123.default-release\nDefault=1\n",
                encoding="utf-8",
            )

            # Unrelated Store package should be ignored
            other_pkg = local / "Packages" / "Contoso.Other_12345"
            other_pkg.mkdir(parents=True, exist_ok=True)

            out = json.loads(
                run_probe(self.exe, "ff_discover", str(roaming), str(local))
            )
            self.assertEqual(len(out), 4, out)
            # Default=1 profiles come first; standard before Store, and duplicate
            # "default-release" names are disambiguated cleanly.
            self.assertTrue(out[0]["default"])
            self.assertFalse(out[0]["store"])
            self.assertEqual(out[0]["name"], "default release (bbb.default-release)")
            self.assertTrue(out[0]["places"])
            self.assertTrue(out[0]["logins"])

            names = [p["name"] for p in out]
            self.assertIn("alpha", names)
            self.assertIn("Work Custom", names)
            store_profiles = [p for p in out if p["store"]]
            self.assertEqual(len(store_profiles), 1)
            self.assertIn("Microsoft Store", store_profiles[0]["name"])
            # Traversal, UNC, and empty profiles excluded
            for bad in ("traversal", "unc-evil", "empty-unused"):
                self.assertNotIn(bad, names)

    def test_firefox_path_safety_validators(self) -> None:
        assert self.exe is not None
        for safe_rel in ("Profiles/abc.default", r"Profiles\abc.default-release"):
            self.assertEqual(
                run_probe(self.exe, "ff_safe_rel", safe_rel), "1", safe_rel
            )
        for bad_rel in (
            "",
            "../escape",
            r"Profiles\..\escape",
            r"C:\abs\path",
            r"\\server\share",
            "/leading/slash",
            "Profiles/trailing.",
            "Profiles/trailing ",
        ):
            self.assertEqual(run_probe(self.exe, "ff_safe_rel", bad_rel), "0", bad_rel)

        for safe_abs in (r"C:\Users\Alice\FirefoxProfile", r"D:\Data\FF"):
            self.assertEqual(
                run_probe(self.exe, "ff_safe_abs", safe_abs), "1", safe_abs
            )
        for bad_abs in (
            "",
            r"\\server\share\ff",
            r"\\?\C:\ff",
            r"C:\Users\..\escape",
            "relative/path",
        ):
            self.assertEqual(run_probe(self.exe, "ff_safe_abs", bad_abs), "0", bad_abs)

    def test_extension_inventory_chromium_and_firefox_read_only(self) -> None:
        assert self.exe is not None
        # Strict 32-char [a-p] Chrome Web Store ID validation
        valid_id = "nngceckbapebfimnlniiiahkandclblb"
        self.assertEqual(
            run_probe(self.exe, "ext_cws_url", valid_id),
            f"1|https://chromewebstore.google.com/detail/{valid_id}",
        )
        for bad_id in (
            "",
            "short",
            "NNGCECKBAPEBfIMNLNIIIAHKANDCLBLB",  # uppercase
            "zngceckbapebfimnlniiiahkandclblb",  # 'z' outside [a-p]
            "1ngceckbapebfimnlniiiahkandclblb",  # digit
            "nngceckbapebfimnlniiiahkandclblb?x=1",
            "nngceckbapebfimnlniiiahkandclblb/../foo",
        ):
            self.assertEqual(run_probe(self.exe, "ext_cws_url", bad_id), "0|", bad_id)

        with make_temp_dir("w14c-ext-") as td:
            root = Path(td)
            prefs = {
                "extensions": {
                    "settings": {
                        # uBlock Origin -> built_in
                        "cjpalhdlnbpafiamejdnhcphjbkeiagm": {
                            "state": 1,
                            "location": 1,
                            "manifest": {"name": "uBlock Origin"},
                        },
                        # Dark Reader -> built_in
                        "eimadpbcbfnmbkopoojfekhnkhdbieeh": {
                            "state": 1,
                            "location": 1,
                            "manifest": {"name": "Dark Reader"},
                        },
                        # Bitwarden -> validated Web Store link
                        "nngceckbapebfimnlniiiahkandclblb": {
                            "state": 1,
                            "location": 1,
                            "manifest": {"name": "Bitwarden Password Manager"},
                        },
                        # Component extension (location 5) -> skipped
                        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {
                            "state": 1,
                            "location": 5,
                            "manifest": {"name": "Internal Component"},
                        },
                        # Bundled webstore -> skipped
                        "ahfgeienlihckogmohjhadlkjgocpleb": {
                            "state": 1,
                            "location": 1,
                            "manifest": {"name": "Web Store"},
                        },
                        # Disabled extension -> skipped
                        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": {
                            "state": 0,
                            "location": 1,
                            "manifest": {"name": "Disabled Extension"},
                        },
                        # Malformed ID -> skipped
                        "not-a-valid-id?evil=1": {
                            "state": 1,
                            "location": 1,
                            "manifest": {"name": "Injected"},
                        },
                    }
                }
            }
            prefs_path = root / "Preferences"
            prefs_path.write_text(json.dumps(prefs), encoding="utf-8")
            cr_out = json.loads(
                run_probe(
                    self.exe,
                    "ext_parse_chromium",
                    str(prefs_path),
                    "Google Chrome",
                    "Default",
                )
            )
            self.assertTrue(cr_out["readOnly"])
            self.assertFalse(cr_out["autoInstall"])
            by_id = {item["id"]: item for item in cr_out["items"]}
            self.assertEqual(
                set(by_id.keys()),
                {
                    "cjpalhdlnbpafiamejdnhcphjbkeiagm",
                    "eimadpbcbfnmbkopoojfekhnkhdbieeh",
                    "nngceckbapebfimnlniiiahkandclblb",
                },
            )
            self.assertEqual(
                by_id["cjpalhdlnbpafiamejdnhcphjbkeiagm"]["disposition"], "built_in"
            )
            self.assertTrue(by_id["cjpalhdlnbpafiamejdnhcphjbkeiagm"]["builtInNote"])
            self.assertEqual(by_id["cjpalhdlnbpafiamejdnhcphjbkeiagm"]["storeUrl"], "")
            self.assertEqual(
                by_id["eimadpbcbfnmbkopoojfekhnkhdbieeh"]["disposition"], "built_in"
            )
            self.assertEqual(
                by_id["nngceckbapebfimnlniiiahkandclblb"]["disposition"], "store_link"
            )
            self.assertEqual(
                by_id["nngceckbapebfimnlniiiahkandclblb"]["storeUrl"],
                "https://chromewebstore.google.com/detail/nngceckbapebfimnlniiiahkandclblb",
            )

            # Firefox extensions.json
            ff_json = {
                "addons": [
                    {
                        "id": "uBlock0@raymondhill.net",
                        "type": "extension",
                        "active": True,
                        "location": "app-profile",
                        "defaultLocale": {"name": "uBlock Origin"},
                    },
                    {
                        "id": "jid1-MnnxcxisBPnSXQ@jetpack",
                        "type": "extension",
                        "active": True,
                        "location": "app-profile",
                        "defaultLocale": {"name": "Privacy Badger"},
                    },
                    {
                        "id": "CookieAutoDelete@kennydo.com",
                        "type": "extension",
                        "active": True,
                        "location": "app-profile",
                        "defaultLocale": {"name": "Cookie AutoDelete"},
                    },
                    {
                        "id": "{446900e4-71c2-419f-a6a7-df9c091e268b}",
                        "type": "extension",
                        "active": True,
                        "location": "app-profile",
                        "defaultLocale": {"name": "Bitwarden"},
                    },
                    {
                        "id": "custom-firefox-only@example.invalid",
                        "type": "extension",
                        "active": True,
                        "location": "app-profile",
                        "defaultLocale": {"name": "Tree Style Tab"},
                    },
                    {
                        "id": "formautofill@mozilla.org",
                        "type": "extension",
                        "active": True,
                        "location": "app-system-defaults",
                        "defaultLocale": {"name": "Form Autofill"},
                    },
                ]
            }
            ff_path = root / "extensions.json"
            ff_path.write_text(json.dumps(ff_json), encoding="utf-8")
            ff_out = json.loads(
                run_probe(
                    self.exe, "ext_parse_firefox", str(ff_path), "default-release"
                )
            )
            ff_by_id = {item["id"]: item for item in ff_out}
            self.assertNotIn("formautofill@mozilla.org", ff_by_id)
            self.assertEqual(
                ff_by_id["uBlock0@raymondhill.net"]["disposition"], "built_in"
            )
            self.assertEqual(
                ff_by_id["jid1-MnnxcxisBPnSXQ@jetpack"]["disposition"], "built_in"
            )
            self.assertEqual(
                ff_by_id["CookieAutoDelete@kennydo.com"]["disposition"], "built_in"
            )
            self.assertEqual(
                ff_by_id["{446900e4-71c2-419f-a6a7-df9c091e268b}"]["disposition"],
                "store_link",
            )
            self.assertEqual(
                ff_by_id["{446900e4-71c2-419f-a6a7-df9c091e268b}"]["storeUrl"],
                "https://chromewebstore.google.com/detail/nngceckbapebfimnlniiiahkandclblb",
            )
            self.assertEqual(
                ff_by_id["custom-firefox-only@example.invalid"]["disposition"],
                "manual_search",
            )
            self.assertEqual(
                ff_by_id["custom-firefox-only@example.invalid"]["storeUrl"], ""
            )

    def test_self_host_sync_url_and_token_validation(self) -> None:
        assert self.exe is not None
        ok_cases = [
            ("https://sync.example.invalid", False, "https://sync.example.invalid"),
            ("https://sync.example.invalid/v1/", False, "https://sync.example.invalid"),
            (
                "https://sync.example.invalid:8443/prefix/v1",
                False,
                "https://sync.example.invalid:8443/prefix",
            ),
            ("http://127.0.0.1:8295", True, "http://127.0.0.1:8295"),
            ("http://127.0.0.1:8295/v1/", True, "http://127.0.0.1:8295"),
            ("http://[::1]:8295", True, "http://[::1]:8295"),
        ]
        for raw, want_loopback, want_base in ok_cases:
            res = json.loads(run_probe(self.exe, "sync_validate_url", raw))
            self.assertTrue(res["valid"], f"{raw}: {res}")
            self.assertEqual(res["loopback"], want_loopback, raw)
            self.assertEqual(res["base"], want_base, raw)
            self.assertEqual(res["healthz"], f"{want_base}/healthz", raw)
            self.assertEqual(res["command"], f"{want_base}/v1/command/", raw)

        bad_urls = [
            "",
            "http://sync.example.invalid",
            "http://localhost:8295",
            "https://google.com",
            "https://sync.google.com",
            "https://clients4.google.com/chrome-sync",
            "https://sync.googleapis.com",
            "https://user:pass@sync.example.invalid",
            "https://sync.example.invalid/?token=abcdefghijklmnop",
            "https://sync.example.invalid/#frag",
            "https://sync.example.invalid/a/../b",
            "http://0.0.0.0:8295",
            "http://169.254.169.254/latest",
            "ftp://sync.example.invalid",
            "https://sync.example.invalid\r\nX-Injected: 1",
        ]
        for bad in bad_urls:
            res = json.loads(run_probe(self.exe, "sync_validate_url", bad))
            self.assertFalse(res["valid"], f"should reject {bad!r}: {res}")

        # Bearer token validation (matches sync-server/server/server.go minTokenLength=16)
        self.assertTrue(
            json.loads(run_probe(self.exe, "sync_validate_token", "0123456789abcdef"))[
                "valid"
            ]
        )
        for bad_tok in (
            "",
            "too-short-15chr",
            "has space inside 12345",
            "has\r\nheader-injection-token",
            "a" * 513,
        ):
            self.assertFalse(
                json.loads(run_probe(self.exe, "sync_validate_token", bad_tok))[
                    "valid"
                ],
                repr(bad_tok),
            )

        # Healthz response validation
        self.assertEqual(
            run_probe(self.exe, "sync_parse_healthz", "200", '{"status":"ok"}'), "1"
        )
        self.assertEqual(
            run_probe(self.exe, "sync_parse_healthz", "200", '{ "status" : "ok" }'), "1"
        )
        self.assertEqual(
            run_probe(self.exe, "sync_parse_healthz", "503", '{"status":"ok"}'), "0"
        )
        self.assertEqual(
            run_probe(
                self.exe, "sync_parse_healthz", "200", '{"status":"unavailable"}'
            ),
            "0",
        )


class Wave14LiveGoSyncServerInteropTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        if not shutil.which("go"):
            raise unittest.SkipTest("Go toolchain not installed on PATH")
        cls.exe = build_wave14_probe()

    def test_cpp_protobuf_client_round_trips_against_real_go_sync_server(self) -> None:
        assert self.exe is not None
        port = pick_free_port()
        with make_temp_dir("w14c-gosync-") as td:
            root = Path(td)
            bin_path = root / ("sync-server.exe" if os.name == "nt" else "sync-server")
            data_dir = root / "data"
            data_dir.mkdir(parents=True, exist_ok=True)

            build = subprocess.run(
                ["go", "build", "-o", str(bin_path), "."],
                cwd=str(SYNC_SERVER_DIR),
                capture_output=True,
                text=True,
                timeout=120,
            )
            self.assertEqual(build.returncode, 0, build.stdout + build.stderr)

            proc = subprocess.Popen(
                [
                    str(bin_path),
                    "--addr",
                    f"127.0.0.1:{port}",
                    "--data",
                    str(data_dir),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                base = f"http://127.0.0.1:{port}"
                ready = False
                for _ in range(50):
                    try:
                        with urllib.request.urlopen(
                            f"{base}/healthz", timeout=1
                        ) as resp:
                            body = resp.read().decode("utf-8")
                            if (
                                resp.status == 200
                                and run_probe(
                                    self.exe,
                                    "sync_parse_healthz",
                                    str(resp.status),
                                    body,
                                )
                                == "1"
                            ):
                                ready = True
                                break
                    except OSError:
                        time.sleep(0.1)
                self.assertTrue(ready, "sync-server did not become healthy on /healthz")

                # 1. Verify query-string token and short token are rejected (401)
                for bad_url, headers in (
                    (f"{base}/v1/command/?token=0123456789abcdef0123456789abcdef", {}),
                    (f"{base}/v1/command/", {"Authorization": "Bearer short"}),
                ):
                    req = urllib.request.Request(
                        bad_url, data=b"", headers=headers, method="POST"
                    )
                    with self.assertRaises(urllib.error.HTTPError) as ctx:
                        urllib.request.urlopen(req, timeout=5)
                    self.assertEqual(ctx.exception.code, 401)

                token = "boring-w14c-live-interop-token-32bytes"
                vault_plain = b"BSYNC01\x01\x02\x03opaque-encrypted-vault-payload"
                vault_b64 = base64.b64encode(vault_plain).decode("ascii")

                def post_cmd(hex_body: str) -> dict:
                    req = urllib.request.Request(
                        f"{base}/v1/command/",
                        data=bytes.fromhex(hex_body),
                        headers={
                            "Authorization": f"Bearer {token}",
                            "Content-Type": "application/octet-stream",
                        },
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        self.assertEqual(resp.status, 200)
                        raw_resp = resp.read()
                    return json.loads(
                        run_probe(self.exe, "sync_decode_response", raw_resp.hex())
                    )

                # 2. First GetUpdates initializes chain & returns store_birthday
                gu0_hex = run_probe(self.exe, "sync_encode_get_updates", "")
                gu0_res = post_cmd(gu0_hex)
                self.assertTrue(gu0_res["ok"], gu0_res)
                birthday = gu0_res["birthday"]
                self.assertTrue(birthday, gu0_res)
                self.assertFalse(gu0_res["hasVault"])

                # 3. Commit encrypted BSYNC01 vault using C++ encoder
                commit_hex = run_probe(
                    self.exe,
                    "sync_encode_commit",
                    vault_b64,
                    birthday,
                    "1766400000000",
                )
                commit_res = post_cmd(commit_hex)
                self.assertTrue(commit_res["ok"], commit_res)
                self.assertTrue(commit_res["commitSuccess"], commit_res)
                self.assertGreaterEqual(commit_res["committedVersion"], 1)

                # 4. Pull encrypted BSYNC01 vault back via GetUpdates & verify exact bytes
                gu1_hex = run_probe(self.exe, "sync_encode_get_updates", birthday)
                gu1_res = post_cmd(gu1_hex)
                self.assertTrue(gu1_res["ok"], gu1_res)
                self.assertTrue(gu1_res["hasVault"], gu1_res)
                self.assertEqual(gu1_res["vaultBlob"], vault_b64)
                self.assertEqual(base64.b64decode(gu1_res["vaultBlob"]), vault_plain)

                # 5. Wrong birthday triggers NOT_MY_BIRTHDAY cleanly
                bad_bday_hex = run_probe(
                    self.exe, "sync_encode_get_updates", "wrong-birthday"
                )
                bad_bday_res = post_cmd(bad_bday_hex)
                self.assertFalse(bad_bday_res["ok"])
                self.assertTrue(bad_bday_res["birthdayMismatch"])
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)


class Wave14WelcomeAndSettingsUiTest(unittest.TestCase):
    def test_welcome_script_syntax_and_dom_behavior(self) -> None:
        welcome_src = (WELCOME / "welcome_ui.cc").read_text(encoding="utf-8")
        js = page_checks.raw_string(welcome_src, "kScript")
        self.assertIsNotNone(js)
        assert js is not None
        if not page_checks.have_node():
            self.skipTest("node is not installed")
        self.assertIsNone(page_checks.js_syntax_error(js))

        # Execute kScript in a minimal DOM harness to verify XSS-safe rendering
        # (textContent only), Firefox+Chromium label handling, CSV guide links,
        # and strict Chrome Web Store URL filtering.
        harness = (
            r"""
const sent = [];
function makeClassList(initial) {
  const set = new Set(initial || []);
  return {
    add(c) { set.add(c); },
    remove(c) { set.delete(c); },
    contains(c) { return set.has(c); },
    toggle(c, force) {
      if (force === undefined) {
        if (set.has(c)) { set.delete(c); return false; }
        set.add(c); return true;
      }
      if (force) set.add(c); else set.delete(c);
      return !!force;
    },
  };
}
function makeEl(tag, id) {
  return {
    tagName: (tag || 'div').toUpperCase(),
    id: id || '',
    className: '',
    classList: makeClassList(),
    hidden: false,
    disabled: false,
    checked: false,
    textContent: '',
    href: '',
    target: '',
    rel: '',
    children: [],
    listeners: {},
    focus() {},
    append(...nodes) { this.children.push(...nodes); },
    appendChild(n) { this.children.push(n); return n; },
    addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); },
    click() { (this.listeners.click || []).forEach(fn => fn()); },
  };
}
const byId = {};
[
  'no-bypass-on', 'no-bypass-off', 'no-bypass-done',
  'earlier-on', 'earlier-off', 'earlier-done',
  'start', 'import-chromium', 'import-other',
  'open-password-manager', 'scan-extensions', 'ext-status', 'ext-list',
].forEach(id => { byId[id] = makeEl('div', id); });

global.chrome = { send(msg, args) { sent.push([msg, args || []]); } };
global.location = { href: '' };
global.document = {
  getElementById: id => byId[id] || null,
  createElement: tag => makeEl(tag),
  querySelector: () => null,
  querySelectorAll: () => [],
  body: makeEl('body'),
  activeElement: null,
};
global.window = {};
"""
            + js
            + r"""
window.loadWelcome({
  chromium: true,
  firefox: true,
  'no-bypass': false,
  earlier: false,
});
if (!byId['import-chromium'].textContent.includes('Firefox')) {
  throw new Error('Expected Firefox in import button label: ' + byId['import-chromium'].textContent);
}
if (byId['import-chromium'].classList.contains('hidden')) {
  throw new Error('Import button should be visible when profiles are available');
}
byId['open-password-manager'].click();
if (global.location.href !== 'chrome://password-manager/settings') {
  throw new Error('CSV password guide did not navigate to chrome://password-manager/settings');
}
byId['scan-extensions'].click();
if (!sent.some(s => s[0] === 'getExtensionInventory')) {
  throw new Error('Scan extensions button did not send getExtensionInventory');
}
window.loadExtensionInventory({
  readOnly: true,
  autoInstallAllowed: false,
  extensions: [
    {
      name: '<img src=x onerror=alert(1)>',
      browserName: 'Google Chrome',
      profileLabel: 'Default',
      disposition: 'built_in',
      builtInNote: 'Already built in.',
      storeUrl: '',
    },
    {
      name: 'Bitwarden',
      browserName: 'Mozilla Firefox',
      profileLabel: 'Work',
      disposition: 'store_link',
      builtInNote: '',
      storeUrl: 'https://chromewebstore.google.com/detail/nngceckbapebfimnlniiiahkandclblb',
    },
    {
      name: 'Evil',
      browserName: 'Google Chrome',
      profileLabel: 'Default',
      disposition: 'store_link',
      builtInNote: '',
      storeUrl: 'javascript:alert(1)',
    },
  ],
});
if (byId['ext-list'].children.length !== 3) {
  throw new Error('Expected 3 extension rows, got ' + byId['ext-list'].children.length);
}
// Verify malicious name stayed plain text (no innerHTML parsing)
const firstName = byId['ext-list'].children[0].children[0].children[0].textContent;
if (firstName !== '<img src=x onerror=alert(1)>') {
  throw new Error('Unexpected firstName: ' + firstName);
}
// Verify valid Web Store row has an <a> link and invalid javascript: row does NOT
const validRow = byId['ext-list'].children[1];
const evilRow = byId['ext-list'].children[2];
if (validRow.children[1].tagName !== 'A') {
  throw new Error('Valid Web Store row missing <a> link, got ' + validRow.children[1].tagName);
}
if (evilRow.children[1].tagName === 'A') {
  throw new Error('javascript: storeUrl must NOT produce a clickable link');
}
console.log('WELCOME_DOM_OK');
"""
        )
        done = subprocess.run(
            ["node", "-e", harness],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("WELCOME_DOM_OK", done.stdout)

    def test_settings_boring_pages_patch_switching_and_sync_ui_contracts(self) -> None:
        patch_text = (PATCHES_159 / "settings-boring-pages.patch").read_text(
            encoding="utf-8"
        )
        for required in (
            '"boring_page/boring_switching_sync_card.ts"',
            "import '../boring_page/boring_switching_sync_card.js';",
            "<boring-switching-sync-card",
            "chrome://password-manager/settings",
            "chrome://settings/importData",
            "boringGetExtensionInventory",
            "boringSelfHostSyncGetStatus",
            "boringSelfHostSyncSaveConfig",
            "boringSelfHostSyncClearToken",
            "boringSelfHostSyncTestConnection",
            "boringSelfHostSyncPushVault",
            "boringSelfHostSyncPullVault",
            "Windows DPAPI",
            "BSYNC01",
            "this.tokenInput_ = '';",
            "this.passphraseInput_ = '';",
            "VALID_WEB_STORE_URL_RE",
        ):
            self.assertIn(required, patch_text, required)

        # Must preserve strict settings/UI guardrails
        for forbidden in (
            "{{prefs",
            "prefs.boring",
            "\u2014",
            "&mdash;",
            "innerHTML",
        ):
            self.assertNotIn(forbidden, patch_text, repr(forbidden))
        self.assertNotRegex(patch_text, r"(?i)\bsenior\b")

        # Must NOT touch boring_protection_page.{html,ts} (cui-glass-webui owns edits)
        # Wait: settings-boring-pages.patch creates boring_protection_page.{html,ts},
        # and our new card lives in boring_switching_sync_card.{html,ts}.
        self.assertIn(
            "+++ b/chrome/browser/resources/settings/boring_page/boring_switching_sync_card.html",
            patch_text,
        )
        self.assertIn(
            "+++ b/chrome/browser/resources/settings/boring_page/boring_switching_sync_card.ts",
            patch_text,
        )


class Wave14GuardrailsAndDocsTest(unittest.TestCase):
    def test_google_sync_rows_remain_hidden(self) -> None:
        drop_google = (PATCHES_159 / "settings-drop-google.patch").read_text(
            encoding="utf-8"
        )
        for sel in ("#sync-setup", "#google-services", "#manage-google-account"):
            self.assertIn(sel, drop_google)
        self.assertIn("display: none;", drop_google)

    def test_import_chrome_edge_159_patch_firefox_contracts(self) -> None:
        patch_path = PATCHES_159 / "import-chrome-edge.patch"
        raw = patch_path.read_bytes()
        self.assertNotIn(b"\r", raw, "import-chrome-edge.patch must be LF-only")
        text = raw.decode("utf-8")
        for required in (
            "+++ b/chrome/common/importer/firefox_importer_utils_win.cc",
            "for (const HKEY root_key : kFirefoxRegistryPaths)",
            "+++ b/chrome/common/importer/firefox_importer_utils.cc",
            "ProfileSectionKey",
            "+++ b/chrome/browser/importer/importer_list.cc",
            "boring::DetectWindowsFirefoxProfiles()",
            'detail.path.AppendASCII("places.sqlite")',
            "boring::DetectChromiumProfiles(&profiles);",
            "DetectFirefoxProfiles(locale, &profiles);",
            "DetectBuiltinWindowsProfiles(&profiles);",
        ):
            self.assertIn(required, text, required)
        # Ensure Windows worker unconditionally lists Firefox ahead of legacy IE/Edge
        win_worker_match = re.search(
            r"#if BUILDFLAG\(IS_WIN\)\n(?:-.*\n)+\+[^\n]*\n\+[^\n]*\n\+  boring::DetectChromiumProfiles\(&profiles\);\n\+  DetectFirefoxProfiles\(locale, &profiles\);\n\+  DetectBuiltinWindowsProfiles\(&profiles\);",
            text,
        )
        self.assertIsNotNone(
            win_worker_match, "Expected unconditional Firefox after Chromium"
        )

    def test_self_host_sync_client_dpapi_otr_cleanse_and_network_hardening(
        self,
    ) -> None:
        client_cc = (SYNC / "self_host_sync_client.cc").read_text(encoding="utf-8")
        client_h = (SYNC / "self_host_sync_client.h").read_text(encoding="utf-8")
        combined = client_h + "\n" + client_cc
        for required in (
            "CryptProtectData",
            "CryptUnprotectData",
            "CRYPTPROTECT_UI_FORBIDDEN",
            "OPENSSL_cleanse",
            "SecureZeroMemory",
            "boring-sync-token.bin",
            "IsOffTheRecord()",
            "CredentialsMode::kOmit",
            "LOAD_DISABLE_CACHE",
            "ReferrerPolicy::NO_REFERRER",
            "RedirectMode::kError",
            "explicit_user_click",
            "Authorization",
        ):
            self.assertIn(required, combined, required)
        self.assertIn("ScopedSyncSecret", client_h)
        # Zero plaintext token preference writes or hardcoded external URLs
        self.assertNotIn("https://", client_cc)
        self.assertNotIn("http://", client_cc)

    def test_site_rules_handler_wiring_and_invariants(self) -> None:
        handler_cc = (PROTECTION / "site_rules_handler.cc").read_text(encoding="utf-8")
        for msg in (
            "boringGetExtensionInventory",
            "boringSelfHostSyncGetStatus",
            "boringSelfHostSyncSaveConfig",
            "boringSelfHostSyncClearToken",
            "boringSelfHostSyncTestConnection",
            "boringSelfHostSyncPushVault",
            "boringSelfHostSyncPullVault",
        ):
            self.assertIn(msg, handler_cc, msg)
        self.assertIn("self_host_sync_client_->Cancel()", handler_cc)
        self.assertIn("CleanseSecretBuffer", handler_cc)

    def test_self_host_sync_doc_updated_and_honest(self) -> None:
        doc = SELF_HOST_DOC.read_text(encoding="utf-8")
        for required in (
            "chrome://settings/people",
            "boring-sync-token.bin",
            "CryptProtectData",
            "OPENSSL_cleanse",
            "BSYNC01",
            "Test connection",
            "Push encrypted vault",
            "Pull encrypted vault",
            "BuildSyncService()",
            "http://127.0.0.1",
            "http://[::1]",
        ):
            self.assertIn(required, doc, required)

    def test_hygiene_lf_patches_no_em_dash_no_senior(self) -> None:
        for patch_name in ("import-chrome-edge.patch", "settings-boring-pages.patch"):
            raw = (PATCHES_159 / patch_name).read_bytes()
            self.assertNotIn(b"\r", raw, f"{patch_name} contains CR")
            text = raw.decode("utf-8")
            self.assertNotIn("\u2014", text, patch_name)
            self.assertNotIn("&mdash;", text, patch_name)
            self.assertNotRegex(text, r"(?i)\bsenior\b", patch_name)

        for path in (
            IMPORTER / "firefox_profile_discovery.h",
            IMPORTER / "firefox_profile_discovery.cc",
            IMPORTER / "extension_inventory.h",
            IMPORTER / "extension_inventory.cc",
            SYNC / "self_host_sync_config.h",
            SYNC / "self_host_sync_config.cc",
            SYNC / "self_host_sync_client.h",
            SYNC / "self_host_sync_client.cc",
            PROTECTION / "site_rules_handler.h",
            PROTECTION / "site_rules_handler.cc",
            WELCOME / "welcome_ui.cc",
        ):
            self.assertGreater(path.stat().st_size, 0, str(path))
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, str(path))
            self.assertNotIn("&mdash;", text, str(path))
            self.assertNotRegex(text, r"(?i)\bsenior\b", str(path))


if __name__ == "__main__":
    unittest.main()
