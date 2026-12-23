#!/usr/bin/env python3
"""Offline unit, compiled C++20 runtime probe, fuzzer smoke, patch hygiene,
and Chromium 159 clang-cl /Zs /WX verification for Wave 17B:
Per-Container HTTP/HTTPS/SOCKS5 Proxy Routing & Live ProxyConfigClient Isolation.

100% offline: never launches browser windows, never makes external network
calls, and accesses E:\\ung-159-112 strictly read-only when present.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave17_container_proxy.py
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
REPO = CORE.parent
CONTAINERS_DIR = CORE / "components" / "boring" / "containers"
PROTECTION_DIR = CORE / "components" / "boring" / "protection"
VIEWS_BORING = CORE / "chromium_src" / "chrome" / "browser" / "ui" / "views" / "boring"
PATCHES_DIR = CORE / "patches"
PATCHES_159 = PATCHES_DIR / "159"
FUZZ_DIR = TOOLS / "fuzz"

PROXY_H = CONTAINERS_DIR / "container_proxy.h"
PROXY_CC = CONTAINERS_DIR / "container_proxy.cc"
MODEL_H = CONTAINERS_DIR / "container_model.h"
MODEL_CC = CONTAINERS_DIR / "container_model.cc"
STORE_H = CONTAINERS_DIR / "container_store.h"
STORE_CC = CONTAINERS_DIR / "container_store.cc"
ROUTER_CC = CONTAINERS_DIR / "container_partition_router.cc"
SERVICE_H = CONTAINERS_DIR / "container_service.h"
SERVICE_CC = CONTAINERS_DIR / "container_service.cc"
CONTAINERS_GN = CONTAINERS_DIR / "BUILD.gn"
BADGE_H = VIEWS_BORING / "boring_container_badge.h"
BADGE_CC = VIEWS_BORING / "boring_container_badge.cc"
MENU_H = VIEWS_BORING / "boring_container_menu.h"
MENU_CC = VIEWS_BORING / "boring_container_menu.cc"
CLIENT_PATCH = PATCHES_159 / "chrome-browser-client.patch"
CONNECTIONS_JSON = PROTECTION_DIR / "connections.json"
CONNECTIONS_DATA_H = PROTECTION_DIR / "connections_data.h"
FUZZ_CC = FUZZ_DIR / "fuzz_container_proxy.cc"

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
CHROMIUM_159_GN = CHROMIUM_159_OUT / "gn.exe"

if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import check_connections  # noqa: E402
import patch_budget  # noqa: E402

EM_DASH_RE = re.compile(
    "(?:"
    + "\u2014"
    + "|"
    + "&"
    + "mdash;"
    + "|"
    + "&#"
    + "8212;"
    + "|"
    + "&#x"
    + "2014;)",
    re.IGNORECASE,
)
FORBIDDEN_WORD_RE = re.compile(r"\b" + "sen" + "ior\b", re.IGNORECASE)
HUNK_HEAD_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

OWNED_FILES = (
    PROXY_H,
    PROXY_CC,
    MODEL_H,
    MODEL_CC,
    STORE_H,
    STORE_CC,
    SERVICE_H,
    SERVICE_CC,
    CONTAINERS_GN,
    BADGE_H,
    BADGE_CC,
    MENU_H,
    MENU_CC,
    CLIENT_PATCH,
    CONNECTIONS_JSON,
    CONNECTIONS_DATA_H,
    FUZZ_CC,
)


def make_temp_dir(prefix: str = "w17b-proxy-") -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix=prefix, dir=base)


def find_chromium_159_gen_dir() -> Path | None:
    primary = CHROMIUM_159_OUT / "gen"
    if (primary / "base" / "debug" / "debugging_buildflags.h").is_file():
        return None
    if (
        CHROMIUM_159_FALLBACK_GEN / "base" / "debug" / "debugging_buildflags.h"
    ).is_file():
        return CHROMIUM_159_FALLBACK_GEN
    return None


def expected_partition_hex(container_id: str) -> str:
    if not container_id:
        return ""
    return hashlib.sha256(container_id.encode("utf-8")).digest()[:6].hex().upper()


def verify_hunk_counts(patch_text: str, label: str) -> int:
    hunks: list[tuple[str, list[str]]] = []
    in_hunk = False
    for line in patch_text.splitlines():
        if line.startswith(("diff --git ", "--- ", "+++ ")):
            in_hunk = False
            continue
        if line.startswith("@@ "):
            hunks.append((line, []))
            in_hunk = True
            continue
        if in_hunk and not line.startswith("\\"):
            hunks[-1][1].append(line)
    if not hunks:
        raise AssertionError(f"{label}: zero hunks")
    for header, lines in hunks:
        m = HUNK_HEAD_RE.match(header)
        if not m:
            raise AssertionError(f"{label}: invalid hunk header {header!r}")
        exp_old = 1 if m.group(2) is None else int(m.group(2))
        exp_new = 1 if m.group(4) is None else int(m.group(4))
        got_old = sum(1 for ln in lines if ln[:1] in (" ", "-") or ln == "")
        got_new = sum(1 for ln in lines if ln[:1] in (" ", "+") or ln == "")
        if (got_old, got_new) != (exp_old, exp_new):
            raise AssertionError(
                f"{label}: hunk count mismatch for {header!r}: "
                f"expected ({exp_old}, {exp_new}), got ({got_old}, {got_new})"
            )
    return len(hunks)


class Wave17BHygieneBudgetAndContractsTest(unittest.TestCase):
    def test_hygiene_zero_em_dashes_bom_zero_byte_forbidden_word_and_lf_patch(
        self,
    ) -> None:
        for path in OWNED_FILES:
            with self.subTest(path=path.name):
                self.assertTrue(path.is_file(), f"Missing {path}")
                raw = path.read_bytes()
                self.assertGreater(len(raw), 0, f"0-byte file: {path}")
                self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM: {path}")
                text = raw.decode("utf-8")
                self.assertIsNone(EM_DASH_RE.search(text), f"em dash in {path}")
                self.assertIsNone(
                    FORBIDDEN_WORD_RE.search(text), f"forbidden word in {path}"
                )
                self.assertNotIn("kPassportKnownSites", text, str(path))
                if path.suffix == ".patch":
                    self.assertNotIn(b"\r", raw, f"CR byte in {path}")
                    verify_hunk_counts(text, path.name)

    def test_patch_budget_and_chrome_browser_client_hook(self) -> None:
        report = patch_budget.analyze_patch_tree(PATCHES_DIR)
        self.assertTrue(report["check"]["passed"], report["check"]["violations"])
        self.assertLessEqual(report["summary"]["active_patches"], 87)
        self.assertLessEqual(
            report["summary"]["total_hunks"], patch_budget.DEFAULT_MAX_TOTAL_HUNKS
        )

        patch_text = CLIENT_PATCH.read_text(encoding="utf-8")
        self.assertIn(
            '+#include "components/boring/containers/container_service.h"',
            patch_text,
        )
        self.assertIn("ConfigureNetworkContextParams(", patch_text)
        self.assertIn("if (context && !relative_partition_path.empty()) {", patch_text)
        self.assertIn(
            "boring::containers::ContainerService::GetForBrowserContext(",
            patch_text,
        )
        self.assertIn(
            "container_service->MaybeApplyContainerProxyToNetworkContextParams(",
            patch_text,
        )
        self.assertIn(
            "relative_partition_path, network_context_params,",
            patch_text,
        )

    def test_build_gn_layering_and_gn_format(self) -> None:
        gn = CONTAINERS_GN.read_text(encoding="utf-8")
        core_block = gn.split('source_set("containers_core")', 1)[1].split(
            'source_set("containers")', 1
        )[0]
        for forbidden_dep in (
            "//content/",
            "//chrome/",
            "//net",
            "//mojo/",
            "//services/",
        ):
            self.assertNotIn(forbidden_dep, core_block)
        self.assertIn('"container_proxy.cc"', core_block)
        self.assertIn('"container_proxy.h"', core_block)

        containers_block = gn.split('source_set("containers")', 1)[1]
        self.assertNotIn("//chrome/", containers_block)
        for req_dep in (
            '":containers_core"',
            '"//base"',
            '"//content/public/browser"',
            '"//mojo/public/cpp/bindings"',
            '"//net"',
            '"//services/network/public/mojom"',
            '"//url"',
            '"//third_party/blink/public/common"',
        ):
            self.assertIn(req_dep, containers_block)

        if CHROMIUM_159_GN.is_file():
            with make_temp_dir("w17b-gnfmt-") as tmp:
                lf_copy = Path(tmp) / "BUILD.gn"
                lf_copy.write_bytes(CONTAINERS_GN.read_bytes().replace(b"\r\n", b"\n"))
                done = subprocess.run(
                    [str(CHROMIUM_159_GN), "format", "--dry-run", str(lf_copy)],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(
                    done.returncode,
                    0,
                    f"gn format --dry-run failed:\n{done.stdout}\n{done.stderr}",
                )

    def test_connections_json_declares_opt_in_container_proxy_zero_hosts(self) -> None:
        self.assertEqual(check_connections.check(CORE), [])
        data = json.loads(CONNECTIONS_JSON.read_text(encoding="utf-8"))
        auto_ids = {e["id"] for e in data["connections"]}
        self.assertNotIn("container_proxy", auto_ids)

        user_by_id = {e["id"]: e for e in data["user_connections"]}
        self.assertIn("container_proxy", user_by_id)
        entry = user_by_id["container_proxy"]
        self.assertEqual(entry.get("hosts"), [])
        self.assertNotIn("\u2014", entry["why"])
        self.assertIn("components/boring/containers/container_proxy.cc", entry["code"])
        self.assertIn(
            "components/boring/containers/container_service.cc", entry["code"]
        )

    def test_badge_and_menu_ui_proxy_and_lifetime_contracts(self) -> None:
        badge_text = BADGE_H.read_text(encoding="utf-8") + BADGE_CC.read_text(
            encoding="utf-8"
        )
        menu_h = MENU_H.read_text(encoding="utf-8")
        menu_cc = MENU_CC.read_text(encoding="utf-8")
        menu_text = menu_h + menu_cc

        for needle in (
            "FormatBadgeText(",
            "FormatShortBadgeLabel(",
            "DescribeDnsPrivacyNote(",
            "kMaxNameWithProxyWidth",
            'u" - "',
            'u" - Proxy: "',
        ):
            self.assertIn(needle, badge_text, needle)

        for needle in (
            "class BoringContainerProxyPopup : public views::TextfieldController",
            "kProxySubmenu",
            "kProxyModeInherit",
            "kProxyModeDirect",
            "kProxySetFixedServer",
            "kProxyDnsNote",
            "virtual void OnRequestSetContainerProxy(",
            "views::ViewTracker anchor_tracker_;",
            "base::WeakPtr<views::Widget> anchor_widget_;",
            "base::WeakPtr<views::Widget> owner_widget_;",
            "ParseContainerProxySpec(raw_spec, raw_bypass)",
            "DescribeDnsPrivacyNote(",
            "spec_field_->SetController(nullptr);",
            "bypass_field_->SetController(nullptr);",
            "if (!owner_widget_ || owner_widget_->IsClosed()) {",
            "if (!anchor || !anchor_widget_ || anchor_widget_->IsClosed()) {",
        ):
            self.assertIn(needle, menu_text, needle)

        # Destruction order invariants: models before runner, delegate before widget.
        self.assertLess(
            menu_h.index("std::unique_ptr<ui::SimpleMenuModel> proxy_submenu_model_;"),
            menu_h.index("std::unique_ptr<views::MenuRunner> runner_;"),
        )
        self.assertLess(
            menu_h.index("std::unique_ptr<views::BubbleDialogDelegate> delegate_;"),
            menu_h.index("std::unique_ptr<views::Widget> widget_;"),
        )


class Wave17BProxyCoreAndStoreProbeTest(unittest.TestCase):
    def test_pure_cpp20_proxy_validation_sha256_and_schema_v1_v2_migration(
        self,
    ) -> None:
        expected_hashes = {
            cid: expected_partition_hex(cid)
            for cid in ("work", "banking", "shopping", "vpn-alpha_1", "a", "x" * 48)
        }
        with make_temp_dir("w17b-core-probe-") as tmp:
            root = Path(tmp)
            probe_cc = root / "proxy_core_probe.cc"
            hash_checks = "\n".join(
                f'  assert(ComputeContainerPartitionPathHex("{cid}") == "{hx}");'
                for cid, hx in expected_hashes.items()
            )
            probe_cc.write_text(
                textwrap.dedent(
                    f"""\
                    #include <cassert>
                    #include <filesystem>
                    #include <fstream>
                    #include <iostream>
                    #include <string>
                    #include <vector>

                    #include "components/boring/containers/container_model.h"
                    #include "components/boring/containers/container_proxy.h"
                    #include "components/boring/containers/container_store.h"

                    using namespace boring::containers;

                    int main(int argc, char** argv) {{
                      assert(argc == 2);
                      const std::string tmp_dir = argv[1];

                      // 1. SHA-256[:6] upper-hex12 matches Python hashlib.sha256 & Chromium 159.
                      assert(ComputeContainerPartitionPathHex("").empty());
                    {hash_checks}

                      const std::string work_hex = ComputeContainerPartitionPathHex("work");
                      const auto p_posix = ExtractContainerHashFromRelativePartitionPath(
                          "Storage/ext/boring_container/" + work_hex);
                      assert(p_posix.has_value() && *p_posix == work_hex);

                      const auto p_win = ExtractContainerHashFromRelativePartitionPath(
                          "Storage\\\\ext\\\\boring_container\\\\" + work_hex);
                      assert(p_win.has_value() && *p_win == work_hex);

                      // Lowercase hex segment normalizes to uppercase.
                      const auto p_low = ExtractContainerHashFromRelativePartitionPath(
                          "Storage/ext/boring_container/a1b2c3d4e5f6");
                      assert(p_low.has_value() && *p_low == "A1B2C3D4E5F6");

                      // Reject default, other domains, traversal, absolute paths, bad lengths.
                      for (const char* bad_path : {{
                               "",
                               "Storage/ext/boring_container/def",
                               "Storage/ext/other_domain/A1B2C3D4E5F6",
                               "Storage/ext/boring_container/A1B2C3D4E5F",
                               "Storage/ext/boring_container/A1B2C3D4E5F60",
                               "Storage/ext/boring_container/A1B2C3D4E5FZ",
                               "Storage/ext/boring_container/A1B2C3D4E5F6/extra",
                               "../Storage/ext/boring_container/A1B2C3D4E5F6",
                               "/Storage/ext/boring_container/A1B2C3D4E5F6",
                               "C:\\\\Storage\\\\ext\\\\boring_container\\\\A1B2C3D4E5F6",
                               "Storage/ext/boring_container/A1B2C3D4E5F6/",
                           }}) {{
                        assert(!ExtractContainerHashFromRelativePartitionPath(bad_path).has_value());
                      }}

                      // 2. Valid proxy specs (Inherit, Direct, HTTP, HTTPS, SOCKS4, SOCKS5, IPv6, bypass).
                      {{
                        auto r = ParseContainerProxySpec("");
                        assert(r.ok() && r.config.mode == ContainerProxyMode::kInherit);
                        assert(FormatChromiumProxyRules(r.config).empty());
                        assert(FormatShortBadgeLabel(r.config).empty());

                        auto r_inh = ParseContainerProxySpec("INHERIT");
                        assert(r_inh.ok() && r_inh.config.mode == ContainerProxyMode::kInherit);

                        auto r_dir = ParseContainerProxySpec("direct");
                        assert(r_dir.ok() && r_dir.config.mode == ContainerProxyMode::kDirect);
                        assert(FormatChromiumProxyRules(r_dir.config).empty());
                        assert(FormatShortBadgeLabel(r_dir.config) == "Direct");

                        auto r_s5 = ParseContainerProxySpec(
                            "  SOCKS5://127.0.0.1:1080  ",
                            "localhost, 127.0.0.1, .corp.local; *.internal, 10.0.0.0/8, <local>, <-loopback>");
                        assert(r_s5.ok());
                        assert(r_s5.config.mode == ContainerProxyMode::kFixedServer);
                        assert(r_s5.config.scheme == ContainerProxyScheme::kSocks5);
                        assert(r_s5.config.host == "127.0.0.1");
                        assert(r_s5.config.port == 1080);
                        assert(FormatChromiumProxyRules(r_s5.config) == "socks5://127.0.0.1:1080");
                        assert(FormatShortBadgeLabel(r_s5.config) == "SOCKS5 :1080");
                        assert(FormatBypassRules(r_s5.config) ==
                               "localhost;127.0.0.1;.corp.local;*.internal;10.0.0.0/8;<local>;<-loopback>");
                        assert(DescribeDnsPrivacyNote(r_s5.config).find("through this proxy") !=
                               std::string::npos);

                        auto r_http = ParseContainerProxySpec("http://PROXY.LOCAL:8080");
                        assert(r_http.ok());
                        assert(FormatChromiumProxyRules(r_http.config) == "http://proxy.local:8080");
                        assert(FormatShortBadgeLabel(r_http.config) == "HTTP :8080");
                        assert(DescribeDnsPrivacyNote(r_http.config).find("locally") !=
                               std::string::npos);

                        auto r_https = ParseContainerProxySpec("https://gateway.local:8443");
                        assert(r_https.ok());
                        assert(FormatChromiumProxyRules(r_https.config) == "https://gateway.local:8443");
                        assert(FormatShortBadgeLabel(r_https.config) == "HTTPS :8443");

                        auto r_s4 = ParseContainerProxySpec("socks4://localhost:1080");
                        assert(r_s4.ok());
                        assert(FormatChromiumProxyRules(r_s4.config) == "socks4://localhost:1080");
                        assert(FormatShortBadgeLabel(r_s4.config) == "SOCKS4 :1080");

                        // IPv6 bracketed host.
                        auto r_v6 = ParseContainerProxySpec("socks5://[::1]:1080", "::1/128, [2001:DB8::1]");
                        assert(r_v6.ok());
                        assert(r_v6.config.host == "[::1]");
                        assert(FormatChromiumProxyRules(r_v6.config) == "socks5://[::1]:1080");
                        assert(FormatBypassRules(r_v6.config) == "::1/128;[2001:db8::1]");

                        // Bare IPv6 in struct canonicalizes cleanly to bracketed IPv6.
                        ContainerProxyConfig bare_v6;
                        bare_v6.mode = ContainerProxyMode::kFixedServer;
                        bare_v6.scheme = ContainerProxyScheme::kSocks5;
                        bare_v6.host = "2001:DB8::1";
                        bare_v6.port = 9050;
                        auto norm_v6 = NormalizeAndValidateContainerProxyConfig(bare_v6);
                        assert(norm_v6.ok());
                        assert(norm_v6.config.host == "[2001:db8::1]");
                        assert(FormatChromiumProxyRules(norm_v6.config) ==
                               "socks5://[2001:db8::1]:9050");
                      }}

                      // 3. Strict rejection of embedded credentials, PAC URLs, bad ports,
                      //    control chars, semicolons, quotes, bad IPv4/IPv6, oversized specs.
                      assert(ParseContainerProxySpec("socks5://user:pass@127.0.0.1:1080").error ==
                             ProxyValidationError::kCredentialsForbidden);
                      assert(ParseContainerProxySpec("http://alice@127.0.0.1:8080").error ==
                             ProxyValidationError::kCredentialsForbidden);
                      assert(ParseContainerProxySpec("socks5://127.0.0.1:1080", "user@local").error ==
                             ProxyValidationError::kCredentialsForbidden);

                      for (const char* pac : {{
                               "auto",
                               "wpad",
                               "pac+http://127.0.0.1:8080/proxy.pac",
                               "http://127.0.0.1:8080/proxy.pac",
                               "https://proxy.local:8443/wpad.dat",
                               "file:///C:/proxy.pac",
                               "javascript:alert(1)",
                               "data:text/plain,PROXY",
                           }}) {{
                        auto r = ParseContainerProxySpec(pac);
                        assert(!r.ok());
                        assert(r.error == ProxyValidationError::kPacUrlForbidden);
                      }}

                      for (const char* bad_spec : {{
                               "socks5://127.0.0.1",
                               "socks5://127.0.0.1:0",
                               "socks5://127.0.0.1:65536",
                               "socks5://127.0.0.1:01080",
                               "socks5://127.0.0.1:-1",
                               "socks5://:1080",
                               "socks5://127.0.0.999:1080",
                               "socks5://010.0.0.1:1080",
                               "socks5://[::1:1080",
                               "socks5://::1:1080",
                               "socks5://[127.0.0.1]:1080",
                               "socks5://[1:2:3:4:5:6:7::8]:1080",
                               "socks5://[::1%eth0]:1080",
                               "socks5://127.0.0.1:1080;direct://",
                               "socks5://127.0.0.1:1080,direct://",
                               "socks5://127.0.0.1:1080\\r\\nhttp://evil:80",
                               "socks5://\\"127.0.0.1\\":1080",
                               "socks5://127.0.0.1:1080/path",
                               "socks5://127.0.0.1:1080?x=1",
                               "ftp://127.0.0.1:21",
                               "socks://127.0.0.1:1080",
                               "socks5://bad host:1080",
                           }}) {{
                        assert(!ParseContainerProxySpec(bad_spec).ok());
                      }}

                      // Oversized spec and bad bypass rules rejected.
                      assert(!ParseContainerProxySpec("socks5://" + std::string(600, 'a') + ":1080").ok());
                      assert(!ParseContainerProxySpec("socks5://127.0.0.1:1080", "10.0.0.0/33").ok());
                      assert(!ParseContainerProxySpec("socks5://127.0.0.1:1080", "::1/129").ok());
                      assert(!ParseContainerProxySpec("socks5://127.0.0.1:1080", "*").ok());
                      assert(!ParseContainerProxySpec("socks5://127.0.0.1:1080", "foo\\nbar").ok());
                      assert(!ParseContainerProxySpec("socks5://127.0.0.1:1080", "\\"quoted\\"").ok());

                      // 4. Schema v1 -> v2 backward compatibility & round-trip.
                      const std::string v1_json =
                          "{{\\"schema_version\\":1,\\"containers\\":["
                          "{{\\"id\\":\\"default\\",\\"name\\":\\"Personal\\",\\"icon_id\\":\\"home\\","
                          "\\"accent_id\\":\\"indigo\\",\\"is_default\\":true,\\"created_at_ms\\":10,\\"updated_at_ms\\":10}},"
                          "{{\\"id\\":\\"work\\",\\"name\\":\\"Work\\",\\"icon_id\\":\\"briefcase\\","
                          "\\"accent_id\\":\\"teal\\",\\"is_default\\":false,\\"created_at_ms\\":10,\\"updated_at_ms\\":10}}"
                          "],\\"site_rules\\":[{{\\"host\\":\\"corp.example\\",\\"container_id\\":\\"work\\","
                          "\\"include_subdomains\\":true,\\"created_at_ms\\":11}}]}}\\n";
                      const StoreParseResult parsed_v1 = ParseContainerState(v1_json);
                      assert(parsed_v1.status == StoreParseStatus::kOk);
                      assert(parsed_v1.parsed_schema_version == 1);
                      assert(parsed_v1.repaired_entries == 0);
                      assert(parsed_v1.dropped_entries == 0);
                      assert(parsed_v1.can_safely_overwrite());
                      assert(parsed_v1.model.FindContainer("work")->proxy.mode ==
                             ContainerProxyMode::kInherit);

                      ContainerModel model = parsed_v1.model;
                      auto s5 = ParseContainerProxySpec("socks5://[::1]:1080", "localhost, .local");
                      assert(s5.ok());
                      // Default container refuses non-inherit proxy.
                      assert(model.SetContainerProxy("default", s5.config, 20) ==
                             ContainerStatus::kInvalidProxy);
                      assert(model.SetContainerProxy("default", MakeInheritProxyConfig(), 20) ==
                             ContainerStatus::kOk);
                      assert(model.SetContainerProxy("work", s5.config, 21) == ContainerStatus::kOk);
                      assert(model.CheckInvariants());

                      const std::string v2_json = SerializeContainerState(model);
                      assert(v2_json.find("\\"schema_version\\":2") != std::string::npos);
                      assert(v2_json.find("\\"password\\"") == std::string::npos);
                      assert(v2_json.find("\\"username\\"") == std::string::npos);
                      const StoreParseResult parsed_v2 = ParseContainerState(v2_json);
                      assert(parsed_v2.ok());
                      assert(parsed_v2.parsed_schema_version == 2);
                      assert(parsed_v2.model == model);
                      assert(SerializeContainerState(parsed_v2.model) == v2_json);

                      // 5. Corrupt/unsafe proxy in JSON recovers safely to kInherit & quarantines.
                      const std::string unsafe_json =
                          "{{\\"schema_version\\":2,\\"containers\\":["
                          "{{\\"id\\":\\"default\\",\\"name\\":\\"Personal\\",\\"icon_id\\":\\"home\\","
                          "\\"accent_id\\":\\"indigo\\",\\"is_default\\":true,"
                          "\\"proxy\\":{{\\"mode\\":\\"direct\\"}}}},"
                          "{{\\"id\\":\\"work\\",\\"name\\":\\"Work\\",\\"icon_id\\":\\"briefcase\\","
                          "\\"accent_id\\":\\"teal\\",\\"is_default\\":false,"
                          "\\"proxy\\":{{\\"mode\\":\\"fixed_server\\",\\"scheme\\":\\"socks5\\","
                          "\\"host\\":\\"127.0.0.1\\",\\"port\\":1080,\\"password\\":\\"leak\\"}}}}"
                          "],\\"site_rules\\":[]}}";
                      const std::string store_file = ProfileStorePathUtf8(tmp_dir);
                      {{
                        std::ofstream out(store_file, std::ios::binary);
                        out << unsafe_json;
                      }}
                      const StoreLoadResult loaded = LoadContainerStoreFile(store_file);
                      assert(loaded.status == StoreIoStatus::kRecoveredPartial);
                      assert(loaded.repaired_entries >= 2);
                      assert(!loaded.backup_path.empty());
                      assert(std::filesystem::exists(loaded.backup_path));
                      assert(loaded.model.CheckInvariants());
                      assert(loaded.model.FindContainer("default")->proxy.mode ==
                             ContainerProxyMode::kInherit);
                      assert(loaded.model.FindContainer("work")->proxy.mode ==
                             ContainerProxyMode::kInherit);

                      std::cout << "PROXY_CORE_AND_STORE_PROBE_OK\\n";
                      return 0;
                    }}
                    """
                ),
                encoding="utf-8",
            )
            exe = _probe_cache.build_probe(
                "w17b_proxy_core_probe",
                [probe_cc, PROXY_CC, MODEL_CC, STORE_CC],
                include_dirs=[CORE],
            )
            profile_dir = root / "profile"
            profile_dir.mkdir(parents=True, exist_ok=True)
            done = subprocess.run(
                [exe, str(profile_dir)],
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(
                done.returncode,
                0,
                f"proxy core probe failed:\nSTDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
            )
            self.assertIn("PROXY_CORE_AND_STORE_PROBE_OK", done.stdout)


def _write_live_proxy_service_stubs(root: Path) -> None:
    """Interface-exact Chromium 159 stubs for testing real ContainerService live ProxyConfigClient isolation."""
    files: dict[str, str] = {
        "base/check.h": "#pragma once\n#include <cassert>\n#define CHECK(x) assert(x)\n",
        "base/files/file_path.h": textwrap.dedent(
            """\
            #pragma once
            #include <string>
            namespace base {
            class FilePath {
             public:
              FilePath() = default;
              explicit FilePath(std::string utf8) : path_(std::move(utf8)) {}
              bool empty() const { return path_.empty(); }
              std::string AsUTF8Unsafe() const { return path_; }
             private:
              std::string path_;
            };
            }  // namespace base
            """
        ),
        "base/functional/callback_forward.h": textwrap.dedent(
            """\
            #pragma once
            #include <functional>
            namespace base {
            template <typename Sig> class OnceCallback;
            using OnceClosure = OnceCallback<void()>;
            }  // namespace base
            """
        ),
        "base/functional/callback.h": textwrap.dedent(
            """\
            #pragma once
            #include <functional>
            #include <utility>
            #include "base/functional/callback_forward.h"
            namespace base {
            template <typename R, typename... Args>
            class OnceCallback<R(Args...)> {
             public:
              OnceCallback() = default;
              explicit OnceCallback(std::function<R(Args...)> fn) : fn_(std::move(fn)) {}
              explicit operator bool() const { return static_cast<bool>(fn_); }
              R Run(Args... args) && {
                auto fn = std::move(fn_);
                fn_ = nullptr;
                return fn(std::forward<Args>(args)...);
              }
             private:
              std::function<R(Args...)> fn_;
            };
            }  // namespace base
            """
        ),
        "base/functional/callback_helpers.h": textwrap.dedent(
            """\
            #pragma once
            #include "base/functional/callback.h"
            namespace base {
            inline OnceClosure DoNothing() { return OnceClosure([]() {}); }
            }  // namespace base
            """
        ),
        "base/functional/bind.h": textwrap.dedent(
            """\
            #pragma once
            #include <tuple>
            #include <utility>
            #include "base/functional/callback.h"
            namespace base {
            template <typename T>
            T* Unretained(T* ptr) { return ptr; }
            template <typename Fn, typename... Args>
            OnceClosure BindOnce(Fn fn, Args&&... args) {
              auto bound = std::make_tuple(std::forward<Args>(args)...);
              return OnceClosure([fn, bound = std::move(bound)]() mutable {
                std::apply(fn, std::move(bound));
              });
            }
            template <typename Obj, typename... Args>
            OnceClosure BindOnce(void (Obj::*method)(Args...), Obj* obj, Args... args) {
              return OnceClosure([method, obj, args...]() mutable {
                (obj->*method)(std::move(args)...);
              });
            }
            }  // namespace base
            """
        ),
        "base/memory/raw_ptr.h": textwrap.dedent(
            """\
            #pragma once
            #include <cstddef>
            template <typename T>
            class raw_ptr {
             public:
              raw_ptr() = default;
              raw_ptr(std::nullptr_t) : ptr_(nullptr) {}
              raw_ptr(T* p) : ptr_(p) {}
              raw_ptr& operator=(T* p) { ptr_ = p; return *this; }
              raw_ptr& operator=(std::nullptr_t) { ptr_ = nullptr; return *this; }
              T* get() const { return ptr_; }
              T* operator->() const { return ptr_; }
              T& operator*() const { return *ptr_; }
              explicit operator bool() const { return ptr_ != nullptr; }
             private:
              T* ptr_ = nullptr;
            };
            """
        ),
        "base/memory/ptr_util.h": textwrap.dedent(
            """\
            #pragma once
            #include <memory>
            namespace base {
            template <typename T>
            std::unique_ptr<T> WrapUnique(T* ptr) {
              return std::unique_ptr<T>(ptr);
            }
            }  // namespace base
            """
        ),
        "base/memory/scoped_refptr.h": textwrap.dedent(
            """\
            #pragma once
            #include <memory>
            template <typename T>
            class scoped_refptr {
             public:
              scoped_refptr() = default;
              explicit scoped_refptr(std::shared_ptr<T> p) : ptr_(std::move(p)) {}
              explicit operator bool() const { return static_cast<bool>(ptr_); }
              T* operator->() const { return ptr_.get(); }
              T* get() const { return ptr_.get(); }
             private:
              std::shared_ptr<T> ptr_;
            };
            """
        ),
        "base/supports_user_data.h": textwrap.dedent(
            """\
            #pragma once
            #include <map>
            #include <memory>
            namespace base {
            class SupportsUserData {
             public:
              class Data {
               public:
                virtual ~Data() = default;
              };
              virtual ~SupportsUserData() = default;
              Data* GetUserData(const void* key) const {
                auto it = data_.find(key);
                return it == data_.end() ? nullptr : it->second.get();
              }
              void SetUserData(const void* key, std::unique_ptr<Data> d) {
                data_[key] = std::move(d);
              }
             private:
              std::map<const void*, std::unique_ptr<Data>> data_;
            };
            }  // namespace base
            """
        ),
        "base/time/time.h": textwrap.dedent(
            """\
            #pragma once
            #include <cstdint>
            namespace base {
            class Time {
             public:
              Time() = default;
              static Time Now() { return Time(1700000000000LL); }
              static Time Max() { return Time(9999999999999LL); }
              int64_t InMillisecondsSinceUnixEpoch() const { return ms_; }
             private:
              explicit Time(int64_t ms) : ms_(ms) {}
              int64_t ms_ = 0;
            };
            }  // namespace base
            """
        ),
        "base/task/task_traits.h": textwrap.dedent(
            """\
            #pragma once
            namespace base {
            struct MayBlock {};
            enum class TaskPriority { BEST_EFFORT };
            enum class TaskShutdownBehavior { BLOCK_SHUTDOWN };
            struct TaskTraits {
              TaskTraits(MayBlock, TaskPriority, TaskShutdownBehavior) {}
            };
            }  // namespace base
            """
        ),
        "base/task/sequenced_task_runner.h": textwrap.dedent(
            """\
            #pragma once
            #include "base/functional/callback.h"
            #define FROM_HERE 0
            namespace base {
            class SequencedTaskRunner {
             public:
              bool PostTask(int, OnceClosure task) {
                if (task) std::move(task).Run();
                return true;
              }
            };
            }  // namespace base
            """
        ),
        "base/task/thread_pool/thread_pool_instance.h": textwrap.dedent(
            """\
            #pragma once
            namespace base {
            class ThreadPoolInstance {
             public:
              static ThreadPoolInstance* Get() {
                static ThreadPoolInstance inst;
                return &inst;
              }
            };
            }  // namespace base
            """
        ),
        "base/task/thread_pool.h": textwrap.dedent(
            """\
            #pragma once
            #include <memory>
            #include "base/memory/scoped_refptr.h"
            #include "base/task/sequenced_task_runner.h"
            #include "base/task/task_traits.h"
            namespace base {
            class ThreadPool {
             public:
              static scoped_refptr<SequencedTaskRunner> CreateSequencedTaskRunner(
                  const TaskTraits&) {
                return scoped_refptr<SequencedTaskRunner>(
                    std::make_shared<SequencedTaskRunner>());
              }
            };
            }  // namespace base
            """
        ),
        "url/gurl.h": textwrap.dedent(
            """\
            #pragma once
            #include <string>
            #include <string_view>
            class GURL {
             public:
              GURL() = default;
              explicit GURL(std::string spec) : spec_(std::move(spec)) {}
              bool is_valid() const { return !spec_.empty(); }
              bool SchemeIsHTTPOrHTTPS() const {
                return spec_.starts_with("http://") || spec_.starts_with("https://");
              }
              bool has_host() const { return !spec_.empty(); }
              std::string_view HostNoBracketsPiece() const { return spec_; }
             private:
              std::string spec_;
            };
            """
        ),
        "third_party/blink/public/common/storage_key/storage_key.h": textwrap.dedent(
            """\
            #pragma once
            namespace blink { struct StorageKey {}; }
            """
        ),
        "content/public/browser/storage_partition_config.h": textwrap.dedent(
            """\
            #pragma once
            #include <string>
            namespace content {
            class BrowserContext;
            class StoragePartitionConfig {
             public:
              static StoragePartitionConfig CreateDefault(BrowserContext*) { return {}; }
              static StoragePartitionConfig Create(BrowserContext*,
                                                   std::string domain,
                                                   std::string name,
                                                   bool in_memory) {
                StoragePartitionConfig c;
                c.is_default_ = false;
                c.domain_ = std::move(domain);
                c.name_ = std::move(name);
                c.in_memory_ = in_memory;
                return c;
              }
              bool is_default() const { return is_default_; }
              const std::string& partition_domain() const { return domain_; }
              const std::string& partition_name() const { return name_; }
              bool in_memory() const { return in_memory_; }
             private:
              bool is_default_ = true;
              std::string domain_;
              std::string name_;
              bool in_memory_ = false;
            };
            }  // namespace content
            """
        ),
        "content/public/browser/storage_partition.h": textwrap.dedent(
            """\
            #pragma once
            #include <cstdint>
            #include "base/functional/callback.h"
            #include "base/time/time.h"
            #include "third_party/blink/public/common/storage_key/storage_key.h"
            namespace content {
            class StoragePartition {
             public:
              static constexpr uint32_t REMOVE_DATA_MASK_SHADER_CACHE = 1u << 10;
              void ClearData(uint32_t, const blink::StorageKey&, base::Time,
                             base::Time, base::OnceClosure cb) {
                if (cb) std::move(cb).Run();
              }
            };
            }  // namespace content
            """
        ),
        "content/public/browser/browser_context.h": textwrap.dedent(
            """\
            #pragma once
            #include "base/files/file_path.h"
            #include "base/supports_user_data.h"
            #include "content/public/browser/storage_partition.h"
            #include "content/public/browser/storage_partition_config.h"
            namespace content {
            class BrowserContext : public base::SupportsUserData {
             public:
              BrowserContext(std::string path, bool otr)
                  : path_(std::move(path)), otr_(otr) {}
              bool IsOffTheRecord() const { return otr_; }
              base::FilePath GetPath() const { return path_; }
              StoragePartition* GetStoragePartition(const StoragePartitionConfig&, bool) {
                return &partition_;
              }
              base::FilePath path_;
              bool otr_ = false;
              StoragePartition partition_;
            };
            }  // namespace content
            """
        ),
        "net/traffic_annotation/network_traffic_annotation.h": textwrap.dedent(
            """\
            #pragma once
            #include <string>
            namespace net {
            struct NetworkTrafficAnnotationTag {
              std::string unique_id;
            };
            inline NetworkTrafficAnnotationTag DefineNetworkTrafficAnnotation(
                const char* unique_id,
                const char* /*proto*/) {
              return NetworkTrafficAnnotationTag{unique_id};
            }
            }  // namespace net
            """
        ),
        "net/proxy_resolution/proxy_config.h": textwrap.dedent(
            """\
            #pragma once
            #include <string>
            #include <string_view>
            namespace net {
            struct ProxyBypassRules {
              std::string raw;
              void ParseFromString(const std::string& s) { raw = s; }
            };
            struct ProxyConfig {
              struct ProxyRules {
                std::string rules_str;
                ProxyBypassRules bypass_rules;
                void ParseFromString(std::string_view s) { rules_str = std::string(s); }
              };
              static ProxyConfig CreateDirect() {
                ProxyConfig c;
                c.is_direct_ = true;
                return c;
              }
              void set_from_system(bool v) { from_system_ = v; }
              void ClearAutomaticSettings() { auto_detect_ = false; }
              ProxyRules& proxy_rules() { return proxy_rules_; }
              const ProxyRules& proxy_rules() const { return proxy_rules_; }
              bool is_direct_ = false;
              bool from_system_ = false;
              bool auto_detect_ = false;
              ProxyRules proxy_rules_;
            };
            }  // namespace net
            """
        ),
        "net/proxy_resolution/proxy_config_with_annotation.h": textwrap.dedent(
            """\
            #pragma once
            #include "net/proxy_resolution/proxy_config.h"
            #include "net/traffic_annotation/network_traffic_annotation.h"
            namespace net {
            class ProxyConfigWithAnnotation {
             public:
              ProxyConfigWithAnnotation() : value_(ProxyConfig::CreateDirect()) {}
              ProxyConfigWithAnnotation(const ProxyConfig& cfg,
                                        const NetworkTrafficAnnotationTag& tag)
                  : value_(cfg), tag_(tag) {}
              static ProxyConfigWithAnnotation CreateDirect() {
                return ProxyConfigWithAnnotation();
              }
              const ProxyConfig& value() const { return value_; }
              NetworkTrafficAnnotationTag traffic_annotation() const { return tag_; }
             private:
              ProxyConfig value_;
              NetworkTrafficAnnotationTag tag_;
            };
            }  // namespace net
            """
        ),
        "components/prefs/pref_service.h": textwrap.dedent(
            """\
            #pragma once
            #include <map>
            #include <set>
            #include <string>
            class PrefService {
             public:
              struct Preference {};
              const Preference* FindPreference(const std::string& path) const {
                return bool_prefs_.contains(path) ? &dummy_pref_ : nullptr;
              }
              bool GetBoolean(const std::string& path) const {
                auto it = bool_prefs_.find(path);
                return it == bool_prefs_.end() ? false : it->second;
              }
              bool IsManagedPreference(const std::string& path) const {
                return managed_prefs_.contains(path);
              }
              void SetBooleanPref(const std::string& path, bool value) {
                bool_prefs_[path] = value;
              }
              void SetManagedPref(const std::string& path, bool managed) {
                if (managed) managed_prefs_.insert(path);
                else managed_prefs_.erase(path);
              }
             private:
              Preference dummy_pref_;
              std::map<std::string, bool> bool_prefs_;
              std::set<std::string> managed_prefs_;
            };
            """
        ),
        "components/proxy_config/proxy_config_pref_names.h": textwrap.dedent(
            """\
            #pragma once
            namespace proxy_config::prefs {
            inline constexpr char kProxy[] = "proxy";
            }  // namespace proxy_config::prefs
            """
        ),
        "components/user_prefs/user_prefs.h": textwrap.dedent(
            """\
            #pragma once
            #include "base/supports_user_data.h"
            class PrefService;
            namespace user_prefs {
            class UserPrefs {
             public:
              static bool IsInitialized(base::SupportsUserData*) { return false; }
              static PrefService* Get(base::SupportsUserData*) { return nullptr; }
            };
            }  // namespace user_prefs
            """
        ),
        "mojo/public/cpp/bindings/pending_receiver.h": textwrap.dedent(
            """\
            #pragma once
            #include <memory>
            namespace mojo {
            template <typename T>
            struct PipeState {
              T* impl = nullptr;
              std::shared_ptr<T> owned_sink;
            };
            template <typename T>
            class PendingReceiver {
             public:
              bool is_valid() const { return static_cast<bool>(pipe_); }
              void reset() { pipe_.reset(); }
              std::shared_ptr<T> sink() const { return pipe_ ? pipe_->owned_sink : nullptr; }
              std::shared_ptr<PipeState<T>> pipe_;
            };
            }  // namespace mojo
            """
        ),
        "mojo/public/cpp/bindings/pending_remote.h": textwrap.dedent(
            """\
            #pragma once
            #include <memory>
            #include "mojo/public/cpp/bindings/pending_receiver.h"
            namespace mojo {
            template <typename T>
            class PendingRemote {
             public:
              bool is_valid() const { return static_cast<bool>(pipe_); }
              void reset() { pipe_.reset(); }
              PendingReceiver<T> InitWithNewPipeAndPassReceiver() {
                pipe_ = std::make_shared<PipeState<T>>();
                pipe_->owned_sink = std::make_shared<T>();
                pipe_->impl = pipe_->owned_sink.get();
                PendingReceiver<T> r;
                r.pipe_ = pipe_;
                return r;
              }
              T* operator->() const { return pipe_ ? pipe_->impl : nullptr; }
              std::shared_ptr<PipeState<T>> pipe_;
            };
            }  // namespace mojo
            """
        ),
        "mojo/public/cpp/bindings/receiver.h": textwrap.dedent(
            """\
            #pragma once
            #include <memory>
            #include <utility>
            #include "base/functional/callback.h"
            #include "mojo/public/cpp/bindings/pending_receiver.h"
            namespace mojo {
            template <typename T>
            class Receiver {
             public:
              explicit Receiver(T* impl) : impl_(impl) {}
              ~Receiver() { reset(); }
              void Bind(PendingReceiver<T> pending) {
                pipe_ = std::move(pending.pipe_);
                if (pipe_) {
                  pipe_->impl = impl_;
                }
              }
              void set_disconnect_handler(base::OnceClosure cb) {
                disconnect_cb_ = std::move(cb);
              }
              void reset() {
                if (pipe_ && pipe_->impl == impl_) {
                  pipe_->impl = nullptr;
                }
                pipe_.reset();
              }
              bool is_bound() const { return static_cast<bool>(pipe_); }
             private:
              T* impl_ = nullptr;
              std::shared_ptr<PipeState<T>> pipe_;
              base::OnceClosure disconnect_cb_;
            };
            }  // namespace mojo
            """
        ),
        "mojo/public/cpp/bindings/remote.h": textwrap.dedent(
            """\
            #pragma once
            #include <memory>
            #include <utility>
            #include "base/functional/callback.h"
            #include "mojo/public/cpp/bindings/pending_remote.h"
            namespace mojo {
            template <typename T>
            class Remote {
             public:
              Remote() = default;
              void Bind(PendingRemote<T> pending) { pipe_ = std::move(pending.pipe_); }
              void set_disconnect_handler(base::OnceClosure cb) {
                disconnect_cb_ = std::move(cb);
              }
              bool is_bound() const { return static_cast<bool>(pipe_); }
              void reset() { pipe_.reset(); }
              T* operator->() const { return pipe_ ? pipe_->impl : nullptr; }
             private:
              std::shared_ptr<PipeState<T>> pipe_;
              base::OnceClosure disconnect_cb_;
            };
            }  // namespace mojo
            """
        ),
        "services/network/public/mojom/proxy_config_with_annotation.mojom.h": textwrap.dedent(
            """\
            #pragma once
            #include <vector>
            #include "base/functional/callback.h"
            #include "net/proxy_resolution/proxy_config_with_annotation.h"
            namespace network::mojom {
            class ProxyConfigClient {
             public:
              using FlushProxyConfigCallback = base::OnceClosure;
              virtual ~ProxyConfigClient() = default;
              virtual void OnProxyConfigUpdated(
                  const net::ProxyConfigWithAnnotation& proxy_config) {
                updates_.push_back(proxy_config);
              }
              virtual void FlushProxyConfig(FlushProxyConfigCallback callback) {
                if (callback) std::move(callback).Run();
              }
              std::vector<net::ProxyConfigWithAnnotation> updates_;
            };
            class ProxyConfigPollerClient {
             public:
              virtual ~ProxyConfigPollerClient() = default;
            };
            }  // namespace network::mojom
            """
        ),
        "services/network/public/mojom/network_context.mojom-forward.h": textwrap.dedent(
            """\
            #pragma once
            namespace network::mojom { struct NetworkContextParams; }
            """
        ),
        "services/network/public/mojom/network_context.mojom.h": textwrap.dedent(
            """\
            #pragma once
            #include <optional>
            #include "mojo/public/cpp/bindings/pending_remote.h"
            #include "net/proxy_resolution/proxy_config_with_annotation.h"
            #include "services/network/public/mojom/proxy_config_with_annotation.mojom.h"
            namespace network::mojom {
            struct NetworkContextParams {
              std::optional<net::ProxyConfigWithAnnotation> initial_proxy_config;
              mojo::PendingReceiver<ProxyConfigClient> proxy_config_client_receiver;
              mojo::PendingRemote<ProxyConfigPollerClient> proxy_config_poller_client;
            };
            }  // namespace network::mojom
            """
        ),
    }
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")


class Wave17BLiveProxyServiceProbeTest(unittest.TestCase):
    def test_container_service_live_proxy_isolation_and_otr_safety(self) -> None:
        with make_temp_dir("w17b-svc-probe-") as tmp:
            root = Path(tmp)
            stub_inc = root / "stubs"
            _write_live_proxy_service_stubs(stub_inc)
            probe_cc = root / "live_proxy_probe.cc"
            probe_cc.write_text(
                textwrap.dedent(
                    """\
                    #include <cassert>
                    #include <filesystem>
                    #include <iostream>
                    #include <string>

                    #include "base/files/file_path.h"
                    #include "components/boring/containers/container_proxy.h"
                    #include "components/boring/containers/container_service.h"
                    #include "components/boring/containers/container_store.h"
                    #include "content/public/browser/browser_context.h"
                    #include "services/network/public/mojom/network_context.mojom.h"

                    using namespace boring::containers;

                    int main(int argc, char** argv) {
                      assert(argc == 2);
                      const std::string reg_dir = argv[1];

                      content::BrowserContext reg_ctx(reg_dir, /*otr=*/false);
                      ContainerService* svc = ContainerService::GetForBrowserContext(&reg_ctx);
                      assert(svc != nullptr);

                      const std::string work_hex = ComputeContainerPartitionPathHex("work");
                      const std::string bank_hex = ComputeContainerPartitionPathHex("banking");
                      const base::FilePath work_win_path("Storage\\\\ext\\\\boring_container\\\\" + work_hex);
                      const base::FilePath bank_posix_path("Storage/ext/boring_container/" + bank_hex);

                      // 1. Inherit container attaches a live forwarding ContainerProxyBridge
                      //    while keeping initial_proxy_config and proxy_config_poller_client intact.
                      mojo::PendingRemote<network::mojom::ProxyConfigClient> os_client;
                      std::shared_ptr<network::mojom::ProxyConfigClient> inherit_downstream;
                      {
                        network::mojom::NetworkContextParams params;
                        params.proxy_config_client_receiver = os_client.InitWithNewPipeAndPassReceiver();
                        auto orig_sink = params.proxy_config_client_receiver.sink();
                        mojo::PendingRemote<network::mojom::ProxyConfigPollerClient> poller;
                        (void)poller.InitWithNewPipeAndPassReceiver();
                        params.proxy_config_poller_client = std::move(poller);

                        net::ProxyConfig os_cfg;
                        os_cfg.proxy_rules().ParseFromString("http://127.0.0.1:9999");
                        params.initial_proxy_config = net::ProxyConfigWithAnnotation(
                            os_cfg, net::DefineNetworkTrafficAnnotation("os_proxy", ""));

                        assert(!svc->MaybeApplyContainerProxyToNetworkContextParams(
                            work_win_path, &params));
                        assert(params.proxy_config_client_receiver.is_valid());
                        assert(params.proxy_config_client_receiver.sink() != orig_sink);
                        assert(params.proxy_config_poller_client.is_valid());
                        assert(params.initial_proxy_config.has_value());
                        assert(params.initial_proxy_config->value().proxy_rules().rules_str ==
                               "http://127.0.0.1:9999");
                        assert(svc->ActiveProxyClientCount("work") == 1);
                        inherit_downstream = params.proxy_config_client_receiver.sink();

                        // Live OS/VPN update from ProxyConfigMonitor forwards directly in kInherit.
                        net::ProxyConfig vpn_cfg;
                        vpn_cfg.proxy_rules().ParseFromString("http://127.0.0.1:8888");
                        os_client->OnProxyConfigUpdated(net::ProxyConfigWithAnnotation(
                            vpn_cfg, net::DefineNetworkTrafficAnnotation("os_vpn", "")));
                        assert(inherit_downstream->updates_.size() == 1);
                        assert(inherit_downstream->updates_.back().value().proxy_rules().rules_str ==
                               "http://127.0.0.1:8888");
                      }

                      // 2. Configure SOCKS5 IPv6 proxy on Work -> pushes immediately to already-open
                      //    kInherit NetworkContext, persists to disk, and applies on new NetworkContexts.
                      auto s5 = ParseContainerProxySpec("socks5://[::1]:1080", "localhost, .local");
                      assert(s5.ok());
                      assert(svc->SetContainerProxy("work", s5.config));
                      assert(std::filesystem::exists(ProfileStorePathUtf8(reg_dir)));
                      assert(inherit_downstream->updates_.size() == 2);
                      assert(inherit_downstream->updates_.back().value().proxy_rules().rules_str ==
                             "socks5://[::1]:1080");

                      network::mojom::NetworkContextParams work_params;
                      mojo::PendingRemote<network::mojom::ProxyConfigClient> os_client2;
                      work_params.proxy_config_client_receiver = os_client2.InitWithNewPipeAndPassReceiver();
                      auto old_os_sink = work_params.proxy_config_client_receiver.sink();
                      mojo::PendingRemote<network::mojom::ProxyConfigPollerClient> poller2;
                      (void)poller2.InitWithNewPipeAndPassReceiver();
                      work_params.proxy_config_poller_client = std::move(poller2);

                      assert(svc->MaybeApplyContainerProxyToNetworkContextParams(
                          work_win_path, &work_params));
                      // Bridge interposed, poller preserved for OS/VPN updates, initial config set!
                      assert(work_params.proxy_config_client_receiver.is_valid());
                      assert(work_params.proxy_config_client_receiver.sink() != old_os_sink);
                      assert(work_params.proxy_config_poller_client.is_valid());
                      assert(work_params.initial_proxy_config.has_value());
                      assert(work_params.initial_proxy_config->value().proxy_rules().rules_str ==
                             "socks5://[::1]:1080");
                      assert(work_params.initial_proxy_config->value().proxy_rules().bypass_rules.raw ==
                             "localhost;.local");
                      assert(work_params.initial_proxy_config->traffic_annotation().unique_id ==
                             "boring_container_proxy");
                      assert(svc->ActiveProxyClientCount("work") == 2);

                      // 3. Live updates push OnProxyConfigUpdated without restart, while OS updates
                      //    are absorbed during active override and forwarded upon reverting to kInherit!
                      auto bound_client = work_params.proxy_config_client_receiver.sink();
                      assert(bound_client->updates_.empty());

                      net::ProxyConfig os_latest;
                      os_latest.proxy_rules().ParseFromString("http://127.0.0.1:7777");
                      os_client2->OnProxyConfigUpdated(net::ProxyConfigWithAnnotation(
                          os_latest, net::DefineNetworkTrafficAnnotation("os_latest", "")));
                      // Absorbed while in kFixedServer mode.
                      assert(bound_client->updates_.empty());

                      auto http_cfg = ParseContainerProxySpec("http://127.0.0.1:8080");
                      assert(http_cfg.ok());
                      assert(svc->SetContainerProxy("work", http_cfg.config));
                      assert(bound_client->updates_.size() == 1);
                      assert(bound_client->updates_.back().value().proxy_rules().rules_str ==
                             "http://127.0.0.1:8080");

                      assert(svc->SetContainerProxy("work", MakeDirectProxyConfig()));
                      assert(bound_client->updates_.size() == 2);
                      assert(bound_client->updates_.back().value().is_direct_);

                      // Switching back to kInherit immediately forwards the latest live profile proxy!
                      assert(svc->SetContainerProxy("work", MakeInheritProxyConfig()));
                      assert(bound_client->updates_.size() == 3);
                      assert(bound_client->updates_.back().value().proxy_rules().rules_str ==
                             "http://127.0.0.1:7777");

                      // 4. Direct mode on Banking (POSIX path).
                      assert(svc->SetContainerProxy("banking", MakeDirectProxyConfig()));
                      network::mojom::NetworkContextParams bank_params;
                      assert(svc->MaybeApplyContainerProxyToNetworkContextParams(
                          bank_posix_path, &bank_params));
                      assert(bank_params.initial_proxy_config.has_value());
                      assert(bank_params.initial_proxy_config->value().is_direct_);
                      assert(svc->ActiveProxyClientCount("banking") == 1);

                      // 5. Default container and unsafe proxy rejected.
                      assert(!svc->SetContainerProxy("default", MakeDirectProxyConfig()));
                      ContainerProxyConfig bad_creds;
                      bad_creds.mode = ContainerProxyMode::kFixedServer;
                      bad_creds.scheme = ContainerProxyScheme::kSocks5;
                      bad_creds.host = "u:p@127.0.0.1";
                      bad_creds.port = 1080;
                      assert(!svc->SetContainerProxy("work", bad_creds));

                      // 6. OTR profile: read-only snapshot, refuses SetContainerProxy, zero disk writes.
                      std::filesystem::remove(ProfileStorePathUtf8(reg_dir));
                      content::BrowserContext otr_ctx(reg_dir, /*otr=*/true);
                      ContainerService* otr_svc = ContainerService::GetForBrowserContext(&otr_ctx);
                      assert(otr_svc != nullptr && otr_svc->is_off_the_record());
                      assert(!otr_svc->SetContainerProxy("work", MakeDirectProxyConfig()));
                      assert(!std::filesystem::exists(ProfileStorePathUtf8(reg_dir)));

                      std::cout << "LIVE_PROXY_SERVICE_PROBE_OK\\n";
                      return 0;
                    }
                    """
                ),
                encoding="utf-8",
            )
            exe = _probe_cache.build_probe(
                "w17b_live_proxy_service_probe",
                [probe_cc, SERVICE_CC, ROUTER_CC, PROXY_CC, MODEL_CC, STORE_CC],
                include_dirs=[stub_inc, CORE],
            )
            profile_dir = root / "reg_profile"
            profile_dir.mkdir()
            done = subprocess.run(
                [exe, str(profile_dir)],
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(
                done.returncode,
                0,
                f"live proxy service probe failed:\nSTDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
            )
            self.assertIn("LIVE_PROXY_SERVICE_PROBE_OK", done.stdout)


class Wave17BFuzzAndChromium159SyntaxTest(unittest.TestCase):
    def test_standalone_fuzz_container_proxy_smoke(self) -> None:
        if os.name == "nt":
            compiler = (
                str(CHROMIUM_159_CLANG_CL)
                if CHROMIUM_159_CLANG_CL.is_file()
                else shutil.which("clang-cl")
            )
            if not compiler:
                self.skipTest("clang-cl not found")
            vcvars = _probe_cache.find_vcvars()
            if not vcvars:
                self.skipTest("Visual Studio headers not found")
            env, _ = _probe_cache._vcvars_env(vcvars)
        else:
            compiler = shutil.which("clang++") or shutil.which("g++")
            if not compiler:
                self.skipTest("C++ compiler not found")
            env = os.environ.copy()

        with make_temp_dir("w17b-fuzz-") as tmp:
            exe = Path(tmp) / (
                "fuzz_container_proxy.exe"
                if os.name == "nt"
                else "fuzz_container_proxy"
            )
            if os.name == "nt":
                cmd = [
                    compiler,
                    "/nologo",
                    "/std:c++20",
                    "/EHsc",
                    "/O2",
                    "/W4",
                    "/WX",
                    "/DBORING_FUZZ_STANDALONE",
                    "/D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH",
                    f"/I{CORE}",
                    str(FUZZ_CC),
                    str(PROXY_CC),
                    f"/Fe:{exe}",
                    f"/Fo:{tmp}{os.sep}",
                ]
            else:
                cmd = [
                    compiler,
                    "-std=c++20",
                    "-O2",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-DBORING_FUZZ_STANDALONE",
                    f"-I{CORE}",
                    str(FUZZ_CC),
                    str(PROXY_CC),
                    "-o",
                    str(exe),
                ]
            built = subprocess.run(
                cmd, env=env, capture_output=True, text=True, timeout=120
            )
            self.assertEqual(
                built.returncode,
                0,
                f"fuzz_container_proxy build failed:\n{built.stdout}\n{built.stderr}",
            )
            ran = subprocess.run(
                [str(exe), "--iters=1000"],
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(
                ran.returncode,
                0,
                f"fuzz_container_proxy failed:\n{ran.stdout}\n{ran.stderr}",
            )
            self.assertIn("fuzz_container_proxy: OK", ran.stdout)

    def test_chromium_159_clang_cl_strict_syntax_check(self) -> None:
        if not (CHROMIUM_159_OUT / "build.ninja").is_file():
            self.skipTest(f"Chromium 159 build.ninja not found in {CHROMIUM_159_OUT}")
        gen_inc = find_chromium_159_gen_dir()
        if (
            gen_inc is None
            and not (
                CHROMIUM_159_OUT / "gen" / "base" / "debug" / "debugging_buildflags.h"
            ).is_file()
        ):
            self.skipTest("Chromium 159 generated headers not present")

        targets = (
            (
                PROXY_CC,
                "obj/components/boring/translate/translate/translate_tab_helper.obj",
            ),
            (
                MODEL_CC,
                "obj/components/boring/translate/translate/translate_tab_helper.obj",
            ),
            (
                STORE_CC,
                "obj/components/boring/translate/translate/translate_tab_helper.obj",
            ),
            (
                SERVICE_CC,
                "obj/components/boring/translate/translate/translate_tab_helper.obj",
            ),
            (
                BADGE_CC,
                "obj/chrome/browser/ui/views/location_bar/impl/boring_passport_chip.obj",
            ),
            (
                MENU_CC,
                "obj/chrome/browser/ui/views/location_bar/impl/boring_passport_chip.obj",
            ),
        )
        for src, like_obj in targets:
            with self.subTest(source=src.name):
                base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, like_obj)
                cmd = check_compile.retarget(base_cmd, src.resolve(), None)
                if "/" in cmd[0] or "\\" in cmd[0]:
                    cmd[0] = str((CHROMIUM_159_OUT / cmd[0]).resolve())
                if CHROMIUM_159_FALLBACK_GEN.is_dir():
                    chained: list[str] = []
                    for a in cmd:
                        chained.append(a)
                        if a in ("-Igen", "/Igen"):
                            chained.append(f"-I{CHROMIUM_159_FALLBACK_GEN.as_posix()}")
                        elif a.startswith(("-Igen/", "/Igen/")):
                            chained.append(
                                f"-I{(CHROMIUM_159_FALLBACK_GEN / a[6:]).as_posix()}"
                            )
                    cmd = chained
                cmd.insert(1, f"-I{(CORE / 'chromium_src').resolve().as_posix()}")
                cmd.insert(2, f"-I{CORE.resolve().as_posix()}")
                cmd.extend(
                    [
                        "/WX",
                        "/clang:-Wall",
                        "/clang:-Wextra",
                        "/clang:-Wno-unused-parameter",
                        "/clang:-Wno-missing-field-initializers",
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
                    f"clang-cl /Zs /WX failed on {src.name}:\n"
                    f"STDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
                )


if __name__ == "__main__":
    unittest.main()
