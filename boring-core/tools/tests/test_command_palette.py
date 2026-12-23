#!/usr/bin/env python3
"""Offline tests for Quick-Command Palette model, ranker, and native Views popup.

Compiles and executes the real production C++20 code directly:
  - components/boring/command_palette/command_palette_model.cc

Verifies:
  - Fuzzy subsequence matcher & ranker (exact > prefix > acronym >
    word-boundary > substring > subsequence), ASCII case-folding, multi-token
    cross-field matching, recency boosts, and RecordActivation promotion.
  - Prefix filters ('>' actions only, '@' tabs only, '#' workspaces/containers,
    '*' bookmarks), bounded query length, bounded result cap, and deterministic
    ordering independent of insertion order.
  - Unified sources: open tabs, earlier tabs, bookmarks, workspaces (Switch to
    / Move tab to), cookie containers (Open in / Clear cookies), and all 22
    built-in quick actions.
  - Credentialed URL redaction & safe display host extraction (never exposing
    userinfo@, passwords, query tokens, fragments, or local file paths).
  - Native Chromium 159 Views popup contracts in
    `boring_command_palette_popup.{h,cc}` (16px opaque satin surface,
    Textfield, category pills, shortcut hints, Up/Down/Enter/Escape navigation,
    BubbleDialogDelegate before Widget, WeakPtr owner & safe teardown).
  - Zero em dashes, zero network calls, zero new Chromium patches, and strict
    Chromium 159 `clang-cl /Zs /WX` (`-Wall -Wextra -Wexit-time-destructors
    -Werror`) standalone AND against Chromium 159 headers.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_command_palette.py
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
TOOLS = CORE / "tools"
PALETTE_DIR = CORE / "components" / "boring" / "command_palette"
VIEWS_BORING = CORE / "chromium_src" / "chrome" / "browser" / "ui" / "views" / "boring"
PATCHES_DIR = CORE / "patches"

MODEL_H = PALETTE_DIR / "command_palette_model.h"
MODEL_CC = PALETTE_DIR / "command_palette_model.cc"
PALETTE_GN = PALETTE_DIR / "BUILD.gn"

POPUP_H = VIEWS_BORING / "boring_command_palette_popup.h"
POPUP_CC = VIEWS_BORING / "boring_command_palette_popup.cc"

PROBE_CC = TESTS / "command_palette_probe.cc"
THIS_TEST = Path(__file__).resolve()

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

LIKE_COMPONENT_OBJ = (
    "obj/components/boring/workspaces/workspaces/workspace_controller.obj"
)
LIKE_VIEWS_OBJ = (
    "obj/chrome/browser/ui/views/frame/horizontal_tab_strip_region_view/"
    "boring_earlier_popup.obj"
)

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402


def to_hex(text: str | bytes) -> str:
    raw = text.encode("utf-8") if isinstance(text, str) else text
    return raw.hex() if raw else "-"


def find_clang_cl() -> Path | None:
    if CHROMIUM_159_CLANG_CL.is_file():
        return CHROMIUM_159_CLANG_CL
    found = shutil.which("clang-cl")
    return Path(found) if found else None


def find_chromium_159_gen_dir() -> Path | None:
    primary = CHROMIUM_159_OUT / "gen"
    if (primary / "chrome" / "app" / "vector_icons" / "vector_icons.h").is_file():
        return None
    if (
        CHROMIUM_159_FALLBACK_GEN / "chrome" / "app" / "vector_icons" / "vector_icons.h"
    ).is_file():
        return CHROMIUM_159_FALLBACK_GEN
    return None


class CommandPaletteSession:
    """Interactive subprocess wrapper for command_palette_probe.exe."""

    def __init__(self, exe: str) -> None:
        self._proc = subprocess.Popen(
            [exe],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )

    def close(self) -> None:
        if self._proc.stdin:
            self._proc.stdin.close()
        try:
            self._proc.wait(timeout=30)
        finally:
            if self._proc.stdout:
                self._proc.stdout.close()
            if self._proc.stderr:
                self._proc.stderr.close()

    def __enter__(self) -> CommandPaletteSession:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def cmd(self, line: str) -> dict | list:
        assert self._proc.stdin is not None
        assert self._proc.stdout is not None
        self._proc.stdin.write(line + "\n")
        self._proc.stdin.flush()
        out = self._proc.stdout.readline()
        if not out:
            err = self._proc.stderr.read() if self._proc.stderr else ""
            raise AssertionError(f"probe exited unexpectedly on {line!r}: {err}")
        return json.loads(out)

    def clear(self) -> dict:
        res = self.cmd("CLEAR")
        assert isinstance(res, dict)
        return res

    def add_builtins(self) -> dict:
        res = self.cmd("ADD_BUILTINS")
        assert isinstance(res, dict)
        return res

    def builtins(self) -> list[dict]:
        res = self.cmd("BUILTINS")
        assert isinstance(res, list)
        return res

    def add_open_tab(
        self,
        tab_id: int,
        title: str,
        url_or_host: str,
        *,
        last_used_ms: int = 1000,
        is_active: bool = False,
        is_audible: bool = False,
        is_muted: bool = False,
    ) -> dict:
        res = self.cmd(
            f"ADD_OPEN_TAB {tab_id} {last_used_ms} {int(is_active)} "
            f"{int(is_audible)} {int(is_muted)} {to_hex(title)} {to_hex(url_or_host)}"
        )
        assert isinstance(res, dict)
        return res

    def add_earlier_tab(
        self,
        earlier_id: str,
        title: str,
        url_or_host: str,
        *,
        last_used_ms: int = 500,
    ) -> dict:
        res = self.cmd(
            f"ADD_EARLIER_TAB {last_used_ms} {to_hex(earlier_id)} "
            f"{to_hex(title)} {to_hex(url_or_host)}"
        )
        assert isinstance(res, dict)
        return res

    def add_bookmark(
        self,
        bookmark_id: str,
        title: str,
        url_or_host: str,
        *,
        folder_name: str = "Bookmarks bar",
        last_used_ms: int = 400,
    ) -> dict:
        res = self.cmd(
            f"ADD_BOOKMARK {last_used_ms} {to_hex(bookmark_id)} "
            f"{to_hex(title)} {to_hex(url_or_host)} {to_hex(folder_name)}"
        )
        assert isinstance(res, dict)
        return res

    def add_workspace(
        self,
        workspace_id: str,
        name: str,
        *,
        tab_count: int = 3,
        display_index: int = 0,
        last_active_ms: int = 800,
        is_active: bool = False,
        has_movable_tab: bool = True,
    ) -> dict:
        res = self.cmd(
            f"ADD_WORKSPACE {tab_count} {display_index} {last_active_ms} "
            f"{int(is_active)} {int(has_movable_tab)} "
            f"{to_hex(workspace_id)} {to_hex(name)}"
        )
        assert isinstance(res, dict)
        return res

    def add_container(
        self,
        container_id: str,
        name: str,
        *,
        is_default: bool = False,
        last_used_ms: int = 600,
    ) -> dict:
        res = self.cmd(
            f"ADD_CONTAINER {last_used_ms} {int(is_default)} "
            f"{to_hex(container_id)} {to_hex(name)}"
        )
        assert isinstance(res, dict)
        return res

    def record_activation(self, item_id: str, now_ms: int) -> dict:
        res = self.cmd(f"RECORD_ACTIVATION {to_hex(item_id)} {now_ms}")
        assert isinstance(res, dict)
        return res

    def parse_query(self, raw_query: str) -> dict:
        res = self.cmd(f"PARSE_QUERY {to_hex(raw_query)}")
        assert isinstance(res, dict)
        return res

    def extract_host(self, raw: str) -> str:
        res = self.cmd(f"EXTRACT_HOST {to_hex(raw)}")
        assert isinstance(res, dict)
        return str(res["host"])

    def sanitize_text(self, raw: str, max_len: int = 180) -> dict:
        res = self.cmd(f"SANITIZE_TEXT {max_len} {to_hex(raw)}")
        assert isinstance(res, dict)
        return res

    def fuzzy(self, query: str, text: str) -> dict:
        res = self.cmd(f"FUZZY {to_hex(query)} {to_hex(text)}")
        assert isinstance(res, dict)
        return res

    def search(self, query: str, *, max_results: int = 12, now_ms: int = 0) -> dict:
        res = self.cmd(f"SEARCH {max_results} {now_ms} {to_hex(query)}")
        assert isinstance(res, dict)
        return res

    def invariants(self) -> dict:
        res = self.cmd("INVARIANTS")
        assert isinstance(res, dict)
        return res


class CommandPaletteProbeTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.exe = _probe_cache.build_probe(
            "command_palette_probe",
            [PROBE_CC, MODEL_CC],
            include_dirs=[CORE],
        )

    def session(self) -> CommandPaletteSession:
        assert self.exe is not None
        return CommandPaletteSession(self.exe)

    def _populate_rich_fixture(self, s: CommandPaletteSession) -> None:
        s.add_builtins()
        s.add_open_tab(
            101,
            "Pull Requests & Issues",
            "https://github.com/org/boring/pulls?state=open",
            last_used_ms=5000,
            is_active=True,
        )
        s.add_open_tab(
            102,
            "Daily Standup Notes",
            "https://docs.example.org/team/standup#today",
            last_used_ms=4200,
        )
        s.add_open_tab(
            103,
            "Lo-fi Focus Stream",
            "https://music.example.com/live",
            last_used_ms=4800,
            is_audible=True,
        )
        s.add_earlier_tab(
            "earlier-1",
            "Quarterly Roadmap Draft",
            "https://wiki.example.org/q4/roadmap",
            last_used_ms=2500,
        )
        s.add_bookmark(
            "bm-1",
            "Chromium Code Search",
            "https://source.chromium.org/chromium/chromium/src",
            folder_name="Engineering",
            last_used_ms=3000,
        )
        s.add_bookmark(
            "bm-2",
            "Design System Tokens",
            "https://tokens.example.dev/palette",
            folder_name="Design",
            last_used_ms=2000,
        )
        s.add_workspace(
            "default",
            "Personal",
            tab_count=4,
            display_index=0,
            last_active_ms=3500,
            is_active=False,
            has_movable_tab=True,
        )
        s.add_workspace(
            "work",
            "Work",
            tab_count=7,
            display_index=1,
            last_active_ms=5000,
            is_active=True,
            has_movable_tab=True,
        )
        s.add_container("default", "Personal", is_default=True, last_used_ms=1000)
        s.add_container("banking", "Banking", is_default=False, last_used_ms=1200)
        s.add_container("shopping", "Shopping", is_default=False, last_used_ms=1100)

    def test_builtin_quick_actions_catalog_complete(self) -> None:
        with self.session() as s:
            catalog = s.builtins()
            titles = {entry["title"] for entry in catalog}
            expected_titles = {
                "Capture screenshot (region)",
                "Capture screenshot (full page)",
                "Translate this page",
                "Toggle Reader Mode",
                "Forget this session",
                "Mute all media tabs",
                "Sync encrypted folder now",
                "Open Protection settings",
                "Toggle side tabs",
                "Toggle split view",
                "Close duplicate tabs",
                "Sleep background tabs",
                "Sleep heavy tabs (>400 MB)",
                "Mute other tabs",
                "Reopen closed tab",
                "Open crash diagnostics",
                "Open graphics diagnostics",
                "Auto-group tabs by site",
                "Swap split panes",
                "Toggle split layout (side-by-side / stacked)",
                "Cycle split pane ratio",
                "Unsplit active tabs",
            }
            self.assertEqual(titles, expected_titles)
            s.add_builtins()
            self.assertTrue(s.invariants()["ok"])

    def test_fuzzy_scoring_tiers_acronyms_and_ascii_case_folding(self) -> None:
        with self.session() as s:
            # Tier ordering: exact > prefix > acronym > word_boundary > substring > subsequence.
            m_exact = s.fuzzy("work", "Work")
            m_prefix = s.fuzzy("work", "Workspace")
            m_acronym = s.fuzzy("work", "Watch old reports keenly")
            m_word = s.fuzzy("work", "Switch to Work")
            m_substr = s.fuzzy("work", "Network settings")
            m_subseq = s.fuzzy("work", "a wide boring desk")

            self.assertEqual(m_exact["tier"], "exact")
            self.assertEqual(m_prefix["tier"], "prefix")
            self.assertEqual(m_acronym["tier"], "acronym")
            self.assertEqual(m_word["tier"], "word_boundary")
            self.assertEqual(m_substr["tier"], "substring")
            self.assertEqual(m_subseq["tier"], "subsequence")

            self.assertGreater(m_exact["score"], m_prefix["score"])
            self.assertGreater(m_prefix["score"], m_acronym["score"])
            self.assertGreater(m_acronym["score"], m_word["score"])
            self.assertGreater(m_word["score"], m_substr["score"])
            self.assertGreater(m_substr["score"], m_subseq["score"])

            # Acronym matching across spaces and camelCase.
            m_trm = s.fuzzy("trm", "Toggle Reader Mode")
            self.assertTrue(m_trm["matched"])
            self.assertEqual(m_trm["tier"], "acronym")
            self.assertEqual(m_trm["indices"], [0, 7, 14])

            m_ops = s.fuzzy("ops", "Open Protection settings")
            self.assertTrue(m_ops["matched"])
            self.assertEqual(m_ops["tier"], "acronym")
            self.assertEqual(m_ops["indices"], [0, 5, 16])

            m_camel = s.fuzzy("gh", "GitHub")
            self.assertTrue(m_camel["matched"])
            self.assertEqual(m_camel["tier"], "acronym")
            self.assertEqual(m_camel["indices"], [0, 3])

            # Acronym beats a scattered mid-word subsequence.
            m_scattered = s.fuzzy("trm", "Stream monitor")
            self.assertTrue(m_scattered["matched"])
            self.assertGreater(m_trm["score"], m_scattered["score"])

            # ASCII case-folding equivalence.
            m_lower = s.fuzzy("reader", "Toggle Reader Mode")
            m_upper = s.fuzzy("READER", "Toggle Reader Mode")
            m_mixed = s.fuzzy("ReAdEr", "Toggle Reader Mode")
            self.assertEqual(m_lower, m_upper)
            self.assertEqual(m_lower, m_mixed)
            self.assertEqual(m_lower["indices"], [7, 8, 9, 10, 11, 12])

            # Non-matching query returns matched=False.
            m_none = s.fuzzy("zzz", "Toggle Reader Mode")
            self.assertFalse(m_none["matched"])
            self.assertEqual(m_none["tier"], "none")
            self.assertEqual(m_none["indices"], [])

    def test_prefix_filters_scope_isolation(self) -> None:
        with self.session() as s:
            self._populate_rich_fixture(s)
            self.assertTrue(s.invariants()["ok"])

            # '>' -> actions only.
            actions_all = s.search(">", max_results=32)
            self.assertEqual(actions_all["parsed"]["scope"], "actions")
            self.assertEqual(actions_all["parsed"]["prefix_char"], ">")
            self.assertEqual(actions_all["parsed"]["query"], "")
            self.assertEqual(len(actions_all["results"]), 22)
            self.assertTrue(
                all(r["kind"] == "quick_action" for r in actions_all["results"])
            )

            actions_reader = s.search("  >   TRM ")
            self.assertEqual(actions_reader["parsed"]["scope"], "actions")
            self.assertEqual(
                actions_reader["results"][0]["title"], "Toggle Reader Mode"
            )
            self.assertEqual(actions_reader["results"][0]["shortcut_hint"], "F9")

            # '@' -> open tabs + earlier tabs only.
            tabs_all = s.search("@", max_results=32)
            self.assertEqual(tabs_all["parsed"]["scope"], "tabs")
            self.assertEqual(len(tabs_all["results"]), 4)
            self.assertEqual(
                {r["kind"] for r in tabs_all["results"]},
                {"open_tab", "earlier_tab"},
            )
            tabs_roadmap = s.search("@roadmap")
            self.assertEqual(tabs_roadmap["results"][0]["kind"], "earlier_tab")
            self.assertEqual(
                tabs_roadmap["results"][0]["title"], "Quarterly Roadmap Draft"
            )

            # '#' -> workspaces + cookie containers only.
            wc_all = s.search("#", max_results=32)
            self.assertEqual(wc_all["parsed"]["scope"], "workspaces_and_containers")
            allowed_wc = {
                "workspace_switch",
                "workspace_move_tab",
                "container_open",
                "container_clear_cookies",
            }
            self.assertTrue(all(r["kind"] in allowed_wc for r in wc_all["results"]))
            wc_titles = {r["title"] for r in wc_all["results"]}
            self.assertIn("Switch to Work", wc_titles)
            self.assertIn("Switch to Personal", wc_titles)
            self.assertIn("Move tab to Personal", wc_titles)
            self.assertNotIn("Move tab to Work", wc_titles)
            self.assertIn("Open in Banking", wc_titles)
            self.assertIn("Clear Shopping cookies", wc_titles)
            self.assertNotIn("Clear Personal cookies", wc_titles)

            # '*' -> bookmarks only.
            bm_all = s.search("*", max_results=32)
            self.assertEqual(bm_all["parsed"]["scope"], "bookmarks")
            self.assertEqual(len(bm_all["results"]), 2)
            self.assertTrue(all(r["kind"] == "bookmark" for r in bm_all["results"]))
            bm_search = s.search("*chromium")
            self.assertEqual(bm_search["results"][0]["title"], "Chromium Code Search")
            self.assertEqual(bm_search["results"][0]["host"], "source.chromium.org")

            # Cross-field multi-token search across title + host.
            cross = s.search("github issues")
            self.assertEqual(cross["results"][0]["id"], "tab:101")
            clear_shop = s.search("#shopping clear")
            self.assertEqual(
                clear_shop["results"][0]["title"], "Clear Shopping cookies"
            )

    def test_credentialed_urls_never_exposed(self) -> None:
        with self.session() as s:
            # Direct host extraction checks.
            cases = [
                (
                    "https://alice:s3cr3t@bank.example.com:8443/pay?token=abc#frag",
                    "bank.example.com",
                ),
                (
                    "http://user:p@ss@internal.corp.local/admin",
                    "internal.corp.local",
                ),
                (
                    "blob:https://bob:pw@media.example.org/1234-5678",
                    "media.example.org",
                ),
                (
                    "view-source:https://tok@docs.example.net/guide?secret=1",
                    "docs.example.net",
                ),
                ("user:pass@bare.example.com/secret", "bare.example.com"),
                ("https://user:pass@[::1]:8080/api", "[::1]"),
                ("chrome://settings/privacy?q=secret", "chrome://settings"),
                ("boring://protection/lists", "boring://protection"),
                ("file:///C:/Users/Alice/Desktop/taxes.pdf", ""),
                ("javascript:alert(1)", ""),
                ("data:text/html;base64,PHNjcmlwdD4=", ""),
                ("about:blank", ""),
            ]
            for raw, expected in cases:
                with self.subTest(raw=raw):
                    host = s.extract_host(raw)
                    self.assertEqual(host, expected)
                    self.assertNotIn("@", host)
                    self.assertNotIn("s3cr3t", host)
                    self.assertNotIn("token", host)
                    self.assertNotIn("Alice", host)

            # Even if raw credentialed URLs are passed as tab titles, earlier
            # tab URLs, or bookmark URLs, zero credentials may survive.
            s.add_open_tab(
                501,
                "https://alice:hunter2@intranet.example.com/login?api_key=999",
                "https://alice:hunter2@intranet.example.com/login?api_key=999",
                last_used_ms=9000,
            )
            s.add_earlier_tab(
                "e-cred",
                "Payroll Portal",
                "https://ceo:topsecret@payroll.example.org/export?ssn=123",
                last_used_ms=8000,
            )
            s.add_bookmark(
                "bm-cred",
                "Staging https://dev:pw123@stage.example.dev/db?k=v",
                "https://dev:pw123@stage.example.dev/db?k=v",
                last_used_ms=7000,
            )

            self.assertTrue(s.invariants()["ok"])
            resp = s.search("", max_results=20)
            serialized = json.dumps(resp)
            for secret in (
                "alice",
                "hunter2",
                "api_key",
                "ceo",
                "topsecret",
                "ssn=123",
                "dev:pw123",
                "pw123",
            ):
                self.assertNotIn(secret, serialized)

            by_id = {r["id"]: r for r in resp["results"]}
            self.assertEqual(by_id["tab:501"]["host"], "intranet.example.com")
            self.assertEqual(by_id["earlier:e-cred"]["host"], "payroll.example.org")
            self.assertEqual(by_id["bookmark:bm-cred"]["host"], "stage.example.dev")

    def test_recency_boost_activation_promotion_and_bounds(self) -> None:
        with self.session() as s:
            now = 1_700_000_000_000
            # Two equally named tabs with different recency timestamps.
            s.add_open_tab(
                1,
                "Project Dashboard",
                "https://old.example.com",
                last_used_ms=now - 10 * 24 * 60 * 60 * 1000,  # 10 days ago
            )
            s.add_open_tab(
                2,
                "Project Dashboard",
                "https://recent.example.com",
                last_used_ms=now - 60 * 1000,  # 1 minute ago
            )
            res = s.search("project dashboard", now_ms=now)
            self.assertEqual([r["id"] for r in res["results"]], ["tab:2", "tab:1"])
            self.assertGreater(res["results"][0]["score"], res["results"][1]["score"])

            # RecordActivation promotes tab:1 once it becomes the freshest item.
            self.assertTrue(s.record_activation("tab:1", now + 5000)["ok"])
            res2 = s.search("project dashboard", now_ms=now + 5000)
            self.assertEqual([r["id"] for r in res2["results"]], ["tab:1", "tab:2"])

            # Bounded query length (kMaxQueryLength = 128) & UTF-8 safety.
            huge_ascii = "> " + ("a" * 500)
            pq = s.parse_query(huge_ascii)
            self.assertEqual(pq["scope"], "actions")
            self.assertTrue(pq["was_truncated"])
            self.assertEqual(len(pq["query"]), 128)

            # Multi-byte UTF-8 boundary truncation never emits broken bytes.
            utf8_query = ("a" * 127) + "\u20ac" + "tail"
            pq_utf8 = s.parse_query(utf8_query)
            self.assertTrue(pq_utf8["was_truncated"])
            self.assertEqual(len(pq_utf8["query"].encode("utf-8")), 127)

            # Result cap respected while total_matches reports full match count.
            s.clear()
            for i in range(1, 85):
                s.add_open_tab(
                    i,
                    f"Alpha Tab {i:02d}",
                    f"https://tab{i}.example.com",
                    last_used_ms=1000 + i,
                )
            capped = s.search("alpha", max_results=5)
            self.assertEqual(len(capped["results"]), 5)
            self.assertEqual(capped["total_matches"], 84)
            # Requesting more than kMaxResultLimit (64) clamps cleanly to 64.
            max_capped = s.search("alpha", max_results=200)
            self.assertEqual(len(max_capped["results"]), 64)
            self.assertEqual(max_capped["total_matches"], 84)

    def test_deterministic_ordering_independent_of_insertion_order(self) -> None:
        with self.session() as s1, self.session() as s2:
            # Populate s1 in forward order.
            self._populate_rich_fixture(s1)

            # Populate s2 in reverse/scrambled order.
            s2.add_container(
                "shopping", "Shopping", is_default=False, last_used_ms=1100
            )
            s2.add_container("banking", "Banking", is_default=False, last_used_ms=1200)
            s2.add_container("default", "Personal", is_default=True, last_used_ms=1000)
            s2.add_workspace(
                "work",
                "Work",
                tab_count=7,
                display_index=1,
                last_active_ms=5000,
                is_active=True,
                has_movable_tab=True,
            )
            s2.add_workspace(
                "default",
                "Personal",
                tab_count=4,
                display_index=0,
                last_active_ms=3500,
                is_active=False,
                has_movable_tab=True,
            )
            s2.add_bookmark(
                "bm-2",
                "Design System Tokens",
                "https://tokens.example.dev/palette",
                folder_name="Design",
                last_used_ms=2000,
            )
            s2.add_bookmark(
                "bm-1",
                "Chromium Code Search",
                "https://source.chromium.org/chromium/chromium/src",
                folder_name="Engineering",
                last_used_ms=3000,
            )
            s2.add_earlier_tab(
                "earlier-1",
                "Quarterly Roadmap Draft",
                "https://wiki.example.org/q4/roadmap",
                last_used_ms=2500,
            )
            s2.add_open_tab(
                103,
                "Lo-fi Focus Stream",
                "https://music.example.com/live",
                last_used_ms=4800,
                is_audible=True,
            )
            s2.add_open_tab(
                102,
                "Daily Standup Notes",
                "https://docs.example.org/team/standup#today",
                last_used_ms=4200,
            )
            s2.add_open_tab(
                101,
                "Pull Requests & Issues",
                "https://github.com/org/boring/pulls?state=open",
                last_used_ms=5000,
                is_active=True,
            )
            s2.add_builtins()

            for q in ("", ">", "@", "#", "*", "work", "reader", "tab", "e"):
                with self.subTest(query=q):
                    r1 = s1.search(q, max_results=32)
                    r2 = s2.search(q, max_results=32)
                    self.assertEqual(r1, r2)


class CommandPaletteUiAndContractTest(unittest.TestCase):
    OWNED_FILES = (
        PALETTE_GN,
        MODEL_H,
        MODEL_CC,
        POPUP_H,
        POPUP_CC,
        PROBE_CC,
        THIS_TEST,
    )

    def test_zero_em_dashes_in_all_owned_files(self) -> None:
        em_dash_char = "\u2014"
        for path in self.OWNED_FILES:
            self.assertTrue(path.is_file(), f"Missing file: {path}")
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(em_dash_char, text, f"em dash found in {path.name}")
            if path != THIS_TEST:
                self.assertNotIn("&mdash;", text.lower(), f"&mdash; in {path.name}")
                self.assertNotIn("&#8212;", text, f"&#8212; in {path.name}")
                self.assertNotIn("&#x2014;", text.lower(), f"&#x2014; in {path.name}")

    def test_zero_network_calls_or_new_chromium_patches(self) -> None:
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
        )
        for path in (MODEL_H, MODEL_CC, POPUP_H, POPUP_CC):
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

        if PATCHES_DIR.is_dir():
            for patch in PATCHES_DIR.rglob("*.patch"):
                low = patch.name.lower()
                for forbidden in (
                    "command_palette",
                    "command-palette",
                    "quick_command",
                    "quick-command",
                ):
                    self.assertNotIn(
                        forbidden, low, f"Unexpected Chromium patch: {patch}"
                    )

    def test_build_gn_wiring_pure_core_and_umbrella_target(self) -> None:
        gn = PALETTE_GN.read_text(encoding="utf-8")
        self.assertIn('source_set("command_palette_core")', gn)
        self.assertIn('source_set("command_palette")', gn)
        self.assertIn('"command_palette_model.cc"', gn)
        self.assertIn('"command_palette_model.h"', gn)
        self.assertIn('":command_palette_core"', gn)

        # command_palette_model.{h,cc} must remain pure standard C++20.
        for path in (MODEL_H, MODEL_CC):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn('#include "base/', text)
            self.assertNotIn('#include "chrome/', text)
            self.assertNotIn('#include "content/', text)
            self.assertNotIn('#include "ui/', text)

    def test_chromium_159_headers_exist_for_every_include(self) -> None:
        if not CHROMIUM_159_SRC.is_dir():
            self.skipTest(f"Chromium 159 tree not present at {CHROMIUM_159_SRC}")

        include_re = re.compile(r'^\s*#\s*include\s+"([^"]+)"', re.MULTILINE)
        search_roots = [
            CORE,
            CORE / "chromium_src",
            CHROMIUM_159_SRC,
            CHROMIUM_159_OUT / "gen",
        ]
        if CHROMIUM_159_FALLBACK_GEN.is_dir():
            search_roots.append(CHROMIUM_159_FALLBACK_GEN)

        for path in (MODEL_H, MODEL_CC, POPUP_H, POPUP_CC):
            text = path.read_text(encoding="utf-8")
            for match in include_re.finditer(text):
                inc = match.group(1)
                exists = any((root / inc).is_file() for root in search_roots)
                self.assertTrue(
                    exists,
                    f"unresolved include {inc!r} in {path.name}",
                )

    def test_views_popup_lifetime_ui_and_keyboard_contracts(self) -> None:
        popup_h = POPUP_H.read_text(encoding="utf-8")
        popup_cc = POPUP_CC.read_text(encoding="utf-8")
        combined = popup_h + "\n" + popup_cc

        for needle in (
            "class BoringCommandPalettePopup : public views::TextfieldController",
            "class ActionDelegate",
            "boring_ui::kPopupCornerRadius",
            "boring_ui::kPopupCardRadius",
            "boring_ui::kPopupRowRadius",
            "boring_ui::CreateSatinPopupBackground(",
            "boring_ui::CreateTonalChipBackground(",
            "views::Textfield",
            "search_field_->SetController(this);",
            "search_field_->SetController(nullptr);",
            "cp::CategoryLabel(item.kind)",
            "item.shortcut_hint",
            "ui::VKEY_DOWN",
            "ui::VKEY_UP",
            "ui::VKEY_RETURN",
            "ui::VKEY_ESCAPE",
            "base::WeakPtr<views::Widget> owner_widget_;",
            "owner_widget_.get()",
            "ClearActionDelegate()",
            "base::WeakPtr<BoringCommandPalettePopup> self = weak_factory_.GetWeakPtr();",
            "weak_factory_.InvalidateWeakPtrs();",
            "DetachChildReferences();",
            "row_buttons_.clear();",
            "results_container_->RemoveAllChildViews();",
            "widget_.reset();",
            "delegate_.reset();",
            "METADATA_HEADER(PaletteRowButton, views::Button)",
            "BEGIN_METADATA(PaletteRowButton)",
        ):
            self.assertIn(needle, combined, needle)

        # Never hold owner widget as a raw_ptr.
        self.assertNotIn("raw_ptr<views::Widget>", combined)

        # BubbleDialogDelegate MUST be declared before Widget.
        self.assertLess(
            popup_h.index("std::unique_ptr<views::BubbleDialogDelegate> delegate_;"),
            popup_h.index("std::unique_ptr<views::Widget> widget_;"),
        )

        # Destructor MUST invalidate WeakPtrs, detach textfield controller &
        # child raw_ptrs, reset widget_, then reset delegate_.
        dtor_start = popup_cc.index(
            "BoringCommandPalettePopup::~BoringCommandPalettePopup()"
        )
        dtor_end = popup_cc.index("void BoringCommandPalettePopup::Show(")
        dtor = popup_cc[dtor_start:dtor_end]
        self.assertLess(
            dtor.index("weak_factory_.InvalidateWeakPtrs();"),
            dtor.index("search_field_->SetController(nullptr);"),
        )
        self.assertLess(
            dtor.index("search_field_->SetController(nullptr);"),
            dtor.index("DetachChildReferences();"),
        )
        self.assertLess(
            dtor.index("DetachChildReferences();"),
            dtor.index("widget_.reset();"),
        )
        self.assertLess(
            dtor.index("widget_.reset();"),
            dtor.index("delegate_.reset();"),
        )

        # row_buttons_ MUST be cleared before RemoveAllChildViews() to avoid
        # dangling raw_ptr during live result rebuilds.
        self.assertLess(
            popup_cc.index("row_buttons_.clear();"),
            popup_cc.index("results_container_->RemoveAllChildViews();"),
        )

    def test_clang_cl_strict_standalone_syntax_check(self) -> None:
        clang_cl = find_clang_cl()
        if not clang_cl:
            self.skipTest("clang-cl is not installed here")
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("Visual Studio 2022 headers are not installed here")

        env, _cl = _probe_cache._vcvars_env(vcvars)
        for src in (MODEL_CC, PROBE_CC):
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
                    f"clang-cl /Zs failed on {src.name}:\n{done.stdout}\n{done.stderr}",
                )

    def test_clang_cl_strict_chromium_159_headers_syntax_check(self) -> None:
        if not (CHROMIUM_159_OUT / "build.ninja").is_file():
            self.skipTest(f"Chromium 159 build.ninja not found in {CHROMIUM_159_OUT}")
        gen_include = find_chromium_159_gen_dir()
        if (
            gen_include is None
            and not (
                CHROMIUM_159_OUT
                / "gen"
                / "chrome"
                / "app"
                / "vector_icons"
                / "vector_icons.h"
            ).is_file()
        ):
            self.skipTest("Chromium 159 generated headers not present")

        targets = (
            (MODEL_CC, LIKE_COMPONENT_OBJ),
            (POPUP_CC, LIKE_VIEWS_OBJ),
        )
        base_cmds: dict[str, list[str]] = {}
        for src, like_obj in targets:
            with self.subTest(source=src.name):
                if like_obj not in base_cmds:
                    base_cmds[like_obj] = check_compile.ninja_command(
                        CHROMIUM_159_OUT, like_obj
                    )
                cmd = check_compile.retarget(base_cmds[like_obj], src.resolve(), None)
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
                    f"Chromium 159 clang-cl /Zs /WX failed on {src.name}:\n"
                    f"STDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
                )


if __name__ == "__main__":
    unittest.main()
