#!/usr/bin/env python3
"""Offline unit tests for multi-browser Chromium profile discovery.

Compiles the real production C++ rules in
components/boring/importer/chromium_profile_rules.cc into a small standalone
probe executable (importer_profiles_probe.cc) and tests detection, labels,
Opera single-root vs multi-profile layouts, deduplication, password/cookie
exclusion, path-traversal safety and missing-dir handling across Chrome,
Edge, Brave, Vivaldi, Opera, Opera GX and Chromium.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_importer_profiles.py
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
CORE = TESTS.parents[1]
IMPORTER = CORE / "components" / "boring" / "importer"
RULES_CC = IMPORTER / "chromium_profile_rules.cc"

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

import _probe_cache  # noqa: E402

ITEM_HISTORY = 1 << 0
ITEM_FAVORITES = 1 << 1
ITEM_COOKIES = 1 << 2
ITEM_PASSWORDS = 1 << 3
ITEM_SEARCH_ENGINES = 1 << 4
ITEM_AUTOFILL = 1 << 6


def make_temp_root() -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix="boring-importer-test-", dir=base)


def touch(path: Path, text: str = "{}") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def write_local_state(user_data: Path, info_cache: dict) -> None:
    user_data.mkdir(parents=True, exist_ok=True)
    data = {"profile": {"info_cache": info_cache}}
    (user_data / "Local State").write_text(json.dumps(data), encoding="utf-8")


class ImporterProfilesProbeTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.exe = _probe_cache.build_probe(
            "importer_profiles_probe",
            [TESTS / "importer_profiles_probe.cc", RULES_CC],
            include_dirs=[CORE],
        )

    def ask(self, *commands: str) -> list[str]:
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

    def discover(self, mapping: list[tuple[str, Path]]) -> list[dict[str, object]]:
        arg = "|".join(f"{bid}={path}" for bid, path in mapping)
        lines = self.ask(f"DISCOVER {arg}")
        self.assertTrue(lines and lines[-1] == "END", lines)
        rows = []
        for line in lines[:-1]:
            bid, name, label, items, source_path = line.split("|", 4)
            rows.append(
                {
                    "id": bid,
                    "name": name,
                    "label": label,
                    "items": int(items),
                    "path": source_path,
                }
            )
        return rows

    def test_known_browser_sources_table_and_layouts(self) -> None:
        lines = self.ask("SOURCES")
        self.assertEqual(lines[-1], "END")
        rows = [line.split("|") for line in lines[:-1]]
        expected = [
            [
                "chrome",
                "Google Chrome",
                "boring-import-chrome-dir",
                "local",
                r"Google\Chrome\User Data",
                "multi",
            ],
            [
                "edge",
                "Microsoft Edge",
                "boring-import-edge-dir",
                "local",
                r"Microsoft\Edge\User Data",
                "multi",
            ],
            [
                "brave",
                "Brave",
                "boring-import-brave-dir",
                "local",
                r"BraveSoftware\Brave-Browser\User Data",
                "multi",
            ],
            [
                "vivaldi",
                "Vivaldi",
                "boring-import-vivaldi-dir",
                "local",
                r"Vivaldi\User Data",
                "multi",
            ],
            [
                "opera",
                "Opera",
                "boring-import-opera-dir",
                "roaming",
                r"Opera Software\Opera Stable",
                "root_or_multi",
            ],
            [
                "opera_gx",
                "Opera GX",
                "boring-import-opera-gx-dir",
                "roaming",
                r"Opera Software\Opera GX Stable",
                "root_or_multi",
            ],
            [
                "chromium",
                "Chromium",
                "boring-import-chromium-dir",
                "local",
                r"Chromium\User Data",
                "multi",
            ],
        ]
        self.assertEqual(rows, expected)

    def test_detects_all_seven_browsers_with_clean_labels(self) -> None:
        with make_temp_root() as tmp:
            root = Path(tmp)

            # Chrome: two named profiles + AccountBookmarks on Profile 1.
            chrome = root / "Chrome" / "User Data"
            write_local_state(
                chrome,
                {
                    "Default": {"name": "Personal"},
                    "Profile 1": {"name": "Work"},
                },
            )
            touch(chrome / "Default" / "Bookmarks")
            touch(chrome / "Default" / "History")
            touch(chrome / "Default" / "Web Data")
            touch(chrome / "Profile 1" / "AccountBookmarks")

            # Edge: default profile without Local State.
            edge = root / "Edge" / "User Data"
            touch(edge / "Default" / "Bookmarks")
            touch(edge / "Default" / "History")

            # Brave: multi-profile with trimmed label.
            brave = root / "Brave" / "User Data"
            write_local_state(brave, {"Default": {"name": "  Daily  "}})
            touch(brave / "Default" / "Bookmarks")
            touch(brave / "Default" / "Web Data")

            # Vivaldi: fallback to folder key when Local State omits name.
            vivaldi = root / "Vivaldi" / "User Data"
            write_local_state(vivaldi, {"Profile 2": {}})
            touch(vivaldi / "Profile 2" / "History")

            # Opera: classic single-profile root layout.
            opera = root / "Opera Stable"
            touch(opera / "Bookmarks")
            touch(opera / "History")
            touch(opera / "Web Data")

            # Opera GX: classic single-profile root layout with stale Local State.
            opera_gx = root / "Opera GX Stable"
            write_local_state(opera_gx, {"Default": {"name": "Unused"}})
            touch(opera_gx / "Bookmarks")

            # Chromium: standard multi-profile layout.
            chromium = root / "Chromium" / "User Data"
            write_local_state(chromium, {"Default": {"name": "Dev"}})
            touch(chromium / "Default" / "Bookmarks")
            touch(chromium / "Default" / "History")
            touch(chromium / "Default" / "Web Data")

            found = self.discover(
                [
                    ("chrome", chrome),
                    ("edge", edge),
                    ("brave", brave),
                    ("vivaldi", vivaldi),
                    ("opera", opera),
                    ("opera_gx", opera_gx),
                    ("chromium", chromium),
                ]
            )
            summary = [(r["id"], r["name"], r["label"], r["items"]) for r in found]
            all_three = ITEM_FAVORITES | ITEM_HISTORY | ITEM_SEARCH_ENGINES
            self.assertEqual(
                summary,
                [
                    ("chrome", "Google Chrome", "Personal", all_three),
                    ("chrome", "Google Chrome", "Work", ITEM_FAVORITES),
                    (
                        "edge",
                        "Microsoft Edge",
                        "",
                        ITEM_FAVORITES | ITEM_HISTORY,
                    ),
                    (
                        "brave",
                        "Brave",
                        "Daily",
                        ITEM_FAVORITES | ITEM_SEARCH_ENGINES,
                    ),
                    ("vivaldi", "Vivaldi", "Profile 2", ITEM_HISTORY),
                    ("opera", "Opera", "", all_three),
                    ("opera_gx", "Opera GX", "", ITEM_FAVORITES),
                    ("chromium", "Chromium", "Dev", all_three),
                ],
            )

    def test_opera_multi_profile_and_hybrid_layouts(self) -> None:
        with make_temp_root() as tmp:
            root = Path(tmp)

            # Multi-profile Opera with no root files (Local State points to subdirs).
            opera_multi = root / "OperaMulti"
            write_local_state(
                opera_multi,
                {
                    "Default": {"name": "Main"},
                    "Profile 1": {"name": "Side"},
                },
            )
            touch(opera_multi / "Default" / "Bookmarks")
            touch(opera_multi / "Profile 1" / "History")

            # Hybrid Opera GX: root profile + extra subdir profile in Local State.
            opera_hybrid = root / "OperaGXHybrid"
            write_local_state(
                opera_hybrid,
                {
                    "Default": {"name": "MissingSubdir"},
                    "Profile 2": {"name": "Gaming"},
                },
            )
            touch(opera_hybrid / "Bookmarks")
            touch(opera_hybrid / "Profile 2" / "Web Data")

            found = self.discover([("opera", opera_multi), ("opera_gx", opera_hybrid)])
            self.assertEqual(
                [(r["id"], r["label"], r["items"]) for r in found],
                [
                    ("opera", "Main", ITEM_FAVORITES),
                    ("opera", "Side", ITEM_HISTORY),
                    ("opera_gx", "", ITEM_FAVORITES),
                    ("opera_gx", "Gaming", ITEM_SEARCH_ENGINES),
                ],
            )

    def test_opera_fallback_to_default_subdir_when_no_root_and_no_local_state(
        self,
    ) -> None:
        with make_temp_root() as tmp:
            opera = Path(tmp) / "OperaFallback"
            touch(opera / "Default" / "Bookmarks")
            found = self.discover([("opera", opera)])
            self.assertEqual(len(found), 1)
            self.assertEqual(found[0]["name"], "Opera")
            self.assertEqual(found[0]["label"], "")
            self.assertTrue(str(found[0]["path"]).endswith("Default"))

    def test_passwords_and_cookies_are_strictly_excluded(self) -> None:
        with make_temp_root() as tmp:
            root = Path(tmp)
            # Profile holding only Login Data and Cookies must not be detected.
            secret_only = root / "BraveSecretOnly"
            touch(secret_only / "Default" / "Login Data")
            touch(secret_only / "Default" / "Login Data For Account")
            touch(secret_only / "Default" / "Cookies")
            touch(secret_only / "Default" / "Network" / "Cookies")

            # Profile holding Bookmarks + Login Data + Cookies only advertises Favorites.
            mixed = root / "ChromeMixed"
            touch(mixed / "Default" / "Bookmarks")
            touch(mixed / "Default" / "Login Data")
            touch(mixed / "Default" / "Cookies")

            found = self.discover([("brave", secret_only), ("chrome", mixed)])
            self.assertEqual(len(found), 1)
            self.assertEqual(found[0]["id"], "chrome")
            items = int(found[0]["items"])
            self.assertEqual(items, ITEM_FAVORITES)
            self.assertEqual(items & ITEM_PASSWORDS, 0)
            self.assertEqual(items & ITEM_COOKIES, 0)
            self.assertEqual(items & ITEM_AUTOFILL, 0)

    def test_deduplicates_paths_and_disambiguates_identical_labels(self) -> None:
        with make_temp_root() as tmp:
            root = Path(tmp)

            # Case-variant duplicate folder keys in Local State collapse to one.
            chrome = root / "ChromeDup"
            write_local_state(
                chrome,
                {
                    "Default": {"name": "Alpha"},
                    "default": {"name": "Alpha Duplicate"},
                },
            )
            touch(chrome / "Default" / "Bookmarks")

            # Same directory passed under two browser switches is only emitted once.
            found = self.discover(
                [
                    ("chrome", chrome),
                    ("brave", Path(str(chrome).replace("\\", "/") + "/")),
                ]
            )
            self.assertEqual(len(found), 1)
            self.assertEqual(found[0]["id"], "chrome")

            # Distinct folders with the same display name get disambiguated.
            vivaldi = root / "VivaldiSameLabel"
            write_local_state(
                vivaldi,
                {
                    "Default": {"name": "Work"},
                    "Profile 1": {"name": "Work"},
                },
            )
            touch(vivaldi / "Default" / "Bookmarks")
            touch(vivaldi / "Profile 1" / "Bookmarks")
            found_v = self.discover([("vivaldi", vivaldi)])
            self.assertEqual(
                [r["label"] for r in found_v],
                ["Work (Default)", "Work (Profile 1)"],
            )

    def test_path_traversal_and_missing_dirs_are_safe(self) -> None:
        safe_answers = self.ask(
            "SAFE Default",
            "SAFE Profile 1",
            "SAFE ..",
            "SAFE .",
            "SAFE ../Outside",
            "SAFE sub\\dir",
            "SAFE sub/dir",
            "SAFE C:Default",
            "SAFE Default.",
            "SAFE Default ",
        )
        self.assertEqual(
            safe_answers, ["1", "1", "0", "0", "0", "0", "0", "0", "0", "0"]
        )

        with make_temp_root() as tmp:
            root = Path(tmp)
            # Local State tries to escape into ../Outside.
            chrome = root / "Chrome" / "User Data"
            outside = root / "Chrome" / "Outside"
            touch(outside / "Bookmarks")
            write_local_state(
                chrome,
                {
                    "../Outside": {"name": "Outside"},
                    "Default": {"name": "Inside"},
                },
            )
            touch(chrome / "Default" / "Bookmarks")

            # Missing directories, file-as-dir, and corrupt Local State.
            missing = root / "does-not-exist"
            not_a_dir = root / "plain-file.txt"
            touch(not_a_dir, "hello")
            corrupt_edge = root / "EdgeCorrupt"
            touch(corrupt_edge / "Local State", "{broken json")
            touch(corrupt_edge / "Default" / "History")

            found = self.discover(
                [
                    ("chrome", chrome),
                    ("brave", missing),
                    ("vivaldi", not_a_dir),
                    ("edge", corrupt_edge),
                    ("opera", root / "missing-opera"),
                    ("chromium", root / "missing-chromium"),
                ]
            )
            self.assertEqual(
                [(r["id"], r["label"], r["items"]) for r in found],
                [
                    ("chrome", "Inside", ITEM_FAVORITES),
                    ("edge", "", ITEM_HISTORY),
                ],
            )
            self.assertTrue(all("Outside" not in str(r["path"]) for r in found))

    def test_path_normalization_and_label_cleaning(self) -> None:
        n1, n2, n3 = self.ask(
            r"NORM C:\Users\Test\AppData\Local\Brave\Default\\",
            "NORM c:/users/test/appdata/local/brave/default/",
            r"NORM C:\Users\Test\AppData\Local\Brave\Default",
        )
        self.assertEqual(n1, n2)
        self.assertEqual(n2, n3)

        l1, l2 = self.ask(
            "LABEL   My Profile \t |Fallback",
            "LABEL    |Profile 3",
        )
        self.assertEqual(l1, "My Profile")
        self.assertEqual(l2, "Profile 3")


class ImporterSourceContractTest(unittest.TestCase):
    def test_chromium_profiles_wiring_and_security_assertions(self) -> None:
        cc = (IMPORTER / "chromium_profiles.cc").read_text(encoding="utf-8")
        self.assertIn(
            '#include "components/boring/importer/chromium_profile_rules.h"', cc
        )
        self.assertIn("base::DIR_ROAMING_APP_DATA", cc)
        self.assertIn("base::DIR_LOCAL_APP_DATA", cc)
        self.assertIn("user_data_importer::TYPE_CHROMIUM", cc)
        self.assertIn("user_data_importer::PASSWORDS) == 0", cc)
        self.assertIn("user_data_importer::COOKIES) == 0", cc)
        self.assertIn("user_data_importer::AUTOFILL_FORM_DATA) == 0", cc)
        self.assertIn("DiscoverAllProfiles(", cc)

    def test_build_gn_lists_profile_rules_sources(self) -> None:
        gn = (IMPORTER / "BUILD.gn").read_text(encoding="utf-8")
        for filename in (
            "chromium_profile_rules.cc",
            "chromium_profile_rules.h",
            "chromium_profiles.cc",
            "chromium_profiles.h",
        ):
            self.assertIn(f'"{filename}"', gn)

    def test_chromium_importer_reads_opera_custom_root_and_skips_trash(self) -> None:
        cc = (IMPORTER / "chromium_importer.cc").read_text(encoding="utf-8")
        self.assertIn('roots->FindDict("custom_root")', cc)
        self.assertIn('"userRoot"', cc)
        self.assertIn('"unsorted"', cc)
        self.assertNotIn('"trash"', cc)

    def test_no_em_dashes_in_importer_sources(self) -> None:
        for path in IMPORTER.iterdir():
            if path.is_file():
                self.assertNotIn("\u2014", path.read_text(encoding="utf-8"), str(path))


if __name__ == "__main__":
    unittest.main()
