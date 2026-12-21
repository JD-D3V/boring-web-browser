#!/usr/bin/env python3
"""Offline tests for make_winget.py and committed WinGet manifests.

Usage:
  python -m pytest boring-core/tools/tests/test_make_winget.py
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
REPO = TOOLS.parents[1]
sys.path.insert(0, str(TOOLS))

import make_winget  # noqa: E402

PACKAGE = REPO / "packaging" / "winget" / "manifests" / "j" / "JD-D3V" / "BoringBrowser"
NEW = "160.0.8200.10.1"
NAME = f"BoringBrowser_{NEW}_installer_x64.exe"


def field(text: str, key: str) -> str:
    """Return the value of the one `key:` line in a manifest."""
    values = [
        line.split(":", 1)[1].strip()
        for line in text.splitlines()
        if line.strip().startswith(key + ":")
    ]
    assert len(values) == 1, (key, values)
    return values[0]


def has_field(text: str, key: str) -> bool:
    return any(line.strip().startswith(key + ":") for line in text.splitlines())


class MakeWingetTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.manifests = self.root / "manifests"
        self.package = self.manifests / "j" / "JD-D3V" / "BoringBrowser"
        self.template = make_winget.newest_manifest_dir(PACKAGE)
        shutil.copytree(self.template, self.package / self.template.name)

        self.release = self.root / "release"
        self.release.mkdir()
        self.payload = b"not a real installer"
        self.sha = hashlib.sha256(self.payload).hexdigest()
        (self.release / NAME).write_bytes(self.payload)
        (self.release / "SHA256SUMS.txt").write_text(
            f"{self.sha}  {NAME}\n", encoding="utf-8"
        )

    def run_tool(self, *args: str) -> tuple[int, str]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            code = make_winget.main(["--manifests", str(self.manifests), *args])
        return code, buf.getvalue()

    def run_release(self, *extra: str) -> tuple[int, str]:
        return self.run_tool("--release-dir", str(self.release), *extra)

    def read(self, version: str, suffix: str) -> str:
        name = f"JD-D3V.BoringBrowser{suffix}.yaml"
        return (self.package / version / name).read_text(encoding="utf-8")

    def test_new_version_gets_its_own_folder_with_url_and_hash(self):
        code, output = self.run_release()
        self.assertEqual(code, 0, output)
        installer = self.read(NEW, ".installer")
        self.assertEqual(field(installer, "PackageVersion"), NEW)
        self.assertEqual(field(installer, "InstallerSha256"), self.sha.upper())
        self.assertEqual(
            field(installer, "InstallerUrl"),
            "https://github.com/JD-D3V/boring-web-browser/releases/download/"
            f"v{NEW}/{NAME}",
        )
        # The uninstall entry carries Chromium's 4-part version only.
        self.assertEqual(field(installer, "DisplayVersion"), "160.0.8200.10")
        # A new version does not inherit the previous version's ReleaseDate.
        self.assertFalse(has_field(installer, "ReleaseDate"))
        locale = self.read(NEW, ".locale.en-US")
        self.assertEqual(field(locale, "PackageVersion"), NEW)
        self.assertEqual(
            field(locale, "ReleaseNotesUrl"),
            f"https://github.com/JD-D3V/boring-web-browser/releases/tag/v{NEW}",
        )
        self.assertEqual(field(self.read(NEW, ""), "PackageVersion"), NEW)
        # Comments in the template survive.
        self.assertIn("# Per-user install", installer)
        # The template folder is left as it was.
        old = self.read(self.template.name, ".installer")
        self.assertEqual(field(old, "PackageVersion"), self.template.name)

    def test_rebuilt_release_refills_only_the_hash(self):
        name = f"BoringBrowser_{self.template.name}_installer_x64.exe"
        (self.release / NAME).rename(self.release / name)
        (self.release / "SHA256SUMS.txt").write_text(
            f"{self.sha}  {name}\n", encoding="utf-8"
        )
        before = self.read(self.template.name, ".installer")
        code, output = self.run_release()
        self.assertEqual(code, 0, output)
        after = self.read(self.template.name, ".installer")
        self.assertEqual(field(after, "InstallerSha256"), self.sha.upper())
        changed = [
            (a, b)
            for a, b in zip(before.splitlines(), after.splitlines(), strict=True)
            if a != b
        ]
        self.assertEqual(len(changed), 1, changed)

    def test_release_date_is_written_and_replaced_cleanly(self):
        code, output = self.run_release("--release-date", "2026-12-20")
        self.assertEqual(code, 0, output)
        self.assertEqual(
            field(self.read(NEW, ".installer"), "ReleaseDate"), "2026-12-20"
        )
        # Given again, it replaces the date rather than adding a second one.
        code, output = self.run_release("--release-date", "2026-12-21")
        self.assertEqual(code, 0, output)
        self.assertEqual(
            field(self.read(NEW, ".installer"), "ReleaseDate"), "2026-12-21"
        )

    def test_checksums_mode_reads_version_and_hash_without_installer(self):
        sums = self.root / "SHA256SUMS.txt"
        zip_name = f"BoringBrowser_{NEW}_windows_x64.zip"
        sums.write_text(
            f"{'a' * 64}  {zip_name}\n{self.sha}  {NAME}\n", encoding="utf-8"
        )
        code, output = self.run_tool(
            "--checksums", str(sums), "--release-date", "2026-12-22"
        )
        self.assertEqual(code, 0, output)
        installer = self.read(NEW, ".installer")
        self.assertEqual(field(installer, "PackageVersion"), NEW)
        self.assertEqual(field(installer, "InstallerSha256"), self.sha.upper())
        self.assertEqual(field(installer, "ReleaseDate"), "2026-12-22")

    def test_explicit_version_and_sha256_mode(self):
        code, output = self.run_tool(
            "--version",
            NEW,
            "--sha256",
            self.sha.lower(),
            "--release-date",
            "2026-12-23",
        )
        self.assertEqual(code, 0, output)
        installer = self.read(NEW, ".installer")
        self.assertEqual(field(installer, "PackageVersion"), NEW)
        self.assertEqual(field(installer, "InstallerSha256"), self.sha.upper())
        self.assertEqual(field(installer, "DisplayVersion"), "160.0.8200.10")
        self.assertEqual(field(installer, "ReleaseDate"), "2026-12-23")

    def test_from_repo_mode_reads_upstream_version_and_release_header(self):
        upstream = self.root / "UPSTREAM_VERSION"
        upstream.write_text("# comment\n160.0.8200.10-1.1\n", encoding="utf-8")
        header = self.root / "boring_release.h"
        header.write_text(
            "namespace boring {\ninline constexpr int kBoringRelease = 2;\n}\n",
            encoding="utf-8",
        )
        code, output = self.run_tool(
            "--from-repo",
            "--sha256",
            self.sha,
            "--upstream-version",
            str(upstream),
            "--release-header",
            str(header),
        )
        self.assertEqual(code, 0, output)
        expected = "160.0.8200.10.2"
        installer = self.read(expected, ".installer")
        self.assertEqual(field(installer, "PackageVersion"), expected)
        self.assertEqual(field(installer, "DisplayVersion"), "160.0.8200.10")
        self.assertEqual(field(installer, "InstallerSha256"), self.sha.upper())

    def test_refuses_a_hash_that_disagrees_with_sha256sums(self):
        (self.release / "SHA256SUMS.txt").write_text(
            f"{'0' * 64}  {NAME}\n", encoding="utf-8"
        )
        code, _ = self.run_release()
        self.assertNotEqual(code, 0)
        self.assertFalse((self.package / NEW).exists())

    def test_refuses_when_sha256sums_is_missing(self):
        (self.release / "SHA256SUMS.txt").unlink()
        code, _ = self.run_release()
        self.assertNotEqual(code, 0)
        self.assertFalse((self.package / NEW).exists())

    def test_refuses_two_installers(self):
        other = "BoringBrowser_160.0.8200.11.1_installer_x64.exe"
        (self.release / other).write_bytes(b"x")
        code, _ = self.run_release()
        self.assertNotEqual(code, 0)

    def test_refuses_bad_inputs(self):
        self.assertNotEqual(self.run_release("--release-date", "20 Dec")[0], 0)
        self.assertNotEqual(
            self.run_tool("--version", "159.0", "--sha256", self.sha)[0], 0
        )
        self.assertNotEqual(
            self.run_tool("--version", NEW, "--sha256", "not-hex")[0], 0
        )
        self.assertNotEqual(self.run_tool("--sha256", self.sha)[0], 0)
        self.assertNotEqual(self.run_release("--version", "160.0.8200.99.1")[0], 0)


class CommittedManifestTest(unittest.TestCase):
    def test_all_committed_folders_are_internally_consistent(self):
        folders = [p for p in PACKAGE.iterdir() if p.is_dir()]
        self.assertTrue(folders)
        for folder in folders:
            chromium = folder.name.rsplit(".", 1)[0]
            for suffix in ("", ".installer", ".locale.en-US"):
                path = folder / f"JD-D3V.BoringBrowser{suffix}.yaml"
                self.assertTrue(path.is_file(), path)
                text = path.read_text(encoding="utf-8")
                self.assertEqual(field(text, "PackageVersion"), folder.name, path)
                self.assertEqual(
                    field(text, "PackageIdentifier"), "JD-D3V.BoringBrowser", path
                )
                if suffix == ".installer":
                    self.assertIn(f"/v{folder.name}/", field(text, "InstallerUrl"))
                    self.assertEqual(field(text, "DisplayVersion"), chromium)
                    self.assertRegex(field(text, "InstallerSha256"), r"^[0-9A-F]{64}$")
                if suffix == ".locale.en-US":
                    self.assertTrue(
                        field(text, "ReleaseNotesUrl").endswith(f"/v{folder.name}")
                    )

    def test_newest_manifest_matches_repo_version_and_readme_sha256(self):
        expected_version = make_winget.read_repo_version()
        newest = make_winget.newest_manifest_dir(PACKAGE)
        self.assertEqual(newest.name, expected_version)

        installer = (newest / "JD-D3V.BoringBrowser.installer.yaml").read_text(
            encoding="utf-8"
        )
        self.assertEqual(field(installer, "ManifestVersion"), "1.28.0")
        self.assertEqual(field(installer, "Publisher"), "JD")

        readme = (REPO / "README.md").read_text(encoding="utf-8")
        match = re.search(r"Installer SHA-256:\s*`([0-9a-fA-F]{64})`", readme)
        self.assertIsNotNone(match, "README.md must list Installer SHA-256")
        assert match is not None
        self.assertEqual(field(installer, "InstallerSha256"), match.group(1).upper())


if __name__ == "__main__":
    unittest.main()
