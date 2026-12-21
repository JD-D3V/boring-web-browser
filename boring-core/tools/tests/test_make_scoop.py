#!/usr/bin/env python3
"""Offline tests for packaging/scoop/make_scoop.py and its Scoop template.

Usage:
  python -m pytest boring-core/tools/tests/test_make_scoop.py
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SCOOP_DIR = REPO / "packaging" / "scoop"
sys.path.insert(0, str(SCOOP_DIR))

import make_scoop  # noqa: E402

NEW = "160.0.8200.10.1"
ZIP_NAME = f"BoringBrowser_{NEW}_windows_x64.zip"
INSTALLER_NAME = f"BoringBrowser_{NEW}_installer_x64.exe"


class MakeScoopTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.out = self.root / "boring-browser.json"
        self.release = self.root / "release"
        self.release.mkdir()
        self.payload = b"fake portable zip payload"
        self.sha = hashlib.sha256(self.payload).hexdigest()
        (self.release / ZIP_NAME).write_bytes(self.payload)
        (self.release / "SHA256SUMS.txt").write_text(
            f"{'b' * 64}  {INSTALLER_NAME}\n{self.sha}  {ZIP_NAME}\n",
            encoding="utf-8",
        )

    def run_tool(self, *args: str) -> tuple[int, str]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            code = make_scoop.main(["--out", str(self.out), *args])
        return code, buf.getvalue()

    def load_out(self) -> dict:
        return json.loads(self.out.read_text(encoding="utf-8"))

    def test_release_dir_generates_valid_scoop_manifest(self):
        code, output = self.run_tool("--release-dir", str(self.release))
        self.assertEqual(code, 0, output)
        data = self.load_out()
        self.assertEqual(data["version"], NEW)
        arch64 = data["architecture"]["64bit"]
        self.assertEqual(
            arch64["url"],
            "https://github.com/JD-D3V/boring-web-browser/releases/download/"
            f"v{NEW}/{ZIP_NAME}",
        )
        self.assertEqual(arch64["hash"], self.sha.lower())
        self.assertEqual(arch64["extract_dir"], f"BoringBrowser_{NEW}_windows_x64")
        self.assertEqual(data["bin"], [["chrome.exe", "boring-browser"]])
        self.assertEqual(data["shortcuts"], [["chrome.exe", "Boring Browser"]])
        raw = self.out.read_text(encoding="utf-8")
        self.assertNotIn("__VERSION__", raw)
        self.assertNotIn("__SHA256__", raw)

    def test_checksums_mode_picks_portable_zip_entry(self):
        code, output = self.run_tool(
            "--checksums", str(self.release / "SHA256SUMS.txt")
        )
        self.assertEqual(code, 0, output)
        data = self.load_out()
        self.assertEqual(data["version"], NEW)
        self.assertEqual(data["architecture"]["64bit"]["hash"], self.sha.lower())

    def test_explicit_version_and_sha256_normalizes_hash_to_lowercase(self):
        code, output = self.run_tool("--version", NEW, "--sha256", self.sha.upper())
        self.assertEqual(code, 0, output)
        data = self.load_out()
        self.assertEqual(data["version"], NEW)
        self.assertEqual(data["architecture"]["64bit"]["hash"], self.sha.lower())

    def test_from_repo_reads_upstream_version_and_release_header(self):
        upstream = self.root / "UPSTREAM_VERSION"
        upstream.write_text("# comment\n160.0.8200.10-1.1\n", encoding="utf-8")
        header = self.root / "boring_release.h"
        header.write_text(
            "namespace boring {\ninline constexpr int kBoringRelease = 3;\n}\n",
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
        data = self.load_out()
        self.assertEqual(data["version"], "160.0.8200.10.3")
        self.assertEqual(
            data["architecture"]["64bit"]["extract_dir"],
            "BoringBrowser_160.0.8200.10.3_windows_x64",
        )

    def test_refuses_missing_or_mismatched_sha256sums(self):
        (self.release / "SHA256SUMS.txt").write_text(
            f"{'0' * 64}  {ZIP_NAME}\n", encoding="utf-8"
        )
        self.assertNotEqual(self.run_tool("--release-dir", str(self.release))[0], 0)
        self.assertFalse(self.out.exists())

        (self.release / "SHA256SUMS.txt").unlink()
        self.assertNotEqual(self.run_tool("--release-dir", str(self.release))[0], 0)
        self.assertFalse(self.out.exists())

    def test_refuses_bad_arguments_and_two_zips(self):
        self.assertNotEqual(
            self.run_tool("--version", "159.0", "--sha256", self.sha)[0], 0
        )
        self.assertNotEqual(self.run_tool("--version", NEW, "--sha256", "xyz")[0], 0)
        self.assertNotEqual(self.run_tool("--sha256", self.sha)[0], 0)
        self.assertNotEqual(
            self.run_tool(
                "--release-dir", str(self.release), "--version", "160.0.8200.99.1"
            )[0],
            0,
        )
        other = self.release / "BoringBrowser_160.0.8200.11.1_windows_x64.zip"
        other.write_bytes(b"second zip")
        self.assertNotEqual(self.run_tool("--release-dir", str(self.release))[0], 0)


class CommittedScoopTemplateTest(unittest.TestCase):
    def test_template_has_required_scoop_fields_and_renders_for_repo_version(self):
        template = json.loads(make_scoop.DEFAULT_TEMPLATE.read_text(encoding="utf-8"))
        self.assertIn("$schema", template)
        self.assertEqual(
            template["homepage"], "https://jd-d3v.github.io/boring-web-browser/"
        )
        self.assertEqual(
            template["checkver"]["github"],
            "https://github.com/JD-D3V/boring-web-browser",
        )
        autoupdate64 = template["autoupdate"]["architecture"]["64bit"]
        self.assertIn("$version", autoupdate64["url"])
        self.assertIn("$version", autoupdate64["extract_dir"])
        self.assertEqual(autoupdate64["hash"]["url"], "$baseurl/SHA256SUMS.txt")

        version = make_scoop.read_repo_version()
        rendered = make_scoop.render_manifest(
            make_scoop.DEFAULT_TEMPLATE, version, "a" * 64
        )
        self.assertEqual(rendered["version"], version)
        self.assertIn(
            f"/v{version}/BoringBrowser_{version}_windows_x64.zip",
            rendered["architecture"]["64bit"]["url"],
        )


if __name__ == "__main__":
    unittest.main()
