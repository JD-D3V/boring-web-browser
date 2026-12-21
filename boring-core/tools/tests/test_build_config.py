#!/usr/bin/env python3
"""Offline unit tests for build_config.py and workflow version independence."""

from __future__ import annotations

import contextlib
import io
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
REPO = TOOLS.parents[1]
WORKFLOWS = REPO / ".github" / "workflows"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import build_config  # noqa: E402


class BuildConfigTest(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.root = Path(self._dir.name)
        self.upstream = self.root / "UPSTREAM_VERSION"
        self.upstream.write_text(
            "# tracked upstream version\n"
            "159.0.8154.58-1.1\n"
            "# commit c1ce31f871301152b3f3bd7b298fbdd1bcc03add\n"
            "# tree E:\\ung-159-58\n",
            encoding="utf-8",
        )
        self.header = self.root / "boring_release.h"
        self.header.write_text(
            "namespace boring {\ninline constexpr int kBoringRelease = 2;\n}\n",
            encoding="utf-8",
        )

    def test_resolves_defaults_from_upstream_version(self):
        cfg = build_config.resolve_config(
            self.upstream,
            release_header=self.header,
            include_release_version=True,
        )
        self.assertEqual(cfg["UPSTREAM_TAG"], "159.0.8154.58-1.1")
        self.assertEqual(cfg["UPSTREAM_CHROMIUM"], "159.0.8154.58")
        self.assertEqual(cfg["CHROMIUM_MAJOR"], "159")
        self.assertEqual(cfg["PATCH_SET"], "159")
        self.assertEqual(cfg["UNG"], r"E:\ung-159-58")
        self.assertEqual(cfg["BORING_ROOT"], r"E:\ung-159-58")
        self.assertEqual(cfg["UNG_SRC"], r"E:\ung-159-58\build\src")
        self.assertEqual(cfg["BORING_SRC"], r"E:\ung-159-58\build\src")
        self.assertEqual(cfg["OUT"], r"E:\ung-159-58\build\src\out\Default")
        self.assertEqual(cfg["BORING_OUT"], r"E:\ung-159-58\build\src\out\Default")
        self.assertEqual(cfg["BORING_JOBLOCK"], r"E:\ung-159-58\boring-build.lock")
        self.assertEqual(cfg["VERSION"], "159.0.8154.58.2")

    def test_real_repo_upstream_version_and_header_resolve(self):
        cfg = build_config.resolve_config(include_release_version=True)
        self.assertRegex(cfg["UPSTREAM_TAG"], build_config.TAG_RE)
        self.assertRegex(cfg["PATCH_SET"], r"^\d+$")
        self.assertTrue(cfg["UNG_SRC"].endswith(r"\build\src"))
        self.assertTrue(cfg["BORING_OUT"].endswith(r"\build\src\out\Default"))
        self.assertTrue(cfg["BORING_JOBLOCK"].endswith(r"\boring-build.lock"))
        self.assertRegex(cfg["VERSION"], build_config.VERSION_RE)

    def test_overrides_take_precedence_and_normalize_windows_slashes(self):
        cfg = build_config.resolve_config(
            self.upstream,
            build_tree="D:/custom/ung-160-1/",
            patch_set="160",
            version="160.0.8200.1.1-beta",
            release_header=self.header,
            include_release_version=True,
        )
        self.assertEqual(cfg["UNG"], r"D:\custom\ung-160-1")
        self.assertEqual(cfg["UNG_SRC"], r"D:\custom\ung-160-1\build\src")
        self.assertEqual(
            cfg["BORING_OUT"], r"D:\custom\ung-160-1\build\src\out\Default"
        )
        self.assertEqual(
            cfg["BORING_JOBLOCK"], r"D:\custom\ung-160-1\boring-build.lock"
        )
        self.assertEqual(cfg["PATCH_SET"], "160")
        self.assertEqual(cfg["VERSION"], "160.0.8200.1.1-beta")

    def test_blank_overrides_fall_back_to_tracked_defaults(self):
        cfg = build_config.resolve_config(
            self.upstream,
            build_tree="   ",
            patch_set="",
            version=" ",
            release_header=self.header,
            include_release_version=True,
        )
        self.assertEqual(cfg["UNG"], r"E:\ung-159-58")
        self.assertEqual(cfg["PATCH_SET"], "159")
        self.assertEqual(cfg["VERSION"], "159.0.8154.58.2")

    def test_missing_tree_without_override_is_refused(self):
        self.upstream.write_text("159.0.8154.58-1.1\n", encoding="utf-8")
        with self.assertRaises(build_config.ConfigError):
            build_config.resolve_config(self.upstream)
        cfg = build_config.resolve_config(self.upstream, build_tree=r"E:\ung-159-112")
        self.assertEqual(cfg["UNG"], r"E:\ung-159-112")

    def test_unsafe_and_malformed_overrides_are_refused(self):
        bad_trees = [
            r"E:\ung-159 & whoami",
            r"E:\ung-159\..\evil",
            "relative\\ung-159",
            "E:\\",
            "E:\\ung\nFOO=bar",
            "E:\\%TEMP%\\ung",
            "E:\\$env:TEMP\\ung",
        ]
        for bad in bad_trees:
            with (
                self.subTest(bad_tree=bad),
                self.assertRaises(build_config.ConfigError),
            ):
                build_config.resolve_config(self.upstream, build_tree=bad)

        for bad_ps in ("159-beta", "../159", "159 && echo", "abc"):
            with (
                self.subTest(bad_patch_set=bad_ps),
                self.assertRaises(build_config.ConfigError),
            ):
                build_config.resolve_config(self.upstream, patch_set=bad_ps)

        for bad_ver in ("159.0.8154.58", "159.0.8154.58.1;rm", "v159.0.8154.58.1"):
            with (
                self.subTest(bad_version=bad_ver),
                self.assertRaises(build_config.ConfigError),
            ):
                build_config.resolve_config(
                    self.upstream,
                    version=bad_ver,
                    include_release_version=True,
                )

    def test_cli_writes_env_and_github_output_and_json(self):
        env_file = self.root / "github_env"
        out_file = self.root / "github_output"
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = build_config.main(
                [
                    "--upstream-version",
                    str(self.upstream),
                    "--release-header",
                    str(self.header),
                    "--include-release-version",
                    "--env-out",
                    str(env_file),
                    "--github-output",
                    str(out_file),
                    "--json",
                ]
            )
        self.assertEqual(code, 0)
        parsed = json.loads(stdout.getvalue())
        self.assertEqual(parsed["UNG"], r"E:\ung-159-58")
        self.assertEqual(parsed["VERSION"], "159.0.8154.58.2")

        env_text = env_file.read_text(encoding="utf-8")
        self.assertIn("UNG=E:\\ung-159-58\n", env_text)
        self.assertIn("PATCH_SET=159\n", env_text)
        self.assertIn("VERSION=159.0.8154.58.2\n", env_text)

        out_text = out_file.read_text(encoding="utf-8")
        self.assertIn("ung=E:\\ung-159-58\n", out_text)
        self.assertIn("patch_set=159\n", out_text)
        self.assertIn("version=159.0.8154.58.2\n", out_text)

    def test_cli_returns_config_error_on_bad_input(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code = build_config.main(
                [
                    "--upstream-version",
                    str(self.upstream),
                    "--patch-set",
                    "not-a-number",
                ]
            )
        self.assertEqual(code, build_config.CONFIG_ERROR)
        self.assertIn("build_config:", stderr.getvalue())


class WorkflowContractTest(unittest.TestCase):
    def _read_workflow(self, name: str) -> str:
        path = WORKFLOWS / name
        self.assertTrue(path.is_file(), f"missing workflow {path}")
        return path.read_text(encoding="utf-8")

    def test_build_and_release_workflows_have_no_hardcoded_158_tree(self):
        for name in ("build.yml", "release.yml"):
            text = self._read_workflow(name)
            with self.subTest(workflow=name):
                self.assertNotIn("ung-158", text)
                self.assertNotIn("--patch-set 158", text)
                self.assertNotIn("158.0.8127.107", text)
                self.assertIn("boring-core\\tools\\build_config.py", text)
                self.assertIn("build_tree:", text)
                self.assertIn("patch_set:", text)
                # Ensure string overrides are passed via env:, never directly
                # interpolated inside shell run blocks.
                self.assertIn("INPUT_BUILD_TREE: ${{ inputs.build_tree }}", text)
                self.assertIn("INPUT_PATCH_SET: ${{ inputs.patch_set }}", text)
                for line in text.splitlines():
                    if re.search(
                        r"\$\{\{\s*inputs\.(?:build_tree|patch_set|version)\b", line
                    ):
                        self.assertRegex(line.strip(), r"^INPUT_[A-Z_]+:\s*\$\{\{")

    def test_build_workflow_keeps_least_privilege_permissions(self):
        text = self._read_workflow("build.yml")
        self.assertIn("contents: read", text)
        self.assertNotIn("contents: write", text)
        self.assertNotIn("id-token: write", text)
        self.assertNotIn("attestations: write", text)
        self.assertIn(r"${{ env.UNG }}\build\*_installer_x64.exe", text)

    def test_release_workflow_has_slsa_provenance_and_keeps_signing_and_draft_checks(
        self,
    ):
        text = self._read_workflow("release.yml")
        # Permissions for draft release + SLSA build provenance.
        self.assertIn("contents: write", text)
        self.assertIn("id-token: write", text)
        self.assertIn("attestations: write", text)

        # Pinned attestation action with public-repo guard and finalized dist subjects.
        self.assertRegex(
            text, r"uses:\s+actions/attest-build-provenance@[0-9a-f]{40}\b"
        )
        self.assertIn("github.event.repository.visibility == 'public'", text)
        self.assertIn(
            "dist/BoringBrowser_${{ env.BORING_VERSION }}_installer_x64.exe", text
        )
        self.assertIn(
            "dist/BoringBrowser_${{ env.BORING_VERSION }}_windows_x64.zip", text
        )
        self.assertIn("dist/SHA256SUMS.txt", text)

        # Ordering: sign -> verify -> rename -> appcast -> attest -> draft release.
        idx_sign = text.index("- name: Sign the installer")
        idx_verify = text.index("- name: Check the signatures")
        idx_rename = text.index(
            "- name: Name the release files and write the checksums"
        )
        idx_appcast = text.index("- name: Sign the update and write the feed")
        idx_attest = text.index("- name: Attest SLSA build provenance")
        idx_draft = text.index("- name: Make the draft release")
        self.assertLess(idx_sign, idx_verify)
        self.assertLess(idx_verify, idx_rename)
        self.assertLess(idx_rename, idx_appcast)
        self.assertLess(idx_appcast, idx_attest)
        self.assertLess(idx_attest, idx_draft)
        self.assertIn("--draft --prerelease", text)
        self.assertIn("--require-signature", text)


if __name__ == "__main__":
    unittest.main()
