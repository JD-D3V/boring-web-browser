#!/usr/bin/env python3
"""Offline tests for .githooks/pre-commit publish allowlist rules.

Usage:
  python -m pytest boring-core/tools/tests/test_pre_commit.py
"""

from __future__ import annotations

import unittest
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
PRE_COMMIT_PATH = REPO / ".githooks" / "pre-commit"


def load_pre_commit():
    loader = SourceFileLoader("boring_pre_commit", str(PRE_COMMIT_PATH))
    spec = spec_from_loader("boring_pre_commit", loader)
    assert spec is not None
    module = module_from_spec(spec)
    loader.exec_module(module)
    return module


PRE_COMMIT = load_pre_commit()


class PreCommitAllowlistTest(unittest.TestCase):
    def _entry(self, path: str, sha: str = "1" * 40) -> tuple[str, str, str]:
        return ("100644", sha, path)

    def test_published_markdown_files_are_allowed(self):
        allowed = [
            "README.md",
            "SECURITY.md",
            "security.md",
            "docs/portfolio/ARCHITECTURE.md",
            "docs/portfolio/SIGNING.md",
            "docs/download/notes.md",
            "boring-core/branding/BRANDING.md",
        ]
        entries = [self._entry(path) for path in allowed]
        self.assertEqual(PRE_COMMIT.check_blocked_paths(entries), [])

    def test_non_published_markdown_files_are_blocked(self):
        blocked = [
            "NOTES.md",
            "docs/SIGNING.md",
            "docs/release/SIGNING.md",
            "docs-local/plan.md",
            "packaging/README.md",
            "packaging/scoop/README.md",
            "boring-core/tools/NOTES.md",
        ]
        for path in blocked:
            with self.subTest(path=path):
                errors = PRE_COMMIT.check_blocked_paths([self._entry(path)])
                self.assertTrue(errors, f"expected {path} to be blocked")

    def test_local_scratch_folders_are_blocked(self):
        for path in (
            ".codex/notes.txt",
            ".claude/settings.json",
            "outputs/result.json",
            "docs-local/draft.txt",
        ):
            with self.subTest(path=path):
                errors = PRE_COMMIT.check_blocked_paths([self._entry(path)])
                self.assertTrue(errors, f"expected {path} to be blocked")

    def test_zero_byte_files_are_blocked_except_allowlist(self):
        empty = PRE_COMMIT.EMPTY_BLOB_SHA1
        self.assertEqual(
            PRE_COMMIT.check_zero_byte_files(
                REPO, [self._entry("pkg/__init__.py", empty)]
            ),
            [],
        )
        self.assertEqual(
            PRE_COMMIT.check_zero_byte_files(
                REPO, [self._entry("pkg/.gitkeep", empty)]
            ),
            [],
        )
        errors = PRE_COMMIT.check_zero_byte_files(
            REPO, [self._entry("SECURITY.md", empty)]
        )
        self.assertEqual(len(errors), 1)

    def test_security_and_signing_docs_exist_and_gitignore_allows_them(self):
        security = REPO / "SECURITY.md"
        signing = REPO / "docs" / "portfolio" / "SIGNING.md"
        self.assertTrue(security.is_file())
        self.assertGreater(security.stat().st_size, 0)
        self.assertTrue(signing.is_file())
        self.assertGreater(signing.stat().st_size, 0)

        gitignore_lines = [
            line.strip()
            for line in (REPO / ".gitignore").read_text(encoding="utf-8").splitlines()
        ]
        self.assertIn("!/SECURITY.md", gitignore_lines)
        self.assertIn("!/docs/portfolio/**", gitignore_lines)


if __name__ == "__main__":
    unittest.main()
