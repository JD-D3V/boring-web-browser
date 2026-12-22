#!/usr/bin/env python3
"""Offline CI workflow, ruff B008, and Windows clang-cl _CL_ hygiene tests.

Verifies:
  1. Every workflow under `.github/workflows/` parses cleanly as YAML.
  2. No workflow references forbidden contexts (`runner.*`, `steps.*`, `job.*`,
     `env.*`) inside top-level `env:` or job-level `jobs.<id>.env:` blocks, and
     `signpath-verify.yml` defines its temp paths at step scope with intact
     Windows backslashes.
  3. Zero ruff `B008` (non-immutable function call in default argument) issues
     lurk in `boring-core/tools/` (guarding against local ruff vs pinned CI
     `ruff==0.16.5` drift), and `make_scorecard.evaluate_scorecard` handles
     `targets=None` identically to `ScorecardTargets()`.
  4. `.github/workflows/tests.yml` and `boring-core/tools/tests/conftest.py`
     configure `_CL_=/D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH` for Windows
     `clang-cl` / MSVC STL1000 compatibility, verified with a real `clang-cl`
     `/Zs /WX` probe when `clang-cl` and Visual Studio headers are installed.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_ci_workflow_hygiene.py
"""

from __future__ import annotations

import ast
import fnmatch
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover - PyYAML is installed in CI and locally
    yaml = None

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
REPO = CORE.parent
WORKFLOWS_DIR = REPO / ".github" / "workflows"
RUFF_TOML = REPO / "ruff.toml"

CHROMIUM_SRC = Path(os.environ.get("BORING_CHROMIUM_SRC", r"E:\ung-159-112\build\src"))
CHROMIUM_CLANG_CL = (
    CHROMIUM_SRC
    / "third_party"
    / "llvm-build"
    / "Release+Asserts"
    / "bin"
    / "clang-cl.exe"
)

if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

import _probe_cache  # noqa: E402
import conftest  # noqa: E402
import make_scorecard  # noqa: E402

# Contexts forbidden by GitHub Actions in workflow-level and job-level `env:`.
FORBIDDEN_JOB_ENV_CONTEXT_RE = re.compile(
    r"\$\{\{[^}]*\b(runner|steps|job|env)\.",
    re.IGNORECASE,
)

# Immutable builtin calls exempted by flake8-bugbear / ruff B008.
B008_IMMUTABLE_BUILTINS = frozenset(
    {
        "bool",
        "bytes",
        "complex",
        "float",
        "frozenset",
        "int",
        "range",
        "slice",
        "str",
        "tuple",
    }
)

EM_DASH_RE = re.compile(r"\u2014|&mdash;|&#8212;|&#x2014;", re.IGNORECASE)


def _find_clang_cl() -> str | None:
    if CHROMIUM_CLANG_CL.is_file():
        return str(CHROMIUM_CLANG_CL)
    return shutil.which("clang-cl")


def _make_temp_dir(prefix: str) -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix=prefix, dir=base)


def _load_ruff_excludes() -> list[str]:
    if not RUFF_TOML.is_file():
        return []
    parsed = tomllib.loads(RUFF_TOML.read_text(encoding="utf-8"))
    excludes = parsed.get("extend-exclude", [])
    return [str(pat) for pat in excludes if isinstance(pat, str)]


def _is_ruff_excluded(rel_posix: str, excludes: list[str]) -> bool:
    return any(fnmatch.fnmatch(rel_posix, pat) for pat in excludes)


def _is_immutable_b008_call(call: ast.Call) -> bool:
    return isinstance(call.func, ast.Name) and call.func.id in B008_IMMUTABLE_BUILTINS


def _find_b008_violations(py_path: Path, rel_label: str) -> list[str]:
    tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=rel_label)
    hits: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        defaults = list(node.args.defaults) + [
            d for d in node.args.kw_defaults if d is not None
        ]
        for default_expr in defaults:
            for sub in ast.walk(default_expr):
                if isinstance(sub, ast.Call) and not _is_immutable_b008_call(sub):
                    hits.append(
                        f"{rel_label}:{sub.lineno}:{sub.col_offset}: "
                        f"{node.name} default calls {ast.unparse(sub)}"
                    )
    return hits


class CiWorkflowHygieneTest(unittest.TestCase):
    def test_all_github_workflows_parse_as_valid_yaml(self) -> None:
        if yaml is None:
            self.skipTest("PyYAML is not installed")
        workflow_files = sorted(
            p
            for p in WORKFLOWS_DIR.iterdir()
            if p.is_file() and p.suffix.lower() in {".yml", ".yaml"}
        )
        self.assertGreater(len(workflow_files), 0, "no workflow files found")

        for wf in workflow_files:
            with self.subTest(workflow=wf.name):
                parsed = yaml.safe_load(wf.read_text(encoding="utf-8"))
                self.assertIsInstance(parsed, dict)
                triggers = parsed.get(True) if True in parsed else parsed.get("on")
                self.assertIsNotNone(triggers, f"{wf.name} is missing 'on:' triggers")
                jobs = parsed.get("jobs")
                self.assertIsInstance(jobs, dict)
                self.assertGreater(len(jobs), 0, f"{wf.name} defines zero jobs")

    def test_no_forbidden_context_in_workflow_or_job_level_env(self) -> None:
        if yaml is None:
            self.skipTest("PyYAML is not installed")
        workflow_files = sorted(
            p
            for p in WORKFLOWS_DIR.iterdir()
            if p.is_file() and p.suffix.lower() in {".yml", ".yaml"}
        )
        violations: list[str] = []

        for wf in workflow_files:
            parsed = yaml.safe_load(wf.read_text(encoding="utf-8"))
            self.assertIsInstance(parsed, dict)

            top_env = parsed.get("env") or {}
            if isinstance(top_env, dict):
                for key, val in top_env.items():
                    if isinstance(val, str) and FORBIDDEN_JOB_ENV_CONTEXT_RE.search(
                        val
                    ):
                        violations.append(f"{wf.name} env.{key}: {val!r}")

            for job_id, job in (parsed.get("jobs") or {}).items():
                if not isinstance(job, dict):
                    continue
                job_env = job.get("env") or {}
                if not isinstance(job_env, dict):
                    continue
                for key, val in job_env.items():
                    if isinstance(val, str) and FORBIDDEN_JOB_ENV_CONTEXT_RE.search(
                        val
                    ):
                        violations.append(f"{wf.name} jobs.{job_id}.env.{key}: {val!r}")

        self.assertEqual(
            violations,
            [],
            "Forbidden GitHub Actions context in workflow/job env:\n"
            + "\n".join(violations),
        )

    def test_signpath_verify_step_env_temp_paths_and_backslashes(self) -> None:
        if yaml is None:
            self.skipTest("PyYAML is not installed")
        wf_path = WORKFLOWS_DIR / "signpath-verify.yml"
        raw = wf_path.read_text(encoding="utf-8")
        self.assertIsNone(EM_DASH_RE.search(raw))

        parsed = yaml.safe_load(raw)
        job = parsed["jobs"]["verify"]
        job_env = job.get("env") or {}
        for moved in ("WORK_DIR", "EXTRACT_DIR", "RESULTS_JSON"):
            self.assertNotIn(
                moved,
                job_env,
                f"{moved} must not live in jobs.verify.env (uses runner.temp)",
            )

        steps_by_name = {
            step.get("name"): step
            for step in job.get("steps", [])
            if isinstance(step, dict) and step.get("name")
        }
        dl_env = steps_by_name["Download release checksums and packages"].get("env", {})
        verify_env = steps_by_name[
            "Verify SHA-256 hashes, SLSA provenance, and Authenticode signatures"
        ].get("env", {})
        summary_step = steps_by_name["Publish structured verification summary"]
        summary_env = summary_step.get("env", {})

        self.assertEqual(dl_env.get("WORK_DIR"), r"${{ runner.temp }}\release-verify")
        self.assertEqual(
            verify_env.get("WORK_DIR"), r"${{ runner.temp }}\release-verify"
        )
        self.assertEqual(
            verify_env.get("EXTRACT_DIR"), r"${{ runner.temp }}\release-verify-zip"
        )
        self.assertEqual(
            verify_env.get("RESULTS_JSON"), r"${{ runner.temp }}\verify-results.json"
        )
        self.assertEqual(summary_step.get("if"), "always()")
        self.assertEqual(
            summary_env.get("RESULTS_JSON"), r"${{ runner.temp }}\verify-results.json"
        )

    def test_tests_workflow_sets_cl_stl_mismatch_env(self) -> None:
        if yaml is None:
            self.skipTest("PyYAML is not installed")
        wf_path = WORKFLOWS_DIR / "tests.yml"
        raw = wf_path.read_text(encoding="utf-8")
        self.assertIsNone(EM_DASH_RE.search(raw))

        parsed = yaml.safe_load(raw)
        tools_job = parsed["jobs"]["tools"]
        run_steps = [
            step
            for step in tools_job.get("steps", [])
            if isinstance(step, dict) and step.get("name") == "Run the tests"
        ]
        self.assertEqual(len(run_steps), 1)
        step_env = run_steps[0].get("env") or {}
        cl_env = step_env.get("_CL_", "")
        self.assertIn(conftest.STL_VERSION_MISMATCH_FLAG, cl_env)


class RuffB008HygieneTest(unittest.TestCase):
    def test_zero_b008_call_defaults_in_boring_core_tools(self) -> None:
        excludes = _load_ruff_excludes()
        violations: list[str] = []
        for py_path in sorted(TOOLS.rglob("*.py")):
            rel = py_path.relative_to(REPO).as_posix()
            if _is_ruff_excluded(rel, excludes):
                continue
            violations.extend(_find_b008_violations(py_path, rel))

        self.assertEqual(
            violations,
            [],
            "Found ruff B008 function calls in default arguments:\n"
            + "\n".join(violations),
        )

    def test_evaluate_scorecard_accepts_none_targets_default(self) -> None:
        sc_default = make_scorecard.evaluate_scorecard(
            None,
            None,
            None,
            generated_at="2026-12-22T00:00:00+00:00",
        )
        sc_explicit = make_scorecard.evaluate_scorecard(
            None,
            None,
            None,
            targets=make_scorecard.ScorecardTargets(),
            generated_at="2026-12-22T00:00:00+00:00",
        )
        self.assertEqual(sc_default, sc_explicit)
        self.assertEqual(
            sc_default["targets_config"], make_scorecard.ScorecardTargets().to_dict()
        )


class WindowsStlMismatchEnvTest(unittest.TestCase):
    def test_conftest_helper_sets_appends_and_deduplicates_cl_env(self) -> None:
        # Empty env on Windows -> sets _CL_
        env_empty: dict[str, str] = {}
        out = conftest.ensure_stl_version_mismatch_env(env_empty, platform="win32")
        self.assertEqual(out, conftest.STL_VERSION_MISMATCH_FLAG)
        self.assertEqual(env_empty["_CL_"], conftest.STL_VERSION_MISMATCH_FLAG)

        # Pre-existing flags -> appends cleanly without clobbering
        env_existing = {"_CL_": "/DFOO=1"}
        out = conftest.ensure_stl_version_mismatch_env(env_existing, platform="win32")
        self.assertEqual(out, f"/DFOO=1 {conftest.STL_VERSION_MISMATCH_FLAG}")
        self.assertEqual(env_existing["_CL_"], out)

        # Idempotent for both /D and -D spellings (including =1)
        for already in (
            "/D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH",
            "/DFOO=1 -D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH=1 /DBAR",
        ):
            env_dup = {"_CL_": already}
            out_dup = conftest.ensure_stl_version_mismatch_env(
                env_dup, platform="win32"
            )
            self.assertEqual(out_dup, already)
            self.assertEqual(env_dup["_CL_"], already)

        # Non-Windows -> no-op
        env_linux: dict[str, str] = {}
        self.assertIsNone(
            conftest.ensure_stl_version_mismatch_env(env_linux, platform="linux")
        )
        self.assertNotIn("_CL_", env_linux)

    def test_live_pytest_session_sets_cl_env_on_windows(self) -> None:
        if sys.platform != "win32" or "pytest" not in sys.modules:
            self.skipTest("only applies inside a Windows pytest session")
        self.assertIn(
            conftest.STL_VERSION_MISMATCH_FLAG,
            os.environ.get("_CL_", ""),
        )

    def test_clang_cl_honors_cl_env_for_stl_mismatch_macro(self) -> None:
        if sys.platform != "win32":
            self.skipTest("Windows-only clang-cl / MSVC STL test")
        clang_cl = _find_clang_cl()
        if not clang_cl:
            self.skipTest("clang-cl is not installed here")
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("Visual Studio headers are not installed here")

        base_env, _cl_exe = _probe_cache._vcvars_env(vcvars)
        env_with = dict(base_env)
        conftest.ensure_stl_version_mismatch_env(env_with, platform="win32")
        env_without = {k: v for k, v in base_env.items() if k.upper() != "_CL_"}

        probe_src = (
            "#include <string>\n"
            "#include <vector>\n"
            "#ifndef _ALLOW_COMPILER_AND_STL_VERSION_MISMATCH\n"
            "#error MISSING_STL_VERSION_MISMATCH_DEFINE\n"
            "#endif\n"
            "int boring_ci_stl_probe() {\n"
            '  std::vector<std::string> items{"ok"};\n'
            "  return static_cast<int>(items.size()) - 1;\n"
            "}\n"
        )

        with _make_temp_dir("boring-cl-env-probe-") as tmp:
            probe_cc = Path(tmp) / "cl_env_probe.cc"
            probe_cc.write_text(probe_src, encoding="ascii")

            common_cmd = [
                clang_cl,
                "/nologo",
                "/Zs",
                "/std:c++20",
                "/EHsc",
                "/W4",
                "/WX",
                "/clang:-Wall",
                "/clang:-Wextra",
                "/clang:-Wexit-time-destructors",
                "/clang:-Wshadow",
                "/clang:-Werror",
                str(probe_cc),
            ]

            res_with = subprocess.run(
                common_cmd,
                env=env_with,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
            self.assertEqual(
                res_with.returncode,
                0,
                f"clang-cl with _CL_ failed:\n{res_with.stdout}\n{res_with.stderr}",
            )
            self.assertEqual(res_with.stderr.strip(), "", res_with.stderr)

            # Confirm duplicate /D on the command line alongside _CL_ stays clean.
            res_dup = subprocess.run(
                [
                    *common_cmd[:-1],
                    conftest.STL_VERSION_MISMATCH_FLAG,
                    common_cmd[-1],
                ],
                env=env_with,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
            self.assertEqual(
                res_dup.returncode,
                0,
                f"clang-cl with duplicate /D failed:\n{res_dup.stdout}\n{res_dup.stderr}",
            )
            self.assertEqual(res_dup.stderr.strip(), "", res_dup.stderr)

            # Confirm removing _CL_ trips the #error guard (proves _CL_ was honored).
            res_without = subprocess.run(
                common_cmd,
                env=env_without,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
            self.assertNotEqual(res_without.returncode, 0)
            self.assertIn(
                "MISSING_STL_VERSION_MISMATCH_DEFINE",
                res_without.stdout + res_without.stderr,
            )


if __name__ == "__main__":
    unittest.main()
