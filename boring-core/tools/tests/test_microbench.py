#!/usr/bin/env python3
"""Offline unit and live execution tests for Wave 16D micro-benchmark harness
and Rust release Fat-LTO + zero-alloc Cow<str> scamlist optimization.

100% offline: never launches browser windows or makes network calls.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_microbench.py
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
BENCH_DIR = TOOLS / "bench"
RUST_DIR = CORE / "rust"
BUDGETS_PATH = TOOLS / "testdata" / "microbench_budgets.json"

if str(BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(BENCH_DIR))

import run_microbench as mb  # noqa: E402

EM_DASH_RE = re.compile(r"(?:\u2014|&mdash;|&#8212;|&#x2014;|\\u2014)", re.IGNORECASE)


def make_temp_dir(
    prefix: str = "boring-microbench-test-",
) -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix=prefix, dir=base)


class RustTuningAndZeroAllocTest(unittest.TestCase):
    def test_cargo_toml_has_fat_lto_unwind_and_bench_bin_without_new_crates(
        self,
    ) -> None:
        cargo_toml = (RUST_DIR / "Cargo.toml").read_text(encoding="utf-8")
        self.assertIn('name = "bench_adblock"', cargo_toml)
        self.assertIn('path = "src/bin/bench_adblock.rs"', cargo_toml)
        self.assertIn("opt-level = 3", cargo_toml)
        self.assertIn('lto = "fat"', cargo_toml)
        self.assertIn("codegen-units = 1", cargo_toml)
        # Critical FFI safety invariant: catch_unwind requires default panic="unwind".
        self.assertNotRegex(cargo_toml, r'panic\s*=\s*"abort"')
        self.assertTrue((RUST_DIR / "src" / "bin" / "bench_adblock.rs").is_file())

    def test_scamlist_contains_uses_zero_alloc_cow_and_keeps_catch_unwind(self) -> None:
        lib_rs = (RUST_DIR / "src" / "lib.rs").read_text(encoding="utf-8")
        self.assertIn("use std::borrow::Cow;", lib_rs)
        self.assertIn("fn lowercase_ascii_cow(", lib_rs)
        self.assertIn("Cow::Borrowed(", lib_rs)
        self.assertIn("Cow::Owned(", lib_rs)
        self.assertIn("is_ascii_uppercase", lib_rs)

        # Ensure boring_scamlist_contains still guards with catch_unwind and psl.
        start = lib_rs.index('pub unsafe extern "C" fn boring_scamlist_contains(')
        end = lib_rs.index('pub unsafe extern "C" fn boring_scamlist_free(', start)
        fn_body = lib_rs[start:end]
        self.assertIn("catch_unwind", fn_body)
        self.assertIn("lowercase_ascii_cow", fn_body)
        self.assertIn("psl::domain_str", fn_body)

    def test_no_em_dashes_or_zero_byte_owned_files(self) -> None:
        for path in (
            RUST_DIR / "Cargo.toml",
            RUST_DIR / "src" / "lib.rs",
            RUST_DIR / "src" / "bin" / "bench_adblock.rs",
            BENCH_DIR / "bench_hotpaths.cc",
            BENCH_DIR / "run_microbench.py",
            BUDGETS_PATH,
        ):
            self.assertTrue(path.is_file(), f"Missing {path}")
            self.assertGreater(path.stat().st_size, 0, f"Zero-byte {path}")
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(EM_DASH_RE.search(text), f"Em dash found in {path.name}")


class BudgetsAndHarnessUnitTest(unittest.TestCase):
    def test_checked_in_budgets_cover_all_cpp_and_rust_hotpaths(self) -> None:
        doc = mb.load_budgets(BUDGETS_PATH)
        self.assertEqual(doc["schema_version"], 1)
        budgets = doc["budgets"]
        self.assertEqual(set(budgets.keys()), set(mb.ALL_BENCH_IDS))
        for bench_id, entry in budgets.items():
            self.assertIn(entry["suite"], ("cpp_hotpaths", "rust_adblock_ffi"))
            self.assertGreater(entry["max_p50_us"], 0.0, bench_id)
            self.assertGreaterEqual(entry["max_p95_us"], entry["max_p50_us"], bench_id)

    def test_build_compile_command_for_clang_cl_and_posix_clangpp(self) -> None:
        out_win = Path(r"E:\tmp\bench_hotpaths.exe")
        cmd_win = mb.build_compile_command(compiler="clang-cl.exe", out_binary=out_win)
        self.assertIn("/std:c++20", cmd_win)
        self.assertIn("/O2", cmd_win)
        self.assertIn("/D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH", cmd_win)
        self.assertIn("/DBORING_FOLDER_SYNC_STANDALONE", cmd_win)
        self.assertIn("bcrypt.lib", cmd_win)

        out_posix = Path("/tmp/bench_hotpaths")
        cmd_posix = mb.build_compile_command(
            compiler="/usr/bin/clang++", out_binary=out_posix
        )
        self.assertIn("-std=c++20", cmd_posix)
        self.assertIn("-O2", cmd_posix)

    def test_evaluate_budgets_detects_pass_and_all_violation_modes(self) -> None:
        budgets_doc = {
            "schema_version": 1,
            "budgets": {
                "fast_op": {
                    "suite": "cpp_hotpaths",
                    "max_p50_us": 10.0,
                    "max_p95_us": 25.0,
                },
                "slow_op": {
                    "suite": "rust_adblock_ffi",
                    "max_p50_us": 100.0,
                    "max_p95_us": 250.0,
                },
            },
        }
        good = mb.evaluate_budgets(
            {
                "fast_op": {"p50_us": 2.0, "p95_us": 5.0, "ops_per_sec": 500000.0},
                "slow_op": {"p50_us": 40.0, "p95_us": 80.0, "ops_per_sec": 25000.0},
            },
            budgets_doc,
            expected_ids=("fast_op", "slow_op"),
        )
        self.assertTrue(good["passed"])
        self.assertEqual(good["violations"], [])
        summary = mb.render_summary(good)
        self.assertIn("microbench: PASS", summary)
        self.assertNotIn("\u2014", summary)

        # Exceed p50 and p95.
        bad = mb.evaluate_budgets(
            {
                "fast_op": {"p50_us": 15.0, "p95_us": 40.0, "ops_per_sec": 60000.0},
            },
            budgets_doc,
            expected_ids=("fast_op", "slow_op", "unknown_op"),
        )
        self.assertFalse(bad["passed"])
        reasons = {v["reason"] for v in bad["violations"]}
        self.assertEqual(
            reasons,
            {
                "p50_budget_exceeded",
                "p95_budget_exceeded",
                "missing_measurement",
                "missing_budget",
            },
        )

        # Tolerance factor scales ceilings cleanly.
        relaxed = mb.evaluate_budgets(
            {
                "fast_op": {"p50_us": 15.0, "p95_us": 40.0, "ops_per_sec": 60000.0},
                "slow_op": {"p50_us": 90.0, "p95_us": 200.0, "ops_per_sec": 11000.0},
            },
            budgets_doc,
            expected_ids=("fast_op", "slow_op"),
            tolerance_factor=2.0,
        )
        self.assertTrue(relaxed["passed"])

    def test_cli_list_outputs_all_eleven_benchmarks(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = mb.main(["--list"])
        self.assertEqual(rc, 0)
        lines = [ln.strip() for ln in buf.getvalue().splitlines() if ln.strip()]
        self.assertEqual(tuple(lines), mb.ALL_BENCH_IDS)


class LiveMicrobenchExecutionTest(unittest.TestCase):
    def test_live_cpp_hotpaths_microbench_check_passes(self) -> None:
        try:
            mb.find_compiler()
        except FileNotFoundError:
            self.skipTest("No standalone C++20 compiler available")

        with make_temp_dir() as tmp:
            out_json = Path(tmp) / "cpp_report.json"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = mb.main(
                    [
                        "--suite",
                        "cpp",
                        "--check",
                        "--iters",
                        "80",
                        "--deserialize-iters",
                        "12",
                        "--crypto-iters",
                        "8",
                        "--warmup",
                        "16",
                        "--json",
                        str(out_json),
                    ]
                )
            self.assertEqual(rc, 0, buf.getvalue())
            report = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertTrue(report["evaluation"]["passed"])
            self.assertEqual(set(report["benchmarks"].keys()), set(mb.CPP_BENCH_IDS))
            for bid, stats in report["benchmarks"].items():
                self.assertGreater(stats["iterations"], 0, bid)
                self.assertGreater(stats["ops_per_sec"], 0.0, bid)
                self.assertGreaterEqual(stats["p95_us"], stats["p50_us"], bid)

    @unittest.skipUnless(shutil.which("cargo"), "cargo is not on PATH")
    def test_live_rust_bench_adblock_check_passes(self) -> None:
        with make_temp_dir() as tmp:
            out_json = Path(tmp) / "rust_report.json"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = mb.main(
                    [
                        "--suite",
                        "rust",
                        "--check",
                        "--iters",
                        "80",
                        "--deserialize-iters",
                        "12",
                        "--warmup",
                        "16",
                        "--json",
                        str(out_json),
                    ]
                )
            self.assertEqual(rc, 0, buf.getvalue())
            report = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertTrue(report["evaluation"]["passed"])
            self.assertEqual(set(report["benchmarks"].keys()), set(mb.RUST_BENCH_IDS))
            for bid, stats in report["benchmarks"].items():
                self.assertGreater(stats["iterations"], 0, bid)
                self.assertGreater(stats["ops_per_sec"], 0.0, bid)

    @unittest.skipUnless(shutil.which("cargo"), "cargo is not on PATH")
    def test_cargo_test_locked_passes(self) -> None:
        res = subprocess.run(
            ["cargo", "test", "--locked", "--lib", "scam_list_zero_alloc"],
            cwd=RUST_DIR,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )
        self.assertEqual(res.returncode, 0, res.stdout + "\n" + res.stderr)


if __name__ == "__main__":
    unittest.main()
