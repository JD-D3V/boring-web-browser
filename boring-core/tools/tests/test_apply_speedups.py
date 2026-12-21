#!/usr/bin/env python3
"""Unit tests for apply.py, joblock.py, verify_build.py, and build bat speedups."""

import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import apply  # noqa: E402
import joblock  # noqa: E402
import verify_build  # noqa: E402


def _git(cwd: str, *args: str) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


class ApplyMtimePreservationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.src = os.path.join(self.tmp, "src")
        self.store = os.path.join(self.tmp, "store")
        os.makedirs(self.src)

    def _write(self, path: str, text: str) -> None:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write(text)

    def test_restore_unchanged_mtimes_preserves_identical_and_keeps_modified(self):
        same_rel = os.path.join("a", "same.cc")
        changed_rel = os.path.join("a", "changed.cc")
        same_path = os.path.join(self.src, same_rel)
        changed_path = os.path.join(self.src, changed_rel)
        self._write(same_path, "int x = 1;\n")
        self._write(changed_path, "int y = 1;\n")

        old_ns = 1_700_000_000_000_000_000
        os.utime(same_path, ns=(old_ns, old_ns))
        os.utime(changed_path, ns=(old_ns, old_ns))

        before = apply.snapshot_mtimes(self.src, [same_rel, changed_rel])

        # Rewrite same.cc with identical content (bumping its mtime) and
        # changed.cc with different content.
        self._write(same_path, "int x = 1;\n")
        self._write(changed_path, "int y = 2;\n")
        new_ns = 1_750_000_000_000_000_000
        os.utime(same_path, ns=(new_ns, new_ns))
        os.utime(changed_path, ns=(new_ns, new_ns))

        restored = apply.restore_unchanged_mtimes(self.src, before)
        self.assertEqual(restored, 1)
        self.assertEqual(os.stat(same_path).st_mtime_ns, old_ns)
        self.assertEqual(os.stat(changed_path).st_mtime_ns, new_ns)

    def test_apply_patches_rewind_preserves_mtime_of_unchanged_shared_file(self):
        # both.patch touches a/f.cc and b/g.cc; later.patch touches a/f.cc and
        # was edited. Rewinding restores both files, then reapplies both patches:
        # b/g.cc ends up byte-identical and MUST keep its original mtime_ns,
        # while a/f.cc actually changed and MUST keep its fresh mtime_ns.
        nine = "".join(f"{n}\n" for n in range(1, 10))
        xyz = "x\ny\nz\n"
        self._write(os.path.join(self.store, "a", "f.cc"), nine)
        self._write(os.path.join(self.store, "b", "g.cc"), xyz)
        f_path = os.path.join(self.src, "a", "f.cc")
        g_path = os.path.join(self.src, "b", "g.cc")
        self._write(f_path, nine.replace("2\n", "two\n").replace("8\n", "EIGHT\n"))
        self._write(g_path, xyz.replace("y", "Y"))

        old_ns = 1_700_000_000_000_000_000
        os.utime(f_path, ns=(old_ns, old_ns))
        os.utime(g_path, ns=(old_ns, old_ns))

        _git(self.src, "init", "-q")
        _git(self.src, "config", "core.autocrlf", "false")

        both_patch = os.path.join(self.tmp, "both.patch")
        later_patch = os.path.join(self.tmp, "later.patch")
        self._write(
            both_patch,
            "--- a/a/f.cc\n+++ b/a/f.cc\n@@ -1,3 +1,3 @@\n 1\n-2\n+two\n 3\n"
            "--- a/b/g.cc\n+++ b/b/g.cc\n@@ -1,3 +1,3 @@\n x\n-y\n+Y\n z\n",
        )
        self._write(
            later_patch,
            "--- a/a/f.cc\n+++ b/a/f.cc\n@@ -7,3 +7,3 @@\n 7\n-8\n+eight\n 9\n",
        )

        with (
            mock.patch.object(
                apply, "series_names", return_value=["both.patch", "later.patch"]
            ),
            mock.patch.object(
                apply,
                "patch_path",
                side_effect=lambda name, _ps: os.path.join(self.tmp, name),
            ),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            apply.apply_patches(self.src, None, self.store)

        self.assertEqual(os.stat(g_path).st_mtime_ns, old_ns)
        self.assertGreater(os.stat(f_path).st_mtime_ns, old_ns)


class ApplyGeneratedAndSyncTreeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def test_rust_artifacts_are_in_generated(self):
        dll = os.path.join("adblock", "lib", "boring_adblock.dll")
        lib = os.path.join("adblock", "lib", "boring_adblock.dll.lib")
        self.assertIn(dll, apply.GENERATED)
        self.assertIn(lib, apply.GENERATED)
        self.assertIn(dll, apply.RUST_GENERATED)
        self.assertIn(lib, apply.RUST_GENERATED)

    def test_sync_tree_keeps_rust_generated_files_and_removes_stale(self):
        src = os.path.join(self.tmp, "src")
        dst = os.path.join(self.tmp, "dst")
        os.makedirs(os.path.join(src, "core"))
        os.makedirs(os.path.join(dst, "adblock", "lib"))
        os.makedirs(os.path.join(dst, "stale"))

        with open(os.path.join(src, "core", "a.cc"), "w", encoding="utf-8") as f:
            f.write("// a\n")
        dll = os.path.join(dst, "adblock", "lib", "boring_adblock.dll")
        lib = os.path.join(dst, "adblock", "lib", "boring_adblock.dll.lib")
        stale = os.path.join(dst, "stale", "old.cc")
        for p, data in ((dll, b"DLL"), (lib, b"LIB"), (stale, b"OLD")):
            with open(p, "wb") as f:
                f.write(data)
        old_ns = 1_700_000_000_000_000_000
        os.utime(dll, ns=(old_ns, old_ns))
        os.utime(lib, ns=(old_ns, old_ns))

        with contextlib.redirect_stdout(io.StringIO()):
            apply.sync_tree(src, dst, keep=apply.GENERATED)

        self.assertTrue(os.path.isfile(dll))
        self.assertTrue(os.path.isfile(lib))
        self.assertEqual(os.stat(dll).st_mtime_ns, old_ns)
        self.assertEqual(os.stat(lib).st_mtime_ns, old_ns)
        self.assertFalse(os.path.exists(stale))


class ApplyCargoSkipTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.rust = os.path.join(self.tmp, "rust")
        os.makedirs(os.path.join(self.rust, "src"))
        self._write("Cargo.toml", "[package]\nname = 'boring_adblock'\n")
        self._write("Cargo.lock", "# lock v1\n")
        self._write(os.path.join("src", "lib.rs"), "pub fn ok() -> i32 { 1 }\n")

    def _write(self, rel: str, text: str) -> None:
        path = os.path.join(self.rust, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write(text)

    def _fake_cargo(self, cmd, cwd=None):
        rel_dir = apply.rust_release_dir(cwd)
        os.makedirs(rel_dir, exist_ok=True)
        for rel in apply.RUST_ARTIFACTS:
            with open(os.path.join(rel_dir, os.path.basename(rel)), "wb") as f:
                f.write(b"artifact")
        return subprocess.CompletedProcess(cmd, 0)

    def test_cargo_skipped_when_inputs_unchanged_and_rebuilt_on_change_or_force(self):
        clean_env = dict(os.environ)
        clean_env.pop("CARGO_TARGET_DIR", None)
        with (
            mock.patch.dict(os.environ, clean_env, clear=True),
            mock.patch.object(
                apply.subprocess, "run", side_effect=self._fake_cargo
            ) as run_mock,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            # 1. Cold build runs cargo.
            self.assertTrue(apply.build_rust(self.tmp, rust_dir=self.rust))
            self.assertEqual(run_mock.call_count, 1)

            # 2. Unchanged inputs + present outputs -> skipped.
            self.assertFalse(apply.build_rust(self.tmp, rust_dir=self.rust))
            self.assertEqual(run_mock.call_count, 1)

            # 3. --force-rust forces cargo even when unchanged.
            self.assertTrue(apply.build_rust(self.tmp, force=True, rust_dir=self.rust))
            self.assertEqual(run_mock.call_count, 2)

            # 4. Editing src/lib.rs invalidates hash -> runs cargo.
            self._write(os.path.join("src", "lib.rs"), "pub fn ok() -> i32 { 2 }\n")
            self.assertTrue(apply.build_rust(self.tmp, rust_dir=self.rust))
            self.assertEqual(run_mock.call_count, 3)

            # 5. Missing build output -> runs cargo even with matching stamp.
            os.remove(
                os.path.join(self.rust, "target", "release", "boring_adblock.dll")
            )
            self.assertTrue(apply.build_rust(self.tmp, rust_dir=self.rust))
            self.assertEqual(run_mock.call_count, 4)

    def test_cargo_honors_shared_cargo_target_dir_across_worktrees(self):
        shared_target = os.path.join(self.tmp, "shared-target")
        worktree2_rust = os.path.join(self.tmp, "worktree2", "rust")
        shutil.copytree(self.rust, worktree2_rust)
        with (
            mock.patch.dict(
                os.environ, {"CARGO_TARGET_DIR": shared_target}, clear=False
            ),
            mock.patch.object(
                apply.subprocess, "run", side_effect=self._fake_cargo
            ) as run_mock,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(
                apply.rust_release_dir(self.rust),
                os.path.join(shared_target, "release"),
            )
            # First worktree populates shared CARGO_TARGET_DIR/release.
            self.assertTrue(apply.build_rust(self.tmp, rust_dir=self.rust))
            self.assertEqual(run_mock.call_count, 1)
            self.assertTrue(
                os.path.isfile(
                    os.path.join(shared_target, "release", "boring_adblock.dll")
                )
            )
            # Fresh worktree with identical rust inputs reuses shared target dir.
            self.assertFalse(apply.build_rust(self.tmp, rust_dir=worktree2_rust))
            self.assertEqual(run_mock.call_count, 1)


class ApplyOverlayAndOutDirTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.src = os.path.join(self.tmp, "src")
        self.core = os.path.join(self.tmp, "core")
        self.store = os.path.join(self.tmp, "pristine")
        os.makedirs(self.src)
        os.makedirs(os.path.join(self.core, "chromium_src", "chrome"))

    def test_overlay_does_not_snapshot_already_overlaid_file(self):
        overlay_file = os.path.join(self.core, "chromium_src", "chrome", "foo.cc")
        dst_file = os.path.join(self.src, "chrome", "foo.cc")
        os.makedirs(os.path.dirname(dst_file), exist_ok=True)
        with open(overlay_file, "w", encoding="utf-8") as f:
            f.write("// ours\n")
        # Pretend dst already holds our overlaid file from an earlier run,
        # while the pristine store is empty.
        with open(dst_file, "w", encoding="utf-8") as f:
            f.write("// ours\n")

        with (
            mock.patch.object(apply, "CORE", self.core),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            apply.overlay_chromium_src(self.src, self.store)

        self.assertFalse(os.path.exists(os.path.join(self.store, "chrome", "foo.cc")))

    def test_overlay_snapshots_chromium_original_when_different(self):
        overlay_file = os.path.join(self.core, "chromium_src", "chrome", "foo.cc")
        dst_file = os.path.join(self.src, "chrome", "foo.cc")
        os.makedirs(os.path.dirname(dst_file), exist_ok=True)
        with open(overlay_file, "w", encoding="utf-8") as f:
            f.write("// ours\n")
        with open(dst_file, "w", encoding="utf-8") as f:
            f.write("// chromium original\n")

        with (
            mock.patch.object(apply, "CORE", self.core),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            apply.overlay_chromium_src(self.src, self.store)

        with open(os.path.join(self.store, "chrome", "foo.cc"), encoding="utf-8") as f:
            self.assertEqual(f.read(), "// chromium original\n")
        with open(dst_file, encoding="utf-8") as f:
            self.assertEqual(f.read(), "// ours\n")

    def test_resolve_out_dir_and_stage_scam_list_for_dev(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("BORING_OUT", None)
            self.assertEqual(
                apply.resolve_out_dir(self.src),
                os.path.join(self.src, "out", "Default"),
            )
            self.assertEqual(
                apply.resolve_out_dir(self.src, os.path.join("out", "Dev")),
                os.path.join(self.src, "out", "Dev"),
            )
        with mock.patch.dict(os.environ, {"BORING_OUT": os.path.join("out", "Dev")}):
            self.assertEqual(
                apply.resolve_out_dir(self.src),
                os.path.join(self.src, "out", "Dev"),
            )

        dev_out = os.path.join(self.src, "out", "Dev")
        os.makedirs(dev_out)
        with contextlib.redirect_stdout(io.StringIO()):
            apply.stage_scam_list(self.src, out_dir=os.path.join("out", "Dev"))
        self.assertTrue(os.path.isfile(os.path.join(dev_out, "boring", "scamlist.txt")))
        self.assertFalse(
            os.path.exists(
                os.path.join(self.src, "out", "Default", "boring", "scamlist.txt")
            )
        )

        # Direct stage_scam_list(src) must target src/out/Default even when an
        # unrelated absolute BORING_OUT is set in the process environment.
        default_out = os.path.join(self.src, "out", "Default")
        os.makedirs(default_out)
        with (
            mock.patch.dict(
                os.environ, {"BORING_OUT": r"E:\unrelated-tree\build\src\out\Default"}
            ),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            apply.stage_scam_list(self.src)
        self.assertTrue(
            os.path.isfile(os.path.join(default_out, "boring", "scamlist.txt"))
        )


class JoblockDefaultPathTest(unittest.TestCase):
    def test_env_precedence_and_no_dead_ung_fallback(self):
        with mock.patch.dict(
            os.environ, {"BORING_JOBLOCK": r"E:\custom\my.lock"}, clear=False
        ):
            self.assertEqual(joblock.default_lock_path(), Path(r"E:\custom\my.lock"))

        env = dict(os.environ)
        env.pop("BORING_JOBLOCK", None)
        env["BORING_ROOT"] = r"E:\ung-159"
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(
                joblock.default_lock_path(), Path(r"E:\ung-159") / "boring-build.lock"
            )

        if os.name == "nt":
            env.pop("BORING_ROOT", None)
            with mock.patch.dict(os.environ, env, clear=True):
                lock_path = joblock.default_lock_path()
                self.assertEqual(lock_path.name, "boring-build.lock")
                self.assertNotEqual(lock_path, Path(r"E:\ung\boring-build.lock"))


class VerifyBuildAndBatsTest(unittest.TestCase):
    def test_verify_build_defaults_and_deduplication(self):
        self.assertEqual(verify_build.DEFAULT_NET_SECONDS, 90)
        self.assertGreaterEqual(verify_build.DEFAULT_JOBS, 1)
        self.assertLessEqual(verify_build.DEFAULT_JOBS, 12)

        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            src = root / "build" / "src"
            dev_out = src / "out" / "Dev"
            dev_out.mkdir(parents=True)
            for name in verify_build.BINARIES:
                (dev_out / name).write_bytes(b"bin")
            (src / "chrome").mkdir(parents=True)
            (src / "chrome" / "VERSION").write_text(
                "MAJOR=158\nMINOR=0\nBUILD=8127\nPATCH=107\n", encoding="utf-8"
            )

            recorded: list[tuple[str, list[str], dict]] = []

            def fake_run(step, args, env, cwd, log):
                recorded.append((step.name, list(args), dict(env)))
                step.code = 0
                return step

            argv = [
                "verify_build.py",
                "--src",
                str(src),
                "--out-dir",
                r"out\Dev",
                "--jobs",
                "8",
                "--window-pass",
                "--package",
                "--network",
                "--label",
                "unit-test",
            ]
            with (
                mock.patch.object(sys, "argv", argv),
                mock.patch.dict(os.environ, {"BORING_ALLOW_HEADFUL": "1"}),
                mock.patch.object(verify_build, "ninja_running", return_value=False),
                mock.patch.object(verify_build, "run", side_effect=fake_run),
                mock.patch.object(verify_build, "REPORTS", root / "reports"),
                mock.patch.object(verify_build, "REPO", root),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                rc = verify_build.main()

            self.assertEqual(rc, 0)
            step_names = [name for name, _, _ in recorded]
            self.assertNotIn("sandbox", step_names)
            self.assertIn("smoke", step_names)
            self.assertIn("window", step_names)
            self.assertIn("mini_installer", step_names)
            self.assertIn("network", step_names)

            by_name = {name: (args, env) for name, args, env in recorded}
            # smoke_all runs headless-only when --window-pass is set.
            smoke_args, smoke_env = by_name["smoke"]
            self.assertNotIn("BORING_ALLOW_HEADFUL", smoke_env)
            self.assertNotIn("--include-headful", smoke_args)
            self.assertEqual(Path(smoke_env["BORING_OUT"]).resolve(), dev_out.resolve())

            # window skips 4-net-audit when --network is also set.
            window_args, _ = by_name["window"]
            self.assertIn("--skip", window_args)
            self.assertIn("4-net-audit", window_args)

            # mini_installer uses --jobs 8 instead of hardcoded -j 4.
            mi_args, _ = by_name["mini_installer"]
            self.assertIn("8", mi_args)
            self.assertNotIn("4", mi_args)

            # net_audit defaults to 90s instead of 120s.
            net_args, _ = by_name["network"]
            self.assertIn("90", net_args)
            self.assertNotIn("120", net_args)

    def test_gn_setup_and_build_chrome_bat_contracts(self):
        gn_bat = (TOOLS / "gn_setup.bat").read_text(encoding="utf-8")
        self.assertIn("--dev", gn_bat)
        self.assertIn("--dev-static", gn_bat)
        self.assertIn(r"out\Dev", gn_bat)
        self.assertIn("is_official_build=false", gn_bat)
        self.assertIn("chrome_pgo_phase=0", gn_bat)
        self.assertIn("use_thin_lto=false", gn_bat)
        self.assertIn("is_component_build=%DEV_COMPONENT%", gn_bat)
        self.assertIn("enable_widevine=true", gn_bat)
        self.assertIn('cc_wrapper="sccache"', gn_bat)
        self.assertIn(r"SCCACHE_DIR=E:\sccache", gn_bat)
        self.assertIn("SCCACHE_CACHE_SIZE=60G", gn_bat)
        self.assertIn('endlocal & set "SCCACHE_DIR=%SCCACHE_DIR%"', gn_bat)
        self.assertIn("enable_vr=false", gn_bat)
        self.assertIn("enable_openxr=false", gn_bat)
        self.assertIn("pdf_enable_xfa=false", gn_bat)
        self.assertIn("enable_pdf_save_to_drive=false", gn_bat)

        build_bat = (TOOLS / "build_chrome.bat").read_text(encoding="utf-8")
        self.assertIn("BORING_OUT", build_bat)
        self.assertIn("ninja_guard.py", build_bat)
        self.assertIn("UPSTREAM_VERSION", build_bat)
        self.assertIn(r'set "BORING_SRC=%%C\build\src"', build_bat)
        self.assertNotIn("%* chrome chromedriver", build_bat)


if __name__ == "__main__":
    unittest.main()
