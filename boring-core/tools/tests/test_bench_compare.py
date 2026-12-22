#!/usr/bin/env python3
"""Deterministic offline unit tests for boring-core/tools/bench_compare.py.

Never launches a real browser binary or makes external network requests.

Usage:
  pytest -n auto boring-core/tools/tests/test_bench_compare.py
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import bench_compare as bc  # noqa: E402
import safe_ports  # noqa: E402


class FakeClock:
    """Deterministic monotonic/perf clock driven by FakeSleeper."""

    def __init__(self, start: float = 0.0) -> None:
        self.now = start
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class FakeProc:
    def __init__(self, pid: int = 4242, *, hang_on_wait: bool = False) -> None:
        self.pid = pid
        self.hang_on_wait = hang_on_wait
        self.wait_calls: list[float | None] = []
        self.killed = False

    def poll(self) -> int | None:
        return None if self.hang_on_wait else 0

    def wait(self, timeout: float | None = None) -> int:
        self.wait_calls.append(timeout)
        if self.hang_on_wait and len(self.wait_calls) == 1:
            raise subprocess.TimeoutExpired(cmd="fake", timeout=timeout or 0)
        return 0

    def kill(self) -> None:
        self.killed = True


class FakeDevTools:
    def __init__(self, ws_url: str) -> None:
        self.ws_url = ws_url
        self.calls: list[tuple[str, dict]] = []
        self.closed = False

    def call(self, method: str, **params) -> dict:
        self.calls.append((method, params))
        return {"id": len(self.calls), "result": {}}

    def close(self) -> None:
        self.closed = True


class FakeServer:
    def __init__(self, url: str = "http://127.0.0.1:49152") -> None:
        self.base_url = url
        self.entered = False
        self.exited = False

    def __enter__(self) -> FakeServer:
        self.entered = True
        return self

    def __exit__(self, *exc) -> None:
        self.exited = True


def _sample_report(
    *,
    cold_boring: float = 400.0,
    cold_boring_p95: float = 440.0,
    warm_boring: float = 200.0,
    warm_boring_p95: float = 220.0,
    commit_boring: float = 1200.0,
    pws_boring: float | None = 1000.0,
    cpu_boring: float = 0.2,
    cold_chrome: float = 500.0,
    warm_chrome: float = 250.0,
    commit_chrome: float = 1600.0,
    pws_chrome: float | None = 1400.0,
    cpu_chrome: float = 0.8,
    workload_boring_ms: float = 180.0,
    workload_boring_ops: float = 12000.0,
    workload_chrome_ms: float = 200.0,
    workload_chrome_ops: float = 10800.0,
    tabs: int = 50,
    suites: tuple[str, ...] = bc.ALL_SUITES,
) -> dict:
    def _stat(med: float | None, p95: float | None = None) -> dict:
        if med is None:
            return {
                "n": 0,
                "median": None,
                "p95": None,
                "min": None,
                "max": None,
                "mean": None,
                "samples": [],
            }
        high = med if p95 is None else p95
        return {
            "n": 3,
            "median": med,
            "p95": high,
            "min": med,
            "max": high,
            "mean": med,
            "samples": [med, med, high],
        }

    browsers: dict[str, dict] = {
        "boring": {
            "name": "boring",
            "exe": r"E:\ung-159-58\build\src\out\Default\chrome.exe",
            "version": "159.0.8154.58",
        },
        "chrome": {
            "name": "chrome",
            "exe": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "version": "134.0.6998.89",
        },
    }
    if "cold_startup" in suites:
        browsers["boring"]["cold_startup"] = {
            "startup_ms": _stat(cold_boring, cold_boring_p95)
        }
        browsers["chrome"]["cold_startup"] = {
            "startup_ms": _stat(cold_chrome, cold_chrome + 40)
        }
    if "warm_startup" in suites:
        browsers["boring"]["warm_startup"] = {
            "startup_ms": _stat(warm_boring, warm_boring_p95)
        }
        browsers["chrome"]["warm_startup"] = {
            "startup_ms": _stat(warm_chrome, warm_chrome + 25)
        }
    if "memory" in suites:
        browsers["boring"]["memory"] = {
            "tabs": tabs,
            "private_commit_mb": _stat(commit_boring, commit_boring + 30),
            "private_working_set_mb": _stat(
                pws_boring, None if pws_boring is None else pws_boring + 25
            ),
            "mb_per_tab_commit": _stat(round(commit_boring / tabs, 2)),
        }
        browsers["chrome"]["memory"] = {
            "tabs": tabs,
            "private_commit_mb": _stat(commit_chrome, commit_chrome + 40),
            "private_working_set_mb": _stat(
                pws_chrome, None if pws_chrome is None else pws_chrome + 35
            ),
            "mb_per_tab_commit": _stat(round(commit_chrome / tabs, 2)),
        }
    if "idle_cpu" in suites:
        browsers["boring"]["idle_cpu"] = {
            "tabs": tabs,
            "window_seconds": 10.0,
            "idle_cpu_pct": _stat(cpu_boring, cpu_boring + 0.05),
        }
        browsers["chrome"]["idle_cpu"] = {
            "tabs": tabs,
            "window_seconds": 10.0,
            "idle_cpu_pct": _stat(cpu_chrome, cpu_chrome + 0.1),
        }
    if bc.WORKLOAD_SUITE in suites:
        browsers["boring"]["workload"] = {
            "workload_ms": _stat(workload_boring_ms, workload_boring_ms + 15.0),
            "ops_per_sec": _stat(workload_boring_ops, workload_boring_ops + 500.0),
            "dom_ms": _stat(round(workload_boring_ms * 0.4, 2)),
            "json_typed_ms": _stat(round(workload_boring_ms * 0.35, 2)),
            "canvas_ms": _stat(round(workload_boring_ms * 0.25, 2)),
        }
        browsers["chrome"]["workload"] = {
            "workload_ms": _stat(workload_chrome_ms, workload_chrome_ms + 20.0),
            "ops_per_sec": _stat(workload_chrome_ops, workload_chrome_ops + 400.0),
            "dom_ms": _stat(round(workload_chrome_ms * 0.4, 2)),
            "json_typed_ms": _stat(round(workload_chrome_ms * 0.35, 2)),
            "canvas_ms": _stat(round(workload_chrome_ms * 0.25, 2)),
        }

    return {
        "schema_version": bc.SCHEMA_VERSION,
        "generated_at": "2026-12-21T20:00:00+00:00",
        "label": "test-run",
        "host": {
            "platform": "win32",
            "machine": "AMD64",
            "python": "3.12.10",
            "logical_cpus": 8,
        },
        "config": {
            "suites": list(suites),
            "cold_runs": 5,
            "warm_runs": 5,
            "memory_runs": 3,
            "tabs": tabs,
            "settle_seconds": 15.0,
            "cpu_window_seconds": 10.0,
            "cpu_sample_interval_seconds": 1.0,
            "headless": True,
            "start_url": "local:/start",
            "reference_browser": "boring",
        },
        "browsers": browsers,
        "comparison": bc.build_comparison(browsers, "boring"),
        "regression": None,
    }


class BrowserDiscoveryTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=os.environ.get("TMP") or None)
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def test_parse_browser_spec_valid_and_invalid(self) -> None:
        name, exe = bc.parse_browser_spec(r"boring=E:\build\chrome.exe")
        self.assertEqual(name, "boring")
        self.assertEqual(exe, Path(r"E:\build\chrome.exe"))

        for bad in ("no-equals", "=C:\\chrome.exe", "boring=", "   =   "):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                bc.parse_browser_spec(bad)

    def test_parse_upstream_tree(self) -> None:
        upstream = self.root / "UPSTREAM_VERSION"
        upstream.write_text(
            "# comment\n159.0.8154.58-1.1\n# tree E:\\ung-159-58\n",
            encoding="utf-8",
        )
        self.assertEqual(bc.parse_upstream_tree(upstream), Path(r"E:\ung-159-58"))
        self.assertIsNone(bc.parse_upstream_tree(self.root / "missing"))

    def test_detect_browser_version_sibling_dir_and_chromium_version_file(self) -> None:
        app_dir = self.root / "Chrome" / "Application"
        app_dir.mkdir(parents=True)
        chrome_exe = app_dir / "chrome.exe"
        chrome_exe.write_bytes(b"mz")
        (app_dir / "133.0.6943.142").mkdir()
        (app_dir / "134.0.6998.89").mkdir()
        (app_dir / "not-a-version").mkdir()
        self.assertEqual(bc.detect_browser_version(chrome_exe), "134.0.6998.89")

        # Build output tree layout: <src>/out/Default/chrome.exe
        src_dir = self.root / "ung" / "build" / "src"
        out_dir = src_dir / "out" / "Default"
        out_dir.mkdir(parents=True)
        (src_dir / "chrome").mkdir(parents=True)
        (src_dir / "chrome" / "VERSION").write_text(
            "MAJOR=159\nMINOR=0\nBUILD=8154\nPATCH=58\n", encoding="utf-8"
        )
        build_exe = out_dir / "chrome.exe"
        build_exe.write_bytes(b"mz")
        self.assertEqual(bc.detect_browser_version(build_exe), "159.0.8154.58")

        plain_exe = self.root / "plain.exe"
        plain_exe.write_bytes(b"mz")
        self.assertIsNone(bc.detect_browser_version(plain_exe))

    def test_discover_and_resolve_browsers(self) -> None:
        pf = self.root / "ProgramFiles"
        pf86 = self.root / "ProgramFilesX86"
        local = self.root / "LocalAppData"

        boring_exe = local / "BoringBrowser" / "Application" / "chrome.exe"
        chrome_exe = pf / "Google" / "Chrome" / "Application" / "chrome.exe"
        edge_exe = pf86 / "Microsoft" / "Edge" / "Application" / "msedge.exe"
        for exe, ver in (
            (boring_exe, "159.0.8154.58"),
            (chrome_exe, "134.0.6998.89"),
            (edge_exe, "134.0.3124.72"),
        ):
            exe.parent.mkdir(parents=True, exist_ok=True)
            exe.write_bytes(b"mz")
            (exe.parent / ver).mkdir()

        fake_env = {
            "ProgramFiles": str(pf),
            "ProgramFiles(x86)": str(pf86),
            "LOCALAPPDATA": str(local),
        }
        missing_upstream = self.root / "NO_UPSTREAM_VERSION"

        found = bc.discover_browsers(
            fake_env,
            which=lambda _name: None,
            upstream_version_path=missing_upstream,
        )
        self.assertEqual([b.name for b in found], ["boring", "chrome", "edge"])
        self.assertEqual(found[0].exe, boring_exe)
        self.assertEqual(found[0].version, "159.0.8154.58")
        self.assertEqual(found[1].version, "134.0.6998.89")
        self.assertEqual(found[2].version, "134.0.3124.72")

        # Explicit --browser alone does not include auto-discovered browsers.
        custom_exe = self.root / "custom.exe"
        custom_exe.write_bytes(b"mz")
        explicit_only = bc.resolve_browsers(
            [f"custom={custom_exe}"],
            env=fake_env,
            which=lambda _name: None,
            upstream_version_path=missing_upstream,
        )
        self.assertEqual([b.name for b in explicit_only], ["custom"])

        # Explicit --browser with discover=True merges discovered baselines.
        merged = bc.resolve_browsers(
            [f"custom={custom_exe}"],
            discover=True,
            env=fake_env,
            which=lambda _name: None,
            upstream_version_path=missing_upstream,
        )
        self.assertEqual(
            [b.name for b in merged], ["boring", "chrome", "edge", "custom"]
        )

        # --boring shortcut overrides discovered boring path while keeping Chrome/Edge.
        override_boring = self.root / "override_boring.exe"
        override_boring.write_bytes(b"mz")
        overridden = bc.resolve_browsers(
            [],
            boring_exe=str(override_boring),
            env=fake_env,
            which=lambda _name: None,
            upstream_version_path=missing_upstream,
        )
        self.assertEqual([b.name for b in overridden], ["boring", "chrome", "edge"])
        self.assertEqual(overridden[0].exe, override_boring)

        # Missing executable raises FileNotFoundError.
        with self.assertRaises(FileNotFoundError):
            bc.resolve_browsers(
                [f"missing={self.root / 'nope.exe'}"],
                env={},
                which=lambda _name: None,
                upstream_version_path=missing_upstream,
            )

        # Zero browsers raises ValueError.
        with self.assertRaises(ValueError):
            bc.resolve_browsers(
                [],
                env={},
                which=lambda _name: None,
                upstream_version_path=missing_upstream,
            )


class FixtureServerTest(unittest.TestCase):
    def test_pages_are_deterministic_offline_and_idle(self) -> None:
        pages = [
            bc.render_start_page(),
            bc.render_workload_page(),
            *[bc.render_tab_page(i) for i in range(8)],
        ]
        for html in pages:
            low = html.lower()
            self.assertNotIn("http://", low)
            self.assertNotIn("https://", low)
            self.assertNotIn("src=", low)
            self.assertNotIn("@import", low)
            self.assertNotIn("requestanimationframe", low)
            self.assertNotIn("setinterval", low)

        wl_html = bc.render_workload_page()
        self.assertIn("<title>bench workload</title>", wl_html)
        self.assertIn("window.__runWorkload", wl_html)
        self.assertIn("Float64Array", wl_html)
        self.assertIn("work-canvas", wl_html)
        self.assertIn("todo-list", wl_html)
        self.assertEqual(wl_html, bc.render_workload_page())

        self.assertIn("<title>bench start</title>", bc.render_start_page())
        for idx in range(8):
            page = bc.render_tab_page(idx)
            self.assertEqual(page, bc.render_tab_page(idx))
            self.assertIn(f"<title>{bc.tab_title(idx)}</title>", page)

        with self.assertRaises(ValueError):
            bc.render_tab_page(-1)

    def test_local_http_server_serves_50_tabs_and_uses_safe_port(self) -> None:
        with bc.FixtureServer() as server:
            self.assertFalse(safe_ports.is_restricted(server.port))

            with urllib.request.urlopen(f"{server.base_url}/start", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                self.assertEqual(resp.headers.get("Cache-Control"), "no-store")
                body = resp.read().decode("utf-8")
                self.assertIn("<title>bench start</title>", body)

            for idx in (0, 1, 2, 3, 49):
                with urllib.request.urlopen(
                    f"{server.base_url}/tab/{idx}?x=1", timeout=5
                ) as resp:
                    self.assertEqual(resp.status, 200)
                    body = resp.read().decode("utf-8")
                    self.assertIn(f"<title>bench tab {idx}</title>", body)

            with urllib.request.urlopen(
                f"{server.base_url}/workload", timeout=5
            ) as resp:
                self.assertEqual(resp.status, 200)
                wl_body = resp.read().decode("utf-8")
                self.assertIn("<title>bench workload</title>", wl_body)
                self.assertIn("window.__runWorkload", wl_body)

            with urllib.request.urlopen(
                f"{server.base_url}/favicon.ico", timeout=5
            ) as resp:
                self.assertEqual(resp.status, 204)

            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"{server.base_url}/does-not-exist", timeout=5)
            self.assertEqual(ctx.exception.code, 404)

            self.assertEqual(server.request_count, 9)


class ProcessMetricsTest(unittest.TestCase):
    def test_process_tree_deduplicates_and_handles_cycles(self) -> None:
        graph = {10: [20, 30], 20: [40], 30: [20], 40: [10]}
        result = bc.process_tree(10, children_fn=lambda pid: graph.get(pid, []))
        self.assertEqual(sorted(result), [10, 20, 30, 40])

    def test_read_tree_memory_sums_and_handles_partial_or_missing_pws(self) -> None:
        mb = bc.MB
        mem_map = {
            1: (100 * mb, 150 * mb, 180 * mb),
            2: (50 * mb, 80 * mb, 95 * mb),
            3: None,
        }
        got = bc.read_tree_memory(
            1, tree_fn=lambda _pid: [1, 2, 3], mem_fn=lambda pid: mem_map[pid]
        )
        self.assertEqual(
            got,
            {
                "private_working_set_mb": 150.0,
                "private_commit_mb": 230.0,
                "working_set_mb": 275.0,
                "processes": 2,
                "unread": 1,
            },
        )

        # When any process lacks private working set (older Windows), report None.
        got_no_pws = bc.read_tree_memory(
            1,
            tree_fn=lambda _pid: [1, 2],
            mem_fn=lambda pid: (
                (None, 20 * mb, 30 * mb) if pid == 2 else (10 * mb, 15 * mb, 20 * mb)
            ),
        )
        self.assertIsNone(got_no_pws["private_working_set_mb"])
        self.assertEqual(got_no_pws["private_commit_mb"], 35.0)
        self.assertEqual(got_no_pws["working_set_mb"], 50.0)

    def test_measure_idle_cpu_tracks_deltas_and_new_children(self) -> None:
        clock = FakeClock()
        window_start_ft = 1_000_000

        # Sequence of snapshots:
        # t=0 (initial): pid 1 at 10.0s, pid 2 at 5.0s
        # t=1: pid 1 at 10.2s (+0.2), pid 2 at 5.1s (+0.1), pid 3 NEW (created after start) at 0.3s (+0.3),
        #      pid 4 pre-existing (created before start) at 20.0s (+0.0)
        # t=2: pid 1 at 10.4s (+0.2), pid 2 exited (None), pid 3 at 0.5s (+0.2), pid 4 at 20.2s (+0.2)
        # Total CPU across 2.0s window = 0.2+0.1+0.3 + 0.2+0.2+0.2 = 1.2s
        # With 4 logical CPUs: core_pct = 60.0%, total_pct = 15.0%
        trees = [
            [1, 2],
            [1, 2, 3, 4],
            [1, 2, 3, 4],
        ]
        snapshots = [
            {1: (10.0, 500), 2: (5.0, 600)},
            {
                1: (10.2, 500),
                2: (5.1, 600),
                3: (0.3, window_start_ft + 100),
                4: (20.0, window_start_ft - 500),
            },
            {
                1: (10.4, 500),
                2: None,
                3: (0.5, window_start_ft + 100),
                4: (20.2, window_start_ft - 500),
            },
        ]
        idx = {"step": -1}

        def fake_tree(_pid: int) -> list[int]:
            idx["step"] += 1
            return trees[idx["step"]]

        def fake_cpu(pid: int) -> tuple[float, int] | None:
            return snapshots[idx["step"]].get(pid)

        got = bc.measure_idle_cpu(
            1,
            window_seconds=2.0,
            sample_interval_seconds=1.0,
            logical_cpus=4,
            tree_fn=fake_tree,
            cpu_fn=fake_cpu,
            clock=clock,
            sleeper=clock.sleep,
            filetime_fn=lambda: window_start_ft,
        )
        self.assertEqual(got["samples"], 2)
        self.assertAlmostEqual(got["window_s"], 2.0, places=3)
        self.assertAlmostEqual(got["idle_cpu_time_s"], 1.2, places=4)
        self.assertAlmostEqual(got["idle_cpu_core_pct"], 60.0, places=3)
        self.assertAlmostEqual(got["idle_cpu_pct"], 15.0, places=3)
        self.assertEqual(got["logical_cpus"], 4)

        with self.assertRaises(ValueError):
            bc.measure_idle_cpu(1, window_seconds=0.0)
        with self.assertRaises(ValueError):
            bc.measure_idle_cpu(1, window_seconds=1.0, sample_interval_seconds=0.0)

    @unittest.skipUnless(
        sys.platform == "win32", "Win32 ctypes metrics only on Windows"
    )
    def test_win32_metrics_read_current_python_process(self) -> None:
        mem = bc.read_process_memory(os.getpid())
        self.assertIsNotNone(mem)
        pws, commit, ws = mem
        self.assertGreater(commit, 0)
        self.assertGreater(ws, 0)
        self.assertTrue(pws is None or pws > 0)

        cpu = bc.read_process_cpu_time(os.getpid())
        self.assertIsNotNone(cpu)
        cpu_s, creation_ft = cpu
        self.assertGreaterEqual(cpu_s, 0.0)
        self.assertGreater(creation_ft, 0)
        self.assertGreaterEqual(bc.system_filetime_100ns(), creation_ft)


class BrowserDriverMockTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=os.environ.get("TMP") or None)
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def test_build_launch_args_fairness_and_headless_flag(self) -> None:
        exe = Path(r"C:\fake\chrome.exe")
        profile = self.root / "prof"
        headful = bc.build_launch_args(exe, profile, "http://127.0.0.1:9999/start")
        headless = bc.build_launch_args(
            exe, profile, "http://127.0.0.1:9999/start", headless=True
        )
        self.assertNotIn("--headless=new", headful)
        self.assertIn("--headless=new", headless)
        self.assertIn(f"--user-data-dir={profile}", headless)
        self.assertIn("--remote-debugging-port=0", headless)
        self.assertEqual(headless[-1], "http://127.0.0.1:9999/start")

    def test_measure_startup_once_enforces_headful_guard_and_reads_histograms(
        self,
    ) -> None:
        profile = self.root / "startup-profile"
        profile.mkdir()
        stale_port = profile / "DevToolsActivePort"
        stale_port.write_text("stale", encoding="utf-8")

        guard_called = {"count": 0}

        def failing_guard() -> None:
            guard_called["count"] += 1
            raise RuntimeError("headful blocked")

        with self.assertRaises(RuntimeError):
            bc.measure_startup_once(
                Path("chrome.exe"),
                profile,
                "http://127.0.0.1:12345/start",
                bc.BenchConfig(headless=False),
                headful_guard=failing_guard,
            )
        self.assertEqual(guard_called["count"], 1)

        # Headless skips headful guard, unlinks stale port file, reads histograms, closes cleanly.
        clock = FakeClock()
        proc = FakeProc(pid=9001)
        created_devtools: list[FakeDevTools] = []
        launched_cmd: list[list[str]] = []

        def fake_popen(cmd, **_kwargs) -> FakeProc:
            launched_cmd.append(list(cmd))
            clock.sleep(0.15)  # simulate 150ms until DevTools ready
            return proc

        def fake_dt_factory(ws_url: str) -> FakeDevTools:
            dt = FakeDevTools(ws_url)
            created_devtools.append(dt)
            return dt

        hist_responses = {
            "Startup.BrowserWindow.FirstPaint": [None, 240.4],
            "Startup.FirstWebContents.NonEmptyPaint3": [None, 385.6],
        }

        def fake_histogram(_dt, name: str) -> float | None:
            seq = hist_responses[name]
            return seq.pop(0) if len(seq) > 1 else seq[0]

        result = bc.measure_startup_once(
            Path("chrome.exe"),
            profile,
            "http://127.0.0.1:12345/start",
            bc.BenchConfig(
                headless=True, profile_settle_seconds=0.5, cooldown_seconds=0.0
            ),
            popen_fn=fake_popen,
            devtools_port_fn=lambda _pf, _p, _t: ("9222", "/devtools/browser/abc"),
            devtools_factory=fake_dt_factory,
            histogram_fn=fake_histogram,
            headful_guard=failing_guard,
            clock=clock,
            sleeper=clock.sleep,
        )
        self.assertFalse(stale_port.exists())
        self.assertIn("--headless=new", launched_cmd[0])
        self.assertEqual(result["window_first_paint_ms"], 240.4)
        self.assertEqual(result["first_page_paint_ms"], 385.6)
        self.assertEqual(result["startup_ms"], 385.6)
        self.assertEqual(result["devtools_ready_ms"], 150.0)
        self.assertTrue(created_devtools[0].closed)
        self.assertEqual(created_devtools[0].calls[-1][0], "Browser.close")

    def test_measure_startup_once_fallback_and_force_kill_on_hang(self) -> None:
        profile = self.root / "fallback-profile"
        profile.mkdir()
        clock = FakeClock()
        proc = FakeProc(pid=7777, hang_on_wait=True)
        killed_pids: list[int] = []

        def fake_popen(_cmd, **_kwargs) -> FakeProc:
            clock.sleep(0.22)
            return proc

        result = bc.measure_startup_once(
            Path("chrome.exe"),
            profile,
            "http://127.0.0.1:12345/start",
            bc.BenchConfig(
                headless=True,
                histogram_timeout_seconds=0.4,
                profile_settle_seconds=0.0,
                cooldown_seconds=0.0,
            ),
            popen_fn=fake_popen,
            devtools_port_fn=lambda _pf, _p, _t: ("9222", "/devtools/browser/xyz"),
            devtools_factory=FakeDevTools,
            histogram_fn=lambda _dt, _name: None,
            clock=clock,
            sleeper=clock.sleep,
            kill_fn=killed_pids.append,
        )
        self.assertIsNone(result["window_first_paint_ms"])
        self.assertIsNone(result["first_page_paint_ms"])
        self.assertEqual(result["devtools_ready_ms"], 220.0)
        self.assertEqual(result["startup_ms"], 220.0)
        self.assertEqual(killed_pids, [7777])

    def test_measure_multitab_once_opens_50_tabs_and_cleans_profile(self) -> None:
        clock = FakeClock()
        proc = FakeProc(pid=5050)
        devtools_instances: list[FakeDevTools] = []
        created_profiles: list[Path] = []
        mem_reads = [
            {
                "private_working_set_mb": 120.0,
                "private_commit_mb": 150.0,
                "working_set_mb": 180.0,
                "processes": 5,
                "unread": 0,
            },
            {
                "private_working_set_mb": 1000.0,
                "private_commit_mb": 1250.0,
                "working_set_mb": 1400.0,
                "processes": 32,
                "unread": 0,
            },
        ]

        def make_profile(prefix: str) -> Path:
            p = Path(tempfile.mkdtemp(prefix=prefix, dir=self.root))
            created_profiles.append(p)
            return p

        def fake_dt_factory(ws_url: str) -> FakeDevTools:
            dt = FakeDevTools(ws_url)
            devtools_instances.append(dt)
            return dt

        def fake_titles(_port) -> list[str]:
            # Initial tab is always present; created tabs appear after Target.createTarget calls.
            opened = [
                params["url"]
                for method, params in devtools_instances[0].calls
                if method == "Target.createTarget"
            ]
            return [bc.tab_title(0)] + [
                bc.tab_title(int(url.rsplit("/", 1)[-1])) for url in opened
            ]

        result = bc.measure_multitab_once(
            Path("chrome.exe"),
            "http://127.0.0.1:45678",
            bc.BenchConfig(
                tabs=50,
                settle_seconds=2.0,
                cpu_window_seconds=5.0,
                cpu_sample_interval_seconds=1.0,
                tab_open_delay_seconds=0.0,
                cooldown_seconds=0.0,
                headless=True,
            ),
            measure_memory=True,
            measure_cpu=True,
            popen_fn=lambda _cmd, **_kw: proc,
            devtools_port_fn=lambda _pf, _p, _t: ("9333", "/devtools/browser/1"),
            devtools_factory=fake_dt_factory,
            titles_fn=fake_titles,
            memory_reader=lambda _pid: mem_reads.pop(0),
            cpu_measurer=lambda _pid, win, _intv: {
                "idle_cpu_pct": 0.35,
                "idle_cpu_core_pct": 2.8,
                "idle_cpu_time_s": 0.14,
                "window_s": win,
                "logical_cpus": 8,
                "samples": 5,
            },
            clock=clock,
            sleeper=clock.sleep,
            profile_factory=make_profile,
        )

        target_calls = [
            params["url"]
            for method, params in devtools_instances[0].calls
            if method == "Target.createTarget"
        ]
        self.assertEqual(len(target_calls), 49)
        self.assertEqual(target_calls[0], "http://127.0.0.1:45678/tab/1")
        self.assertEqual(target_calls[-1], "http://127.0.0.1:45678/tab/49")
        self.assertEqual(result["single_tab"]["private_commit_mb"], 150.0)
        self.assertEqual(result["memory"]["private_commit_mb"], 1250.0)
        self.assertEqual(result["memory"]["mb_per_tab_commit"], 25.0)
        self.assertEqual(result["memory"]["mb_per_tab_working_set"], 20.0)
        self.assertEqual(result["idle_cpu"]["idle_cpu_pct"], 0.35)
        self.assertFalse(created_profiles[0].exists())

    def test_measure_multitab_once_raises_and_cleans_up_on_timeout(self) -> None:
        clock = FakeClock()
        created_profiles: list[Path] = []

        def make_profile(prefix: str) -> Path:
            p = Path(tempfile.mkdtemp(prefix=prefix, dir=self.root))
            created_profiles.append(p)
            return p

        with self.assertRaises(RuntimeError) as ctx:
            bc.measure_multitab_once(
                Path("chrome.exe"),
                "http://127.0.0.1:45678",
                bc.BenchConfig(
                    tabs=3,
                    launch_timeout_seconds=0.5,
                    settle_seconds=0.0,
                    cooldown_seconds=0.0,
                    tab_open_delay_seconds=0.0,
                    headless=True,
                ),
                popen_fn=lambda _cmd, **_kw: FakeProc(),
                devtools_port_fn=lambda _pf, _p, _t: ("9333", "/devtools/browser/1"),
                devtools_factory=FakeDevTools,
                titles_fn=lambda _port: [bc.tab_title(0)],
                memory_reader=lambda _pid: {
                    "private_working_set_mb": 50.0,
                    "private_commit_mb": 60.0,
                    "working_set_mb": 70.0,
                    "processes": 2,
                    "unread": 0,
                },
                clock=clock,
                sleeper=clock.sleep,
                profile_factory=make_profile,
            )
        self.assertIn("only 1/3 tabs loaded", str(ctx.exception))
        self.assertFalse(created_profiles[0].exists())

    def test_measure_startup_once_grace_period_and_window_fallback(self) -> None:
        profile = self.root / "grace-profile"
        profile.mkdir()
        clock = FakeClock()

        def fake_histogram(_dt, name: str) -> float | None:
            if name == "Startup.BrowserWindow.FirstPaint":
                return 310.5
            return None

        result = bc.measure_startup_once(
            Path("chrome.exe"),
            profile,
            "http://127.0.0.1:12345/start",
            bc.BenchConfig(
                headless=True,
                histogram_timeout_seconds=15.0,
                histogram_grace_seconds=0.4,
                profile_settle_seconds=0.0,
                cooldown_seconds=0.0,
            ),
            popen_fn=lambda _cmd, **_kw: FakeProc(),
            devtools_port_fn=lambda _pf, _p, _t: ("9222", "/devtools/browser/g"),
            devtools_factory=FakeDevTools,
            histogram_fn=fake_histogram,
            clock=clock,
            sleeper=clock.sleep,
        )
        self.assertEqual(result["window_first_paint_ms"], 310.5)
        self.assertIsNone(result["first_page_paint_ms"])
        self.assertEqual(result["startup_ms"], 310.5)
        # Exited on grace period (~0.4s), well before the 15s histogram timeout.
        self.assertLess(clock.now, 2.0)

    def test_measure_multitab_once_cpu_only_and_memory_only_modes(self) -> None:
        clock = FakeClock()
        mem_calls = {"count": 0}
        cpu_calls = {"count": 0}

        def fake_mem(_pid: int) -> dict:
            mem_calls["count"] += 1
            return {
                "private_working_set_mb": 200.0,
                "private_commit_mb": 250.0,
                "working_set_mb": 300.0,
                "processes": 6,
                "unread": 0,
            }

        def fake_cpu(_pid: int, win: float, _intv: float) -> dict:
            cpu_calls["count"] += 1
            return {
                "idle_cpu_pct": 0.15,
                "idle_cpu_core_pct": 1.2,
                "idle_cpu_time_s": 0.06,
                "window_s": win,
                "logical_cpus": 8,
                "samples": 5,
            }

        cfg = bc.BenchConfig(
            tabs=2,
            settle_seconds=0.0,
            tab_open_delay_seconds=0.0,
            cooldown_seconds=0.0,
            headless=True,
        )

        cpu_only = bc.measure_multitab_once(
            Path("chrome.exe"),
            "http://127.0.0.1:45678",
            cfg,
            measure_memory=False,
            measure_cpu=True,
            popen_fn=lambda _cmd, **_kw: FakeProc(),
            devtools_port_fn=lambda _pf, _p, _t: ("9333", "/devtools/browser/1"),
            devtools_factory=FakeDevTools,
            titles_fn=lambda _port: [bc.tab_title(0), bc.tab_title(1)],
            memory_reader=fake_mem,
            cpu_measurer=fake_cpu,
            clock=clock,
            sleeper=clock.sleep,
            profile_factory=lambda p: Path(tempfile.mkdtemp(prefix=p, dir=self.root)),
        )
        self.assertEqual(mem_calls["count"], 0)
        self.assertEqual(cpu_calls["count"], 1)
        self.assertNotIn("memory", cpu_only)
        self.assertEqual(cpu_only["idle_cpu"]["idle_cpu_pct"], 0.15)

        mem_only = bc.measure_multitab_once(
            Path("chrome.exe"),
            "http://127.0.0.1:45678",
            cfg,
            measure_memory=True,
            measure_cpu=False,
            popen_fn=lambda _cmd, **_kw: FakeProc(),
            devtools_port_fn=lambda _pf, _p, _t: ("9333", "/devtools/browser/1"),
            devtools_factory=FakeDevTools,
            titles_fn=lambda _port: [bc.tab_title(0), bc.tab_title(1)],
            memory_reader=fake_mem,
            cpu_measurer=fake_cpu,
            clock=clock,
            sleeper=clock.sleep,
            profile_factory=lambda p: Path(tempfile.mkdtemp(prefix=p, dir=self.root)),
        )
        self.assertEqual(mem_calls["count"], 2)  # single_tab + multi_tab
        self.assertEqual(cpu_calls["count"], 1)  # unchanged
        self.assertNotIn("idle_cpu", mem_only)
        self.assertEqual(mem_only["memory"]["mb_per_tab_commit"], 125.0)

    def test_measure_workload_once_runs_cdp_workload_and_cleans_profile(self) -> None:
        clock = FakeClock()
        created_profiles: list[Path] = []
        guard_called = {"count": 0}

        def failing_guard() -> None:
            guard_called["count"] += 1
            raise RuntimeError("headful blocked")

        with self.assertRaises(RuntimeError):
            bc.measure_workload_once(
                Path("chrome.exe"),
                "http://127.0.0.1:45678",
                bc.BenchConfig(headless=False),
                headful_guard=failing_guard,
            )
        self.assertEqual(guard_called["count"], 1)

        class WorkloadDevTools(FakeDevTools):
            def call(self, method: str, **params) -> dict:
                self.calls.append((method, params))
                if method == "Runtime.evaluate":
                    expr = params.get("expression", "")
                    if "readyState" in expr:
                        return {
                            "id": len(self.calls),
                            "result": {"result": {"value": True}},
                        }
                    if "__runWorkload" in expr:
                        return {
                            "id": len(self.calls),
                            "result": {
                                "result": {
                                    "value": {
                                        "total_ms": 185.432,
                                        "dom_ms": 74.12,
                                        "json_typed_ms": 65.8,
                                        "canvas_ms": 45.51,
                                        "total_ops": 35000,
                                        "ops_per_sec": 188748.4,
                                        "rounds": 5,
                                        "checksum": 918273,
                                    }
                                }
                            },
                        }
                return {"id": len(self.calls), "result": {}}

        created_dts: list[WorkloadDevTools] = []

        def make_dt(ws_url: str) -> WorkloadDevTools:
            dt = WorkloadDevTools(ws_url)
            created_dts.append(dt)
            return dt

        def make_profile(prefix: str) -> Path:
            p = Path(tempfile.mkdtemp(prefix=prefix, dir=self.root))
            created_profiles.append(p)
            return p

        got = bc.measure_workload_once(
            Path("chrome.exe"),
            "http://127.0.0.1:45678",
            bc.BenchConfig(headless=True, cooldown_seconds=0.0),
            popen_fn=lambda _cmd, **_kw: FakeProc(pid=6161),
            devtools_port_fn=lambda _pf, _p, _t: ("9444", "/devtools/browser/w"),
            devtools_factory=make_dt,
            page_ws_fn=lambda port, **_kw: f"ws://127.0.0.1:{port}/devtools/page/1",
            headful_guard=failing_guard,
            clock=clock,
            sleeper=clock.sleep,
            profile_factory=make_profile,
        )
        self.assertEqual(got["workload_ms"], 185.43)
        self.assertEqual(got["ops_per_sec"], 188748.4)
        self.assertEqual(got["dom_ms"], 74.12)
        self.assertEqual(got["json_typed_ms"], 65.8)
        self.assertEqual(got["canvas_ms"], 45.51)
        self.assertEqual(got["total_ops"], 35000)
        self.assertEqual(got["checksum"], 918273)
        self.assertEqual(len(created_dts), 2)
        self.assertTrue(all(dt.closed for dt in created_dts))
        self.assertFalse(created_profiles[0].exists())

        # JS exception fails loudly and cleans up profile.
        class FailingWorkloadDevTools(FakeDevTools):
            def call(self, method: str, **params) -> dict:
                self.calls.append((method, params))
                if method == "Runtime.evaluate":
                    if "readyState" in params.get("expression", ""):
                        return {"result": {"result": {"value": True}}}
                    return {"result": {"exceptionDetails": {"text": "boom"}}}
                return {"result": {}}

        with self.assertRaises(RuntimeError) as err:
            bc.measure_workload_once(
                Path("chrome.exe"),
                "http://127.0.0.1:45678",
                bc.BenchConfig(headless=True, cooldown_seconds=0.0),
                popen_fn=lambda _cmd, **_kw: FakeProc(),
                devtools_port_fn=lambda _pf, _p, _t: ("9444", "/devtools/browser/w"),
                devtools_factory=FailingWorkloadDevTools,
                page_ws_fn=lambda port, **_kw: f"ws://127.0.0.1:{port}/devtools/page/1",
                clock=clock,
                sleeper=clock.sleep,
                profile_factory=make_profile,
            )
        self.assertIn("workload JS exception", str(err.exception))
        self.assertFalse(created_profiles[-1].exists())


class RunBenchmarksTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=os.environ.get("TMP") or None)
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def test_interleaving_warm_profile_reuse_and_cleanup(self) -> None:
        browsers = [
            bc.BrowserSpec("boring", Path("boring.exe"), "159.0.8154.58"),
            bc.BrowserSpec("chrome", Path("chrome.exe"), "134.0.6998.89"),
        ]
        startup_events: list[tuple[str, Path]] = []
        multitab_events: list[str] = []
        created_profiles: list[Path] = []

        def make_profile(prefix: str) -> Path:
            p = Path(tempfile.mkdtemp(prefix=prefix, dir=self.root))
            created_profiles.append(p)
            return p

        def fake_startup(exe: Path, profile: Path, _url: str, _cfg) -> dict:
            name = exe.stem
            startup_events.append((name, profile))
            base = 350.0 if name == "boring" else 480.0
            # Reused warm profiles are faster.
            is_warm = (
                sum(1 for n, p in startup_events if n == name and p == profile) > 1
            )
            val = base * 0.5 if is_warm else base
            return {
                "startup_ms": val,
                "window_first_paint_ms": val - 40.0,
                "first_page_paint_ms": val,
                "devtools_ready_ms": val - 80.0,
            }

        def fake_multitab(exe: Path, _site: str, cfg, *, measure_memory, measure_cpu):
            name = exe.stem
            multitab_events.append(name)
            commit = 1100.0 if name == "boring" else 1500.0
            pws = 900.0 if name == "boring" else 1300.0
            cpu = 0.25 if name == "boring" else 0.75
            out = {}
            if measure_memory:
                out["single_tab"] = {
                    "private_working_set_mb": 100.0,
                    "private_commit_mb": 130.0,
                    "working_set_mb": 150.0,
                    "processes": 5,
                    "unread": 0,
                }
                out["memory"] = {
                    "private_working_set_mb": pws,
                    "private_commit_mb": commit,
                    "working_set_mb": commit + 100.0,
                    "mb_per_tab_commit": round(commit / cfg.tabs, 2),
                    "mb_per_tab_working_set": round(pws / cfg.tabs, 2),
                    "processes": 20,
                    "unread": 0,
                }
            if measure_cpu:
                out["idle_cpu"] = {
                    "idle_cpu_pct": cpu,
                    "idle_cpu_core_pct": cpu * 8,
                    "idle_cpu_time_s": cpu * 0.8,
                    "window_s": cfg.cpu_window_seconds,
                    "logical_cpus": 8,
                    "samples": 5,
                }
            return out

        fake_srv = FakeServer()
        cfg = bc.BenchConfig(
            suites=bc.ALL_SUITES,
            cold_runs=2,
            warm_runs=2,
            memory_runs=2,
            tabs=50,
            headless=True,
            label="R5-bench",
        )
        report = bc.run_benchmarks(
            browsers,
            cfg,
            startup_runner=fake_startup,
            multitab_runner=fake_multitab,
            server_factory=lambda: fake_srv,
            profile_factory=make_profile,
        )

        self.assertTrue(fake_srv.entered and fake_srv.exited)
        # Round-robin order: cold (2x2), then warm (2x2).
        self.assertEqual(
            [n for n, _ in startup_events],
            [
                "boring",
                "chrome",
                "boring",
                "chrome",
                "boring",
                "chrome",
                "boring",
                "chrome",
            ],
        )
        # Cold run 0 profiles are distinct from cold run 1 profiles, and reused for all warm runs!
        boring_profiles = [p for n, p in startup_events if n == "boring"]
        self.assertNotEqual(boring_profiles[0], boring_profiles[1])
        self.assertEqual(boring_profiles[2], boring_profiles[0])
        self.assertEqual(boring_profiles[3], boring_profiles[0])
        self.assertEqual(multitab_events, ["boring", "chrome", "boring", "chrome"])

        # Every temporary profile directory is cleaned up.
        for prof in created_profiles:
            self.assertFalse(prof.exists(), f"leaked temp profile: {prof}")

        self.assertEqual(report["schema_version"], bc.SCHEMA_VERSION)
        self.assertEqual(report["label"], "R5-bench")
        self.assertEqual(
            report["browsers"]["boring"]["cold_startup"]["startup_ms"]["median"], 350.0
        )
        self.assertEqual(
            report["browsers"]["boring"]["warm_startup"]["startup_ms"]["median"], 175.0
        )
        self.assertEqual(
            report["browsers"]["chrome"]["memory"]["private_commit_mb"]["median"],
            1500.0,
        )
        self.assertEqual(report["comparison"]["reference"], "boring")
        self.assertGreater(
            report["comparison"]["vs"]["chrome"]["cold_startup_ms_pct_diff"], 0
        )

    def test_warm_startup_standalone_seeds_profile_and_cleans_up(self) -> None:
        browsers = [bc.BrowserSpec("boring", Path("boring.exe"), "159.0.8154.58")]
        seen_profiles: list[Path] = []
        created_profiles: list[Path] = []

        def make_profile(prefix: str) -> Path:
            p = Path(tempfile.mkdtemp(prefix=prefix, dir=self.root))
            created_profiles.append(p)
            return p

        def fake_startup(_exe: Path, profile: Path, _url: str, _cfg) -> dict:
            seen_profiles.append(profile)
            return {
                "startup_ms": 180.0,
                "window_first_paint_ms": 140.0,
                "first_page_paint_ms": 180.0,
                "devtools_ready_ms": 120.0,
            }

        report = bc.run_benchmarks(
            browsers,
            bc.BenchConfig(suites=("warm_startup",), warm_runs=3, headless=True),
            startup_runner=fake_startup,
            server_factory=FakeServer,
            profile_factory=make_profile,
        )
        # 1 seed launch + 3 measured warm runs, all sharing the same profile.
        self.assertEqual(len(seen_profiles), 4)
        self.assertEqual(len(set(seen_profiles)), 1)
        self.assertEqual(
            report["browsers"]["boring"]["warm_startup"]["startup_ms"]["n"], 3
        )
        self.assertNotIn("cold_startup", report["browsers"]["boring"])
        self.assertFalse(created_profiles[0].exists())

    def test_workload_suite_interleaving_summary_and_comparison(self) -> None:
        browsers = [
            bc.BrowserSpec("boring", Path("boring.exe"), "159.0.8154.58"),
            bc.BrowserSpec("chrome", Path("chrome.exe"), "159.0.8154.110"),
        ]
        seen: list[str] = []

        def fake_workload(exe: Path, _site: str, _cfg) -> dict:
            name = exe.stem
            seen.append(name)
            ms = 160.0 if name == "boring" else 200.0
            ops = 150000.0 if name == "boring" else 120000.0
            return {
                "workload_ms": ms,
                "ops_per_sec": ops,
                "dom_ms": ms * 0.4,
                "json_typed_ms": ms * 0.35,
                "canvas_ms": ms * 0.25,
                "total_ops": 24000,
                "checksum": 12345,
            }

        report = bc.run_benchmarks(
            browsers,
            bc.BenchConfig(
                suites=(bc.WORKLOAD_SUITE,),
                workload_runs=2,
                headless=True,
                label="wl-test",
            ),
            workload_runner=fake_workload,
            server_factory=FakeServer,
        )
        self.assertEqual(seen, ["boring", "chrome", "boring", "chrome"])
        self.assertEqual(
            report["browsers"]["boring"]["workload"]["workload_ms"]["median"], 160.0
        )
        self.assertEqual(
            report["browsers"]["boring"]["workload"]["ops_per_sec"]["median"], 150000.0
        )
        self.assertEqual(
            report["comparison"]["vs"]["chrome"]["workload_ms_pct_diff"], 25.0
        )
        self.assertEqual(
            report["comparison"]["vs"]["chrome"]["workload_ops_per_sec_pct_diff"], -20.0
        )
        md = bc.format_markdown(report)
        self.assertNotIn("\u2014", md)
        self.assertIn("Workload med (ms)", md)
        self.assertIn("Workload (ops/s)", md)
        self.assertIn("higher is better for ops/s", md)


class StatsAndRegressionTest(unittest.TestCase):
    def test_percentile_and_summarize_samples(self) -> None:
        self.assertIsNone(bc.percentile([], 95))
        self.assertEqual(bc.percentile([42.0], 95), 42.0)
        self.assertAlmostEqual(bc.percentile([10, 20, 30, 40, 50], 95), 48.0)
        self.assertAlmostEqual(bc.percentile([10, 20], 50), 15.0)
        self.assertEqual(bc.percentile([5, 1, 9], 0), 1.0)
        self.assertEqual(bc.percentile([5, 1, 9], 100), 9.0)
        with self.assertRaises(ValueError):
            bc.percentile([1, 2], 101)

        summary = bc.summarize_samples([100.0, None, 200.0, 300.0, 400.0, 500.0])
        self.assertEqual(summary["n"], 5)
        self.assertEqual(summary["median"], 300.0)
        self.assertEqual(summary["p95"], 480.0)
        self.assertEqual(summary["min"], 100.0)
        self.assertEqual(summary["max"], 500.0)
        self.assertEqual(summary["mean"], 300.0)

        empty = bc.summarize_samples([None, None])
        self.assertEqual(empty["n"], 0)
        self.assertIsNone(empty["median"])
        self.assertIsNone(empty["p95"])

    def test_regression_pass_exact_boundary_and_failures(self) -> None:
        baseline = _sample_report(
            cold_boring=400.0,
            warm_boring=200.0,
            commit_boring=1000.0,
            pws_boring=800.0,
            cpu_boring=0.2,
        )
        thresholds = bc.RegressionThresholds(
            cold_startup_pct=10.0,
            warm_startup_pct=10.0,
            memory_pct=10.0,
            idle_cpu_pct=25.0,
            idle_cpu_abs_pct_points=0.5,
        )

        # Exact boundary (+10.0% cold startup, +0.30pp idle CPU below 0.50pp noise floor) passes.
        at_limit = _sample_report(
            cold_boring=440.0,
            warm_boring=190.0,
            commit_boring=1100.0,
            pws_boring=880.0,
            cpu_boring=0.5,
        )
        res_pass = bc.evaluate_regression(at_limit, baseline, thresholds)
        self.assertTrue(res_pass["passed"])
        self.assertEqual(res_pass["target_browsers"], ["boring"])
        self.assertTrue(all(not c["regressed"] for c in res_pass["checks"]))

        # Exceeding cold startup (+15%) and memory (+15%) and idle CPU (+0.8pp > floor & +400%) fails.
        regressed = _sample_report(
            cold_boring=460.0,
            warm_boring=200.0,
            commit_boring=1150.0,
            pws_boring=850.0,
            cpu_boring=1.0,
        )
        res_fail = bc.evaluate_regression(regressed, baseline, thresholds)
        self.assertFalse(res_fail["passed"])
        failed_metrics = {c["metric"] for c in res_fail["checks"] if c["regressed"]}
        self.assertEqual(
            failed_metrics,
            {
                "cold_startup.startup_ms.median",
                "memory.private_commit_mb.median",
                "idle_cpu.idle_cpu_pct.median",
            },
        )

    def test_regression_zero_baseline_idle_cpu_and_p95_mode(self) -> None:
        baseline = _sample_report(
            cold_boring=400.0, cold_boring_p95=420.0, cpu_boring=0.0
        )
        # Small rise from 0.0 -> 0.25% is below 0.5pp noise floor -> pass.
        small = _sample_report(
            cold_boring=400.0, cold_boring_p95=420.0, cpu_boring=0.25
        )
        res_small = bc.evaluate_regression(
            small, baseline, bc.RegressionThresholds(idle_cpu_abs_pct_points=0.5)
        )
        self.assertTrue(res_small["passed"])

        # Large rise from 0.0 -> 0.8% exceeds 0.5pp floor -> regression even with 0 baseline.
        large = _sample_report(cold_boring=400.0, cold_boring_p95=420.0, cpu_boring=0.8)
        res_large = bc.evaluate_regression(
            large, baseline, bc.RegressionThresholds(idle_cpu_abs_pct_points=0.5)
        )
        self.assertFalse(res_large["passed"])

        # p95 regression check catches tail-latency regression even when median is unchanged.
        tail_spike = _sample_report(
            cold_boring=400.0, cold_boring_p95=520.0, cpu_boring=0.0
        )
        res_med = bc.evaluate_regression(
            tail_spike, baseline, bc.RegressionThresholds(stat="median")
        )
        self.assertTrue(res_med["passed"])
        res_p95 = bc.evaluate_regression(
            tail_spike, baseline, bc.RegressionThresholds(stat="p95")
        )
        self.assertFalse(res_p95["passed"])

    def test_regression_missing_overlap_fails_safely(self) -> None:
        cur = _sample_report(suites=("cold_startup",))
        base = _sample_report(suites=("memory",))
        res = bc.evaluate_regression(cur, base, bc.RegressionThresholds())
        self.assertFalse(res["passed"])
        self.assertIn("no overlapping numeric metrics", res["error"])

        res_missing_browser = bc.evaluate_regression(
            cur, base, bc.RegressionThresholds(), target_browsers=["edge"]
        )
        self.assertFalse(res_missing_browser["passed"])
        self.assertIn("not present", res_missing_browser["error"])

    def test_format_markdown_includes_table_diffs_and_regression_no_em_dash(
        self,
    ) -> None:
        report = _sample_report()
        baseline = _sample_report(cold_boring=300.0)
        report["regression"] = bc.evaluate_regression(
            report, baseline, bc.RegressionThresholds()
        )
        md = bc.format_markdown(report)
        self.assertNotIn("\u2014", md)
        self.assertIn("## Browser Performance Comparison (test-run)", md)
        self.assertIn("| **boring** | 159.0.8154.58 |", md)
        self.assertIn("| chrome | 134.0.6998.89 |", md)
        self.assertIn("50-Tab Commit med (MB)", md)
        self.assertIn("Idle CPU med (%)", md)
        self.assertIn("(+25.0%)", md)
        self.assertIn("### Regression Check: REGRESSION DETECTED", md)
        self.assertIn("| REGRESSION |", md)

    def test_regression_all_browsers_suite_parsing_and_subset_markdown(self) -> None:
        self.assertEqual(bc.parse_suites("all"), bc.ALL_SUITES)
        self.assertEqual(
            bc.parse_suites(" Memory , COLD_STARTUP "),
            ("cold_startup", "memory"),
        )
        with self.assertRaises(ValueError):
            bc.parse_suites(",")
        with self.assertRaises(ValueError):
            bc.parse_suites("unknown_suite")

        baseline = _sample_report(cold_boring=400.0, cold_chrome=500.0)
        current = _sample_report(cold_boring=410.0, cold_chrome=650.0)
        res_all = bc.evaluate_regression(
            current,
            baseline,
            bc.RegressionThresholds(cold_startup_pct=10.0),
            target_browsers=["all"],
        )
        self.assertEqual(res_all["target_browsers"], ["boring", "chrome"])
        self.assertFalse(res_all["passed"])
        failed = [
            (c["browser"], c["metric"]) for c in res_all["checks"] if c["regressed"]
        ]
        self.assertEqual(failed, [("chrome", "cold_startup.startup_ms.median")])

        # Subset suites omit unused columns in Markdown.
        subset = _sample_report(suites=("cold_startup", "warm_startup"))
        md = bc.format_markdown(subset)
        self.assertIn("Cold Startup med / p95 (ms)", md)
        self.assertIn("Warm Startup med / p95 (ms)", md)
        self.assertNotIn("Commit med (MB)", md)
        self.assertNotIn("Idle CPU med (%)", md)

        # Invalid reference browser raises ValueError.
        with self.assertRaises(ValueError):
            bc.pick_reference_browser(["boring", "chrome"], "safari")

        # Source hygiene: uses drive.devtools_port, never reads port_file directly.
        source = (TOOLS / "bench_compare.py").read_text(encoding="utf-8")
        self.assertNotIn("port_file.read_text()", source)
        self.assertNotIn("\u2014", source)

    def test_workload_suite_parsing_and_regression_check(self) -> None:
        self.assertEqual(bc.parse_suites("all"), bc.ALL_SUITES)
        self.assertEqual(
            bc.parse_suites("all", with_workload=True),
            (*bc.ALL_SUITES, bc.WORKLOAD_SUITE),
        )
        self.assertEqual(bc.parse_suites("workload"), (bc.WORKLOAD_SUITE,))
        self.assertEqual(
            bc.parse_suites("memory", with_workload=True),
            ("memory", bc.WORKLOAD_SUITE),
        )

        suites = (*bc.ALL_SUITES, bc.WORKLOAD_SUITE)
        baseline = _sample_report(suites=suites, workload_boring_ms=200.0)
        ok_cur = _sample_report(suites=suites, workload_boring_ms=215.0)
        res_ok = bc.evaluate_regression(
            ok_cur, baseline, bc.RegressionThresholds(workload_pct=10.0)
        )
        self.assertTrue(res_ok["passed"])

        slow_cur = _sample_report(suites=suites, workload_boring_ms=230.0)
        res_fail = bc.evaluate_regression(
            slow_cur, baseline, bc.RegressionThresholds(workload_pct=10.0)
        )
        self.assertFalse(res_fail["passed"])
        failed = [c["metric"] for c in res_fail["checks"] if c["regressed"]]
        self.assertEqual(failed, ["workload.workload_ms.median"])


class CliTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=os.environ.get("TMP") or None)
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def test_dry_run_prints_plan_without_running(self) -> None:
        called = {"runner": 0}
        fake_browsers = [
            bc.BrowserSpec("boring", Path(r"E:\fake\chrome.exe"), "159.0.8154.58"),
            bc.BrowserSpec("chrome", Path(r"C:\fake\chrome.exe"), "134.0.6998.89"),
        ]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = bc.main(
                [
                    "--dry-run",
                    "--headless",
                    "--tabs",
                    "25",
                    "--suites",
                    "cold_startup,memory",
                ],
                runner=lambda *_a, **_kw: called.__setitem__("runner", 1) or {},
                browser_resolver=lambda *_a, **_kw: fake_browsers,
            )
        self.assertEqual(rc, 0)
        self.assertEqual(called["runner"], 0)
        plan = json.loads(buf.getvalue())
        self.assertEqual(plan["tabs"], 25)
        self.assertEqual(plan["suites"], ["cold_startup", "memory"])
        self.assertEqual([b["name"] for b in plan["browsers"]], ["boring", "chrome"])

        # --with-workload opts into the workload suite cleanly.
        buf_wl = io.StringIO()
        with contextlib.redirect_stdout(buf_wl):
            rc_wl = bc.main(
                ["--dry-run", "--headless", "--with-workload", "--workload-runs", "4"],
                runner=lambda *_a, **_kw: called.__setitem__("runner", 1) or {},
                browser_resolver=lambda *_a, **_kw: fake_browsers,
            )
        self.assertEqual(rc_wl, 0)
        plan_wl = json.loads(buf_wl.getvalue())
        self.assertEqual(plan_wl["suites"], [*bc.ALL_SUITES, bc.WORKLOAD_SUITE])
        self.assertEqual(plan_wl["workload_runs"], 4)

    def test_cli_writes_json_markdown_and_baseline_exit_codes(self) -> None:
        baseline_path = self.root / "baseline.json"
        baseline_path.write_text(
            json.dumps(_sample_report(cold_boring=400.0)), encoding="utf-8"
        )
        json_out = self.root / "out" / "report.json"
        md_out = self.root / "out" / "report.md"
        fake_browsers = [bc.BrowserSpec("boring", Path("boring.exe"), "159.0.8154.58")]

        # Passing baseline check -> exit 0.
        with contextlib.redirect_stdout(io.StringIO()):
            rc_ok = bc.main(
                [
                    "--headless",
                    "--baseline",
                    str(baseline_path),
                    "--json",
                    str(json_out),
                    "--markdown",
                    str(md_out),
                ],
                runner=lambda *_a, **_kw: _sample_report(cold_boring=420.0),
                browser_resolver=lambda *_a, **_kw: fake_browsers,
            )
        self.assertEqual(rc_ok, 0)
        self.assertTrue(json_out.is_file())
        self.assertTrue(md_out.is_file())
        written = json.loads(json_out.read_text(encoding="utf-8"))
        self.assertTrue(written["regression"]["passed"])
        self.assertIn("### Regression Check: PASS", md_out.read_text(encoding="utf-8"))

        # Regressing baseline check -> exit 1.
        with contextlib.redirect_stdout(io.StringIO()):
            rc_fail = bc.main(
                [
                    "--headless",
                    "--baseline",
                    str(baseline_path),
                    "--max-cold-startup-regression-pct",
                    "5.0",
                    "--json",
                    str(json_out),
                ],
                runner=lambda *_a, **_kw: _sample_report(cold_boring=460.0),
                browser_resolver=lambda *_a, **_kw: fake_browsers,
            )
        self.assertEqual(rc_fail, 1)
        failed_report = json.loads(json_out.read_text(encoding="utf-8"))
        self.assertFalse(failed_report["regression"]["passed"])

    def test_cli_compare_only_offline_mode(self) -> None:
        base_file = self.root / "base.json"
        cur_file = self.root / "cur.json"
        base_file.write_text(
            json.dumps(_sample_report(commit_boring=1000.0)), encoding="utf-8"
        )
        cur_file.write_text(
            json.dumps(_sample_report(commit_boring=1250.0)), encoding="utf-8"
        )

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = bc.main(
                [
                    "--compare-only",
                    str(cur_file),
                    "--baseline",
                    str(base_file),
                    "--max-memory-regression-pct",
                    "10.0",
                ]
            )
        self.assertEqual(rc, 1)
        self.assertIn("REGRESSION DETECTED", buf.getvalue())

    def test_cli_validation_errors_exit_2(self) -> None:
        bad_cases = [
            ["--tabs", "0"],
            ["--cold-runs", "0"],
            ["--workload-runs", "0"],
            ["--suites", "not_a_suite"],
            ["--max-memory-regression-pct", "-1"],
            ["--max-workload-regression-pct", "-1"],
            ["--compare-only", str(self.root / "missing.json")],
            ["--browser", "invalid_without_equals"],
        ]
        for argv in bad_cases:
            with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(bc.main(argv), 2)


if __name__ == "__main__":
    unittest.main()
