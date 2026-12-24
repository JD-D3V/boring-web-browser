#!/usr/bin/env python3
r"""Repeatable competitive performance benchmark harness for Boring Browser.

Runs reproducible head-to-head benchmarks comparing Boring Browser against
baseline Chromium-family browsers (such as installed Google Chrome and
Microsoft Edge, auto-discovered or provided via CLI flags) across four suites:

  cold_startup  Startup time across N runs with a brand-new temporary profile
                per run (median and p95). True cold disk-cache measurements
                require a reboot; clean-profile runs are the closest a script
                can reproduce deterministically.
  warm_startup  Startup time across N runs reusing a seeded temporary profile
                (median and p95).
  memory        Multi-tab memory footprint across a configurable number of tabs
                (default 50) served from a local deterministic HTTP server on
                127.0.0.1 so there is zero external network variance.
  idle_cpu      Multi-process CPU usage measured over a settled window on the
                loaded local fixture tabs.
  workload      Opt-in (--with-workload) deterministic local Speedometer-style
                JS/DOM/Canvas responsiveness workload reporting workload_ms and
                ops_per_sec with zero external network requests.

All browsers receive identical launch switches, run in temporary profiles under
TMP (never touching a real user profile), and are interleaved round-robin so
transient host load affects every browser equally.

Outputs:
  - Machine-readable JSON report (--json)
  - Concise GitHub-Flavored Markdown comparison table (stdout and --markdown)
  - Optional --baseline <json> regression-check mode exiting non-zero (1) when
    any metric exceeds configurable regression thresholds.

Usage:
  python bench_compare.py --headless --tabs 50 --json report.json
  python bench_compare.py --browser boring=E:\ung-159-58\build\src\out\Default\chrome.exe \
      --browser chrome="C:\Program Files\Google\Chrome\Application\chrome.exe" \
      --baseline prev.json --markdown summary.md
  python bench_compare.py --compare-only current.json --baseline prev.json
"""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import functools
import json
import math
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

# Ensure sibling modules under boring-core/tools are importable regardless of cwd.
_TOOLS_DIR = Path(__file__).resolve().parent
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))

import safe_ports  # noqa: E402
from drive import CHROME as DEFAULT_BORING_CHROME  # noqa: E402
from drive import children_of, devtools_port, require_headful  # noqa: E402
from measure_startup import DevTools, histogram_ms  # noqa: E402

safe_ports.install()

SCHEMA_VERSION = 1
ALL_SUITES: tuple[str, ...] = ("cold_startup", "warm_startup", "memory", "idle_cpu")
WORKLOAD_SUITE = "workload"
VALID_SUITES: tuple[str, ...] = (*ALL_SUITES, WORKLOAD_SUITE)
DISCOVERED_BROWSER_ORDER: tuple[str, ...] = (
    "boring",
    "chrome",
    "edge",
    "brave",
    "vivaldi",
)

HISTOGRAMS: dict[str, str] = {
    "window_first_paint_ms": "Startup.BrowserWindow.FirstPaint",
    "first_page_paint_ms": "Startup.FirstWebContents.NonEmptyPaint3",
}

MB = 1024 * 1024
DEFAULT_TABS = 50
DEFAULT_COLD_RUNS = 5
DEFAULT_WARM_RUNS = 5
DEFAULT_MEMORY_RUNS = 3
DEFAULT_WORKLOAD_RUNS = 3
DEFAULT_SETTLE_SECONDS = 15.0
DEFAULT_CPU_WINDOW_SECONDS = 10.0
DEFAULT_CPU_SAMPLE_INTERVAL = 1.0
DEFAULT_PROFILE_SETTLE_SECONDS = 2.0
DEFAULT_HISTOGRAM_TIMEOUT_SECONDS = 15.0
DEFAULT_HISTOGRAM_GRACE_SECONDS = 3.0
DEFAULT_TAB_OPEN_DELAY_SECONDS = 0.05
DEFAULT_CLOSE_TIMEOUT_SECONDS = 20.0
DEFAULT_LAUNCH_TIMEOUT_SECONDS = 60.0
DEFAULT_WORKLOAD_TIMEOUT_SECONDS = 60.0
DEFAULT_COOLDOWN_SECONDS = 1.5

_VERSION_DIR_RE = re.compile(r"^\d+\.\d+\.\d+\.\d+$")
_TAB_PATH_RE = re.compile(r"^/tab/(\d+)$")
_TREE_COMMENT_RE = re.compile(r"^#\s*tree\s+(.+)$")

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_AND_READ = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ
_FILETIME_TICKS_PER_SECOND = 10_000_000
_WINDOWS_EPOCH_OFFSET_SECONDS = 11_644_473_600


@dataclass(frozen=True)
class BrowserSpec:
    """Resolved browser binary to benchmark."""

    name: str
    exe: Path
    version: str | None = None


@dataclass(frozen=True)
class RegressionThresholds:
    """Maximum allowed regression percentages and noise floors."""

    cold_startup_pct: float = 10.0
    warm_startup_pct: float = 10.0
    memory_pct: float = 10.0
    idle_cpu_pct: float = 25.0
    idle_cpu_abs_pct_points: float = 0.5
    workload_pct: float = 10.0
    stat: str = "median"

    def to_dict(self) -> dict[str, Any]:
        return {
            "cold_startup_pct": self.cold_startup_pct,
            "warm_startup_pct": self.warm_startup_pct,
            "memory_pct": self.memory_pct,
            "idle_cpu_pct": self.idle_cpu_pct,
            "idle_cpu_abs_pct_points": self.idle_cpu_abs_pct_points,
            "workload_pct": self.workload_pct,
            "stat": self.stat,
        }


@dataclass(frozen=True)
class PresetSpec:
    """Named benchmark preset configuring suites, runs, tabs, and target browsers."""

    name: str
    suites: tuple[str, ...]
    tabs: int
    cold_runs: int
    warm_runs: int
    memory_runs: int
    workload_runs: int
    settle_seconds: float
    cpu_window_seconds: float
    reference_browser: str
    browsers: tuple[str, ...]
    label: str


PRESETS: dict[str, PresetSpec] = {
    "r6-vs-chrome": PresetSpec(
        name="r6-vs-chrome",
        suites=(*ALL_SUITES, WORKLOAD_SUITE),
        tabs=DEFAULT_TABS,
        cold_runs=DEFAULT_COLD_RUNS,
        warm_runs=DEFAULT_WARM_RUNS,
        memory_runs=DEFAULT_MEMORY_RUNS,
        workload_runs=DEFAULT_WORKLOAD_RUNS,
        settle_seconds=DEFAULT_SETTLE_SECONDS,
        cpu_window_seconds=DEFAULT_CPU_WINDOW_SECONDS,
        reference_browser="boring",
        browsers=("boring", "chrome"),
        label="r6-vs-chrome",
    ),
}


@dataclass(frozen=True)
class BenchConfig:
    """Complete benchmark run configuration."""

    suites: tuple[str, ...] = ALL_SUITES
    cold_runs: int = DEFAULT_COLD_RUNS
    warm_runs: int = DEFAULT_WARM_RUNS
    memory_runs: int = DEFAULT_MEMORY_RUNS
    workload_runs: int = DEFAULT_WORKLOAD_RUNS
    tabs: int = DEFAULT_TABS
    settle_seconds: float = DEFAULT_SETTLE_SECONDS
    cpu_window_seconds: float = DEFAULT_CPU_WINDOW_SECONDS
    cpu_sample_interval_seconds: float = DEFAULT_CPU_SAMPLE_INTERVAL
    profile_settle_seconds: float = DEFAULT_PROFILE_SETTLE_SECONDS
    histogram_timeout_seconds: float = DEFAULT_HISTOGRAM_TIMEOUT_SECONDS
    histogram_grace_seconds: float = DEFAULT_HISTOGRAM_GRACE_SECONDS
    tab_open_delay_seconds: float = DEFAULT_TAB_OPEN_DELAY_SECONDS
    launch_timeout_seconds: float = DEFAULT_LAUNCH_TIMEOUT_SECONDS
    workload_timeout_seconds: float = DEFAULT_WORKLOAD_TIMEOUT_SECONDS
    close_timeout_seconds: float = DEFAULT_CLOSE_TIMEOUT_SECONDS
    cooldown_seconds: float = DEFAULT_COOLDOWN_SECONDS
    headless: bool = False
    start_url: str | None = None
    label: str = ""
    reference_browser: str | None = None
    preset: str | None = None
    extra_browser_args: tuple[str, ...] = field(default_factory=tuple)


# ---------------------------------------------------------------------------
# Browser discovery & version detection
# ---------------------------------------------------------------------------


def parse_upstream_tree(upstream_version_path: Path | None = None) -> Path | None:
    """Read the `# tree <path>` entry from boring-core/UPSTREAM_VERSION if present."""
    path = upstream_version_path or (_TOOLS_DIR.parent / "UPSTREAM_VERSION")
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    for line in text.splitlines():
        match = _TREE_COMMENT_RE.match(line.strip())
        if match:
            raw = match.group(1).strip()
            if raw:
                return Path(raw)
    return None


def _dedupe_paths(paths: Sequence[Path]) -> list[Path]:
    seen: set[str] = set()
    unique: list[Path] = []
    for path in paths:
        key = os.path.normcase(str(path))
        if key not in seen:
            seen.add(key)
            unique.append(path)
    return unique


def candidate_browser_paths(
    env: Mapping[str, str] | None = None,
    *,
    which: Callable[[str], str | None] = shutil.which,
    upstream_version_path: Path | None = None,
) -> dict[str, list[Path]]:
    """Return ordered candidate executable paths for boring, chrome, edge, brave, and vivaldi."""
    use_defaults = env is None
    env_map = os.environ if env is None else env
    program_files = env_map.get(
        "ProgramFiles", r"C:\Program Files" if use_defaults else ""
    )
    program_files_x86 = env_map.get(
        "ProgramFiles(x86)", r"C:\Program Files (x86)" if use_defaults else ""
    )
    local_app_data = env_map.get("LOCALAPPDATA", "")

    boring_candidates: list[Path] = []
    if env_map.get("BORING_EXE"):
        boring_candidates.append(Path(env_map["BORING_EXE"]))
    if env_map.get("BORING_OUT"):
        boring_candidates.append(Path(env_map["BORING_OUT"]) / "chrome.exe")
    upstream_tree = parse_upstream_tree(upstream_version_path)
    if upstream_tree is not None:
        boring_candidates.append(
            upstream_tree / "build" / "src" / "out" / "Default" / "chrome.exe"
        )
    if local_app_data:
        boring_candidates.append(
            Path(local_app_data) / "BoringBrowser" / "Application" / "chrome.exe"
        )
    if program_files:
        boring_candidates.append(
            Path(program_files) / "BoringBrowser" / "Application" / "chrome.exe"
        )
    if program_files_x86:
        boring_candidates.append(
            Path(program_files_x86) / "BoringBrowser" / "Application" / "chrome.exe"
        )
    if use_defaults:
        boring_candidates.append(Path(DEFAULT_BORING_CHROME))

    chrome_candidates: list[Path] = []
    if program_files:
        chrome_candidates.append(
            Path(program_files) / "Google" / "Chrome" / "Application" / "chrome.exe"
        )
    if program_files_x86:
        chrome_candidates.append(
            Path(program_files_x86) / "Google" / "Chrome" / "Application" / "chrome.exe"
        )
    if local_app_data:
        chrome_candidates.append(
            Path(local_app_data) / "Google" / "Chrome" / "Application" / "chrome.exe"
        )
    for binary in ("chrome", "google-chrome", "chromium"):
        found = which(binary)
        if found:
            chrome_candidates.append(Path(found))

    edge_candidates: list[Path] = []
    if program_files_x86:
        edge_candidates.append(
            Path(program_files_x86)
            / "Microsoft"
            / "Edge"
            / "Application"
            / "msedge.exe"
        )
    if program_files:
        edge_candidates.append(
            Path(program_files) / "Microsoft" / "Edge" / "Application" / "msedge.exe"
        )
    if local_app_data:
        edge_candidates.append(
            Path(local_app_data) / "Microsoft" / "Edge" / "Application" / "msedge.exe"
        )
    for binary in ("msedge", "microsoft-edge"):
        found = which(binary)
        if found:
            edge_candidates.append(Path(found))

    brave_candidates: list[Path] = []
    if program_files:
        brave_candidates.append(
            Path(program_files)
            / "BraveSoftware"
            / "Brave-Browser"
            / "Application"
            / "brave.exe"
        )
    if program_files_x86:
        brave_candidates.append(
            Path(program_files_x86)
            / "BraveSoftware"
            / "Brave-Browser"
            / "Application"
            / "brave.exe"
        )
    if local_app_data:
        brave_candidates.append(
            Path(local_app_data)
            / "BraveSoftware"
            / "Brave-Browser"
            / "Application"
            / "brave.exe"
        )
    for binary in ("brave", "brave-browser"):
        found = which(binary)
        if found:
            brave_candidates.append(Path(found))

    vivaldi_candidates: list[Path] = []
    if program_files:
        vivaldi_candidates.append(
            Path(program_files) / "Vivaldi" / "Application" / "vivaldi.exe"
        )
    if program_files_x86:
        vivaldi_candidates.append(
            Path(program_files_x86) / "Vivaldi" / "Application" / "vivaldi.exe"
        )
    if local_app_data:
        vivaldi_candidates.append(
            Path(local_app_data) / "Vivaldi" / "Application" / "vivaldi.exe"
        )
    for binary in ("vivaldi", "vivaldi-stable"):
        found = which(binary)
        if found:
            vivaldi_candidates.append(Path(found))

    return {
        "boring": _dedupe_paths(boring_candidates),
        "chrome": _dedupe_paths(chrome_candidates),
        "edge": _dedupe_paths(edge_candidates),
        "brave": _dedupe_paths(brave_candidates),
        "vivaldi": _dedupe_paths(vivaldi_candidates),
    }


def detect_browser_version(exe: Path) -> str | None:
    """Detect Chromium/Chrome/Edge version from sibling metadata without launching."""
    parent = exe.parent
    try:
        entries = list(parent.iterdir())
    except OSError:
        entries = []

    version_dirs: list[tuple[tuple[int, ...], str]] = []
    for entry in entries:
        if entry.is_dir() and _VERSION_DIR_RE.match(entry.name):
            version_dirs.append(
                (tuple(int(part) for part in entry.name.split(".")), entry.name)
            )
    if version_dirs:
        version_dirs.sort()
        return version_dirs[-1][1]

    # Build output layout: <src>/out/Default/chrome.exe -> <src>/chrome/VERSION.
    version_file = parent.parent.parent / "chrome" / "VERSION"
    try:
        raw = version_file.read_text(encoding="utf-8")
    except OSError:
        return None
    fields: dict[str, str] = {}
    for line in raw.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            fields[key.strip()] = value.strip()
    parts = [fields.get(k) for k in ("MAJOR", "MINOR", "BUILD", "PATCH")]
    if all(parts):
        return ".".join(part for part in parts if part is not None)
    return None


def discover_browsers(
    env: Mapping[str, str] | None = None,
    *,
    exists: Callable[[Path], bool] | None = None,
    which: Callable[[str], str | None] = shutil.which,
    upstream_version_path: Path | None = None,
) -> list[BrowserSpec]:
    """Auto-discover installed Boring Browser, Chrome, Edge, Brave, and Vivaldi binaries."""
    check_exists = exists or (lambda p: p.is_file())
    candidates = candidate_browser_paths(
        env, which=which, upstream_version_path=upstream_version_path
    )
    found: list[BrowserSpec] = []
    for name in DISCOVERED_BROWSER_ORDER:
        for path in candidates[name]:
            if check_exists(path):
                found.append(
                    BrowserSpec(
                        name=name,
                        exe=path,
                        version=detect_browser_version(path),
                    )
                )
                break
    return found


def parse_browser_spec(raw: str) -> tuple[str, Path]:
    """Parse a `NAME=EXE` CLI argument."""
    if "=" not in raw:
        raise ValueError(f"invalid --browser spec {raw!r}: expected NAME=EXE")
    name, exe = raw.split("=", 1)
    name = name.strip()
    exe = exe.strip()
    if not name:
        raise ValueError(f"invalid --browser spec {raw!r}: browser name is empty")
    if not exe:
        raise ValueError(f"invalid --browser spec {raw!r}: executable path is empty")
    return name, Path(exe)


def resolve_browsers(
    explicit_specs: Sequence[str] = (),
    *,
    boring_exe: str | None = None,
    chrome_exe: str | None = None,
    edge_exe: str | None = None,
    brave_exe: str | None = None,
    vivaldi_exe: str | None = None,
    discover: bool = False,
    env: Mapping[str, str] | None = None,
    exists: Callable[[Path], bool] | None = None,
    which: Callable[[str], str | None] = shutil.which,
    upstream_version_path: Path | None = None,
    verify_exists: bool = True,
) -> list[BrowserSpec]:
    """Resolve the ordered list of browsers to benchmark.

    If `--browser NAME=EXE` is provided, only those explicitly specified
    browsers (plus any `--boring`/`--chrome`/`--edge`/`--brave`/`--vivaldi`
    overrides) are used unless `discover=True`. When `--browser` is omitted,
    installed browsers are auto-discovered and any shortcut flags override the
    matching discovered path.
    """
    check_exists = exists or (lambda p: p.is_file())
    resolved: dict[str, Path] = {}

    for raw in explicit_specs:
        name, path = parse_browser_spec(raw)
        resolved[name] = path

    shortcuts = (
        ("boring", boring_exe),
        ("chrome", chrome_exe),
        ("edge", edge_exe),
        ("brave", brave_exe),
        ("vivaldi", vivaldi_exe),
    )
    for name, raw_exe in shortcuts:
        if raw_exe:
            resolved[name] = Path(raw_exe)

    if not explicit_specs or discover:
        for discovered in discover_browsers(
            env,
            exists=check_exists,
            which=which,
            upstream_version_path=upstream_version_path,
        ):
            if discovered.name not in resolved:
                resolved[discovered.name] = discovered.exe

    if not resolved:
        raise ValueError(
            "no browsers found; pass --browser NAME=EXE or install "
            "Chrome/Edge/Brave/Vivaldi/Boring"
        )

    # Keep canonical order (boring first when present), preserving custom names.
    ordered_names: list[str] = []
    for preferred in DISCOVERED_BROWSER_ORDER:
        if preferred in resolved:
            ordered_names.append(preferred)
    for name in resolved:
        if name not in ordered_names:
            ordered_names.append(name)

    specs: list[BrowserSpec] = []
    for name in ordered_names:
        exe = resolved[name]
        if verify_exists and not check_exists(exe):
            raise FileNotFoundError(
                f"browser {name!r} executable does not exist: {exe}"
            )
        specs.append(
            BrowserSpec(name=name, exe=exe, version=detect_browser_version(exe))
        )
    return specs


# ---------------------------------------------------------------------------
# Deterministic local HTTP fixture server (zero external network traffic)
# ---------------------------------------------------------------------------


def render_start_page() -> str:
    """Deterministic local start page used for cold/warm startup measurement."""
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<title>bench start</title>"
        "<style>"
        "body{font:16px/1.5 system-ui,sans-serif;max-width:46rem;margin:3rem auto;"
        "padding:0 1.5rem;color:#1b1f23;background:#f8f9fa}"
        "main{background:#fff;border:1px solid #d0d7de;border-radius:10px;padding:2rem}"
        "h1{margin-top:0;font-size:1.5rem}"
        "</style></head><body><main>"
        "<h1>Boring Browser Competitive Benchmark</h1>"
        "<p>Deterministic local start fixture with zero external network requests.</p>"
        "</main></body></html>"
    )


def _render_article_tab(index: int) -> str:
    sections = "".join(
        f"<h2>Section {index}.{sec}</h2>"
        "<p>"
        + " ".join(
            f"Paragraph {index}.{sec}.{sent} of deterministic local benchmark text."
            for sent in range(8)
        )
        + "</p>"
        for sec in range(24)
    )
    rows = "".join(
        f"<tr><td>Metric {r}</td><td>{(index * 17 + r * 31) % 1000}</td>"
        f"<td>{((index + r) % 97) / 10:.1f}%</td></tr>"
        for r in range(20)
    )
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        f"<title>bench tab {index}</title>"
        "<style>"
        "body{font:16px/1.6 Georgia,serif;max-width:44rem;margin:2rem auto;"
        "padding:0 1rem;color:#111;background:#fff}"
        "h1,h2{font-family:system-ui,sans-serif}"
        "table{width:100%;border-collapse:collapse;margin:1rem 0}"
        "td,th{border:1px solid #d0d7de;padding:6px 8px;text-align:left}"
        "</style></head><body>"
        f"<h1>Article Fixture Tab {index}</h1>"
        "<table><thead><tr><th>Item</th><th>Value</th><th>Share</th></tr></thead>"
        f"<tbody>{rows}</tbody></table>"
        f"{sections}</body></html>"
    )


def _render_dashboard_tab(index: int) -> str:
    cards = "".join(
        f"<article class='card'><h3>Card {index}-{c}</h3>"
        f"<p class='val'>{(index * 13 + c * 47) % 9999}</p>"
        "<svg viewBox='0 0 120 32' width='120' height='32'>"
        f"<polyline fill='none' stroke='#2563eb' stroke-width='2' "
        f"points='0,{28 - (c % 12)} 30,{20 - ((index + c) % 10)} "
        f"60,{18 - (c % 8)} 90,{12 - (index % 6)} 120,{6 + (c % 8)}'/>"
        "</svg></article>"
        for c in range(18)
    )
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        f"<title>bench tab {index}</title>"
        "<style>"
        "body{font:14px/1.4 system-ui,sans-serif;margin:1.5rem;background:#f4f6f8}"
        ".grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));"
        "gap:12px}"
        ".card{background:#fff;border:1px solid #d8dee4;border-radius:8px;padding:12px}"
        ".val{font-size:1.4rem;font-weight:600;margin:4px 0}"
        "ul{columns:3;padding-left:1.2rem}"
        "</style></head><body>"
        f"<h1>Dashboard Fixture Tab {index}</h1>"
        f"<section class='grid'>{cards}</section>"
        "<ul id='rows'></ul>"
        "<script>"
        f"const seed={index};const ul=document.getElementById('rows');"
        "const frag=document.createDocumentFragment();"
        "for(let i=0;i<150;i++){const li=document.createElement('li');"
        "li.textContent='Row '+seed+'-'+i+' value '+((seed*19+i*7)%1000);"
        "frag.appendChild(li);}ul.appendChild(frag);"
        "</script></body></html>"
    )


def _render_canvas_tab(index: int) -> str:
    # Draws deterministically once on load (no ongoing rAF loop) so settled
    # idle CPU reflects genuine browser background work rather than page scripts.
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        f"<title>bench tab {index}</title>"
        "<style>"
        "body{font:15px/1.5 system-ui,sans-serif;margin:1.5rem;background:#111827;color:#f9fafb}"
        "canvas{display:block;border:1px solid #374151;border-radius:6px;margin:1rem 0}"
        "</style></head><body>"
        f"<h1>Canvas Fixture Tab {index}</h1>"
        "<canvas id='scene' width='640' height='360'></canvas>"
        "<p id='summary'></p>"
        "<script>"
        f"const idx={index};const c=document.getElementById('scene');"
        "const g=c.getContext('2d');"
        "g.fillStyle='#0f172a';g.fillRect(0,0,640,360);"
        "for(let i=0;i<300;i++){"
        "const x=(i*43+idx*17)%620;const y=(i*29+idx*11)%340;"
        "g.fillStyle=`hsl(${(idx*37+i*13)%360} 65% 55%)`;"
        "g.fillRect(x,y,18,18);}"
        "g.fillStyle='#ffffff';g.font='20px sans-serif';"
        "g.fillText('Tab '+idx+' rendered',20,340);"
        "document.getElementById('summary').textContent='Static canvas tab '+idx+' ready';"
        "</script></body></html>"
    )


def _render_app_tab(index: int) -> str:
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        f"<title>bench tab {index}</title>"
        "<style>"
        "body{font:14px/1.45 system-ui,sans-serif;max-width:56rem;margin:1.5rem auto;"
        "padding:0 1rem;background:#fafafa;color:#1f2937}"
        ".item{display:flex;justify-content:space-between;padding:6px 10px;"
        "border-bottom:1px solid #e5e7eb;background:#fff}"
        "</style></head><body>"
        f"<h1>App State Fixture Tab {index}</h1>"
        "<div id='list'></div>"
        "<script>"
        f"const tabId={index};"
        "const items=[];"
        "for(let i=0;i<3000;i++){"
        "items.push({id:tabId*10000+i,label:'Record '+tabId+'-'+i,"
        "score:(i*23+tabId*7)%100,tags:['a','b','c']});}"
        "window.__benchState={tabId,items};"
        "const host=document.getElementById('list');"
        "const frag=document.createDocumentFragment();"
        "for(let i=0;i<120;i++){const row=document.createElement('div');"
        "row.className='item';row.textContent=items[i].label+' : '+items[i].score;"
        "row.addEventListener('click',()=>{row.dataset.clicked='1';});"
        "frag.appendChild(row);}host.appendChild(frag);"
        "</script></body></html>"
    )


_TAB_RENDERERS = (
    _render_article_tab,
    _render_dashboard_tab,
    _render_canvas_tab,
    _render_app_tab,
)


def render_tab_page(index: int) -> str:
    """Return deterministic HTML for `/tab/<index>` with zero external resources."""
    if index < 0:
        raise ValueError(f"tab index must be non-negative, got {index}")
    return _TAB_RENDERERS[index % len(_TAB_RENDERERS)](index)


def tab_title(index: int) -> str:
    return f"bench tab {index}"


def render_workload_page() -> str:
    """Deterministic local Speedometer-style JS/DOM/Canvas workload (zero network)."""
    return """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>bench workload</title>
<style>
body { font: 14px/1.4 system-ui, sans-serif; margin: 16px; color: #111; background: #f8fafc; }
#todo-app { max-width: 720px; background: #fff; border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; }
#todo-list { list-style: none; padding: 0; margin: 8px 0; }
.todo-item { display: flex; justify-content: space-between; align-items: center; padding: 4px 8px; border-bottom: 1px solid #e2e8f0; }
.todo-item.done label { text-decoration: line-through; color: #64748b; }
.todo-item.hidden { display: none; }
canvas { display: block; margin-top: 12px; border: 1px solid #cbd5e1; }
</style>
</head>
<body>
<main id="todo-app">
  <h1>Local JS/DOM Responsiveness Workload</h1>
  <div id="todo-meta">Items: <span id="todo-count">0</span></div>
  <ul id="todo-list"></ul>
  <canvas id="work-canvas" width="640" height="360"></canvas>
</main>
<script>
(function() {
  function runDomTodoRound(seed) {
    const list = document.getElementById('todo-list');
    const countEl = document.getElementById('todo-count');
    list.textContent = '';
    const itemCount = 240;
    let ops = 0;
    let layoutAcc = 0;

    // 1. Create items with realistic sub-DOM structure.
    for (let i = 0; i < itemCount; i++) {
      const li = document.createElement('li');
      li.className = 'todo-item';
      li.dataset.id = String(i);
      const cb = document.createElement('input');
      cb.type = 'checkbox';
      const lbl = document.createElement('label');
      lbl.textContent = 'Task #' + seed + '-' + i + ' [' + ((i * 17 + seed) % 97) + ']';
      const del = document.createElement('button');
      del.type = 'button';
      del.textContent = 'x';
      li.appendChild(cb);
      li.appendChild(lbl);
      li.appendChild(del);
      list.appendChild(li);
      ops++;
    }
    countEl.textContent = String(list.children.length);
    layoutAcc += list.offsetHeight;

    // 2. Toggle completion on half of the items.
    const children = list.children;
    for (let i = 0; i < children.length; i += 2) {
      const li = children[i];
      li.classList.add('done');
      li.firstChild.checked = true;
      ops++;
    }
    layoutAcc += list.offsetHeight;

    // 3. Edit labels on every third item.
    for (let i = 0; i < children.length; i += 3) {
      children[i].children[1].textContent += ' (edited)';
      ops++;
    }

    // 4. Filter: active -> completed -> all, forcing style/layout each pass.
    const modes = ['active', 'completed', 'all'];
    for (let m = 0; m < modes.length; m++) {
      const mode = modes[m];
      let visible = 0;
      for (let i = 0; i < children.length; i++) {
        const li = children[i];
        const done = li.classList.contains('done');
        const show = mode === 'all' || (mode === 'completed' ? done : !done);
        li.classList.toggle('hidden', !show);
        if (show) visible++;
        ops++;
      }
      countEl.textContent = String(visible);
      layoutAcc += list.offsetHeight;
    }

    // 5. Delete items from the list cleanly.
    while (list.lastChild) {
      list.removeChild(list.lastChild);
      ops++;
    }
    countEl.textContent = '0';
    layoutAcc += list.offsetHeight;
    return {ops: ops, checksum: layoutAcc & 0xffff};
  }

  function runJsonTypedRound(seed) {
    let ops = 0;
    const n = 1200;
    const records = new Array(n);
    let state = (seed * 1664525 + 1013904223) >>> 0;
    for (let i = 0; i < n; i++) {
      state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
      records[i] = {
        id: i,
        name: 'item-' + i + '-' + (state & 255),
        score: (state % 10000) / 10.0,
        active: (state & 1) === 0,
        tags: ['t' + (state % 7), 'g' + ((state >> 3) % 11)],
        meta: {bucket: (state >> 8) % 32, rev: seed}
      };
      ops++;
    }
    const serialized = JSON.stringify(records);
    const parsed = JSON.parse(serialized);
    const filtered = parsed.filter(function(r) { return r.active && r.score >= 250.0; });
    filtered.sort(function(a, b) { return b.score - a.score || a.id - b.id; });
    let jsonSum = 0;
    for (let i = 0; i < filtered.length; i++) {
      jsonSum += Math.trunc(filtered[i].score) + filtered[i].meta.bucket;
      ops++;
    }

    // Typed-array numeric churn (32K elements).
    const len = 32768;
    const f64 = new Float64Array(len);
    const u32 = new Uint32Array(len);
    for (let i = 0; i < len; i++) {
      state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
      u32[i] = state;
      f64[i] = (state & 0xffff) * 0.001 + (i % 64) * 0.25;
    }
    let acc = 0.0;
    let xorAcc = 0;
    for (let pass = 0; pass < 3; pass++) {
      for (let i = 1; i < len; i++) {
        f64[i] = f64[i] * 0.997 + f64[i - 1] * 0.003;
        u32[i] = (u32[i] ^ ((u32[i - 1] << 5) | (u32[i - 1] >>> 27))) >>> 0;
      }
      acc += f64[len - 1];
      xorAcc ^= u32[len - 1];
      ops += 1024;
    }
    const checksum = ((Math.trunc(jsonSum) ^ Math.trunc(acc * 100) ^ xorAcc) >>> 0) & 0xffff;
    return {ops: ops, checksum: checksum};
  }

  function runCanvasRound(seed) {
    const canvas = document.getElementById('work-canvas');
    const ctx = canvas.getContext('2d');
    let ops = 0;
    const grad = ctx.createLinearGradient(0, 0, 640, 360);
    grad.addColorStop(0, '#0f172a');
    grad.addColorStop(1, '#1e293b');
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, 640, 360);
    ops++;

    for (let i = 0; i < 450; i++) {
      const x = (i * 41 + seed * 19) % 600;
      const y = (i * 29 + seed * 13) % 320;
      ctx.fillStyle = 'rgb(' + ((i * 7 + seed * 3) % 255) + ',' + ((i * 11) % 255) + ',' + ((i * 17) % 255) + ')';
      if ((i & 1) === 0) {
        ctx.fillRect(x, y, 24, 16);
      } else {
        ctx.beginPath();
        ctx.arc(x + 12, y + 8, 9, 0, 6.283185307179586);
        ctx.fill();
      }
      ops++;
    }
    ctx.strokeStyle = '#38bdf8';
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    for (let i = 0; i < 120; i++) {
      const px = i * 5 + 10;
      const py = 180 + Math.sin((i + seed) * 0.25) * 90;
      if (i === 0) ctx.moveTo(px, py);
      else ctx.lineTo(px, py);
      ops++;
    }
    ctx.stroke();

    ctx.fillStyle = '#f8fafc';
    ctx.font = '14px sans-serif';
    for (let i = 0; i < 30; i++) {
      ctx.fillText('W-' + seed + '-' + i, 12 + (i % 6) * 102, 24 + Math.floor(i / 6) * 24);
      ops++;
    }
    const sample = ctx.getImageData(16, 16, 16, 16).data;
    let sum = 0;
    for (let i = 0; i < sample.length; i += 4) {
      sum += sample[i] + sample[i + 1] + sample[i + 2];
    }
    return {ops: ops, checksum: sum & 0xffff};
  }

  window.__runWorkload = function(rounds) {
    const timedRounds = (typeof rounds === 'number' && rounds > 0) ? Math.floor(rounds) : 5;
    // Untimed warmup pass so JIT/caches reach steady state uniformly across browsers.
    runDomTodoRound(0);
    runJsonTypedRound(0);
    runCanvasRound(0);

    let domMs = 0;
    let jsonTypedMs = 0;
    let canvasMs = 0;
    let totalOps = 0;
    let checksum = 0;

    const startAll = performance.now();
    for (let r = 1; r <= timedRounds; r++) {
      let t = performance.now();
      const d = runDomTodoRound(r);
      domMs += performance.now() - t;

      t = performance.now();
      const j = runJsonTypedRound(r);
      jsonTypedMs += performance.now() - t;

      t = performance.now();
      const c = runCanvasRound(r);
      canvasMs += performance.now() - t;

      totalOps += d.ops + j.ops + c.ops;
      checksum = (checksum + d.checksum + j.checksum + c.checksum) & 0x7fffffff;
    }
    const totalMs = Math.max(performance.now() - startAll, 0.01);
    const opsPerSec = totalOps / (totalMs / 1000.0);
    return {
      total_ms: totalMs,
      dom_ms: domMs,
      json_typed_ms: jsonTypedMs,
      canvas_ms: canvasMs,
      total_ops: totalOps,
      ops_per_sec: opsPerSec,
      rounds: timedRounds,
      checksum: checksum
    };
  };
})();
</script>
</body>
</html>
"""


class _BenchmarkHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, server_address: tuple[str, int], handler_cls: type):
        self.request_count = 0
        self._count_lock = threading.Lock()
        super().__init__(server_address, handler_cls)

    def record_request(self) -> None:
        with self._count_lock:
            self.request_count += 1


class BenchmarkHTTPHandler(BaseHTTPRequestHandler):
    """Serves deterministic local fixture pages for startup, memory, and CPU runs."""

    def do_GET(self) -> None:
        if isinstance(self.server, _BenchmarkHTTPServer):
            self.server.record_request()
        path = self.path.split("?", 1)[0]
        if path == "/favicon.ico":
            self.send_response(204)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return
        if path in ("/", "/start"):
            body = render_start_page()
        elif path == "/workload":
            body = render_workload_page()
        else:
            match = _TAB_PATH_RE.match(path)
            if match is None:
                self.send_error(404)
                return
            body = render_tab_page(int(match.group(1)))

        data = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format: str, *args: Any) -> None:
        pass


class FixtureServer:
    """Context-managed deterministic local HTTP server on 127.0.0.1."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self._host = host
        self._requested_port = port
        self._server: _BenchmarkHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        if self._server is None:
            raise RuntimeError("FixtureServer is not running")
        return int(self._server.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://{self._host}:{self.port}"

    @property
    def request_count(self) -> int:
        if self._server is None:
            return 0
        return self._server.request_count

    def start(self) -> FixtureServer:
        safe_ports.install()
        self._server = _BenchmarkHTTPServer(
            (self._host, self._requested_port), BenchmarkHTTPHandler
        )
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def __enter__(self) -> FixtureServer:
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.stop()


# ---------------------------------------------------------------------------
# Process-tree memory & CPU measurement (Win32 ctypes, lazy-loaded)
# ---------------------------------------------------------------------------


class MemoryCountersEx2(ctypes.Structure):
    """Binary-compatible PROCESS_MEMORY_COUNTERS_EX2 structure."""

    _fields_ = [
        ("cb", ctypes.c_uint32),
        ("PageFaultCount", ctypes.c_uint32),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
        ("PrivateUsage", ctypes.c_size_t),
        ("PrivateWorkingSetSize", ctypes.c_size_t),
        ("SharedCommitUsage", ctypes.c_ulonglong),
    ]


MEMORY_COUNTERS_EX_SIZE = MemoryCountersEx2.PrivateWorkingSetSize.offset


class FileTime(ctypes.Structure):
    """Win32 FILETIME (100-nanosecond intervals since 1601-01-01 UTC)."""

    _fields_ = [
        ("dwLowDateTime", ctypes.c_uint32),
        ("dwHighDateTime", ctypes.c_uint32),
    ]

    def to_int(self) -> int:
        return (self.dwHighDateTime << 32) | self.dwLowDateTime


@functools.lru_cache(maxsize=1)
def _win32_apis() -> tuple[Any, Any]:
    if sys.platform != "win32" or not hasattr(ctypes, "WinDLL"):
        raise RuntimeError("Windows process metrics are only available on win32")
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)

    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    kernel32.CloseHandle.restype = ctypes.c_int
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.GetProcessTimes.restype = ctypes.c_int
    kernel32.GetProcessTimes.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(FileTime),
        ctypes.POINTER(FileTime),
        ctypes.POINTER(FileTime),
        ctypes.POINTER(FileTime),
    ]
    kernel32.GetSystemTimeAsFileTime.restype = None
    kernel32.GetSystemTimeAsFileTime.argtypes = [ctypes.POINTER(FileTime)]
    psapi.GetProcessMemoryInfo.restype = ctypes.c_int
    psapi.GetProcessMemoryInfo.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
    ]
    return kernel32, psapi


def system_filetime_100ns() -> int:
    """Current system UTC time as Windows FILETIME (100-nanosecond ticks)."""
    if sys.platform == "win32" and hasattr(ctypes, "WinDLL"):
        kernel32, _ = _win32_apis()
        ft = FileTime()
        kernel32.GetSystemTimeAsFileTime(ctypes.byref(ft))
        return ft.to_int()
    return int(
        (time.time() + _WINDOWS_EPOCH_OFFSET_SECONDS) * _FILETIME_TICKS_PER_SECOND
    )


def process_tree(
    pid: int,
    *,
    children_fn: Callable[[int], Sequence[int]] | None = None,
) -> list[int]:
    """Return `pid` and every descendant process id, each visited once."""
    get_children = children_of if children_fn is None else children_fn
    seen: set[int] = set()
    found: list[int] = []
    todo: list[int] = [pid]
    while todo:
        current = todo.pop()
        if current in seen:
            continue
        seen.add(current)
        found.append(current)
        todo.extend(get_children(current))
    return found


def read_process_memory(pid: int) -> tuple[int | None, int, int] | None:
    """Read `(private_working_set_or_none, private_commit, working_set)` in bytes."""
    kernel32, psapi = _win32_apis()
    handle = kernel32.OpenProcess(
        PROCESS_QUERY_AND_READ, False, pid
    ) or kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return None
    try:
        counters = MemoryCountersEx2()
        counters.cb = ctypes.sizeof(MemoryCountersEx2)
        if psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
            return (
                int(counters.PrivateWorkingSetSize),
                int(counters.PrivateUsage),
                int(counters.WorkingSetSize),
            )
        counters.cb = MEMORY_COUNTERS_EX_SIZE
        if psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
            return (
                None,
                int(counters.PrivateUsage),
                int(counters.WorkingSetSize),
            )
        return None
    finally:
        kernel32.CloseHandle(handle)


def read_tree_memory(
    pid: int,
    *,
    tree_fn: Callable[[int], Sequence[int]] | None = None,
    mem_fn: Callable[[int], tuple[int | None, int, int] | None] | None = None,
) -> dict[str, Any]:
    """Sum memory counters across a browser process and all its descendants."""
    get_tree = process_tree if tree_fn is None else tree_fn
    get_mem = read_process_memory if mem_fn is None else mem_fn
    private_ws = 0
    private_commit = 0
    working_set = 0
    processes = 0
    unread = 0
    have_private_ws = True

    for one in get_tree(pid):
        sample = get_mem(one)
        if sample is None:
            unread += 1
            continue
        pws, commit, ws = sample
        processes += 1
        private_commit += commit
        working_set += ws
        if pws is None:
            have_private_ws = False
        else:
            private_ws += pws

    return {
        "private_working_set_mb": (
            round(private_ws / MB, 1) if (have_private_ws and processes > 0) else None
        ),
        "private_commit_mb": round(private_commit / MB, 1),
        "working_set_mb": round(working_set / MB, 1),
        "processes": processes,
        "unread": unread,
    }


def read_process_cpu_time(pid: int) -> tuple[float, int] | None:
    """Read `(kernel_plus_user_cpu_seconds, creation_time_100ns)` for `pid`."""
    kernel32, _ = _win32_apis()
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return None
    try:
        creation = FileTime()
        exit_time = FileTime()
        kernel = FileTime()
        user = FileTime()
        ok = kernel32.GetProcessTimes(
            handle,
            ctypes.byref(creation),
            ctypes.byref(exit_time),
            ctypes.byref(kernel),
            ctypes.byref(user),
        )
        if not ok:
            return None
        cpu_ticks = kernel.to_int() + user.to_int()
        return cpu_ticks / _FILETIME_TICKS_PER_SECOND, creation.to_int()
    finally:
        kernel32.CloseHandle(handle)


def measure_idle_cpu(
    pid: int,
    window_seconds: float,
    sample_interval_seconds: float = DEFAULT_CPU_SAMPLE_INTERVAL,
    *,
    logical_cpus: int | None = None,
    tree_fn: Callable[[int], Sequence[int]] | None = None,
    cpu_fn: Callable[[int], tuple[float, int] | None] | None = None,
    clock: Callable[[], float] = time.perf_counter,
    sleeper: Callable[[float], None] = time.sleep,
    filetime_fn: Callable[[], int] = system_filetime_100ns,
) -> dict[str, Any]:
    """Measure multi-process idle CPU consumption over `window_seconds`.

    Periodically snapshots `GetProcessTimes` across `process_tree(pid)` so
    short-lived or newly spawned child processes are accounted for without
    attributing pre-window CPU time to the idle window.
    """
    if window_seconds <= 0:
        raise ValueError("window_seconds must be positive")
    if sample_interval_seconds <= 0:
        raise ValueError("sample_interval_seconds must be positive")

    get_tree = process_tree if tree_fn is None else tree_fn
    get_cpu = read_process_cpu_time if cpu_fn is None else cpu_fn
    cpus = max(1, logical_cpus if logical_cpus is not None else (os.cpu_count() or 1))

    window_start_ft = filetime_fn()
    t_start = clock()

    prev_cpu: dict[int, float] = {}
    for proc_id in get_tree(pid):
        reading = get_cpu(proc_id)
        if reading is not None:
            prev_cpu[proc_id] = reading[0]

    total_cpu_s = 0.0
    samples = 0
    while True:
        elapsed = clock() - t_start
        remaining = window_seconds - elapsed
        if remaining <= 0 and samples > 0:
            break
        step = min(sample_interval_seconds, max(remaining, 0.0))
        if step > 0:
            sleeper(step)
        samples += 1
        for proc_id in get_tree(pid):
            reading = get_cpu(proc_id)
            if reading is None:
                continue
            cpu_s, creation_ft = reading
            if proc_id in prev_cpu:
                delta = cpu_s - prev_cpu[proc_id]
                if delta > 0:
                    total_cpu_s += delta
            elif creation_ft >= window_start_ft and cpu_s > 0:
                total_cpu_s += cpu_s
            prev_cpu[proc_id] = cpu_s

        if clock() - t_start >= window_seconds:
            break

    actual_window_s = max(clock() - t_start, 1e-9)
    idle_cpu_core_pct = (total_cpu_s / actual_window_s) * 100.0
    idle_cpu_pct = (total_cpu_s / (actual_window_s * cpus)) * 100.0

    return {
        "idle_cpu_pct": round(idle_cpu_pct, 3),
        "idle_cpu_core_pct": round(idle_cpu_core_pct, 3),
        "idle_cpu_time_s": round(total_cpu_s, 4),
        "window_s": round(actual_window_s, 3),
        "logical_cpus": cpus,
        "samples": samples,
    }


# ---------------------------------------------------------------------------
# Browser launch, DevTools driving, and single-run measurements
# ---------------------------------------------------------------------------


def build_launch_args(
    exe: Path,
    profile: Path,
    start_url: str,
    *,
    headless: bool = False,
    extra_args: Sequence[str] = (),
) -> list[str]:
    """Build identical, fair launch switches for every benchmarked browser."""
    args = [
        str(exe),
        f"--user-data-dir={profile}",
        "--remote-debugging-port=0",
        "--no-first-run",
        "--no-default-browser-check",
        "--window-position=-32000,-32000",
        "--window-size=1280,900",
        "--disable-backgrounding-occluded-windows",
        "--disable-features=CalculateNativeWinOcclusion",
    ]
    if headless:
        args.append("--headless=new")
    if extra_args:
        args.extend(extra_args)
    args.append(start_url)
    return args


def _kill_process_tree(pid: int) -> None:
    if sys.platform == "win32":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(pid)],
            capture_output=True,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    else:
        with contextlib.suppress(OSError):
            os.kill(pid, 9)


def close_browser(
    proc: Any,
    devtools: Any | None = None,
    *,
    timeout_s: float = DEFAULT_CLOSE_TIMEOUT_SECONDS,
    kill_fn: Callable[[int], None] = _kill_process_tree,
) -> None:
    """Close a browser cleanly via DevTools and force-kill on timeout."""
    if devtools is not None:
        with contextlib.suppress(Exception):
            devtools.call("Browser.close")
        with contextlib.suppress(Exception):
            devtools.close()
    try:
        proc.wait(timeout_s)
    except subprocess.TimeoutExpired:
        kill_fn(proc.pid)
        try:
            proc.wait(5)
        except Exception:  # noqa: BLE001
            with contextlib.suppress(Exception):
                proc.kill()
            with contextlib.suppress(Exception):
                proc.wait(5)


def fetch_page_titles(port: str | int) -> list[str]:
    """Read current page target titles from the browser's DevTools HTTP endpoint."""
    with urllib.request.urlopen(
        f"http://127.0.0.1:{port}/json/list", timeout=5
    ) as response:
        targets = json.load(response)
    return [t.get("title", "") for t in targets if t.get("type") == "page"]


def fetch_page_ws_url(port: str | int, *, url_hint: str = "") -> str | None:
    """Discover a page target's WebSocket URL via the DevTools HTTP endpoint."""
    with urllib.request.urlopen(
        f"http://127.0.0.1:{port}/json/list", timeout=5
    ) as response:
        targets = json.load(response)
    fallback: str | None = None
    for target in targets:
        if target.get("type") != "page":
            continue
        ws_url = target.get("webSocketDebuggerUrl")
        if not ws_url:
            continue
        if url_hint and url_hint in str(target.get("url", "")):
            return str(ws_url)
        if fallback is None:
            fallback = str(ws_url)
    return fallback


def wait_until(
    predicate: Callable[[], bool],
    timeout_s: float,
    *,
    poll_s: float = 0.25,
    clock: Callable[[], float] = time.monotonic,
    sleeper: Callable[[float], None] = time.sleep,
) -> bool:
    """Poll `predicate()` until it returns truthy or `timeout_s` elapses."""
    deadline = clock() + timeout_s
    while True:
        with contextlib.suppress(Exception):
            if predicate():
                return True
        if clock() >= deadline:
            return False
        sleeper(poll_s)


def _make_temp_profile(prefix: str) -> Path:
    return Path(tempfile.mkdtemp(prefix=prefix, dir=os.environ.get("TMP") or None))


def measure_startup_once(
    exe: Path,
    profile: Path,
    start_url: str,
    config: BenchConfig,
    *,
    popen_fn: Callable[..., Any] = subprocess.Popen,
    devtools_port_fn: Callable[..., tuple[str, str]] = devtools_port,
    devtools_factory: Callable[[str], Any] = DevTools,
    histogram_fn: Callable[[Any, str], float | None] = histogram_ms,
    headful_guard: Callable[[], None] = require_headful,
    clock: Callable[[], float] = time.perf_counter,
    sleeper: Callable[[float], None] = time.sleep,
    kill_fn: Callable[[int], None] = _kill_process_tree,
) -> dict[str, float | None]:
    """Launch `exe` once against `profile` and read Chromium startup histograms."""
    if not config.headless:
        headful_guard()

    port_file = profile / "DevToolsActivePort"
    with contextlib.suppress(OSError):
        if port_file.exists():
            port_file.unlink()

    cmd = build_launch_args(
        exe,
        profile,
        start_url,
        headless=config.headless,
        extra_args=config.extra_browser_args,
    )
    t0 = clock()
    proc = popen_fn(
        cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    devtools = None
    hist_values: dict[str, float] = {}
    devtools_ready_ms: float | None = None
    try:
        port, path = devtools_port_fn(port_file, proc, config.launch_timeout_seconds)
        devtools_ready_ms = round((clock() - t0) * 1000.0, 1)
        devtools = devtools_factory(f"ws://127.0.0.1:{port}{path}")

        deadline = clock() + config.histogram_timeout_seconds
        first_seen_at: float | None = None
        while clock() < deadline and len(hist_values) < len(HISTOGRAMS):
            for key, hist_name in HISTOGRAMS.items():
                if key not in hist_values:
                    val = histogram_fn(devtools, hist_name)
                    if val is not None:
                        hist_values[key] = round(float(val), 1)
                        if first_seen_at is None:
                            first_seen_at = clock()
            if len(hist_values) >= len(HISTOGRAMS):
                break
            if (
                first_seen_at is not None
                and (clock() - first_seen_at) >= config.histogram_grace_seconds
            ):
                break
            sleeper(0.2)

        # Let profile writes flush cleanly so warm runs never race a partial write.
        if config.profile_settle_seconds > 0:
            sleeper(config.profile_settle_seconds)
    finally:
        close_browser(
            proc,
            devtools,
            timeout_s=config.close_timeout_seconds,
            kill_fn=kill_fn,
        )
        if config.cooldown_seconds > 0:
            sleeper(config.cooldown_seconds)

    window_ms = hist_values.get("window_first_paint_ms")
    page_ms = hist_values.get("first_page_paint_ms")
    primary_ms = (
        page_ms
        if page_ms is not None
        else (window_ms if window_ms is not None else devtools_ready_ms)
    )
    return {
        "startup_ms": primary_ms,
        "window_first_paint_ms": window_ms,
        "first_page_paint_ms": page_ms,
        "devtools_ready_ms": devtools_ready_ms,
    }


def measure_multitab_once(
    exe: Path,
    site_url: str,
    config: BenchConfig,
    *,
    measure_memory: bool = True,
    measure_cpu: bool = True,
    popen_fn: Callable[..., Any] = subprocess.Popen,
    devtools_port_fn: Callable[..., tuple[str, str]] = devtools_port,
    devtools_factory: Callable[[str], Any] = DevTools,
    titles_fn: Callable[[str | int], Sequence[str]] = fetch_page_titles,
    memory_reader: Callable[[int], dict[str, Any]] = read_tree_memory,
    cpu_measurer: Callable[[int, float, float], dict[str, Any]] = measure_idle_cpu,
    headful_guard: Callable[[], None] = require_headful,
    clock: Callable[[], float] = time.monotonic,
    sleeper: Callable[[float], None] = time.sleep,
    kill_fn: Callable[[int], None] = _kill_process_tree,
    profile_factory: Callable[[str], Path] = _make_temp_profile,
) -> dict[str, Any]:
    """Open `config.tabs` local fixture tabs and measure memory and/or idle CPU."""
    if not config.headless:
        headful_guard()

    profile = profile_factory("bench-multitab-")
    port_file = profile / "DevToolsActivePort"
    cmd = build_launch_args(
        exe,
        profile,
        f"{site_url}/tab/0",
        headless=config.headless,
        extra_args=config.extra_browser_args,
    )
    proc = popen_fn(
        cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    devtools = None
    result: dict[str, Any] = {}
    try:
        port, path = devtools_port_fn(port_file, proc, config.launch_timeout_seconds)
        devtools = devtools_factory(f"ws://127.0.0.1:{port}{path}")

        first_title = tab_title(0)
        if not wait_until(
            lambda: first_title in set(titles_fn(port)),
            config.launch_timeout_seconds,
            clock=clock,
            sleeper=sleeper,
        ):
            raise RuntimeError(
                f"initial tab {first_title!r} did not load; saw {list(titles_fn(port))}"
            )

        if measure_memory:
            initial_settle = min(config.settle_seconds, 3.0)
            if initial_settle > 0:
                sleeper(initial_settle)
            result["single_tab"] = memory_reader(proc.pid)

        for idx in range(1, config.tabs):
            devtools.call("Target.createTarget", url=f"{site_url}/tab/{idx}")
            if config.tab_open_delay_seconds > 0:
                sleeper(config.tab_open_delay_seconds)

        expected_titles = {tab_title(i) for i in range(config.tabs)}
        load_timeout = max(config.launch_timeout_seconds, config.tabs * 2.0)
        if not wait_until(
            lambda: expected_titles <= set(titles_fn(port)),
            load_timeout,
            clock=clock,
            sleeper=sleeper,
        ):
            seen = set(titles_fn(port))
            missing = sorted(expected_titles - seen)[:5]
            raise RuntimeError(
                f"only {len(expected_titles & seen)}/{config.tabs} tabs loaded "
                f"(first missing: {missing})"
            )

        if config.settle_seconds > 0:
            sleeper(config.settle_seconds)

        if measure_memory:
            mem = dict(memory_reader(proc.pid))
            commit_mb = mem.get("private_commit_mb")
            pws_mb = mem.get("private_working_set_mb")
            mem["mb_per_tab_commit"] = (
                round(commit_mb / config.tabs, 2) if commit_mb is not None else None
            )
            mem["mb_per_tab_working_set"] = (
                round(pws_mb / config.tabs, 2) if pws_mb is not None else None
            )
            result["memory"] = mem

        if measure_cpu:
            result["idle_cpu"] = cpu_measurer(
                proc.pid,
                config.cpu_window_seconds,
                config.cpu_sample_interval_seconds,
            )
    finally:
        close_browser(
            proc,
            devtools,
            timeout_s=config.close_timeout_seconds,
            kill_fn=kill_fn,
        )
        if config.cooldown_seconds > 0:
            sleeper(config.cooldown_seconds)
        shutil.rmtree(profile, ignore_errors=True)

    return result


def measure_workload_once(
    exe: Path,
    site_url: str,
    config: BenchConfig,
    *,
    popen_fn: Callable[..., Any] = subprocess.Popen,
    devtools_port_fn: Callable[..., tuple[str, str]] = devtools_port,
    devtools_factory: Callable[[str], Any] = DevTools,
    page_ws_fn: Callable[..., str | None] = fetch_page_ws_url,
    headful_guard: Callable[[], None] = require_headful,
    clock: Callable[[], float] = time.monotonic,
    sleeper: Callable[[float], None] = time.sleep,
    kill_fn: Callable[[int], None] = _kill_process_tree,
    profile_factory: Callable[[str], Path] = _make_temp_profile,
) -> dict[str, Any]:
    """Run the deterministic local JS/DOM/Canvas workload once in a clean profile."""
    if not config.headless:
        headful_guard()

    profile = profile_factory("bench-workload-")
    port_file = profile / "DevToolsActivePort"
    workload_url = f"{site_url}/workload"
    cmd = build_launch_args(
        exe,
        profile,
        workload_url,
        headless=config.headless,
        extra_args=config.extra_browser_args,
    )
    proc = popen_fn(
        cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    browser_dt = None
    page_dt = None
    try:
        port, path = devtools_port_fn(port_file, proc, config.launch_timeout_seconds)
        browser_dt = devtools_factory(f"ws://127.0.0.1:{port}{path}")

        ws_holder: dict[str, str | None] = {"url": None}

        def _find_page() -> bool:
            found = page_ws_fn(port, url_hint="/workload")
            if found:
                ws_holder["url"] = found
                return True
            return False

        if not wait_until(
            _find_page,
            config.launch_timeout_seconds,
            poll_s=0.1,
            clock=clock,
            sleeper=sleeper,
        ):
            raise RuntimeError("workload page target did not appear in DevTools")

        page_dt = devtools_factory(str(ws_holder["url"]))
        page_dt.call("Runtime.enable")

        def _page_ready() -> bool:
            reply = page_dt.call(
                "Runtime.evaluate",
                expression=(
                    "document.readyState === 'complete' && "
                    "typeof window.__runWorkload === 'function'"
                ),
                returnByValue=True,
            )
            return bool(reply.get("result", {}).get("result", {}).get("value"))

        if not wait_until(
            _page_ready,
            config.workload_timeout_seconds,
            poll_s=0.1,
            clock=clock,
            sleeper=sleeper,
        ):
            raise RuntimeError("workload fixture did not finish loading")

        reply = page_dt.call(
            "Runtime.evaluate",
            expression="window.__runWorkload()",
            returnByValue=True,
        )
        eval_result = reply.get("result", {})
        if "exceptionDetails" in eval_result:
            raise RuntimeError(
                f"workload JS exception: {eval_result['exceptionDetails']}"
            )
        payload = eval_result.get("result", {}).get("value")
        if not isinstance(payload, Mapping):
            raise RuntimeError(f"unexpected workload payload: {payload!r}")

        total_ms = float(payload["total_ms"])
        ops_per_sec = float(payload["ops_per_sec"])
        if total_ms <= 0 or ops_per_sec <= 0:
            raise RuntimeError(f"invalid workload timing result: {payload!r}")

        return {
            "workload_ms": round(total_ms, 2),
            "ops_per_sec": round(ops_per_sec, 1),
            "dom_ms": round(float(payload.get("dom_ms", 0.0)), 2),
            "json_typed_ms": round(float(payload.get("json_typed_ms", 0.0)), 2),
            "canvas_ms": round(float(payload.get("canvas_ms", 0.0)), 2),
            "total_ops": int(payload.get("total_ops", 0)),
            "checksum": int(payload.get("checksum", 0)),
        }
    finally:
        if page_dt is not None:
            with contextlib.suppress(Exception):
                page_dt.close()
        close_browser(
            proc,
            browser_dt,
            timeout_s=config.close_timeout_seconds,
            kill_fn=kill_fn,
        )
        if config.cooldown_seconds > 0:
            sleeper(config.cooldown_seconds)
        shutil.rmtree(profile, ignore_errors=True)


# ---------------------------------------------------------------------------
# Statistics, head-to-head comparison, regression checking, Markdown output
# ---------------------------------------------------------------------------


def percentile(values: Sequence[float], pct: float) -> float | None:
    """Linear-interpolation percentile (NIST/NumPy method), 0 <= pct <= 100."""
    if not 0.0 <= pct <= 100.0:
        raise ValueError(f"percentile must be within [0, 100], got {pct}")
    if not values:
        return None
    ordered = sorted(float(v) for v in values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return ordered[lo]
    fraction = rank - lo
    return ordered[lo] + fraction * (ordered[hi] - ordered[lo])


def summarize_samples(
    values: Sequence[float | None],
    *,
    digits: int = 2,
) -> dict[str, Any]:
    """Compute median, p95, min, max, mean, and sample count."""
    clean = [float(v) for v in values if v is not None]
    if not clean:
        return {
            "n": 0,
            "median": None,
            "p95": None,
            "min": None,
            "max": None,
            "mean": None,
            "samples": [],
        }
    p95_val = percentile(clean, 95.0)
    return {
        "n": len(clean),
        "median": round(statistics.median(clean), digits),
        "p95": round(p95_val, digits) if p95_val is not None else None,
        "min": round(min(clean), digits),
        "max": round(max(clean), digits),
        "mean": round(statistics.fmean(clean), digits),
        "samples": [round(v, digits) for v in clean],
    }


def pct_diff(value: float | None, reference: float | None) -> float | None:
    """Percentage difference of `value` relative to `reference`."""
    if value is None or reference is None or reference == 0:
        return None
    return round(((value - reference) / reference) * 100.0, 2)


def _nested_get(mapping: Mapping[str, Any], path: str) -> Any:
    current: Any = mapping
    for part in path.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return None
        current = current[part]
    return current


def pick_reference_browser(
    browser_names: Sequence[str],
    requested: str | None = None,
) -> str | None:
    """Choose the reference browser name for comparison tables and regressions."""
    if not browser_names:
        return None
    if requested:
        if requested not in browser_names:
            raise ValueError(
                f"reference browser {requested!r} is not in benchmarked browsers: "
                f"{list(browser_names)}"
            )
        return requested
    if "boring" in browser_names:
        return "boring"
    return browser_names[0]


def build_comparison(
    browsers_report: Mapping[str, Any],
    reference_name: str | None = None,
) -> dict[str, Any]:
    """Build relative percentage diffs of every browser against `reference_name`."""
    names = list(browsers_report.keys())
    ref = pick_reference_browser(names, reference_name)
    if ref is None:
        return {"reference": None, "vs": {}}

    ref_data = browsers_report[ref]
    metric_paths = (
        ("cold_startup_ms_pct_diff", "cold_startup.startup_ms.median"),
        ("warm_startup_ms_pct_diff", "warm_startup.startup_ms.median"),
        ("memory_private_commit_mb_pct_diff", "memory.private_commit_mb.median"),
        (
            "memory_private_working_set_mb_pct_diff",
            "memory.private_working_set_mb.median",
        ),
        ("idle_cpu_pct_diff", "idle_cpu.idle_cpu_pct.median"),
        ("workload_ms_pct_diff", "workload.workload_ms.median"),
        ("workload_ops_per_sec_pct_diff", "workload.ops_per_sec.median"),
    )

    vs: dict[str, dict[str, float | None]] = {}
    for name, data in browsers_report.items():
        if name == ref:
            continue
        diffs: dict[str, float | None] = {}
        for out_key, metric_path in metric_paths:
            diff = pct_diff(
                _nested_get(data, metric_path),
                _nested_get(ref_data, metric_path),
            )
            if diff is not None:
                diffs[out_key] = diff
        vs[name] = diffs

    return {"reference": ref, "vs": vs}


def evaluate_regression(
    current_report: Mapping[str, Any],
    baseline_report: Mapping[str, Any],
    thresholds: RegressionThresholds,
    *,
    target_browsers: Sequence[str] | None = None,
    baseline_path: str | None = None,
) -> dict[str, Any]:
    """Compare `current_report` against `baseline_report` under `thresholds`.

    For every lower-is-better metric, a regression triggers only when:
      1. `current > baseline` (positive delta), AND
      2. if an absolute floor is configured (e.g., idle CPU percentage points),
         `delta > threshold_abs`, AND
      3. `baseline == 0` or `(delta / baseline) * 100 > threshold_pct`.
    """
    if thresholds.stat not in ("median", "p95"):
        raise ValueError(
            f"regression stat must be 'median' or 'p95', got {thresholds.stat!r}"
        )

    cur_browsers = current_report.get("browsers") or {}
    base_browsers = baseline_report.get("browsers") or {}
    common = [name for name in cur_browsers if name in base_browsers]

    if target_browsers and "all" in target_browsers:
        selected = common
    elif target_browsers:
        missing = [b for b in target_browsers if b not in common]
        if missing:
            return {
                "baseline_path": baseline_path,
                "target_browsers": list(target_browsers),
                "passed": False,
                "error": (
                    f"regression target browser(s) not present in both current and "
                    f"baseline reports: {missing}"
                ),
                "thresholds": thresholds.to_dict(),
                "checks": [],
            }
        selected = list(target_browsers)
    else:
        ref = current_report.get("config", {}).get("reference_browser")
        if ref and ref in common:
            selected = [ref]
        elif "boring" in common:
            selected = ["boring"]
        elif common:
            selected = [common[0]]
        else:
            selected = []

    if not selected:
        return {
            "baseline_path": baseline_path,
            "target_browsers": [],
            "passed": False,
            "error": "no common browsers found between current report and baseline",
            "thresholds": thresholds.to_dict(),
            "checks": [],
        }

    stat = thresholds.stat
    metric_specs: tuple[tuple[str, str, str, float, float | None], ...] = (
        (
            f"cold_startup.startup_ms.{stat}",
            f"Cold startup ({stat})",
            "ms",
            thresholds.cold_startup_pct,
            None,
        ),
        (
            f"warm_startup.startup_ms.{stat}",
            f"Warm startup ({stat})",
            "ms",
            thresholds.warm_startup_pct,
            None,
        ),
        (
            f"memory.private_commit_mb.{stat}",
            f"Multi-tab private commit ({stat})",
            "MB",
            thresholds.memory_pct,
            None,
        ),
        (
            f"memory.private_working_set_mb.{stat}",
            f"Multi-tab private working set ({stat})",
            "MB",
            thresholds.memory_pct,
            None,
        ),
        (
            f"idle_cpu.idle_cpu_pct.{stat}",
            f"Idle CPU ({stat})",
            "%",
            thresholds.idle_cpu_pct,
            thresholds.idle_cpu_abs_pct_points,
        ),
        (
            f"workload.workload_ms.{stat}",
            f"JS/DOM workload ({stat})",
            "ms",
            thresholds.workload_pct,
            None,
        ),
    )

    checks: list[dict[str, Any]] = []
    for browser_name in selected:
        cur_data = cur_browsers[browser_name]
        base_data = base_browsers[browser_name]
        for path, label, unit, limit_pct, floor_abs in metric_specs:
            base_val = _nested_get(base_data, path)
            cur_val = _nested_get(cur_data, path)
            if base_val is None or cur_val is None:
                continue
            delta = round(float(cur_val) - float(base_val), 3)
            pct = pct_diff(float(cur_val), float(base_val))

            regressed = False
            if delta > 0:
                above_floor = floor_abs is None or delta > floor_abs
                if above_floor and (
                    float(base_val) == 0.0 or (pct is not None and pct > limit_pct)
                ):
                    regressed = True

            checks.append(
                {
                    "browser": browser_name,
                    "metric": path,
                    "label": label,
                    "unit": unit,
                    "baseline": round(float(base_val), 3),
                    "current": round(float(cur_val), 3),
                    "delta": delta,
                    "pct_change": pct,
                    "threshold_pct": limit_pct,
                    "threshold_abs": floor_abs,
                    "regressed": regressed,
                }
            )

    if not checks:
        return {
            "baseline_path": baseline_path,
            "target_browsers": selected,
            "passed": False,
            "error": "no overlapping numeric metrics found between current and baseline",
            "thresholds": thresholds.to_dict(),
            "checks": [],
        }

    return {
        "baseline_path": baseline_path,
        "target_browsers": selected,
        "passed": not any(check["regressed"] for check in checks),
        "error": None,
        "thresholds": thresholds.to_dict(),
        "checks": checks,
    }


def _fmt_diff_suffix(diff: float | None) -> str:
    if diff is None:
        return ""
    sign = "+" if diff >= 0 else ""
    return f" ({sign}{diff:.1f}%)"


def _fmt_num(value: float | None, digits: int = 1, suffix: str = "") -> str:
    if value is None:
        return "n/a"
    return f"{value:.{digits}f}{suffix}"


def format_markdown(report: Mapping[str, Any]) -> str:
    """Render a concise GitHub-Flavored Markdown comparison report."""
    config = report.get("config") or {}
    suites = list(config.get("suites") or ALL_SUITES)
    browsers: Mapping[str, Any] = report.get("browsers") or {}
    comparison = report.get("comparison") or {}
    ref_name = comparison.get("reference")
    vs_map = comparison.get("vs") or {}
    tabs = config.get("tabs", DEFAULT_TABS)
    label = report.get("label")

    lines: list[str] = []
    heading = (
        f"## Browser Performance Comparison ({label})"
        if label
        else "## Browser Performance Comparison"
    )
    lines.append(heading)
    lines.append("")

    meta_parts: list[str] = []
    if "cold_startup" in suites:
        meta_parts.append(
            f"**Cold runs**: {config.get('cold_runs', DEFAULT_COLD_RUNS)}"
        )
    if "warm_startup" in suites:
        meta_parts.append(
            f"**Warm runs**: {config.get('warm_runs', DEFAULT_WARM_RUNS)}"
        )
    if "memory" in suites or "idle_cpu" in suites:
        meta_parts.append(
            f"**Tabs**: {tabs} (local deterministic HTTP server, "
            f"runs={config.get('memory_runs', DEFAULT_MEMORY_RUNS)})"
        )
    if "idle_cpu" in suites:
        meta_parts.append(
            f"**Idle CPU window**: {config.get('cpu_window_seconds', DEFAULT_CPU_WINDOW_SECONDS):g}s"
        )
    if WORKLOAD_SUITE in suites:
        meta_parts.append(
            f"**Workload runs**: {config.get('workload_runs', DEFAULT_WORKLOAD_RUNS)}"
        )
    mode = "headless" if config.get("headless") else "headful (off-screen)"
    meta_parts.append(f"**Mode**: {mode}")
    lines.append("- " + " | ".join(meta_parts))
    lines.append("")

    headers = ["Browser", "Version"]
    aligns = [":---", ":---"]
    if "cold_startup" in suites:
        headers.append("Cold Startup med / p95 (ms)")
        aligns.append("---:")
    if "warm_startup" in suites:
        headers.append("Warm Startup med / p95 (ms)")
        aligns.append("---:")
    if "memory" in suites:
        headers.extend(
            [
                f"{tabs}-Tab Commit med (MB)",
                f"{tabs}-Tab Working Set med (MB)",
                "MB / Tab",
            ]
        )
        aligns.extend(["---:", "---:", "---:"])
    if "idle_cpu" in suites:
        headers.append("Idle CPU med (%)")
        aligns.append("---:")
    if WORKLOAD_SUITE in suites:
        headers.extend(["Workload med (ms)", "Workload (ops/s)"])
        aligns.extend(["---:", "---:"])

    lines.append("| " + " | ".join(headers) + " |")
    lines.append("| " + " | ".join(aligns) + " |")

    for name, data in browsers.items():
        display_name = f"**{name}**" if name == ref_name else name
        version = data.get("version") or "unknown"
        diffs = vs_map.get(name) or {}
        row = [display_name, str(version)]

        if "cold_startup" in suites:
            cold = _nested_get(data, "cold_startup.startup_ms") or {}
            med = _fmt_num(cold.get("median"), 0)
            p95 = _fmt_num(cold.get("p95"), 0)
            cell = (
                f"{med} / {p95}{_fmt_diff_suffix(diffs.get('cold_startup_ms_pct_diff'))}"
                if cold.get("median") is not None
                else "n/a"
            )
            row.append(cell)

        if "warm_startup" in suites:
            warm = _nested_get(data, "warm_startup.startup_ms") or {}
            med = _fmt_num(warm.get("median"), 0)
            p95 = _fmt_num(warm.get("p95"), 0)
            cell = (
                f"{med} / {p95}{_fmt_diff_suffix(diffs.get('warm_startup_ms_pct_diff'))}"
                if warm.get("median") is not None
                else "n/a"
            )
            row.append(cell)

        if "memory" in suites:
            commit_med = _nested_get(data, "memory.private_commit_mb.median")
            pws_med = _nested_get(data, "memory.private_working_set_mb.median")
            per_tab = _nested_get(data, "memory.mb_per_tab_commit.median")
            row.append(
                f"{_fmt_num(commit_med, 1)}"
                f"{_fmt_diff_suffix(diffs.get('memory_private_commit_mb_pct_diff'))}"
                if commit_med is not None
                else "n/a"
            )
            row.append(
                f"{_fmt_num(pws_med, 1)}"
                f"{_fmt_diff_suffix(diffs.get('memory_private_working_set_mb_pct_diff'))}"
                if pws_med is not None
                else "n/a"
            )
            row.append(_fmt_num(per_tab, 2))

        if "idle_cpu" in suites:
            cpu_med = _nested_get(data, "idle_cpu.idle_cpu_pct.median")
            row.append(
                f"{_fmt_num(cpu_med, 2, '%')}"
                f"{_fmt_diff_suffix(diffs.get('idle_cpu_pct_diff'))}"
                if cpu_med is not None
                else "n/a"
            )

        if WORKLOAD_SUITE in suites:
            wl_ms = _nested_get(data, "workload.workload_ms.median")
            wl_ops = _nested_get(data, "workload.ops_per_sec.median")
            row.append(
                f"{_fmt_num(wl_ms, 1)}"
                f"{_fmt_diff_suffix(diffs.get('workload_ms_pct_diff'))}"
                if wl_ms is not None
                else "n/a"
            )
            row.append(
                f"{_fmt_num(wl_ops, 0)}"
                f"{_fmt_diff_suffix(diffs.get('workload_ops_per_sec_pct_diff'))}"
                if wl_ops is not None
                else "n/a"
            )

        lines.append("| " + " | ".join(row) + " |")

    if ref_name and len(browsers) > 1:
        lines.append("")
        if WORKLOAD_SUITE in suites:
            lines.append(
                f"_Lower is better for timing, memory, and CPU; higher is better for "
                f"ops/s. Percentages compare each browser against `{ref_name}` "
                f"(`+` = higher, `-` = lower)._"
            )
        else:
            lines.append(
                f"_Lower is better for all metrics. Percentages compare each browser "
                f"against `{ref_name}` (`+` = higher, `-` = lower)._"
            )

    regression = report.get("regression")
    if regression:
        lines.append("")
        status = "PASS" if regression.get("passed") else "REGRESSION DETECTED"
        lines.append(f"### Regression Check: {status}")
        lines.append("")
        if regression.get("error"):
            lines.append(f"- Error: {regression['error']}")
        else:
            lines.append(
                "| Browser | Metric | Baseline | Current | Change | Threshold | Status |"
            )
            lines.append("| :--- | :--- | ---: | ---: | ---: | ---: | :--- |")
            for check in regression.get("checks") or []:
                unit = check.get("unit", "")
                pct = check.get("pct_change")
                change_str = (
                    f"{pct:+.1f}%"
                    if pct is not None
                    else f"{check['delta']:+.2f}{unit}"
                )
                thresh_str = f"<= +{check['threshold_pct']:.1f}%"
                if check.get("threshold_abs") is not None:
                    thresh_str += f" (floor +{check['threshold_abs']:.2f}{unit})"
                verdict = "REGRESSION" if check["regressed"] else "PASS"
                lines.append(
                    f"| {check['browser']} | {check['label']} "
                    f"| {check['baseline']:.2f} {unit} "
                    f"| {check['current']:.2f} {unit} "
                    f"| {change_str} | {thresh_str} | {verdict} |"
                )

    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Benchmark orchestration
# ---------------------------------------------------------------------------


def parse_suites(raw: str | None, *, with_workload: bool = False) -> tuple[str, ...]:
    """Parse a comma-separated `--suites` list into canonical suite order."""
    if not raw or raw.strip().lower() == "all":
        selected: tuple[str, ...] = ALL_SUITES
    else:
        requested = {item.strip().lower() for item in raw.split(",") if item.strip()}
        if not requested:
            raise ValueError("--suites cannot be empty")
        if "all" in requested:
            selected = (
                (*ALL_SUITES, WORKLOAD_SUITE)
                if WORKLOAD_SUITE in requested
                else ALL_SUITES
            )
        else:
            unknown = sorted(requested - set(VALID_SUITES))
            if unknown:
                raise ValueError(
                    f"unknown suite(s): {', '.join(unknown)}; "
                    f"valid choices: {', '.join(VALID_SUITES)}"
                )
            selected = tuple(suite for suite in VALID_SUITES if suite in requested)
    if with_workload and WORKLOAD_SUITE not in selected:
        selected = (*selected, WORKLOAD_SUITE)
    return selected


def run_benchmarks(
    browsers: Sequence[BrowserSpec],
    config: BenchConfig,
    *,
    startup_runner: Callable[..., dict[str, float | None]] = measure_startup_once,
    multitab_runner: Callable[..., dict[str, Any]] = measure_multitab_once,
    workload_runner: Callable[..., dict[str, Any]] = measure_workload_once,
    server_factory: Callable[[], FixtureServer] = FixtureServer,
    profile_factory: Callable[[str], Path] = _make_temp_profile,
    progress_cb: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Run all selected benchmark suites across `browsers` and build the report."""
    if not browsers:
        raise ValueError("at least one browser is required")

    def log(msg: str) -> None:
        if progress_cb is not None:
            progress_cb(msg)

    raw_cold: dict[str, list[dict[str, float | None]]] = {b.name: [] for b in browsers}
    raw_warm: dict[str, list[dict[str, float | None]]] = {b.name: [] for b in browsers}
    raw_single_mem: dict[str, list[dict[str, Any]]] = {b.name: [] for b in browsers}
    raw_mem: dict[str, list[dict[str, Any]]] = {b.name: [] for b in browsers}
    raw_cpu: dict[str, list[dict[str, Any]]] = {b.name: [] for b in browsers}
    raw_workload: dict[str, list[dict[str, Any]]] = {b.name: [] for b in browsers}

    warm_profiles: dict[str, Path] = {}
    try:
        with server_factory() as server:
            start_url = config.start_url or f"{server.base_url}/start"

            if "cold_startup" in config.suites:
                for run_idx in range(config.cold_runs):
                    for browser in browsers:
                        profile = profile_factory(f"bench-cold-{browser.name}-")
                        keep_for_warm = (
                            "warm_startup" in config.suites
                            and browser.name not in warm_profiles
                        )
                        try:
                            sample = startup_runner(
                                browser.exe, profile, start_url, config
                            )
                            raw_cold[browser.name].append(sample)
                            log(
                                f"cold {run_idx + 1}/{config.cold_runs} "
                                f"{browser.name}: {sample.get('startup_ms')} ms"
                            )
                            if keep_for_warm:
                                warm_profiles[browser.name] = profile
                        finally:
                            if warm_profiles.get(browser.name) != profile:
                                shutil.rmtree(profile, ignore_errors=True)

            if "warm_startup" in config.suites:
                for browser in browsers:
                    if browser.name not in warm_profiles:
                        seed_profile = profile_factory(f"bench-warm-{browser.name}-")
                        warm_profiles[browser.name] = seed_profile
                        startup_runner(browser.exe, seed_profile, start_url, config)
                        log(f"warm seed {browser.name}: profile ready")

                for run_idx in range(config.warm_runs):
                    for browser in browsers:
                        sample = startup_runner(
                            browser.exe,
                            warm_profiles[browser.name],
                            start_url,
                            config,
                        )
                        raw_warm[browser.name].append(sample)
                        log(
                            f"warm {run_idx + 1}/{config.warm_runs} "
                            f"{browser.name}: {sample.get('startup_ms')} ms"
                        )

            want_memory = "memory" in config.suites
            want_cpu = "idle_cpu" in config.suites
            if want_memory or want_cpu:
                for run_idx in range(config.memory_runs):
                    for browser in browsers:
                        sample = multitab_runner(
                            browser.exe,
                            server.base_url,
                            config,
                            measure_memory=want_memory,
                            measure_cpu=want_cpu,
                        )
                        if want_memory:
                            if "single_tab" in sample:
                                raw_single_mem[browser.name].append(
                                    sample["single_tab"]
                                )
                            raw_mem[browser.name].append(sample["memory"])
                        if want_cpu:
                            raw_cpu[browser.name].append(sample["idle_cpu"])
                        mem_part = (
                            f"commit={sample['memory'].get('private_commit_mb')} MB"
                            if want_memory and "memory" in sample
                            else ""
                        )
                        cpu_part = (
                            f"idle_cpu={sample['idle_cpu'].get('idle_cpu_pct')}%"
                            if want_cpu and "idle_cpu" in sample
                            else ""
                        )
                        detail = ", ".join(
                            part for part in (mem_part, cpu_part) if part
                        )
                        log(
                            f"multitab {run_idx + 1}/{config.memory_runs} "
                            f"{browser.name} ({config.tabs} tabs): {detail}"
                        )

            if WORKLOAD_SUITE in config.suites:
                for run_idx in range(config.workload_runs):
                    for browser in browsers:
                        sample = workload_runner(
                            browser.exe,
                            server.base_url,
                            config,
                        )
                        raw_workload[browser.name].append(sample)
                        log(
                            f"workload {run_idx + 1}/{config.workload_runs} "
                            f"{browser.name}: {sample.get('workload_ms')} ms "
                            f"({sample.get('ops_per_sec')} ops/s)"
                        )
    finally:
        for profile in warm_profiles.values():
            shutil.rmtree(profile, ignore_errors=True)

    browsers_report: dict[str, Any] = {}
    for browser in browsers:
        entry: dict[str, Any] = {
            "name": browser.name,
            "exe": str(browser.exe),
            "version": browser.version,
        }
        if "cold_startup" in config.suites:
            runs = raw_cold[browser.name]
            entry["cold_startup"] = {
                key: summarize_samples([r.get(key) for r in runs], digits=1)
                for key in (
                    "startup_ms",
                    "window_first_paint_ms",
                    "first_page_paint_ms",
                    "devtools_ready_ms",
                )
            }
        if "warm_startup" in config.suites:
            runs = raw_warm[browser.name]
            entry["warm_startup"] = {
                key: summarize_samples([r.get(key) for r in runs], digits=1)
                for key in (
                    "startup_ms",
                    "window_first_paint_ms",
                    "first_page_paint_ms",
                    "devtools_ready_ms",
                )
            }
        if "memory" in config.suites:
            runs = raw_mem[browser.name]
            single_runs = raw_single_mem[browser.name]
            entry["memory"] = {
                "tabs": config.tabs,
                "single_tab_private_working_set_mb": summarize_samples(
                    [r.get("private_working_set_mb") for r in single_runs], digits=1
                ),
                "single_tab_private_commit_mb": summarize_samples(
                    [r.get("private_commit_mb") for r in single_runs], digits=1
                ),
                "private_working_set_mb": summarize_samples(
                    [r.get("private_working_set_mb") for r in runs], digits=1
                ),
                "private_commit_mb": summarize_samples(
                    [r.get("private_commit_mb") for r in runs], digits=1
                ),
                "working_set_mb": summarize_samples(
                    [r.get("working_set_mb") for r in runs], digits=1
                ),
                "mb_per_tab_commit": summarize_samples(
                    [r.get("mb_per_tab_commit") for r in runs], digits=2
                ),
                "mb_per_tab_working_set": summarize_samples(
                    [r.get("mb_per_tab_working_set") for r in runs], digits=2
                ),
                "processes": summarize_samples(
                    [r.get("processes") for r in runs], digits=1
                ),
            }
        if "idle_cpu" in config.suites:
            runs = raw_cpu[browser.name]
            entry["idle_cpu"] = {
                "tabs": config.tabs,
                "window_seconds": config.cpu_window_seconds,
                "idle_cpu_pct": summarize_samples(
                    [r.get("idle_cpu_pct") for r in runs], digits=3
                ),
                "idle_cpu_core_pct": summarize_samples(
                    [r.get("idle_cpu_core_pct") for r in runs], digits=3
                ),
                "idle_cpu_time_s": summarize_samples(
                    [r.get("idle_cpu_time_s") for r in runs], digits=4
                ),
            }
        if WORKLOAD_SUITE in config.suites:
            runs = raw_workload[browser.name]
            entry["workload"] = {
                "workload_ms": summarize_samples(
                    [r.get("workload_ms") for r in runs], digits=2
                ),
                "ops_per_sec": summarize_samples(
                    [r.get("ops_per_sec") for r in runs], digits=1
                ),
                "dom_ms": summarize_samples([r.get("dom_ms") for r in runs], digits=2),
                "json_typed_ms": summarize_samples(
                    [r.get("json_typed_ms") for r in runs], digits=2
                ),
                "canvas_ms": summarize_samples(
                    [r.get("canvas_ms") for r in runs], digits=2
                ),
            }
        browsers_report[browser.name] = entry

    ref_name = pick_reference_browser(
        list(browsers_report.keys()), config.reference_browser
    )
    comparison = build_comparison(browsers_report, ref_name)

    config_report: dict[str, Any] = {
        "suites": list(config.suites),
        "cold_runs": config.cold_runs,
        "warm_runs": config.warm_runs,
        "memory_runs": config.memory_runs,
        "workload_runs": config.workload_runs,
        "tabs": config.tabs,
        "settle_seconds": config.settle_seconds,
        "cpu_window_seconds": config.cpu_window_seconds,
        "cpu_sample_interval_seconds": config.cpu_sample_interval_seconds,
        "headless": config.headless,
        "start_url": config.start_url or "local:/start",
        "reference_browser": ref_name,
    }
    if config.preset:
        config_report["preset"] = config.preset

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "label": config.label,
        "host": {
            "platform": sys.platform,
            "machine": platform.machine(),
            "python": platform.python_version(),
            "logical_cpus": os.cpu_count() or 1,
        },
        "config": config_report,
        "browsers": browsers_report,
        "comparison": comparison,
        "regression": None,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Repeatable competitive performance benchmark harness for Boring Browser "
            "vs. Chrome, Edge, Brave, and Vivaldi (cold/warm startup, multi-tab "
            "memory, idle CPU, and local Speedometer-style workload)."
        )
    )
    parser.add_argument(
        "--browser",
        action="append",
        default=[],
        metavar="NAME=EXE",
        help="Explicit browser executable to benchmark (repeatable).",
    )
    parser.add_argument("--boring", default=None, help="Path to Boring Browser exe.")
    parser.add_argument("--chrome", default=None, help="Path to Google Chrome exe.")
    parser.add_argument("--edge", default=None, help="Path to Microsoft Edge exe.")
    parser.add_argument("--brave", default=None, help="Path to Brave Browser exe.")
    parser.add_argument("--vivaldi", default=None, help="Path to Vivaldi Browser exe.")
    parser.add_argument(
        "--discover",
        action="store_true",
        help="Also auto-discover Chrome/Edge/Brave/Vivaldi/Boring alongside explicit --browser flags.",
    )
    parser.add_argument(
        "--preset",
        choices=tuple(sorted(PRESETS.keys())),
        default=None,
        help=(
            "Named benchmark preset configuring suites, tabs, runs, and head-to-head "
            "browser selection (e.g. r6-vs-chrome: cold/warm startup, 50-tab RAM, "
            "idle CPU, and local DOM/JSON/Canvas workload vs Chrome)."
        ),
    )
    parser.add_argument(
        "--reference",
        default=None,
        help="Reference browser name for comparison diffs (default: boring or first).",
    )
    parser.add_argument(
        "--suites",
        default="all",
        help="Comma-separated suites: cold_startup,warm_startup,memory,idle_cpu,workload or all.",
    )
    parser.add_argument(
        "--with-workload",
        action="store_true",
        help="Opt into the deterministic local JS/DOM/Canvas responsiveness workload suite.",
    )
    parser.add_argument("--cold-runs", type=int, default=DEFAULT_COLD_RUNS)
    parser.add_argument("--warm-runs", type=int, default=DEFAULT_WARM_RUNS)
    parser.add_argument("--memory-runs", type=int, default=DEFAULT_MEMORY_RUNS)
    parser.add_argument("--workload-runs", type=int, default=DEFAULT_WORKLOAD_RUNS)
    parser.add_argument(
        "--tabs",
        type=int,
        default=DEFAULT_TABS,
        help="Number of local fixture tabs for multi-tab memory and idle CPU (default: 50).",
    )
    parser.add_argument(
        "--settle",
        type=float,
        default=DEFAULT_SETTLE_SECONDS,
        help="Seconds to wait after opening all tabs before reading memory/CPU.",
    )
    parser.add_argument(
        "--cpu-window",
        type=float,
        default=DEFAULT_CPU_WINDOW_SECONDS,
        help="Settled sampling window in seconds for idle CPU measurement.",
    )
    parser.add_argument(
        "--cpu-interval",
        type=float,
        default=DEFAULT_CPU_SAMPLE_INTERVAL,
        help="Seconds between process CPU time samples during the idle window.",
    )
    parser.add_argument(
        "--profile-settle",
        type=float,
        default=DEFAULT_PROFILE_SETTLE_SECONDS,
        help="Seconds to let startup profiles flush before closing.",
    )
    parser.add_argument(
        "--tab-open-delay",
        type=float,
        default=DEFAULT_TAB_OPEN_DELAY_SECONDS,
        help="Delay in seconds between Target.createTarget calls.",
    )
    parser.add_argument(
        "--start-url",
        default=None,
        help="Optional startup URL override (default uses deterministic local /start).",
    )
    parser.add_argument(
        "--headless",
        action="store_true",
        help="Launch browsers with --headless=new (safe without BORING_ALLOW_HEADFUL=1).",
    )
    parser.add_argument(
        "--label",
        default="",
        help="Optional run label embedded in JSON and Markdown reports.",
    )
    parser.add_argument(
        "--json", dest="json_out", default=None, help="Write JSON report."
    )
    parser.add_argument(
        "--markdown",
        dest="markdown_out",
        default=None,
        help="Write Markdown comparison report.",
    )
    parser.add_argument(
        "--baseline",
        default=None,
        help="Baseline JSON report for regression checking (exits 1 on regression).",
    )
    parser.add_argument(
        "--compare-only",
        default=None,
        help="Load an existing JSON report instead of running browsers.",
    )
    parser.add_argument(
        "--regression-browser",
        action="append",
        default=[],
        help="Browser name(s) to check against --baseline (repeatable, or 'all').",
    )
    parser.add_argument(
        "--regression-stat",
        choices=("median", "p95"),
        default="median",
        help="Statistic used for baseline regression checks (default: median).",
    )
    parser.add_argument(
        "--max-cold-startup-regression-pct",
        type=float,
        default=10.0,
    )
    parser.add_argument(
        "--max-warm-startup-regression-pct",
        type=float,
        default=10.0,
    )
    parser.add_argument(
        "--max-memory-regression-pct",
        type=float,
        default=10.0,
    )
    parser.add_argument(
        "--max-idle-cpu-regression-pct",
        type=float,
        default=25.0,
    )
    parser.add_argument(
        "--max-idle-cpu-abs-regression",
        type=float,
        default=0.5,
        help="Minimum idle CPU percentage-point increase before flagging regression.",
    )
    parser.add_argument(
        "--max-workload-regression-pct",
        type=float,
        default=10.0,
        help="Maximum allowed percentage slowdown for the JS/DOM workload suite.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print discovered browsers and benchmark plan without launching browsers.",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress Markdown output on stdout.",
    )
    return parser


def _validate_args(args: argparse.Namespace) -> None:
    if args.cold_runs < 1:
        raise ValueError("--cold-runs must be >= 1")
    if args.warm_runs < 1:
        raise ValueError("--warm-runs must be >= 1")
    if args.memory_runs < 1:
        raise ValueError("--memory-runs must be >= 1")
    if args.workload_runs < 1:
        raise ValueError("--workload-runs must be >= 1")
    if args.tabs < 1:
        raise ValueError("--tabs must be >= 1")
    if args.settle < 0:
        raise ValueError("--settle must be >= 0")
    if args.cpu_window <= 0:
        raise ValueError("--cpu-window must be > 0")
    if args.cpu_interval <= 0:
        raise ValueError("--cpu-interval must be > 0")
    if args.profile_settle < 0:
        raise ValueError("--profile-settle must be >= 0")
    if args.tab_open_delay < 0:
        raise ValueError("--tab-open-delay must be >= 0")
    for flag in (
        "max_cold_startup_regression_pct",
        "max_warm_startup_regression_pct",
        "max_memory_regression_pct",
        "max_idle_cpu_regression_pct",
        "max_idle_cpu_abs_regression",
        "max_workload_regression_pct",
    ):
        if getattr(args, flag) < 0:
            raise ValueError(f"--{flag.replace('_', '-')} must be >= 0")


def _write_text(path_str: str, content: str) -> None:
    out_path = Path(path_str)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(content, encoding="utf-8")


def _flag_provided(raw_argv: Sequence[str], *names: str) -> bool:
    for token in raw_argv:
        for name in names:
            if token == name or token.startswith(f"{name}="):
                return True
    return False


def apply_preset(
    args: argparse.Namespace,
    raw_argv: Sequence[str],
) -> tuple[argparse.Namespace, tuple[str, ...] | None]:
    """Apply a named `--preset` without clobbering explicitly provided CLI flags."""
    if not args.preset:
        return args, None
    preset = PRESETS.get(args.preset)
    if preset is None:
        raise ValueError(f"unknown preset: {args.preset!r}")

    if not _flag_provided(raw_argv, "--suites"):
        args.suites = ",".join(preset.suites)
        if WORKLOAD_SUITE in preset.suites:
            args.with_workload = True
    if not _flag_provided(raw_argv, "--tabs"):
        args.tabs = preset.tabs
    if not _flag_provided(raw_argv, "--cold-runs"):
        args.cold_runs = preset.cold_runs
    if not _flag_provided(raw_argv, "--warm-runs"):
        args.warm_runs = preset.warm_runs
    if not _flag_provided(raw_argv, "--memory-runs"):
        args.memory_runs = preset.memory_runs
    if not _flag_provided(raw_argv, "--workload-runs"):
        args.workload_runs = preset.workload_runs
    if not _flag_provided(raw_argv, "--settle"):
        args.settle = preset.settle_seconds
    if not _flag_provided(raw_argv, "--cpu-window"):
        args.cpu_window = preset.cpu_window_seconds
    if not _flag_provided(raw_argv, "--reference"):
        args.reference = preset.reference_browser
    if not _flag_provided(raw_argv, "--label"):
        args.label = preset.label

    has_other_explicit_browser = bool(
        args.browser or args.discover or args.edge or args.brave or args.vivaldi
    )
    browser_filter = None if has_other_explicit_browser else preset.browsers
    return args, browser_filter


def main(
    argv: Sequence[str] | None = None,
    *,
    runner: Callable[..., dict[str, Any]] = run_benchmarks,
    browser_resolver: Callable[..., list[BrowserSpec]] = resolve_browsers,
) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    args = parser.parse_args(raw_argv)
    try:
        args, preset_browsers = apply_preset(args, raw_argv)
        _validate_args(args)
        suites = parse_suites(args.suites, with_workload=args.with_workload)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    thresholds = RegressionThresholds(
        cold_startup_pct=args.max_cold_startup_regression_pct,
        warm_startup_pct=args.max_warm_startup_regression_pct,
        memory_pct=args.max_memory_regression_pct,
        idle_cpu_pct=args.max_idle_cpu_regression_pct,
        idle_cpu_abs_pct_points=args.max_idle_cpu_abs_regression,
        workload_pct=args.max_workload_regression_pct,
        stat=args.regression_stat,
    )

    if args.compare_only:
        try:
            report = json.loads(Path(args.compare_only).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error reading --compare-only report: {exc}", file=sys.stderr)
            return 2
        if args.reference:
            try:
                report["comparison"] = build_comparison(
                    report.get("browsers") or {}, args.reference
                )
                report.setdefault("config", {})["reference_browser"] = args.reference
            except ValueError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
    else:
        try:
            resolver_kwargs: dict[str, Any] = {
                "boring_exe": args.boring,
                "chrome_exe": args.chrome,
                "edge_exe": args.edge,
                "discover": args.discover,
            }
            if (
                browser_resolver is resolve_browsers
                or args.brave is not None
                or args.vivaldi is not None
            ):
                resolver_kwargs["brave_exe"] = args.brave
                resolver_kwargs["vivaldi_exe"] = args.vivaldi
            browsers = browser_resolver(args.browser, **resolver_kwargs)
            if preset_browsers is not None:
                allowed = set(preset_browsers)
                filtered = [b for b in browsers if b.name in allowed]
                if not filtered:
                    raise ValueError(
                        f"preset {args.preset!r} expects browsers "
                        f"{', '.join(preset_browsers)}, but none were discovered"
                    )
                browsers = filtered
        except (ValueError, FileNotFoundError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        config = BenchConfig(
            suites=suites,
            cold_runs=args.cold_runs,
            warm_runs=args.warm_runs,
            memory_runs=args.memory_runs,
            workload_runs=args.workload_runs,
            tabs=args.tabs,
            settle_seconds=args.settle,
            cpu_window_seconds=args.cpu_window,
            cpu_sample_interval_seconds=args.cpu_interval,
            profile_settle_seconds=args.profile_settle,
            tab_open_delay_seconds=args.tab_open_delay,
            headless=args.headless,
            start_url=args.start_url,
            label=args.label,
            reference_browser=args.reference,
            preset=args.preset,
        )

        if args.dry_run:
            plan: dict[str, Any] = {
                "browsers": [
                    {"name": b.name, "exe": str(b.exe), "version": b.version}
                    for b in browsers
                ],
                "suites": list(config.suites),
                "cold_runs": config.cold_runs,
                "warm_runs": config.warm_runs,
                "memory_runs": config.memory_runs,
                "workload_runs": config.workload_runs,
                "tabs": config.tabs,
                "settle_seconds": config.settle_seconds,
                "cpu_window_seconds": config.cpu_window_seconds,
                "headless": config.headless,
            }
            if config.preset:
                plan["preset"] = config.preset
                plan["reference_browser"] = config.reference_browser
                plan["label"] = config.label
            if not args.quiet:
                print(json.dumps(plan, indent=2))
            return 0

        progress = None if args.quiet else (lambda msg: print(msg, flush=True))
        try:
            report = runner(browsers, config, progress_cb=progress)
        except Exception as exc:  # noqa: BLE001
            print(f"error: benchmark run failed: {exc}", file=sys.stderr)
            return 2

    exit_code = 0
    if args.baseline:
        try:
            baseline_report = json.loads(
                Path(args.baseline).read_text(encoding="utf-8")
            )
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error reading --baseline report: {exc}", file=sys.stderr)
            return 2
        regression = evaluate_regression(
            report,
            baseline_report,
            thresholds,
            target_browsers=args.regression_browser or None,
            baseline_path=args.baseline,
        )
        report["regression"] = regression
        if not regression["passed"]:
            exit_code = 1

    markdown = format_markdown(report)
    if args.json_out:
        _write_text(args.json_out, json.dumps(report, indent=2) + "\n")
    if args.markdown_out:
        _write_text(args.markdown_out, markdown)
    if not args.quiet:
        print(markdown, end="")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
