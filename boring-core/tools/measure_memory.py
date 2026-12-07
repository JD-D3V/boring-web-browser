#!/usr/bin/env python3
r"""Measure how much memory a browser uses: with the new tab page alone, and
with three more pages open.

Each run starts the browser on a brand new profile under TMP, with the same
switches measure_startup.py uses (off screen, painting kept on, no first run
page), on chrome://newtab/. It waits, reads the memory of every process the
browser started, opens the same three pages from a local server on 127.0.0.1
(an article, a page with a long list and pictures, a page with a script that
keeps a canvas busy), waits again and reads again. Nothing goes to the
internet. The browser is closed over the DevTools protocol and ended by
process id if it does not go.

Read for each process with GetProcessMemoryInfo:
  private working set   the process's own memory in RAM, what Task
                        Manager's Memory column shows (Windows 10 21H2 and
                        later; on older Windows it is left out)
  private commit        memory the process has committed for itself, in RAM
                        or the page file, what Chromium's own task manager
                        calls the memory footprint on Windows

Runs alternate between the browsers given, one run each in turn, so a load
on the machine that comes and goes falls on all of them alike.

Usage:
  python measure_memory.py --browser r4=E:\...\chrome.exe \
      --browser r3=E:\...\chrome.exe --runs 5 [--settle 20] [--json FILE]
"""

import argparse
import contextlib
import ctypes
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from ctypes import wintypes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from drive import children_of, require_headful
from measure_startup import DevTools

TIMEOUT = 60
MB = 1024 * 1024

ARTICLE = (
    "<!doctype html><meta charset='utf-8'><title>memory article</title>"
    "<style>body{font:17px/1.6 Georgia,serif;max-width:42em;margin:2em auto}"
    "h2{font-family:sans-serif}</style><h1>A long article</h1>"
    + "".join(
        f"<h2>Part {i}</h2>"
        + "<p>"
        + " ".join(
            f"Sentence {i}.{j} of a plain page with words in it." for j in range(12)
        )
        + "</p>"
        for i in range(120)
    )
)

# Pictures made by the page itself, so the server sends nothing but text.
LIST = (
    "<!doctype html><meta charset='utf-8'><title>memory list</title>"
    "<style>li{display:flex;gap:8px;align-items:center;margin:4px 0}"
    "canvas{width:48px;height:48px;border-radius:6px}</style><ul id=l></ul>"
    "<script>const l=document.getElementById('l');"
    "for(let i=0;i<1500;i++){const li=document.createElement('li');"
    "const c=document.createElement('canvas');c.width=96;c.height=96;"
    "const g=c.getContext('2d');g.fillStyle=`hsl(${i*37%360} 60% 50%)`;"
    "g.fillRect(0,0,96,96);g.fillStyle='#fff';g.font='40px sans-serif';"
    "g.fillText(i%100,20,64);li.append(c,'Row '+i+' of a long list');"
    "l.append(li)}</script>"
)

BUSY = (
    "<!doctype html><meta charset='utf-8'><title>memory busy</title>"
    "<canvas id=c width=800 height=500></canvas><script>"
    "const g=document.getElementById('c').getContext('2d');let t=0;"
    "const data=Array.from({length:20000},(_, i)=>({x:i%800,y:(i*7)%500}));"
    "function f(){t++;g.clearRect(0,0,800,500);"
    "for(const p of data){g.fillStyle=`hsl(${(p.x+t)%360} 70% 50%)`;"
    "g.fillRect((p.x+t)%800,p.y,2,2)}requestAnimationFrame(f)}f()</script>"
)

PAGES = {"/article": ARTICLE, "/list": LIST, "/busy": BUSY}
TITLES = {"/article": "memory article", "/list": "memory list", "/busy": "memory busy"}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = PAGES.get(self.path.split("?", 1)[0])
        if body is None:
            self.send_error(404)
            return
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class Counters(ctypes.Structure):
    """PROCESS_MEMORY_COUNTERS_EX2."""

    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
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


# The size of PROCESS_MEMORY_COUNTERS_EX: the same fields up to PrivateUsage.
EX_SIZE = Counters.PrivateWorkingSetSize.offset

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
QUERY = 0x1000 | 0x0010  # PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ


def process_tree(pid):
    """`pid` and every process under it."""
    found, todo = [], [pid]
    while todo:
        one = todo.pop()
        if one in found:
            continue
        found.append(one)
        todo.extend(children_of(one))
    return found


def memory_of(pid):
    """(private working set or None, private commit) in bytes; None when the
    process is gone or will not be read."""
    handle = kernel32.OpenProcess(QUERY, False, pid) or kernel32.OpenProcess(
        0x1000, False, pid
    )
    if not handle:
        return None
    try:
        c = Counters()
        c.cb = ctypes.sizeof(Counters)
        if psapi.GetProcessMemoryInfo(handle, ctypes.byref(c), c.cb):
            return c.PrivateWorkingSetSize, c.PrivateUsage
        c.cb = EX_SIZE
        if psapi.GetProcessMemoryInfo(handle, ctypes.byref(c), c.cb):
            return None, c.PrivateUsage
        return None
    finally:
        kernel32.CloseHandle(handle)


def read_memory(pid):
    """What the browser started as `pid` uses, summed over its processes."""
    working, commit, processes, unread = 0, 0, 0, 0
    have_working = True
    for one in process_tree(pid):
        m = memory_of(one)
        if m is None:
            unread += 1
            continue
        processes += 1
        commit += m[1]
        if m[0] is None:
            have_working = False
        else:
            working += m[0]
    return {
        "private_working_set_mb": round(working / MB, 1) if have_working else None,
        "private_commit_mb": round(commit / MB, 1),
        "processes": processes,
        "unread": unread,
    }


def page_titles(port):
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=5) as r:
        return [t.get("title", "") for t in json.load(r) if t.get("type") == "page"]


def wait_for(fn, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with contextlib.suppress(Exception):
            if fn():
                return True
        time.sleep(0.25)
    return False


def one_run(exe, site, settle):
    require_headful()
    profile = Path(tempfile.mkdtemp(prefix="memory-", dir=os.environ.get("TMP")))
    port_file = profile / "DevToolsActivePort"
    proc = subprocess.Popen(
        [
            exe,
            f"--user-data-dir={profile}",
            "--remote-debugging-port=0",
            "--no-first-run",
            "--no-default-browser-check",
            "--window-position=-32000,-32000",
            "--window-size=1280,900",
            "--disable-backgrounding-occluded-windows",
            "--disable-features=CalculateNativeWinOcclusion",
            "chrome://newtab/",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    result = {}
    devtools = None
    try:
        if not wait_for(lambda: port_file.stat().st_size > 0, TIMEOUT):
            raise RuntimeError("no DevTools port")
        port, path = port_file.read_text().split()[:2]
        devtools = DevTools(f"ws://127.0.0.1:{port}{path}")
        time.sleep(settle)
        result["newtab"] = read_memory(proc.pid)
        for page in PAGES:
            devtools.call("Target.createTarget", url=f"{site}{page}")
        loaded = wait_for(
            lambda: set(TITLES.values()) <= set(page_titles(port)), TIMEOUT
        )
        if not loaded:
            raise RuntimeError(f"pages did not load: {page_titles(port)}")
        time.sleep(settle)
        result["four_tabs"] = read_memory(proc.pid)
        devtools.call("Browser.close")
    finally:
        if devtools:
            devtools.close()
        try:
            proc.wait(30)
        except subprocess.TimeoutExpired:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True
            )
        time.sleep(2)
        shutil.rmtree(profile, ignore_errors=True)
    return result


def spread(values):
    values = [v for v in values if v is not None]
    if not values:
        return "n/a"
    return (
        f"median {statistics.median(values):.0f} MB "
        f"(min {min(values):.0f}, max {max(values):.0f}, n={len(values)})"
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--browser", action="append", required=True, metavar="NAME=EXE")
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument(
        "--settle", type=int, default=20, help="seconds to wait before each reading"
    )
    ap.add_argument("--json", default=None, help="also write every reading here")
    args = ap.parse_args()
    browsers = [spec.split("=", 1) for spec in args.browser]

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    site = f"http://127.0.0.1:{server.server_address[1]}"

    report = {name: [] for name, _ in browsers}
    try:
        for n in range(args.runs):
            for name, exe in browsers:
                r = one_run(exe, site, args.settle)
                report[name].append(r)
                print(
                    f"run {n + 1} {name}: new tab {r['newtab']}, "
                    f"four tabs {r['four_tabs']}",
                    flush=True,
                )
    finally:
        server.shutdown()

    print()
    for name, runs in report.items():
        print(f"{name}:")
        for stage, label in (
            ("newtab", "new tab page alone"),
            ("four_tabs", "with three pages more"),
        ):
            print(f"  {label}:")
            print(
                "    private working set: "
                + spread([r[stage]["private_working_set_mb"] for r in runs])
            )
            print(
                "    private commit:      "
                + spread([r[stage]["private_commit_mb"] for r in runs])
            )
            print(
                "    processes:           "
                + spread([r[stage]["processes"] for r in runs]).replace(" MB", "")
            )
    if args.json:
        Path(args.json).write_text(json.dumps(report, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
