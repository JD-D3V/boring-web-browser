#!/usr/bin/env python3
"""Small test driver for the built browser, using chromedriver.

Talks plain WebDriver HTTP, so it needs nothing installed. Tests use
headless Chromium unless they explicitly need and opt into native windows.

Usage as a library:
    from drive import Browser
    with Browser() as b:
        b.get("https://example.com")
        print(b.run("return document.title"))
"""

import atexit
import contextlib
import ctypes
import json
import os
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

import safe_ports

# Every local test server that asks for any free port gets one Chromium will
# load. Without this a full run now and then lands a server on a restricted
# port and the page it serves is an ERR_UNSAFE_PORT error page.
safe_ports.install()

OUT = os.environ.get("BORING_OUT", r"E:\ung-158-107\build\src\out\Default")
CHROME = os.path.join(OUT, "chrome.exe")
DRIVER = os.path.join(OUT, "chromedriver.exe")


def _scratch_profile():
    """A profile of this test's own, removed when it exits.

    Two things went wrong with one shared directory. A profile written
    by one Chromium version and handed to another migrates itself, and a
    browser busy upgrading a profile is not the browser the test meant
    to check. And every test sharing one profile means one test's
    leftovers decide what the next one sees: a switch still turned on,
    a dialog already dismissed, a list already cached. A suite whose
    result depends on the order it ran in is not measuring the browser.

    Each test process therefore gets its own, under TMP so it is on the
    build drive rather than C:. BORING_PROFILE still overrides it, for
    the times when keeping a profile to look at afterwards is the point.
    """
    chosen = os.environ.get("BORING_PROFILE")
    if chosen:
        return chosen
    path = tempfile.mkdtemp(prefix="boring-profile-", dir=os.environ.get("TMP") or None)
    # Chrome can still be letting go of files as the process exits, so a
    # failure to remove the directory is not worth failing a test over.
    atexit.register(shutil.rmtree, path, True)
    return path


PROFILE = _scratch_profile()

SYNCHRONIZE = 0x00100000


class ProcessEntry(ctypes.Structure):
    """PROCESSENTRY32W."""

    _fields_ = [
        ("size", ctypes.c_uint32),
        ("usage", ctypes.c_uint32),
        ("pid", ctypes.c_uint32),
        ("heap", ctypes.c_size_t),
        ("module", ctypes.c_uint32),
        ("threads", ctypes.c_uint32),
        ("parent", ctypes.c_uint32),
        ("priority", ctypes.c_int32),
        ("flags", ctypes.c_uint32),
        ("name", ctypes.c_wchar * 260),
    ]


def children_of(pid):
    """The numbers of the processes that process `pid` started."""
    kernel32 = ctypes.windll.kernel32
    kernel32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    snapshot = kernel32.CreateToolhelp32Snapshot(0x2, 0)
    if snapshot in (None, ctypes.c_void_p(-1).value):
        return []
    found = []
    entry = ProcessEntry(size=ctypes.sizeof(ProcessEntry))
    more = kernel32.Process32FirstW(ctypes.c_void_p(snapshot), ctypes.byref(entry))
    while more:
        if entry.parent == pid:
            found.append(entry.pid)
        more = kernel32.Process32NextW(ctypes.c_void_p(snapshot), ctypes.byref(entry))
    kernel32.CloseHandle(ctypes.c_void_p(snapshot))
    return found


@contextlib.contextmanager
def wait_for_exit(pid, seconds=20):
    """Around closing a browser: comes back once its process `pid` and the
    ones it started have ended, or after `seconds`. chromedriver answers before
    that, and the profile the test removes next still has files open then
    (chrome_debug.log, in all of them), more so on a busy machine. The
    processes are opened first, so a number cannot have passed to another one
    by the time we wait."""
    handles = []
    if pid and hasattr(ctypes, "windll"):
        kernel32 = ctypes.windll.kernel32
        kernel32.OpenProcess.restype = ctypes.c_void_p
        for one in [int(pid), *children_of(int(pid))]:
            handle = kernel32.OpenProcess(SYNCHRONIZE, False, one)
            if handle:
                handles.append(ctypes.c_void_p(handle))
    try:
        yield
        deadline = time.monotonic() + seconds
        for handle in handles:
            left = max(0, deadline - time.monotonic())
            kernel32.WaitForSingleObject(handle, int(left * 1000))
    finally:
        for handle in handles:
            kernel32.CloseHandle(handle)


def devtools_port(port_file, proc=None, seconds=60):
    """(port, path) from a profile's DevToolsActivePort, once the browser
    `proc` has written it. Chromium writes it through a temporary file and a
    rename; on a busy machine a read can meet the rename and be refused
    (PermissionError) or see half of it, so it is read again until it holds
    both. Kills `proc` and raises RuntimeError after `seconds` or when the
    browser ends first."""
    deadline = time.monotonic() + seconds
    while True:
        try:
            parts = port_file.read_text().split()
        except OSError:
            parts = []
        if len(parts) >= 2:
            return parts[0], parts[1]
        if time.monotonic() > deadline or (
            proc is not None and proc.poll() is not None
        ):
            if proc is not None:
                proc.kill()
            raise RuntimeError("the browser did not open DevTools")
        time.sleep(0.1)


# Far enough left and up that no window lands on any real monitor.
OFFSCREEN = "-32000,-32000"


def free_port():
    """Pick a port nobody is listening on, and let the driver take it.
    Never one Chromium refuses to load (safe_ports.py)."""
    return safe_ports.free_port()


def headful_allowed():
    return os.environ.get("BORING_ALLOW_HEADFUL") == "1"


def require_headful():
    if not headful_allowed():
        raise RuntimeError(
            "This check needs native browser windows. Run it in a dedicated "
            "Windows test session with BORING_ALLOW_HEADFUL=1."
        )


class Browser:
    def __init__(
        self, user_data_dir=None, args=None, keep_switches=None, *, headful=False
    ):
        # Moving a window off screen still lets it take the foreground.
        if headful:
            require_headful()
        args = list(args or ())
        # ChromeDriver sorts switches by name. An empty name would emit
        # a bare "--" before --headless, ending Chromium switch parsing.
        switch_names = [arg.removeprefix("--").split("=", 1)[0] for arg in args]
        if "" in switch_names:
            raise ValueError("ChromeDriver arguments must have a switch name")
        if not headful:
            args = [
                arg
                for arg, name in zip(args, switch_names, strict=True)
                if name != "headless"
            ]
            args.append("--headless=new")
        # A fixed port meant that a chromedriver left behind by another
        # session, with a different environment, kept the port and every
        # test silently talked to it instead. A whole run reported
        # failures that had nothing to do with the browser. One free
        # port per driver, so the only driver we can reach is ours.
        self.port = free_port()
        self.proc = subprocess.Popen(
            [DRIVER, f"--port={self.port}"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        self.base = f"http://127.0.0.1:{self.port}"
        for _ in range(50):
            if self.proc.poll() is not None:
                raise RuntimeError(
                    f"chromedriver exited with {self.proc.returncode} "
                    f"before it accepted a connection on port {self.port}"
                )
            try:
                self._req("GET", "/status")
                break
            except Exception:
                time.sleep(0.2)
        else:
            self.proc.terminate()
            raise RuntimeError(
                f"chromedriver did not answer on port {self.port} in 10s"
            )
        position = (
            os.environ.get("BORING_WINDOW_POSITION", OFFSCREEN)
            if headful
            else OFFSCREEN
        )
        chrome_args = [
            "--no-first-run",
            "--disable-fre",
            "--remote-allow-origins=*",
            # An offscreen window is treated as occluded and stops
            # painting, which photographs blank. These keep it drawing.
            "--disable-backgrounding-occluded-windows",
            "--disable-features=CalculateNativeWinOcclusion",
            "--window-position=" + position,
        ]
        if user_data_dir:
            chrome_args.append("--user-data-dir=" + user_data_dir)
        if args:
            chrome_args.extend(args)
        options = {"binary": CHROME, "args": chrome_args}
        if keep_switches:
            # chromedriver turns several browser features off before it
            # hands the window over, --disable-popup-blocking among
            # them. A test that is about one of those features has to
            # ask for it back, or it tests a browser nobody runs.
            options["excludeSwitches"] = list(keep_switches)
        caps = {"capabilities": {"alwaysMatch": {"goog:chromeOptions": options}}}
        try:
            self.sid = self._new_session(caps)
        except BaseException:
            self.proc.terminate()
            raise

    # chromedriver intermittently reports "chrome not reachable" when
    # sessions are started back to back, which is what a smoke suite
    # does. It is the driver's handshake rather than the browser:
    # launched directly with --remote-debugging-port the same binary
    # answers DevTools in under a second, every time, and a suite that
    # failed this way passes unchanged on the next run.
    #
    # Retrying is only honest because of that evidence. A browser that
    # genuinely would not start fails all three attempts and still
    # reports it, so this hides a flake without hiding a fault.
    SESSION_ATTEMPTS = 3
    SESSION_RETRY_DELAY = 2.0

    def _new_session(self, caps):
        for attempt in range(self.SESSION_ATTEMPTS):
            try:
                r = self._req("POST", "/session", caps)
                if attempt:
                    print(f"  (chromedriver needed {attempt + 1} attempts)")
                found = r["value"].get("capabilities") or {}
                self.browser_pid = found.get("goog:processID")
                return r["value"]["sessionId"]
            except RuntimeError as e:
                last = e
                if "chrome not reachable" not in str(e):
                    raise
                if attempt + 1 < self.SESSION_ATTEMPTS:
                    time.sleep(self.SESSION_RETRY_DELAY)
        raise last

    def _req(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            self.base + path,
            data=data,
            method=method,
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as e:
            # WebDriver puts the actual reason in the body; keep it.
            detail = e.read().decode("utf-8", "replace")[:600]
            raise RuntimeError(f"{method} {path}: {e.code} {detail}") from e

    def get(self, url):
        return self._req("POST", f"/session/{self.sid}/url", {"url": url})

    def current_url(self):
        return self._req("GET", f"/session/{self.sid}/url")["value"]

    def run(self, script, args=None):
        """Run sync JavaScript in the page. Use a return statement."""
        body = {"script": script, "args": args or []}
        try:
            return self._req("POST", f"/session/{self.sid}/execute/sync", body)["value"]
        except RuntimeError as e:
            # Say which document the script ran on. A script that fails on a
            # page that never loaded (an error page, the page before) reads
            # like a product failure otherwise.
            try:
                where = self.current_url()
            except Exception:  # noqa: BLE001
                where = "unknown"
            raise RuntimeError(f"{e} [document: {where}]") from e

    def run_async(self, script, args=None):
        """Run async JavaScript. The last argument is the done callback."""
        body = {"script": script, "args": args or []}
        return self._req("POST", f"/session/{self.sid}/execute/async", body)["value"]

    def screenshot(self, path):
        import base64

        b64 = self._req("GET", f"/session/{self.sid}/screenshot")["value"]
        with open(path, "wb") as f:
            f.write(base64.b64decode(b64))

    browser_pid = None

    def quit(self):
        try:
            with wait_for_exit(self.browser_pid):
                self._req("DELETE", f"/session/{self.sid}")
        finally:
            self.proc.terminate()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.quit()


if __name__ == "__main__":
    with Browser() as b:
        b.get("https://example.com")
        print("title:", b.run("return document.title"))
