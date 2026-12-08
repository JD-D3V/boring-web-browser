#!/usr/bin/env python3
"""Check the browser keeps its blocking lists up to date, and safely.

Serves a pretend release host on this machine, points the browser at it
with --boring-list-url, and opens the Protection page, which is what
sets a check going. Checks that a good bundle is downloaded and put in
place, regional lists and their index included, that a resources file
offered by the bundle is ignored, that a bundle whose hash does not
match is refused, and that the page says how old the lists are.

Then the floor: lists no newer than the ones the browser under test shipped
with are refused and not downloaded, newer ones are taken and used, and a
download from before the shipped lists is not used, whatever the file times
say. Which copy is in use is asked of every kind of list a download can
replace. Every version served here is counted from the shipped lists' own,
read from boring\\sources.json in the build, so the build needs lists staged
by get_filterlists.py and get_scamlist.py.

And the age the page gives lists that shipped: the days since they were
made, not since their files were written, which in a package is weeks before.

Nothing outside the temporary folders is touched: --boring-list-dir
keeps the downloads away from the lists this machine really browses
with. The one exception is the file times of three of the build's own
lists, which are changed for the length of one step and put back.

Usage: python smoke_lists.py
"""

import base64
import contextlib
import datetime
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from functools import partial
from http.server import HTTPServer, SimpleHTTPRequestHandler
from pathlib import Path

import drive
import get_filterlists
from drive import Browser
from smoke_engine_cache import wait_for_report
from smoke_local import (
    HTML,
    OTHER_SITE,
    TEST_SITE,
    Pages,
    browser_args,
    hidden_expr,
    wait_for,
)
from smoke_scam import open_url

OUT = Path(__file__).resolve().parents[2] / "artifacts/ui-implemented"

NL = chr(10)
FILTERS = "! pretend filter list\n||lists-smoke-test.invalid^\n"
# The second test site is on it, so whether that site opens says which copy
# is in use. The browser refuses a list with fewer than 10 hosts.
SCAM = f"# pretend scam blocklist\n{OTHER_SITE}\n" + "".join(
    f"boring-lists-pad-{i:02d}.invalid\n" for i in range(1, 12)
)
# Regional lists and their index travel in the bundle under flat names
# and land in the regional folder.
REGIONAL_INDEX = '[{"id": "de", "title": "Pretend German list", "locales": ["de"]}]\n'

# The filter lists a download can replace, by their names in the bundle, one
# regional list for all of them, and a class for each. The pretend copy of a
# list hides the element with its class on the test site, and no real list has
# a rule for it, so a page says which copy of every one of them is in use.
PROBES = {
    name: "boring-floor-" + name.removesuffix(".txt")
    for name in (
        "easylist.txt",
        "ubo.txt",
        "cookies.txt",
        "regional-de.txt",
        "aggressive-ubo.txt",
        "aggressive-fanboy.txt",
    )
}


def pretend_list(name):
    return (
        f"[Adblock Plus 2.0]\n! Title: pretend {name}\n{TEST_SITE}##.{PROBES[name]}\n"
    )


REGIONAL = pretend_list("regional-de.txt")
FLOOR_FILTERS = pretend_list("easylist.txt")
FLOOR_PAGE = (
    "<!doctype html><meta charset=utf-8><title>floor</title><p id=ok>keep</p>"
    + "".join(f'<p class="{css}">{name}</p>' for name, css in PROBES.items())
)
# With the other two, every kind of file the browser takes from a bundle.
DOWNLOADABLE = (*PROBES, "scamlist.txt", "regional-index.json")
# The engines those lists are built into, by their names in the cache report.
ENGINES = {"main", "cookies", "regional-de", "aggressive"}
# Served on purpose: scriptlets are code, and they change only with a
# signed browser update. A bundle offering them must be ignored.
RESOURCES = "[]\n"


def serve(directory):
    """Starts a web server on a spare port and returns it with its address."""
    handler = partial(QuietHandler, directory=str(directory))
    server = OneCheckServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}/"


class OneCheckServer(HTTPServer):
    """Answers one check. --boring-check-lists-now has the browser check again
    whenever a page opens or the Protection page asks how things are, which it
    does every two seconds until every list has loaded. On a busy machine a
    second check ended before the test had read what the first one wrote down,
    and what it writes is that there is nothing newer. So a second request for
    the manifest gets no answer until the browser is closed.
    """

    def __init__(self, address, handler):
        super().__init__(address, handler)
        self.asked = []
        self.over = threading.Event()

    def shutdown(self):
        self.over.set()
        super().shutdown()


class QuietHandler(SimpleHTTPRequestHandler):
    def do_GET(self):
        name = self.path.lstrip("/")
        if name == "lists.json" and name in self.server.asked:
            self.server.over.wait()
            return
        self.server.asked.append(name)
        super().do_GET()

    def log_message(self, fmt, *args):
        pass


class TestKey:
    """A throwaway signing key, made here and thrown away at the end.

    The browser only trusts a manifest signed by a key built into it, so
    a test that serves its own bundle has to hand the browser its own
    key. --boring-list-key is only honoured for a feed on this machine,
    which is what this test serves, so nothing about this arrangement
    works against the real release host.

    This key is for this test and nothing else. It is not a publisher
    key and it is never installed anywhere.
    """

    def __init__(self, directory):
        self.pem = directory / "test-signing-key.pem"
        run_openssl(
            [
                "ecparam",
                "-name",
                "prime256v1",
                "-genkey",
                "-noout",
                "-out",
                str(self.pem),
            ]
        )
        spki = run_openssl(
            ["ec", "-in", str(self.pem), "-pubout", "-outform", "DER"], capture=True
        )
        self.spki_base64 = base64.b64encode(spki).decode("ascii")
        self.id = hashlib.sha256(spki).hexdigest()[:16]

    def sign(self, path):
        """Writes <path>.sig over the file's exact bytes."""
        signature = run_openssl(
            ["dgst", "-sha256", "-sign", str(self.pem), str(path)],
            capture=True,
        )
        sig_file = path.with_suffix(path.suffix + ".sig")
        sig_file.write_text(
            json.dumps(
                {
                    "alg": "ecdsa-p256-sha256",
                    "key": self.id,
                    "sig": base64.b64encode(signature).decode("ascii"),
                }
            ),
            encoding="utf-8",
        )


# openssl signs the test bundles. It is not on the Windows PATH here,
# but Git ships one and so does the Chromium tree. A release gate that
# reports a product failure because a helper binary was not on PATH is
# worse than no gate: it fails for a reason nobody reads, and the suite
# said "blocking list updates FAIL" when the list updater was fine.
OPENSSL_CANDIDATES = [
    r"C:\Program Files\Git\usr\bin\openssl.exe",
    r"C:\Program Files (x86)\Git\usr\bin\openssl.exe",
    os.path.join(
        os.environ.get("BORING_SRC", r"E:\ung-158-107\build\src"),
        "third_party",
        "git",
        "usr",
        "bin",
        "openssl.exe",
    ),
]


def openssl_path():
    """Where openssl is, or None. PATH first, then the usual places."""
    found = shutil.which("openssl")
    if found:
        return found
    for candidate in OPENSSL_CANDIDATES:
        if os.path.isfile(candidate):
            return candidate
    return None


def run_openssl(args, capture=False):
    exe = openssl_path()
    if not exe:
        raise RuntimeError("openssl not found")
    result = subprocess.run(
        [exe, *args],
        capture_output=True,
        check=True,
    )
    return result.stdout if capture else None


def write_bundle(
    directory, version, break_hash=False, key=None, sign=True, filters=FILTERS
):
    """Writes a bundle the browser can download, or a broken one."""
    files = []
    for name, text in (
        *((name, pretend_list(name)) for name in PROBES if name != "easylist.txt"),
        ("easylist.txt", filters),
        ("scamlist.txt", SCAM),
        ("regional-index.json", REGIONAL_INDEX),
        ("resources.json", RESOURCES),
        # Not a name the browser takes: it must not land anywhere.
        ("regional-Escape.txt", REGIONAL),
    ):
        data = text.encode("utf-8")
        (directory / name).write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        if break_hash:
            # One flipped character is all it takes to fail the check.
            digest = ("0" if digest[0] != "0" else "1") + digest[1:]
        files.append({"name": name, "size": len(data), "sha256": digest})
    manifest = {"version": version, "updated": "2026-09-17", "files": files}
    path = directory / "lists.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    if key and sign:
        key.sign(path)


def wait_for_file(path, timeout=20):
    """True once the file turns up, false at the timeout."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return True
        time.sleep(0.2)
    return False


def marker_time(downloads):
    """When the last check finished, or 0. The browser rewrites the marker
    at the end of every check, so a changed time says a new check is in."""
    try:
        return (downloads / "last-check").stat().st_mtime_ns
    except OSError:
        return 0


def check_again(work, name, downloads, key, version, filters):
    """Serves a signed bundle of this version and runs one check against a
    downloads folder, one a bundle has already been put in or a new one.
    Returns the marker's text once the check is in, and the files asked
    for."""
    served = work / name
    served.mkdir()
    write_bundle(served, version=version, key=key, filters=filters)
    server, feed_url = serve(served)
    before = marker_time(downloads)
    try:
        with Browser(
            user_data_dir=str(work / ("profile-" + name)),
            args=[
                f"--boring-list-url={feed_url}",
                f"--boring-list-dir={downloads}",
                f"--boring-list-key={key.spki_base64}",
                "--boring-check-lists-now",
                "--window-size=1360,900",
            ],
        ) as b:
            b.get("chrome://boring-protection")
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline and marker_time(downloads) == before:
                time.sleep(0.2)
            # Time for anything the check would still have put in place.
            time.sleep(1.5)
    finally:
        server.shutdown()
    marker = downloads / "last-check"
    return marker.read_text() if marker.exists() else "", set(server.asked)


def shipped_versions():
    """The version of each list the browser under test shipped with."""
    path = Path(drive.OUT) / "boring" / "sources.json"
    try:
        lists = json.loads(path.read_text(encoding="utf-8"))["lists"]
    except (OSError, ValueError, KeyError):
        return {}
    return {
        name: entry["version"]
        for name, entry in lists.items()
        if isinstance(entry, dict) and isinstance(entry.get("version"), int)
    }


def list_files(downloads):
    """The lists in a downloads folder: every file but the marker and the
    engine's cache."""
    return [
        p
        for p in downloads.rglob("*")
        if p.is_file() and p.name != "last-check" and "engine-cache" not in p.parts
    ]


def shipped_name(name):
    """Where a list of this name in the bundle is, below the lists folder."""
    return name.replace("regional-", "regional/", 1)


def copies_in_use(work, name, downloads):
    """Starts the browser on a downloads folder, with updates off and every
    list turned on, and says which copy it uses of each list in DOWNLOADABLE:
    "downloaded" or "shipped", or what was seen instead."""
    profile = work / ("profile-" + name)
    (profile / "Default").mkdir(parents=True)
    chosen = {"level": 1, "regional_lists": ["de"]}
    (profile / "Default" / "Preferences").write_text(
        json.dumps({"boring": {"adblock": chosen}}), encoding="utf-8"
    )
    report = work / (name + "-engines.txt")
    pages = Pages({"/": (FLOOR_PAGE, HTML)})
    try:
        with Browser(
            user_data_dir=str(profile),
            args=browser_args(downloads, [f"--boring-adblock-cache-report={report}"]),
        ) as b:
            b.get("chrome://boring-protection")
            # Lists that have not loaded hide and block nothing either, so
            # wait until every one of them says that it has.
            ready = wait_for(
                b,
                "['ads-state', 'scam-state'].every("
                "id => document.getElementById(id).textContent === 'On')",
                25000,
            )
            wait_for(b, "document.querySelector('#regional-lists label')", 10000)
            titles = b.run(
                "return [...document.querySelectorAll('#regional-lists label')]"
                ".map(l => l.textContent.trim())"
            )
            built = {
                line.split()[0] for line in wait_for_report(report, len(ENGINES), 25)
            }
            hidden_exprs = {n: hidden_expr("." + css) for n, css in PROBES.items()}
            # A page has the rules of the engines in use when it was opened,
            # and an engine is in use a moment after it is in the report. So a
            # page with anything left to see is opened once more.
            for _ in range(2):
                b.get(pages.url(TEST_SITE))
                if wait_for(b, " && ".join(hidden_exprs.values()), 3000):
                    break
            drawn = b.run("return document.querySelectorAll('p[class]').length")
            copies = {
                n: "downloaded" if b.run(f"return {expr}") else "shipped"
                for n, expr in hidden_exprs.items()
            }

            # The pretend scam list has this site on it.
            open_url(b, pages.url(OTHER_SITE))
            opened = "!!document.getElementById('ok')"
            warned = "document.body.innerText.includes('This site is not safe')"
            wait_for(b, f"{opened} || {warned}", 5000)
            opened, warned = b.run(f"return [{opened}, {warned}]")
    finally:
        pages.close()
    if not ready or built != ENGINES or drawn != len(PROBES):
        seen = f"ready: {ready}, engines: {sorted(built)}, probes drawn: {drawn}"
        return dict.fromkeys(DOWNLOADABLE, seen)
    if warned == opened:
        copies["scamlist.txt"] = f"warned: {warned}, opened: {opened}"
    else:
        copies["scamlist.txt"] = "downloaded" if warned else "shipped"
    if titles == ["Pretend German list"]:
        copies["regional-index.json"] = "downloaded"
    elif "EasyList Germany" in titles:
        copies["regional-index.json"] = "shipped"
    else:
        copies["regional-index.json"] = f"titles: {titles}"
    return copies


@contextlib.contextmanager
def written_days_ago(paths, days):
    """Gives these files a time this many days back, then their own again."""
    times = [(p, p.stat().st_atime_ns, p.stat().st_mtime_ns) for p in paths]
    then = time.time() - days * 86400
    try:
        for path in paths:
            os.utime(path, (then, then))
        yield
    finally:
        for path, accessed, written in times:
            os.utime(path, ns=(accessed, written))


def age_shown(days):
    """What the Protection page says about lists this old: badge and text."""
    badge = "Old" if days > 14 else "Current"
    text = {0: "Updated today.", 1: "Updated yesterday."}
    return badge, text.get(days, f"Updated {days} days ago.")


def check_shipped_age(work, versions):
    """With no download in use, the page counts from the day the shipped
    lists were made. Returns (passed, what was seen and wanted)."""
    # As in a package: every file has the time of the Chromium commit, weeks
    # before the lists in it were fetched. In a build folder the two agree, so
    # without this the step could not tell them apart.
    boring = Path(drive.OUT) / "boring"
    lists = [boring / n for n in ("easylist.txt", "ubo.txt", "scamlist.txt")]
    # The newer of the two ad lists or the scam list, whichever is older.
    made = min(
        max(versions["easylist.txt"], versions.get("ubo.txt", 0)),
        versions["scamlist.txt"],
    )

    def age():
        today = datetime.datetime.now(datetime.UTC).date()
        return max(0, get_filterlists.version_for(today) - made)

    downloads = work / "downloads-age"
    downloads.mkdir()
    before = age()
    file_days = before + 24
    with (
        written_days_ago(lists, file_days),
        Browser(
            user_data_dir=str(work / "profile-age"), args=browser_args(downloads)
        ) as b,
    ):
        b.get("chrome://boring-protection")
        wait_for(
            b,
            "document.getElementById('ads-state').textContent === 'On' && "
            "document.getElementById('lists-state').textContent !== 'Unknown'",
            25000,
        )
        badge = b.run("return document.getElementById('lists-state').textContent")
        text = b.run("return document.getElementById('lists-age').textContent")
    # Either day is right for a run that went across midnight.
    ok = any(
        badge == wanted and text.startswith(words)
        for wanted, words in (age_shown(before), age_shown(age()))
    )
    return ok, (
        f"{badge!r} {text!r}, wanted {age_shown(before)} for lists in files "
        f"from {file_days} days ago"
    )


def check_floor(work, key, versions):
    """Lists older than the shipped ones are never downloaded or used."""
    checks = {}
    shipped = max(versions.values())

    def check(name, ok, detail=""):
        checks[name] = ok
        if not ok:
            print(f"  {name}: {detail}")

    asked_for_nothing_more = {"lists.json", "lists.json.sig"}
    for name, version, what, outcome in (
        ("older", shipped - 5, "lists from before the shipped ones", "stale"),
        ("same-day", shipped, "lists of the same day as the shipped ones", "stale"),
        ("far-off", shipped + 5000, "lists from years ahead", "manifest"),
    ):
        downloads = work / ("downloads-" + name)
        marker, asked = check_again(work, name, downloads, key, version, FLOOR_FILTERS)
        check(
            f"{what} are refused",
            f"outcome={outcome}" in marker and "version=0" in marker.splitlines(),
            marker,
        )
        check(
            f"{what} are not downloaded",
            asked == asked_for_nothing_more and not list_files(downloads),
            f"{sorted(asked)} {list_files(downloads)}",
        )

    # One day newer than the shipped lists: taken, and used.
    downloads = work / "downloads-floor"
    marker, _ = check_again(work, "floor", downloads, key, shipped + 1, FLOOR_FILTERS)
    lines = marker.splitlines()
    check(
        "lists a day newer than the shipped ones are taken",
        all(f"{name}={shipped + 1}" in lines for name in ("version", *DOWNLOADABLE)),
        marker,
    )
    # An unpacker can give the shipped files any time, so the downloaded ones
    # get one from long before them.
    for path in list_files(downloads):
        os.utime(path, (1_000_000_000, 1_000_000_000))
    used = copies_in_use(work, "floor-newer", downloads)
    check(
        "newer downloaded lists are used although their files look older",
        used == dict.fromkeys(DOWNLOADABLE, "downloaded"),
        used,
    )

    # An update that was cut off: the ad list is already a later bundle's. The
    # bundle in between brings everything else and leaves that one alone.
    cut = work / "downloads-cut"
    later = FLOOR_FILTERS + "! the later one\n"
    check_again(work, "cut-later", cut, key, shipped + 9, later)
    path = cut / "last-check"
    text = path.read_text()
    path.write_bytes(
        text.replace(f"={shipped + 9}\n", f"={shipped + 1}\n")
        .replace(f"easylist.txt={shipped + 1}", f"easylist.txt={shipped + 9}")
        .encode()
    )
    marker, asked = check_again(work, "cut-between", cut, key, shipped + 5, FILTERS)
    lines = marker.splitlines()
    check(
        "an older bundle leaves a newer list alone",
        "easylist.txt" not in asked
        and (cut / "easylist.txt").read_text() == later
        and f"easylist.txt={shipped + 9}" in lines
        and {f"version={shipped + 5}", f"ubo.txt={shipped + 5}"} <= set(lines),
        f"{marker} {sorted(asked)}",
    )

    # Now the browser is updated to one with lists a day newer than the
    # download. The build's own lists cannot be changed here, so the download
    # is made that much older instead, in the file the browser wrote. The
    # lists may have been staged on different days.
    older = min(versions[shipped_name(name)] for name in DOWNLOADABLE) - 1
    path = downloads / "last-check"
    path.write_bytes(
        path.read_bytes().replace(b"=%d\n" % (shipped + 1), b"=%d\n" % older)
    )
    for path in list_files(downloads):
        os.utime(path)
    used = copies_in_use(work, "floor-older", downloads)
    check(
        "the shipped lists are used over an older download with newer files",
        used == dict.fromkeys(DOWNLOADABLE, "shipped"),
        used,
    )
    return checks


def run_check(feed_url, downloads, profile, key, screenshot=None):
    """Opens the Protection page, which is what starts a check."""
    with Browser(
        user_data_dir=str(profile),
        args=[
            f"--boring-list-url={feed_url}",
            f"--boring-list-dir={downloads}",
            f"--boring-list-key={key.spki_base64}",
            "--boring-check-lists-now",
            "--window-size=1360,900",
        ],
    ) as b:
        b.get("chrome://boring-protection")
        # The marker is written when a check finishes, whether or not it
        # saved anything, so waiting for it is how the test knows the
        # answer is in rather than still on its way.
        finished = wait_for_file(downloads / "last-check")
        landed = finished and (downloads / "easylist.txt").exists()
        if screenshot:
            b.screenshot(str(screenshot))
        shows_age = b.run(
            "return !!document.getElementById('lists-age') && "
            "document.getElementById('lists-age').textContent.length > 0"
        )
        has_switch = b.run("return !!document.getElementById('conn-blocking_lists')")
    return landed, shows_age, has_switch


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    checks = {}

    if not openssl_path():
        print(
            "FAIL: openssl is needed to sign the test bundles, and it is "
            "not on PATH, nor in Git's copy, nor in the Chromium tree's"
        )
        return 1

    versions = shipped_versions()
    missing = {shipped_name(name) for name in DOWNLOADABLE} - set(versions)
    if missing:
        print(
            f"FAIL: the build's lists have no version ({', '.join(sorted(missing))} in "
            f"{drive.OUT}\\boring\\sources.json). Run get_filterlists.py and "
            "get_scamlist.py with BORING_OUT set to the build"
        )
        return 1
    # Newer than what shipped, so the steps below are about something else.
    first = max(versions.values()) + 10

    # A browser may still be letting go of its profile when the last step ends.
    with tempfile.TemporaryDirectory(
        prefix="lists-", ignore_cleanup_errors=True
    ) as work:
        work = Path(work)
        key = TestKey(work)

        # A bundle that is what it says it is.
        good = work / "good"
        good.mkdir()
        write_bundle(good, version=first, key=key)
        server, feed_url = serve(good)
        downloads = work / "downloads-good"
        profile = work / "profile-good"
        try:
            landed, shows_age, has_switch = run_check(
                feed_url, downloads, profile, key, OUT / "protection-lists.png"
            )
        finally:
            server.shutdown()

        checks["a newer list is downloaded"] = landed
        checks["the downloaded list is the one served"] = (
            landed and (downloads / "easylist.txt").read_text() == FILTERS
        )
        # The feed above offers a scamlist.txt as well. Scam blocking is
        # on, so the browser takes it like any other list.
        checks["a scam list offered by the feed is downloaded"] = (
            downloads / "scamlist.txt"
        ).exists() and (downloads / "scamlist.txt").read_text() == SCAM
        checks["a regional list in the bundle lands in the regional folder"] = (
            downloads / "regional" / "de.txt"
        ).exists() and (downloads / "regional" / "de.txt").read_text() == REGIONAL
        checks["the regional index lands beside it"] = (
            downloads / "regional" / "index.json"
        ).exists()
        checks["an Aggressive list in the bundle is downloaded"] = (
            downloads / "aggressive-ubo.txt"
        ).exists()
        checks["a resources file in the bundle is ignored"] = not (
            downloads / "resources.json"
        ).exists()
        checks["a name the browser does not take is ignored"] = not list(
            downloads.rglob("*scape*")
        )
        checks["the check is written down"] = (downloads / "last-check").exists()
        checks["the version is written down"] = (
            downloads / "last-check"
        ).exists() and f"version={first}" in (downloads / "last-check").read_text()
        checks["nothing half written is left behind"] = not list(
            downloads.glob("*.part")
        )
        checks["the page says how old the lists are"] = shows_age
        checks["the page has the updates switch"] = has_switch

        # A second bundle of the version the browser already has (ledger 79,
        # T5). The publisher counts up once a day, so two bundles of one
        # day share a number, and a correctly signed manifest of the same
        # number with other files in it must not replace what is in use.
        # The next number is taken.
        downloads = work / "downloads-good"
        replay = "! same version, other list" + NL + "||replayed.invalid^" + NL
        marker, _ = check_again(work, "same-version", downloads, key, first, replay)
        checks["a signed manifest of the same version is refused"] = (
            "outcome=stale" in marker
        )
        checks["and the list in use is unchanged"] = (
            downloads / "easylist.txt"
        ).read_text() == FILTERS
        checks["and the version on record is still the old one"] = (
            f"version={first}" in marker
        )
        newer = "! next version" + NL + "||next-version.invalid^" + NL
        marker, _ = check_again(work, "next-version", downloads, key, first + 1, newer)
        checks["a signed manifest of the next version is taken"] = (
            f"version={first + 1}" in marker and "outcome=ok" in marker
        )
        checks["and its list replaces the old one"] = (
            downloads / "easylist.txt"
        ).read_text() == newer

        checks.update(check_floor(work, key, versions))

        name = "lists that shipped are as old as the day they were made"
        checks[name], seen = check_shipped_age(work, versions)
        if not checks[name]:
            print(f"  {name}: {seen}")

        # A bundle whose hash does not match what arrived. This is the
        # one that matters: a list nobody can vouch for must not be used.
        bad = work / "bad"
        bad.mkdir()
        write_bundle(bad, version=first + 1, break_hash=True, key=key)
        server, feed_url = serve(bad)
        downloads = work / "downloads-bad"
        profile = work / "profile-bad"
        try:
            landed, _, _ = run_check(feed_url, downloads, profile, key)
        finally:
            server.shutdown()

        checks["a list that fails its hash is refused"] = not landed
        checks["a regional list that fails its hash is refused"] = not (
            downloads / "regional" / "de.txt"
        ).exists()
        checks["a refused list leaves nothing behind"] = not list(
            downloads.glob("*.part")
        )

        # A bundle nobody signed. The hashes in it are perfectly
        # correct, which is the point: hashes say the file arrived
        # whole, not who wrote it. Anyone able to replace the files on
        # the release host can write matching hashes too.
        unsigned = work / "unsigned"
        unsigned.mkdir()
        write_bundle(unsigned, version=first + 2, key=key, sign=False)
        server, feed_url = serve(unsigned)
        downloads = work / "downloads-unsigned"
        profile = work / "profile-unsigned"
        try:
            landed, _, _ = run_check(feed_url, downloads, profile, key)
        finally:
            server.shutdown()

        checks["an unsigned manifest is refused"] = not landed
        marker = downloads / "last-check"
        checks["the refused check is written down as a signature failure"] = (
            marker.exists() and "outcome=signature" in marker.read_text()
        )

        # A bundle signed by a key the browser does not trust. Same
        # shape as the real thing, wrong hands.
        wrong = work / "wrong-key"
        wrong.mkdir()
        # The key lives outside the folder being served, because the
        # folder being served is on a web server.
        other_key_dir = work / "other-key"
        other_key_dir.mkdir()
        other = TestKey(other_key_dir)
        write_bundle(wrong, version=first + 3, key=other)
        server, feed_url = serve(wrong)
        downloads = work / "downloads-wrong"
        profile = work / "profile-wrong"
        try:
            landed, _, _ = run_check(feed_url, downloads, profile, key)
        finally:
            server.shutdown()

        checks["a manifest signed by the wrong key is refused"] = not landed

    (OUT / "lists-checks.json").write_text(
        json.dumps(checks, indent=2), encoding="utf-8"
    )
    for name, passed in checks.items():
        print(f"{'PASS' if passed else 'FAIL'}: {name}")
    return int(not all(checks.values()))


if __name__ == "__main__":
    sys.exit(main())
