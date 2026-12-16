#!/usr/bin/env python3
r"""Record everywhere the browser goes when nobody asks it to go anywhere.

"Nothing phones home" is a claim, and a claim about network behaviour is
only worth what a packet log says. This runs the browser in a profile of
its own, with Chromium's own net log on, does one scenario, then reads
the log back and lists every host that was contacted and every name that
was looked up.

The raw net log stays under E:\tmp and is deleted at the end unless
--keep is given. Only the host list is written to the report, so nothing
from a page and no credential can reach the artifacts folder. The
capture mode is the default one, which already leaves out cookies,
authentication headers and response bodies.

The hosts and what each is for come from connections.json, the same list
the Protection page shows. A host outside that list fails the run.

Scenarios:
  first-run   start with a brand new profile and sit on the welcome page
  idle        start on the new tab page and wait, touching nothing
  lists       force a blocking list check. Silent while the build has no
              list publishing key, the one request we make once it does
  opt-out     list updates and AI off, then wait
  all-off     every "On its own" switch off, as the Protection page writes
              them. Must reach no host at all
  accounts    accounts kept in the browser, everything else off. No host
  pages       every page of Settings and the browser's other pages, opened one
              after the other, everything off. No host
  google      a later start with Google chosen as the search engine, everything
              off. No host: Google gets a search when one is made, and nothing
              before

A host that ends in qjz9zk is one of Google's as ungoogled-chromium spells
them. The browser refuses it itself, so nothing leaves, but a feature asked
for it: that fails the run too. With the source tree there (BORING_SRC) the
report names who asked, by Chromium's own name for that piece of traffic.

Usage:
  python net_audit.py --scenario idle --seconds 120
  python net_audit.py --all
"""

import argparse
import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

from drive import CHROME as DRIVE_CHROME
from drive import OFFSCREEN, Browser, require_headful

CHROME = Path(DRIVE_CHROME)

CONTROL_MAX_SECONDS = 20
CONTROL_POLL_INTERVAL = 0.5
PAGES_POST_NAV_SECONDS = 30
DEFAULT_JOBS = 4
_PRINT_LOCK = threading.Lock()

OUT = Path(__file__).resolve().parents[2] / "artifacts/release-readiness/network"
TMP = Path(os.environ.get("TMP", r"E:\tmp"))
# Hosts that are the machine talking to itself, not the browser talking
# to anyone. Windows looks for a proxy configuration on every network.
LOCAL_NAMES = {"wpad", "localhost", "127.0.0.1", "::1"}
# How ungoogled-chromium spells Google's hosts. The network code refuses them.
REFUSED = ".qjz9zk"
# What chromedriver turns off in every browser it starts, and a person's has on.
DRIVER_SWITCHES = [
    "disable-background-networking",
    "disable-client-side-phishing-detection",
    "disable-default-apps",
    "disable-sync",
]
# Chromium does not open its own pages from the command line, so these are
# visited through the driver.
SETTINGS_PAGES = (
    "",
    "search",
    "searchEngines",
    "protection",
    "people",
    "manageProfile",
    "importData",
    "summaries",
    "appearance",
    "fonts",
    "reading",
    "accounts",
    "autofill",
    "payments",
    "addresses",
    "passkeys",
    "privacy",
    "clearBrowserData",
    "content",
    "content/all",
    "content/notifications",
    "security",
    "cookies",
    "defaultBrowser",
    "onStartup",
    "languages",
    "downloads",
    "accessibility",
    "system",
    "reset",
    "performance",
    "help",
)
OWN_PAGES = (
    "boring-newtab",
    "boring-welcome",
    "history",
    "downloads",
    "bookmarks",
    "extensions",
    "password-manager",
    "apps",
    "flags",
    "components",
    "version",
)

# Everything the browser reaches by design, with what for, from the one
# list the Protection page also draws its rows from. Listed so the report
# names the purpose, never so they are hidden: they are still printed among
# the hosts reached. Anything not here is unexplained, and fails the run.
CONNECTIONS = json.loads(
    (
        Path(__file__).resolve().parents[1]
        / "components/boring/protection/connections.json"
    ).read_text(encoding="utf-8")
)["connections"]
KNOWN_PURPOSES = {
    host: entry["label"] + ": " + entry["why"]
    for entry in CONNECTIONS
    for host in entry["hosts"]
}


def all_off_seed():
    """The settings the Protection switches write when every connection
    is turned off, as the profile's Preferences and the machine's Local
    State. tools/smoke_connections.py checks that each switch really writes
    these values, so this scenario tests what a person who turned them all
    off gets. Switches with no file behind them (the updater lives in the
    registry, the store extension is a profile entry) have nothing to seed:
    a fresh profile has no store add-ons to check, and an unsigned build
    never looks for an update."""
    prefs, local_state = {}, {}
    for entry in CONNECTIONS:
        switch = entry["switch"]
        if switch["kind"] not in ("profile", "local_state"):
            continue
        target = prefs if switch["kind"] == "profile" else local_state
        node = target
        *path, leaf = switch["pref"].split(".")
        for part in path:
            node = node.setdefault(part, {})
        node[leaf] = switch["off"]
    return prefs, local_state


# Run on the page it is named for, so the pages after it have something to show:
# the password manager draws each saved password beside its site's picture.
SAVE_A_PASSWORD = """
return chrome.passwordsPrivate.addPassword({
  url: 'https://example.com/login', username: 'someone', password: 'a b c d 1',
  note: '', useAccountStore: false,
}).then(() => 'saved')
"""


def choose_engine(profile, name):
    """Make `name` the search engine of the profile the way a person does, in
    the address bar's menu (smoke_search_menu.py checks that menu)."""
    import smoke_search_menu as menu

    with Browser(user_data_dir=str(profile), args=[menu.TEST_SWITCH]) as b:
        if not menu.open_newtab(b):
            sys.exit("the search engine menu's test hook is not there")
        engines = menu.open_from_icon(b).get("engines", [])
        row = [e.get("name") for e in engines].index(name)
        menu.hook(b, "makeDefault", row)
        state = menu.wait_state(b, lambda s: name == default_engine(s))
        if default_engine(state) != name:
            sys.exit(f"could not make {name} the search engine")


def default_engine(state):
    engines = (state or {}).get("engines", [])
    return next((e.get("name") for e in engines if e.get("isDefault")), None)


SCENARIOS = {
    # The positive control, and it runs first for a reason. A capture
    # that silently sees nothing and a browser that sends nothing write
    # the same empty report, so every other result here is worthless
    # until this one has shown that traffic of a known shape is
    # actually observed. It is the only scenario that fails by being
    # quiet.
    "control": {
        "args": ["--no-first-run"],
        "urls": ["https://example.com/"],
        "first_run": False,
        "is_control": True,
        "expect_traffic": True,
        "expect_host": "example.com",
    },
    "first-run": {
        "args": [],
        "urls": ["chrome://boring-welcome"],
        "first_run": True,
    },
    "idle": {
        "args": ["--no-first-run"],
        "urls": ["chrome://boring-newtab"],
        "first_run": False,
    },
    "lists": {
        "args": ["--no-first-run", "--boring-check-lists-now"],
        "urls": ["chrome://boring-newtab"],
        "first_run": False,
        # The updater runs when a tab is created, and a URL on the
        # command line becomes a tab during startup, which does not
        # trigger it. Without this the scenario reported "no traffic"
        # about a code path it never reached, which is worse than not
        # testing it, because it looked like evidence. Opening the tab
        # through the driver does reach it: verified by hand, the
        # marker reads outcome=network and the feed path is in the log.
        #
        # A build that trusts no real publishing key does not look for
        # lists at all (ListUpdater::CanUpdate), so here even a forced
        # check must stay silent. Once the real key is in, put back
        # "expect_traffic": True and "expect_host": "github.com".
        "use_driver": True,
    },
    # Every "On its own" switch on the Protection page turned off. It must
    # reach no host at all, not even a name lookup.
    "all-off": {
        "args": ["--no-first-run"],
        "urls": ["chrome://boring-newtab"],
        "first_run": False,
        "seed_all_off": True,
        "must_reach_nothing": True,
    },
    "opt-out": {
        "args": [
            "--no-first-run",
            "--disable-boring-list-updates",
        ],
        "urls": ["chrome://boring-newtab"],
        "first_run": False,
    },
    # boring: cui-accounts. Accounts are shortcuts: having some, opening
    # the toolbar panel, the new tab page's chips and Settings, Accounts
    # must reach no host. Everything else that may reach out on its own is
    # off (the all-off seed), so any host here is Accounts' doing.
    "accounts": {
        "args": ["--no-first-run", "--boring-accounts-test=open"],
        "urls": ["chrome://boring-newtab", "chrome://settings/accounts"],
        "first_run": False,
        "seed_all_off": True,
        "seed_prefs": {
            "boring": {
                "accounts": {
                    "list": [
                        {"id": "audit-1", "provider": "google", "name": "Personal"},
                        {"id": "audit-2", "provider": "proton", "name": "Private mail"},
                    ]
                }
            }
        },
        "must_reach_nothing": True,
        "use_driver": True,
    },
    # boring: end cui-accounts
    # Opening one of the browser's own pages is not going anywhere. Release 3
    # asked five search companies for their pictures when Settings, Search
    # engine was opened, and every site with a saved password for its picture
    # when the password manager was. No scenario ever opened either.
    "pages": {
        "args": ["--no-first-run"],
        "urls": [f"chrome://settings/{page}" for page in SETTINGS_PAGES]
        + [f"chrome://{page}" for page in OWN_PAGES],
        "first_run": False,
        "use_driver": True,
        "page_seconds": 2,
        "post_nav_seconds": PAGES_POST_NAV_SECONDS,
        "scripts": {"chrome://password-manager": SAVE_A_PASSWORD},
        "seed_all_off": True,
        "must_reach_nothing": True,
    },
    # Chromium turns a lot on when the search engine is Google: Lens, AI Mode,
    # connecting to it before anything is searched.
    "google": {
        "args": ["--no-first-run"],
        "urls": ["chrome://boring-newtab"],
        "first_run": False,
        "engine": "Google",
        "seed_all_off": True,
        "must_reach_nothing": True,
    },
}


def _parse_netlog_events(text: str) -> list[dict] | None:
    try:
        log = json.loads(text)
    except ValueError:
        try:
            log = json.loads(text.rstrip().rstrip(",") + "]}")
        except ValueError:
            return None
    events = log.get("events")
    return events if isinstance(events, list) else None


def _extract_hosts(events: list[dict]) -> tuple[Counter, Counter]:
    requested = Counter()
    resolved = Counter()
    for event in events:
        params = event.get("params") or {}
        url = params.get("url")
        if isinstance(url, str) and "://" in url:
            scheme = urlsplit(url).scheme
            host = urlsplit(url).hostname
            # chrome:// and data: are the browser drawing its own
            # pages. They never leave the process.
            if host and scheme in ("http", "https", "ws", "wss"):
                requested[host] += 1
        name = params.get("host")
        if isinstance(name, str):
            # Usually "host:port", but the resolver logs the secure DNS
            # server's own lookup as a URL ("https://dns.quad9.net"),
            # which a plain split turned into a host called "https".
            if "://" in name:
                name = urlsplit(name).hostname or ""
            else:
                name = name.split(":")[0]
            if name:
                resolved[name] += 1
    return requested, resolved


def hosts_in(netlog_path: Path) -> tuple[Counter, Counter]:
    """Every host a request went to, and every name that was resolved.

    A net log from a browser that was killed rather than closed is cut
    off mid array, so the tail is repaired. Repair only after a real
    parse failure, though: a browser closed cleanly writes a complete
    log, and patching a closing bracket onto that turns something valid
    into "Extra data" and loses the whole run.
    """
    text = netlog_path.read_text(encoding="utf-8", errors="replace")
    events = _parse_netlog_events(text)
    if events is None:
        try:
            json.loads(text.rstrip().rstrip(",") + "]}")
        except ValueError as e:
            sys.exit(f"could not read {netlog_path}: {e}")
        events = []
    return _extract_hosts(events)


def _netlog_observes_host(netlog_path: Path, expect_host: str) -> bool:
    """True once `netlog_path` already contains both a request and a DNS lookup
    for `expect_host`. Safe to call while Chromium is still writing the log."""
    try:
        text = netlog_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    if not text or expect_host not in text:
        return False
    events = _parse_netlog_events(text)
    if not events:
        return False
    requested, resolved = _extract_hosts(events)
    return expect_host in requested and expect_host in resolved


def scenario_dwell_seconds(name: str, default_seconds: int) -> int:
    """Dwell duration for scenario `name`.

    - `control`: capped at CONTROL_MAX_SECONDS (exits even earlier via polling).
    - `pages`: capped at PAGES_POST_NAV_SECONDS (already dwells 2s/page across
      43 pages during navigation).
    - Privacy dwell scenarios (`first-run`, `idle`, `all-off`, `opt-out`,
      `google`, `lists`, `accounts`): always keep the full `default_seconds`.
    """
    spec = SCENARIOS[name]
    if spec.get("is_control"):
        return min(default_seconds, CONTROL_MAX_SECONDS)
    if "post_nav_seconds" in spec:
        return min(default_seconds, spec["post_nav_seconds"])
    return default_seconds


def _wait_for_control(
    netlog_path: Path,
    expect_host: str,
    max_seconds: int,
    poll_interval: float = CONTROL_POLL_INTERVAL,
    proc=None,
) -> float:
    """Poll until `expect_host` is observed in `netlog_path` or `max_seconds` elapses."""
    started = time.monotonic()
    deadline = started + max_seconds
    while time.monotonic() < deadline:
        if _netlog_observes_host(netlog_path, expect_host):
            time.sleep(min(0.5, max(0.0, deadline - time.monotonic())))
            break
        if proc is not None and proc.poll() is not None:
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(poll_interval, remaining))
    return time.monotonic() - started


def annotation_names() -> dict[int, str]:
    """Number in a net log -> Chromium's name for that piece of traffic, from
    the source tree and our own code. Empty without a tree."""
    xml = Path(os.environ.get("BORING_SRC", "")) / (
        "tools/traffic_annotation/summary/annotations.xml"
    )
    if not os.environ.get("BORING_SRC") or not xml.exists():
        return {}
    names = re.findall(r'id="([^"]+)"', xml.read_text(encoding="utf-8"))
    for source in (Path(__file__).resolve().parents[1] / "components").rglob("*.cc"):
        names += re.findall(
            r'DefineNetworkTrafficAnnotation\(\s*"([^"]+)"',
            source.read_text(encoding="utf-8"),
        )
    return {annotation_hash(name): name for name in names}


def annotation_hash(name: str) -> int:
    """net/traffic_annotation/network_traffic_annotation.h does the same."""
    value = 0
    for char in name:
        value = (value * 31 + ord(char)) % 138003713
    return value


def asked_by(netlog_path: Path, names: dict[int, str]) -> dict[str, list[str]]:
    """{host: who asked for it}, as far as `names` knows them."""
    found = {}
    pattern = re.compile(
        r'"traffic_annotation":(-?\d+),"url":"(?:https?|wss?)://([^/":]+)'
    )
    text = netlog_path.read_text(encoding="utf-8", errors="replace")
    for number, host in pattern.findall(text):
        found.setdefault(host, set()).add(names.get(int(number), number))
    return {host: sorted(who) for host, who in sorted(found.items())}


def run_scenario(
    name: str,
    seconds: int,
    keep: bool,
    names: dict[int, str] | None = None,
    buffered: bool = False,
) -> dict:
    require_headful()
    spec = SCENARIOS[name]
    dwell = scenario_dwell_seconds(name, seconds)
    lines: list[str] = []

    def log(*parts):
        msg = " ".join(str(p) for p in parts)
        if buffered:
            lines.append(msg)
        else:
            print(msg)

    profile = Path(tempfile.mkdtemp(prefix=f"netaudit-{name}-", dir=TMP))
    if spec.get("seed_all_off"):
        prefs, local_state = all_off_seed()
        # boring: cui-accounts. More prefs a scenario seeds, merged in.
        for key, value in spec.get("seed_prefs", {}).items():
            if isinstance(value, dict):
                prefs.setdefault(key, {}).update(value)
            else:
                prefs[key] = value
        # boring: end cui-accounts
        (profile / "Default").mkdir()
        (profile / "Default" / "Preferences").write_text(json.dumps(prefs), "utf-8")
        (profile / "Local State").write_text(json.dumps(local_state), "utf-8")
    if spec.get("engine"):
        choose_engine(profile, spec["engine"])
    netlog = profile / "net-log.json"
    args = [
        str(CHROME),
        f"--user-data-dir={profile}",
        f"--log-net-log={netlog}",
        "--net-log-capture-mode=Default",
        "--no-default-browser-check",
        "--window-size=1200,900",
        # Off every real monitor. This audit runs a browser for a
        # couple of minutes per scenario, and it is not entitled to
        # put windows on the screen of whoever is using the machine.
        # Same position and same override as drive.py, so there is one
        # answer to "where do our windows go".
        "--window-position=" + os.environ.get("BORING_WINDOW_POSITION", OFFSCREEN),
        *spec["args"],
        *spec["urls"],
    ]
    if spec.get("is_control"):
        log(f"\n=== {name}: up to {dwell}s (fast poll) ===")
    else:
        log(f"\n=== {name}: {dwell}s ===")

    if spec.get("use_driver"):
        # Everything the raw launch would have passed, minus the URL and
        # the profile, which the driver supplies itself.
        driver_args = [a for a in args[1:] if not a.startswith("--user-data-dir=")]
        driver_args = [a for a in driver_args if a not in spec["urls"]]
        log(" ", " ".join(driver_args))
        with Browser(
            user_data_dir=str(profile),
            args=driver_args,
            keep_switches=DRIVER_SWITCHES,
            headful=True,
        ) as b:
            for url in spec["urls"]:
                b.get(url)
                if url in spec.get("scripts", {}):
                    log(f"  {url}: {b.run(spec['scripts'][url])}")
                time.sleep(spec.get("page_seconds", 0))
            time.sleep(dwell)
        result = _read_result(name, spec, dwell, profile, netlog, keep, names, log)
        if buffered:
            with _PRINT_LOCK:
                print("\n".join(lines), flush=True)
        return result

    log(" ", " ".join(args[1:]))
    process = subprocess.Popen(args)
    try:
        if spec.get("is_control") and spec.get("expect_host"):
            _wait_for_control(netlog, spec["expect_host"], dwell, proc=process)
        else:
            time.sleep(dwell)
    finally:
        # Closed, not killed, so Chromium finishes writing the log.
        subprocess.run(
            ["taskkill", "/PID", str(process.pid), "/T"],
            capture_output=True,
        )
        try:
            process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            subprocess.run(
                ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                capture_output=True,
            )
            process.wait(timeout=30)

    result = _read_result(name, spec, dwell, profile, netlog, keep, names, log)
    if buffered:
        with _PRINT_LOCK:
            print("\n".join(lines), flush=True)
    return result


def _read_result(
    name, spec, seconds, profile, netlog, keep, names=None, log=print
) -> dict:
    """Read the net log back and summarise it. Shared by both launchers."""
    if not netlog.exists():
        sys.exit(f"{name}: the browser wrote no net log")
    requested, resolved = hosts_in(netlog)
    expect_traffic = bool(spec.get("expect_traffic"))
    expect_host = spec.get("expect_host")
    ann_names = annotation_names() if names is None else names
    result = {
        "scenario": name,
        "seconds": seconds,
        "is_control": bool(spec.get("is_control")),
        "must_reach_nothing": bool(spec.get("must_reach_nothing")),
        "expect_traffic": expect_traffic,
        "requests_by_host": dict(requested.most_common()),
        "names_looked_up": dict(resolved.most_common()),
        "offmachine_hosts": sorted(
            host
            for host in set(requested) | set(resolved)
            if host not in LOCAL_NAMES and not host.endswith(".local")
        ),
        "asked_by": asked_by(netlog, ann_names),
    }
    if keep:
        kept = TMP / f"net-log-{name}.json"
        shutil.copy2(netlog, kept)
        result["netlog"] = str(kept)
        log("  kept the raw log at", kept)
    shutil.rmtree(profile, ignore_errors=True)

    if expect_traffic:
        # Two separate things have to be seen: a request, and a name
        # resolved. They come from different parts of the log, so one
        # working does not vouch for the other.
        saw_request = expect_host in requested
        saw_lookup = expect_host in resolved
        result["capture_proven"] = bool(saw_request and saw_lookup)
        result["capture_detail"] = (
            f"{expect_host}: {requested.get(expect_host, 0)} request(s), "
            f"{resolved.get(expect_host, 0)} lookup(s)"
        )
        log("  capture check:", result["capture_detail"])

    log("  hosts contacted:", result["offmachine_hosts"] or "none")
    for host in result["offmachine_hosts"]:
        if host in result["asked_by"]:
            log(f"    {host}: asked by {', '.join(result['asked_by'][host])}")
    return result


def parse_args(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", choices=sorted(SCENARIOS))
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--seconds", type=int, default=90)
    ap.add_argument(
        "--jobs",
        type=int,
        default=DEFAULT_JOBS,
        help=f"parallel workers for non-control scenarios (default: {DEFAULT_JOBS})",
    )
    ap.add_argument(
        "--serial",
        action="store_true",
        help="run all scenarios sequentially (equivalent to --jobs 1)",
    )
    ap.add_argument(
        "--out",
        default=None,
        help="folder for net-audit.json (default: artifacts/release-readiness/network)",
    )
    ap.add_argument(
        "--keep",
        action="store_true",
        help="keep the raw net log under E:\\tmp for a closer look",
    )
    args = ap.parse_args(argv)
    if not args.all and not args.scenario:
        ap.error("give --scenario NAME or --all")
    return args


def run_all_scenarios(
    names: list[str], seconds: int, keep: bool, jobs: int
) -> list[dict]:
    """Run control first; if capture is proven, run the remaining scenarios
    in parallel up to `jobs` workers while preserving `names` ordering."""
    ann_names = annotation_names()
    results_by_name: dict[str, dict] = {}
    rest = list(names)

    if "control" in rest:
        rest.remove("control")
        ctrl = run_scenario("control", seconds, keep, names=ann_names, buffered=False)
        results_by_name["control"] = ctrl
        if not ctrl.get("capture_proven"):
            return [ctrl]

    workers = max(1, jobs)
    if workers == 1 or len(rest) <= 1:
        for name in rest:
            results_by_name[name] = run_scenario(
                name, seconds, keep, names=ann_names, buffered=False
            )
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            future_map = {
                pool.submit(
                    run_scenario, name, seconds, keep, ann_names, True
                ): name
                for name in rest
            }
            for fut in concurrent.futures.as_completed(future_map):
                name = future_map[fut]
                results_by_name[name] = fut.result()

    return [results_by_name[n] for n in names if n in results_by_name]


def main(argv=None) -> int:
    args = parse_args(argv)
    if not CHROME.exists():
        sys.exit(f"no browser at {CHROME}")

    out_dir = Path(args.out) if args.out else OUT
    out_dir.mkdir(parents=True, exist_ok=True)
    if args.all:
        # Control first, so a broken capture is known before minutes are
        # spent collecting evidence that would not mean anything.
        names = ["control"] + [n for n in sorted(SCENARIOS) if n != "control"]
    elif args.scenario == "control":
        names = ["control"]
    else:
        # A single scenario still gets the control first: silence only
        # means something once the capture has been seen to work.
        names = ["control", args.scenario]
    jobs = 1 if args.serial else max(1, args.jobs)
    results = run_all_scenarios(names, args.seconds, args.keep, jobs)

    controls = [r for r in results if r.get("is_control")]
    # Every scenario that must produce traffic, not just the control.
    unproven = [
        r for r in results if r.get("expect_traffic") and not r.get("capture_proven")
    ]

    report = out_dir / "net-audit.json"
    report.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print("\nwrote", report)

    # The control is not one result among several. It decides whether
    # the rest of them are evidence at all.
    if controls:
        if unproven:
            print("\nCAPTURE NOT PROVEN")
            for r in unproven:
                print(
                    "  "
                    + r["scenario"]
                    + ": "
                    + r.get("capture_detail", "no traffic seen")
                )
            print(
                "\nA scenario that must produce traffic produced none. For "
                "the control that means the capture cannot observe traffic, so "
                "no other result here is evidence of anything. For any other "
                "scenario it means the code path it exists to exercise was "
                "never reached, so its silence says nothing. Either way, fix "
                "it before reading the rest."
            )
            return 1
        print("\ncapture proven: expected traffic was observed")

    audited = [r for r in results if not r.get("is_control")]
    everywhere = sorted({h for r in audited for h in r["offmachine_hosts"]})
    names_run = ", ".join(r["scenario"] for r in audited)
    print("\nHosts reached in the audited scenarios (" + names_run + "):")
    for host in everywhere or ["none"]:
        purpose = KNOWN_PURPOSES.get(host, "UNEXPLAINED" if everywhere else "")
        if host.endswith(REFUSED):
            purpose = "refused by the browser itself, but something asked for it"
        print("  " + host + ("  -- " + purpose if purpose else ""))
    unexplained = [h for h in everywhere if h not in KNOWN_PURPOSES]
    leaked = [r for r in audited if r["must_reach_nothing"] and r["offmachine_hosts"]]
    print(
        "\nThis reads as: in these scenarios, over "
        + str(args.seconds)
        + "s each, the browser reached "
        + ("only the hosts above" if everywhere else "no host at all")
        + ". It is not a guarantee about every code path, every setting, "
        "or a longer run."
    )
    failed = False
    if unexplained:
        print("\nFAIL: hosts that are not in connections.json:", ", ".join(unexplained))
        failed = True
    for r in leaked:
        print(
            "\nFAIL: "
            + r["scenario"]
            + " asked for "
            + ", ".join(r["offmachine_hosts"])
            + " with every switch off"
        )
        failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
