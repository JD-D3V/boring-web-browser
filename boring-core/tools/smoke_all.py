#!/usr/bin/env python3
"""Run checks against the built browser and print a summary.

Defaults to headless-only mode (8 parallel workers) and strips
BORING_ALLOW_HEADFUL from child environments so hybrid checks never open
real windows unless --include-headful or --native-only is passed.

Usage:
  python smoke_all.py
  python smoke_all.py --jobs 8 --changed HEAD~1
  python smoke_all.py --failed-only
  python smoke_all.py --only scam,adblock --force
  python smoke_all.py --include-headful          # requires BORING_ALLOW_HEADFUL=1
  python smoke_all.py --native-only              # requires BORING_ALLOW_HEADFUL=1
"""

import argparse
import concurrent.futures
import datetime
import fnmatch
import hashlib
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

from drive import OUT as DRIVE_OUT
from drive import headful_allowed

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = Path(HERE).resolve().parents[1]
IMPACT_MAP_PATH = Path(HERE) / "impact_map.json"

# A check that does not apply to this build. See smoke_widevine.py.
NOT_APPLICABLE = 3
DEFAULT_HEADLESS_JOBS = 8
FAILURES_FILE = ".smoke-failures.json"
PROOF_FILE = "proof-state.json"
STAMP_BINARIES = ("chrome.exe", "chrome.dll", "boring_adblock.dll")
SHARED_HARNESS_FILES = ("drive.py", "safe_ports.py", "smoke_local.py")

# Default cold-run duration hints (seconds) for LPT parallel scheduling so the
# slowest headless smokes start first instead of creating a long tail.
DEFAULT_SLOW_HINTS = {
    "smoke_phone_banner.py": 115.0,
    "smoke_colours.py": 95.0,
    "smoke_settings_layout.py": 90.0,
    "smoke_lists.py": 75.0,
    "smoke_folder_copy.py": 69.0,
    "smoke_cookies.py": 57.0,
    "smoke_debounce.py": 54.0,
    "smoke_scam_guards.py": 46.0,
    "smoke_session_copies.py": 35.0,
    "smoke_own_lists.py": 32.0,
    "smoke_takeover.py": 25.0,
    "smoke_apps_rows.py": 16.0,
    "smoke_adblock.py": 3.0,
}

CHECKS = [
    # First, because everything else is only worth checking in a
    # browser whose sandbox is still on.
    ("sandbox and site isolation", "smoke_sandbox.py"),
    ("ad and tracker blocking", "smoke_adblock.py"),
    ("element hiding", "smoke_cosmetic.py"),
    ("scriptlets", "smoke_scriptlet.py"),
    ("redirect stubs", "smoke_redirect.py"),
    ("cookie notices", "smoke_cookies.py"),
    ("aggressive blocking level", "smoke_aggressive.py"),
    ("my filters (custom rules)", "smoke_custom_rules.py"),
    ("block this element", "smoke_picker.py"),
    ("blocking engine cache", "smoke_engine_cache.py"),
    ("scam warning and its switch", "smoke_scam.py"),
    ("protection switches and migration", "smoke_switches.py"),
    ("Protection page", "smoke_protection.py"),
    ("blocking list updates", "smoke_lists.py"),
    ("new tab page", "smoke_newtab.py"),
    ("search engine menu", "smoke_search_menu.py"),
    ("tab freezing and sleeping", "smoke_memory.py"),
    ("welcome page and settings links", "smoke_welcome.py"),
    ("About page credits upstream", "smoke_about.py"),
    ("sponsored search results", "smoke_serp.py"),
    ("pop-up blocking", "smoke_popups.py"),
    ("per site blocking off", "smoke_siteoff.py"),
    ("shield panel and site settings page", "smoke_site_panel.py"),
    ("stop screen takeovers", "smoke_takeover.py"),
    ("import from Chrome and Edge", "smoke_import.py"),
    ("Web Store installs and bundled Chromium Web Store", "smoke_webstore.py"),
    ("spellcheck with the bundled dictionary", "smoke_spellcheck.py"),
    ("privacy defaults and search choice", "smoke_privacy.py"),
    ("reader view", "smoke_reader.py"),
    ("AI settings page", "smoke_ai.py"),
    ("AI consent and result UI", "smoke_ai_ui.py"),
    ("Widevine streaming", "smoke_widevine.py"),
    ("password manager", "smoke_passwords.py"),
    ("Protection page connections", "smoke_connections.py"),
    ("Protection page apps you added", "smoke_apps_rows.py"),
    ("look-alike address warning", "smoke_lookalike.py"),
    ("warning for sites Quad9 blocks", "smoke_dns_warning.py"),
    ("small fixes (settings links, continue anyway)", "smoke_small_batch.py"),
    ("scam tricks guards", "smoke_scam_guards.py"),
    ("phone number banner", "smoke_phone_banner.py"),
    ("redirect and AMP skipping", "smoke_debounce.py"),
    ("forget this site", "smoke_forget.py"),
    ("main menu entries and layout", "smoke_app_menu.py"),
    ("tabs survive restart", "smoke_tabs.py"),
    ("side tabs", "smoke_vtabs.py"),
    ("toolbar quick buttons", "smoke_quick_buttons.py"),
    # boring: cui-toolbar
    ("toolbar and bookmarks bar as drawn", "smoke_toolbar.py"),
    ("colour scheme and layout fixes", "smoke_ui_polish.py"),
    ("assistance scripts", "smoke_assistance.py"),
    ("assistance gemini adapter", "smoke_assistance_gemini.py"),
    ("fingerprint protection", "smoke_fingerprint.py"),
    ("your own blocking lists", "smoke_own_lists.py"),
    ("apps on this computer (native hosts)", "smoke_native_hosts.py"),
    ("keep a copy in a folder", "smoke_folder_copy.py"),
    (
        "last batch (guest links, shared switches, new tab numbers)",
        "smoke_final_batch.py",
    ),
    ("157 fixes (Protection switches, features kept off)", "smoke_r3_fixes.py"),
    ("deleted sessions gone from the encrypted copies", "smoke_session_copies.py"),
    # boring: cui-colours
    ("Look and accent colours", "smoke_colours.py"),
    # boring: end cui-colours
    # Compiled UI: icons (ledger 3).
    ("compiled UI icons and the Incognito ghost", "smoke_icons.py"),
    # boring: cui-tabgroups
    ("tab groups: label, wash and line, top and side", "smoke_tabgroups.py"),
    # boring: cui-menu
    ("customize toolbar panel finish", "smoke_customize_toolbar.py"),
    # Compiled UI pages (ledger items 8 and 10).
    ("scam warning page as drawn", "smoke_warning_page.py"),
    # boring: cui-settings
    ("Settings, Appearance as drawn", "smoke_settings_appearance.py"),
    ("Settings: the column, lines, titles and arrows", "smoke_settings_layout.py"),
    # boring: cui-bar
    ("the Bar: grouped results, Ctrl+K, Do rows", "smoke_bar.py"),
    # boring: end cui-bar
    # boring: cui-accounts
    ("accounts: toolbar panel, new tab chips, Settings", "smoke_accounts.py"),
    # boring: end cui-accounts
    # boring: cui-passport
    ("the Passport: chip, Site passport pop-up, its buttons", "smoke_passport.py"),
    # boring: end cui-passport
    # boring: cui-shelf
    ("the Shelf: toggle, pinned sites, saved and downloaded", "smoke_shelf.py"),
    # boring: end cui-shelf
    # boring: cui-sidetabs
    ("side tabs in the Shelf: list, headings, New tab, toggle", "smoke_sidetabs.py"),
    # boring: end cui-sidetabs
    # boring: cui-earlier
    ("Earlier tabs: moves, never-move rules, pop-up, Clear, expiry", "smoke_earlier.py"),
    # boring: end cui-earlier
]

# Every smoke_*.py that is not a check, with the reason. A new file must
# be in CHECKS or here (tests/test_smoke_all.py fails otherwise).
LEFT_OUT = {
    "smoke_all.py": "this runner",
    "smoke_local.py": "helpers shared by other checks, no test of its own",
}


NATIVE_CHECKS = {
    "smoke_memory.py",
    "smoke_siteoff.py",
    "smoke_site_panel.py",
    "smoke_webstore.py",
    "smoke_forget.py",
    "smoke_app_menu.py",
    "smoke_tabs.py",
    "smoke_vtabs.py",
    "smoke_quick_buttons.py",
    # Compiled UI: icons (ledger 3).
    "smoke_icons.py",
    "smoke_tabgroups.py",  # boring: cui-tabgroups
    # boring: cui-toolbar
    "smoke_toolbar.py",
    # boring: cui-menu
    "smoke_customize_toolbar.py",
    "smoke_bar.py",  # boring: cui-bar
    # boring: cui-accounts
    "smoke_accounts.py",
    # boring: end cui-accounts
    # boring: cui-passport
    "smoke_passport.py",
    # boring: end cui-passport
    # boring: cui-shelf
    "smoke_shelf.py",
    # boring: end cui-shelf
    # boring: cui-sidetabs
    "smoke_sidetabs.py",
    # boring: end cui-sidetabs
    # boring: cui-earlier
    "smoke_earlier.py",
    # boring: end cui-earlier
}

# Hybrid checks that run headless when BORING_ALLOW_HEADFUL is unset, and
# launch real windows/captures when BORING_ALLOW_HEADFUL=1 is set.
HYBRID_CHECKS = {
    "smoke_apps_rows.py",
    "smoke_takeover.py",
    "smoke_colours.py",
    "smoke_newtab.py",
    "smoke_warning_page.py",
}


def parse_args(argv=None):
    ap = argparse.ArgumentParser(
        description="Run Boring Browser smoke checks (headless-only and parallel by default)."
    )
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument(
        "--include-headful",
        action="store_true",
        help="include native/headful checks (forces --jobs 1; requires BORING_ALLOW_HEADFUL=1)",
    )
    mode.add_argument(
        "--native-only",
        action="store_true",
        help="run only native/headful checks (forces --jobs 1; requires BORING_ALLOW_HEADFUL=1)",
    )
    ap.add_argument(
        "--jobs",
        type=int,
        default=None,
        help=f"parallel worker count for headless checks (default: {DEFAULT_HEADLESS_JOBS}; "
        "forced to 1 for --include-headful, --native-only, or --serial)",
    )
    ap.add_argument(
        "--serial",
        action="store_true",
        help="run checks one at a time (equivalent to --jobs 1)",
    )
    ap.add_argument(
        "--only",
        nargs="+",
        metavar="NAME",
        help="run only matching checks (comma-separated or space-separated names/stems)",
    )
    ap.add_argument(
        "--failed-only",
        action="store_true",
        help=f"run only checks recorded as failed in {FAILURES_FILE} in the out dir",
    )
    ap.add_argument(
        "--changed",
        nargs="?",
        const="HEAD",
        default=None,
        metavar="BASE_REF",
        help="run only checks affected by git diff against BASE_REF (default: HEAD), "
        "using impact_map.json; always keeps smoke_sandbox.py",
    )
    ap.add_argument(
        "--force",
        action="store_true",
        help=f"ignore cached pass stamps in {PROOF_FILE} and re-run all selected checks",
    )
    ap.add_argument(
        "--out-dir",
        default=None,
        help="build output directory holding chrome.exe (default: BORING_OUT or drive.OUT)",
    )
    ap.add_argument(
        "--binary",
        default=None,
        help="explicit path to chrome.exe (also sets out-dir if --out-dir is omitted)",
    )
    return ap.parse_args(argv)


def effective_jobs(args) -> int:
    if args.include_headful or args.native_only or args.serial:
        return 1
    if args.jobs is None:
        return DEFAULT_HEADLESS_JOBS
    return max(1, int(args.jobs))


def resolve_out_dir(out_dir_arg, binary_arg) -> Path:
    if out_dir_arg:
        return Path(out_dir_arg)
    if binary_arg:
        return Path(binary_arg).resolve().parent
    return Path(os.environ.get("BORING_OUT", DRIVE_OUT))


def build_child_env(
    out_dir: Path,
    binary_arg,
    *,
    include_headful: bool,
    native_only: bool,
    out_dir_explicit: bool = False,
    base_env=None,
) -> dict:
    env = dict(os.environ if base_env is None else base_env)
    if out_dir_explicit or binary_arg:
        env["BORING_OUT"] = str(out_dir)
    if binary_arg:
        env["BORING_CHROME"] = str(Path(binary_arg))
    elif out_dir_explicit:
        env["BORING_CHROME"] = str(out_dir / "chrome.exe")

    # Headless-only is the default: strip BORING_ALLOW_HEADFUL even if the
    # parent shell set it so hybrid checks never open real windows.
    if not (include_headful or native_only):
        env.pop("BORING_ALLOW_HEADFUL", None)
    return env


def sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _git_stdout(args: list[str], cwd: Path, timeout: int = 30) -> tuple[int, str, str]:
    proc = subprocess.Popen(
        ["git", *args],
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    out, err = proc.communicate(timeout=timeout)
    return proc.returncode, out, err


def git_tools_tree_hash(repo_root: Path = REPO_ROOT) -> str:
    try:
        rc, out, _ = _git_stdout(["rev-parse", "HEAD:boring-core/tools"], repo_root, timeout=10)
        tree_hash = out.strip() if rc == 0 else ""
    except (OSError, subprocess.SubprocessError):
        tree_hash = ""
    # Fold in shared harness file hashes so local uncommitted edits to
    # drive.py / safe_ports.py / smoke_local.py invalidate cached passes.
    h = hashlib.sha256()
    h.update(tree_hash.encode())
    tools_dir = Path(HERE)
    for name in SHARED_HARNESS_FILES:
        digest = sha256_file(tools_dir / name) or ""
        h.update(f"\n{name}:{digest}".encode())
    return h.hexdigest()


def collect_data_file_hashes(out_dir: Path, repo_root: Path = REPO_ROOT) -> dict[str, str]:
    hashes: dict[str, str] = {}
    out_boring = out_dir / "boring"
    if out_boring.is_dir():
        for path in sorted(out_boring.rglob("*")):
            if path.is_file() and path.suffix.lower() in (".txt", ".dat", ".json", ".list"):
                digest = sha256_file(path)
                if digest:
                    rel = "out/" + path.relative_to(out_dir).as_posix()
                    hashes[rel] = digest
    candidates = [
        repo_root / "boring-core/components/boring/scam/scamlist.txt",
        repo_root / "boring-core/components/boring/adblock/lists",
    ]
    for candidate in candidates:
        if candidate.is_file():
            digest = sha256_file(candidate)
            if digest:
                hashes[candidate.relative_to(repo_root).as_posix()] = digest
        elif candidate.is_dir():
            for path in sorted(candidate.rglob("*")):
                if path.is_file():
                    digest = sha256_file(path)
                    if digest:
                        hashes[path.relative_to(repo_root).as_posix()] = digest
    return hashes


def compute_proof_stamp(out_dir: Path, repo_root: Path = REPO_ROOT) -> dict:
    binaries: dict[str, str] = {}
    for name in STAMP_BINARIES:
        digest = sha256_file(out_dir / name)
        if digest:
            binaries[name] = digest
    if not binaries:
        return {"binaries": {}, "tools_tree": "", "data_files": {}}
    return {
        "binaries": binaries,
        "tools_tree": git_tools_tree_hash(repo_root),
        "data_files": collect_data_file_hashes(out_dir, repo_root),
    }


def load_proof_state(out_dir: Path) -> dict:
    path = out_dir / PROOF_FILE
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_proof_state(out_dir: Path, state: dict) -> None:
    if not out_dir.is_dir():
        return
    path = out_dir / PROOF_FILE
    tmp = out_dir / (PROOF_FILE + ".tmp")
    tmp.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def is_cached_pass(
    proof_state: dict, stamp: dict, mode: str, script: str, script_path: Path
) -> bool:
    # Require a real chrome.exe hash before trusting cache hits.
    if not stamp.get("binaries", {}).get("chrome.exe"):
        return False
    if proof_state.get("stamp") != stamp:
        return False
    entry = proof_state.get("checks", {}).get(mode, {}).get(script)
    if not isinstance(entry, dict) or entry.get("outcome") != "pass":
        return False
    script_hash = sha256_file(script_path)
    return bool(script_hash) and entry.get("script_sha256") == script_hash


def load_failures(out_dir: Path) -> list[str]:
    path = out_dir / FAILURES_FILE
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if isinstance(data, dict) and isinstance(data.get("failed"), list):
        return [s for s in data["failed"] if isinstance(s, str)]
    if isinstance(data, list):
        return [s for s in data if isinstance(s, str)]
    return []


def save_failures(out_dir: Path, failed_scripts: set[str]) -> None:
    if not out_dir.is_dir():
        return
    path = out_dir / FAILURES_FILE
    payload = {
        "failed": sorted(failed_scripts),
        "updated_at": datetime.datetime.now(datetime.UTC).isoformat(),
    }
    tmp = out_dir / (FAILURES_FILE + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def load_impact_map(path: Path = IMPACT_MAP_PATH) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _norm_rel(path: str) -> str:
    p = path.replace("\\", "/").strip()
    while p.startswith("./"):
        p = p[2:]
    return p


def _rule_matches(rel: str, rule: dict) -> bool:
    prefix = rule.get("prefix")
    if prefix and rel.startswith(prefix):
        return True
    pattern = rule.get("glob")
    return bool(pattern and fnmatch.fnmatch(rel, pattern))


def _matches_any_pattern(rel: str, patterns: list[str]) -> bool:
    for pat in patterns:
        if any(ch in pat for ch in "*?["):
            if fnmatch.fnmatch(rel, pat):
                return True
        elif pat.endswith("/"):
            if rel.startswith(pat):
                return True
        elif rel == pat:
            return True
    return False


BROWSER_CODE_PREFIXES = (
    "boring-core/components/",
    "boring-core/patches/",
    "boring-core/rust/",
    "boring-core/chromium_src/",
)


def select_changed_smokes(
    changed_files: list[str], impact_map: dict, checks=CHECKS
) -> list[str]:
    known = [script for _, script in checks]
    known_set = set(known)
    selected: set[str] = set()
    for s in impact_map.get("always_run", ["smoke_sandbox.py"]):
        if s in known_set:
            selected.add(s)

    fallback_patterns = impact_map.get("fallback_all", [])
    mappings = impact_map.get("mappings", [])

    for raw in changed_files:
        rel = _norm_rel(raw)
        if not rel:
            continue
        if _matches_any_pattern(rel, fallback_patterns):
            return list(known)
        if rel.startswith("boring-core/tools/"):
            name = rel.rsplit("/", 1)[-1]
            if name in known_set:
                selected.add(name)
                continue
        matched = False
        for rule in mappings:
            if _rule_matches(rel, rule):
                matched = True
                for s in rule.get("smokes", []):
                    if s in known_set:
                        selected.add(s)
        if not matched and rel.startswith(BROWSER_CODE_PREFIXES):
            # Conservative safety net: unmapped browser source/patch change runs all.
            return list(known)

    return [script for script in known if script in selected]


def changed_files_from_git(base_ref: str, repo_root: Path = REPO_ROOT) -> list[str]:
    files: list[str] = []
    rc, out, err = _git_stdout(["diff", "--name-only", base_ref], repo_root, timeout=30)
    if rc != 0:
        raise RuntimeError(f"git diff --name-only {base_ref} failed: {err.strip()}")
    files.extend(ln.strip() for ln in out.splitlines() if ln.strip())
    try:
        urc, untracked, _ = _git_stdout(
            ["ls-files", "--others", "--exclude-standard"], repo_root, timeout=30
        )
        if urc == 0:
            files.extend(ln.strip() for ln in untracked.splitlines() if ln.strip())
    except (OSError, subprocess.SubprocessError):
        pass
    return sorted(set(files))


def select_only_smokes(tokens: list[str], checks=CHECKS) -> list[str]:
    parts = [p.strip() for tok in tokens for p in tok.split(",") if p.strip()]
    selected: list[str] = []
    seen: set[str] = set()
    for part in parts:
        lower = part.lower()
        candidates = []
        for _label, script in checks:
            stem = script.removesuffix(".py")
            short = stem.removeprefix("smoke_")
            if lower in (script.lower(), stem.lower(), short.lower()):
                candidates.append(script)
        if not candidates:
            for label, script in checks:
                if lower in script.lower() or lower in label.lower():
                    candidates.append(script)
        if not candidates:
            raise ValueError(f"--only selector {part!r} matched no check")
        for script in candidates:
            if script not in seen:
                seen.add(script)
                selected.append(script)
    return [script for _, script in checks if script in seen]


def run_one(label: str, script: str, env: dict, capture: bool) -> dict:
    path = os.path.join(HERE, script)
    started = time.monotonic()
    kwargs = {"cwd": HERE, "env": env}
    if capture:
        kwargs.update(
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    result = subprocess.run([sys.executable, path], **kwargs)
    elapsed = time.monotonic() - started
    # 3 means a check that does not apply to this build, and it is
    # not a pass: a capability we deliberately left out should read
    # as absent in the summary, not as working.
    if result.returncode == 0:
        outcome = "pass"
    elif result.returncode == NOT_APPLICABLE:
        outcome = "n/a"
    else:
        outcome = "FAIL"
    output = ""
    if capture:
        out_s = getattr(result, "stdout", "") or ""
        err_s = getattr(result, "stderr", "") or ""
        output = out_s + (("\n" + err_s) if err_s else "")
    return {
        "label": label,
        "script": script,
        "outcome": outcome,
        "seconds": elapsed,
        "output": output,
        "returncode": result.returncode,
    }


def extract_prior_durations(proof_state: dict, mode: str) -> dict[str, float]:
    """Read previously recorded per-script seconds from proof-state.json so LPT
    scheduling stays accurate even across binary rebuilds."""
    durations: dict[str, float] = {}
    checks = proof_state.get("checks")
    if not isinstance(checks, dict):
        return durations
    mode_map = checks.get(mode)
    if not isinstance(mode_map, dict):
        return durations
    for script, entry in mode_map.items():
        if isinstance(entry, dict) and isinstance(entry.get("seconds"), (int, float)):
            durations[script] = float(entry["seconds"])
    return durations


def schedule_lpt(
    items: list[tuple[str, str]], prior_durations: dict[str, float] | None = None
) -> list[tuple[str, str]]:
    """Order checks longest-processing-time-first for parallel execution.

    Uses prior recorded durations from proof-state.json when available, falling
    back to DEFAULT_SLOW_HINTS on cold runs, and preserving original CHECKS
    order on ties.
    """
    durations = prior_durations or {}
    return [
        item
        for _, item in sorted(
            enumerate(items),
            key=lambda pair: (
                -(durations.get(pair[1][1], DEFAULT_SLOW_HINTS.get(pair[1][1], 0.0))),
                pair[0],
            ),
        )
    ]


def _format_status_line(script: str, outcome: str, seconds: float | None = None) -> str:
    tag_map = {
        "pass": "PASS",
        "cached": "CACHED",
        "n/a": "N/A",
        "FAIL": "FAIL",
        "no test yet": "MISSING",
    }
    if outcome.startswith("blocked"):
        return f"[BLOCKED   ] {script} ({outcome})"
    tag = tag_map.get(outcome, outcome.upper())
    if seconds is None:
        return f"[{tag:<10}] {script}"
    return f"[{tag} {seconds:4.1f}s] {script}"


def main(argv=None):
    args = parse_args([] if argv is None else argv)
    out_dir = resolve_out_dir(args.out_dir, args.binary)
    jobs = effective_jobs(args)
    include_headful = args.include_headful
    native_only = args.native_only
    allow_headful = headful_allowed() if (include_headful or native_only) else False
    mode_key = "headful" if (include_headful or native_only) else "headless"

    child_env = build_child_env(
        out_dir,
        args.binary,
        include_headful=include_headful,
        native_only=native_only,
        out_dir_explicit=bool(args.out_dir),
    )

    selected_checks = list(CHECKS)
    if native_only:
        selected_checks = [
            (label, script)
            for label, script in selected_checks
            if script in NATIVE_CHECKS
        ]
    elif not include_headful:
        selected_checks = [
            (label, script)
            for label, script in selected_checks
            if script not in NATIVE_CHECKS
        ]

    if args.only:
        try:
            wanted_only = set(select_only_smokes(args.only, CHECKS))
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        if not (include_headful or native_only):
            # If user explicitly asked for a native check via --only without
            # --include-headful/--native-only, keep it in the list so we report
            # it clearly as blocked rather than silently dropping it.
            selected_checks = [
                (label, script) for label, script in CHECKS if script in wanted_only
            ]
        else:
            selected_checks = [
                (label, script)
                for label, script in selected_checks
                if script in wanted_only
            ]

    if args.changed is not None:
        try:
            changed = changed_files_from_git(args.changed, REPO_ROOT)
            impact = load_impact_map(IMPACT_MAP_PATH)
            wanted_changed = set(select_changed_smokes(changed, impact, CHECKS))
        except (OSError, RuntimeError, ValueError) as e:
            print(f"error: --changed failed: {e}", file=sys.stderr)
            return 2
        selected_checks = [
            (label, script)
            for label, script in selected_checks
            if script in wanted_changed
        ]

    if args.failed_only:
        prev_failed = set(load_failures(out_dir))
        if not prev_failed:
            print(f"No prior failures recorded in {out_dir / FAILURES_FILE}.")
            return 0
        selected_checks = [
            (label, script)
            for label, script in selected_checks
            if script in prev_failed
        ]

    stamp = compute_proof_stamp(out_dir, REPO_ROOT)
    raw_proof_state = load_proof_state(out_dir)
    prior_durations = extract_prior_durations(raw_proof_state, mode_key)
    proof_state = raw_proof_state
    if proof_state.get("stamp") != stamp:
        proof_state = {"version": 1, "stamp": stamp, "checks": {}}
    proof_state.setdefault("checks", {}).setdefault(mode_key, {})

    print_lock = threading.Lock()
    results_by_script: dict[str, dict] = {}
    to_run: list[tuple[str, str]] = []
    suite_started = time.monotonic()

    for label, script in selected_checks:
        path = Path(HERE) / script
        if not path.exists():
            results_by_script[script] = {
                "label": label,
                "script": script,
                "outcome": "no test yet",
                "seconds": None,
                "output": "",
            }
            print(_format_status_line(script, "no test yet"))
            continue
        if script in NATIVE_CHECKS and not allow_headful:
            outcome = "blocked (needs BORING_ALLOW_HEADFUL=1)"
            results_by_script[script] = {
                "label": label,
                "script": script,
                "outcome": outcome,
                "seconds": None,
                "output": "",
            }
            print(_format_status_line(script, outcome))
            continue
        if not args.force and is_cached_pass(proof_state, stamp, mode_key, script, path):
            results_by_script[script] = {
                "label": label,
                "script": script,
                "outcome": "cached",
                "seconds": None,
                "output": "",
            }
            print(_format_status_line(script, "cached"))
            continue
        to_run.append((label, script))

    def _record_and_print(entry: dict) -> None:
        script = entry["script"]
        results_by_script[script] = entry
        if entry["outcome"] == "pass" and stamp.get("binaries", {}).get("chrome.exe"):
            proof_state["checks"][mode_key][script] = {
                "script_sha256": sha256_file(Path(HERE) / script),
                "outcome": "pass",
                "seconds": round(entry["seconds"], 2),
                "timestamp": datetime.datetime.now(datetime.UTC).isoformat(),
            }
        with print_lock:
            print(_format_status_line(script, entry["outcome"], entry["seconds"]), flush=True)
            if entry["outcome"] == "FAIL" and entry["output"].strip():
                print(f"--- output of {script} ---", flush=True)
                print(entry["output"].rstrip(), flush=True)
                print(f"--- end {script} ---", flush=True)

    capture = jobs > 1
    if jobs == 1:
        for label, script in to_run:
            _record_and_print(run_one(label, script, child_env, capture=False))
    elif to_run:
        # Run smoke_sandbox.py first as a quick sandbox gate before fanning out
        # the remaining checks longest-processing-time-first (LPT).
        first_batch = [item for item in to_run if item[1] == "smoke_sandbox.py"]
        rest_batch = schedule_lpt(
            [item for item in to_run if item[1] != "smoke_sandbox.py"],
            prior_durations,
        )
        for label, script in first_batch:
            _record_and_print(run_one(label, script, child_env, capture=True))
        if rest_batch:
            with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
                futures = [
                    pool.submit(run_one, label, script, child_env, capture)
                    for label, script in rest_batch
                ]
                for fut in concurrent.futures.as_completed(futures):
                    _record_and_print(fut.result())

    ordered_results = [
        results_by_script[script]
        for _, script in selected_checks
        if script in results_by_script
    ]

    # Persist proof manifest and failure state when out_dir exists on disk.
    if stamp.get("binaries", {}).get("chrome.exe"):
        save_proof_state(out_dir, proof_state)
    prior_failures = set(load_failures(out_dir))
    for entry in ordered_results:
        if entry["outcome"] == "FAIL":
            prior_failures.add(entry["script"])
        elif entry["outcome"] in ("pass", "cached", "n/a"):
            prior_failures.discard(entry["script"])
    if out_dir.is_dir():
        save_failures(out_dir, prior_failures)

    total_elapsed = time.monotonic() - suite_started
    print("\nSummary")
    print("-------")
    failed = 0
    for entry in ordered_results:
        label = entry["label"]
        outcome = entry["outcome"]
        secs = f" ({entry['seconds']:.1f}s)" if entry["seconds"] is not None else ""
        print(f"{label:<44} {outcome}{secs}")
        if outcome == "FAIL" or outcome.startswith("blocked"):
            failed += 1

    executed = [e for e in ordered_results if e["seconds"] is not None]
    if executed:
        slowest = sorted(executed, key=lambda e: e["seconds"], reverse=True)[:10]
        print("\nSlowest checks")
        print("--------------")
        for entry in slowest:
            print(f"{entry['seconds']:6.1f}s  {entry['script']} ({entry['outcome']})")

    passed_n = sum(1 for e in ordered_results if e["outcome"] == "pass")
    cached_n = sum(1 for e in ordered_results if e["outcome"] == "cached")
    na_n = sum(1 for e in ordered_results if e["outcome"] == "n/a")
    print(
        f"\nTotal: {len(ordered_results)} checks "
        f"({passed_n} pass, {cached_n} cached, {na_n} n/a, {failed} failed/blocked) "
        f"in {total_elapsed:.1f}s [mode={mode_key}, jobs={jobs}]"
    )
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
