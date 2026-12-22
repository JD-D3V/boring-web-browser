#!/usr/bin/env python3
r"""Automated Performance Regression Gate for Boring Browser.

Stdlib-only CLI wrapping bench_compare.py regression checks and
make_scorecard.py strict schema validation + Phase 0 target evaluation.

Compares a candidate bench_compare.py JSON report against a checked-in or
custom baseline report (defaulting to the real measured Release 5 headless
baseline at boring-core/tools/testdata/perf_baseline_r5.json):

  - Strictly validates both baseline and candidate JSON schemas (rejecting
    missing, tampered, or malformed artifacts; never fabricating metrics).
  - Computes deltas across cold startup, warm startup, multi-tab memory
    (direct total MB when baseline and candidate share the same tab count,
    or per-tab normalized MB/tab when comparing e.g. 25-tab Release 5 vs
    50-tab Release 6), settled idle CPU, and local JS/DOM workload.
  - Reports relative-to-Chrome trend deltas when both reports include Chrome
    and attaches candidate Phase 0 performance target status via
    make_scorecard.evaluate_scorecard().
  - Exits 0 when all checks pass, 1 when any regression threshold is exceeded,
    and 2 on invalid CLI arguments or malformed/missing JSON artifacts.
  - Supports --self-check for deterministic offline CI validation without
    launching a browser.

Usage:
  python boring-core/tools/perf_regression_gate.py --self-check
  python boring-core/tools/perf_regression_gate.py \
      --baseline boring-core/tools/testdata/perf_baseline_r5.json \
      --candidate E:\tmp\bench-r6.json \
      --markdown E:\tmp\perf-gate-r6.md \
      --json E:\tmp\perf-gate-r6.json
"""

from __future__ import annotations

import argparse
import copy
import json
import sys
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import bench_compare as bc  # noqa: E402
import make_scorecard as ms  # noqa: E402

SCHEMA_VERSION = 1
DEFAULT_BASELINE_PATH = HERE / "testdata" / "perf_baseline_r5.json"

EXIT_PASS = 0
EXIT_REGRESSION = 1
EXIT_ERROR = 2


class PerfGateError(ValueError):
    """Raised when an input report or CLI configuration is invalid."""


def _nested_get(mapping: Mapping[str, Any], dotted: str) -> Any:
    current: Any = mapping
    for part in dotted.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return None
        current = current[part]
    return current


def _read_json_file(path: Path, label: str) -> Any:
    if not path.is_file():
        raise PerfGateError(f"{label} file not found: {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PerfGateError(f"malformed JSON in {label} ({path}): {exc}") from exc


def _resolve_target_browsers(
    candidate: Mapping[str, Any],
    baseline: Mapping[str, Any],
    requested: Sequence[str] | None,
) -> list[str]:
    cand_browsers = candidate.get("browsers") or {}
    base_browsers = baseline.get("browsers") or {}
    common = [name for name in cand_browsers if name in base_browsers]
    if requested and "all" in requested:
        return common
    if requested:
        missing = [name for name in requested if name not in common]
        if missing:
            raise PerfGateError(
                "target browser(s) missing from baseline or candidate: "
                + ", ".join(missing)
            )
        return list(requested)
    if "boring" in common:
        return ["boring"]
    if common:
        return [common[0]]
    raise PerfGateError("no common browsers found between baseline and candidate")


def _extract_per_tab_memory(
    browser_entry: Mapping[str, Any],
    *,
    per_tab_key: str,
    total_key: str,
    stat: str,
) -> float | None:
    mem = browser_entry.get("memory")
    if not isinstance(mem, Mapping):
        return None
    direct = _nested_get(mem, f"{per_tab_key}.{stat}")
    if direct is not None:
        return float(direct)
    tabs = mem.get("tabs")
    total = _nested_get(mem, f"{total_key}.{stat}")
    if isinstance(tabs, int) and tabs > 0 and total is not None:
        return round(float(total) / float(tabs), 3)
    return None


def _evaluate_one_metric(
    *,
    browser: str,
    metric: str,
    label: str,
    unit: str,
    base_val: float,
    cur_val: float,
    limit_pct: float,
    floor_abs: float | None = None,
) -> dict[str, Any]:
    delta = round(cur_val - base_val, 3)
    pct = bc.pct_diff(cur_val, base_val)
    regressed = False
    if delta > 0:
        above_floor = floor_abs is None or delta > floor_abs
        if above_floor and (base_val == 0.0 or (pct is not None and pct > limit_pct)):
            regressed = True
    return {
        "browser": browser,
        "metric": metric,
        "label": label,
        "unit": unit,
        "baseline": round(base_val, 3),
        "current": round(cur_val, 3),
        "delta": delta,
        "pct_change": pct,
        "threshold_pct": limit_pct,
        "threshold_abs": floor_abs,
        "regressed": regressed,
    }


def _strip_memory_suite(report: Mapping[str, Any]) -> dict[str, Any]:
    """Return a shallow copy of browsers without the memory suite for split checks."""
    out = dict(report)
    stripped_browsers: dict[str, Any] = {}
    for name, entry in (report.get("browsers") or {}).items():
        if isinstance(entry, Mapping):
            copy_entry = dict(entry)
            copy_entry.pop("memory", None)
            stripped_browsers[name] = copy_entry
    out["browsers"] = stripped_browsers
    return out


def _compute_vs_chrome_trend(
    baseline: Mapping[str, Any],
    candidate: Mapping[str, Any],
    *,
    stat: str,
) -> list[dict[str, Any]]:
    base_browsers = baseline.get("browsers") or {}
    cand_browsers = candidate.get("browsers") or {}
    if not (
        "boring" in base_browsers
        and "chrome" in base_browsers
        and "boring" in cand_browsers
        and "chrome" in cand_browsers
    ):
        return []

    base_b = base_browsers["boring"]
    base_c = base_browsers["chrome"]
    cand_b = cand_browsers["boring"]
    cand_c = cand_browsers["chrome"]

    base_tabs = _nested_get(base_b, "memory.tabs")
    cand_tabs = _nested_get(cand_b, "memory.tabs")
    mem_commit_path = (
        f"memory.private_commit_mb.{stat}"
        if base_tabs == cand_tabs
        else f"memory.mb_per_tab_commit.{stat}"
    )
    mem_ws_path = (
        f"memory.private_working_set_mb.{stat}"
        if base_tabs == cand_tabs
        else f"memory.mb_per_tab_working_set.{stat}"
    )
    mem_commit_label = (
        f"{cand_tabs}-tab private commit vs Chrome"
        if base_tabs == cand_tabs and cand_tabs is not None
        else "Per-tab private commit vs Chrome"
    )
    mem_ws_label = (
        f"{cand_tabs}-tab private working set vs Chrome"
        if base_tabs == cand_tabs and cand_tabs is not None
        else "Per-tab private working set vs Chrome"
    )

    specs = (
        ("cold_startup", "Cold startup vs Chrome", f"cold_startup.startup_ms.{stat}"),
        ("warm_startup", "Warm startup vs Chrome", f"warm_startup.startup_ms.{stat}"),
        ("memory_commit", mem_commit_label, mem_commit_path),
        ("memory_working_set", mem_ws_label, mem_ws_path),
        ("workload_ms", "JS/DOM workload vs Chrome", f"workload.workload_ms.{stat}"),
    )
    rows: list[dict[str, Any]] = []
    for metric_id, label, path in specs:
        base_diff = bc.pct_diff(_nested_get(base_b, path), _nested_get(base_c, path))
        cand_diff = bc.pct_diff(_nested_get(cand_b, path), _nested_get(cand_c, path))
        if base_diff is None or cand_diff is None:
            continue
        rows.append(
            {
                "id": metric_id,
                "label": label,
                "baseline_vs_chrome_pct": base_diff,
                "candidate_vs_chrome_pct": cand_diff,
                "gap_change_pp": round(cand_diff - base_diff, 2),
            }
        )
    return rows


def evaluate_perf_gate(
    candidate_raw: Mapping[str, Any],
    baseline_raw: Mapping[str, Any],
    *,
    thresholds: bc.RegressionThresholds | None = None,
    target_browsers: Sequence[str] | None = None,
    baseline_path: str | None = None,
    candidate_path: str | None = None,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Validate and compare candidate perf JSON against baseline thresholds."""
    active_thresholds = (
        thresholds if thresholds is not None else bc.RegressionThresholds()
    )
    if active_thresholds.stat not in ("median", "p95"):
        raise PerfGateError(
            f"stat must be 'median' or 'p95', got {active_thresholds.stat!r}"
        )

    primary = (
        target_browsers[0]
        if target_browsers and target_browsers[0] != "all"
        else "boring"
    )
    try:
        validated_base = ms.validate_perf_report(baseline_raw, target_browser=primary)
    except ms.SchemaValidationError as exc:
        raise PerfGateError(f"invalid baseline report: {exc}") from exc

    try:
        validated_cand = ms.validate_perf_report(candidate_raw, target_browser=primary)
    except ms.SchemaValidationError as exc:
        raise PerfGateError(f"invalid candidate report: {exc}") from exc

    selected = _resolve_target_browsers(validated_cand, validated_base, target_browsers)
    base_tabs = _nested_get(validated_base, "config.tabs")
    cand_tabs = _nested_get(validated_cand, "config.tabs")
    tabs_differ = (
        base_tabs is not None and cand_tabs is not None and base_tabs != cand_tabs
    )

    stat = active_thresholds.stat
    if not tabs_differ:
        reg = bc.evaluate_regression(
            validated_cand,
            validated_base,
            active_thresholds,
            target_browsers=selected,
            baseline_path=baseline_path,
        )
        checks = list(reg.get("checks") or [])
        error = reg.get("error")
        mem_mode = "direct_total_mb"
    else:
        # Avoid false +100% regressions when comparing 25-tab Release 5 against
        # 50-tab Release 6 runs: compare non-memory suites directly and compare
        # memory on normalized per-tab MB/tab metrics.
        reg = bc.evaluate_regression(
            _strip_memory_suite(validated_cand),
            _strip_memory_suite(validated_base),
            active_thresholds,
            target_browsers=selected,
            baseline_path=baseline_path,
        )
        checks = list(reg.get("checks") or [])
        error = reg.get("error")
        mem_checks: list[dict[str, Any]] = []
        for bname in selected:
            base_entry = validated_base["browsers"][bname]
            cand_entry = validated_cand["browsers"][bname]
            for per_tab_key, total_key, label in (
                (
                    "mb_per_tab_commit",
                    "private_commit_mb",
                    f"Per-tab private commit ({stat}, {base_tabs}t vs {cand_tabs}t)",
                ),
                (
                    "mb_per_tab_working_set",
                    "private_working_set_mb",
                    f"Per-tab private working set ({stat}, {base_tabs}t vs {cand_tabs}t)",
                ),
            ):
                base_val = _extract_per_tab_memory(
                    base_entry,
                    per_tab_key=per_tab_key,
                    total_key=total_key,
                    stat=stat,
                )
                cand_val = _extract_per_tab_memory(
                    cand_entry,
                    per_tab_key=per_tab_key,
                    total_key=total_key,
                    stat=stat,
                )
                if base_val is None or cand_val is None:
                    continue
                mem_checks.append(
                    _evaluate_one_metric(
                        browser=bname,
                        metric=f"memory.{per_tab_key}.{stat}",
                        label=label,
                        unit="MB/tab",
                        base_val=base_val,
                        cur_val=cand_val,
                        limit_pct=active_thresholds.memory_pct,
                    )
                )
        # Insert normalized memory checks right after startup checks.
        insert_at = 0
        for idx, chk in enumerate(checks):
            if chk["metric"].startswith(("cold_startup.", "warm_startup.")):
                insert_at = idx + 1
        checks[insert_at:insert_at] = mem_checks
        if checks:
            error = None
        mem_mode = "per_tab_normalized"

    if error or not checks:
        raise PerfGateError(
            error
            or "no overlapping numeric metrics found between baseline and candidate"
        )

    regressed_checks = [chk for chk in checks if chk["regressed"]]
    passed = len(regressed_checks) == 0

    # Attach informational workload ops/s deltas (higher is better) when present.
    informational_deltas: list[dict[str, Any]] = []
    for bname in selected:
        base_ops = _nested_get(
            validated_base["browsers"][bname], f"workload.ops_per_sec.{stat}"
        )
        cand_ops = _nested_get(
            validated_cand["browsers"][bname], f"workload.ops_per_sec.{stat}"
        )
        if base_ops is not None and cand_ops is not None:
            informational_deltas.append(
                {
                    "browser": bname,
                    "metric": f"workload.ops_per_sec.{stat}",
                    "label": f"JS/DOM workload throughput ({stat}, higher is better)",
                    "unit": "ops/s",
                    "baseline": round(float(base_ops), 1),
                    "current": round(float(cand_ops), 1),
                    "delta": round(float(cand_ops) - float(base_ops), 1),
                    "pct_change": bc.pct_diff(float(cand_ops), float(base_ops)),
                }
            )

    scorecard = ms.evaluate_scorecard(
        validated_cand,
        None,
        None,
        target_browser=selected[0],
        generated_at=generated_at,
    )
    scorecard_perf_targets = [
        ev for ev in scorecard["evaluations"] if ev["category"] == "Performance"
    ]

    ts = generated_at or datetime.now(UTC).isoformat(timespec="seconds")
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": ts,
        "verdict": "PASS" if passed else "FAIL",
        "passed": passed,
        "error": None,
        "memory_comparison_mode": mem_mode,
        "baseline": {
            "path": baseline_path,
            "label": validated_base.get("label", ""),
            "generated_at": validated_base.get("generated_at", ""),
            "tabs": base_tabs,
            "headless": validated_base["config"]["headless"],
            "versions": {
                k: v.get("version", "unknown")
                for k, v in validated_base["browsers"].items()
            },
        },
        "candidate": {
            "path": candidate_path,
            "label": validated_cand.get("label", ""),
            "generated_at": validated_cand.get("generated_at", ""),
            "tabs": cand_tabs,
            "headless": validated_cand["config"]["headless"],
            "versions": {
                k: v.get("version", "unknown")
                for k, v in validated_cand["browsers"].items()
            },
        },
        "target_browsers": selected,
        "thresholds": active_thresholds.to_dict(),
        "summary": {
            "total_checks": len(checks),
            "passed_checks": len(checks) - len(regressed_checks),
            "regressed_checks": len(regressed_checks),
            "regressed_metrics": [
                f"{c['browser']}:{c['metric']}" for c in regressed_checks
            ],
        },
        "checks": checks,
        "informational": informational_deltas,
        "vs_chrome_trend": _compute_vs_chrome_trend(
            validated_base, validated_cand, stat=stat
        ),
        "scorecard_perf_targets": scorecard_perf_targets,
    }


def _fmt_pct(value: float | None) -> str:
    if value is None:
        return "n/a"
    return f"{value:+.2f}%"


def render_markdown(report: Mapping[str, Any]) -> str:
    """Render a concise GitHub-Flavored Markdown regression summary (zero em dashes)."""
    verdict = report["verdict"]
    summary = report["summary"]
    base = report["baseline"]
    cand = report["candidate"]
    base_ver = base.get("versions", {}).get("boring", "unknown")
    cand_ver = cand.get("versions", {}).get("boring", "unknown")
    mem_mode = report.get("memory_comparison_mode", "direct_total_mb")

    lines: list[str] = [
        f"# Performance Regression Gate: {verdict}",
        "",
        f"- **Baseline:** Boring `{base_ver}` ({base.get('label') or 'baseline'}, "
        f"tabs={base.get('tabs')}, headless={base.get('headless')})",
        f"- **Candidate:** Boring `{cand_ver}` ({cand.get('label') or 'candidate'}, "
        f"tabs={cand.get('tabs')}, headless={cand.get('headless')})",
        f"- **Checks:** {summary['passed_checks']}/{summary['total_checks']} passed "
        f"({summary['regressed_checks']} regression(s)) | "
        f"**Memory mode:** `{mem_mode}`",
        "",
        "## Regression Checks",
        "",
        "| Browser | Metric | Baseline | Candidate | Delta | Change | Threshold | Status |",
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :--- |",
    ]

    for chk in report.get("checks") or []:
        unit = chk["unit"]
        delta_str = f"{chk['delta']:+.2f} {unit}"
        change_str = _fmt_pct(chk["pct_change"])
        thresh = f"<= +{chk['threshold_pct']:.1f}%"
        if chk.get("threshold_abs") is not None:
            thresh += f" (floor +{chk['threshold_abs']:.2f}{unit})"
        status = "REGRESSION" if chk["regressed"] else "PASS"
        lines.append(
            f"| {chk['browser']} | {chk['label']} "
            f"| {chk['baseline']:.2f} {unit} "
            f"| {chk['current']:.2f} {unit} "
            f"| {delta_str} | {change_str} | {thresh} | **{status}** |"
        )

    info = report.get("informational") or []
    if info:
        lines.extend(
            [
                "",
                "## Throughput Summary (Informational)",
                "",
                "| Browser | Metric | Baseline | Candidate | Delta | Change |",
                "| :--- | :--- | ---: | ---: | ---: | ---: |",
            ]
        )
        for item in info:
            unit = item["unit"]
            lines.append(
                f"| {item['browser']} | {item['label']} "
                f"| {item['baseline']:.1f} {unit} "
                f"| {item['current']:.1f} {unit} "
                f"| {item['delta']:+.1f} {unit} | {_fmt_pct(item['pct_change'])} |"
            )

    vs_chrome = report.get("vs_chrome_trend") or []
    if vs_chrome:
        lines.extend(
            [
                "",
                "## Trend vs. Chrome Baseline",
                "",
                "| Metric | Baseline vs. Chrome | Candidate vs. Chrome | Gap Change (pp) |",
                "| :--- | ---: | ---: | ---: |",
            ]
        )
        for row in vs_chrome:
            lines.append(
                f"| {row['label']} "
                f"| {_fmt_pct(row['baseline_vs_chrome_pct'])} "
                f"| {_fmt_pct(row['candidate_vs_chrome_pct'])} "
                f"| {row['gap_change_pp']:+.2f} pp |"
            )

    sc_targets = report.get("scorecard_perf_targets") or []
    if sc_targets:
        lines.extend(
            [
                "",
                "## Candidate Phase 0 Performance Targets",
                "",
                "| Target | Measured | Threshold | Status |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for ev in sc_targets:
            lines.append(
                f"| {ev['name']} | {ev['measured']} | {ev['target']} "
                f"| {ev['status'].upper()} |"
            )

    return "\n".join(lines) + "\n"


def _scale_stat(stat_obj: dict[str, Any], factor: float) -> None:
    samples = [round(float(x) * factor, 3) for x in stat_obj["samples"]]
    stat_obj["samples"] = samples
    stat_obj["n"] = len(samples)
    for key in ("median", "p95", "min", "max", "mean"):
        stat_obj[key] = round(float(stat_obj[key]) * factor, 3)


def _shift_stat(stat_obj: dict[str, Any], addend: float) -> None:
    samples = [round(float(x) + addend, 3) for x in stat_obj["samples"]]
    stat_obj["samples"] = samples
    stat_obj["n"] = len(samples)
    for key in ("median", "p95", "min", "max", "mean"):
        stat_obj[key] = round(float(stat_obj[key]) + addend, 3)


def run_self_check(*, baseline_path: Path | None = None) -> tuple[bool, list[str]]:
    """Run deterministic offline self-tests against the checked-in R5 baseline."""
    path = baseline_path if baseline_path is not None else DEFAULT_BASELINE_PATH
    notes: list[str] = []

    raw_base = _read_json_file(path, "baseline")
    validated = ms.validate_perf_report(raw_base, target_browser="boring")
    boring = validated["browsers"]["boring"]
    if boring["version"] != "159.0.8154.58":
        raise PerfGateError(
            f"unexpected Release 5 baseline version: {boring['version']!r}"
        )
    if validated["config"]["tabs"] != 25:
        raise PerfGateError(
            f"unexpected Release 5 baseline tab count: {validated['config']['tabs']!r}"
        )
    for required_suite in (
        "cold_startup",
        "warm_startup",
        "memory",
        "idle_cpu",
        "workload",
    ):
        if required_suite not in validated["config"]["suites"]:
            raise PerfGateError(f"baseline missing suite {required_suite!r}")
    notes.append("PASS baseline schema & Release 5 metadata valid")

    # 1. Identical baseline vs baseline must pass with 0 regressions.
    same_report = evaluate_perf_gate(
        copy.deepcopy(raw_base),
        raw_base,
        baseline_path=str(path),
        candidate_path="self-check:identical",
    )
    if not same_report["passed"] or same_report["summary"]["regressed_checks"] != 0:
        return False, [*notes, "FAIL identical baseline unexpectedly regressed"]
    md = render_markdown(same_report)
    if "\u2014" in md or "Performance Regression Gate: PASS" not in md:
        return False, [*notes, "FAIL markdown rendering check failed"]
    notes.append(
        f"PASS identical comparison ({same_report['summary']['total_checks']} checks)"
    )

    # 2. Improved 50-tab candidate triggers per-tab normalization and passes.
    improved_50 = copy.deepcopy(raw_base)
    improved_50["label"] = "self-check-50-tab-improved"
    improved_50["config"]["tabs"] = 50
    for bname, bentry in improved_50["browsers"].items():
        bentry["memory"]["tabs"] = 50
        bentry["idle_cpu"]["tabs"] = 50
        # 50 tabs uses ~2x total MB at slightly better MB/tab.
        factor_total = 1.90 if bname == "boring" else 2.0
        factor_per_tab = 0.95 if bname == "boring" else 1.0
        _scale_stat(bentry["memory"]["private_commit_mb"], factor_total)
        _scale_stat(bentry["memory"]["private_working_set_mb"], factor_total)
        _scale_stat(bentry["memory"]["mb_per_tab_commit"], factor_per_tab)
        _scale_stat(bentry["memory"]["mb_per_tab_working_set"], factor_per_tab)
    _scale_stat(improved_50["browsers"]["boring"]["warm_startup"]["startup_ms"], 0.78)
    _scale_stat(improved_50["browsers"]["boring"]["workload"]["workload_ms"], 0.85)
    _scale_stat(improved_50["browsers"]["boring"]["workload"]["ops_per_sec"], 1.18)

    norm_report = evaluate_perf_gate(
        improved_50,
        raw_base,
        baseline_path=str(path),
        candidate_path="self-check:50-tab-improved",
    )
    if (
        not norm_report["passed"]
        or norm_report["memory_comparison_mode"] != "per_tab_normalized"
    ):
        return False, [*notes, "FAIL 50-tab normalized comparison did not pass"]
    notes.append("PASS 25-tab vs 50-tab per-tab normalized comparison")

    # 3. Synthetic regressions across every tracked metric must fail non-zero.
    regression_cases: list[tuple[str, str, Any]] = [
        (
            "cold_startup",
            "cold_startup.startup_ms.median",
            lambda b: _scale_stat(b["cold_startup"]["startup_ms"], 1.15),
        ),
        (
            "warm_startup",
            "warm_startup.startup_ms.median",
            lambda b: _scale_stat(b["warm_startup"]["startup_ms"], 1.15),
        ),
        (
            "memory_commit",
            "memory.private_commit_mb.median",
            lambda b: _scale_stat(b["memory"]["private_commit_mb"], 1.15),
        ),
        (
            "idle_cpu",
            "idle_cpu.idle_cpu_pct.median",
            lambda b: _shift_stat(b["idle_cpu"]["idle_cpu_pct"], 0.80),
        ),
        (
            "workload",
            "workload.workload_ms.median",
            lambda b: _scale_stat(b["workload"]["workload_ms"], 1.15),
        ),
    ]
    for case_name, expected_metric, mutator in regression_cases:
        cand = copy.deepcopy(raw_base)
        mutator(cand["browsers"]["boring"])
        res = evaluate_perf_gate(cand, raw_base)
        if res["passed"]:
            return False, [*notes, f"FAIL synthetic {case_name} regression was missed"]
        failed_metrics = [c["metric"] for c in res["checks"] if c["regressed"]]
        if expected_metric not in failed_metrics:
            return False, [
                *notes,
                f"FAIL synthetic {case_name} flagged {failed_metrics}, "
                f"expected {expected_metric}",
            ]
        notes.append(f"PASS synthetic regression caught: {case_name}")

    # 4. Small idle CPU jitter (+0.20 pp, below 0.50 pp noise floor) must pass.
    jitter = copy.deepcopy(raw_base)
    _shift_stat(jitter["browsers"]["boring"]["idle_cpu"]["idle_cpu_pct"], 0.20)
    jitter_res = evaluate_perf_gate(jitter, raw_base)
    if not jitter_res["passed"]:
        return False, [*notes, "FAIL idle CPU noise floor falsely tripped"]
    notes.append("PASS idle CPU noise floor respected (+0.20 pp ignored)")

    return True, notes


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Automated performance regression gate comparing a candidate "
            "bench_compare.py report against the Release 5 baseline."
        )
    )
    parser.add_argument(
        "--baseline",
        default=str(DEFAULT_BASELINE_PATH),
        help=(
            "Path to baseline bench_compare.py JSON report "
            f"(default: {DEFAULT_BASELINE_PATH})"
        ),
    )
    parser.add_argument(
        "--candidate",
        default=None,
        help="Path to candidate bench_compare.py JSON report to gate.",
    )
    parser.add_argument(
        "--markdown",
        dest="markdown_out",
        default=None,
        help="Write Markdown regression diff summary (or '-' for stdout).",
    )
    parser.add_argument(
        "--json",
        dest="json_out",
        default=None,
        help="Write machine-readable JSON verdict and deltas summary.",
    )
    parser.add_argument(
        "--browser",
        action="append",
        default=[],
        help="Target browser(s) to gate (repeatable, or 'all'; default: boring).",
    )
    parser.add_argument(
        "--stat",
        choices=("median", "p95"),
        default="median",
        help="Statistic used for regression checks (default: median).",
    )
    parser.add_argument("--max-cold-startup-pct", type=float, default=10.0)
    parser.add_argument("--max-warm-startup-pct", type=float, default=10.0)
    parser.add_argument("--max-memory-pct", type=float, default=10.0)
    parser.add_argument("--max-idle-cpu-pct", type=float, default=25.0)
    parser.add_argument("--max-idle-cpu-abs", type=float, default=0.5)
    parser.add_argument("--max-workload-pct", type=float, default=10.0)
    parser.add_argument(
        "--self-check",
        action="store_true",
        help="Run deterministic offline self-checks against the baseline and exit.",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress Markdown/status output on stdout.",
    )
    return parser


def _write_text(path_str: str, content: str) -> None:
    out_path = Path(path_str)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(content, encoding="utf-8", newline="\n")


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    for flag in (
        "max_cold_startup_pct",
        "max_warm_startup_pct",
        "max_memory_pct",
        "max_idle_cpu_pct",
        "max_idle_cpu_abs",
        "max_workload_pct",
    ):
        if getattr(args, flag) < 0:
            print(
                f"perf_regression_gate: --{flag.replace('_', '-')} must be >= 0",
                file=sys.stderr,
            )
            return EXIT_ERROR

    baseline_path = Path(args.baseline)

    if args.self_check:
        try:
            ok, notes = run_self_check(baseline_path=baseline_path)
        except (PerfGateError, ms.SchemaValidationError) as exc:
            print(f"perf_regression_gate: self-check error: {exc}", file=sys.stderr)
            return EXIT_ERROR
        if not args.quiet:
            for line in notes:
                print(line)
            print(
                "perf_regression_gate --self-check: "
                + ("PASS" if ok else "FAIL")
                + f" ({len(notes)} checks)"
            )
        return EXIT_PASS if ok else EXIT_REGRESSION

    if not args.candidate:
        print(
            "perf_regression_gate: --candidate is required unless --self-check is set",
            file=sys.stderr,
        )
        return EXIT_ERROR

    thresholds = bc.RegressionThresholds(
        cold_startup_pct=args.max_cold_startup_pct,
        warm_startup_pct=args.max_warm_startup_pct,
        memory_pct=args.max_memory_pct,
        idle_cpu_pct=args.max_idle_cpu_pct,
        idle_cpu_abs_pct_points=args.max_idle_cpu_abs,
        workload_pct=args.max_workload_pct,
        stat=args.stat,
    )

    candidate_path = Path(args.candidate)
    try:
        base_raw = _read_json_file(baseline_path, "baseline")
        cand_raw = _read_json_file(candidate_path, "candidate")
        report = evaluate_perf_gate(
            cand_raw,
            base_raw,
            thresholds=thresholds,
            target_browsers=args.browser or None,
            baseline_path=str(baseline_path),
            candidate_path=str(candidate_path),
        )
    except PerfGateError as exc:
        print(f"perf_regression_gate: {exc}", file=sys.stderr)
        return EXIT_ERROR

    markdown = render_markdown(report)
    if args.json_out:
        _write_text(args.json_out, json.dumps(report, indent=2) + "\n")
    if args.markdown_out:
        if args.markdown_out == "-":
            print(markdown, end="")
        else:
            _write_text(args.markdown_out, markdown)
    if not args.quiet and args.markdown_out != "-":
        print(markdown, end="")

    return EXIT_PASS if report["passed"] else EXIT_REGRESSION


if __name__ == "__main__":
    sys.exit(main())
