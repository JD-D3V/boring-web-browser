#!/usr/bin/env python3
r"""Reproducible Release Public Scorecard Generator for Boring Browser.

Stdlib-only CLI that reads real JSON artifacts emitted by:
  - boring-core/tools/bench_compare.py (--perf)
  - boring-core/tools/bench_protection.py (--protection)
  - boring-core/tools/compat_matrix.py (--compat)
  - boring-core/tools/bench_scam.py (--scam, optional 4th Release 6 pillar)

Validates every input schema strictly (rejecting missing, tampered, or
malformed artifacts cleanly and NEVER fabricating metrics), evaluates Phase 0
and Release 6 engineering targets, and emits:
  - GitHub-Flavored Markdown scorecard (--markdown, and stdout unless --quiet)
  - Self-contained zero-external-asset HTML5 scorecard (--html)
  - Optional machine-readable JSON verdict summary (--json)

Usage:
  python boring-core/tools/make_scorecard.py \
      --perf E:\tmp\bench-r6-workload.json \
      --protection E:\tmp\bench-protection-r6.json \
      --compat E:\tmp\compat-r6-7of7.json \
      --scam E:\tmp\bench-scam-v4.json \
      --markdown E:\tmp\scorecard-r6.md \
      --html E:\tmp\scorecard-r6.html
"""

from __future__ import annotations

import argparse
import html
import json
import math
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

INPUT_SCHEMA_VERSION = 1
SCORECARD_SCHEMA_VERSION = 1

VALID_PERF_SUITES: tuple[str, ...] = (
    "cold_startup",
    "warm_startup",
    "memory",
    "idle_cpu",
    "workload",
)

REQUIRED_PROTECTION_DIMENSIONS: tuple[str, ...] = (
    "ad_tracker_blocking",
    "tracking_param_stripping",
    "cookie_banner_handling",
    "fingerprint_surface",
    "zero_external_requests",
)

PROTECTION_DIMENSION_LABELS: dict[str, str] = {
    "ad_tracker_blocking": "Ads / Trackers Blocked",
    "tracking_param_stripping": "Tracking Params Stripped",
    "cookie_banner_handling": "Cookie Banners Handled",
    "fingerprint_surface": "Fingerprint Surface",
    "zero_external_requests": "Zero External Requests",
}

VALID_PROTECTION_STATUSES: frozenset[str] = frozenset({"pass", "warn", "fail"})
VALID_COMPAT_STATUSES: frozenset[str] = frozenset({"pass", "warn", "fail", "skip"})


class SchemaValidationError(ValueError):
    """Raised when an input JSON artifact fails strict schema validation."""


@dataclass(frozen=True)
class ScorecardTargets:
    """Phase 0 and Release 6 competitive browser engineering targets."""

    max_cold_startup_delta_pct: float = 5.0
    max_warm_startup_delta_pct: float = 5.0
    max_memory_commit_delta_pct: float = 0.0
    max_memory_working_set_delta_pct: float = 5.0
    max_idle_cpu_pct: float = 1.0
    min_compat_pass_rate_pct: float = 100.0
    min_protection_score_pct: float = 100.0
    max_unexpected_external_hosts: int = 0
    min_scam_recall_pct: float = 95.0
    max_scam_fp_pct: float = 0.1

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_cold_startup_delta_pct": self.max_cold_startup_delta_pct,
            "max_warm_startup_delta_pct": self.max_warm_startup_delta_pct,
            "max_memory_commit_delta_pct": self.max_memory_commit_delta_pct,
            "max_memory_working_set_delta_pct": self.max_memory_working_set_delta_pct,
            "max_idle_cpu_pct": self.max_idle_cpu_pct,
            "min_compat_pass_rate_pct": self.min_compat_pass_rate_pct,
            "min_protection_score_pct": self.min_protection_score_pct,
            "max_unexpected_external_hosts": self.max_unexpected_external_hosts,
            "min_scam_recall_pct": self.min_scam_recall_pct,
            "max_scam_fp_pct": self.max_scam_fp_pct,
        }


@dataclass(frozen=True)
class TargetEvaluation:
    """Measured outcome against one Phase 0 engineering target."""

    id: str
    category: str
    name: str
    status: str  # "pass" | "fail" | "not_measured"
    measured: str
    target: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "category": self.category,
            "name": self.name,
            "status": self.status,
            "measured": self.measured,
            "target": self.target,
            "detail": self.detail,
        }


# ---------------------------------------------------------------------------
# Strict primitive and schema validators (never coerce or fabricate values)
# ---------------------------------------------------------------------------


def _require_mapping(obj: Any, path: str) -> Mapping[str, Any]:
    if not isinstance(obj, Mapping):
        raise SchemaValidationError(f"{path}: expected JSON object")
    return obj


def _require_list(obj: Any, path: str, *, non_empty: bool = False) -> list[Any]:
    if not isinstance(obj, list):
        raise SchemaValidationError(f"{path}: expected JSON array")
    if non_empty and not obj:
        raise SchemaValidationError(f"{path}: array must not be empty")
    return obj


def _require_str(obj: Any, path: str, *, non_empty: bool = False) -> str:
    if not isinstance(obj, str):
        raise SchemaValidationError(f"{path}: expected string")
    if non_empty and not obj.strip():
        raise SchemaValidationError(f"{path}: string must not be empty")
    return obj


def _require_bool(obj: Any, path: str) -> bool:
    if not isinstance(obj, bool):
        raise SchemaValidationError(f"{path}: expected boolean")
    return obj


def _require_int(
    obj: Any,
    path: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    if isinstance(obj, bool) or not isinstance(obj, int):
        raise SchemaValidationError(f"{path}: expected integer")
    if minimum is not None and obj < minimum:
        raise SchemaValidationError(f"{path}: expected integer >= {minimum}, got {obj}")
    if maximum is not None and obj > maximum:
        raise SchemaValidationError(f"{path}: expected integer <= {maximum}, got {obj}")
    return obj


def _require_number(
    obj: Any,
    path: str,
    *,
    minimum: float | None = None,
    maximum: float | None = None,
    strictly_positive: bool = False,
) -> float:
    if isinstance(obj, bool) or not isinstance(obj, (int, float)):
        raise SchemaValidationError(f"{path}: expected finite number")
    val = float(obj)
    if not math.isfinite(val):
        raise SchemaValidationError(f"{path}: number must be finite, got {obj!r}")
    if strictly_positive and val <= 0.0:
        raise SchemaValidationError(f"{path}: expected number > 0, got {val}")
    if minimum is not None and val < minimum:
        raise SchemaValidationError(f"{path}: expected number >= {minimum}, got {val}")
    if maximum is not None and val > maximum:
        raise SchemaValidationError(f"{path}: expected number <= {maximum}, got {val}")
    return val


def _require_schema_version(obj: Mapping[str, Any], kind: str) -> int:
    if "schema_version" not in obj:
        raise SchemaValidationError(f"{kind}.schema_version: missing required field")
    version = _require_int(obj["schema_version"], f"{kind}.schema_version")
    if version != INPUT_SCHEMA_VERSION:
        raise SchemaValidationError(
            f"{kind}.schema_version: unsupported version {version} "
            f"(expected {INPUT_SCHEMA_VERSION})"
        )
    return version


def _validate_summary_stats(
    obj: Any,
    path: str,
    *,
    minimum: float | None = 0.0,
    maximum: float | None = None,
    strictly_positive: bool = False,
    allow_empty: bool = False,
) -> dict[str, Any]:
    mapping = _require_mapping(obj, path)
    if "n" not in mapping:
        raise SchemaValidationError(f"{path}.n: missing required field")
    n = _require_int(mapping["n"], f"{path}.n", minimum=0)
    if "samples" not in mapping:
        raise SchemaValidationError(f"{path}.samples: missing required field")
    raw_samples = _require_list(mapping["samples"], f"{path}.samples")
    if len(raw_samples) != n:
        raise SchemaValidationError(
            f"{path}.samples: length {len(raw_samples)} disagrees with n={n}"
        )
    samples = [
        _require_number(
            item,
            f"{path}.samples[{idx}]",
            minimum=minimum,
            maximum=maximum,
            strictly_positive=strictly_positive,
        )
        for idx, item in enumerate(raw_samples)
    ]

    if n == 0:
        if not allow_empty:
            raise SchemaValidationError(
                f"{path}: metric has 0 samples (cannot evaluate or fabricate data)"
            )
        return {
            "n": 0,
            "median": None,
            "p95": None,
            "min": None,
            "max": None,
            "mean": None,
            "samples": [],
        }

    stats: dict[str, Any] = {"n": n, "samples": samples}
    for stat_key in ("median", "p95", "min", "max", "mean"):
        if stat_key not in mapping:
            raise SchemaValidationError(f"{path}.{stat_key}: missing required field")
        stats[stat_key] = _require_number(
            mapping[stat_key],
            f"{path}.{stat_key}",
            minimum=minimum,
            maximum=maximum,
            strictly_positive=strictly_positive,
        )

    if stats["min"] > stats["max"] + 1e-6:
        raise SchemaValidationError(
            f"{path}: min ({stats['min']}) exceeds max ({stats['max']})"
        )
    if not (stats["min"] - 1e-6 <= stats["median"] <= stats["max"] + 1e-6):
        raise SchemaValidationError(
            f"{path}: median ({stats['median']}) outside "
            f"[{stats['min']}, {stats['max']}]"
        )
    return stats


def _validate_optional_host(obj: Any, path: str) -> dict[str, Any]:
    if obj is None:
        return {}
    host = _require_mapping(obj, path)
    out: dict[str, Any] = {}
    for key in ("platform", "machine", "python"):
        if key in host and host[key] is not None:
            out[key] = _require_str(host[key], f"{path}.{key}")
    if "logical_cpus" in host and host["logical_cpus"] is not None:
        out["logical_cpus"] = _require_int(
            host["logical_cpus"], f"{path}.logical_cpus", minimum=1
        )
    return out


def validate_perf_report(
    data: Any, *, target_browser: str = "boring"
) -> dict[str, Any]:
    """Strictly validate a bench_compare.py JSON report."""
    root = _require_mapping(data, "perf")
    _require_schema_version(root, "perf")
    generated_at = _require_str(
        root.get("generated_at"), "perf.generated_at", non_empty=True
    )
    label = _require_str(root.get("label", ""), "perf.label")
    host = _validate_optional_host(root.get("host"), "perf.host")

    config = _require_mapping(root.get("config"), "perf.config")
    raw_suites = _require_list(
        config.get("suites"), "perf.config.suites", non_empty=True
    )
    suites: list[str] = []
    for idx, suite in enumerate(raw_suites):
        suite_name = _require_str(suite, f"perf.config.suites[{idx}]", non_empty=True)
        if suite_name not in VALID_PERF_SUITES:
            raise SchemaValidationError(
                f"perf.config.suites[{idx}]: unknown suite {suite_name!r}"
            )
        if suite_name not in suites:
            suites.append(suite_name)

    headless = _require_bool(config.get("headless"), "perf.config.headless")
    config_tabs: int | None = None
    if "memory" in suites or "idle_cpu" in suites or "tabs" in config:
        if "tabs" not in config:
            raise SchemaValidationError("perf.config.tabs: missing required field")
        config_tabs = _require_int(config["tabs"], "perf.config.tabs", minimum=1)

    browsers_raw = _require_mapping(root.get("browsers"), "perf.browsers")
    if not browsers_raw:
        raise SchemaValidationError("perf.browsers: must contain at least one browser")
    if target_browser not in browsers_raw:
        raise SchemaValidationError(
            f"perf.browsers: target browser {target_browser!r} not found "
            f"(available: {', '.join(sorted(str(k) for k in browsers_raw))})"
        )

    browsers: dict[str, dict[str, Any]] = {}
    for browser_key, entry_raw in browsers_raw.items():
        bkey = _require_str(browser_key, "perf.browsers.<key>", non_empty=True)
        bpath = f"perf.browsers.{bkey}"
        entry = _require_mapping(entry_raw, bpath)
        name = _require_str(entry.get("name"), f"{bpath}.name", non_empty=True)
        if name != bkey:
            raise SchemaValidationError(
                f"{bpath}.name: {name!r} does not match browser key {bkey!r}"
            )
        _require_str(entry.get("exe"), f"{bpath}.exe", non_empty=True)
        raw_ver = entry.get("version")
        version = (
            _require_str(raw_ver, f"{bpath}.version")
            if raw_ver is not None
            else "unknown"
        )

        clean_entry: dict[str, Any] = {"name": name, "version": version or "unknown"}

        if "cold_startup" in suites:
            cs = _require_mapping(entry.get("cold_startup"), f"{bpath}.cold_startup")
            cold_out: dict[str, Any] = {
                "startup_ms": _validate_summary_stats(
                    cs.get("startup_ms"), f"{bpath}.cold_startup.startup_ms"
                )
            }
            for opt in (
                "window_first_paint_ms",
                "first_page_paint_ms",
                "devtools_ready_ms",
            ):
                if opt in cs and cs[opt] is not None:
                    cold_out[opt] = _validate_summary_stats(
                        cs[opt], f"{bpath}.cold_startup.{opt}", allow_empty=True
                    )
            clean_entry["cold_startup"] = cold_out

        if "warm_startup" in suites:
            ws = _require_mapping(entry.get("warm_startup"), f"{bpath}.warm_startup")
            warm_out: dict[str, Any] = {
                "startup_ms": _validate_summary_stats(
                    ws.get("startup_ms"), f"{bpath}.warm_startup.startup_ms"
                )
            }
            for opt in (
                "window_first_paint_ms",
                "first_page_paint_ms",
                "devtools_ready_ms",
            ):
                if opt in ws and ws[opt] is not None:
                    warm_out[opt] = _validate_summary_stats(
                        ws[opt], f"{bpath}.warm_startup.{opt}", allow_empty=True
                    )
            clean_entry["warm_startup"] = warm_out

        if "memory" in suites:
            mem = _require_mapping(entry.get("memory"), f"{bpath}.memory")
            mem_tabs = _require_int(mem.get("tabs"), f"{bpath}.memory.tabs", minimum=1)
            if config_tabs is not None and mem_tabs != config_tabs:
                raise SchemaValidationError(
                    f"{bpath}.memory.tabs: {mem_tabs} disagrees with "
                    f"perf.config.tabs={config_tabs}"
                )
            mem_out: dict[str, Any] = {
                "tabs": mem_tabs,
                "private_commit_mb": _validate_summary_stats(
                    mem.get("private_commit_mb"), f"{bpath}.memory.private_commit_mb"
                ),
                "private_working_set_mb": _validate_summary_stats(
                    mem.get("private_working_set_mb"),
                    f"{bpath}.memory.private_working_set_mb",
                ),
            }
            for opt in (
                "working_set_mb",
                "mb_per_tab_commit",
                "mb_per_tab_working_set",
                "single_tab_private_commit_mb",
                "single_tab_private_working_set_mb",
                "processes",
            ):
                if opt in mem and mem[opt] is not None:
                    mem_out[opt] = _validate_summary_stats(
                        mem[opt], f"{bpath}.memory.{opt}", allow_empty=True
                    )
            clean_entry["memory"] = mem_out

        if "idle_cpu" in suites:
            cpu = _require_mapping(entry.get("idle_cpu"), f"{bpath}.idle_cpu")
            cpu_out: dict[str, Any] = {
                "idle_cpu_pct": _validate_summary_stats(
                    cpu.get("idle_cpu_pct"),
                    f"{bpath}.idle_cpu.idle_cpu_pct",
                    minimum=0.0,
                    maximum=100.0,
                )
            }
            if "tabs" in cpu and cpu["tabs"] is not None:
                cpu_out["tabs"] = _require_int(
                    cpu["tabs"], f"{bpath}.idle_cpu.tabs", minimum=1
                )
            if "window_seconds" in cpu and cpu["window_seconds"] is not None:
                cpu_out["window_seconds"] = _require_number(
                    cpu["window_seconds"],
                    f"{bpath}.idle_cpu.window_seconds",
                    strictly_positive=True,
                )
            for opt in ("idle_cpu_core_pct", "idle_cpu_time_s"):
                if opt in cpu and cpu[opt] is not None:
                    cpu_out[opt] = _validate_summary_stats(
                        cpu[opt], f"{bpath}.idle_cpu.{opt}", allow_empty=True
                    )
            clean_entry["idle_cpu"] = cpu_out

        if "workload" in suites:
            wl = _require_mapping(entry.get("workload"), f"{bpath}.workload")
            wl_out: dict[str, Any] = {
                "workload_ms": _validate_summary_stats(
                    wl.get("workload_ms"),
                    f"{bpath}.workload.workload_ms",
                    strictly_positive=True,
                ),
                "ops_per_sec": _validate_summary_stats(
                    wl.get("ops_per_sec"),
                    f"{bpath}.workload.ops_per_sec",
                    strictly_positive=True,
                ),
            }
            for opt in ("dom_ms", "json_typed_ms", "canvas_ms"):
                if opt in wl and wl[opt] is not None:
                    wl_out[opt] = _validate_summary_stats(
                        wl[opt], f"{bpath}.workload.{opt}", allow_empty=True
                    )
            clean_entry["workload"] = wl_out

        browsers[bkey] = clean_entry

    return {
        "schema_version": INPUT_SCHEMA_VERSION,
        "generated_at": generated_at,
        "label": label,
        "host": host,
        "config": {
            "suites": suites,
            "headless": headless,
            "tabs": config_tabs,
            "cold_runs": (
                _require_int(config["cold_runs"], "perf.config.cold_runs", minimum=1)
                if "cold_runs" in config and config["cold_runs"] is not None
                else None
            ),
            "warm_runs": (
                _require_int(config["warm_runs"], "perf.config.warm_runs", minimum=1)
                if "warm_runs" in config and config["warm_runs"] is not None
                else None
            ),
            "memory_runs": (
                _require_int(
                    config["memory_runs"], "perf.config.memory_runs", minimum=1
                )
                if "memory_runs" in config and config["memory_runs"] is not None
                else None
            ),
            "workload_runs": (
                _require_int(
                    config["workload_runs"], "perf.config.workload_runs", minimum=1
                )
                if "workload_runs" in config and config["workload_runs"] is not None
                else None
            ),
            "cpu_window_seconds": (
                _require_number(
                    config["cpu_window_seconds"],
                    "perf.config.cpu_window_seconds",
                    strictly_positive=True,
                )
                if "cpu_window_seconds" in config
                and config["cpu_window_seconds"] is not None
                else None
            ),
        },
        "browsers": browsers,
    }


def validate_protection_report(
    data: Any, *, target_browser: str = "boring"
) -> dict[str, Any]:
    """Strictly validate a bench_protection.py JSON report."""
    root = _require_mapping(data, "protection")
    _require_schema_version(root, "protection")
    generated_at = _require_str(
        root.get("generated_at"), "protection.generated_at", non_empty=True
    )
    mode = _require_str(root.get("mode"), "protection.mode", non_empty=True)
    label = _require_str(root.get("label", ""), "protection.label")
    host = _validate_optional_host(root.get("host"), "protection.host")

    config = _require_mapping(root.get("config"), "protection.config")
    raw_dims = _require_list(
        config.get("dimensions"), "protection.config.dimensions", non_empty=True
    )
    cfg_dims = [
        _require_str(d, f"protection.config.dimensions[{idx}]", non_empty=True)
        for idx, d in enumerate(raw_dims)
    ]
    missing_cfg = [d for d in REQUIRED_PROTECTION_DIMENSIONS if d not in cfg_dims]
    if missing_cfg:
        raise SchemaValidationError(
            f"protection.config.dimensions: missing required dimension(s): "
            f"{', '.join(missing_cfg)}"
        )

    browsers_raw = _require_mapping(root.get("browsers"), "protection.browsers")
    if not browsers_raw:
        raise SchemaValidationError(
            "protection.browsers: must contain at least one browser"
        )
    if target_browser not in browsers_raw:
        raise SchemaValidationError(
            f"protection.browsers: target browser {target_browser!r} not found "
            f"(available: {', '.join(sorted(str(k) for k in browsers_raw))})"
        )

    browsers: dict[str, dict[str, Any]] = {}
    for browser_key, entry_raw in browsers_raw.items():
        bkey = _require_str(browser_key, "protection.browsers.<key>", non_empty=True)
        bpath = f"protection.browsers.{bkey}"
        entry = _require_mapping(entry_raw, bpath)
        name = _require_str(entry.get("name"), f"{bpath}.name", non_empty=True)
        if name != bkey:
            raise SchemaValidationError(
                f"{bpath}.name: {name!r} does not match browser key {bkey!r}"
            )
        raw_ver = entry.get("version")
        version = (
            _require_str(raw_ver, f"{bpath}.version")
            if raw_ver is not None
            else "unknown"
        )
        overall_score = _require_number(
            entry.get("overall_score_pct"),
            f"{bpath}.overall_score_pct",
            minimum=0.0,
            maximum=100.0,
        )
        passed_dims = _require_int(
            entry.get("passed_dimensions"), f"{bpath}.passed_dimensions", minimum=0
        )
        total_dims = _require_int(
            entry.get("total_dimensions"), f"{bpath}.total_dimensions", minimum=1
        )
        if passed_dims > total_dims:
            raise SchemaValidationError(
                f"{bpath}: passed_dimensions ({passed_dims}) exceeds "
                f"total_dimensions ({total_dims})"
            )

        dims_raw = _require_mapping(entry.get("dimensions"), f"{bpath}.dimensions")
        dims_clean: dict[str, dict[str, Any]] = {}
        for req_dim in REQUIRED_PROTECTION_DIMENSIONS:
            if req_dim not in dims_raw:
                raise SchemaValidationError(
                    f"{bpath}.dimensions: missing required dimension {req_dim!r}"
                )

        for dim_key, dim_raw in dims_raw.items():
            dkey = _require_str(dim_key, f"{bpath}.dimensions.<key>", non_empty=True)
            dpath = f"{bpath}.dimensions.{dkey}"
            dim = _require_mapping(dim_raw, dpath)
            dim_id = _require_str(dim.get("id"), f"{dpath}.id", non_empty=True)
            if dim_id != dkey:
                raise SchemaValidationError(
                    f"{dpath}.id: {dim_id!r} does not match key {dkey!r}"
                )
            dim_name = _require_str(dim.get("name"), f"{dpath}.name", non_empty=True)
            dim_status = _require_str(
                dim.get("status"), f"{dpath}.status", non_empty=True
            )
            if dim_status not in VALID_PROTECTION_STATUSES:
                raise SchemaValidationError(
                    f"{dpath}.status: invalid status {dim_status!r}"
                )
            dim_score = _require_number(
                dim.get("score_pct"),
                f"{dpath}.score_pct",
                minimum=0.0,
                maximum=100.0,
            )
            dim_summary = _require_str(dim.get("summary"), f"{dpath}.summary")
            dim_metrics = _require_mapping(dim.get("metrics"), f"{dpath}.metrics")

            if dkey == "zero_external_requests":
                clean_flag = _require_bool(
                    dim_metrics.get("clean"), f"{dpath}.metrics.clean"
                )
                unexpected_count = _require_int(
                    dim_metrics.get("unexpected_host_count"),
                    f"{dpath}.metrics.unexpected_host_count",
                    minimum=0,
                )
                raw_hosts = _require_list(
                    dim_metrics.get("unexpected_hosts"),
                    f"{dpath}.metrics.unexpected_hosts",
                )
                unexpected_hosts = [
                    _require_str(
                        h, f"{dpath}.metrics.unexpected_hosts[{i}]", non_empty=True
                    )
                    for i, h in enumerate(raw_hosts)
                ]
                if len(unexpected_hosts) != unexpected_count:
                    raise SchemaValidationError(
                        f"{dpath}.metrics: unexpected_host_count ({unexpected_count}) "
                        f"disagrees with len(unexpected_hosts) ({len(unexpected_hosts)})"
                    )
                if clean_flag != (unexpected_count == 0):
                    raise SchemaValidationError(
                        f"{dpath}.metrics: clean ({clean_flag}) disagrees with "
                        f"unexpected_host_count ({unexpected_count})"
                    )
                raw_doh = dim_metrics.get("declared_doh_hosts", [])
                doh_hosts = [
                    _require_str(
                        h, f"{dpath}.metrics.declared_doh_hosts[{i}]", non_empty=True
                    )
                    for i, h in enumerate(
                        _require_list(raw_doh, f"{dpath}.metrics.declared_doh_hosts")
                    )
                ]
                metrics_copy: dict[str, Any] = dict(dim_metrics)
                metrics_copy["clean"] = clean_flag
                metrics_copy["unexpected_host_count"] = unexpected_count
                metrics_copy["unexpected_hosts"] = unexpected_hosts
                metrics_copy["declared_doh_hosts"] = doh_hosts
            else:
                metrics_copy = dict(dim_metrics)

            dims_clean[dkey] = {
                "id": dim_id,
                "name": dim_name,
                "status": dim_status,
                "score_pct": dim_score,
                "summary": dim_summary,
                "metrics": metrics_copy,
            }

        actual_total = len(dims_clean)
        actual_passed = sum(1 for d in dims_clean.values() if d["status"] == "pass")
        if total_dims != actual_total:
            raise SchemaValidationError(
                f"{bpath}.total_dimensions: {total_dims} disagrees with "
                f"dimensions count {actual_total}"
            )
        if passed_dims != actual_passed:
            raise SchemaValidationError(
                f"{bpath}.passed_dimensions: {passed_dims} disagrees with "
                f"passing dimensions count {actual_passed}"
            )
        expected_overall = round(
            sum(d["score_pct"] for d in dims_clean.values()) / actual_total, 1
        )
        if abs(overall_score - expected_overall) > 0.15:
            raise SchemaValidationError(
                f"{bpath}.overall_score_pct: {overall_score} disagrees with "
                f"computed mean {expected_overall}"
            )

        browsers[bkey] = {
            "name": name,
            "version": version or "unknown",
            "overall_score_pct": overall_score,
            "passed_dimensions": passed_dims,
            "total_dimensions": total_dims,
            "dimensions": dims_clean,
        }

    return {
        "schema_version": INPUT_SCHEMA_VERSION,
        "generated_at": generated_at,
        "mode": mode,
        "label": label,
        "host": host,
        "config": {
            "dimensions": cfg_dims,
            "ad_fixtures": (
                _require_int(
                    config["ad_fixtures"], "protection.config.ad_fixtures", minimum=1
                )
                if "ad_fixtures" in config and config["ad_fixtures"] is not None
                else None
            ),
            "tracking_params": (
                _require_int(
                    config["tracking_params"],
                    "protection.config.tracking_params",
                    minimum=1,
                )
                if "tracking_params" in config and config["tracking_params"] is not None
                else None
            ),
            "cookie_banners": (
                _require_int(
                    config["cookie_banners"],
                    "protection.config.cookie_banners",
                    minimum=1,
                )
                if "cookie_banners" in config and config["cookie_banners"] is not None
                else None
            ),
        },
        "browsers": browsers,
    }


def validate_compat_report(data: Any) -> dict[str, Any]:
    """Strictly validate a compat_matrix.py JSON report."""
    root = _require_mapping(data, "compat")
    _require_schema_version(root, "compat")
    generated_at = _require_str(
        root.get("generated_at"), "compat.generated_at", non_empty=True
    )
    mode = _require_str(root.get("mode"), "compat.mode", non_empty=True)
    label = _require_str(root.get("label", ""), "compat.label")

    browser_raw = _require_mapping(root.get("browser"), "compat.browser")
    _require_str(browser_raw.get("exe"), "compat.browser.exe", non_empty=True)
    browser_meta: dict[str, Any] = {}
    for key in ("platform", "machine", "python"):
        if key in browser_raw and browser_raw[key] is not None:
            browser_meta[key] = _require_str(browser_raw[key], f"compat.browser.{key}")

    summary = _require_mapping(root.get("summary"), "compat.summary")
    total = _require_int(summary.get("total"), "compat.summary.total", minimum=1)
    passed = _require_int(summary.get("passed"), "compat.summary.passed", minimum=0)
    warned = _require_int(summary.get("warned"), "compat.summary.warned", minimum=0)
    failed = _require_int(summary.get("failed"), "compat.summary.failed", minimum=0)
    skipped = _require_int(summary.get("skipped"), "compat.summary.skipped", minimum=0)
    pass_rate = _require_number(
        summary.get("pass_rate_pct"),
        "compat.summary.pass_rate_pct",
        minimum=0.0,
        maximum=100.0,
    )
    overall_ok = _require_bool(summary.get("overall_ok"), "compat.summary.overall_ok")

    raw_checks = _require_list(root.get("checks"), "compat.checks", non_empty=True)
    seen_ids: set[str] = set()
    checks: list[dict[str, Any]] = []
    counts = {"pass": 0, "warn": 0, "fail": 0, "skip": 0}
    for idx, chk_raw in enumerate(raw_checks):
        cpath = f"compat.checks[{idx}]"
        chk = _require_mapping(chk_raw, cpath)
        cid = _require_str(chk.get("id"), f"{cpath}.id", non_empty=True)
        if cid in seen_ids:
            raise SchemaValidationError(f"{cpath}.id: duplicate check id {cid!r}")
        seen_ids.add(cid)
        cname = _require_str(chk.get("name"), f"{cpath}.name", non_empty=True)
        category = _require_str(
            chk.get("category"), f"{cpath}.category", non_empty=True
        )
        status = _require_str(chk.get("status"), f"{cpath}.status", non_empty=True)
        if status not in VALID_COMPAT_STATUSES:
            raise SchemaValidationError(f"{cpath}.status: invalid status {status!r}")
        duration_ms = _require_number(
            chk.get("duration_ms"), f"{cpath}.duration_ms", minimum=0.0
        )
        chk_summary = _require_str(chk.get("summary"), f"{cpath}.summary")
        raw_notes = chk.get("notes", [])
        notes = [
            _require_str(note, f"{cpath}.notes[{ni}]")
            for ni, note in enumerate(_require_list(raw_notes, f"{cpath}.notes"))
        ]
        counts[status] += 1
        checks.append(
            {
                "id": cid,
                "name": cname,
                "category": category,
                "status": status,
                "duration_ms": duration_ms,
                "summary": chk_summary,
                "notes": notes,
            }
        )

    if total != len(checks):
        raise SchemaValidationError(
            f"compat.summary.total ({total}) disagrees with len(checks) ({len(checks)})"
        )
    if (
        passed != counts["pass"]
        or warned != counts["warn"]
        or failed != counts["fail"]
        or skipped != counts["skip"]
    ):
        raise SchemaValidationError(
            "compat.summary counts disagree with check statuses "
            f"(summary: pass={passed}, warn={warned}, fail={failed}, skip={skipped}; "
            f"actual: {counts})"
        )
    if overall_ok != (failed == 0):
        raise SchemaValidationError(
            f"compat.summary.overall_ok ({overall_ok}) disagrees with failed={failed}"
        )
    executed = total - skipped
    expected_rate = round((passed / executed) * 100.0, 1) if executed > 0 else 0.0
    if abs(pass_rate - expected_rate) > 0.15:
        raise SchemaValidationError(
            f"compat.summary.pass_rate_pct ({pass_rate}) disagrees with "
            f"computed rate ({expected_rate})"
        )

    return {
        "schema_version": INPUT_SCHEMA_VERSION,
        "generated_at": generated_at,
        "mode": mode,
        "label": label,
        "browser": browser_meta,
        "summary": {
            "total": total,
            "passed": passed,
            "warned": warned,
            "failed": failed,
            "skipped": skipped,
            "pass_rate_pct": pass_rate,
            "overall_ok": overall_ok,
        },
        "checks": checks,
    }


def validate_scam_report(data: Any) -> dict[str, Any]:
    """Strictly validate a bench_scam.py JSON report."""
    root = _require_mapping(data, "scam")
    _require_schema_version(root, "scam")
    generated_at = _require_str(
        root.get("generated_at"), "scam.generated_at", non_empty=True
    )
    mode = _require_str(root.get("mode"), "scam.mode", non_empty=True)
    label = _require_str(root.get("label", ""), "scam.label")
    host = _validate_optional_host(root.get("host"), "scam.host")

    corpus_raw = _require_mapping(root.get("corpus"), "scam.corpus")
    corpus_file_raw = _require_str(
        corpus_raw.get("file"), "scam.corpus.file", non_empty=True
    )
    corpus_file = Path(corpus_file_raw).name or corpus_file_raw
    corpus_ver = _require_int(
        corpus_raw.get("schema_version"), "scam.corpus.schema_version", minimum=1
    )
    corpus_vec_count = _require_int(
        corpus_raw.get("vector_count"), "scam.corpus.vector_count", minimum=1
    )

    thresholds_raw = _require_mapping(root.get("thresholds"), "scam.thresholds")
    thresh_min_recall = _require_number(
        thresholds_raw.get("min_recall_pct"),
        "scam.thresholds.min_recall_pct",
        minimum=0.0,
        maximum=100.0,
    )
    thresh_max_fp = _require_number(
        thresholds_raw.get("max_fp_pct"),
        "scam.thresholds.max_fp_pct",
        strictly_positive=True,
        maximum=100.0,
    )

    vectors_raw = _require_mapping(root.get("vectors"), "scam.vectors")
    if not vectors_raw:
        raise SchemaValidationError("scam.vectors: must contain at least one vector")
    if len(vectors_raw) != corpus_vec_count:
        raise SchemaValidationError(
            f"scam.corpus.vector_count ({corpus_vec_count}) disagrees with "
            f"len(scam.vectors) ({len(vectors_raw)})"
        )

    vectors_clean: dict[str, dict[str, Any]] = {}
    sum_tp = 0
    sum_fn = 0
    sum_fp = 0
    sum_tn = 0
    sum_skipped = 0
    evaluated_vectors = 0

    for vec_key, vec_raw in vectors_raw.items():
        vkey = _require_str(vec_key, "scam.vectors.<key>", non_empty=True)
        vpath = f"scam.vectors.{vkey}"
        vec = _require_mapping(vec_raw, vpath)
        vid = _require_str(vec.get("id"), f"{vpath}.id", non_empty=True)
        if vid != vkey:
            raise SchemaValidationError(
                f"{vpath}.id: {vid!r} does not match vector key {vkey!r}"
            )
        vname = _require_str(vec.get("name"), f"{vpath}.name", non_empty=True)
        vengine = _require_str(vec.get("engine"), f"{vpath}.engine", non_empty=True)

        cm = _require_mapping(vec.get("confusion_matrix"), f"{vpath}.confusion_matrix")
        tp = _require_int(cm.get("tp"), f"{vpath}.confusion_matrix.tp", minimum=0)
        fn = _require_int(cm.get("fn"), f"{vpath}.confusion_matrix.fn", minimum=0)
        fp = _require_int(cm.get("fp"), f"{vpath}.confusion_matrix.fp", minimum=0)
        tn = _require_int(cm.get("tn"), f"{vpath}.confusion_matrix.tn", minimum=0)

        scam_total = _require_int(
            vec.get("scam_total"), f"{vpath}.scam_total", minimum=1
        )
        benign_total = _require_int(
            vec.get("benign_total"), f"{vpath}.benign_total", minimum=1
        )
        if tp + fn != scam_total:
            raise SchemaValidationError(
                f"{vpath}.scam_total ({scam_total}) disagrees with tp+fn ({tp + fn})"
            )
        if fp + tn != benign_total:
            raise SchemaValidationError(
                f"{vpath}.benign_total ({benign_total}) disagrees with fp+tn ({fp + tn})"
            )

        v_recall = _require_number(
            vec.get("recall_pct"),
            f"{vpath}.recall_pct",
            minimum=0.0,
            maximum=100.0,
        )
        v_fp_pct = _require_number(
            vec.get("fp_pct"),
            f"{vpath}.fp_pct",
            minimum=0.0,
            maximum=100.0,
        )
        expected_v_recall = round((tp / scam_total) * 100.0, 2)
        if abs(v_recall - expected_v_recall) > 0.05:
            raise SchemaValidationError(
                f"{vpath}.recall_pct ({v_recall}) disagrees with computed "
                f"recall ({expected_v_recall})"
            )
        expected_v_fp = round((fp / benign_total) * 100.0, 4)
        if abs(v_fp_pct - expected_v_fp) > 0.01:
            raise SchemaValidationError(
                f"{vpath}.fp_pct ({v_fp_pct}) disagrees with computed "
                f"fp_pct ({expected_v_fp})"
            )

        v_skipped = _require_int(
            vec.get("skipped_cases", 0), f"{vpath}.skipped_cases", minimum=0
        )

        sum_tp += tp
        sum_fn += fn
        sum_fp += fp
        sum_tn += tn
        sum_skipped += v_skipped
        evaluated_vectors += 1

        vectors_clean[vkey] = {
            "id": vid,
            "name": vname,
            "engine": vengine,
            "confusion_matrix": {"tp": tp, "fn": fn, "fp": fp, "tn": tn},
            "scam_total": scam_total,
            "benign_total": benign_total,
            "recall_pct": v_recall,
            "fp_pct": v_fp_pct,
            "skipped_cases": v_skipped,
        }

    summary_raw = _require_mapping(root.get("summary"), "scam.summary")
    total_vectors = _require_int(
        summary_raw.get("total_vectors"), "scam.summary.total_vectors", minimum=1
    )
    eval_vectors_reported = _require_int(
        summary_raw.get("evaluated_vectors"),
        "scam.summary.evaluated_vectors",
        minimum=1,
    )
    if total_vectors != len(vectors_clean):
        raise SchemaValidationError(
            f"scam.summary.total_vectors ({total_vectors}) disagrees with "
            f"len(vectors) ({len(vectors_clean)})"
        )
    if eval_vectors_reported != evaluated_vectors:
        raise SchemaValidationError(
            f"scam.summary.evaluated_vectors ({eval_vectors_reported}) disagrees "
            f"with evaluated vectors ({evaluated_vectors})"
        )

    tp_rep = _require_int(summary_raw.get("tp"), "scam.summary.tp", minimum=0)
    fn_rep = _require_int(summary_raw.get("fn"), "scam.summary.fn", minimum=0)
    fp_rep = _require_int(summary_raw.get("fp"), "scam.summary.fp", minimum=0)
    tn_rep = _require_int(summary_raw.get("tn"), "scam.summary.tn", minimum=0)
    total_scam = _require_int(
        summary_raw.get("total_scam"), "scam.summary.total_scam", minimum=1
    )
    total_benign = _require_int(
        summary_raw.get("total_benign"), "scam.summary.total_benign", minimum=1
    )
    if (tp_rep, fn_rep, fp_rep, tn_rep) != (sum_tp, sum_fn, sum_fp, sum_tn):
        raise SchemaValidationError(
            "scam.summary confusion totals disagree with per-vector totals "
            f"(summary: tp={tp_rep}, fn={fn_rep}, fp={fp_rep}, tn={tn_rep}; "
            f"actual: tp={sum_tp}, fn={sum_fn}, fp={sum_fp}, tn={sum_tn})"
        )
    if total_scam != sum_tp + sum_fn:
        raise SchemaValidationError(
            f"scam.summary.total_scam ({total_scam}) disagrees with tp+fn "
            f"({sum_tp + sum_fn})"
        )
    if total_benign != sum_fp + sum_tn:
        raise SchemaValidationError(
            f"scam.summary.total_benign ({total_benign}) disagrees with fp+tn "
            f"({sum_fp + sum_tn})"
        )

    recall_pct = _require_number(
        summary_raw.get("recall_pct"),
        "scam.summary.recall_pct",
        minimum=0.0,
        maximum=100.0,
    )
    fp_pct = _require_number(
        summary_raw.get("fp_pct"),
        "scam.summary.fp_pct",
        minimum=0.0,
        maximum=100.0,
    )
    expected_recall = round((sum_tp / total_scam) * 100.0, 2)
    if abs(recall_pct - expected_recall) > 0.05:
        raise SchemaValidationError(
            f"scam.summary.recall_pct ({recall_pct}) disagrees with computed "
            f"recall ({expected_recall})"
        )
    expected_fp = round((sum_fp / total_benign) * 100.0, 4)
    if abs(fp_pct - expected_fp) > 0.01:
        raise SchemaValidationError(
            f"scam.summary.fp_pct ({fp_pct}) disagrees with computed "
            f"fp_pct ({expected_fp})"
        )

    adv_total = _require_int(
        summary_raw.get("adversarial_total"),
        "scam.summary.adversarial_total",
        minimum=0,
    )
    adv_passed = _require_int(
        summary_raw.get("adversarial_passed"),
        "scam.summary.adversarial_passed",
        minimum=0,
    )
    if adv_passed > adv_total:
        raise SchemaValidationError(
            f"scam.summary.adversarial_passed ({adv_passed}) exceeds "
            f"adversarial_total ({adv_total})"
        )
    adv_rate = _require_number(
        summary_raw.get("adversarial_pass_rate_pct"),
        "scam.summary.adversarial_pass_rate_pct",
        minimum=0.0,
        maximum=100.0,
    )
    expected_adv = round((adv_passed / adv_total) * 100.0, 2) if adv_total > 0 else 0.0
    if abs(adv_rate - expected_adv) > 0.05:
        raise SchemaValidationError(
            f"scam.summary.adversarial_pass_rate_pct ({adv_rate}) disagrees with "
            f"computed rate ({expected_adv})"
        )

    skipped_cap = _require_int(
        summary_raw.get("skipped_capability_cases", 0),
        "scam.summary.skipped_capability_cases",
        minimum=0,
    )
    if skipped_cap != sum_skipped:
        raise SchemaValidationError(
            f"scam.summary.skipped_capability_cases ({skipped_cap}) disagrees "
            f"with per-vector skipped sum ({sum_skipped})"
        )

    passed_flag = _require_bool(summary_raw.get("passed"), "scam.summary.passed")
    expected_passed = (recall_pct >= thresh_min_recall - 1e-9) and (
        fp_pct < thresh_max_fp - 1e-12
    )
    if passed_flag != expected_passed:
        raise SchemaValidationError(
            f"scam.summary.passed ({passed_flag}) disagrees with threshold "
            f"evaluation ({expected_passed})"
        )

    # Cross-check top-level convenience mirrors if present so tampering fails.
    if "recall_pct" in root:
        top_recall = _require_number(
            root["recall_pct"], "scam.recall_pct", minimum=0.0, maximum=100.0
        )
        if abs(top_recall - recall_pct) > 1e-6:
            raise SchemaValidationError(
                f"scam.recall_pct ({top_recall}) disagrees with summary ({recall_pct})"
            )
    if "fp_pct" in root:
        top_fp = _require_number(
            root["fp_pct"], "scam.fp_pct", minimum=0.0, maximum=100.0
        )
        if abs(top_fp - fp_pct) > 1e-6:
            raise SchemaValidationError(
                f"scam.fp_pct ({top_fp}) disagrees with summary ({fp_pct})"
            )
    if "adversarial_pass_rate_pct" in root:
        top_adv = _require_number(
            root["adversarial_pass_rate_pct"],
            "scam.adversarial_pass_rate_pct",
            minimum=0.0,
            maximum=100.0,
        )
        if abs(top_adv - adv_rate) > 1e-6:
            raise SchemaValidationError(
                f"scam.adversarial_pass_rate_pct ({top_adv}) disagrees with "
                f"summary ({adv_rate})"
            )
    if "passed" in root:
        top_passed = _require_bool(root["passed"], "scam.passed")
        if top_passed != passed_flag:
            raise SchemaValidationError(
                f"scam.passed ({top_passed}) disagrees with summary ({passed_flag})"
            )

    capabilities_clean: dict[str, dict[str, Any]] = {}
    raw_caps = root.get("capabilities")
    if raw_caps is not None:
        caps_map = _require_mapping(raw_caps, "scam.capabilities")
        for cap_key, cap_raw in caps_map.items():
            ckey = _require_str(cap_key, "scam.capabilities.<key>", non_empty=True)
            cpath = f"scam.capabilities.{ckey}"
            cap = _require_mapping(cap_raw, cpath)
            capabilities_clean[ckey] = {
                "available": _require_bool(cap.get("available"), f"{cpath}.available"),
                "evaluated_cases": _require_int(
                    cap.get("evaluated_cases", 0),
                    f"{cpath}.evaluated_cases",
                    minimum=0,
                ),
                "skipped_cases": _require_int(
                    cap.get("skipped_cases", 0),
                    f"{cpath}.skipped_cases",
                    minimum=0,
                ),
                "detail": _require_str(cap.get("detail", ""), f"{cpath}.detail"),
            }

    return {
        "schema_version": INPUT_SCHEMA_VERSION,
        "generated_at": generated_at,
        "mode": mode,
        "label": label,
        "host": host,
        "corpus": {
            "file": corpus_file,
            "schema_version": corpus_ver,
            "vector_count": corpus_vec_count,
        },
        "thresholds": {
            "min_recall_pct": thresh_min_recall,
            "max_fp_pct": thresh_max_fp,
        },
        "capabilities": capabilities_clean,
        "summary": {
            "total_vectors": total_vectors,
            "evaluated_vectors": evaluated_vectors,
            "total_scam": total_scam,
            "total_benign": total_benign,
            "tp": sum_tp,
            "fn": sum_fn,
            "fp": sum_fp,
            "tn": sum_tn,
            "recall_pct": recall_pct,
            "fp_pct": fp_pct,
            "adversarial_total": adv_total,
            "adversarial_passed": adv_passed,
            "adversarial_pass_rate_pct": adv_rate,
            "skipped_capability_cases": skipped_cap,
            "passed": passed_flag,
        },
        "recall_pct": recall_pct,
        "fp_pct": fp_pct,
        "adversarial_pass_rate_pct": adv_rate,
        "passed": passed_flag,
        "vectors": vectors_clean,
    }


def load_json_artifact(path: Path, kind: str) -> Any:
    """Read and parse a JSON artifact from disk, failing cleanly on errors."""
    if not path.is_file():
        raise SchemaValidationError(f"{kind}: artifact file not found: {path}")
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SchemaValidationError(f"{kind}: unable to read {path}: {exc}") from exc
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SchemaValidationError(
            f"{kind}: malformed JSON in {path} (line {exc.lineno}, col {exc.colno}): "
            f"{exc.msg}"
        ) from exc


# ---------------------------------------------------------------------------
# Phase 0 target evaluation
# ---------------------------------------------------------------------------


def pct_delta_vs_baseline(target_val: float, baseline_val: float) -> float | None:
    """Percentage delta of target relative to baseline: (target - base) / base * 100.

    Negative means target is lower (faster startup, less memory, lower CPU).
    Positive means target is higher (slower startup, more memory, higher ops/s).
    """
    if baseline_val == 0.0:
        return None
    return round(((target_val - baseline_val) / baseline_val) * 100.0, 2)


def _fmt_signed_pct(delta: float | None) -> str:
    if delta is None:
        return "n/a"
    return f"{delta:+.2f}%"


def _fmt_signed_val(delta: float, unit: str, digits: int = 1) -> str:
    return f"{delta:+.{digits}f} {unit}"


def _evaluate_relative_perf_target(
    *,
    target_id: str,
    name: str,
    perf: Mapping[str, Any] | None,
    suite_name: str,
    metric_key: str,
    unit: str,
    digits: int,
    max_delta_pct: float,
    target_browser: str,
    baseline_browser: str,
) -> TargetEvaluation:
    thresh_str = "0.0%" if abs(max_delta_pct) < 1e-9 else f"{max_delta_pct:+.1f}%"
    req_label = f"<= {thresh_str} vs {baseline_browser}"
    if perf is None:
        return TargetEvaluation(
            id=target_id,
            category="Performance",
            name=name,
            status="not_measured",
            measured="not measured",
            target=req_label,
            detail="Performance artifact (--perf) not provided.",
        )

    suites = perf["config"]["suites"]
    if suite_name not in suites:
        return TargetEvaluation(
            id=target_id,
            category="Performance",
            name=name,
            status="not_measured",
            measured="not measured",
            target=req_label,
            detail=f"Suite {suite_name!r} was not run in the performance artifact.",
        )

    browsers = perf["browsers"]
    t_val = float(browsers[target_browser][suite_name][metric_key]["median"])
    if baseline_browser not in browsers:
        return TargetEvaluation(
            id=target_id,
            category="Performance",
            name=name,
            status="not_measured",
            measured=f"{t_val:.{digits}f} {unit} (no {baseline_browser} baseline)",
            target=req_label,
            detail=f"Baseline browser {baseline_browser!r} is absent from --perf.",
        )

    b_val = float(browsers[baseline_browser][suite_name][metric_key]["median"])
    delta_pct = pct_delta_vs_baseline(t_val, b_val)
    if delta_pct is None:
        return TargetEvaluation(
            id=target_id,
            category="Performance",
            name=name,
            status="not_measured",
            measured=f"{t_val:.{digits}f} {unit} vs {b_val:.{digits}f} {unit}",
            target=req_label,
            detail=f"Baseline browser {baseline_browser!r} reported 0 {unit}.",
        )

    abs_diff = t_val - b_val
    passed = delta_pct <= max_delta_pct + 1e-9
    return TargetEvaluation(
        id=target_id,
        category="Performance",
        name=name,
        status="pass" if passed else "fail",
        measured=(
            f"{t_val:.{digits}f} {unit} vs {b_val:.{digits}f} {unit} "
            f"({_fmt_signed_pct(delta_pct)})"
        ),
        target=req_label,
        detail=(
            f"{target_browser} is {_fmt_signed_val(abs_diff, unit, digits)} "
            f"({_fmt_signed_pct(delta_pct)}) relative to {baseline_browser}."
        ),
    )


def evaluate_scorecard(
    perf: Mapping[str, Any] | None,
    protection: Mapping[str, Any] | None,
    compat: Mapping[str, Any] | None,
    *,
    scam: Mapping[str, Any] | None = None,
    target_browser: str = "boring",
    baseline_browser: str = "chrome",
    targets: ScorecardTargets | None = None,
    title: str = "",
    label: str = "",
    source_names: Mapping[str, str] | None = None,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Evaluate validated artifacts against Phase 0 and Release 6 engineering targets."""
    if targets is None:
        targets = ScorecardTargets()
    evaluations: list[TargetEvaluation] = []

    # 1. Cold startup delta vs Chrome
    evaluations.append(
        _evaluate_relative_perf_target(
            target_id="cold_startup_vs_chrome",
            name="Cold startup median vs Chrome",
            perf=perf,
            suite_name="cold_startup",
            metric_key="startup_ms",
            unit="ms",
            digits=1,
            max_delta_pct=targets.max_cold_startup_delta_pct,
            target_browser=target_browser,
            baseline_browser=baseline_browser,
        )
    )

    # 2. Warm startup delta vs Chrome
    evaluations.append(
        _evaluate_relative_perf_target(
            target_id="warm_startup_vs_chrome",
            name="Warm startup median vs Chrome",
            perf=perf,
            suite_name="warm_startup",
            metric_key="startup_ms",
            unit="ms",
            digits=1,
            max_delta_pct=targets.max_warm_startup_delta_pct,
            target_browser=target_browser,
            baseline_browser=baseline_browser,
        )
    )

    # 3 & 4. Multi-tab memory deltas vs Chrome (tab count read directly from artifact)
    mem_tabs = (
        perf["browsers"][target_browser]["memory"]["tabs"]
        if perf is not None and "memory" in perf["config"]["suites"]
        else None
    )
    tab_prefix = f"{mem_tabs}-tab" if mem_tabs is not None else "Multi-tab"
    evaluations.append(
        _evaluate_relative_perf_target(
            target_id="memory_commit_vs_chrome",
            name=f"{tab_prefix} private commit vs Chrome",
            perf=perf,
            suite_name="memory",
            metric_key="private_commit_mb",
            unit="MB",
            digits=1,
            max_delta_pct=targets.max_memory_commit_delta_pct,
            target_browser=target_browser,
            baseline_browser=baseline_browser,
        )
    )
    evaluations.append(
        _evaluate_relative_perf_target(
            target_id="memory_working_set_vs_chrome",
            name=f"{tab_prefix} private working set vs Chrome",
            perf=perf,
            suite_name="memory",
            metric_key="private_working_set_mb",
            unit="MB",
            digits=1,
            max_delta_pct=targets.max_memory_working_set_delta_pct,
            target_browser=target_browser,
            baseline_browser=baseline_browser,
        )
    )

    # 5. Idle CPU < 1.0%
    idle_req = f"< {targets.max_idle_cpu_pct:.1f}%"
    if perf is None:
        evaluations.append(
            TargetEvaluation(
                id="idle_cpu",
                category="Performance",
                name="Idle CPU (median)",
                status="not_measured",
                measured="not measured",
                target=idle_req,
                detail="Performance artifact (--perf) not provided.",
            )
        )
    elif "idle_cpu" not in perf["config"]["suites"]:
        evaluations.append(
            TargetEvaluation(
                id="idle_cpu",
                category="Performance",
                name="Idle CPU (median)",
                status="not_measured",
                measured="not measured",
                target=idle_req,
                detail="Suite 'idle_cpu' was not run in the performance artifact.",
            )
        )
    else:
        cpu_entry = perf["browsers"][target_browser]["idle_cpu"]
        idle_pct = float(cpu_entry["idle_cpu_pct"]["median"])
        idle_pass = idle_pct < targets.max_idle_cpu_pct
        win_s = cpu_entry.get("window_seconds")
        win_note = f" over {win_s:g}s window" if win_s is not None else ""
        tabs_note = f" across {cpu_entry['tabs']} tabs" if "tabs" in cpu_entry else ""
        evaluations.append(
            TargetEvaluation(
                id="idle_cpu",
                category="Performance",
                name="Idle CPU (median)",
                status="pass" if idle_pass else "fail",
                measured=f"{idle_pct:.2f}%",
                target=idle_req,
                detail=f"{target_browser} settled at {idle_pct:.3f}% host CPU{tabs_note}{win_note}.",
            )
        )

    # 6. Compatibility 100%
    compat_req = (
        f"{targets.min_compat_pass_rate_pct:.0f}% pass (0 fail, 0 warn, 0 skip)"
    )
    if compat is None:
        evaluations.append(
            TargetEvaluation(
                id="compat_pass_rate",
                category="Compatibility",
                name="Website compatibility matrix",
                status="not_measured",
                measured="not measured",
                target=compat_req,
                detail="Compatibility artifact (--compat) not provided.",
            )
        )
    else:
        csum = compat["summary"]
        compat_pass = (
            csum["overall_ok"]
            and csum["failed"] == 0
            and csum["warned"] == 0
            and csum["skipped"] == 0
            and csum["pass_rate_pct"] >= targets.min_compat_pass_rate_pct - 1e-9
        )
        evaluations.append(
            TargetEvaluation(
                id="compat_pass_rate",
                category="Compatibility",
                name="Website compatibility matrix",
                status="pass" if compat_pass else "fail",
                measured=(
                    f"{csum['passed']}/{csum['total']} ({csum['pass_rate_pct']:.1f}%)"
                ),
                target=compat_req,
                detail=(
                    f"{csum['passed']} passed, {csum['warned']} warned, "
                    f"{csum['failed']} failed, {csum['skipped']} skipped."
                ),
            )
        )

    # 7 & 8. Protection 100% + 0 unexpected external hosts
    prot_req = f"{targets.min_protection_score_pct:.0f}% (all dimensions pass)"
    zero_req = f"<= {targets.max_unexpected_external_hosts} unexpected external hosts"
    if protection is None:
        evaluations.append(
            TargetEvaluation(
                id="protection_overall",
                category="Privacy & Protection",
                name="Protection effectiveness score",
                status="not_measured",
                measured="not measured",
                target=prot_req,
                detail="Protection artifact (--protection) not provided.",
            )
        )
        evaluations.append(
            TargetEvaluation(
                id="zero_unexpected_external_hosts",
                category="Privacy & Protection",
                name="Zero unexpected external hosts",
                status="not_measured",
                measured="not measured",
                target=zero_req,
                detail="Protection artifact (--protection) not provided.",
            )
        )
    else:
        p_entry = protection["browsers"][target_browser]
        p_score = float(p_entry["overall_score_pct"])
        p_passed = int(p_entry["passed_dimensions"])
        p_total = int(p_entry["total_dimensions"])
        prot_pass = (
            p_score >= targets.min_protection_score_pct - 1e-9 and p_passed == p_total
        )
        evaluations.append(
            TargetEvaluation(
                id="protection_overall",
                category="Privacy & Protection",
                name="Protection effectiveness score",
                status="pass" if prot_pass else "fail",
                measured=f"{p_score:.1f}% ({p_passed}/{p_total} pass)",
                target=prot_req,
                detail=f"{target_browser} passed {p_passed} of {p_total} protection dimensions.",
            )
        )

        net_dim = p_entry["dimensions"]["zero_external_requests"]
        net_m = net_dim["metrics"]
        unexpected_cnt = int(net_m["unexpected_host_count"])
        unexpected_hosts = list(net_m["unexpected_hosts"])
        zero_pass = (
            net_dim["status"] == "pass"
            and net_m["clean"] is True
            and unexpected_cnt <= targets.max_unexpected_external_hosts
        )
        if unexpected_cnt == 0:
            zero_detail = (
                "0 unexpected external hosts contacted or resolved in net log."
            )
        else:
            preview = ", ".join(unexpected_hosts[:5])
            if len(unexpected_hosts) > 5:
                preview += f" (+{len(unexpected_hosts) - 5} more)"
            zero_detail = f"Observed {unexpected_cnt} unexpected host(s): {preview}"
        evaluations.append(
            TargetEvaluation(
                id="zero_unexpected_external_hosts",
                category="Privacy & Protection",
                name="Zero unexpected external hosts",
                status="pass" if zero_pass else "fail",
                measured=f"{unexpected_cnt} unexpected host(s)",
                target=zero_req,
                detail=zero_detail,
            )
        )

    # 9 & 10. Optional 4th Pillar: Scam Shield (Recall >= 95%, FP < 0.1%)
    if scam is not None:
        ssum = scam["summary"]
        s_recall = float(ssum["recall_pct"])
        s_fp_pct = float(ssum["fp_pct"])
        s_tp = int(ssum["tp"])
        s_total_scam = int(ssum["total_scam"])
        s_fp = int(ssum["fp"])
        s_total_benign = int(ssum["total_benign"])
        s_eval_vecs = int(ssum["evaluated_vectors"])
        s_tot_vecs = int(ssum["total_vectors"])
        s_adv_rate = float(ssum["adversarial_pass_rate_pct"])
        s_adv_passed = int(ssum["adversarial_passed"])
        s_adv_total = int(ssum["adversarial_total"])
        s_skipped = int(ssum.get("skipped_capability_cases", 0))

        recall_pass = s_recall >= targets.min_scam_recall_pct - 1e-9
        fp_pass = s_fp_pct < targets.max_scam_fp_pct - 1e-12
        skip_note = (
            f"; {s_skipped} optional v5 capability-gated case(s) skipped"
            if s_skipped > 0
            else ""
        )
        evaluations.append(
            TargetEvaluation(
                id="scam_shield_recall",
                category="Scam Shield",
                name="Scam Shield recall",
                status="pass" if recall_pass else "fail",
                measured=f"{s_recall:.2f}% ({s_tp}/{s_total_scam})",
                target=f">= {targets.min_scam_recall_pct:.1f}%",
                detail=(
                    f"{s_eval_vecs}/{s_tot_vecs} vectors evaluated; adversarial "
                    f"evasion pass rate {s_adv_rate:.2f}% "
                    f"({s_adv_passed}/{s_adv_total}){skip_note}."
                ),
            )
        )
        evaluations.append(
            TargetEvaluation(
                id="scam_shield_false_positive_rate",
                category="Scam Shield",
                name="Scam Shield false-positive rate",
                status="pass" if fp_pass else "fail",
                measured=f"{s_fp_pct:.4f}% ({s_fp}/{s_total_benign})",
                target=f"< {targets.max_scam_fp_pct:g}%",
                detail=(
                    f"{s_fp} false positive(s) across {s_total_benign} benign cases."
                ),
            )
        )

    passed_count = sum(1 for ev in evaluations if ev.status == "pass")
    failed_count = sum(1 for ev in evaluations if ev.status == "fail")
    unmeasured_count = sum(1 for ev in evaluations if ev.status == "not_measured")
    if failed_count > 0:
        verdict = "FAIL"
    elif unmeasured_count > 0:
        verdict = "INCOMPLETE"
    else:
        verdict = "PASS"

    target_version = "unknown"
    if perf is not None:
        target_version = perf["browsers"][target_browser]["version"]
    elif protection is not None:
        target_version = protection["browsers"][target_browser]["version"]

    host_meta: dict[str, Any] = {}
    if perf is not None and perf.get("host"):
        host_meta = dict(perf["host"])
    elif protection is not None and protection.get("host"):
        host_meta = dict(protection["host"])
    elif compat is not None and compat.get("browser"):
        host_meta = dict(compat["browser"])
    elif scam is not None and scam.get("host"):
        host_meta = dict(scam["host"])

    effective_title = title.strip() or "Boring Browser Public Engineering Scorecard"
    effective_label = label.strip()
    if not effective_label:
        labels = [
            src.get("label", "")
            for src in (perf, protection, compat, scam)
            if src is not None and src.get("label")
        ]
        effective_label = ", ".join(dict.fromkeys(labels))

    provenance: dict[str, dict[str, str]] = {}
    src_map = source_names or {}
    for kind, payload in (
        ("perf", perf),
        ("protection", protection),
        ("compat", compat),
        ("scam", scam),
    ):
        if payload is not None:
            mode_str = (
                ("headless" if payload["config"]["headless"] else "headful")
                if kind == "perf"
                else str(payload.get("mode", "headless"))
            )
            provenance[kind] = {
                "file": src_map.get(kind, f"{kind}.json"),
                "label": str(payload.get("label", "")),
                "mode": mode_str,
                "generated_at": str(payload.get("generated_at", "")),
            }

    return {
        "schema_version": SCORECARD_SCHEMA_VERSION,
        "generated_at": generated_at or datetime.now(UTC).isoformat(timespec="seconds"),
        "title": effective_title,
        "label": effective_label,
        "target_browser": target_browser,
        "target_version": target_version,
        "baseline_browser": baseline_browser,
        "host": host_meta,
        "verdict": verdict,
        "summary": {
            "total_targets": len(evaluations),
            "passed": passed_count,
            "failed": failed_count,
            "not_measured": unmeasured_count,
        },
        "targets_config": targets.to_dict(),
        "evaluations": [ev.to_dict() for ev in evaluations],
        "provenance": provenance,
        "perf": dict(perf) if perf is not None else None,
        "protection": dict(protection) if protection is not None else None,
        "compat": dict(compat) if compat is not None else None,
        "scam": dict(scam) if scam is not None else None,
    }


# ---------------------------------------------------------------------------
# Markdown renderer (zero em dashes, GFM-safe table cell escaping)
# ---------------------------------------------------------------------------


def _md_cell(value: object) -> str:
    text = str(value).replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    return text.replace("|", "\\|").strip()


def _status_label(status: str) -> str:
    if status == "not_measured":
        return "NOT MEASURED"
    return status.upper()


def _fmt_perf_delta_note(
    browser_name: str,
    target_browser: str,
    baseline_browser: str,
    target_val: float,
    baseline_val: float | None,
) -> str:
    if browser_name != target_browser or baseline_val is None:
        return ""
    delta = pct_delta_vs_baseline(target_val, baseline_val)
    if delta is None:
        return ""
    return f" ({delta:+.1f}% vs {baseline_browser})"


def _fmt_protection_dim_cell(entry: Mapping[str, Any], dim_id: str) -> str:
    dim = entry["dimensions"].get(dim_id)
    if dim is None:
        return "n/a"
    metrics = dim.get("metrics") or {}
    score = float(dim["score_pct"])
    if dim_id == "ad_tracker_blocking" and "blocked_count" in metrics:
        return f"{metrics['blocked_count']}/{metrics.get('total_fixtures', '?')} ({score:.0f}%)"
    if dim_id == "tracking_param_stripping" and "stripped_count" in metrics:
        return f"{metrics['stripped_count']}/{metrics.get('total_params', '?')} ({score:.0f}%)"
    if dim_id == "cookie_banner_handling" and "handled_count" in metrics:
        return f"{metrics['handled_count']}/{metrics.get('total_banners', '?')} ({score:.0f}%)"
    if dim_id == "fingerprint_surface" and "passed_checks" in metrics:
        return f"{metrics['passed_checks']}/{metrics.get('total_checks', '?')} ({score:.0f}%)"
    if dim_id == "zero_external_requests":
        cnt = int(metrics["unexpected_host_count"])
        return "PASS (0)" if cnt == 0 else f"FAIL ({cnt} host(s))"
    return f"{score:.0f}%"


def render_markdown(scorecard: Mapping[str, Any]) -> str:
    """Render a crisp GitHub-Flavored Markdown public scorecard."""
    summary = scorecard["summary"]
    target_browser = scorecard["target_browser"]
    baseline_browser = scorecard["baseline_browser"]
    host = scorecard.get("host") or {}
    host_parts: list[str] = []
    if host.get("platform"):
        host_parts.append(str(host["platform"]))
    if host.get("machine"):
        host_parts.append(str(host["machine"]))
    if host.get("logical_cpus"):
        host_parts.append(f"{host['logical_cpus']} logical CPUs")
    host_text = ", ".join(host_parts) if host_parts else "n/a"

    lines: list[str] = [
        f"# {scorecard['title']}",
        "",
        (
            f"- **Verdict**: **{scorecard['verdict']}** "
            f"({summary['passed']}/{summary['total_targets']} targets passed, "
            f"{summary['failed']} failed, {summary['not_measured']} not measured)"
        ),
        f"- **Target**: `{target_browser}` ({scorecard['target_version']})",
        f"- **Baseline**: `{baseline_browser}`",
        f"- **Host**: {host_text}",
        f"- **Generated**: `{scorecard['generated_at']}`",
    ]
    if scorecard.get("label"):
        lines.append(f"- **Run labels**: {scorecard['label']}")

    lines.extend(
        [
            "",
            "## Phase 0 Engineering Targets",
            "",
            "| Category | Target | Measured | Requirement | Verdict | Notes |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for ev in scorecard["evaluations"]:
        lines.append(
            "| "
            + " | ".join(
                [
                    _md_cell(ev["category"]),
                    _md_cell(ev["name"]),
                    _md_cell(ev["measured"]),
                    _md_cell(ev["target"]),
                    f"**{_status_label(ev['status'])}**",
                    _md_cell(ev["detail"]),
                ]
            )
            + " |"
        )

    perf = scorecard.get("perf")
    lines.extend(["", "## Performance Comparison", ""])
    if perf is None:
        lines.append("_Not measured (no `--perf` artifact provided)._")
    else:
        cfg = perf["config"]
        suites = cfg["suites"]
        tabs = cfg.get("tabs")
        mode = "headless" if cfg["headless"] else "headful (off-screen)"
        meta: list[str] = [f"**Mode**: `{mode}`"]
        if cfg.get("cold_runs") and "cold_startup" in suites:
            meta.append(f"**Cold runs**: {cfg['cold_runs']}")
        if cfg.get("warm_runs") and "warm_startup" in suites:
            meta.append(f"**Warm runs**: {cfg['warm_runs']}")
        if tabs is not None and ("memory" in suites or "idle_cpu" in suites):
            runs_note = f", runs={cfg['memory_runs']}" if cfg.get("memory_runs") else ""
            meta.append(f"**Tabs**: {tabs} (local loopback{runs_note})")
        if cfg.get("cpu_window_seconds") and "idle_cpu" in suites:
            meta.append(f"**Idle CPU window**: {cfg['cpu_window_seconds']:g}s")
        if cfg.get("workload_runs") and "workload" in suites:
            meta.append(f"**Workload runs**: {cfg['workload_runs']}")
        lines.append("- " + " | ".join(meta))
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
            tab_lbl = f"{tabs}-Tab" if tabs is not None else "Multi-Tab"
            headers.extend(
                [
                    f"{tab_lbl} Commit med (MB)",
                    f"{tab_lbl} Working Set med (MB)",
                    "MB / Tab",
                ]
            )
            aligns.extend(["---:", "---:", "---:"])
        if "idle_cpu" in suites:
            headers.append("Idle CPU med (%)")
            aligns.append("---:")
        if "workload" in suites:
            headers.extend(["Workload med (ms)", "Workload (ops/s)"])
            aligns.extend(["---:", "---:"])

        lines.append("| " + " | ".join(headers) + " |")
        lines.append("| " + " | ".join(aligns) + " |")

        browsers = perf["browsers"]
        base_entry = browsers.get(baseline_browser)

        for bname, entry in browsers.items():
            display = (
                f"**{_md_cell(bname)}**" if bname == target_browser else _md_cell(bname)
            )
            row = [display, _md_cell(entry["version"])]

            if "cold_startup" in suites:
                cs = entry["cold_startup"]["startup_ms"]
                b_med = (
                    float(base_entry["cold_startup"]["startup_ms"]["median"])
                    if base_entry is not None
                    else None
                )
                note = _fmt_perf_delta_note(
                    bname, target_browser, baseline_browser, float(cs["median"]), b_med
                )
                row.append(f"{cs['median']:.0f} / {cs['p95']:.0f}{note}")

            if "warm_startup" in suites:
                ws = entry["warm_startup"]["startup_ms"]
                b_med = (
                    float(base_entry["warm_startup"]["startup_ms"]["median"])
                    if base_entry is not None
                    else None
                )
                note = _fmt_perf_delta_note(
                    bname, target_browser, baseline_browser, float(ws["median"]), b_med
                )
                row.append(f"{ws['median']:.0f} / {ws['p95']:.0f}{note}")

            if "memory" in suites:
                mem = entry["memory"]
                c_med = float(mem["private_commit_mb"]["median"])
                w_med = float(mem["private_working_set_mb"]["median"])
                b_c = (
                    float(base_entry["memory"]["private_commit_mb"]["median"])
                    if base_entry is not None
                    else None
                )
                b_w = (
                    float(base_entry["memory"]["private_working_set_mb"]["median"])
                    if base_entry is not None
                    else None
                )
                row.append(
                    f"{c_med:.1f}"
                    + _fmt_perf_delta_note(
                        bname, target_browser, baseline_browser, c_med, b_c
                    )
                )
                row.append(
                    f"{w_med:.1f}"
                    + _fmt_perf_delta_note(
                        bname, target_browser, baseline_browser, w_med, b_w
                    )
                )
                per_tab = mem.get("mb_per_tab_commit", {}).get("median")
                row.append(f"{per_tab:.2f}" if per_tab is not None else "n/a")

            if "idle_cpu" in suites:
                cpu_med = float(entry["idle_cpu"]["idle_cpu_pct"]["median"])
                row.append(f"{cpu_med:.2f}%")

            if "workload" in suites:
                wl_ms = float(entry["workload"]["workload_ms"]["median"])
                wl_ops = float(entry["workload"]["ops_per_sec"]["median"])
                b_ms = (
                    float(base_entry["workload"]["workload_ms"]["median"])
                    if base_entry is not None
                    else None
                )
                b_ops = (
                    float(base_entry["workload"]["ops_per_sec"]["median"])
                    if base_entry is not None
                    else None
                )
                row.append(
                    f"{wl_ms:.1f}"
                    + _fmt_perf_delta_note(
                        bname, target_browser, baseline_browser, wl_ms, b_ms
                    )
                )
                row.append(
                    f"{wl_ops:.0f}"
                    + _fmt_perf_delta_note(
                        bname, target_browser, baseline_browser, wl_ops, b_ops
                    )
                )

            lines.append("| " + " | ".join(row) + " |")

        lines.extend(
            [
                "",
                (
                    f"_Lower is better for startup time, memory, idle CPU, and workload ms; "
                    f"higher is better for ops/s. Relative deltas on `{target_browser}` compare "
                    f"against `{baseline_browser}` (`-` = lower, `+` = higher)._"
                ),
            ]
        )

    prot = scorecard.get("protection")
    lines.extend(["", "## Privacy & Protection Effectiveness", ""])
    if prot is None:
        lines.append("_Not measured (no `--protection` artifact provided)._")
    else:
        pcfg = prot["config"]
        lines.append(
            f"- **Mode**: `{prot['mode']}` | "
            f"**Ad/tracker fixtures**: {pcfg.get('ad_fixtures', 'n/a')} | "
            f"**Tracking params**: {pcfg.get('tracking_params', 'n/a')} | "
            f"**Cookie banners**: {pcfg.get('cookie_banners', 'n/a')} | "
            "**Network**: loopback-only (`MAP * ~NOTFOUND`)"
        )
        lines.append("")
        lines.append(
            "| Browser | Version | Ads / Trackers Blocked | Tracking Params Stripped "
            "| Cookie Banners Handled | Fingerprint Surface | Zero External Requests | Overall Score |"
        )
        lines.append("| :--- | :--- | ---: | ---: | ---: | ---: | :--- | ---: |")
        for bname, entry in prot["browsers"].items():
            display = (
                f"**{_md_cell(bname)}**" if bname == target_browser else _md_cell(bname)
            )
            overall_str = (
                f"**{entry['overall_score_pct']:.1f}%**"
                if bname == target_browser
                else f"{entry['overall_score_pct']:.1f}%"
            )
            row = [
                display,
                _md_cell(entry["version"]),
                _md_cell(_fmt_protection_dim_cell(entry, "ad_tracker_blocking")),
                _md_cell(_fmt_protection_dim_cell(entry, "tracking_param_stripping")),
                _md_cell(_fmt_protection_dim_cell(entry, "cookie_banner_handling")),
                _md_cell(_fmt_protection_dim_cell(entry, "fingerprint_surface")),
                _md_cell(_fmt_protection_dim_cell(entry, "zero_external_requests")),
                overall_str,
            ]
            lines.append("| " + " | ".join(row) + " |")

        lines.extend(["", "### Observed Protection Signals", ""])
        lines.append(
            "| Browser | WebGL Renderer | WebGPU Vendor / Arch | Cores / Touch | Canvas Noise | Unexpected External Hosts |"
        )
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        for bname, entry in prot["browsers"].items():
            fp_m = entry["dimensions"]["fingerprint_surface"]["metrics"]
            net_m = entry["dimensions"]["zero_external_requests"]["metrics"]
            gl_rend = str(fp_m.get("webgl_unmasked_renderer") or "n/a")
            if fp_m.get("webgpu_adapter_available"):
                gpu_str = f"{fp_m.get('webgpu_vendor')!r} / {fp_m.get('webgpu_architecture')!r}"
            else:
                gpu_str = "no adapter"
            cores_touch = (
                f"{fp_m.get('hardware_concurrency', 'n/a')} / "
                f"{fp_m.get('max_touch_points', 'n/a')}"
            )
            noise_val = fp_m.get("canvas_noise_active")
            noise_str = (
                "yes" if noise_val is True else ("no" if noise_val is False else "n/a")
            )
            unexpected = net_m["unexpected_hosts"]
            doh = net_m.get("declared_doh_hosts") or []
            if not unexpected:
                ext_str = f"none (0; DoH: {', '.join(doh)})" if doh else "none (0)"
            else:
                preview = ", ".join(unexpected[:4])
                if len(unexpected) > 4:
                    preview += f" (+{len(unexpected) - 4} more)"
                ext_str = f"{len(unexpected)}: {preview}"
            lines.append(
                "| "
                + " | ".join(
                    [
                        _md_cell(bname),
                        f"`{_md_cell(gl_rend)}`",
                        f"`{_md_cell(gpu_str)}`",
                        _md_cell(cores_touch),
                        _md_cell(noise_str),
                        _md_cell(ext_str),
                    ]
                )
                + " |"
            )

    compat = scorecard.get("compat")
    lines.extend(["", "## Website Compatibility Matrix", ""])
    if compat is None:
        lines.append("_Not measured (no `--compat` artifact provided)._")
    else:
        csum = compat["summary"]
        lines.append(
            f"- **Mode**: `{compat['mode']}` | "
            f"**Result**: {csum['passed']}/{csum['total']} passed, "
            f"{csum['warned']} warned, {csum['failed']} failed, {csum['skipped']} skipped "
            f"({csum['pass_rate_pct']:.1f}% pass rate)"
        )
        lines.append("")
        lines.append("| Workflow | Category | Status | Duration (ms) | Summary |")
        lines.append("| :--- | :--- | :--- | ---: | :--- |")
        notes_list: list[str] = []
        for chk in compat["checks"]:
            lines.append(
                "| "
                + " | ".join(
                    [
                        f"`{_md_cell(chk['id'])}` ({_md_cell(chk['name'])})",
                        _md_cell(chk["category"]),
                        f"**{_status_label(chk['status'])}**",
                        f"{chk['duration_ms']:.1f}",
                        _md_cell(chk["summary"]),
                    ]
                )
                + " |"
            )
            for note in chk["notes"]:
                notes_list.append(f"- `{chk['id']}`: {note}")
        if notes_list:
            lines.extend(["", "### Compatibility Notes", "", *notes_list])

    scam = scorecard.get("scam")
    if scam is not None:
        ssum = scam["summary"]
        lines.extend(["", "## Scam Shield Effectiveness", ""])
        lines.append(
            f"- **Mode**: `{_md_cell(scam['mode'])}` | "
            f"**Corpus**: `{_md_cell(scam['corpus']['file'])}` "
            f"({ssum['evaluated_vectors']}/{ssum['total_vectors']} vectors) | "
            f"**Recall**: **{ssum['recall_pct']:.2f}%** ({ssum['tp']}/{ssum['total_scam']}) | "
            f"**False Positives**: **{ssum['fp_pct']:.4f}%** ({ssum['fp']}/{ssum['total_benign']}) | "
            f"**Adversarial Evasion**: {ssum['adversarial_pass_rate_pct']:.2f}% "
            f"({ssum['adversarial_passed']}/{ssum['adversarial_total']})"
        )
        lines.append("")
        lines.append(
            "| Vector | Engine | TP | FN | FP | TN | Recall (%) | FP Rate (%) |"
        )
        lines.append("| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |")
        for vec in scam["vectors"].values():
            cm = vec["confusion_matrix"]
            lines.append(
                "| "
                + " | ".join(
                    [
                        f"`{_md_cell(vec['id'])}` ({_md_cell(vec['name'])})",
                        f"`{_md_cell(vec['engine'])}`",
                        str(cm["tp"]),
                        str(cm["fn"]),
                        str(cm["fp"]),
                        str(cm["tn"]),
                        f"{vec['recall_pct']:.2f}%",
                        f"{vec['fp_pct']:.4f}%",
                    ]
                )
                + " |"
            )
        caps = scam.get("capabilities") or {}
        if caps:
            lines.extend(["", "### Optional Wave 24 v5 Detector Capabilities", ""])
            lines.append("| Capability | Status | Evaluated | Skipped | Detail |")
            lines.append("| :--- | :--- | ---: | ---: | :--- |")
            for cap_name, cap in caps.items():
                cap_status = "AVAILABLE" if cap["available"] else "NOT PRESENT"
                lines.append(
                    "| "
                    + " | ".join(
                        [
                            f"`{_md_cell(cap_name)}`",
                            f"**{cap_status}**",
                            str(cap["evaluated_cases"]),
                            str(cap["skipped_cases"]),
                            _md_cell(cap["detail"] or "n/a"),
                        ]
                    )
                    + " |"
                )

    provenance = scorecard.get("provenance") or {}
    if provenance:
        lines.extend(["", "## Artifact Provenance", ""])
        lines.append("| Artifact | File | Label | Mode | Generated (UTC) |")
        lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for kind, meta in provenance.items():
            lines.append(
                "| "
                + " | ".join(
                    [
                        _md_cell(kind),
                        f"`{_md_cell(meta['file'])}`",
                        _md_cell(meta["label"] or "n/a"),
                        f"`{_md_cell(meta['mode'])}`",
                        f"`{_md_cell(meta['generated_at'])}`",
                    ]
                )
                + " |"
            )

    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Self-contained zero-external-asset HTML renderer (strict HTML escaping)
# ---------------------------------------------------------------------------


def _h(value: object) -> str:
    """Strictly escape text for HTML element and attribute contexts."""
    return html.escape(str(value), quote=True)


def _badge_class(status: str) -> str:
    low = status.lower()
    if low == "pass":
        return "badge badge-pass"
    if low == "fail":
        return "badge badge-fail"
    if low in ("warn", "incomplete"):
        return "badge badge-warn"
    return "badge badge-muted"


_HTML_CSS = """
:root {
  color-scheme: light dark;
  --bg: #f6f7f9;
  --surface: #ffffff;
  --surface-alt: #f1f4f8;
  --border: #d8dee6;
  --text: #161b22;
  --muted: #57606a;
  --accent: #1f6feb;
  --pass-bg: #dafbe1;
  --pass-fg: #116329;
  --fail-bg: #ffebe9;
  --fail-fg: #a40e26;
  --warn-bg: #fff8c5;
  --warn-fg: #7d4e00;
  --muted-bg: #eaeef2;
  --muted-fg: #424a53;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0d1117;
    --surface: #161b22;
    --surface-alt: #1c2129;
    --border: #30363d;
    --text: #e6edf3;
    --muted: #8b949e;
    --accent: #58a6ff;
    --pass-bg: #122d1e;
    --pass-fg: #56d364;
    --fail-bg: #3b171b;
    --fail-fg: #ff7b72;
    --warn-bg: #362a0b;
    --warn-fg: #e3b341;
    --muted-bg: #21262d;
    --muted-fg: #9da7b3;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 2rem 1.25rem 3rem;
  font: 15px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  background: var(--bg);
  color: var(--text);
}
main {
  max-width: 1120px;
  margin: 0 auto;
}
header {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 1.5rem 1.75rem;
  margin-bottom: 1.5rem;
}
.header-top {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 0.75rem;
}
h1 {
  margin: 0;
  font-size: 1.5rem;
  line-height: 1.25;
}
h2 {
  margin: 2rem 0 0.75rem;
  font-size: 1.15rem;
  border-bottom: 1px solid var(--border);
  padding-bottom: 0.35rem;
}
h3 {
  margin: 1.25rem 0 0.5rem;
  font-size: 0.98rem;
}
.meta-row {
  margin-top: 0.75rem;
  display: flex;
  flex-wrap: wrap;
  gap: 0.5rem 1.25rem;
  font-size: 0.88rem;
  color: var(--muted);
}
.cards {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 0.9rem;
  margin-bottom: 1.5rem;
}
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 1rem 1.15rem;
}
.card-label {
  font-size: 0.78rem;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--muted);
}
.card-value {
  font-size: 1.35rem;
  font-weight: 700;
  margin: 0.25rem 0 0.15rem;
}
.card-sub {
  font-size: 0.84rem;
  color: var(--muted);
}
.badge {
  display: inline-block;
  padding: 0.18rem 0.55rem;
  border-radius: 999px;
  font-size: 0.76rem;
  font-weight: 700;
  letter-spacing: 0.03em;
  white-space: nowrap;
}
.badge-pass { background: var(--pass-bg); color: var(--pass-fg); }
.badge-fail { background: var(--fail-bg); color: var(--fail-fg); }
.badge-warn { background: var(--warn-bg); color: var(--warn-fg); }
.badge-muted { background: var(--muted-bg); color: var(--muted-fg); }
.table-wrap {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  overflow-x: auto;
}
table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.88rem;
}
th, td {
  padding: 0.62rem 0.8rem;
  border-bottom: 1px solid var(--border);
  text-align: left;
  vertical-align: top;
}
th {
  background: var(--surface-alt);
  font-weight: 600;
  white-space: nowrap;
}
tbody tr:last-child td { border-bottom: none; }
tr.highlight-row td { font-weight: 600; }
.num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
code {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.84em;
  background: var(--surface-alt);
  padding: 0.1rem 0.32rem;
  border-radius: 4px;
  word-break: break-word;
}
.footnote {
  margin: 0.6rem 0 0;
  font-size: 0.84rem;
  color: var(--muted);
}
.empty-note {
  background: var(--surface);
  border: 1px dashed var(--border);
  border-radius: 10px;
  padding: 1rem 1.25rem;
  color: var(--muted);
}
ul.notes {
  margin: 0.5rem 0 0;
  padding-left: 1.25rem;
  font-size: 0.88rem;
}
footer {
  margin-top: 2.25rem;
  padding-top: 1rem;
  border-top: 1px solid var(--border);
  font-size: 0.82rem;
  color: var(--muted);
}
""".strip()


def render_html(scorecard: Mapping[str, Any]) -> str:
    """Render a self-contained zero-external-asset HTML5 public scorecard."""
    summary = scorecard["summary"]
    target_browser = scorecard["target_browser"]
    baseline_browser = scorecard["baseline_browser"]
    host = scorecard.get("host") or {}
    host_parts: list[str] = []
    if host.get("platform"):
        host_parts.append(str(host["platform"]))
    if host.get("machine"):
        host_parts.append(str(host["machine"]))
    if host.get("logical_cpus"):
        host_parts.append(f"{host['logical_cpus']} logical CPUs")
    host_text = ", ".join(host_parts) if host_parts else "n/a"

    eval_by_id = {ev["id"]: ev for ev in scorecard["evaluations"]}

    # Build top KPI cards directly from validated evaluations (never fabricated).
    cards_html: list[str] = [
        (
            "<article class='card'>"
            "<div class='card-label'>Engineering Targets</div>"
            f"<div class='card-value'>{_h(summary['passed'])} / {_h(summary['total_targets'])}</div>"
            f"<div class='card-sub'>{_h(summary['failed'])} failed, "
            f"{_h(summary['not_measured'])} not measured</div>"
            "</article>"
        )
    ]

    prot_ev = eval_by_id.get("protection_overall")
    zero_ev = eval_by_id.get("zero_unexpected_external_hosts")
    if prot_ev is not None:
        cards_html.append(
            "<article class='card'>"
            "<div class='card-label'>Protection Score</div>"
            f"<div class='card-value'>{_h(prot_ev['measured'])}</div>"
            f"<div class='card-sub'>{_h(zero_ev['measured'] if zero_ev else 'n/a')}</div>"
            "</article>"
        )

    compat_ev = eval_by_id.get("compat_pass_rate")
    if compat_ev is not None:
        cards_html.append(
            "<article class='card'>"
            "<div class='card-label'>Compatibility Matrix</div>"
            f"<div class='card-value'>{_h(compat_ev['measured'])}</div>"
            f"<div class='card-sub'>{_h(compat_ev['detail'])}</div>"
            "</article>"
        )

    idle_ev = eval_by_id.get("idle_cpu")
    if idle_ev is not None:
        cards_html.append(
            "<article class='card'>"
            "<div class='card-label'>Settled Idle CPU</div>"
            f"<div class='card-value'>{_h(idle_ev['measured'])}</div>"
            f"<div class='card-sub'>Target: {_h(idle_ev['target'])}</div>"
            "</article>"
        )

    scam_recall_ev = eval_by_id.get("scam_shield_recall")
    scam_fp_ev = eval_by_id.get("scam_shield_false_positive_rate")
    if scam_recall_ev is not None:
        cards_html.append(
            "<article class='card'>"
            "<div class='card-label'>Scam Shield</div>"
            f"<div class='card-value'>{_h(scam_recall_ev['measured'])}</div>"
            f"<div class='card-sub'>FP: {_h(scam_fp_ev['measured'] if scam_fp_ev else 'n/a')}</div>"
            "</article>"
        )

    # Target verdict rows
    target_rows: list[str] = []
    for ev in scorecard["evaluations"]:
        target_rows.append(
            "<tr>"
            f"<td>{_h(ev['category'])}</td>"
            f"<td>{_h(ev['name'])}</td>"
            f"<td>{_h(ev['measured'])}</td>"
            f"<td>{_h(ev['target'])}</td>"
            f"<td><span class='{_badge_class(ev['status'])}'>{_h(_status_label(ev['status']))}</span></td>"
            f"<td>{_h(ev['detail'])}</td>"
            "</tr>"
        )

    # Performance section
    perf = scorecard.get("perf")
    if perf is None:
        perf_html = "<div class='empty-note'>Not measured (no <code>--perf</code> artifact provided).</div>"
    else:
        cfg = perf["config"]
        suites = cfg["suites"]
        tabs = cfg.get("tabs")
        mode = "headless" if cfg["headless"] else "headful (off-screen)"
        meta_bits = [f"Mode: <code>{_h(mode)}</code>"]
        if cfg.get("cold_runs") and "cold_startup" in suites:
            meta_bits.append(f"Cold runs: {_h(cfg['cold_runs'])}")
        if cfg.get("warm_runs") and "warm_startup" in suites:
            meta_bits.append(f"Warm runs: {_h(cfg['warm_runs'])}")
        if tabs is not None and ("memory" in suites or "idle_cpu" in suites):
            meta_bits.append(f"Tabs: {_h(tabs)}")
        if cfg.get("cpu_window_seconds") and "idle_cpu" in suites:
            win_str = f"{cfg['cpu_window_seconds']:g}s"
            meta_bits.append(f"Idle window: {_h(win_str)}")
        if cfg.get("workload_runs") and "workload" in suites:
            meta_bits.append(f"Workload runs: {_h(cfg['workload_runs'])}")

        p_headers = ["<th>Browser</th>", "<th>Version</th>"]
        if "cold_startup" in suites:
            p_headers.append("<th class='num'>Cold med / p95 (ms)</th>")
        if "warm_startup" in suites:
            p_headers.append("<th class='num'>Warm med / p95 (ms)</th>")
        if "memory" in suites:
            tab_lbl = f"{tabs}-Tab" if tabs is not None else "Multi-Tab"
            p_headers.append(f"<th class='num'>{_h(tab_lbl)} Commit (MB)</th>")
            p_headers.append(f"<th class='num'>{_h(tab_lbl)} Working Set (MB)</th>")
            p_headers.append("<th class='num'>MB / Tab</th>")
        if "idle_cpu" in suites:
            p_headers.append("<th class='num'>Idle CPU (%)</th>")
        if "workload" in suites:
            p_headers.append("<th class='num'>Workload (ms)</th>")
            p_headers.append("<th class='num'>Workload (ops/s)</th>")

        browsers = perf["browsers"]
        base_entry = browsers.get(baseline_browser)
        p_rows: list[str] = []
        for bname, entry in browsers.items():
            cls = " class='highlight-row'" if bname == target_browser else ""
            cells = [
                f"<td>{_h(bname)}</td>",
                f"<td><code>{_h(entry['version'])}</code></td>",
            ]
            if "cold_startup" in suites:
                cs = entry["cold_startup"]["startup_ms"]
                b_med = (
                    float(base_entry["cold_startup"]["startup_ms"]["median"])
                    if base_entry is not None
                    else None
                )
                note = _fmt_perf_delta_note(
                    bname, target_browser, baseline_browser, float(cs["median"]), b_med
                )
                cell_text = f"{cs['median']:.0f} / {cs['p95']:.0f}{note}"
                cells.append(f"<td class='num'>{_h(cell_text)}</td>")
            if "warm_startup" in suites:
                ws = entry["warm_startup"]["startup_ms"]
                b_med = (
                    float(base_entry["warm_startup"]["startup_ms"]["median"])
                    if base_entry is not None
                    else None
                )
                note = _fmt_perf_delta_note(
                    bname, target_browser, baseline_browser, float(ws["median"]), b_med
                )
                cell_text = f"{ws['median']:.0f} / {ws['p95']:.0f}{note}"
                cells.append(f"<td class='num'>{_h(cell_text)}</td>")
            if "memory" in suites:
                mem = entry["memory"]
                c_med = float(mem["private_commit_mb"]["median"])
                w_med = float(mem["private_working_set_mb"]["median"])
                b_c = (
                    float(base_entry["memory"]["private_commit_mb"]["median"])
                    if base_entry is not None
                    else None
                )
                b_w = (
                    float(base_entry["memory"]["private_working_set_mb"]["median"])
                    if base_entry is not None
                    else None
                )
                c_note = _fmt_perf_delta_note(
                    bname, target_browser, baseline_browser, c_med, b_c
                )
                w_note = _fmt_perf_delta_note(
                    bname, target_browser, baseline_browser, w_med, b_w
                )
                per_tab = mem.get("mb_per_tab_commit", {}).get("median")
                per_tab_str = f"{per_tab:.2f}" if per_tab is not None else "n/a"
                cells.append(f"<td class='num'>{_h(f'{c_med:.1f}{c_note}')}</td>")
                cells.append(f"<td class='num'>{_h(f'{w_med:.1f}{w_note}')}</td>")
                cells.append(f"<td class='num'>{_h(per_tab_str)}</td>")
            if "idle_cpu" in suites:
                cpu_med = float(entry["idle_cpu"]["idle_cpu_pct"]["median"])
                cells.append(f"<td class='num'>{_h(f'{cpu_med:.2f}%')}</td>")
            if "workload" in suites:
                wl_ms = float(entry["workload"]["workload_ms"]["median"])
                wl_ops = float(entry["workload"]["ops_per_sec"]["median"])
                b_ms = (
                    float(base_entry["workload"]["workload_ms"]["median"])
                    if base_entry is not None
                    else None
                )
                b_ops = (
                    float(base_entry["workload"]["ops_per_sec"]["median"])
                    if base_entry is not None
                    else None
                )
                ms_note = _fmt_perf_delta_note(
                    bname, target_browser, baseline_browser, wl_ms, b_ms
                )
                ops_note = _fmt_perf_delta_note(
                    bname, target_browser, baseline_browser, wl_ops, b_ops
                )
                cells.append(f"<td class='num'>{_h(f'{wl_ms:.1f}{ms_note}')}</td>")
                cells.append(f"<td class='num'>{_h(f'{wl_ops:.0f}{ops_note}')}</td>")
            p_rows.append(f"<tr{cls}>{''.join(cells)}</tr>")

        perf_html = (
            f"<p class='footnote'>{' | '.join(meta_bits)}</p>"
            "<div class='table-wrap'><table>"
            f"<thead><tr>{''.join(p_headers)}</tr></thead>"
            f"<tbody>{''.join(p_rows)}</tbody>"
            "</table></div>"
            "<p class='footnote'>"
            "Lower is better for startup, memory, idle CPU, and workload ms; higher is better for ops/s. "
            f"Deltas on <code>{_h(target_browser)}</code> compare against <code>{_h(baseline_browser)}</code>."
            "</p>"
        )

    # Protection section
    prot = scorecard.get("protection")
    if prot is None:
        prot_html = "<div class='empty-note'>Not measured (no <code>--protection</code> artifact provided).</div>"
    else:
        prot_rows: list[str] = []
        sig_rows: list[str] = []
        for bname, entry in prot["browsers"].items():
            cls = " class='highlight-row'" if bname == target_browser else ""
            overall_text = f"{entry['overall_score_pct']:.1f}%"
            prot_rows.append(
                f"<tr{cls}>"
                f"<td>{_h(bname)}</td>"
                f"<td><code>{_h(entry['version'])}</code></td>"
                f"<td class='num'>{_h(_fmt_protection_dim_cell(entry, 'ad_tracker_blocking'))}</td>"
                f"<td class='num'>{_h(_fmt_protection_dim_cell(entry, 'tracking_param_stripping'))}</td>"
                f"<td class='num'>{_h(_fmt_protection_dim_cell(entry, 'cookie_banner_handling'))}</td>"
                f"<td class='num'>{_h(_fmt_protection_dim_cell(entry, 'fingerprint_surface'))}</td>"
                f"<td>{_h(_fmt_protection_dim_cell(entry, 'zero_external_requests'))}</td>"
                f"<td class='num'>{_h(overall_text)}</td>"
                "</tr>"
            )
            fp_m = entry["dimensions"]["fingerprint_surface"]["metrics"]
            net_m = entry["dimensions"]["zero_external_requests"]["metrics"]
            gl_rend = str(fp_m.get("webgl_unmasked_renderer") or "n/a")
            gpu_str = (
                f"{fp_m.get('webgpu_vendor')!r} / {fp_m.get('webgpu_architecture')!r}"
                if fp_m.get("webgpu_adapter_available")
                else "no adapter"
            )
            cores_touch = (
                f"{fp_m.get('hardware_concurrency', 'n/a')} / "
                f"{fp_m.get('max_touch_points', 'n/a')}"
            )
            noise_val = fp_m.get("canvas_noise_active")
            noise_str = (
                "yes" if noise_val is True else ("no" if noise_val is False else "n/a")
            )
            unexpected = net_m["unexpected_hosts"]
            doh = net_m.get("declared_doh_hosts") or []
            if not unexpected:
                ext_str = f"none (0; DoH: {', '.join(doh)})" if doh else "none (0)"
            else:
                preview = ", ".join(unexpected[:4])
                if len(unexpected) > 4:
                    preview += f" (+{len(unexpected) - 4} more)"
                ext_str = f"{len(unexpected)}: {preview}"
            sig_rows.append(
                "<tr>"
                f"<td>{_h(bname)}</td>"
                f"<td><code>{_h(gl_rend)}</code></td>"
                f"<td><code>{_h(gpu_str)}</code></td>"
                f"<td>{_h(cores_touch)}</td>"
                f"<td>{_h(noise_str)}</td>"
                f"<td>{_h(ext_str)}</td>"
                "</tr>"
            )

        prot_html = (
            "<div class='table-wrap'><table>"
            "<thead><tr>"
            "<th>Browser</th><th>Version</th>"
            "<th class='num'>Ads / Trackers</th>"
            "<th class='num'>Tracking Params</th>"
            "<th class='num'>Cookie Banners</th>"
            "<th class='num'>Fingerprint</th>"
            "<th>Zero External Hosts</th>"
            "<th class='num'>Overall</th>"
            "</tr></thead>"
            f"<tbody>{''.join(prot_rows)}</tbody>"
            "</table></div>"
            "<h3>Observed Protection Signals</h3>"
            "<div class='table-wrap'><table>"
            "<thead><tr>"
            "<th>Browser</th><th>WebGL Renderer</th><th>WebGPU Vendor / Arch</th>"
            "<th>Cores / Touch</th><th>Canvas Noise</th><th>Unexpected External Hosts</th>"
            "</tr></thead>"
            f"<tbody>{''.join(sig_rows)}</tbody>"
            "</table></div>"
        )

    # Compatibility section
    compat = scorecard.get("compat")
    if compat is None:
        compat_html = "<div class='empty-note'>Not measured (no <code>--compat</code> artifact provided).</div>"
    else:
        csum = compat["summary"]
        c_rows: list[str] = []
        note_items: list[str] = []
        for chk in compat["checks"]:
            dur_text = f"{chk['duration_ms']:.1f}"
            c_rows.append(
                "<tr>"
                f"<td><code>{_h(chk['id'])}</code> {_h(chk['name'])}</td>"
                f"<td>{_h(chk['category'])}</td>"
                f"<td><span class='{_badge_class(chk['status'])}'>{_h(_status_label(chk['status']))}</span></td>"
                f"<td class='num'>{_h(dur_text)}</td>"
                f"<td>{_h(chk['summary'])}</td>"
                "</tr>"
            )
            for note in chk["notes"]:
                note_items.append(f"<li><code>{_h(chk['id'])}</code>: {_h(note)}</li>")
        notes_block = (
            f"<h3>Compatibility Notes</h3><ul class='notes'>{''.join(note_items)}</ul>"
            if note_items
            else ""
        )
        rate_text = f"{csum['pass_rate_pct']:.1f}%"
        compat_html = (
            f"<p class='footnote'>Mode: <code>{_h(compat['mode'])}</code> | "
            f"Passed: {_h(csum['passed'])}/{_h(csum['total'])} "
            f"({_h(rate_text)}), "
            f"Warned: {_h(csum['warned'])}, Failed: {_h(csum['failed'])}, "
            f"Skipped: {_h(csum['skipped'])}</p>"
            "<div class='table-wrap'><table>"
            "<thead><tr>"
            "<th>Workflow</th><th>Category</th><th>Status</th>"
            "<th class='num'>Duration (ms)</th><th>Summary</th>"
            "</tr></thead>"
            f"<tbody>{''.join(c_rows)}</tbody>"
            "</table></div>"
            f"{notes_block}"
        )

    # Scam Shield section (optional 4th Release 6 pillar)
    scam = scorecard.get("scam")
    scam_section_html = ""
    if scam is not None:
        ssum = scam["summary"]
        s_rows: list[str] = []
        for vec in scam["vectors"].values():
            cm = vec["confusion_matrix"]
            rec_str = f"{vec['recall_pct']:.2f}%"
            fp_str = f"{vec['fp_pct']:.4f}%"
            s_rows.append(
                "<tr>"
                f"<td><code>{_h(vec['id'])}</code> {_h(vec['name'])}</td>"
                f"<td><code>{_h(vec['engine'])}</code></td>"
                f"<td class='num'>{_h(cm['tp'])}</td>"
                f"<td class='num'>{_h(cm['fn'])}</td>"
                f"<td class='num'>{_h(cm['fp'])}</td>"
                f"<td class='num'>{_h(cm['tn'])}</td>"
                f"<td class='num'>{_h(rec_str)}</td>"
                f"<td class='num'>{_h(fp_str)}</td>"
                "</tr>"
            )
        caps = scam.get("capabilities") or {}
        caps_block = ""
        if caps:
            cap_rows: list[str] = []
            for cap_name, cap in caps.items():
                cap_badge = "pass" if cap["available"] else "not_measured"
                cap_label = "AVAILABLE" if cap["available"] else "NOT PRESENT"
                cap_rows.append(
                    "<tr>"
                    f"<td><code>{_h(cap_name)}</code></td>"
                    f"<td><span class='{_badge_class(cap_badge)}'>{_h(cap_label)}</span></td>"
                    f"<td class='num'>{_h(cap['evaluated_cases'])}</td>"
                    f"<td class='num'>{_h(cap['skipped_cases'])}</td>"
                    f"<td>{_h(cap['detail'] or 'n/a')}</td>"
                    "</tr>"
                )
            caps_block = (
                "<h3>Optional Wave 24 v5 Detector Capabilities</h3>"
                "<div class='table-wrap'><table>"
                "<thead><tr>"
                "<th>Capability</th><th>Status</th>"
                "<th class='num'>Evaluated</th><th class='num'>Skipped</th>"
                "<th>Detail</th>"
                "</tr></thead>"
                f"<tbody>{''.join(cap_rows)}</tbody>"
                "</table></div>"
            )
        s_recall_str = f"{ssum['recall_pct']:.2f}%"
        s_fp_str = f"{ssum['fp_pct']:.4f}%"
        s_adv_str = f"{ssum['adversarial_pass_rate_pct']:.2f}%"
        scam_section_html = (
            "<section>\n"
            "<h2>Scam Shield Effectiveness</h2>\n"
            f"<p class='footnote'>Mode: <code>{_h(scam['mode'])}</code> | "
            f"Corpus: <code>{_h(scam['corpus']['file'])}</code> "
            f"({_h(ssum['evaluated_vectors'])}/{_h(ssum['total_vectors'])} vectors) | "
            f"Recall: <strong>{_h(s_recall_str)}</strong> "
            f"({_h(ssum['tp'])}/{_h(ssum['total_scam'])}) | "
            f"FP: <strong>{_h(s_fp_str)}</strong> "
            f"({_h(ssum['fp'])}/{_h(ssum['total_benign'])}) | "
            f"Adversarial: {_h(s_adv_str)} "
            f"({_h(ssum['adversarial_passed'])}/{_h(ssum['adversarial_total'])})</p>"
            "<div class='table-wrap'><table>"
            "<thead><tr>"
            "<th>Vector</th><th>Engine</th>"
            "<th class='num'>TP</th><th class='num'>FN</th>"
            "<th class='num'>FP</th><th class='num'>TN</th>"
            "<th class='num'>Recall</th><th class='num'>FP Rate</th>"
            "</tr></thead>"
            f"<tbody>{''.join(s_rows)}</tbody>"
            "</table></div>"
            f"{caps_block}"
            "</section>\n"
        )

    # Provenance section
    prov_rows: list[str] = []
    for kind, meta in (scorecard.get("provenance") or {}).items():
        prov_rows.append(
            "<tr>"
            f"<td>{_h(kind)}</td>"
            f"<td><code>{_h(meta['file'])}</code></td>"
            f"<td>{_h(meta['label'] or 'n/a')}</td>"
            f"<td><code>{_h(meta['mode'])}</code></td>"
            f"<td><code>{_h(meta['generated_at'])}</code></td>"
            "</tr>"
        )
    prov_html = (
        "<div class='table-wrap'><table>"
        "<thead><tr><th>Artifact</th><th>File</th><th>Label</th><th>Mode</th><th>Generated (UTC)</th></tr></thead>"
        f"<tbody>{''.join(prov_rows)}</tbody></table></div>"
        if prov_rows
        else ""
    )

    label_meta = (
        f"<span>Labels: <strong>{_h(scorecard['label'])}</strong></span>"
        if scorecard.get("label")
        else ""
    )

    return (
        "<!DOCTYPE html>\n"
        "<html lang='en'>\n"
        "<head>\n"
        "<meta charset='utf-8'>\n"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>\n"
        "<meta http-equiv='Content-Security-Policy' "
        "content=\"default-src 'none'; style-src 'unsafe-inline'; img-src 'none'\">\n"
        f"<title>{_h(scorecard['title'])}</title>\n"
        f"<style>\n{_HTML_CSS}\n</style>\n"
        "</head>\n"
        "<body>\n"
        "<main>\n"
        "<header>\n"
        "<div class='header-top'>\n"
        f"<h1>{_h(scorecard['title'])}</h1>\n"
        f"<span class='{_badge_class(scorecard['verdict'])}'>VERDICT: {_h(scorecard['verdict'])}</span>\n"
        "</div>\n"
        "<div class='meta-row'>\n"
        f"<span>Target: <code>{_h(target_browser)}</code> ({_h(scorecard['target_version'])})</span>\n"
        f"<span>Baseline: <code>{_h(baseline_browser)}</code></span>\n"
        f"<span>Host: {_h(host_text)}</span>\n"
        f"<span>Generated: <code>{_h(scorecard['generated_at'])}</code></span>\n"
        f"{label_meta}\n"
        "</div>\n"
        "</header>\n"
        f"<section class='cards'>{''.join(cards_html)}</section>\n"
        "<section>\n"
        "<h2>Phase 0 Engineering Targets</h2>\n"
        "<div class='table-wrap'><table>\n"
        "<thead><tr>"
        "<th>Category</th><th>Target</th><th>Measured</th>"
        "<th>Requirement</th><th>Verdict</th><th>Notes</th>"
        "</tr></thead>\n"
        f"<tbody>{''.join(target_rows)}</tbody>\n"
        "</table></div>\n"
        "</section>\n"
        "<section>\n"
        "<h2>Performance Comparison</h2>\n"
        f"{perf_html}\n"
        "</section>\n"
        "<section>\n"
        "<h2>Privacy &amp; Protection Effectiveness</h2>\n"
        f"{prot_html}\n"
        "</section>\n"
        "<section>\n"
        "<h2>Website Compatibility Matrix</h2>\n"
        f"{compat_html}\n"
        "</section>\n"
        f"{scam_section_html}"
        "<section>\n"
        "<h2>Artifact Provenance</h2>\n"
        f"{prov_html}\n"
        "</section>\n"
        "<footer>"
        "Generated by <code>boring-core/tools/make_scorecard.py</code> from validated local "
        "benchmark, protection, and compatibility JSON artifacts. Zero external assets."
        "</footer>\n"
        "</main>\n"
        "</body>\n"
        "</html>\n"
    )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Generate a reproducible Boring Browser public engineering scorecard "
            "(Markdown and self-contained HTML) from real bench_compare, "
            "bench_protection, and compat_matrix JSON artifacts."
        )
    )
    parser.add_argument(
        "--perf",
        type=Path,
        default=None,
        help="Path to bench_compare.py JSON artifact.",
    )
    parser.add_argument(
        "--protection",
        type=Path,
        default=None,
        help="Path to bench_protection.py JSON artifact.",
    )
    parser.add_argument(
        "--compat",
        type=Path,
        default=None,
        help="Path to compat_matrix.py JSON artifact.",
    )
    parser.add_argument(
        "--scam",
        type=Path,
        default=None,
        help=(
            "Optional path to bench_scam.py JSON artifact "
            "(enables 4th Scam Shield Release 6 pillar)."
        ),
    )
    parser.add_argument(
        "--markdown",
        dest="markdown_out",
        type=Path,
        default=None,
        help="Write GitHub-Flavored Markdown scorecard to this file.",
    )
    parser.add_argument(
        "--html",
        dest="html_out",
        type=Path,
        default=None,
        help="Write self-contained zero-external-asset HTML scorecard to this file.",
    )
    parser.add_argument(
        "--json",
        dest="json_out",
        type=Path,
        default=None,
        help="Write machine-readable evaluated scorecard JSON to this file.",
    )
    parser.add_argument(
        "--title",
        default="",
        help="Optional custom title for the Markdown and HTML scorecards.",
    )
    parser.add_argument(
        "--label",
        default="",
        help="Optional run label override displayed in scorecard metadata.",
    )
    parser.add_argument(
        "--target-browser",
        default="boring",
        help="Browser key evaluated against Phase 0 targets (default: boring).",
    )
    parser.add_argument(
        "--baseline-browser",
        default="chrome",
        help="Baseline browser key for relative performance targets (default: chrome).",
    )
    parser.add_argument(
        "--allow-partial",
        action="store_true",
        help=(
            "Allow omitting one or two artifacts; omitted targets are marked "
            "NOT MEASURED (never fabricated) and overall verdict cannot be PASS."
        ),
    )
    parser.add_argument(
        "--fail-on-miss",
        action="store_true",
        help="Exit with status 1 if the overall scorecard verdict is not PASS.",
    )
    parser.add_argument(
        "--max-cold-delta-pct",
        type=float,
        default=ScorecardTargets.max_cold_startup_delta_pct,
        help="Max allowed cold startup delta vs baseline in percent (default: 5.0).",
    )
    parser.add_argument(
        "--max-warm-delta-pct",
        type=float,
        default=ScorecardTargets.max_warm_startup_delta_pct,
        help="Max allowed warm startup delta vs baseline in percent (default: 5.0).",
    )
    parser.add_argument(
        "--max-mem-commit-delta-pct",
        type=float,
        default=ScorecardTargets.max_memory_commit_delta_pct,
        help="Max allowed multi-tab private commit delta vs baseline in percent (default: 0.0).",
    )
    parser.add_argument(
        "--max-mem-ws-delta-pct",
        type=float,
        default=ScorecardTargets.max_memory_working_set_delta_pct,
        help="Max allowed multi-tab working set delta vs baseline in percent (default: 5.0).",
    )
    parser.add_argument(
        "--max-idle-cpu-pct",
        type=float,
        default=ScorecardTargets.max_idle_cpu_pct,
        help="Strict upper bound for idle CPU percentage (default: 1.0).",
    )
    parser.add_argument(
        "--min-scam-recall-pct",
        type=float,
        default=ScorecardTargets.min_scam_recall_pct,
        help="Minimum required Scam Shield recall percentage when --scam is provided (default: 95.0).",
    )
    parser.add_argument(
        "--max-scam-fp-pct",
        type=float,
        default=ScorecardTargets.max_scam_fp_pct,
        help="Strict upper bound for Scam Shield false-positive percentage when --scam is provided (default: 0.1).",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress Markdown output on stdout.",
    )
    return parser


def _write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    provided = {
        "perf": args.perf,
        "protection": args.protection,
        "compat": args.compat,
    }
    missing = [name for name, path in provided.items() if path is None]
    if len(missing) == len(provided) and args.scam is None:
        print(
            "error: at least --perf, --protection, and --compat are required",
            file=sys.stderr,
        )
        return 2
    if missing and not args.allow_partial:
        flags = ", ".join(f"--{name}" for name in missing)
        print(
            f"error: missing required artifact argument(s): {flags} "
            "(pass --allow-partial to render an incomplete scorecard without fabricating metrics)",
            file=sys.stderr,
        )
        return 2

    try:
        for flag_name, val in (
            ("--max-cold-delta-pct", args.max_cold_delta_pct),
            ("--max-warm-delta-pct", args.max_warm_delta_pct),
            ("--max-mem-commit-delta-pct", args.max_mem_commit_delta_pct),
            ("--max-mem-ws-delta-pct", args.max_mem_ws_delta_pct),
            ("--max-idle-cpu-pct", args.max_idle_cpu_pct),
            ("--min-scam-recall-pct", args.min_scam_recall_pct),
            ("--max-scam-fp-pct", args.max_scam_fp_pct),
        ):
            if not math.isfinite(val):
                raise SchemaValidationError(f"{flag_name}: value must be finite")
        if args.max_idle_cpu_pct <= 0.0 or args.max_idle_cpu_pct > 100.0:
            raise SchemaValidationError("--max-idle-cpu-pct: must be within (0, 100]")
        if args.min_scam_recall_pct < 0.0 or args.min_scam_recall_pct > 100.0:
            raise SchemaValidationError(
                "--min-scam-recall-pct: must be within [0, 100]"
            )
        if args.max_scam_fp_pct <= 0.0 or args.max_scam_fp_pct > 100.0:
            raise SchemaValidationError("--max-scam-fp-pct: must be within (0, 100]")

        perf_data = (
            validate_perf_report(
                load_json_artifact(args.perf, "perf"),
                target_browser=args.target_browser,
            )
            if args.perf is not None
            else None
        )
        prot_data = (
            validate_protection_report(
                load_json_artifact(args.protection, "protection"),
                target_browser=args.target_browser,
            )
            if args.protection is not None
            else None
        )
        compat_data = (
            validate_compat_report(load_json_artifact(args.compat, "compat"))
            if args.compat is not None
            else None
        )
        scam_data = (
            validate_scam_report(load_json_artifact(args.scam, "scam"))
            if args.scam is not None
            else None
        )
    except SchemaValidationError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    targets = ScorecardTargets(
        max_cold_startup_delta_pct=args.max_cold_delta_pct,
        max_warm_startup_delta_pct=args.max_warm_delta_pct,
        max_memory_commit_delta_pct=args.max_mem_commit_delta_pct,
        max_memory_working_set_delta_pct=args.max_mem_ws_delta_pct,
        max_idle_cpu_pct=args.max_idle_cpu_pct,
        min_scam_recall_pct=args.min_scam_recall_pct,
        max_scam_fp_pct=args.max_scam_fp_pct,
    )
    all_provided = {**provided, "scam": args.scam}
    source_names = {
        kind: path.name for kind, path in all_provided.items() if path is not None
    }
    scorecard = evaluate_scorecard(
        perf_data,
        prot_data,
        compat_data,
        scam=scam_data,
        target_browser=args.target_browser,
        baseline_browser=args.baseline_browser,
        targets=targets,
        title=args.title,
        label=args.label,
        source_names=source_names,
    )

    markdown = render_markdown(scorecard)
    if args.markdown_out is not None:
        _write_text(args.markdown_out, markdown)
    if args.html_out is not None:
        _write_text(args.html_out, render_html(scorecard))
    if args.json_out is not None:
        _write_text(args.json_out, json.dumps(scorecard, indent=2) + "\n")
    if not args.quiet:
        print(markdown, end="")

    if args.fail_on_miss and scorecard["verdict"] != "PASS":
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
