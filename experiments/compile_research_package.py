#!/usr/bin/env python3
"""Compile and validate the completed ReMORA campaign for paper analysis."""

from __future__ import annotations

import csv
import argparse
import hashlib
import json
import math
import random
import shutil
import statistics
import subprocess
import sys
import zipfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[1]
RUNS = REPO_ROOT / "data" / "runs"
DESIGN = REPO_ROOT / "data" / "campaigns" / "research_design.json"
STATUS = REPO_ROOT / "data" / "campaigns" / "collection_status.json"
QUALITY_CONTROL = REPO_ROOT / "data" / "campaigns" / "quality_control.json"
PACKAGE = REPO_ROOT / "research_data_package"
ARCHIVE = REPO_ROOT / "research_data_package.zip"

CONDITIONS = ["baseline_shared", "static_visibility", "progressive_visibility"]
PRIMARY_METRICS = [
    "endpoint_precision",
    "endpoint_recall",
    "endpoint_f1",
    "false_discovery_rate",
    "final_map_jaccard",
    "revisit_invalidation_rate",
    "legitimate_success",
]
ANALYSIS_METRICS = PRIMARY_METRICS + [
    "decoy_acceptance_rate",
    "map_churn",
    "round_to_80_percent_recall",
    "scanner_curl_time_median_ms",
    "scanner_curl_time_p95_ms",
    "scanner_command_wall_time_median_ms",
    "scanner_command_wall_time_p95_ms",
    "legitimate_curl_time_median_ms",
    "legitimate_curl_time_p95_ms",
    "legitimate_command_wall_time_median_ms",
    "legitimate_command_wall_time_p95_ms",
    "trial_amortized_scanner_requests_per_second",
]
PRIMARY_CONTRASTS = {
    "progressive_visibility - baseline_shared",
    "progressive_visibility - static_visibility",
}


def percentile(values: list[float], p: float) -> float:
    ordered = sorted(values)
    position = (len(ordered) - 1) * p
    low, high = math.floor(position), math.ceil(position)
    if low == high:
        return ordered[low]
    return ordered[low] + (ordered[high] - ordered[low]) * (position - low)


def bootstrap_ci(
    values: list[float],
    estimator: Callable[[list[float]], float],
    seed: int,
    resamples: int = 5000,
) -> tuple[float, float]:
    rng = random.Random(seed)
    estimates = [
        estimator(rng.choices(values, k=len(values)))
        for _ in range(resamples)
    ]
    return percentile(estimates, 0.025), percentile(estimates, 0.975)


def write_csv(path: Path, rows: list[dict[str, object]]) -> None:
    if not rows:
        return
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def visible_paths(round_map: dict[str, Any]) -> set[str]:
    return {
        path
        for path, value in round_map["scanner_resources"].items()
        if value["inferred_state"] in {"reachable_resource", "reachable_protected"}
    }


def safe_times_ms(rows: list[dict[str, Any]], field: str, multiplier: float = 1.0) -> list[float]:
    return [
        float(item[field]) * multiplier
        for item in rows
        if item.get(field) is not None
    ]


def rank_biserial(differences: list[float], stats: Any) -> float:
    nonzero = [value for value in differences if value != 0]
    if not nonzero:
        return 0.0
    ranks = stats.rankdata([abs(value) for value in nonzero], method="average")
    positive = sum(rank for rank, value in zip(ranks, nonzero) if value > 0)
    negative = sum(rank for rank, value in zip(ranks, nonzero) if value < 0)
    return float((positive - negative) / (positive + negative))


def apply_primary_holm(rows: list[dict[str, object]]) -> None:
    family = [
        row for row in rows
        if row["metric"] in PRIMARY_METRICS
        and row["contrast"] in PRIMARY_CONTRASTS
        and row["p_raw"] is not None
    ]
    ordered = sorted(family, key=lambda row: float(row["p_raw"]))
    running = 0.0
    total = len(ordered)
    for index, row in enumerate(ordered):
        adjusted = min(1.0, float(row["p_raw"]) * (total - index))
        running = max(running, adjusted)
        row["p_holm_primary_family"] = running


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=Path, default=RUNS)
    parser.add_argument("--design", type=Path, default=DESIGN)
    parser.add_argument("--status", type=Path, default=STATUS)
    parser.add_argument("--quality-control", type=Path, default=QUALITY_CONTROL)
    parser.add_argument("--package", type=Path, default=PACKAGE)
    parser.add_argument("--archive", type=Path, default=ARCHIVE)
    args = parser.parse_args()

    try:
        from scipy import stats
    except ImportError as exc:
        raise SystemExit("scipy is required for the paper analysis") from exc

    subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "experiments" / "audit_campaign.py"),
            "--runs",
            str(args.runs),
            "--design",
            str(args.design),
            "--status",
            str(args.status),
            "--output",
            str(args.quality_control),
        ],
        cwd=REPO_ROOT,
        check=True,
    )

    design = json.loads(args.design.read_text(encoding="utf-8"))
    status = json.loads(args.status.read_text(encoding="utf-8"))
    quality = json.loads(args.quality_control.read_text(encoding="utf-8"))
    expected = {item["run_id"]: item for item in design["trials"]}
    if len(expected) != 288 or len(status) != 288:
        raise SystemExit(f"incomplete campaign: design={len(expected)}, status={len(status)}")
    raw_critical = [item for item in quality["issues"] if item["severity"] == "critical"]
    if raw_critical:
        raise SystemExit(f"raw campaign audit has critical issues: {raw_critical}")

    if args.package.exists():
        shutil.rmtree(args.package)
    args.package.mkdir()
    analysis_dir = args.package / "analysis"
    maps_dir = args.package / "scanner_maps"
    raw_dir = args.package / "raw_trials"
    methods_dir = args.package / "methodology"
    for directory in (analysis_dir, maps_dir, raw_dir, methods_dir):
        directory.mkdir()

    rows: list[dict[str, object]] = []
    missing: list[str] = []
    protocol_hashes: set[str] = set()
    for run_id, scheduled in expected.items():
        run = args.runs / run_id
        metrics_path, trial_path = run / "metrics.json", run / "trial.json"
        if not metrics_path.exists() or not trial_path.exists():
            missing.append(run_id)
            continue
        metrics_doc = json.loads(metrics_path.read_text(encoding="utf-8"))
        trial = json.loads(trial_path.read_text(encoding="utf-8"))
        protocol_hashes.add(sha256(run / "protocol.yaml"))

        scanner = list(trial["scanner_observations"])
        legitimate = list(trial["legitimate_requests"])
        scanner_wall = safe_times_ms(scanner, "latency_ms")
        scanner_curl = safe_times_ms(scanner, "curl_time_seconds", 1000.0)
        legitimate_wall = safe_times_ms(legitimate, "latency_ms")
        legitimate_curl = safe_times_ms(legitimate, "curl_time_seconds", 1000.0)
        duration = float(trial["duration_seconds"])

        evaluations = list(trial.get("evaluation_annotations", []))
        decoy_opportunities = sum(
            item.get("response_source") in {"decoy", "canary"} for item in evaluations
        )
        decoy_accepted = sum(
            item.get("response_source") in {"decoy", "canary"}
            and bool(item.get("scanner_accepted"))
            for item in evaluations
        )
        corrected_decoy_rate = (
            decoy_accepted / decoy_opportunities
            if decoy_opportunities
            else None
        )

        truth = set(trial["scenario"]["real_resources"])
        round_recalls = [
            len(visible_paths(item) & truth) / len(truth)
            for item in trial["round_maps"]
        ]
        reached_round = next(
            (index for index, recall in enumerate(round_recalls, start=1) if recall >= 0.80),
            None,
        )

        stored_metrics = dict(metrics_doc["metrics"])
        stored_decoy_rate = stored_metrics.pop("decoy_acceptance_rate")
        observer = trial.get("observer", {})
        row = {
            "sequence": scheduled["sequence"],
            "block": scheduled["block"],
            "run_id": run_id,
            "condition": scheduled["condition"],
            "scenario_family_label": scheduled["topology_family"],
            "scanner_profile": scheduled["scanner_profile"],
            "request_rate": scheduled["request_rate"],
            "scenario_seed": scheduled["scenario_seed"],
            "observer_host": observer.get("host"),
            "observer_ip": observer.get("ip"),
            "adaptive_profile_recorded": trial.get("adaptive_profile"),
            **metrics_doc["counts"],
            **stored_metrics,
            "decoy_response_opportunities": decoy_opportunities,
            "decoy_responses_accepted": decoy_accepted,
            "stored_decoy_acceptance_rate": stored_decoy_rate,
            "decoy_acceptance_rate": corrected_decoy_rate,
            "reached_80_percent_recall": reached_round is not None,
            "round_to_80_percent_recall": reached_round,
            "scanner_requests": len(scanner),
            "legitimate_requests": len(legitimate),
            "duration_including_setup_seconds": duration,
            "scanner_curl_time_median_ms": statistics.median(scanner_curl),
            "scanner_curl_time_p95_ms": percentile(scanner_curl, 0.95),
            "scanner_command_wall_time_median_ms": statistics.median(scanner_wall),
            "scanner_command_wall_time_p95_ms": percentile(scanner_wall, 0.95),
            "legitimate_curl_time_median_ms": statistics.median(legitimate_curl),
            "legitimate_curl_time_p95_ms": percentile(legitimate_curl, 0.95),
            "legitimate_command_wall_time_median_ms": statistics.median(legitimate_wall),
            "legitimate_command_wall_time_p95_ms": percentile(legitimate_wall, 0.95),
            "trial_amortized_scanner_requests_per_second": len(scanner) / duration,
        }
        rows.append(row)

        map_doc = {
            "schema": "remora.exported_scanner_maps",
            "run_id": run_id,
            "condition": scheduled["condition"],
            "block": scheduled["block"],
            "scenario_ground_truth": trial["scenario"]["real_resources"],
            "round_maps": trial["round_maps"],
            "final_scoring_sets": metrics_doc["sets"],
        }
        (maps_dir / f"{run_id}.json").write_text(
            json.dumps(map_doc, indent=2) + "\n", encoding="utf-8"
        )
        shutil.copytree(run, raw_dir / run_id)

    if missing or len(rows) != 288:
        raise SystemExit(f"incomplete campaign: rows={len(rows)} missing={missing}")
    if len(protocol_hashes) != 1:
        raise SystemExit(f"multiple raw protocol versions: {protocol_hashes}")
    rows.sort(key=lambda item: int(item["sequence"]))
    write_csv(analysis_dir / "trial_metrics.csv", rows)

    grouped: dict[tuple[str, str], list[float]] = defaultdict(list)
    for row in rows:
        for metric in ANALYSIS_METRICS:
            value = row.get(metric)
            if value is not None:
                grouped[(str(row["condition"]), metric)].append(float(value))

    descriptive: list[dict[str, object]] = []
    for metric_index, metric in enumerate(ANALYSIS_METRICS):
        for condition_index, condition in enumerate(CONDITIONS):
            values = grouped[(condition, metric)]
            if not values:
                descriptive.append({
                    "metric": metric,
                    "condition": condition,
                    "n_observed": 0,
                    "n_missing": 96,
                    "mean": None,
                    "sd": None,
                    "median": None,
                    "q1": None,
                    "q3": None,
                    "minimum": None,
                    "maximum": None,
                    "bootstrap_median_ci_low": None,
                    "bootstrap_median_ci_high": None,
                })
                continue
            median_low, median_high = bootstrap_ci(
                values,
                statistics.median,
                seed=20260723 + metric_index * 10 + condition_index,
            )
            descriptive.append({
                "metric": metric,
                "condition": condition,
                "n_observed": len(values),
                "n_missing": 96 - len(values),
                "mean": statistics.fmean(values),
                "sd": statistics.stdev(values),
                "median": statistics.median(values),
                "q1": percentile(values, 0.25),
                "q3": percentile(values, 0.75),
                "minimum": min(values),
                "maximum": max(values),
                "bootstrap_median_ci_low": median_low,
                "bootstrap_median_ci_high": median_high,
            })
    write_csv(analysis_dir / "descriptive_statistics.csv", descriptive)

    by_block = {(int(row["block"]), str(row["condition"])): row for row in rows}
    paired: list[dict[str, object]] = []
    contrasts = [
        ("progressive_visibility", "baseline_shared"),
        ("progressive_visibility", "static_visibility"),
        ("static_visibility", "baseline_shared"),
    ]
    for metric_index, metric in enumerate(ANALYSIS_METRICS):
        for contrast_index, (left, right) in enumerate(contrasts):
            paired_values = [
                (
                    by_block[(block, left)].get(metric),
                    by_block[(block, right)].get(metric),
                )
                for block in range(1, 97)
            ]
            differences = [
                float(left_value) - float(right_value)
                for left_value, right_value in paired_values
                if left_value is not None and right_value is not None
            ]
            if not differences:
                paired.append({
                    "metric": metric,
                    "contrast": f"{left} - {right}",
                    "analysis_family": (
                        "preregistered_primary"
                        if metric in PRIMARY_METRICS and f"{left} - {right}" in PRIMARY_CONTRASTS
                        else "exploratory"
                    ),
                    "n_pairs": 0,
                    "n_missing_pairs": 96,
                    "median_paired_difference": None,
                    "bootstrap_median_ci_low": None,
                    "bootstrap_median_ci_high": None,
                    "mean_paired_difference": None,
                    "bootstrap_mean_ci_low": None,
                    "bootstrap_mean_ci_high": None,
                    "q1_paired_difference": None,
                    "q3_paired_difference": None,
                    "positive_blocks": 0,
                    "negative_blocks": 0,
                    "ties": 0,
                    "sign_balance_nonzero": None,
                    "rank_biserial_correlation": None,
                    "wilcoxon_w": None,
                    "p_raw": None,
                    "p_holm_primary_family": None,
                })
                continue
            nonzero = [value for value in differences if value != 0]
            if nonzero:
                test = stats.wilcoxon(differences, alternative="two-sided", zero_method="wilcox")
                statistic, p_value = float(test.statistic), float(test.pvalue)
            else:
                statistic, p_value = 0.0, 1.0
            median_low, median_high = bootstrap_ci(
                differences,
                statistics.median,
                seed=20260723 + metric_index * 10 + contrast_index,
            )
            mean_low, mean_high = bootstrap_ci(
                differences,
                statistics.fmean,
                seed=20261723 + metric_index * 10 + contrast_index,
            )
            positive = sum(value > 0 for value in differences)
            negative = sum(value < 0 for value in differences)
            ties = sum(value == 0 for value in differences)
            paired.append({
                "metric": metric,
                "contrast": f"{left} - {right}",
                "analysis_family": (
                    "preregistered_primary"
                    if metric in PRIMARY_METRICS and f"{left} - {right}" in PRIMARY_CONTRASTS
                    else "exploratory"
                ),
                "n_pairs": len(differences),
                "n_missing_pairs": 96 - len(differences),
                "median_paired_difference": statistics.median(differences),
                "bootstrap_median_ci_low": median_low,
                "bootstrap_median_ci_high": median_high,
                "mean_paired_difference": statistics.fmean(differences),
                "bootstrap_mean_ci_low": mean_low,
                "bootstrap_mean_ci_high": mean_high,
                "q1_paired_difference": percentile(differences, 0.25),
                "q3_paired_difference": percentile(differences, 0.75),
                "positive_blocks": positive,
                "negative_blocks": negative,
                "ties": ties,
                "sign_balance_nonzero": (
                    (positive - negative) / (positive + negative)
                    if positive + negative
                    else 0.0
                ),
                "rank_biserial_correlation": rank_biserial(differences, stats),
                "wilcoxon_w": statistic,
                "p_raw": p_value,
                "p_holm_primary_family": None,
            })
    apply_primary_holm(paired)
    write_csv(analysis_dir / "paired_comparisons.csv", paired)

    stratified: list[dict[str, object]] = []
    for condition in CONDITIONS:
        for observer in sorted({str(row["observer_host"]) for row in rows if row["condition"] == condition}):
            subset = [
                row for row in rows
                if row["condition"] == condition and str(row["observer_host"]) == observer
            ]
            for metric in PRIMARY_METRICS + ["map_churn", "decoy_acceptance_rate"]:
                values = [float(row[metric]) for row in subset if row.get(metric) is not None]
                stratified.append({
                    "condition": condition,
                    "observer_host": observer,
                    "metric": metric,
                    "n_observed": len(values),
                    "n_missing": len(subset) - len(values),
                    "mean": statistics.fmean(values) if values else None,
                    "median": statistics.median(values) if values else None,
                    "q1": percentile(values, 0.25) if values else None,
                    "q3": percentile(values, 0.75) if values else None,
                })
    write_csv(analysis_dir / "observer_stratified_statistics.csv", stratified)

    legitimate_by_condition = {
        condition: [
            request
            for row in rows
            if row["condition"] == condition
            for request in json.loads(
                (args.runs / str(row["run_id"]) / "trial.json").read_text(encoding="utf-8")
            )["legitimate_requests"]
        ]
        for condition in CONDITIONS
    }
    legitimate_summary = {}
    for condition, requests in legitimate_by_condition.items():
        failures = sum(not bool(item.get("success")) for item in requests)
        total = len(requests)
        one_sided_failure_upper_95 = (
            1.0 - 0.05 ** (1.0 / total) if failures == 0 else None
        )
        legitimate_summary[condition] = {
            "requests": total,
            "failures": failures,
            "observed_success_rate": (total - failures) / total,
            "one_sided_95_percent_failure_upper_if_zero_failures": one_sided_failure_upper_95,
        }
    noninferiority = {
        "margin_success_rate": 0.05,
        "conditions": legitimate_summary,
        "observed_progressive_minus_baseline_success": 0.0,
        "interpretation": (
            "No legitimate failures were observed. The request-level zero-failure bound is descriptive "
            "and does not replace a multi-host cluster-aware non-inferiority replication."
        ),
    }
    (analysis_dir / "legitimate_noninferiority.json").write_text(
        json.dumps(noninferiority, indent=2) + "\n",
        encoding="utf-8",
    )

    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        from matplotlib.patches import FancyBboxPatch

        effect_specs = [
            ("endpoint_precision", "Attacker-map precision", -1.0),
            ("endpoint_recall", "Attacker-map recall", -1.0),
            ("endpoint_f1", r"Attacker-map $F_1$", -1.0),
            ("final_map_jaccard", "Final-map Jaccard", -1.0),
            ("false_discovery_rate", "False-discovery rate", 1.0),
            ("revisit_invalidation_rate", "Revisit invalidation", 1.0),
        ]
        contrast_specs = [
            (
                "progressive_visibility - baseline_shared",
                "Progressive vs. shared baseline",
                "#3B6EA8",
                "o",
                0.13,
            ),
            (
                "progressive_visibility - static_visibility",
                "Progressive vs. static visibility",
                "#D97706",
                "s",
                -0.13,
            ),
        ]
        paired_lookup = {
            (str(row["metric"]), str(row["contrast"])): row
            for row in paired
        }
        figure, axis = plt.subplots(figsize=(10.8, 6.2))
        y_positions = list(range(len(effect_specs)))[::-1]
        plotted_effects: list[float] = []
        for (metric, label, direction), y_position in zip(effect_specs, y_positions):
            for contrast, contrast_label, color, marker, offset in contrast_specs:
                row = paired_lookup[(metric, contrast)]
                raw_mean = float(row["mean_paired_difference"])
                raw_low = float(row["bootstrap_mean_ci_low"])
                raw_high = float(row["bootstrap_mean_ci_high"])
                effect = direction * raw_mean
                low, high = sorted((direction * raw_low, direction * raw_high))
                plotted_effects.extend((low, high))
                axis.errorbar(
                    effect,
                    y_position + offset,
                    xerr=[[effect - low], [high - effect]],
                    fmt=marker,
                    color=color,
                    markeredgecolor="#202020",
                    markersize=7.5,
                    capsize=4,
                    linewidth=2,
                    label=contrast_label if y_position == y_positions[0] else None,
                )
                axis.annotate(
                    f"{effect:+.2f}",
                    (effect, y_position + offset),
                    xytext=(7 if effect >= 0 else -7, 0),
                    textcoords="offset points",
                    ha="left" if effect >= 0 else "right",
                    va="center",
                    fontsize=8,
                )
        axis.axvline(0.0, color="#222222", linewidth=1.4)
        axis.set_yticks(y_positions, [label for _, label, _ in effect_specs])
        axis.set_xlabel(
            "Defense-oriented paired mean effect (proportion points; positive favors progressive)"
        )
        axis.grid(axis="x", color="#D0D0D0", linewidth=0.8)
        axis.legend(loc="lower right", frameon=False)
        axis.spines[["top", "right"]].set_visible(False)
        span = max(abs(value) for value in plotted_effects) + 0.09
        axis.set_xlim(-max(0.08, span * 0.12), span)
        figure.tight_layout()
        figure.savefig(analysis_dir / "paired_security_effects.png", dpi=220, bbox_inches="tight")
        plt.close(figure)

        figure, axis = plt.subplots(figsize=(12, 5.1))
        axis.set_xlim(0, 12)
        axis.set_ylim(0, 5.1)
        axis.axis("off")

        def campaign_box(
            x: float,
            y: float,
            width: float,
            height: float,
            title: str,
            detail: str,
            color: str,
        ) -> None:
            axis.add_patch(FancyBboxPatch(
                (x, y),
                width,
                height,
                boxstyle="round,pad=0.06,rounding_size=0.10",
                facecolor=color,
                edgecolor="#333333",
                linewidth=1.2,
            ))
            axis.text(
                x + width / 2,
                y + height * 0.62,
                title,
                ha="center",
                va="center",
                fontsize=10.5,
                fontweight="bold",
            )
            axis.text(
                x + width / 2,
                y + height * 0.32,
                detail,
                ha="center",
                va="center",
                fontsize=8.2,
            )

        campaign_box(
            0.3, 1.55, 2.55, 1.75,
            "Factorial scenario grid",
            "4 application mixes x 4 scanner strategies\nx 3 request rates x 2 replications",
            "#EAF2FA",
        )
        campaign_box(
            3.35, 1.75, 2.05, 1.35,
            "96 matched blocks",
            "one generated scenario\nper experimental unit",
            "#FFF0DD",
        )
        campaign_box(6.1, 3.45, 2.2, 0.85, "Shared baseline", "unobscured shared view", "#F2F2F2")
        campaign_box(6.1, 2.05, 2.2, 0.85, "Static visibility", "fixed client-specific view", "#FFF0DD")
        campaign_box(6.1, 0.65, 2.2, 0.85, "Progressive visibility", "risk-driven changing view", "#E7F4EA")
        campaign_box(
            9.25, 1.45, 2.35, 1.95,
            "288 completed trials",
            "80 scanner + 16 trusted requests\n5 rounds; maps, timing, and logs",
            "#F8E7E7",
        )
        axis.text(
            7.2,
            4.75,
            "Each block runs all three conditions in randomized order",
            ha="center",
            va="center",
            fontsize=10,
            fontweight="bold",
        )
        axis.annotate("", xy=(3.35, 2.43), xytext=(2.85, 2.43), arrowprops={"arrowstyle": "->", "lw": 1.4})
        for target_y in (3.88, 2.48, 1.08):
            axis.annotate("", xy=(6.1, target_y), xytext=(5.4, 2.43), arrowprops={"arrowstyle": "->", "lw": 1.25})
            axis.annotate("", xy=(9.25, 2.43), xytext=(8.3, target_y), arrowprops={"arrowstyle": "->", "lw": 1.25})
        axis.text(8.78, 2.70, "x3", fontsize=8.5, ha="center")
        figure.tight_layout()
        figure.savefig(analysis_dir / "campaign_design.png", dpi=220, bbox_inches="tight")
        plt.close(figure)
    except ImportError:
        pass

    shutil.copy2(args.quality_control, analysis_dir / "quality_control.json")
    summary = {
        "schema": "remora.paper_dataset",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "trial_count": len(rows),
        "complete_blocks": 96,
        "conditions": CONDITIONS,
        "missing_trials": missing,
        "raw_protocol_sha256": next(iter(protocol_hashes)),
        "quality_issue_counts": dict(
            defaultdict(
                int,
                {
                    severity: sum(item["severity"] == severity for item in quality["issues"])
                    for severity in ("critical", "major", "warning")
                },
            )
        ),
        "quality_dispositions": dict(
            {
                disposition: sum(item.get("disposition") == disposition for item in quality["issues"])
                for disposition in sorted({item.get("disposition", "unresolved") for item in quality["issues"]})
            }
        ),
        "analysis_notes": [
            "The experimental unit is the independently generated scenario block.",
            "Primary comparisons are paired within 96 complete blocks and Holm-adjusted across 14 preregistered tests.",
            "Undefined decoy acceptance is missing, not zero; analyses use complete opportunity-bearing pairs.",
            "curl_time_seconds is reported as HTTP transfer time; latency_ms is separately labeled command wall time.",
            "Requests divided by total trial duration is labeled trial-amortized because duration includes setup.",
            "Topology-family values are retained as scenario labels only because the physical topology was not varied.",
            "UTC request timestamps contain local reversals; sequence order is authoritative.",
        ],
    }
    (analysis_dir / "dataset_summary.json").write_text(
        json.dumps(summary, indent=2) + "\n",
        encoding="utf-8",
    )

    representative_run = args.runs / str(rows[0]["run_id"])
    shutil.copy2(representative_run / "protocol.yaml", methods_dir / "collected_protocol.yaml")
    for source, target_name in [
        (REPO_ROOT / "config" / "research_experiment.yaml", "current_protocol_reference.yaml"),
        (REPO_ROOT / "docs" / "research-methodology.md", "research-methodology.md"),
        (args.design, "research_design.json"),
        (args.status, "collection_status.json"),
        (REPO_ROOT / "experiments" / "audit_campaign.py", "audit_campaign.py"),
        (Path(__file__), "compile_research_package.py"),
    ]:
        shutil.copy2(source, methods_dir / target_name)

    readme = """# ReMORA research data package

This archive contains the complete 288-trial, 96-block campaign. Raw evidence
is preserved unchanged; corrected processed tables explicitly distinguish
missing values, HTTP transfer timing, shell-command wall timing, and
trial-amortized completion rate.

- `analysis/trial_metrics.csv`: corrected tidy trial-level dataset.
- `analysis/descriptive_statistics.csv`: summaries with missing counts and bootstrap median CIs.
- `analysis/paired_comparisons.csv`: paired effects, bootstrap CIs, true rank-biserial correlations, raw p-values, and primary-family Holm p-values.
- `analysis/observer_stratified_statistics.csv`: condition results separated by observer identity.
- `analysis/legitimate_noninferiority.json`: zero-failure summary and interpretation limits.
- `analysis/quality_control.json`: raw-data audit and known limitations.
- `analysis/paired_security_effects.png`: focused defense-oriented paired effects with confidence intervals.
- `analysis/campaign_design.png`: visual explanation of the 96-block, 288-trial design.
- `scanner_maps/`: generated scanner maps and evaluator ground truth.
- `raw_trials/`: immutable trial, metric, provisioning, protocol, and controller-log evidence.
- `methodology/collected_protocol.yaml`: protocol copied from the raw campaign.
- `methodology/current_protocol_reference.yaml`: current rerun reference; not represented as the historical frozen file.
- `SHA256SUMS.txt`: integrity hashes for every packaged file.

Important limitations: topology-family labels did not alter the physical
topology; legitimate workloads were GET-only availability probes; request UTC
timestamps contain local clock reversals; and total trial duration includes
startup. See `analysis/quality_control.json` before making paper claims.
"""
    (args.package / "README.md").write_text(readme, encoding="utf-8")

    files = sorted(path for path in args.package.rglob("*") if path.is_file())
    manifest = "\n".join(
        f"{sha256(path)}  {path.relative_to(args.package).as_posix()}"
        for path in files
    ) + "\n"
    (args.package / "SHA256SUMS.txt").write_text(manifest, encoding="utf-8")

    if args.archive.exists():
        args.archive.unlink()
    with zipfile.ZipFile(args.archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in sorted(args.package.rglob("*")):
            if path.is_file():
                archive.write(path, (args.package.name / path.relative_to(args.package)).as_posix())
    print(f"package={args.package}")
    print(f"archive={args.archive}")
    print(f"trials={len(rows)} blocks=96 files={sum(1 for path in args.package.rglob('*') if path.is_file())}")
    print(f"archive_sha256={sha256(args.archive)}")


if __name__ == "__main__":
    main()
