#!/usr/bin/env python3
"""Analyze the 30-block confirmatory ReMORA campaign."""

from __future__ import annotations

import csv
import json
import math
import random
import statistics
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from scipy import stats

CONDITIONS = ["baseline_shared", "static_visibility", "progressive_visibility"]
METRICS = [
    "web_map_accuracy", "web_surface_completeness", "attacker_confidence",
    "map_reuse", "map_transferability", "probe_waste", "decoy_engagement",
    "legitimate_user_success", "false_visibility_event_rate",
    "http_response_latency_median_ms", "http_response_latency_p95_ms",
    "throughput_requests_per_second",
]
CONTRASTS = [
    ("progressive_visibility", "baseline_shared"),
    ("progressive_visibility", "static_visibility"),
]


def percentile(values: list[float], p: float) -> float:
    ordered = sorted(values)
    index = (len(ordered) - 1) * p
    lo, hi = math.floor(index), math.ceil(index)
    return ordered[lo] if lo == hi else ordered[lo] + (ordered[hi] - ordered[lo]) * (index - lo)


def bootstrap_median_ci(values: list[float], seed: int, n: int = 10_000) -> tuple[float, float]:
    rng = random.Random(seed)
    samples = [statistics.median(rng.choices(values, k=len(values))) for _ in range(n)]
    return percentile(samples, 0.025), percentile(samples, 0.975)


def holm(rows: list[dict[str, object]]) -> None:
    finite = sorted((row for row in rows if row["p_raw"] is not None), key=lambda row: float(row["p_raw"]))
    running = 0.0
    m = len(finite)
    for rank, row in enumerate(finite):
        running = max(running, min(1.0, float(row["p_raw"]) * (m - rank)))
        row["p_holm"] = running


def main() -> None:
    campaign = json.loads((REPO_ROOT / "data/campaigns/research_campaign.json").read_text(encoding="utf-8"))
    output = REPO_ROOT / "data/analysis/confirmatory"
    output.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, object]] = []
    missing: list[str] = []
    for trial in campaign["trials"]:
        path = REPO_ROOT / "data/runs" / trial["run_id"] / "metrics.json"
        manifest = path.with_name("manifest.yaml")
        if not path.exists() or not manifest.exists():
            missing.append(trial["run_id"])
            continue
        document = json.loads(path.read_text(encoding="utf-8"))
        rows.append({**trial, **document["metrics"]})
    if missing or len(rows) != 90:
        raise SystemExit(f"campaign incomplete: rows={len(rows)} missing={missing}")

    with (output / "trial_metrics.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader(); writer.writerows(rows)

    by = {(int(row["block"]), str(row["condition"])): row for row in rows}
    descriptive: list[dict[str, object]] = []
    global_tests: list[dict[str, object]] = []
    for mi, metric in enumerate(METRICS):
        groups = [[float(by[(block, condition)][metric]) for block in range(1, 31)] for condition in CONDITIONS]
        for ci, (condition, values) in enumerate(zip(CONDITIONS, groups)):
            lo, hi = bootstrap_median_ci(values, 20260722 + mi * 10 + ci)
            descriptive.append({
                "metric": metric, "condition": condition, "n": len(values),
                "median": statistics.median(values), "q1": percentile(values, .25),
                "q3": percentile(values, .75), "bootstrap_ci_low": lo, "bootstrap_ci_high": hi,
                "mean": statistics.fmean(values), "sd": statistics.stdev(values),
            })
        try:
            statistic, p = stats.friedmanchisquare(*groups)
            if not math.isfinite(float(statistic)) or not math.isfinite(float(p)):
                statistic, p = 0.0, 1.0
            global_tests.append({"metric": metric, "friedman_chi2": statistic, "p_raw": p})
        except ValueError:
            global_tests.append({"metric": metric, "friedman_chi2": 0.0, "p_raw": 1.0})

    paired: list[dict[str, object]] = []
    for metric in METRICS:
        for left, right in CONTRASTS:
            a = [float(by[(block, left)][metric]) for block in range(1, 31)]
            b = [float(by[(block, right)][metric]) for block in range(1, 31)]
            diffs = [x - y for x, y in zip(a, b)]
            if all(value == 0 for value in diffs):
                statistic, p = 0.0, 1.0
            else:
                result = stats.wilcoxon(a, b, alternative="two-sided", zero_method="wilcox")
                statistic, p = float(result.statistic), float(result.pvalue)
            paired.append({
                "metric": metric, "contrast": f"{left} - {right}", "n_blocks": 30,
                "median_paired_difference": statistics.median(diffs),
                "mean_paired_difference": statistics.fmean(diffs),
                "wilcoxon_w": statistic, "p_raw": p, "p_holm": None,
                "rank_biserial": (sum(d > 0 for d in diffs) - sum(d < 0 for d in diffs)) / 30,
            })
    holm(paired)

    for filename, data in [("descriptive_statistics.csv", descriptive), ("friedman_tests.csv", global_tests), ("paired_tests.csv", paired)]:
        with (output / filename).open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(data[0])); writer.writeheader(); writer.writerows(data)

    plotted = ["web_map_accuracy", "map_transferability", "probe_waste", "decoy_engagement", "legitimate_user_success", "http_response_latency_median_ms"]
    fig, axes = plt.subplots(2, 3, figsize=(13, 7.5))
    labels = ["Baseline", "Static", "Progressive"]
    colors = ["#4C78A8", "#F2CF5B", "#E45756"]
    for ax, metric in zip(axes.flat, plotted):
        values = [[float(by[(block, c)][metric]) for block in range(1, 31)] for c in CONDITIONS]
        parts = ax.boxplot(values, patch_artist=True, labels=labels, showmeans=True)
        for patch, color in zip(parts["boxes"], colors): patch.set_facecolor(color)
        ax.set_title(metric.replace("_", " "))
        ax.tick_params(axis="x", rotation=20)
        ax.grid(axis="y", alpha=.25)
    fig.suptitle("ReMORA confirmatory campaign (30 randomized complete blocks)")
    fig.tight_layout()
    fig.savefig(output / "confirmatory_results.png", dpi=200, bbox_inches="tight")
    plt.close(fig)

    summary = {"schema": "remora.confirmatory_analysis.v1", "trial_count": 90, "complete_blocks": 30,
               "missing_runs": missing, "conditions": CONDITIONS, "descriptive": descriptive,
               "friedman_tests": global_tests, "paired_tests": paired}
    (output / "analysis.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(output)


if __name__ == "__main__":
    main()
