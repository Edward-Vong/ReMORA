#!/usr/bin/env python3
"""Compile the completed ReMORA v2 campaign into a paper-ready archive."""

from __future__ import annotations

import csv
import hashlib
import json
import math
import shutil
import statistics
import sys
import zipfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
RUNS = REPO_ROOT / "data" / "runs_v2"
DESIGN = REPO_ROOT / "data" / "campaigns_v2" / "research_design.json"
STATUS = REPO_ROOT / "data" / "campaigns_v2" / "collection_status.json"
PACKAGE = REPO_ROOT / "research_data_package_v2"
ARCHIVE = REPO_ROOT / "research_data_package_v2.zip"
CONDITIONS = ["baseline_shared", "static_visibility", "progressive_visibility"]


def percentile(values: list[float], p: float) -> float:
    ordered = sorted(values)
    position = (len(ordered) - 1) * p
    low, high = math.floor(position), math.ceil(position)
    if low == high:
        return ordered[low]
    return ordered[low] + (ordered[high] - ordered[low]) * (position - low)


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


def main() -> None:
    design = json.loads(DESIGN.read_text(encoding="utf-8"))
    status = json.loads(STATUS.read_text(encoding="utf-8"))
    expected = {item["run_id"]: item for item in design["trials"]}
    if len(expected) != 288 or len(status) != 288:
        raise SystemExit(f"incomplete campaign: design={len(expected)}, status={len(status)}")

    if PACKAGE.exists():
        shutil.rmtree(PACKAGE)
    PACKAGE.mkdir()
    analysis_dir = PACKAGE / "analysis"
    maps_dir = PACKAGE / "scanner_maps"
    raw_dir = PACKAGE / "raw_trials"
    methods_dir = PACKAGE / "methodology"
    for directory in (analysis_dir, maps_dir, raw_dir, methods_dir):
        directory.mkdir()

    rows: list[dict[str, object]] = []
    missing: list[str] = []
    for run_id, scheduled in expected.items():
        run = RUNS / run_id
        metrics_path, trial_path = run / "metrics.json", run / "trial.json"
        if not metrics_path.exists() or not trial_path.exists():
            missing.append(run_id)
            continue
        metrics_doc = json.loads(metrics_path.read_text(encoding="utf-8"))
        trial = json.loads(trial_path.read_text(encoding="utf-8"))
        latencies = [float(item["latency_ms"]) for item in trial["scanner_observations"]]
        legitimate_latencies = [float(item["latency_ms"]) for item in trial["legitimate_requests"]]
        duration = float(trial["duration_seconds"])
        row = {
            "sequence": scheduled["sequence"],
            "block": scheduled["block"],
            "run_id": run_id,
            "condition": scheduled["condition"],
            "topology_family": scheduled["topology_family"],
            "scanner_profile": scheduled["scanner_profile"],
            "request_rate": scheduled["request_rate"],
            "scenario_seed": scheduled["scenario_seed"],
            **metrics_doc["counts"],
            **metrics_doc["metrics"],
            "scanner_requests": len(trial["scanner_observations"]),
            "legitimate_requests": len(trial["legitimate_requests"]),
            "duration_seconds": duration,
            "scanner_latency_median_ms": statistics.median(latencies),
            "scanner_latency_p95_ms": percentile(latencies, 0.95),
            "legitimate_latency_median_ms": statistics.median(legitimate_latencies),
            "legitimate_latency_p95_ms": percentile(legitimate_latencies, 0.95),
            "throughput_requests_per_second": len(trial["scanner_observations"]) / duration,
        }
        rows.append(row)

        map_doc = {
            "schema": "remora.exported_scanner_maps.v2",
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
    rows.sort(key=lambda item: int(item["sequence"]))
    write_csv(analysis_dir / "trial_metrics.csv", rows)

    excluded = {
        "sequence", "block", "run_id", "condition", "topology_family",
        "scanner_profile", "request_rate", "scenario_seed",
    }
    metric_names = [
        name for name, value in rows[0].items()
        if name not in excluded and isinstance(value, (int, float))
    ]
    grouped: dict[tuple[str, str], list[float]] = defaultdict(list)
    for row in rows:
        for metric in metric_names:
            grouped[(str(row["condition"]), metric)].append(float(row[metric]))

    descriptive: list[dict[str, object]] = []
    for metric in metric_names:
        for condition in CONDITIONS:
            values = grouped[(condition, metric)]
            descriptive.append({
                "metric": metric,
                "condition": condition,
                "n": len(values),
                "mean": statistics.fmean(values),
                "sd": statistics.stdev(values),
                "median": statistics.median(values),
                "q1": percentile(values, 0.25),
                "q3": percentile(values, 0.75),
                "minimum": min(values),
                "maximum": max(values),
            })
    write_csv(analysis_dir / "descriptive_statistics.csv", descriptive)

    by_block = {(int(row["block"]), str(row["condition"])): row for row in rows}
    paired: list[dict[str, object]] = []
    try:
        from scipy import stats
    except ImportError:
        stats = None
    for metric in metric_names:
        for left, right in [
            ("progressive_visibility", "baseline_shared"),
            ("progressive_visibility", "static_visibility"),
            ("static_visibility", "baseline_shared"),
        ]:
            differences = [
                float(by_block[(block, left)][metric]) -
                float(by_block[(block, right)][metric])
                for block in range(1, 97)
            ]
            nonzero = [value for value in differences if value != 0]
            p_value: float | None = None
            statistic: float | None = None
            if stats is not None:
                if nonzero:
                    test = stats.wilcoxon(differences, zero_method="wilcox")
                    statistic, p_value = float(test.statistic), float(test.pvalue)
                else:
                    statistic, p_value = 0.0, 1.0
            paired.append({
                "metric": metric,
                "contrast": f"{left} - {right}",
                "n_blocks": 96,
                "median_paired_difference": statistics.median(differences),
                "mean_paired_difference": statistics.fmean(differences),
                "q1_paired_difference": percentile(differences, 0.25),
                "q3_paired_difference": percentile(differences, 0.75),
                "positive_blocks": sum(value > 0 for value in differences),
                "negative_blocks": sum(value < 0 for value in differences),
                "ties": sum(value == 0 for value in differences),
                "rank_biserial_direction": (
                    sum(value > 0 for value in differences) -
                    sum(value < 0 for value in differences)
                ) / 96,
                "wilcoxon_w": statistic,
                "p_raw": p_value,
            })
    write_csv(analysis_dir / "paired_comparisons.csv", paired)

    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt

        plotted = [
            "endpoint_precision", "endpoint_recall", "endpoint_f1",
            "false_discovery_rate", "final_map_jaccard",
            "revisit_invalidation_rate", "decoy_acceptance_rate",
            "map_churn", "legitimate_success",
        ]
        labels = ["Baseline", "Static", "Progressive"]
        colors = ["#4C78A8", "#F2CF5B", "#E45756"]
        figure, axes = plt.subplots(3, 3, figsize=(14, 11))
        for axis, metric in zip(axes.flat, plotted):
            values = [grouped[(condition, metric)] for condition in CONDITIONS]
            parts = axis.boxplot(values, patch_artist=True, labels=labels, showmeans=True)
            for patch, color in zip(parts["boxes"], colors):
                patch.set_facecolor(color)
            axis.set_title(metric.replace("_", " "))
            axis.tick_params(axis="x", rotation=18)
            axis.grid(axis="y", alpha=0.25)
        figure.suptitle("ReMORA v2 campaign: 96 randomized complete blocks")
        figure.tight_layout()
        figure.savefig(analysis_dir / "condition_distributions.png", dpi=200, bbox_inches="tight")
        plt.close(figure)
    except ImportError:
        pass

    summary = {
        "schema": "remora.paper_dataset.v2",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "trial_count": len(rows),
        "complete_blocks": 96,
        "conditions": CONDITIONS,
        "missing_trials": missing,
        "analysis_notes": [
            "The experimental unit is the independently generated scenario block.",
            "All comparisons are paired within the 96 complete randomized blocks.",
            "Raw p-values are exploratory until the paper's preregistered hypothesis families and Holm correction are applied.",
            "Exact-looking boundary values are retained as observations, but distribution tables expose variation, ties, and denominators.",
        ],
    }
    (analysis_dir / "dataset_summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )

    for source in [
        REPO_ROOT / "config" / "research_experiment_v2.yaml",
        REPO_ROOT / "docs" / "research-methodology-v2.md",
        REPO_ROOT / "docs" / "ubuntu-validation-and-paper-guide.md",
        DESIGN,
        STATUS,
    ]:
        shutil.copy2(source, methods_dir / source.name)
    shutil.copy2(Path(__file__), methods_dir / Path(__file__).name)

    readme = """# ReMORA v2 research data package

This archive contains the complete 288-trial, 96-block corrected campaign.

- `analysis/trial_metrics.csv`: tidy trial-level dataset for R, Python, SPSS, or Excel.
- `analysis/descriptive_statistics.csv`: distribution summaries by condition.
- `analysis/paired_comparisons.csv`: within-block effect summaries and Wilcoxon tests.
- `scanner_maps/`: the generated scanner maps plus ground truth for each trial.
- `raw_trials/`: immutable trial, metric, provisioning, protocol, and controller-log evidence.
- `methodology/`: frozen design, collection record, protocol, methodology, and compiler.
- `SHA256SUMS.txt`: integrity hashes for every packaged file.

Do not treat raw p-values as final confirmatory inference. Apply the multiplicity
families specified in the methodology and report effect sizes, distributions,
confidence intervals, and adjusted p-values together.
"""
    (PACKAGE / "README.md").write_text(readme, encoding="utf-8")

    files = sorted(path for path in PACKAGE.rglob("*") if path.is_file())
    manifest = "\n".join(
        f"{sha256(path)}  {path.relative_to(PACKAGE).as_posix()}" for path in files
    ) + "\n"
    (PACKAGE / "SHA256SUMS.txt").write_text(manifest, encoding="utf-8")

    if ARCHIVE.exists():
        ARCHIVE.unlink()
    with zipfile.ZipFile(ARCHIVE, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in sorted(PACKAGE.rglob("*")):
            if path.is_file():
                archive.write(path, (PACKAGE.name / path.relative_to(PACKAGE)).as_posix())
    print(f"package={PACKAGE}")
    print(f"archive={ARCHIVE}")
    print(f"trials={len(rows)} blocks=96 files={sum(1 for p in PACKAGE.rglob('*') if p.is_file())}")
    print(f"archive_sha256={sha256(ARCHIVE)}")


if __name__ == "__main__":
    main()
