#!/usr/bin/env python3
"""Audit the completed ReMORA v2 campaign without modifying raw evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import statistics
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from experiments.research_v2 import score_trial_v2

CONDITIONS = ("baseline_shared", "static_visibility", "progressive_visibility")
ERROR_PATTERN = re.compile(r"traceback|exception|fatal|error", re.IGNORECASE)


def digest(path: Path) -> str:
    value = hashlib.sha256()
    value.update(path.read_bytes())
    return value.hexdigest()


def same_number(left: Any, right: Any, tolerance: float = 1e-12) -> bool:
    if left is None or right is None:
        return left is right
    return math.isclose(float(left), float(right), rel_tol=tolerance, abs_tol=tolerance)


def add_issue(
    issues: list[dict[str, Any]],
    severity: str,
    code: str,
    message: str,
    examples: list[str] | None = None,
    count: int | None = None,
    disposition: str = "unresolved",
) -> None:
    issues.append({
        "severity": severity,
        "code": code,
        "message": message,
        "count": count,
        "examples": (examples or [])[:10],
        "disposition": disposition,
    })


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=Path, default=REPO_ROOT / "data" / "runs_v2")
    parser.add_argument(
        "--design",
        type=Path,
        default=REPO_ROOT / "data" / "campaigns_v2" / "research_design.json",
    )
    parser.add_argument(
        "--status",
        type=Path,
        default=REPO_ROOT / "data" / "campaigns_v2" / "collection_status.json",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=REPO_ROOT / "data" / "campaigns_v2" / "quality_control.json",
    )
    args = parser.parse_args()

    design = json.loads(args.design.read_text(encoding="utf-8"))
    status = json.loads(args.status.read_text(encoding="utf-8"))
    expected = {item["run_id"]: item for item in design["trials"]}
    directories = {path.name: path for path in args.runs.iterdir() if path.is_dir()}
    issues: list[dict[str, Any]] = []
    qc_rows: list[dict[str, Any]] = []

    missing = sorted(set(expected) - set(directories))
    unexpected = sorted(set(directories) - set(expected))
    if missing:
        add_issue(issues, "critical", "missing_run_directories", "Scheduled runs are missing.", missing, len(missing))
    if unexpected:
        add_issue(issues, "warning", "unexpected_run_directories", "Unscheduled runs exist.", unexpected, len(unexpected))

    status_ids = [item.get("run_id") for item in status]
    if len(status_ids) != len(set(status_ids)):
        add_issue(issues, "critical", "duplicate_status_records", "Collection status contains duplicate run IDs.")
    incomplete_status = [str(item.get("run_id")) for item in status if item.get("status") != "complete"]
    if incomplete_status:
        add_issue(issues, "critical", "incomplete_status", "Collection status contains incomplete trials.", incomplete_status)

    condition_counts: Counter[str] = Counter()
    observer_counts: Counter[tuple[str, str]] = Counter()
    protocol_hashes: Counter[str] = Counter()
    missing_sources: Counter[str] = Counter()
    decoy_opportunity_zero: Counter[str] = Counter()
    controller_error_runs: list[str] = []
    metric_mismatch_runs: list[str] = []
    timestamp_reversal_runs: list[str] = []
    timestamp_reversals = 0
    maximum_timestamp_reversal_ms = 0.0
    enforced_delay_runs: dict[str, int] = {}
    unconfirmed_delay_runs: list[str] = []
    scanner_counts: list[int] = []
    legitimate_counts: list[int] = []
    round_counts: list[int] = []
    revisit_counts: list[int] = []
    duration_values: defaultdict[str, list[float]] = defaultdict(list)
    wall_latencies: defaultdict[str, list[float]] = defaultdict(list)
    curl_latencies: defaultdict[str, list[float]] = defaultdict(list)

    for run_id, scheduled in expected.items():
        run = directories.get(run_id)
        if run is None:
            continue
        required = ("trial.json", "metrics.json", "protocol.yaml", "provisioning.json", "controller.log")
        missing_files = [name for name in required if not (run / name).exists()]
        if missing_files:
            add_issue(
                issues, "critical", "missing_trial_artifacts",
                f"{run_id} is missing required artifacts.", missing_files,
            )
            continue

        trial = json.loads((run / "trial.json").read_text(encoding="utf-8"))
        metrics = json.loads((run / "metrics.json").read_text(encoding="utf-8"))
        condition = str(scheduled["condition"])
        condition_counts[condition] += 1
        observer = trial.get("observer", {})
        observer_counts[(condition, str(observer.get("host")))] += 1
        protocol_hashes[digest(run / "protocol.yaml")] += 1

        observations = list(trial.get("scanner_observations", []))
        legitimate = list(trial.get("legitimate_requests", []))
        rounds = list(trial.get("round_maps", []))
        revisits = list(trial.get("revisits", []))
        evaluations = list(trial.get("evaluation_annotations", []))
        scanner_counts.append(len(observations))
        legitimate_counts.append(len(legitimate))
        round_counts.append(len(rounds))
        revisit_counts.append(len(revisits))
        duration_values[condition].append(float(trial.get("duration_seconds", 0.0)))

        for item in observations:
            if item.get("response_source") is None:
                missing_sources[f"{condition}:scanner"] += 1
            if item.get("latency_ms") is not None:
                wall_latencies[condition].append(float(item["latency_ms"]))
            if item.get("curl_time_seconds") is not None:
                curl_latencies[condition].append(float(item["curl_time_seconds"]) * 1000.0)
        delayed_requests = sum(
            item.get("curl_time_seconds") is not None
            and float(item["curl_time_seconds"]) >= 0.5
            for item in observations
        )
        if condition == "progressive_visibility" and delayed_requests >= 10:
            enforced_delay_runs[run_id] = delayed_requests
        for item in legitimate:
            if item.get("response_source") is None:
                missing_sources[f"{condition}:legitimate"] += 1

        decoy_responses = sum(
            item.get("response_source") in {"decoy", "canary"} for item in evaluations
        )
        if decoy_responses == 0:
            decoy_opportunity_zero[condition] += 1

        recomputed = score_trial_v2(trial)
        mismatch = False
        for key, value in recomputed["metrics"].items():
            stored_value = metrics.get("metrics", {}).get(key)
            legacy_undefined_decoy = (
                key == "decoy_acceptance_rate"
                and value is None
                and stored_value == 0
                and decoy_responses == 0
            )
            if not legacy_undefined_decoy and (
                key not in metrics.get("metrics", {}) or not same_number(value, stored_value)
            ):
                mismatch = True
        if any(
            metrics.get("counts", {}).get(key) != value
            for key, value in recomputed["counts"].items()
            if key in metrics.get("counts", {})
        ):
            mismatch = True
        if mismatch:
            metric_mismatch_runs.append(run_id)

        log_text = (run / "controller.log").read_text(encoding="utf-8", errors="replace")
        suspicious_lines = [
            line for line in log_text.splitlines()
            if ERROR_PATTERN.search(line) and "error behavior" not in line.lower()
        ]
        if suspicious_lines:
            controller_error_runs.append(run_id)
        if run_id in enforced_delay_runs and "action=delay" not in log_text:
            unconfirmed_delay_runs.append(run_id)

        timestamps = []
        for item in observations:
            try:
                timestamps.append(datetime.fromisoformat(str(item["timestamp"])))
            except (KeyError, ValueError):
                pass
        reversals = [
            (right - left).total_seconds() * 1000.0
            for left, right in zip(timestamps, timestamps[1:])
            if right < left
        ]
        monotonic = not reversals
        if reversals:
            timestamp_reversal_runs.append(run_id)
            timestamp_reversals += len(reversals)
            maximum_timestamp_reversal_ms = max(
                maximum_timestamp_reversal_ms,
                max(abs(value) for value in reversals),
            )
        duplicate_count = len(observations) - len({item.get("path") for item in observations})
        qc_rows.append({
            "run_id": run_id,
            "sequence": scheduled["sequence"],
            "block": scheduled["block"],
            "condition": condition,
            "topology_family": scheduled["topology_family"],
            "scanner_profile": scheduled["scanner_profile"],
            "request_rate": scheduled["request_rate"],
            "observer_host": observer.get("host"),
            "scanner_requests": len(observations),
            "legitimate_requests": len(legitimate),
            "round_maps": len(rounds),
            "revisits_recorded": len(revisits),
            "duplicate_probe_occurrences": duplicate_count,
            "evaluation_annotations": len(evaluations),
            "decoy_response_opportunities": decoy_responses,
            "diagnostic_no_pacing": bool(trial.get("diagnostic_no_pacing")),
            "timestamps_monotonic": monotonic,
            "duration_seconds": trial.get("duration_seconds"),
            "metric_recompute_match": not mismatch,
        })

    if metric_mismatch_runs:
        add_issue(
            issues, "critical", "metric_recompute_mismatch",
            "Stored metrics do not match a fresh score from raw trial data.",
            metric_mismatch_runs, len(metric_mismatch_runs),
        )
    if missing_sources:
        add_issue(
            issues, "critical", "missing_response_source",
            "Some requests lack evaluator response-source labels.",
            [f"{key}={value}" for key, value in sorted(missing_sources.items())],
            sum(missing_sources.values()),
        )
    if controller_error_runs:
        add_issue(
            issues, "warning", "controller_error_text",
            "Controller logs contain error-like text and require manual review.",
            controller_error_runs, len(controller_error_runs),
        )
    if decoy_opportunity_zero:
        add_issue(
            issues, "major", "zero_decoy_opportunity_scored_as_zero",
            "Trials with no decoy responses are stored as zero decoy acceptance; zero is not distinguishable from a true zero rate.",
            [f"{key}={value}" for key, value in sorted(decoy_opportunity_zero.items())],
            sum(decoy_opportunity_zero.values()),
            "corrected_in_processed_tables",
        )
    if len(protocol_hashes) != 1:
        add_issue(
            issues, "critical", "multiple_protocol_versions",
            "Raw trials contain more than one protocol hash.",
            [f"{key}={value}" for key, value in protocol_hashes.items()],
        )

    for field, values, expected_value in [
        ("scanner requests", scanner_counts, 80),
        ("legitimate requests", legitimate_counts, 16),
        ("round maps", round_counts, 5),
    ]:
        bad = [row["run_id"] for row in qc_rows if int(row[field.replace(" ", "_")]) != expected_value]
        if bad:
            add_issue(issues, "critical", f"unexpected_{field.replace(' ', '_')}", f"Trials have unexpected {field}.", bad)

    diagnostic = [row["run_id"] for row in qc_rows if row["diagnostic_no_pacing"]]
    annotation_mismatch = [
        row["run_id"] for row in qc_rows
        if row["evaluation_annotations"] != row["scanner_requests"]
    ]
    revisit_mismatch = [
        row["run_id"] for row in qc_rows
        if row["revisits_recorded"] != row["duplicate_probe_occurrences"]
    ]
    if diagnostic:
        add_issue(issues, "critical", "diagnostic_trials_in_campaign", "No-pacing trials appear in confirmatory data.", diagnostic)
    if timestamp_reversal_runs:
        add_issue(
            issues, "major", "nonmonotonic_wall_clock_timestamps",
            "UTC wall-clock timestamps reverse locally in some sequential requests; sequence is reliable but timestamp-difference analyses are not.",
            timestamp_reversal_runs, len(timestamp_reversal_runs),
            "unresolved_raw_recording_limitation",
        )
    if annotation_mismatch:
        add_issue(issues, "critical", "annotation_count_mismatch", "Evaluation annotation counts do not match scanner requests.", annotation_mismatch)
    if revisit_mismatch:
        add_issue(issues, "critical", "revisit_count_mismatch", "Recorded revisits do not match duplicate probe occurrences.", revisit_mismatch)

    add_issue(
        issues, "major", "topology_family_not_provisioned",
        "The topology-family field changes the scenario seed but BasicTopology is identical in every trial; topology-family interaction claims are unsupported.",
        disposition="unresolved_design_limitation",
    )
    add_issue(
        issues, "major", "static_condition_is_profile_mixture",
        "Static visibility alternates unknown and suspicious observer identities: unknown blocks receive a perfect full view while suspicious blocks receive the restricted/deceptive view. Aggregate static medians are mixtures and require observer-stratified reporting.",
        disposition="corrected_by_observer_stratification",
    )
    add_issue(
        issues, "major", "decoy_comparison_is_opportunity_conditioned",
        "Decoy acceptance is defined only after a decoy response occurs. Opportunity-bearing blocks differ by condition, so complete-case decoy comparisons are exploratory and potentially selection-biased.",
        disposition="unresolved_analysis_limitation",
    )
    add_issue(
        issues, "major", "legitimate_workload_is_path_availability",
        "Authentication and API workloads are GET-only endpoint checks without sessions, credentials, payloads, or semantic response validation.",
        disposition="corrected_in_methodology_scope",
    )
    add_issue(
        issues, "major", "trial_duration_includes_setup",
        "Trial duration starts before controller and topology startup; requests/duration is not scanner active-phase throughput.",
        disposition="corrected_label_only",
    )
    add_issue(
        issues, "major", "wall_latency_mislabeled",
        "latency_ms measures Mininet shell-command wall time; curl_time_seconds is the HTTP transfer timing and must be reported separately.",
        disposition="corrected_in_processed_tables",
    )
    add_issue(
        issues, "major", "planned_analyses_missing",
        "Formal mixed-effects interaction tests and elapsed time-to-80%-recall remain unavailable. The corrected package now supplies Holm adjustment, bootstrap confidence intervals, round-to-80%-recall, and a bounded zero-failure non-inferiority summary.",
        disposition="partially_corrected",
    )
    add_issue(
        issues, "major", "effect_size_mislabeled",
        "rank_biserial_direction is a sign-count balance divided by all blocks, not a rank-biserial correlation.",
        disposition="corrected_in_processed_tables",
    )
    add_issue(
        issues, "warning", "adaptive_profile_not_recorded",
        "Historical trial records predate named adaptive profiles; the effective profile must be documented from code provenance rather than the raw trial field.",
        disposition="unresolved_provenance_limitation",
    )
    if enforced_delay_runs:
        add_issue(
            issues, "informational", "enforced_delay_latency_cluster",
            "Progressive trials with at least ten transfers of 0.5 seconds or longer coincide with recorded OpenFlow delay actions. These are intended defensive-delay observations, not transport recording failures.",
            [f"{key}={value} delayed requests" for key, value in sorted(enforced_delay_runs.items())],
            len(enforced_delay_runs),
            "working_as_designed",
        )
    if unconfirmed_delay_runs:
        add_issue(
            issues, "warning", "unconfirmed_latency_cluster",
            "Long-transfer clusters were found without a matching delay action in the controller log.",
            unconfirmed_delay_runs,
            len(unconfirmed_delay_runs),
            "requires_manual_review",
        )

    output = {
        "schema": "remora.campaign_quality_control.v1",
        "generated_at": datetime.now().astimezone().isoformat(),
        "campaign": {
            "design_trials": len(expected),
            "status_records": len(status),
            "run_directories": len(directories),
            "condition_counts": dict(condition_counts),
            "observer_counts": {
                f"{condition}:{observer}": count
                for (condition, observer), count in sorted(observer_counts.items())
            },
            "protocol_hashes": dict(protocol_hashes),
            "scanner_requests": {"minimum": min(scanner_counts), "maximum": max(scanner_counts)},
            "legitimate_requests": {"minimum": min(legitimate_counts), "maximum": max(legitimate_counts)},
            "round_maps": {"minimum": min(round_counts), "maximum": max(round_counts)},
            "revisits": {
                "minimum": min(revisit_counts),
                "maximum": max(revisit_counts),
                "mean": statistics.fmean(revisit_counts),
            },
            "timestamp_reversals": {
                "affected_runs": len(timestamp_reversal_runs),
                "events": timestamp_reversals,
                "maximum_backward_step_ms": maximum_timestamp_reversal_ms,
            },
        },
        "latency_summary_ms": {
            condition: {
                "wall_median": statistics.median(wall_latencies[condition]),
                "curl_median": statistics.median(curl_latencies[condition]),
                "wall_maximum": max(wall_latencies[condition]),
                "curl_maximum": max(curl_latencies[condition]),
            }
            for condition in CONDITIONS
        },
        "issues": issues,
        "trial_quality_control": qc_rows,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    print(args.output)
    print(f"issues={len(issues)} critical={sum(i['severity'] == 'critical' for i in issues)} "
          f"major={sum(i['severity'] == 'major' for i in issues)} "
          f"warning={sum(i['severity'] == 'warning' for i in issues)}")


if __name__ == "__main__":
    main()
