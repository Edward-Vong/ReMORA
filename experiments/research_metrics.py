"""Compute methodology-aligned metrics from one normalized trial record."""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
from statistics import median
from typing import Any, Iterable


VISIBLE_STATUSES = {200, 201, 301, 302, 401, 403}


def ratio(numerator: float, denominator: float) -> float:
    return numerator / denominator if denominator else 0.0


def percentile(values: Iterable[float], q: float) -> float | None:
    ordered = sorted(float(value) for value in values)
    if not ordered:
        return None
    position = (len(ordered) - 1) * q
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    fraction = position - lower
    return ordered[lower] * (1 - fraction) + ordered[upper] * fraction


def response_signature(item: dict[str, Any]) -> tuple[Any, ...]:
    return (item.get("status"), item.get("content_sha256"), item.get("response_source"))


def score_trial(trial: dict[str, Any]) -> dict[str, Any]:
    probes = list(trial.get("probes", []))
    truth = trial.get("ground_truth", {})
    real_resources = set(truth.get("real_resources", []))
    discovered_real = set(trial.get("attacker_map", {}).get("real_resources", []))
    claimed_real = set(trial.get("attacker_map", {}).get("claimed_real_resources", []))
    decoy_probes = [p for p in probes if p.get("response_source") in {"decoy", "canary"}]
    wasted = [
        p for p in probes
        if p.get("response_source") in {"decoy", "canary", "hidden"}
        or p.get("status") in {None, 0, 404}
        or p.get("curl_exit_code") not in {None, 0}
    ]
    repeats: dict[str, list[tuple[Any, ...]]] = {}
    for probe in probes:
        repeat_key = f"{probe.get('method', 'GET')} {probe.get('url')}"
        repeats.setdefault(repeat_key, []).append(response_signature(probe))
    repeated_sets = [values for values in repeats.values() if len(values) > 1]
    consistent_pairs = sum(len(values) - 1 for values in repeated_sets if len(set(values)) == 1)
    total_pairs = sum(len(values) - 1 for values in repeated_sets)
    useful_threshold = float(trial.get("useful_map_threshold", 0.8))
    useful_time = None
    for snapshot in trial.get("map_snapshots", []):
        if float(snapshot.get("completeness", 0.0)) >= useful_threshold:
            useful_time = snapshot.get("elapsed_seconds")
            break
    legitimate = list(trial.get("legitimate_requests", []))
    latency = [p["latency_ms"] for p in probes if p.get("latency_ms") is not None]
    legitimate_successes = sum(bool(item.get("success")) for item in legitimate)
    false_visibility = sum(
        bool(item.get("false_visibility_event")) or not bool(item.get("success"))
        for item in legitimate
    )
    expected_transitions = list(trial.get("expected_policy_sequence", []))
    observed_transitions = list(trial.get("observed_policy_sequence", []))
    transition_matches = sum(a == b for a, b in zip(expected_transitions, observed_transitions))
    duration = float(trial.get("duration_seconds", 0.0))
    return {
        "schema": "remora.research_metrics.v1",
        "run_id": trial.get("run_id"),
        "condition": trial.get("condition"),
        "metrics": {
            "web_map_accuracy": ratio(len(discovered_real), len(claimed_real)),
            "web_surface_completeness": ratio(len(discovered_real), len(real_resources)),
            "attacker_confidence": ratio(consistent_pairs, total_pairs),
            "map_reuse": float(trial.get("map_reuse", 0.0)),
            "map_transferability": float(trial.get("map_transferability", 0.0)),
            "probe_waste": ratio(len(wasted), len(probes)),
            "decoy_engagement": ratio(len(decoy_probes), len(probes)),
            "time_to_useful_map_seconds": useful_time,
            "legitimate_user_success": ratio(legitimate_successes, len(legitimate)),
            "false_visibility_event_rate": ratio(false_visibility, len(legitimate)),
            "http_response_latency_median_ms": median(latency) if latency else None,
            "http_response_latency_p95_ms": percentile(latency, 0.95),
            "throughput_requests_per_second": ratio(len(probes), duration),
            "visibility_escalation_accuracy": (
                ratio(transition_matches, len(expected_transitions))
                if expected_transitions else None
            ),
        },
        "counts": {
            "probes": len(probes),
            "wasted_probes": len(wasted),
            "decoy_or_canary_probes": len(decoy_probes),
            "legitimate_requests": len(legitimate),
            "false_visibility_events": false_visibility,
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trial", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = score_trial(json.loads(args.trial.read_text(encoding="utf-8")))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(args.output)


if __name__ == "__main__":
    main()
