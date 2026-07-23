#!/usr/bin/env python3
"""Reconstruct chronological scanner-visible maps from saved trial evidence."""

from __future__ import annotations

import csv
import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
CAMPAIGN = REPO_ROOT / "data/campaigns/research_campaign.json"
OUTPUT_ROOT = REPO_ROOT / "data/maps/scanner_generated"
VISIBLE_STATUSES = {200, 201, 301, 302, 401, 403}


def inferred_state(probe: dict) -> str:
    if probe.get("curl_exit_code") not in {0, 18} or probe.get("status") in {None, 0}:
        return "unreachable_or_filtered"
    if probe.get("status") in VISIBLE_STATUSES:
        return "reachable_resource"
    if probe.get("status") == 404:
        return "reachable_not_found"
    return "reachable_other_response"


def map_document(trial: dict, probes: list[dict], round_number: int, round_id: str) -> dict:
    latest: dict[str, dict] = {}
    history: dict[str, list[dict]] = {}
    for probe in probes:
        url = probe["url"]
        latest[url] = probe
        history.setdefault(url, []).append(probe)

    resources = []
    for url in sorted(latest):
        probe = latest[url]
        observations = history[url]
        signatures = {
            (item.get("status"), item.get("content_sha256"))
            for item in observations
        }
        resources.append({
            "url": url,
            "scanner_view": {
                "inferred_state": inferred_state(probe),
                "latest_status": probe.get("status"),
                "latest_method": probe.get("method"),
                "latest_content_sha256": probe.get("content_sha256"),
                "latest_latency_ms": probe.get("latency_ms"),
                "observation_count": len(observations),
                "response_consistent": len(signatures) == 1,
                "first_seen_sequence": observations[0].get("sequence"),
                "latest_sequence": probe.get("sequence"),
            },
            "evaluation_annotation": {
                "actual_response_source": probe.get("response_source"),
                "actual_service_name": probe.get("service_name"),
                "matches_real_ground_truth": (
                    url in set(trial["ground_truth"]["real_resources"])
                    and probe.get("response_source") == "real"
                    and probe.get("status") in VISIBLE_STATUSES
                ),
            },
        })

    claimed = [item["url"] for item in resources if item["scanner_view"]["inferred_state"] == "reachable_resource"]
    verified_real = [item["url"] for item in resources if item["evaluation_annotation"]["matches_real_ground_truth"]]
    return {
        "schema": "remora.scanner_map.v1",
        "run_id": trial["run_id"],
        "condition": trial["condition"],
        "observer": trial["observer"],
        "round": round_number,
        "round_id": round_id,
        "map_basis": "latest observation per URL through this round",
        "scanner_claimed_resources": claimed,
        "evaluator_verified_real_resources": verified_real,
        "resources": resources,
    }


def main() -> None:
    campaign = json.loads(CAMPAIGN.read_text(encoding="utf-8"))
    OUTPUT_ROOT.mkdir(parents=True, exist_ok=True)
    index_rows = []
    for scheduled in campaign["trials"]:
        trial_path = REPO_ROOT / "data/runs" / scheduled["run_id"] / "trial.json"
        trial = json.loads(trial_path.read_text(encoding="utf-8"))
        run_output = OUTPUT_ROOT / trial["run_id"]
        run_output.mkdir(parents=True, exist_ok=True)
        cumulative: list[dict] = []
        reconnaissance = [probe for probe in trial["probes"] if probe["phase"] not in {"map_reuse"}]
        phases = [snapshot["round_id"] for snapshot in trial["map_snapshots"]]
        for number, phase in enumerate(phases, 1):
            cumulative.extend(probe for probe in reconnaissance if probe["phase"] == phase)
            document = map_document(trial, cumulative, number, phase)
            filename = f"round_{number:02d}_{phase}.json"
            (run_output / filename).write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
            index_rows.append({
                "run_id": trial["run_id"], "condition": trial["condition"],
                "observer_host": trial["observer"]["host"], "round": number,
                "round_id": phase, "resource_count": len(document["resources"]),
                "claimed_resource_count": len(document["scanner_claimed_resources"]),
                "verified_real_count": len(document["evaluator_verified_real_resources"]),
                "map_file": str(Path(trial["run_id"]) / filename),
            })
        final = map_document(trial, cumulative, 5, "final_map")
        (run_output / "final_map.json").write_text(json.dumps(final, indent=2) + "\n", encoding="utf-8")

    with (OUTPUT_ROOT / "scanner_map_index.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(index_rows[0]))
        writer.writeheader()
        writer.writerows(index_rows)
    print(f"exported {len(index_rows)} round maps and {len(campaign['trials'])} final maps to {OUTPUT_ROOT}")


if __name__ == "__main__":
    main()
