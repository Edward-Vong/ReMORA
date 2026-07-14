"""Score an attacker map against ReMORA ground truth."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


def discovered_service_keys(attacker_map: dict[str, Any]) -> set[str]:
    keys = set()
    for host in attacker_map.get("hosts", {}).values():
        for key, service in host.get("services", {}).items():
            if service.get("state") == "open":
                keys.add(key)
    return keys


def score(attacker_map: dict[str, Any], ground_truth: dict[str, Any]) -> dict[str, Any]:
    discovered = discovered_service_keys(attacker_map)
    truth_services = ground_truth["services"]
    real = {key for key, value in truth_services.items() if value["role"] == "real"}
    decoys = {key for key, value in truth_services.items() if value["role"] == "decoy"}
    canaries = {key for key, value in truth_services.items() if value["role"] == "canary"}

    correct_real = discovered & real
    decoy_hits = discovered & decoys
    canary_hits = discovered & canaries
    false_hits = discovered - set(truth_services)

    accuracy = len(correct_real) / len(discovered) if discovered else 0.0
    completeness = len(correct_real) / len(real) if real else 0.0
    decoy_engagement = (
        (len(decoy_hits) + len(canary_hits)) / len(discovered) if discovered else 0.0
    )

    return {
        "schema": "remora.metrics.v1",
        "run_id": attacker_map.get("run_id"),
        "condition": attacker_map.get("condition"),
        "metrics": {
            "network_map_accuracy": accuracy,
            "network_completeness": completeness,
            "decoy_engagement": decoy_engagement,
        },
        "counts": {
            "discovered_services": len(discovered),
            "correct_real_services": len(correct_real),
            "total_real_services": len(real),
            "decoy_services": len(decoy_hits),
            "canary_services": len(canary_hits),
            "false_services": len(false_hits),
        },
        "sets": {
            "discovered": sorted(discovered),
            "correct_real": sorted(correct_real),
            "decoy_hits": sorted(decoy_hits),
            "canary_hits": sorted(canary_hits),
            "false_hits": sorted(false_hits),
        },
    }


def write_metrics(attacker_map_path: Path, ground_truth_path: Path, output_path: Path) -> Path:
    attacker_map = json.loads(attacker_map_path.read_text(encoding="utf-8"))
    ground_truth = json.loads(ground_truth_path.read_text(encoding="utf-8"))
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(score(attacker_map, ground_truth), indent=2) + "\n",
        encoding="utf-8",
    )
    return output_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Create metrics.json.")
    parser.add_argument("--attacker-map", type=Path, required=True)
    parser.add_argument("--ground-truth", type=Path, default=Path("data/maps/ground_truth.json"))
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(write_metrics(args.attacker_map, args.ground_truth, args.output))


if __name__ == "__main__":
    main()
