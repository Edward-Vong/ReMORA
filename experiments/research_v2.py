"""Unbiased schedule generation and multi-resource scoring for ReMORA v2.

This module does not alter controller runtime behavior. It defines independent
scenario blocks, condition-blind attacker maps, and metrics with denominators
large enough to avoid the binary one-resource artifact in the pilot campaign.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
PROTOCOL_PATH = REPO_ROOT / "config/research_experiment_v2.yaml"
VISIBLE_STATES = {"reachable_resource", "reachable_protected"}


@dataclass(frozen=True)
class ScenarioBlock:
    block: int
    topology_family: str
    scanner_profile: str
    request_rate: int
    scenario_seed: int
    real_resources: tuple[str, ...]
    decoy_resources: tuple[str, ...]


@dataclass(frozen=True)
class ScheduledTrialV2:
    sequence: int
    block: int
    condition: str
    topology_family: str
    scanner_profile: str
    request_rate: int
    scenario_seed: int
    run_id: str


def load_protocol(path: Path = PROTOCOL_PATH) -> dict[str, Any]:
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    if document.get("schema") != "remora.research_protocol.v2":
        raise ValueError("expected a ReMORA v2 research protocol")
    return document


def stable_seed(master: int, *parts: object) -> int:
    raw = ":".join([str(master), *(str(part) for part in parts)])
    return int(hashlib.sha256(raw.encode()).hexdigest()[:8], 16)


def resource_pool(protocol: dict[str, Any]) -> list[str]:
    return sorted({path for group in protocol["resource_pool"].values() for path in group})


def reachable_path_closure(resources: set[str]) -> set[str]:
    """Include parent routes made reachable by hierarchical service files."""

    closed = set(resources) | {"/"}
    for path in list(resources):
        parts = [part for part in path.strip("/").split("/") if part]
        for index in range(1, len(parts)):
            closed.add("/" + "/".join(parts[:index]))
    return closed


def build_scenario_blocks(protocol: dict[str, Any]) -> list[ScenarioBlock]:
    design = protocol["design"]
    pool = resource_pool(protocol)
    master = int(protocol["master_seed"])
    required = {
        path
        for workload in protocol["legitimate_workloads"]
        for path in workload["paths"]
        if path in pool and path != "/missing-page"
    } | {"/"}
    blocks: list[ScenarioBlock] = []
    block = 1
    for family in design["topology_families"]:
        for scanner in design["scanner_profiles"]:
            for rate in design["request_rates_per_second"]:
                for repetition in range(int(design["blocks_per_cell"])):
                    seed = stable_seed(master, family, scanner, rate, repetition)
                    rng = random.Random(seed)
                    count = rng.randint(
                        int(design["minimum_sampled_resources_per_block"]),
                        min(int(design["maximum_sampled_resources_per_block"]), len(pool)),
                    )
                    candidates = [path for path in pool if path not in required]
                    real_set = reachable_path_closure(required | set(rng.sample(candidates, count - len(required))))
                    real = tuple(sorted(real_set))
                    remaining = [path for path in pool if path not in real]
                    false_count = min(max(4, count // 4), len(remaining))
                    overlapping = rng.sample(list(real), min(max(4, count // 4), len(real)))
                    decoys = tuple(sorted(reachable_path_closure({"/", *overlapping, *rng.sample(remaining, false_count)})))
                    blocks.append(ScenarioBlock(block, family, scanner, int(rate), seed, real, decoys))
                    block += 1
    return blocks


def build_schedule(protocol: dict[str, Any]) -> tuple[list[ScenarioBlock], list[ScheduledTrialV2]]:
    blocks = build_scenario_blocks(protocol)
    conditions = [item["id"] for item in protocol["conditions"]]
    master = int(protocol["master_seed"])
    schedule: list[ScheduledTrialV2] = []
    sequence = 1
    for scenario in blocks:
        ordered = conditions[:]
        random.Random(stable_seed(master, "order", scenario.block)).shuffle(ordered)
        for condition in ordered:
            schedule.append(ScheduledTrialV2(
                sequence, scenario.block, condition, scenario.topology_family,
                scenario.scanner_profile, scenario.request_rate, scenario.scenario_seed,
                f"v2-b{scenario.block:03d}-{condition}-{scenario.scenario_seed:08x}",
            ))
            sequence += 1
    return blocks, schedule


def ratio(numerator: int | float, denominator: int | float) -> float:
    return float(numerator) / float(denominator) if denominator else 0.0


def score_trial_v2(trial: dict[str, Any]) -> dict[str, Any]:
    """Score a condition-blind scanner map using separate evaluator labels."""

    truth = set(trial["scenario"]["real_resources"])
    final_map = trial["round_maps"][-1]["scanner_resources"]
    claimed = {path for path, value in final_map.items() if value["inferred_state"] in VISIBLE_STATES}
    correct = claimed & truth
    false = claimed - truth
    missed = truth - claimed
    precision = ratio(len(correct), len(claimed))
    recall = ratio(len(correct), len(truth))
    f1 = ratio(2 * precision * recall, precision + recall)
    union = claimed | truth

    maps = [
        {path for path, value in item["scanner_resources"].items() if value["inferred_state"] in VISIBLE_STATES}
        for item in trial["round_maps"]
    ]
    changes = [1 - ratio(len(a & b), len(a | b)) for a, b in zip(maps, maps[1:])]
    revisits = trial.get("revisits", [])
    invalidated = sum(item.get("initial_signature") != item.get("revisit_signature") for item in revisits)
    evaluator = trial.get("evaluation_annotations", [])
    decoy_accepts = sum(item.get("response_source") in {"decoy", "canary"} and item.get("scanner_accepted") for item in evaluator)
    decoy_responses = sum(item.get("response_source") in {"decoy", "canary"} for item in evaluator)
    legitimate = trial.get("legitimate_requests", [])

    return {
        "schema": "remora.research_metrics.v2.1",
        "run_id": trial["run_id"],
        "condition": trial["condition"],
        "counts": {
            "truth_resources": len(truth), "claimed_resources": len(claimed),
            "true_positives": len(correct), "false_positives": len(false),
            "false_negatives": len(missed), "revisits": len(revisits),
            "decoy_response_opportunities": decoy_responses,
            "decoy_responses_accepted": decoy_accepts,
        },
        "metrics": {
            "endpoint_precision": precision,
            "endpoint_recall": recall,
            "endpoint_f1": f1,
            "false_discovery_rate": ratio(len(false), len(claimed)),
            "final_map_jaccard": ratio(len(correct), len(union)),
            "revisit_invalidation_rate": ratio(invalidated, len(revisits)),
            "decoy_acceptance_rate": (
                ratio(decoy_accepts, decoy_responses) if decoy_responses else None
            ),
            "map_churn": sum(changes) / len(changes) if changes else 0.0,
            "legitimate_success": ratio(sum(bool(item.get("success")) for item in legitimate), len(legitimate)),
        },
        "sets": {"correct": sorted(correct), "false": sorted(false), "missed": sorted(missed)},
    }


def write_design(output: Path, protocol_path: Path = PROTOCOL_PATH) -> Path:
    protocol = load_protocol(protocol_path)
    blocks, schedule = build_schedule(protocol)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps({
        "schema": "remora.research_design.v2",
        "protocol": str(protocol_path),
        "block_count": len(blocks), "trial_count": len(schedule),
        "blocks": [asdict(item) for item in blocks],
        "trials": [asdict(item) for item in schedule],
    }, indent=2) + "\n", encoding="utf-8")
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--protocol", type=Path, default=PROTOCOL_PATH)
    parser.add_argument("--output", type=Path, default=REPO_ROOT / "data/campaigns/research_design_v2.json")
    args = parser.parse_args()
    print(write_design(args.output, args.protocol))


if __name__ == "__main__":
    main()
