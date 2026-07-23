"""Plan and validate the repeated ReMORA research campaign.

This module deliberately separates protocol planning from live execution.  It
creates a deterministic randomized-block schedule and paper-ready per-trial
manifests.  Live collection tools consume these manifests; analysis must never
infer a condition from a directory name alone.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml


PROTOCOL_PATH = Path(__file__).resolve().parents[1] / "config" / "research_experiment.yaml"


@dataclass(frozen=True)
class ScheduledTrial:
    sequence: int
    block: int
    condition: str
    repetition: int
    reconnaissance_host: str
    reconnaissance_ip: str
    transfer_peer_host: str
    transfer_peer_ip: str
    seed: int
    run_id: str


def load_protocol(path: Path = PROTOCOL_PATH) -> dict[str, Any]:
    protocol = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(protocol, dict):
        raise ValueError("research protocol must be a YAML mapping")
    required = {"schema", "seed", "repetitions_per_condition", "conditions", "clients", "rounds", "analysis"}
    missing = sorted(required - set(protocol))
    if missing:
        raise ValueError(f"research protocol is missing: {', '.join(missing)}")
    condition_ids = [item["id"] for item in protocol["conditions"]]
    if len(condition_ids) != len(set(condition_ids)):
        raise ValueError("research condition IDs must be unique")
    if int(protocol["repetitions_per_condition"]) < 1:
        raise ValueError("repetitions_per_condition must be positive")
    if len(protocol["clients"]["reconnaissance"]) < 2:
        raise ValueError("map transferability requires at least two reconnaissance clients")
    if len(protocol["rounds"]) != 5:
        raise ValueError("the methodology requires exactly five reconnaissance rounds")
    return protocol


def _trial_seed(master_seed: int, block: int, condition: str) -> int:
    digest = hashlib.sha256(f"{master_seed}:{block}:{condition}".encode()).hexdigest()
    return int(digest[:8], 16)


def build_schedule(protocol: dict[str, Any]) -> list[ScheduledTrial]:
    master_seed = int(protocol["seed"])
    repetitions = int(protocol["repetitions_per_condition"])
    conditions = [item["id"] for item in protocol["conditions"]]
    clients = list(protocol["clients"]["reconnaissance"])
    rng = random.Random(master_seed)
    schedule: list[ScheduledTrial] = []
    sequence = 1
    for block in range(1, repetitions + 1):
        randomized_conditions = conditions[:]
        rng.shuffle(randomized_conditions)
        for condition in randomized_conditions:
            client_index = (block - 1) % len(clients)
            observer = clients[client_index]
            peer = clients[(client_index + 1) % len(clients)]
            seed = _trial_seed(master_seed, block, condition)
            schedule.append(ScheduledTrial(
                sequence=sequence,
                block=block,
                condition=condition,
                repetition=block,
                reconnaissance_host=observer["host"],
                reconnaissance_ip=observer["ip"],
                transfer_peer_host=peer["host"],
                transfer_peer_ip=peer["ip"],
                seed=seed,
                run_id=f"b{block:02d}-{condition}-{observer['host']}-{seed:08x}",
            ))
            sequence += 1
    return schedule


def protocol_hash(path: Path = PROTOCOL_PATH) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def campaign_document(protocol: dict[str, Any], schedule: list[ScheduledTrial], path: Path) -> dict[str, Any]:
    return {
        "schema": "remora.campaign.v1",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "protocol_path": str(path),
        "protocol_sha256": protocol_hash(path),
        "master_seed": int(protocol["seed"]),
        "repetitions_per_condition": int(protocol["repetitions_per_condition"]),
        "trial_count": len(schedule),
        "randomization": "complete randomized block; one trial per primary condition per block",
        "trials": [asdict(trial) for trial in schedule],
    }


def write_campaign(output: Path, protocol_path: Path = PROTOCOL_PATH) -> Path:
    protocol = load_protocol(protocol_path)
    document = campaign_document(protocol, build_schedule(protocol), protocol_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--protocol", type=Path, default=PROTOCOL_PATH)
    parser.add_argument("--output", type=Path, default=Path("data/campaigns/research_campaign.json"))
    parser.add_argument("--include-diagnostic", action="store_true", help="Reserved for later diagnostic scheduling.")
    args = parser.parse_args()
    if args.include_diagnostic:
        raise SystemExit("diagnostic conditions are intentionally excluded from confirmatory randomization")
    print(write_campaign(args.output, args.protocol))


if __name__ == "__main__":
    main()

