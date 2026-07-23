#!/usr/bin/env python3
"""Run the preregistered 12-trial ReMORA v2 collection-gate pilot."""

from __future__ import annotations

import argparse
import json
import sys
from argparse import Namespace
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from experiments.live_research_trial_v2 import run_trial
from experiments.research_v2 import PROTOCOL_PATH, build_schedule, load_protocol

PILOT_BLOCKS = {1, 32, 64, 96}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--protocol", type=Path, default=PROTOCOL_PATH)
    parser.add_argument("--output-root", type=Path, default=REPO_ROOT / "data/pilot_v2")
    parser.add_argument("--maximum-requests", type=int, default=80)
    parser.add_argument("--controller-python", default=sys.executable)
    args = parser.parse_args()
    _, schedule = build_schedule(load_protocol(args.protocol))
    selected = [trial for trial in schedule if trial.block in PILOT_BLOCKS]
    status = []
    args.output_root.mkdir(parents=True, exist_ok=True)
    for index, trial in enumerate(selected, 1):
        run_id = f"pilot-{trial.run_id}"
        path = run_trial(Namespace(
            condition=trial.condition, block=trial.block, run_id=run_id,
            observer_host="unknown" if trial.block % 2 else "suspicious",
            maximum_requests=args.maximum_requests, no_pacing=False,
            protocol=args.protocol, controller_python=args.controller_python,
            output_root=args.output_root,
        ))
        status.append({"index": index, "run_id": run_id, "condition": trial.condition,
                       "block": trial.block, "status": "complete", "path": str(path)})
        (args.output_root / "pilot_status.json").write_text(json.dumps(status, indent=2) + "\n", encoding="utf-8")
        print(f"[{index}/{len(selected)}] {run_id}", flush=True)


if __name__ == "__main__":
    main()
