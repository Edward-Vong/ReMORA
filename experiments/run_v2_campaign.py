#!/usr/bin/env python3
"""Run or resume the full corrected 288-trial ReMORA v2 campaign."""

from __future__ import annotations

import argparse
import json
import sys
from argparse import Namespace
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from experiments.live_research_trial_v2 import run_trial
from experiments.research_v2 import PROTOCOL_PATH, build_schedule, load_protocol, write_design


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--protocol", type=Path, default=PROTOCOL_PATH)
    parser.add_argument("--output-root", type=Path, default=REPO_ROOT / "data/runs_v2")
    parser.add_argument("--status", type=Path, default=REPO_ROOT / "data/campaigns_v2/collection_status.json")
    parser.add_argument("--design", type=Path, default=REPO_ROOT / "data/campaigns_v2/research_design.json")
    parser.add_argument("--controller-python", default=sys.executable)
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    protocol = load_protocol(args.protocol)
    _, schedule = build_schedule(protocol)
    args.output_root.mkdir(parents=True, exist_ok=True)
    args.status.parent.mkdir(parents=True, exist_ok=True)
    write_design(args.design, args.protocol)
    records = []
    if args.resume and args.status.exists():
        records = json.loads(args.status.read_text(encoding="utf-8"))
    completed = {record["run_id"] for record in records if record["status"] == "complete"}
    for trial in schedule:
        if trial.run_id in completed:
            continue
        run_dir = args.output_root / trial.run_id
        if run_dir.exists():
            raise SystemExit(f"refusing to overwrite incomplete run: {run_dir}")
        path = run_trial(Namespace(
            condition=trial.condition, block=trial.block, run_id=trial.run_id,
            observer_host="unknown" if trial.block % 2 else "suspicious",
            maximum_requests=int(protocol["scanner"]["maximum_requests"]),
            no_pacing=False, protocol=args.protocol,
            controller_python=args.controller_python, output_root=args.output_root,
        ))
        records.append({"sequence": trial.sequence, "block": trial.block,
                        "run_id": trial.run_id, "condition": trial.condition,
                        "status": "complete", "path": str(path)})
        args.status.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
        print(f"[{len(completed) + len(records)}/{len(schedule)}] {trial.run_id}", flush=True)


if __name__ == "__main__":
    main()
