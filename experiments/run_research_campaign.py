#!/usr/bin/env python3
"""Execute the preregistered randomized ReMORA campaign sequentially."""

from __future__ import annotations

import argparse
import json
import sys
from argparse import Namespace
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from experiments.live_research_trial import run_trial
from experiments.research_campaign import PROTOCOL_PATH, build_schedule, load_protocol


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--protocol", type=Path, default=PROTOCOL_PATH)
    parser.add_argument("--output-root", type=Path, default=REPO_ROOT / "data/runs")
    parser.add_argument("--status", type=Path, default=REPO_ROOT / "data/campaigns/collection_status.json")
    parser.add_argument(
        "--controller-python",
        default=sys.executable,
        help="Python used to launch Ryu (default: the interpreter running this campaign)",
    )
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()

    schedule = build_schedule(load_protocol(args.protocol))
    records: list[dict[str, object]] = []
    args.status.parent.mkdir(parents=True, exist_ok=True)
    for trial in schedule:
        run_dir = args.output_root / trial.run_id
        manifest = run_dir / "manifest.yaml"
        metrics = run_dir / "metrics.json"
        if args.resume and manifest.exists() and metrics.exists():
            records.append({"run_id": trial.run_id, "status": "skipped_complete"})
            continue
        if run_dir.exists():
            raise SystemExit(f"refusing to overwrite incomplete or existing run: {run_dir}")
        started = datetime.now(timezone.utc).isoformat()
        try:
            path = run_trial(Namespace(
                condition=trial.condition,
                run_id=trial.run_id,
                observer_host=trial.reconnaissance_host,
                peer_host=trial.transfer_peer_host,
                seed=trial.seed,
                protocol=args.protocol,
                controller_python=args.controller_python,
                output_root=args.output_root,
            ))
            record = {"sequence": trial.sequence, "block": trial.block, "run_id": trial.run_id,
                      "condition": trial.condition, "status": "complete", "path": str(path), "started_at": started}
        except Exception as exc:
            record = {"sequence": trial.sequence, "block": trial.block, "run_id": trial.run_id,
                      "condition": trial.condition, "status": "failed", "error": repr(exc), "started_at": started}
            records.append(record)
            args.status.write_text(json.dumps({"records": records}, indent=2) + "\n", encoding="utf-8")
            raise
        records.append(record)
        args.status.write_text(json.dumps({"records": records}, indent=2) + "\n", encoding="utf-8")
        print(f"[{trial.sequence}/{len(schedule)}] {trial.run_id}", flush=True)


if __name__ == "__main__":
    main()
