"""Convenience commands that connect the experiment pipeline pieces."""

from __future__ import annotations

import argparse
from pathlib import Path

from ground_truth import write_ground_truth
from manifest import create_manifest, parse_targets
from map_builder import write_attacker_map
from metrics import write_metrics
from web_probe import STAGES, run_stage


def create_run(args: argparse.Namespace) -> None:
    manifest_path = create_manifest(
        condition=args.condition,
        observer_host=args.observer_host,
        observer_ip=args.observer_ip,
        observer_profile=args.observer_profile,
        targets=parse_targets(args.targets),
        run_id=args.run_id,
    )
    print(manifest_path)


def probe_web(args: argparse.Namespace) -> None:
    count = run_stage(
        stage=args.stage,
        targets=parse_targets(args.targets),
        output=args.output,
        run_id=args.run_id,
        condition=args.condition,
        observer={
            "host": args.observer_host,
            "ip": args.observer_ip,
            "profile": args.observer_profile,
        },
    )
    print(count)


def probe_all_web(args: argparse.Namespace) -> None:
    total = 0
    for stage in STAGES:
        count = run_stage(
            stage=stage,
            targets=parse_targets(args.targets),
            output=args.output,
            run_id=args.run_id,
            condition=args.condition,
            observer={
                "host": args.observer_host,
                "ip": args.observer_ip,
                "profile": args.observer_profile,
            },
        )
        total += count
        print(f"{stage}: {count}")
    print(f"total: {total}")


def build_outputs(args: argparse.Namespace) -> None:
    run_dir = args.run_dir
    ground_truth = write_ground_truth(Path("data/maps/ground_truth.json"))
    attacker_map = write_attacker_map(
        run_dir / "observations.jsonl",
        run_dir / "attacker_map.json",
    )
    metrics = write_metrics(attacker_map, ground_truth, run_dir / "metrics.json")
    print(attacker_map)
    print(metrics)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="ReMORA WSTG web experiment helper.")
    subparsers = parser.add_subparsers(required=True)

    create = subparsers.add_parser("create-run")
    create.add_argument("--run-id", required=True)
    create.add_argument("--condition", default="baseline")
    create.add_argument("--observer-host", default="unknown")
    create.add_argument("--observer-ip", default="10.0.0.2")
    create.add_argument("--observer-profile", default="unknown")
    create.add_argument("--targets", default="http://10.0.0.10")
    create.set_defaults(func=create_run)

    web = subparsers.add_parser("probe-web")
    web.add_argument("--stage", required=True)
    web.add_argument("--targets", required=True)
    web.add_argument("--output", type=Path, required=True)
    web.add_argument("--run-id", required=True)
    web.add_argument("--condition", default="baseline")
    web.add_argument("--observer-host", default="unknown")
    web.add_argument("--observer-ip", default="10.0.0.2")
    web.add_argument("--observer-profile", default="unknown")
    web.set_defaults(func=probe_web)

    all_web = subparsers.add_parser("probe-all-web")
    all_web.add_argument("--targets", required=True)
    all_web.add_argument("--output", type=Path, required=True)
    all_web.add_argument("--run-id", required=True)
    all_web.add_argument("--condition", default="baseline")
    all_web.add_argument("--observer-host", default="unknown")
    all_web.add_argument("--observer-ip", default="10.0.0.2")
    all_web.add_argument("--observer-profile", default="unknown")
    all_web.set_defaults(func=probe_all_web)

    build = subparsers.add_parser("build-outputs")
    build.add_argument("run_dir", type=Path)
    build.set_defaults(func=build_outputs)
    return parser


def main() -> None:
    args = build_parser().parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
