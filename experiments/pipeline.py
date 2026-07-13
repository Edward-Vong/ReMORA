"""Convenience commands that connect the experiment pipeline pieces."""

from __future__ import annotations

import argparse
from pathlib import Path

try:
    from .ground_truth import write_ground_truth
    from .manifest import create_manifest, parse_ports
    from .map_builder import write_attacker_map
    from .metrics import write_metrics
    from .nmap_parser import parse_to_jsonl
except ImportError:
    from ground_truth import write_ground_truth
    from manifest import create_manifest, parse_ports
    from map_builder import write_attacker_map
    from metrics import write_metrics
    from nmap_parser import parse_to_jsonl


def create_run(args: argparse.Namespace) -> None:
    manifest_path = create_manifest(
        condition=args.condition,
        observer_host=args.observer_host,
        observer_ip=args.observer_ip,
        observer_profile=args.observer_profile,
        subnet=args.subnet,
        ports=parse_ports(args.ports),
        run_id=args.run_id,
    )
    print(manifest_path)


def parse_nmap(args: argparse.Namespace) -> None:
    count = parse_to_jsonl(
        args.xml,
        args.output,
        run_id=args.run_id,
        condition=args.condition,
        stage=args.stage,
        observer={
            "host": args.observer_host,
            "ip": args.observer_ip,
            "profile": args.observer_profile,
        },
    )
    print(count)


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
    parser = argparse.ArgumentParser(description="ReMORA experiment pipeline helper.")
    subparsers = parser.add_subparsers(required=True)

    create = subparsers.add_parser("create-run")
    create.add_argument("--run-id", required=True)
    create.add_argument("--condition", default="baseline")
    create.add_argument("--observer-host", default="unknown")
    create.add_argument("--observer-ip", default="10.0.0.2")
    create.add_argument("--observer-profile", default="unknown")
    create.add_argument("--subnet", default="10.0.0.0/24")
    create.add_argument("--ports", default="22,80,443,8080")
    create.set_defaults(func=create_run)

    nmap = subparsers.add_parser("parse-nmap")
    nmap.add_argument("xml", type=Path)
    nmap.add_argument("--output", type=Path, required=True)
    nmap.add_argument("--run-id", required=True)
    nmap.add_argument("--condition", default="baseline")
    nmap.add_argument("--stage", required=True)
    nmap.add_argument("--observer-host", default="unknown")
    nmap.add_argument("--observer-ip", default="10.0.0.2")
    nmap.add_argument("--observer-profile", default="unknown")
    nmap.set_defaults(func=parse_nmap)

    build = subparsers.add_parser("build-outputs")
    build.add_argument("run_dir", type=Path)
    build.set_defaults(func=build_outputs)
    return parser


def main() -> None:
    args = build_parser().parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
