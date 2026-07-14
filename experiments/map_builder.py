"""Merge observations into the attacker's reconstructed network map."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    from .observations import read_observations, service_entry_key
except ImportError:
    from observations import read_observations, service_entry_key


def now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def build_attacker_map(observations: list[dict[str, Any]]) -> dict[str, Any]:
    if observations:
        run_id = observations[0]["run_id"]
        condition = observations[0]["condition"]
        observer = observations[0]["observer"]
    else:
        run_id = "unknown"
        condition = "unknown"
        observer = {}

    hosts: dict[str, Any] = {}
    for observation in observations:
        target = observation["target"]
        result = observation["result"]
        ip = target["ip"]
        host = hosts.setdefault(
            ip,
            {
                "ip": ip,
                "hostname": target.get("hostname"),
                "state": result.get("host_state", "unknown"),
                "services": {},
                "observation_count": 0,
            },
        )
        host["observation_count"] += 1
        if target.get("hostname"):
            host["hostname"] = target["hostname"]
        if result.get("host_state") == "up":
            host["state"] = "up"

        key = service_entry_key(observation)
        if key is None:
            continue

        service = host["services"].setdefault(
            key,
            {
                "key": key,
                "port": target["port"],
                "protocol": target.get("protocol", "tcp"),
                "state": result.get("port_state", "unknown"),
                "service": result.get("service"),
                "product": result.get("product"),
                "version": result.get("version"),
                "observations": [],
                "confidence": 0.0,
            },
        )
        service["observations"].append(observation["id"])
        if result.get("port_state") == "open":
            service["state"] = "open"
        if result.get("service"):
            service["service"] = result["service"]
        if result.get("product"):
            service["product"] = result["product"]
        if result.get("version"):
            service["version"] = result["version"]
        service["confidence"] = min(1.0, 0.35 + 0.15 * len(service["observations"]))

    return {
        "schema": "remora.attacker_map.v1",
        "run_id": run_id,
        "condition": condition,
        "observer": observer,
        "created_at": now(),
        "hosts": hosts,
    }


def write_attacker_map(observations_path: Path, output_path: Path) -> Path:
    attacker_map = build_attacker_map(read_observations(observations_path))
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(attacker_map, indent=2) + "\n", encoding="utf-8")
    return output_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Build attacker_map.json.")
    parser.add_argument("--observations", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(write_attacker_map(args.observations, args.output))


if __name__ == "__main__":
    main()
