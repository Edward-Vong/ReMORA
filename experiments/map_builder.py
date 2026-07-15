"""Merge observations into the attacker's reconstructed web map."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    from .observations import read_observations, service_entry_key, web_entry_key
except ImportError:
    from observations import read_observations, service_entry_key, web_entry_key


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

    web_targets: dict[str, Any] = {}
    hosts: dict[str, Any] = {}
    for observation in observations:
        target = observation["target"]
        result = observation["result"]
        if target.get("url") or target.get("host"):
            url = web_entry_key(observation)
            if url is not None:
                web_target = web_targets.setdefault(
                    url,
                    {
                        "url": url,
                        "host": target.get("host"),
                        "port": target.get("port"),
                        "path": target.get("path", "/"),
                        "statuses": [],
                        "finding_types": [],
                        "server": None,
                        "content_type": None,
                        "interesting": False,
                        "links": [],
                        "forms": [],
                        "methods": [],
                        "missing_security_headers": [],
                        "observations": [],
                    },
                )
                web_target["observations"].append(observation["id"])
                if result.get("status") is not None:
                    web_target["statuses"].append(result["status"])
                if result.get("finding_type"):
                    web_target["finding_types"].append(result["finding_type"])
                if result.get("server"):
                    web_target["server"] = result["server"]
                if result.get("content_type"):
                    web_target["content_type"] = result["content_type"]
                if result.get("interesting"):
                    web_target["interesting"] = True
                web_target["links"] = sorted(set(web_target["links"]) | set(result.get("links", [])))
                web_target["forms"].extend(result.get("forms", []))
                web_target["methods"] = sorted(set(web_target["methods"]) | set(result.get("methods", [])))
                web_target["missing_security_headers"] = sorted(
                    set(web_target["missing_security_headers"])
                    | set(result.get("missing_security_headers", []))
                )
            continue

        # Legacy network/Nmap map building retained for the old broader scope.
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
        "scope": "owasp_wstg_web_recon",
        "run_id": run_id,
        "condition": condition,
        "observer": observer,
        "created_at": now(),
        "web_targets": web_targets,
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
