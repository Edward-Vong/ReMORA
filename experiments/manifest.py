"""Create simple, human-readable ReMORA run manifests."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


DEFAULT_SUBNET = "10.0.0.0/24"
DEFAULT_PORTS = [22, 80, 443, 8080]
DEFAULT_OBSERVER = {
    "host": "unknown",
    "ip": "10.0.0.2",
    "profile": "unknown",
}


def utc_timestamp() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def default_run_id(condition: str, observer: dict[str, str]) -> str:
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{timestamp}_{condition}_{observer['profile']}_{observer['host']}"


def parse_ports(value: str) -> list[int]:
    ports: list[int] = []
    for raw_port in value.split(","):
        raw_port = raw_port.strip()
        if raw_port:
            ports.append(int(raw_port))
    return ports


def build_rounds(subnet: str, ports: list[int]) -> list[dict[str, Any]]:
    port_text = ",".join(str(port) for port in ports)
    return [
        {
            "id": "host_discovery",
            "tool": "nmap",
            "command": f"nmap -sn {subnet} -oA raw/host_discovery/nmap",
            "raw": "raw/host_discovery/nmap.xml",
            "status": "planned",
        },
        {
            "id": "service_discovery",
            "tool": "nmap",
            "command": f"nmap -sS -p {port_text} {subnet} -oA raw/service_discovery/nmap",
            "raw": "raw/service_discovery/nmap.xml",
            "status": "planned",
        },
        {
            "id": "service_identification",
            "tool": "nmap",
            "command": (
                "nmap -sV -p <discovered_ports> <discovered_hosts> "
                "-oA raw/service_identification/nmap"
            ),
            "raw": "raw/service_identification/nmap.xml",
            "status": "planned",
        },
    ]


def build_manifest(
    *,
    run_id: str,
    condition: str,
    observer: dict[str, str],
    subnet: str,
    ports: list[int],
) -> dict[str, Any]:
    return {
        "schema": "remora.run_manifest.v1",
        "run_id": run_id,
        "condition": condition,
        "status": "planned",
        "created_at": utc_timestamp(),
        "observer": observer,
        "scope": {
            "subnet": subnet,
            "ports": ports,
        },
        "outputs": {
            "root": f"data/runs/{run_id}",
            "observations": "observations.jsonl",
            "attacker_map": "attacker_map.json",
            "metrics": "metrics.json",
        },
        "rounds": build_rounds(subnet, ports),
    }


def yaml_scalar(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return str(value)
    text = str(value)
    if not text:
        return '""'
    if any(character in text for character in ":#[]{}<>,&*?|-!%@`"):
        return '"' + text.replace('"', '\\"') + '"'
    return text


def yaml_lines(value: Any, indent: int = 0) -> list[str]:
    prefix = " " * indent
    if isinstance(value, dict):
        lines: list[str] = []
        for key, item in value.items():
            if isinstance(item, dict | list):
                lines.append(f"{prefix}{key}:")
                lines.extend(yaml_lines(item, indent + 2))
            else:
                lines.append(f"{prefix}{key}: {yaml_scalar(item)}")
        return lines

    if isinstance(value, list):
        lines = []
        for item in value:
            if isinstance(item, dict):
                item_lines = yaml_lines(item, indent + 2)
                lines.append(f"{prefix}- {item_lines[0].lstrip()}")
                lines.extend(item_lines[1:])
            elif isinstance(item, list):
                lines.append(f"{prefix}-")
                lines.extend(yaml_lines(item, indent + 2))
            else:
                lines.append(f"{prefix}- {yaml_scalar(item)}")
        return lines

    return [f"{prefix}{yaml_scalar(value)}"]


def write_manifest(run_dir: Path, manifest: dict[str, Any]) -> Path:
    run_dir.mkdir(parents=True, exist_ok=True)
    for round_item in manifest["rounds"]:
        (run_dir / Path(round_item["raw"]).parent).mkdir(parents=True, exist_ok=True)

    manifest_path = run_dir / "manifest.yaml"
    manifest_path.write_text("\n".join(yaml_lines(manifest)) + "\n", encoding="utf-8")
    return manifest_path


def create_manifest(
    *,
    condition: str,
    observer_host: str,
    observer_ip: str,
    observer_profile: str,
    subnet: str,
    ports: list[int],
    run_id: str | None = None,
) -> Path:
    observer = {
        "host": observer_host,
        "ip": observer_ip,
        "profile": observer_profile,
    }
    actual_run_id = run_id or default_run_id(condition, observer)
    manifest = build_manifest(
        run_id=actual_run_id,
        condition=condition,
        observer=observer,
        subnet=subnet,
        ports=ports,
    )
    return write_manifest(Path("data") / "runs" / actual_run_id, manifest)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Create a simple ReMORA manifest.")
    parser.add_argument("--run-id")
    parser.add_argument("--condition", default="baseline")
    parser.add_argument("--observer-host", default=DEFAULT_OBSERVER["host"])
    parser.add_argument("--observer-ip", default=DEFAULT_OBSERVER["ip"])
    parser.add_argument("--observer-profile", default=DEFAULT_OBSERVER["profile"])
    parser.add_argument("--subnet", default=DEFAULT_SUBNET)
    parser.add_argument("--ports", default=",".join(str(port) for port in DEFAULT_PORTS))
    return parser


def main() -> None:
    args = build_parser().parse_args()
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


if __name__ == "__main__":
    main()
