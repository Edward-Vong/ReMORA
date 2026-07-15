"""Create simple, human-readable ReMORA web reconnaissance manifests."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


DEFAULT_TARGETS = ["http://10.0.0.10"]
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


def parse_targets(value: str) -> list[str]:
    return [target.strip() for target in value.split(",") if target.strip()]


# Previous broader-scope network rounds are intentionally commented out.
# They represented host/port reconnaissance before the experiment narrowed to
# OWASP WSTG web-service reconnaissance. Keeping them as comments preserves the
# design history without leaving a callable fallback path in the active code.
#
# def parse_ports(value: str) -> list[int]:
#     ports: list[int] = []
#     for raw_port in value.split(","):
#         raw_port = raw_port.strip()
#         if raw_port:
#             ports.append(int(raw_port))
#     return ports
#
#
# def build_legacy_network_rounds(subnet: str, ports: list[int]) -> list[dict[str, Any]]:
#     port_text = ",".join(str(port) for port in ports)
#     return [
#         {
#             "id": "host_discovery",
#             "tool": "nmap",
#             "command": f"nmap -sn {subnet} -oA raw/host_discovery/nmap",
#             "raw": "raw/host_discovery/nmap.xml",
#             "status": "planned",
#         },
#         {
#             "id": "service_discovery",
#             "tool": "nmap",
#             "command": f"nmap -sS -p {port_text} {subnet} -oA raw/service_discovery/nmap",
#             "raw": "raw/service_discovery/nmap.xml",
#             "status": "planned",
#         },
#         {
#             "id": "service_identification",
#             "tool": "nmap",
#             "command": (
#                 "nmap -sV -p <discovered_ports> <discovered_hosts> "
#                 "-oA raw/service_identification/nmap"
#             ),
#             "raw": "raw/service_identification/nmap.xml",
#             "status": "planned",
#         },
#     ]


def build_rounds(targets: list[str]) -> list[dict[str, Any]]:
    target_text = ",".join(targets)
    return [
        {
            "id": "wstg_info_02_fingerprint_web_server",
            "wstg": "WSTG-INFO-02",
            "tool": "python urllib",
            "action": "HEAD/GET target root and record status, headers, redirects",
            "targets": target_text,
            "raw": "raw/fingerprint_web_server/http_probe.jsonl",
            "status": "planned",
        },
        {
            "id": "wstg_info_03_review_metafiles",
            "wstg": "WSTG-INFO-03",
            "tool": "python urllib",
            "action": "Request robots.txt, sitemap.xml, security.txt, humans.txt",
            "targets": target_text,
            "raw": "raw/review_metafiles/http_probe.jsonl",
            "status": "planned",
        },
        {
            "id": "wstg_info_04_attack_surface_identification",
            "wstg": "WSTG-INFO-04",
            "tool": "python urllib",
            "action": "Probe common web paths and classify discovered endpoints",
            "targets": target_text,
            "raw": "raw/attack_surface/http_probe.jsonl",
            "status": "planned",
        },
        {
            "id": "wstg_info_06_identify_entry_points",
            "wstg": "WSTG-INFO-06",
            "tool": "python html.parser",
            "action": "Extract links and forms from discovered HTML pages",
            "targets": target_text,
            "raw": "raw/entry_points/page_analysis.jsonl",
            "status": "planned",
        },
        {
            "id": "wstg_conf_06_http_methods",
            "wstg": "WSTG-CONF-06",
            "tool": "python urllib",
            "action": "Send OPTIONS requests and record allowed HTTP methods",
            "targets": target_text,
            "raw": "raw/http_methods/http_probe.jsonl",
            "status": "planned",
        },
        {
            "id": "wstg_conf_headers",
            "wstg": "WSTG-CONF-07/12/14",
            "tool": "python urllib",
            "action": "Evaluate security-relevant response headers",
            "targets": target_text,
            "raw": "raw/security_headers/header_analysis.jsonl",
            "status": "planned",
        },
    ]


def build_manifest(
    *,
    run_id: str,
    condition: str,
    observer: dict[str, str],
    targets: list[str],
) -> dict[str, Any]:
    return {
        "schema": "remora.run_manifest.v1",
        "run_id": run_id,
        "condition": condition,
        "status": "planned",
        "created_at": utc_timestamp(),
        "observer": observer,
        "scope": {"targets": targets},
        "outputs": {
            "root": f"data/runs/{run_id}",
            "observations": "observations.jsonl",
            "attacker_map": "attacker_map.json",
            "metrics": "metrics.json",
        },
        "rounds": build_rounds(targets),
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
    targets: list[str],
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
        targets=targets,
    )
    return write_manifest(Path("data") / "runs" / actual_run_id, manifest)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Create a ReMORA WSTG web manifest.")
    parser.add_argument("--run-id")
    parser.add_argument("--condition", default="baseline")
    parser.add_argument("--observer-host", default=DEFAULT_OBSERVER["host"])
    parser.add_argument("--observer-ip", default=DEFAULT_OBSERVER["ip"])
    parser.add_argument("--observer-profile", default=DEFAULT_OBSERVER["profile"])
    parser.add_argument("--targets", default=",".join(DEFAULT_TARGETS))
    return parser


def main() -> None:
    args = build_parser().parse_args()
    manifest_path = create_manifest(
        condition=args.condition,
        observer_host=args.observer_host,
        observer_ip=args.observer_ip,
        observer_profile=args.observer_profile,
        targets=parse_targets(args.targets),
        run_id=args.run_id,
    )
    print(manifest_path)


if __name__ == "__main__":
    main()
