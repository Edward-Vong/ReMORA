"""Run manifest helpers for ReMORA experiment outputs."""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SCHEMA_VERSION = "remora.run_manifest.v1"
VALID_CONDITIONS = {
    "baseline",
    "static",
    "static_visibility",
    "deceptive",
    "progressive",
    "progressive_visibility",
}
VALID_ROUND_STATUSES = {"planned", "running", "completed", "failed", "disabled"}
VALID_RUN_STATUSES = {"planned", "running", "completed", "failed"}
DEFAULT_CONFIG_SOURCES = [
    "config/topology.yaml",
    "config/services.yaml",
    "config/trust_levels.yaml",
    "config/visibility_policy.yaml",
]


@dataclass(frozen=True)
class RoundSpec:
    round_number: int
    stage: str
    tool: str
    command_template: str
    outputs: dict[str, str]
    depends_on: list[str] | None = None
    enabled: bool = True

    @property
    def round_id(self) -> str:
        return f"round_{self.round_number:02d}_{self.stage}"


def utc_timestamp() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def slug_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def build_run_id(condition: str, observer_host: str, observer_profile: str) -> str:
    return f"{slug_timestamp()}_{condition}_{observer_profile}_{observer_host}"


def default_rounds(run_id: str, subnet: str, top_ports: int) -> list[RoundSpec]:
    run_root = f"data/runs/{run_id}"
    return [
        RoundSpec(
            round_number=1,
            stage="host_discovery",
            tool="nmap",
            command_template=(
                f"nmap -sn {subnet} -oA "
                f"{run_root}/raw/round_01_host_discovery/nmap_host_discovery"
            ),
            outputs={
                "normal": "raw/round_01_host_discovery/nmap_host_discovery.nmap",
                "xml": "raw/round_01_host_discovery/nmap_host_discovery.xml",
                "grepable": "raw/round_01_host_discovery/nmap_host_discovery.gnmap",
            },
        ),
        RoundSpec(
            round_number=2,
            stage="service_discovery",
            tool="nmap",
            command_template=(
                f"nmap -sS --top-ports {top_ports} {subnet} -oA "
                f"{run_root}/raw/round_02_service_discovery/nmap_services"
            ),
            outputs={
                "normal": "raw/round_02_service_discovery/nmap_services.nmap",
                "xml": "raw/round_02_service_discovery/nmap_services.xml",
                "grepable": "raw/round_02_service_discovery/nmap_services.gnmap",
            },
        ),
        RoundSpec(
            round_number=3,
            stage="service_identification",
            tool="nmap",
            command_template=(
                f"nmap -sV -p <discovered_ports> <discovered_hosts> -oA "
                f"{run_root}/raw/round_03_service_identification/nmap_versions"
            ),
            outputs={
                "normal": "raw/round_03_service_identification/nmap_versions.nmap",
                "xml": "raw/round_03_service_identification/nmap_versions.xml",
                "grepable": "raw/round_03_service_identification/nmap_versions.gnmap",
            },
            depends_on=["round_02_service_discovery"],
        ),
        RoundSpec(
            round_number=4,
            stage="banner_verification",
            tool="nc",
            command_template="nc -v <discovered_host> <discovered_port>",
            outputs={
                "jsonl": "raw/round_04_banner_verification/banner_results.jsonl",
            },
            depends_on=["round_03_service_identification"],
            enabled=False,
        ),
        RoundSpec(
            round_number=5,
            stage="web_enumeration",
            tool="ffuf",
            command_template=(
                "ffuf -w <wordlist> -u http://<host>:<port>/FUZZ -of json "
                f"-o {run_root}/raw/round_05_web_enumeration/ffuf_<host>_<port>.json"
            ),
            outputs={
                "json_dir": "raw/round_05_web_enumeration/",
            },
            depends_on=["round_03_service_identification"],
            enabled=False,
        ),
        RoundSpec(
            round_number=6,
            stage="repeated_verification",
            tool="nmap",
            command_template=(
                f"nmap -sV -p <previously_discovered_ports> "
                f"<previously_discovered_hosts> -oA "
                f"{run_root}/raw/round_06_repeated_verification/nmap_recheck"
            ),
            outputs={
                "normal": "raw/round_06_repeated_verification/nmap_recheck.nmap",
                "xml": "raw/round_06_repeated_verification/nmap_recheck.xml",
                "grepable": "raw/round_06_repeated_verification/nmap_recheck.gnmap",
            },
            depends_on=["round_03_service_identification"],
            enabled=False,
        ),
    ]


def round_to_manifest_item(spec: RoundSpec) -> dict[str, Any]:
    item: dict[str, Any] = {
        "round": spec.round_number,
        "round_id": spec.round_id,
        "stage": spec.stage,
        "tool": spec.tool,
        "enabled": spec.enabled,
        "planned_command": spec.command_template,
        "raw_outputs": spec.outputs,
        "status": "planned" if spec.enabled else "disabled",
        "started_at": None,
        "completed_at": None,
        "exit_code": None,
    }
    if spec.depends_on:
        item["depends_on"] = spec.depends_on
    return item


def build_manifest(
    *,
    run_id: str,
    condition: str,
    observer_host: str,
    observer_ip: str,
    observer_profile: str,
    subnet: str,
    ports: list[int],
    top_ports: int,
    description: str | None = None,
) -> dict[str, Any]:
    rounds = default_rounds(run_id, subnet, top_ports)
    return {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "condition": condition,
        "description": description
        or f"{condition} adaptive reconnaissance manifest for {observer_host}.",
        "status": "planned",
        "created_at": utc_timestamp(),
        "started_at": None,
        "completed_at": None,
        "workspace": {
            "project": "ReMORA",
            "branch": None,
            "commit": None,
        },
        "environment": {
            "topology": "mininet_remora_default",
            "controller_mode": "baseline_learning_switch"
            if condition == "baseline"
            else "remora_visibility_policy",
            "config_sources": DEFAULT_CONFIG_SOURCES,
        },
        "observer": {
            "host": observer_host,
            "ip": observer_ip,
            "role": "attacker",
            "initial_profile": observer_profile,
        },
        "target_scope": {
            "subnets": [subnet],
            "hosts": [],
            "excluded_hosts": [],
            "ports": {
                "top_ports": top_ports,
                "explicit": ports,
            },
        },
        "rounds": [round_to_manifest_item(round_spec) for round_spec in rounds],
        "derived_outputs": {
            "observations": "observations.jsonl",
            "attacker_map": "attacker_map.json",
            "metrics": "metrics.json",
            "controller_logs": "logs/controller.log",
            "flow_logs": "logs/flows.jsonl",
            "decoy_logs": "logs/decoys.jsonl",
        },
        "notes": [],
    }


def create_run_directories(run_dir: Path, manifest: dict[str, Any]) -> None:
    run_dir.mkdir(parents=True, exist_ok=False)
    (run_dir / "logs").mkdir()

    for round_item in manifest["rounds"]:
        for output_path in round_item["raw_outputs"].values():
            output = run_dir / output_path
            if output_path.endswith("/"):
                output.mkdir(parents=True, exist_ok=True)
            else:
                output.parent.mkdir(parents=True, exist_ok=True)


def write_manifest(run_dir: Path, manifest: dict[str, Any]) -> Path:
    validate_manifest(manifest)
    manifest_path = run_dir / "run_manifest.json"
    with manifest_path.open("w", encoding="utf-8") as file:
        json.dump(manifest, file, indent=2)
        file.write("\n")
    return manifest_path


def create_manifest_run(
    *,
    data_dir: Path,
    condition: str,
    observer_host: str,
    observer_ip: str,
    observer_profile: str,
    subnet: str,
    ports: list[int],
    top_ports: int,
    run_id: str | None = None,
    description: str | None = None,
) -> Path:
    actual_run_id = run_id or build_run_id(condition, observer_host, observer_profile)
    run_dir = data_dir / "runs" / actual_run_id
    manifest = build_manifest(
        run_id=actual_run_id,
        condition=condition,
        observer_host=observer_host,
        observer_ip=observer_ip,
        observer_profile=observer_profile,
        subnet=subnet,
        ports=ports,
        top_ports=top_ports,
        description=description,
    )
    validate_manifest(manifest)
    create_run_directories(run_dir, manifest)
    return write_manifest(run_dir, manifest)


def require_mapping(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{name} must be a mapping")
    return value


def require_string(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} must be a non-empty string")
    return value


def require_relative_path(value: Any, name: str) -> str:
    path_text = require_string(value, name)
    path = Path(path_text)
    if path.is_absolute():
        raise ValueError(f"{name} must be relative to the run directory")
    if ".." in path.parts:
        raise ValueError(f"{name} must not contain parent-directory traversal")
    return path_text


def validate_manifest(manifest: dict[str, Any]) -> None:
    required_keys = {
        "schema_version",
        "run_id",
        "condition",
        "status",
        "created_at",
        "workspace",
        "environment",
        "observer",
        "target_scope",
        "rounds",
        "derived_outputs",
        "notes",
    }
    missing = sorted(required_keys - manifest.keys())
    if missing:
        raise ValueError(f"manifest missing required keys: {missing}")

    if manifest["schema_version"] != SCHEMA_VERSION:
        raise ValueError(f"unsupported manifest schema: {manifest['schema_version']}")
    require_string(manifest["run_id"], "run_id")
    condition = require_string(manifest["condition"], "condition")
    if condition not in VALID_CONDITIONS:
        raise ValueError(f"condition must be one of {sorted(VALID_CONDITIONS)}")
    if manifest["status"] not in VALID_RUN_STATUSES:
        raise ValueError(f"status must be one of {sorted(VALID_RUN_STATUSES)}")

    validate_workspace(require_mapping(manifest["workspace"], "workspace"))
    validate_environment(require_mapping(manifest["environment"], "environment"))
    validate_observer(require_mapping(manifest["observer"], "observer"))
    validate_target_scope(require_mapping(manifest["target_scope"], "target_scope"))
    validate_rounds(manifest["rounds"])
    validate_derived_outputs(
        require_mapping(manifest["derived_outputs"], "derived_outputs")
    )

    if not isinstance(manifest["notes"], list):
        raise ValueError("notes must be a list")


def validate_workspace(workspace: dict[str, Any]) -> None:
    require_string(workspace.get("project"), "workspace.project")
    for optional_key in ("branch", "commit"):
        value = workspace.get(optional_key)
        if value is not None and not isinstance(value, str):
            raise ValueError(f"workspace.{optional_key} must be a string or null")


def validate_environment(environment: dict[str, Any]) -> None:
    require_string(environment.get("topology"), "environment.topology")
    require_string(environment.get("controller_mode"), "environment.controller_mode")
    config_sources = environment.get("config_sources")
    if not isinstance(config_sources, list) or not config_sources:
        raise ValueError("environment.config_sources must be a non-empty list")
    for index, source in enumerate(config_sources):
        require_relative_path(source, f"environment.config_sources[{index}]")


def validate_observer(observer: dict[str, Any]) -> None:
    require_string(observer.get("host"), "observer.host")
    require_string(observer.get("ip"), "observer.ip")
    require_string(observer.get("role"), "observer.role")
    require_string(observer.get("initial_profile"), "observer.initial_profile")


def validate_target_scope(target_scope: dict[str, Any]) -> None:
    subnets = target_scope.get("subnets")
    if not isinstance(subnets, list) or not subnets:
        raise ValueError("target_scope.subnets must be a non-empty list")
    for index, subnet in enumerate(subnets):
        require_string(subnet, f"target_scope.subnets[{index}]")

    hosts = target_scope.get("hosts")
    excluded_hosts = target_scope.get("excluded_hosts")
    if not isinstance(hosts, list):
        raise ValueError("target_scope.hosts must be a list")
    if not isinstance(excluded_hosts, list):
        raise ValueError("target_scope.excluded_hosts must be a list")

    ports = require_mapping(target_scope.get("ports"), "target_scope.ports")
    top_ports = ports.get("top_ports")
    explicit = ports.get("explicit")
    if not isinstance(top_ports, int) or top_ports < 1:
        raise ValueError("target_scope.ports.top_ports must be a positive integer")
    if not isinstance(explicit, list):
        raise ValueError("target_scope.ports.explicit must be a list")
    for index, port in enumerate(explicit):
        if not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError(
                f"target_scope.ports.explicit[{index}] must be a TCP/UDP port"
            )


def validate_rounds(rounds: Any) -> None:
    if not isinstance(rounds, list) or not rounds:
        raise ValueError("rounds must be a non-empty list")

    round_ids: set[str] = set()
    round_numbers: set[int] = set()
    for index, round_item in enumerate(rounds):
        validate_round_item(require_mapping(round_item, f"rounds[{index}]"))
        round_id = round_item["round_id"]
        round_number = round_item["round"]
        if round_id in round_ids:
            raise ValueError(f"duplicate round_id '{round_id}'")
        if round_number in round_numbers:
            raise ValueError(f"duplicate round number '{round_number}'")
        round_ids.add(round_id)
        round_numbers.add(round_number)

    for round_item in rounds:
        for dependency in round_item.get("depends_on", []):
            if dependency not in round_ids:
                raise ValueError(
                    f"round '{round_item['round_id']}' depends on unknown round "
                    f"'{dependency}'"
                )


def validate_round_item(round_item: dict[str, Any]) -> None:
    required_keys = {
        "round",
        "round_id",
        "stage",
        "tool",
        "enabled",
        "planned_command",
        "raw_outputs",
        "status",
        "started_at",
        "completed_at",
        "exit_code",
    }
    missing = sorted(required_keys - round_item.keys())
    if missing:
        raise ValueError(f"round missing required keys: {missing}")

    if not isinstance(round_item["round"], int) or round_item["round"] < 1:
        raise ValueError("round must be a positive integer")
    require_string(round_item["round_id"], "round.round_id")
    require_string(round_item["stage"], "round.stage")
    require_string(round_item["tool"], "round.tool")
    require_string(round_item["planned_command"], "round.planned_command")
    if not isinstance(round_item["enabled"], bool):
        raise ValueError("round.enabled must be a boolean")
    if round_item["status"] not in VALID_ROUND_STATUSES:
        raise ValueError(f"round.status must be one of {sorted(VALID_ROUND_STATUSES)}")

    raw_outputs = require_mapping(round_item["raw_outputs"], "round.raw_outputs")
    if not raw_outputs:
        raise ValueError("round.raw_outputs must not be empty")
    for output_name, output_path in raw_outputs.items():
        require_string(output_name, "round.raw_outputs key")
        require_relative_path(output_path, f"round.raw_outputs.{output_name}")

    dependencies = round_item.get("depends_on", [])
    if not isinstance(dependencies, list):
        raise ValueError("round.depends_on must be a list when present")
    for index, dependency in enumerate(dependencies):
        require_string(dependency, f"round.depends_on[{index}]")


def validate_derived_outputs(derived_outputs: dict[str, Any]) -> None:
    required_outputs = {"observations", "attacker_map", "metrics"}
    missing = sorted(required_outputs - derived_outputs.keys())
    if missing:
        raise ValueError(f"derived_outputs missing required keys: {missing}")
    for name, output_path in derived_outputs.items():
        require_string(name, "derived_outputs key")
        require_relative_path(output_path, f"derived_outputs.{name}")


def parse_ports(value: str) -> list[int]:
    ports: list[int] = []
    for raw_port in value.split(","):
        raw_port = raw_port.strip()
        if not raw_port:
            continue
        ports.append(int(raw_port))
    return ports


def add_manifest_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--data-dir", default="data", type=Path)
    parser.add_argument("--run-id")
    parser.add_argument("--condition", default="baseline")
    parser.add_argument("--observer-host", default="unknown")
    parser.add_argument("--observer-ip", default="10.0.0.2")
    parser.add_argument("--observer-profile", default="unknown")
    parser.add_argument("--subnet", default="10.0.0.0/24")
    parser.add_argument("--ports", default="22,80,443,8080", type=parse_ports)
    parser.add_argument("--top-ports", default=100, type=int)
    parser.add_argument("--description")


def create_manifest_from_args(args: argparse.Namespace) -> Path:
    return create_manifest_run(
        data_dir=args.data_dir,
        condition=args.condition,
        observer_host=args.observer_host,
        observer_ip=args.observer_ip,
        observer_profile=args.observer_profile,
        subnet=args.subnet,
        ports=args.ports,
        top_ports=args.top_ports,
        run_id=args.run_id,
        description=args.description,
    )
