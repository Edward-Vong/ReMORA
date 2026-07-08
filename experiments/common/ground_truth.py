"""Build ground-truth service maps from ReMORA configuration."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import yaml
except ModuleNotFoundError:
    yaml = None


SCHEMA_VERSION = "remora.ground_truth.v1"
DEFAULT_SERVICES_PATH = Path("config/services.yaml")
DEFAULT_VISIBILITY_PATH = Path("config/visibility_policy.yaml")
DEFAULT_OUTPUT_PATH = Path("data/maps/ground_truth.json")
HIDDEN_TARGET = "hidden"


def utc_timestamp() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def service_key(ip: str, port: int, protocol: str = "tcp") -> str:
    return f"{ip}:{port}/{protocol}"


def load_yaml(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as file:
        text = file.read()

    if yaml is not None:
        data = yaml.safe_load(text)
    else:
        data = parse_simple_yaml(text)

    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a YAML mapping")
    return data


def parse_scalar(value: str) -> Any:
    if value == "null":
        return None
    if value in {"true", "false"}:
        return value == "true"
    try:
        return int(value)
    except ValueError:
        return value.strip("\"'")


def parse_simple_yaml(text: str) -> dict[str, Any]:
    """Parse the small mapping-only YAML subset used by ReMORA config files."""
    root: dict[str, Any] = {}
    stack: list[tuple[int, dict[str, Any]]] = [(-1, root)]

    for raw_line in text.splitlines():
        line_without_comment = raw_line.split("#", 1)[0].rstrip()
        if not line_without_comment.strip():
            continue

        indent = len(line_without_comment) - len(line_without_comment.lstrip(" "))
        stripped = line_without_comment.strip()
        if ":" not in stripped:
            raise ValueError(f"unsupported YAML line: {raw_line}")

        key, value = stripped.split(":", 1)
        key = key.strip()
        value = value.strip()

        while stack and indent <= stack[-1][0]:
            stack.pop()

        parent = stack[-1][1]
        if value:
            parent[key] = parse_scalar(value)
        else:
            child: dict[str, Any] = {}
            parent[key] = child
            stack.append((indent, child))

    return root


def load_service_instances(path: Path) -> dict[str, dict[str, Any]]:
    data = load_yaml(path)
    service_instances = data.get("service_instances")
    if not isinstance(service_instances, dict) or not service_instances:
        raise ValueError(f"{path} must define non-empty 'service_instances'")

    for name, service in service_instances.items():
        if not isinstance(service, dict):
            raise ValueError(f"service instance '{name}' must be a mapping")

        required_fields = ("type", "host", "ip", "port", "role")
        for field in required_fields:
            if field not in service:
                raise ValueError(f"service instance '{name}' is missing '{field}'")

        if service["role"] not in {"real", "decoy", "canary"}:
            raise ValueError(
                f"service instance '{name}' role must be real, decoy, or canary"
            )
        if not isinstance(service["port"], int):
            raise ValueError(f"service instance '{name}' port must be an integer")

    return service_instances


def load_visibility_policies(path: Path) -> dict[str, dict[str, str]]:
    data = load_yaml(path)
    policies = data.get("policies")
    if not isinstance(policies, dict) or not policies:
        raise ValueError(f"{path} must define non-empty 'policies'")

    for policy_name, policy in policies.items():
        if not isinstance(policy, dict):
            raise ValueError(f"visibility policy '{policy_name}' must be a mapping")
        for service_type, target in policy.items():
            if not isinstance(service_type, str) or not service_type:
                raise ValueError(
                    f"visibility policy '{policy_name}' has invalid service type"
                )
            if not isinstance(target, str) or not target:
                raise ValueError(
                    f"visibility policy '{policy_name}' has invalid target"
                )

    return policies


def classify_visibility_target(
    target: str,
    service_instances: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    if target == HIDDEN_TARGET:
        return {
            "action": "hidden",
            "target_service": None,
            "target_key": None,
            "target_role": None,
        }

    service = service_instances.get(target)
    if service is None:
        raise ValueError(f"visibility policy references unknown service '{target}'")

    role = service["role"]
    action = "deceptive" if role in {"decoy", "canary"} else "visible"
    return {
        "action": action,
        "target_service": target,
        "target_key": service_key(service["ip"], service["port"]),
        "target_role": role,
    }


def build_visibility_summary(
    service_instances: dict[str, dict[str, Any]],
    policies: dict[str, dict[str, str]],
) -> dict[str, dict[str, dict[str, Any]]]:
    summary: dict[str, dict[str, dict[str, Any]]] = {}

    for policy_name, policy in policies.items():
        summary[policy_name] = {}
        for service_type, target in policy.items():
            summary[policy_name][service_type] = classify_visibility_target(
                target, service_instances
            )

    return summary


def build_services_map(
    service_instances: dict[str, dict[str, Any]],
    visibility_summary: dict[str, dict[str, dict[str, Any]]],
) -> dict[str, dict[str, Any]]:
    services: dict[str, dict[str, Any]] = {}

    for name, service in service_instances.items():
        key = service_key(service["ip"], service["port"])
        visible_under: list[str] = []
        hidden_under: list[str] = []

        for policy_name, policy in visibility_summary.items():
            service_view = policy.get(service["type"])
            if service_view is None:
                continue
            if service_view["target_service"] == name:
                visible_under.append(policy_name)
            elif service_view["action"] == "hidden":
                hidden_under.append(policy_name)

        services[key] = {
            "name": name,
            "host": service["host"],
            "ip": service["ip"],
            "port": service["port"],
            "protocol": "tcp",
            "service_type": service["type"],
            "role": service["role"],
            "visible_under_policies": sorted(visible_under),
            "hidden_under_policies": sorted(hidden_under),
        }

    return services


def group_service_keys_by_role(
    services: dict[str, dict[str, Any]]
) -> dict[str, list[str]]:
    grouped = {"real": [], "decoy": [], "canary": []}
    for key, service in services.items():
        grouped[service["role"]].append(key)
    return {role: sorted(keys) for role, keys in grouped.items()}


def build_ground_truth(
    *,
    services_path: Path = DEFAULT_SERVICES_PATH,
    visibility_path: Path = DEFAULT_VISIBILITY_PATH,
) -> dict[str, Any]:
    service_instances = load_service_instances(services_path)
    policies = load_visibility_policies(visibility_path)
    visibility_summary = build_visibility_summary(service_instances, policies)
    services = build_services_map(service_instances, visibility_summary)

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": utc_timestamp(),
        "sources": {
            "services": str(services_path),
            "visibility_policy": str(visibility_path),
        },
        "services": services,
        "service_keys_by_role": group_service_keys_by_role(services),
        "visibility_policies": visibility_summary,
    }


def write_ground_truth(ground_truth: dict[str, Any], output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as file:
        json.dump(ground_truth, file, indent=2)
        file.write("\n")
    return output_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Build ReMORA ground-truth map from YAML configuration."
    )
    parser.add_argument("--services", default=DEFAULT_SERVICES_PATH, type=Path)
    parser.add_argument("--visibility", default=DEFAULT_VISIBILITY_PATH, type=Path)
    parser.add_argument("--output", default=DEFAULT_OUTPUT_PATH, type=Path)
    return parser


def main() -> None:
    args = build_parser().parse_args()
    ground_truth = build_ground_truth(
        services_path=args.services,
        visibility_path=args.visibility,
    )
    output_path = write_ground_truth(ground_truth, args.output)
    print(output_path)


if __name__ == "__main__":
    main()
