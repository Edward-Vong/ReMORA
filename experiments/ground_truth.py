"""Build ReMORA's web experiment answer key from config files."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    from .simple_yaml import load_yaml
except ImportError:
    from simple_yaml import load_yaml


def now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def service_key(service: dict[str, Any]) -> str:
    return f"{service['ip']}:{service['port']}/tcp"


def web_url(service: dict[str, Any]) -> str:
    scheme = "http"
    default_port = 80
    suffix = "" if service["port"] == default_port else f":{service['port']}"
    return f"{scheme}://{service['ip']}{suffix}"


def load_services(path: Path) -> dict[str, dict[str, Any]]:
    data = load_yaml(path)
    services = data.get("service_instances")
    if not isinstance(services, dict):
        raise ValueError("services.yaml must define service_instances")
    return services


def load_policies(path: Path) -> dict[str, dict[str, str]]:
    data = load_yaml(path)
    policies = data.get("policies")
    if not isinstance(policies, dict):
        raise ValueError("visibility_policy.yaml must define policies")
    return policies


def visible_service(
    target: str,
    services: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    if target == "hidden":
        return {"action": "hidden", "service": None, "key": None, "role": None}
    service = services[target]
    role = service["role"]
    return {
        "action": "deceptive" if role in {"decoy", "canary"} else "visible",
        "service": target,
        "key": service_key(service),
        "role": role,
    }


def build_ground_truth(
    services_path: Path = Path("config/services.yaml"),
    policies_path: Path = Path("config/visibility_policy.yaml"),
) -> dict[str, Any]:
    services = load_services(services_path)
    policies = load_policies(policies_path)

    service_map = {}
    web_targets = {}
    for name, service in services.items():
        key = service_key(service)
        service_map[key] = {
            "name": name,
            "host": service["host"],
            "ip": service["ip"],
            "port": service["port"],
            "protocol": "tcp",
            "type": service["type"],
            "role": service["role"],
        }
        if service["type"] in {"web", "admin"}:
            web_targets[web_url(service)] = {
                "name": name,
                "service_key": key,
                "host": service["host"],
                "ip": service["ip"],
                "port": service["port"],
                "scheme": "http",
                "type": service["type"],
                "role": service["role"],
                "expected_paths": ["/"],
            }

    policy_map = {}
    for policy_name, policy in policies.items():
        policy_map[policy_name] = {
            service_type: visible_service(target, services)
            for service_type, target in policy.items()
        }

    return {
        "schema": "remora.ground_truth.v1",
        "experiment_scope": "owasp_wstg_web_recon",
        "generated_at": now(),
        "sources": [str(services_path), str(policies_path)],
        "services": service_map,
        "web_targets": web_targets,
        "policies": policy_map,
    }


def write_ground_truth(output: Path) -> Path:
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(build_ground_truth(), indent=2) + "\n",
        encoding="utf-8",
    )
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description="Create data/maps/ground_truth.json.")
    parser.add_argument("--output", type=Path, default=Path("data/maps/ground_truth.json"))
    args = parser.parse_args()
    print(write_ground_truth(args.output))


if __name__ == "__main__":
    main()
