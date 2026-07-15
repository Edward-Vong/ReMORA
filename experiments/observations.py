"""Create and store normalized scanner observations."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4


def now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def make_observation(
    *,
    run_id: str,
    condition: str,
    stage: str,
    observer: dict[str, Any],
    target: dict[str, Any],
    result: dict[str, Any],
    evidence: dict[str, Any],
    round_id: str | None = None,
) -> dict[str, Any]:
    return {
        "schema": "remora.observation.v1",
        "id": f"obs_{uuid4().hex}",
        "run_id": run_id,
        "condition": condition,
        "stage": stage,
        "round_id": round_id or stage,
        "seen_at": now(),
        "observer": observer,
        "target": target,
        "result": result,
        "evidence": evidence,
    }


# Previous network-scope helper, commented out because the active experiment is
# web-service reconnaissance. It used host:port/protocol keys for Nmap-derived
# service observations.
#
# def service_entry_key(observation: dict[str, Any]) -> str | None:
#     target = observation["target"]
#     port = target.get("port")
#     if port is None:
#         return None
#     return f"{target['ip']}:{port}/{target.get('protocol', 'tcp')}"


def web_entry_key(observation: dict[str, Any]) -> str | None:
    target = observation["target"]
    url = target.get("url")
    if url:
        return url
    host = target.get("host")
    if not host:
        return None
    scheme = target.get("scheme", "http")
    port = target.get("port")
    path = target.get("path", "/")
    if port in {None, 80} and scheme == "http":
        return f"{scheme}://{host}{path}"
    if port == 443 and scheme == "https":
        return f"{scheme}://{host}{path}"
    return f"{scheme}://{host}:{port}{path}"


def append_observation(path: Path, observation: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as file:
        json.dump(observation, file, sort_keys=True)
        file.write("\n")


def read_observations(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    observations = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            observations.append(json.loads(line))
    return observations
