"""Normalized observation records for ReMORA evaluation outputs."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4


SCHEMA_VERSION = "remora.observation.v1"
HOST_STATES = {"up", "down", "unknown"}
PORT_STATES = {
    "open",
    "closed",
    "filtered",
    "unfiltered",
    "open|filtered",
    "closed|filtered",
    "unknown",
}
OBSERVED_KINDS = {
    "real",
    "decoy",
    "canary",
    "hidden",
    "false_positive",
    "unknown",
    "inconsistent",
}


def utc_timestamp() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def make_observer(
    *,
    host: str,
    ip: str,
    profile: str,
    role: str = "attacker",
) -> dict[str, str]:
    return {
        "host": host,
        "ip": ip,
        "profile": profile,
        "role": role,
    }


def make_target(
    *,
    ip: str,
    port: int | None = None,
    protocol: str = "tcp",
    hostname: str | None = None,
) -> dict[str, Any]:
    return {
        "ip": ip,
        "hostname": hostname,
        "port": port,
        "protocol": protocol,
    }


def make_result(
    *,
    host_state: str = "unknown",
    port_state: str = "unknown",
    service: str | None = None,
    product: str | None = None,
    version: str | None = None,
    banner: str | None = None,
    http_status: int | None = None,
    path: str | None = None,
) -> dict[str, Any]:
    if host_state not in HOST_STATES:
        raise ValueError(f"host_state must be one of {sorted(HOST_STATES)}")
    if port_state not in PORT_STATES:
        raise ValueError(f"port_state must be one of {sorted(PORT_STATES)}")

    return {
        "host_state": host_state,
        "port_state": port_state,
        "service": service,
        "product": product,
        "version": version,
        "banner": banner,
        "http_status": http_status,
        "path": path,
    }


def make_classification(
    *,
    observed_kind: str = "unknown",
    confidence: float = 0.0,
    is_decoy: bool = False,
    is_canary: bool = False,
    is_hidden_real_service: bool = False,
    is_inconsistent: bool = False,
) -> dict[str, Any]:
    if observed_kind not in OBSERVED_KINDS:
        raise ValueError(f"observed_kind must be one of {sorted(OBSERVED_KINDS)}")
    if not 0.0 <= confidence <= 1.0:
        raise ValueError("confidence must be between 0.0 and 1.0")

    return {
        "observed_kind": observed_kind,
        "confidence": confidence,
        "is_decoy": is_decoy,
        "is_canary": is_canary,
        "is_hidden_real_service": is_hidden_real_service,
        "is_inconsistent": is_inconsistent,
    }


def make_evidence(
    *,
    tool: str,
    command: str | None = None,
    raw_output_path: str | None = None,
    parser: str | None = None,
) -> dict[str, Any]:
    return {
        "tool": tool,
        "command": command,
        "raw_output_path": raw_output_path,
        "parser": parser,
    }


def make_observation(
    *,
    run_id: str,
    condition: str,
    round_number: int,
    stage: str,
    observer: dict[str, Any],
    target: dict[str, Any],
    result: dict[str, Any],
    evidence: dict[str, Any],
    classification: dict[str, Any] | None = None,
    timestamp: str | None = None,
    observation_id: str | None = None,
) -> dict[str, Any]:
    if round_number < 1:
        raise ValueError("round_number must be greater than zero")

    return {
        "schema_version": SCHEMA_VERSION,
        "observation_id": observation_id or f"obs_{uuid4().hex}",
        "run_id": run_id,
        "condition": condition,
        "round": round_number,
        "stage": stage,
        "timestamp": timestamp or utc_timestamp(),
        "observer": observer,
        "target": target,
        "result": result,
        "classification": classification or make_classification(),
        "evidence": evidence,
    }


def validate_observation(observation: dict[str, Any]) -> None:
    required_keys = {
        "schema_version",
        "observation_id",
        "run_id",
        "condition",
        "round",
        "stage",
        "timestamp",
        "observer",
        "target",
        "result",
        "classification",
        "evidence",
    }
    missing = sorted(required_keys - observation.keys())
    if missing:
        raise ValueError(f"observation missing required keys: {missing}")

    if observation["schema_version"] != SCHEMA_VERSION:
        raise ValueError(f"unsupported observation schema: {observation['schema_version']}")
    if not isinstance(observation["round"], int) or observation["round"] < 1:
        raise ValueError("observation round must be a positive integer")
    if observation["classification"]["observed_kind"] not in OBSERVED_KINDS:
        raise ValueError("observation classification has invalid observed_kind")


def append_observation(path: Path, observation: dict[str, Any]) -> None:
    validate_observation(observation)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as file:
        json.dump(observation, file, sort_keys=True)
        file.write("\n")


def read_observations(path: Path) -> list[dict[str, Any]]:
    observations: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            observation = json.loads(stripped)
            try:
                validate_observation(observation)
            except ValueError as error:
                raise ValueError(f"{path}:{line_number}: {error}") from error
            observations.append(observation)
    return observations
