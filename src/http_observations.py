"""Helpers for HTTP-layer observation capture and conversion.

This module defines the stable JSONL contract used by
``services.http_observer`` and the current runtime ingestion helpers.
It is intentionally small: it builds HTTP observation dictionaries,
appends them to JSONL storage, reads JSONL storage back, and converts
HTTP observations into the generic :class:`~core.models.ReconObservation`
runtime envelope.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    from core.models import ReconObservation
except ImportError:  # pragma: no cover - pytest/package fallback
    from src.core.models import ReconObservation


HTTP_OBSERVATION_SCHEMA = "remora.http_observation.v1"


def now_utc() -> str:
    """Return an ISO-8601 UTC timestamp with microsecond precision."""
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def _coerce_optional_int(value: Any) -> Optional[int]:
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid integer value: {value!r}") from exc


def build_http_observation(
    *,
    client_id: Optional[str],
    client_ip: Optional[str],
    timestamp: Optional[str],
    method: str,
    path: str,
    status_code: int,
    origin_status_code: Optional[int] = None,
    client_visible_status_code: Optional[int] = None,
    user_agent: Optional[str],
    service_name: str,
    observation_source: str = "http_service",
    response_source: Optional[str] = None,
    deception_metadata: Optional[Dict[str, Any]] = None,
    visibility_action: Optional[str] = None,
    event_id: Optional[str] = None,
    request_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Build one canonical HTTP observation record.

    Required protocol-specific fields are captured explicitly. ``status_code``
    remains the legacy compatibility alias for the origin response status.
    Optional metadata such as ``response_source``, ``deception_metadata``,
    ``origin_status_code``, and ``client_visible_status_code`` are preserved
    when provided. The returned mapping is JSON-serializable.
    """
    observation = {
        "schema": HTTP_OBSERVATION_SCHEMA,
        "client_id": client_id if client_id is not None else client_ip,
        "client_ip": client_ip,
        "timestamp": timestamp if timestamp is not None else now_utc(),
        "method": method,
        "path": path,
        "status_code": _coerce_optional_int(status_code),
        "origin_status_code": _coerce_optional_int(origin_status_code)
        if origin_status_code is not None
        else _coerce_optional_int(status_code),
        "user_agent": user_agent,
        "service_name": service_name,
        "observation_source": observation_source,
    }
    if client_visible_status_code is not None:
        observation["client_visible_status_code"] = _coerce_optional_int(client_visible_status_code)
    if response_source is not None:
        observation["response_source"] = response_source
    if deception_metadata is not None:
        observation["deception_metadata"] = deception_metadata
    if visibility_action is not None:
        observation["visibility_action"] = visibility_action
    if event_id is not None:
        observation["event_id"] = event_id
    if request_id is not None:
        observation["request_id"] = request_id
    return observation


def append_http_observation(path: Path, observation: Dict[str, Any]) -> None:
    """Append a single observation as one JSON line."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as file:
        json.dump(observation, file, sort_keys=True)
        file.write("\n")


def read_http_observations(path: Path) -> List[Dict[str, Any]]:
    """Read HTTP observations from a JSONL file."""
    if not path.exists():
        return []
    observations = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            observations.append(json.loads(line))
    return observations


def convert_http_observation_to_recon_observation(
    observation: Dict[str, Any],
) -> ReconObservation:
    """Adapt one HTTP observation dictionary into ``ReconObservation``."""
    client_id = observation.get("client_id") or observation.get("client_ip")
    timestamp = observation.get("timestamp") or now_utc()
    observation_source = observation.get("observation_source") or "http_service"
    client_visible_status_code = observation.get("client_visible_status_code")
    visibility_action = observation.get("visibility_action")
    origin_status_code = observation.get("origin_status_code")
    status_code = observation.get("status_code")
    if origin_status_code is None and client_visible_status_code is None and visibility_action is None:
        origin_status_code = status_code
    metadata = {
        "client_ip": observation.get("client_ip"),
        "method": observation.get("method"),
        "path": observation.get("path"),
        "status_code": status_code,
        "origin_status_code": origin_status_code,
        "client_visible_status_code": client_visible_status_code,
        "user_agent": observation.get("user_agent"),
        "service_name": observation.get("service_name"),
        "observation_source": observation_source,
    }
    if visibility_action is not None:
        metadata["visibility_action"] = visibility_action
    if observation.get("response_source") is not None:
        metadata["response_source"] = observation.get("response_source")
    if observation.get("deception_metadata") is not None:
        metadata["deception_metadata"] = observation.get("deception_metadata")
    if observation.get("event_id") is not None:
        metadata["event_id"] = observation.get("event_id")
    if observation.get("request_id") is not None:
        metadata["request_id"] = observation.get("request_id")
    return ReconObservation(
        client_id=client_id,
        timestamp=timestamp,
        protocol="http",
        raw_event_metadata=metadata,
    )
