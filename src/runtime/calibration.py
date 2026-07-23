"""Passive adaptive calibration helpers for the runtime."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

try:
    from core.models import VisibilityAction
except ModuleNotFoundError:  # pragma: no cover - fallback for package-style imports
    from src.core.models import VisibilityAction

try:
    from runtime.enforcement_plan import AdaptiveEnforcementPlan
except ModuleNotFoundError:  # pragma: no cover - fallback for package-style imports
    from src.runtime.enforcement_plan import AdaptiveEnforcementPlan


EXACT_MATCH = "exact_match"
ADAPTIVE_STRICTER = "adaptive_stricter"
ADAPTIVE_LOOSER = "adaptive_looser"
NOT_COMPARABLE = "not_comparable"

_POLICY_ORDER = {
    "normal": 0,
    "low_risk": 1,
    "restricted": 2,
    "high_risk": 3,
    "deceptive": 4,
}


@dataclass(frozen=True)
class CalibrationRecord:
    """Compact comparison record for passive adaptive calibration."""

    client_id: str
    timestamp: str
    legacy_trust_level: Optional[str]
    legacy_visibility_policy: Optional[str]
    adaptive_risk_score: float
    adaptive_policy: str
    observation_source: Optional[str] = None
    status_code: Optional[int] = None
    origin_status_code: Optional[int] = None
    client_visible_status_code: Optional[int] = None
    visibility_action: Optional[str] = None
    event_id: Optional[str] = None
    request_id: Optional[str] = None
    planned_visibility_actions: Tuple[VisibilityAction, ...] = field(default_factory=tuple)
    enforcement_plan: Optional[AdaptiveEnforcementPlan] = None
    comparison_result: str = NOT_COMPARABLE

    def to_dict(self) -> Dict[str, Any]:
        planned_visibility_actions = [
            serialized
            for serialized in (
                _serialize_visibility_action(action)
                for action in _coerce_visibility_actions(self.planned_visibility_actions)
            )
            if serialized is not None
        ]
        return {
            "client_id": self.client_id,
            "timestamp": self.timestamp,
            "status_code": self.status_code,
            "origin_status_code": self.origin_status_code,
            "client_visible_status_code": self.client_visible_status_code,
            "visibility_action": self.visibility_action,
            "observation_source": self.observation_source,
            "legacy_trust_level": self.legacy_trust_level,
            "legacy_visibility_policy": self.legacy_visibility_policy,
            "adaptive_risk_score": self.adaptive_risk_score,
            "adaptive_policy": self.adaptive_policy,
            "event_id": self.event_id,
            "request_id": self.request_id,
            "planned_visibility_actions": planned_visibility_actions,
            "enforcement_plan": (
                self.enforcement_plan.to_dict() if self.enforcement_plan is not None else None
            ),
            "comparison_result": self.comparison_result,
        }


@dataclass
class CalibrationCounters:
    """Lightweight in-memory counters for calibration outcomes."""

    exact_match: int = 0
    adaptive_stricter: int = 0
    adaptive_looser: int = 0
    not_comparable: int = 0

    def increment(self, comparison_result: str) -> None:
        if comparison_result == EXACT_MATCH:
            self.exact_match += 1
        elif comparison_result == ADAPTIVE_STRICTER:
            self.adaptive_stricter += 1
        elif comparison_result == ADAPTIVE_LOOSER:
            self.adaptive_looser += 1
        else:
            self.not_comparable += 1

    def to_dict(self) -> Dict[str, int]:
        return {
            EXACT_MATCH: self.exact_match,
            ADAPTIVE_STRICTER: self.adaptive_stricter,
            ADAPTIVE_LOOSER: self.adaptive_looser,
            NOT_COMPARABLE: self.not_comparable,
        }


def _percentage(value: int, total: int) -> float:
    if total <= 0:
        return 0.0
    return (float(value) / float(total)) * 100.0


def _coerce_optional_int(value: Any) -> Optional[int]:
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _serialize_visibility_action(action: Any) -> Optional[Dict[str, Any]]:
    if isinstance(action, VisibilityAction):
        return {
            "client_id": action.client_id,
            "action_type": action.action_type,
            "target_resource": action.target_resource,
            "timestamp": action.timestamp,
            "parameters": dict(action.parameters),
        }

    if isinstance(action, Mapping):
        client_id = action.get("client_id")
        action_type = action.get("action_type")
        target_resource = action.get("target_resource")
        timestamp = action.get("timestamp")
        if all(isinstance(value, str) for value in (client_id, action_type, target_resource, timestamp)):
            parameters = action.get("parameters")
            return {
                "client_id": str(client_id),
                "action_type": str(action_type),
                "target_resource": str(target_resource),
                "timestamp": str(timestamp),
                "parameters": dict(parameters) if isinstance(parameters, Mapping) else {},
            }

    return None


def _coerce_visibility_actions(value: Any) -> Tuple[VisibilityAction, ...]:
    if value is None:
        return tuple()

    if isinstance(value, VisibilityAction):
        return (value,)

    if isinstance(value, Mapping):
        action = _serialize_visibility_action(value)
        if action is None:
            return tuple()
        return (
            VisibilityAction(
                client_id=action["client_id"],
                action_type=action["action_type"],
                target_resource=action["target_resource"],
                timestamp=action["timestamp"],
                parameters=dict(action.get("parameters", {})),
            ),
        )

    if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        actions: List[VisibilityAction] = []
        for item in value:
            actions.extend(_coerce_visibility_actions(item))
        return tuple(actions)

    return tuple()


class CalibrationTracker:
    """In-memory calibration records and summary helper."""

    def __init__(self) -> None:
        self.counters = CalibrationCounters()
        self._records: List[CalibrationRecord] = []

    def record(self, record: CalibrationRecord) -> CalibrationRecord:
        self._records.append(record)
        self.counters.increment(record.comparison_result)
        return record

    def records(self) -> List[CalibrationRecord]:
        return list(self._records)

    def client_timeline(self, client_id: str) -> Dict[str, Any]:
        """Return the ordered calibration timeline for one client."""

        ordered_records = self._records_for_client(client_id)
        observations = []
        for record in ordered_records:
            observations.append(
                {
                    "timestamp": record.timestamp,
                    "status_code": record.status_code,
                    "origin_status_code": record.origin_status_code,
                    "client_visible_status_code": record.client_visible_status_code,
                    "visibility_action": record.visibility_action,
                    "risk_score": record.adaptive_risk_score,
                    "selected_policy": record.adaptive_policy,
                    "comparison_result": record.comparison_result,
                }
            )

        return {
            "client_id": client_id,
            "observations": observations,
            "risk_evolution": [entry["risk_score"] for entry in observations],
            "policy_evolution": [entry["selected_policy"] for entry in observations],
        }

    def reset(self) -> None:
        self._records = []
        self.counters = CalibrationCounters()

    def summarize(self) -> Dict[str, Any]:
        total_records = len(self._records)
        per_client: Dict[str, Dict[str, Any]] = {}

        for record in self._records:
            client_summary = per_client.setdefault(
                record.client_id,
                {
                    "total_records": 0,
                    EXACT_MATCH: 0,
                    ADAPTIVE_STRICTER: 0,
                    ADAPTIVE_LOOSER: 0,
                    NOT_COMPARABLE: 0,
                },
            )
            client_summary["total_records"] += 1
            client_summary[record.comparison_result] += 1

        for client_summary in per_client.values():
            client_total = client_summary["total_records"]
            client_summary["percentages"] = {
                EXACT_MATCH: _percentage(client_summary[EXACT_MATCH], client_total),
                ADAPTIVE_STRICTER: _percentage(client_summary[ADAPTIVE_STRICTER], client_total),
                ADAPTIVE_LOOSER: _percentage(client_summary[ADAPTIVE_LOOSER], client_total),
                NOT_COMPARABLE: _percentage(client_summary[NOT_COMPARABLE], client_total),
            }

        counts = self.counters.to_dict()
        summary = {
            "total_records": total_records,
            EXACT_MATCH: counts[EXACT_MATCH],
            ADAPTIVE_STRICTER: counts[ADAPTIVE_STRICTER],
            ADAPTIVE_LOOSER: counts[ADAPTIVE_LOOSER],
            NOT_COMPARABLE: counts[NOT_COMPARABLE],
            "percentages": {
                EXACT_MATCH: _percentage(counts[EXACT_MATCH], total_records),
                ADAPTIVE_STRICTER: _percentage(counts[ADAPTIVE_STRICTER], total_records),
                ADAPTIVE_LOOSER: _percentage(counts[ADAPTIVE_LOOSER], total_records),
                NOT_COMPARABLE: _percentage(counts[NOT_COMPARABLE], total_records),
            },
            "per_client": per_client,
            "timelines": self._all_timelines(),
        }
        return summary

    def export_json(self, path: str) -> None:
        export_path = Path(path)
        if export_path.parent:
            export_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "summary": self.summarize(),
            "records": [record.to_dict() for record in self._records],
        }
        with export_path.open("w", encoding="utf-8") as output_file:
            json.dump(payload, output_file, indent=2, sort_keys=True)

    def export_timelines(self, path: str) -> None:
        export_path = Path(path)
        if export_path.parent:
            export_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "summary": self.summarize(),
            "timelines": self._all_timelines(),
        }
        with export_path.open("w", encoding="utf-8") as output_file:
            json.dump(payload, output_file, indent=2, sort_keys=True)

    def _records_for_client(self, client_id: str) -> List[CalibrationRecord]:
        ordered = [record for record in self._records if record.client_id == client_id]
        ordered.sort(key=lambda record: (record.timestamp, record.adaptive_risk_score, record.adaptive_policy))
        return ordered

    def _all_timelines(self) -> Dict[str, Any]:
        client_ids = []
        seen = set()
        for record in self._records:
            if record.client_id not in seen:
                seen.add(record.client_id)
                client_ids.append(record.client_id)

        timelines: Dict[str, Any] = {}
        for client_id in client_ids:
            timelines[client_id] = self.client_timeline(client_id)
        return timelines


def classify_policy_comparison(
    legacy_visibility_policy: Optional[str],
    adaptive_policy: Optional[str],
) -> str:
    """Classify how an adaptive policy compares to the legacy policy."""

    if legacy_visibility_policy is None or adaptive_policy is None:
        return NOT_COMPARABLE

    legacy_rank = _POLICY_ORDER.get(legacy_visibility_policy)
    adaptive_rank = _POLICY_ORDER.get(adaptive_policy)
    if legacy_rank is None or adaptive_rank is None:
        return NOT_COMPARABLE

    if legacy_visibility_policy == adaptive_policy:
        return EXACT_MATCH

    if adaptive_rank > legacy_rank:
        return ADAPTIVE_STRICTER

    return ADAPTIVE_LOOSER


def build_calibration_record(
    *,
    client_id: str,
    timestamp: str,
    observation_source: Optional[str] = None,
    legacy_trust_level: Optional[str],
    legacy_visibility_policy: Optional[str],
    adaptive_risk_score: float,
    adaptive_policy: str,
    planned_visibility_actions: Sequence[VisibilityAction],
    status_code: Optional[Any] = None,
    origin_status_code: Optional[Any] = None,
    client_visible_status_code: Optional[Any] = None,
    visibility_action: Optional[str] = None,
    event_id: Optional[str] = None,
    request_id: Optional[str] = None,
    enforcement_plan: Optional[AdaptiveEnforcementPlan] = None,
) -> CalibrationRecord:
    """Create a compact immutable calibration record."""

    comparison_result = classify_policy_comparison(legacy_visibility_policy, adaptive_policy)
    return CalibrationRecord(
        client_id=client_id,
        timestamp=timestamp,
        status_code=_coerce_optional_int(status_code),
        origin_status_code=(
            _coerce_optional_int(origin_status_code)
            if origin_status_code is not None
            else (
                _coerce_optional_int(status_code)
                if client_visible_status_code is None and visibility_action is None
                else None
            )
        ),
        client_visible_status_code=_coerce_optional_int(client_visible_status_code),
        visibility_action=visibility_action,
        observation_source=observation_source,
        legacy_trust_level=legacy_trust_level,
        legacy_visibility_policy=legacy_visibility_policy,
        adaptive_risk_score=adaptive_risk_score,
        adaptive_policy=adaptive_policy,
        event_id=event_id,
        request_id=request_id,
        planned_visibility_actions=_coerce_visibility_actions(planned_visibility_actions),
        enforcement_plan=enforcement_plan,
        comparison_result=comparison_result,
    )
