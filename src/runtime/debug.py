"""Adaptive observability helpers for passive runtime debugging.

This module keeps debug timelines and CSV exports separate from ClientState.
It records adaptive decisions, feature changes, and per-client timelines
without changing any enforcement behavior.
"""

from __future__ import annotations

import csv
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

try:
    from core.models import NormalizedFeatureSet, VisibilityAction
except ModuleNotFoundError:  # pragma: no cover - fallback for package-style imports
    from src.core.models import NormalizedFeatureSet, VisibilityAction


DATA_DEBUG_DIR = Path(__file__).resolve().parents[2] / "data" / "debug"
DEFAULT_ADAPTIVE_DECISIONS_CSV_PATH = DATA_DEBUG_DIR / "adaptive_decisions.csv"
DEFAULT_ADAPTIVE_TIMELINES_JSON_PATH = DATA_DEBUG_DIR / "adaptive_timelines.json"

_CSV_COLUMNS = (
    "timestamp",
    "client",
    "risk",
    "policy",
    "legacy_policy",
    "features_changed",
    "visibility_actions",
    "adaptive_enabled",
    "adaptive_applied",
    "fallback_used",
)


def _feature_snapshot(features: Optional[NormalizedFeatureSet]) -> Dict[str, float]:
    if features is None:
        return {}

    snapshot: Dict[str, float] = {}
    snapshot.update(dict(features.behavior_features or {}))
    snapshot.update(dict(features.temporal_features or {}))
    if features.context_features:
        snapshot.update(dict(features.context_features))
    return snapshot


def _format_float(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _diff_features(
    previous: Mapping[str, float],
    current: Mapping[str, float],
) -> Dict[str, Tuple[float, float]]:
    changed: Dict[str, Tuple[float, float]] = {}
    for name in sorted(set(previous.keys()) | set(current.keys())):
        old_value = _format_float(previous.get(name, 0.0))
        new_value = _format_float(current.get(name, 0.0))
        if old_value != new_value:
            changed[name] = (old_value, new_value)
    return changed


def _visibility_action_summary(actions: Sequence[VisibilityAction]) -> Tuple[str, ...]:
    return tuple(f"{action.action_type}:{action.target_resource}" for action in actions)


def _feature_changes_to_json(features_changed: Mapping[str, Tuple[float, float]]) -> Dict[str, List[float]]:
    return {name: [old, new] for name, (old, new) in features_changed.items()}


def _top_contributors(risk_decision: Optional[Any], limit: int = 3) -> List[Tuple[str, float]]:
    if risk_decision is None:
        return []

    contributing_features = getattr(risk_decision, "contributing_features", {}) or {}
    flat_contributions: Dict[str, float] = {}
    for key, value in contributing_features.items():
        if isinstance(value, dict):
            for feature_name, feature_value in value.items():
                flat_contributions[str(feature_name)] = float(feature_value)

    ordered = sorted(
        flat_contributions.items(),
        key=lambda item: abs(item[1]),
        reverse=True,
    )
    return ordered[:limit]


@dataclass(frozen=True)
class AdaptiveDecisionRecord:
    """Immutable record of one passive adaptive decision."""

    timestamp: str
    client: str
    observation_source: str
    service_name: Optional[str]
    method: Optional[str]
    path: Optional[str]
    status_code: Optional[int]
    risk_before: float
    risk_after: float
    policy_before: str
    policy_after: str
    legacy_policy: Optional[str]
    features_changed: Dict[str, Tuple[float, float]] = field(default_factory=dict)
    visibility_actions: Tuple[str, ...] = field(default_factory=tuple)
    adaptive_enabled: bool = False
    adaptive_applied: bool = False
    fallback_used: bool = False
    recovery_applied: bool = False

    def to_csv_row(self) -> Dict[str, str]:
        return {
            "timestamp": self.timestamp,
            "client": self.client,
            "risk": f"{self.risk_after:.2f}",
            "policy": self.policy_after,
            "legacy_policy": "" if self.legacy_policy is None else str(self.legacy_policy),
            "features_changed": json.dumps(_feature_changes_to_json(self.features_changed), sort_keys=True),
            "visibility_actions": json.dumps(list(self.visibility_actions), sort_keys=True),
            "adaptive_enabled": str(bool(self.adaptive_enabled)).lower(),
            "adaptive_applied": str(bool(self.adaptive_applied)).lower(),
            "fallback_used": str(bool(self.fallback_used)).lower(),
        }

    def to_timeline_event(self) -> Dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "client": self.client,
            "observation_source": self.observation_source,
            "service_name": self.service_name,
            "method": self.method,
            "path": self.path,
            "status_code": self.status_code,
            "features_changed": _feature_changes_to_json(self.features_changed),
            "risk_before": self.risk_before,
            "risk_after": self.risk_after,
            "policy_before": self.policy_before,
            "policy_after": self.policy_after,
            "legacy_policy": self.legacy_policy,
            "visibility_actions": list(self.visibility_actions),
            "adaptive_enabled": self.adaptive_enabled,
            "adaptive_applied": self.adaptive_applied,
            "fallback_used": self.fallback_used,
            "recovery_applied": self.recovery_applied,
        }


class AdaptiveDecisionTracker:
    """Keep passive adaptive decision history and export it in debug formats."""

    def __init__(self) -> None:
        self._records: List[AdaptiveDecisionRecord] = []
        self._last_feature_snapshots: Dict[str, Dict[str, float]] = {}
        self._exported_csv_count = 0

    def record(
        self,
        *,
        observation: Any,
        features: Optional[NormalizedFeatureSet],
        risk_before: float,
        risk_after: float,
        policy_before: str,
        policy_after: str,
        legacy_policy: Optional[str],
        visibility_actions: Sequence[VisibilityAction],
        adaptive_enabled: bool,
        adaptive_applied: bool,
        fallback_used: bool,
        recovery_applied: bool,
    ) -> AdaptiveDecisionRecord:
        metadata = getattr(observation, "raw_event_metadata", {}) or {}
        client_id = getattr(observation, "client_id", None) or metadata.get("client_id") or metadata.get("client_ip")
        current_snapshot = _feature_snapshot(features)
        previous_snapshot = self._last_feature_snapshots.get(client_id, {})
        features_changed = _diff_features(previous_snapshot, current_snapshot)
        self._last_feature_snapshots[client_id] = dict(current_snapshot)

        record = AdaptiveDecisionRecord(
            timestamp=getattr(observation, "timestamp", ""),
            client=str(client_id),
            observation_source=str(metadata.get("observation_source") or getattr(observation, "protocol", "unknown")),
            service_name=metadata.get("service_name"),
            method=metadata.get("method"),
            path=metadata.get("path"),
            status_code=metadata.get("status_code"),
            risk_before=_format_float(risk_before),
            risk_after=_format_float(risk_after),
            policy_before=str(policy_before),
            policy_after=str(policy_after),
            legacy_policy=legacy_policy,
            features_changed=features_changed,
            visibility_actions=_visibility_action_summary(visibility_actions),
            adaptive_enabled=bool(adaptive_enabled),
            adaptive_applied=bool(adaptive_applied),
            fallback_used=bool(fallback_used),
            recovery_applied=bool(recovery_applied),
        )
        self._records.append(record)
        return record

    def records(self) -> List[AdaptiveDecisionRecord]:
        return list(self._records)

    def client_timeline(self, client_id: str) -> Dict[str, Any]:
        timeline = [record.to_timeline_event() for record in self._records if record.client == client_id]
        return {
            "client_id": client_id,
            "timeline": timeline,
        }

    def all_timelines(self) -> Dict[str, Any]:
        clients: Dict[str, Dict[str, Any]] = {}
        for record in self._records:
            client_timeline = clients.setdefault(record.client, {"timeline": []})
            client_timeline["timeline"].append(record.to_timeline_event())
        return clients

    def reset(self) -> None:
        self._records = []
        self._last_feature_snapshots = {}
        self._exported_csv_count = 0

    def export_csv(self, path: str) -> None:
        export_path = Path(path)
        export_path.parent.mkdir(parents=True, exist_ok=True)
        existing_size = export_path.stat().st_size if export_path.exists() else 0
        new_records = self._records[self._exported_csv_count :]
        if not new_records and existing_size > 0:
            return

        with export_path.open("a", encoding="utf-8", newline="") as output_file:
            writer = csv.DictWriter(output_file, fieldnames=list(_CSV_COLUMNS))
            if existing_size == 0:
                writer.writeheader()
            for record in new_records:
                writer.writerow(record.to_csv_row())

        self._exported_csv_count = len(self._records)

    def export_json(self, path: str) -> None:
        export_path = Path(path)
        export_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"clients": self.all_timelines()}
        with export_path.open("w", encoding="utf-8") as output_file:
            json.dump(payload, output_file, indent=2, sort_keys=True)


__all__ = [
    "AdaptiveDecisionRecord",
    "AdaptiveDecisionTracker",
    "DATA_DEBUG_DIR",
    "DEFAULT_ADAPTIVE_DECISIONS_CSV_PATH",
    "DEFAULT_ADAPTIVE_TIMELINES_JSON_PATH",
    "_top_contributors",
]

