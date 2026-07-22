"""Passive adaptive enforcement planning helpers.

This module compares the legacy static visibility intent with the adaptive
planned abstract visibility actions. It stays completely detached from live
OpenFlow enforcement.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Optional, Sequence, Tuple

try:
    from core.models import VisibilityAction
except ModuleNotFoundError:  # pragma: no cover - fallback for package-style imports
    from src.core.models import VisibilityAction


def _summarize_action(action: VisibilityAction) -> Dict[str, Any]:
    return {
        "client_id": action.client_id,
        "action_type": action.action_type,
        "target_resource": action.target_resource,
        "timestamp": action.timestamp,
        "parameters": dict(action.parameters),
    }


def _serialize_action_summary(action: Any) -> Optional[Dict[str, Any]]:
    if isinstance(action, VisibilityAction):
        return _summarize_action(action)
    if isinstance(action, dict):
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
                "parameters": dict(parameters) if isinstance(parameters, dict) else {},
            }
    return None


def summarize_visibility_actions(
    actions: Sequence[VisibilityAction],
) -> Tuple[Dict[str, Any], ...]:
    """Convert abstract visibility actions into a JSON-friendly summary."""

    return tuple(
        serialized
        for serialized in (_serialize_action_summary(action) for action in actions)
        if serialized is not None
    )


def _action_signature(action_summary: Dict[str, Any]) -> Tuple[Any, Any]:
    return action_summary.get("action_type"), action_summary.get("target_resource")


def _plan_signature(action_summaries: Tuple[Dict[str, Any], ...]) -> Tuple[Tuple[Any, Any], ...]:
    return tuple(_action_signature(action_summary) for action_summary in action_summaries)


@dataclass(frozen=True)
class AdaptiveEnforcementPlan:
    """Compact comparison of legacy and adaptive enforcement intent."""

    client_id: str
    timestamp: str
    legacy_policy: Optional[str]
    adaptive_policy: Optional[str]
    legacy_target: Optional[str] = None
    legacy_action: Optional[str] = None
    legacy_actions: Tuple[Dict[str, Any], ...] = field(default_factory=tuple)
    adaptive_actions: Tuple[Dict[str, Any], ...] = field(default_factory=tuple)
    would_change_enforcement: bool = False
    reason: str = "not_comparable"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "client_id": self.client_id,
            "timestamp": self.timestamp,
            "legacy_policy": self.legacy_policy,
            "adaptive_policy": self.adaptive_policy,
            "legacy_target": self.legacy_target,
            "legacy_action": self.legacy_action,
            "legacy_actions": [
                serialized
                for serialized in (_serialize_action_summary(action) for action in self.legacy_actions)
                if serialized is not None
            ],
            "adaptive_actions": [
                serialized
                for serialized in (_serialize_action_summary(action) for action in self.adaptive_actions)
                if serialized is not None
            ],
            "would_change_enforcement": self.would_change_enforcement,
            "reason": self.reason,
        }


def build_adaptive_enforcement_plan(
    *,
    client_id: str,
    timestamp: str,
    legacy_policy: Optional[str],
    adaptive_policy: Optional[str],
    adaptive_actions: Sequence[VisibilityAction],
    legacy_actions: Optional[Sequence[VisibilityAction]] = None,
    legacy_target: Optional[str] = None,
    legacy_action: Optional[str] = None,
) -> AdaptiveEnforcementPlan:
    """Build a comparison summary for the legacy and adaptive enforcement plans."""

    adaptive_action_summary = summarize_visibility_actions(adaptive_actions)
    legacy_action_summary: Optional[Tuple[Dict[str, Any], ...]]
    if legacy_actions is None:
        legacy_action_summary = None
    else:
        legacy_action_summary = summarize_visibility_actions(legacy_actions)

    if legacy_target is None and legacy_action_summary:
        legacy_target = legacy_action_summary[0].get("target_resource")
    if legacy_action is None and legacy_action_summary:
        legacy_action = legacy_action_summary[0].get("action_type")

    if legacy_action_summary is not None:
        would_change_enforcement = _plan_signature(legacy_action_summary) != _plan_signature(adaptive_action_summary)
        reason = (
            "adaptive enforcement plan differs from legacy plan"
            if would_change_enforcement
            else "adaptive enforcement plan matches legacy plan"
        )
    elif legacy_policy is not None and adaptive_policy is not None:
        would_change_enforcement = legacy_policy != adaptive_policy
        reason = "policy comparison only; enforcement details unavailable"
    else:
        would_change_enforcement = False
        reason = "legacy or adaptive enforcement plan not comparable"

    return AdaptiveEnforcementPlan(
        client_id=client_id,
        timestamp=timestamp,
        legacy_policy=legacy_policy,
        adaptive_policy=adaptive_policy,
        legacy_target=legacy_target,
        legacy_action=legacy_action,
        legacy_actions=legacy_action_summary or tuple(),
        adaptive_actions=adaptive_action_summary,
        would_change_enforcement=would_change_enforcement,
        reason=reason,
    )
