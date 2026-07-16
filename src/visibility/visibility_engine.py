"""Abstract visibility planning for ReMORA policies.

This module stays independent from OpenFlow, controller wiring, Mininet, and
HTTP response construction. It maps policy decisions to logical visibility
actions only.
"""

from __future__ import annotations

from dataclasses import dataclass

try:
    from core.interfaces import VisibilityEngine
    from core.models import ClientState, PolicyDecision, VisibilityAction
except ModuleNotFoundError:  # pragma: no cover - fallback for package-style imports
    from src.core.interfaces import VisibilityEngine
    from src.core.models import ClientState, PolicyDecision, VisibilityAction


_LOGICAL_TARGETS = {"admin", "sensitive", "unknown_paths", "canary"}
_ACTION_TYPES = {"hide", "delay", "deceive", "canary"}


@dataclass
class DefaultVisibilityEngine(VisibilityEngine):
    """Map policies to abstract visibility actions."""

    def plan_actions(
        self,
        policy_decision: PolicyDecision,
        client_state: ClientState,
    ) -> list[VisibilityAction]:
        del client_state

        selected_policy = policy_decision.selected_policy
        if selected_policy == "normal":
            return []
        if selected_policy == "low_risk":
            return [
                self._action(policy_decision, "hide", "admin"),
            ]
        if selected_policy == "restricted":
            return [
                self._action(policy_decision, "hide", "admin"),
                self._action(policy_decision, "delay", "unknown_paths"),
            ]
        if selected_policy == "high_risk":
            return [
                self._action(policy_decision, "hide", "admin"),
                self._action(policy_decision, "deceive", "sensitive"),
                self._action(policy_decision, "deceive", "unknown_paths"),
            ]
        if selected_policy == "deceptive":
            return [
                self._action(policy_decision, "canary", "admin"),
                self._action(policy_decision, "deceive", "sensitive"),
                self._action(policy_decision, "deceive", "unknown_paths"),
            ]

        raise ValueError(f"unknown policy level: {selected_policy}")

    def _action(
        self,
        policy_decision: PolicyDecision,
        action_type: str,
        target_resource: str,
    ) -> VisibilityAction:
        if action_type not in _ACTION_TYPES:
            raise ValueError(f"unknown visibility action type: {action_type}")
        if target_resource not in _LOGICAL_TARGETS:
            raise ValueError(f"unknown logical target resource: {target_resource}")

        return VisibilityAction(
            client_id=policy_decision.client_id,
            action_type=action_type,
            target_resource=target_resource,
            timestamp=policy_decision.timestamp,
            parameters={
                "policy": policy_decision.selected_policy,
                "previous_policy": policy_decision.previous_policy,
                "reason": policy_decision.reason,
            },
        )
