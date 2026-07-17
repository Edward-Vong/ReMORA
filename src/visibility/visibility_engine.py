"""Abstract visibility planning for ReMORA policies.

This module stays independent from OpenFlow, controller wiring, Mininet, and
HTTP response construction. It maps policy decisions to logical visibility
actions only.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Optional

try:
    from core.interfaces import VisibilityEngine
    from core.models import ClientState, VisibilityAction, VisibilityProfile
except ModuleNotFoundError:  # pragma: no cover - fallback for package-style imports
    from src.core.interfaces import VisibilityEngine
    from src.core.models import ClientState, VisibilityAction, VisibilityProfile

import yaml


_LOGICAL_TARGETS = {"admin", "sensitive", "unknown_paths", "canary"}
_ACTION_TYPES = {"hide", "delay", "deceive", "canary"}

CONFIG_PATH = Path(__file__).resolve().parents[2] / "config" / "visibility_engine.yaml"

DEFAULT_VISIBILITY_ENGINE_CONFIG: dict[str, Any] = {
    "policy_actions": {
        "normal": [],
        "low_risk": [{"action_type": "hide", "target_resource": "admin"}],
        "restricted": [
            {"action_type": "hide", "target_resource": "admin"},
            {"action_type": "delay", "target_resource": "unknown_paths"},
        ],
        "high_risk": [
            {"action_type": "hide", "target_resource": "admin"},
            {"action_type": "deceive", "target_resource": "sensitive"},
            {"action_type": "deceive", "target_resource": "unknown_paths"},
        ],
        "deceptive": [
            {"action_type": "canary", "target_resource": "admin"},
            {"action_type": "deceive", "target_resource": "sensitive"},
            {"action_type": "deceive", "target_resource": "unknown_paths"},
        ],
    }
}


def _load_config_source(
    config_path: Optional[object],
    config: Optional[Mapping[str, Any]],
) -> dict[str, Any]:
    if config is not None:
        return dict(config)

    if config_path is None:
        return {}

    path = Path(config_path)
    if not path.exists():
        return {}

    with path.open("r", encoding="utf-8") as config_file:
        loaded = yaml.safe_load(config_file)

    if not isinstance(loaded, dict):
        raise ValueError("visibility_engine.yaml must contain a YAML mapping")
    return loaded


@dataclass
class DefaultVisibilityEngine(VisibilityEngine):
    """Map policies to abstract visibility actions."""

    policy_actions: dict[str, list[dict[str, Any]]]

    def __init__(
        self,
        *,
        config_path: Optional[object] = CONFIG_PATH,
        config: Optional[Mapping[str, Any]] = None,
        policy_actions: Optional[Mapping[str, list[dict[str, Any]]]] = None,
    ) -> None:
        loaded_config = _load_config_source(config_path, config)
        raw_policy_actions = dict(DEFAULT_VISIBILITY_ENGINE_CONFIG["policy_actions"])
        if isinstance(loaded_config.get("policy_actions"), Mapping):
            raw_policy_actions.update(loaded_config["policy_actions"])
        if policy_actions is not None:
            raw_policy_actions.update(policy_actions)
        self.policy_actions = {
            str(policy_name): [dict(action) for action in actions]
            for policy_name, actions in raw_policy_actions.items()
        }

    def plan_actions(
        self,
        visibility_profile: VisibilityProfile,
        client_state: ClientState,
    ) -> list[VisibilityAction]:
        del client_state

        planned_actions = []
        action_groups = (
            ("canary", visibility_profile.canary_targets),
            ("hide", visibility_profile.hidden_targets),
            ("delay", visibility_profile.delayed_targets),
            ("deceive", visibility_profile.deceptive_targets),
        )
        for action_type, targets in action_groups:
            for target_resource in targets:
                planned_actions.append(
                    self._action(
                        visibility_profile,
                        action_type,
                        target_resource,
                    )
                )
        return planned_actions

    def _action(
        self,
        visibility_profile: VisibilityProfile,
        action_type: str,
        target_resource: str,
    ) -> VisibilityAction:
        if action_type not in _ACTION_TYPES:
            raise ValueError(f"unknown visibility action type: {action_type}")
        if target_resource not in _LOGICAL_TARGETS:
            raise ValueError(f"unknown logical target resource: {target_resource}")

        return VisibilityAction(
            client_id=visibility_profile.client_id,
            action_type=action_type,
            target_resource=target_resource,
            timestamp=visibility_profile.timestamp,
            parameters={
                "policy": visibility_profile.policy,
                "previous_policy": visibility_profile.previous_policy,
                "reason": visibility_profile.reason,
            },
        )
