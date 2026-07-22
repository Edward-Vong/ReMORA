"""Passive risk decay and policy recovery helpers.

This module remains detached from controller wiring and enforcement logic.
It only inspects current client state plus explicit timestamps so the runtime
can apply gradual passive recovery when clients have been quiet long enough.
``RuntimeContext`` owns the actual state update after this module returns a
recovery decision.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Optional

try:
    from core.models import ClientState
except ModuleNotFoundError:  # pragma: no cover - fallback for package-style imports
    from src.core.models import ClientState

import yaml


POLICY_ORDER: tuple[str, ...] = ("normal", "low_risk", "restricted", "high_risk", "deceptive")
CONFIG_PATH = Path(__file__).resolve().parents[2] / "config" / "risk_decay.yaml"

DEFAULT_RISK_DECAY_CONFIG: dict[str, Any] = {
    "clean_window_seconds": 300,
    "decay_step": 10.0,
    "minimum_observations_before_recovery": 3,
    "recovery_policy_step": 1,
}


def _clamp(value: float, lower: float, upper: float) -> float:
    if value < lower:
        return lower
    if value > upper:
        return upper
    return value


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
        raise ValueError("risk_decay.yaml must contain a YAML mapping")
    return loaded


def _parse_timestamp(timestamp: Optional[str]) -> Optional[datetime]:
    if timestamp is None:
        return None

    normalized = str(timestamp).strip()
    if not normalized:
        return None

    normalized = normalized.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _policy_index(policy_name: str) -> Optional[int]:
    try:
        return POLICY_ORDER.index(policy_name)
    except ValueError:
        return None


def _step_policy_toward_normal(policy_name: str, policy_step: int) -> str:
    if policy_step <= 0:
        return policy_name

    current_index = _policy_index(policy_name)
    if current_index is None or current_index == 0:
        return policy_name

    effective_step = min(int(policy_step), 1)
    target_index = max(0, current_index - effective_step)
    return POLICY_ORDER[target_index]


@dataclass(frozen=True)
class RiskRecoveryDecision:
    """Compact summary of one passive recovery evaluation."""

    client_id: str
    timestamp: str
    previous_risk_score: float
    recovered_risk_score: float
    previous_policy: str
    recovered_policy: str
    observations_seen: int
    clean_window_seconds: int
    decay_step: float
    minimum_observations_before_recovery: int
    recovery_policy_step: int
    last_observation_timestamp: Optional[str]
    last_recovery_timestamp: Optional[str]
    applied: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "client_id": self.client_id,
            "timestamp": self.timestamp,
            "previous_risk_score": self.previous_risk_score,
            "recovered_risk_score": self.recovered_risk_score,
            "previous_policy": self.previous_policy,
            "recovered_policy": self.recovered_policy,
            "observations_seen": self.observations_seen,
            "clean_window_seconds": self.clean_window_seconds,
            "decay_step": self.decay_step,
            "minimum_observations_before_recovery": self.minimum_observations_before_recovery,
            "recovery_policy_step": self.recovery_policy_step,
            "last_observation_timestamp": self.last_observation_timestamp,
            "last_recovery_timestamp": self.last_recovery_timestamp,
            "applied": self.applied,
            "reason": self.reason,
        }


class RiskDecayEngine:
    """Apply gradual passive risk decay when a client has been quiet long enough."""

    def __init__(
        self,
        clean_window_seconds: int = DEFAULT_RISK_DECAY_CONFIG["clean_window_seconds"],
        decay_step: float = DEFAULT_RISK_DECAY_CONFIG["decay_step"],
        minimum_observations_before_recovery: int = DEFAULT_RISK_DECAY_CONFIG[
            "minimum_observations_before_recovery"
        ],
        recovery_policy_step: int = DEFAULT_RISK_DECAY_CONFIG["recovery_policy_step"],
        *,
        config_path: Optional[object] = CONFIG_PATH,
        config: Optional[Mapping[str, Any]] = None,
    ) -> None:
        loaded_config = _load_config_source(config_path, config)

        self.clean_window_seconds = int(
            loaded_config.get("clean_window_seconds", clean_window_seconds)
            if clean_window_seconds == DEFAULT_RISK_DECAY_CONFIG["clean_window_seconds"]
            else clean_window_seconds
        )
        self.decay_step = float(
            loaded_config.get("decay_step", decay_step)
            if decay_step == DEFAULT_RISK_DECAY_CONFIG["decay_step"]
            else decay_step
        )
        self.minimum_observations_before_recovery = int(
            loaded_config.get(
                "minimum_observations_before_recovery",
                minimum_observations_before_recovery,
            )
            if minimum_observations_before_recovery
            == DEFAULT_RISK_DECAY_CONFIG["minimum_observations_before_recovery"]
            else minimum_observations_before_recovery
        )
        self.recovery_policy_step = int(
            loaded_config.get("recovery_policy_step", recovery_policy_step)
            if recovery_policy_step == DEFAULT_RISK_DECAY_CONFIG["recovery_policy_step"]
            else recovery_policy_step
        )

    def apply(self, client_state: ClientState, timestamp: str) -> RiskRecoveryDecision:
        observations_seen = int(client_state.metadata.get("observation_count", 0) or 0)
        previous_risk_score = float(client_state.risk_score)
        previous_policy = str(client_state.selected_policy)
        last_observation_timestamp = client_state.last_observation_timestamp
        last_recovery_timestamp = client_state.metadata.get("last_recovery_timestamp")

        recovered_risk_score = previous_risk_score
        recovered_policy = previous_policy

        last_observation = _parse_timestamp(last_observation_timestamp)
        current_timestamp = _parse_timestamp(timestamp)
        last_recovery = _parse_timestamp(str(last_recovery_timestamp)) if last_recovery_timestamp else None

        reason = "recovery not applied"
        applied = False

        if observations_seen < self.minimum_observations_before_recovery:
            reason = "insufficient observations for recovery"
        elif last_observation is None or current_timestamp is None:
            reason = "timestamp unavailable for recovery"
        elif current_timestamp <= last_observation:
            reason = "clean window not yet reached"
        elif (current_timestamp - last_observation).total_seconds() < float(self.clean_window_seconds):
            reason = "clean window not yet reached"
        elif last_recovery is not None and (
            current_timestamp - last_recovery
        ).total_seconds() < float(self.clean_window_seconds):
            reason = "recovery already applied within clean window"
        else:
            recovered_risk_score = _clamp(previous_risk_score - self.decay_step, 0.0, 100.0)
            recovered_policy = _step_policy_toward_normal(previous_policy, self.recovery_policy_step)
            applied = recovered_risk_score != previous_risk_score or recovered_policy != previous_policy
            if applied:
                reason = "applied passive risk decay"
            else:
                reason = "client already at minimum risk and policy"

        return RiskRecoveryDecision(
            client_id=client_state.client_id,
            timestamp=timestamp,
            previous_risk_score=previous_risk_score,
            recovered_risk_score=recovered_risk_score,
            previous_policy=previous_policy,
            recovered_policy=recovered_policy,
            observations_seen=observations_seen,
            clean_window_seconds=int(self.clean_window_seconds),
            decay_step=float(self.decay_step),
            minimum_observations_before_recovery=int(self.minimum_observations_before_recovery),
            recovery_policy_step=int(self.recovery_policy_step),
            last_observation_timestamp=last_observation_timestamp,
            last_recovery_timestamp=str(last_recovery_timestamp) if last_recovery_timestamp else None,
            applied=applied,
            reason=reason,
        )


PassiveRiskDecayEngine = RiskDecayEngine

