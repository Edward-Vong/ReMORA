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
    from runtime.adaptive_config import (
        CONFIG_PATH as ADAPTIVE_PROFILE_CONFIG_PATH,
        DEFAULT_ADAPTIVE_PROFILE_NAME,
        AdaptiveProfile,
        load_adaptive_profile,
    )
except ModuleNotFoundError:  # pragma: no cover - fallback for package-style imports
    from src.core.models import ClientState
    from src.runtime.adaptive_config import (
        CONFIG_PATH as ADAPTIVE_PROFILE_CONFIG_PATH,
        DEFAULT_ADAPTIVE_PROFILE_NAME,
        AdaptiveProfile,
        load_adaptive_profile,
    )

import yaml


POLICY_ORDER: tuple[str, ...] = ("normal", "low_risk", "restricted", "high_risk", "deceptive")
CONFIG_PATH = Path(__file__).resolve().parents[2] / "config" / "risk_decay.yaml"

DEFAULT_RISK_DECAY_CONFIG: dict[str, Any] = {
    "clean_window_seconds": 300,
    "clean_risk_decay_interval_seconds": 300,
    "decay_step": 10.0,
    "multiplicative_risk_factor": 0.8,
    "minimum_observations_before_recovery": 3,
    "recovery_policy_step": 1,
    "visibility_recovery_interval_seconds": 900,
    "restore_visibility_levels": 1,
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


def _max_timestamp(*timestamps: Optional[datetime]) -> Optional[datetime]:
    valid = [timestamp for timestamp in timestamps if timestamp is not None]
    if not valid:
        return None
    return max(valid)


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
    multiplicative_risk_factor: float
    minimum_observations_before_recovery: int
    recovery_policy_step: int
    visibility_recovery_interval_seconds: int
    decay_intervals_applied: int
    visibility_recovery_due: bool
    last_qualifying_recon_timestamp: Optional[str]
    last_risk_decay_timestamp: Optional[str]
    last_visibility_recovery_timestamp: Optional[str]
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
            "multiplicative_risk_factor": self.multiplicative_risk_factor,
            "minimum_observations_before_recovery": self.minimum_observations_before_recovery,
            "recovery_policy_step": self.recovery_policy_step,
            "visibility_recovery_interval_seconds": self.visibility_recovery_interval_seconds,
            "decay_intervals_applied": self.decay_intervals_applied,
            "visibility_recovery_due": self.visibility_recovery_due,
            "last_qualifying_recon_timestamp": self.last_qualifying_recon_timestamp,
            "last_risk_decay_timestamp": self.last_risk_decay_timestamp,
            "last_visibility_recovery_timestamp": self.last_visibility_recovery_timestamp,
            "last_observation_timestamp": self.last_observation_timestamp,
            "last_recovery_timestamp": self.last_recovery_timestamp,
            "applied": self.applied,
            "reason": self.reason,
        }


class RiskDecayEngine:
    """Apply gradual passive risk decay when a client has been quiet long enough."""

    def __init__(
        self,
        clean_window_seconds: Optional[int] = None,
        decay_step: Optional[float] = None,
        minimum_observations_before_recovery: Optional[int] = None,
        recovery_policy_step: Optional[int] = None,
        *,
        clean_risk_decay_interval_seconds: Optional[int] = None,
        multiplicative_risk_factor: Optional[float] = None,
        visibility_recovery_interval_seconds: Optional[int] = None,
        restore_visibility_levels: Optional[int] = None,
        config_path: Optional[object] = CONFIG_PATH,
        config: Optional[Mapping[str, Any]] = None,
        adaptive_profile: Optional[AdaptiveProfile] = None,
        adaptive_profile_name: Optional[str] = None,
        adaptive_profile_path: Optional[object] = ADAPTIVE_PROFILE_CONFIG_PATH,
    ) -> None:
        loaded_config = _load_config_source(config_path, config)
        profile = adaptive_profile or load_adaptive_profile(
            adaptive_profile_name or DEFAULT_ADAPTIVE_PROFILE_NAME,
            config_path=adaptive_profile_path,
        )

        if loaded_config:
            clean_interval = loaded_config.get(
                "clean_risk_decay_interval_seconds",
                loaded_config.get("clean_window_seconds", profile.clean_risk_decay_interval_seconds),
            )
            self.clean_risk_decay_interval_seconds = int(clean_interval)
            self.clean_window_seconds = int(self.clean_risk_decay_interval_seconds)
            self.decay_step = float(loaded_config.get("decay_step", DEFAULT_RISK_DECAY_CONFIG["decay_step"]))
            self.multiplicative_risk_factor = float(
                loaded_config.get("multiplicative_risk_factor", profile.multiplicative_risk_factor)
            )
            self.minimum_observations_before_recovery = int(
                loaded_config.get(
                    "minimum_observations_before_recovery",
                    profile.minimum_observations_before_recovery,
                )
            )
            self.recovery_policy_step = int(
                loaded_config.get("recovery_policy_step", loaded_config.get("restore_visibility_levels", profile.restore_visibility_levels))
            )
            self.visibility_recovery_interval_seconds = int(
                loaded_config.get(
                    "visibility_recovery_interval_seconds",
                    profile.visibility_recovery_interval_seconds,
                )
            )
            self.restore_visibility_levels = int(
                loaded_config.get("restore_visibility_levels", self.recovery_policy_step)
            )
        else:
            clean_interval = (
                profile.clean_risk_decay_interval_seconds
                if clean_risk_decay_interval_seconds is None
                else clean_risk_decay_interval_seconds
            )
            if clean_window_seconds is not None:
                clean_interval = clean_window_seconds
            self.clean_risk_decay_interval_seconds = int(clean_interval)
            self.clean_window_seconds = int(self.clean_risk_decay_interval_seconds)
            self.decay_step = float(DEFAULT_RISK_DECAY_CONFIG["decay_step"] if decay_step is None else decay_step)
            self.multiplicative_risk_factor = float(
                profile.multiplicative_risk_factor if multiplicative_risk_factor is None else multiplicative_risk_factor
            )
            self.minimum_observations_before_recovery = int(
                profile.minimum_observations_before_recovery
                if minimum_observations_before_recovery is None
                else minimum_observations_before_recovery
            )
            self.recovery_policy_step = int(
                profile.restore_visibility_levels if recovery_policy_step is None else recovery_policy_step
            )
            self.visibility_recovery_interval_seconds = int(
                profile.visibility_recovery_interval_seconds
                if visibility_recovery_interval_seconds is None
                else visibility_recovery_interval_seconds
            )
            self.restore_visibility_levels = int(
                profile.restore_visibility_levels if restore_visibility_levels is None else restore_visibility_levels
            )
        self.adaptive_profile = profile
        if loaded_config:
            if clean_risk_decay_interval_seconds is not None:
                self.clean_risk_decay_interval_seconds = int(clean_risk_decay_interval_seconds)
                self.clean_window_seconds = int(self.clean_risk_decay_interval_seconds)
            if multiplicative_risk_factor is not None:
                self.multiplicative_risk_factor = float(multiplicative_risk_factor)
            if visibility_recovery_interval_seconds is not None:
                self.visibility_recovery_interval_seconds = int(visibility_recovery_interval_seconds)
            if restore_visibility_levels is not None:
                self.restore_visibility_levels = int(restore_visibility_levels)
            if clean_window_seconds is not None:
                self.clean_window_seconds = int(clean_window_seconds)
                self.clean_risk_decay_interval_seconds = int(clean_window_seconds)
            if decay_step is not None:
                self.decay_step = float(decay_step)
            if minimum_observations_before_recovery is not None:
                self.minimum_observations_before_recovery = int(minimum_observations_before_recovery)
            if recovery_policy_step is not None:
                self.recovery_policy_step = int(recovery_policy_step)

        if self.clean_risk_decay_interval_seconds <= 0:
            raise ValueError("clean_risk_decay_interval_seconds must be positive")
        if not 0.0 <= float(self.multiplicative_risk_factor) <= 1.0:
            raise ValueError("multiplicative_risk_factor must be between 0 and 1")
        if self.visibility_recovery_interval_seconds <= 0:
            raise ValueError("visibility_recovery_interval_seconds must be positive")
        if self.minimum_observations_before_recovery <= 0:
            raise ValueError("minimum_observations_before_recovery must be positive")
        if self.restore_visibility_levels <= 0:
            raise ValueError("restore_visibility_levels must be positive")

    def apply(self, client_state: ClientState, timestamp: str) -> RiskRecoveryDecision:
        observations_seen = int(client_state.metadata.get("observation_count", 0) or 0)
        previous_risk_score = float(client_state.risk_score)
        previous_policy = str(client_state.selected_policy)
        last_observation_timestamp = client_state.last_observation_timestamp
        last_qualifying_recon_timestamp = client_state.metadata.get("last_qualifying_recon_timestamp")
        last_risk_decay_timestamp = client_state.metadata.get("last_risk_decay_timestamp") or client_state.metadata.get(
            "last_recovery_timestamp"
        )
        last_visibility_recovery_timestamp = client_state.metadata.get("last_visibility_recovery_timestamp") or client_state.metadata.get(
            "last_recovery_timestamp"
        )
        last_recovery_timestamp = client_state.metadata.get("last_recovery_timestamp")

        recovered_risk_score = previous_risk_score
        recovered_policy = previous_policy

        last_qualifying_recon = _parse_timestamp(str(last_qualifying_recon_timestamp)) if last_qualifying_recon_timestamp else None
        last_risk_decay = _parse_timestamp(str(last_risk_decay_timestamp)) if last_risk_decay_timestamp else None
        last_visibility_recovery = (
            _parse_timestamp(str(last_visibility_recovery_timestamp)) if last_visibility_recovery_timestamp else None
        )
        current_timestamp = _parse_timestamp(timestamp)
        reason = "recovery not applied"
        applied = False
        decay_intervals_applied = 0
        visibility_recovery_due = False

        if observations_seen < self.minimum_observations_before_recovery:
            reason = "insufficient observations for recovery"
        elif current_timestamp is None:
            reason = "timestamp unavailable for recovery"
        else:
            # Passive recovery must be driven by qualifying reconnaissance,
            # not by benign traffic that never qualified as reconnaissance.
            decay_reference = _max_timestamp(last_qualifying_recon, last_risk_decay)
            visibility_reference = _max_timestamp(last_qualifying_recon, last_visibility_recovery)
            if decay_reference is None:
                reason = "qualifying reconnaissance unavailable for recovery"
            elif current_timestamp <= decay_reference:
                reason = "clean window not yet reached"
            else:
                elapsed_decay_seconds = (current_timestamp - decay_reference).total_seconds()
                decay_intervals_applied = int(elapsed_decay_seconds // float(self.clean_risk_decay_interval_seconds))
                if decay_intervals_applied > 0:
                    recovered_risk_score = _clamp(
                        previous_risk_score
                        * (float(self.multiplicative_risk_factor) ** float(decay_intervals_applied)),
                        0.0,
                        100.0,
                    )
                if visibility_reference is not None:
                    elapsed_visibility_seconds = (current_timestamp - visibility_reference).total_seconds()
                    visibility_recovery_due = (
                        elapsed_visibility_seconds >= float(self.visibility_recovery_interval_seconds)
                        and previous_policy != POLICY_ORDER[0]
                    )
                if visibility_recovery_due:
                    recovered_policy = _step_policy_toward_normal(previous_policy, self.recovery_policy_step)
                else:
                    recovered_policy = previous_policy

                applied = recovered_risk_score != previous_risk_score or recovered_policy != previous_policy
                if decay_intervals_applied == 0 and not visibility_recovery_due:
                    reason = "clean window not yet reached"
                elif applied and decay_intervals_applied > 0 and visibility_recovery_due:
                    reason = "applied passive risk decay and visibility recovery"
                elif applied and decay_intervals_applied > 0:
                    reason = "applied passive risk decay"
                elif applied and visibility_recovery_due:
                    reason = "applied passive visibility recovery"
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
            multiplicative_risk_factor=float(self.multiplicative_risk_factor),
            minimum_observations_before_recovery=int(self.minimum_observations_before_recovery),
            recovery_policy_step=int(self.recovery_policy_step),
            visibility_recovery_interval_seconds=int(self.visibility_recovery_interval_seconds),
            decay_intervals_applied=decay_intervals_applied,
            visibility_recovery_due=visibility_recovery_due,
            last_qualifying_recon_timestamp=str(last_qualifying_recon_timestamp) if last_qualifying_recon_timestamp else None,
            last_risk_decay_timestamp=str(last_risk_decay_timestamp) if last_risk_decay_timestamp else None,
            last_visibility_recovery_timestamp=
                str(last_visibility_recovery_timestamp) if last_visibility_recovery_timestamp else None,
            last_observation_timestamp=last_observation_timestamp,
            last_recovery_timestamp=str(last_recovery_timestamp) if last_recovery_timestamp else None,
            applied=applied,
            reason=reason,
        )


PassiveRiskDecayEngine = RiskDecayEngine

