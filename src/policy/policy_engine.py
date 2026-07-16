"""Threshold-based policy selection for the ReMORA runtime."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

try:
    from core.interfaces import PolicyEngine
    from core.models import ClientState, PolicyDecision, RiskDecision
except ModuleNotFoundError:  # pragma: no cover - fallback for package-style imports
    from src.core.interfaces import PolicyEngine
    from src.core.models import ClientState, PolicyDecision, RiskDecision

import yaml


DEFAULT_POLICY_BANDS: tuple[tuple[float, str], ...] = (
    (19.0, "normal"),
    (39.0, "low_risk"),
    (59.0, "restricted"),
    (79.0, "high_risk"),
    (100.0, "deceptive"),
)

CONFIG_PATH = Path(__file__).resolve().parents[2] / "config" / "policy_engine.yaml"

DEFAULT_POLICY_ENGINE_CONFIG: dict[str, Any] = {
    "thresholds": {
        "normal": 19.0,
        "low_risk": 39.0,
        "restricted": 59.0,
        "high_risk": 79.0,
        "deceptive": 100.0,
    }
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
        raise ValueError("policy_engine.yaml must contain a YAML mapping")
    return loaded


def _thresholds_to_bands(thresholds: Mapping[str, Any]) -> tuple[tuple[float, str], ...]:
    policy_order = ("normal", "low_risk", "restricted", "high_risk", "deceptive")
    bands: list[tuple[float, str]] = []
    for policy in policy_order:
        if policy not in thresholds:
            continue
        bands.append((float(thresholds[policy]), policy))
    return tuple(bands) if bands else DEFAULT_POLICY_BANDS


@dataclass
class ThresholdPolicyEngine(PolicyEngine):
    """Map a numeric risk score to an abstract policy level."""

    policy_bands: Sequence[tuple[float, str]] = DEFAULT_POLICY_BANDS

    def __init__(
        self,
        policy_bands: Optional[Sequence[tuple[float, str]]] = None,
        *,
        config_path: Optional[object] = CONFIG_PATH,
        config: Optional[Mapping[str, Any]] = None,
    ) -> None:
        loaded_config = _load_config_source(config_path, config)
        thresholds = dict(DEFAULT_POLICY_ENGINE_CONFIG["thresholds"])
        if isinstance(loaded_config.get("thresholds"), Mapping):
            thresholds.update(loaded_config["thresholds"])
        if policy_bands is not None:
            self.policy_bands = tuple(policy_bands)
        elif thresholds:
            self.policy_bands = _thresholds_to_bands(thresholds)
        else:
            self.policy_bands = DEFAULT_POLICY_BANDS

    def select_policy(
        self,
        risk_decision: RiskDecision,
        client_state: ClientState,
    ) -> PolicyDecision:
        risk_score = _clamp(risk_decision.risk_score, 0.0, 100.0)
        selected_policy = self._policy_for_score(risk_score)

        return PolicyDecision(
            client_id=risk_decision.client_id,
            previous_policy=client_state.previous_policy,
            selected_policy=selected_policy,
            reason=f"risk_score={risk_score:.2f} mapped_to={selected_policy}",
            timestamp=risk_decision.timestamp,
        )

    def _policy_for_score(self, risk_score: float) -> str:
        for upper_bound, policy in self.policy_bands:
            if risk_score <= upper_bound:
                return policy
        return self.policy_bands[-1][1]
