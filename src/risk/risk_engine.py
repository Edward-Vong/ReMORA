"""Configurable risk scoring for normalized runtime features.

This module stays independent from HTTP, Mininet, Ryu, and controller wiring.
It consumes only normalized feature sets and per-client state.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping, Optional, Tuple

try:
    from core.interfaces import RiskEngine
    from core.models import ClientState, NormalizedFeatureSet, RiskDecision
except ModuleNotFoundError:  # pragma: no cover - fallback for package-style imports
    from src.core.interfaces import RiskEngine
    from src.core.models import ClientState, NormalizedFeatureSet, RiskDecision


def _clamp(value: float, lower: float, upper: float) -> float:
    if value < lower:
        return lower
    if value > upper:
        return upper
    return value


def _weighted_feature_score(
    feature_values: Optional[Mapping[str, float]],
    feature_weights: Mapping[str, float],
) -> Tuple[float, dict[str, float], float]:
    """Return a normalized weighted score, per-feature contributions, and weight total."""

    if not feature_weights:
        return 0.0, {}, 0.0

    weighted_sum = 0.0
    total_weight = 0.0
    contributions: dict[str, float] = {}

    for feature_name, weight in feature_weights.items():
        total_weight += abs(float(weight))
        raw_value = 0.0 if feature_values is None else float(feature_values.get(feature_name, 0.0))
        clamped_value = _clamp(raw_value, 0.0, 1.0)
        contribution = float(weight) * clamped_value
        contributions[feature_name] = contribution
        weighted_sum += contribution

    if total_weight == 0.0:
        return 0.0, contributions, 0.0

    return weighted_sum / total_weight, contributions, total_weight


DEFAULT_BEHAVIOR_FEATURE_WEIGHTS: dict[str, float] = {
    "sensitive_path": 0.30,
    "directory_enum": 0.25,
    "robots": 0.05,
    "head_options": 0.10,
    "user_agent": 0.10,
    "ratio404": 0.20,
}

DEFAULT_TEMPORAL_FEATURE_WEIGHTS: dict[str, float] = {
    "repeated_verification": 0.60,
    "continued_probing": 0.40,
}


@dataclass(init=False)
class DefaultRiskEngine(RiskEngine):
    """Default weighted risk scorer for normalized feature sets."""

    behavior_weight: float = field(init=False, default=0.80)
    temporal_weight: float = field(init=False, default=0.20)
    context_weight: float = field(init=False, default=0.00)
    behavior_feature_weights: dict[str, float] = field(init=False, default_factory=dict)
    temporal_feature_weights: dict[str, float] = field(init=False, default_factory=dict)
    context_feature_weights: dict[str, float] = field(init=False, default_factory=dict)

    def __init__(
        self,
        behavior_weight: float = 0.80,
        temporal_weight: float = 0.20,
        context_weight: float = 0.00,
        behavior_feature_weights: Optional[dict[str, float]] = None,
        temporal_feature_weights: Optional[dict[str, float]] = None,
        context_feature_weights: Optional[dict[str, float]] = None,
    ) -> None:
        self.behavior_weight = behavior_weight
        self.temporal_weight = temporal_weight
        self.context_weight = context_weight
        self.behavior_feature_weights = dict(
            DEFAULT_BEHAVIOR_FEATURE_WEIGHTS if behavior_feature_weights is None else behavior_feature_weights
        )
        self.temporal_feature_weights = dict(
            DEFAULT_TEMPORAL_FEATURE_WEIGHTS if temporal_feature_weights is None else temporal_feature_weights
        )
        self.context_feature_weights = dict({} if context_feature_weights is None else context_feature_weights)

    def calculate(
        self,
        features: NormalizedFeatureSet,
        client_state: ClientState,
    ) -> RiskDecision:
        behavior_score, behavior_trace, behavior_weight_total = _weighted_feature_score(
            features.behavior_features,
            self.behavior_feature_weights,
        )
        temporal_score, temporal_trace, temporal_weight_total = _weighted_feature_score(
            features.temporal_features,
            self.temporal_feature_weights,
        )
        context_score, context_trace, context_weight_total = _weighted_feature_score(
            features.context_features,
            self.context_feature_weights,
        )

        weighted_behavior_contribution = self.behavior_weight * behavior_score
        weighted_temporal_contribution = self.temporal_weight * temporal_score
        weighted_context_contribution = self.context_weight * context_score

        final_score = (
            weighted_behavior_contribution
            + weighted_temporal_contribution
            + weighted_context_contribution
        )
        risk_score = _clamp(100.0 * final_score, 0.0, 100.0)

        return RiskDecision(
            client_id=features.client_id,
            risk_score=risk_score,
            timestamp=features.timestamp,
            contributing_features={
                "behavior_score": behavior_score,
                "temporal_score": temporal_score,
                "context_score": context_score,
                "behavior_weight": self.behavior_weight,
                "temporal_weight": self.temporal_weight,
                "context_weight": self.context_weight,
                "behavior_feature_weights": dict(self.behavior_feature_weights),
                "temporal_feature_weights": dict(self.temporal_feature_weights),
                "context_feature_weights": dict(self.context_feature_weights),
                "behavior_weight_total": behavior_weight_total,
                "temporal_weight_total": temporal_weight_total,
                "context_weight_total": context_weight_total,
                "behavior_feature_contributions": behavior_trace,
                "temporal_feature_contributions": temporal_trace,
                "context_feature_contributions": context_trace,
                "weighted_behavior_contribution": weighted_behavior_contribution,
                "weighted_temporal_contribution": weighted_temporal_contribution,
                "weighted_context_contribution": weighted_context_contribution,
                "final_risk_score": risk_score,
            },
        )
