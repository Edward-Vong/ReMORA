"""Threshold-based policy selection for the ReMORA runtime."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

try:
    from core.interfaces import PolicyEngine
    from core.models import ClientState, PolicyDecision, RiskDecision
except ModuleNotFoundError:  # pragma: no cover - fallback for package-style imports
    from src.core.interfaces import PolicyEngine
    from src.core.models import ClientState, PolicyDecision, RiskDecision


DEFAULT_POLICY_BANDS: tuple[tuple[float, str], ...] = (
    (19.0, "normal"),
    (39.0, "low_risk"),
    (59.0, "restricted"),
    (79.0, "high_risk"),
    (100.0, "deceptive"),
)


def _clamp(value: float, lower: float, upper: float) -> float:
    if value < lower:
        return lower
    if value > upper:
        return upper
    return value


@dataclass
class ThresholdPolicyEngine(PolicyEngine):
    """Map a numeric risk score to an abstract policy level."""

    policy_bands: Sequence[tuple[float, str]] = DEFAULT_POLICY_BANDS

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
