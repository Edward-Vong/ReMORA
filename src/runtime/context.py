"""Centralized construction and ownership of runtime components.

This module is intentionally wiring-only. It creates the runtime objects used
by future orchestration code without importing controller or protocol-specific
runtime adapters.
"""

from __future__ import annotations

from src.core.interfaces import FeatureExtractor, PolicyEngine, RiskEngine, VisibilityEngine
from src.core.models import (
    ClientState,
    NormalizedFeatureSet,
    PolicyDecision,
    ReconObservation,
    RiskDecision,
    VisibilityAction,
)
from src.core.state import ClientStateManager
from src.features.web_feature_extractor import WebFeatureExtractor
from src.policy.policy_engine import ThresholdPolicyEngine
from src.risk.risk_engine import DefaultRiskEngine
from src.visibility.visibility_engine import DefaultVisibilityEngine


class RuntimeContext:
    """Own the core runtime components and shared per-client state."""

    def __init__(
        self,
        *,
        client_states: ClientStateManager | None = None,
        feature_extractor: FeatureExtractor | None = None,
        risk_engine: RiskEngine | None = None,
        policy_engine: PolicyEngine | None = None,
        visibility_engine: VisibilityEngine | None = None,
    ) -> None:
        self.client_states = client_states if client_states is not None else ClientStateManager()
        self.feature_extractor = feature_extractor if feature_extractor is not None else WebFeatureExtractor()
        self.risk_engine = risk_engine if risk_engine is not None else DefaultRiskEngine()
        self.policy_engine = policy_engine if policy_engine is not None else ThresholdPolicyEngine()
        self.visibility_engine = visibility_engine if visibility_engine is not None else DefaultVisibilityEngine()

    def get_client_state(self, client_id: str) -> ClientState:
        """Return the per-client state, creating it if needed."""

        return self.client_states.get_or_create(client_id)

    def update_client_risk(self, client_id: str, risk_score: float, timestamp: str) -> ClientState:
        """Persist a risk score update through the state manager."""

        return self.client_states.update_risk(client_id, risk_score, timestamp)

    def update_client_policy(self, client_id: str, selected_policy: str, timestamp: str) -> ClientState:
        """Persist a policy update through the state manager."""

        return self.client_states.update_policy(client_id, selected_policy, timestamp)

    def extract_features(
        self,
        observation: ReconObservation,
        client_id: str | None = None,
    ) -> NormalizedFeatureSet:
        """Convenience wrapper for feature extraction without wiring runtime code."""

        state = self.get_client_state(client_id or observation.client_id)
        return self.feature_extractor.extract(observation, state)

    def score_risk(
        self,
        features: NormalizedFeatureSet,
        client_id: str | None = None,
    ) -> RiskDecision:
        """Convenience wrapper for risk scoring without modifying runtime wiring."""

        state = self.get_client_state(client_id or features.client_id)
        return self.risk_engine.calculate(features, state)

    def select_policy(
        self,
        risk_decision: RiskDecision,
        client_id: str | None = None,
    ) -> PolicyDecision:
        """Convenience wrapper for policy selection without modifying runtime wiring."""

        state = self.get_client_state(client_id or risk_decision.client_id)
        return self.policy_engine.select_policy(risk_decision, state)

    def plan_visibility(
        self,
        policy_decision: PolicyDecision,
        client_id: str | None = None,
    ) -> list[VisibilityAction]:
        """Convenience wrapper for abstract visibility planning without wiring runtime code."""

        state = self.get_client_state(client_id or policy_decision.client_id)
        return self.visibility_engine.plan_actions(policy_decision, state)
