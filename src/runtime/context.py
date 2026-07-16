"""Centralized construction and ownership of runtime components.

This module is intentionally wiring-only. It creates the runtime objects used
by future orchestration code without importing controller or protocol-specific
runtime adapters.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

try:
    from core.interfaces import FeatureExtractor, PolicyEngine, RiskEngine, VisibilityEngine
    from core.models import (
        ClientState,
        NormalizedFeatureSet,
        PolicyDecision,
        ReconObservation,
        RiskDecision,
        VisibilityAction,
    )
    from core.state import ClientStateManager
except ModuleNotFoundError:  # pragma: no cover - fallback for package-style imports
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

try:
    from runtime.calibration import (
        CalibrationTracker,
        CalibrationCounters,
        CalibrationRecord,
        build_calibration_record,
    )
    from features.web_feature_extractor import WebFeatureExtractor
    from policy.policy_engine import ThresholdPolicyEngine
    from risk.risk_engine import DefaultRiskEngine
    from visibility.visibility_engine import DefaultVisibilityEngine
except ModuleNotFoundError:  # pragma: no cover - fallback for package-style imports
    from src.runtime.calibration import (
        CalibrationTracker,
        CalibrationCounters,
        CalibrationRecord,
        build_calibration_record,
    )
    from src.features.web_feature_extractor import WebFeatureExtractor
    from src.policy.policy_engine import ThresholdPolicyEngine
    from src.risk.risk_engine import DefaultRiskEngine
    from src.visibility.visibility_engine import DefaultVisibilityEngine


CONFIG_DIR = Path(__file__).resolve().parents[2] / "config"
RISK_ENGINE_CONFIG_PATH = CONFIG_DIR / "risk_engine.yaml"
POLICY_ENGINE_CONFIG_PATH = CONFIG_DIR / "policy_engine.yaml"
VISIBILITY_ENGINE_CONFIG_PATH = CONFIG_DIR / "visibility_engine.yaml"


class RuntimeContext:
    """Own the core runtime components and shared per-client state."""

    def __init__(
        self,
        *,
        client_states: Optional[ClientStateManager] = None,
        feature_extractor: Optional[FeatureExtractor] = None,
        risk_engine: Optional[RiskEngine] = None,
        policy_engine: Optional[PolicyEngine] = None,
        visibility_engine: Optional[VisibilityEngine] = None,
        config_dir: Optional[object] = CONFIG_DIR,
        risk_engine_config: Optional[dict[str, object]] = None,
        policy_engine_config: Optional[dict[str, object]] = None,
        visibility_engine_config: Optional[dict[str, object]] = None,
    ) -> None:
        self.client_states = client_states if client_states is not None else ClientStateManager()
        self.feature_extractor = feature_extractor if feature_extractor is not None else WebFeatureExtractor()
        base_config_dir = Path(config_dir) if config_dir is not None else CONFIG_DIR
        risk_config_path = base_config_dir / "risk_engine.yaml"
        policy_config_path = base_config_dir / "policy_engine.yaml"
        visibility_config_path = base_config_dir / "visibility_engine.yaml"
        self.risk_engine = (
            risk_engine
            if risk_engine is not None
            else DefaultRiskEngine(config_path=risk_config_path, config=risk_engine_config)
        )
        self.policy_engine = (
            policy_engine
            if policy_engine is not None
            else ThresholdPolicyEngine(config_path=policy_config_path, config=policy_engine_config)
        )
        self.visibility_engine = (
            visibility_engine
            if visibility_engine is not None
            else DefaultVisibilityEngine(config_path=visibility_config_path, config=visibility_engine_config)
        )
        self.config_dir = base_config_dir
        self.risk_engine_config_path = risk_config_path
        self.policy_engine_config_path = policy_config_path
        self.visibility_engine_config_path = visibility_config_path
        self._calibration_tracker = CalibrationTracker()

    @property
    def calibration_counters(self) -> CalibrationCounters:
        return self._calibration_tracker.counters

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
        client_id: Optional[str] = None,
    ) -> NormalizedFeatureSet:
        """Convenience wrapper for feature extraction without wiring runtime code."""

        state = self.get_client_state(client_id or observation.client_id)
        return self.feature_extractor.extract(observation, state)

    def score_risk(
        self,
        features: NormalizedFeatureSet,
        client_id: Optional[str] = None,
    ) -> RiskDecision:
        """Convenience wrapper for risk scoring without modifying runtime wiring."""

        state = self.get_client_state(client_id or features.client_id)
        return self.risk_engine.calculate(features, state)

    def select_policy(
        self,
        risk_decision: RiskDecision,
        client_id: Optional[str] = None,
    ) -> PolicyDecision:
        """Convenience wrapper for policy selection without modifying runtime wiring."""

        state = self.get_client_state(client_id or risk_decision.client_id)
        return self.policy_engine.select_policy(risk_decision, state)

    def plan_visibility(
        self,
        policy_decision: PolicyDecision,
        client_id: Optional[str] = None,
    ) -> list[VisibilityAction]:
        """Convenience wrapper for abstract visibility planning without wiring runtime code."""

        state = self.get_client_state(client_id or policy_decision.client_id)
        return self.visibility_engine.plan_actions(policy_decision, state)

    def record_calibration(
        self,
        *,
        client_id: str,
        timestamp: str,
        legacy_trust_level: Optional[str],
        legacy_visibility_policy: Optional[str],
        adaptive_risk_score: float,
        adaptive_policy: str,
        planned_visibility_actions: Sequence[VisibilityAction],
    ) -> CalibrationRecord:
        """Record a passive adaptive comparison and update lightweight counters."""

        record = build_calibration_record(
            client_id=client_id,
            timestamp=timestamp,
            legacy_trust_level=legacy_trust_level,
            legacy_visibility_policy=legacy_visibility_policy,
            adaptive_risk_score=adaptive_risk_score,
            adaptive_policy=adaptive_policy,
            planned_visibility_actions=planned_visibility_actions,
        )
        return self._calibration_tracker.record(record)

    def calibration_summary(self) -> Dict[str, Any]:
        """Return the current passive calibration summary."""

        return self._calibration_tracker.summarize()

    def calibration_records(self) -> List[CalibrationRecord]:
        """Return a snapshot of the current passive calibration records."""

        return self._calibration_tracker.records()

    def client_timeline(self, client_id: str) -> Dict[str, Any]:
        """Return the ordered passive calibration timeline for one client."""

        return self._calibration_tracker.client_timeline(client_id)

    def reset_calibration(self) -> None:
        """Clear passive calibration state."""

        self._calibration_tracker.reset()

    def export_calibration(self, path: str) -> None:
        """Export passive calibration state to JSON."""

        self._calibration_tracker.export_json(path)

    def export_timelines(self, path: str) -> None:
        """Export passive calibration timelines to JSON."""

        self._calibration_tracker.export_timelines(path)
