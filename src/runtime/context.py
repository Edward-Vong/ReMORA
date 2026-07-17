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
        VisibilityProfile,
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
        VisibilityProfile,
    )
    from src.core.state import ClientStateManager

try:
    from runtime.calibration import (
        CalibrationTracker,
        CalibrationCounters,
        CalibrationRecord,
        build_calibration_record,
    )
    from runtime.enforcement_plan import (
        AdaptiveEnforcementPlan,
        build_adaptive_enforcement_plan,
    )
    from http_observations import (
        convert_http_observation_to_recon_observation,
        read_http_observations,
    )
    from features.web_feature_extractor import WebFeatureExtractor
    from policy.policy_resolver import PolicyResolver
    from policy.policy_engine import ThresholdPolicyEngine
    from risk.decay import RiskDecayEngine, RiskRecoveryDecision
    from risk.risk_engine import DefaultRiskEngine
    from visibility.visibility_engine import DefaultVisibilityEngine
except ModuleNotFoundError:  # pragma: no cover - fallback for package-style imports
    from src.runtime.calibration import (
        CalibrationTracker,
        CalibrationCounters,
        CalibrationRecord,
        build_calibration_record,
    )
    from src.runtime.enforcement_plan import (
        AdaptiveEnforcementPlan,
        build_adaptive_enforcement_plan,
    )
    from src.http_observations import (
        convert_http_observation_to_recon_observation,
        read_http_observations,
    )
    from src.features.web_feature_extractor import WebFeatureExtractor
    from src.policy.policy_resolver import PolicyResolver
    from src.policy.policy_engine import ThresholdPolicyEngine
    from src.risk.decay import RiskDecayEngine, RiskRecoveryDecision
    from src.risk.risk_engine import DefaultRiskEngine
    from src.visibility.visibility_engine import DefaultVisibilityEngine


CONFIG_DIR = Path(__file__).resolve().parents[2] / "config"
RISK_ENGINE_CONFIG_PATH = CONFIG_DIR / "risk_engine.yaml"
POLICY_ENGINE_CONFIG_PATH = CONFIG_DIR / "policy_engine.yaml"
RISK_DECAY_CONFIG_PATH = CONFIG_DIR / "risk_decay.yaml"
VISIBILITY_ENGINE_CONFIG_PATH = CONFIG_DIR / "visibility_engine.yaml"
HTTP_OBSERVATION_PATH = Path(__file__).resolve().parents[2] / "data" / "observations" / "http_observations.jsonl"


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
        risk_decay_config: Optional[dict[str, object]] = None,
        policy_engine_config: Optional[dict[str, object]] = None,
        visibility_engine_config: Optional[dict[str, object]] = None,
    ) -> None:
        self.client_states = client_states if client_states is not None else ClientStateManager()
        self.feature_extractor = feature_extractor if feature_extractor is not None else WebFeatureExtractor()
        self.policy_resolver = PolicyResolver()
        base_config_dir = Path(config_dir) if config_dir is not None else CONFIG_DIR
        risk_config_path = base_config_dir / "risk_engine.yaml"
        policy_config_path = base_config_dir / "policy_engine.yaml"
        visibility_config_path = base_config_dir / "visibility_engine.yaml"
        self.risk_engine = (
            risk_engine
            if risk_engine is not None
            else DefaultRiskEngine(config_path=risk_config_path, config=risk_engine_config)
        )
        risk_decay_config_path = base_config_dir / "risk_decay.yaml"
        self.risk_decay_engine = RiskDecayEngine(
            config_path=risk_decay_config_path,
            config=risk_decay_config,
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
        self.risk_decay_config_path = risk_decay_config_path
        self.policy_engine_config_path = policy_config_path
        self.visibility_engine_config_path = visibility_config_path
        self._calibration_tracker = CalibrationTracker()
        self._processed_http_observation_keys: set[tuple[Any, ...]] = set()
        self._http_observation_line_counts: Dict[Path, int] = {}
        if HTTP_OBSERVATION_PATH.exists():
            self._http_observation_line_counts[HTTP_OBSERVATION_PATH] = len(read_http_observations(HTTP_OBSERVATION_PATH))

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

    def resolve_policy(self, policy_decision: PolicyDecision) -> VisibilityProfile:
        """Resolve a policy decision into logical visibility intent."""

        return self.policy_resolver.resolve_policy(policy_decision)

    def apply_passive_recovery(self, client_id: str, timestamp: str) -> RiskRecoveryDecision:
        """Apply passive risk decay and policy recovery through the state manager."""

        client_state = self.get_client_state(client_id)
        recovery_decision = self.risk_decay_engine.apply(client_state, timestamp)
        if not recovery_decision.applied:
            return recovery_decision

        if recovery_decision.recovered_risk_score != client_state.risk_score:
            self.update_client_risk(client_id, recovery_decision.recovered_risk_score, timestamp)

        if recovery_decision.recovered_policy != client_state.selected_policy:
            self.update_client_policy(client_id, recovery_decision.recovered_policy, timestamp)

        client_state.metadata["last_recovery_timestamp"] = timestamp
        client_state.metadata["last_recovery_reason"] = recovery_decision.reason
        client_state.metadata["last_recovery_risk_score"] = recovery_decision.recovered_risk_score
        client_state.metadata["last_recovery_policy"] = recovery_decision.recovered_policy
        return recovery_decision

    def plan_visibility(
        self,
        policy_decision: PolicyDecision,
        client_id: Optional[str] = None,
    ) -> list[VisibilityAction]:
        """Convenience wrapper for abstract visibility planning without wiring runtime code."""

        state = self.get_client_state(client_id or policy_decision.client_id)
        visibility_profile = self.resolve_policy(policy_decision)
        return self.visibility_engine.plan_actions(visibility_profile, state)

    def _plan_legacy_visibility_actions(
        self,
        legacy_visibility_policy: Optional[str],
        client_id: str,
        timestamp: str,
    ) -> Optional[list[VisibilityAction]]:
        if legacy_visibility_policy is None:
            return None

        state = self.get_client_state(client_id)
        legacy_policy_decision = PolicyDecision(
            client_id=client_id,
            previous_policy=state.previous_policy,
            selected_policy=legacy_visibility_policy,
            reason="legacy static visibility",
            timestamp=timestamp,
        )
        legacy_visibility_profile = self.resolve_policy(legacy_policy_decision)
        return self.visibility_engine.plan_actions(legacy_visibility_profile, state)

    def plan_enforcement(
        self,
        policy_decision: PolicyDecision,
        *,
        legacy_visibility_policy: Optional[str] = None,
        client_id: Optional[str] = None,
        adaptive_actions: Optional[Sequence[VisibilityAction]] = None,
    ) -> AdaptiveEnforcementPlan:
        """Compare legacy and adaptive enforcement intent without applying it."""

        resolved_client_id = client_id or policy_decision.client_id
        state = self.get_client_state(resolved_client_id)

        adaptive_actions_list: Optional[list[VisibilityAction]]
        if adaptive_actions is None:
            try:
                adaptive_actions_list = self.plan_visibility(policy_decision, resolved_client_id)
            except Exception as exc:
                adaptive_actions_list = None
                adaptive_reason = f"adaptive enforcement plan not comparable: {exc}"
            else:
                adaptive_reason = None
        else:
            adaptive_actions_list = list(adaptive_actions)
            adaptive_reason = None

        try:
            legacy_actions_list = self._plan_legacy_visibility_actions(
                legacy_visibility_policy,
                resolved_client_id,
                policy_decision.timestamp,
            )
            legacy_reason = None
        except Exception as exc:
            legacy_actions_list = None
            legacy_reason = f"legacy enforcement plan not comparable: {exc}"

        if adaptive_actions_list is None or legacy_actions_list is None:
            reason = adaptive_reason or legacy_reason or "legacy or adaptive enforcement plan not comparable"
            return AdaptiveEnforcementPlan(
                client_id=resolved_client_id,
                timestamp=policy_decision.timestamp,
                legacy_policy=legacy_visibility_policy,
                adaptive_policy=policy_decision.selected_policy,
                legacy_actions=tuple() if legacy_actions_list is None else tuple(legacy_actions_list),
                adaptive_actions=tuple() if adaptive_actions_list is None else tuple(adaptive_actions_list),
                would_change_enforcement=False,
                reason=reason,
            )

        plan = build_adaptive_enforcement_plan(
            client_id=resolved_client_id,
            timestamp=policy_decision.timestamp,
            legacy_policy=legacy_visibility_policy,
            adaptive_policy=policy_decision.selected_policy,
            adaptive_actions=adaptive_actions_list,
            legacy_actions=legacy_actions_list,
        )
        return plan

    def _http_observation_key(self, observation: Dict[str, Any]) -> tuple[Any, ...]:
        return (
            observation.get("timestamp"),
            observation.get("client_id") or observation.get("client_ip"),
            observation.get("method"),
            observation.get("path"),
            observation.get("service_name"),
            observation.get("status_code"),
        )

    def process_recon_observation(
        self,
        observation: ReconObservation,
        *,
        legacy_trust_level: Optional[str] = None,
        legacy_visibility_policy: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Run the passive adaptive pipeline for one observation."""

        client_state = self.get_client_state(observation.client_id)
        state_before = {
            "risk_score": client_state.risk_score,
            "previous_policy": client_state.previous_policy,
            "selected_policy": client_state.selected_policy,
            "last_observation_timestamp": client_state.last_observation_timestamp,
            "last_decision_timestamp": client_state.last_decision_timestamp,
        }
        recovery_decision = self.apply_passive_recovery(observation.client_id, observation.timestamp)
        features = self.extract_features(observation, observation.client_id)
        risk_decision = self.score_risk(features, observation.client_id)
        policy_decision = self.select_policy(risk_decision, observation.client_id)
        actions = self.plan_visibility(policy_decision, observation.client_id)

        observation_source = None
        metadata = observation.raw_event_metadata or {}
        if isinstance(metadata, dict):
            observation_source = metadata.get("observation_source")

        observation_metadata = {
            "last_audit_source": observation_source,
            "last_audit_protocol": observation.protocol,
            "last_audit_service": metadata.get("service_name"),
        }
        if metadata.get("dpid") is not None:
            observation_metadata["last_audit_dpid"] = metadata.get("dpid")

        self.client_states.update_observation(
            observation.client_id,
            observation.timestamp,
            metadata=observation_metadata,
        )
        self.update_client_risk(
            observation.client_id,
            risk_decision.risk_score,
            observation.timestamp,
        )
        self.update_client_policy(
            observation.client_id,
            policy_decision.selected_policy,
            observation.timestamp,
        )

        enforcement_plan = self.plan_enforcement(
            policy_decision,
            legacy_visibility_policy=legacy_visibility_policy,
            client_id=observation.client_id,
            adaptive_actions=actions,
        )

        calibration_record = self.record_calibration(
            client_id=observation.client_id,
            timestamp=observation.timestamp,
            legacy_trust_level=legacy_trust_level,
            legacy_visibility_policy=legacy_visibility_policy,
            adaptive_risk_score=risk_decision.risk_score,
            adaptive_policy=policy_decision.selected_policy,
            planned_visibility_actions=actions,
            enforcement_plan=enforcement_plan,
        )

        state_after = {
            "risk_score": client_state.risk_score,
            "previous_policy": client_state.previous_policy,
            "selected_policy": client_state.selected_policy,
            "last_observation_timestamp": client_state.last_observation_timestamp,
            "last_decision_timestamp": client_state.last_decision_timestamp,
        }

        return {
            "observation": observation,
            "client_state": client_state,
            "recovery_decision": recovery_decision,
            "features": features,
            "risk_decision": risk_decision,
            "policy_decision": policy_decision,
            "actions": actions,
            "legacy_trust_level": legacy_trust_level,
            "legacy_visibility_policy": legacy_visibility_policy,
            "policy_comparison": calibration_record.comparison_result,
            "enforcement_plan": enforcement_plan,
            "calibration_record": calibration_record,
            "state_before": state_before,
            "state_after": state_after,
            "observation_source": observation_source,
        }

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
        enforcement_plan: Optional[AdaptiveEnforcementPlan] = None,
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
            enforcement_plan=enforcement_plan,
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
        self._processed_http_observation_keys.clear()
        self._http_observation_line_counts.clear()

    def export_calibration(self, path: str) -> None:
        """Export passive calibration state to JSON."""

        self._calibration_tracker.export_json(path)

    def export_timelines(self, path: str) -> None:
        """Export passive calibration timelines to JSON."""

        self._calibration_tracker.export_timelines(path)

    def ingest_http_observations(self, path: Optional[object] = None) -> List[Dict[str, Any]]:
        """Ingest new HTTP service observations from JSONL storage."""

        observation_path = Path(path) if path is not None else HTTP_OBSERVATION_PATH
        all_observations = read_http_observations(observation_path)
        processed_count = self._http_observation_line_counts.get(observation_path, 0)
        if processed_count > len(all_observations):
            processed_count = 0
        processed: List[Dict[str, Any]] = []
        for raw_observation in all_observations[processed_count:]:
            key = self._http_observation_key(raw_observation)
            if key in self._processed_http_observation_keys:
                continue
            self._processed_http_observation_keys.add(key)
            recon_observation = convert_http_observation_to_recon_observation(raw_observation)
            processed.append(self.process_recon_observation(recon_observation))
        self._http_observation_line_counts[observation_path] = len(all_observations)
        return processed
