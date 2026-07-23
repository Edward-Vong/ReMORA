"""Centralized construction and ownership of runtime components.

This module is intentionally wiring-only. It creates the runtime objects used
by future orchestration code without importing controller or protocol-specific
runtime adapters.
"""

from __future__ import annotations

import time
import threading
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence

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
    from runtime.adaptive_config import (
        CONFIG_PATH as ADAPTIVE_PROFILE_CONFIG_PATH,
        DEFAULT_ADAPTIVE_PROFILE_NAME,
        AdaptiveProfile,
        load_adaptive_profile,
    )
    from runtime.enforcement_plan import (
        AdaptiveEnforcementPlan,
        build_adaptive_enforcement_plan,
        summarize_visibility_actions,
    )
    from runtime.debug import (
        AdaptiveDecisionRecord,
        AdaptiveDecisionTracker,
        DEFAULT_ADAPTIVE_DECISIONS_CSV_PATH,
        DEFAULT_ADAPTIVE_TIMELINES_JSON_PATH,
        _top_contributors,
        _visibility_action_summary,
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
    from src.runtime.adaptive_config import (
        CONFIG_PATH as ADAPTIVE_PROFILE_CONFIG_PATH,
        DEFAULT_ADAPTIVE_PROFILE_NAME,
        AdaptiveProfile,
        load_adaptive_profile,
    )
    from src.runtime.enforcement_plan import (
        AdaptiveEnforcementPlan,
        build_adaptive_enforcement_plan,
        summarize_visibility_actions,
    )
    from src.runtime.debug import (
        AdaptiveDecisionRecord,
        AdaptiveDecisionTracker,
        DEFAULT_ADAPTIVE_DECISIONS_CSV_PATH,
        DEFAULT_ADAPTIVE_TIMELINES_JSON_PATH,
        _top_contributors,
        _visibility_action_summary,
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


def _latest_timestamp(existing: Optional[str], candidate: Optional[str]) -> Optional[str]:
    existing_parsed = _parse_timestamp(existing)
    candidate_parsed = _parse_timestamp(candidate)
    if candidate_parsed is None:
        return existing
    if existing_parsed is None or candidate_parsed >= existing_parsed:
        return candidate
    return existing


def _policy_index(policy_name: str) -> Optional[int]:
    policy_order = ("normal", "low_risk", "restricted", "high_risk", "deceptive")
    try:
        return policy_order.index(policy_name)
    except ValueError:
        return None


def _visibility_profile_label(visibility_profile: Any) -> Optional[str]:
    if visibility_profile is None:
        return None
    if hasattr(visibility_profile, "policy"):
        return str(getattr(visibility_profile, "policy"))
    if isinstance(visibility_profile, Mapping):
        policy = visibility_profile.get("policy")
        if policy is not None:
            return str(policy)
        return None
    return str(visibility_profile)


def _normalize_visibility_actions(actions: Any) -> list[VisibilityAction]:
    if actions is None:
        return []
    if isinstance(actions, VisibilityAction):
        return [actions]
    if isinstance(actions, Mapping):
        client_id = actions.get("client_id")
        action_type = actions.get("action_type")
        target_resource = actions.get("target_resource")
        timestamp = actions.get("timestamp")
        if all(isinstance(value, str) for value in (client_id, action_type, target_resource, timestamp)):
            parameters = actions.get("parameters")
            return [
                VisibilityAction(
                    client_id=str(client_id),
                    action_type=str(action_type),
                    target_resource=str(target_resource),
                    timestamp=str(timestamp),
                    parameters=dict(parameters) if isinstance(parameters, Mapping) else {},
                )
            ]
        return []
    if isinstance(actions, Sequence) and not isinstance(actions, (str, bytes)):
        normalized: list[VisibilityAction] = []
        for action in actions:
            normalized.extend(_normalize_visibility_actions(action))
        return normalized
    return []


def _visibility_action_summaries(actions: Any) -> list[str]:
    return [f"{action.action_type}:{action.target_resource}" for action in _normalize_visibility_actions(actions)]


def _planned_action_summaries(actions: Any) -> list[str]:
    return list(_visibility_action_summary(actions))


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
        adaptive_profile_name: Optional[str] = None,
        adaptive_profile_path: Optional[object] = ADAPTIVE_PROFILE_CONFIG_PATH,
        risk_engine_config: Optional[dict[str, object]] = None,
        risk_decay_config: Optional[dict[str, object]] = None,
        policy_engine_config: Optional[dict[str, object]] = None,
        visibility_engine_config: Optional[dict[str, object]] = None,
    ) -> None:
        self.logger = logging.getLogger(__name__)
        self.client_states = client_states if client_states is not None else ClientStateManager()
        self.adaptive_profile = load_adaptive_profile(
            adaptive_profile_name or DEFAULT_ADAPTIVE_PROFILE_NAME,
            config_path=adaptive_profile_path,
        )
        self.feature_extractor = (
            feature_extractor
            if feature_extractor is not None
            else WebFeatureExtractor(adaptive_profile=self.adaptive_profile)
        )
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
            adaptive_profile=self.adaptive_profile,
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
        self.adaptive_profile_name = self.adaptive_profile.profile_name
        self._calibration_tracker = CalibrationTracker()
        self._adaptive_debug_tracker = AdaptiveDecisionTracker()
        self.adaptive_decisions_path = DEFAULT_ADAPTIVE_DECISIONS_CSV_PATH
        self.adaptive_timelines_path = DEFAULT_ADAPTIVE_TIMELINES_JSON_PATH
        self._http_observation_lock = threading.Lock()
        self._processed_http_observation_keys: set[tuple[Any, ...]] = set()
        self._http_observation_line_counts: Dict[Path, int] = {}
        if HTTP_OBSERVATION_PATH.exists():
            self._http_observation_line_counts[HTTP_OBSERVATION_PATH] = len(read_http_observations(HTTP_OBSERVATION_PATH))
        self.logger.info("adaptive profile=%s", self.adaptive_profile_name)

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

        risk_updated = recovery_decision.recovered_risk_score != client_state.risk_score
        if recovery_decision.recovered_risk_score != client_state.risk_score:
            self.update_client_risk(client_id, recovery_decision.recovered_risk_score, timestamp)

        final_policy = client_state.selected_policy
        if recovery_decision.visibility_recovery_due:
            candidate_policy = self.select_policy(
                RiskDecision(
                    client_id=client_id,
                    risk_score=recovery_decision.recovered_risk_score,
                    timestamp=timestamp,
                ),
                client_id,
            ).selected_policy
            candidate_index = _policy_index(candidate_policy)
            recovery_index = _policy_index(recovery_decision.recovered_policy)
            if candidate_index is None or recovery_index is None:
                final_policy = recovery_decision.recovered_policy
            else:
                final_policy = candidate_policy if candidate_index >= recovery_index else recovery_decision.recovered_policy
            if final_policy != client_state.selected_policy:
                self.update_client_policy(client_id, final_policy, timestamp)

        if risk_updated:
            client_state.metadata["last_risk_decay_timestamp"] = timestamp
        if recovery_decision.visibility_recovery_due:
            client_state.metadata["last_visibility_recovery_timestamp"] = timestamp
        client_state.metadata["last_recovery_timestamp"] = timestamp
        client_state.metadata["last_recovery_reason"] = recovery_decision.reason
        client_state.metadata["last_recovery_risk_score"] = recovery_decision.recovered_risk_score
        client_state.metadata["last_recovery_policy"] = final_policy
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
                legacy_actions=tuple()
                if legacy_actions_list is None
                else summarize_visibility_actions(legacy_actions_list),
                adaptive_actions=tuple()
                if adaptive_actions_list is None
                else summarize_visibility_actions(adaptive_actions_list),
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

    def adaptive_decision_records(self) -> List[AdaptiveDecisionRecord]:
        """Return a snapshot of the recorded adaptive observability entries."""

        return self._adaptive_debug_tracker.records()

    def adaptive_timeline(self, client_id: str) -> Dict[str, Any]:
        """Return the ordered adaptive observability timeline for one client."""

        return self._adaptive_debug_tracker.client_timeline(client_id)

    def reset_adaptive_debug(self) -> None:
        """Clear adaptive observability state."""

        self._adaptive_debug_tracker.reset()

    def export_adaptive_decisions(self, path: Optional[object] = None) -> str:
        """Export adaptive observability decisions to CSV."""

        export_path = Path(path) if path is not None else Path(self.adaptive_decisions_path)
        self._adaptive_debug_tracker.export_csv(str(export_path))
        return str(export_path)

    def export_adaptive_timelines(self, path: Optional[object] = None) -> str:
        """Export adaptive observability timelines to JSON."""

        export_path = Path(path) if path is not None else Path(self.adaptive_timelines_path)
        self._adaptive_debug_tracker.export_json(str(export_path))
        return str(export_path)

    def _emit_log(self, level: str, message: str, *args: object) -> None:
        logger = getattr(self, "logger", None)
        if logger is None:
            return
        log_method = getattr(logger, level, None)
        if callable(log_method):
            log_method(message, *args)

    def _format_top_contributors(self, risk_decision: Any) -> str:
        contributors = _top_contributors(risk_decision)
        if not contributors:
            return "none"
        return ", ".join(f"{name} {value:+.2f}" for name, value in contributors)

    def record_adaptive_decision(
        self,
        passive_result: Mapping[str, Any],
        *,
        adaptive_enabled: bool,
        adaptive_applied: bool,
        fallback_used: bool,
    ) -> Optional[AdaptiveDecisionRecord]:
        """Record adaptive observability artifacts and emit compact debug logs."""

        if passive_result is None:
            return None

        observation = passive_result.get("observation")
        features = passive_result.get("features")
        risk_decision = passive_result.get("risk_decision")
        policy_decision = passive_result.get("policy_decision")
        recovery_decision = passive_result.get("recovery_decision")
        visibility_actions = _normalize_visibility_actions(passive_result.get("actions"))
        planned_actions_value = passive_result.get("planned_actions")
        planned_actions = (
            _planned_action_summaries(planned_actions_value)
            if planned_actions_value is not None
            else _visibility_action_summaries(visibility_actions)
        )
        state_before = passive_result.get("state_before") or {}
        state_after = passive_result.get("state_after") or {}
        legacy_visibility_policy = passive_result.get("legacy_visibility_policy")
        visibility_profile = passive_result.get("visibility_profile")
        visibility_profile_label = passive_result.get("visibility_profile_label") or _visibility_profile_label(
            visibility_profile
        )
        runtime_mode = passive_result.get("runtime_mode")
        if runtime_mode is None:
            if adaptive_applied:
                runtime_mode = "adaptive_enforcing"
            elif adaptive_enabled:
                runtime_mode = "adaptive_passive"
            else:
                runtime_mode = "static_baseline"
        adapter_invoked = bool(
            passive_result.get("adapter_invoked", adaptive_enabled and runtime_mode == "adaptive_enforcing")
        )
        enforcement_applied = bool(passive_result.get("enforcement_applied", adaptive_applied))
        legacy_enforcement = bool(
            passive_result.get(
                "legacy_enforcement",
                runtime_mode == "static_baseline" or not enforcement_applied,
            )
        )
        fallback_to_legacy = bool(
            passive_result.get(
                "fallback_to_legacy",
                adaptive_enabled and runtime_mode == "adaptive_enforcing" and not enforcement_applied,
            )
        )
        fallback_reason = passive_result.get("fallback_reason")
        metadata = getattr(observation, "raw_event_metadata", {}) or {}
        observation_source = passive_result.get("observation_source") or metadata.get("observation_source") or "unknown"

        if observation is None or risk_decision is None or policy_decision is None:
            return None

        record = self._adaptive_debug_tracker.record(
            observation=observation,
            features=features,
            risk_before=state_before.get("risk_score", 0.0),
            risk_after=state_after.get("risk_score", getattr(risk_decision, "risk_score", 0.0)),
            policy_before=state_before.get("selected_policy", getattr(policy_decision, "previous_policy", "normal")),
            policy_after=state_after.get("selected_policy", getattr(policy_decision, "selected_policy", "normal")),
            runtime_mode=str(runtime_mode),
            visibility_profile=visibility_profile_label,
            legacy_policy=legacy_visibility_policy,
            visibility_actions=visibility_actions,
            planned_actions=planned_actions,
            observation_source=observation_source,
            adaptive_enabled=adaptive_enabled,
            adaptive_applied=adaptive_applied,
            adapter_invoked=adapter_invoked,
            enforcement_applied=enforcement_applied,
            legacy_enforcement=legacy_enforcement,
            fallback_to_legacy=fallback_to_legacy,
            fallback_reason=fallback_reason,
            fallback_used=fallback_used or fallback_to_legacy,
            recovery_applied=bool(getattr(recovery_decision, "applied", False)),
        )

        service_name = metadata.get("service_name")
        method = metadata.get("method")
        path = metadata.get("path")
        status_code = metadata.get("status_code")
        origin_status_code = metadata.get("origin_status_code")
        client_visible_status_code = metadata.get("client_visible_status_code")
        visibility_action = metadata.get("visibility_action")

        self._emit_log(
            "info",
            "adaptive summary client=%s runtime_mode=%s risk=%.2f policy=%s visibility_profile=%s planned_actions=%s adapter_invoked=%s enforcement_applied=%s legacy_enforcement=%s fallback_to_legacy=%s fallback_reason=%s",
            record.client,
            record.runtime_mode,
            record.risk_after,
            record.policy_after,
            record.visibility_profile,
            list(record.planned_actions),
            record.adapter_invoked,
            record.enforcement_applied,
            record.legacy_enforcement,
            record.fallback_to_legacy,
            record.fallback_reason,
        )

        self._emit_log(
            "info",
            "observation client=%s timestamp=%s observation_source=%s service_name=%s method=%s path=%s status_code=%s origin_status_code=%s client_visible_status_code=%s visibility_action=%s",
            record.client,
            record.timestamp,
            observation_source,
            service_name,
            method,
            path,
            status_code,
            origin_status_code,
            client_visible_status_code,
            visibility_action,
        )

        self._emit_log(
            "info",
            "adaptive decision client=%s observation_source=%s legacy_policy=%s policy=%s comparison=%s risk=%.2f visibility_actions=%s features_changed=%s",
            record.client,
            observation_source,
            record.legacy_policy,
            record.policy_after,
            passive_result.get("policy_comparison"),
            record.risk_after,
            list(record.visibility_actions) if record.visibility_actions else [],
            record.features_changed,
        )

        for feature_name, values in record.features_changed.items():
            old_value, new_value = values
            self._emit_log(
                "info",
                "feature_change client=%s feature=%s old=%.2f new=%.2f",
                record.client,
                feature_name,
                old_value,
                new_value,
            )

        if record.risk_before != record.risk_after:
            self._emit_log(
                "info",
                "risk_update client=%s old=%.2f new=%.2f delta=%.2f top_contributors=%s",
                record.client,
                record.risk_before,
                record.risk_after,
                record.risk_after - record.risk_before,
                self._format_top_contributors(risk_decision),
            )

        if record.policy_before != record.policy_after:
            reason = getattr(policy_decision, "reason", None)
            self._emit_log(
                "info",
                "policy_update client=%s old=%s new=%s risk=%.2f reason=%s",
                record.client,
                record.policy_before,
                record.policy_after,
                record.risk_after,
                reason,
            )

        if getattr(recovery_decision, "applied", False):
            self._emit_log(
                "info",
                "recovery client=%s clean_window=%ss risk_reduction=%.2f policy_recovery=%s",
                record.client,
                getattr(recovery_decision, "clean_window_seconds", 0),
                getattr(recovery_decision, "previous_risk_score", 0.0)
                - getattr(recovery_decision, "recovered_risk_score", 0.0),
                getattr(recovery_decision, "recovered_policy", None),
            )

        if record.visibility_actions:
            self._emit_log(
                "info",
                "visibility client=%s policy=%s actions=%s",
                record.client,
                record.policy_after,
                list(record.visibility_actions),
            )

        stage_timings = passive_result.get("stage_timings") or {}
        if stage_timings:
            stage_timings = dict(stage_timings)
            if "total_adaptive_pipeline" not in stage_timings:
                stage_timings["total_adaptive_pipeline"] = float(
                    stage_timings.get("total_passive_pipeline", 0.0)
                ) + float(stage_timings.get("openflow_adapter", 0.0))
            ordered_timings = ", ".join(
                f"{name}={float(value):.6f}s" for name, value in sorted(stage_timings.items())
            )
            self._emit_log(
                "debug",
                "adaptive stage timings client=%s %s",
                record.client,
                ordered_timings,
            )

        try:
            self.export_adaptive_decisions()
            self.export_adaptive_timelines()
        except Exception as exc:  # pragma: no cover - observability must never break runtime flow
            self._emit_log(
                "warning",
                "failed to export adaptive observability artifacts client=%s reason=%s",
                record.client,
                exc,
            )

        return record

    def process_recon_observation(
        self,
        observation: ReconObservation,
        *,
        legacy_trust_level: Optional[str] = None,
        legacy_visibility_policy: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Run the passive adaptive pipeline for one observation."""

        pipeline_start = time.perf_counter()
        client_state = self.get_client_state(observation.client_id)
        state_before = {
            "risk_score": client_state.risk_score,
            "previous_policy": client_state.previous_policy,
            "selected_policy": client_state.selected_policy,
            "last_observation_timestamp": client_state.last_observation_timestamp,
            "last_decision_timestamp": client_state.last_decision_timestamp,
        }
        recovery_start = time.perf_counter()
        recovery_decision = self.apply_passive_recovery(observation.client_id, observation.timestamp)
        recovery_seconds = time.perf_counter() - recovery_start
        qualifies_for_clean_timer = self.feature_extractor.qualifies_for_reconnaissance(observation)
        feature_start = time.perf_counter()
        features = self.extract_features(observation, observation.client_id)
        feature_seconds = time.perf_counter() - feature_start
        risk_start = time.perf_counter()
        risk_decision = self.score_risk(features, observation.client_id)
        risk_seconds = time.perf_counter() - risk_start
        policy_start = time.perf_counter()
        policy_decision = self.select_policy(risk_decision, observation.client_id)
        policy_seconds = time.perf_counter() - policy_start
        visibility_start = time.perf_counter()
        actions = self.plan_visibility(policy_decision, observation.client_id)
        visibility_seconds = time.perf_counter() - visibility_start
        visibility_profile = self.resolve_policy(policy_decision)
        planned_actions = _visibility_action_summaries(actions)

        observation_source = None
        metadata = observation.raw_event_metadata or {}
        if isinstance(metadata, dict):
            observation_source = metadata.get("observation_source")
        status_code = metadata.get("status_code")
        origin_status_code = metadata.get("origin_status_code")
        client_visible_status_code = metadata.get("client_visible_status_code")
        visibility_action = metadata.get("visibility_action")
        event_id = metadata.get("event_id")
        request_id = metadata.get("request_id")

        observation_metadata = {
            "last_audit_source": observation_source,
            "last_audit_protocol": observation.protocol,
            "last_audit_service": metadata.get("service_name"),
            "last_audit_status_code": status_code,
            "last_audit_origin_status_code": origin_status_code,
            "last_audit_client_visible_status_code": client_visible_status_code,
            "last_audit_visibility_action": visibility_action,
        }
        if metadata.get("dpid") is not None:
            observation_metadata["last_audit_dpid"] = metadata.get("dpid")
        if qualifies_for_clean_timer:
            observation_metadata["last_qualifying_recon_timestamp"] = observation.timestamp
            observation_metadata["last_qualifying_recon_service"] = metadata.get("service_name")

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

        enforcement_plan_start = time.perf_counter()
        enforcement_plan = self.plan_enforcement(
            policy_decision,
            legacy_visibility_policy=legacy_visibility_policy,
            client_id=observation.client_id,
            adaptive_actions=actions,
        )
        enforcement_plan_seconds = time.perf_counter() - enforcement_plan_start

        calibration_record = self.record_calibration(
            client_id=observation.client_id,
            timestamp=observation.timestamp,
            observation_source=observation_source,
            status_code=status_code,
            origin_status_code=origin_status_code,
            client_visible_status_code=client_visible_status_code,
            visibility_action=visibility_action,
            legacy_trust_level=legacy_trust_level,
            legacy_visibility_policy=legacy_visibility_policy,
            adaptive_risk_score=risk_decision.risk_score,
            adaptive_policy=policy_decision.selected_policy,
            event_id=event_id,
            request_id=request_id,
            planned_visibility_actions=actions,
            enforcement_plan=enforcement_plan,
        )

        total_seconds = time.perf_counter() - pipeline_start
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
            "visibility_profile": visibility_profile,
            "visibility_profile_label": _visibility_profile_label(visibility_profile),
            "actions": actions,
            "planned_actions": planned_actions,
            "legacy_trust_level": legacy_trust_level,
            "legacy_visibility_policy": legacy_visibility_policy,
            "policy_comparison": calibration_record.comparison_result,
            "enforcement_plan": enforcement_plan,
            "calibration_record": calibration_record,
            "state_before": state_before,
            "state_after": state_after,
            "observation_source": observation_source,
            "stage_timings": {
                "passive_recovery": recovery_seconds,
                "feature_extraction": feature_seconds,
                "risk_scoring": risk_seconds,
                "policy_selection": policy_seconds,
                "visibility_generation": visibility_seconds,
                "enforcement_planning": enforcement_plan_seconds,
                "total_passive_pipeline": total_seconds,
            },
        }

    def record_calibration(
        self,
        *,
        client_id: str,
        timestamp: str,
        observation_source: Optional[str] = None,
        legacy_trust_level: Optional[str],
        legacy_visibility_policy: Optional[str],
        adaptive_risk_score: float,
        adaptive_policy: str,
        planned_visibility_actions: Sequence[VisibilityAction],
        status_code: Optional[Any] = None,
        origin_status_code: Optional[Any] = None,
        client_visible_status_code: Optional[Any] = None,
        visibility_action: Optional[str] = None,
        event_id: Optional[str] = None,
        request_id: Optional[str] = None,
        enforcement_plan: Optional[AdaptiveEnforcementPlan] = None,
    ) -> CalibrationRecord:
        """Record a passive adaptive comparison and update lightweight counters."""

        record = build_calibration_record(
            client_id=client_id,
            timestamp=timestamp,
            observation_source=observation_source,
            status_code=status_code,
            origin_status_code=origin_status_code,
            client_visible_status_code=client_visible_status_code,
            visibility_action=visibility_action,
            legacy_trust_level=legacy_trust_level,
            legacy_visibility_policy=legacy_visibility_policy,
            adaptive_risk_score=adaptive_risk_score,
            adaptive_policy=adaptive_policy,
            event_id=event_id,
            request_id=request_id,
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

        with self._http_observation_lock:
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

        with self._http_observation_lock:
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
                processed_result = self.process_recon_observation(recon_observation)
                if processed_result is not None:
                    processed.append(processed_result)
            self._http_observation_line_counts[observation_path] = len(all_observations)
            return processed
