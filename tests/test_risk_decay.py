from __future__ import annotations

import pytest

from src.core.models import ReconObservation
from src.runtime import RuntimeContext
from src.risk.decay import RiskDecayEngine


def _make_recoverable_state(context: RuntimeContext):
    state = context.get_client_state("client-a")
    state.risk_score = 80.0
    state.previous_policy = "restricted"
    state.selected_policy = "high_risk"
    state.last_observation_timestamp = "2026-07-16T12:00:00Z"
    state.metadata["observation_count"] = 4
    state.metadata["last_qualifying_recon_timestamp"] = "2026-07-16T12:00:00Z"
    return state


def test_no_decay_before_clean_window():
    engine = RiskDecayEngine()
    context = RuntimeContext()
    state = _make_recoverable_state(context)

    decision = engine.apply(state, "2026-07-16T12:04:00Z")

    assert decision.applied is False
    assert decision.recovered_risk_score == 80.0
    assert decision.recovered_policy == "high_risk"
    assert decision.reason == "clean window not yet reached"


def test_decay_after_clean_window():
    context = RuntimeContext()
    state = _make_recoverable_state(context)

    decision = context.apply_passive_recovery("client-a", "2026-07-16T12:05:00Z")

    assert decision.applied is True
    assert decision.decay_intervals_applied == 1
    assert decision.recovered_risk_score == pytest.approx(64.0)
    assert decision.recovered_policy == "high_risk"
    assert context.get_client_state("client-a").risk_score == pytest.approx(64.0)
    assert context.get_client_state("client-a").selected_policy == "high_risk"


def test_risk_decays_gradually_over_multiple_clean_windows():
    context = RuntimeContext()
    state = _make_recoverable_state(context)

    first = context.apply_passive_recovery("client-a", "2026-07-16T12:05:00Z")
    second = context.apply_passive_recovery("client-a", "2026-07-16T12:10:00Z")
    third = context.apply_passive_recovery("client-a", "2026-07-16T12:15:00Z")

    assert first.applied is True
    assert second.applied is True
    assert third.applied is True
    assert first.recovered_risk_score == pytest.approx(64.0)
    assert second.recovered_risk_score == pytest.approx(51.2)
    assert third.recovered_risk_score == pytest.approx(40.96)
    assert context.get_client_state("client-a").risk_score == pytest.approx(40.96)
    assert state.metadata["last_risk_decay_timestamp"] == "2026-07-16T12:15:00Z"


def test_policy_recovers_by_only_one_level():
    context = RuntimeContext()
    state = _make_recoverable_state(context)
    state.selected_policy = "deceptive"
    state.previous_policy = "high_risk"

    decision = context.apply_passive_recovery("client-a", "2026-07-16T12:15:00Z")

    assert decision.recovered_policy == "high_risk"
    assert context.get_client_state("client-a").selected_policy == "high_risk"
    assert context.get_client_state("client-a").previous_policy == "deceptive"
    assert context.get_client_state("client-a").metadata["last_visibility_recovery_timestamp"] == "2026-07-16T12:15:00Z"


def test_active_probing_prevents_recovery():
    engine = RiskDecayEngine()
    context = RuntimeContext()
    state = _make_recoverable_state(context)
    state.last_observation_timestamp = "2026-07-16T12:09:30Z"
    state.metadata["last_qualifying_recon_timestamp"] = "2026-07-16T12:09:30Z"

    decision = engine.apply(state, "2026-07-16T12:10:00Z")

    assert decision.applied is False
    assert decision.recovered_risk_score == 80.0
    assert decision.reason == "clean window not yet reached"


def test_benign_clients_without_qualifying_recon_do_not_trigger_recovery():
    engine = RiskDecayEngine()
    context = RuntimeContext()
    state = context.get_client_state("client-a")
    state.risk_score = 80.0
    state.previous_policy = "restricted"
    state.selected_policy = "high_risk"
    state.last_observation_timestamp = "2026-07-16T12:00:00Z"
    state.metadata["observation_count"] = 4

    decision = engine.apply(state, "2026-07-16T12:15:00Z")

    assert decision.applied is False
    assert decision.recovered_risk_score == 80.0
    assert decision.recovered_policy == "high_risk"
    assert decision.reason == "qualifying reconnaissance unavailable for recovery"


def test_minimum_observations_before_recovery_is_respected():
    engine = RiskDecayEngine(minimum_observations_before_recovery=3)
    context = RuntimeContext()
    state = context.get_client_state("client-a")
    state.risk_score = 80.0
    state.selected_policy = "high_risk"
    state.last_observation_timestamp = "2026-07-16T12:00:00Z"
    state.metadata["last_qualifying_recon_timestamp"] = "2026-07-16T12:00:00Z"
    state.metadata["observation_count"] = 2

    decision = engine.apply(state, "2026-07-16T12:10:00Z")

    assert decision.applied is False
    assert "insufficient observations" in decision.reason


def test_client_state_remains_current_state_only():
    context = RuntimeContext()
    state = _make_recoverable_state(context)
    context.apply_passive_recovery("client-a", "2026-07-16T12:05:00Z")

    assert "feature_history" not in state.metadata
    assert state.metadata["observation_count"] == 4
    assert state.metadata["last_risk_decay_timestamp"] == "2026-07-16T12:05:00Z"
    assert state.metadata["last_recovery_timestamp"] == "2026-07-16T12:05:00Z"


def test_feature_extractor_history_is_not_modified_by_recovery():
    context = RuntimeContext()
    observation = ReconObservation(
        client_id="client-a",
        timestamp="2026-07-16T12:00:00Z",
        protocol="http",
        raw_event_metadata={
            "observation_source": "http_service",
            "method": "GET",
            "path": "/admin",
            "status_code": 404,
            "headers": {"User-Agent": "gobuster/3.6"},
        },
    )
    context.extract_features(observation)
    extractor_state = context.feature_extractor._client_states["client-a"]
    snapshot = {
        "request_count": extractor_state.request_count,
        "status_404_count": extractor_state.status_404_count,
        "sensitive_path_hits": extractor_state.sensitive_path_hits,
        "head_options_hits": extractor_state.head_options_hits,
        "repeated_verification_hits": extractor_state.repeated_verification_hits,
        "continued_probing_hits": extractor_state.continued_probing_hits,
        "path_counts": dict(extractor_state.path_counts),
        "recent_paths": list(extractor_state.recent_paths),
        "deception_seen": extractor_state.deception_seen,
        "deception_active": extractor_state.deception_active,
        "deception_activated_at": extractor_state.deception_activated_at,
        "most_recent_deceptive_resource": extractor_state.most_recent_deceptive_resource,
        "deception_expires_at": extractor_state.deception_expires_at,
        "last_observation_signature": extractor_state.last_observation_signature,
    }

    state = context.get_client_state("client-a")
    state.risk_score = 80.0
    state.selected_policy = "high_risk"
    state.last_observation_timestamp = "2026-07-16T11:00:00Z"
    state.metadata["observation_count"] = 4
    state.metadata["last_qualifying_recon_timestamp"] = "2026-07-16T12:00:00Z"

    context.apply_passive_recovery("client-a", "2026-07-16T12:05:00Z")

    assert snapshot == {
        "request_count": extractor_state.request_count,
        "status_404_count": extractor_state.status_404_count,
        "sensitive_path_hits": extractor_state.sensitive_path_hits,
        "head_options_hits": extractor_state.head_options_hits,
        "repeated_verification_hits": extractor_state.repeated_verification_hits,
        "continued_probing_hits": extractor_state.continued_probing_hits,
        "path_counts": dict(extractor_state.path_counts),
        "recent_paths": list(extractor_state.recent_paths),
        "deception_seen": extractor_state.deception_seen,
        "deception_active": extractor_state.deception_active,
        "deception_activated_at": extractor_state.deception_activated_at,
        "most_recent_deceptive_resource": extractor_state.most_recent_deceptive_resource,
        "deception_expires_at": extractor_state.deception_expires_at,
        "last_observation_signature": extractor_state.last_observation_signature,
    }


def test_runtime_context_applies_recovery_through_client_state_manager():
    context = RuntimeContext()
    state = _make_recoverable_state(context)
    original_update_risk = context.client_states.update_risk
    original_update_policy = context.client_states.update_policy
    calls = []

    def wrapped_update_risk(client_id, risk_score, timestamp):
        calls.append(("risk", client_id, risk_score, timestamp))
        return original_update_risk(client_id, risk_score, timestamp)

    def wrapped_update_policy(client_id, selected_policy, timestamp):
        calls.append(("policy", client_id, selected_policy, timestamp))
        return original_update_policy(client_id, selected_policy, timestamp)

    context.client_states.update_risk = wrapped_update_risk
    context.client_states.update_policy = wrapped_update_policy

    context.apply_passive_recovery("client-a", "2026-07-16T12:15:00Z")

    assert calls[0][0] == "risk"
    assert calls[1][0] == "policy"
    assert state.risk_score == pytest.approx(40.96)
    assert state.selected_policy == "restricted"


def test_recovery_does_not_touch_visibility_enforcement():
    class TrackingVisibilityEngine:
        def __init__(self):
            self.calls = 0

        def plan_actions(self, *args, **kwargs):
            self.calls += 1
            return []

    tracking_visibility_engine = TrackingVisibilityEngine()
    context = RuntimeContext(visibility_engine=tracking_visibility_engine)
    state = _make_recoverable_state(context)

    context.apply_passive_recovery("client-a", "2026-07-16T12:05:00Z")

    assert tracking_visibility_engine.calls == 0
    assert state.risk_score == pytest.approx(64.0)
