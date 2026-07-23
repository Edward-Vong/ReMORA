import pytest

from src.core.models import ClientState, PolicyDecision, ReconObservation
from src.runtime import RuntimeContext


def test_runtime_context_initializes_all_expected_components():
    context = RuntimeContext()

    assert context.client_states is not None
    assert context.feature_extractor is not None
    assert context.risk_decay_engine is not None
    assert context.policy_resolver is not None
    assert context.risk_engine is not None
    assert context.policy_engine is not None
    assert context.visibility_engine is not None


def test_get_client_state_returns_independent_per_client_state():
    context = RuntimeContext()

    first = context.get_client_state("client-a")
    second = context.get_client_state("client-b")

    assert first.client_id == "client-a"
    assert second.client_id == "client-b"
    assert first is not second


def test_runtime_context_uses_client_state_manager_for_state_creation():
    context = RuntimeContext()

    state = context.get_client_state("client-a")
    same_state = context.client_states.get("client-a")

    assert same_state is state


def test_feature_extractor_does_not_mutate_client_state_through_runtime_context():
    context = RuntimeContext()
    state = context.get_client_state("client-a")
    state.risk_score = 17.5
    state.previous_policy = "restricted"
    state.selected_policy = "high_risk"

    observation = ReconObservation(
        client_id="client-a",
        timestamp="2026-07-16T12:00:00Z",
        protocol="http",
        raw_event_metadata={"method": "GET", "path": "/", "status_code": 200},
    )

    context.extract_features(observation)

    assert state.risk_score == 17.5
    assert state.previous_policy == "restricted"
    assert state.selected_policy == "high_risk"


def test_runtime_context_can_run_observation_to_policy_sequence():
    context = RuntimeContext()
    observation = ReconObservation(
        client_id="client-a",
        timestamp="2026-07-16T12:00:00Z",
        protocol="http",
        raw_event_metadata={
            "method": "GET",
            "path": "/admin",
            "status_code": 404,
            "headers": {"User-Agent": "gobuster/3.6"},
        },
    )

    features = context.extract_features(observation)
    risk_decision = context.score_risk(features)
    policy_decision = context.select_policy(risk_decision)

    assert features.client_id == "client-a"
    assert risk_decision.client_id == "client-a"
    assert policy_decision.client_id == "client-a"
    assert policy_decision.selected_policy in {"normal", "low_risk", "restricted", "high_risk", "deceptive"}


def test_runtime_context_can_run_observation_to_visibility_sequence():
    context = RuntimeContext()
    observation = ReconObservation(
        client_id="client-a",
        timestamp="2026-07-16T12:00:00Z",
        protocol="http",
        raw_event_metadata={
            "method": "GET",
            "path": "/admin",
            "status_code": 404,
            "headers": {"User-Agent": "gobuster/3.6"},
        },
    )

    features = context.extract_features(observation)
    risk_decision = context.score_risk(features)
    policy_decision = context.select_policy(risk_decision)
    actions = context.plan_visibility(policy_decision)

    assert features.client_id == "client-a"
    assert risk_decision.client_id == "client-a"
    assert policy_decision.client_id == "client-a"
    assert isinstance(actions, list)
    for action in actions:
        assert action.client_id == "client-a"
        assert action.action_type in {"hide", "delay", "deceive", "canary"}
        assert action.target_resource in {"admin", "sensitive", "unknown_paths", "canary"}


def test_runtime_context_process_recon_observation_exposes_stage_timings():
    context = RuntimeContext()
    observation = ReconObservation(
        client_id="client-a",
        timestamp="2026-07-16T12:00:00Z",
        protocol="http",
        raw_event_metadata={
            "method": "GET",
            "path": "/admin",
            "status_code": 404,
            "headers": {"User-Agent": "gobuster/3.6"},
        },
    )

    result = context.process_recon_observation(observation)

    assert "stage_timings" in result
    assert result["stage_timings"]["feature_extraction"] >= 0.0
    assert result["stage_timings"]["risk_scoring"] >= 0.0
    assert result["stage_timings"]["total_passive_pipeline"] >= result["stage_timings"]["feature_extraction"]


def test_runtime_context_resolves_policy_to_visibility_profile():
    context = RuntimeContext()
    decision = PolicyDecision(
        client_id="client-a",
        previous_policy="normal",
        selected_policy="deceptive",
        reason="test",
        timestamp="2026-07-16T12:00:00Z",
    )

    profile = context.resolve_policy(decision)

    assert profile.policy == "deceptive"
    assert profile.canary_targets == ("admin",)
    assert profile.deceptive_targets == ("sensitive", "unknown_paths")


def test_runtime_context_state_update_helpers_delegate_to_manager():
    context = RuntimeContext()

    risk_state = context.update_client_risk("client-a", 42.0, "2026-07-16T12:00:00Z")
    policy_state = context.update_client_policy("client-a", "restricted", "2026-07-16T12:01:00Z")

    assert risk_state is policy_state
    assert context.get_client_state("client-a").risk_score == 42.0
    assert context.get_client_state("client-a").selected_policy == "restricted"


def test_runtime_context_applies_passive_recovery_through_client_state_manager():
    context = RuntimeContext()
    state = context.get_client_state("client-a")
    state.risk_score = 80.0
    state.previous_policy = "high_risk"
    state.selected_policy = "deceptive"
    state.last_observation_timestamp = "2026-07-16T12:00:00Z"
    state.metadata["observation_count"] = 4
    state.metadata["last_qualifying_recon_timestamp"] = "2026-07-16T12:00:00Z"

    recovery = context.apply_passive_recovery("client-a", "2026-07-16T12:15:00Z")

    assert recovery.applied is True
    assert recovery.decay_intervals_applied == 3
    assert recovery.recovered_risk_score == pytest.approx(40.96)
    assert recovery.recovered_policy == "high_risk"
    assert context.get_client_state("client-a").risk_score == pytest.approx(40.96)
    assert context.get_client_state("client-a").selected_policy == "high_risk"
    assert context.get_client_state("client-a").previous_policy == "deceptive"
    assert context.get_client_state("client-a").metadata["last_risk_decay_timestamp"] == "2026-07-16T12:15:00Z"
    assert context.get_client_state("client-a").metadata["last_visibility_recovery_timestamp"] == "2026-07-16T12:15:00Z"
    assert context.get_client_state("client-a").metadata["last_recovery_timestamp"] == "2026-07-16T12:15:00Z"


def test_plan_visibility_returns_abstract_actions_without_mutating_client_state():
    context = RuntimeContext()
    state = context.get_client_state("client-a")
    state.risk_score = 11.0
    state.previous_policy = "low_risk"
    state.selected_policy = "restricted"

    observation = ReconObservation(
        client_id="client-a",
        timestamp="2026-07-16T12:00:00Z",
        protocol="http",
        raw_event_metadata={
            "method": "GET",
            "path": "/admin",
            "status_code": 404,
            "headers": {"User-Agent": "gobuster/3.6"},
        },
    )
    features = context.extract_features(observation)
    risk_decision = context.score_risk(features)
    policy_decision = context.select_policy(risk_decision)
    policy_decision = policy_decision.__class__(
        client_id=policy_decision.client_id,
        previous_policy=policy_decision.previous_policy,
        selected_policy="high_risk",
        reason=policy_decision.reason,
        timestamp=policy_decision.timestamp,
    )
    actions = context.plan_visibility(policy_decision)

    assert actions
    assert state.risk_score == 11.0
    assert state.previous_policy == "low_risk"
    assert state.selected_policy == "restricted"
