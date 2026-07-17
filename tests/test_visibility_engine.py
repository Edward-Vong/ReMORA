import pytest

from src.core.models import ClientState, PolicyDecision
from src.policy import PolicyResolver
from src.policy.policy_resolver import VisibilityProfile
from src.visibility import DefaultVisibilityEngine


def _profile(policy: str) -> VisibilityProfile:
    resolver = PolicyResolver()
    decision = PolicyDecision(
        client_id="client-a",
        previous_policy="normal",
        selected_policy=policy,
        reason="test",
        timestamp="2026-07-16T12:00:00Z",
    )
    return resolver.resolve_policy(decision)


def test_normal_produces_no_actions():
    engine = DefaultVisibilityEngine()

    actions = engine.plan_actions(_profile("normal"), ClientState(client_id="client-a"))

    assert actions == []


def test_low_risk_produces_hide_action():
    engine = DefaultVisibilityEngine()

    actions = engine.plan_actions(_profile("low_risk"), ClientState(client_id="client-a"))

    assert len(actions) == 1
    assert actions[0].action_type == "hide"
    assert actions[0].target_resource == "admin"


def test_restricted_produces_hide_and_delay_actions():
    engine = DefaultVisibilityEngine()

    actions = engine.plan_actions(_profile("restricted"), ClientState(client_id="client-a"))

    assert [action.action_type for action in actions] == ["hide", "delay"]
    assert [action.target_resource for action in actions] == ["admin", "unknown_paths"]


def test_high_risk_produces_hide_and_deceive_actions():
    engine = DefaultVisibilityEngine()

    actions = engine.plan_actions(_profile("high_risk"), ClientState(client_id="client-a"))

    assert [action.action_type for action in actions] == ["hide", "deceive", "deceive"]
    assert [action.target_resource for action in actions] == ["admin", "sensitive", "unknown_paths"]


def test_deceptive_produces_canary_and_deceive_actions():
    engine = DefaultVisibilityEngine()

    actions = engine.plan_actions(_profile("deceptive"), ClientState(client_id="client-a"))

    assert [action.action_type for action in actions] == ["canary", "deceive", "deceive"]
    assert [action.target_resource for action in actions] == ["admin", "sensitive", "unknown_paths"]


def test_actions_use_logical_targets_only():
    engine = DefaultVisibilityEngine()

    actions = engine.plan_actions(_profile("restricted"), ClientState(client_id="client-a"))

    for action in actions:
        assert action.target_resource in {"admin", "sensitive", "unknown_paths", "canary"}
        assert ":" not in action.target_resource
        assert "." not in action.target_resource or action.target_resource in {"admin", "sensitive", "unknown_paths", "canary"}
        assert "port" not in action.parameters
        assert "ip" not in action.parameters
        assert "mac" not in action.parameters


def test_unknown_policy_raises_clear_error():
    resolver = PolicyResolver()
    decision = PolicyDecision(
        client_id="client-a",
        previous_policy="normal",
        selected_policy="mystery",
        reason="test",
        timestamp="2026-07-16T12:00:00Z",
    )

    with pytest.raises(ValueError, match="unknown policy level"):
        resolver.resolve_policy(decision)


def test_client_state_is_not_mutated():
    engine = DefaultVisibilityEngine()
    state = ClientState(
        client_id="client-a",
        risk_score=12.5,
        previous_policy="restricted",
        selected_policy="high_risk",
    )

    engine.plan_actions(_profile("high_risk"), state)

    assert state.risk_score == 12.5
    assert state.previous_policy == "restricted"
    assert state.selected_policy == "high_risk"
