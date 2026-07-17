from src.core.models import PolicyDecision, VisibilityAction
from src.runtime import RuntimeContext
from src.runtime.enforcement_plan import (
    AdaptiveEnforcementPlan,
    build_adaptive_enforcement_plan,
    summarize_visibility_actions,
)


def _actions(client_id="client-a"):
    return [
        VisibilityAction(
            client_id=client_id,
            action_type="hide",
            target_resource="admin",
            timestamp="2026-07-16T12:00:00Z",
            parameters={"policy": "normal"},
        ),
        VisibilityAction(
            client_id=client_id,
            action_type="delay",
            target_resource="unknown_paths",
            timestamp="2026-07-16T12:00:00Z",
            parameters={"policy": "normal"},
        ),
    ]


def test_action_summary_and_plan_match_when_actions_are_equal():
    actions = _actions()
    summary = summarize_visibility_actions(actions)
    plan = build_adaptive_enforcement_plan(
        client_id="client-a",
        timestamp="2026-07-16T12:00:00Z",
        legacy_policy="normal",
        adaptive_policy="normal",
        legacy_actions=actions,
        adaptive_actions=actions,
    )

    assert isinstance(plan, AdaptiveEnforcementPlan)
    assert summary[0]["action_type"] == "hide"
    assert summary[0]["target_resource"] == "admin"
    assert plan.would_change_enforcement is False
    assert plan.reason == "adaptive enforcement plan matches legacy plan"
    assert plan.legacy_target == "admin"
    assert plan.legacy_action == "hide"
    assert plan.to_dict()["adaptive_actions"][1]["target_resource"] == "unknown_paths"


def test_action_summary_marks_changes_when_actions_differ():
    legacy_actions = [_actions()[0]]
    adaptive_actions = _actions()

    plan = build_adaptive_enforcement_plan(
        client_id="client-a",
        timestamp="2026-07-16T12:00:00Z",
        legacy_policy="normal",
        adaptive_policy="restricted",
        legacy_actions=legacy_actions,
        adaptive_actions=adaptive_actions,
    )

    assert plan.would_change_enforcement is True
    assert plan.reason == "adaptive enforcement plan differs from legacy plan"


def test_runtime_context_plan_enforcement_is_safe_for_unknown_policies():
    class FakeVisibilityEngine:
        def plan_actions(self, policy_decision, client_state):
            if policy_decision.selected_policy == "normal":
                return []
            if policy_decision.selected_policy == "restricted":
                return _actions(client_state.client_id)
            raise ValueError("unknown policy")

    context = RuntimeContext(visibility_engine=FakeVisibilityEngine())
    policy_decision = PolicyDecision(
        client_id="client-a",
        previous_policy="normal",
        selected_policy="mystery",
        reason="test",
        timestamp="2026-07-16T12:00:00Z",
    )

    plan = context.plan_enforcement(
        policy_decision,
        legacy_visibility_policy="normal",
        client_id="client-a",
    )

    assert plan.would_change_enforcement is False
    assert "not comparable" in plan.reason
    assert plan.adaptive_actions == tuple()

