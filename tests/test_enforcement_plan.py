from src.http_observations import build_http_observation, convert_http_observation_to_recon_observation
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
        def plan_actions(self, visibility_profile, client_state):
            if visibility_profile.policy == "normal":
                return []
            if visibility_profile.policy == "restricted":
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


def test_noncomparable_enforcement_plan_serializes_visibility_actions():
    class FakeRiskEngine:
        def calculate(self, features, client_state):
            from src.core.models import RiskDecision

            return RiskDecision(
                client_id=client_state.client_id,
                risk_score=75.0,
                timestamp=features.timestamp,
                contributing_features={"behavior_score": 0.75},
            )

    class FakePolicyEngine:
        def select_policy(self, risk_decision, client_state):
            from src.core.models import PolicyDecision

            return PolicyDecision(
                client_id=client_state.client_id,
                previous_policy=client_state.selected_policy,
                selected_policy="restricted",
                reason="test",
                timestamp=risk_decision.timestamp,
            )

    class FakeVisibilityEngine:
        def plan_actions(self, visibility_profile, client_state):
            from src.core.models import VisibilityAction

            if visibility_profile.policy == "restricted":
                return [
                    VisibilityAction(
                        client_id=client_state.client_id,
                        action_type="hide",
                        target_resource="admin",
                        timestamp="2026-07-16T12:00:00Z",
                    )
                ]
            raise ValueError("legacy visibility unavailable")

    context = RuntimeContext(
        risk_engine=FakeRiskEngine(),
        policy_engine=FakePolicyEngine(),
        visibility_engine=FakeVisibilityEngine(),
    )
    observation = convert_http_observation_to_recon_observation(
        build_http_observation(
            client_id="client-a",
            client_ip="client-a",
            timestamp="2026-07-16T12:00:00.000001+00:00",
            method="GET",
            path="/admin",
            status_code=404,
            user_agent="gobuster/3.6",
            service_name="decoy_web",
            response_source="decoy",
            deception_metadata={"service_role": "decoy"},
        )
    )

    result = context.process_recon_observation(
        observation,
        legacy_trust_level="normal",
        legacy_visibility_policy="normal",
    )

    payload = result["calibration_record"].to_dict()
    assert payload["enforcement_plan"]["adaptive_actions"][0]["action_type"] == "hide"
    assert payload["enforcement_plan"]["adaptive_actions"][0]["target_resource"] == "admin"
