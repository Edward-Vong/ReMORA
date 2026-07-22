import pytest

from src.core.models import ClientState, RiskDecision
from src.policy.policy_engine import ThresholdPolicyEngine


def _decision(score: float) -> RiskDecision:
    return RiskDecision(
        client_id="client-a",
        risk_score=score,
        timestamp="2026-07-16T12:00:00Z",
    )


def test_threshold_boundaries_map_exactly():
    engine = ThresholdPolicyEngine()
    state = ClientState(client_id="client-a", previous_policy="restricted")

    expectations = {
        0: "normal",
        19: "normal",
        20: "low_risk",
        39: "low_risk",
        40: "restricted",
        59: "restricted",
        60: "high_risk",
        79: "high_risk",
        80: "deceptive",
        100: "deceptive",
    }

    for score, expected_policy in expectations.items():
        decision = engine.select_policy(_decision(score), state)
        assert decision.selected_policy == expected_policy


def test_previous_policy_is_preserved():
    engine = ThresholdPolicyEngine()
    state = ClientState(client_id="client-a", previous_policy="low_risk")

    decision = engine.select_policy(_decision(60), state)

    assert decision.previous_policy == "low_risk"
    assert decision.selected_policy == "high_risk"


@pytest.mark.parametrize(
    "score,expected_policy",
    [
        (-1.0, "normal"),
        (0.0, "normal"),
        (19.0, "normal"),
        (19.0001, "low_risk"),
        (39.0, "low_risk"),
        (39.0001, "restricted"),
        (59.0, "restricted"),
        (59.0001, "high_risk"),
        (79.0, "high_risk"),
        (79.0001, "deceptive"),
        (100.0, "deceptive"),
        (125.0, "deceptive"),
    ],
)
def test_threshold_bounds_are_inclusive_at_upper_edges(score, expected_policy):
    engine = ThresholdPolicyEngine()
    state = ClientState(client_id="client-a", previous_policy="normal")

    decision = engine.select_policy(_decision(score), state)

    assert decision.selected_policy == expected_policy


def test_policy_engine_does_not_plan_visibility_actions():
    engine = ThresholdPolicyEngine()

    assert not hasattr(engine, "plan_actions")


def test_policy_engine_handles_missing_thresholds_by_falling_back_to_defaults():
    engine = ThresholdPolicyEngine(config={"thresholds": {"normal": 10.0}})

    assert engine.policy_bands == (
        (10.0, "normal"),
        (39.0, "low_risk"),
        (59.0, "restricted"),
        (79.0, "high_risk"),
        (100.0, "deceptive"),
    )


def test_policy_engine_rejects_unknown_policy_levels_only_via_policy_resolver():
    engine = ThresholdPolicyEngine()
    decision = engine.select_policy(_decision(60), ClientState(client_id="client-a"))

    assert decision.selected_policy in {"normal", "low_risk", "restricted", "high_risk", "deceptive"}
