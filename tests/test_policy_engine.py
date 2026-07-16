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
