import inspect

from src.core.models import ClientState, NormalizedFeatureSet, PolicyDecision, RiskDecision
from src.policy.policy_engine import ThresholdPolicyEngine
from src.risk.risk_engine import DefaultRiskEngine


def _feature_set():
    return NormalizedFeatureSet(
        client_id="client-a",
        timestamp="2026-07-16T12:00:00Z",
        extractor_name="generic",
        behavior_features={"sensitive_path": 1.0, "unknown_behavior": 1.0},
        temporal_features={"repeated_verification": 1.0, "unknown_temporal": 1.0},
        context_features={"context_signal": 0.25},
    )


def test_default_risk_engine_has_a_generic_calculate_contract():
    engine = DefaultRiskEngine()
    signature = inspect.signature(engine.calculate)

    assert list(signature.parameters) == ["features", "client_state"]
    assert signature.parameters["features"].annotation in {inspect._empty, "NormalizedFeatureSet"}
    assert signature.parameters["client_state"].annotation in {inspect._empty, "ClientState"}


def test_default_risk_engine_does_not_mutate_client_state():
    engine = DefaultRiskEngine()
    state = ClientState(
        client_id="client-a",
        risk_score=12.5,
        previous_policy="restricted",
        selected_policy="high_risk",
    )

    decision = engine.calculate(_feature_set(), state)

    assert isinstance(decision, RiskDecision)
    assert state.risk_score == 12.5
    assert state.previous_policy == "restricted"
    assert state.selected_policy == "high_risk"
    assert state.last_observation_timestamp is None
    assert state.last_decision_timestamp is None


def test_risk_engine_output_is_accepted_by_policy_engine():
    risk_engine = DefaultRiskEngine()
    policy_engine = ThresholdPolicyEngine()
    risk_decision = risk_engine.calculate(_feature_set(), ClientState(client_id="client-a"))

    policy_decision = policy_engine.select_policy(risk_decision, ClientState(client_id="client-a"))

    assert isinstance(policy_decision, PolicyDecision)
    assert policy_decision.client_id == "client-a"
    assert policy_decision.selected_policy in {
        "normal",
        "low_risk",
        "restricted",
        "high_risk",
        "deceptive",
    }
