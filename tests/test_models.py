from src.core.models import (
    ClientState,
    NormalizedFeatureSet,
    PolicyDecision,
    ReconObservation,
    RiskDecision,
    VisibilityAction,
)


def test_dataclasses_instantiate_correctly():
    observation = ReconObservation(
        client_id="client-a",
        timestamp="2026-07-16T12:00:00Z",
        protocol="http",
    )
    features = NormalizedFeatureSet(
        client_id="client-a",
        timestamp="2026-07-16T12:00:01Z",
        extractor_name="web",
    )
    risk_decision = RiskDecision(
        client_id="client-a",
        risk_score=12.5,
        timestamp="2026-07-16T12:00:02Z",
    )
    policy_decision = PolicyDecision(
        client_id="client-a",
        previous_policy="normal",
        selected_policy="low_risk",
        reason="threshold",
        timestamp="2026-07-16T12:00:03Z",
    )
    action = VisibilityAction(
        client_id="client-a",
        action_type="hide",
        target_resource="/",
        timestamp="2026-07-16T12:00:04Z",
    )
    state = ClientState(client_id="client-a")

    assert observation.protocol == "http"
    assert features.behavior_features == {}
    assert features.temporal_features == {}
    assert features.context_features is None
    assert risk_decision.risk_score == 12.5
    assert policy_decision.selected_policy == "low_risk"
    assert action.parameters == {}
    assert state.risk_score == 0.0
    assert state.previous_policy == "normal"
    assert state.selected_policy == "normal"


def test_default_values_are_independent():
    first_features = NormalizedFeatureSet(
        client_id="one",
        timestamp="t1",
        extractor_name="web",
    )
    second_features = NormalizedFeatureSet(
        client_id="two",
        timestamp="t2",
        extractor_name="web",
    )
    first_action = VisibilityAction(
        client_id="one",
        action_type="delay",
        target_resource="/a",
        timestamp="t1",
    )
    second_action = VisibilityAction(
        client_id="two",
        action_type="delay",
        target_resource="/b",
        timestamp="t2",
    )

    first_features.behavior_features["x"] = 1.0
    first_action.parameters["delay_ms"] = 250

    assert second_features.behavior_features == {}
    assert second_action.parameters == {}
