import math

from src.core.models import ClientState, NormalizedFeatureSet
from src.risk.risk_engine import DefaultRiskEngine


def _feature_set(behavior=None, temporal=None, context=None):
    return NormalizedFeatureSet(
        client_id="client-a",
        timestamp="2026-07-16T12:00:00Z",
        extractor_name="web",
        behavior_features=behavior or {},
        temporal_features=temporal or {},
        context_features=context,
    )


def test_empty_features_produce_zero_risk():
    engine = DefaultRiskEngine()
    decision = engine.calculate(_feature_set(), ClientState(client_id="client-a"))

    assert decision.risk_score == 0.0
    assert decision.contributing_features["behavior_score"] == 0.0
    assert decision.contributing_features["temporal_score"] == 0.0
    assert decision.contributing_features["final_risk_score"] == 0.0


def test_all_behavior_features_at_one_produce_full_behavior_score():
    engine = DefaultRiskEngine()
    decision = engine.calculate(
        _feature_set(
            behavior={
                "sensitive_path": 1.0,
                "directory_enum": 1.0,
                "robots": 1.0,
                "head_options": 1.0,
                "user_agent": 1.0,
                "ratio404": 1.0,
            }
        ),
        ClientState(client_id="client-a"),
    )

    assert math.isclose(decision.contributing_features["behavior_score"], 1.0)
    assert math.isclose(decision.risk_score, 80.0)


def test_all_temporal_features_at_one_produce_full_temporal_score():
    engine = DefaultRiskEngine()
    decision = engine.calculate(
        _feature_set(
            temporal={
                "repeated_verification": 1.0,
                "continued_probing": 1.0,
            }
        ),
        ClientState(client_id="client-a"),
    )

    assert math.isclose(decision.contributing_features["temporal_score"], 1.0)
    assert math.isclose(decision.risk_score, 20.0)


def test_mixed_feature_weights_compute_expected_risk():
    engine = DefaultRiskEngine()
    decision = engine.calculate(
        _feature_set(
            behavior={
                "sensitive_path": 1.0,
                "directory_enum": 0.0,
                "robots": 1.0,
                "head_options": 0.0,
                "user_agent": 0.5,
                "ratio404": 0.25,
            },
            temporal={
                "repeated_verification": 0.5,
                "continued_probing": 0.0,
            },
        ),
        ClientState(client_id="client-a"),
    )

    expected_behavior_score = (
        0.30 * 1.0
        + 0.25 * 0.0
        + 0.05 * 1.0
        + 0.10 * 0.0
        + 0.10 * 0.5
        + 0.20 * 0.25
    ) / (0.30 + 0.25 + 0.05 + 0.10 + 0.10 + 0.20)
    expected_temporal_score = (0.60 * 0.5 + 0.40 * 0.0) / (0.60 + 0.40)
    expected_risk = 100.0 * (0.80 * expected_behavior_score + 0.20 * expected_temporal_score)

    assert math.isclose(decision.contributing_features["behavior_score"], expected_behavior_score)
    assert math.isclose(decision.contributing_features["temporal_score"], expected_temporal_score)
    assert math.isclose(decision.risk_score, expected_risk)


def test_unknown_features_are_ignored_by_default():
    engine = DefaultRiskEngine()
    known_only = engine.calculate(
        _feature_set(
            behavior={"sensitive_path": 1.0},
            temporal={"repeated_verification": 1.0},
        ),
        ClientState(client_id="client-a"),
    )
    with_unknown = engine.calculate(
        _feature_set(
            behavior={
                "sensitive_path": 1.0,
                "unknown_behavior": 1.0,
            },
            temporal={
                "repeated_verification": 1.0,
                "unknown_temporal": 1.0,
            },
        ),
        ClientState(client_id="client-a"),
    )

    assert math.isclose(with_unknown.contributing_features["behavior_score"], 0.30)
    assert math.isclose(with_unknown.contributing_features["temporal_score"], 0.60)
    assert math.isclose(with_unknown.risk_score, known_only.risk_score)


def test_custom_feature_weights_can_include_custom_feature():
    engine = DefaultRiskEngine(
        behavior_feature_weights={
            "custom_flag": 2.0,
        },
        temporal_feature_weights={},
    )
    decision = engine.calculate(
        _feature_set(
            behavior={"custom_flag": 1.0},
        ),
        ClientState(client_id="client-a"),
    )

    assert math.isclose(decision.contributing_features["behavior_score"], 1.0)
    assert math.isclose(decision.risk_score, 80.0)


def test_feature_values_above_one_are_clamped():
    engine = DefaultRiskEngine()
    decision = engine.calculate(
        _feature_set(
            behavior={"sensitive_path": 3.5},
            temporal={"repeated_verification": 0.0},
        ),
        ClientState(client_id="client-a"),
    )

    assert math.isclose(decision.contributing_features["behavior_feature_contributions"]["sensitive_path"], 0.30)
    assert math.isclose(decision.contributing_features["behavior_score"], 0.30)
    assert math.isclose(decision.risk_score, 24.0)


def test_feature_values_below_zero_are_clamped():
    engine = DefaultRiskEngine()
    decision = engine.calculate(
        _feature_set(
            behavior={"sensitive_path": -5.0},
            temporal={"repeated_verification": 0.0},
        ),
        ClientState(client_id="client-a"),
    )

    assert math.isclose(decision.contributing_features["behavior_feature_contributions"]["sensitive_path"], 0.0)
    assert math.isclose(decision.risk_score, 0.0)


def test_final_risk_is_clamped_to_zero_and_hundred():
    engine = DefaultRiskEngine(
        behavior_weight=500.0,
        temporal_weight=500.0,
        context_weight=500.0,
        behavior_feature_weights={"sensitive_path": 1.0},
        temporal_feature_weights={"repeated_verification": 1.0},
        context_feature_weights={"context_signal": 1.0},
    )

    high_decision = engine.calculate(
        _feature_set(
            behavior={"sensitive_path": 1.0},
            temporal={"repeated_verification": 1.0},
            context={"context_signal": 1.0},
        ),
        ClientState(client_id="client-a"),
    )
    low_engine = DefaultRiskEngine(
        behavior_weight=-500.0,
        temporal_weight=-500.0,
        context_weight=-500.0,
        behavior_feature_weights={"sensitive_path": 1.0},
        temporal_feature_weights={"repeated_verification": 1.0},
        context_feature_weights={"context_signal": 1.0},
    )
    low_decision = low_engine.calculate(
        _feature_set(
            behavior={"sensitive_path": 1.0},
            temporal={"repeated_verification": 1.0},
            context={"context_signal": 1.0},
        ),
        ClientState(client_id="client-a"),
    )

    assert high_decision.risk_score == 100.0
    assert low_decision.risk_score == 0.0
