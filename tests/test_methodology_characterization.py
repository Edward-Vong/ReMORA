from __future__ import annotations

import pytest

from src.core.models import ClientState, ReconObservation, RiskDecision
from src.features.web_feature_extractor import WebFeatureExtractor
from src.policy.policy_engine import ThresholdPolicyEngine
from src.risk.decay import RiskDecayEngine
from src.runtime import RuntimeContext


def _observation(metadata, client_id="client-a", timestamp="2026-07-16T12:00:00Z"):
    return ReconObservation(
        client_id=client_id,
        timestamp=timestamp,
        protocol="http",
        raw_event_metadata=metadata,
    )


def test_current_directory_enumeration_uses_a_timestamped_rolling_window():
    extractor = WebFeatureExtractor(
        behavior_window_seconds=60,
        directory_enum_unique_threshold=4.0,
        directory_enum_window_size=3,
    )
    state = ClientState(client_id="client-a")

    extractor.extract(_observation({"method": "GET", "path": "/a", "status_code": 200}, timestamp="2026-07-16T12:00:00Z"), state)
    extractor.extract(_observation({"method": "GET", "path": "/b", "status_code": 200}, timestamp="2026-07-16T12:00:30Z"), state)
    extractor.extract(_observation({"method": "GET", "path": "/c", "status_code": 200}, timestamp="2026-07-16T12:00:59Z"), state)
    extractor.extract(_observation({"method": "GET", "path": "/d", "status_code": 200}, timestamp="2026-07-16T12:01:01Z"), state)

    tracking_state = extractor._client_states["client-a"]
    assert list(tracking_state.recent_paths) == ["/b", "/c", "/d"]
    assert extractor.extract(
        _observation({"method": "GET", "path": "/e", "status_code": 200}, timestamp="2026-07-16T12:01:01Z"),
        state,
    ).behavior_features["directory_enum"] == 1.0


def test_current_ratio404_stays_zero_until_minimum_requests_then_reflects_observed_404_ratio():
    extractor = WebFeatureExtractor(ratio404_min_requests=3)
    state = ClientState(client_id="client-a")

    extractor.extract(_observation({"method": "GET", "path": "/", "status_code": 200}), state)
    extractor.extract(_observation({"method": "GET", "path": "/missing-a", "status_code": 404}), state)
    before_threshold = extractor.extract(
        _observation({"method": "GET", "path": "/missing-b", "status_code": 404}),
        state,
    )

    assert before_threshold.behavior_features["ratio404"] == 2.0 / 3.0
    assert before_threshold.behavior_features["ratio404"] > 0.0


def test_current_continued_probing_requires_prior_deception_metadata():
    extractor = WebFeatureExtractor()
    state = ClientState(client_id="client-a")

    first = extractor.extract(
        _observation(
            {
                "method": "GET",
                "path": "/",
                "status_code": 200,
                "response_source": "decoy",
                "deception_metadata": {"service_role": "decoy"},
            },
            timestamp="2026-07-16T12:00:00Z",
        ),
        state,
    )
    second = extractor.extract(_observation({"method": "GET", "path": "/next", "status_code": 200}, timestamp="2026-07-16T12:00:31Z"), state)

    assert first.temporal_features["continued_probing"] == 0.0
    assert second.temporal_features["continued_probing"] > 0.0


def test_current_repeated_verification_accumulates_on_repeated_suspicious_paths():
    extractor = WebFeatureExtractor(repeated_verification_threshold=2.0)
    state = ClientState(client_id="client-a")

    first = extractor.extract(
        _observation({"method": "GET", "path": "/admin", "status_code": 404}, timestamp="2026-07-16T12:00:00Z"),
        state,
    )
    second = extractor.extract(
        _observation({"method": "GET", "path": "/admin", "status_code": 404}, timestamp="2026-07-16T12:00:31Z"),
        state,
    )

    assert first.temporal_features["repeated_verification"] == 0.0
    assert second.temporal_features["repeated_verification"] > first.temporal_features["repeated_verification"]


def test_current_policy_thresholds_map_exactly():
    engine = ThresholdPolicyEngine()
    state = ClientState(client_id="client-a", previous_policy="restricted")

    expectations = {
        0.0: "normal",
        19.0: "normal",
        20.0: "low_risk",
        39.0: "low_risk",
        40.0: "restricted",
        59.0: "restricted",
        60.0: "high_risk",
        79.0: "high_risk",
        80.0: "deceptive",
        100.0: "deceptive",
    }

    for score, expected_policy in expectations.items():
        decision = engine.select_policy(
            RiskDecision(
                client_id="client-a",
                risk_score=score,
                timestamp="2026-07-16T12:00:00Z",
            ),
            state,
        )
        assert decision.selected_policy == expected_policy


def test_current_risk_decay_and_policy_recovery_are_passive_and_gradual():
    context = RuntimeContext()
    state = context.get_client_state("client-a")
    state.risk_score = 80.0
    state.selected_policy = "deceptive"
    state.previous_policy = "high_risk"
    state.last_observation_timestamp = "2026-07-16T12:00:00Z"
    state.metadata["observation_count"] = 4
    state.metadata["last_qualifying_recon_timestamp"] = "2026-07-16T12:00:00Z"

    engine = RiskDecayEngine()
    no_recovery = engine.apply(state, "2026-07-16T12:04:00Z")
    recovery = context.apply_passive_recovery("client-a", "2026-07-16T12:15:00Z")

    assert no_recovery.applied is False
    assert recovery.applied is True
    assert recovery.decay_intervals_applied == 3
    assert recovery.recovered_risk_score == pytest.approx(40.96)
    assert recovery.recovered_policy == "high_risk"
    assert context.get_client_state("client-a").risk_score == pytest.approx(40.96)
    assert context.get_client_state("client-a").selected_policy == "high_risk"


def test_current_benign_traffic_without_qualifying_recon_does_not_start_recovery():
    engine = RiskDecayEngine()
    state = ClientState(client_id="client-a")
    state.risk_score = 80.0
    state.selected_policy = "high_risk"
    state.previous_policy = "restricted"
    state.last_observation_timestamp = "2026-07-16T12:00:00Z"
    state.metadata["observation_count"] = 4

    decision = engine.apply(state, "2026-07-16T12:15:00Z")

    assert decision.applied is False
    assert decision.reason == "qualifying reconnaissance unavailable for recovery"
