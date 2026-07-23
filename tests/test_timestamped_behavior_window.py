from __future__ import annotations

import pytest
from datetime import timezone

from src.core.models import ClientState, ReconObservation
from src.features.web_feature_extractor import WebFeatureExtractor


def _observation(metadata, timestamp, client_id="client-a"):
    return ReconObservation(
        client_id=client_id,
        timestamp=timestamp,
        protocol="http",
        raw_event_metadata=metadata,
    )


def test_behavior_window_retains_events_exactly_sixty_seconds_old():
    extractor = WebFeatureExtractor(
        behavior_window_seconds=60,
        sensitive_path_threshold=1.0,
        directory_enum_unique_threshold=2.0,
        ratio404_min_requests=1,
    )
    state = ClientState(client_id="client-a")

    extractor.extract(_observation({"method": "GET", "path": "/admin", "status_code": 200}, "2026-07-16T12:00:00Z"), state)
    features = extractor.extract(
        _observation({"method": "GET", "path": "/", "status_code": 200}, "2026-07-16T12:01:00Z"),
        state,
    )

    assert features.behavior_features["sensitive_path"] == 1.0
    assert features.behavior_features["directory_enum"] == 0.5


def test_behavior_window_expires_events_older_than_sixty_seconds():
    extractor = WebFeatureExtractor(
        behavior_window_seconds=60,
        sensitive_path_threshold=1.0,
        directory_enum_unique_threshold=4.0,
        ratio404_min_requests=1,
    )
    state = ClientState(client_id="client-a")

    extractor.extract(_observation({"method": "GET", "path": "/admin", "status_code": 200}, "2026-07-16T12:00:00Z"), state)
    extractor.extract(_observation({"method": "GET", "path": "/public", "status_code": 200}, "2026-07-16T12:00:30Z"), state)
    features = extractor.extract(
        _observation({"method": "GET", "path": "/next", "status_code": 200}, "2026-07-16T12:01:01Z"),
        state,
    )

    assert features.behavior_features["sensitive_path"] == 0.0
    assert features.behavior_features["directory_enum"] == 0.5


def test_behavior_window_handles_out_of_order_observations_by_timestamp():
    extractor = WebFeatureExtractor(
        behavior_window_seconds=60,
        directory_enum_unique_threshold=2.0,
        ratio404_min_requests=1,
    )
    state = ClientState(client_id="client-a")

    extractor.extract(_observation({"method": "GET", "path": "/future", "status_code": 200}, "2026-07-16T12:01:10Z"), state)
    older_features = extractor.extract(
        _observation({"method": "GET", "path": "/past", "status_code": 200}, "2026-07-16T12:00:30Z"),
        state,
    )

    assert older_features.behavior_features["directory_enum"] == 0.5


def test_naive_timestamps_are_treated_as_utc():
    extractor = WebFeatureExtractor(behavior_window_seconds=60)
    state = ClientState(client_id="client-a")

    extractor.extract(
        _observation({"method": "GET", "path": "/", "status_code": 200}, "2026-07-16T12:00:00"),
        state,
    )

    tracking_state = extractor._client_states["client-a"]
    assert tracking_state.behavior_events[0].timestamp.tzinfo == timezone.utc


def test_malformed_timestamps_raise_a_clear_error():
    extractor = WebFeatureExtractor()
    state = ClientState(client_id="client-a")

    with pytest.raises(ValueError, match="invalid observation timestamp"):
        extractor.extract(
            _observation({"method": "GET", "path": "/", "status_code": 200}, "not-a-timestamp"),
            state,
        )
