from __future__ import annotations

from src.core.models import ClientState, ReconObservation
from src.features.web_feature_extractor import WebFeatureExtractor


def _observation(metadata, timestamp, client_id="client-a"):
    return ReconObservation(
        client_id=client_id,
        timestamp=timestamp,
        protocol="http",
        raw_event_metadata=metadata,
    )


def _extractor(**kwargs):
    return WebFeatureExtractor(**kwargs)


def _base_metadata(path, *, method="GET", service_name="real_web", status_code=200, **extra):
    metadata = {
        "observation_source": "http_service",
        "method": method,
        "path": path,
        "status_code": status_code,
        "service_name": service_name,
    }
    metadata.update(extra)
    return metadata


def test_first_qualifying_resource_observation_does_not_count():
    extractor = _extractor(repeated_verification_threshold=2.0)
    state = ClientState(client_id="client-a")

    features = extractor.extract(_observation(_base_metadata("/admin"), "2026-07-16T12:00:00Z"), state)

    assert features.temporal_features["repeated_verification"] == 0.0
    assert extractor._client_states["client-a"].discovered_resource_identities == {("real_web", "/admin")}
    assert extractor._client_states["client-a"].verification_events == []


def test_same_round_duplicate_requests_do_not_count():
    extractor = _extractor(repeated_verification_threshold=2.0)
    state = ClientState(client_id="client-a")

    extractor.extract(_observation(_base_metadata("/admin"), "2026-07-16T12:00:00Z"), state)
    features = extractor.extract(_observation(_base_metadata("/admin"), "2026-07-16T12:00:01Z"), state)

    tracking_state = extractor._client_states["client-a"]
    assert features.temporal_features["repeated_verification"] == 0.0
    assert tracking_state.active_round is not None
    assert tracking_state.active_round.counted_as_verification is False


def test_same_round_get_then_head_does_not_count():
    extractor = _extractor(repeated_verification_threshold=2.0)
    state = ClientState(client_id="client-a")

    extractor.extract(_observation(_base_metadata("/admin", method="GET"), "2026-07-16T12:00:00Z"), state)
    features = extractor.extract(_observation(_base_metadata("/admin", method="HEAD"), "2026-07-16T12:00:01Z"), state)

    assert features.temporal_features["repeated_verification"] == 0.0


def test_later_round_revisit_counts_once():
    extractor = _extractor(repeated_verification_threshold=2.0)
    state = ClientState(client_id="client-a")

    extractor.extract(_observation(_base_metadata("/admin"), "2026-07-16T12:00:00Z"), state)
    features = extractor.extract(_observation(_base_metadata("/admin"), "2026-07-16T12:00:31Z"), state)

    assert features.temporal_features["repeated_verification"] == 0.5


def test_get_then_later_round_head_counts():
    extractor = _extractor(repeated_verification_threshold=2.0)
    state = ClientState(client_id="client-a")

    extractor.extract(_observation(_base_metadata("/admin", method="GET"), "2026-07-16T12:00:00Z"), state)
    features = extractor.extract(_observation(_base_metadata("/admin", method="HEAD"), "2026-07-16T12:00:31Z"), state)

    assert features.temporal_features["repeated_verification"] == 0.5


def test_multiple_repeated_resources_in_one_later_round_count_once():
    extractor = _extractor(repeated_verification_threshold=2.0)
    state = ClientState(client_id="client-a")

    extractor.extract(_observation(_base_metadata("/admin"), "2026-07-16T12:00:00Z"), state)
    extractor.extract(_observation(_base_metadata("/robots.txt"), "2026-07-16T12:00:01Z"), state)
    features = extractor.extract(_observation(_base_metadata("/admin"), "2026-07-16T12:00:32Z"), state)
    features = extractor.extract(_observation(_base_metadata("/robots.txt"), "2026-07-16T12:00:33Z"), state)

    assert features.temporal_features["repeated_verification"] == 0.5


def test_same_resource_revisited_in_two_later_rounds_counts_twice():
    extractor = _extractor(repeated_verification_threshold=2.0)
    state = ClientState(client_id="client-a")

    extractor.extract(_observation(_base_metadata("/admin"), "2026-07-16T12:00:00Z"), state)
    extractor.extract(_observation(_base_metadata("/admin"), "2026-07-16T12:00:31Z"), state)
    features = extractor.extract(_observation(_base_metadata("/admin"), "2026-07-16T12:01:02Z"), state)

    assert features.temporal_features["repeated_verification"] == 1.0


def test_normalization_uses_methodology_maximum_five():
    extractor = _extractor(repeated_verification_threshold=5.0)
    state = ClientState(client_id="client-a")

    extractor.extract(_observation(_base_metadata("/admin"), "2026-07-16T12:00:00Z"), state)
    features = extractor.extract(_observation(_base_metadata("/admin"), "2026-07-16T12:00:31Z"), state)

    assert features.temporal_features["repeated_verification"] == 0.2


def test_normalization_uses_test_profile_maximum_two():
    extractor = _extractor(repeated_verification_threshold=2.0)
    state = ClientState(client_id="client-a")

    extractor.extract(_observation(_base_metadata("/admin"), "2026-07-16T12:00:00Z"), state)
    features = extractor.extract(_observation(_base_metadata("/admin"), "2026-07-16T12:00:31Z"), state)

    assert features.temporal_features["repeated_verification"] == 0.5


def test_saturation_beyond_maximum():
    extractor = _extractor(repeated_verification_threshold=2.0)
    state = ClientState(client_id="client-a")

    timestamps = [
        "2026-07-16T12:00:00Z",
        "2026-07-16T12:00:31Z",
        "2026-07-16T12:01:02Z",
        "2026-07-16T12:01:33Z",
    ]
    for timestamp in timestamps:
        extractor.extract(_observation(_base_metadata("/admin"), timestamp), state)

    features = extractor.extract(_observation(_base_metadata("/admin"), "2026-07-16T12:02:04Z"), state)

    assert features.temporal_features["repeated_verification"] == 1.0


def test_same_path_on_different_services_uses_service_aware_identity():
    extractor = _extractor(repeated_verification_threshold=2.0)
    state = ClientState(client_id="client-a")

    extractor.extract(_observation(_base_metadata("/admin", service_name="real_web"), "2026-07-16T12:00:00Z"), state)
    features = extractor.extract(_observation(_base_metadata("/admin", service_name="decoy_web"), "2026-07-16T12:00:31Z"), state)

    assert features.temporal_features["repeated_verification"] == 0.0


def test_missing_service_name_is_deterministic():
    extractor = _extractor(repeated_verification_threshold=2.0)
    state = ClientState(client_id="client-a")

    extractor.extract(
        _observation({"observation_source": "http_service", "method": "GET", "path": "/admin", "status_code": 200}, "2026-07-16T12:00:00Z"),
        state,
    )
    features = extractor.extract(
        _observation({"observation_source": "http_service", "method": "GET", "path": "/admin", "status_code": 200}, "2026-07-16T12:00:31Z"),
        state,
    )

    assert features.temporal_features["repeated_verification"] == 0.5


def test_root_get_does_not_qualify():
    extractor = _extractor()
    state = ClientState(client_id="client-a")

    features = extractor.extract(_observation(_base_metadata("/"), "2026-07-16T12:00:00Z"), state)

    assert features.temporal_features["repeated_verification"] == 0.0
    assert extractor._client_states["client-a"].active_round is None


def test_static_resource_exclusions_do_not_qualify():
    extractor = _extractor()
    state = ClientState(client_id="client-a")

    for path in ("/favicon.ico", "/css/site.css", "/js/app.js", "/images/logo.png", "/fonts/font.woff"):
        features = extractor.extract(_observation(_base_metadata(path), "2026-07-16T12:00:00Z"), state)
        assert features.temporal_features["repeated_verification"] == 0.0


def test_external_round_ids_do_not_affect_counting():
    extractor = _extractor(repeated_verification_threshold=2.0)
    state = ClientState(client_id="client-a")

    extractor.extract(
        _observation(_base_metadata("/admin", external_round_id="round-a"), "2026-07-16T12:00:00Z"),
        state,
    )
    features = extractor.extract(
        _observation(_base_metadata("/admin", external_round_id="round-b"), "2026-07-16T12:00:31Z"),
        state,
    )

    assert features.temporal_features["repeated_verification"] == 0.5


def test_temporal_history_boundary_is_inclusive_at_600_seconds():
    extractor = _extractor(repeated_verification_threshold=5.0)
    state = ClientState(client_id="client-a")

    extractor.extract(_observation(_base_metadata("/admin"), "2026-07-16T12:00:00Z"), state)
    extractor.extract(_observation(_base_metadata("/admin"), "2026-07-16T12:00:31Z"), state)
    extractor.extract(_observation(_base_metadata("/public"), "2026-07-16T12:10:31Z"), state)
    features = extractor.extract(_observation(_base_metadata("/public2"), "2026-07-16T12:10:31Z"), state)

    assert features.temporal_features["repeated_verification"] == 0.2


def test_temporal_history_just_outside_boundary_expires_events():
    extractor = _extractor(repeated_verification_threshold=5.0)
    state = ClientState(client_id="client-a")

    extractor.extract(_observation(_base_metadata("/admin"), "2026-07-16T12:00:00Z"), state)
    extractor.extract(_observation(_base_metadata("/admin"), "2026-07-16T12:00:31Z"), state)
    extractor.extract(_observation(_base_metadata("/public"), "2026-07-16T12:10:31Z"), state)
    features = extractor.extract(_observation(_base_metadata("/public2"), "2026-07-16T12:10:31.001000Z"), state)

    assert features.temporal_features["repeated_verification"] == 0.0


def test_out_of_order_observations_recompute_deterministically():
    extractor = _extractor(repeated_verification_threshold=2.0)
    state = ClientState(client_id="client-a")

    ordered = [
        _observation(_base_metadata("/admin"), "2026-07-16T12:00:00Z"),
        _observation(_base_metadata("/admin"), "2026-07-16T12:00:31Z"),
    ]
    out_of_order = list(reversed(ordered))

    ordered_extractor = _extractor(repeated_verification_threshold=2.0)
    ordered_state = ClientState(client_id="client-a")
    for observation in ordered:
        ordered_extractor.extract(observation, ordered_state)

    for observation in out_of_order:
        extractor.extract(observation, state)

    assert extractor.extract(_observation(_base_metadata("/admin"), "2026-07-16T12:01:02Z"), state).temporal_features[
        "repeated_verification"
    ] == ordered_extractor.extract(
        _observation(_base_metadata("/admin"), "2026-07-16T12:01:02Z"),
        ordered_state,
    ).temporal_features["repeated_verification"]


def test_client_isolation_keeps_discovery_state_separate():
    extractor = _extractor(repeated_verification_threshold=2.0)
    client_a = ClientState(client_id="client-a")
    client_b = ClientState(client_id="client-b")

    extractor.extract(_observation(_base_metadata("/admin"), "2026-07-16T12:00:00Z", client_id="client-a"), client_a)
    extractor.extract(_observation(_base_metadata("/admin"), "2026-07-16T12:00:31Z", client_id="client-b"), client_b)

    assert extractor._client_states["client-a"].verification_events == []
    assert extractor._client_states["client-b"].verification_events == []

