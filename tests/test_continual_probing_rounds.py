from __future__ import annotations

from datetime import timedelta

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


def _base_metadata(path, *, method="GET", status_code=200, service_name="real_web", **extra):
    metadata = {
        "observation_source": "http_service",
        "method": method,
        "path": path,
        "status_code": status_code,
        "service_name": service_name,
    }
    metadata.update(extra)
    return metadata


def test_observable_deception_activates_explicit_deception_state():
    extractor = _extractor(continued_probing_threshold=2.0)
    state = ClientState(client_id="client-a")

    extractor.extract(
        _observation(
            _base_metadata(
                "/",
                response_source="decoy",
                deception_metadata={"service_role": "decoy"},
            ),
            "2026-07-16T12:00:00Z",
        ),
        state,
    )

    tracking_state = extractor._client_states["client-a"]
    assert tracking_state.deception_active is True
    assert tracking_state.deception_activated_at is not None
    assert tracking_state.most_recent_deceptive_resource == ("real_web", "/")
    assert tracking_state.deception_expires_at == tracking_state.deception_activated_at + timedelta(seconds=600)


def test_planning_only_visibility_action_does_not_activate_deception_state():
    extractor = _extractor(continued_probing_threshold=2.0)
    state = ClientState(client_id="client-a")

    features = extractor.extract(
        _observation(
            _base_metadata(
                "/",
                visibility_action="canary",
            ),
            "2026-07-16T12:00:00Z",
        ),
        state,
    )

    tracking_state = extractor._client_states["client-a"]
    assert features.temporal_features["continued_probing"] == 0.0
    assert tracking_state.deception_active is False
    assert tracking_state.deception_activated_at is None


def test_first_deceptive_round_does_not_count_continual_probing():
    extractor = _extractor(continued_probing_threshold=2.0)
    state = ClientState(client_id="client-a")

    first = extractor.extract(
        _observation(
            _base_metadata(
                "/admin",
                response_source="decoy",
                deception_metadata={"service_role": "decoy"},
            ),
            "2026-07-16T12:00:00Z",
        ),
        state,
    )
    second = extractor.extract(
        _observation(_base_metadata("/admin"), "2026-07-16T12:00:01Z"),
        state,
    )

    assert first.temporal_features["continued_probing"] == 0.0
    assert second.temporal_features["continued_probing"] == 0.0


def test_later_qualifying_round_after_deception_counts_once():
    extractor = _extractor(continued_probing_threshold=2.0)
    state = ClientState(client_id="client-a")

    extractor.extract(
        _observation(
            _base_metadata(
                "/",
                response_source="decoy",
                deception_metadata={"service_role": "decoy"},
            ),
            "2026-07-16T12:00:00Z",
        ),
        state,
    )
    features = extractor.extract(
        _observation(_base_metadata("/admin"), "2026-07-16T12:00:31Z"),
        state,
    )

    assert features.temporal_features["continued_probing"] == 0.5


def test_multiple_qualifying_requests_in_one_round_count_once():
    extractor = _extractor(continued_probing_threshold=2.0)
    state = ClientState(client_id="client-a")

    extractor.extract(
        _observation(
            _base_metadata(
                "/",
                response_source="decoy",
                deception_metadata={"service_role": "decoy"},
            ),
            "2026-07-16T12:00:00Z",
        ),
        state,
    )
    extractor.extract(_observation(_base_metadata("/admin"), "2026-07-16T12:00:31Z"), state)
    features = extractor.extract(_observation(_base_metadata("/admin/again"), "2026-07-16T12:00:32Z"), state)

    assert features.temporal_features["continued_probing"] == 0.5


def test_multiple_rounds_after_deception_count_separately():
    extractor = _extractor(continued_probing_threshold=2.0)
    state = ClientState(client_id="client-a")

    extractor.extract(
        _observation(
            _base_metadata(
                "/",
                response_source="decoy",
                deception_metadata={"service_role": "decoy"},
            ),
            "2026-07-16T12:00:00Z",
        ),
        state,
    )
    extractor.extract(_observation(_base_metadata("/admin"), "2026-07-16T12:00:31Z"), state)
    features = extractor.extract(_observation(_base_metadata("/admin/next"), "2026-07-16T12:01:02Z"), state)

    assert features.temporal_features["continued_probing"] == 1.0


def test_continual_probing_expires_after_temporal_history_window():
    extractor = _extractor(continued_probing_threshold=2.0)
    state = ClientState(client_id="client-a")

    extractor.extract(
        _observation(
            _base_metadata(
                "/",
                response_source="decoy",
                deception_metadata={"service_role": "decoy"},
            ),
            "2026-07-16T12:00:00Z",
        ),
        state,
    )
    features = extractor.extract(
        _observation(_base_metadata("/admin"), "2026-07-16T12:10:31Z"),
        state,
    )

    assert features.temporal_features["continued_probing"] == 0.0


def test_client_isolation_keeps_deception_state_separate():
    extractor = _extractor(continued_probing_threshold=2.0)
    client_a = ClientState(client_id="client-a")
    client_b = ClientState(client_id="client-b")

    extractor.extract(
        _observation(
            _base_metadata(
                "/",
                response_source="decoy",
                deception_metadata={"service_role": "decoy"},
            ),
            "2026-07-16T12:00:00Z",
            client_id="client-a",
        ),
        client_a,
    )
    features_b = extractor.extract(
        _observation(_base_metadata("/admin"), "2026-07-16T12:00:31Z", client_id="client-b"),
        client_b,
    )

    assert features_b.temporal_features["continued_probing"] == 0.0
    assert extractor._client_states["client-a"].deception_active is True
    assert extractor._client_states["client-b"].deception_active is False


def test_out_of_order_observations_recompute_deterministically():
    ordered = [
        _observation(
            _base_metadata(
                "/",
                response_source="decoy",
                deception_metadata={"service_role": "decoy"},
            ),
            "2026-07-16T12:00:00Z",
        ),
        _observation(_base_metadata("/admin"), "2026-07-16T12:00:31Z"),
        _observation(_base_metadata("/admin/next"), "2026-07-16T12:01:02Z"),
    ]
    out_of_order = list(reversed(ordered))

    ordered_extractor = _extractor(continued_probing_threshold=2.0)
    ordered_state = ClientState(client_id="client-a")
    for observation in ordered:
        ordered_extractor.extract(observation, ordered_state)

    extractor = _extractor(continued_probing_threshold=2.0)
    state = ClientState(client_id="client-a")
    for observation in out_of_order:
        extractor.extract(observation, state)

    assert extractor.extract(_observation(_base_metadata("/admin/again"), "2026-07-16T12:01:33Z"), state).temporal_features[
        "continued_probing"
    ] == ordered_extractor.extract(
        _observation(_base_metadata("/admin/again"), "2026-07-16T12:01:33Z"),
        ordered_state,
    ).temporal_features["continued_probing"]


def test_continual_probing_and_repeated_verification_can_count_same_round():
    extractor = _extractor(repeated_verification_threshold=2.0, continued_probing_threshold=2.0)
    state = ClientState(client_id="client-a")

    extractor.extract(
        _observation(
            _base_metadata(
                "/admin",
                response_source="decoy",
                deception_metadata={"service_role": "decoy"},
            ),
            "2026-07-16T12:00:00Z",
        ),
        state,
    )
    features = extractor.extract(_observation(_base_metadata("/admin"), "2026-07-16T12:00:31Z"), state)

    assert features.temporal_features["repeated_verification"] == 0.5
    assert features.temporal_features["continued_probing"] == 0.5


def test_static_resource_exclusions_do_not_trigger_continual_probing():
    extractor = _extractor(continued_probing_threshold=2.0)
    state = ClientState(client_id="client-a")

    extractor.extract(
        _observation(
            _base_metadata(
                "/favicon.ico",
                response_source="decoy",
                deception_metadata={"service_role": "decoy"},
            ),
            "2026-07-16T12:00:00Z",
        ),
        state,
    )
    features = extractor.extract(
        _observation(
            _base_metadata(
                "/css/site.css",
                response_source="decoy",
                deception_metadata={"service_role": "decoy"},
            ),
            "2026-07-16T12:00:31Z",
        ),
        state,
    )

    assert features.temporal_features["continued_probing"] == 0.0


def test_external_round_ids_are_ignored_for_continual_probing():
    extractor = _extractor(continued_probing_threshold=2.0)
    state = ClientState(client_id="client-a")

    extractor.extract(
        _observation(
            _base_metadata(
                "/",
                response_source="decoy",
                deception_metadata={"service_role": "decoy"},
                external_round_id="round-a",
            ),
            "2026-07-16T12:00:00Z",
        ),
        state,
    )
    features = extractor.extract(
        _observation(
            _base_metadata("/admin", external_round_id="round-b"),
            "2026-07-16T12:00:31Z",
        ),
        state,
    )

    assert features.temporal_features["continued_probing"] == 0.5
