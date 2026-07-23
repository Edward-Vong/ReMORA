from __future__ import annotations

from datetime import timezone

import pytest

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


def test_root_request_does_not_start_or_extend_a_round():
    extractor = _extractor()
    state = ClientState(client_id="client-a")

    features = extractor.extract(
        _observation({"method": "GET", "path": "/", "status_code": 200}, "2026-07-16T12:00:00Z"),
        state,
    )

    tracking_state = extractor._client_states["client-a"]
    assert features.behavior_features["directory_enum"] == 0.0
    assert tracking_state.active_round is None
    assert tracking_state.completed_rounds == []


@pytest.mark.parametrize(
    "metadata",
    [
        {"method": "GET", "path": "/admin", "status_code": 200},
        {"method": "GET", "path": "/robots.txt", "status_code": 200},
        {"method": "HEAD", "path": "/", "status_code": 200},
        {"method": "OPTIONS", "path": "/", "status_code": 200},
        {"method": "GET", "path": "/missing", "status_code": 404},
        {"method": "GET", "path": "/about", "status_code": 200},
        {
            "method": "GET",
            "path": "/",
            "status_code": 200,
            "headers": {"User-Agent": "gobuster/3.6"},
        },
    ],
)
def test_qualifying_http_observations_start_a_round(metadata):
    extractor = _extractor()
    state = ClientState(client_id="client-a")

    extractor.extract(_observation(metadata, "2026-07-16T12:00:00Z"), state)

    tracking_state = extractor._client_states["client-a"]
    assert tracking_state.active_round is not None
    assert tracking_state.active_round.round_id == 1
    assert len(tracking_state.active_round.qualifying_observations) == 1
    assert tracking_state.completed_rounds == []


@pytest.mark.parametrize(
    "path",
    [
        "/favicon.ico",
        "/css/site.css",
        "/js/app.js",
        "/images/logo.png",
        "/fonts/font.woff",
    ],
)
def test_static_resources_do_not_begin_or_extend_rounds(path):
    extractor = _extractor()
    state = ClientState(client_id="client-a")

    features = extractor.extract(
        _observation({"method": "GET", "path": path, "status_code": 200}, "2026-07-16T12:00:00Z"),
        state,
    )

    tracking_state = extractor._client_states["client-a"]
    assert features.behavior_features["directory_enum"] == 0.0
    assert tracking_state.active_round is None
    assert tracking_state.completed_rounds == []


def test_gap_boundary_at_exactly_thirty_seconds_keeps_the_same_round():
    extractor = _extractor()
    state = ClientState(client_id="client-a")

    extractor.extract(_observation({"method": "GET", "path": "/admin", "status_code": 200}, "2026-07-16T12:00:00Z"), state)
    extractor.extract(_observation({"method": "GET", "path": "/login", "status_code": 200}, "2026-07-16T12:00:30Z"), state)

    tracking_state = extractor._client_states["client-a"]
    assert tracking_state.active_round is not None
    assert tracking_state.active_round.round_id == 1
    assert len(tracking_state.active_round.qualifying_observations) == 2
    assert tracking_state.completed_rounds == []


def test_gap_just_over_thirty_seconds_starts_a_new_round():
    extractor = _extractor()
    state = ClientState(client_id="client-a")

    extractor.extract(_observation({"method": "GET", "path": "/admin", "status_code": 200}, "2026-07-16T12:00:00Z"), state)
    extractor.extract(
        _observation({"method": "GET", "path": "/login", "status_code": 200}, "2026-07-16T12:00:30.001000Z"),
        state,
    )

    tracking_state = extractor._client_states["client-a"]
    assert len(tracking_state.completed_rounds) == 1
    assert tracking_state.completed_rounds[0].round_id == 1
    assert tracking_state.completed_rounds[0].completed_at is not None
    assert tracking_state.active_round is not None
    assert tracking_state.active_round.round_id == 2
    assert len(tracking_state.active_round.qualifying_observations) == 1


def test_out_of_order_timestamps_are_reordered_deterministically():
    extractor = _extractor()
    state = ClientState(client_id="client-a")

    extractor.extract(_observation({"method": "GET", "path": "/later", "status_code": 200}, "2026-07-16T12:00:20Z"), state)
    extractor.extract(_observation({"method": "GET", "path": "/earlier", "status_code": 200}, "2026-07-16T12:00:00Z"), state)

    tracking_state = extractor._client_states["client-a"]
    assert tracking_state.active_round is not None
    assert tracking_state.active_round.started_at.isoformat() == "2026-07-16T12:00:00+00:00"
    assert [item["timestamp"] for item in tracking_state.active_round.qualifying_observations] == [
        "2026-07-16T12:00:00+00:00",
        "2026-07-16T12:00:20+00:00",
    ]


def test_external_round_ids_are_recorded_but_not_used_for_inference():
    extractor = _extractor()
    state = ClientState(client_id="client-a")

    extractor.extract(
        _observation(
            {
                "method": "GET",
                "path": "/admin",
                "status_code": 200,
                "external_round_id": "round-99",
            },
            "2026-07-16T12:00:00Z",
        ),
        state,
    )

    tracking_state = extractor._client_states["client-a"]
    assert tracking_state.active_round is not None
    assert tracking_state.active_round.round_id == 1
    assert tracking_state.active_round.external_metadata["external_round_id"] == "round-99"
    assert tracking_state.active_round.started_at.tzinfo == timezone.utc


def test_completed_round_history_is_trimmed_after_the_temporal_window():
    extractor = _extractor()
    state = ClientState(client_id="client-a")

    extractor.extract(_observation({"method": "GET", "path": "/admin", "status_code": 200}, "2026-07-16T12:00:00Z"), state)
    extractor.extract(_observation({"method": "GET", "path": "/login", "status_code": 200}, "2026-07-16T12:11:00Z"), state)

    tracking_state = extractor._client_states["client-a"]
    assert tracking_state.active_round is not None
    assert tracking_state.active_round.round_id == 2
    assert tracking_state.completed_rounds == []


def test_client_round_state_isolated_per_client():
    extractor = _extractor()
    client_a = ClientState(client_id="client-a")
    client_b = ClientState(client_id="client-b")

    extractor.extract(_observation({"method": "GET", "path": "/admin", "status_code": 200}, "2026-07-16T12:00:00Z"), client_a)
    extractor.extract(_observation({"method": "GET", "path": "/robots.txt", "status_code": 200}, "2026-07-16T12:00:00Z", client_id="client-b"), client_b)

    state_a = extractor._client_states["client-a"]
    state_b = extractor._client_states["client-b"]
    assert state_a.active_round is not None and state_a.active_round.round_id == 1
    assert state_b.active_round is not None and state_b.active_round.round_id == 1
    assert state_a.active_round.qualifying_observations[0]["path"] == "/admin"
    assert state_b.active_round.qualifying_observations[0]["path"] == "/robots.txt"
