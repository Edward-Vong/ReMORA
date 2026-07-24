from src.core.models import ClientState, ReconObservation
from src.features.web_feature_extractor import WebFeatureExtractor


def _observation(metadata, client_id="client-a", timestamp="2026-07-16T12:00:00Z"):
    return ReconObservation(
        client_id=client_id,
        timestamp=timestamp,
        protocol="http",
        raw_event_metadata=metadata,
    )


def _extractor(**kwargs):
    return WebFeatureExtractor(**kwargs)


def test_benign_get_request_produces_low_or_zero_features():
    extractor = _extractor()
    features = extractor.extract(
        _observation(
            {
                "method": "GET",
                "path": "/",
                "status_code": 200,
                "headers": {"User-Agent": "Mozilla/5.0"},
            }
        ),
        ClientState(client_id="client-a"),
    )

    assert features.behavior_features == {
        "sensitive_path": 0.0,
        "directory_enum": 0.0,
        "robots": 0.0,
        "head_options": 0.0,
        "user_agent": 0.0,
        "ratio404": 0.0,
    }
    assert features.temporal_features == {
        "repeated_verification": 0.0,
        "continued_probing": 0.0,
    }


def test_robots_txt_request_sets_robots_feature():
    extractor = _extractor()
    features = extractor.extract(
        _observation({"method": "GET", "path": "/robots.txt", "status_code": 200}),
        ClientState(client_id="client-a"),
    )

    assert features.behavior_features["robots"] == 1.0


def test_sensitive_path_request_increases_sensitive_path():
    extractor = _extractor()
    features = extractor.extract(
        _observation({"method": "GET", "path": "/admin", "status_code": 200}),
        ClientState(client_id="client-a"),
    )

    assert features.behavior_features["sensitive_path"] > 0.0


def test_head_options_increases_head_options():
    extractor = _extractor()
    features = extractor.extract(
        _observation({"method": "HEAD", "path": "/", "status_code": 200}),
        ClientState(client_id="client-a"),
    )

    assert features.behavior_features["head_options"] > 0.0


def test_known_tool_user_agent_sets_user_agent():
    extractor = _extractor()
    features = extractor.extract(
        _observation(
            {
                "method": "GET",
                "path": "/",
                "status_code": 200,
                "headers": {"User-Agent": "gobuster/3.6"},
            }
        ),
        ClientState(client_id="client-a"),
    )

    assert features.behavior_features["user_agent"] == 1.0


def test_research_scanner_user_agent_sets_user_agent():
    extractor = WebFeatureExtractor()
    state = ClientState(client_id="client-a")

    features = extractor.extract(
        _observation(
            {
                "method": "GET",
                "path": "/admin",
                "status_code": 200,
                "user_agent": "ReMORA-Adaptive-Scanner/2.0",
                "observation_source": "http_service",
            }
        ),
        state,
    )

    assert features.behavior_features["user_agent"] == 1.0


def test_repeated_unique_paths_increase_directory_enum():
    extractor = _extractor(directory_enum_unique_threshold=4.0)
    client_state = ClientState(client_id="client-a")

    extractor.extract(_observation({"method": "GET", "path": "/", "status_code": 200}), client_state)
    extractor.extract(_observation({"method": "GET", "path": "/a", "status_code": 200}), client_state)
    extractor.extract(_observation({"method": "GET", "path": "/b", "status_code": 200}), client_state)
    extractor.extract(_observation({"method": "GET", "path": "/c", "status_code": 200}), client_state)
    features = extractor.extract(
        _observation({"method": "GET", "path": "/d", "status_code": 200}),
        client_state,
    )

    assert features.behavior_features["directory_enum"] == 1.0


def test_404_heavy_observations_increase_ratio404():
    extractor = _extractor(ratio404_min_requests=3)
    client_state = ClientState(client_id="client-a")

    extractor.extract(_observation({"method": "GET", "path": "/", "status_code": 200}), client_state)
    extractor.extract(_observation({"method": "GET", "path": "/one", "status_code": 404}), client_state)
    features = extractor.extract(_observation({"method": "GET", "path": "/two", "status_code": 404}), client_state)

    assert features.behavior_features["ratio404"] > 0.0


def test_repeated_access_to_suspicious_path_increases_repeated_verification():
    extractor = _extractor(repeated_verification_threshold=2.0)
    client_state = ClientState(client_id="client-a")

    first = extractor.extract(
        _observation({"method": "GET", "path": "/admin", "status_code": 404}, timestamp="2026-07-16T12:00:00Z"),
        client_state,
    )
    second = extractor.extract(
        _observation({"method": "GET", "path": "/admin", "status_code": 404}, timestamp="2026-07-16T12:00:31Z"),
        client_state,
    )

    assert first.temporal_features["repeated_verification"] == 0.0
    assert second.temporal_features["repeated_verification"] > first.temporal_features["repeated_verification"]


def test_continued_request_after_deception_metadata_increases_continued_probing():
    extractor = _extractor(continued_probing_threshold=2.0)
    client_state = ClientState(client_id="client-a")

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
        client_state,
    )
    second = extractor.extract(
        _observation({"method": "GET", "path": "/next", "status_code": 200}, timestamp="2026-07-16T12:00:31Z"),
        client_state,
    )

    assert first.temporal_features["continued_probing"] == 0.0
    assert second.temporal_features["continued_probing"] > first.temporal_features["continued_probing"]


def test_output_feature_values_are_clamped_to_zero_and_one():
    extractor = _extractor(
        sensitive_path_threshold=1.0,
        directory_enum_unique_threshold=2.0,
        head_options_threshold=1.0,
        ratio404_min_requests=1,
        repeated_verification_threshold=1.0,
        continued_probing_threshold=1.0,
    )
    client_state = ClientState(client_id="client-a")

    extractor.extract(
        _observation(
            {
                "method": "HEAD",
                "path": "/admin",
                "status_code": 404,
                "headers": {"User-Agent": "ffuf"},
                "visibility_action": "canary",
            }
        ),
        client_state,
    )
    features = extractor.extract(
        _observation(
            {
                "method": "OPTIONS",
                "path": "/admin",
                "status_code": 404,
                "headers": {"User-Agent": "ffuf"},
            }
        ),
        client_state,
    )

    for value in features.behavior_features.values():
        assert 0.0 <= value <= 1.0
    for value in features.temporal_features.values():
        assert 0.0 <= value <= 1.0


def test_packet_observations_do_not_increase_http_feature_counters():
    extractor = _extractor()
    client_state = ClientState(client_id="client-a")

    packet_features = extractor.extract(
        _observation(
            {
                "observation_source": "packet",
                "method": "GET",
                "path": "/admin",
                "status_code": 404,
                "headers": {"User-Agent": "gobuster/3.6"},
            }
        ),
        client_state,
    )
    http_features = extractor.extract(
        _observation(
            {
                "observation_source": "http_service",
                "method": "GET",
                "path": "/admin",
                "status_code": 404,
                "headers": {"User-Agent": "gobuster/3.6"},
                "response_source": "real",
            }
        ),
        client_state,
    )

    assert packet_features.behavior_features["sensitive_path"] == 0.0
    assert packet_features.behavior_features["user_agent"] == 0.0
    assert http_features.behavior_features["sensitive_path"] > packet_features.behavior_features["sensitive_path"]
    assert http_features.behavior_features["user_agent"] == 1.0


def test_extract_twice_on_same_observation_does_not_double_count_unexpectedly():
    extractor = _extractor()
    client_state = ClientState(client_id="client-a")
    observation = _observation({"method": "GET", "path": "/admin", "status_code": 404})

    first = extractor.extract(observation, client_state)
    second = extractor.extract(observation, client_state)

    assert first.behavior_features == second.behavior_features
    assert first.temporal_features == second.temporal_features


def test_one_clients_history_does_not_affect_another_client():
    extractor = _extractor()
    client_a = ClientState(client_id="client-a")
    client_b = ClientState(client_id="client-b")

    extractor.extract(_observation({"method": "GET", "path": "/admin", "status_code": 404}), client_a)
    b_features = extractor.extract(_observation({"method": "GET", "path": "/" , "status_code": 200}, client_id="client-b"), client_b)

    assert b_features.behavior_features["sensitive_path"] == 0.0
    assert b_features.temporal_features["repeated_verification"] == 0.0


def test_benign_repeated_normal_requests_do_not_cause_risk_like_features_to_climb_forever():
    extractor = _extractor()
    client_state = ClientState(client_id="client-a")
    observation = _observation({"method": "GET", "path": "/", "status_code": 200})

    first = extractor.extract(observation, client_state)
    second = extractor.extract(observation, client_state)
    third = extractor.extract(observation, client_state)

    assert first.behavior_features == second.behavior_features == third.behavior_features
    assert first.temporal_features == second.temporal_features == third.temporal_features
    assert first.behavior_features["ratio404"] == 0.0
    assert first.behavior_features["sensitive_path"] == 0.0
    assert first.temporal_features["repeated_verification"] == 0.0


def test_continued_probing_only_increases_after_explicit_deceptive_or_canary_metadata_exists():
    extractor = _extractor(continued_probing_threshold=2.0)
    client_state = ClientState(client_id="client-a")

    before = extractor.extract(
        _observation({"method": "GET", "path": "/next", "status_code": 200}, timestamp="2026-07-16T12:00:00Z"),
        client_state,
    )
    after = extractor.extract(
        _observation({"method": "GET", "path": "/next2", "status_code": 200, "policy": "canary"}, timestamp="2026-07-16T12:00:31Z"),
        client_state,
    )
    later = extractor.extract(
        _observation(
            {
                "method": "GET",
                "path": "/trap",
                "status_code": 200,
                "response_source": "decoy",
                "deception_metadata": {"service_role": "decoy"},
            },
            timestamp="2026-07-16T12:01:02Z",
        ),
        client_state,
    )
    final = extractor.extract(
        _observation({"method": "GET", "path": "/next3", "status_code": 200}, timestamp="2026-07-16T12:01:33Z"),
        client_state,
    )

    assert before.temporal_features["continued_probing"] == 0.0
    assert after.temporal_features["continued_probing"] == 0.0
    assert later.temporal_features["continued_probing"] == 0.0
    assert final.temporal_features["continued_probing"] > 0.0


def test_ratio404_is_based_on_origin_status_metadata_not_visibility_actions():
    extractor = _extractor(ratio404_min_requests=2)
    client_state = ClientState(client_id="client-a")

    extractor.extract(
        _observation(
            {
                "method": "GET",
                "path": "/",
                "origin_status_code": 200,
                "client_visible_status_code": 404,
                "visibility_action": "hidden",
            }
        ),
        client_state,
    )
    features = extractor.extract(
        _observation(
            {
                "method": "GET",
                "path": "/next",
                "origin_status_code": 200,
                "client_visible_status_code": 404,
                "visibility_action": "hidden",
            }
        ),
        client_state,
    )

    assert features.behavior_features["ratio404"] == 0.0


def test_ratio404_ignores_missing_origin_status_metadata():
    extractor = _extractor(ratio404_min_requests=2)
    client_state = ClientState(client_id="client-a")

    extractor.extract(
        _observation({"method": "GET", "path": "/", "client_visible_status_code": 404, "visibility_action": "hidden"}),
        client_state,
    )
    features = extractor.extract(
        _observation({"method": "GET", "path": "/next", "client_visible_status_code": 404, "visibility_action": "hidden"}),
        client_state,
    )

    assert features.behavior_features["ratio404"] == 0.0


def test_ratio404_ignores_malformed_origin_status_metadata():
    extractor = _extractor(ratio404_min_requests=2)
    client_state = ClientState(client_id="client-a")

    extractor.extract(
        _observation(
            {
                "method": "GET",
                "path": "/",
                "origin_status_code": "not-an-int",
                "client_visible_status_code": 404,
                "visibility_action": "hidden",
            }
        ),
        client_state,
    )
    features = extractor.extract(
        _observation(
            {
                "method": "GET",
                "path": "/next",
                "origin_status_code": "still-not-an-int",
                "client_visible_status_code": 404,
                "visibility_action": "hidden",
            }
        ),
        client_state,
    )

    assert features.behavior_features["ratio404"] == 0.0


def test_directory_enum_window_limits_are_respected():
    extractor = _extractor(
        behavior_window_seconds=60,
        directory_enum_unique_threshold=4.0,
    )
    client_state = ClientState(client_id="client-a")

    extractor.extract(
        _observation({"method": "GET", "path": "/a", "status_code": 200}, timestamp="2026-07-16T12:00:00Z"),
        client_state,
    )
    extractor.extract(
        _observation({"method": "GET", "path": "/b", "status_code": 200}, timestamp="2026-07-16T12:00:30Z"),
        client_state,
    )
    full_window = extractor.extract(
        _observation({"method": "GET", "path": "/c", "status_code": 200}, timestamp="2026-07-16T12:00:59Z"),
        client_state,
    )
    after_slide = extractor.extract(
        _observation({"method": "GET", "path": "/c", "status_code": 200}, timestamp="2026-07-16T12:01:01Z"),
        client_state,
    )

    assert full_window.behavior_features["directory_enum"] == 0.75
    assert after_slide.behavior_features["directory_enum"] < full_window.behavior_features["directory_enum"]


def test_feature_extractor_does_not_modify_client_state_risk_or_policy():
    extractor = _extractor()
    client_state = ClientState(client_id="client-a", risk_score=12.0, previous_policy="restricted", selected_policy="high_risk")

    extractor.extract(_observation({"method": "GET", "path": "/", "status_code": 200}), client_state)

    assert client_state.risk_score == 12.0
    assert client_state.previous_policy == "restricted"
    assert client_state.selected_policy == "high_risk"
