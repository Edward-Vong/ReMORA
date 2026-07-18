from src.core.state import ClientStateManager


def test_get_or_create_returns_same_state_for_same_client():
    manager = ClientStateManager()

    first = manager.get_or_create("client-a")
    second = manager.get_or_create("client-a")

    assert first is second
    assert first.client_id == "client-a"


def test_update_risk_updates_state():
    manager = ClientStateManager()

    state = manager.update_risk("client-a", 37.5, "2026-07-16T12:00:00Z")

    assert state.risk_score == 37.5
    assert state.metadata["last_risk_update"] == "2026-07-16T12:00:00Z"


def test_update_policy_tracks_previous_policy():
    manager = ClientStateManager()
    manager.update_policy("client-a", "restricted", "2026-07-16T12:00:00Z")

    state = manager.get_or_create("client-a")
    assert state.previous_policy == "normal"
    assert state.selected_policy == "restricted"
    assert state.last_decision_timestamp == "2026-07-16T12:00:00Z"

    manager.update_policy("client-a", "deceptive", "2026-07-16T12:01:00Z")
    assert state.previous_policy == "restricted"
    assert state.selected_policy == "deceptive"


def test_reset_restores_default_state():
    manager = ClientStateManager()
    manager.update_risk("client-a", 80.0, "2026-07-16T12:00:00Z")
    manager.update_policy("client-a", "high_risk", "2026-07-16T12:01:00Z")

    state = manager.reset("client-a")

    assert state.client_id == "client-a"
    assert state.risk_score == 0.0
    assert state.previous_policy == "normal"
    assert state.selected_policy == "normal"
    assert state.last_observation_timestamp is None
    assert state.last_decision_timestamp is None
    assert state.metadata == {}


def test_state_is_independent_per_client():
    manager = ClientStateManager()
    manager.update_risk("client-a", 10.0, "t1")
    manager.update_policy("client-a", "low_risk", "t2")

    other = manager.get_or_create("client-b")

    assert other.client_id == "client-b"
    assert other.risk_score == 0.0
    assert other.selected_policy == "normal"
    assert manager.get("client-a").selected_policy == "low_risk"


def test_update_observation_tracks_latest_timestamp_and_count():
    manager = ClientStateManager()

    state = manager.update_observation("client-a", "2026-07-16T12:00:00Z")
    manager.update_observation("client-a", "2026-07-16T12:01:00Z")

    assert state.last_observation_timestamp == "2026-07-16T12:01:00Z"
    assert state.metadata["observation_count"] == 2
