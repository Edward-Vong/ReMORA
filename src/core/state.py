"""In-memory client state management for the future ReMORA runtime.

This module keeps per-client runtime state isolated and behavior-free. It does
not persist anything and is not wired into the current controller path.
"""

from __future__ import annotations

from typing import Optional

from .models import ClientState


class ClientStateManager:
    """Store and update per-client runtime state in memory only."""

    def __init__(self) -> None:
        self._states: dict[str, ClientState] = {}

    def get_or_create(self, client_id: str) -> ClientState:
        """Return the state for ``client_id``, creating a default state if needed."""

        state = self._states.get(client_id)
        if state is None:
            state = ClientState(client_id=client_id)
            self._states[client_id] = state
        return state

    def get(self, client_id: str) -> Optional[ClientState]:
        """Return the current state for ``client_id`` if it exists."""

        return self._states.get(client_id)

    def update_risk(self, client_id: str, risk_score: float, timestamp: str) -> ClientState:
        """Update the stored risk score for one client."""

        state = self.get_or_create(client_id)
        state.risk_score = risk_score
        state.metadata["last_risk_update"] = timestamp
        return state

    def update_policy(
        self,
        client_id: str,
        selected_policy: str,
        timestamp: str,
    ) -> ClientState:
        """Update the stored policy state for one client."""

        state = self.get_or_create(client_id)
        state.previous_policy = state.selected_policy
        state.selected_policy = selected_policy
        state.last_decision_timestamp = timestamp
        return state

    def update_observation(
        self,
        client_id: str,
        timestamp: str,
        metadata: Optional[dict[str, object]] = None,
    ) -> ClientState:
        """Record the latest observation timestamp and optional metadata."""

        state = self.get_or_create(client_id)
        state.last_observation_timestamp = timestamp
        if metadata:
            state.metadata.update(metadata)
        observation_count = int(state.metadata.get("observation_count", 0) or 0)
        state.metadata["observation_count"] = observation_count + 1
        return state

    def reset(self, client_id: str) -> ClientState:
        """Reset one client to a fresh default state."""

        state = ClientState(client_id=client_id)
        self._states[client_id] = state
        return state

    def all_states(self) -> dict[str, ClientState]:
        """Return a shallow copy of the managed client state map."""

        return dict(self._states)
