"""Lightweight runtime interfaces for the future ReMORA architecture.

These are intentionally behavior-free protocol definitions. They provide
compile-time and review-time structure for future controller, scoring, policy,
and visibility components without wiring anything into the current runtime.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from .models import (
    ClientState,
    NormalizedFeatureSet,
    PolicyDecision,
    ReconObservation,
    RiskDecision,
    VisibilityAction,
    VisibilityProfile,
)


@runtime_checkable
class FeatureExtractor(Protocol):
    """Protocol-independent contract for observation-to-feature extraction."""

    def extract(
        self,
        observation: ReconObservation,
        client_state: ClientState,
    ) -> NormalizedFeatureSet:
        """Convert one observation into a normalized feature set."""


class RiskEngine(Protocol):
    """Score client behavior from normalized features."""

    def calculate(
        self,
        features: NormalizedFeatureSet,
        client_state: ClientState,
    ) -> RiskDecision:
        """Return a risk decision for the current client state."""


class PolicyEngine(Protocol):
    """Select a policy level from the current risk decision."""

    def select_policy(
        self,
        risk_decision: RiskDecision,
        client_state: ClientState,
    ) -> PolicyDecision:
        """Return the selected policy for the client."""


class VisibilityEngine(Protocol):
    """Plan abstract visibility actions for a chosen policy."""

    def plan_actions(
        self,
        visibility_profile: VisibilityProfile,
        client_state: ClientState,
    ) -> list[VisibilityAction]:
        """Return abstract visibility actions to apply for the client."""


class VisibilityAdapter(Protocol):
    """Apply abstract visibility actions in a concrete runtime context."""

    def apply_actions(
        self,
        actions: list[VisibilityAction],
        context: dict[str, object],
    ) -> None:
        """Translate planned actions into protocol-specific enforcement."""
