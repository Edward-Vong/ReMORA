"""Runtime data contracts for the ReMORA controller pipeline.

These structures are intentionally small and behavior-free. They define the
shape of data that future controller, feature-extraction, scoring, policy, and
visibility components can exchange without depending on raw Ryu/OpenFlow
events or experiment-only data models.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class ReconObservation:
    """Raw runtime observation produced from a controller event."""

    client_id: str
    timestamp: str
    protocol: str
    raw_event_metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class NormalizedFeatureSet:
    """Protocol-specific features normalized into a reusable runtime shape."""

    client_id: str
    timestamp: str
    extractor_name: str
    behavior_features: dict[str, float] = field(default_factory=dict)
    temporal_features: dict[str, float] = field(default_factory=dict)
    context_features: dict[str, float] | None = None


@dataclass(frozen=True, slots=True)
class RiskDecision:
    """Output of the risk-scoring stage."""

    client_id: str
    risk_score: float
    timestamp: str
    contributing_features: dict[str, float] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    """Output of the policy-selection stage."""

    client_id: str
    previous_policy: str
    selected_policy: str
    reason: str
    timestamp: str


@dataclass(frozen=True, slots=True)
class VisibilityAction:
    """Abstract visibility action selected by the visibility engine."""

    client_id: str
    action_type: str
    target_resource: str
    timestamp: str
    parameters: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class ClientState:
    """Mutable per-client runtime state used by future policy and risk logic."""

    client_id: str
    risk_score: float = 0.0
    previous_policy: str = "normal"
    selected_policy: str = "normal"
    last_observation_timestamp: str | None = None
    last_decision_timestamp: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
