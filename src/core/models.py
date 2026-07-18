"""Runtime data contracts for the ReMORA controller pipeline.

These structures are intentionally small and behavior-free. They define the
shape of data that future controller, feature-extraction, scoring, policy, and
visibility components can exchange without depending on raw Ryu/OpenFlow
events or experiment-only data models.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass(frozen=True)
class ReconObservation:
    """Raw runtime observation produced from a controller event."""

    client_id: str
    timestamp: str
    protocol: str
    raw_event_metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class NormalizedFeatureSet:
    """Protocol-specific features normalized into a reusable runtime shape."""

    client_id: str
    timestamp: str
    extractor_name: str
    behavior_features: dict[str, float] = field(default_factory=dict)
    temporal_features: dict[str, float] = field(default_factory=dict)
    context_features: Optional[dict[str, float]] = None


@dataclass(frozen=True)
class RiskDecision:
    """Output of the risk-scoring stage."""

    client_id: str
    risk_score: float
    timestamp: str
    contributing_features: dict[str, float] = field(default_factory=dict)


@dataclass(frozen=True)
class PolicyDecision:
    """Output of the policy-selection stage."""

    client_id: str
    previous_policy: str
    selected_policy: str
    reason: str
    timestamp: str


@dataclass(frozen=True)
class VisibilityAction:
    """Abstract visibility action selected by the visibility engine."""

    client_id: str
    action_type: str
    target_resource: str
    timestamp: str
    parameters: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class VisibilityProfile:
    """Logical visibility intent derived from a policy decision."""

    client_id: str
    policy: str
    previous_policy: str
    reason: str
    timestamp: str
    hidden_targets: tuple[str, ...] = field(default_factory=tuple)
    delayed_targets: tuple[str, ...] = field(default_factory=tuple)
    deceptive_targets: tuple[str, ...] = field(default_factory=tuple)
    canary_targets: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "client_id": self.client_id,
            "policy": self.policy,
            "previous_policy": self.previous_policy,
            "reason": self.reason,
            "timestamp": self.timestamp,
            "hidden_targets": list(self.hidden_targets),
            "delayed_targets": list(self.delayed_targets),
            "deceptive_targets": list(self.deceptive_targets),
            "canary_targets": list(self.canary_targets),
        }


@dataclass
class ClientState:
    """Mutable per-client runtime state used by future policy and risk logic."""

    client_id: str
    risk_score: float = 0.0
    previous_policy: str = "normal"
    selected_policy: str = "normal"
    last_observation_timestamp: Optional[str] = None
    last_decision_timestamp: Optional[str] = None
    metadata: dict[str, Any] = field(default_factory=dict)
