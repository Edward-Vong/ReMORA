"""Passive adaptive calibration helpers for the runtime."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional, Sequence, Tuple

try:
    from core.models import VisibilityAction
except ModuleNotFoundError:  # pragma: no cover - fallback for package-style imports
    from src.core.models import VisibilityAction


EXACT_MATCH = "exact_match"
ADAPTIVE_STRICTER = "adaptive_stricter"
ADAPTIVE_LOOSER = "adaptive_looser"
NOT_COMPARABLE = "not_comparable"

_POLICY_ORDER = {
    "normal": 0,
    "low_risk": 1,
    "restricted": 2,
    "high_risk": 3,
    "deceptive": 4,
}


@dataclass(frozen=True)
class CalibrationRecord:
    """Compact comparison record for passive adaptive calibration."""

    client_id: str
    timestamp: str
    legacy_trust_level: Optional[str]
    legacy_visibility_policy: Optional[str]
    adaptive_risk_score: float
    adaptive_policy: str
    planned_visibility_actions: Tuple[VisibilityAction, ...] = field(default_factory=tuple)
    comparison_result: str = NOT_COMPARABLE


@dataclass
class CalibrationCounters:
    """Lightweight in-memory counters for calibration outcomes."""

    exact_match: int = 0
    adaptive_stricter: int = 0
    adaptive_looser: int = 0
    not_comparable: int = 0

    def increment(self, comparison_result: str) -> None:
        if comparison_result == EXACT_MATCH:
            self.exact_match += 1
        elif comparison_result == ADAPTIVE_STRICTER:
            self.adaptive_stricter += 1
        elif comparison_result == ADAPTIVE_LOOSER:
            self.adaptive_looser += 1
        else:
            self.not_comparable += 1


def classify_policy_comparison(
    legacy_visibility_policy: Optional[str],
    adaptive_policy: Optional[str],
) -> str:
    """Classify how an adaptive policy compares to the legacy policy."""

    if legacy_visibility_policy is None or adaptive_policy is None:
        return NOT_COMPARABLE

    legacy_rank = _POLICY_ORDER.get(legacy_visibility_policy)
    adaptive_rank = _POLICY_ORDER.get(adaptive_policy)
    if legacy_rank is None or adaptive_rank is None:
        return NOT_COMPARABLE

    if legacy_visibility_policy == adaptive_policy:
        return EXACT_MATCH

    if adaptive_rank > legacy_rank:
        return ADAPTIVE_STRICTER

    return ADAPTIVE_LOOSER


def build_calibration_record(
    *,
    client_id: str,
    timestamp: str,
    legacy_trust_level: Optional[str],
    legacy_visibility_policy: Optional[str],
    adaptive_risk_score: float,
    adaptive_policy: str,
    planned_visibility_actions: Sequence[VisibilityAction],
) -> CalibrationRecord:
    """Create a compact immutable calibration record."""

    comparison_result = classify_policy_comparison(legacy_visibility_policy, adaptive_policy)
    return CalibrationRecord(
        client_id=client_id,
        timestamp=timestamp,
        legacy_trust_level=legacy_trust_level,
        legacy_visibility_policy=legacy_visibility_policy,
        adaptive_risk_score=adaptive_risk_score,
        adaptive_policy=adaptive_policy,
        planned_visibility_actions=tuple(planned_visibility_actions),
        comparison_result=comparison_result,
    )
