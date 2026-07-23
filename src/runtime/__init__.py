"""Runtime composition utilities for ReMORA."""

from __future__ import annotations

from .adaptive_config import AdaptiveProfile, DEFAULT_ADAPTIVE_PROFILE_NAME, load_adaptive_profile
from .debug import AdaptiveDecisionRecord, AdaptiveDecisionTracker
from .enforcement_plan import AdaptiveEnforcementPlan

__all__ = [
    "RuntimeContext",
    "AdaptiveProfile",
    "DEFAULT_ADAPTIVE_PROFILE_NAME",
    "load_adaptive_profile",
    "AdaptiveEnforcementPlan",
    "AdaptiveDecisionRecord",
    "AdaptiveDecisionTracker",
]


def __getattr__(name: str):
    if name == "RuntimeContext":
        from .context import RuntimeContext

        return RuntimeContext
    raise AttributeError(name)

