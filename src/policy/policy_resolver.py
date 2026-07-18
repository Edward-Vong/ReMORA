"""Map policy decisions to logical visibility profiles."""

from __future__ import annotations

try:
    from core.models import PolicyDecision, VisibilityProfile
except ModuleNotFoundError:  # pragma: no cover - fallback for package-style imports
    from src.core.models import PolicyDecision, VisibilityProfile


_DEFAULT_PROFILE_TARGETS = {
    "normal": {
        "hidden_targets": (),
        "delayed_targets": (),
        "deceptive_targets": (),
        "canary_targets": (),
    },
    "low_risk": {
        "hidden_targets": ("admin",),
        "delayed_targets": (),
        "deceptive_targets": (),
        "canary_targets": (),
    },
    "restricted": {
        "hidden_targets": ("admin",),
        "delayed_targets": ("unknown_paths",),
        "deceptive_targets": (),
        "canary_targets": (),
    },
    "high_risk": {
        "hidden_targets": ("admin",),
        "delayed_targets": (),
        "deceptive_targets": ("sensitive", "unknown_paths"),
        "canary_targets": (),
    },
    "deceptive": {
        "hidden_targets": (),
        "delayed_targets": (),
        "deceptive_targets": ("sensitive", "unknown_paths"),
        "canary_targets": ("admin",),
    },
}


class PolicyResolver:
    """Resolve a policy decision into logical visibility intent only."""

    def resolve_policy(self, policy_decision: PolicyDecision) -> VisibilityProfile:
        policy_name = policy_decision.selected_policy
        if policy_name not in _DEFAULT_PROFILE_TARGETS:
            raise ValueError(f"unknown policy level: {policy_name}")

        targets = _DEFAULT_PROFILE_TARGETS[policy_name]
        return VisibilityProfile(
            client_id=policy_decision.client_id,
            policy=policy_name,
            previous_policy=policy_decision.previous_policy,
            reason=policy_decision.reason,
            timestamp=policy_decision.timestamp,
            hidden_targets=tuple(targets["hidden_targets"]),
            delayed_targets=tuple(targets["delayed_targets"]),
            deceptive_targets=tuple(targets["deceptive_targets"]),
            canary_targets=tuple(targets["canary_targets"]),
        )
