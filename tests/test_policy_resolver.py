import pytest

from src.core.models import PolicyDecision
from src.policy import PolicyResolver, VisibilityProfile


def _decision(policy: str) -> PolicyDecision:
    return PolicyDecision(
        client_id="client-a",
        previous_policy="normal",
        selected_policy=policy,
        reason="test",
        timestamp="2026-07-17T12:00:00Z",
    )


@pytest.mark.parametrize(
    "policy,hidden,delayed,deceptive,canary",
    [
        ("normal", (), (), (), ()),
        ("low_risk", ("admin",), (), (), ()),
        ("restricted", ("admin",), ("unknown_paths",), (), ()),
        ("high_risk", ("admin",), (), ("sensitive", "unknown_paths"), ()),
        ("deceptive", (), (), ("sensitive", "unknown_paths"), ("admin",)),
    ],
)
def test_each_policy_resolves_to_expected_visibility_profile(policy, hidden, delayed, deceptive, canary):
    resolver = PolicyResolver()

    profile = resolver.resolve_policy(_decision(policy))

    assert isinstance(profile, VisibilityProfile)
    assert profile.policy == policy
    assert profile.hidden_targets == hidden
    assert profile.delayed_targets == delayed
    assert profile.deceptive_targets == deceptive
    assert profile.canary_targets == canary
    assert profile.client_id == "client-a"
    assert profile.previous_policy == "normal"


def test_policy_resolution_is_deterministic():
    resolver = PolicyResolver()
    first = resolver.resolve_policy(_decision("restricted"))
    second = resolver.resolve_policy(_decision("restricted"))

    assert first == second


def test_unknown_policy_raises_clear_error():
    resolver = PolicyResolver()

    with pytest.raises(ValueError, match="unknown policy level"):
        resolver.resolve_policy(_decision("mystery"))
