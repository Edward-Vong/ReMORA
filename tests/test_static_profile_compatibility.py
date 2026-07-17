import pytest

from src.trust_manager import TrustManager
from src.visibility_manager import VisibilityManager


def test_legacy_profile_resolution_still_works():
    trust_manager = TrustManager()
    visibility_manager = VisibilityManager()

    assert trust_manager.get_policy_for_level("trusted") == "trusted"
    assert trust_manager.get_policy_for_level("unknown") == "unknown"
    assert trust_manager.get_policy_for_level("suspicious") == "suspicious"

    assert visibility_manager.get_target_for_service("trusted", "web") == "real_web"
    assert visibility_manager.get_target_for_service("unknown", "ssh") == "hidden"
    assert visibility_manager.get_target_for_service("suspicious", "admin") == "canary_admin"


def test_new_static_profile_resolution_uses_aliases():
    trust_manager = TrustManager()
    visibility_manager = VisibilityManager()

    assert trust_manager.get_policy_for_level("normal") == "trusted"
    assert trust_manager.get_policy_for_level("low_risk") == "trusted"
    assert trust_manager.get_policy_for_level("restricted") == "unknown"
    assert trust_manager.get_policy_for_level("high_risk") == "suspicious"
    assert trust_manager.get_policy_for_level("deceptive") == "suspicious"

    assert visibility_manager.get_target_for_service("normal", "web") == "real_web"
    assert visibility_manager.get_target_for_service("low_risk", "admin") == "hidden"
    assert visibility_manager.get_target_for_service("restricted", "ssh") == "hidden"
    assert visibility_manager.get_target_for_service("high_risk", "web") == "decoy_web"
    assert visibility_manager.get_target_for_service("deceptive", "admin") == "canary_admin"


def test_backward_compatibility_and_aliases_do_not_interfere():
    trust_manager = TrustManager()
    visibility_manager = VisibilityManager()

    assert trust_manager.get_level_for_ip("10.0.0.1") == "trusted"
    assert trust_manager.get_level_for_ip("10.0.0.2") == "unknown"
    assert trust_manager.get_level_for_ip("10.0.0.3") == "suspicious"
    assert trust_manager.get_policy_for_level("normal") == "trusted"
    assert visibility_manager.get_target_for_service("trusted", "database") == "real_db"
    assert visibility_manager.get_target_for_service("normal", "database") == "real_db"
    assert visibility_manager.get_target_for_service("suspicious", "web") == "decoy_web"
    assert visibility_manager.get_target_for_service("high_risk", "web") == "decoy_web"


def test_invalid_profile_handling_is_clear_and_safe():
    trust_manager = TrustManager()
    visibility_manager = VisibilityManager()

    assert trust_manager.get_policy_for_level("mystery") is None
    assert visibility_manager.get_policy("mystery") is None
    assert visibility_manager.get_target_for_service("mystery", "web") is None
