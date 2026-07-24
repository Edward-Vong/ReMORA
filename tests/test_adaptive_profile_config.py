from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from src.features.web_feature_extractor import WebFeatureExtractor
from src.risk.decay import RiskDecayEngine
from src.runtime import DEFAULT_ADAPTIVE_PROFILE_NAME, RuntimeContext, load_adaptive_profile


def _write_yaml(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data, sort_keys=True), encoding="utf-8")


def _profile_config() -> dict:
    return {
        "default_profile": "test",
        "adaptive_profiles": {
            "test": {
                "behavior_window_seconds": 60,
                "directory_enum_window_size": 5,
                "sensitive_path_normalization_max": 3.0,
                "directory_enumeration_unique_path_max": 4.0,
                "head_options_normalization_max": 2.0,
                "ratio404_min_samples": 5,
                "suspicious_404_ratio": 0.70,
                "temporal_history_window_seconds": 600,
                "repeated_verification_normalization_max": 2.0,
                "continual_probing_normalization_max": 2.0,
                "inferred_round_inactivity_gap_seconds": 30,
                "clean_risk_decay_interval_seconds": 300,
                "minimum_observations_before_recovery": 3,
                "multiplicative_risk_factor": 1.0,
                "visibility_recovery_interval_seconds": 900,
                "restore_visibility_levels": 1,
                "static_resource_exclusions": ["favicon.ico", "css", "js", "images", "fonts"],
            },
            "methodology": {
                "behavior_window_seconds": 60,
                "directory_enum_window_size": 5,
                "sensitive_path_normalization_max": 10.0,
                "directory_enumeration_unique_path_max": 50.0,
                "head_options_normalization_max": 10.0,
                "ratio404_min_samples": 20,
                "suspicious_404_ratio": 0.70,
                "temporal_history_window_seconds": 600,
                "repeated_verification_normalization_max": 5.0,
                "continual_probing_normalization_max": 5.0,
                "inferred_round_inactivity_gap_seconds": 30,
                "clean_risk_decay_interval_seconds": 300,
                "minimum_observations_before_recovery": 3,
                "multiplicative_risk_factor": 0.80,
                "visibility_recovery_interval_seconds": 900,
                "restore_visibility_levels": 1,
                "static_resource_exclusions": ["favicon.ico", "css", "js", "images", "fonts"],
            },
        },
    }


def test_loading_test_profile():
    profile = load_adaptive_profile("test", config_path=None)

    assert profile.profile_name == "test"
    assert profile.sensitive_path_normalization_max == 3.0
    assert profile.directory_enum_window_size == 5
    assert profile.repeated_verification_normalization_max == 2.0
    assert profile.clean_risk_decay_interval_seconds == 300


def test_loading_methodology_profile():
    profile = load_adaptive_profile("methodology", config_path=None)

    assert profile.profile_name == "methodology"
    assert profile.sensitive_path_normalization_max == 10.0
    assert profile.directory_enumeration_unique_path_max == 50.0
    assert profile.head_options_normalization_max == 10.0
    assert profile.ratio404_min_samples == 20
    assert profile.repeated_verification_normalization_max == 5.0
    assert profile.continual_probing_normalization_max == 5.0
    assert profile.inferred_round_inactivity_gap_seconds == 30
    assert profile.multiplicative_risk_factor == 0.80
    assert profile.visibility_recovery_interval_seconds == 900


def test_loading_research_campaign_profile():
    profile = load_adaptive_profile("research_campaign")

    assert profile.profile_name == "research_campaign"
    assert profile.inferred_round_inactivity_gap_seconds == 4


def test_explicit_profile_selection_from_config_file(tmp_path):
    config_path = tmp_path / "adaptive_profiles.yaml"
    _write_yaml(config_path, _profile_config())

    profile = load_adaptive_profile("methodology", config_path=config_path)

    assert profile.profile_name == "methodology"
    assert profile.sensitive_path_normalization_max == 10.0


def test_missing_profile_file_uses_builtin_defaults(tmp_path):
    profile = load_adaptive_profile(config_path=tmp_path / "missing-adaptive-profiles.yaml")

    assert profile.profile_name == DEFAULT_ADAPTIVE_PROFILE_NAME
    assert profile.directory_enum_window_size == 5


def test_unknown_profile_is_rejected(tmp_path):
    config_path = tmp_path / "adaptive_profiles.yaml"
    _write_yaml(config_path, _profile_config())

    with pytest.raises(ValueError, match="unknown adaptive profile"):
        load_adaptive_profile("unknown", config_path=config_path)


@pytest.mark.parametrize(
    "patch, message",
    [
        ({"behavior_window_seconds": 0}, "behavior_window_seconds must be positive"),
        ({"temporal_history_window_seconds": 0}, "temporal_history_window_seconds must be positive"),
        ({"sensitive_path_normalization_max": -1.0}, "sensitive_path_normalization_max must be >= 0.0"),
        ({"directory_enumeration_unique_path_max": -1.0}, "directory_enumeration_unique_path_max must be >= 0.0"),
        ({"head_options_normalization_max": -1.0}, "head_options_normalization_max must be >= 0.0"),
        ({"ratio404_min_samples": 0}, "ratio404_min_samples must be positive"),
        ({"suspicious_404_ratio": 1.5}, "suspicious_404_ratio must be <= 1.0"),
        ({"multiplicative_risk_factor": -0.1}, "multiplicative_risk_factor must be >= 0.0"),
        ({"static_resource_exclusions": []}, "static_resource_exclusions must be a non-empty list or tuple"),
    ],
)
def test_invalid_profile_values_are_rejected(tmp_path, patch, message):
    config = _profile_config()
    config["adaptive_profiles"]["test"].update(patch)
    config_path = tmp_path / "adaptive_profiles.yaml"
    _write_yaml(config_path, config)

    with pytest.raises(ValueError, match=message):
        load_adaptive_profile("test", config_path=config_path)


def test_static_resource_exclusions_are_loaded_as_tuples():
    profile = load_adaptive_profile("test", config_path=None)

    assert isinstance(profile.static_resource_exclusions, tuple)
    assert profile.static_resource_exclusions == ("favicon.ico", "css", "js", "images", "fonts")


def test_backward_compatible_default_behavior_remains_current():
    extractor = WebFeatureExtractor()
    decay_engine = RiskDecayEngine()
    context = RuntimeContext()

    assert extractor.sensitive_path_threshold == 3.0
    assert extractor.directory_enum_window_size == 5
    assert extractor.head_options_threshold == 2.0
    assert extractor.ratio404_min_requests == 5
    assert decay_engine.clean_window_seconds == 300
    assert decay_engine.decay_step == 10.0
    assert decay_engine.minimum_observations_before_recovery == 3
    assert decay_engine.recovery_policy_step == 1
    assert context.adaptive_profile_name == "test"


def test_runtime_context_explicit_profile_selection(tmp_path):
    config_path = tmp_path / "adaptive_profiles.yaml"
    _write_yaml(config_path, _profile_config())

    context = RuntimeContext(adaptive_profile_name="methodology", adaptive_profile_path=config_path)

    assert context.adaptive_profile_name == "methodology"
    assert context.feature_extractor.sensitive_path_threshold == 10.0
    assert context.feature_extractor.directory_enum_window_size == 5
    assert context.risk_decay_engine.multiplicative_risk_factor == 0.80
