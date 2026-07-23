from pathlib import Path

import pytest
import yaml

from src.policy.policy_engine import DEFAULT_POLICY_BANDS, ThresholdPolicyEngine
from src.risk.risk_engine import (
    DEFAULT_BEHAVIOR_FEATURE_WEIGHTS,
    DEFAULT_TEMPORAL_FEATURE_WEIGHTS,
    DefaultRiskEngine,
)
from src.risk.decay import DEFAULT_RISK_DECAY_CONFIG, RiskDecayEngine
from src.runtime import RuntimeContext
from src.visibility.visibility_engine import DefaultVisibilityEngine


def _write_yaml(path: Path, data: dict) -> None:
    path.write_text(yaml.safe_dump(data, sort_keys=True), encoding="utf-8")


def test_risk_engine_loads_config_from_path_and_falls_back_when_missing(tmp_path):
    config_path = tmp_path / "risk_engine.yaml"
    _write_yaml(
        config_path,
        {
            "group_weights": {
                "behavior": 0.90,
                "temporal": 0.05,
                "context": 0.05,
            },
            "behavior_feature_weights": {
                "sensitive_path": 0.99,
            },
            "temporal_feature_weights": {
                "continued_probing": 0.10,
            },
        },
    )

    engine = DefaultRiskEngine(config_path=config_path)
    assert engine.behavior_weight == 0.90
    assert engine.temporal_weight == 0.05
    assert engine.context_weight == 0.05
    assert engine.behavior_feature_weights["sensitive_path"] == 0.99
    assert engine.behavior_feature_weights["directory_enum"] == DEFAULT_BEHAVIOR_FEATURE_WEIGHTS["directory_enum"]
    assert engine.temporal_feature_weights["continued_probing"] == 0.10
    assert engine.temporal_feature_weights["repeated_verification"] == DEFAULT_TEMPORAL_FEATURE_WEIGHTS["repeated_verification"]

    missing_engine = DefaultRiskEngine(config_path=tmp_path / "missing-risk.yaml")
    assert missing_engine.behavior_weight == 0.80
    assert missing_engine.temporal_weight == 0.20
    assert missing_engine.context_weight == 0.00
    assert missing_engine.behavior_feature_weights == DEFAULT_BEHAVIOR_FEATURE_WEIGHTS
    assert missing_engine.temporal_feature_weights == DEFAULT_TEMPORAL_FEATURE_WEIGHTS


def test_risk_engine_rejects_malformed_config(tmp_path):
    config_path = tmp_path / "risk_engine.yaml"
    config_path.write_text("- not-a-mapping\n", encoding="utf-8")

    with pytest.raises(ValueError, match="risk_engine.yaml must contain a YAML mapping"):
        DefaultRiskEngine(config_path=config_path)


def test_policy_engine_loads_config_from_path_and_falls_back_when_missing(tmp_path):
    config_path = tmp_path / "policy_engine.yaml"
    _write_yaml(
        config_path,
        {
            "thresholds": {
                "normal": 10.0,
                "low_risk": 20.0,
                "restricted": 30.0,
                "high_risk": 40.0,
                "deceptive": 50.0,
            }
        },
    )

    engine = ThresholdPolicyEngine(config_path=config_path)
    assert engine.policy_bands == (
        (10.0, "normal"),
        (20.0, "low_risk"),
        (30.0, "restricted"),
        (40.0, "high_risk"),
        (50.0, "deceptive"),
    )

    missing_engine = ThresholdPolicyEngine(config_path=tmp_path / "missing-policy.yaml")
    assert missing_engine.policy_bands == DEFAULT_POLICY_BANDS


def test_policy_engine_rejects_malformed_config(tmp_path):
    config_path = tmp_path / "policy_engine.yaml"
    config_path.write_text("- not-a-mapping\n", encoding="utf-8")

    with pytest.raises(ValueError, match="policy_engine.yaml must contain a YAML mapping"):
        ThresholdPolicyEngine(config_path=config_path)


def test_visibility_engine_loads_config_from_path_and_falls_back_when_missing(tmp_path):
    config_path = tmp_path / "visibility_engine.yaml"
    _write_yaml(
        config_path,
        {
            "policy_actions": {
                "normal": [],
                "low_risk": [
                    {"action_type": "hide", "target_resource": "sensitive"},
                ],
            }
        },
    )

    engine = DefaultVisibilityEngine(config_path=config_path)
    assert engine.policy_actions["low_risk"][0]["target_resource"] == "sensitive"
    assert engine.policy_actions["restricted"][1]["target_resource"] == "unknown_paths"

    missing_engine = DefaultVisibilityEngine(config_path=tmp_path / "missing-visibility.yaml")
    assert missing_engine.policy_actions["low_risk"][0]["target_resource"] == "admin"
    assert missing_engine.policy_actions["restricted"][1]["action_type"] == "delay"


def test_visibility_engine_rejects_malformed_config(tmp_path):
    config_path = tmp_path / "visibility_engine.yaml"
    config_path.write_text("- not-a-mapping\n", encoding="utf-8")

    with pytest.raises(ValueError, match="visibility_engine.yaml must contain a YAML mapping"):
        DefaultVisibilityEngine(config_path=config_path)


def test_runtime_context_passes_config_objects_into_engines():
    context = RuntimeContext(
        risk_engine_config={
            "group_weights": {
                "behavior": 0.95,
                "temporal": 0.03,
                "context": 0.02,
            },
            "behavior_feature_weights": {
                "sensitive_path": 0.50,
            },
        },
        risk_decay_config={
            "clean_risk_decay_interval_seconds": 120,
            "multiplicative_risk_factor": 0.9,
            "minimum_observations_before_recovery": 2,
            "recovery_policy_step": 1,
            "visibility_recovery_interval_seconds": 600,
            "restore_visibility_levels": 1,
        },
        policy_engine_config={
            "thresholds": {
                "normal": 5.0,
                "low_risk": 15.0,
                "restricted": 25.0,
                "high_risk": 35.0,
                "deceptive": 45.0,
            }
        },
        visibility_engine_config={
            "policy_actions": {
                "deceptive": [
                    {"action_type": "canary", "target_resource": "admin"},
                ]
            }
        },
    )

    assert context.risk_engine.behavior_weight == 0.95
    assert context.risk_engine.behavior_feature_weights["sensitive_path"] == 0.50
    assert context.risk_decay_engine.clean_window_seconds == 120
    assert context.risk_decay_engine.clean_risk_decay_interval_seconds == 120
    assert context.risk_decay_engine.multiplicative_risk_factor == 0.9
    assert context.risk_decay_engine.visibility_recovery_interval_seconds == 600
    assert context.policy_engine.policy_bands == (
        (5.0, "normal"),
        (15.0, "low_risk"),
        (25.0, "restricted"),
        (35.0, "high_risk"),
        (45.0, "deceptive"),
    )
    assert context.visibility_engine.policy_actions["deceptive"] == [
        {"action_type": "canary", "target_resource": "admin"}
    ]


def test_risk_decay_engine_loads_config_from_path_and_falls_back_when_missing(tmp_path):
    config_path = tmp_path / "risk_decay.yaml"
    _write_yaml(
        config_path,
        {
            "clean_risk_decay_interval_seconds": 45,
            "decay_step": 7,
            "multiplicative_risk_factor": 0.75,
            "minimum_observations_before_recovery": 4,
            "recovery_policy_step": 1,
            "visibility_recovery_interval_seconds": 1200,
            "restore_visibility_levels": 1,
        },
    )

    engine = RiskDecayEngine(config_path=config_path)
    assert engine.clean_window_seconds == 45
    assert engine.clean_risk_decay_interval_seconds == 45
    assert engine.decay_step == 7.0
    assert engine.multiplicative_risk_factor == 0.75
    assert engine.minimum_observations_before_recovery == 4
    assert engine.recovery_policy_step == 1
    assert engine.visibility_recovery_interval_seconds == 1200

    missing_engine = RiskDecayEngine(config_path=tmp_path / "missing-risk-decay.yaml")
    assert missing_engine.clean_window_seconds == DEFAULT_RISK_DECAY_CONFIG["clean_window_seconds"]
    assert missing_engine.clean_risk_decay_interval_seconds == DEFAULT_RISK_DECAY_CONFIG["clean_risk_decay_interval_seconds"]
    assert missing_engine.decay_step == DEFAULT_RISK_DECAY_CONFIG["decay_step"]
    assert missing_engine.multiplicative_risk_factor == 1.0
    assert (
        missing_engine.minimum_observations_before_recovery
        == DEFAULT_RISK_DECAY_CONFIG["minimum_observations_before_recovery"]
    )
    assert missing_engine.recovery_policy_step == DEFAULT_RISK_DECAY_CONFIG["recovery_policy_step"]
    assert missing_engine.visibility_recovery_interval_seconds == DEFAULT_RISK_DECAY_CONFIG["visibility_recovery_interval_seconds"]


def test_runtime_context_loads_config_from_directory(tmp_path):
    _write_yaml(
        tmp_path / "risk_engine.yaml",
        {
            "group_weights": {
                "behavior": 0.70,
                "temporal": 0.20,
                "context": 0.10,
            }
        },
    )
    _write_yaml(
        tmp_path / "risk_decay.yaml",
        {
            "clean_risk_decay_interval_seconds": 600,
            "multiplicative_risk_factor": 0.8,
            "minimum_observations_before_recovery": 5,
            "recovery_policy_step": 1,
            "visibility_recovery_interval_seconds": 900,
            "restore_visibility_levels": 1,
        },
    )
    _write_yaml(
        tmp_path / "policy_engine.yaml",
        {
            "thresholds": {
                "normal": 11.0,
                "low_risk": 22.0,
                "restricted": 33.0,
                "high_risk": 44.0,
                "deceptive": 55.0,
            }
        },
    )
    _write_yaml(
        tmp_path / "visibility_engine.yaml",
        {
            "policy_actions": {
                "low_risk": [
                    {"action_type": "hide", "target_resource": "sensitive"},
                ]
            }
        },
    )

    context = RuntimeContext(config_dir=tmp_path)

    assert context.risk_engine.behavior_weight == 0.70
    assert context.risk_decay_engine.clean_window_seconds == 600
    assert context.risk_decay_engine.multiplicative_risk_factor == 0.8
    assert context.policy_engine.policy_bands[0] == (11.0, "normal")
    assert context.visibility_engine.policy_actions["low_risk"][0]["target_resource"] == "sensitive"
