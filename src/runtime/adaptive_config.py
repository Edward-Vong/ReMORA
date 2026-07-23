"""Typed adaptive profile configuration for feature extraction and recovery."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Optional

import yaml


CONFIG_PATH = Path(__file__).resolve().parents[2] / "config" / "adaptive_profiles.yaml"
DEFAULT_PROFILE_NAME = "test"
DEFAULT_ADAPTIVE_PROFILE_NAME = DEFAULT_PROFILE_NAME


@dataclass(frozen=True)
class AdaptiveProfile:
    """Profile values that shape adaptive observation and recovery behavior."""

    profile_name: str
    behavior_window_seconds: int
    directory_enum_window_size: int
    sensitive_path_normalization_max: float
    directory_enumeration_unique_path_max: float
    head_options_normalization_max: float
    ratio404_min_samples: int
    suspicious_404_ratio: float
    temporal_history_window_seconds: int
    repeated_verification_normalization_max: float
    continual_probing_normalization_max: float
    inferred_round_inactivity_gap_seconds: int
    clean_risk_decay_interval_seconds: int
    minimum_observations_before_recovery: int
    multiplicative_risk_factor: float
    visibility_recovery_interval_seconds: int
    restore_visibility_levels: int
    static_resource_exclusions: tuple[str, ...]


_BUILTIN_PROFILES: dict[str, dict[str, Any]] = {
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
        "static_resource_exclusions": ("favicon.ico", "css", "js", "images", "fonts"),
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
        "static_resource_exclusions": ("favicon.ico", "css", "js", "images", "fonts"),
    },
}


def _load_config_source(config_path: Optional[object], config: Optional[Mapping[str, Any]]) -> dict[str, Any]:
    if config is not None:
        return dict(config)

    if config_path is None:
        return {}

    path = Path(config_path)
    if not path.exists():
        return {}

    with path.open("r", encoding="utf-8") as config_file:
        loaded = yaml.safe_load(config_file)

    if not isinstance(loaded, dict):
        raise ValueError("adaptive_profiles.yaml must contain a YAML mapping")
    return loaded


def _coerce_profile_name(profile_name: Optional[object], default_name: str = DEFAULT_PROFILE_NAME) -> str:
    if profile_name is None:
        return default_name
    if not isinstance(profile_name, str) or not profile_name.strip():
        raise ValueError("adaptive profile name must be a non-empty string")
    return profile_name.strip()


def _validate_numeric_range(name: str, value: Any, *, minimum: Optional[float] = None, maximum: Optional[float] = None) -> None:
    numeric = float(value)
    if minimum is not None and numeric < minimum:
        raise ValueError(f"{name} must be >= {minimum}")
    if maximum is not None and numeric > maximum:
        raise ValueError(f"{name} must be <= {maximum}")


def _validate_profile_data(profile_name: str, profile_data: Mapping[str, Any]) -> AdaptiveProfile:
    required_fields = (
        "behavior_window_seconds",
        "directory_enum_window_size",
        "sensitive_path_normalization_max",
        "directory_enumeration_unique_path_max",
        "head_options_normalization_max",
        "ratio404_min_samples",
        "suspicious_404_ratio",
        "temporal_history_window_seconds",
        "repeated_verification_normalization_max",
        "continual_probing_normalization_max",
        "inferred_round_inactivity_gap_seconds",
        "clean_risk_decay_interval_seconds",
        "minimum_observations_before_recovery",
        "multiplicative_risk_factor",
        "visibility_recovery_interval_seconds",
        "restore_visibility_levels",
        "static_resource_exclusions",
    )

    for field_name in required_fields:
        if field_name not in profile_data:
            raise ValueError(f"adaptive profile {profile_name!r} is missing {field_name}")

    behavior_window_seconds = int(profile_data["behavior_window_seconds"])
    directory_enum_window_size = int(profile_data["directory_enum_window_size"])
    temporal_history_window_seconds = int(profile_data["temporal_history_window_seconds"])
    ratio404_min_samples = int(profile_data["ratio404_min_samples"])
    repeated_verification_normalization_max = float(profile_data["repeated_verification_normalization_max"])
    continual_probing_normalization_max = float(profile_data["continual_probing_normalization_max"])
    inferred_round_inactivity_gap_seconds = int(profile_data["inferred_round_inactivity_gap_seconds"])
    clean_risk_decay_interval_seconds = int(profile_data["clean_risk_decay_interval_seconds"])
    minimum_observations_before_recovery = int(profile_data["minimum_observations_before_recovery"])
    visibility_recovery_interval_seconds = int(profile_data["visibility_recovery_interval_seconds"])
    restore_visibility_levels = int(profile_data["restore_visibility_levels"])

    if behavior_window_seconds <= 0:
        raise ValueError("behavior_window_seconds must be positive")
    if directory_enum_window_size <= 0:
        raise ValueError("directory_enum_window_size must be positive")
    if temporal_history_window_seconds <= 0:
        raise ValueError("temporal_history_window_seconds must be positive")
    if ratio404_min_samples <= 0:
        raise ValueError("ratio404_min_samples must be positive")
    if repeated_verification_normalization_max < 0 or continual_probing_normalization_max < 0:
        raise ValueError("normalization maxima must be non-negative")
    if inferred_round_inactivity_gap_seconds <= 0:
        raise ValueError("inferred_round_inactivity_gap_seconds must be positive")
    if clean_risk_decay_interval_seconds <= 0:
        raise ValueError("clean_risk_decay_interval_seconds must be positive")
    if minimum_observations_before_recovery <= 0:
        raise ValueError("minimum_observations_before_recovery must be positive")
    if visibility_recovery_interval_seconds <= 0:
        raise ValueError("visibility_recovery_interval_seconds must be positive")
    if restore_visibility_levels <= 0:
        raise ValueError("restore_visibility_levels must be positive")

    _validate_numeric_range("suspicious_404_ratio", profile_data["suspicious_404_ratio"], minimum=0.0, maximum=1.0)
    _validate_numeric_range("multiplicative_risk_factor", profile_data["multiplicative_risk_factor"], minimum=0.0, maximum=1.0)
    _validate_numeric_range("sensitive_path_normalization_max", profile_data["sensitive_path_normalization_max"], minimum=0.0)
    _validate_numeric_range(
        "directory_enumeration_unique_path_max",
        profile_data["directory_enumeration_unique_path_max"],
        minimum=0.0,
    )
    _validate_numeric_range(
        "head_options_normalization_max",
        profile_data["head_options_normalization_max"],
        minimum=0.0,
    )

    exclusions = profile_data["static_resource_exclusions"]
    if not isinstance(exclusions, (list, tuple)) or not exclusions:
        raise ValueError("static_resource_exclusions must be a non-empty list or tuple")

    normalized_exclusions = []
    for exclusion in exclusions:
        if not isinstance(exclusion, str) or not exclusion.strip():
            raise ValueError("static_resource_exclusions entries must be non-empty strings")
        normalized_exclusions.append(exclusion.strip())

    return AdaptiveProfile(
        profile_name=profile_name,
        behavior_window_seconds=behavior_window_seconds,
        directory_enum_window_size=directory_enum_window_size,
        sensitive_path_normalization_max=float(profile_data["sensitive_path_normalization_max"]),
        directory_enumeration_unique_path_max=float(profile_data["directory_enumeration_unique_path_max"]),
        head_options_normalization_max=float(profile_data["head_options_normalization_max"]),
        ratio404_min_samples=ratio404_min_samples,
        suspicious_404_ratio=float(profile_data["suspicious_404_ratio"]),
        temporal_history_window_seconds=temporal_history_window_seconds,
        repeated_verification_normalization_max=repeated_verification_normalization_max,
        continual_probing_normalization_max=continual_probing_normalization_max,
        inferred_round_inactivity_gap_seconds=inferred_round_inactivity_gap_seconds,
        clean_risk_decay_interval_seconds=clean_risk_decay_interval_seconds,
        minimum_observations_before_recovery=minimum_observations_before_recovery,
        multiplicative_risk_factor=float(profile_data["multiplicative_risk_factor"]),
        visibility_recovery_interval_seconds=visibility_recovery_interval_seconds,
        restore_visibility_levels=restore_visibility_levels,
        static_resource_exclusions=tuple(normalized_exclusions),
    )


def load_adaptive_profile(
    profile_name: Optional[object] = None,
    *,
    config_path: Optional[object] = CONFIG_PATH,
    config: Optional[Mapping[str, Any]] = None,
) -> AdaptiveProfile:
    """Load one adaptive configuration profile from YAML or built-in defaults."""

    requested_profile_name = _coerce_profile_name(profile_name)
    loaded_config = _load_config_source(config_path, config)

    if "adaptive_profiles" in loaded_config or "profiles" in loaded_config:
        container = loaded_config.get("adaptive_profiles")
        if container is None:
            container = loaded_config.get("profiles")
        if not isinstance(container, Mapping):
            raise ValueError("adaptive_profiles.yaml profiles must be a mapping")

        selected_profile_name = _coerce_profile_name(
            loaded_config.get("default_profile")
            or loaded_config.get("selected_profile")
            or requested_profile_name,
        )
        if requested_profile_name != DEFAULT_PROFILE_NAME:
            selected_profile_name = requested_profile_name

        if selected_profile_name not in container:
            raise ValueError(f"unknown adaptive profile: {selected_profile_name}")

        profile_data = container[selected_profile_name]
        if not isinstance(profile_data, Mapping):
            raise ValueError(f"adaptive profile {selected_profile_name!r} must be a mapping")
        return _validate_profile_data(selected_profile_name, profile_data)

    if loaded_config:
        legacy_profile_name = requested_profile_name
        if legacy_profile_name not in _BUILTIN_PROFILES:
            raise ValueError(f"unknown adaptive profile: {legacy_profile_name}")
        merged = dict(_BUILTIN_PROFILES[legacy_profile_name])
        merged.update(loaded_config)
        return _validate_profile_data(legacy_profile_name, merged)

    if requested_profile_name not in _BUILTIN_PROFILES:
        raise ValueError(f"unknown adaptive profile: {requested_profile_name}")
    return _validate_profile_data(requested_profile_name, _BUILTIN_PROFILES[requested_profile_name])


DEFAULT_ADAPTIVE_PROFILE = load_adaptive_profile(DEFAULT_PROFILE_NAME, config_path=None)
