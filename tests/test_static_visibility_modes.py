from pathlib import Path

import pytest

from experiments.static_visibility_validation import (
    LEGACY_MODE,
    METHODOLOGY_MODE,
    build_validation_scenarios,
    get_compatibility_output_path,
    get_default_output_path,
    get_mode_host_map,
    get_output_paths,
)


def test_legacy_mode_configuration_uses_existing_labels():
    scenarios = build_validation_scenarios(LEGACY_MODE)
    profiles = [scenario.profile for scenario in scenarios]

    assert profiles == [
        "trusted",
        "trusted",
        "unknown",
        "unknown",
        "suspicious",
        "suspicious",
        "suspicious",
    ]
    assert get_mode_host_map(LEGACY_MODE) == {
        "trusted": "trusted",
        "unknown": "unknown",
        "suspicious": "suspicious",
    }


def test_methodology_mode_configuration_uses_aliases():
    scenarios = build_validation_scenarios(METHODOLOGY_MODE)
    profiles = [scenario.profile for scenario in scenarios]

    assert profiles == [
        "normal",
        "normal",
        "low_risk",
        "low_risk",
        "restricted",
        "restricted",
        "high_risk",
        "high_risk",
        "high_risk",
        "deceptive",
        "deceptive",
        "deceptive",
    ]
    assert get_mode_host_map(METHODOLOGY_MODE) == {
        "normal": "trusted",
        "low_risk": "trusted",
        "restricted": "unknown",
        "high_risk": "suspicious",
        "deceptive": "suspicious",
    }
    assert scenarios[-1].host_name == "suspicious"
    assert scenarios[4].expected_text == "real_web"
    assert scenarios[5].expect_success is False


def test_output_paths_include_backward_compatibility_for_legacy_mode(tmp_path):
    primary = get_default_output_path(tmp_path, LEGACY_MODE)
    compat = get_compatibility_output_path(tmp_path)
    output_paths = get_output_paths(tmp_path, LEGACY_MODE)

    assert output_paths == (primary, compat)
    assert primary.name == "static_visibility_validation_legacy.json"
    assert compat.name == "static_visibility_validation.json"


def test_methodology_mode_has_mode_specific_output_path_only(tmp_path):
    primary = get_default_output_path(tmp_path, METHODOLOGY_MODE)
    output_paths = get_output_paths(tmp_path, METHODOLOGY_MODE)

    assert output_paths == (primary,)
    assert primary.name == "static_visibility_validation_methodology.json"


def test_unknown_mode_fails_clearly(tmp_path):
    with pytest.raises(ValueError, match="unknown validation mode"):
        build_validation_scenarios("mystery")
    with pytest.raises(ValueError, match="unknown validation mode"):
        get_default_output_path(tmp_path, "mystery")


def test_root_compatibility_wrapper_reexports_canonical_module():
    import static_visibility_validation as compat

    assert compat.LEGACY_MODE == LEGACY_MODE
    assert compat.METHODOLOGY_MODE == METHODOLOGY_MODE
    assert compat.get_mode_host_map(LEGACY_MODE) == get_mode_host_map(LEGACY_MODE)
