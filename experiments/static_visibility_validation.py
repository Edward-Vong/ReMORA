"""Shared mode definitions for the static visibility validation script."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, Tuple


LEGACY_MODE = "legacy"
METHODOLOGY_MODE = "methodology"

_MODE_OUTPUT_FILENAMES = {
    LEGACY_MODE: "static_visibility_validation_legacy.json",
    METHODOLOGY_MODE: "static_visibility_validation_methodology.json",
}

_COMPAT_OUTPUT_FILENAME = "static_visibility_validation.json"

_MODE_HOST_MAP = {
    LEGACY_MODE: {
        "trusted": "trusted",
        "unknown": "unknown",
        "suspicious": "suspicious",
    },
    METHODOLOGY_MODE: {
        "normal": "trusted",
        "low_risk": "trusted",
        "restricted": "unknown",
        "high_risk": "suspicious",
        "deceptive": "suspicious",
    },
}


@dataclass(frozen=True)
class ValidationScenario:
    profile: str
    host_name: str
    service: str
    url: str
    expected_text: str | None = None
    expect_success: bool = True

    def to_dict(self) -> dict[str, object]:
        return {
            "profile": self.profile,
            "host_name": self.host_name,
            "service": self.service,
            "url": self.url,
            "expected_text": self.expected_text,
            "expect_success": self.expect_success,
        }


def get_mode_host_map(mode: str) -> dict[str, str]:
    if mode not in _MODE_HOST_MAP:
        raise ValueError(f"unknown validation mode: {mode}")
    return dict(_MODE_HOST_MAP[mode])


def get_default_output_path(repo_root: Path, mode: str) -> Path:
    if mode not in _MODE_OUTPUT_FILENAMES:
        raise ValueError(f"unknown validation mode: {mode}")
    return repo_root / "data" / "static_visibility" / _MODE_OUTPUT_FILENAMES[mode]


def get_compatibility_output_path(repo_root: Path) -> Path:
    return repo_root / "data" / "static_visibility" / _COMPAT_OUTPUT_FILENAME


def get_output_paths(repo_root: Path, mode: str, explicit_output: Path | None = None) -> Tuple[Path, ...]:
    if explicit_output is not None:
        return (explicit_output,)

    primary = get_default_output_path(repo_root, mode)
    if mode == LEGACY_MODE:
        return (primary, get_compatibility_output_path(repo_root))
    return (primary,)


def build_validation_scenarios(mode: str) -> Tuple[ValidationScenario, ...]:
    host_map = get_mode_host_map(mode)

    if mode == LEGACY_MODE:
        return (
            ValidationScenario(
                profile="trusted",
                host_name=host_map["trusted"],
                service="real_web",
                url="http://10.0.0.10/",
                expected_text="real_web",
            ),
            ValidationScenario(
                profile="trusted",
                host_name=host_map["trusted"],
                service="real_db",
                url="http://10.0.0.30:3306/",
                expected_text="real_db",
            ),
            ValidationScenario(
                profile="unknown",
                host_name=host_map["unknown"],
                service="real_web",
                url="http://10.0.0.10/",
                expected_text="real_web",
            ),
            ValidationScenario(
                profile="unknown",
                host_name=host_map["unknown"],
                service="real_db",
                url="http://10.0.0.30:3306/",
                expect_success=False,
            ),
            ValidationScenario(
                profile="suspicious",
                host_name=host_map["suspicious"],
                service="real_web",
                url="http://10.0.0.10/",
                expected_text="decoy_web",
            ),
            ValidationScenario(
                profile="suspicious",
                host_name=host_map["suspicious"],
                service="real_db",
                url="http://10.0.0.30:3306/",
                expected_text="decoy_db",
            ),
            ValidationScenario(
                profile="suspicious",
                host_name=host_map["suspicious"],
                service="admin",
                url="http://10.0.0.140:8080/",
                expected_text="canary_admin",
            ),
        )

    if mode == METHODOLOGY_MODE:
        return (
            ValidationScenario(
                profile="normal",
                host_name=host_map["normal"],
                service="real_web",
                url="http://10.0.0.10/",
                expected_text="real_web",
            ),
            ValidationScenario(
                profile="normal",
                host_name=host_map["normal"],
                service="real_db",
                url="http://10.0.0.30:3306/",
                expected_text="real_db",
            ),
            ValidationScenario(
                profile="low_risk",
                host_name=host_map["low_risk"],
                service="real_web",
                url="http://10.0.0.10/",
                expected_text="real_web",
            ),
            ValidationScenario(
                profile="low_risk",
                host_name=host_map["low_risk"],
                service="real_db",
                url="http://10.0.0.30:3306/",
                expected_text="real_db",
            ),
            ValidationScenario(
                profile="restricted",
                host_name=host_map["restricted"],
                service="real_web",
                url="http://10.0.0.10/",
                expected_text="real_web",
            ),
            ValidationScenario(
                profile="restricted",
                host_name=host_map["restricted"],
                service="real_db",
                url="http://10.0.0.30:3306/",
                expect_success=False,
            ),
            ValidationScenario(
                profile="high_risk",
                host_name=host_map["high_risk"],
                service="real_web",
                url="http://10.0.0.10/",
                expected_text="decoy_web",
            ),
            ValidationScenario(
                profile="high_risk",
                host_name=host_map["high_risk"],
                service="real_db",
                url="http://10.0.0.30:3306/",
                expected_text="decoy_db",
            ),
            ValidationScenario(
                profile="high_risk",
                host_name=host_map["high_risk"],
                service="admin",
                url="http://10.0.0.140:8080/",
                expected_text="canary_admin",
            ),
            ValidationScenario(
                profile="deceptive",
                host_name=host_map["deceptive"],
                service="real_web",
                url="http://10.0.0.10/",
                expected_text="decoy_web",
            ),
            ValidationScenario(
                profile="deceptive",
                host_name=host_map["deceptive"],
                service="real_db",
                url="http://10.0.0.30:3306/",
                expected_text="decoy_db",
            ),
            ValidationScenario(
                profile="deceptive",
                host_name=host_map["deceptive"],
                service="admin",
                url="http://10.0.0.140:8080/",
                expected_text="canary_admin",
            ),
        )

    raise ValueError(f"unknown validation mode: {mode}")

