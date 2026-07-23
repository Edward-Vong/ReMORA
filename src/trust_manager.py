"""Legacy static trust compatibility for ReMORA.

This module keeps the Milestone 2 static baseline working by mapping client
IP addresses to legacy trust labels and compatibility aliases from YAML.
It is not the adaptive risk engine and does not compute behavior scores.

Scope split:
- Legacy/static path: static trust labels and alias resolution for the current
  visibility baseline
- Adaptive path: observation-driven scoring and policy selection in
  ``RiskEngine`` and ``PolicyEngine``
"""

import os
from pathlib import Path

import yaml


CONFIG_PATH = Path(__file__).resolve().parents[1] / "config" / "trust_levels.yaml"
EXPERIMENT_STATIC_PROFILE_ENV = "REMORA_EXPERIMENT_STATIC_PROFILE"


class TrustManager:
    """Read trust-level definitions from ``trust_levels.yaml``."""

    def __init__(self, config_path=CONFIG_PATH):
        self.config_path = Path(config_path)
        self.config = self._load_config()
        self.levels = self.config["levels"]
        self.clients = self.config.get("clients", {})
        self.aliases = self.config.get("aliases", {})

    def _load_config(self):
        with self.config_path.open("r", encoding="utf-8") as config_file:
            config = yaml.safe_load(config_file)

        if not isinstance(config, dict):
            raise ValueError("trust_levels.yaml must contain a YAML mapping")

        levels = config.get("levels")
        if not isinstance(levels, dict) or not levels:
            raise ValueError("trust_levels.yaml must define non-empty 'levels'")

        for name, definition in levels.items():
            if not isinstance(definition, dict):
                raise ValueError(f"trust level '{name}' must be a mapping")

            required_fields = ("min_score", "max_score", "policy")
            for field in required_fields:
                if field not in definition:
                    raise ValueError(f"trust level '{name}' is missing '{field}'")

            min_score = definition["min_score"]
            max_score = definition["max_score"]
            policy = definition["policy"]

            if not isinstance(min_score, int) or not isinstance(max_score, int):
                raise ValueError(f"trust level '{name}' scores must be integers")
            if min_score > max_score:
                raise ValueError(f"trust level '{name}' min_score exceeds max_score")
            if not isinstance(policy, str) or not policy:
                raise ValueError(f"trust level '{name}' policy must be a string")

        clients = config.get("clients", {})
        if not isinstance(clients, dict):
            raise ValueError("trust_levels.yaml 'clients' must be a mapping")

        for client_name, client in clients.items():
            if not isinstance(client, dict):
                raise ValueError(f"client '{client_name}' must be a mapping")
            if "ip" not in client or "level" not in client:
                raise ValueError(f"client '{client_name}' must define 'ip' and 'level'")
            if not isinstance(client["ip"], str) or not client["ip"]:
                raise ValueError(f"client '{client_name}' ip must be a string")
            if client["level"] not in levels:
                raise ValueError(f"client '{client_name}' level must reference a trust level")

        default_level = config.get("default_level")
        if default_level is not None and default_level not in levels:
            raise ValueError("default_level must match a configured trust level")

        aliases = config.get("aliases", {})
        if not isinstance(aliases, dict):
            raise ValueError("trust_levels.yaml 'aliases' must be a mapping")
        for alias_name, canonical_level in aliases.items():
            if not isinstance(alias_name, str) or not alias_name:
                raise ValueError("trust_levels.yaml aliases must use non-empty string keys")
            if not isinstance(canonical_level, str) or not canonical_level:
                raise ValueError(f"trust level alias '{alias_name}' must map to a string")
            if canonical_level not in levels:
                raise ValueError(
                    f"trust level alias '{alias_name}' must reference a configured trust level"
                )

        return config

    def _canonical_level_name(self, level_name):
        """Return the configured canonical trust level for a level or alias."""

        if level_name in self.levels:
            return level_name
        return self.aliases.get(level_name)

    def get_default_level(self):
        """Return the configured default level, or the first YAML level."""
        return self.config.get("default_level", next(iter(self.levels)))

    def get_level_for_ip(self, ip_address):
        """Return the configured trust level for a client IP."""

        override = os.environ.get(EXPERIMENT_STATIC_PROFILE_ENV)
        if override:
            canonical = self._canonical_level_name(override.strip())
            if canonical is None:
                raise ValueError(
                    f"{EXPERIMENT_STATIC_PROFILE_ENV} must name a configured trust level or alias"
                )
            return canonical

        for client in self.clients.values():
            if client["ip"] == ip_address:
                return client["level"]
        return self.get_default_level()

    def get_policy_for_level(self, level_name):
        """Return the configured policy name for a trust level."""

        canonical_level_name = self._canonical_level_name(level_name)
        if canonical_level_name is None:
            return None

        level = self.levels.get(canonical_level_name)
        if not level:
            return None
        return level["policy"]
