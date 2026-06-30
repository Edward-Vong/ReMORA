"""Load trust-level configuration for ReMORA.

Milestone 1 does not score clients or assign trust dynamically. This module is
limited to reading and validating the YAML file that later milestones will use.
"""

from pathlib import Path

import yaml


CONFIG_PATH = Path(__file__).resolve().parents[1] / "config" / "trust_levels.yaml"


class TrustManager:
    """Read trust-level definitions from ``trust_levels.yaml``."""

    def __init__(self, config_path=CONFIG_PATH):
        self.config_path = Path(config_path)
        self.config = self._load_config()
        self.levels = self.config["levels"]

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

        default_level = config.get("default_level")
        if default_level is not None and default_level not in levels:
            raise ValueError("default_level must match a configured trust level")

        return config

    def get_default_level(self):
        """Return the configured default level, or the first YAML level."""
        return self.config.get("default_level", next(iter(self.levels)))
