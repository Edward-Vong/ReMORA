"""Load trust-level configuration for ReMORA.

Milestone 2 still uses static trust assignment. The controller maps each
client IP to a trust level from YAML and later phases can replace that lookup
with heuristic scoring.

Scope split:
- Web recon now: static trust labels used to steer the current HTTP-focused
  visibility policy
- Future work starts here: SSH, database, and admin-aware scoring and policy
  updates once progressive behavior is implemented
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
        self.clients = self.config.get("clients", {})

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

        return config

    def get_default_level(self):
        """Return the configured default level, or the first YAML level."""
        return self.config.get("default_level", next(iter(self.levels)))

    def get_level_for_ip(self, ip_address):
        """Return the configured trust level for a client IP."""

        for client in self.clients.values():
            if client["ip"] == ip_address:
                return client["level"]
        return self.get_default_level()

    def get_policy_for_level(self, level_name):
        """Return the configured policy name for a trust level."""

        level = self.levels.get(level_name)
        if not level:
            return None
        return level["policy"]
