"""Load visibility policies for ReMORA.

This module only exposes the YAML-defined policies. It does not decide which
client receives which policy and never installs OpenFlow rules.

Scope split:
- Web recon now: policy lookup for the current HTTP-visible service surface
- Future work starts here: SSH, database, and admin policy branches once the
  service set expands
"""

from pathlib import Path

import yaml


CONFIG_PATH = Path(__file__).resolve().parents[1] / "config" / "visibility_policy.yaml"


class VisibilityManager:
    """Read visibility policies from ``visibility_policy.yaml``."""

    def __init__(self, config_path=CONFIG_PATH):
        self.config_path = Path(config_path)
        self.config = self._load_config()
        self.policies = self.config["policies"]

    def _load_config(self):
        with self.config_path.open("r", encoding="utf-8") as config_file:
            config = yaml.safe_load(config_file)

        if not isinstance(config, dict):
            raise ValueError("visibility_policy.yaml must contain a YAML mapping")

        policies = config.get("policies")
        if not isinstance(policies, dict) or not policies:
            raise ValueError("visibility_policy.yaml must define non-empty 'policies'")

        for name, policy in policies.items():
            if not isinstance(policy, dict):
                raise ValueError(f"visibility policy '{name}' must be a mapping")
            for service_name, target in policy.items():
                if not isinstance(service_name, str) or not service_name:
                    raise ValueError(f"visibility policy '{name}' has an invalid service name")
                if not isinstance(target, str) or not target:
                    raise ValueError(f"visibility policy '{name}' has an invalid target")

        return config

    def get_policy(self, name):
        """Return a visibility policy by name."""
        return self.policies.get(name)

    def get_target_for_service(self, policy_name, service_name):
        """Return the configured target for one service under a policy."""

        policy = self.get_policy(policy_name)
        if not policy:
            return None
        return policy.get(service_name)
