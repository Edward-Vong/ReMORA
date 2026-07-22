"""Legacy static visibility policy lookup for ReMORA.

This module keeps the baseline visibility path working by exposing the YAML
defined static policies and compatibility aliases. It does not compute risk,
does not choose adaptive policies, and never installs OpenFlow rules.

Scope split:
- Legacy/static path: static baseline visibility and compatibility mapping
- Adaptive path: policy resolution and action selection in the runtime
  adaptive modules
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
        self.aliases = self.config.get("aliases", {})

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

        aliases = config.get("aliases", {})
        if not isinstance(aliases, dict):
            raise ValueError("visibility_policy.yaml 'aliases' must be a mapping")
        for alias_name, canonical_policy in aliases.items():
            if not isinstance(alias_name, str) or not alias_name:
                raise ValueError("visibility_policy.yaml aliases must use non-empty string keys")
            if not isinstance(canonical_policy, str) or not canonical_policy:
                raise ValueError(f"visibility policy alias '{alias_name}' must map to a string")
            if canonical_policy not in policies:
                raise ValueError(
                    f"visibility policy alias '{alias_name}' must reference a configured policy"
                )

        return config

    def _canonical_policy_name(self, policy_name):
        """Return the configured canonical policy for a policy name or alias."""

        if policy_name in self.policies:
            return policy_name
        return self.aliases.get(policy_name)

    def get_policy(self, name):
        """Return a visibility policy by name."""

        canonical_policy_name = self._canonical_policy_name(name)
        if canonical_policy_name is None:
            return None
        return self.policies.get(canonical_policy_name)

    def get_target_for_service(self, policy_name, service_name):
        """Return the configured target for one service under a policy."""

        policy = self.get_policy(policy_name)
        if not policy:
            return None
        return policy.get(service_name)
