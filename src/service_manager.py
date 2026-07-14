"""Load service-instance configuration for ReMORA.

Milestone 2 uses this as the source of truth for real, decoy, and canary
service endpoints. The controller still makes the policy decision; this module
only resolves the configured targets.

Scope split:
- Web recon now: resolution for the HTTP-facing service surface used in the
  summer prototype
- Future work starts here: SSH, database, and admin service resolution once
  those extensions become active
"""

from pathlib import Path

import yaml


CONFIG_PATH = Path(__file__).resolve().parents[1] / "config" / "services.yaml"


class ServiceManager:
    """Read service instances from ``services.yaml``."""

    def __init__(self, config_path=CONFIG_PATH):
        self.config_path = Path(config_path)
        self.config = self._load_config()
        self.service_instances = self.config["service_instances"]

    def _load_config(self):
        with self.config_path.open("r", encoding="utf-8") as config_file:
            config = yaml.safe_load(config_file)

        if not isinstance(config, dict):
            raise ValueError("services.yaml must contain a YAML mapping")

        service_instances = config.get("service_instances")
        if not isinstance(service_instances, dict) or not service_instances:
            raise ValueError("services.yaml must define non-empty 'service_instances'")

        for name, service in service_instances.items():
            if not isinstance(service, dict):
                raise ValueError(f"service instance '{name}' must be a mapping")

            required_fields = ("type", "host", "ip", "mac", "switch_port", "port", "role")
            for field in required_fields:
                if field not in service:
                    raise ValueError(f"service instance '{name}' is missing '{field}'")

            if not isinstance(service["type"], str) or not service["type"]:
                raise ValueError(f"service instance '{name}' type must be a string")
            if not isinstance(service["host"], str) or not service["host"]:
                raise ValueError(f"service instance '{name}' host must be a string")
            if not isinstance(service["ip"], str) or not service["ip"]:
                raise ValueError(f"service instance '{name}' ip must be a string")
            if not isinstance(service["mac"], str) or not service["mac"]:
                raise ValueError(f"service instance '{name}' mac must be a string")
            if not isinstance(service["switch_port"], int):
                raise ValueError(f"service instance '{name}' switch_port must be an integer")
            if not isinstance(service["port"], int):
                raise ValueError(f"service instance '{name}' port must be an integer")
            if service["role"] not in {"real", "decoy", "canary"}:
                raise ValueError(
                    f"service instance '{name}' role must be real, decoy, or canary"
                )

        return config

    def get_service_instance(self, name):
        """Return a service instance by name."""
        return self.service_instances.get(name)

    def get_service_instance_by_ip(self, ip_address):
        """Return the first service instance matching an IP address."""

        for service in self.service_instances.values():
            if service["ip"] == ip_address:
                return service
        return None

    def get_service_name_by_ip(self, ip_address):
        """Return the service instance name for an IP address."""

        for name, service in self.service_instances.items():
            if service["ip"] == ip_address:
                return name
        return None

    def get_service_mac(self, name):
        """Return the MAC address for a configured service."""

        service = self.get_service_instance(name)
        if not service:
            return None
        return service["mac"]

    def get_service_ip(self, name):
        """Return the IP address for a configured service."""

        service = self.get_service_instance(name)
        if not service:
            return None
        return service["ip"]

    def get_service_port(self, name):
        """Return the service port for a configured service."""

        service = self.get_service_instance(name)
        if not service:
            return None
        return service["port"]

    def get_service_switch_port(self, name):
        """Return the switch port used to reach a configured service."""

        service = self.get_service_instance(name)
        if not service:
            return None
        return service["switch_port"]
