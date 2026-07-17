"""Planned OpenFlow visibility enforcement for abstract actions.

This adapter stays disconnected from live controller wiring and Mininet. It
translates abstract visibility actions into planned enforcement operations that
can be recorded or inspected by fake dependencies in tests.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

try:
    from core.interfaces import VisibilityAdapter
    from core.models import VisibilityAction
except ModuleNotFoundError:  # pragma: no cover - fallback for package-style imports
    from src.core.interfaces import VisibilityAdapter
    from src.core.models import VisibilityAction


_VALID_ACTION_TYPES = {"hide", "delay", "deceive", "canary"}
_VALID_LOGICAL_TARGETS = {"admin", "sensitive", "unknown_paths", "canary"}


@dataclass
class PlannedOpenFlowVisibilityAdapter(VisibilityAdapter):
    """Translate abstract visibility actions into planned enforcement calls."""

    flow_manager: Any
    service_manager: Any
    planned_operations: list[dict[str, Any]] = field(default_factory=list)
    enforcement_applied: bool = False
    plan_only: bool = True

    def apply_actions(
        self,
        actions: list[VisibilityAction],
        context: dict[str, object],
    ) -> list[dict[str, Any]]:
        self.enforcement_applied = False
        self.plan_only = True
        flow_manager = context.get("flow_manager", self.flow_manager)
        service_manager = context.get("service_manager", self.service_manager)

        planned_operations: list[dict[str, Any]] = []
        for action in actions:
            planned_operation = self._plan_operation(action, flow_manager, service_manager)
            planned_operations.append(planned_operation)
            self.planned_operations.append(planned_operation)

            if hasattr(flow_manager, "record_planned_operation"):
                flow_manager.record_planned_operation(planned_operation)

        return planned_operations

    def _plan_operation(
        self,
        action: VisibilityAction,
        flow_manager: Any,
        service_manager: Any,
    ) -> dict[str, Any]:
        if action.action_type not in _VALID_ACTION_TYPES:
            raise ValueError(f"unknown visibility action: {action.action_type}")
        if action.target_resource not in _VALID_LOGICAL_TARGETS:
            raise ValueError(f"unknown logical target resource: {action.target_resource}")

        target_service = self._resolve_logical_target(service_manager, action.target_resource)
        if action.action_type == "hide":
            flow_operation = "hidden_drop"
            return self._build_operation(action, flow_operation, target_service, None, flow_manager)
        if action.action_type == "delay":
            flow_operation = "delayed_drop"
            return self._build_operation(action, flow_operation, target_service, None, flow_manager)
        if action.action_type == "deceive":
            flow_operation = "deceptive_redirect"
            return self._build_operation(action, flow_operation, target_service, None, flow_manager)
        if action.action_type == "canary":
            canary_service = self._resolve_logical_target(service_manager, "canary")
            flow_operation = "canary_redirect"
            return self._build_operation(action, flow_operation, target_service, canary_service, flow_manager)

        raise ValueError(f"unknown visibility action: {action.action_type}")

    def _build_operation(
        self,
        action: VisibilityAction,
        flow_operation: str,
        target_service: Any,
        canary_service: Any,
        flow_manager: Any,
    ) -> dict[str, Any]:
        operation = {
            "client_id": action.client_id,
            "action_type": action.action_type,
            "logical_target": action.target_resource,
            "planned_flow_operation": flow_operation,
            "resolved_target": target_service,
            "timestamp": action.timestamp,
            "parameters": dict(action.parameters),
        }
        if canary_service is not None:
            operation["canary_resolved_target"] = canary_service
        if hasattr(flow_manager, "plan_operation"):
            flow_manager.plan_operation(operation)
        return operation

    def _resolve_logical_target(self, service_manager: Any, target_resource: str) -> Any:
        resolver_candidates = (
            "resolve_logical_target",
            "resolve_target",
            "get_service_instance",
            "get_service_instance_by_name",
        )
        for method_name in resolver_candidates:
            resolver = getattr(service_manager, method_name, None)
            if callable(resolver):
                resolved = resolver(target_resource)
                if resolved is not None:
                    return resolved
        raise ValueError(f"unable to resolve logical target: {target_resource}")
