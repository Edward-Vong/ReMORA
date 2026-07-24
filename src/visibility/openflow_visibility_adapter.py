"""OpenFlow visibility enforcement for abstract actions.

This adapter turns abstract :class:`VisibilityAction` objects into concrete
OpenFlow-oriented enforcement calls using the existing ``FlowManager`` helper.
It stays responsible for enforcement only; policy selection and feature
scoring remain outside this module.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

try:
    from core.interfaces import VisibilityAdapter
    from core.models import VisibilityAction
except ModuleNotFoundError:  # pragma: no cover - fallback for package-style imports
    from src.core.interfaces import VisibilityAdapter
    from src.core.models import VisibilityAction


ETH_TYPE_ARP = 0x0806
ETH_TYPE_IP = 0x0800
ARP_REQUEST = 1
ARP_REPLY = 2

_VALID_ACTION_TYPES = {"hide", "delay", "deceive", "canary", "visible"}
_VALID_LOGICAL_TARGETS = {"admin", "sensitive", "unknown_paths", "canary"}
_DEFAULT_DELAY_SECONDS = 1.0
LOGGER = logging.getLogger(__name__)


def _as_float(value: Any, default: float) -> float:
    try:
        if value is None:
            return float(default)
        return float(value)
    except (TypeError, ValueError):
        return float(default)


@dataclass
class OpenFlowVisibilityAdapter(VisibilityAdapter):
    """Translate abstract visibility actions into concrete FlowManager calls."""

    flow_manager: Any
    service_manager: Any
    logical_target_resolver: Optional[Callable[[str, str, Any], Any]] = None
    planned_operations: list[dict[str, Any]] = field(default_factory=list)
    enforcement_applied: bool = False
    plan_only: bool = False

    def apply_actions(
        self,
        actions: list[VisibilityAction],
        context: dict[str, object],
    ) -> list[dict[str, Any]]:
        """Apply the supplied abstract actions.

        The adapter records a compact summary of the concrete enforcement calls
        and marks ``enforcement_applied`` only when all requested actions were
        installed successfully.
        """

        self.planned_operations = []
        self.enforcement_applied = False

        if not actions:
            return []

        flow_manager = context.get("flow_manager", self.flow_manager)
        service_manager = context.get("service_manager", self.service_manager)
        datapath = context.get("datapath")
        msg = context.get("msg")
        observation = context.get("observation")
        in_port = context.get("in_port")
        if datapath is None or msg is None or observation is None or in_port is None:
            raise ValueError(
                "adaptive OpenFlow enforcement requires datapath, msg, observation, and in_port"
            )

        applied_operations: list[dict[str, Any]] = []
        try:
            for action in actions:
                concrete_operation = self._apply_action(
                    action=action,
                    flow_manager=flow_manager,
                    service_manager=service_manager,
                    datapath=datapath,
                    msg=msg,
                    observation=observation,
                    in_port=in_port,
                )
                concrete_operation["matches_current_packet"] = self._matches_current_packet(
                    observation,
                    concrete_operation.get("resolved_target") or {},
                )
                applied_operations.append(concrete_operation)
                self.planned_operations.append(concrete_operation)
                self._log_enforcement(concrete_operation)
        except Exception:
            self.enforcement_applied = False
            raise

        # Rules for the complete policy may be installed while the packet that
        # triggered reevaluation targets a different service. Only suppress
        # legacy forwarding when an installed action actually handles this
        # packet; otherwise ARP/IP traffic would be silently stranded.
        self.enforcement_applied = any(
            operation.get("matches_current_packet", True)
            for operation in applied_operations
        )
        return applied_operations

    def _matches_current_packet(self, observation: Any, target_service: Any) -> bool:
        metadata = getattr(observation, "raw_event_metadata", {}) or {}
        protocol = self._packet_protocol(observation)
        if protocol == "arp":
            current_target = metadata.get("arp_dst_ip")
        elif protocol == "ipv4":
            current_target = metadata.get("ipv4_dst")
        else:
            current_target = None
        # Older callers/tests may not provide destination metadata. Preserve
        # their prior behavior while real packet observations remain precise.
        if current_target is None:
            return True
        return current_target == target_service.get("ip")

    def _log_action_operation(self, action: VisibilityAction, operation_name: str, **fields: Any) -> None:
        details = ", ".join(
            f"{name}={value!r}({type(value).__name__})"
            for name, value in fields.items()
        )
        LOGGER.info(
            "openflow action dispatch action=%s target=%s operation=%s %s",
            action.action_type,
            action.target_resource,
            operation_name,
            details,
        )

    def _apply_action(
        self,
        *,
        action: VisibilityAction,
        flow_manager: Any,
        service_manager: Any,
        datapath: Any,
        msg: Any,
        observation: Any,
        in_port: Any,
    ) -> dict[str, Any]:
        if action.action_type not in _VALID_ACTION_TYPES:
            raise ValueError(f"unknown visibility action: {action.action_type}")
        if action.target_resource not in _VALID_LOGICAL_TARGETS:
            raise ValueError(f"unknown logical target resource: {action.target_resource}")

        target_service = self._resolve_target_service(service_manager, action)
        match = self._build_match(datapath, observation, action, target_service)
        buffer_id = getattr(msg, "buffer_id", None)
        no_buffer_id = getattr(getattr(datapath, "ofproto", None), "OFP_NO_BUFFER", None)
        requires_packet_out = buffer_id is None or buffer_id == no_buffer_id

        if action.action_type in {"hide", "delay"}:
            timeout_seconds = self._delay_seconds(action) if action.action_type == "delay" else 0.0
            self._log_action_operation(
                action,
                "install_hidden_drop",
                priority=getattr(flow_manager, "PRIORITY_HIDDEN", 300),
                idle_timeout=timeout_seconds,
                hard_timeout=timeout_seconds,
                buffer_id=buffer_id,
                in_port=in_port,
            )
            flow_manager.install_hidden_drop(
                datapath,
                match,
                priority=getattr(flow_manager, "PRIORITY_HIDDEN", 300),
                idle_timeout=timeout_seconds,
                hard_timeout=timeout_seconds,
                buffer_id=buffer_id,
            )
            return self._summarize_operation(
                action=action,
                flow_operation="hidden_drop" if action.action_type == "hide" else "delayed_drop",
                target_service=target_service,
                match=match,
                buffer_id=buffer_id,
                packet_protocol=self._packet_protocol(observation),
                in_port=in_port,
                flow_manager_method="install_hidden_drop",
            )

        if action.action_type == "visible":
            self._log_action_operation(
                action,
                "install_visible_forwarding",
                out_port=target_service["switch_port"],
                priority=getattr(flow_manager, "PRIORITY_VISIBLE", 100),
                buffer_id=buffer_id,
            )
            actions = flow_manager.install_visible_forwarding(
                datapath,
                match,
                target_service["switch_port"],
                priority=getattr(flow_manager, "PRIORITY_VISIBLE", 100),
                buffer_id=buffer_id,
            )
            if requires_packet_out:
                flow_manager.send_packet_out(
                    datapath,
                    in_port,
                    actions,
                    data=getattr(msg, "data", None),
                    buffer_id=buffer_id,
                )
            return self._summarize_operation(
                action=action,
                flow_operation="visible_forwarding",
                target_service=target_service,
                match=match,
                buffer_id=buffer_id,
                packet_protocol=self._packet_protocol(observation),
                in_port=in_port,
                flow_manager_method="install_visible_forwarding",
            )

        if action.action_type == "canary":
            self._log_action_operation(
                action,
                "install_bidirectional_forwarding",
                out_port=target_service["switch_port"],
                reverse_out_port=in_port,
                priority=getattr(flow_manager, "PRIORITY_VISIBLE", 100),
                buffer_id=buffer_id,
            )
            actions = flow_manager.install_bidirectional_forwarding(
                datapath,
                match,
                target_service["switch_port"],
                self._build_reverse_match(datapath, observation, target_service),
                in_port,
                priority=getattr(flow_manager, "PRIORITY_VISIBLE", 100),
                buffer_id=buffer_id,
            )
            if requires_packet_out:
                flow_manager.send_packet_out(
                    datapath,
                    in_port,
                    actions,
                    data=getattr(msg, "data", None),
                    buffer_id=buffer_id,
                )
            return self._summarize_operation(
                action=action,
                flow_operation="canary_bidirectional",
                target_service=target_service,
                match=match,
                buffer_id=buffer_id,
                packet_protocol=self._packet_protocol(observation),
                in_port=in_port,
                flow_manager_method="install_bidirectional_forwarding",
            )

        if action.action_type == "deceive":
            deceptive_service = self._resolve_deceptive_service(service_manager, target_service)
            packet_protocol = self._packet_protocol(observation)
            self._log_action_operation(
                action,
                "install_deceptive_redirect",
                out_port=deceptive_service["switch_port"],
                reverse_out_port=in_port,
                priority=getattr(flow_manager, "PRIORITY_DECEPTIVE", 200),
                buffer_id=buffer_id,
            )
            actions = flow_manager.install_deceptive_redirect(
                datapath,
                match,
                deceptive_service["switch_port"],
                rewrite_eth_dst=deceptive_service["mac"],
                rewrite_ipv4_dst=deceptive_service["ip"] if packet_protocol == "ipv4" else None,
                rewrite_arp_tpa=deceptive_service["ip"] if packet_protocol == "arp" else None,
                reverse_match=self._build_reverse_match(datapath, observation, deceptive_service),
                reverse_out_port=in_port,
                reverse_rewrite_eth_src=target_service["mac"],
                reverse_rewrite_ipv4_src=target_service["ip"] if packet_protocol == "ipv4" else None,
                reverse_rewrite_arp_spa=target_service["ip"] if packet_protocol == "arp" else None,
                priority=getattr(flow_manager, "PRIORITY_DECEPTIVE", 200),
                buffer_id=buffer_id,
            )
            if requires_packet_out:
                flow_manager.send_packet_out(
                    datapath,
                    in_port,
                    actions,
                    data=getattr(msg, "data", None),
                    buffer_id=buffer_id,
                )
            return self._summarize_operation(
                action=action,
                flow_operation="deceptive_redirect",
                target_service=target_service,
                match=match,
                buffer_id=buffer_id,
                packet_protocol=self._packet_protocol(observation),
                in_port=in_port,
                flow_manager_method="install_deceptive_redirect",
                concrete_target=deceptive_service,
            )

        raise ValueError(f"unknown visibility action: {action.action_type}")

    def _summarize_operation(
        self,
        *,
        action: VisibilityAction,
        flow_operation: str,
        target_service: Any,
        match: Any,
        buffer_id: Any,
        packet_protocol: str,
        in_port: Any,
        flow_manager_method: str,
        concrete_target: Optional[Any] = None,
    ) -> dict[str, Any]:
        summary = {
            "client_id": action.client_id,
            "action_type": action.action_type,
            "logical_target": action.target_resource,
            "flow_manager_method": flow_manager_method,
            "planned_flow_operation": flow_operation,
            "output": flow_operation,
            "resolved_target": target_service,
            "packet_protocol": packet_protocol,
            "match": match,
            "in_port": in_port,
            "buffer_id": buffer_id,
            "timestamp": action.timestamp,
            "parameters": dict(action.parameters),
        }
        if concrete_target is not None:
            summary["deceptive_target"] = concrete_target
        return summary

    def _log_enforcement(self, concrete_operation: dict[str, Any]) -> None:
        LOGGER.info(
            "openflow enforcement client=%s action=%s logical_target=%s flow_manager_method=%s match=%s output=%s",
            concrete_operation.get("client_id"),
            concrete_operation.get("action_type"),
            concrete_operation.get("logical_target"),
            concrete_operation.get("flow_manager_method"),
            concrete_operation.get("match"),
            concrete_operation.get("output"),
        )

    def _packet_protocol(self, observation: Any) -> str:
        metadata = getattr(observation, "raw_event_metadata", {}) or {}
        protocol = metadata.get("protocol") or getattr(observation, "protocol", None)
        return str(protocol or "unknown")

    def _delay_seconds(self, action: VisibilityAction) -> float:
        parameters = dict(action.parameters)
        if "delay_seconds" in parameters:
            return max(0.0, _as_float(parameters.get("delay_seconds"), _DEFAULT_DELAY_SECONDS))
        if "delay_ms" in parameters:
            return max(0.0, _as_float(parameters.get("delay_ms"), _DEFAULT_DELAY_SECONDS * 1000.0) / 1000.0)
        return _DEFAULT_DELAY_SECONDS

    def _build_match(self, datapath: Any, observation: Any, action: VisibilityAction, target_service: Any) -> Any:
        parser = datapath.ofproto_parser
        metadata = getattr(observation, "raw_event_metadata", {}) or {}
        protocol = self._packet_protocol(observation)
        client_id = getattr(observation, "client_id", None)

        if protocol == "arp":
            return parser.OFPMatch(
                eth_type=ETH_TYPE_ARP,
                arp_spa=client_id,
                arp_tpa=target_service["ip"],
                arp_op=metadata.get("arp_opcode", ARP_REQUEST),
            )

        if protocol == "ipv4":
            return parser.OFPMatch(
                eth_type=ETH_TYPE_IP,
                ipv4_src=client_id,
                ipv4_dst=target_service["ip"],
            )

        raise ValueError(f"unsupported packet protocol for adaptive enforcement: {protocol}")

    def _build_reverse_match(self, datapath: Any, observation: Any, target_service: Any) -> Any:
        parser = datapath.ofproto_parser
        metadata = getattr(observation, "raw_event_metadata", {}) or {}
        protocol = self._packet_protocol(observation)
        client_id = getattr(observation, "client_id", None)

        if protocol == "arp":
            return parser.OFPMatch(
                eth_type=ETH_TYPE_ARP,
                arp_spa=target_service["ip"],
                arp_tpa=client_id,
                arp_op=ARP_REPLY,
            )

        if protocol == "ipv4":
            return parser.OFPMatch(
                eth_type=ETH_TYPE_IP,
                ipv4_src=target_service["ip"],
                ipv4_dst=client_id,
            )

        raise ValueError(f"unsupported packet protocol for adaptive enforcement: {protocol}")

    def _resolve_target_service(self, service_manager: Any, action: VisibilityAction) -> Any:
        if self.logical_target_resolver is not None:
            resolved = self.logical_target_resolver(action.target_resource, action.action_type, service_manager)
            if resolved is not None:
                if isinstance(resolved, str):
                    service = self._get_service_instance(service_manager, resolved)
                    if service is not None:
                        return service
                return resolved

        service_name = self._default_service_name(action.target_resource)
        service = self._get_service_instance(service_manager, service_name)
        if service is None:
            raise ValueError(f"unable to resolve logical target: {action.target_resource}")
        return service

    def _resolve_deceptive_service(self, service_manager: Any, target_service: Any) -> Any:
        if target_service is None:
            raise ValueError("unable to resolve deceptive enforcement target")

        service_type = target_service.get("type")
        if not service_type:
            raise ValueError("resolved target service is missing a type")

        decoy_name = self._find_service_name(service_manager, service_type=service_type, role="decoy")
        if decoy_name is None:
            raise ValueError(f"no decoy service configured for type '{service_type}'")
        decoy = self._get_service_instance(service_manager, decoy_name)
        if decoy is None:
            raise ValueError(f"no decoy service configured for type '{service_type}'")
        return decoy

    def _default_service_name(self, logical_target: str) -> str:
        if logical_target in {"admin", "canary"}:
            return "canary_admin"
        if logical_target in {"sensitive", "unknown_paths"}:
            return "real_web"
        raise ValueError(f"unknown logical target resource: {logical_target}")

    def _get_service_instance(self, service_manager: Any, service_name: str) -> Any:
        getter = getattr(service_manager, "get_service_instance", None)
        if callable(getter):
            service = getter(service_name)
            if service is not None:
                return service
        return self._find_service_instance(service_manager, name=service_name)

    def _find_service_name(
        self,
        service_manager: Any,
        *,
        service_type: Optional[str] = None,
        role: Optional[str] = None,
    ) -> Optional[str]:
        service_instances = getattr(service_manager, "service_instances", None)
        if not isinstance(service_instances, dict):
            return None

        for service_name, service in service_instances.items():
            if service_type is not None and service.get("type") != service_type:
                continue
            if role is not None and service.get("role") != role:
                continue
            return service_name
        return None

    def _find_service_instance(
        self,
        service_manager: Any,
        *,
        name: Optional[str] = None,
        service_type: Optional[str] = None,
        role: Optional[str] = None,
    ) -> Any:
        service_instances = getattr(service_manager, "service_instances", None)
        if not isinstance(service_instances, dict):
            return None

        if name is not None and name in service_instances:
            return service_instances[name]

        for service_name, service in service_instances.items():
            if name is not None and service_name == name:
                return service
            if service_type is not None and service.get("type") != service_type:
                continue
            if role is not None and service.get("role") != role:
                continue
            return service
        return None


# Backwards compatibility for the phase that still imported the planned name.
PlannedOpenFlowVisibilityAdapter = OpenFlowVisibilityAdapter
