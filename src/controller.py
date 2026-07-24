# Copyright (C) 2011 Nippon Telegraph and Telephone Corporation.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
# WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""ReMORA controller entry point.

Scope split:
- Web recon now: static visibility enforcement for HTTP-aware service views
- Future work starts here: SSH, database, and admin policy expansion and
  progressive scoring hooks
"""

from datetime import datetime, timezone
import os
import time
import threading
from pathlib import Path

import yaml

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import arp
from ryu.lib.packet import ethernet
from ryu.lib.packet import ether_types
from ryu.lib.packet import ipv4
from ryu.lib.packet import packet

from flow_manager import FlowManager
from runtime.context import RuntimeContext
from core.models import ReconObservation
from service_manager import ServiceManager
from trust_manager import TrustManager
from visibility_manager import VisibilityManager
try:
    from visibility.openflow_visibility_adapter import OpenFlowVisibilityAdapter
except ModuleNotFoundError:  # pragma: no cover - fallback for package-style imports
    from src.visibility.openflow_visibility_adapter import OpenFlowVisibilityAdapter


DEFAULT_CALIBRATION_EXPORT_PATH = (
    Path(__file__).resolve().parents[1] / "data" / "calibration" / "passive_calibration.json"
)
ADAPTIVE_VISIBILITY_CONFIG_PATH = (
    Path(__file__).resolve().parents[1] / "config" / "adaptive_visibility.yaml"
)
DEFAULT_ADAPTIVE_VISIBILITY_CONFIG = {
    "adaptive_visibility": {
        "enabled": False,
    }
}
HTTP_OBSERVATION_POLL_INTERVAL_SECONDS = 0.5

STATIC_BASELINE_MODE = "static_baseline"
ADAPTIVE_PASSIVE_MODE = "adaptive_passive"
ADAPTIVE_ENFORCING_MODE = "adaptive_enforcing"
VALID_ADAPTIVE_VISIBILITY_MODES = {
    STATIC_BASELINE_MODE,
    ADAPTIVE_PASSIVE_MODE,
    ADAPTIVE_ENFORCING_MODE,
}
EXPERIMENT_RUNTIME_MODE_ENV = "REMORA_EXPERIMENT_RUNTIME_MODE"
EXPERIMENT_ADAPTIVE_PROFILE_ENV = "REMORA_EXPERIMENT_ADAPTIVE_PROFILE"


class RemoraController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(RemoraController, self).__init__(*args, **kwargs)
        self.mac_to_port = {}
        self.policy_enabled = False
        self.adaptive_visibility_config = self._load_adaptive_visibility_config()
        self.runtime_context = RuntimeContext(
            adaptive_profile_name=self._configured_adaptive_profile_name()
        )
        self.runtime_context.logger = self.logger
        self._log_adaptive_visibility_mode()
        self.logger.info("RuntimeContext initialized")
        self._http_observation_ingestion_stop_event = threading.Event()
        self._http_observation_ingestion_thread = None
        self._client_packet_context_lock = threading.Lock()
        self._client_packet_contexts = {}
        self.trust_manager = None
        self.visibility_manager = None
        self.service_manager = None
        self.flow_manager = FlowManager()

        try:
            self.trust_manager = TrustManager()
            self.visibility_manager = VisibilityManager()
            self.service_manager = ServiceManager()
            self.policy_enabled = True
            self.logger.info("loaded static visibility configuration")
        except Exception as exc:  # pragma: no cover - safety fallback
            self.logger.warning(
                "static visibility disabled; using baseline learning switch only: %s",
                exc,
            )

        if self._is_adaptive_visibility_enabled():
            self._start_http_observation_ingestion_loop()

    def _configured_adaptive_profile_name(self):
        """Return an optional experiment profile without changing normal startup."""

        profile_name = os.environ.get(EXPERIMENT_ADAPTIVE_PROFILE_ENV)
        if profile_name is None:
            return None
        normalized = profile_name.strip()
        if not normalized:
            raise ValueError(f"{EXPERIMENT_ADAPTIVE_PROFILE_ENV} must not be empty")
        return normalized

    def _load_adaptive_visibility_config(self, config_path=None):
        """Load the adaptive visibility selector, defaulting to the static baseline."""

        path = Path(config_path) if config_path is not None else ADAPTIVE_VISIBILITY_CONFIG_PATH
        if not path.exists():
            return dict(DEFAULT_ADAPTIVE_VISIBILITY_CONFIG)

        try:
            with path.open("r", encoding="utf-8") as config_file:
                config = yaml.safe_load(config_file)
        except Exception as exc:  # pragma: no cover - default must remain safe
            if hasattr(self, "logger"):
                self.logger.warning(
                    "failed to load adaptive visibility config path=%s reason=%s",
                    path,
                    exc,
                )
            return dict(DEFAULT_ADAPTIVE_VISIBILITY_CONFIG)

        if not isinstance(config, dict):
            if hasattr(self, "logger"):
                self.logger.warning(
                    "adaptive visibility config path=%s is invalid; defaulting to legacy enforcement",
                    path,
                )
            return dict(DEFAULT_ADAPTIVE_VISIBILITY_CONFIG)

        merged = dict(DEFAULT_ADAPTIVE_VISIBILITY_CONFIG)
        adaptive_visibility = config.get("adaptive_visibility", {})
        if isinstance(adaptive_visibility, dict):
            merged["adaptive_visibility"] = dict(DEFAULT_ADAPTIVE_VISIBILITY_CONFIG["adaptive_visibility"])
            merged["adaptive_visibility"].update(adaptive_visibility)
        return merged

    def _configured_runtime_mode(self):
        """Return the configured adaptive visibility mode."""

        mode_details = self._adaptive_visibility_mode_details()
        return mode_details["configured_mode"]

    def _adaptive_visibility_mode_details(self):
        """Return the configured runtime mode plus the source of that selection."""

        config = getattr(self, "adaptive_visibility_config", {}) or {}
        adaptive_visibility = config.get("adaptive_visibility", {})
        details = {
            "configured_mode": STATIC_BASELINE_MODE,
            "config_path": str(ADAPTIVE_VISIBILITY_CONFIG_PATH),
            "source": "default",
            "legacy_enabled_compatibility_used": False,
            "adaptive_pipeline_enabled": False,
            "adaptive_enforcement_permitted": False,
        }
        if not isinstance(adaptive_visibility, dict):
            if hasattr(self, "logger"):
                self.logger.warning(
                    "adaptive visibility config section is not a mapping; defaulting to static baseline"
                )
            details["source"] = "invalid"
            return details

        experiment_mode = os.environ.get(EXPERIMENT_RUNTIME_MODE_ENV)
        if experiment_mode:
            normalized_mode = experiment_mode.strip()
            if normalized_mode not in VALID_ADAPTIVE_VISIBILITY_MODES:
                raise ValueError(
                    f"{EXPERIMENT_RUNTIME_MODE_ENV} must be one of "
                    f"{sorted(VALID_ADAPTIVE_VISIBILITY_MODES)}"
                )
            details["configured_mode"] = normalized_mode
            details["source"] = "experiment_environment"
            details["adaptive_pipeline_enabled"] = normalized_mode != STATIC_BASELINE_MODE
            details["adaptive_enforcement_permitted"] = normalized_mode == ADAPTIVE_ENFORCING_MODE
            return details

        if "mode" in adaptive_visibility:
            mode = adaptive_visibility.get("mode")
            if not isinstance(mode, str):
                if hasattr(self, "logger"):
                    self.logger.warning(
                        "adaptive visibility mode is not a string; defaulting to static baseline"
                    )
                details["source"] = "invalid"
                return details
            normalized_mode = mode.strip()
            if normalized_mode in VALID_ADAPTIVE_VISIBILITY_MODES:
                details["configured_mode"] = normalized_mode
                details["source"] = "mode"
                details["adaptive_pipeline_enabled"] = normalized_mode != STATIC_BASELINE_MODE
                details["adaptive_enforcement_permitted"] = normalized_mode == ADAPTIVE_ENFORCING_MODE
                return details
            if hasattr(self, "logger"):
                self.logger.warning(
                    "unknown adaptive visibility mode=%s; defaulting to static baseline",
                    mode,
                )
            details["source"] = "invalid"
            return details

        enabled = adaptive_visibility.get("enabled", False)
        if isinstance(enabled, bool):
            details["configured_mode"] = ADAPTIVE_ENFORCING_MODE if enabled else STATIC_BASELINE_MODE
            details["source"] = "enabled_compatibility"
            details["legacy_enabled_compatibility_used"] = True
            details["adaptive_pipeline_enabled"] = enabled
            details["adaptive_enforcement_permitted"] = enabled
            return details
        if hasattr(self, "logger"):
            self.logger.warning(
                "adaptive visibility flag is not boolean; defaulting to static baseline"
            )
        details["source"] = "invalid"
        return details

    def _log_adaptive_visibility_mode(self):
        """Emit a compact startup log for the configured adaptive visibility mode."""

        mode_details = self._adaptive_visibility_mode_details()
        self.logger.info(
            "REMORA_MODE configured_mode=%s config_path=%s source=%s legacy_enabled_compatibility_used=%s adaptive_pipeline_enabled=%s adaptive_enforcement_permitted=%s",
            mode_details["configured_mode"],
            mode_details["config_path"],
            mode_details["source"],
            mode_details["legacy_enabled_compatibility_used"],
            mode_details["adaptive_pipeline_enabled"],
            mode_details["adaptive_enforcement_permitted"],
        )
        self.logger.info(
            "adaptive visibility config loaded path=%s mode=%s enabled=%s",
            ADAPTIVE_VISIBILITY_CONFIG_PATH,
            mode_details["configured_mode"],
            mode_details["adaptive_pipeline_enabled"],
        )
        return mode_details

    def _is_adaptive_visibility_enabled(self):
        """Return whether any adaptive visibility mode is enabled."""

        return self._configured_runtime_mode() != STATIC_BASELINE_MODE

    def _runtime_mode(self, configured_runtime_mode, adaptive_visibility_applied=False):
        """Return the effective runtime mode for the current packet path."""

        if configured_runtime_mode == STATIC_BASELINE_MODE:
            return STATIC_BASELINE_MODE
        if configured_runtime_mode == ADAPTIVE_PASSIVE_MODE:
            return ADAPTIVE_PASSIVE_MODE
        if adaptive_visibility_applied:
            return ADAPTIVE_ENFORCING_MODE
        return ADAPTIVE_PASSIVE_MODE

    def _annotate_passive_result(
        self,
        passive_result,
        *,
        runtime_mode,
        adaptive_enabled,
        adaptive_applied,
        adapter_invoked=False,
        enforcement_applied=False,
        legacy_enforcement=None,
        fallback_to_legacy=False,
        fallback_reason=None,
    ):
        """Attach compact observability fields to the passive result mapping."""

        if passive_result is None:
            return None

        passive_result["runtime_mode"] = runtime_mode
        passive_result["adaptive_enabled"] = adaptive_enabled
        passive_result["adaptive_applied"] = adaptive_applied
        passive_result["adapter_invoked"] = adapter_invoked
        passive_result["enforcement_applied"] = enforcement_applied
        passive_result["legacy_enforcement"] = (
            bool(legacy_enforcement)
            if legacy_enforcement is not None
            else runtime_mode == STATIC_BASELINE_MODE or not enforcement_applied
        )
        passive_result["fallback_to_legacy"] = fallback_to_legacy
        passive_result["fallback_reason"] = fallback_reason

        if "planned_actions" not in passive_result and passive_result.get("actions") is not None:
            passive_result["planned_actions"] = [
                f"{action.action_type}:{action.target_resource}"
                for action in passive_result.get("actions") or []
            ]
        visibility_profile = passive_result.get("visibility_profile")
        if visibility_profile is not None and hasattr(visibility_profile, "policy"):
            passive_result["visibility_profile"] = visibility_profile.policy
        elif isinstance(visibility_profile, dict):
            passive_result["visibility_profile"] = visibility_profile.get("policy")

        return passive_result

    def export_calibration_results(self, path=None):
        """Best-effort export of passive calibration results."""

        export_path = Path(path) if path is not None else DEFAULT_CALIBRATION_EXPORT_PATH
        try:
            export_path.parent.mkdir(parents=True, exist_ok=True)
            self.runtime_context.export_calibration(str(export_path))
            self.logger.info("exported passive calibration results path=%s", export_path)
            return str(export_path)
        except Exception as exc:  # pragma: no cover - export must never break controller shutdown
            self.logger.exception(
                "failed to export passive calibration results path=%s reason=%s",
                export_path,
                exc,
            )
            return None

    def _ingest_http_observations_once(self, path=None):
        """Drain new HTTP observations and finalize them immediately when possible."""

        try:
            processed = self.runtime_context.ingest_http_observations(path)
        except Exception as exc:  # pragma: no cover - ingestion must never break packet handling
            self.logger.warning("HTTP observation ingestion failed reason=%s", exc)
            return []

        if not processed:
            return []

        configured_runtime_mode = self._configured_runtime_mode()
        self.logger.info(
            "ingested HTTP observations count=%s latest_client=%s",
            len(processed),
            processed[-1]["observation"].client_id,
        )

        if configured_runtime_mode == ADAPTIVE_ENFORCING_MODE:
            for result in processed:
                self._finalize_http_adaptive_decision(result)
        elif configured_runtime_mode == ADAPTIVE_PASSIVE_MODE:
            for result in processed:
                self._annotate_passive_result(
                    result,
                    runtime_mode=ADAPTIVE_PASSIVE_MODE,
                    adaptive_enabled=True,
                    adaptive_applied=False,
                    adapter_invoked=False,
                    enforcement_applied=False,
                    legacy_enforcement=True,
                    fallback_to_legacy=False,
                    fallback_reason=None,
                )
                self.runtime_context.record_adaptive_decision(
                    result,
                    adaptive_enabled=True,
                    adaptive_applied=False,
                    fallback_used=False,
                )

        self.export_calibration_results()
        return processed

    def _store_client_packet_context(self, packet_observation, datapath, msg, in_port, eth, arp_pkt=None, ipv4_pkt=None):
        """Remember the most recent packet context for a client."""

        if packet_observation is None:
            return None

        if not hasattr(self, "_client_packet_context_lock"):
            self._client_packet_context_lock = threading.Lock()
        if not hasattr(self, "_client_packet_contexts"):
            self._client_packet_contexts = {}

        client_id = packet_observation.client_id
        context = {
            "client_id": client_id,
            "datapath": datapath,
            "msg": msg,
            "in_port": in_port,
            "eth": eth,
            "arp_pkt": arp_pkt,
            "ipv4_pkt": ipv4_pkt,
            "observation": packet_observation,
            "timestamp": packet_observation.timestamp,
        }
        with self._client_packet_context_lock:
            self._client_packet_contexts[client_id] = context
        return context

    def _get_client_packet_context(self, client_id):
        if not hasattr(self, "_client_packet_context_lock"):
            self._client_packet_context_lock = threading.Lock()
        if not hasattr(self, "_client_packet_contexts"):
            self._client_packet_contexts = {}
        with self._client_packet_context_lock:
            return self._client_packet_contexts.get(client_id)

    def _finalize_http_adaptive_decision(self, passive_result):
        """Apply or finalize one HTTP-derived adaptive decision immediately."""

        if passive_result is None:
            return None

        client_id = passive_result["observation"].client_id
        if not passive_result.get("actions"):
            self._annotate_passive_result(
                passive_result,
                runtime_mode=ADAPTIVE_ENFORCING_MODE,
                adaptive_enabled=True,
                adaptive_applied=False,
                adapter_invoked=False,
                enforcement_applied=False,
                legacy_enforcement=True,
                fallback_to_legacy=True,
                fallback_reason="no visibility actions",
            )
            self.runtime_context.record_adaptive_decision(
                passive_result,
                adaptive_enabled=True,
                adaptive_applied=False,
                fallback_used=True,
            )
            self.logger.info(
                "HTTP adaptive decision finalized client=%s runtime_mode=%s adapter_invoked=%s enforcement_applied=%s fallback_reason=%s",
                client_id,
                passive_result["runtime_mode"],
                passive_result["adapter_invoked"],
                passive_result["enforcement_applied"],
                passive_result["fallback_reason"],
            )
            return passive_result

        packet_context = self._get_client_packet_context(client_id)
        if packet_context is None:
            reason = "missing retained packet context"
            self._annotate_passive_result(
                passive_result,
                runtime_mode=ADAPTIVE_ENFORCING_MODE,
                adaptive_enabled=True,
                adaptive_applied=False,
                adapter_invoked=False,
                enforcement_applied=False,
                legacy_enforcement=True,
                fallback_to_legacy=True,
                fallback_reason=reason,
            )
            self.runtime_context.record_adaptive_decision(
                passive_result,
                adaptive_enabled=True,
                adaptive_applied=False,
                fallback_used=True,
            )
            self.logger.info(
                "HTTP adaptive decision finalized client=%s runtime_mode=%s adapter_invoked=%s enforcement_applied=%s fallback_reason=%s",
                client_id,
                passive_result["runtime_mode"],
                passive_result["adapter_invoked"],
                passive_result["enforcement_applied"],
                passive_result["fallback_reason"],
            )
            return passive_result

        try:
            actions_summary = [
                f"{action.action_type}:{action.target_resource}"
                for action in passive_result.get("actions") or []
            ]
            self.logger.info(
                "HTTP adaptive enforcement dispatch client=%s datapath=%s in_port=%s actions=%s datapath_type=%s msg_type=%s in_port_type=%s observation_type=%s",
                client_id,
                format(packet_context["datapath"].id, "d").zfill(16),
                packet_context["in_port"],
                actions_summary,
                type(packet_context["datapath"]).__name__,
                type(packet_context["msg"]).__name__,
                type(packet_context["in_port"]).__name__,
                type(packet_context["observation"]).__name__,
            )
            adaptive_visibility_applied = self._apply_adaptive_visibility(
                packet_context["datapath"],
                packet_context["msg"],
                packet_context["in_port"],
                packet_context["eth"],
                packet_context["arp_pkt"],
                packet_context["ipv4_pkt"],
                passive_result,
                adapter_observation=packet_context["observation"],
            )
            self._annotate_passive_result(
                passive_result,
                runtime_mode=ADAPTIVE_ENFORCING_MODE,
                adaptive_enabled=True,
                adaptive_applied=adaptive_visibility_applied,
                adapter_invoked=bool(passive_result.get("adapter_invoked", adaptive_visibility_applied)),
                enforcement_applied=adaptive_visibility_applied,
                legacy_enforcement=not adaptive_visibility_applied,
                fallback_to_legacy=not adaptive_visibility_applied,
                fallback_reason=passive_result.get("fallback_reason"),
            )
            self.runtime_context.record_adaptive_decision(
                passive_result,
                adaptive_enabled=True,
                adaptive_applied=adaptive_visibility_applied,
                fallback_used=not adaptive_visibility_applied,
            )
            self.logger.info(
                "HTTP adaptive decision finalized client=%s datapath=%s in_port=%s runtime_mode=%s adapter_invoked=%s enforcement_applied=%s fallback_to_legacy=%s fallback_reason=%s",
                client_id,
                format(packet_context["datapath"].id, "d").zfill(16),
                packet_context["in_port"],
                passive_result["runtime_mode"],
                passive_result["adapter_invoked"],
                passive_result["enforcement_applied"],
                passive_result["fallback_to_legacy"],
                passive_result["fallback_reason"],
            )
            return passive_result
        except Exception as exc:  # pragma: no cover - adaptive path must fall back safely
            self.logger.exception(
                "HTTP adaptive enforcement failed client=%s reason=%s",
                client_id,
                exc,
            )
            self._annotate_passive_result(
                passive_result,
                runtime_mode=ADAPTIVE_ENFORCING_MODE,
                adaptive_enabled=True,
                adaptive_applied=False,
                adapter_invoked=True,
                enforcement_applied=False,
                legacy_enforcement=True,
                fallback_to_legacy=True,
                fallback_reason=str(exc),
            )
            self.runtime_context.record_adaptive_decision(
                passive_result,
                adaptive_enabled=True,
                adaptive_applied=False,
                fallback_used=True,
            )
            self.logger.info(
                "HTTP adaptive decision finalized client=%s runtime_mode=%s adapter_invoked=%s enforcement_applied=%s fallback_reason=%s",
                client_id,
                passive_result["runtime_mode"],
                passive_result["adapter_invoked"],
                passive_result["enforcement_applied"],
                passive_result["fallback_reason"],
            )
            return passive_result

    def _http_observation_ingestion_loop(self):
        """Poll HTTP observations until the controller is shut down."""

        while not self._http_observation_ingestion_stop_event.wait(HTTP_OBSERVATION_POLL_INTERVAL_SECONDS):
            try:
                self._ingest_http_observations_once()
            except Exception as exc:  # pragma: no cover - polling must never break controller lifetime
                self.logger.warning("periodic HTTP observation ingestion failed reason=%s", exc)

    def _start_http_observation_ingestion_loop(self):
        """Start the periodic HTTP observation ingestion loop once."""

        thread = getattr(self, "_http_observation_ingestion_thread", None)
        if thread is not None and thread.is_alive():
            return
        if not self._is_adaptive_visibility_enabled():
            return

        self._http_observation_ingestion_stop_event.clear()
        self._http_observation_ingestion_thread = threading.Thread(
            target=self._http_observation_ingestion_loop,
            name="remora-http-observation-ingestion",
            daemon=True,
        )
        self._http_observation_ingestion_thread.start()
        self.logger.info(
            "started periodic HTTP observation ingestion interval_seconds=%s mode=%s",
            HTTP_OBSERVATION_POLL_INTERVAL_SECONDS,
            self._configured_runtime_mode(),
        )

    def _stop_http_observation_ingestion_loop(self):
        """Stop the periodic HTTP observation ingestion loop if it is running."""

        self._http_observation_ingestion_stop_event.set()
        thread = getattr(self, "_http_observation_ingestion_thread", None)
        if thread is not None and thread.is_alive():
            thread.join(timeout=max(HTTP_OBSERVATION_POLL_INTERVAL_SECONDS * 2.0, 0.5))
        self._http_observation_ingestion_thread = None

    def close(self, *args, **kwargs):  # pragma: no cover - exercised indirectly in controller shutdown
        """Best-effort controller shutdown hook."""

        try:
            self._ingest_http_observations_once()
        finally:
            self._stop_http_observation_ingestion_loop()

        super_close = getattr(super(RemoraController, self), "close", None)
        if callable(super_close):
            return super_close(*args, **kwargs)
        return None

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        dpid = format(datapath.id, "d").zfill(16)

        self.logger.info("switch connected dpid=%s", dpid)

        # install table-miss flow entry
        #
        # We specify NO BUFFER to max_len of the output action due to
        # OVS bug. At this moment, if we specify a lesser number, e.g.,
        # 128, OVS will send Packet-In with invalid buffer_id and
        # truncated packet data. In that case, we cannot output packets
        # correctly. The bug is fixed in later Open vSwitch releases.
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                          ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 0, match, actions)

    def add_flow(self, datapath, priority, match, actions, buffer_id=None):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS,
                                             actions)]
        if buffer_id is not None:
            mod = parser.OFPFlowMod(datapath=datapath, buffer_id=buffer_id,
                                    priority=priority, match=match,
                                    instructions=inst)
        else:
            mod = parser.OFPFlowMod(datapath=datapath, priority=priority,
                                    match=match, instructions=inst)
        datapath.send_msg(mod)
        self.logger.info("installed flow dpid=%s priority=%s match=%s actions=%s",
                         format(datapath.id, "d").zfill(16),
                         priority, match, actions)

    def _remember_source(self, datapath, src_mac, in_port):
        dpid = format(datapath.id, "d").zfill(16)
        self.mac_to_port.setdefault(dpid, {})
        previous_port = self.mac_to_port[dpid].get(src_mac)
        self.mac_to_port[dpid][src_mac] = in_port
        if previous_port != in_port:
            self.logger.info("learned MAC address dpid=%s mac=%s port=%s",
                             dpid, src_mac, in_port)

    def _derive_client_id(self, arp_pkt=None, ipv4_pkt=None):
        if arp_pkt is not None and getattr(arp_pkt, "src_ip", None):
            return arp_pkt.src_ip
        if ipv4_pkt is not None and getattr(ipv4_pkt, "src", None):
            return ipv4_pkt.src
        return None

    def _build_recon_observation(self, datapath, in_port, eth, arp_pkt=None, ipv4_pkt=None):
        client_id = self._derive_client_id(arp_pkt=arp_pkt, ipv4_pkt=ipv4_pkt)
        if client_id is None:
            return None

        protocol = "arp" if arp_pkt is not None else "ipv4" if ipv4_pkt is not None else "unknown"
        metadata = {
            "dpid": format(datapath.id, "d").zfill(16),
            "in_port": in_port,
            "eth_src": eth.src,
            "eth_dst": eth.dst,
            "protocol": protocol,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "observation_source": "packet",
        }
        if arp_pkt is not None:
            metadata.update(
                {
                    "arp_opcode": getattr(arp_pkt, "opcode", None),
                    "arp_src_ip": getattr(arp_pkt, "src_ip", None),
                    "arp_dst_ip": getattr(arp_pkt, "dst_ip", None),
                }
            )
        if ipv4_pkt is not None:
            metadata.update(
                {
                    "ipv4_src": getattr(ipv4_pkt, "src", None),
                    "ipv4_dst": getattr(ipv4_pkt, "dst", None),
                }
            )

        return ReconObservation(
            client_id=client_id,
            timestamp=metadata["timestamp"],
            protocol=protocol,
            raw_event_metadata=metadata,
        )

    def _run_passive_audit(self, datapath, msg, in_port, eth, arp_pkt=None, ipv4_pkt=None):
        observation = self._build_recon_observation(
            datapath,
            in_port,
            eth,
            arp_pkt=arp_pkt,
            ipv4_pkt=ipv4_pkt,
        )
        if observation is None:
            return None

        legacy_trust_level = None
        legacy_visibility_policy = None
        if arp_pkt is not None:
            legacy_trust_level = self.trust_manager.get_level_for_ip(arp_pkt.src_ip)
            legacy_visibility_policy = self.trust_manager.get_policy_for_level(legacy_trust_level)
        elif ipv4_pkt is not None:
            legacy_trust_level = self.trust_manager.get_level_for_ip(ipv4_pkt.src)
            legacy_visibility_policy = self.trust_manager.get_policy_for_level(legacy_trust_level)

        passive_result = self.runtime_context.process_recon_observation(
            observation,
            legacy_trust_level=legacy_trust_level,
            legacy_visibility_policy=legacy_visibility_policy,
        )
        http_ingest_results = self._ingest_http_observations_once()
        if http_ingest_results:
            self.logger.info(
                "ingested HTTP observations count=%s latest_client=%s",
                len(http_ingest_results),
                http_ingest_results[-1]["observation"].client_id,
            )

        return passive_result

    def _apply_adaptive_visibility(
        self,
        datapath,
        msg,
        in_port,
        eth,
        arp_pkt,
        ipv4_pkt,
        passive_result,
        adapter_observation=None,
    ):
        """Apply the adaptive visibility branch when the feature flag is enabled."""

        actions = passive_result["actions"]
        if not actions:
            passive_result.setdefault("stage_timings", {})["openflow_adapter"] = 0.0
            passive_result["adapter_invoked"] = False
            passive_result["enforcement_applied"] = False
            passive_result["legacy_enforcement"] = True
            passive_result["fallback_to_legacy"] = True
            passive_result["fallback_reason"] = "no visibility actions"
            self.logger.info(
                "adaptive enforcement skipped client=%s reason=no visibility actions",
                passive_result["observation"].client_id,
            )
            return False

        adapter = OpenFlowVisibilityAdapter(
            flow_manager=self.flow_manager,
            service_manager=self.service_manager,
        )
        adapter_start = time.perf_counter()
        passive_result["adapter_invoked"] = True
        observation = adapter_observation if adapter_observation is not None else passive_result["observation"]
        adapter.apply_actions(
            actions,
            {
                "flow_manager": self.flow_manager,
                "service_manager": self.service_manager,
                "datapath": datapath,
                "msg": msg,
                "in_port": in_port,
                "eth": eth,
                "arp_pkt": arp_pkt,
                "ipv4_pkt": ipv4_pkt,
                "observation": observation,
                "client_state": passive_result["client_state"],
                "policy_decision": passive_result["policy_decision"],
                "legacy_trust_level": passive_result.get("legacy_trust_level"),
                "legacy_visibility_policy": passive_result.get("legacy_visibility_policy"),
            },
        )
        passive_result.setdefault("stage_timings", {})["openflow_adapter"] = time.perf_counter() - adapter_start
        action_summary = [
            f"{action.action_type}:{action.target_resource}"
            for action in actions
        ]
        enforcement_applied = bool(getattr(adapter, "enforcement_applied", False))
        passive_result["enforcement_applied"] = enforcement_applied
        passive_result["legacy_enforcement"] = not enforcement_applied
        passive_result["fallback_to_legacy"] = not enforcement_applied
        passive_result["fallback_reason"] = None if enforcement_applied else "plan-only"
        if enforcement_applied:
            self.logger.info(
                "adaptive enforcement applied client=%s policy=%s actions=%s",
                passive_result["observation"].client_id,
                passive_result["policy_decision"].selected_policy,
                action_summary,
            )
        else:
            self.logger.info(
                "adaptive enforcement skipped client=%s policy=%s reason=plan-only",
                passive_result["observation"].client_id,
                passive_result["policy_decision"].selected_policy,
            )
        return enforcement_applied

    def _lookup_service_by_ip(self, ip_address):
        if self.service_manager is None:
            return None, None
        service_name = self.service_manager.get_service_name_by_ip(ip_address)
        if service_name is None:
            return None, None
        return service_name, self.service_manager.get_service_instance(service_name)

    def _handle_canary_arp_request(self, datapath, in_port, src_ip, arp_pkt):
        """Let the canary host resolve an allowed client for return traffic."""

        source_service_name, source_service = self._lookup_service_by_ip(src_ip)
        if source_service is None or source_service["role"] != "canary":
            return False

        target_trust_level = self.trust_manager.get_level_for_ip(arp_pkt.dst_ip)
        policy_name = self.trust_manager.get_policy_for_level(target_trust_level)
        allowed_target_name = self.visibility_manager.get_target_for_service(
            policy_name,
            source_service["type"],
        )

        self.logger.info(
            "canary ARP request source=%s target=%s allowed_client=%s policy=%s allowed_target=%s",
            src_ip,
            arp_pkt.dst_ip,
            arp_pkt.dst_ip,
            policy_name,
            allowed_target_name,
        )

        if allowed_target_name != source_service_name:
            parser = datapath.ofproto_parser
            match = parser.OFPMatch(
                eth_type=ether_types.ETH_TYPE_ARP,
                arp_spa=src_ip,
                arp_tpa=arp_pkt.dst_ip,
                arp_op=arp.ARP_REQUEST,
            )
            self.flow_manager.install_hidden_drop(
                datapath,
                match,
                priority=FlowManager.PRIORITY_HIDDEN,
            )
            self.logger.info(
                "canary ARP request source=%s target=%s allowed_client=%s action=dropped",
                src_ip,
                arp_pkt.dst_ip,
                arp_pkt.dst_ip,
            )
            return True

        self.logger.info(
            "canary ARP request source=%s target=%s allowed_client=%s action=forwarded",
            src_ip,
            arp_pkt.dst_ip,
            arp_pkt.dst_ip,
        )
        return False

    def _apply_arp_visibility(self, datapath, in_port, src_ip, src_mac, arp_pkt):
        """Apply static visibility to ARP requests for configured services."""

        if not self.policy_enabled or arp_pkt.opcode != arp.ARP_REQUEST:
            return False

        if self._handle_canary_arp_request(datapath, in_port, src_ip, arp_pkt):
            return True

        service_name, service = self._lookup_service_by_ip(arp_pkt.dst_ip)
        if service is None:
            return False

        trust_level = self.trust_manager.get_level_for_ip(src_ip)
        policy_name = self.trust_manager.get_policy_for_level(trust_level)
        target_name = self.visibility_manager.get_target_for_service(
            policy_name, service["type"]
        )
        if target_name is None:
            return False

        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto
        match = parser.OFPMatch(
            eth_type=ether_types.ETH_TYPE_ARP,
            arp_spa=src_ip,
            arp_tpa=arp_pkt.dst_ip,
            arp_op=arp.ARP_REQUEST,
        )

        if target_name == "hidden":
            self.flow_manager.install_hidden_drop(
                datapath,
                match,
                priority=FlowManager.PRIORITY_HIDDEN,
            )
            self.logger.info(
                "hidden ARP request client=%s target=%s service=%s action=dropped",
                src_ip,
                trust_level,
                service_name,
            )
            return True

        target_service = self.service_manager.get_service_instance(target_name)
        if target_service is None:
            return False

        if target_name == service_name and target_service["role"] == "real":
            return False

        reply = packet.Packet()
        reply.add_protocol(
            ethernet.ethernet(
                dst=src_mac,
                src=target_service["mac"],
                ethertype=ether_types.ETH_TYPE_ARP,
            )
        )
        reply.add_protocol(
            arp.arp(
                opcode=arp.ARP_REPLY,
                src_mac=target_service["mac"],
                src_ip=arp_pkt.dst_ip,
                dst_mac=src_mac,
                dst_ip=src_ip,
            )
        )
        reply.serialize()

        # A deceptive ARP reply maps the real service IP to the decoy/canary MAC.
        self.flow_manager.send_packet_out(
            datapath,
            ofproto.OFPP_CONTROLLER,
            [parser.OFPActionOutput(in_port)],
            data=reply.data,
        )

        self.logger.info(
            "sent deceptive ARP reply to client=%s client_port=%s controller_in_port=%s action=replied",
            src_ip,
            in_port,
            ofproto.OFPP_CONTROLLER,
        )

        self.flow_manager.install_hidden_drop(
            datapath,
            match,
            priority=FlowManager.PRIORITY_HIDDEN,
        )
        self.logger.info(
            "deceptive ARP reply client=%s trust=%s service=%s target=%s action=replied",
            src_ip,
            trust_level,
            service_name,
            target_name,
        )
        return True

    def _apply_ip_visibility(self, datapath, msg, in_port, src_ip, dst_ip, ipv4_pkt):
        """Apply static visibility to IPv4 packets for configured services."""

        if not self.policy_enabled:
            return False

        service_name, service = self._lookup_service_by_ip(dst_ip)
        if service is None:
            return False

        trust_level = self.trust_manager.get_level_for_ip(src_ip)
        policy_name = self.trust_manager.get_policy_for_level(trust_level)
        target_name = self.visibility_manager.get_target_for_service(
            policy_name, service["type"]
        )
        if target_name is None:
            return False

        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto
        match = parser.OFPMatch(
            eth_type=ether_types.ETH_TYPE_IP,
            ipv4_src=src_ip,
            ipv4_dst=dst_ip,
        )

        buffer_id = None if msg.buffer_id == ofproto.OFP_NO_BUFFER else msg.buffer_id

        if target_name == "hidden":
            self.flow_manager.install_hidden_drop(
                datapath,
                match,
                priority=FlowManager.PRIORITY_HIDDEN,
                buffer_id=buffer_id,
            )
            self.logger.info(
                "hidden IP flow client=%s trust=%s service=%s",
                src_ip,
                trust_level,
                service_name,
            )
            return True

        target_service = self.service_manager.get_service_instance(target_name)
        if target_service is None:
            return False

        # Same-IP canary targets still need an explicit reverse path so reply
        # traffic returns to the client instead of depending on baseline
        # learning-switch state.
        if target_service["role"] == "canary" and target_service["ip"] == dst_ip:
            reverse_match = parser.OFPMatch(
                eth_type=ether_types.ETH_TYPE_IP,
                ipv4_src=target_service["ip"],
                ipv4_dst=src_ip,
            )
            actions = self.flow_manager.install_bidirectional_forwarding(
                datapath,
                match,
                target_service["switch_port"],
                reverse_match,
                in_port,
                priority=FlowManager.PRIORITY_VISIBLE,
                buffer_id=buffer_id,
            )
            visibility_label = "bidirectional-visible"
        elif target_service["role"] in {"decoy", "canary"}:
            reverse_match = parser.OFPMatch(
                eth_type=ether_types.ETH_TYPE_IP,
                ipv4_src=target_service["ip"],
                ipv4_dst=src_ip,
                eth_src=target_service["mac"],
            )
            actions = self.flow_manager.install_deceptive_redirect(
                datapath,
                match,
                target_service["switch_port"],
                rewrite_eth_dst=target_service["mac"],
                rewrite_ipv4_dst=target_service["ip"],
                reverse_match=reverse_match,
                reverse_out_port=in_port,
                reverse_rewrite_eth_src=service["mac"],
                reverse_rewrite_ipv4_src=dst_ip,
                priority=FlowManager.PRIORITY_DECEPTIVE,
                buffer_id=buffer_id,
            )
            visibility_label = "deceptive"
        else:
            actions = self.flow_manager.install_visible_forwarding(
                datapath,
                match,
                target_service["switch_port"],
                priority=FlowManager.PRIORITY_VISIBLE,
                buffer_id=buffer_id,
            )
            visibility_label = "visible"

        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            self.flow_manager.send_packet_out(
                datapath,
                in_port,
                actions,
                data=msg.data,
            )

        self.logger.info(
            "%s IP flow client=%s trust=%s service=%s target=%s",
            visibility_label,
            src_ip,
            trust_level,
            service_name,
            target_name,
        )
        return True

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        # If you hit this you might want to increase
        # the "miss_send_length" of your switch
        if ev.msg.msg_len < ev.msg.total_len:
            self.logger.debug("packet truncated: only %s of %s bytes",
                              ev.msg.msg_len, ev.msg.total_len)
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]

        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            # ignore lldp packet
            return
        dst = eth.dst
        src = eth.src

        self._remember_source(datapath, src, in_port)

        self.logger.info("PacketIn received dpid=%s src=%s dst=%s in_port=%s",
                         format(datapath.id, "d").zfill(16), src, dst, in_port)

        arp_pkt = pkt.get_protocol(arp.arp)
        ipv4_pkt = pkt.get_protocol(ipv4.ipv4)
        packet_observation = self._build_recon_observation(
            datapath,
            in_port,
            eth,
            arp_pkt=arp_pkt,
            ipv4_pkt=ipv4_pkt,
        )
        self._store_client_packet_context(
            packet_observation,
            datapath,
            msg,
            in_port,
            eth,
            arp_pkt=arp_pkt,
            ipv4_pkt=ipv4_pkt,
        )

        configured_runtime_mode = self._configured_runtime_mode()
        adaptive_visibility_enabled = configured_runtime_mode != STATIC_BASELINE_MODE
        adaptive_visibility_error = False
        adaptive_visibility_applied = False
        passive_result = None
        if adaptive_visibility_enabled:
            try:
                passive_result = self._run_passive_audit(datapath, msg, in_port, eth, arp_pkt=arp_pkt, ipv4_pkt=ipv4_pkt)
            except Exception as exc:  # pragma: no cover - passive audit must never break packet handling
                client_id = self._derive_client_id(arp_pkt=arp_pkt, ipv4_pkt=ipv4_pkt)
                self.logger.warning(
                    "passive audit failed dpid=%s client=%s reason=%s",
                    format(datapath.id, "d").zfill(16),
                    client_id,
                    exc,
                )

        observation_source = None
        if passive_result is not None:
            observation_source = passive_result.get("observation_source")
            self.logger.info(
                "packet processing client=%s protocol=%s observation_source=%s",
                passive_result["observation"].client_id,
                passive_result["observation"].protocol,
                observation_source,
            )

        if passive_result is not None and configured_runtime_mode == ADAPTIVE_PASSIVE_MODE:
            self.logger.info(
                "branch selection adaptive passive client=%s protocol=%s observation_source=%s",
                passive_result["observation"].client_id,
                passive_result["observation"].protocol,
                observation_source,
            )
            runtime_mode = self._runtime_mode(configured_runtime_mode, adaptive_visibility_applied=False)
            self._annotate_passive_result(
                passive_result,
                runtime_mode=runtime_mode,
                adaptive_enabled=True,
                adaptive_applied=False,
                adapter_invoked=False,
                enforcement_applied=False,
                legacy_enforcement=True,
                fallback_to_legacy=False,
                fallback_reason=None,
            )
            self.runtime_context.record_adaptive_decision(
                passive_result,
                adaptive_enabled=True,
                adaptive_applied=False,
                fallback_used=False,
            )
            self.logger.info(
                "runtime mode=%s client=%s adaptive_enabled=%s adaptive_applied=%s",
                runtime_mode,
                passive_result["observation"].client_id,
                True,
                False,
            )
        elif passive_result is not None and configured_runtime_mode == ADAPTIVE_ENFORCING_MODE:
            self.logger.info(
                "branch selection adaptive enforcing client=%s protocol=%s observation_source=%s",
                passive_result["observation"].client_id,
                passive_result["observation"].protocol,
                observation_source,
            )
            try:
                adaptive_visibility_applied = self._apply_adaptive_visibility(
                    datapath,
                    msg,
                    in_port,
                    eth,
                    arp_pkt,
                    ipv4_pkt,
                    passive_result,
                )
                runtime_mode = self._runtime_mode(
                    configured_runtime_mode,
                    adaptive_visibility_applied,
                )
                self._annotate_passive_result(
                    passive_result,
                    runtime_mode=runtime_mode,
                    adaptive_enabled=True,
                    adaptive_applied=adaptive_visibility_applied,
                    adapter_invoked=bool(passive_result.get("adapter_invoked", adaptive_visibility_applied)),
                    enforcement_applied=adaptive_visibility_applied,
                    legacy_enforcement=not adaptive_visibility_applied,
                    fallback_to_legacy=not adaptive_visibility_applied,
                    fallback_reason=passive_result.get("fallback_reason"),
                )
                self.runtime_context.record_adaptive_decision(
                    passive_result,
                    adaptive_enabled=True,
                    adaptive_applied=adaptive_visibility_applied,
                    fallback_used=not adaptive_visibility_applied,
                )
                self.logger.info(
                    "runtime mode=%s client=%s adaptive_enabled=%s adaptive_applied=%s",
                    runtime_mode,
                    passive_result["observation"].client_id,
                    True,
                    adaptive_visibility_applied,
                )
                if adaptive_visibility_applied:
                    return
            except Exception as exc:  # pragma: no cover - adaptive path must fall back safely
                adaptive_visibility_error = True
                self.logger.warning(
                    "adaptive visibility failed dpid=%s client=%s reason=%s",
                    format(datapath.id, "d").zfill(16),
                    passive_result["observation"].client_id,
                    exc,
                )
                self.logger.info(
                    "branch selection adaptive fallback client=%s reason=%s",
                    passive_result["observation"].client_id,
                    exc,
                )
                runtime_mode = self._runtime_mode(configured_runtime_mode, False)
                self._annotate_passive_result(
                    passive_result,
                    runtime_mode=runtime_mode,
                    adaptive_enabled=True,
                    adaptive_applied=False,
                    adapter_invoked=bool(passive_result.get("adapter_invoked", True)),
                    enforcement_applied=False,
                    legacy_enforcement=True,
                    fallback_to_legacy=True,
                    fallback_reason=str(exc),
                )
                self.runtime_context.record_adaptive_decision(
                    passive_result,
                    adaptive_enabled=True,
                    adaptive_applied=False,
                    fallback_used=True,
                )
                self.logger.info(
                    "runtime mode=%s client=%s adaptive_enabled=%s adaptive_applied=%s",
                    runtime_mode,
                    passive_result["observation"].client_id,
                    True,
                    False,
                )
        if passive_result is not None and configured_runtime_mode == STATIC_BASELINE_MODE:
            self.logger.info(
                "branch selection legacy enforcement client=%s protocol=%s observation_source=%s reason=static baseline",
                passive_result["observation"].client_id,
                passive_result["observation"].protocol,
                observation_source,
            )
        elif passive_result is None:
            self.logger.info(
                "branch selection legacy enforcement dpid=%s reason=no passive observation",
                format(datapath.id, "d").zfill(16),
            )

        if (
            configured_runtime_mode == STATIC_BASELINE_MODE
            or adaptive_visibility_error
            or passive_result is None
            or not adaptive_visibility_applied
        ):
            if passive_result is not None and configured_runtime_mode == ADAPTIVE_ENFORCING_MODE and not adaptive_visibility_error and not adaptive_visibility_applied:
                self.logger.info(
                    "branch selection legacy enforcement client=%s protocol=%s observation_source=%s reason=adaptive plan-only",
                    passive_result["observation"].client_id,
                    passive_result["observation"].protocol,
                    observation_source,
                )
            if arp_pkt is not None:
                if self._apply_arp_visibility(datapath, in_port, arp_pkt.src_ip, src, arp_pkt):
                    return
            elif ipv4_pkt is not None:
                if self._apply_ip_visibility(datapath, msg, in_port, ipv4_pkt.src, ipv4_pkt.dst, ipv4_pkt):
                    return

        if passive_result is not None and "runtime_mode" not in passive_result:
            runtime_mode = self._runtime_mode(
                configured_runtime_mode,
                adaptive_visibility_applied,
            )
            self._annotate_passive_result(
                passive_result,
                runtime_mode=runtime_mode,
                adaptive_enabled=configured_runtime_mode != STATIC_BASELINE_MODE,
                adaptive_applied=adaptive_visibility_applied,
                adapter_invoked=bool(passive_result.get("adapter_invoked", False)),
                enforcement_applied=adaptive_visibility_applied,
                legacy_enforcement=(configured_runtime_mode == STATIC_BASELINE_MODE or not adaptive_visibility_applied),
                fallback_to_legacy=bool(passive_result.get("fallback_to_legacy", False)),
                fallback_reason=passive_result.get("fallback_reason"),
            )
            self.logger.info(
                "runtime mode=%s client=%s adaptive_enabled=%s adaptive_applied=%s",
                runtime_mode,
                passive_result["observation"].client_id,
                configured_runtime_mode != STATIC_BASELINE_MODE,
                adaptive_visibility_applied,
            )

        # learn a mac address to avoid FLOOD next time.
        if dst in self.mac_to_port[format(datapath.id, "d").zfill(16)]:
            out_port = self.mac_to_port[format(datapath.id, "d").zfill(16)][dst]
        else:
            out_port = ofproto.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]

        # install a flow to avoid packet_in next time
        if out_port != ofproto.OFPP_FLOOD:
            match = parser.OFPMatch(in_port=in_port, eth_dst=dst, eth_src=src)
            # verify if we have a valid buffer_id, if yes avoid to send both
            # flow_mod & packet_out
            if msg.buffer_id != ofproto.OFP_NO_BUFFER:
                self.add_flow(datapath, 1, match, actions, msg.buffer_id)
                return
            else:
                self.add_flow(datapath, 1, match, actions)
        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data

        out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                  in_port=in_port, actions=actions, data=data)
        datapath.send_msg(out)
