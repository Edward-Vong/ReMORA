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
import time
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


class RemoraController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(RemoraController, self).__init__(*args, **kwargs)
        self.mac_to_port = {}
        self.policy_enabled = False
        self.adaptive_visibility_config = self._load_adaptive_visibility_config()
        self.runtime_context = RuntimeContext()
        self.runtime_context.logger = self.logger
        self.logger.info(
            "adaptive visibility config loaded path=%s enabled=%s",
            ADAPTIVE_VISIBILITY_CONFIG_PATH,
            self._is_adaptive_visibility_enabled(),
        )
        self.logger.info("RuntimeContext initialized")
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

    def _load_adaptive_visibility_config(self, config_path=None):
        """Load the adaptive visibility feature flag, defaulting to off."""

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

    def _is_adaptive_visibility_enabled(self):
        """Return whether the adaptive visibility branch is enabled."""

        config = getattr(self, "adaptive_visibility_config", {}) or {}
        adaptive_visibility = config.get("adaptive_visibility", {})
        if not isinstance(adaptive_visibility, dict):
            return False
        return bool(adaptive_visibility.get("enabled", False))

    def export_calibration_results(self, path=None):
        """Best-effort export of passive calibration results."""

        export_path = Path(path) if path is not None else DEFAULT_CALIBRATION_EXPORT_PATH
        try:
            export_path.parent.mkdir(parents=True, exist_ok=True)
            self.runtime_context.export_calibration(str(export_path))
            self.logger.info("exported passive calibration results path=%s", export_path)
            return str(export_path)
        except Exception as exc:  # pragma: no cover - export must never break controller shutdown
            self.logger.warning(
                "failed to export passive calibration results path=%s reason=%s",
                export_path,
                exc,
            )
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
        # correctly.  The bug has been fixed in OVS v2.1.0.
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
        http_ingest_results = self.runtime_context.ingest_http_observations()
        if http_ingest_results:
            self.logger.info(
                "ingested HTTP observations count=%s latest_client=%s",
                len(http_ingest_results),
                http_ingest_results[-1]["observation"].client_id,
            )

        return passive_result

    def _apply_adaptive_visibility(self, datapath, msg, in_port, eth, arp_pkt, ipv4_pkt, passive_result):
        """Apply the adaptive visibility branch when the feature flag is enabled."""

        actions = passive_result["actions"]
        if not actions:
            passive_result.setdefault("stage_timings", {})["openflow_adapter"] = 0.0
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
                "observation": passive_result["observation"],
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
        if bool(getattr(adapter, "enforcement_applied", False)):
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
        return bool(getattr(adapter, "enforcement_applied", False))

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

        passive_result = None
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

        adaptive_visibility_enabled = self._is_adaptive_visibility_enabled()
        adaptive_visibility_error = False
        adaptive_visibility_applied = False
        if adaptive_visibility_enabled and passive_result is not None:
            self.logger.info(
                "branch selection adaptive client=%s protocol=%s observation_source=%s",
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
                self.runtime_context.record_adaptive_decision(
                    passive_result,
                    adaptive_enabled=adaptive_visibility_enabled,
                    adaptive_applied=adaptive_visibility_applied,
                    fallback_used=not adaptive_visibility_applied,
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
                self.runtime_context.record_adaptive_decision(
                    passive_result,
                    adaptive_enabled=adaptive_visibility_enabled,
                    adaptive_applied=False,
                    fallback_used=True,
                )

        elif passive_result is not None:
            self.logger.info(
                "branch selection legacy enforcement client=%s protocol=%s observation_source=%s reason=adaptive disabled",
                passive_result["observation"].client_id,
                passive_result["observation"].protocol,
                observation_source,
            )
            self.runtime_context.record_adaptive_decision(
                passive_result,
                adaptive_enabled=adaptive_visibility_enabled,
                adaptive_applied=False,
                fallback_used=False,
            )
        elif passive_result is None:
            self.logger.info(
                "branch selection legacy enforcement dpid=%s reason=no passive observation",
                format(datapath.id, "d").zfill(16),
            )

        if (
            not adaptive_visibility_enabled
            or adaptive_visibility_error
            or passive_result is None
            or not adaptive_visibility_applied
        ):
            if passive_result is not None and adaptive_visibility_enabled and not adaptive_visibility_error and not adaptive_visibility_applied:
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
