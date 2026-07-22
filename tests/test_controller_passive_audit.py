from __future__ import annotations

import json
import importlib
import sys
import types
import threading
from pathlib import Path

import pytest

from src.http_observations import build_http_observation
from src.runtime import RuntimeContext


REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))


class FakeLogger:
    def __init__(self):
        self.infos: list[tuple[str, tuple[object, ...]]] = []
        self.warnings: list[tuple[str, tuple[object, ...]]] = []
        self.debugs: list[tuple[str, tuple[object, ...]]] = []

    def info(self, message, *args):
        self.infos.append((message, args))

    def warning(self, message, *args):
        self.warnings.append((message, args))

    def debug(self, message, *args):
        self.debugs.append((message, args))

    def exception(self, message, *args):
        self.warnings.append((message, args))


def _install_ryu_stubs() -> None:
    if "ryu" in sys.modules:
        return

    ryu = types.ModuleType("ryu")
    base = types.ModuleType("ryu.base")
    app_manager = types.ModuleType("ryu.base.app_manager")

    class RyuApp:
        def __init__(self, *args, **kwargs):
            self.logger = FakeLogger()

    app_manager.RyuApp = RyuApp
    base.app_manager = app_manager

    controller_pkg = types.ModuleType("ryu.controller")
    ofp_event = types.ModuleType("ryu.controller.ofp_event")
    ofp_event.EventOFPSwitchFeatures = type("EventOFPSwitchFeatures", (), {})
    ofp_event.EventOFPPacketIn = type("EventOFPPacketIn", (), {})

    handler = types.ModuleType("ryu.controller.handler")
    handler.CONFIG_DISPATCHER = object()
    handler.MAIN_DISPATCHER = object()

    def set_ev_cls(*args, **kwargs):
        def decorator(func):
            return func

        return decorator

    handler.set_ev_cls = set_ev_cls

    ofproto_pkg = types.ModuleType("ryu.ofproto")
    ofproto_v1_3 = types.ModuleType("ryu.ofproto.ofproto_v1_3")
    ofproto_v1_3.OFP_VERSION = 4
    ofproto_pkg.ofproto_v1_3 = ofproto_v1_3

    lib_pkg = types.ModuleType("ryu.lib")
    packet_pkg = types.ModuleType("ryu.lib.packet")
    arp_mod = types.ModuleType("ryu.lib.packet.arp")
    ethernet_mod = types.ModuleType("ryu.lib.packet.ethernet")
    ether_types_mod = types.ModuleType("ryu.lib.packet.ether_types")
    ipv4_mod = types.ModuleType("ryu.lib.packet.ipv4")
    packet_mod = types.ModuleType("ryu.lib.packet.packet")

    class ArpPacket:
        pass

    class EthernetPacket:
        pass

    class IPv4Packet:
        pass

    class Packet:
        pass

    arp_mod.arp = ArpPacket
    arp_mod.ARP_REQUEST = 1
    arp_mod.ARP_REPLY = 2
    ethernet_mod.ethernet = EthernetPacket
    ether_types_mod.ETH_TYPE_LLDP = 0x88CC
    ether_types_mod.ETH_TYPE_ARP = 0x0806
    ether_types_mod.ETH_TYPE_IP = 0x0800
    ipv4_mod.ipv4 = IPv4Packet
    packet_mod.Packet = Packet

    packet_pkg.arp = arp_mod
    packet_pkg.ethernet = ethernet_mod
    packet_pkg.ether_types = ether_types_mod
    packet_pkg.ipv4 = ipv4_mod
    packet_pkg.packet = packet_mod

    lib_pkg.packet = packet_pkg

    sys.modules.update(
        {
            "ryu": ryu,
            "ryu.base": base,
            "ryu.base.app_manager": app_manager,
            "ryu.controller": controller_pkg,
            "ryu.controller.ofp_event": ofp_event,
            "ryu.controller.handler": handler,
            "ryu.ofproto": ofproto_pkg,
            "ryu.ofproto.ofproto_v1_3": ofproto_v1_3,
            "ryu.lib": lib_pkg,
            "ryu.lib.packet": packet_pkg,
            "ryu.lib.packet.arp": arp_mod,
            "ryu.lib.packet.ethernet": ethernet_mod,
            "ryu.lib.packet.ether_types": ether_types_mod,
            "ryu.lib.packet.ipv4": ipv4_mod,
            "ryu.lib.packet.packet": packet_mod,
        }
    )
    ryu.base = base
    ryu.controller = controller_pkg
    ryu.ofproto = ofproto_pkg
    ryu.lib = lib_pkg


_install_ryu_stubs()
controller = importlib.import_module("controller")


class FakeServiceManager:
    def get_service_name_by_ip(self, ip_address):
        return None

    def get_service_instance(self, name):
        return None


class FakeVisibilityManager:
    def get_target_for_service(self, policy_name, service_name):
        return policy_name if policy_name is not None else None


class FakeTrustManager:
    def get_level_for_ip(self, ip_address):
        return "normal"

    def get_policy_for_level(self, level_name):
        return "normal"


class FakeFlowManager:
    def __init__(self):
        self.calls = []

    def install_hidden_drop(self, *args, **kwargs):
        self.calls.append(("install_hidden_drop", args, kwargs))

    def install_visible_forwarding(self, *args, **kwargs):
        self.calls.append(("install_visible_forwarding", args, kwargs))
        return []

    def install_bidirectional_forwarding(self, *args, **kwargs):
        self.calls.append(("install_bidirectional_forwarding", args, kwargs))
        return []

    def install_deceptive_redirect(self, *args, **kwargs):
        self.calls.append(("install_deceptive_redirect", args, kwargs))
        return []

    def send_packet_out(self, *args, **kwargs):
        self.calls.append(("send_packet_out", args, kwargs))


class FakeDatapath:
    def __init__(self, datapath_id=1):
        self.id = datapath_id
        self.sent = []
        self.ofproto = types.SimpleNamespace(
            OFPP_FLOOD=0xFFFF,
            OFPP_CONTROLLER=0xFFFD,
            OFPCML_NO_BUFFER=0xFFFF,
            OFP_NO_BUFFER=-1,
            OFPIT_APPLY_ACTIONS=4,
        )
        self.ofproto_parser = types.SimpleNamespace(
            OFPActionOutput=lambda port: ("output", port),
            OFPPacketOut=lambda **kwargs: ("packet_out", kwargs),
            OFPMatch=lambda **kwargs: ("match", kwargs),
            OFPInstructionActions=lambda *args, **kwargs: ("instruction", args, kwargs),
            OFPFlowMod=lambda **kwargs: ("flow_mod", kwargs),
        )

    def send_msg(self, msg):
        self.sent.append(msg)


class FakeEth:
    def __init__(self, src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:02", ethertype=0x0806):
        self.src = src
        self.dst = dst
        self.ethertype = ethertype


class FakeArpPkt:
    def __init__(self, src_ip="10.0.0.1", dst_ip="10.0.0.2", opcode=1):
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.opcode = opcode


class FakeIpv4Pkt:
    def __init__(self, src="10.0.0.3", dst="10.0.0.4"):
        self.src = src
        self.dst = dst


class FakePacket:
    def __init__(self, eth, arp_pkt=None, ipv4_pkt=None):
        self._eth = eth
        self._arp = arp_pkt
        self._ipv4 = ipv4_pkt

    def get_protocols(self, protocol):
        if protocol is controller.ethernet.ethernet:
            return [self._eth]
        return []

    def get_protocol(self, protocol):
        if protocol is controller.arp.arp:
            return self._arp
        if protocol is controller.ipv4.ipv4:
            return self._ipv4
        return None


class FakeMsg:
    def __init__(self, datapath, in_port=3, data=b"packet"):
        self.datapath = datapath
        self.match = {"in_port": in_port}
        self.data = data
        self.buffer_id = datapath.ofproto.OFP_NO_BUFFER
        self.msg_len = 64
        self.total_len = 64


class FakeEvent:
    def __init__(self, msg):
        self.msg = msg


def _make_controller():
    instance = controller.RemoraController.__new__(controller.RemoraController)
    instance.logger = FakeLogger()
    instance.mac_to_port = {}
    instance.policy_enabled = False
    instance.runtime_context = RuntimeContext()
    instance._client_packet_context_lock = threading.Lock()
    instance._client_packet_contexts = {}
    instance.trust_manager = FakeTrustManager()
    instance.visibility_manager = FakeVisibilityManager()
    instance.service_manager = FakeServiceManager()
    instance.flow_manager = FakeFlowManager()
    return instance


def test_client_id_derivation_for_arp_and_ipv4():
    instance = _make_controller()

    assert instance._derive_client_id(arp_pkt=FakeArpPkt(src_ip="10.0.0.1")) == "10.0.0.1"
    assert instance._derive_client_id(ipv4_pkt=FakeIpv4Pkt(src="10.0.0.3")) == "10.0.0.3"
    assert instance._derive_client_id() is None


def test_observation_construction_uses_observable_packet_metadata_only():
    instance = _make_controller()
    datapath = FakeDatapath(datapath_id=7)
    eth = FakeEth()
    arp_pkt = FakeArpPkt()

    observation = instance._build_recon_observation(datapath, 5, eth, arp_pkt=arp_pkt)

    assert observation is not None
    assert observation.client_id == "10.0.0.1"
    assert observation.protocol == "arp"
    assert observation.raw_event_metadata["dpid"] == "0000000000000007"
    assert observation.raw_event_metadata["in_port"] == 5
    assert observation.raw_event_metadata["eth_src"] == eth.src
    assert observation.raw_event_metadata["eth_dst"] == eth.dst
    assert observation.raw_event_metadata["arp_src_ip"] == arp_pkt.src_ip
    assert observation.raw_event_metadata["arp_dst_ip"] == arp_pkt.dst_ip


def test_passive_audit_runs_without_flow_manager_calls():
    instance = _make_controller()
    datapath = FakeDatapath()
    eth = FakeEth()
    arp_pkt = FakeArpPkt(src_ip="10.0.0.1", dst_ip="10.0.0.2")
    instance.runtime_context.ingest_http_observations = lambda: []
    state = instance.runtime_context.get_client_state("10.0.0.1")
    state.risk_score = 77.0
    state.previous_policy = "low_risk"
    state.selected_policy = "restricted"

    result = instance._run_passive_audit(datapath, FakeMsg(datapath), 3, eth, arp_pkt=arp_pkt)

    assert result is not None
    assert instance.flow_manager.calls == []
    assert result["actions"] == []
    assert result["planned_actions"] == []
    assert result["visibility_profile"].policy == result["policy_decision"].selected_policy
    assert result["visibility_profile_label"] == result["policy_decision"].selected_policy
    assert result["policy_decision"].selected_policy in {
        "normal",
        "low_risk",
        "restricted",
        "high_risk",
        "deceptive",
    }
    assert result["legacy_trust_level"] == "normal"
    assert result["legacy_visibility_policy"] == "normal"
    assert result["policy_comparison"] == "exact_match"
    assert result["calibration_record"].comparison_result == "exact_match"
    assert result["enforcement_plan"].legacy_policy == "normal"
    assert result["enforcement_plan"].adaptive_policy == result["policy_decision"].selected_policy
    assert result["calibration_record"].enforcement_plan is result["enforcement_plan"]
    assert result["state_before"]["risk_score"] == 77.0
    assert result["state_before"]["selected_policy"] == "restricted"
    assert result["state_after"]["risk_score"] == state.risk_score
    assert result["state_after"]["selected_policy"] == state.selected_policy
    assert result["state_after"]["previous_policy"] == "restricted"
    assert result["state_after"]["last_observation_timestamp"] == result["observation"].timestamp
    assert result["state_after"]["last_decision_timestamp"] == result["observation"].timestamp
    assert state.metadata["last_audit_protocol"] == "arp"
    assert state.metadata["last_audit_dpid"] == "0000000000000001"
    assert "feature_history" not in state.metadata
    assert "behavior_features" not in state.metadata
    assert result["stage_timings"]["feature_extraction"] >= 0.0
    assert result["stage_timings"]["total_passive_pipeline"] >= result["stage_timings"]["feature_extraction"]
    assert instance.logger.infos == []


def test_passive_audit_invokes_http_ingestion_without_flow_manager_calls():
    instance = _make_controller()
    datapath = FakeDatapath()
    eth = FakeEth()
    arp_pkt = FakeArpPkt(src_ip="10.0.0.1", dst_ip="10.0.0.2")
    ingest_calls = []

    def ingest_http_observations(path=None):
        ingest_calls.append(True)
        return []

    instance._ingest_http_observations_once = ingest_http_observations

    result = instance._run_passive_audit(datapath, FakeMsg(datapath), 3, eth, arp_pkt=arp_pkt)

    assert result is not None
    assert ingest_calls == [True]
    assert instance.flow_manager.calls == []


def test_http_observation_ingestion_helper_processes_new_http_observation_without_another_packetin(tmp_path):
    instance = _make_controller()
    datapath = FakeDatapath()
    eth = FakeEth()
    arp_pkt = FakeArpPkt(src_ip="10.0.0.1", dst_ip="10.0.0.2")

    original_ingest = instance._ingest_http_observations_once
    instance._ingest_http_observations_once = lambda path=None: []
    instance._run_passive_audit(datapath, FakeMsg(datapath), 3, eth, arp_pkt=arp_pkt)
    instance._ingest_http_observations_once = original_ingest

    observation_path = tmp_path / "data" / "observations" / "http_observations.jsonl"
    observation_path.parent.mkdir(parents=True, exist_ok=True)
    observation = build_http_observation(
        client_id="10.0.0.2",
        client_ip="10.0.0.2",
        timestamp="2026-07-17T12:00:00+00:00",
        method="GET",
        path="/admin",
        status_code=404,
        user_agent="gobuster/3.6",
        service_name="decoy_web",
        response_source="decoy",
        deception_metadata={"service_role": "decoy"},
    )
    observation_path.write_text(json.dumps(observation, sort_keys=True) + "\n", encoding="utf-8")

    export_calls = []

    def export_calibration_results(path=None):
        export_calls.append(path)
        return str(tmp_path / "data" / "calibration" / "passive_calibration.json")

    instance.export_calibration_results = export_calibration_results

    processed = original_ingest(observation_path)
    second_pass = original_ingest(observation_path)

    state = instance.runtime_context.get_client_state("10.0.0.2")
    summary = instance.runtime_context.calibration_summary()
    assert len(processed) == 1
    assert second_pass == []
    assert state.risk_score > 0.0
    assert state.selected_policy in {"normal", "low_risk", "restricted", "high_risk", "deceptive"}
    assert summary["per_client"]["10.0.0.2"]["total_records"] == 1
    assert summary["per_client"]["10.0.0.1"]["total_records"] == 1
    assert export_calls == [None]


def test_http_observation_ingestion_loop_shutdown_is_best_effort():
    instance = _make_controller()
    ingest_calls = []

    def ingest_http_observations_once(path=None):
        ingest_calls.append(path)
        return []

    instance._ingest_http_observations_once = ingest_http_observations_once

    class FakeThread:
        def __init__(self):
            self.join_calls = []

        def is_alive(self):
            return True

        def join(self, timeout=None):
            self.join_calls.append(timeout)

    fake_thread = FakeThread()
    instance._http_observation_ingestion_stop_event = threading.Event()
    instance._http_observation_ingestion_thread = fake_thread

    instance.close()

    assert ingest_calls == [None]
    assert fake_thread.join_calls
    assert instance._http_observation_ingestion_thread is None


def test_http_observation_ingestion_loop_is_disabled_in_static_baseline(monkeypatch):
    instance = _make_controller()
    instance._is_adaptive_visibility_enabled = lambda: False
    instance._http_observation_ingestion_stop_event = threading.Event()
    instance._http_observation_ingestion_thread = None
    monkeypatch.setattr(
        controller.threading,
        "Thread",
        lambda *args, **kwargs: pytest.fail("poller should not start"),
    )

    instance._start_http_observation_ingestion_loop()

    assert instance._http_observation_ingestion_thread is None


def test_passive_audit_marks_noncomparable_when_legacy_policy_is_missing():
    instance = _make_controller()
    instance.trust_manager = FakeTrustManager()
    instance.visibility_manager = FakeVisibilityManager()
    instance.trust_manager.get_policy_for_level = lambda level_name: None
    datapath = FakeDatapath()
    eth = FakeEth()
    ipv4_pkt = FakeIpv4Pkt(src="10.0.0.3", dst="10.0.0.4")

    result = instance._run_passive_audit(datapath, FakeMsg(datapath), 3, eth, ipv4_pkt=ipv4_pkt)

    assert result is not None
    assert result["legacy_trust_level"] == "normal"
    assert result["legacy_visibility_policy"] is None
    assert result["policy_comparison"] == "not_comparable"


def test_passive_audit_updates_previous_policy_from_current_state():
    instance = _make_controller()
    datapath = FakeDatapath()
    eth = FakeEth()
    ipv4_pkt = FakeIpv4Pkt(src="10.0.0.3", dst="10.0.0.4")
    state = instance.runtime_context.get_client_state("10.0.0.3")
    state.selected_policy = "high_risk"

    result = instance._run_passive_audit(datapath, FakeMsg(datapath), 3, eth, ipv4_pkt=ipv4_pkt)

    assert result is not None
    assert result["state_before"]["selected_policy"] == "high_risk"
    assert result["state_after"]["previous_policy"] == "high_risk"


def test_passive_audit_failure_does_not_escape_packet_handling():
    instance = _make_controller()
    instance.adaptive_visibility_config = {"adaptive_visibility": {"mode": controller.ADAPTIVE_PASSIVE_MODE}}
    datapath = FakeDatapath()
    eth = FakeEth()
    arp_pkt = FakeArpPkt(src_ip="10.0.0.1", dst_ip="10.0.0.2")
    fake_packet = FakePacket(eth, arp_pkt=arp_pkt)
    msg = FakeMsg(datapath)
    event = FakeEvent(msg)

    controller.packet.Packet = lambda data: fake_packet

    def boom(*args, **kwargs):
        raise RuntimeError("passive audit failed")

    instance._run_passive_audit = boom

    try:
        instance._packet_in_handler(event)
    except RuntimeError:  # pragma: no cover - this should not happen
        pytest.fail("passive audit exception escaped packet handling")

    assert instance.logger.warnings
    assert instance.flow_manager.calls == []
