from __future__ import annotations

import importlib
import sys
import types
from pathlib import Path

import pytest

from src.core.models import NormalizedFeatureSet, PolicyDecision, ReconObservation, RiskDecision, VisibilityAction
from src.runtime import RuntimeContext


REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))


class FakeLogger:
    def __init__(self):
        self.infos = []
        self.warnings = []
        self.debugs = []

    def info(self, message, *args):
        self.infos.append((message, args))

    def warning(self, message, *args):
        self.warnings.append((message, args))

    def debug(self, message, *args):
        self.debugs.append((message, args))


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
    def __init__(self, src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:02", ethertype=0x0800):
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


class FakeServiceManager:
    def get_service_name_by_ip(self, ip_address):
        if ip_address == "10.0.0.4":
            return "real_web"
        return None

    def get_service_instance(self, name):
        if name == "real_web":
            return {
                "type": "web",
                "role": "real",
                "ip": "10.0.0.4",
                "mac": "aa:bb:cc:dd:ee:04",
                "switch_port": 7,
            }
        return None


class FakeVisibilityManager:
    def get_target_for_service(self, policy_name, service_name):
        if policy_name == "normal" and service_name == "web":
            return "real_web"
        return None


class FakeTrustManager:
    def get_level_for_ip(self, ip_address):
        return "normal"

    def get_policy_for_level(self, level_name):
        return "normal"


class FakeFlowManager:
    def __init__(self):
        self.calls = []

    def install_visible_forwarding(self, *args, **kwargs):
        self.calls.append(("install_visible_forwarding", args, kwargs))
        return []

    def install_hidden_drop(self, *args, **kwargs):
        self.calls.append(("install_hidden_drop", args, kwargs))

    def install_deceptive_redirect(self, *args, **kwargs):
        self.calls.append(("install_deceptive_redirect", args, kwargs))
        return []

    def install_bidirectional_forwarding(self, *args, **kwargs):
        self.calls.append(("install_bidirectional_forwarding", args, kwargs))
        return []

    def send_packet_out(self, *args, **kwargs):
        self.calls.append(("send_packet_out", args, kwargs))


class PlanOnlyAdaptiveAdapter:
    def __init__(self, *args, **kwargs):
        self.enforcement_applied = False
        self.plan_only = True
        self.calls = []

    def apply_actions(self, actions, context):
        self.calls.append((list(actions), dict(context)))
        return [
            {
                "planned_flow_operation": "hidden_drop",
                "logical_target": action.target_resource,
            }
            for action in actions
        ]


class EnforcementAdaptiveAdapter(PlanOnlyAdaptiveAdapter):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.enforcement_applied = True
        self.plan_only = False


class ErrorAdaptiveAdapter(PlanOnlyAdaptiveAdapter):
    def apply_actions(self, actions, context):
        raise RuntimeError("adaptive path failed")


def _make_passive_result(
    client_id="10.0.0.1",
    selected_policy="high_risk",
    actions=None,
):
    if actions is None:
        actions = [
            VisibilityAction(
                client_id=client_id,
                action_type="hide",
                target_resource="admin",
                timestamp="2026-07-16T12:00:00Z",
            )
        ]
    observation = ReconObservation(
        client_id=client_id,
        timestamp="2026-07-16T12:00:00Z",
        protocol="arp",
        raw_event_metadata={"observation_source": "packet"},
    )
    policy_decision = PolicyDecision(
        client_id=client_id,
        previous_policy="normal",
        selected_policy=selected_policy,
        reason="test",
        timestamp="2026-07-16T12:00:00Z",
    )
    features = NormalizedFeatureSet(
        client_id=client_id,
        timestamp="2026-07-16T12:00:00Z",
        extractor_name="web_feature_extractor",
        behavior_features={"directory_enum": 0.5},
        temporal_features={"continued_probing": 0.25},
        context_features={},
    )
    risk_decision = RiskDecision(
        client_id=client_id,
        risk_score=72.0,
        timestamp="2026-07-16T12:00:00Z",
        contributing_features={
            "behavior_feature_contributions": {"directory_enum": 18.0},
            "temporal_feature_contributions": {"continued_probing": 7.0},
        },
    )
    return {
        "observation": observation,
        "policy_decision": policy_decision,
        "actions": actions,
        "client_state": RuntimeContext().get_client_state(client_id),
        "features": features,
        "risk_decision": risk_decision,
        "legacy_visibility_policy": "normal",
        "policy_comparison": "exact_match",
        "enforcement_plan": None,
        "calibration_record": None,
        "state_before": {
            "risk_score": 55.0,
            "selected_policy": "normal",
        },
        "state_after": {
            "risk_score": 72.0,
            "selected_policy": selected_policy,
        },
        "recovery_decision": None,
        "stage_timings": {
            "feature_extraction": 0.001,
            "risk_scoring": 0.002,
            "policy_selection": 0.003,
            "visibility_generation": 0.004,
            "enforcement_planning": 0.005,
            "total_passive_pipeline": 0.015,
            "openflow_adapter": 0.0,
        },
    }


def _make_controller(tmp_path=None):
    instance = controller.RemoraController.__new__(controller.RemoraController)
    instance.logger = FakeLogger()
    instance.mac_to_port = {}
    instance.policy_enabled = True
    instance.runtime_context = RuntimeContext()
    instance.runtime_context.logger = instance.logger
    if tmp_path is not None:
        instance.runtime_context.adaptive_decisions_path = tmp_path / "data" / "debug" / "adaptive_decisions.csv"
        instance.runtime_context.adaptive_timelines_path = tmp_path / "data" / "debug" / "adaptive_timelines.json"
    instance.trust_manager = FakeTrustManager()
    instance.visibility_manager = FakeVisibilityManager()
    instance.service_manager = FakeServiceManager()
    instance.flow_manager = FakeFlowManager()
    return instance


def _run_packet(instance, monkeypatch, fake_packet, handler_name="arp"):
    monkeypatch.setattr(controller.packet, "Packet", lambda data: fake_packet)
    datapath = FakeDatapath()
    msg = FakeMsg(datapath)
    event = FakeEvent(msg)
    instance._packet_in_handler(event)
    return datapath


def test_missing_adaptive_flag_defaults_to_legacy_path(monkeypatch, tmp_path):
    instance = _make_controller(tmp_path)
    instance.adaptive_visibility_config = {}
    calls = []

    def record_legacy(*args, **kwargs):
        calls.append("legacy")
        return True

    instance._apply_arp_visibility = record_legacy
    instance._apply_adaptive_visibility = lambda *args, **kwargs: pytest.fail("adaptive path should not run")

    _run_packet(instance, monkeypatch, FakePacket(FakeEth(ethertype=0x0806), arp_pkt=FakeArpPkt()))

    assert calls == ["legacy"]
    assert instance.flow_manager.calls == []


def test_enabled_false_uses_legacy_path(monkeypatch, tmp_path):
    instance = _make_controller(tmp_path)
    instance.adaptive_visibility_config = {"adaptive_visibility": {"enabled": False}}
    calls = []

    def record_legacy(*args, **kwargs):
        calls.append("legacy")
        return True

    instance._apply_arp_visibility = record_legacy
    instance._apply_adaptive_visibility = lambda *args, **kwargs: pytest.fail("adaptive path should not run")

    _run_packet(instance, monkeypatch, FakePacket(FakeEth(ethertype=0x0806), arp_pkt=FakeArpPkt()))

    assert calls == ["legacy"]
    assert instance.flow_manager.calls == []


def test_enabled_true_with_plan_only_adapter_still_calls_legacy_enforcement(monkeypatch, tmp_path):
    instance = _make_controller(tmp_path)
    instance.adaptive_visibility_config = {"adaptive_visibility": {"enabled": True}}
    legacy_calls = []
    monkeypatch.setattr(controller, "OpenFlowVisibilityAdapter", PlanOnlyAdaptiveAdapter)
    instance._run_passive_audit = lambda *args, **kwargs: _make_passive_result()

    def record_legacy(*args, **kwargs):
        legacy_calls.append("legacy")
        return True

    instance._apply_arp_visibility = record_legacy

    _run_packet(instance, monkeypatch, FakePacket(FakeEth(ethertype=0x0806), arp_pkt=FakeArpPkt()))

    assert legacy_calls == ["legacy"]
    assert instance.flow_manager.calls == []
    assert instance.runtime_context.adaptive_decisions_path.exists()
    assert instance.runtime_context.adaptive_timelines_path.exists()


def test_enabled_true_with_enforcement_applied_skips_legacy_enforcement(monkeypatch, tmp_path):
    instance = _make_controller(tmp_path)
    instance.adaptive_visibility_config = {"adaptive_visibility": {"enabled": True}}
    legacy_calls = []
    monkeypatch.setattr(controller, "OpenFlowVisibilityAdapter", EnforcementAdaptiveAdapter)
    instance._run_passive_audit = lambda *args, **kwargs: _make_passive_result()

    def record_legacy(*args, **kwargs):
        legacy_calls.append("legacy")
        return True

    instance._apply_arp_visibility = record_legacy

    _run_packet(instance, monkeypatch, FakePacket(FakeEth(ethertype=0x0806), arp_pkt=FakeArpPkt()))

    assert legacy_calls == []
    assert instance.flow_manager.calls == []


def test_adaptive_error_falls_back_to_legacy_path(monkeypatch, tmp_path):
    instance = _make_controller(tmp_path)
    instance.adaptive_visibility_config = {"adaptive_visibility": {"enabled": True}}
    legacy_calls = []
    monkeypatch.setattr(controller, "OpenFlowVisibilityAdapter", ErrorAdaptiveAdapter)
    instance._run_passive_audit = lambda *args, **kwargs: _make_passive_result()

    def record_legacy(*args, **kwargs):
        legacy_calls.append("legacy")
        return True

    instance._apply_arp_visibility = record_legacy

    _run_packet(instance, monkeypatch, FakePacket(FakeEth(ethertype=0x0806), arp_pkt=FakeArpPkt()))

    assert legacy_calls == ["legacy"]
    assert instance.logger.warnings
    assert "adaptive visibility failed" in instance.logger.warnings[-1][0]


def test_flag_false_keeps_legacy_flow_manager_behavior(monkeypatch, tmp_path):
    instance = _make_controller(tmp_path)
    instance.adaptive_visibility_config = {"adaptive_visibility": {"enabled": False}}

    _run_packet(instance, monkeypatch, FakePacket(FakeEth(ethertype=0x0800), ipv4_pkt=FakeIpv4Pkt()))

    assert any(call[0] == "install_visible_forwarding" for call in instance.flow_manager.calls)
    assert any(call[0] == "send_packet_out" for call in instance.flow_manager.calls)
    assert instance.runtime_context.adaptive_decisions_path.exists()
    assert instance.runtime_context.adaptive_timelines_path.exists()


def test_static_baseline_uses_legacy_path_by_default():
    instance = _make_controller()
    assert instance._is_adaptive_visibility_enabled() is False
