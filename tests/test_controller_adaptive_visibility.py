from __future__ import annotations

import importlib
import sys
import types
import threading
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


def _make_http_passive_result(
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
        protocol="http",
        raw_event_metadata={
            "observation_source": "http_service",
            "service_name": "decoy_web",
            "method": "GET",
            "path": "/admin",
            "status_code": 404,
        },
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
        behavior_features={"sensitive_path": 1.0},
        temporal_features={"continued_probing": 0.5},
        context_features={},
    )
    risk_decision = RiskDecision(
        client_id=client_id,
        risk_score=88.0,
        timestamp="2026-07-16T12:00:00Z",
        contributing_features={
            "behavior_feature_contributions": {"sensitive_path": 30.0},
            "temporal_feature_contributions": {"continued_probing": 10.0},
        },
    )
    return {
        "observation": observation,
        "features": features,
        "risk_decision": risk_decision,
        "policy_decision": policy_decision,
        "actions": actions,
        "planned_actions": [f"{action.action_type}:{action.target_resource}" for action in actions],
        "client_state": RuntimeContext().get_client_state(client_id),
        "legacy_trust_level": "normal",
        "legacy_visibility_policy": "normal",
        "runtime_mode": controller.ADAPTIVE_ENFORCING_MODE,
        "visibility_profile": selected_policy,
        "visibility_profile_label": selected_policy,
        "adapter_invoked": False,
        "enforcement_applied": False,
        "legacy_enforcement": True,
        "fallback_to_legacy": False,
        "fallback_reason": None,
        "observation_source": "http_service",
        "enforcement_plan": None,
        "calibration_record": None,
        "state_before": {
            "risk_score": 55.0,
            "selected_policy": "normal",
        },
        "state_after": {
            "risk_score": 88.0,
            "selected_policy": selected_policy,
        },
        "recovery_decision": None,
        "policy_comparison": "exact_match",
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
    instance._client_packet_context_lock = threading.Lock()
    instance._client_packet_contexts = {}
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


def test_adaptive_profile_override_is_optional(monkeypatch):
    instance = controller.RemoraController.__new__(controller.RemoraController)
    monkeypatch.delenv(controller.EXPERIMENT_ADAPTIVE_PROFILE_ENV, raising=False)

    assert instance._configured_adaptive_profile_name() is None


def test_adaptive_profile_override_uses_experiment_environment(monkeypatch):
    instance = controller.RemoraController.__new__(controller.RemoraController)
    monkeypatch.setenv(controller.EXPERIMENT_ADAPTIVE_PROFILE_ENV, " methodology ")

    assert instance._configured_adaptive_profile_name() == "methodology"


def test_adaptive_profile_override_rejects_empty_value(monkeypatch):
    instance = controller.RemoraController.__new__(controller.RemoraController)
    monkeypatch.setenv(controller.EXPERIMENT_ADAPTIVE_PROFILE_ENV, " ")

    with pytest.raises(ValueError, match="must not be empty"):
        instance._configured_adaptive_profile_name()


def test_missing_adaptive_flag_defaults_to_static_baseline(monkeypatch, tmp_path):
    instance = _make_controller(tmp_path)
    instance.adaptive_visibility_config = {}
    calls = []

    def record_legacy(*args, **kwargs):
        calls.append("legacy")
        return True

    instance._apply_arp_visibility = record_legacy
    instance._run_passive_audit = lambda *args, **kwargs: pytest.fail("adaptive pipeline should not run")
    instance._apply_adaptive_visibility = lambda *args, **kwargs: pytest.fail("adaptive path should not run")

    _run_packet(instance, monkeypatch, FakePacket(FakeEth(ethertype=0x0806), arp_pkt=FakeArpPkt()))

    assert calls == ["legacy"]
    assert instance.flow_manager.calls == []
    assert instance._configured_runtime_mode() == controller.STATIC_BASELINE_MODE
    assert not any(entry[0].startswith("adaptive summary") for entry in instance.logger.infos)


def test_mode_static_baseline_uses_legacy_path(monkeypatch, tmp_path):
    instance = _make_controller(tmp_path)
    instance.adaptive_visibility_config = {"adaptive_visibility": {"mode": controller.STATIC_BASELINE_MODE}}
    calls = []

    def record_legacy(*args, **kwargs):
        calls.append("legacy")
        return True

    instance._apply_arp_visibility = record_legacy
    instance._run_passive_audit = lambda *args, **kwargs: pytest.fail("adaptive pipeline should not run")
    instance._apply_adaptive_visibility = lambda *args, **kwargs: pytest.fail("adaptive path should not run")

    _run_packet(instance, monkeypatch, FakePacket(FakeEth(ethertype=0x0806), arp_pkt=FakeArpPkt()))

    assert calls == ["legacy"]
    assert instance.flow_manager.calls == []
    assert instance._configured_runtime_mode() == controller.STATIC_BASELINE_MODE


def test_mode_adaptive_passive_runs_pipeline_without_adaptive_enforcement(monkeypatch, tmp_path):
    instance = _make_controller(tmp_path)
    instance.adaptive_visibility_config = {"adaptive_visibility": {"mode": controller.ADAPTIVE_PASSIVE_MODE}}
    legacy_calls = []
    passive_result = _make_passive_result(selected_policy="restricted")
    monkeypatch.setattr(controller, "OpenFlowVisibilityAdapter", PlanOnlyAdaptiveAdapter)

    def record_legacy(*args, **kwargs):
        legacy_calls.append("legacy")
        return True

    instance._apply_arp_visibility = record_legacy
    instance._run_passive_audit = lambda *args, **kwargs: passive_result
    instance._apply_adaptive_visibility = lambda *args, **kwargs: pytest.fail("adaptive enforcement should not run")

    _run_packet(instance, monkeypatch, FakePacket(FakeEth(ethertype=0x0806), arp_pkt=FakeArpPkt()))

    assert legacy_calls == ["legacy"]
    assert instance.flow_manager.calls == []
    assert instance._configured_runtime_mode() == controller.ADAPTIVE_PASSIVE_MODE
    assert passive_result["runtime_mode"] == controller.ADAPTIVE_PASSIVE_MODE
    assert passive_result["adapter_invoked"] is False
    assert passive_result["enforcement_applied"] is False
    assert passive_result["legacy_enforcement"] is True
    assert passive_result["fallback_to_legacy"] is False
    assert any(entry[0].startswith("adaptive summary client=%s runtime_mode=%s") for entry in instance.logger.infos)
    assert instance.runtime_context.adaptive_decisions_path.exists()
    assert instance.runtime_context.adaptive_timelines_path.exists()


def test_mode_adaptive_enforcing_with_plan_only_adapter_still_calls_legacy_enforcement(monkeypatch, tmp_path):
    instance = _make_controller(tmp_path)
    instance.adaptive_visibility_config = {"adaptive_visibility": {"mode": controller.ADAPTIVE_ENFORCING_MODE}}
    legacy_calls = []
    monkeypatch.setattr(controller, "OpenFlowVisibilityAdapter", PlanOnlyAdaptiveAdapter)
    passive_result = _make_passive_result()
    instance._run_passive_audit = lambda *args, **kwargs: passive_result

    def record_legacy(*args, **kwargs):
        legacy_calls.append("legacy")
        return True

    instance._apply_arp_visibility = record_legacy

    _run_packet(instance, monkeypatch, FakePacket(FakeEth(ethertype=0x0806), arp_pkt=FakeArpPkt()))

    assert legacy_calls == ["legacy"]
    assert instance.flow_manager.calls == []
    assert instance._configured_runtime_mode() == controller.ADAPTIVE_ENFORCING_MODE
    assert passive_result["runtime_mode"] == controller.ADAPTIVE_PASSIVE_MODE
    assert passive_result["adapter_invoked"] is True
    assert passive_result["enforcement_applied"] is False
    assert passive_result["legacy_enforcement"] is True
    assert passive_result["fallback_to_legacy"] is True
    assert passive_result["fallback_reason"] == "plan-only"
    assert any(entry[0].startswith("adaptive summary client=%s runtime_mode=%s") for entry in instance.logger.infos)
    assert instance.runtime_context.adaptive_decisions_path.exists()
    assert instance.runtime_context.adaptive_timelines_path.exists()


def test_mode_adaptive_enforcing_with_enforcement_applied_skips_legacy_enforcement(monkeypatch, tmp_path):
    instance = _make_controller(tmp_path)
    instance.adaptive_visibility_config = {"adaptive_visibility": {"mode": controller.ADAPTIVE_ENFORCING_MODE}}
    legacy_calls = []
    monkeypatch.setattr(controller, "OpenFlowVisibilityAdapter", EnforcementAdaptiveAdapter)
    passive_result = _make_passive_result()
    instance._run_passive_audit = lambda *args, **kwargs: passive_result

    def record_legacy(*args, **kwargs):
        legacy_calls.append("legacy")
        return True

    instance._apply_arp_visibility = record_legacy

    _run_packet(instance, monkeypatch, FakePacket(FakeEth(ethertype=0x0806), arp_pkt=FakeArpPkt()))

    assert legacy_calls == []
    assert instance.flow_manager.calls == []
    assert instance._configured_runtime_mode() == controller.ADAPTIVE_ENFORCING_MODE
    assert passive_result["runtime_mode"] == controller.ADAPTIVE_ENFORCING_MODE
    assert passive_result["adapter_invoked"] is True
    assert passive_result["enforcement_applied"] is True
    assert passive_result["legacy_enforcement"] is False
    assert passive_result["fallback_to_legacy"] is False
    assert any(entry[0].startswith("adaptive summary client=%s runtime_mode=%s") for entry in instance.logger.infos)


def test_mode_adaptive_enforcing_with_error_falls_back_to_legacy_path(monkeypatch, tmp_path):
    instance = _make_controller(tmp_path)
    instance.adaptive_visibility_config = {"adaptive_visibility": {"mode": controller.ADAPTIVE_ENFORCING_MODE}}
    legacy_calls = []
    monkeypatch.setattr(controller, "OpenFlowVisibilityAdapter", ErrorAdaptiveAdapter)
    passive_result = _make_passive_result()
    instance._run_passive_audit = lambda *args, **kwargs: passive_result

    def record_legacy(*args, **kwargs):
        legacy_calls.append("legacy")
        return True

    instance._apply_arp_visibility = record_legacy

    _run_packet(instance, monkeypatch, FakePacket(FakeEth(ethertype=0x0806), arp_pkt=FakeArpPkt()))

    assert legacy_calls == ["legacy"]
    assert instance.logger.warnings
    assert "adaptive visibility failed" in instance.logger.warnings[-1][0]
    assert instance._configured_runtime_mode() == controller.ADAPTIVE_ENFORCING_MODE
    assert passive_result["runtime_mode"] == controller.ADAPTIVE_PASSIVE_MODE
    assert passive_result["adapter_invoked"] is True
    assert passive_result["enforcement_applied"] is False
    assert passive_result["legacy_enforcement"] is True
    assert passive_result["fallback_to_legacy"] is True
    assert "adaptive path failed" in passive_result["fallback_reason"]
    assert any(entry[0].startswith("adaptive summary client=%s runtime_mode=%s") for entry in instance.logger.infos)


def test_http_ingestion_adaptive_enforcing_uses_retained_packet_context_immediately(monkeypatch, tmp_path):
    instance = _make_controller(tmp_path)
    instance.adaptive_visibility_config = {"adaptive_visibility": {"mode": controller.ADAPTIVE_ENFORCING_MODE}}
    http_result = _make_http_passive_result(client_id="10.0.0.1")
    adapter = EnforcementAdaptiveAdapter()
    monkeypatch.setattr(controller, "OpenFlowVisibilityAdapter", lambda *args, **kwargs: adapter)
    instance.runtime_context.ingest_http_observations = lambda path=None: [http_result]
    retained_observation = ReconObservation(
        client_id="10.0.0.1",
        timestamp="2026-07-16T12:00:00Z",
        protocol="arp",
        raw_event_metadata={"observation_source": "packet"},
    )
    datapath = FakeDatapath()
    msg = FakeMsg(datapath)
    eth = FakeEth()
    arp_pkt = FakeArpPkt(src_ip="10.0.0.1", dst_ip="10.0.0.2")
    instance._store_client_packet_context(retained_observation, datapath, msg, 3, eth, arp_pkt=arp_pkt)

    def record_legacy(*args, **kwargs):
        pytest.fail("legacy enforcement should not run when adaptive enforcement is applied")
        return True

    instance._apply_arp_visibility = record_legacy

    processed = instance._ingest_http_observations_once()

    records = instance.runtime_context.adaptive_decision_records()
    assert processed == [http_result]
    assert records
    assert len(records) == 1
    record = records[0]
    assert record.observation_source == "http_service"
    assert record.runtime_mode == controller.ADAPTIVE_ENFORCING_MODE
    assert record.adapter_invoked is True
    assert record.enforcement_applied is True
    assert record.fallback_to_legacy is False
    assert adapter.calls
    assert adapter.calls[0][0][0].target_resource == "admin"
    assert isinstance(adapter.calls[0][1]["in_port"], int)
    assert instance.logger.infos
    assert any(
        "HTTP adaptive decision finalized" in entry[0]
        for entry in instance.logger.infos
    )


def test_http_ingestion_with_missing_packet_context_finalizes_fallback(monkeypatch, tmp_path):
    instance = _make_controller(tmp_path)
    instance.adaptive_visibility_config = {"adaptive_visibility": {"mode": controller.ADAPTIVE_ENFORCING_MODE}}
    http_result = _make_http_passive_result(client_id="10.0.0.99")
    adapter = EnforcementAdaptiveAdapter()
    monkeypatch.setattr(controller, "OpenFlowVisibilityAdapter", lambda *args, **kwargs: adapter)
    instance.runtime_context.ingest_http_observations = lambda path=None: [http_result]

    processed = instance._ingest_http_observations_once()

    records = instance.runtime_context.adaptive_decision_records()
    assert processed == [http_result]
    assert len(records) == 1
    record = records[0]
    assert record.observation_source == "http_service"
    assert record.runtime_mode == controller.ADAPTIVE_ENFORCING_MODE
    assert record.adapter_invoked is False
    assert record.enforcement_applied is False
    assert record.fallback_to_legacy is True
    assert record.fallback_reason == "missing retained packet context"


def test_http_ingestion_records_no_action_decisions_immediately(monkeypatch, tmp_path):
    instance = _make_controller(tmp_path)
    instance.adaptive_visibility_config = {"adaptive_visibility": {"mode": controller.ADAPTIVE_ENFORCING_MODE}}
    http_result = _make_http_passive_result(client_id="10.0.0.1", actions=[])
    monkeypatch.setattr(controller, "OpenFlowVisibilityAdapter", PlanOnlyAdaptiveAdapter)
    instance.runtime_context.ingest_http_observations = lambda path=None: [http_result]

    processed = instance._ingest_http_observations_once()

    records = instance.runtime_context.adaptive_decision_records()
    assert processed == [http_result]
    assert len(records) == 1
    record = records[0]
    assert record.observation_source == "http_service"
    assert record.runtime_mode == controller.ADAPTIVE_ENFORCING_MODE
    assert record.adapter_invoked is False
    assert record.enforcement_applied is False
    assert record.fallback_to_legacy is True
    assert record.fallback_reason == "no visibility actions"


def test_old_enabled_false_compatibility_keeps_static_baseline(monkeypatch, tmp_path):
    instance = _make_controller(tmp_path)
    instance.adaptive_visibility_config = {"adaptive_visibility": {"enabled": False}}
    instance._run_passive_audit = lambda *args, **kwargs: pytest.fail("adaptive pipeline should not run")

    _run_packet(instance, monkeypatch, FakePacket(FakeEth(ethertype=0x0800), ipv4_pkt=FakeIpv4Pkt()))

    assert any(call[0] == "install_visible_forwarding" for call in instance.flow_manager.calls)
    assert any(call[0] == "send_packet_out" for call in instance.flow_manager.calls)
    assert not instance.runtime_context.adaptive_decisions_path.exists()
    assert not instance.runtime_context.adaptive_timelines_path.exists()


def test_old_enabled_true_compatibility_runs_adaptive_pipeline(monkeypatch, tmp_path):
    instance = _make_controller(tmp_path)
    instance.adaptive_visibility_config = {"adaptive_visibility": {"enabled": True}}
    legacy_calls = []
    passive_result = _make_passive_result()
    monkeypatch.setattr(controller, "OpenFlowVisibilityAdapter", PlanOnlyAdaptiveAdapter)

    def record_legacy(*args, **kwargs):
        legacy_calls.append("legacy")
        return True

    instance._apply_arp_visibility = record_legacy
    instance._run_passive_audit = lambda *args, **kwargs: passive_result

    _run_packet(instance, monkeypatch, FakePacket(FakeEth(ethertype=0x0806), arp_pkt=FakeArpPkt()))

    assert legacy_calls == ["legacy"]
    assert instance._configured_runtime_mode() == controller.ADAPTIVE_ENFORCING_MODE
    assert passive_result["runtime_mode"] == controller.ADAPTIVE_PASSIVE_MODE
    assert passive_result["adapter_invoked"] is True
    assert passive_result["enforcement_applied"] is False
    assert passive_result["legacy_enforcement"] is True
    assert passive_result["fallback_to_legacy"] is True
    assert any(entry[0].startswith("adaptive summary client=%s runtime_mode=%s") for entry in instance.logger.infos)


def test_mode_takes_precedence_over_enabled(monkeypatch, tmp_path):
    instance = _make_controller(tmp_path)
    instance.adaptive_visibility_config = {
        "adaptive_visibility": {
            "mode": controller.STATIC_BASELINE_MODE,
            "enabled": True,
        }
    }
    instance._run_passive_audit = lambda *args, **kwargs: pytest.fail("adaptive pipeline should not run")

    _run_packet(instance, monkeypatch, FakePacket(FakeEth(ethertype=0x0800), ipv4_pkt=FakeIpv4Pkt()))

    assert any(call[0] == "install_visible_forwarding" for call in instance.flow_manager.calls)
    assert any(call[0] == "send_packet_out" for call in instance.flow_manager.calls)
    assert instance._configured_runtime_mode() == controller.STATIC_BASELINE_MODE


def test_unknown_mode_defaults_safely_to_static_baseline(tmp_path):
    instance = _make_controller(tmp_path)
    instance.adaptive_visibility_config = {"adaptive_visibility": {"mode": "mystery"}}

    assert instance._configured_runtime_mode() == controller.STATIC_BASELINE_MODE
    assert instance._is_adaptive_visibility_enabled() is False
    assert instance.logger.warnings
    assert "unknown adaptive visibility mode" in instance.logger.warnings[-1][0]


def test_non_string_mode_defaults_safely_to_static_baseline(tmp_path):
    instance = _make_controller(tmp_path)
    instance.adaptive_visibility_config = {"adaptive_visibility": {"mode": 123}}

    assert instance._configured_runtime_mode() == controller.STATIC_BASELINE_MODE
    assert instance._is_adaptive_visibility_enabled() is False
    assert instance.logger.warnings
    assert "adaptive visibility mode is not a string" in instance.logger.warnings[-1][0]


def test_static_baseline_uses_legacy_path_by_default():
    instance = _make_controller()
    assert instance._configured_runtime_mode() == controller.STATIC_BASELINE_MODE
    assert instance._is_adaptive_visibility_enabled() is False


def test_non_boolean_adaptive_flag_defaults_to_legacy_path(tmp_path):
    instance = _make_controller(tmp_path)
    instance.adaptive_visibility_config = {"adaptive_visibility": {"enabled": "yes"}}

    assert instance._configured_runtime_mode() == controller.STATIC_BASELINE_MODE
    assert instance._is_adaptive_visibility_enabled() is False
    assert instance.logger.warnings
    assert "adaptive visibility flag is not boolean" in instance.logger.warnings[-1][0]


def test_runtime_mode_helper_is_explicit():
    instance = _make_controller()

    assert instance._runtime_mode(controller.STATIC_BASELINE_MODE) == controller.STATIC_BASELINE_MODE
    assert instance._runtime_mode(controller.ADAPTIVE_PASSIVE_MODE) == controller.ADAPTIVE_PASSIVE_MODE
    assert instance._runtime_mode(controller.ADAPTIVE_ENFORCING_MODE) == controller.ADAPTIVE_PASSIVE_MODE
    assert instance._runtime_mode(
        controller.ADAPTIVE_ENFORCING_MODE,
        adaptive_visibility_applied=True,
    ) == controller.ADAPTIVE_ENFORCING_MODE


def test_adaptive_visibility_mode_details_and_startup_log_are_observable():
    instance = _make_controller()
    instance.adaptive_visibility_config = {
        "adaptive_visibility": {
            "mode": controller.ADAPTIVE_PASSIVE_MODE,
        }
    }

    mode_details = instance._log_adaptive_visibility_mode()

    assert mode_details["configured_mode"] == controller.ADAPTIVE_PASSIVE_MODE
    assert mode_details["source"] == "mode"
    assert mode_details["adaptive_pipeline_enabled"] is True
    assert mode_details["adaptive_enforcement_permitted"] is False
    assert instance.logger.infos
    assert instance.logger.infos[0][0] == (
        "REMORA_MODE configured_mode=%s config_path=%s source=%s legacy_enabled_compatibility_used=%s adaptive_pipeline_enabled=%s adaptive_enforcement_permitted=%s"
    )
    assert instance.logger.infos[0][1][0] == controller.ADAPTIVE_PASSIVE_MODE
    assert instance.logger.infos[0][1][2] == "mode"
    assert instance.logger.infos[0][1][4] is True
    assert instance.logger.infos[0][1][5] is False


def test_legacy_enabled_compatibility_still_reports_compatibility_source():
    instance = _make_controller()
    instance.adaptive_visibility_config = {
        "adaptive_visibility": {
            "enabled": True,
        }
    }

    mode_details = instance._adaptive_visibility_mode_details()

    assert mode_details["configured_mode"] == controller.ADAPTIVE_ENFORCING_MODE
    assert mode_details["source"] == "enabled_compatibility"
    assert mode_details["legacy_enabled_compatibility_used"] is True
    assert mode_details["adaptive_pipeline_enabled"] is True
    assert mode_details["adaptive_enforcement_permitted"] is True
