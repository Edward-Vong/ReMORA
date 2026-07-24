import pytest

from src.core.models import ClientState, ReconObservation, VisibilityAction
from src.visibility.openflow_visibility_adapter import OpenFlowVisibilityAdapter


class FakeServiceManager:
    def __init__(self):
        self.calls = []
        self.service_instances = {
            "real_web": {
                "name": "real_web",
                "type": "web",
                "role": "real",
                "ip": "10.0.0.10",
                "mac": "00:00:00:00:00:0a",
                "switch_port": 4,
            },
            "decoy_web": {
                "name": "decoy_web",
                "type": "web",
                "role": "decoy",
                "ip": "10.0.0.110",
                "mac": "00:00:00:00:00:6e",
                "switch_port": 7,
            },
            "canary_admin": {
                "name": "canary_admin",
                "type": "admin",
                "role": "canary",
                "ip": "10.0.0.140",
                "mac": "00:00:00:00:00:8c",
                "switch_port": 10,
            },
        }

    def get_service_instance(self, name):
        self.calls.append(name)
        return self.service_instances.get(name)


class FakeFlowManager:
    def __init__(self):
        self.calls = []
        self.PRIORITY_VISIBLE = 100
        self.PRIORITY_DECEPTIVE = 200
        self.PRIORITY_HIDDEN = 300

    def install_hidden_drop(self, *args, **kwargs):
        self.calls.append(("install_hidden_drop", args, kwargs))
        return None

    def install_visible_forwarding(self, *args, **kwargs):
        self.calls.append(("install_visible_forwarding", args, kwargs))
        return [("visible", kwargs)]

    def install_bidirectional_forwarding(self, *args, **kwargs):
        self.calls.append(("install_bidirectional_forwarding", args, kwargs))
        return [("bidirectional", kwargs)]

    def install_deceptive_redirect(self, *args, **kwargs):
        self.calls.append(("install_deceptive_redirect", args, kwargs))
        return [("deceptive", kwargs)]

    def send_packet_out(self, *args, **kwargs):
        self.calls.append(("send_packet_out", args, kwargs))


class FakeDatapath:
    def __init__(self):
        self.ofproto = type("Ofproto", (), {"OFP_NO_BUFFER": -1})()
        self.ofproto_parser = type(
            "Parser",
            (),
            {
                "OFPMatch": staticmethod(lambda **kwargs: ("match", kwargs)),
            },
        )()


def _observation(protocol="ipv4", client_id="10.0.0.1", **metadata):
    return ReconObservation(
        client_id=client_id,
        timestamp="2026-07-16T12:00:00Z",
        protocol=protocol,
        raw_event_metadata={
            "protocol": protocol,
            "observation_source": "packet",
            **metadata,
        },
    )


def _action(action_type, target_resource, **parameters):
    return VisibilityAction(
        client_id="client-a",
        action_type=action_type,
        target_resource=target_resource,
        timestamp="2026-07-16T12:00:00Z",
        parameters=parameters,
    )


def _context(service_manager, flow_manager, observation, *, buffer_id=-1, in_port=3):
    datapath = FakeDatapath()
    msg = type(
        "Msg",
        (),
        {
            "buffer_id": buffer_id,
            "data": b"packet",
        },
    )()
    return {
        "flow_manager": flow_manager,
        "service_manager": service_manager,
        "datapath": datapath,
        "msg": msg,
        "in_port": in_port,
        "observation": observation,
        "client_state": ClientState(client_id=observation.client_id),
    }


def test_hide_maps_to_hidden_drop_and_enforces_real_flow():
    service_manager = FakeServiceManager()
    flow_manager = FakeFlowManager()
    adapter = OpenFlowVisibilityAdapter(flow_manager=flow_manager, service_manager=service_manager)

    operations = adapter.apply_actions(
        [_action("hide", "admin")],
        _context(service_manager, flow_manager, _observation(protocol="ipv4")),
    )

    assert adapter.plan_only is False
    assert adapter.enforcement_applied is True
    assert flow_manager.calls[0][0] == "install_hidden_drop"
    assert operations[0]["flow_manager_method"] == "install_hidden_drop"
    assert operations[0]["resolved_target"]["name"] == "canary_admin"
    assert service_manager.calls == ["canary_admin"]
    assert all(call[0] != "send_packet_out" for call in flow_manager.calls)


def test_delay_maps_to_timed_hidden_drop():
    service_manager = FakeServiceManager()
    flow_manager = FakeFlowManager()
    adapter = OpenFlowVisibilityAdapter(flow_manager=flow_manager, service_manager=service_manager)

    operations = adapter.apply_actions(
        [_action("delay", "unknown_paths", delay_seconds=0.5)],
        _context(service_manager, flow_manager, _observation(protocol="ipv4")),
    )

    method, args, kwargs = flow_manager.calls[0]
    assert method == "install_hidden_drop"
    assert pytest.approx(kwargs["hard_timeout"], rel=0.0, abs=1e-9) == 0.5
    assert pytest.approx(kwargs["idle_timeout"], rel=0.0, abs=1e-9) == 0.5
    assert operations[0]["planned_flow_operation"] == "delayed_drop"
    assert all(call[0] != "send_packet_out" for call in flow_manager.calls)


def test_canary_maps_to_bidirectional_forwarding_and_packet_out():
    service_manager = FakeServiceManager()
    flow_manager = FakeFlowManager()
    adapter = OpenFlowVisibilityAdapter(flow_manager=flow_manager, service_manager=service_manager)

    operations = adapter.apply_actions(
        [_action("canary", "admin")],
        _context(service_manager, flow_manager, _observation(protocol="ipv4"), buffer_id=-1),
    )

    assert flow_manager.calls[0][0] == "install_bidirectional_forwarding"
    assert any(call[0] == "send_packet_out" for call in flow_manager.calls)
    assert operations[0]["flow_manager_method"] == "install_bidirectional_forwarding"
    assert operations[0]["resolved_target"]["name"] == "canary_admin"


def test_deceive_maps_to_deceptive_redirect_and_packet_out():
    service_manager = FakeServiceManager()
    flow_manager = FakeFlowManager()
    adapter = OpenFlowVisibilityAdapter(flow_manager=flow_manager, service_manager=service_manager)

    operations = adapter.apply_actions(
        [_action("deceive", "sensitive")],
        _context(service_manager, flow_manager, _observation(protocol="ipv4"), buffer_id=-1),
    )

    assert flow_manager.calls[0][0] == "install_deceptive_redirect"
    assert any(call[0] == "send_packet_out" for call in flow_manager.calls)
    assert operations[0]["flow_manager_method"] == "install_deceptive_redirect"
    assert operations[0]["resolved_target"]["name"] == "real_web"
    assert operations[0]["deceptive_target"]["name"] == "decoy_web"
    assert service_manager.calls == ["real_web", "decoy_web"]


def test_arp_deception_rewrites_arp_addresses_and_matches_reply_opcode():
    service_manager = FakeServiceManager()
    flow_manager = FakeFlowManager()
    adapter = OpenFlowVisibilityAdapter(flow_manager=flow_manager, service_manager=service_manager)

    adapter.apply_actions(
        [_action("deceive", "sensitive")],
        _context(service_manager, flow_manager, _observation(protocol="arp", arp_opcode=1), buffer_id=-1),
    )

    _, _, kwargs = flow_manager.calls[0]
    assert kwargs["rewrite_ipv4_dst"] is None
    assert kwargs["rewrite_arp_tpa"] == "10.0.0.110"
    assert kwargs["reverse_rewrite_ipv4_src"] is None
    assert kwargs["reverse_rewrite_arp_spa"] == "10.0.0.10"
    assert kwargs["reverse_match"] == (
        "match",
        {"eth_type": 0x0806, "arp_spa": "10.0.0.110", "arp_tpa": "10.0.0.1", "arp_op": 2},
    )


def test_unknown_action_raises_clear_error():
    service_manager = FakeServiceManager()
    flow_manager = FakeFlowManager()
    adapter = OpenFlowVisibilityAdapter(flow_manager=flow_manager, service_manager=service_manager)

    with pytest.raises(ValueError, match="unknown visibility action"):
        adapter.apply_actions(
            [_action("mystery", "admin")],
            _context(service_manager, flow_manager, _observation(protocol="ipv4")),
        )

    assert adapter.enforcement_applied is False


def test_unrelated_policy_rule_does_not_claim_current_packet_handled():
    service_manager = FakeServiceManager()
    flow_manager = FakeFlowManager()
    adapter = OpenFlowVisibilityAdapter(flow_manager=flow_manager, service_manager=service_manager)
    observation = _observation(protocol="arp", arp_opcode=1, arp_dst_ip="10.0.0.10")

    operations = adapter.apply_actions(
        [_action("hide", "admin")],
        _context(service_manager, flow_manager, observation),
    )

    assert operations[0]["matches_current_packet"] is False
    assert adapter.enforcement_applied is False


def test_logical_targets_are_resolved_through_service_manager_not_hardcoded_ips():
    service_manager = FakeServiceManager()
    flow_manager = FakeFlowManager()
    adapter = OpenFlowVisibilityAdapter(flow_manager=flow_manager, service_manager=service_manager)

    operations = adapter.apply_actions(
        [_action("hide", "admin")],
        _context(service_manager, flow_manager, _observation(protocol="ipv4")),
    )

    assert service_manager.calls == ["canary_admin"]
    assert operations[0]["resolved_target"]["role"] == "canary"
    assert "ip" in operations[0]["resolved_target"]
    assert "mac" in operations[0]["resolved_target"]


def test_client_state_is_not_mutated():
    service_manager = FakeServiceManager()
    flow_manager = FakeFlowManager()
    adapter = OpenFlowVisibilityAdapter(flow_manager=flow_manager, service_manager=service_manager)
    state = ClientState(
        client_id="client-a",
        risk_score=12.5,
        previous_policy="restricted",
        selected_policy="high_risk",
    )
    observation = _observation(protocol="ipv4")

    adapter.apply_actions(
        [_action("hide", "admin")],
        {
            **_context(service_manager, flow_manager, observation),
            "client_state": state,
        },
    )

    assert state.risk_score == 12.5
    assert state.previous_policy == "restricted"
    assert state.selected_policy == "high_risk"

