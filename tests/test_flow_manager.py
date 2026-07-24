from __future__ import annotations

import pytest

from src.flow_manager import FlowManager


class FakeParser:
    def __init__(self):
        self.flowmods = []

    def OFPInstructionActions(self, *args, **kwargs):
        return ("instruction", args, kwargs)

    def OFPFlowMod(self, **kwargs):
        self.flowmods.append(kwargs)
        assert isinstance(kwargs["priority"], int)
        assert isinstance(kwargs["idle_timeout"], int)
        assert isinstance(kwargs["hard_timeout"], int)
        if "buffer_id" in kwargs and kwargs["buffer_id"] is not None:
            assert isinstance(kwargs["buffer_id"], int)
        return ("flow_mod", kwargs)


class FakeOfproto:
    OFPIT_APPLY_ACTIONS = 4
    OFP_NO_BUFFER = -1


class FakeDatapath:
    def __init__(self):
        self.ofproto = FakeOfproto()
        self.ofproto_parser = FakeParser()
        self.sent = []

    def send_msg(self, message):
        self.sent.append(message)


def test_deceptive_transition_supersedes_an_existing_hidden_rule():
    assert FlowManager.PRIORITY_DECEPTIVE > FlowManager.PRIORITY_HIDDEN


def test_hidden_drop_normalizes_float_timeouts_and_buffer_id_to_integers():
    datapath = FakeDatapath()
    flow_manager = FlowManager()

    flow_manager.install_hidden_drop(
        datapath,
        ("match", {}),
        priority=300.0,
        idle_timeout=0.0,
        hard_timeout=0.0,
        buffer_id=-1.0,
    )

    assert datapath.ofproto_parser.flowmods
    flowmod = datapath.ofproto_parser.flowmods[0]
    assert flowmod["priority"] == 300
    assert flowmod["idle_timeout"] == 0
    assert flowmod["hard_timeout"] == 0
    assert flowmod["buffer_id"] == -1


def test_hidden_drop_rejects_malformed_numeric_configuration():
    datapath = FakeDatapath()
    flow_manager = FlowManager()

    with pytest.raises(ValueError, match="idle_timeout must be an integer"):
        flow_manager.install_hidden_drop(
            datapath,
            ("match", {}),
            idle_timeout="slow",
        )
