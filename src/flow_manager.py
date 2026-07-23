"""OpenFlow flow-management helpers for ReMORA.

This module is the foundation for later visibility logic, but it does not make
policy decisions. The controller can keep using the baseline learning-switch
behavior until the policy wiring is added in a later phase.

Scope split:
- Web recon now: visible, hidden, and deceptive forwarding for the current
  HTTP-focused prototype
- Future work starts here: SSH, database, and admin rule variants once those
  service classes are expanded

The helpers below map directly to the research visibility actions:

* visible: forward traffic normally to the real service
* hidden: install a drop rule so the client sees no response
* deceptive: redirect traffic to a decoy or canary target
"""

from __future__ import annotations

import math


class FlowManager:
    """Helper methods for installing OpenFlow rules with visibility semantics."""

    # Higher priority rules should win over the baseline learning-switch rules.
    PRIORITY_BASELINE = 10
    PRIORITY_VISIBLE = 100
    PRIORITY_HIDDEN = 300
    # A policy transition from hidden/delayed to deceptive must supersede the
    # earlier drop rule for the same client/service match.  Keeping deception
    # below hidden caused an installed redirect to be shadowed indefinitely.
    PRIORITY_DECEPTIVE = 400

    # Timeouts are intentionally explicit so later experiments can tune them.
    DEFAULT_IDLE_TIMEOUT = 0
    DEFAULT_HARD_TIMEOUT = 0
    DECEPTIVE_IDLE_TIMEOUT = 60
    DECEPTIVE_HARD_TIMEOUT = 300

    def install_flow(
        self,
        datapath,
        match,
        actions=None,
        *,
        priority=PRIORITY_VISIBLE,
        idle_timeout=DEFAULT_IDLE_TIMEOUT,
        hard_timeout=DEFAULT_HARD_TIMEOUT,
        buffer_id=None,
    ):
        """Install a generic OpenFlow rule.

        When ``actions`` is empty or ``None``, the rule behaves like a hidden
        policy and drops matching traffic. When actions are present, the rule
        uses apply-actions so later phases can forward or redirect traffic.
        """

        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        priority = self._coerce_openflow_integer(priority, "priority")
        idle_timeout = self._coerce_openflow_integer(idle_timeout, "idle_timeout")
        hard_timeout = self._coerce_openflow_integer(hard_timeout, "hard_timeout")
        if buffer_id is not None:
            buffer_id = self._coerce_openflow_integer(buffer_id, "buffer_id")

        instructions = []
        if actions:
            instructions = [
                parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)
            ]

        kwargs = dict(
            datapath=datapath,
            priority=priority,
            match=match,
            instructions=instructions,
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout,
        )
        if buffer_id is not None:
            kwargs["buffer_id"] = buffer_id

        datapath.send_msg(parser.OFPFlowMod(**kwargs))
        return actions

    def _coerce_openflow_integer(self, value, field_name):
        """Normalize numeric OpenFlow fields to native integers."""

        if isinstance(value, bool) or value is None:
            raise ValueError(f"{field_name} must be an integer")

        if isinstance(value, int):
            return value

        if isinstance(value, float):
            if not math.isfinite(value):
                raise ValueError(f"{field_name} must be a finite integer")
            return int(math.ceil(value))

        raise ValueError(f"{field_name} must be an integer")

    def install_visible_forwarding(
        self,
        datapath,
        match,
        out_port,
        *,
        priority=PRIORITY_VISIBLE,
        idle_timeout=DEFAULT_IDLE_TIMEOUT,
        hard_timeout=DEFAULT_HARD_TIMEOUT,
        buffer_id=None,
    ):
        """Map to the ReMORA ``visible`` action.

        The client sees the real service because the packet is forwarded
        normally to the service-facing port.
        """

        parser = datapath.ofproto_parser
        actions = [parser.OFPActionOutput(out_port)]
        self.install_flow(
            datapath,
            match,
            actions,
            priority=priority,
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout,
            buffer_id=buffer_id,
        )
        return actions

    def install_bidirectional_forwarding(
        self,
        datapath,
        forward_match,
        forward_out_port,
        reverse_match,
        reverse_out_port,
        *,
        priority=PRIORITY_VISIBLE,
        idle_timeout=DEFAULT_IDLE_TIMEOUT,
        hard_timeout=DEFAULT_HARD_TIMEOUT,
        buffer_id=None,
    ):
        """Map to the ReMORA ``visible`` action for same-IP targets like canary.

        The forward path reaches the service normally, and the reverse path is
        installed explicitly so the reply traffic returns to the client without
        depending on baseline learning-switch behavior.
        """

        forward_actions = self.install_visible_forwarding(
            datapath,
            forward_match,
            forward_out_port,
            priority=priority,
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout,
            buffer_id=buffer_id,
        )
        self.install_visible_forwarding(
            datapath,
            reverse_match,
            reverse_out_port,
            priority=priority,
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout,
        )
        return forward_actions

    def install_hidden_drop(
        self,
        datapath,
        match,
        *,
        priority=PRIORITY_HIDDEN,
        idle_timeout=DEFAULT_IDLE_TIMEOUT,
        hard_timeout=DEFAULT_HARD_TIMEOUT,
        buffer_id=None,
    ):
        """Map to the ReMORA ``hidden`` action.

        A hidden service should not respond to the client, so we install a
        drop rule instead of forwarding the packet anywhere.
        """

        self.install_flow(
            datapath,
            match,
            actions=None,
            priority=priority,
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout,
            buffer_id=buffer_id,
        )
        return None

    def install_deceptive_redirect(
        self,
        datapath,
        match,
        out_port,
        *,
        rewrite_eth_dst=None,
        rewrite_ipv4_dst=None,
        rewrite_arp_tpa=None,
        reverse_match=None,
        reverse_out_port=None,
        reverse_rewrite_eth_src=None,
        reverse_rewrite_ipv4_src=None,
        reverse_rewrite_arp_spa=None,
        priority=PRIORITY_DECEPTIVE,
        idle_timeout=DECEPTIVE_IDLE_TIMEOUT,
        hard_timeout=DECEPTIVE_HARD_TIMEOUT,
        buffer_id=None,
    ):
        """Map to the ReMORA ``deceptive`` action.

        The packet is steered toward a decoy or canary target. Optional header
        rewrites let later controller logic make the deception look like a real
        service path instead of a plain port-forward.

        When reverse-match arguments are provided, the helper also installs the
        return path. That keeps the suspicious client's view consistent: the
        forward packet is redirected to the decoy/canary target, and the reply
        is rewritten back to the originally requested service identity.
        """

        parser = datapath.ofproto_parser
        actions = self._build_deceptive_actions(
            parser,
            out_port,
            rewrite_eth_dst=rewrite_eth_dst,
            rewrite_ipv4_dst=rewrite_ipv4_dst,
            rewrite_arp_tpa=rewrite_arp_tpa,
        )

        self.install_flow(
            datapath,
            match,
            actions,
            priority=priority,
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout,
            buffer_id=buffer_id,
        )

        if reverse_match is not None and reverse_out_port is not None:
            reverse_actions = self._build_deceptive_actions(
                parser,
                reverse_out_port,
                rewrite_eth_src=reverse_rewrite_eth_src,
                rewrite_ipv4_src=reverse_rewrite_ipv4_src,
                rewrite_arp_spa=reverse_rewrite_arp_spa,
            )
            self.install_flow(
                datapath,
                reverse_match,
                reverse_actions,
                priority=priority,
                idle_timeout=idle_timeout,
                hard_timeout=hard_timeout,
            )

        return actions

    def _build_deceptive_actions(
        self,
        parser,
        out_port,
        *,
        rewrite_eth_dst=None,
        rewrite_ipv4_dst=None,
        rewrite_arp_tpa=None,
        rewrite_eth_src=None,
        rewrite_ipv4_src=None,
        rewrite_arp_spa=None,
    ):
        """Construct rewrite actions for a deceptive forward or return path."""

        actions = []
        if rewrite_eth_dst is not None:
            actions.append(parser.OFPActionSetField(eth_dst=rewrite_eth_dst))
        if rewrite_ipv4_dst is not None:
            actions.append(parser.OFPActionSetField(ipv4_dst=rewrite_ipv4_dst))
        if rewrite_arp_tpa is not None:
            actions.append(parser.OFPActionSetField(arp_tpa=rewrite_arp_tpa))
        if rewrite_eth_src is not None:
            actions.append(parser.OFPActionSetField(eth_src=rewrite_eth_src))
        if rewrite_ipv4_src is not None:
            actions.append(parser.OFPActionSetField(ipv4_src=rewrite_ipv4_src))
        if rewrite_arp_spa is not None:
            actions.append(parser.OFPActionSetField(arp_spa=rewrite_arp_spa))
        actions.append(parser.OFPActionOutput(out_port))
        return actions

    def send_packet_out(self, datapath, in_port, actions, data=None, buffer_id=None):
        """Send the triggering packet through the same actions as the flow."""

        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto
        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=buffer_id if buffer_id is not None else ofproto.OFP_NO_BUFFER,
            in_port=in_port,
            actions=actions,
            data=data,
        )
        datapath.send_msg(out)
