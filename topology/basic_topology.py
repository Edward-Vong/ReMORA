#!/usr/bin/env python3
"""Basic Mininet topology for ReMORA Milestone 1.

This topology is intentionally simple. It creates the SDN testbed needed to
verify Ryu, Open vSwitch, and Mininet before any ReMORA policy logic exists.
"""

from mininet.cli import CLI
from mininet.log import info, setLogLevel
from mininet.net import Mininet
from mininet.node import OVSSwitch, RemoteController
from mininet.topo import Topo


class BasicTopology(Topo):
    """Single-switch topology with clients, real services, decoys, and canary."""

    def build(self):
        switch = self.addSwitch("s1", protocols="OpenFlow13")

        hosts = {
            "trusted": "10.0.0.1/24",
            "unknown": "10.0.0.2/24",
            "suspicious": "10.0.0.3/24",
            "real_web": "10.0.0.10/24",
            "real_ssh": "10.0.0.20/24",
            "real_db": "10.0.0.30/24",
            "decoy_web": "10.0.0.110/24",
            "decoy_ssh": "10.0.0.120/24",
            "decoy_db": "10.0.0.130/24",
            "canary_admin": "10.0.0.140/24",
        }

        for name, ip_address in hosts.items():
            host = self.addHost(name, ip=ip_address)
            if name == "canary_admin":
                # Default name would be canary_admin-eth0, which is too long
                # for Linux's interface-name limit.
                self.addLink(host, switch, intfName1="canary-eth0")
            else:
                self.addLink(host, switch)


def start_http_servers(net):
    """Start simple HTTP services used by basic connectivity tests."""
    servers = {
        "real_web": 80,
        "decoy_web": 80,
        "canary_admin": 8080,
    }

    for host_name, port in servers.items():
        host = net.get(host_name)
        log_path = f"/tmp/remora-{host_name}-http.log"
        host.cmd(f"python3 -m http.server {port} > {log_path} 2>&1 &")
        info(f"*** Started HTTP server on {host_name}:{port}\n")


def run():
    """Start the topology and hand control to the Mininet CLI."""
    topology = BasicTopology()
    net = Mininet(
        topo=topology,
        controller=None,
        switch=OVSSwitch,
        autoSetMacs=True,
    )

    net.addController(
        "c0",
        controller=RemoteController,
        ip="127.0.0.1",
        port=6633,
    )

    info("*** Starting ReMORA Milestone 1 topology\n")
    net.start()
    start_http_servers(net)

    info("*** Mininet CLI is ready\n")
    info("*** Try: pingall\n")
    info("*** Try: trusted curl http://10.0.0.10\n")
    try:
        CLI(net)
    finally:
        info("*** Stopping topology\n")
        net.stop()


if __name__ == "__main__":
    setLogLevel("info")
    run()
