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


HOSTS = {
    # Client hosts. Later milestones can map these to trust levels.
    "trusted": "10.0.0.1/24",
    "unknown": "10.0.0.2/24",
    "suspicious": "10.0.0.3/24",
    # Real service hosts.
    "real_web": "10.0.0.10/24",
    "real_ssh": "10.0.0.20/24",
    "real_db": "10.0.0.30/24",
    # Decoy and canary service hosts. These are plain hosts in Milestone 1.
    "decoy_web": "10.0.0.110/24",
    "decoy_ssh": "10.0.0.120/24",
    "decoy_db": "10.0.0.130/24",
    "canary_admin": "10.0.0.140/24",
}

HTTP_SERVERS = {
    "real_web": 80,
    "decoy_web": 80,
    "canary_admin": 8080,
}


class BasicTopology(Topo):
    """Single-switch topology with clients, real services, decoys, and canary."""

    def build(self):
        # One OpenFlow 1.3 OVS switch is the entire Milestone 1 SDN fabric.
        switch = self.addSwitch("s1", protocols="OpenFlow13")

        # Every host attaches directly to s1; no policy or redirection exists yet.
        for name, ip_address in HOSTS.items():
            host = self.addHost(name, ip=ip_address)
            if name == "canary_admin":
                # Default name would be canary_admin-eth0, which is too long
                # for Linux's interface-name limit.
                self.addLink(host, switch, intfName1="canary-eth0")
            else:
                self.addLink(host, switch)


def start_http_servers(net):
    """Start simple HTTP services used by basic connectivity tests."""
    for host_name, port in HTTP_SERVERS.items():
        host = net.get(host_name)
        log_path = f"/tmp/remora-{host_name}-http.log"
        host.cmd(f"python3 -m http.server {port} > {log_path} 2>&1 &")
        info(f"*** Started HTTP server on {host_name}:{port}\n")


def stop_http_servers(net):
    """Stop HTTP servers before Mininet removes the host namespaces."""
    for host_name, port in HTTP_SERVERS.items():
        host = net.get(host_name)
        host.cmd(f"pkill -f 'python3 -m http.server {port}' || true")


def run():
    """Start the topology and hand control to the Mininet CLI."""
    net = None
    http_started = False
    try:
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
        http_started = True

        info("*** Mininet CLI is ready\n")
        info("*** Try: pingall\n")
        info("*** Try: trusted curl http://10.0.0.10\n")
        CLI(net)
    finally:
        if net is not None:
            if http_started:
                info("*** Stopping HTTP servers\n")
                stop_http_servers(net)
            info("*** Stopping topology\n")
            net.stop()


if __name__ == "__main__":
    setLogLevel("info")
    run()
