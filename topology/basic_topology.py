#!/usr/bin/env python3
"""Basic Mininet topology for ReMORA Milestone 1 and 2.

The topology stays intentionally small: one OpenFlow 1.3 switch, three client
hosts, and the real, decoy, and canary service hosts used by the visibility
policies. The physical layout does not change across phases.

Scope split:
- Web recon now: the HTTP-focused topology, real web host, and current
  decoy/canary service layout
- Future work starts here: SSH, database, and admin topology expansion when
  those service classes become active
"""

import shlex
from pathlib import Path

import yaml
from mininet.cli import CLI
from mininet.log import info, setLogLevel
from mininet.net import Mininet
from mininet.node import OVSSwitch, RemoteController
from mininet.topo import Topo


REPO_ROOT = Path(__file__).resolve().parents[1]
TOPOLOGY_CONFIG_PATH = REPO_ROOT / "config" / "topology.yaml"
SERVICES_CONFIG_PATH = REPO_ROOT / "config" / "services.yaml"


def load_yaml(path):
    with Path(path).open("r", encoding="utf-8") as config_file:
        config = yaml.safe_load(config_file)
    if not isinstance(config, dict):
        raise ValueError(f"{path} must contain a YAML mapping")
    return config


TOPOLOGY_CONFIG = load_yaml(TOPOLOGY_CONFIG_PATH)
HOSTS = TOPOLOGY_CONFIG["hosts"]


def validate_switch_ports(hosts):
    """Ensure each host is assigned a unique switch-facing port."""

    ports = {}
    for host_name, host in hosts.items():
        switch_port = host.get("switch_port")
        if switch_port in ports:
            raise ValueError(
                f"duplicate switch_port {switch_port} for {host_name} and {ports[switch_port]}"
            )
        ports[switch_port] = host_name


validate_switch_ports(HOSTS)

SERVICES_CONFIG = load_yaml(SERVICES_CONFIG_PATH)
SERVICE_INSTANCES = SERVICES_CONFIG["service_instances"]
HTTP_SERVERS = {
    name: service["port"]
    for name, service in SERVICE_INSTANCES.items()
    if service["role"] in {"real", "decoy", "canary"}
}
HTTP_OBSERVATION_LOG_PATH = REPO_ROOT / "data" / "observations" / "http_observations.jsonl"


class BasicTopology(Topo):
    """Single-switch topology with clients, real services, decoys, and canary."""

    def build(self):
        # One OpenFlow 1.3 OVS switch is the entire Milestone 1/2 SDN fabric.
        switch = self.addSwitch("s1", protocols="OpenFlow13")

        # Every host attaches directly to s1; policy is enforced by the
        # controller, not by the physical topology.
        for name, host in HOSTS.items():
            host_ip = f"{host['ip']}/24"
            host_mac = host["mac"]
            switch_port = host["switch_port"]
            host_obj = self.addHost(name, ip=host_ip, mac=host_mac)
            if name == "canary_admin":
                # Default interface name would be canary_admin-eth0, which is
                # too long for Linux's interface-name limit.
                self.addLink(
                    host_obj,
                    switch,
                    intfName1="canary-eth0",
                    port2=switch_port,
                )
            else:
                self.addLink(host_obj, switch, port2=switch_port)


def _scenario_file(content_dir, path):
    """Resolve a controlled experiment URL path to a service file."""

    normalized = "/" + str(path).lstrip("/")
    if ".." in normalized.split("/"):
        raise ValueError(f"unsafe scenario resource path: {path}")
    if normalized == "/":
        return f"{content_dir}/index.html"
    # Extensionless endpoints are directories with index pages. This permits
    # both /admin and /admin/login without file/directory collisions and
    # mirrors common web routing behavior.
    leaf = normalized.rsplit("/", 1)[-1]
    if "." not in leaf or (leaf.startswith(".") and leaf.count(".") == 1):
        return f"{content_dir}{normalized}/index.html"
    return f"{content_dir}{normalized}"


def start_http_servers(net, endpoint_sets=None, content_tag="default"):
    """Start HTTP services, optionally with isolated campaign scenario resources.

    ``endpoint_sets`` is experiment-only. Omitting it preserves the original VM
    and interactive topology behavior.
    """

    startup_results = {}
    for host_name, port in HTTP_SERVERS.items():
        host = net.get(host_name)
        service = SERVICE_INSTANCES[host_name]
        content_dir = f"/tmp/remora-{host_name}-{content_tag}-www"
        resources = None if endpoint_sets is None else list(endpoint_sets.get(host_name, []))
        if resources is None:
            resources = ["/"]
            page = (
                "<html><body>"
                f"<h1>{host_name}</h1>"
                f"<p>{service['role']}:{service['type']}</p>"
                "</body></html>\n"
            )
        else:
            resources = sorted(set(resources) | {"/"})
            links = "".join(f'<a href="{path}">resource</a>' for path in resources if path != "/")
            page = f"<html><body><h1>Web Application</h1>{links}</body></html>\n"
        log_path = f"/tmp/remora-{host_name}-http.log"
        observation_log = shlex.quote(str(HTTP_OBSERVATION_LOG_PATH))
        service_name = shlex.quote(host_name)
        service_role = shlex.quote(service["role"])
        service_type = shlex.quote(service["type"])
        directory = shlex.quote(content_dir)
        setup_commands = []
        for path in resources:
            filename = _scenario_file(content_dir, path)
            parent = str(Path(filename).parent)
            body = page if path == "/" else f"<html><body><h1>Resource</h1><p>{path}</p></body></html>\n"
            setup_commands.append(
                f"mkdir -p {shlex.quote(parent)} && printf %s {shlex.quote(body)} > {shlex.quote(filename)}"
            )
        command = (
            " && ".join(setup_commands) + " && "
            f"cd {shlex.quote(str(REPO_ROOT))} && python3 -m services.http_observer "
            f"--port {port} "
            f"--bind 0.0.0.0 "
            f"--directory {directory} "
            f"--observation-log {observation_log} "
            f"--service-name {service_name} "
            f"--service-role {service_role} "
            f"--service-type {service_type} "
            f"> {log_path} 2>&1 &"
        )
        startup_results[host_name] = {"command": command, "output": host.cmd(command)}
        info(f"*** Started HTTP server on {host_name}:{port}\n")
    return startup_results


def stop_http_servers(net):
    """Stop HTTP servers before Mininet removes the host namespaces."""

    for host_name, port in HTTP_SERVERS.items():
        host = net.get(host_name)
        host.cmd(f"pkill -f 'python3 -m services.http_observer --port {port}' || true")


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
            autoSetMacs=False,
        )

        net.addController(
            "c0",
            controller=RemoteController,
            ip="127.0.0.1",
            port=6633,
        )

        info("*** Starting ReMORA Milestone 1/2 topology\n")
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
