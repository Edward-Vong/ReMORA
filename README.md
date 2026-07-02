# ReMORA

ReMORA (Reconnaissance Misdirection through Obfuscated Reality Assignment) is
an academic SDN research prototype for studying client-specific network views.

The research contribution is not a new SDN controller. The controller should
remain lightweight while ReMORA's policy engine assigns different network views
to different clients in later milestones.

## Milestone 1 Scope

Milestone 1 builds only the SDN foundation:

- Ryu controller based on `simple_switch_13.py`
- Mininet topology with one OpenFlow 1.3 Open vSwitch switch
- Static client and service hosts
- Basic HTTP services for connectivity tests
- YAML configuration loaders

No trust scoring, visibility assignment, deception, decoy forwarding, or service
substitution is implemented yet.

## Project Shape

- `config/` - YAML configuration files
- `src/` - controller and configuration-loading modules
- `topology/` - Mininet topology definitions
- `scripts/` - helper scripts for running the testbed
- `services/` - future service assets
- `experiments/` - future experiment plans, scripts, and results
- `docs/` - project notes, architecture, milestones, and methodology
- `data/` - generated experiment data and logs

## Prerequisites

Run the testbed from a Linux environment with:

- Python 3
- Mininet
- Open vSwitch
- Ryu
- PyYAML
- `curl`

The topology connects to a remote controller on `127.0.0.1:6633`, which is
Ryu's default OpenFlow listen port.

Mininet is normally installed system-wide and usually requires `sudo`.

## Quick Start

Terminal 1:

```bash
./scripts/run_controller.sh
```

Terminal 2:

```bash
./scripts/run_topology.sh
```

Cleanup:

```bash
./scripts/cleanup.sh
```

## Running The Controller

From the repository root, start the Ryu controller in one terminal:

```bash
./scripts/run_controller.sh
```

Equivalent command:

```bash
ryu-manager src/controller.py
```

The controller logs switch connections, PacketIn events, learned MAC addresses,
and installed OpenFlow rules.

## Running The Topology

In a second terminal, start Mininet:

```bash
./scripts/run_topology.sh
```

Equivalent command:

```bash
sudo python3 topology/basic_topology.py
```

The topology creates these hosts:

| Host | IP |
| --- | --- |
| `trusted` | `10.0.0.1` |
| `unknown` | `10.0.0.2` |
| `suspicious` | `10.0.0.3` |
| `real_web` | `10.0.0.10` |
| `real_ssh` | `10.0.0.20` |
| `real_db` | `10.0.0.30` |
| `decoy_web` | `10.0.0.110` |
| `decoy_ssh` | `10.0.0.120` |
| `decoy_db` | `10.0.0.130` |
| `canary_admin` | `10.0.0.140` |

Simple HTTP servers are started on:

- `real_web:80`
- `decoy_web:80`
- `canary_admin:8080`

## Testing

Run these commands inside the Mininet CLI:

```bash
pingall
trusted ping real_web
trusted curl http://10.0.0.10
```

To inspect installed OpenFlow rules from another terminal:

```bash
sudo ovs-ofctl -O OpenFlow13 dump-flows s1
```

## Cleanup

After exiting the Mininet CLI, clean up any stale Mininet state:

```bash
./scripts/cleanup.sh
```

Equivalent command:

```bash
sudo mn -c
```

## Troubleshooting

### `ModuleNotFoundError: No module named 'mininet'`

Mininet is not a normal Python package for most setups. It must be installed in
the system Python environment used by `sudo`, along with Open vSwitch.

On Ubuntu or a SEED VM, try:

```bash
sudo apt update
sudo apt install -y mininet openvswitch-switch
sudo service openvswitch-switch start
sudo mn --test pingall
```

If package installation is not available, use a Mininet VM and run ReMORA from
inside that VM.

## Research Question

To what extent does per-client network visibility reduce attacker
reconnaissance accuracy, increase probe waste, and preserve legitimate user
access compared with a shared network view?
