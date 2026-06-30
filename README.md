# ReMORA

ReMORA is a research prototype idea for reconnaissance resistance through per-client deceptive network views.

Instead of changing the whole network, ReMORA changes what different clients can discover. Trusted clients may see real services, unknown clients may see a restricted view, and suspicious clients may be redirected toward canary or decoy services.

## Starting Point

This repository is intentionally just a starter structure right now. No implementation has been added yet.

## Project Shape

- `docs/` - project notes, research questions, methodology, and design sketches
- `src/` - future prototype code
- `experiments/` - future experiment plans, scripts, and results
- `data/` - generated experiment data and logs

## Initial Research Question

To what extent does per-client network visibility reduce attacker reconnaissance accuracy, increase probe waste, and preserve legitimate user access compared with a shared network view?

## Possible Future Testbed

The initial idea points toward a small virtual network testbed using tools such as Mininet, Linux namespaces, Open vSwitch, Dockerized services, Nmap-like scanning workloads, and a simple policy controller.

## Reference Repositories

These repositories are useful starting points for implementation ideas related to the papers and testbed direction in the idea document. Some are direct research-code references, while others are practical building blocks for a ReMORA-style prototype.

### Research and Simulation

- [NetworkAttackSimulator / NASim](https://github.com/Jjschwartz/NetworkAttackSimulator) - network attack simulation environment; relevant to "Evaluating Deception and Moving Target Defense with Network Attack Simulation."
- [CybORG](https://github.com/cage-challenge/CybORG) - cyber operations research gym for attacker/defender simulation.

### SDN and Network Testbeds

- [Mininet](https://github.com/mininet/mininet) - lightweight SDN/network emulator for rapid virtual testbed setup.
- [Open vSwitch](https://github.com/openvswitch/ovs) - virtual switch commonly used with OpenFlow and SDN experiments.
- [Ryu](https://github.com/faucetsdn/ryu) - Python SDN controller framework; useful for simple OpenFlow policy-controller prototypes.

### Honeypots and Decoys

- [Cowrie](https://github.com/cowrie/cowrie) - SSH/Telnet honeypot that could support suspicious-client decoy views.
- [OpenCanary](https://github.com/thinkst/opencanary) - modular honeypot service for lightweight canary-style deception.
- [Dionaea](https://github.com/DinoTools/dionaea) - honeypot focused on malware/service interaction capture.
- [T-Pot](https://github.com/telekom-security/tpotce) - multi-honeypot platform that may be useful as a larger deception reference.

