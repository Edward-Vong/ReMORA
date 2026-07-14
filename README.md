# ReMORA

ReMORA (Reconnaissance Misdirection through Obfuscated Reality Assignment) is
an SDN research prototype for studying client-specific visibility distortion in
adaptive web reconnaissance settings.

Current summer scope:

- reducing the operational utility of attacker-generated web reconnaissance
  maps
- keeping SSH, database, and admin ideas available as dormant future
  extensions
- focusing implementation and evaluation on HTTP-based reconnaissance first

Scope split:

- Web reconnaissance now: HTTP discovery, headers, status codes, directory
  and file enumeration, robots.txt, hostname and endpoint discovery,
  technology fingerprinting, repeated verification, and attacker web-map
  construction
- Future work starts here: SSH, database, and admin service extensions

## For Developers

Before making implementation changes, read:

1. docs/codex-context.md
2. docs/architecture.md
3. docs/roadmap.md
4. docs/team-roles.md

These documents contain the authoritative project context, architecture, and development roadmap.

## Research Question

Can progressive client-specific visibility distortion reduce the operational
utility of attacker-generated web reconnaissance maps during adaptive
reconnaissance?

## Core Idea

ReMORA does not change the underlying network. Instead, it changes what each
client can discover by assigning different visibility policies to different
clients.

Trusted clients should see real HTTP services. Unknown and suspicious clients
may see restricted, hidden, or deceptive web views that alter the attacker web
map without moving the real infrastructure.

## Research Contributions

- Client-specific visibility distortion
- Progressive visibility distortion
- Adaptive web reconnaissance workflow
- Web reconnaissance utility evaluation

## Architecture Overview

```text
Client -> Trust Manager -> Visibility Manager -> Service Manager -> Flow Manager -> OpenFlow Rules
```

## Repository Structure

```text
.
|-- config/          YAML source of truth for topology, services, trust levels, and visibility policies
|-- data/            Generated logs, metrics, and attacker web-map outputs
|-- docs/            Project brief, architecture, methodology, milestones, roadmap, and developer context
|-- experiments/     Reproducible experiment scripts, shared helpers, and run-specific staging folders
|   |-- common/      Shared experiment helpers for scanners, metrics, and map reconstruction
|   |-- baseline/    Baseline experiment staging area
|   `-- static_visibility/ Static visibility experiment staging area
|-- scripts/         Launch and cleanup helpers for the controller and Mininet
|-- services/        Real, decoy, and canary service assets used by the testbed
|-- src/             Controller, managers, flow helpers, and shared utilities
|   `-- utils/       Shared helpers used by the source modules
`-- topology/        Mininet topology definitions for the SDN testbed
```

## Development Roadmap

1. Baseline Environment
2. Static Client-Specific Web Visibility
3. Adaptive Web Reconnaissance Workflow
4. Progressive Web Visibility Distortion
5. Attacker Web-Map Construction
6. Web Reconnaissance Utility Evaluation

## Getting Started

Start the controller in one terminal:

```bash
./scripts/run_controller.sh
```

Start the topology in a second terminal:

```bash
./scripts/run_topology.sh
```

Run the Phase 2 validation script in a third terminal:

```bash
python3 experiments/static_visibility.py
```

That script assumes the controller and topology are already running. It writes
a JSON summary to `data/static_visibility_validation.json` and prints runtime
diagnostics for the canary path.

Clean up Mininet when finished:

```bash
./scripts/cleanup.sh
```

Inside the Mininet CLI, a quick baseline check is:

```bash
pingall
trusted ping real_web
trusted curl http://10.0.0.10
```

## Current Status

Implemented:

- Baseline Ryu learning-switch controller
- Mininet topology with real, decoy, and canary hosts
- YAML configuration loaders
- Flow-management foundation for visible, hidden, and deceptive actions
- Static client-specific visibility for trusted, unknown, and suspicious
  clients
- Phase 2 validation script for reproducible checks

Still under development:

- Adaptive web reconnaissance workflow experiment logic
- Progressive web visibility distortion logic
- Attacker web-map reconstruction
- Web reconnaissance utility evaluation
