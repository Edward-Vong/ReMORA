# ReMORA Codex Context

> Read this document before making code changes.

## Project

ReMORA (Reconnaissance Misdirection through Obfuscated Reality Assignment) is
a master's research prototype using Python, Ryu, Open vSwitch, Mininet, Docker
services, and YAML configuration.

Summer scope:

- reducing the operational utility of attacker-generated web reconnaissance
  maps through progressive client-specific visibility distortion
- keeping SSH, database, and admin references available as dormant future
  extensions without prioritizing them now

Scope split:

- Web reconnaissance now: HTTP service discovery, banner and header
  inspection, status-code behavior, directory and file enumeration,
  robots.txt enumeration, virtual-host or hostname discovery, endpoint
  discovery, technology fingerprinting, repeated verification, and attacker
  web-map construction
- Future work starts here: SSH, database, and admin service extensions

## Research Question

Can progressive client-specific visibility distortion reduce the operational
utility of attacker-generated web reconnaissance maps during adaptive
reconnaissance?

## Core Idea

ReMORA does not move the underlying network.

Instead, it changes what each client can discover by assigning different
visibility policies to different clients.

Trusted clients may see real services.
Unknown clients may see reduced or hidden services.
Suspicious clients may see decoys and canaries.

The current summer implementation focus is the web surface:

- HTTP service discovery
- HTTP header and banner inspection
- status-code behavior
- directory and file enumeration
- robots.txt enumeration
- virtual-host or hostname discovery
- endpoint discovery
- technology fingerprinting
- repeated verification
- attacker web-map construction

## Research Contribution

The contribution is not:

- a new scanner
- a new IDS
- a new SDN controller

The contribution is:

- client-specific visibility distortion
- progressive visibility distortion
- adaptive web reconnaissance workflow evaluation
- web reconnaissance utility evaluation

## Adaptive Reconnaissance Workflow

The attacker follows an iterative web reconnaissance workflow:

1. Host discovery
2. HTTP service discovery
3. Service identification
4. HTTP banner and header inspection
5. Status-code behavior checks
6. Directory and file enumeration
7. robots.txt enumeration
8. Virtual-host or hostname discovery
9. Endpoint discovery
10. Technology fingerprinting
11. Repeated verification
12. Attacker web-map construction

Representative tools:

- Nmap
- Gobuster
- ffuf
- curl
- nc

The tools instantiate the adaptive web reconnaissance workflow. They do not
define it, and the contribution is not a new scanning tool.

## Reconnaissance Utility

Primary metrics:

- Web map accuracy
- Web map completeness
- Attacker confidence
- Map reuse
- Map transferability

Supporting metrics:

- Probe waste
- Decoy engagement
- Time to useful map
- Legitimate-user success
- RTT
- Throughput
- Controller latency

## Current Architecture

Client
-> Trust Manager
-> Visibility Manager
-> Service Manager
-> Flow Manager
-> OpenFlow Rules
-> Real / Decoy / Canary Services

SSH, database, and admin services may remain in YAML and code as dormant
extensions, but the current summer scope prioritizes the web surface.

## Current Build Phases

1. Baseline environment
2. Static client-specific web visibility
3. Adaptive web reconnaissance workflow
4. Progressive web visibility distortion
5. Attacker web-map construction
6. Web reconnaissance utility evaluation

## Design Principles

- Prefer modular components.
- Prefer YAML configuration.
- Keep the controller lightweight.
- Reuse helper functions when possible.
- Do not hardcode visibility rules.
- Keep policy separate from forwarding.

## Coding Guidelines

Before changing code:

1. Read:
   - README.md
   - docs/architecture.md
   - docs/roadmap.md
   - this file

2. Inspect the existing implementation.

3. Extend existing code instead of rewriting it.

4. Keep changes small and explain how to test them.

## Repository Philosophy

This repository is a research prototype.

Correctness and clarity matter more than optimization.

Every code change should support the research question.
