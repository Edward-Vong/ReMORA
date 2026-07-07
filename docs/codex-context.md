# ReMORA Codex Context

> Read this document before making code changes.

## Project

ReMORA (Reconnaissance Misdirection through Obfuscated Reality Assignment) is
a master's research prototype using Python, Ryu, Open vSwitch, Mininet, Docker
services, and YAML configuration.

## Research Question

Can progressive client-specific visibility distortion reduce the reconnaissance
utility of attacker-generated network maps during adaptive reconnaissance?

## Core Idea

ReMORA does not move the underlying network.

Instead, it changes what each client can discover by assigning different
visibility policies to different clients.

Trusted clients may see real services.
Unknown clients may see reduced or hidden services.
Suspicious clients may see decoys and canaries.

## Research Contribution

The contribution is not:

- a new scanner
- a new IDS
- a new SDN controller

The contribution is:

- client-specific visibility distortion
- progressive visibility distortion
- adaptive reconnaissance workflow evaluation
- reconnaissance utility evaluation

## Adaptive Reconnaissance Workflow

The attacker follows an iterative workflow:

1. Host discovery
2. Service discovery
3. Service identification
4. Banner verification
5. Web enumeration
6. Repeated verification
7. Attacker network map construction

Representative tools:

- Nmap
- Masscan
- Gobuster
- ffuf
- nc

The tools instantiate the workflow. They do not define it.

## Reconnaissance Utility

Primary metrics:

- Network map accuracy
- Network completeness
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

## Current Build Phases

1. Baseline environment
2. Static client-specific visibility
3. Adaptive reconnaissance workflow
4. Progressive visibility distortion
5. Attacker network map construction
6. Reconnaissance utility evaluation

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

