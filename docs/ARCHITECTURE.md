# ReMORA Architecture

## Overview

**ReMORA (Reconnaissance Misdirection through Obfuscated Reality Assignment)** is an SDN-based research prototype that investigates whether **client-specific network visibility** can increase attacker reconnaissance cost while preserving legitimate user access.

Unlike traditional cyber deception systems, ReMORA does **not** modify the underlying network topology. Instead, it assigns **different network views** to different clients based on trust level or observed behavior.

The goal is to make reconnaissance less reliable by changing **what clients can discover**, not by moving the actual services.

---

# Research Goal

Determine whether **per-client visibility control** can:

- Reduce reconnaissance accuracy
- Increase probe waste
- Increase discovery time
- Preserve legitimate user access
- Introduce minimal networking overhead

---

# Current MVP Scope

The first implementation intentionally keeps the system simple.

Implemented:

- Static visibility policies
- SDN controller
- OpenFlow rule installation
- Real services
- Decoy services
- YAML configuration

Not implemented yet:

- Reconnaissance scoring
- Progressive deception
- Dynamic policy reassignment
- Honeypot instantiation
- AI-generated honeydata
- False topology generation

---

# High-Level Architecture

```text
                 Client
                    │
                    ▼
            Trust Manager
                    │
                    ▼
         Visibility Manager
                    │
                    ▼
          Service Manager
                    │
                    ▼
           Flow Manager
                    │
                    ▼
         OpenFlow Flow Rules
                    │
                    ▼
     Real / Decoy / Canary Services
```

---

# Component Responsibilities

## controller.py

The Ryu controller entry point.

Responsibilities:

- Receive PacketIn events
- Identify the client
- Delegate all decisions to other modules
- Install flows returned by FlowManager

Should remain lightweight.

---

## trust_manager.py

Determines a client's trust level.

Current implementation:

- Static trust assignment

Future implementation:

- Reconnaissance scoring
- Progressive trust updates
- Behavior analysis

Outputs:

```text
trusted
unknown
suspicious
```

---

## visibility_manager.py

Maps trust levels to visibility policies.

Example:

```text
trusted
        ↓
full_policy
```

Responsibilities:

- Load visibility_policy.yaml
- Return the appropriate visibility policy

This module **never installs OpenFlow rules**.

---

## service_manager.py

Maps logical services to service instances.

Example:

```text
SSH
      ↓
real_ssh
```

or

```text
SSH
      ↓
decoy_ssh
```

Responsibilities:

- Load services.yaml
- Resolve service instances
- Return network endpoints

---

## flow_manager.py

Installs OpenFlow rules.

Responsibilities:

- Generate forwarding rules
- Redirect traffic
- Hide services
- Forward traffic to decoys

This module does **not** make policy decisions.

---

# Configuration Files

## topology.yaml

Defines the physical network.

Contains:

- Hosts
- Switches
- Links
- IP addresses

Example:

```yaml
hosts:
  real_web:
    ip: 10.0.0.10
    switch: s1
```

---

## services.yaml

Defines available service instances.

Contains:

- Real services
- Decoy services
- Canary services

Example:

```yaml
service_instances:
  real_web:
    type: web
    host: real_web
    ip: 10.0.0.10
    port: 80
    role: real

  decoy_web:
    type: web
    host: decoy_web
    ip: 10.0.0.110
    port: 80
    role: decoy
```

---

## trust_levels.yaml

Maps reconnaissance scores to trust levels.

Example:

```yaml
trusted:
  min_score: 0
  max_score: 20
  policy: full
```

---

## visibility_policy.yaml

Defines what each client should perceive.

Example:

```yaml
full:
  ssh: real_ssh

limited:
  ssh: hidden

deceptive:
  ssh: decoy_ssh
```

---

# Request Flow

Current implementation:

```text
PacketIn
      │
      ▼
Controller
      │
      ▼
Trust Manager
      │
      ▼
Visibility Manager
      │
      ▼
Service Manager
      │
      ▼
Flow Manager
      │
      ▼
OpenFlow Rule
```

Future implementation:

```text
PacketIn
      │
      ▼
Reconnaissance Scoring
      │
      ▼
Trust Update
      │
      ▼
Visibility Policy
      │
      ▼
Service Mapping
      │
      ▼
OpenFlow Rules
```

---

# Design Principles

- Keep modules independent.
- Separate policy from forwarding.
- Keep configuration in YAML.
- Avoid hardcoded IP addresses.
- Keep the controller lightweight.
- Favor readability over optimization.
- Build a research prototype, not a production SDN controller.

---

# Research Contribution

Traditional cyber deception systems typically activate **after** IDS detection.

ReMORA instead investigates whether **client-specific visibility control** can increase reconnaissance difficulty **before** full attack detection.

Rather than changing the network itself, ReMORA changes each client's perception of the network.

---

# Future Roadmap

## Phase 1

- Static visibility policies
- Real and decoy services
- Baseline experiments

## Phase 2

- Reconnaissance scoring
- Dynamic policy reassignment

## Phase 3

- Progressive deception
- Multiple visibility levels

## Phase 4

- Fake banners
- False topology generation
- Adaptive service views

## Future Work

- NASim integration
- FABRIC deployment
- LLM-generated honeydata
- Dynamic service generation
