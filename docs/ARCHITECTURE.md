# ReMORA Architecture

## Overview

ReMORA (Reconnaissance Misdirection through Obfuscated Reality Assignment) is an SDN-based research prototype that investigates whether progressive client-specific visibility distortion can reduce the reconnaissance utility of attacker-generated network maps while preserving legitimate user access.

Rather than modifying the underlying infrastructure, ReMORA changes what individual clients are able to discover by assigning different visibility policies based on trust level or observed behavior.

---

## Research Goal

Determine whether progressive client-specific visibility distortion can reduce the operational usefulness of attacker-generated network maps.

Reconnaissance utility is evaluated through:

- Network map accuracy
- Network completeness
- Attacker confidence
- Map reuse
- Map transferability

Supporting metrics include:

- Probe waste
- Decoy engagement
- Time to useful network map
- Legitimate-user access
- Networking overhead

---

## High-Level Architecture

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

## Component Responsibilities

### controller.py

- Receive PacketIn events
- Identify clients
- Delegate policy decisions
- Install OpenFlow rules

---

### trust_manager.py

Determines client trust level.

Current:

- Static trust assignment

Future:

- Reconnaissance scoring
- Progressive trust updates

---

### visibility_manager.py

Maps trust levels to visibility policies.

Responsibilities:

- Load visibility policies
- Return client visibility profile

---

### service_manager.py

Maps logical services to real, decoy, or canary instances.

Responsibilities:

- Load service definitions
- Resolve service endpoints

---

### flow_manager.py

Installs OpenFlow rules.

Responsibilities:

- Normal forwarding
- Hidden services
- Decoy redirection
- Flow priorities

---

## Request Flow

Current:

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

Future:

```text
PacketIn
      │
      ▼
Behavior Collection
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
Flow Rules
```

---

## Design Principles

- Keep modules independent.
- Separate policy from forwarding.
- Store policy in YAML.
- Keep controller lightweight.
- Build a research prototype rather than a production SDN controller.

---

## Research Contribution

Existing reconnaissance defenses typically detect, restrict, or redirect attackers after sufficient evidence has accumulated.

ReMORA instead investigates whether progressive client-specific visibility distortion can reduce the operational usefulness of reconnaissance before the defender is confident enough to block the client.

Rather than changing the network itself, ReMORA changes each client's observable network view, causing different clients to construct different network maps of the same infrastructure.

---

## Roadmap

### Phase 1

Baseline SDN environment

### Phase 2

Static client-specific visibility

### Phase 3

Adaptive reconnaissance workflow

### Phase 4

Progressive visibility distortion

### Phase 5

Attacker network-map construction

### Phase 6

Reconnaissance utility evaluation

### Future Work

- False service responses
- Fake banners
- Differential topology views
- NASim integration
- FABRIC deployment
- Larger enterprise evaluations