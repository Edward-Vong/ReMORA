# ReMORA Architecture

## Overview

ReMORA (Reconnaissance Misdirection through Obfuscated Reality Assignment) is
an SDN research prototype that studies whether client-specific visibility
distortion can reduce the reconnaissance utility of attacker-generated network
maps.

Rather than changing the underlying network, ReMORA changes what each client
can discover by assigning different visibility policies to different clients.

## Research Goal

Determine whether progressive client-specific visibility distortion can reduce
the reconnaissance utility of attacker network maps while preserving legitimate
access.

Relevance is measured through:

- Network map accuracy
- Network completeness
- Attacker confidence
- Map reuse
- Map transferability

Supporting signals include:

- Probe waste
- Decoy engagement
- Time to useful map
- Legitimate-user success
- Controller overhead

## High-Level Architecture

```text
Client -> Trust Manager -> Visibility Manager -> Service Manager -> Flow Manager -> OpenFlow Rules
```

## Component Responsibilities

### controller.py

- Ryu entry point
- PacketIn handling
- Baseline learning-switch behavior
- MAC learning and basic forwarding

The controller stays lightweight until later phases wire in policy decisions.

### trust_manager.py

Loads trust-level configuration.

Current:

- YAML validation
- Static trust definitions

Future:

- Reconnaissance scoring
- Progressive trust updates

### visibility_manager.py

Loads visibility policies.

Current:

- YAML validation
- Policy lookup by name

Future:

- Mapping trust levels to visibility actions

### service_manager.py

Loads service-instance definitions.

Current:

- YAML validation
- Service lookup by name

Future:

- Resolving real, decoy, and canary targets

### flow_manager.py

Installs OpenFlow rules.

Current:

- Visible forwarding helpers
- Hidden drop helpers
- Deceptive redirect helpers
- Explicit priorities and timeouts

Future:

- Policy-driven rule selection from controller logic

## Request Flow

Current baseline path:

```text
PacketIn -> Controller -> Learning Switch Rule
```

Future policy path:

```text
PacketIn -> Trust Manager -> Visibility Manager -> Service Manager -> Flow Manager -> OpenFlow Rule
```

## Design Principles

- Keep modules independent.
- Separate policy from forwarding.
- Store policy in YAML.
- Keep the controller lightweight.
- Preserve the underlying network while changing observable views.

## Research Contribution

Traditional defenses often respond after enough evidence suggests hostile
activity.

ReMORA instead studies whether progressive client-specific visibility distortion
can reduce reconnaissance utility while the attacker is still building an
attacker network map.

The network stays the same, but different clients may construct different
attacker network maps from the same infrastructure.
