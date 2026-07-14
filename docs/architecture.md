# ReMORA Architecture

## Overview

ReMORA (Reconnaissance Misdirection through Obfuscated Reality Assignment) is
an SDN research prototype that studies whether client-specific visibility
distortion can reduce the operational utility of attacker-generated web
reconnaissance maps.

Rather than changing the underlying network, ReMORA changes what each client
can discover by assigning different visibility policies to different clients.

Current summer scope:

- web reconnaissance only
- SSH, database, and admin references remain available as dormant future
  extensions

Scope split:

- Web reconnaissance now: HTTP targets, visibility policies, service
  resolution, and flow decisions for the current summer prototype
- Future work starts here: SSH, database, and admin targets and the broader
  service-surface expansion

## Research Goal

Determine whether progressive client-specific visibility distortion can reduce
the reconnaissance utility of attacker web-map outputs while preserving
legitimate access.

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
- Web-service target resolution for the current summer scope

Future:

- Resolving real, decoy, and canary targets across additional service classes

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

Current web-specific policy path:

```text
PacketIn -> Trust Manager -> Visibility Manager -> Service Manager -> Flow Manager -> OpenFlow Rule
```

The difference is in the service surface:

- current summer work prioritizes HTTP/web targets
- SSH, database, and admin targets remain available for future extension

## Design Principles

- Keep modules independent.
- Separate policy from forwarding.
- Store policy in YAML.
- Keep the controller lightweight.
- Preserve the underlying network while changing observable views.
- Treat the current summer implementation as web-focused unless a later phase
  explicitly broadens the service surface.

## Research Contribution

Traditional defenses often respond after enough evidence suggests hostile
activity.

ReMORA instead studies whether progressive client-specific visibility distortion
can reduce reconnaissance utility while the attacker is still building an
attacker web-map.

The network stays the same, but different clients may construct different web
reconnaissance map outputs from the same infrastructure.
