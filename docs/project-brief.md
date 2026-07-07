# Project Brief

ReMORA studies whether client-specific visibility distortion can reduce the
reconnaissance utility of attacker-generated network maps during adaptive
reconnaissance.

The core idea is to keep the real network unchanged while giving different
clients different observable service views.

Trusted clients should see real services. Unknown or suspicious clients may
see reduced, hidden, or deceptive views that alter what they can discover.

## Why This Matters

Attackers often build network maps by probing hosts, ports, banners, and web
content. If every client sees the same service layout, reconnaissance becomes
easier and attacker network maps become more accurate.

ReMORA aims to make those maps less useful without breaking normal access for
trusted users.

## Research Focus

- Client-specific visibility distortion
- Progressive visibility distortion
- Adaptive reconnaissance workflows
- Reconnaissance utility evaluation

## Candidate Metrics

- Network map accuracy
- Network completeness
- Attacker confidence
- Map reuse
- Map transferability
- Probe waste
- Decoy engagement
- Legitimate-user success

## Initial Scope

Start with static client-specific visibility, then extend it toward progressive
visibility distortion and attacker network map evaluation.
