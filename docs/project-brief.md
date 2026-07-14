# Project Brief

ReMORA studies whether client-specific visibility distortion can reduce the
reconnaissance utility of attacker-generated web reconnaissance maps during
adaptive reconnaissance.

The core idea is to keep the real network unchanged while giving different
clients different observable HTTP service views.

Trusted clients should see real web services. Unknown or suspicious clients
may see reduced, hidden, or deceptive web views that alter what they can
discover.

The summer implementation scope stays web-focused. SSH, database, and admin
references may remain in the repository as dormant future extensions, but they
are not the current priority.

Scope split:

- Web reconnaissance now: the HTTP-based recon workflow, attacker web-map
  reconstruction, and utility evaluation
- Future work starts here: SSH, database, and admin service coverage

## Why This Matters

Attackers often build an attacker web-map by probing HTTP services, headers,
status codes, directories, files, robots.txt, hostnames, endpoints, and
technology fingerprints. If every client sees the same service layout,
reconnaissance becomes easier and attacker web-map outputs become more
accurate.

ReMORA aims to make those maps less useful without breaking normal access for
trusted users.

## Research Focus

- Client-specific visibility distortion
- Progressive visibility distortion
- Adaptive web reconnaissance workflows
- Web reconnaissance utility evaluation

## Candidate Metrics

- Web map accuracy
- Web map completeness
- Attacker confidence
- Map reuse
- Map transferability
- Probe waste
- Decoy engagement
- Legitimate-user success

## Initial Scope

Start with static client-specific visibility, then extend it toward progressive
visibility distortion and attacker web-map evaluation.
