# Methodology Notes

## Research Question

Can progressive client-specific visibility distortion reduce the operational
utility of attacker-generated web reconnaissance maps during adaptive
reconnaissance?

## Baseline Comparison

Compare ReMORA against a shared web-service view where every client sees the
same HTTP targets and topology.

## Experimental Conditions

1. Baseline: identical network view for all clients.
2. Static client-specific web visibility: clients receive policy-based HTTP
   views.
3. Deceptive web visibility: hidden services with decoy web targets and
   canary endpoints left as dormant extensions.
4. Progressive web visibility distortion: visibility changes as reconnaissance
   behavior changes.

## Adaptive Reconnaissance Workflow

Experiments should model a realistic adaptive web reconnaissance workflow
rather than a single scan.

Representative steps:

1. Host discovery
2. HTTP service discovery
3. HTTP header and banner inspection
4. Status-code behavior checks
5. Directory and file enumeration
6. robots.txt enumeration
7. Virtual-host or hostname discovery
8. Endpoint discovery
9. Technology fingerprinting
10. Repeated verification
11. Attacker web-map construction

Representative tools:

- Nmap
- Gobuster
- ffuf
- curl
- Banner grabbing with `nc`

## Evidence Sources

- Scanner outputs
- Network-flow logs
- Controller logs
- Decoy interaction logs
- Legitimate workload results
- Reconstructed attacker web-map outputs

## Reconnaissance Signals

- Unique destination IPs per minute
- Failed connection ratio
- SYNs to closed ports
- HTTP banner and header requests
- Status-code probing
- Directory and file enumeration
- robots.txt requests
- Hostname and virtual-host probing
- Repeated verification attempts

## Notes

This document is a planning reference only.

Implementation details belong in source code and experiment scripts.

The contribution remains client-specific visibility distortion for web
reconnaissance, not a new scanning tool.

Scope split:

- Web reconnaissance now: the baseline, static visibility, progressive
  distortion, and web-map evaluation conditions defined above
- Future work starts here: any SSH, database, or admin experiments added
  after the web recon study is complete
