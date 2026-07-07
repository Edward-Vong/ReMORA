# Methodology Notes

## Research Question

Can progressive client-specific visibility distortion reduce the reconnaissance
utility of attacker-generated network maps during adaptive reconnaissance?

## Baseline Comparison

Compare ReMORA against a shared network view where every client sees the same
services and topology.

## Experimental Conditions

1. Baseline: identical network view for all clients.
2. Static client-specific visibility: clients receive policy-based views.
3. Deceptive visibility: hidden services with decoys and canaries.
4. Progressive visibility distortion: visibility changes as reconnaissance
   behavior changes.

## Adaptive Reconnaissance Workflow

Experiments should model a realistic adaptive reconnaissance workflow rather
than a single scan.

Representative steps:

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
- Banner grabbing with `nc`

## Evidence Sources

- Scanner outputs
- Network-flow logs
- Controller logs
- Decoy interaction logs
- Legitimate workload results
- Reconstructed attacker network maps

## Reconnaissance Signals

- Unique destination IPs per minute
- Failed connection ratio
- SYNs to closed ports
- Banner requests
- Service enumeration
- Gobuster requests
- ffuf requests
- Repeated verification attempts

## Notes

This document is a planning reference only.

Implementation details belong in source code and experiment scripts.

