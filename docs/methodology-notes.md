# Methodology Notes

## Research Question

Can progressive client-specific visibility distortion reduce the reconnaissance utility of attacker-generated network maps during adaptive reconnaissance?

---

## Baseline Comparison

Compare ReMORA against a shared network view where every client observes the same services and topology.

---

## Experimental Conditions

1. Baseline — identical network view for all clients.
2. Restricted Visibility — policy-based service hiding.
3. Deceptive Visibility — hidden services with decoys/canaries.
4. Progressive ReMORA — visibility changes dynamically based on reconnaissance behavior.

---

## Adaptive Reconnaissance Workflow

Rather than evaluating isolated scanning tools, experiments model a modern adaptive reconnaissance workflow consisting of:

1. Host discovery
2. Service discovery
3. Service identification
4. Banner verification
5. Web enumeration
6. Repeated verification
7. Attacker network-map construction

Representative tools include:

- Nmap
- Masscan
- Gobuster
- ffuf
- Banner grabbing (nc)

---

## Evidence Sources

- Scanner outputs
- Network-flow logs
- Controller logs
- Decoy interaction logs
- Legitimate workload results
- Reconstructed attacker network maps

---

## Reconnaissance Signals

- Unique destination IPs per minute
- Failed connection ratio
- SYNs to closed ports
- Banner requests
- Service enumeration
- Gobuster requests
- ffuf requests
- Repeated verification attempts

---

## Notes

This document is a planning reference only.

Implementation details belong in the source code and experiment scripts.