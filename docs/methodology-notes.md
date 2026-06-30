# Methodology Notes

## Baseline Comparison

Compare ReMORA against a shared network view where all clients observe the same visible service layout.

## Candidate Experiment Conditions

1. Baseline: every client gets the same view.
2. Restricted: clients receive policy-limited views.
3. Deceptive: restricted views include decoys, canaries, or fake banners.
4. Progressive deception: suspicious behavior gradually degrades a client's view.

## Possible Evidence Sources

- Scanner outputs
- Network-flow logs
- Controller logs
- Decoy interaction logs
- Legitimate workload results

## Possible Reconnaissance Signals

- Unique destination IPs probed per minute
- Failed connection ratio
- SYNs to closed ports
- Number of probes sent
- Number of probes directed to decoys

## Not Implemented Yet

This file is only a planning note. It does not define final architecture, code, or experiment scripts.
