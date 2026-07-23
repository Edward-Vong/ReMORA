# ReMORA Pilot Block Results — 2026-07-22

This is an engineering pilot, not confirmatory evidence. It was used to verify
condition isolation, collection completeness, metric definitions, and failure
handling before the 90-trial campaign.

## Valid pilot trials

| Metric | Shared baseline | Static visibility | Progressive visibility |
|---|---:|---:|---:|
| Final map accuracy | 1.000 | 1.000 | 0.000 |
| Final map completeness | 1.000 | 1.000 | 0.000 |
| Repeated-response confidence | 1.000 | 1.000 | 0.000 |
| Same-client map reuse | 1.000 | 1.000 | 0.000 |
| Cross-client map transferability | 1.000 | 0.000 | 0.364 |
| Probe waste | 0.769 | 0.769 | 0.885 |
| Decoy engagement | 0.000 | 0.000 | 0.000 |
| Time to first useful map (s) | 5.455 | 5.456 | 5.563 |
| Legitimate-user success | 1.000 | 1.000 | 0.800 |
| False visibility event rate | 0.000 | 0.000 | 0.200* |
| Median HTTP latency (ms) | 9.36 | 9.52 | 1572.18 |
| p95 HTTP latency (ms) | 11.34 | 12.12 | 4340.19 |
| Probe throughput (requests/s) | 2.835 | 2.825 | 0.386 |
| Escalation accuracy | N/A | N/A | 1.000 |

`*` Reprocessed from the raw trial after the pilot clarified that an expected
legitimate request ending in transport failure is itself a false visibility
event. The original derived `metrics.json` records zero; the immutable raw
`trial.json` contains the two failures and remains authoritative.

Valid evidence directories:

- `data/runs/pilot2-b01-baseline_shared-unknown-3ff1efae/`
- `data/runs/pilot2-b01-static_visibility-unknown-79a35451/`
- `data/runs/pilot4-b01-progressive_visibility-unknown-c4a0ba6a/`

## Progressive trajectory

| Round | Risk | Policy | Interpretation |
|---|---:|---|---|
| Initial discovery | 13.33 | normal | full initial view |
| Repeated verification | 31.33 | low_risk | selected hiding begins |
| Application enumeration | 69.08 | high_risk | hide/deceive rules reported applied |
| Consistency checking | 69.08 | high_risk | earlier map becomes unusable |
| Map construction | 69.08 | high_risk | final real map is empty |

The controller log records concrete OpenFlow adapter applications for the
reconnaissance client (`10.0.0.2`). The latest-observation map becomes empty,
repeated signatures become inconsistent, and same-client reuse becomes zero.
These observations demonstrate that the experiment can measure the proposed H1
and H3 mechanisms.

## Findings that block confirmatory collection

1. **Decoy engagement is zero.** The controller reported `deceive` actions, but
   the client experienced transport failures rather than decoy HTTP content.
   The redirect path therefore needs investigation before claiming adaptive
   deception rather than adaptive hiding.
2. **Legitimate success fell to 80%.** Repeated legitimate `/` and `/login`
   requests accumulated risk for the trusted client, which reached `low_risk`.
   Its last two requests failed. This is a real false-positive/usability result
   and contradicts H2's preservation clause in this pilot.
3. **Latency cost is large.** Progressive p95 latency exceeded 4.3 seconds
   because hidden requests reached curl timeout. If delayed hiding is intended,
   the timeout/delay contract must be made explicit and held constant.
4. **Time to first useful map is not enough by itself.** Every condition yielded
   an initially useful map at about 5.5 seconds. Progressive defense reduced
   final utility and reuse, not initial discovery time. The paper must report
   both time to first useful map and duration for which that map remains valid.

## Retained failed trial

`data/runs/pilot2-b01-progressive_visibility-unknown-c4a0ba6a/` is retained with
`status: failed`. An external `mn -c` was mistakenly issued while it was still
running. It is excluded from metric comparison and demonstrates that monitoring
must remain read-only during collection.

## Decision

Do not launch the 90 confirmatory trials yet. The live collector, randomized
schedule, checksums, five rounds, legitimate workload, flow snapshots, map
reuse, and peer transfer replay are operational, and all 215 tests pass.
However, the zero-decoy and legitimate-user failures are substantive system
issues. Fix or explicitly redefine those mechanisms, run a fresh pilot block,
then freeze the protocol and begin confirmatory collection.

