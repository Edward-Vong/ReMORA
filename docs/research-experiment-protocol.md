# ReMORA Confirmatory Experiment Protocol

> **Superseded for efficacy claims.** This v1 protocol produced a useful
> implementation-validation dataset, but its map scoring used one real
> resource and repeated a deterministic workload. Use
> `docs/research-methodology-v2.md` and
> `config/research_experiment_v2.yaml` for new efficacy experiments. Do not
> pool v1 and v2 outcomes.

This protocol operationalizes `ReMORA-3.pdf`. The confirmatory unit is one
five-round web-reconnaissance session. Smoke tests and unit tests are readiness
evidence and are not included as confirmatory observations.

## Hypotheses and estimands

| Hypothesis | Primary contrast | Outcomes | Direction |
|---|---|---|---|
| H1 | progressive vs shared baseline | map accuracy, completeness | lower |
| H2 | progressive vs shared baseline | probe waste, decoy engagement, legitimate success | first two higher; legitimate success non-inferior |
| H3 | progressive vs static visibility | map reuse, cross-client transferability, repeated-response consistency | lower |

The legitimate-success non-inferiority margin must be declared before full
collection. A suggested starting margin is five percentage points, subject to
advisor approval. Do not select the margin after seeing results.

## Conditions

1. `baseline_shared`: static baseline mode with all experimental clients forced
   to the trusted/full profile. This is the only valid identical-view baseline.
2. `static_visibility`: static baseline mode with the fixed client assignments
   in `trust_levels.yaml`.
3. `progressive_visibility`: adaptive enforcing mode, beginning from a trusted
   static fallback so any subsequent distortion can be attributed to adaptive
   decisions.
4. `adaptive_passive`: diagnostic only. It validates scoring without changing
   the client view and is excluded from the confirmatory three-way comparison.

Conditions use `REMORA_EXPERIMENT_RUNTIME_MODE` and
`REMORA_EXPERIMENT_STATIC_PROFILE`. The latter is set to `trusted` for the
shared baseline and progressive initial view and omitted for static visibility.
Invalid values fail closed. Record both environment values in every manifest;
relabeling the suspicious static view as an adaptive initial state would
confound the experiment.

## Randomization and replication

Use 30 complete blocks. Each block contains one trial from each primary
condition in randomized order (90 primary trials total). Alternate the
reconnaissance client between blocks and reserve the other client for the
transferability replay. `experiments/research_campaign.py` deterministically
generates this schedule from the preregistered seed in
`config/research_experiment.yaml`.

Run one pilot block first. Freeze code, configuration, wordlists, service
content, analysis code, and exclusion rules after the pilot and before the 90
confirmatory trials. Pilot data must be labeled and excluded from confirmatory
statistics.

## Trial procedure

1. Record commit, dirty state, protocol/config hashes, OS/kernel, package
   versions, CPU/memory, seed, condition, client identity, and wall-clock time.
2. Run `mn -c`, clear ReMORA generated runtime artifacts, start Open vSwitch,
   and verify TCP port 6633 is listening.
3. Start the controller with the scheduled runtime mode and profile override.
   Save the `REMORA_MODE` line and controller log.
4. Start the fixed topology and services. Verify service health and capture the
   initial OpenFlow table.
5. Run initial discovery: server fingerprinting and metadata-file review.
6. Send the legitimate workload, capture latency/status/content signature, and
   snapshot the attacker map, risk, policy, and flows.
7. Run repeated verification using the same targets and record response
   consistency.
8. Run application-layer enumeration with the fixed common-path list and
   OPTIONS requests. Gobuster and ffuf may be added only with frozen versioned
   wordlists and identical command lines in every condition.
9. Run consistency checking by repeating fingerprint and attack-surface probes.
10. Construct the final inferred map using entry-point and security-header
    stages.
11. Replay discoveries from round one after the final policy state to measure
    map reuse.
12. Replay the source client's inferred map from the scheduled peer client to
    measure transferability.
13. Run the final legitimate workload; capture final flows and all adaptive
    artifacts.
14. Stop services/controller, run `mn -c`, hash artifacts, and mark the trial
    complete or failed with a classified reason. Never overwrite or discard a
    failed trial.

## Measurement definitions

- Web-map accuracy: correctly claimed real resources / all resources claimed
  real.
- Completeness: real resources found / real resources in ground truth.
- Attacker confidence: consistent repeated observations / repeated observation
  pairs. Consistency uses status, content hash, and evaluator-known response
  source.
- Map reuse: fraction of previously valid map entries still correct after the
  within-client policy transition.
- Transferability: fraction of a source client's map correct when replayed by
  the peer, reported relative to same-client reuse as a secondary ratio.
- Probe waste: probes ending in hidden, decoy, canary, or 404 outcomes / probes.
- Decoy engagement: probes served by decoy or canary sources / probes.
- Time to useful map: elapsed time to 80% completeness; right-censored when the
  threshold is never reached.
- Legitimate success: expected legitimate requests meeting the preregistered
  status/content expectation / legitimate requests.
- False visibility event: a legitimate response that differs from its baseline
  expectation due to visibility policy.
- Visibility escalation accuracy: scheduled/expected policy states matching
  observed states at round boundaries.

Measure request latency with a monotonic clock. Save raw request-level values;
derive medians and p95 afterward. Measure controller decision latency separately
from end-to-end HTTP latency. Throughput is completed probes divided by active
probe duration, not entire trial wall time.

The legitimate workload is two browser-identified requests to the neutral root
resource after each round (10 requests per trial). Sensitive paths such as
`/login` are excluded because they are explicit reconnaissance features in the
detector and would contaminate the false-positive/usability outcome.

## Statistical analysis

Analyze the three primary conditions as a randomized complete block design.
Report medians, IQRs, and bootstrap 95% confidence intervals for every outcome.
For a global nonparametric comparison use Friedman tests across blocks; use
paired Wilcoxon signed-rank tests for preregistered H1-H3 contrasts with Holm
correction. Report paired effect sizes and confidence intervals, not p-values
alone. Use survival/time-to-event analysis for censored time-to-useful-map data.
Evaluate legitimate success as a non-inferiority outcome with its declared
margin.

Keep client identity, block/order, and run health in the analysis table. Conduct
a sensitivity analysis including all failed trials under conservative outcome
assignment, alongside the prespecified valid-trial analysis.

## Implementation status and collection gate

Implemented now:

- exact condition/round/metric specification;
- deterministic 90-trial randomized schedule;
- manifest-level seeds and client/peer assignments;
- methodology-aligned per-trial metric calculations;
- existing static, passive, enforcing, observation, calibration, and flow
  evidence sources.
- controller profile/runtime overrides for condition isolation;
- live five-round Mininet collection with interleaved legitimate requests;
- response-source/content hashes and monotonic request latency;
- same-client reuse and peer-client transfer replay;
- non-overwriting run directories with artifact checksums.

Required before the full campaign:

- resolve or preregister the observed zero-decoy enforcement behavior;
- resolve the trusted-client false-positive/usability failure;
- add aggregate blocked statistical analysis and figures;
- pass a fresh three-condition pilot block after those decisions.

Do not begin the 90 confirmatory trials until every gate above passes one pilot
block. This prevents collecting a large but methodologically confounded dataset.
