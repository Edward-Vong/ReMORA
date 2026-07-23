# Ubuntu Validation and Paper Guide

This document turns ReMORA into a reproducible Ubuntu test plan and provides a
paper-ready reporting structure. Store each result in a new timestamped folder
under `data/runs/`; do not replace earlier runs.

## Research claim and scope

ReMORA tests whether client-specific, progressively restrictive network views
reduce the utility of web reconnaissance while preserving availability for
legitimate clients. The current implementation supports three comparisons:

1. `static_baseline`: legacy labels and fixed visibility policies.
2. `adaptive_passive`: adaptive decisions are recorded, while legacy
   enforcement remains authoritative.
3. `adaptive_enforcing`: adaptive plans may become OpenFlow rules.

A planned action is not evidence of enforcement unless the adapter reports that
the concrete action was applied and the client-visible result confirms it.

## Ubuntu prerequisites

Recommended platform: Ubuntu 24.04 LTS (native, VM, or WSL 2), Python 3.12,
Mininet, Open vSwitch, curl, pytest, PyYAML, and Ryu.

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip python3-pytest \
  python3-yaml mininet openvswitch-switch curl
python3 -m venv --system-site-packages .venv
. .venv/bin/activate
python -m pip install 'setuptools==67.6.1'
python -m pip install 'ryu==4.34' 'eventlet==0.40.3' 'dnspython==2.8.0'
```

Ryu 4.34 requires the setuptools pin above to build. Its legacy Eventlet WSGI
import is handled by `scripts/ryu_manager_compat.py`, which is used by
`scripts/run_controller.sh`. Record these exact compatibility versions in the
paper; do not silently substitute a different controller.

For WSL 2, confirm systemd and Open vSwitch before experimenting:

```bash
ps -p 1 -o comm=
sudo systemctl enable --now openvswitch-switch
sudo ovs-vsctl show
sudo mn --test pingall
```

## Validation sequence

### Unit and contract tests

```bash
python -m pytest -ra
```

Save the command, timestamp, Git commit, OS, Python/package versions, test
count, duration, failures, and skips. A passing suite supports software
correctness; it does not establish the network-level research claim.

### Static visibility controls

Start the controller in terminal A:

```bash
./scripts/run_controller.sh
```

Run both static conditions in terminal B:

```bash
sudo python3 experiments/static_visibility.py --mode legacy
sudo python3 experiments/static_visibility.py --mode methodology
```

Preserve controller logs, reachability results, HTTP responses, and OpenFlow
flow dumps for each condition.

### Adaptive passive validation

Set `adaptive_visibility.mode` in `config/adaptive_visibility.yaml` to
`adaptive_passive`, restart the controller, then run:

```bash
sudo python3 experiments/adaptive_defense_smoke.py --mode adaptive_passive
```

Expected evidence: seven bounded HTTP requests, observations written and
ingested, non-zero behavior and temporal features, recorded risk/policy
decisions, updated calibration/timelines, and unchanged concrete enforcement.

### Adaptive enforcing validation

Set the mode to `adaptive_enforcing`, restart the controller, then run:

```bash
sudo python3 experiments/adaptive_defense_smoke.py --mode adaptive_enforcing
```

Verify both decision and network outcome. Report the first request at which
visibility changes, installed flow, client response, and policy match. The
bounded sequence may stop after an expected enforcement transport failure.

### Cleanup

```bash
sudo ./scripts/cleanup.sh
```

Clean between conditions so stale namespaces, servers, and rules cannot
contaminate subsequent trials.

## Experimental design

Use at least 30 independent repetitions per condition if feasible. Randomize
condition order, reset the testbed between trials, and hold topology, request
sequence, configuration, and controller build constant.

| Factor | Levels |
|---|---|
| Runtime mode | static, passive adaptive, enforcing adaptive |
| Behavior | benign, fixed reconnaissance sequence |
| Identity | trusted/normal, unknown/restricted, suspicious/deceptive |
| Repetition | numbered independent trial |

Primary metrics:

- map accuracy: correctly identified real endpoints / real endpoints;
- surface completeness: observed real services / ground-truth services;
- false-surface rate: observed decoys / all observed services;
- time to useful map: time to a predefined completeness threshold;
- map reuse: accuracy when one client's map is reused by another;
- map transferability: cross-client accuracy relative to same-client accuracy.

Supporting metrics include probe waste, decoy engagement, legitimate-request
success, transition/enforcement latency, controller overhead, and classifier
false-positive/false-negative rates.

Define thresholds before final collection. Prefer medians and interquartile
ranges for skewed latency data, include 95% confidence intervals, and report
effect sizes with significance tests. Retain failed trials and classify causes.

## Evidence package

Each run should contain:

```text
data/runs/<timestamp>-<mode>-<trial>/
  manifest.yaml
  controller.log
  pytest.txt
  requests.jsonl
  observations.jsonl
  adaptive_decisions.csv
  adaptive_timelines.json
  passive_calibration.json
  flows-before.txt
  flows-after.txt
  metrics.json
```

The manifest should record Git commit and dirty status, OS/kernel, Python and
package versions, WSL/native/VM status, CPU/memory, topology/config hashes,
mode, identity, timestamps, random seed, and notes. Hash raw artifacts and
generate tables/figures from them rather than editing them.

## Paper outline

1. **Abstract** — problem, method, testbed, principal quantitative result, and
   limitation.
2. **Introduction** — reconnaissance asymmetry, research question, hypothesis,
   and contributions.
3. **Background and related work** — SDN, moving-target defense, deception, and
   reconnaissance measurement.
4. **System design** — baseline, observation pipeline, risk model, thresholds,
   visibility actions, and adapter boundary.
5. **Implementation** — Ryu/Mininet, topology, HTTP instrumentation, modes,
   runtime state, and artifacts.
6. **Methodology** — hypotheses, variables, controls, sequence, repetitions,
   metrics, and analysis.
7. **Results** — correctness, reconnaissance utility, legitimate-user impact,
   overhead, and enforcement reliability.
8. **Discussion** — mechanisms, practical meaning, failure modes, and limits.
9. **Threats to validity** — synthetic traffic, single topology, HTTP-only
   scope, WSL timing, fixed thresholds, identity assumptions, and dependence.
10. **Ethics and reproducibility** — isolated testbed, bounded probes, artifact
    release, and configuration disclosure.
11. **Conclusion and future work** — answer only the tested question.

## Claims checklist

- Separate unit evidence from live Mininet/OpenFlow evidence.
- Separate computed plans from successfully applied enforcement.
- Never describe passive mode as changing visibility.
- Report checked-in and actual runtime modes for every run.
- State that current evidence is web-focused.
- Tie every table and figure to versioned raw artifacts.
- Include negative, failed, and fallback outcomes.
- Avoid causal claims unsupported by the controlled experiment.

## Current validation snapshot

On 2026-07-22, WSL 2 was validated with Ubuntu 24.04.4 LTS, kernel
`6.18.33.2-microsoft-standard-WSL2`, and Python 3.12.3. All 210 pytest cases
passed in Ubuntu. Mininet `pingall` reported 0% loss. The legacy and methodology
static suites passed all 7 and 12 scenarios, respectively, and both adaptive
smoke modes synchronized all seven HTTP observations. See
`docs/validation-report-2026-07-22.md` for results, caveats, and paper-ready
language. These are functional validation results, not a substitute for the
repeated controlled trials required for efficacy claims.
