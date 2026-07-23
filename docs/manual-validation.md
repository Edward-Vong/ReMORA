# Manual Validation Guide

This document is the human-run Mininet checklist for the adaptive HTTP
pipeline.

It is intentionally separate from the Python test suite. The Python suite
verifies computation, state management, calibration, and import behavior.
This guide is for end-to-end controller and topology checks when a human wants
to observe live Mininet behavior.

## Purpose

- confirm the static baseline still works
- confirm passive adaptive observability without enforcement
- confirm adaptive enforcing behavior when explicitly enabled
- confirm runtime logs, calibration exports, and HTTP observation ingestion

## Prerequisites

- a working Python environment
- Ryu available on the controller host
- Mininet available on the test host
- Open vSwitch available for the topology
- the repository checked out at the current baseline

## Controller Startup

Start the controller from the repository root so local imports resolve
consistently:

```bash
sudo python3 src/controller.py
```

The controller should log the selected runtime mode from
`config/adaptive_visibility.yaml`.

## Topology Startup

Start the testbed with the existing topology launcher:

```bash
sudo python3 topology/basic_topology.py
```

The topology should continue to launch the instrumented HTTP services and the
legacy static visibility path exactly as before.

## Adaptive Modes

### Passive mode

Use passive mode when you want adaptive observation and comparison without
changing enforcement:

```bash
sudo python3 experiments/adaptive_defense_smoke.py --mode adaptive_passive
```

Expected behavior:

- adaptive features, risk, policy, and visibility planning are computed
- calibration, CSV, and timeline exports are produced
- legacy enforcement remains authoritative
- `runtime_mode=adaptive_passive`

### Enforcing mode

Use enforcing mode only when the feature flag and adapter path are being
checked:

```bash
sudo python3 experiments/adaptive_defense_smoke.py --mode adaptive_enforcing
```

Expected behavior:

- adaptive features, risk, policy, and visibility planning are computed
- the controller attempts adapter-based enforcement
- legacy enforcement remains the fallback
- `runtime_mode=adaptive_enforcing` only when the controller actually applies
  adaptive enforcement

## Smoke Validation

The smoke script exercises the fixed defender request sequence and then reports
the generated artifacts.

Check these outputs:

- `data/observations/http_observations.jsonl`
- `data/calibration/passive_calibration.json`
- `data/debug/adaptive_decisions.csv`
- `data/debug/adaptive_timelines.json`
- `data/adaptive_smoke/`

## Scenario Checklist

### Scenario 1: Benign browsing

Commands:

```bash
curl http://<client>/ 
```

Expected:

- low or zero risk contribution
- no visibility escalation
- passive calibration still records the observation if adaptive mode is on

### Scenario 2: Gobuster

Commands:

```bash
gobuster dir -u http://<target>/ -w <wordlist>
```

Expected:

- sensitive-path and directory-enumeration features rise
- risk increases
- policy may move toward restrictive or deceptive levels

### Scenario 3: ffuf

Commands:

```bash
ffuf -u http://<target>/FUZZ -w <wordlist>
```

Expected:

- directory-enumeration and repeated-verification signals can rise
- adaptive summaries reflect the observed paths and status codes

### Scenario 4: Repeated verification

Commands:

```bash
curl http://<target>/admin
sleep 31
curl http://<target>/admin
```

Expected:

- repeated-verification increases on a later qualifying round
- the round boundary follows inferred timing, not a fixed request counter

### Scenario 5: Continual probing

Commands:

```bash
curl http://<decoy>/admin
curl http://<real>/admin
```

Expected:

- continual-probing can rise only after observable deception evidence exists

### Scenario 6: 404 provenance

Commands:

```bash
curl http://<target>/missing-path
```

Expected:

- the observation records the origin and client-visible status values
- 404 ratio reflects observed response metadata

### Scenario 7: Client isolation

Commands:

```bash
curl http://client-a/admin
curl http://client-b/admin
```

Expected:

- per-client state remains isolated
- one client's history does not alter another client's scores or recovery

### Scenario 8: Recovery

Commands:

```bash
# wait for a clean window, then trigger the passive recovery path
```

Expected:

- risk decays gradually
- policy recovers by at most one level per event
- the clean window is based on qualifying reconnaissance timestamps

### Scenario 9: Policy transitions

Commands:

```bash
# exercise threshold boundaries with known score inputs
```

Expected:

- `0-19` -> `normal`
- `20-39` -> `low_risk`
- `40-59` -> `restricted`
- `60-79` -> `high_risk`
- `80-100` -> `deceptive`

### Scenario 10: Visibility transitions

Commands:

```bash
# trigger planned visibility actions through the adaptive pipeline
```

Expected:

- logical visibility profiles resolve before OpenFlow translation
- the adapter is only invoked in enforcing mode when real enforcement is
  available

## Log Review

Look for:

- `REMORA_MODE ...`
- adaptive summary lines
- HTTP observation ingestion lines
- recovery lines
- adapter invocation lines
- fallback warnings when enforcement cannot be applied

## Notes

- This guide is for manual validation only.
- It does not replace the Python test suite.
- It should be updated whenever the runtime mode contract changes.
