# ReMORA Experiments

This folder contains the OWASP WSTG-oriented web reconnaissance evaluation
pipeline for ReMORA.

The active experiment scope is web services. The pipeline measures what an
attacker can learn from HTTP-facing services through safe reconnaissance probes:
headers, web metadata files, exposed paths, entry points, HTTP methods, and
security header posture.

Nmap is not part of the active pipeline. `nmap_parser.py` is kept only as a
commented historical reference for the previous broader network-recon scope.

## Mental Model

```text
manifest
  -> ground truth
  -> web probes
  -> observations
  -> attacker map
  -> metrics
```

## Main Files

```text
pipeline.py       CLI wrapper for the experiment workflow
manifest.py       creates data/runs/<run_id>/manifest.yaml
ground_truth.py   creates data/maps/ground_truth.json from config files
web_probe.py      runs OWASP WSTG-style web reconnaissance probes
observations.py   writes normalized observation records
map_builder.py    builds attacker_map.json from observations
metrics.py        scores attacker_map.json against ground truth
simple_yaml.py    small YAML helper used by the experiment scripts
nmap_parser.py    commented historical reference only
```

## Run Order

Run these commands from the repository root:

```powershell
cd "D:\Coding Project\ReMORA"
```

Create a run:

```powershell
python experiments\pipeline.py create-run --run-id web_baseline_001 --targets http://10.0.0.10
```

Generate ground truth:

```powershell
python experiments\ground_truth.py
```

Run all web reconnaissance probes:

```powershell
python experiments\pipeline.py probe-all-web --targets http://10.0.0.10 --output data\runs\web_baseline_001\observations.jsonl --run-id web_baseline_001
```

Build the attacker map and metrics:

```powershell
python experiments\pipeline.py build-outputs data\runs\web_baseline_001
```

## Outputs

Each run writes generated artifacts under `data/runs/<run_id>/`:

```text
manifest.yaml       human-readable run plan
observations.jsonl  normalized web reconnaissance observations
attacker_map.json   reconstructed attacker view of the web surface
metrics.json        scorecard against ground truth
raw/                reserved per-stage raw output folders
```

Shared ground truth is written to:

```text
data/maps/ground_truth.json
```

## Active OWASP WSTG Probe Stages

The current manifest creates these stages:

```text
WSTG-INFO-02       Fingerprint Web Server
WSTG-INFO-03       Review Webserver Metafiles
WSTG-INFO-04       Attack Surface Identification
WSTG-INFO-06       Identify Application Entry Points
WSTG-CONF-06       Test HTTP Methods
WSTG-CONF headers  Security-relevant response header checks
```

## Metrics

The web-focused metrics are:

```text
web_map_accuracy
web_surface_completeness
decoy_engagement
interesting_endpoint_ratio
```

The metrics intentionally focus on web reconnaissance utility rather than broad
host and port discovery.
