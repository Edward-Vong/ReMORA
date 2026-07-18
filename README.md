# ReMORA

ReMORA (Reconnaissance-aware Manipulation of Observable Resource Availability) is
an SDN research prototype for client-specific visibility distortion on a
web-focused testbed.

## Start here

Read these first if you are making code changes:

1. `docs/codex-context.md`
2. `docs/architecture.md`
3. `docs/methodology.md`
4. `docs/development.md`

## Quick start

Run the tests:

```bash
python -m pytest
```

Start the controller:

```bash
./scripts/run_controller.sh
```

Start the Mininet topology:

```bash
./scripts/run_topology.sh
```

Run static visibility validation:

```bash
python experiments/static_visibility.py --mode legacy
python experiments/static_visibility.py --mode methodology
```

## Project Structure

```text
config/        YAML source of truth for topology, services, trust, policies, and flags
data/          Generated observations, calibration records, maps, logs, and run outputs
docs/          Canonical project context, architecture, methodology, and development notes
experiments/   Reproducible validation and experiment scripts
scripts/       Helper scripts for starting and cleaning up the testbed
services/      Real, decoy, and canary service assets
src/           Controller, runtime pipeline, managers, adapters, and utilities
tests/         Pytest suite for the current codebase
topology/      Mininet topology definitions
```
