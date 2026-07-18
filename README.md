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
