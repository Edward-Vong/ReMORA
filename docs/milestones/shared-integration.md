# Shared Integration Milestones

These notes describe the work both members must coordinate on. They are not a
replacement for the per-member milestone files.

## Summer Scope

- web reconnaissance only

## Future Work Scope

- SSH, database, and admin references may remain dormant
- they are not the integration priority
- future SSH, database, and admin integration begins only after the web
  reconnaissance scope is complete

## Milestone 1 - Baseline Environment

Shared goal:
- bring up the testbed and verify the shared network view

Shared tasks:
- validate Mininet startup and teardown
- validate OVS connectivity and port numbering
- verify Docker or local services start cleanly
- confirm YAML configuration is consistent

Shared acceptance criteria:
- baseline topology starts cleanly
- baseline connectivity is repeatable
- outputs can be reproduced on demand

Handoff notes:
- keep the baseline environment stable before adding visibility policies

## Milestone 2 - Static Client-Specific Web Visibility

Shared goal:
- confirm different clients see different HTTP views without changing the
  physical network

Shared tasks:
- run the static visibility validation script
- verify trusted, unknown, and suspicious web views
- confirm the controller logs support debugging

Shared acceptance criteria:
- trusted, unknown, and suspicious results are observable and reproducible
- the static web policy matches the documentation

Handoff notes:
- preserve clear client/service labels for future workflow parsing

## Milestone 3 - Adaptive Web Reconnaissance Workflow

Shared goal:
- connect the engine outputs to the web workflow automation

Shared tasks:
- ensure controller logs are parseable by the experiment framework
- ensure workflow runs can be repeated cleanly
- keep raw outputs and logs organized under `data/`

Shared acceptance criteria:
- experiment runs can parse the controller output
- round-based outputs are reproducible

Handoff notes:
- coordinate log formats before expanding the workflow

## Milestone 4 - Progressive Web Visibility Distortion

Shared goal:
- support policy transitions driven by reconnaissance signals

Shared tasks:
- confirm score inputs are visible in logs
- validate that policy changes and experiment rounds align
- keep integration tests stable while policies change

Shared acceptance criteria:
- policy transitions can be observed from both controller and experiment logs

Handoff notes:
- keep transitions explainable so later evaluation stays interpretable

## Milestone 5 - Attacker Web-Map Construction

Shared goal:
- compare the inferred attacker web-map against the known web surface

Shared tasks:
- share ground-truth service labels
- validate map reconstruction inputs and outputs
- keep artifacts reproducible

Shared acceptance criteria:
- the reconstructed map can be compared to the expected web surface

Handoff notes:
- keep ground truth and observed outputs separate

## Milestone 6 - Web Reconnaissance Utility Evaluation

Shared goal:
- support reproducible evaluation runs and paper-ready artifacts

Shared tasks:
- execute experiments consistently
- verify cleanup and repeatability
- support integration testing for repeated runs

Shared acceptance criteria:
- evaluation runs are reproducible
- artifacts are suitable for tables, figures, and paper writing

Handoff notes:
- align cleanup and run order before scaling experiments
