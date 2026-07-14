# Group Member 2 Milestones

Primary ownership: evaluation framework, adaptive web reconnaissance workflow,
and attacker web-map construction.

## Summer Scope

- web reconnaissance only

## Future Work Scope

- SSH, database, and admin references may remain dormant in the repository
- they are not the current evaluation priority
- future SSH, database, and admin evaluation begins only after the web
  workflow and map study is complete

## Milestone 1 - Baseline Environment

Goal:
- verify that the baseline environment is reproducible before any web
  visibility changes

Primary files/directories:
- `experiments/`
- `topology/basic_topology.py`
- `scripts/`
- `data/`

Tasks:
- verify baseline startup and cleanup
- confirm the shared network view from the experiment side
- save baseline outputs reproducibly

Acceptance criteria:
- baseline validation runs repeatably
- outputs are written under `data/`

Dependencies on Group Member 1:
- controller, services, and YAML policy must be stable first

What not to work on:
- progressive visibility logic
- controller policy decisions
- recon scoring

Handoff notes:
- keep baseline output formatting stable for later comparisons

## Milestone 2 - Static Client-Specific Web Visibility

Goal:
- validate that different clients observe different HTTP views

Primary files/directories:
- `experiments/static_visibility.py`
- `experiments/common/`
- `data/`

Tasks:
- run trusted, unknown, and suspicious client checks
- confirm the public web view, hidden web view, and deceptive web view
- keep the validation script reproducible

Acceptance criteria:
- trusted clients reach real web services
- unknown clients see the reduced public web view
- suspicious clients reach decoy web services where configured

Dependencies on Group Member 1:
- the controller must enforce the correct static policies

What not to work on:
- adaptive reconnaissance automation
- map reconstruction
- scoring or profile transitions

Handoff notes:
- preserve clear pass/fail output for each client and web target

## Milestone 3 - Adaptive Web Reconnaissance Workflow

Goal:
- automate a realistic web reconnaissance workflow that mirrors attacker
  behavior

Primary files/directories:
- `experiments/`
- `experiments/common/`
- `data/maps/`
- `data/metrics/`

Tasks:
- implement host discovery
- implement HTTP service discovery
- implement HTTP banner and header inspection
- implement status-code behavior checks
- implement directory and file enumeration
- implement robots.txt enumeration
- implement hostname or virtual-host discovery
- implement endpoint discovery
- implement technology fingerprinting
- implement repeated verification
- keep tools such as Nmap, Gobuster, ffuf, curl, and nc as workflow
  instantiations

Acceptance criteria:
- the workflow runs automatically
- outputs are saved per round
- the workflow can be repeated reliably

Dependencies on Group Member 1:
- controller logs and policy actions must stay stable and parseable

What not to work on:
- reconnaissance scoring
- policy transitions
- evaluation figures

Handoff notes:
- save raw outputs so later map reconstruction can compare rounds

## Milestone 4 - Progressive Web Visibility Distortion

Goal:
- run the adaptive web workflow under simple heuristic policy transitions

Primary files/directories:
- `experiments/`
- `data/`
- `data/metrics/`

Tasks:
- collect web reconnaissance signals
- compare behavior before and after visibility changes
- capture round-by-round outputs under progressive policies

Acceptance criteria:
- the workflow changes behavior when visibility changes
- the resulting outputs show the progression clearly

Dependencies on Group Member 1:
- scoring and policy transition logic must exist

What not to work on:
- full reconstruction of the attacker web-map
- statistical analysis
- final paper figures

Handoff notes:
- keep the experiment output structured so future metrics code can reuse it

## Milestone 5 - Attacker Web-Map Construction

Goal:
- construct the attacker-inferred web-map from the reconnaissance outputs

Primary files/directories:
- `experiments/`
- `data/maps/`
- `data/metrics/`

Tasks:
- merge observations across rounds
- resolve conflicting observations
- produce attacker web-map outputs
- compare inferred maps against ground truth

Acceptance criteria:
- a `network_map.json` or equivalent web-map artifact is produced
- the inferred map includes HTTP hosts, ports, headers, banners, and
  decoy/canary observations where available

Dependencies on Group Member 1:
- service labels and logging must remain stable

What not to work on:
- controller implementation details
- new visibility rules
- service topology changes

Handoff notes:
- preserve raw and merged map artifacts for later evaluation

## Milestone 6 - Web Reconnaissance Utility Evaluation

Goal:
- quantify how much the web reconnaissance map quality changes under ReMORA

Primary files/directories:
- `experiments/`
- `data/metrics/`
- `data/maps/`
- `scripts/`

Tasks:
- compute web map accuracy
- compute web map completeness
- compute attacker confidence
- compute map reuse
- compute map transferability
- compute probe waste
- compute decoy engagement
- compute legitimate-user success
- generate CSV or JSON summaries
- generate figures and tables

Acceptance criteria:
- baseline, static visibility, deceptive visibility, and progressive web
  experiments can be compared
- metrics are generated reproducibly

Dependencies on Group Member 1:
- controller logs and rule-install timing must be available

What not to work on:
- controller policy logic
- YAML policy design
- new service types

Handoff notes:
- keep metric outputs reproducible and easy to cite in the paper
