# ReMORA Team Roles

The responsibilities below describe primary ownership rather than exclusive
ownership. Each member is encouraged to improve any part of the project when
appropriate. If one member identifies useful improvements, additional
experiments, better architecture, or useful tooling outside of their primary
area, they are encouraged to propose or implement those changes. Ownership
exists to reduce duplication and merge conflicts, not to restrict contribution.

## Group Member 1 - ReMORA Engine

Primary responsibility: build and maintain the defense mechanism.

Primary focus areas:

- Ryu controller behavior
- `flow_manager.py`
- `trust_manager.py`
- `visibility_manager.py`
- `service_manager.py`
- `config/*.yaml`
- static client-specific web visibility
- visible, hidden, and deceptive web forwarding
- decoy and canary redirection for web targets
- progressive visibility distortion
- web reconnaissance scoring
- policy transitions
- controller logs needed for evaluation

Primary research question:

How does ReMORA change what each client can discover on the web surface
without changing the real network?

Scope split:

- Web reconnaissance now: engine, policy, flow enforcement, and web
  visibility distortion
- Future work starts here: SSH, database, and admin extensions once the web
  surface work is complete

Expected deliverables:

- Baseline forwarding remains working.
- Static web visibility works for trusted, unknown, and suspicious clients.
- Hidden web services behave as filtered or dropped.
- Suspicious clients can be redirected to decoy web targets.
- Progressive trust or profile updates work using simple heuristic scoring.
- The controller remains lightweight and delegates logic to managers.
- Visibility decisions are logged clearly enough for experiments.
- SSH, database, and admin references remain available as dormant future
  extensions.

## Group Member 2 - Evaluation Framework

Primary responsibility: build and maintain the attacker workflow, experiment
automation, and metrics.

Primary focus areas:

- `experiments/`
- `experiments/common/`
- `data/`
- `data/maps/`
- `data/metrics/`
- scanner automation
- adaptive web reconnaissance workflow
- attacker web-map construction
- web reconnaissance utility metrics
- experiment output formatting
- graphs and tables for results

Primary research question:

Does ReMORA reduce the reconnaissance utility of attacker-generated web
reconnaissance maps?

Scope split:

- Web reconnaissance now: adaptive workflow automation, web-map
  construction, and utility metrics
- Future work starts here: SSH, database, and admin workflow and evaluation
  once the web-focused experiments are finished

Expected deliverables:

- Baseline experiment runner.
- Static web visibility experiment runner.
- Adaptive web reconnaissance workflow:
  - host discovery
  - HTTP service discovery
  - HTTP header and banner inspection
  - status-code behavior checks
  - directory and file enumeration
  - robots.txt enumeration
  - virtual-host or hostname discovery
  - endpoint discovery
  - technology fingerprinting
  - repeated verification
- Web-map builder that merges observations across rounds.
- Metrics for:
  - web map accuracy
  - web map completeness
  - attacker confidence
  - map reuse
  - map transferability
  - probe waste
  - decoy engagement
  - legitimate-user success
- Outputs saved reproducibly under `data/`.

## Shared Responsibilities

Both members share:

- Mininet topology validation
- Docker and service setup
- YAML consistency
- integration testing
- experiment runs
- paper and results interpretation
- documentation updates
- deciding whether proposed extensions strengthen the research objective

## Integration Expectations

- Member 1 exposes stable policy decisions, flow installation behavior, and
  controller logs.
- Member 2 consumes those logs and produces experiment outputs, web-map
  reconstructions, and metrics.
- Both members coordinate on topology validation, integration testing, and
  experiment execution.

Milestone details live in `docs/milestones/`.
