# Group Member 1 Milestones

Primary ownership: ReMORA engine, policy, and OpenFlow enforcement.

## Summer Scope

- web reconnaissance only

## Future Work Scope

- SSH, database, and admin references may remain in YAML and code as dormant
  future extensions
- they are not the implementation priority here
- future SSH, database, and admin work begins only after the web scope is
  complete

## Milestone 1 - Baseline Environment

Goal:
- keep the baseline learning-switch path stable
- preserve the shared network view before visibility distortion starts

Primary files/directories:
- `src/controller.py`
- `src/flow_manager.py`
- `config/*.yaml`
- `topology/basic_topology.py`

Tasks:
- preserve learning-switch forwarding
- keep flow helpers for visible, hidden, and deceptive actions
- keep the YAML policy/config loaders stable
- support baseline controller startup and flow installation

Acceptance criteria:
- controller starts cleanly
- baseline forwarding works
- topology and services stay reachable in baseline mode

Dependencies on Group Member 2:
- baseline validation and experiment output must match the controller behavior

What not to work on:
- adaptive reconnaissance automation
- attacker web-map construction
- metrics and plotting

Handoff notes:
- keep logging simple and deterministic so later experiment parsing is stable

## Milestone 2 - Static Client-Specific Web Visibility

Goal:
- enforce trusted, unknown, and suspicious web views without changing the
  physical network

Primary files/directories:
- `src/controller.py`
- `src/flow_manager.py`
- `src/trust_manager.py`
- `src/visibility_manager.py`
- `src/service_manager.py`
- `config/*.yaml`

Tasks:
- map client trust levels to HTTP visibility policies
- implement visible, hidden, and deceptive web forwarding
- keep SSH, database, and admin entries dormant
- preserve baseline behavior when no policy is active

Acceptance criteria:
- trusted clients reach real web services
- unknown clients see the reduced public web view
- suspicious clients reach decoy web services where configured

Dependencies on Group Member 2:
- experiment runner must verify the web view differences
- output parsing depends on stable controller logs

What not to work on:
- adaptive web workflow automation
- attacker web-map reconstruction
- progressive scoring logic

Handoff notes:
- log the trust level, policy, service type, and chosen action for each web
  decision

## Milestone 3 - Adaptive Web Reconnaissance Support

Goal:
- provide controller and visibility logging needed by the web workflow

Primary files/directories:
- `src/controller.py`
- `src/flow_manager.py`
- `src/trust_manager.py`
- `src/visibility_manager.py`
- `src/service_manager.py`

Tasks:
- keep logs readable for HTTP discovery, headers, status codes, and endpoint
  checks
- preserve stable service labels for the workflow parser
- avoid adding a new scanner in the controller

Acceptance criteria:
- controller logs are sufficient for experiment parsing
- visibility decisions can be traced per client and per web target

Dependencies on Group Member 2:
- workflow automation needs predictable events and labels

What not to work on:
- scanner orchestration
- network-map reconstruction
- metric generation

Handoff notes:
- keep this as logging support only; let experiments own the workflow

## Milestone 4 - Progressive Web Visibility Distortion

Goal:
- adjust web visibility based on simple heuristic reconnaissance signals

Primary files/directories:
- `src/controller.py`
- `src/trust_manager.py`
- `src/visibility_manager.py`
- `src/flow_manager.py`
- `config/*.yaml`

Tasks:
- add or refine reconnaissance scoring inputs
- transition trust or visibility levels with simple rules
- keep the implementation rule-based and transparent

Acceptance criteria:
- repeated web reconnaissance changes the client profile
- policy transitions alter visible web services

Dependencies on Group Member 2:
- progressive workflow outputs must provide the scoring evidence

What not to work on:
- map merging
- comparison plots
- full evaluation metrics

Handoff notes:
- ensure transitions are explainable in logs, not hidden in code

## Milestone 5 - Attacker Web-Map Construction Support

Goal:
- expose enough ground truth and logging for attacker web-map reconstruction

Primary files/directories:
- `src/controller.py`
- `src/service_manager.py`
- `src/visibility_manager.py`
- `config/*.yaml`

Tasks:
- keep service and visibility labels stable
- expose the web service surface consistently
- support ground-truth lookup for the evaluation workflow

Acceptance criteria:
- the evaluation framework can reconstruct the observed web surface
- the controller logs remain consistent across runs

Dependencies on Group Member 2:
- map reconstruction consumes the service labels and experiment outputs

What not to work on:
- map reconstruction itself
- graph generation
- metrics aggregation

Handoff notes:
- the engine should remain lightweight and only expose stable truth data

## Milestone 6 - Web Reconnaissance Utility Evaluation Support

Goal:
- provide the controller-side signals needed for evaluation

Primary files/directories:
- `src/controller.py`
- `src/flow_manager.py`
- `config/*.yaml`

Tasks:
- preserve logs for rule installation and policy transitions
- keep controller behavior stable across repeated experiment runs
- expose any timing or overhead signals needed by the evaluation framework

Acceptance criteria:
- evaluation runs can collect controller-side evidence consistently
- the controller remains lightweight during repeated measurements

Dependencies on Group Member 2:
- metrics and figures depend on the emitted logs and repeated runs

What not to work on:
- summary statistics
- graphs
- paper figures

Handoff notes:
- keep the controller focused on visibility enforcement and observability only
