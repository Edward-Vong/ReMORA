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
- static client-specific visibility
- visible, hidden, and deceptive forwarding
- decoy and canary redirection
- progressive visibility distortion
- reconnaissance scoring
- policy transitions
- controller logs needed for evaluation

Primary research question:

How does ReMORA change what each client can discover without changing the real
network?

Expected deliverables:

- Baseline forwarding remains working.
- Static visibility works for trusted, unknown, and suspicious clients.
- Hidden services behave as filtered or dropped.
- Suspicious clients can be redirected to decoys and canaries.
- Progressive trust or profile updates work using simple heuristic scoring.
- The controller remains lightweight and delegates logic to managers.
- Visibility decisions are logged clearly enough for experiments.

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
- adaptive reconnaissance workflow
- attacker network map construction
- reconnaissance utility metrics
- experiment output formatting
- graphs and tables for results

Primary research question:

Does ReMORA reduce the reconnaissance utility of attacker-generated network
maps?

Expected deliverables:

- Baseline experiment runner.
- Static visibility experiment runner.
- Adaptive reconnaissance workflow:
  - host discovery
  - service discovery
  - service identification
  - banner verification
  - web enumeration
  - repeated verification
- Network-map builder that merges observations across rounds.
- Metrics for:
  - network map accuracy
  - network completeness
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

## Implementation Phases

### Phase 1 - Baseline Environment

Goal: establish the shared SDN testbed.

Member 1 primary focus:

- Verify controller startup.
- Verify baseline forwarding.
- Finish FlowManager foundation.
- Preserve learning-switch behavior.

Member 2 primary focus:

- Verify baseline experiment scripts.
- Build baseline scanner automation.
- Save baseline outputs.

Shared work:

- Verify Mininet topology.
- Verify Open vSwitch.
- Verify Docker and services.
- Verify YAML configuration.

Acceptance criteria:

- Controller starts successfully.
- Topology starts successfully.
- All clients can perform baseline connectivity checks.
- All clients observe the same services in baseline mode.
- Baseline scan outputs are saved.

Possible extensions:

- Improve startup scripts.
- Add better logging.
- Add cleaner baseline output formatting.

### Phase 2 - Static Client-Specific Visibility

Goal: different clients observe different service views.

Member 1 primary focus:

- Implement trusted, unknown, and suspicious policies.
- Implement visible, hidden, decoy, and canary forwarding behavior.
- Ensure the physical network does not change.

Member 2 primary focus:

- Build the static visibility experiment runner.
- Compare baseline versus static visibility.
- Validate service discovery differences.

Acceptance criteria:

- Trusted clients see real services.
- Unknown clients see a restricted view.
- Suspicious clients see decoys or canaries where configured.
- Experiment output proves the views differ by client.

Possible extensions:

- Add more service types.
- Add clearer visibility-policy validation.
- Add better comparison reports.

### Phase 3 - Adaptive Reconnaissance Workflow

Goal: implement the attacker workflow used for evaluation.

Member 1 primary focus:

- Add controller logging needed by experiments.
- Support debugging visibility decisions.
- Make small controller improvements if needed.

Member 2 primary focus:

- Implement host discovery.
- Implement service discovery.
- Implement service identification.
- Implement banner verification.
- Implement web enumeration.
- Implement repeated verification.

Acceptance criteria:

- Adaptive workflow runs automatically.
- Multiple reconnaissance rounds complete.
- Outputs are saved by round.
- Outputs are usable for attacker network-map construction.

Possible extensions:

- Add additional reconnaissance tools.
- Improve scan parsing.
- Add configurable scan profiles.
- Add more realistic timing.

### Phase 4 - Progressive Visibility Distortion

Goal: adjust client visibility based on observed reconnaissance behavior.

Member 1 primary focus:

- Implement reconnaissance scoring.
- Implement progressive trust or profile updates.
- Implement dynamic visibility changes.

Member 2 primary focus:

- Run the adaptive workflow under progressive visibility.
- Validate that policy transitions affect observed results.
- Collect experiment data.

Acceptance criteria:

- Reconnaissance behavior changes a client profile.
- Profile changes alter the visible service map.
- Logs show why a profile transition occurred.
- Experiments capture before and after visibility changes.

Possible extensions:

- Tune scoring thresholds.
- Add additional behavior signals.
- Add cooldown or reset behavior.
- Add a highly_suspicious or blocked state.

### Phase 5 - Attacker Network Map Construction

Goal: construct the attacker-inferred network map from reconnaissance
observations.

Member 1 primary focus:

- Ensure controller and visibility decisions are logged clearly.
- Export any ground-truth information needed for evaluation.

Member 2 primary focus:

- Merge observations across reconnaissance rounds.
- Resolve conflicting observations.
- Produce attacker network maps.
- Compare inferred maps against expected or ground-truth maps.

Acceptance criteria:

- A `network_map.json` file is produced.
- The inferred map includes hosts, ports, services, banners, and decoy or
  canary observations where available.
- The inferred map can be compared against ground truth.

Possible extensions:

- Add confidence scores.
- Add inconsistency tracking.
- Add visual map output.

### Phase 6 - Reconnaissance Utility Evaluation

Goal: quantify ReMORA's impact on reconnaissance utility and legitimate access.

Member 1 primary focus:

- Measure controller performance.
- Measure rule-installation latency if possible.
- Help with integration testing and debugging.

Member 2 primary focus:

- Compute reconnaissance utility metrics:
  - network map accuracy
  - network completeness
  - attacker confidence
  - map reuse
  - map transferability
  - probe waste
  - decoy engagement
  - legitimate-user success
- Generate CSV or JSON summaries.
- Generate figures and tables.

Acceptance criteria:

- Baseline, static visibility, deceptive visibility, and progressive ReMORA can
  be compared.
- Metrics are generated reproducibly.
- Results can be used directly in the paper.

Possible extensions:

- Add additional plots.
- Add statistical summaries.
- Add larger topology experiments.

## Weekly Schedule

Suggested milestones only. The schedule is flexible, not a strict restriction.

| Week | Project Goal | Member 1 Primary Focus | Member 2 Primary Focus | Shared / Collaborative Opportunities | Acceptance Check |
| --- | --- | --- | --- | --- | --- |
| Week 1 | Baseline environment and FlowManager foundation | Verify controller startup, baseline forwarding, and flow helpers | Build baseline runner and scanner automation | Mininet, OVS, Docker/services, YAML validation | Controller and topology start; baseline outputs save |
| Week 2 | Static client-specific visibility | Implement trusted, unknown, and suspicious policies | Build static visibility runner and comparisons | Review service views and logging | Clients see different views in static mode |
| Week 3 | Adaptive reconnaissance workflow | Add controller logs for experiments | Implement discovery, identification, verification, and enumeration rounds | Tune workflows and scan parsing | Automatic workflow produces round-based outputs |
| Week 4 | Progressive visibility distortion | Add scoring and policy transitions | Run workflow under progressive visibility | Compare before/after behavior | Logs explain profile transitions |
| Week 5 | Attacker network-map construction and metrics | Export ground-truth context and logs | Merge observations and build network maps | Validate map reconstruction against services | `network_map.json` and metrics outputs exist |
| Week 6 | Evaluation, figures, integration testing, and paper-ready results | Measure controller and rule-installation overhead | Generate metrics, summaries, and figures | Interpret results and refine experiments | Reproducible evaluation artifacts are ready |

## Integration Points

Member 1 should expose:

- visibility policy behavior
- flow installation behavior
- logs showing client profile and action taken
- ground-truth service or policy information when needed

Member 2 should consume:

- scan outputs
- controller logs
- service logs
- decoy and canary logs
- ground-truth service map

Member 2 should output:

- reconstructed attacker maps
- `metrics.json`
- summary CSV files
- optional plots

## Contribution Flexibility

These milestones represent the minimum expected implementation. Contributors
are encouraged to extend their primary area or propose additional features,
experiments, and improvements that strengthen the research objectives,
provided they coordinate major architectural changes.

