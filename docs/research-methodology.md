# ReMORA Experimental Methodology

## Evaluation Objective

The experiment evaluates whether ReMORA's client-specific adaptive visibility
reduces the operational value of iterative HTTP reconnaissance while
preserving legitimate access. Reconnaissance value is treated as a
multidimensional outcome. The study separately measures the correctness of the
scanner's final inferred map, the stability of that map over time, the reuse
value of previously observed resources, the acceptance of deceptive resources,
and the effect of visibility enforcement on legitimate traffic.

The evaluation uses the same condition-blind reconnaissance workflow in every
experimental condition. The scanner has access only to the HTTP information
visible to its assigned client and cannot read controller state, risk scores,
visibility profiles, OpenFlow rules, service identities, evaluator labels, or
ground truth. The defender likewise reacts only to observable HTTP behavior
and maintains risk independently for each client.

## Research Questions and Hypotheses

The study addresses four research questions:

1. Does progressive visibility reduce the correctness of an adaptive
   scanner's final inferred web map relative to shared baseline and static
   visibility?
2. Does progressive visibility reduce the temporal stability and reuse value
   of previously collected reconnaissance?
3. Do the effects vary across scanner strategies, scenario-resource labels,
   or request rates?
4. Does progressive visibility degrade legitimate-request success or latency?

The corresponding hypotheses are:

- **H1:** Progressive visibility reduces endpoint recall, endpoint F1, and
  final-map Jaccard similarity relative to the shared baseline.
- **H2:** Progressive visibility increases false-discovery rate, map churn,
  and revisit invalidation relative to the shared baseline.
- **H3:** Progressive visibility increases revisit invalidation and map churn
  relative to static visibility after accounting for scanner strategy,
  topology family, and request rate.
- **H4:** Legitimate-request success under progressive visibility is
  non-inferior to the shared baseline using a five-percentage-point margin.

Static visibility is included as a mechanistic comparator. This comparison
distinguishes the effect of presenting a fixed client-specific view from the
additional effect of modifying that view as reconnaissance evidence
accumulates.

## Experimental Design

The study uses a randomized complete-block design. The experimental unit is an
independently generated scenario block, not an individual HTTP request or a
repeated execution of an identical scenario. Each block defines one resource
composition, scanner strategy, request rate, and scenario seed. The same block
is then evaluated once under each of the three visibility conditions.

The factorial design crosses:

- four historical scenario-family labels: small site, API-heavy,
  administration-heavy, and content-heavy;
- four scanner strategies: breadth-first, metadata-first, sensitive-first,
  and revisit-heavy;
- three scanner request rates: 1, 3, and 8 requests per second; and
- two independently generated replications per factorial cell.

This design produces 96 independently generated blocks and 288 condition
trials. The family labels affect scenario seeds and resource composition but
do not provision different physical Mininet topologies; topology-interaction
claims are therefore outside the scope of the collected campaign. Condition
order is randomized within each block using a frozen master seed. Pairing the
three conditions within each block controls for scenario difficulty while
randomizing execution order reduces systematic order and carryover effects.

## Experimental Conditions

Each block is evaluated under the following conditions:

1. **Shared baseline visibility.** The scanner receives the unobscured shared
   application view. ReMORA's adaptive enforcement is disabled, and the
   condition serves as a positive control for scanner discovery.
2. **Static client-specific visibility.** The scanner receives a fixed
   client-specific visibility policy. The presented view may hide or replace
   resources, but the policy does not change in response to behavior during
   the trial. Observer identity alternates between the unknown and suspicious
   static profiles across blocks. Aggregate static results are therefore a
   balanced mixture and must also be reported separately by observer profile.
3. **Progressive adaptive visibility.** The controller observes the scanner's
   HTTP behavior, updates its client-specific risk state, and progressively
   changes the visibility policy as evidence accumulates.

The physical topology, generated real-resource set, generated decoy set,
scanner implementation, request budget, legitimate workload, and evaluator
logic remain fixed across the three trials in a block. Only the visibility
condition changes.

## Scenario and Ground-Truth Generation

Each block samples a multi-resource application from a versioned pool
containing public pages, metadata files, application routes, API endpoints,
and sensitive resources. The generator initially selects between 18 and 30
resources. It then adds any parent routes required to make hierarchical paths
reachable, producing a coherent multi-endpoint application rather than a
single-resource target.

A separate decoy-resource set is generated for the same block. The decoy set
contains both resources that overlap semantically with real routes and
resources that do not exist in the real application. The complete real and
decoy assignments are frozen before condition execution. Evaluator-only
ground-truth labels identify real, decoy, and canary responses but are never
included in the scanner's observations or inferred maps.

The endpoint path is the unit of map scoring. Using a multi-resource ground
truth allows precision, recall, F1, false-discovery rate, and Jaccard
similarity to vary continuously instead of collapsing into binary values.

## Reconnaissance Workflow

The same adaptive scanner operates in all three conditions. It begins with the
seed paths `/`, `/robots.txt`, and `/sitemap.xml` and selects subsequent probes
according to its assigned strategy. It may follow links exposed in visible
responses, prioritize resource classes, revisit earlier findings, and update
its inferred map as new evidence arrives.

Each trial is limited to 80 scanner requests. Twenty-five percent of the
request budget is reserved for revisiting previously observed resources. This
revisit component directly tests whether a resource discovered earlier
continues to return a consistent response. The scanner records a resource's
status, content fingerprint, visible links, timing, and inferred state, but it
does not receive the evaluator's response-source label.

The scanner strategies represent different reconnaissance behaviors:

- **Breadth-first:** prioritizes broad enumeration across the resource pool.
- **Metadata-first:** probes metadata and discovery files before expanding to
  linked resources.
- **Sensitive-first:** prioritizes administrative, configuration, backup, and
  other high-value paths.
- **Revisit-heavy:** places greater emphasis on verifying and reusing earlier
  findings.

Scanner logic, resource lists, request budgets, and inference rules are frozen
before campaign execution and remain identical across conditions.

## Legitimate Workload

Every trial includes a legitimate endpoint-availability workload executed by a
trusted client whose risk history is independent of the scanner. The workload
contains 16 GET requests covering:

- ordinary browsing of public pages;
- authentication-related and account paths;
- API-related paths; and
- mixed navigation containing both valid paths and an ordinary missing-page
  request.

A legitimate request is successful when the tested path receives an allowed
status for the trusted client without being routed to deceptive content. The
workload does not submit credentials, maintain authenticated sessions, validate
API payload semantics, or exercise non-GET application behavior. It therefore
measures endpoint availability, not complete functional correctness.

## Outcome Measures

### Final-Map Outcomes

Let \(T\) denote the set of ground-truth real resources and \(C\) the set of
resources claimed as reachable in the scanner's final map.

- **Endpoint precision:** \(|C \cap T| / |C|\)
- **Endpoint recall:** \(|C \cap T| / |T|\)
- **Endpoint F1:** the harmonic mean of endpoint precision and recall
- **False-discovery rate:** \(|C \setminus T| / |C|\)
- **Final-map Jaccard similarity:** \(|C \cap T| / |C \cup T|\)

These measures distinguish incorrect additions from missed real resources.
Cumulative discovery is not treated as equivalent to final-map correctness. A
resource observed early but invalidated later remains a cumulative discovery
but may no longer be a correct entry in the final map.

### Temporal and Deception Outcomes

- **Revisit invalidation rate:** the proportion of revisited resources whose
  later response signature differs from the signature recorded at initial
  discovery.
- **Map churn:** the mean Jaccard distance between scanner maps from adjacent
  observation rounds.
- **Decoy acceptance rate:** the proportion of evaluator-labeled decoy or
  canary responses that the scanner accepts as reachable resources.

Decoy acceptance is undefined when a trial presents no decoy response. Such
trials are recorded as missing rather than zero. Because decoy opportunities
are themselves condition-dependent, complete-case decoy comparisons are
exploratory and may be affected by post-treatment selection.

Revisit invalidation and map churn capture temporal reconnaissance utility.
They measure whether previously collected information remains stable enough
to be reused, independently of the final map's one-time accuracy.

### Operational Outcomes

- legitimate-request success;
- median and 95th-percentile curl transfer time;
- median and 95th-percentile Mininet command wall time;
- scanner requests divided by total trial duration; and
- total trial duration including setup.

The curl timing and command wall timing are reported separately. Requests
divided by duration is labeled a trial-amortized completion rate because the
recorded duration begins before controller and topology startup. It is not an
active-phase throughput or maximum-capacity benchmark.

## Experimental Procedure

Before collection, the protocol, master seed, scenario generator, complete
trial schedule, scanner logic, metric definitions, and infrastructure-failure
criteria are frozen. The named adaptive parameter profile is also pinned in
the protocol so a rerun cannot silently inherit a different repository
default. Each scheduled trial follows the same procedure:

1. Load the block's frozen real-resource and decoy-resource assignments.
2. Start the controller, Open vSwitch topology, and isolated real and deceptive
   HTTP services.
3. Verify controller connectivity and required service reachability.
4. Reset client risk and visibility state to prevent carryover from the prior
   condition.
5. Execute the assigned scanner strategy at the scheduled request rate.
6. Interleave the trusted-client legitimate workload.
7. Record all client-visible scanner observations and successive inferred maps.
8. Record evaluator-only response-source annotations separately.
9. Export the trial record, scored metrics, provisioning record, frozen
   protocol, controller log, and generated scanner maps.
10. Stop the isolated topology and services before beginning the next trial.

Infrastructure failures are identified from provisioning and controller
evidence rather than outcome values. Failed trials are retained with their
logs and may be rerun only under the preregistered failure rule. No trial is
excluded because its security or usability outcome is unfavorable.

The reusable experiment tooling targets standard Ubuntu installations with
Python, Ryu, Open vSwitch, and Mininet available through the environment.
Execution may occur in a conventional Ubuntu virtual machine or another
Ubuntu-compatible environment. Host-specific paths and launchers are recorded
only as run provenance and are not embedded in the experiment configuration.

## Statistical Analysis

The scenario block is the inferential unit. Individual requests within a trial
and the three condition trials within a block are not treated as independent
replicates. For each outcome, the analysis reports the condition-level
distribution, including sample size, mean, standard deviation, median,
interquartile range, minimum, and maximum, together with within-block paired
differences.

Primary condition comparisons are:

1. progressive adaptive visibility versus shared baseline; and
2. progressive adaptive visibility versus static client-specific visibility.

Because the security outcomes are bounded and may contain substantial ties at
zero or one, paired two-sided Wilcoxon signed-rank tests are used for the
primary block-level comparisons. Holm correction is applied within the
preregistered primary-outcome family. Statistical reporting includes the raw
and adjusted p-values, median and mean paired differences, interquartile range
of paired differences, the number of positive, negative, and tied blocks, and
a directional rank-based effect summary.

Condition-by-scanner and condition-by-request-rate heterogeneity may be
evaluated using a mixed-effects model or blocked permutation analysis with
scenario block as a random or blocking effect. Scenario-family labels may be
used for stratification but not interpreted as physical-topology effects.
Execution environment is recorded as provenance and included as a sensitivity
factor when data are collected on more than one host. Subgroup summaries are
exploratory unless their interaction test belongs to a preregistered family.

Legitimate-request success is analyzed as a block-clustered non-inferiority
outcome using a five-percentage-point margin. A zero observed failure count is
reported with an appropriate confidence bound and is not interpreted as proof
that the true failure probability is zero. Latency and completion-throughput
comparisons use the same paired block structure as the security outcomes.

## Bias Controls and Reproducibility

The methodology incorporates the following controls:

- condition-independent scanner logic;
- scanner blinding to condition, policy state, and evaluator labels;
- ground-truth generation before condition execution;
- randomized condition order within each block;
- identical scenarios and workloads across conditions within a block;
- independently seeded blocks rather than deterministic technical repeats;
- fixed request budgets and frozen metric definitions;
- outcome-blind infrastructure-failure criteria;
- retention of raw observations, maps, logs, and failed-run evidence;
- separation of scanner-visible data from evaluator annotations; and
- cryptographic hashes for the compiled research package.

Pilot data and results from the earlier single-resource design are not pooled
with the corrected campaign. The complete corrected campaign is archived as
raw trial records, a tidy trial-level table, exported scanner maps, frozen
methodology and configuration, analysis outputs, and an integrity manifest.
