# ReMORA Corrected Experimental Methodology (v2)

## Status and relationship to the earlier campaign

This document replaces the confirmatory interpretation of the original
single-resource experiment. The completed 90-trial campaign is retained as
implementation-validation evidence: it verifies policy transitions, OpenFlow
enforcement, deception delivery, artifact capture, and legitimate root-page
access. It must not be used as broad inferential evidence of reconnaissance
resistance because its primary map outcome had one ground-truth resource and
its repetitions were deterministic technical repeats.

No v2 efficacy results exist until fresh v2 trials are collected. Pilot and v1
data may not be pooled with v2 confirmatory data.

## Alignment with ReMORA-4

The v2 methodology implements the separation required by `ReMORA-4.pdf`:

- the attacker workflow sees only client-visible HTTP responses;
- attacker logic is identical across experimental conditions;
- the attacker revisits earlier findings and adapts later probes to visible
  links, response status, content fingerprints, and consistency;
- the defender observes HTTP behavior and maintains independent client state;
- evaluator-only real/decoy/canary labels are stored outside the attacker map;
- physical topology remains fixed within a block while the visible web
  representation may change.

## Research questions and hypotheses

**RQ1.** Does progressive visibility reduce the correctness of an adaptive
scanner's final inferred web map relative to shared baseline and static
visibility?

**H1.** Progressive visibility reduces endpoint recall, endpoint F1, and final
map Jaccard similarity relative to the shared baseline.

**H2.** Progressive visibility increases false-discovery rate, map churn, and
revisit invalidation relative to the shared baseline.

**H3.** Progressive visibility reduces map reuse relative to static visibility
after controlling for scanner strategy, topology family, and request rate.

**H4.** Legitimate success under progressive visibility is non-inferior to the
shared baseline using a five-percentage-point margin.

Static visibility is a mechanistic comparator. Client-specific static profiles
must be reported separately; they may not be collapsed into an interpolated
median without showing the underlying client distributions.

## Experimental unit and factorial design

The experimental unit is an independently generated scenario block, not a
repeated execution of an identical script. Each block fixes one generated web
environment and evaluates all three conditions in randomized order:

1. shared baseline;
2. static client-specific visibility;
3. progressive adaptive visibility.

The design crosses:

- four topology/application families: small site, API-heavy, admin-heavy, and
  content-heavy;
- four attacker strategies: breadth-first, metadata-first, sensitive-first,
  and revisit-heavy;
- three request rates: 1, 3, and 8 requests per second;
- two independently generated blocks per factorial cell.

This produces 96 independent blocks and 288 condition trials. Every block uses
a separately seeded resource composition. Condition order is randomized within
each block. Execution host (WSL or VM) is recorded and included as a random or
stratification effect; it is not embedded in runtime configuration.

## Multi-resource ground truth

Each scenario samples 18–30 HTTP resources from a versioned pool of public,
metadata, application, API, and sensitive endpoints, then adds any parent paths
made reachable by hierarchical routes. The resulting frozen ground truth has
19–34 reachable real paths in the current design. Decoy resources
are generated separately and may overlap semantically without being labeled in
the scanner response. The complete evaluator ground truth is frozen before the
block begins and is never exposed to the attacker workflow.

The unit of map evaluation is an endpoint path, not merely one host root. This
provides enough resolution for precision, recall, F1, false-discovery rate, and
Jaccard similarity to take non-binary values.

## Attacker workflow

The same condition-blind adaptive scanner operates in every trial. It begins
with `/`, `/robots.txt`, and `/sitemap.xml`, follows visible links, probes paths
according to its assigned strategy, revisits prior findings, and stops at a
fixed request budget. Its decisions may use only:

- requested path and HTTP method;
- response status;
- response headers and content fingerprint;
- visible links and forms;
- timing and consistency of its own prior observations.

It may not access condition, risk score, policy state, service role, controller
logs, OpenFlow rules, or evaluator response-source labels. Alternative frozen
Gobuster and ffuf profiles may be substituted as separate scanner levels, but
their versions, wordlists, rate limits, and command lines must be preregistered.

## Legitimate workload

Every round interleaves one of four legitimate workloads: normal browsing,
authentication, API access, and mixed navigation including ordinary 404s.
These workloads use browser-like or application-specific identifiers and are
executed by clients whose histories are independent of scanner clients.

Primary usability outcomes are legitimate request success and false-visibility
event rate. Latency and throughput are secondary. A zero observed event count
must be reported with a binomial confidence bound; it must not be described as
proof that false positives are impossible.

## Outcomes

Primary security outcomes:

- endpoint precision;
- endpoint recall;
- endpoint F1;
- false-discovery rate;
- final-map Jaccard similarity;
- revisit invalidation rate.

Primary usability outcome:

- legitimate success, analyzed for non-inferiority with margin 0.05.

Secondary outcomes:

- decoy acceptance rate;
- map churn between adjacent rounds;
- time to 80% recall, with censoring;
- median and p95 response latency;
- throughput;
- controller decision time and flow-table size when performance claims are
  made.

`cumulative_discovery_recall` and `final_map_recall` are distinct. A resource
seen early but invalidated later remains a cumulative discovery but is not a
correct final-map entry.

## Statistical analysis

Raw distributions and block-level paired differences are primary. Use a mixed
effects model or blocked permutation analysis with condition as the principal
effect, scanner profile, topology family, and request rate as fixed effects,
and scenario block plus execution host as random/stratification effects.
Evaluate condition-by-scanner and condition-by-topology interactions.

Apply Holm correction only within preregistered hypothesis families rather
than across an expanding post-hoc collection of metrics. Report effect sizes,
95% confidence intervals, adjusted p-values, and the number of independent
scenario blocks. Deterministic technical reruns are reliability checks and do
not increase the inferential sample size.

Use survival methods for censored time-to-80%-recall. Analyze legitimate
success using a paired or cluster-aware non-inferiority interval. Report
client-stratified static results and a sensitivity analysis by execution host.

## Bias controls

- Freeze protocol, resource generator, scanner logic, wordlists, metrics, and
  exclusions after a pilot containing at least one block per topology family.
- Keep the scanner blind to condition and defender state.
- Generate scenario ground truth before condition order is revealed.
- Exclude trials only for preregistered infrastructure failures, with exclusion
  decisions made without viewing outcomes.
- Retain failed runs and checksums.
- Do not tune risk thresholds using confirmatory results.
- Do not pool v1 and v2 efficacy outcomes.

## Collection gate

Before v2 confirmatory collection:

1. provision every generated real and decoy endpoint in the isolated
   experimental service directories;
2. demonstrate that the adaptive scanner makes different next-probe decisions
   when visible evidence differs, without reading defender state;
3. verify at least ten distinct attainable values for recall/F1 across
   synthetic scoring tests;
4. run a 12-trial pilot spanning all topology families, scanner strategies,
   request rates, and both execution environments when available;
5. confirm legitimate workloads include browsing, authentication, API, and
   ordinary error behavior;
6. freeze code and configuration after resolving pilot failures;
7. generate the complete schedule and protocol hashes before collection.

Until this gate passes, v2 is an implemented design and scoring framework, not
a completed efficacy experiment.
