# Architecture Invariants

## Architecture Goal

ReMORA is an adaptive visibility framework.

The current implementation is adaptive web reconnaissance.

Future support may include network reconnaissance.

The current refactor should be web-first but extension-safe.

## Core Pipeline

Conceptual pipeline:

```text
Controller -> FeatureExtractor -> RiskEngine -> PolicyEngine -> VisibilityEngine -> VisibilityAdapter
```

Current implementation:

```text
Controller -> WebFeatureExtractor -> RiskEngine -> PolicyEngine -> VisibilityEngine -> HTTPVisibilityAdapter
```

Future network support:

```text
Controller -> NetworkFeatureExtractor -> RiskEngine -> PolicyEngine -> VisibilityEngine -> NetworkVisibilityAdapter
```

## Module Responsibilities

### Controller

- Orchestrates the pipeline only.
- Must not contain feature extraction logic.
- Must not contain risk scoring logic.
- Must not contain HTTP-specific reconnaissance rules.

### WebFeatureExtractor

- Owns all HTTP-specific feature extraction.
- May inspect URLs, paths, headers, methods, status codes, User-Agent, robots.txt requests, 404 ratios, Gobuster/ffuf-like behavior.
- Outputs a normalized feature set.
- May maintain per-client in-memory observation history.
- Extractor state must remain isolated per client.
- Duplicate observations should not be double-counted.
- Benign repeated requests should not cause features to climb indefinitely.
- `continued_probing` must only increase after explicit deceptive/canary response metadata.
- `ratio404` must be based on observed response metadata, not inferred from planned visibility actions.
- Feature extraction must not mutate `ClientState` risk score or policy.
- Feature values must remain clamped to `0.0-1.0`.

### RiskEngine

- Receives only normalized features and client state.
- Outputs a numeric risk score from 0 to 100.
- Must not depend on HTTP concepts such as URLs, 404s, robots.txt, HTTP methods, Gobuster, ffuf, or User-Agent.

#### Risk-weighting contract

- RiskEngine consumes `NormalizedFeatureSet` only.
- Feature values are normalized to `0.0-1.0` before scoring.
- Each configured feature is multiplied by its feature-specific weight.
- Behavior and temporal scores are combined using outer group weights.
- Unknown features are ignored unless explicitly configured.
- Missing known features contribute `0.0`.
- The final risk score is clamped to `0-100`.

Default weights:

- Behavior features:
  - `sensitive_path: 0.30`
  - `directory_enum: 0.25`
  - `robots: 0.05`
  - `head_options: 0.10`
  - `user_agent: 0.10`
  - `ratio404: 0.20`
- Temporal features:
  - `repeated_verification: 0.60`
  - `continued_probing: 0.40`
- Group weights:
  - `behavior: 0.80`
  - `temporal: 0.20`
  - `context: 0.00`

### Risk decay and recovery

- Passive risk decay and policy recovery are separate from feature extraction.
- Decay stays passive until adaptive enforcement is explicitly enabled.
- Recovery timing may be compressed for experiments, but timing values must remain explicit and configurable.

### PolicyEngine

- Receives risk score and client state.
- Outputs a policy level.
- Must not know HTTP implementation details.
- Must not directly modify responses.

### VisibilityEngine

- Maps policy levels to abstract visibility actions.
- Actions include hide, delay, deceive, and canary.
- Must not hard-code HTTP responses such as 404, 200, or redirects as the core concept.

### OpenFlowVisibilityAdapter

- Translates abstract `VisibilityAction` objects into OpenFlow-oriented enforcement plans.
- Logical targets must be resolved through `ServiceManager` or an injected resolver.
- Must not compute risk or select policy.
- Must not mutate `ClientState`.
- Controller integration should call the adapter only after feature extraction, risk scoring, policy selection, and visibility planning.

### HTTPVisibilityAdapter

- Translates abstract visibility actions into HTTP behavior.
- hide may become 404.
- delay may become delayed 404.
- deceive may become fake 200 or fake 403.
- canary may become redirect/map to canary page.
- This is the only module, besides WebFeatureExtractor, allowed to know HTTP response behavior.

### HTTP observation collection

- The ReMORA prototype collects HTTP-layer observations from instrumented Mininet web services.
- The controller does not parse HTTP payloads directly.
- The prototype does not use an HTTP proxy.

## Data Contracts

### ReconObservation

- client_id
- timestamp
- protocol
- raw event metadata

### NormalizedFeatureSet

- client_id
- timestamp
- extractor_name
- behavior features
- temporal features
- optional context features
- all feature values normalized to 0.0-1.0

### RiskDecision

- client_id
- risk_score
- contributing_features
- timestamp

### PolicyDecision

- client_id
- previous_policy
- selected_policy
- reason
- timestamp

### VisibilityAction

- client_id
- action_type
- target_resource
- parameters
- timestamp

## Policy Levels

Use these policy levels:

- normal
- low_risk
- restricted
- high_risk
- deceptive

Do not use canary as a policy level.

Canary is a visibility action.

## Design Invariants

- The physical infrastructure must not change during visibility manipulation.
- Visibility changes must be client-specific.
- Every client must maintain independent risk and policy state.
- Visibility decisions for one client must not affect another client.
- Risk must be computed from observable behavior only.
- The controller must remain orchestration-only.
- `ClientState` stores only current runtime state.
- Timeline history belongs to calibration bookkeeping, not `ClientState`.
- Protocol-specific logic belongs only in feature extractors and visibility adapters.
- RiskEngine must consume normalized features, not raw HTTP requests.
- PolicyEngine must consume risk score and client state, not HTTP details.
- VisibilityEngine must output abstract actions, not protocol-specific responses.
- HTTP-specific response behavior belongs in HTTPVisibilityAdapter.
- Network reconnaissance support should require adding NetworkFeatureExtractor and NetworkVisibilityAdapter, not rewriting RiskEngine or PolicyEngine.

Before modifying any core module, verify the change does not violate these invariants.

## Refactoring Rules for Codex

When adding new behavior:

- Put protocol-specific observation logic in a FeatureExtractor.
- Put protocol-specific response/enforcement logic in a VisibilityAdapter.
- Put scoring logic in RiskEngine.
- Put threshold/policy transition logic in PolicyEngine.
- Put action selection logic in VisibilityEngine.
- Keep Controller as glue code only.

## Non-Goals for Current Refactor

- Do not implement network reconnaissance yet.
- Do not implement SSH/database/API reconnaissance yet.
- Do not introduce machine learning.
- Do not replace the current experiment workflow.
- Do not change the meaning of baseline, static visibility, or progressive visibility experiments.
