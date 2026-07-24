# ReMORA Ubuntu Validation Report — 2026-07-22

This report records one functional validation session. It supports software and
testbed-readiness claims; it is not the repeated-trial dataset required for the
paper's final statistical claims.

## Reproducibility record

| Item | Observed value |
|---|---|
| Host arrangement | WSL 2 on Windows |
| Distribution | Ubuntu 24.04.4 LTS |
| Kernel | 6.18.33.2-microsoft-standard-WSL2 |
| Python | 3.12.3 |
| pytest | 7.4.4 |
| Mininet | 2.3.0 |
| Open vSwitch | 3.3.4-0ubuntu0.24.04.2 |
| Ryu | 4.34 |
| Eventlet | 0.40.3 |
| dnspython | 2.8.0 |
| setuptools | 67.6.1 |
| Git commit tested | `56ce7350b934c60a45c587e9ad7355315004419e` plus documented working-tree changes |

WSL 2 and Ubuntu were installed during this session. Open vSwitch was enabled
under systemd. Mininet's built-in two-host `pingall` received 2/2 packets (0%
loss) and completed in 1.008 seconds.

Ryu 4.34 does not install with current setuptools because its setup script uses
the removed `easy_install.get_script_args` API. Pinning setuptools 67.6.1
allowed installation. At runtime, Ryu expects the removed
`eventlet.wsgi.ALREADY_HANDLED` symbol, while the old Eventlet release that
contains it cannot run on Python 3.12 because it imports `imp`. The repository's
`scripts/ryu_manager_compat.py` restores that sentinel before loading Ryu, which
allows Ryu 4.34 and Eventlet 0.40.3 to run together without modifying installed
packages.

## Validation results

| Check | Result | Evidence |
|---|---:|---|
| Full unit/contract suite | 210/210 passed | 5.88 s; max RSS 38,544 KiB |
| Open vSwitch service | active | `systemctl is-active openvswitch-switch` |
| Mininet base networking | passed | 2/2 packets, 0% loss |
| Controller startup | passed | Ryu loaded `RemoraController` and `OFPHandler`; port 6633 listened |
| Legacy static visibility | 7/7 scenarios passed, plus service precheck | `data/static_visibility/static_visibility_validation_legacy.json` |
| Methodology static visibility | 12/12 scenarios passed, plus service precheck | `data/static_visibility/static_visibility_validation_methodology.json` |
| Adaptive passive smoke | passed | 7 written, 7 ingested, 7 calibration/debug/timeline records |
| Adaptive enforcing smoke | passed | 7 written, 7 ingested, 6 adapter invocations applied, 1 no-action fallback |

Pytest was run with its temporary directory under Ubuntu `/tmp`. The repository
default `.pytest_tmp` is on the Windows-mounted filesystem and its Windows ACL
caused 56 setup errors during an initial run; 154 tests passed even in that
failed run. Moving only temporary state to Ubuntu storage eliminated every
error. This is a WSL mount-permission artifact, not an application failure.

## Static visibility observations

The successful legacy run demonstrated the expected client-specific surfaces:

- trusted reached real web and real database services;
- unknown reached real web but the real database connection failed as expected;
- suspicious received decoy web and decoy database content and could reach the
  admin canary;
- the live flow dump contained explicit ARP drops, directed forwarding rules,
  and a controller catch-all rule.

The methodology run reproduced the same mechanisms under the `normal`,
`low_risk`, `restricted`, `high_risk`, and `deceptive` labels. All 12 expected
outcomes passed.

One retained negative trial launched the controller as a transient systemd
unit. Mininet startup stopped that unit, the switch reported no flows, and the
legacy experiment failed 6/7 policy scenarios while its local service precheck
passed. Rerunning with a detached controller verified on TCP port 6633 produced
the successful result above. This trial is useful evidence that controller
reachability must be a precondition and recorded in every repetition.

## Adaptive observations

| Measurement | Passive | Enforcing |
|---|---:|---:|
| Requests issued | 7 | 7 |
| HTTP observations written/ingested | 7/7 | 7/7 |
| Final risk | 79.05 | 70.67 |
| Final profile | deceptive | high_risk |
| Adapter invocations | 0 | 6 |
| Enforcement applied | 0 | 6 |
| Fallbacks | 0 | 1 (`no visibility actions`) |
| Missing artifact stages/warnings | 0/0 | 0/0 |

Both runs detected non-zero directory-enumeration, HEAD/OPTIONS, 404-ratio,
robots, sensitive-path, user-agent, and repeated-verification features. Passive
mode recorded plans but performed no adaptive enforcement. Enforcing mode
reported applied actions for six decisions and planned `hide:admin`,
`deceive:sensitive`, and `deceive:unknown_paths` actions.

The different final risks must not be interpreted as a mode effect from this
single session. The enforcing run's first response was already decoy content,
and the two runs had different observed 404 ratios (0.333 versus 0.857). The
testbed must be reset, initial identity/surface controlled, and trials repeated
before comparing risk trajectories.

## Claims supported now

- ReMORA's Python implementation passes its complete automated suite on Ubuntu
  24.04/Python 3.12.
- The documented Mininet/Open vSwitch testbed runs under WSL 2.
- Static policies produce client-specific real, blocked, decoy, and canary
  outcomes in the live testbed.
- The bounded HTTP sequence is observed and transformed into risk, policy,
  calibration, decision, and timeline artifacts.
- Passive mode does not invoke adaptive enforcement.
- In the enforcing smoke run, the adapter reported six concrete applications.

## Claims not yet supported

- reconnaissance reduction, map accuracy improvement, or time-to-map effects;
- statistical superiority of adaptive enforcement over static or passive modes;
- false-positive rate or legitimate-user impact beyond the scripted checks;
- production performance, non-HTTP coverage, portability beyond this WSL 2
  host, or persistence under adversarial adaptation;
- network-effect attribution for every adaptive action. The smoke summary
  records adapter success, but all seven HTTP requests still completed and a
  before/after per-request flow-and-response trace was not captured.

## Required final data collection

Run at least 30 independent repetitions per condition. Randomize condition
order and clean Mininet/OVS state between trials. Add a controller-port precheck,
capture flow dumps before and after every policy transition, and preserve the
response visible to the designated client. Hold the topology, build, request
sequence, identity assignment, and seed constant except for the declared
factor.

The primary paper table should report map accuracy, surface completeness,
false-surface rate, time to useful map, map reuse, and cross-client
transferability by condition. Report medians and interquartile ranges for
latencies, 95% confidence intervals, effect sizes, the selected significance
test, failed-trial counts, and exact exclusion rules. Add legitimate-client
success and controller/enforcement latency as safety and overhead outcomes.

## Suggested paper language

**Implementation result.** “On Ubuntu 24.04 under WSL 2, the implementation
passed all 210 automated tests. The live Mininet/Open vSwitch testbed reproduced
all seven legacy and all twelve methodology-aligned static visibility outcomes.”

**Adaptive smoke result.** “A bounded seven-request HTTP sequence produced
seven synchronized observation, calibration, decision, and timeline records in
both adaptive modes. Passive mode invoked no adaptive enforcement. In the
enforcing smoke trial, the adapter reported six applied actions and one
no-action fallback.”

**Limitation.** “These functional trials establish implementation readiness,
not efficacy. Repeated randomized trials with per-transition network evidence
are required before drawing conclusions about reconnaissance utility or
legitimate-user impact.”

