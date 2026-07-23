# ReMORA Confirmatory Results — 2026-07-22

> **Reclassified as proof-of-concept validation.** The exact outcome values are
> structurally determined by a one-resource ground truth, fixed scanner
> sequence, and static client assignments. The p-values below describe
> repeatability in that controlled setup and must not be presented as broad
> evidence of scanner resistance. See `docs/research-methodology-v2.md` for the
> corrected multi-resource design.

## Dataset and integrity

The confirmatory campaign contains 90 valid trials arranged as 30 randomized
complete blocks (30 trials per condition). Conditions were randomized within
blocks and the reconnaissance client alternated between blocks. All scheduled
trials completed. The 540 recorded artifact hashes were independently checked;
no checksum mismatches were found. Pilot runs are excluded.

Raw trial evidence is under `data/runs/b01-*` through `data/runs/b30-*`.
The frozen schedule is `data/campaigns/research_campaign.json`, collection
status is `data/campaigns/collection_status.json`, and analysis outputs are in
`data/analysis/confirmatory/`.

## Main results

| Outcome (median) | Shared baseline | Static visibility | Progressive visibility |
|---|---:|---:|---:|
| Web-map accuracy | 1.000 | 0.500 | 0.000 |
| Web-surface completeness | 1.000 | 0.500 | 0.000 |
| Attacker confidence | 1.000 | 1.000 | 0.000 |
| Same-client map reuse | 1.000 | 1.000 | 0.000 |
| Cross-client transferability | 1.000 | 0.000 | 0.364 |
| Probe waste | 0.769 | 0.885 | 0.885 |
| Decoy engagement | 0.000 | 0.500 | 0.500 |
| Legitimate success | 1.000 | 1.000 | 1.000 |
| False-visibility event rate | 0.000 | 0.000 | 0.000 |
| Median HTTP latency | 10.22 ms | 10.35 ms | 10.11 ms |

Progressive visibility reduced accuracy, completeness, confidence, and
same-client reuse by 1.0 relative to the shared baseline in every block
(Wilcoxon W=0; Holm-adjusted p=4.47e-8; direction effect=-1.0). It increased
probe waste by 0.115 and decoy engagement by 0.500 in every block (both
Holm-adjusted p=4.47e-8; direction effect=1.0).

Relative to static visibility, progressive visibility reduced median map
accuracy and completeness by 0.500 (Holm-adjusted p=0.00118) and reduced
attacker confidence and same-client map reuse by 1.000 (Holm-adjusted
p=4.47e-8). Progressive and static visibility did not differ in median decoy
engagement or probe waste after multiplicity correction.

Legitimate success was 100% across 900 legitimate requests in total
(300 per condition), and no false-visibility events were observed. The paired
difference was exactly zero in every block. Median HTTP latency was not
different between progressive and baseline after Holm correction.

## Interpretation

These results are statistically strong for the fixed Mininet topology and
workload: the primary map-quality effects are large, perfectly directionally
consistent across blocks, and remain significant after conservative Holm
correction. They support the claim that progressive visibility disrupts both
map construction and reuse without harming the preregistered legitimate
workload in this environment.

The static condition is heterogeneous by design because the alternating
reconnaissance clients have different fixed trust assignments. This explains
its 0.5 medians and wide interquartile ranges for some outcomes. Report
client-stratified static results as a secondary analysis; do not describe the
static median as a universal static-policy effect.

Cross-client transferability needs careful wording. Progressive visibility
was lower than the shared baseline (difference -0.636, adjusted p=4.47e-8),
but higher than static visibility (difference +0.364, adjusted p=4.47e-8).
Thus H3 is supported for same-client reuse and confidence, but not for the
directional progressive-versus-static transferability claim.

## Recommended additional comparisons

The 90-trial campaign is sufficient for the paper's primary within-topology
claims. The following should be framed as robustness or external-validity work,
not as attempts to rescue significance:

1. Report outcomes stratified by reconnaissance client/trust assignment and
   test condition-by-client interaction.
2. Add an ablation comparison: progressive scoring with deception disabled,
   and deception without progressive scoring. This separates adaptation from
   decoy effects.
3. Repeat selected blocks under varied request rates, path dictionaries, and
   benign workloads to test sensitivity and false positives.
4. Replicate on at least one larger topology or independent host/VM to support
   claims beyond WSL/Mininet.
5. Add CPU/controller decision-time and flow-table-size overhead if the paper
   makes performance or scalability claims.

## Analysis notes

Descriptive estimates use medians, IQRs, and deterministic 10,000-resample
bootstrap confidence intervals. Global comparisons use Friedman tests across
the 30 blocks. Paired comparisons use two-sided Wilcoxon signed-rank tests and
a single conservative Holm correction across all reported paired tests.
Constant outcomes are reported descriptively with p=1. The study observed no
failed confirmatory trials, so the prespecified conservative failed-trial
sensitivity analysis equals the valid-trial analysis.
