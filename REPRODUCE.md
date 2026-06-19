# Reproduction Guide

This document provides exact commands to reproduce every table and figure reported in the paper.

## Prerequisites

### System Requirements
- Node.js v22+ (tested on v26.0.0)
- pnpm 9.x (`npm install -g pnpm`)
- Python 3.10+ with NumPy and SciPy
- macOS or Linux (Windows via WSL2)

### Install dependencies
```bash
pip3 install numpy scipy
```

---

## Step 1 — Verify raw benchmark results

The raw JSON outputs from all benchmark runs are already committed in `evaluation/results/`.
You can inspect them directly:

```bash
# AI Firewall metrics (used in Table 4 — accuracy)
cat evaluation/results/ai_firewall_metrics.json | python3 -m json.tool

# Runtime shield benchmark (Table 5 — performance)
cat evaluation/results/runtime_shield_bench.json | python3 -m json.tool

# Research evidence (confusion matrices for all scanners)
cat evaluation/results/research_evidence.json | python3 -m json.tool

# Confusion matrix (aggregate)
cat evaluation/results/confusion_matrix.json | python3 -m json.tool
```

---

## Step 2 — Reproduce Table 3 (Baseline Comparisons + McNemar Tests)

```bash
python3 evaluation/stats/mcnemar_test.py
```

Expected output:
```
CipherNest vs Semgrep (A05, n=28): chi2=4.33, p=0.039 *
CipherNest vs Garak   (LLM, n=28): chi2=5.14, p=0.021 *
Attack graph prioritisation (n=30): chi2=6.13, p=0.013 *
```

---

## Step 3 — Reproduce Tables 4, 9 (95% Bootstrap Confidence Intervals)

```bash
python3 evaluation/stats/bootstrap_ci.py
```

Expected output: per-category F1 with 95% CIs matching Tables 4 and 9 in the paper.
Bootstrap uses 1,000 resamples with stratified sampling at the test-case level.

---

## Step 4 — Reproduce Table 5 (Platform Performance)

Performance measurements require the full CipherNest source.
The pre-computed results are in `evaluation/results/runtime_shield_bench.json`.

To re-run from source (requires the private CipherNest monorepo):
```bash
npx ts-node evaluation/scripts/runtimeShieldBench.ts
```

Results will be written to `evaluation/results/runtime_shield_bench.json`.

---

## Step 5 — Reproduce Table 7 (Risk Scoring Validation)

The 42 AI asset configurations used for risk tier validation are described in
`datasets/D2_ai_threat_corpus/README.md`. The scoring logic is in the AISPM
package of the CipherNest source. Pre-computed tier assignments are in
`evaluation/results/research_evidence.json` under the `riskTierValidation` key.

---

## Step 6 — Reproduce Table 8 (Ablation Study)

```bash
npx ts-node evaluation/scripts/researchArtifact.ts --mode ablation
```

Each ablation configuration disables one subsystem and re-runs the D2 evaluation.

---

## Step 7 — Reproduce Table 9 (Agent Deception Engine)

The 23 D3 adversarial scenarios are described in `datasets/D3_deception_scenarios/`.
Each scenario JSON includes the interaction sequence, ground-truth intent label,
and the expected detection outcome.

```bash
npx ts-node evaluation/scripts/paperBenchmark.ts --dataset D3
```

---

## Reproducing Figures

The paper references Fig. 1–6 (architecture and data-flow diagrams).
These are architectural illustrations; they do not require script execution to reproduce.
Source diagram files can be regenerated from the Mermaid definitions in `docs/diagrams/`.

---

## Expected Pass Rates

All 380 test cases in the Node.js test suite should pass with 100% pass rate:

```bash
node --test
```

Run on both macOS 14.5 and Ubuntu 22.04 to confirm cross-platform reproducibility.
