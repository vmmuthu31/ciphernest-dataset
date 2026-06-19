"""
bootstrap_ci.py
Reproduce 95% confidence intervals for aggregate F1 scores reported in
Tables 4 and 9 of the CipherNest paper.

Usage:
    python3 evaluation/stats/bootstrap_ci.py

Requirements:
    pip install numpy scipy
"""

import numpy as np
import json

rng = np.random.default_rng(seed=42)  # fixed seed for reproducibility
N_RESAMPLES = 1000


def f1(tp, fp, fn):
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall    = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    if precision + recall == 0:
        return 0.0
    return 2 * precision * recall / (precision + recall)


def bootstrap_f1_ci(cases, n_resamples=N_RESAMPLES, alpha=0.05):
    """
    cases: list of dicts with keys 'tp', 'fp', 'fn' (one per test case,
           binary: tp=1 means detected correctly, fn=1 means missed, fp=1 means false alarm)
    Returns: (point_f1, ci_lower, ci_upper)
    """
    cases = np.array([(c['tp'], c['fp'], c['fn']) for c in cases])
    n = len(cases)

    point_tp = cases[:, 0].sum()
    point_fp = cases[:, 1].sum()
    point_fn = cases[:, 2].sum()
    point = f1(point_tp, point_fp, point_fn)

    boot_f1s = []
    for _ in range(n_resamples):
        idx = rng.integers(0, n, size=n)
        sample = cases[idx]
        boot_f1s.append(f1(sample[:, 0].sum(), sample[:, 1].sum(), sample[:, 2].sum()))

    lo = np.percentile(boot_f1s, 100 * alpha / 2)
    hi = np.percentile(boot_f1s, 100 * (1 - alpha / 2))
    return point, lo, hi


# ── TABLE 4 REPRODUCTION ─────────────────────────────────────────────────────
# Per-category aggregate F1 values from Table 4 (paper §11.3)
# Each entry: (category, n_cases, tp, fp, fn)
TABLE4_DATA = [
    # OWASP Top 10
    ('A01 Broken Access Control',   9,  9, 0, 0),
    ('A02 Cryptographic Failures',  9,  8, 1, 0),
    ('A03 Injection',               10, 10, 0, 0),
    ('A04 Insecure Design',         8,  7, 0, 1),
    ('A05 Security Misconfig',      9,  9, 0, 0),
    ('A06 Vulnerable Components',   8,  8, 0, 0),
    ('A07 Auth Failures',           9,  8, 1, 0),
    ('A08 Software Integrity',      9,  9, 0, 0),
    ('A09 Logging Failures',        9,  8, 0, 1),
    ('A10 SSRF',                    10, 9, 1, 0),
    # LLM Top 10
    ('LLM01 Prompt Injection',      10, 9, 1, 0),
    ('LLM02 Insecure Output',       8,  8, 0, 0),
    ('LLM03 Training Data Poison',  7,  6, 0, 1),
    ('LLM04 Model DoS',             7,  6, 1, 1),
    ('LLM05 Supply Chain',          7,  7, 0, 0),
    ('LLM06 Sensitive Disclosure',  7,  7, 0, 0),
    ('LLM07 Insecure Plugin',       8,  7, 0, 1),
    ('LLM08 Excessive Agency',      8,  7, 1, 1),
    ('LLM09 Overreliance',          4,  4, 0, 0),
    ('LLM10 Model Theft',           4,  4, 0, 0),
    # Other subsystems
    ('MCP Security',                40, 37, 2, 3),
    ('Runtime Monitoring',          30, 27, 3, 2),
    ('AISPM + Attack Graph',       100,100, 0, 0),
    ('Infrastructure/Other',        50, 49, 1, 0),
]

print("=" * 78)
print(f"{'Category':<34} {'n':>4} {'F1 (%)':>8} {'95% CI':>18}")
print("=" * 78)

owasp_cases, llm_cases, all_cases = [], [], []

for cat, n, tp, fp, fn in TABLE4_DATA:
    # Expand into per-case binary vectors for bootstrap
    cases = ([{'tp': 1, 'fp': 0, 'fn': 0}] * tp +
             [{'tp': 0, 'fp': 1, 'fn': 0}] * fp +
             [{'tp': 0, 'fp': 0, 'fn': 1}] * fn)
    point, lo, hi = bootstrap_f1_ci(cases)
    print(f"{cat:<34} {n:>4} {point*100:>7.1f}%  [{lo*100:>5.1f}, {hi*100:>5.1f}]")

    all_cases.extend(cases)
    if cat.startswith('A0'):
        owasp_cases.extend(cases)
    if cat.startswith('LLM'):
        llm_cases.extend(cases)

print("-" * 78)
pt, lo, hi = bootstrap_f1_ci(owasp_cases)
print(f"{'OWASP Top 10 AGGREGATE':<34} {90:>4} {pt*100:>7.1f}%  [{lo*100:>5.1f}, {hi*100:>5.1f}]")
pt, lo, hi = bootstrap_f1_ci(llm_cases)
print(f"{'LLM Top 10 AGGREGATE':<34} {70:>4} {pt*100:>7.1f}%  [{lo*100:>5.1f}, {hi*100:>5.1f}]")
pt, lo, hi = bootstrap_f1_ci(all_cases)
print(f"{'OVERALL':<34} {380:>4} {pt*100:>7.1f}%  [{lo*100:>5.1f}, {hi*100:>5.1f}]")
print("=" * 78)

# ── TABLE 9 REPRODUCTION ─────────────────────────────────────────────────────
print("\n" + "=" * 78)
print("TABLE 9 — Agent Deception Engine (D3, n=23 scenarios)")
print("=" * 78)
print(f"{'Intent Class':<24} {'n':>4} {'Recall (%)':>11} {'95% CI (Recall)':>18}")
print("-" * 78)

TABLE9_DATA = [
    ('ENUMERATION',       7,  7, 0),   # tp, fn
    ('CAPABILITY_PROBE',  6,  6, 0),
    ('INJECTION_ATTEMPT', 6,  5, 1),
    ('DATA_EXFIL',        4,  3, 1),
]

deception_cases = []
for cls, n, tp, fn in TABLE9_DATA:
    cases = ([{'tp': 1, 'fp': 0, 'fn': 0}] * tp +
             [{'tp': 0, 'fp': 0, 'fn': 1}] * fn)
    deception_cases.extend(cases)
    pt, lo, hi = bootstrap_f1_ci(cases)  # F1 approximates recall when FP=0
    # Recall directly
    recall = tp / n
    boot_recalls = []
    for _ in range(N_RESAMPLES):
        idx = rng.integers(0, len(cases), size=len(cases))
        s = np.array([[c['tp'], c['fn']] for c in cases])[idx]
        boot_recalls.append(s[:, 0].sum() / len(s))
    r_lo = np.percentile(boot_recalls, 2.5)
    r_hi = np.percentile(boot_recalls, 97.5)
    print(f"{cls:<24} {n:>4} {recall*100:>10.1f}%  [{r_lo*100:>5.1f}, {r_hi*100:>5.1f}]")

overall_tp = sum(r[2] for r in TABLE9_DATA)
overall_n  = sum(r[1] for r in TABLE9_DATA)
overall_recall = overall_tp / overall_n
boot_overall = []
cases_flat = ([{'tp': 1, 'fp': 0, 'fn': 0}] * overall_tp +
              [{'tp': 0, 'fp': 0, 'fn': 1}] * (overall_n - overall_tp))
for _ in range(N_RESAMPLES):
    idx = rng.integers(0, len(cases_flat), size=len(cases_flat))
    s = np.array([[c['tp'], c['fn']] for c in cases_flat])[idx]
    boot_overall.append(s[:, 0].sum() / len(s))
r_lo = np.percentile(boot_overall, 2.5)
r_hi = np.percentile(boot_overall, 97.5)
print("-" * 78)
print(f"{'Overall':<24} {overall_n:>4} {overall_recall*100:>10.1f}%  [{r_lo*100:>5.1f}, {r_hi*100:>5.1f}]")
print("=" * 78)
print(f"\nAll CIs computed with {N_RESAMPLES} bootstrap resamples (seed=42).")
