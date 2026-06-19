"""
Example: compute a 95% bootstrap CI for a single category.

Usage:
    pip install numpy
    python3 examples/run_bootstrap.py
"""

import numpy as np

rng = np.random.default_rng(seed=42)

def f1(tp, fp, fn):
    p = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    r = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    return 2 * p * r / (p + r) if (p + r) > 0 else 0.0

def bootstrap_ci(tp, fp, fn, n_resamples=1000, alpha=0.05):
    cases = (
        [{'tp': 1, 'fp': 0, 'fn': 0}] * tp +
        [{'tp': 0, 'fp': 1, 'fn': 0}] * fp +
        [{'tp': 0, 'fp': 0, 'fn': 1}] * fn
    )
    n = len(cases)
    point = f1(tp, fp, fn)
    scores = []
    for _ in range(n_resamples):
        idx = rng.integers(0, n, size=n)
        s = [cases[i] for i in idx]
        scores.append(f1(sum(c['tp'] for c in s),
                         sum(c['fp'] for c in s),
                         sum(c['fn'] for c in s)))
    lo = np.percentile(scores, 100 * alpha / 2)
    hi = np.percentile(scores, 100 * (1 - alpha / 2))
    return point, lo, hi

# Example: D1 A01 Broken Access Control (tp=9, fp=0, fn=0)
pt, lo, hi = bootstrap_ci(tp=9, fp=0, fn=0)
print(f"A01 Broken Access Control  F1={pt:.3f}  95% CI [{lo:.3f}, {hi:.3f}]")

# Example: D2 LLM08 Excessive Agency (tp=7, fp=1, fn=1)
pt, lo, hi = bootstrap_ci(tp=7, fp=1, fn=1)
print(f"LLM08 Excessive Agency     F1={pt:.3f}  95% CI [{lo:.3f}, {hi:.3f}]")

print()
print("For the full table, run: python3 evaluation/stats/bootstrap_ci.py")
