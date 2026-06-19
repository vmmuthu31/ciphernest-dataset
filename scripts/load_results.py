"""
load_results.py
Quick loader — prints a summary table from benchmark_results.csv.

Usage:
    python3 scripts/load_results.py
"""

import csv
import os

CSV_PATH = os.path.join(os.path.dirname(__file__), '..', 'evaluation', 'benchmark_results.csv')

rows = []
with open(CSV_PATH, newline='') as f:
    reader = csv.DictReader(f)
    for row in reader:
        rows.append(row)

aggregates = [r for r in rows if r['category'].endswith('AGGREGATE') or r['dataset'] == 'AISPM']

print(f"{'Dataset':<8} {'Category':<35} {'n':>4} {'F1':>6}")
print("-" * 58)
for r in aggregates:
    print(f"{r['dataset']:<8} {r['category']:<35} {r['n']:>4} {float(r['f1']):>5.3f}")
print()
print(f"Run  python3 evaluation/stats/bootstrap_ci.py  for 95% CIs.")
print(f"Run  python3 evaluation/stats/mcnemar_test.py  for significance tests.")
