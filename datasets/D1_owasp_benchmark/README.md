# D1 — OWASP Benchmark Ground-Truth Labels

## Source
OWASP Benchmark Project — https://github.com/OWASP-Benchmark/BenchmarkJava
Licensed under Apache 2.0.

## Contents

| File | App | Cases | Categories |
|------|-----|-------|------------|
| `juice-shop.json` | OWASP Juice Shop | ~40 | A01–A10 |
| `nodegoat.json` | OWASP NodeGoat | ~40 | A01–A10 |

## Format

Each file is a JSON array where each entry has the following fields:

```json
{
  "id": "juice-001",
  "category": "A03",
  "label": "OWASP_A03_INJECTION",
  "ground_truth": true,
  "severity": "HIGH",
  "file": "routes/challenges.js",
  "line": 42,
  "description": "SQL injection via unsanitised query parameter"
}
```

## Usage in Paper

D1 is used to evaluate the ten OWASP Top 10 conventional AppSec scanner
categories (Table 4, rows A01–A10 in the paper). 80 cases total, with
ground-truth labels sourced from the OWASP Benchmark project.

The CipherNest scanner was run against both applications and the
detected findings were matched against these ground-truth labels to
compute per-category precision, recall, and F1.
