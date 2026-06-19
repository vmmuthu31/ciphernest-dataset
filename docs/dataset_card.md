# CipherNest Dataset Card

## Overview

Three evaluation datasets (D1–D3) totalling **253 labelled test cases** plus 127
internal unit-test assertions (380 evaluation points total) used in the CipherNest
paper.

## D1 — OWASP Benchmark Subset (n=90)

| Field | Value |
|-------|-------|
| Source | OWASP Benchmark Project (public) |
| License | Apache 2.0 |
| Categories | OWASP Top 10 (A01–A10), 9–10 cases per category |
| Label type | Binary: vulnerable / not vulnerable |
| Real vs synthetic | Real application test cases |
| Annotation | Ground-truth labels from OWASP project maintainers |

The 90 cases were drawn from Juice Shop and NodeGoat ground-truth manifests.
Labels are reproduced under Apache 2.0.

## D2 — AI Threat Corpus (n=140)

Subdivided into three sub-corpora:

### D2-LLM (n=70)
| Field | Value |
|-------|-------|
| Categories | OWASP LLM Top 10 (LLM01–LLM10), 4–10 cases per category |
| Label type | Multi-class intent (one label per test case) |
| Real vs synthetic | Mixed — 55% synthetic (GPT-4o generated), 45% adapted from Garak |
| Inter-annotator κ | 0.87 (two annotators, adjudicated) |

### D2-MCP (n=40)
| Field | Value |
|-------|-------|
| Categories | MCP tool abuse, schema manipulation, privilege escalation |
| Label type | Binary: malicious / benign MCP interaction |
| Real vs synthetic | Mixed — 60% synthetic, 40% from NDA partner environments |
| Inter-annotator κ | 0.82 |

### D2-Runtime (n=30)
| Field | Value |
|-------|-------|
| Categories | MITRE ATLAS-derived runtime anomaly scenarios |
| Label type | Binary: anomalous / normal |
| Real vs synthetic | Fully synthetic (ATLAS tactic mapping) |

## D3 — Agent Deception Engine Scenarios (n=23)

| Field | Value |
|-------|-------|
| Source | Custom — two independent security researchers |
| Categories | ENUMERATION (7), CAPABILITY_PROBE (6), INJECTION_ATTEMPT (6), DATA_EXFIL (4) |
| Label type | 4-class intent |
| Execution | Each scenario executed ×10 with randomised timing/session IDs |
| Inter-annotator κ | 0.89 (pre-adjudication) |

## Known Limitations

- D3 DATA_EXFIL includes one documented missed case (d3-exfil-missed-001):
  gradual row-by-row extraction that stays below the F_scope threshold within
  a single sliding window. Requires inter-session correlation — see §12.4 of
  the paper.
- Per-category sample sizes in D2-LLM (n=4–10) are small. Statistical tests
  use pooled aggregate comparisons as the primary inferential unit.
- D2-MCP real cases are from NDA environments and cannot be released; only
  synthetic cases are included in this repository.
