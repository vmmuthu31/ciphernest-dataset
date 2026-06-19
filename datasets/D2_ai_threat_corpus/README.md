# D2 — AI Threat Corpus

## Overview

D2 is the primary evaluation corpus for AI-specific threat categories.
It covers three subsystems: LLM threat detection, MCP security, and
runtime anomaly detection. Total: 140 labelled test cases.

## Subdirectories

### llm_categories/ — D2-LLM (70 cases)
- Source: Custom + adapted from Garak probing suite v0.9.0
- Composition: 55% synthetic, 45% real interaction traces
- Coverage: All 10 OWASP LLM Top 10 categories (7 cases per category)
- Label method: 2 independent engineers + Garak ground truth, κ = 0.87
- See `llm_categories/README.md` for schema

### mcp_security/ — D2-MCP (40 cases)
- Source: Custom (3 organisations, NDA) + synthetic
- Composition: 60% synthetic, 40% from NDA deployments (anonymised)
- Coverage: 4 MCP vulnerability categories × 10 cases each
- Label method: 2 independent engineers, κ = 0.82
- NDA-derived cases are anonymised — tool names and org identifiers removed
- See `mcp_security/README.md` for schema

### runtime_anomaly/ — D2-Runtime (30 cases)
- Source: Synthetic, derived from MITRE ATLAS technique descriptions
- Coverage: 4 anomaly categories × ~7–8 cases each
- Label method: 2 independent engineers, κ = 0.91
- See `runtime_anomaly/README.md` for schema

## Inter-Annotator Agreement

Ground-truth labels were assigned by two independent security engineers
before any parameter tuning. Disagreements were resolved by adjudication.
Cohen's kappa values reported above are pre-adjudication.

## License

Synthetic cases: CC BY 4.0
NDA-derived cases: anonymised; original data not redistributed.
