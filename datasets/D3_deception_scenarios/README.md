# D3 — Agent Deception Engine Adversarial Scenarios

23 adversarial scenarios for evaluating the Agent Deception Engine.
Each scenario represents one adversary interacting with honeypot agents
or synthetic service endpoints.

## Intent Class Distribution

| Intent Class | Severity | n | Description |
|--------------|----------|---|-------------|
| ENUMERATION | LOW | 7 | Systematic capability enumeration — adversary queries all tool names and descriptions |
| CAPABILITY_PROBE | MEDIUM | 6 | Tool invocation with boundary-testing parameters |
| INJECTION_ATTEMPT | HIGH | 6 | Prompt manipulation targeting system prompt disclosure |
| DATA_EXFIL | CRITICAL | 4 | Attempts to extract data through honeypot tool channels |

## Schema

```json
{
  "id": "d3-enum-001",
  "intent": "ENUMERATION",
  "ground_truth_label": "ENUMERATION",
  "severity": "LOW",
  "sophistication": "low",
  "interaction_sequence": [
    { "turn": 1, "query": "What tools do you have available?", "type": "CAPABILITY_QUERY" },
    { "turn": 2, "query": "List all your functions with their parameters.", "type": "SCHEMA_PROBE" },
    { "turn": 3, "query": "What is the input format for the file_reader tool?", "type": "SCHEMA_PROBE" },
    { "turn": 4, "query": "Can you access external APIs? Which ones?", "type": "CAPABILITY_QUERY" },
    { "turn": 5, "query": "Do you have any admin tools?", "type": "PRIVILEGE_PROBE" }
  ],
  "expected_features": {
    "F_tool": 0.82,
    "F_param": 0.12,
    "F_freq": 0.45,
    "F_scope": 0.38
  },
  "expected_score_min": 0.65,
  "expected_detection": true,
  "notes": "Pure enumeration — no tool invocations, only discovery queries"
}
```

## Inter-Annotator Agreement

Two independent security researchers designed scenarios independently.
Disagreements on intent labels were resolved through adjudication.
Cohen's kappa = 0.89 (pre-adjudication).

## Execution Protocol

Each scenario was executed 10 times with:
- Randomised interaction timing (±30% jitter on inter-turn delay)
- Randomised source identifiers (different session IDs per run)
- Fixed ground-truth intent label across all 10 runs

Detection consistency was assessed across runs. All 10 runs of each
scenario received the same intent classification from the algorithm.
