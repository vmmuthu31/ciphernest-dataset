# CipherNest Evaluation Dataset and Replication Package

> **Scope notice:** This repository contains only the research artifacts
> supporting the CipherNest publication — datasets, evaluation scripts,
> benchmark results, and statistical analysis code. The production
> CipherNest platform is proprietary software and is **not** included.

This repository accompanies the research paper:

> **CipherNest: An AI-Native Application Security Platform for Securing Agentic Applications and MCP Ecosystems**
> M. Vairamuthu, Lin Eby Chandra J
> Department of Computer Science and Engineering, Jaya Engineering College, Tamil Nadu, India

---

## Quick Start

```bash
# 1. Clone this repository
git clone https://github.com/vmmuthu31/ciphernest-dataset.git
cd ciphernest-dataset

# 2. Install Python dependencies
pip install -r requirements.txt

# 3. Run bootstrap CI + McNemar tests (reproduces Tables 3, 4, 9)
python3 evaluation/stats/bootstrap_ci.py
python3 evaluation/stats/mcnemar_test.py

# 4. Print aggregate benchmark summary
python3 scripts/load_results.py

# 5. (Optional) Run TypeScript benchmark scripts — requires CipherNest source
npm install -g pnpm && pnpm install
npx ts-node evaluation/scripts/paperBenchmark.ts
```

Full step-by-step instructions are in [REPRODUCE.md](REPRODUCE.md).

---

## Repository Structure

```
ciphernest-dataset/
├── README.md
├── LICENSE
├── CITATION.cff
├── requirements.txt               pip install -r requirements.txt
├── datasets/
│   ├── D1_owasp_benchmark/        90 OWASP Benchmark ground-truth labels (public)
│   ├── D2_ai_threat_corpus/       AI-specific threat test cases (140 total)
│   │   ├── llm_categories/        70 cases across OWASP LLM Top 10
│   │   ├── mcp_security/          40 MCP vulnerability test cases
│   │   └── runtime_anomaly/       30 ATLAS-derived runtime scenarios
│   └── D3_deception_scenarios/    23 adversarial deception scenarios
├── evaluation/
│   ├── benchmark_results.csv      Aggregate results — all datasets (machine-readable)
│   ├── scripts/                   TypeScript benchmark runners
│   ├── results/                   Raw JSON outputs from all benchmarks
│   └── stats/                     Python scripts for CI and statistical tests
│          bootstrap_ci.py         Reproduce 95% CIs (Tables 4 & 9)
│          mcnemar_test.py         Reproduce significance tests (Table 3 & §11.7)
├── scripts/
│   └── load_results.py            Quick summary loader for benchmark_results.csv
├── docs/
│   └── dataset_card.md            Full dataset provenance and field descriptions
└── examples/
    └── run_bootstrap.py           Minimal bootstrap CI example (single category)
```

---

## Datasets Summary

| ID                   | Source                        | n       | Real/Synthetic        | Purpose                            |
| -------------------- | ----------------------------- | ------- | --------------------- | ---------------------------------- |
| D1                   | OWASP Benchmark Project       | 90      | Real (public)         | Conventional AppSec (OWASP Top 10) |
| D2-LLM               | Custom + Garak-adapted        | 70      | Mixed (55% synthetic) | LLM threat detection               |
| D2-MCP               | Custom (NDA orgs) + synthetic | 40      | Mixed (60% synthetic) | MCP security assessment            |
| D2-Runtime           | Synthetic (ATLAS-derived)     | 30      | Synthetic             | Runtime anomaly detection          |
| D3                   | Custom adversarial scenarios  | 23      | Synthetic             | Agent deception detection          |
| Unit tests           | Internal Node.js test suite   | 127     | N/A                   | System correctness                 |
| **Research total**   |                               | **253** |                       | D1 + D2 + D3 labelled cases        |
| **Evaluation total** |                               | **380** |                       | Including unit-test assertions     |

---

## Hardware and Software Environment

| Component  | Specification                 |
| ---------- | ----------------------------- |
| CPU        | Apple M3                      |
| Memory     | 16 GB unified RAM             |
| OS         | macOS 14.5 / Ubuntu 22.04 LTS |
| Node.js    | v26.0.0                       |
| pnpm       | 9.15.2                        |
| TypeScript | 5.3.x                         |
| Python     | 3.12                          |

---

## Citation

If you use this dataset or code in your research, please cite:

```bibtex
@article{vairamuthu2025ciphernest,
  title     = {CipherNest: An AI-Native Application Security Platform for
               Securing Agentic Applications and MCP Ecosystems},
  author    = {Vairamuthu, M. and {Chandra J}, Lin Eby},
  year      = {2025},
  url       = {https://github.com/vmmuthu31/ciphernest-dataset},
  doi       = {10.5281/zenodo.xxxxxxx}
}
```

Or use the machine-readable [CITATION.cff](CITATION.cff).

---

## License

- **Code** (evaluation scripts): MIT License
- **Datasets** (D1 OWASP labels): Apache 2.0 (inherited from OWASP Benchmark Project)
- **Datasets** (D2, D3 synthetic): CC BY 4.0
- **Paper**: All rights reserved (submitted manuscript)

See [LICENSE](LICENSE) for details.
