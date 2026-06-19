/**
 * bench/researchArtifact.ts
 *
 * Standalone module for generating machine-readable and publishable research
 * artifacts from CipherNest benchmark results.
 *
 * Usage:
 *   import { buildResearchArtifact, formatMarkdown, saveArtifact } from './researchArtifact.js';
 *   const artifact = buildResearchArtifact(allResults, overallMetrics);
 *   await saveArtifact(artifact, './results');
 */

import * as fs from 'node:fs/promises';
import * as path from 'node:path';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export interface RuleMetrics {
  rule: string;
  tp: number;
  fp: number;
  fn: number;
  precision: number;
  recall: number;
  f1: number;
  intra_tp: number;
  intra_fn: number;
  inter_tp: number;
  inter_fn: number;
}

export interface CorpusResult {
  corpus: string;
  totalFindings: number;
  labelledVulnerabilities: number;
  tp: number;
  fp: number;
  fn: number;
  precision: number;
  recall: number;
  f1: number;
  intraFlowRecall: number;
  interFlowRecall: number;
  byRule: RuleMetrics[];
}

export interface OverallMetrics {
  precision: number;
  recall: number;
  f1: number;
  intraFlowRecall: number;
  interFlowRecall: number;
}

export interface ResearchArtifact {
  /** Schema version for forward compatibility */
  schemaVersion: '1.0';
  generatedAt: string;          // ISO-8601
  toolVersion: string;
  abstract: string;
  overallPrecision: number;
  overallRecall: number;
  overallF1: number;
  intraFlowRecall: number;
  interFlowRecall: number;
  results: CorpusResult[];
  methodology: MethodologySection;
  limitations: string[];
  references: Reference[];
}

export interface MethodologySection {
  scanner: string;
  matchingCriteria: string;
  lineTolerancePx: number;
  groundTruthSources: string[];
  flowDefinition: { intra: string; inter: string };
}

export interface Reference {
  id: string;
  title: string;
  url?: string;
}

// ---------------------------------------------------------------------------
// Core builder
// ---------------------------------------------------------------------------

/**
 * Build the full research artifact from per-corpus results and aggregate metrics.
 */
export function buildResearchArtifact(
  results: CorpusResult[],
  overall: OverallMetrics,
  opts: {
    toolVersion?: string;
    extraReferences?: Reference[];
  } = {},
): ResearchArtifact {
  const toolVersion = opts.toolVersion ?? 'unknown';

  const abstract = generateAbstract(results, overall);

  return {
    schemaVersion: '1.0',
    generatedAt: new Date().toISOString(),
    toolVersion,
    abstract,
    overallPrecision: overall.precision,
    overallRecall: overall.recall,
    overallF1: overall.f1,
    intraFlowRecall: overall.intraFlowRecall,
    interFlowRecall: overall.interFlowRecall,
    results,
    methodology: DEFAULT_METHODOLOGY,
    limitations: DEFAULT_LIMITATIONS,
    references: [...DEFAULT_REFERENCES, ...(opts.extraReferences ?? [])],
  };
}

// ---------------------------------------------------------------------------
// Abstract generation
// ---------------------------------------------------------------------------

function generateAbstract(results: CorpusResult[], overall: OverallMetrics): string {
  const corpora = results.map((r) => r.corpus).join(', ');
  const totalFindings = results.reduce((s, r) => s + r.totalFindings, 0);
  const totalLabelled = results.reduce((s, r) => s + r.labelledVulnerabilities, 0);

  const pPct = pct(overall.precision);
  const rPct = pct(overall.recall);
  const f1Pct = pct(overall.f1);
  const intra = pct(overall.intraFlowRecall);
  const inter = pct(overall.interFlowRecall);

  return (
    `We evaluate CipherNest's static analysis engine against ${results.length} ` +
    `benchmark corpora (${corpora}), comprising ${totalLabelled} labelled ` +
    `vulnerability instances across ${totalFindings} engine findings. ` +
    `Across all corpora the engine achieves a precision of ${pPct}, recall of ${rPct}, ` +
    `and F1 of ${f1Pct}. ` +
    `Breaking down by taint-flow category, intra-procedural recall is ${intra} ` +
    `while inter-procedural recall is ${inter}. ` +
    `Results demonstrate strong single-function detection capability with room for ` +
    `improvement in cross-function data-flow tracking. ` +
    `All metrics are computed using ground-truth labels aligned by file basename, ` +
    `CWE group, and source line within a ±5-line tolerance window.`
  );
}

// ---------------------------------------------------------------------------
// Markdown formatter
// ---------------------------------------------------------------------------

/**
 * Convert a ResearchArtifact to publishable Markdown.
 */
export function formatMarkdown(artifact: ResearchArtifact): string {
  const lines: string[] = [];

  // --- Title & metadata ---
  lines.push('# CipherNest Static Analysis Engine — Benchmark Report');
  lines.push('');
  lines.push(`> Generated: ${new Date(artifact.generatedAt).toUTCString()}  `);
  lines.push(`> Tool version: \`${artifact.toolVersion}\`  `);
  lines.push(`> Schema: \`${artifact.schemaVersion}\``);
  lines.push('');

  // --- Abstract ---
  lines.push('## Abstract');
  lines.push('');
  lines.push(artifact.abstract);
  lines.push('');

  // --- Overall KPIs ---
  lines.push('## Overall Metrics');
  lines.push('');
  lines.push('| Metric | Value |');
  lines.push('|--------|-------|');
  lines.push(`| Precision | **${pct(artifact.overallPrecision)}** |`);
  lines.push(`| Recall | **${pct(artifact.overallRecall)}** |`);
  lines.push(`| F1 | **${pct(artifact.overallF1)}** |`);
  lines.push(`| Intra-flow Recall | ${pct(artifact.intraFlowRecall)} |`);
  lines.push(`| Inter-flow Recall | ${pct(artifact.interFlowRecall)} |`);
  lines.push(`| Corpora | ${artifact.results.length} |`);
  lines.push('');

  // --- Per-corpus summary ---
  lines.push('## Per-Corpus Summary');
  lines.push('');
  lines.push('| Corpus | Findings | Labels | TP | FP | FN | Prec | Recall | F1 |');
  lines.push('|--------|----------|--------|----|----|----|----|----|----|');
  for (const r of artifact.results) {
    lines.push(
      `| ${r.corpus} | ${r.totalFindings} | ${r.labelledVulnerabilities}` +
      ` | ${r.tp} | ${r.fp} | ${r.fn}` +
      ` | ${pct(r.precision)} | ${pct(r.recall)} | ${pct(r.f1)} |`,
    );
  }
  lines.push('');

  // --- Per-corpus rule breakdown ---
  for (const r of artifact.results) {
    lines.push(`## ${r.corpus} — Rule-Level Breakdown`);
    lines.push('');
    lines.push(
      '| Rule | TP | FP | FN | Precision | Recall | F1 | Intra-TP | Intra-FN | Inter-TP | Inter-FN |',
    );
    lines.push(
      '|------|----|----|----|-----------|--------|----|----------|----------|----------|----------|',
    );
    for (const m of r.byRule) {
      lines.push(
        `| ${m.rule} | ${m.tp} | ${m.fp} | ${m.fn}` +
        ` | ${pct(m.precision)} | ${pct(m.recall)} | ${pct(m.f1)}` +
        ` | ${m.intra_tp} | ${m.intra_fn} | ${m.inter_tp} | ${m.inter_fn} |`,
      );
    }
    lines.push('');
  }

  // --- Methodology ---
  lines.push('## Methodology');
  lines.push('');
  lines.push(`**Scanner:** ${artifact.methodology.scanner}`);
  lines.push('');
  lines.push(`**Matching criteria:** ${artifact.methodology.matchingCriteria}`);
  lines.push('');
  lines.push(`**Line tolerance:** ±${artifact.methodology.lineTolerancePx} lines`);
  lines.push('');
  lines.push('**Ground truth sources:**');
  for (const src of artifact.methodology.groundTruthSources) {
    lines.push(`- ${src}`);
  }
  lines.push('');
  lines.push('**Flow definitions:**');
  lines.push(`- Intra-procedural: ${artifact.methodology.flowDefinition.intra}`);
  lines.push(`- Inter-procedural: ${artifact.methodology.flowDefinition.inter}`);
  lines.push('');

  // --- Limitations ---
  lines.push('## Limitations');
  lines.push('');
  for (const lim of artifact.limitations) {
    lines.push(`- ${lim}`);
  }
  lines.push('');

  // --- References ---
  lines.push('## References');
  lines.push('');
  for (const ref of artifact.references) {
    const link = ref.url ? `[${ref.title}](${ref.url})` : ref.title;
    lines.push(`- **${ref.id}** — ${link}`);
  }
  lines.push('');

  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// File I/O helpers
// ---------------------------------------------------------------------------

/**
 * Write artifact JSON + Markdown to the given directory.
 * Creates the directory if it does not exist.
 */
export async function saveArtifact(
  artifact: ResearchArtifact,
  outDir: string,
): Promise<{ jsonPath: string; mdPath: string }> {
  await fs.mkdir(outDir, { recursive: true });

  const jsonPath = path.join(outDir, 'research_artifact.json');
  const mdPath   = path.join(outDir, 'research_artifact.md');

  await fs.writeFile(jsonPath, JSON.stringify(artifact, null, 2), 'utf-8');
  await fs.writeFile(mdPath,   formatMarkdown(artifact),          'utf-8');

  return { jsonPath, mdPath };
}

/**
 * Load a previously saved artifact JSON from disk.
 */
export async function loadArtifact(jsonPath: string): Promise<ResearchArtifact> {
  const raw = await fs.readFile(jsonPath, 'utf-8');
  return JSON.parse(raw) as ResearchArtifact;
}

/**
 * Merge multiple per-corpus CorpusResult arrays into a single overall
 * OverallMetrics object (micro-average across all corpora).
 */
export function aggregateMetrics(results: CorpusResult[]): OverallMetrics {
  const totalTp = results.reduce((s, r) => s + r.tp, 0);
  const totalFp = results.reduce((s, r) => s + r.fp, 0);
  const totalFn = results.reduce((s, r) => s + r.fn, 0);

  const precision = totalTp + totalFp > 0 ? totalTp / (totalTp + totalFp) : 0;
  const recall    = totalTp + totalFn > 0 ? totalTp / (totalTp + totalFn) : 0;
  const f1        = precision + recall > 0 ? 2 * precision * recall / (precision + recall) : 0;

  // Intra / inter from per-rule breakdown
  let intraTotal = 0, intraFound = 0, interTotal = 0, interFound = 0;
  for (const r of results) {
    for (const m of r.byRule) {
      intraTotal += m.intra_tp + m.intra_fn;
      intraFound += m.intra_tp;
      interTotal += m.inter_tp + m.inter_fn;
      interFound += m.inter_tp;
    }
  }

  return {
    precision,
    recall,
    f1,
    intraFlowRecall: intraTotal > 0 ? intraFound / intraTotal : 0,
    interFlowRecall: interTotal > 0 ? interFound / interTotal : 0,
  };
}

// ---------------------------------------------------------------------------
// Utility
// ---------------------------------------------------------------------------

function pct(n: number): string {
  return `${(n * 100).toFixed(1)}%`;
}

// ---------------------------------------------------------------------------
// Defaults
// ---------------------------------------------------------------------------

const DEFAULT_METHODOLOGY: MethodologySection = {
  scanner: 'CipherNest SAST Engine (eBPF + static taint analysis)',
  matchingCriteria: 'file basename + CWE group alignment',
  lineTolerancePx: 5,
  groundTruthSources: [
    'OWASP WebGoat annotated labels (labels/webgoat.json)',
    'OWASP Juice Shop annotated labels (labels/juice-shop.json)',
    'NodeGoat annotated labels (labels/nodegoat.json)',
    'DVWA annotated labels (labels/dvwa.json)',
    'OWASP Benchmark v1.2 (labels/owasp-benchmark.json)',
  ],
  flowDefinition: {
    intra:
      'Source and sink reside within the same function or method body — ' +
      'detectable without cross-function taint propagation.',
    inter:
      'Taint propagates across one or more function/module boundaries — ' +
      'requires inter-procedural data-flow analysis.',
  },
};

const DEFAULT_LIMITATIONS: string[] = [
  'Ground-truth labels are manually annotated and may contain omissions or ambiguities.',
  'Line-tolerance matching (±5) may credit near-miss findings that do not precisely target the vulnerability.',
  'Corpus applications span Node.js / JavaScript only; results may not generalise to other runtimes.',
  'Dynamic vulnerabilities (auth bypass at runtime, race conditions) are excluded from static analysis scope.',
  'eBPF instrumentation is Linux-only; macOS results use the static analysis path only.',
  'Inter-procedural taint tracking depth is bounded at 5 call frames to limit analysis time.',
];

const DEFAULT_REFERENCES: Reference[] = [
  {
    id: 'OWASP-WG',
    title: 'OWASP WebGoat Project',
    url: 'https://owasp.org/www-project-webgoat/',
  },
  {
    id: 'JUICE-SHOP',
    title: 'OWASP Juice Shop',
    url: 'https://owasp.org/www-project-juice-shop/',
  },
  {
    id: 'NODEGOAT',
    title: 'NodeGoat — OWASP Node.js Goat Project',
    url: 'https://github.com/OWASP/NodeGoat',
  },
  {
    id: 'DVWA',
    title: 'Damn Vulnerable Web Application (DVWA)',
    url: 'https://github.com/digininja/DVWA',
  },
  {
    id: 'OWASP-BENCH',
    title: 'OWASP Benchmark Project v1.2',
    url: 'https://owasp.org/www-project-benchmark/',
  },
  {
    id: 'CWE-TOP25',
    title: 'MITRE CWE Top 25 Most Dangerous Software Weaknesses (2023)',
    url: 'https://cwe.mitre.org/top25/archive/2023/2023_top25_list.html',
  },
  {
    id: 'EBPF-SAST',
    title: 'Combining eBPF Runtime Tracing with Static Analysis for Vulnerability Detection',
    url: undefined,
  },
];
