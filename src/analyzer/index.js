import { performance } from 'node:perf_hooks';
import { computeComplexity } from './complexity.js';
import { detectDeadCode } from './deadCode.js';
import { parseSource } from './parser.js';
import {
  BLOCKED_MODULES,
  COMPLEXITY_THRESHOLDS,
  MAX_SOURCE_BYTES,
  SEVERITY,
  SEVERITY_RANK,
  WARNED_MODULES,
} from './rules.js';
import { scanSecurity } from './security.js';

/**
 * Count non-empty, non-comment-only lines (approximate SLOC) and total lines.
 *
 * @param {string} source
 * @returns {{ totalLines: number, linesOfCode: number }}
 */
function countLines(source) {
  if (typeof source !== 'string' || source.length === 0) {
    return { totalLines: 0, linesOfCode: 0 };
  }
  const lines = source.split(/\r?\n/);
  const linesOfCode = lines.filter((line) => {
    const trimmed = line.trim();
    return trimmed.length > 0 && !trimmed.startsWith('//');
  }).length;
  return { totalLines: lines.length, linesOfCode };
}

/**
 * Sort unified findings by severity (highest first), then line and column ascending.
 *
 * @param {Array<object>} findings
 * @returns {Array<object>}
 */
function sortFindings(findings) {
  return [...findings].sort((a, b) => {
    const rankDiff = (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0);
    if (rankDiff !== 0) return rankDiff;
    if (a.line !== b.line) return a.line - b.line;
    return a.column - b.column;
  });
}

/**
 * Run the full AST static analysis pipeline on untrusted JavaScript/TypeScript source code.
 *
 * Pipeline stages:
 * 1. Parse source safely into a Babel AST (`parser.js`)
 * 2. Compute McCabe cyclomatic complexity (`complexity.js`)
 * 3. Scan for unsafe patterns, blocked modules, and escape vectors (`security.js`)
 * 4. Detect unreachable code, constant conditions, and unused declarations (`deadCode.js`)
 *
 * @param {string} source
 * @param {{ language?: string, maxBytes?: number }} [options]
 */
export function analyzeCode(source, options = {}) {
  const startTime = performance.now();
  const { totalLines, linesOfCode } = countLines(source);
  const parsed = parseSource(source, options);

  if (!parsed.valid || !parsed.ast) {
    const durationMs = Number((performance.now() - startTime).toFixed(2));
    return {
      valid: false,
      allowed: false,
      blocked: true,
      language: parsed.language,
      syntaxErrors: parsed.syntaxErrors,
      summary: {
        totalLines,
        linesOfCode,
        complexity: 0,
        maxFunctionComplexity: 0,
        complexityRating: 'low',
        blockingFindings: parsed.syntaxErrors.length,
        warnings: 0,
        deadCodeFindings: 0,
        totalFindings: parsed.syntaxErrors.length,
      },
      complexity: {
        total: 0,
        decisionPoints: 0,
        maxFunctionComplexity: 0,
        averageFunctionComplexity: 0,
        rating: 'low',
        functions: [],
      },
      security: {
        findings: [],
        blockedReasons: parsed.syntaxErrors.map((e) => `${e.ruleId} (L${e.line}): ${e.message}`),
      },
      deadCode: [],
      findings: parsed.syntaxErrors,
      analyzedAt: new Date().toISOString(),
      durationMs,
    };
  }

  const complexity = computeComplexity(parsed.ast);
  const security = scanSecurity(parsed.ast);
  const deadCode = detectDeadCode(parsed.ast);

  /** @type {Array<object>} */
  const complexityWarnings = [];
  for (const fn of complexity.functions) {
    if (fn.complexity > COMPLEXITY_THRESHOLDS.MODERATE_MAX) {
      complexityWarnings.push({
        ruleId: 'HIGH_COMPLEXITY',
        type: 'complexity',
        subtype: 'cyclomatic-complexity',
        severity: SEVERITY.WARNING,
        blocking: false,
        message: `Function '${fn.name}' has high cyclomatic complexity (${fn.complexity}). Consider refactoring.`,
        line: fn.line,
        column: fn.column,
        endLine: fn.endLine,
      });
    }
  }

  const blockingFindings = security.findings.filter((f) => f.blocking).length;
  const securityWarnings = security.findings.filter((f) => !f.blocking).length;
  const deadCodeFindings = deadCode.length;
  const warnings = securityWarnings + deadCodeFindings + complexityWarnings.length;
  const unifiedFindings = sortFindings([...security.findings, ...deadCode, ...complexityWarnings]);
  const blocked = blockingFindings > 0;
  const durationMs = Number((performance.now() - startTime).toFixed(2));

  return {
    valid: true,
    allowed: !blocked,
    blocked,
    language: parsed.language,
    syntaxErrors: [],
    summary: {
      totalLines,
      linesOfCode,
      complexity: complexity.total,
      maxFunctionComplexity: complexity.maxFunctionComplexity,
      complexityRating: complexity.rating,
      blockingFindings,
      warnings,
      deadCodeFindings,
      totalFindings: unifiedFindings.length,
    },
    complexity,
    security,
    deadCode,
    findings: unifiedFindings,
    analyzedAt: new Date().toISOString(),
    durationMs,
  };
}

export {
  BLOCKED_MODULES,
  COMPLEXITY_THRESHOLDS,
  MAX_SOURCE_BYTES,
  WARNED_MODULES,
  computeComplexity,
  detectDeadCode,
  parseSource,
  scanSecurity,
};
