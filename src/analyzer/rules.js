/**
 * Security rules, module blocklists, and severity constants for AST static analysis.
 */

export const SEVERITY = Object.freeze({
  CRITICAL: 'critical',
  HIGH: 'high',
  MEDIUM: 'medium',
  WARNING: 'warning',
  INFO: 'info',
});

export const SEVERITY_RANK = Object.freeze({
  [SEVERITY.CRITICAL]: 4,
  [SEVERITY.HIGH]: 3,
  [SEVERITY.MEDIUM]: 2,
  [SEVERITY.WARNING]: 1,
  [SEVERITY.INFO]: 0,
});

export const BLOCKING_SEVERITIES = new Set([SEVERITY.CRITICAL, SEVERITY.HIGH]);

/**
 * Node built-in and dangerous modules strictly blocked from execution.
 * Normalized without the `node:` prefix before lookup.
 */
export const BLOCKED_MODULES = new Set([
  'child_process',
  'cluster',
  'dgram',
  'dns',
  'dns/promises',
  'fs',
  'fs/promises',
  'http',
  'http2',
  'https',
  'inspector',
  'inspector/promises',
  'module',
  'net',
  'perf_hooks',
  'readline',
  'readline/promises',
  'repl',
  'tls',
  'v8',
  'vm',
  'wasi',
  'worker_threads',
]);

/**
 * Modules that are allowed with a warning so users are informed of host/env exposure.
 */
export const WARNED_MODULES = new Set([
  'crypto',
  'os',
  'path',
  'path/posix',
  'path/win32',
  'process',
  'zlib',
]);

/**
 * Global object aliases commonly used to access dangerous globals indirectly.
 */
export const GLOBAL_OBJECTS = new Set(['global', 'globalThis', 'window', 'self']);

/**
 * Dangerous dynamic code execution identifiers (blocked when called or aliased).
 */
export const BLOCKED_CODE_EXEC_GLOBALS = new Set([
  'eval',
  'Function',
  'AsyncFunction',
  'GeneratorFunction',
  'AsyncGeneratorFunction',
]);

/**
 * Dangerous network/host APIs blocked when accessed or instantiated.
 */
export const BLOCKED_NETWORK_GLOBALS = new Set([
  'fetch',
  'XMLHttpRequest',
  'WebSocket',
  'EventSource',
  'navigator',
]);

/**
 * Dangerous runtime globals blocked on instantiation.
 */
export const BLOCKED_NEW_GLOBALS = new Set([
  ...BLOCKED_CODE_EXEC_GLOBALS,
  'Worker',
  'SharedWorker',
  'ServiceWorker',
  'WebSocket',
  'XMLHttpRequest',
  'SharedArrayBuffer',
]);

/**
 * Blocked properties on `process`.
 */
export const BLOCKED_PROCESS_PROPS = new Set([
  'binding',
  '_linkedBinding',
  'dlopen',
  'mainModule',
  'env',
  'kill',
  'seteuid',
  'setuid',
  'setegid',
  'setgid',
  'setgroups',
  'umask',
]);

/**
 * Warned (non-blocking) properties on `process`.
 */
export const WARNED_PROCESS_PROPS = new Set([
  'exit',
  'cwd',
  'chdir',
  'abort',
  'memoryUsage',
  'uptime',
]);

/**
 * Property keys disallowed in computed member access on global objects or prototypes.
 */
export const BLOCKED_COMPUTED_KEYS = new Set([
  'eval',
  'Function',
  'AsyncFunction',
  'GeneratorFunction',
  'AsyncGeneratorFunction',
  'require',
  'process',
  'child_process',
  '__proto__',
  'constructor',
  'prototype',
  'mainModule',
  'binding',
  'dlopen',
]);

/**
 * Timer functions that act like `eval` when passed a string as the first argument.
 */
export const TIMER_FUNCTIONS = new Set(['setTimeout', 'setInterval', 'setImmediate']);

/**
 * Complexity risk thresholds.
 */
export const COMPLEXITY_THRESHOLDS = Object.freeze({
  LOW_MAX: 5,
  MODERATE_MAX: 10,
  HIGH_MAX: 20,
});

/**
 * Default maximum allowed source code size in bytes to guard the parser against DoS.
 */
export const MAX_SOURCE_BYTES = 100 * 1024; // 100 KB

/**
 * Normalize a module specifier by trimming whitespace and stripping `node:` prefix.
 * Also collapses redundant leading `./` checks for bare module comparison.
 *
 * @param {string} specifier
 * @returns {string}
 */
export function normalizeModuleName(specifier) {
  const trimmed = specifier.trim();
  return trimmed.startsWith('node:') ? trimmed.slice(5) : trimmed;
}

/**
 * Map a numeric cyclomatic complexity score to a human-readable risk rating.
 *
 * @param {number} score
 * @returns {'low' | 'moderate' | 'high' | 'very-high'}
 */
export function getComplexityRating(score) {
  if (score <= COMPLEXITY_THRESHOLDS.LOW_MAX) return 'low';
  if (score <= COMPLEXITY_THRESHOLDS.MODERATE_MAX) return 'moderate';
  if (score <= COMPLEXITY_THRESHOLDS.HIGH_MAX) return 'high';
  return 'very-high';
}
