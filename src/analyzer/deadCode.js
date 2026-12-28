import traverseModule from '@babel/traverse';
import { SEVERITY } from './rules.js';

const traverse = traverseModule.default ?? traverseModule;

const TERMINATOR_TYPES = new Set([
  'ReturnStatement',
  'ThrowStatement',
  'BreakStatement',
  'ContinueStatement',
]);

/**
 * Format a Babel AST terminator type into a concise keyword.
 *
 * @param {string} type
 * @returns {string}
 */
function terminatorKeyword(type) {
  switch (type) {
    case 'ReturnStatement':
      return 'return';
    case 'ThrowStatement':
      return 'throw';
    case 'BreakStatement':
      return 'break';
    case 'ContinueStatement':
      return 'continue';
    default:
      return type;
  }
}

/**
 * Create a standardized dead-code finding object.
 */
function createFinding({ ruleId, message, node, subtype }) {
  const loc = node?.loc;
  return {
    ruleId,
    type: 'dead-code',
    subtype,
    severity: SEVERITY.WARNING,
    message,
    line: loc?.start.line ?? 1,
    column: loc ? loc.start.column + 1 : 1,
    endLine: loc?.end.line ?? loc?.start.line ?? 1,
  };
}

/**
 * Evaluate unambiguous static boolean test expressions.
 * Returns `true`, `false`, or `null` if not statically known.
 *
 * @param {import('@babel/types').Node | null | undefined} node
 * @returns {boolean | null}
 */
function evaluateStaticBoolean(node) {
  if (!node) return null;
  if (node.type === 'BooleanLiteral') return node.value;
  if (node.type === 'NullLiteral') return false;
  if (node.type === 'UnaryExpression' && node.operator === '!') {
    const inner = evaluateStaticBoolean(node.argument);
    return inner === null ? null : !inner;
  }
  if (node.type === 'Identifier' && node.name === 'undefined') return false;
  return null;
}

/**
 * Determine whether a statement is hoisted and therefore still reachable after a terminator.
 *
 * @param {import('@babel/types').Statement} stmt
 * @returns {boolean}
 */
function isHoistedNoOp(stmt) {
  if (stmt.type === 'EmptyStatement') return true;
  if (stmt.type === 'FunctionDeclaration') return true;
  if (
    stmt.type === 'VariableDeclaration' &&
    stmt.kind === 'var' &&
    stmt.declarations.every((decl) => decl.init === null)
  ) {
    return true;
  }
  // TypeScript compile-time-only declarations emit no runtime code.
  if (
    stmt.type === 'TSTypeAliasDeclaration' ||
    stmt.type === 'TSInterfaceDeclaration' ||
    stmt.type === 'TSDeclareFunction'
  ) {
    return true;
  }
  return false;
}

/**
 * Scan a list of sequential statements for code appearing after a control-flow terminator.
 *
 * @param {import('@babel/types').Statement[]} statements
 * @param {Array<object>} findings
 */
function scanStatementList(statements, findings) {
  let terminator = null;

  for (const stmt of statements) {
    if (terminator) {
      if (isHoistedNoOp(stmt)) continue;
      const kw = terminatorKeyword(terminator.type);
      findings.push(
        createFinding({
          ruleId: 'UNREACHABLE_CODE',
          subtype: 'unreachable-statement',
          message: `Unreachable code detected after '${kw}' statement.`,
          node: stmt,
        })
      );
      continue;
    }

    if (TERMINATOR_TYPES.has(stmt.type)) {
      terminator = stmt;
    }
  }
}

/**
 * Determine whether a Babel binding belongs to an exported declaration.
 *
 * @param {import('@babel/traverse').Binding} binding
 * @returns {boolean}
 */
function isExportedBinding(binding) {
  const path = binding.path;
  if (path.parentPath?.isExportNamedDeclaration() || path.parentPath?.isExportDefaultDeclaration()) {
    return true;
  }
  if (
    path.isVariableDeclarator() &&
    (path.parentPath?.parentPath?.isExportNamedDeclaration() ||
      path.parentPath?.parentPath?.isExportDefaultDeclaration())
  ) {
    return true;
  }
  return false;
}

/**
 * Detect unreachable statements, constant conditional branches, and unused declarations.
 *
 * @param {import('@babel/types').File} ast
 * @returns {Array<object>}
 */
export function detectDeadCode(ast) {
  /** @type {Array<object>} */
  const findings = [];
  /** @type {Set<string>} */
  const seenUnused = new Set();

  const reportUnusedBinding = (binding) => {
    const name = binding.identifier?.name;
    if (!name || name.startsWith('_')) return;
    if (binding.referenced) return;
    if (binding.kind === 'param') return;
    if (binding.kind === 'module') return; // Imports handled separately if desired; avoid noisy false positives on JSX/types.
    if (isExportedBinding(binding)) return;

    const loc = binding.identifier.loc;
    const line = loc?.start.line ?? 1;
    const column = loc ? loc.start.column + 1 : 1;
    const dedupeKey = `${name}:${line}:${column}`;
    if (seenUnused.has(dedupeKey)) return;
    seenUnused.add(dedupeKey);

    const kindLabel = binding.path.isFunctionDeclaration()
      ? 'Function'
      : binding.path.isClassDeclaration()
        ? 'Class'
        : 'Variable';

    findings.push(
      createFinding({
        ruleId: 'UNUSED_DECLARATION',
        subtype: 'unused-binding',
        message: `${kindLabel} '${name}' is declared but never used.`,
        node: binding.identifier,
      })
    );
  };

  traverse(ast, {
    Program(path) {
      scanStatementList(path.node.body, findings);
    },
    BlockStatement(path) {
      scanStatementList(path.node.body, findings);
    },
    SwitchCase(path) {
      scanStatementList(path.node.consequent, findings);
    },
    IfStatement(path) {
      const value = evaluateStaticBoolean(path.node.test);
      if (value === false) {
        findings.push(
          createFinding({
            ruleId: 'CONSTANT_CONDITION',
            subtype: 'dead-branch',
            message: "Condition is always false; the 'if' branch is unreachable.",
            node: path.node.consequent,
          })
        );
      } else if (value === true && path.node.alternate) {
        findings.push(
          createFinding({
            ruleId: 'CONSTANT_CONDITION',
            subtype: 'dead-branch',
            message: "Condition is always true; the 'else' branch is unreachable.",
            node: path.node.alternate,
          })
        );
      }
    },
    WhileStatement(path) {
      const value = evaluateStaticBoolean(path.node.test);
      if (value === false) {
        findings.push(
          createFinding({
            ruleId: 'CONSTANT_CONDITION',
            subtype: 'dead-loop',
            message: 'Loop condition is always false; the loop body is unreachable.',
            node: path.node.body,
          })
        );
      }
    },
    ForStatement(path) {
      const value = evaluateStaticBoolean(path.node.test);
      if (value === false) {
        findings.push(
          createFinding({
            ruleId: 'CONSTANT_CONDITION',
            subtype: 'dead-loop',
            message: 'For-loop condition is always false; the loop body is unreachable.',
            node: path.node.body,
          })
        );
      }
    },
    ConditionalExpression(path) {
      const value = evaluateStaticBoolean(path.node.test);
      if (value === false) {
        findings.push(
          createFinding({
            ruleId: 'CONSTANT_CONDITION',
            subtype: 'dead-branch',
            message: 'Ternary condition is always false; the truthy branch is unreachable.',
            node: path.node.consequent,
          })
        );
      } else if (value === true) {
        findings.push(
          createFinding({
            ruleId: 'CONSTANT_CONDITION',
            subtype: 'dead-branch',
            message: 'Ternary condition is always true; the falsy branch is unreachable.',
            node: path.node.alternate,
          })
        );
      }
    },
    Scope(path) {
      // Skip catch clause parameter bindings; empty catches/unused error vars are common.
      const bindings = Object.values(path.scope.bindings);
      for (const binding of bindings) {
        if (binding.path.parentPath?.isCatchClause()) continue;
        reportUnusedBinding(binding);
      }
    },
  });

  findings.sort((a, b) => a.line - b.line || a.column - b.column);
  return findings;
}
