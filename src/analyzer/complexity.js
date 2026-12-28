import traverseModule from '@babel/traverse';
import { getComplexityRating } from './rules.js';

const traverse = traverseModule.default ?? traverseModule;

const LOGICAL_ASSIGNMENT_OPS = new Set(['&&=', '||=', '??=']);

/**
 * Determine a readable name for a function-like AST node.
 *
 * @param {import('@babel/traverse').NodePath} path
 * @returns {string}
 */
function inferFunctionName(path) {
  const { node, parent, parentPath } = path;

  if (node.id?.name) return node.id.name;

  if (node.key) {
    if (node.key.type === 'Identifier') return node.key.name;
    if (node.key.type === 'PrivateName') return `#${node.key.id.name}`;
    if (node.key.type === 'StringLiteral') return node.key.value;
    if (node.key.type === 'NumericLiteral') return String(node.key.value);
  }

  if (parent?.type === 'VariableDeclarator' && parent.id?.type === 'Identifier') {
    return parent.id.name;
  }

  if (parent?.type === 'AssignmentExpression') {
    if (parent.left?.type === 'Identifier') return parent.left.name;
    if (parent.left?.type === 'MemberExpression' && parent.left.property?.type === 'Identifier') {
      return parent.left.property.name;
    }
  }

  if (parent?.type === 'ObjectProperty' && parent.key) {
    if (parent.key.type === 'Identifier') return parent.key.name;
    if (parent.key.type === 'StringLiteral') return parent.key.value;
  }

  if (parent?.type === 'ClassProperty' && parent.key?.type === 'Identifier') {
    return parent.key.name;
  }

  if (parentPath?.isExportDefaultDeclaration()) {
    return 'default';
  }

  return '<anonymous>';
}

/**
 * Return a concise label for the function AST kind.
 *
 * @param {string} type
 * @returns {string}
 */
function formatFunctionKind(type) {
  switch (type) {
    case 'FunctionDeclaration':
      return 'function';
    case 'FunctionExpression':
      return 'function-expression';
    case 'ArrowFunctionExpression':
      return 'arrow-function';
    case 'ObjectMethod':
      return 'object-method';
    case 'ClassMethod':
      return 'class-method';
    case 'ClassPrivateMethod':
      return 'private-method';
    default:
      return type;
  }
}

/**
 * Compute McCabe cyclomatic complexity for a Babel AST.
 *
 * - `total` is `1 + total decision points` across the entire file.
 * - Each function entry reports `1 + decision points directly inside that function`
 *   (excluding nested functions' internal branches).
 *
 * @param {import('@babel/types').File} ast
 */
export function computeComplexity(ast) {
  let totalDecisionPoints = 0;
  /** @type {Array<{ name: string, type: string, complexity: number, line: number, endLine: number, column: number, rating: string }>} */
  const functions = [];
  /** @type {Array<{ name: string, type: string, complexity: number, line: number, endLine: number, column: number }>} */
  const stack = [];

  const increment = () => {
    totalDecisionPoints += 1;
    if (stack.length > 0) {
      stack[stack.length - 1].complexity += 1;
    }
  };

  const enterFunction = (path) => {
    const loc = path.node.loc;
    const entry = {
      name: inferFunctionName(path),
      type: formatFunctionKind(path.node.type),
      complexity: 1,
      line: loc?.start.line ?? 1,
      endLine: loc?.end.line ?? loc?.start.line ?? 1,
      column: loc ? loc.start.column + 1 : 1,
    };
    stack.push(entry);
  };

  const exitFunction = () => {
    const entry = stack.pop();
    if (entry) {
      functions.push({
        ...entry,
        rating: getComplexityRating(entry.complexity),
      });
    }
  };

  traverse(ast, {
    Function: {
      enter: enterFunction,
      exit: exitFunction,
    },
    IfStatement: increment,
    ForStatement: increment,
    ForInStatement: increment,
    ForOfStatement: increment,
    WhileStatement: increment,
    DoWhileStatement: increment,
    CatchClause: increment,
    ConditionalExpression: increment,
    LogicalExpression: increment,
    SwitchCase(path) {
      // Count each `case`, ignore `default`.
      if (path.node.test !== null) {
        increment();
      }
    },
    AssignmentExpression(path) {
      if (LOGICAL_ASSIGNMENT_OPS.has(path.node.operator)) {
        increment();
      }
    },
  });

  functions.sort((a, b) => a.line - b.line || a.column - b.column);

  const total = 1 + totalDecisionPoints;
  const maxFunctionComplexity =
    functions.length > 0 ? Math.max(...functions.map((fn) => fn.complexity)) : total;
  const averageFunctionComplexity =
    functions.length > 0
      ? Number((functions.reduce((sum, fn) => sum + fn.complexity, 0) / functions.length).toFixed(2))
      : total;

  return {
    total,
    decisionPoints: totalDecisionPoints,
    maxFunctionComplexity,
    averageFunctionComplexity,
    rating: getComplexityRating(total),
    functions,
  };
}
