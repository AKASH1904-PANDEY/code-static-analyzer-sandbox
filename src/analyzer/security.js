import traverseModule from '@babel/traverse';
import {
  BLOCKED_CODE_EXEC_GLOBALS,
  BLOCKED_COMPUTED_KEYS,
  BLOCKED_MODULES,
  BLOCKED_NETWORK_GLOBALS,
  BLOCKED_NEW_GLOBALS,
  BLOCKED_PROCESS_PROPS,
  BLOCKING_SEVERITIES,
  GLOBAL_OBJECTS,
  SEVERITY,
  TIMER_FUNCTIONS,
  WARNED_MODULES,
  WARNED_PROCESS_PROPS,
  normalizeModuleName,
} from './rules.js';

const traverse = traverseModule.default ?? traverseModule;

/**
 * Evaluate a constant string expression (string literal, static template literal,
 * or string concatenation like `'child_' + 'process'`).
 *
 * @param {import('@babel/types').Node | null | undefined} node
 * @returns {string | null}
 */
function evaluateConstantString(node) {
  if (!node) return null;
  if (node.type === 'StringLiteral') return node.value;
  if (node.type === 'TemplateLiteral' && node.expressions.length === 0) {
    return node.quasis.map((q) => q.value.cooked ?? q.value.raw).join('');
  }
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    const left = evaluateConstantString(node.left);
    const right = evaluateConstantString(node.right);
    if (left !== null && right !== null) return left + right;
  }
  return null;
}

/**
 * Unwrap parenthesized/sequence expressions such as `(0, eval)('...')`.
 *
 * @param {import('@babel/types').Node} node
 * @returns {import('@babel/types').Node}
 */
function unwrapExpression(node) {
  let current = node;
  while (current) {
    if (current.type === 'SequenceExpression' && current.expressions.length > 0) {
      current = current.expressions[current.expressions.length - 1];
      continue;
    }
    if (
      current.type === 'TSAsExpression' ||
      current.type === 'TSTypeAssertion' ||
      current.type === 'TSNonNullExpression' ||
      current.type === 'ParenthesizedExpression'
    ) {
      current = current.expression;
      continue;
    }
    break;
  }
  return current;
}

/**
 * Extract the static property name from a MemberExpression or OptionalMemberExpression.
 *
 * @param {import('@babel/types').MemberExpression | import('@babel/types').OptionalMemberExpression} node
 * @returns {string | null}
 */
function getMemberPropertyName(node) {
  if (!node.computed && node.property.type === 'Identifier') {
    return node.property.name;
  }
  if (node.computed) {
    return evaluateConstantString(node.property);
  }
  return null;
}

/**
 * Determine whether a loop test expression is trivially always truthy.
 *
 * @param {import('@babel/types').Node | null | undefined} test
 * @returns {boolean}
 */
function isAlwaysTruthyLoopTest(test) {
  if (!test) return true; // e.g., for (;;)
  if (test.type === 'BooleanLiteral' && test.value === true) return true;
  if (test.type === 'NumericLiteral' && test.value !== 0) return true;
  if (test.type === 'UnaryExpression' && test.operator === '!' && test.argument.type === 'BooleanLiteral') {
    return test.argument.value === false;
  }
  return false;
}

/**
 * Check if a node is positioned purely as a declaration name or non-computed object key.
 *
 * @param {import('@babel/traverse').NodePath} path
 * @returns {boolean}
 */
function isNonEvaluatedIdentifierPosition(path) {
  const { parent, key } = path;
  if (!parent) return false;
  if ((parent.type === 'MemberExpression' || parent.type === 'OptionalMemberExpression') && key === 'property' && !parent.computed) {
    return true;
  }
  if (parent.type === 'ObjectProperty' && key === 'key' && !parent.computed) return true;
  if (parent.type === 'ObjectMethod' && key === 'key' && !parent.computed) return true;
  if (parent.type === 'ClassProperty' && key === 'key' && !parent.computed) return true;
  if (parent.type === 'ClassMethod' && key === 'key' && !parent.computed) return true;
  if (parent.type === 'ImportSpecifier' || parent.type === 'ImportDefaultSpecifier' || parent.type === 'ImportNamespaceSpecifier') {
    return true;
  }
  if (parent.type === 'ExportSpecifier') return true;
  if (parent.type === 'LabeledStatement' || parent.type === 'BreakStatement' || parent.type === 'ContinueStatement') {
    return true;
  }
  if (parent.type === 'VariableDeclarator' && key === 'id') return true;
  if (parent.type === 'FunctionDeclaration' && key === 'id') return true;
  if (parent.type === 'FunctionExpression' && key === 'id') return true;
  if (parent.type === 'ClassDeclaration' && key === 'id') return true;
  if (parent.type === 'ClassExpression' && key === 'id') return true;
  if (key === 'params') return true;
  if (parent.type?.startsWith('TS')) return true;
  return false;
}

/**
 * Scan a Babel AST for unsafe patterns, blocked modules, sandbox escape attempts,
 * network access, and resource/infinite-loop warnings.
 *
 * @param {import('@babel/types').File} ast
 * @returns {{ findings: Array<object>, blockedReasons: string[] }}
 */
export function scanSecurity(ast) {
  /** @type {Array<object>} */
  const findings = [];
  /** @type {Set<string>} */
  const dedupe = new Set();
  /** @type {WeakMap<import('@babel/traverse').Binding, string>} */
  const aliasMap = new WeakMap();

  const report = ({ ruleId, severity, message, node, subtype = 'security-rule' }) => {
    const loc = node?.loc;
    const line = loc?.start.line ?? 1;
    const column = loc ? loc.start.column + 1 : 1;
    const key = `${ruleId}:${line}:${column}`;
    if (dedupe.has(key)) return;
    dedupe.add(key);

    findings.push({
      ruleId,
      type: 'security',
      subtype,
      severity,
      blocking: BLOCKING_SEVERITIES.has(severity),
      message,
      line,
      column,
      endLine: loc?.end.line ?? line,
    });
  };

  /**
   * Resolve an identifier to its canonical global symbol (including local aliases).
   *
   * @param {import('@babel/traverse').Scope} scope
   * @param {import('@babel/types').Node} node
   * @returns {string | null}
   */
  const resolveSymbol = (scope, node) => {
    const target = unwrapExpression(node);
    if (target.type !== 'Identifier') return null;

    const binding = scope?.getBinding(target.name);
    if (binding && aliasMap.has(binding)) {
      return aliasMap.get(binding);
    }
    return target.name;
  };

  /**
   * Validate a module specifier string against blocked and warned lists.
   */
  const checkModuleSpecifier = (rawSpecifier, node, via = 'import') => {
    const normalized = normalizeModuleName(rawSpecifier);
    if (BLOCKED_MODULES.has(normalized)) {
      report({
        ruleId: 'BLOCKED_MODULE',
        severity: SEVERITY.CRITICAL,
        subtype: 'module-access',
        message: `Blocked module '${rawSpecifier}' accessed via ${via}.`,
        node,
      });
      return;
    }
    if (WARNED_MODULES.has(normalized)) {
      report({
        ruleId: 'WARNED_MODULE',
        severity: SEVERITY.WARNING,
        subtype: 'module-access',
        message: `Module '${rawSpecifier}' accessed via ${via}; ensure sandbox isolation is appropriate.`,
        node,
      });
    }
  };

  const checkCallOrOptionalCall = (path) => {
    const { node, scope } = path;
    const callee = unwrapExpression(node.callee);

    // Dynamic ES import(...)
    if (callee.type === 'Import') {
      const arg = node.arguments[0];
      const spec = evaluateConstantString(arg);
      if (spec !== null) {
        checkModuleSpecifier(spec, node, 'dynamic import()');
      } else {
        report({
          ruleId: 'DYNAMIC_IMPORT',
          severity: SEVERITY.HIGH,
          subtype: 'module-access',
          message: 'Dynamic import() with a non-literal expression is blocked.',
          node,
        });
      }
      return;
    }

    // Direct or aliased Identifier calls
    if (callee.type === 'Identifier') {
      const resolved = resolveSymbol(scope, callee);

      if (resolved === 'require') {
        const arg = node.arguments[0];
        const spec = evaluateConstantString(arg);
        if (spec !== null) {
          checkModuleSpecifier(spec, node, 'require()');
        } else {
          report({
            ruleId: 'DYNAMIC_REQUIRE',
            severity: SEVERITY.HIGH,
            subtype: 'module-access',
            message: 'Dynamic require() with a non-literal argument is blocked.',
            node,
          });
        }
        return;
      }

      if (resolved === 'createRequire') {
        report({
          ruleId: 'BLOCKED_CREATE_REQUIRE',
          severity: SEVERITY.CRITICAL,
          subtype: 'module-access',
          message: 'createRequire() is blocked because it bypasses static module inspection.',
          node,
        });
        return;
      }

      if (BLOCKED_CODE_EXEC_GLOBALS.has(resolved)) {
        report({
          ruleId: resolved === 'eval' ? 'BLOCKED_EVAL' : 'BLOCKED_FUNCTION_CONSTRUCTOR',
          severity: SEVERITY.CRITICAL,
          subtype: 'code-execution',
          message: `Dynamic code execution via '${resolved}()' is blocked.`,
          node,
        });
        return;
      }

      if (BLOCKED_NETWORK_GLOBALS.has(resolved)) {
        report({
          ruleId: 'BLOCKED_NETWORK_API',
          severity: SEVERITY.CRITICAL,
          subtype: 'network-access',
          message: `Network/host API '${resolved}()' is blocked.`,
          node,
        });
        return;
      }

      if (TIMER_FUNCTIONS.has(resolved)) {
        const firstArg = node.arguments[0];
        if (firstArg && evaluateConstantString(firstArg) !== null) {
          report({
            ruleId: 'STRING_TIMER_EVAL',
            severity: SEVERITY.CRITICAL,
            subtype: 'code-execution',
            message: `Passing a string to '${resolved}()' behaves like eval() and is blocked.`,
            node,
          });
        } else {
          report({
            ruleId: 'TIMER_USAGE',
            severity: SEVERITY.WARNING,
            subtype: 'timing',
            message: `Timer function '${resolved}()' used; execution remains subject to sandbox timeout.`,
            node,
          });
        }
        return;
      }
    }

    // Member expression calls (e.g., globalThis.eval, require.resolve, Object.setPrototypeOf)
    if (callee.type === 'MemberExpression' || callee.type === 'OptionalMemberExpression') {
      const objSymbol = resolveSymbol(scope, callee.object);
      const propName = getMemberPropertyName(callee);

      if (objSymbol === 'require' && propName === 'resolve') {
        const spec = evaluateConstantString(node.arguments[0]);
        if (spec !== null) {
          checkModuleSpecifier(spec, node, 'require.resolve()');
        } else {
          report({
            ruleId: 'DYNAMIC_REQUIRE',
            severity: SEVERITY.HIGH,
            subtype: 'module-access',
            message: 'Dynamic require.resolve() with a non-literal argument is blocked.',
            node,
          });
        }
        return;
      }

      if (objSymbol === 'Object' && propName === 'setPrototypeOf') {
        report({
          ruleId: 'PROTOTYPE_POLLUTION',
          severity: SEVERITY.HIGH,
          subtype: 'prototype-escape',
          message: 'Object.setPrototypeOf() is blocked to prevent prototype pollution.',
          node,
        });
        return;
      }

      if (objSymbol === 'Reflect' && propName === 'construct') {
        report({
          ruleId: 'REFLECT_CONSTRUCT',
          severity: SEVERITY.HIGH,
          subtype: 'prototype-escape',
          message: 'Reflect.construct() is blocked due to dynamic constructor invocation risk.',
          node,
        });
        return;
      }

      if (GLOBAL_OBJECTS.has(objSymbol) && propName && BLOCKED_CODE_EXEC_GLOBALS.has(propName)) {
        report({
          ruleId: propName === 'eval' ? 'BLOCKED_EVAL' : 'BLOCKED_FUNCTION_CONSTRUCTOR',
          severity: SEVERITY.CRITICAL,
          subtype: 'code-execution',
          message: `Dynamic code execution via '${objSymbol}.${propName}()' is blocked.`,
          node,
        });
        return;
      }

      if (GLOBAL_OBJECTS.has(objSymbol) && propName && BLOCKED_NETWORK_GLOBALS.has(propName)) {
        report({
          ruleId: 'BLOCKED_NETWORK_API',
          severity: SEVERITY.CRITICAL,
          subtype: 'network-access',
          message: `Network/host API '${objSymbol}.${propName}()' is blocked.`,
          node,
        });
        return;
      }

      if (GLOBAL_OBJECTS.has(objSymbol) && propName === 'require') {
        const spec = evaluateConstantString(node.arguments[0]);
        if (spec !== null) {
          checkModuleSpecifier(spec, node, `${objSymbol}.require()`);
        } else {
          report({
            ruleId: 'DYNAMIC_REQUIRE',
            severity: SEVERITY.HIGH,
            subtype: 'module-access',
            message: `Dynamic ${objSymbol}.require() with a non-literal argument is blocked.`,
            node,
          });
        }
        return;
      }

      if (GLOBAL_OBJECTS.has(objSymbol) && propName && TIMER_FUNCTIONS.has(propName)) {
        const firstArg = node.arguments[0];
        if (firstArg && evaluateConstantString(firstArg) !== null) {
          report({
            ruleId: 'STRING_TIMER_EVAL',
            severity: SEVERITY.CRITICAL,
            subtype: 'code-execution',
            message: `Passing a string to '${objSymbol}.${propName}()' behaves like eval() and is blocked.`,
            node,
          });
        }
      }
    }
  };

  const checkMemberAccess = (path) => {
    const { node, scope } = path;
    const propName = getMemberPropertyName(node);
    const objSymbol = resolveSymbol(scope, node.object);

    // Classic sandbox escape chain: ("").constructor.constructor(...)
    if (
      propName === 'constructor' &&
      (node.object.type === 'MemberExpression' || node.object.type === 'OptionalMemberExpression') &&
      getMemberPropertyName(node.object) === 'constructor'
    ) {
      report({
        ruleId: 'PROTOTYPE_CONSTRUCTOR_ESCAPE',
        severity: SEVERITY.CRITICAL,
        subtype: 'sandbox-escape',
        message: 'Chained `.constructor.constructor` access is blocked as a sandbox escape vector.',
        node,
      });
      return;
    }

    if (propName === '__proto__') {
      report({
        ruleId: 'PROTOTYPE_POLLUTION',
        severity: SEVERITY.HIGH,
        subtype: 'prototype-escape',
        message: 'Direct access to `__proto__` is blocked to prevent prototype pollution.',
        node,
      });
      return;
    }

    if (objSymbol === 'process' && propName) {
      if (BLOCKED_PROCESS_PROPS.has(propName)) {
        report({
          ruleId: 'BLOCKED_PROCESS_ACCESS',
          severity: SEVERITY.CRITICAL,
          subtype: 'host-access',
          message: `Access to 'process.${propName}' is blocked.`,
          node,
        });
        return;
      }
      if (WARNED_PROCESS_PROPS.has(propName)) {
        report({
          ruleId: 'WARNED_PROCESS_ACCESS',
          severity: SEVERITY.WARNING,
          subtype: 'host-access',
          message: `Access to 'process.${propName}' may interfere with sandbox execution.`,
          node,
        });
        return;
      }
    }

    if (objSymbol === 'module' && (propName === 'constructor' || propName === '_compile' || propName === 'require')) {
      report({
        ruleId: 'MODULE_ESCAPE',
        severity: SEVERITY.CRITICAL,
        subtype: 'sandbox-escape',
        message: `Access to 'module.${propName}' is blocked.`,
        node,
      });
      return;
    }

    if (objSymbol === 'require' && (propName === 'cache' || propName === 'main' || propName === 'extensions')) {
      report({
        ruleId: 'REQUIRE_INTERNALS',
        severity: SEVERITY.HIGH,
        subtype: 'module-access',
        message: `Access to 'require.${propName}' is blocked.`,
        node,
      });
      return;
    }

    if (GLOBAL_OBJECTS.has(objSymbol) && propName && BLOCKED_COMPUTED_KEYS.has(propName)) {
      report({
        ruleId: 'BLOCKED_GLOBAL_ACCESS',
        severity: SEVERITY.CRITICAL,
        subtype: 'sandbox-escape',
        message: `Indirect access to '${objSymbol}[${JSON.stringify(propName)}]' is blocked.`,
        node,
      });
      return;
    }

    if (GLOBAL_OBJECTS.has(objSymbol) && propName && BLOCKED_NETWORK_GLOBALS.has(propName)) {
      report({
        ruleId: 'BLOCKED_NETWORK_API',
        severity: SEVERITY.CRITICAL,
        subtype: 'network-access',
        message: `Network/host API '${objSymbol}.${propName}' is blocked.`,
        node,
      });
      return;
    }

    if (node.computed && propName && (propName === 'eval' || propName === 'Function')) {
      report({
        ruleId: 'BLOCKED_DYNAMIC_LOOKUP',
        severity: SEVERITY.HIGH,
        subtype: 'code-execution',
        message: `Computed property lookup for '${propName}' is blocked.`,
        node,
      });
    }
  };

  traverse(ast, {
    // First pass in AST order: record simple identifier aliases (e.g., `const r = require;`)
    VariableDeclarator(path) {
      const { id, init } = path.node;
      if (id.type !== 'Identifier' || !init) return;
      const binding = path.scope.getBinding(id.name);
      if (!binding) return;

      const resolved = resolveSymbol(path.scope, init);
      if (
        resolved &&
        (resolved === 'require' ||
          resolved === 'process' ||
          resolved === 'module' ||
          resolved === 'createRequire' ||
          GLOBAL_OBJECTS.has(resolved) ||
          BLOCKED_CODE_EXEC_GLOBALS.has(resolved) ||
          BLOCKED_NETWORK_GLOBALS.has(resolved))
      ) {
        aliasMap.set(binding, resolved);
      }
    },

    ImportDeclaration(path) {
      const spec = path.node.source?.value;
      if (typeof spec === 'string') {
        checkModuleSpecifier(spec, path.node, 'import');
      }
    },

    ExportNamedDeclaration(path) {
      const spec = path.node.source?.value;
      if (typeof spec === 'string') {
        checkModuleSpecifier(spec, path.node, 'export from');
      }
    },

    ExportAllDeclaration(path) {
      const spec = path.node.source?.value;
      if (typeof spec === 'string') {
        checkModuleSpecifier(spec, path.node, 'export * from');
      }
    },

    // Babel 8 / modern @babel/parser emits ImportExpression for dynamic import(...)
    ImportExpression(path) {
      const spec = evaluateConstantString(path.node.source);
      if (spec !== null) {
        checkModuleSpecifier(spec, path.node, 'dynamic import()');
      } else {
        report({
          ruleId: 'DYNAMIC_IMPORT',
          severity: SEVERITY.HIGH,
          subtype: 'module-access',
          message: 'Dynamic import() with a non-literal expression is blocked.',
          node: path.node,
        });
      }
    },

    CallExpression: checkCallOrOptionalCall,
    OptionalCallExpression: checkCallOrOptionalCall,

    NewExpression(path) {
      const { node, scope } = path;
      const callee = unwrapExpression(node.callee);

      if (callee.type === 'Identifier') {
        const resolved = resolveSymbol(scope, callee);
        if (BLOCKED_NEW_GLOBALS.has(resolved)) {
          report({
            ruleId: BLOCKED_CODE_EXEC_GLOBALS.has(resolved)
              ? 'BLOCKED_FUNCTION_CONSTRUCTOR'
              : 'BLOCKED_CONSTRUCTOR',
            severity: SEVERITY.CRITICAL,
            subtype: BLOCKED_CODE_EXEC_GLOBALS.has(resolved) ? 'code-execution' : 'sandbox-escape',
            message: `Instantiating 'new ${resolved}()' is blocked.`,
            node,
          });
        }
        return;
      }

      if (callee.type === 'MemberExpression' || callee.type === 'OptionalMemberExpression') {
        const objSymbol = resolveSymbol(scope, callee.object);
        const propName = getMemberPropertyName(callee);
        if (GLOBAL_OBJECTS.has(objSymbol) && propName && BLOCKED_NEW_GLOBALS.has(propName)) {
          report({
            ruleId: BLOCKED_CODE_EXEC_GLOBALS.has(propName)
              ? 'BLOCKED_FUNCTION_CONSTRUCTOR'
              : 'BLOCKED_CONSTRUCTOR',
            severity: SEVERITY.CRITICAL,
            subtype: BLOCKED_CODE_EXEC_GLOBALS.has(propName) ? 'code-execution' : 'sandbox-escape',
            message: `Instantiating 'new ${objSymbol}.${propName}()' is blocked.`,
            node,
          });
        }
      }
    },

    MemberExpression: checkMemberAccess,
    OptionalMemberExpression: checkMemberAccess,

    Identifier(path) {
      if (isNonEvaluatedIdentifierPosition(path)) return;
      const name = path.node.name;

      // Skip direct callee positions already reported by CallExpression / NewExpression.
      if (
        (path.parentPath?.isCallExpression() ||
          path.parentPath?.isOptionalCallExpression() ||
          path.parentPath?.isNewExpression()) &&
        path.key === 'callee'
      ) {
        return;
      }

      // Skip object position of a handled member expression (e.g., `process.env`, `globalThis.eval`).
      if (
        (path.parentPath?.isMemberExpression() || path.parentPath?.isOptionalMemberExpression()) &&
        path.key === 'object'
      ) {
        return;
      }

      // Skip sequence-wrapped direct calls like `(0, eval)('...')`.
      if (path.parentPath?.isSequenceExpression()) {
        const grandParent = path.parentPath.parentPath;
        if (
          (grandParent?.isCallExpression() || grandParent?.isOptionalCallExpression()) &&
          path.parentPath.key === 'callee'
        ) {
          return;
        }
      }

      if (BLOCKED_CODE_EXEC_GLOBALS.has(name)) {
        report({
          ruleId: name === 'eval' ? 'BLOCKED_EVAL_REFERENCE' : 'BLOCKED_FUNCTION_REFERENCE',
          severity: SEVERITY.HIGH,
          subtype: 'code-execution',
          message: `Reference to dangerous global '${name}' is blocked.`,
          node: path.node,
        });
      }
    },

    WithStatement(path) {
      report({
        ruleId: 'WITH_STATEMENT',
        severity: SEVERITY.WARNING,
        subtype: 'unsafe-syntax',
        message: "The 'with' statement obscures lexical scope and is discouraged.",
        node: path.node,
      });
    },

    WhileStatement(path) {
      if (isAlwaysTruthyLoopTest(path.node.test)) {
        report({
          ruleId: 'INFINITE_LOOP_RISK',
          severity: SEVERITY.WARNING,
          subtype: 'resource-risk',
          message: 'Potentially infinite `while` loop detected; execution will be capped by timeout.',
          node: path.node,
        });
      }
    },

    DoWhileStatement(path) {
      if (isAlwaysTruthyLoopTest(path.node.test)) {
        report({
          ruleId: 'INFINITE_LOOP_RISK',
          severity: SEVERITY.WARNING,
          subtype: 'resource-risk',
          message: 'Potentially infinite `do...while` loop detected; execution will be capped by timeout.',
          node: path.node,
        });
      }
    },

    ForStatement(path) {
      if (isAlwaysTruthyLoopTest(path.node.test)) {
        report({
          ruleId: 'INFINITE_LOOP_RISK',
          severity: SEVERITY.WARNING,
          subtype: 'resource-risk',
          message: 'Potentially infinite `for` loop detected; execution will be capped by timeout.',
          node: path.node,
        });
      }
    },
  });

  const blockedReasons = findings.filter((f) => f.blocking).map((f) => `${f.ruleId} (L${f.line}): ${f.message}`);

  return { findings, blockedReasons };
}
