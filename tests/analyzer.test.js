import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeCode, MAX_SOURCE_BYTES } from '../src/analyzer/index.js';

describe('AST Static Analyzer — Parsing & Validation', () => {
  it('allows clean, safe JavaScript code', () => {
    const code = `
      function add(a, b) {
        return a + b;
      }
      console.log(add(2, 3));
    `;
    const result = analyzeCode(code);

    assert.equal(result.valid, true);
    assert.equal(result.allowed, true);
    assert.equal(result.blocked, false);
    assert.equal(result.language, 'javascript');
    assert.equal(result.syntaxErrors.length, 0);
    assert.equal(result.summary.blockingFindings, 0);
    assert.equal(result.complexity.total, 1);
    assert.equal(result.complexity.functions.length, 1);
    assert.equal(result.complexity.functions[0].name, 'add');
    assert.equal(result.complexity.functions[0].complexity, 1);
  });

  it('handles empty and comment-only code gracefully', () => {
    const result = analyzeCode('// just a comment\n   \n');
    assert.equal(result.valid, true);
    assert.equal(result.allowed, true);
    assert.equal(result.summary.linesOfCode, 0);
    assert.equal(result.complexity.total, 1);
    assert.equal(result.findings.length, 0);
  });

  it('parses TypeScript syntax including interfaces, enums, and generics', () => {
    const code = `
      interface User {
        name: string;
        age: number;
      }
      function greet<T extends User>(user: T): string {
        return user.age >= 18 ? 'Hello ' + user.name : 'Hi ' + user.name;
      }
      console.log(greet({ name: 'Ada', age: 28 }));
    `;
    const result = analyzeCode(code);

    assert.equal(result.valid, true);
    assert.equal(result.allowed, true);
    assert.equal(result.language, 'typescript');
    assert.equal(result.complexity.functions[0].complexity, 2);
  });

  it('parses TypeScript angle-bracket type assertion in auto mode', () => {
    const code = `
      const value: unknown = 'hello';
      const len = (<string>value).length;
      console.log(len);
    `;
    const result = analyzeCode(code, { language: 'auto' });

    assert.equal(result.valid, true);
    assert.equal(result.allowed, true);
    assert.equal(result.language, 'typescript');
  });

  it('parses JSX/TSX syntax', () => {
    const code = `
      interface Props { title: string; }
      export function Card({ title }: Props) {
        return <section><h1>{title}</h1></section>;
      }
    `;
    const result = analyzeCode(code);

    assert.equal(result.valid, true);
    assert.equal(result.allowed, true);
    assert.equal(result.language, 'tsx');
  });

  it('reports structured syntax errors with line and column', () => {
    const code = `const x = 1;\nfunction broken( {`;
    const result = analyzeCode(code);

    assert.equal(result.valid, false);
    assert.equal(result.allowed, false);
    assert.equal(result.blocked, true);
    assert.equal(result.syntaxErrors.length, 1);
    assert.equal(result.syntaxErrors[0].ruleId, 'SYNTAX_ERROR');
    assert.equal(result.syntaxErrors[0].line, 2);
    assert.ok(result.syntaxErrors[0].column >= 1);
  });

  it('rejects non-string input', () => {
    const result = analyzeCode(/** @type {any} */ (null));
    assert.equal(result.valid, false);
    assert.equal(result.blocked, true);
    assert.equal(result.syntaxErrors[0].ruleId, 'INVALID_INPUT');
  });

  it('rejects source code exceeding MAX_SOURCE_BYTES', () => {
    const oversized = 'const a = 1;\n'.repeat(Math.ceil(MAX_SOURCE_BYTES / 10));
    const result = analyzeCode(oversized);

    assert.equal(result.valid, false);
    assert.equal(result.blocked, true);
    assert.equal(result.syntaxErrors[0].ruleId, 'PAYLOAD_TOO_LARGE');
  });
});

describe('AST Static Analyzer — Cyclomatic Complexity', () => {
  it('computes accurate McCabe complexity across branches, loops, switch, ternary, logical ops, and catch', () => {
    const code = `
      function classify(x, items, flag) {
        if (x > 0 && flag) {
          for (let i = 0; i < items.length; i++) {
            switch (items[i]) {
              case 'a':
                break;
              case 'b':
                break;
              default:
                break;
            }
          }
        } else {
          try {
            const label = x === 0 ? 'zero' : 'neg';
            return label ?? 'fallback';
          } catch (err) {
            return err || 'error';
          }
        }
        return 'done';
      }
      console.log(classify(1, ['a'], true));
    `;
    const result = analyzeCode(code);
    assert.equal(result.valid, true);

    // Decision points:
    // if (+1), && (+1), for (+1), case 'a' (+1), case 'b' (+1),
    // ternary (+1), ?? (+1), catch (+1), || (+1) = 9
    // Complexity = 1 + 9 = 10 (default is excluded)
    assert.equal(result.complexity.total, 10);
    assert.equal(result.complexity.functions[0].name, 'classify');
    assert.equal(result.complexity.functions[0].complexity, 10);
    assert.equal(result.complexity.rating, 'moderate');
  });

  it('attributes nested function branches to the inner function, not the outer wrapper', () => {
    const code = `
      function makeChecker(min) {
        return (value) => (value > min && value < 100 ? 'ok' : 'bad');
      }
      console.log(makeChecker(5)(10));
    `;
    const result = analyzeCode(code);
    const outer = result.complexity.functions.find((fn) => fn.name === 'makeChecker');
    const inner = result.complexity.functions.find((fn) => fn.type === 'arrow-function');

    assert.equal(outer.complexity, 1);
    assert.equal(inner.complexity, 3); // 1 + (&&) + (?:)
    assert.equal(result.complexity.total, 3);
  });

  it('counts logical assignment operators and emits HIGH_COMPLEXITY warning above 10', () => {
    const code = `
      function overlyComplex(a, b, c, d, e, f, g, h, i, j) {
        let out = 0;
        if (a) out++;
        if (b) out++;
        if (c) out++;
        if (d) out++;
        if (e) out++;
        if (f) out++;
        if (g) out++;
        if (h) out++;
        if (i) out++;
        out ||= j;
        out ??= 1;
        return out;
      }
      console.log(overlyComplex(1,1,1,1,1,1,1,1,1,1));
    `;
    const result = analyzeCode(code);
    assert.equal(result.complexity.functions[0].complexity, 12);
    assert.equal(result.complexity.functions[0].rating, 'high');
    assert.ok(result.findings.some((f) => f.ruleId === 'HIGH_COMPLEXITY'));
    assert.equal(result.allowed, true); // warning only
  });
});

describe('AST Static Analyzer — Security Blocking & Evasion Detection', () => {
  it('blocks direct eval, indirect eval, globalThis.eval, bracket eval, and aliased eval', () => {
    const cases = [
      `eval('1 + 1');`,
      `(0, eval)('1 + 1');`,
      `globalThis.eval('1 + 1');`,
      `globalThis['eval']('1 + 1');`,
      `const e = eval; e('1 + 1');`,
    ];
    for (const code of cases) {
      const result = analyzeCode(code);
      assert.equal(result.blocked, true, `Expected blocked for: ${code}`);
      assert.ok(result.security.blockedReasons.length > 0);
    }
  });

  it('blocks Function constructor calls, instantiation, and prototype constructor chain escapes', () => {
    const cases = [
      `const fn = new Function('return 42');`,
      `const fn = Function('return 42');`,
      `const fn = new globalThis.Function('return 42');`,
      `const p = ('').constructor.constructor('return process')();`,
      `const p = ({}).constructor['constructor']('return 1')();`,
    ];
    for (const code of cases) {
      const result = analyzeCode(code);
      assert.equal(result.blocked, true, `Expected blocked for: ${code}`);
    }
  });

  it('blocks dangerous Node modules via require, node: prefix, ESM import, re-export, and dynamic import', () => {
    const cases = [
      `const fs = require('fs');`,
      `const fs = require('node:fs');`,
      `const fsp = require('fs/promises');`,
      `const cp = require('child_process');`,
      `const cp = require('node:child_process');`,
      `const net = require('net');`,
      `const http = require('http');`,
      `const vm = require('vm');`,
      `const wt = require('worker_threads');`,
      `import { exec } from 'child_process';`,
      `import 'node:fs';`,
      `export { readFile } from 'node:fs';`,
      `const mod = import('child_process');`,
      `const modName = 'fs'; require(modName);`,
      `const modName = 'fs'; import(modName);`,
    ];
    for (const code of cases) {
      const result = analyzeCode(code);
      assert.equal(result.blocked, true, `Expected blocked for: ${code}`);
    }
  });

  it('catches string-concatenation, template-literal, and require-alias evasion', () => {
    const cases = [
      `const cp = require('child_' + 'process');`,
      "const fs = require(`fs`);",
      `const r = require; r('node:fs');`,
      `import { createRequire } from 'module'; const r = createRequire(import.meta.url);`,
      `const resolved = require.resolve('child_process');`,
    ];
    for (const code of cases) {
      const result = analyzeCode(code);
      assert.equal(result.blocked, true, `Expected blocked for: ${code}`);
    }
  });

  it('blocks process escapes, network APIs, prototype pollution, and string-based timers', () => {
    const cases = [
      `console.log(process.env.SECRET_KEY);`,
      `process.binding('fs');`,
      `const m = process.mainModule;`,
      `fetch('https://example.com');`,
      `const ws = new WebSocket('wss://example.com');`,
      `const obj = {}; obj.__proto__.polluted = true;`,
      `Object.setPrototypeOf({}, {});`,
      `Reflect.construct(Object, []);`,
      `setTimeout('console.log(1)', 10);`,
      `setInterval('console.log(1)', 10);`,
    ];
    for (const code of cases) {
      const result = analyzeCode(code);
      assert.equal(result.blocked, true, `Expected blocked for: ${code}`);
    }
  });

  it('warns without blocking on function-callback timers, with statement, and warned modules', () => {
    const result = analyzeCode(`
      import os from 'os';
      console.log(os.platform());
      setTimeout(() => console.log('tick'), 10);
    `);
    assert.equal(result.valid, true);
    assert.equal(result.allowed, true);
    assert.equal(result.blocked, false);
    assert.ok(result.findings.some((f) => f.ruleId === 'WARNED_MODULE'));
    assert.ok(result.findings.some((f) => f.ruleId === 'TIMER_USAGE'));
  });

  it('warns without blocking on infinite loops so the Docker timeout cap can enforce them', () => {
    const whileLoop = analyzeCode(`while (true) {}`);
    assert.equal(whileLoop.allowed, true);
    assert.equal(whileLoop.blocked, false);
    assert.ok(whileLoop.findings.some((f) => f.ruleId === 'INFINITE_LOOP_RISK'));

    const forLoop = analyzeCode(`for (;;) {}`);
    assert.equal(forLoop.allowed, true);
    assert.ok(forLoop.findings.some((f) => f.ruleId === 'INFINITE_LOOP_RISK'));
  });

  it('does not falsely block benign strings or comments mentioning eval or child_process', () => {
    const code = `
      // Remember never to call eval() or require('child_process')
      const message = "Static analysis blocks eval, Function, fs, and child_process.";
      const meta = { eval: 'safe property key name' };
      console.log(message, meta.eval);
    `;
    const result = analyzeCode(code);
    assert.equal(result.valid, true);
    assert.equal(result.allowed, true);
    assert.equal(result.blocked, false);
    assert.equal(result.summary.blockingFindings, 0);
  });
});

describe('AST Static Analyzer — Dead & Unreachable Code Detection', () => {
  it('detects unreachable statements after return, throw, break, and continue', () => {
    const code = `
      function example(items) {
        for (const item of items) {
          if (item === 0) {
            continue;
            console.log('after continue');
          }
          if (item < 0) {
            break;
            console.log('after break');
          }
          if (item === 99) {
            throw new Error('bad');
            console.log('after throw');
          }
        }
        return 1;
        console.log('after return');
      }
      console.log(example([1, 2]));
    `;
    const result = analyzeCode(code);
    const unreachable = result.deadCode.filter((f) => f.ruleId === 'UNREACHABLE_CODE');

    assert.equal(unreachable.length, 4);
  });

  it('does not flag hoisted function declarations after return', () => {
    const code = `
      export function run() {
        return helper();
        function helper() {
          return 42;
        }
      }
    `;
    const result = analyzeCode(code);
    const unreachable = result.deadCode.filter((f) => f.ruleId === 'UNREACHABLE_CODE');

    assert.equal(unreachable.length, 0);
  });

  it('detects constant conditions in if/else, while, for, and ternary expressions', () => {
    const code = `
      function branches() {
        if (false) {
          console.log('dead if');
        }
        if (true) {
          console.log('live');
        } else {
          console.log('dead else');
        }
        while (false) {
          console.log('dead while');
        }
        for (; false; ) {
          console.log('dead for');
        }
        return !true ? 'dead ternary' : 'live ternary';
      }
      console.log(branches());
    `;
    const result = analyzeCode(code);
    const constantConds = result.deadCode.filter((f) => f.ruleId === 'CONSTANT_CONDITION');

    assert.equal(constantConds.length, 5);
  });

  it('detects unused variables while ignoring _prefixed and exported declarations', () => {
    const code = `
      export const API_VERSION = 1;
      const _ignored = 123;
      const unusedValue = 456;
      function usedFn() {
        return 1;
      }
      function unusedFn() {
        return 2;
      }
      console.log(usedFn());
    `;
    const result = analyzeCode(code);
    const unused = result.deadCode.filter((f) => f.ruleId === 'UNUSED_DECLARATION');
    const messages = unused.map((f) => f.message).join('\n');

    assert.equal(unused.length, 2);
    assert.match(messages, /unusedValue/);
    assert.match(messages, /unusedFn/);
    assert.doesNotMatch(messages, /API_VERSION/);
    assert.doesNotMatch(messages, /_ignored/);
  });

  it('produces consistent summary counts and severity-sorted unified findings', () => {
    const code = `
      const unused = 1;
      eval('2 + 2');
      while (true) {}
    `;
    const result = analyzeCode(code);

    assert.equal(result.blocked, true);
    assert.equal(result.summary.blockingFindings, 1);
    assert.equal(result.summary.deadCodeFindings, 1);
    assert.equal(
      result.summary.totalFindings,
      result.summary.blockingFindings + result.summary.warnings
    );
    assert.equal(result.findings[0].severity, 'critical');
  });
});
