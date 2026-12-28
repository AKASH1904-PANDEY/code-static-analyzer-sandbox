import { parse } from '@babel/parser';
import { MAX_SOURCE_BYTES } from './rules.js';

const BASE_PLUGINS = [
  'classProperties',
  'classPrivateProperties',
  'classPrivateMethods',
  'classStaticBlock',
  'dynamicImport',
  'exportDefaultFrom',
  'exportNamespaceFrom',
  'importAttributes',
  'logicalAssignment',
  'nullishCoalescingOperator',
  'numericSeparator',
  'objectRestSpread',
  'optionalCatchBinding',
  'optionalChaining',
  'topLevelAwait',
  'decorators-legacy',
];

const SUPPORTED_LANGUAGES = new Set(['auto', 'javascript', 'js', 'jsx', 'typescript', 'ts', 'tsx']);

/**
 * Resolve Babel parser plugins for the requested language mode.
 *
 * @param {string} language
 * @returns {{ normalized: string, plugins: import('@babel/parser').ParserPlugin[] }}
 */
function resolveLanguagePlugins(language = 'auto') {
  const lower = String(language).toLowerCase();
  const normalized = SUPPORTED_LANGUAGES.has(lower) ? lower : 'auto';

  if (normalized === 'typescript' || normalized === 'ts') {
    return { normalized: 'typescript', plugins: ['typescript', ...BASE_PLUGINS] };
  }
  if (normalized === 'tsx') {
    return { normalized: 'tsx', plugins: ['typescript', 'jsx', ...BASE_PLUGINS] };
  }
  if (normalized === 'jsx') {
    return { normalized: 'jsx', plugins: ['jsx', ...BASE_PLUGINS] };
  }
  if (normalized === 'javascript' || normalized === 'js') {
    return { normalized: 'javascript', plugins: [...BASE_PLUGINS] };
  }

  // Auto mode enables both TypeScript and JSX; Babel handles standard JS, TS, and TSX.
  return { normalized: 'auto', plugins: ['typescript', 'jsx', ...BASE_PLUGINS] };
}

/**
 * Infer a readable language label when `language` is set to `'auto'`.
 *
 * @param {string} source
 * @param {string} requested
 * @returns {'javascript' | 'typescript' | 'jsx' | 'tsx'}
 */
function detectLanguageLabel(source, requested) {
  if (requested === 'typescript' || requested === 'tsx' || requested === 'jsx' || requested === 'javascript') {
    return requested;
  }
  const hasTsSyntax =
    /\b(interface|type|enum|implements|readonly|namespace)\s+[A-Za-z_$]/.test(source) ||
    /:\s*(string|number|boolean|any|unknown|never|void|Record|Array|Promise)\b/.test(source) ||
    /\bas\s+(const|[A-Z][A-Za-z0-9_<>]*)/.test(source);
  const hasJsxSyntax =
    /<\/[A-Za-z][A-Za-z0-9.]*\s*>/.test(source) ||
    /<[A-Za-z][A-Za-z0-9.]*(?:\s+[^<>]*)?\/>/.test(source) ||
    /<>[\s\S]*<\/>/.test(source);

  if (hasTsSyntax && hasJsxSyntax) return 'tsx';
  if (hasTsSyntax) return 'typescript';
  if (hasJsxSyntax) return 'jsx';
  return 'javascript';
}

/**
 * Format a Babel syntax error into a consistent diagnostic object.
 *
 * @param {Error & { loc?: { line: number, column: number }, reasonCode?: string }} err
 */
function formatSyntaxError(err) {
  return {
    ruleId: 'SYNTAX_ERROR',
    type: 'syntax',
    severity: 'critical',
    message: err.message || 'Syntax error while parsing source code',
    line: err.loc?.line ?? 1,
    column: err.loc?.column !== undefined ? err.loc.column + 1 : 1,
    code: err.reasonCode ?? null,
  };
}

/**
 * Safely parse JavaScript/TypeScript/JSX/TSX source code into a Babel AST.
 *
 * @param {string} source
 * @param {{ language?: string, maxBytes?: number }} [options]
 * @returns {{
 *   valid: boolean,
 *   ast: import('@babel/types').File | null,
 *   language: string,
 *   syntaxErrors: Array<object>
 * }}
 */
export function parseSource(source, options = {}) {
  const { language = 'auto', maxBytes = MAX_SOURCE_BYTES } = options;

  if (typeof source !== 'string') {
    return {
      valid: false,
      ast: null,
      language: 'javascript',
      syntaxErrors: [
        {
          ruleId: 'INVALID_INPUT',
          type: 'input',
          severity: 'critical',
          message: 'Source code must be a string.',
          line: 1,
          column: 1,
          code: 'INVALID_INPUT',
        },
      ],
    };
  }

  const byteLength = Buffer.byteLength(source, 'utf8');
  if (byteLength > maxBytes) {
    return {
      valid: false,
      ast: null,
      language: 'javascript',
      syntaxErrors: [
        {
          ruleId: 'PAYLOAD_TOO_LARGE',
          type: 'input',
          severity: 'critical',
          message: `Source code size (${byteLength} bytes) exceeds maximum limit (${maxBytes} bytes).`,
          line: 1,
          column: 1,
          code: 'PAYLOAD_TOO_LARGE',
        },
      ],
    };
  }

  const { normalized, plugins } = resolveLanguagePlugins(language);
  const detectedLanguage = detectLanguageLabel(source, normalized);

  try {
    const ast = parse(source, {
      sourceType: 'unambiguous',
      allowReturnOutsideFunction: false,
      allowAwaitOutsideFunction: true,
      allowSuperOutsideMethod: false,
      errorRecovery: false,
      plugins,
    });
    return {
      valid: true,
      ast,
      language: detectedLanguage,
      syntaxErrors: [],
    };
  } catch (err) {
    // In auto mode, TypeScript `<Type>expr` casts conflict with JSX; retry without JSX plugin.
    if (normalized === 'auto') {
      try {
        const ast = parse(source, {
          sourceType: 'unambiguous',
          allowReturnOutsideFunction: false,
          allowAwaitOutsideFunction: true,
          allowSuperOutsideMethod: false,
          errorRecovery: false,
          plugins: ['typescript', ...BASE_PLUGINS],
        });
        return {
          valid: true,
          ast,
          language: 'typescript',
          syntaxErrors: [],
        };
      } catch {
        // Fall through to report the original error.
      }
    }

    return {
      valid: false,
      ast: null,
      language: detectedLanguage,
      syntaxErrors: [formatSyntaxError(err)],
    };
  }
}
