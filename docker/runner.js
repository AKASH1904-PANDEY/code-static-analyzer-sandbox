'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { pathToFileURL } = require('node:url');

const MAX_PAYLOAD_BYTES = 256 * 1024;
const TMP_DIR = '/tmp';

/**
 * Read UTF-8 stdin payload up to a strict byte cap.
 *
 * @returns {Promise<string>}
 */
function readStdin() {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let totalBytes = 0;

    process.stdin.on('data', (chunk) => {
      totalBytes += chunk.length;
      if (totalBytes > MAX_PAYLOAD_BYTES) {
        reject(new Error(`Payload exceeds maximum limit of ${MAX_PAYLOAD_BYTES} bytes.`));
        process.stdin.destroy();
        return;
      }
      chunks.push(chunk);
    });

    process.stdin.on('end', () => {
      resolve(Buffer.concat(chunks).toString('utf8'));
    });

    process.stdin.on('error', reject);
  });
}

/**
 * Strip environment variables and network globals as defense-in-depth
 * on top of Docker `--network none` and AST static analysis.
 */
function hardenRuntime() {
  for (const key of Object.keys(process.env)) {
    delete process.env[key];
  }

  const globalsToRemove = ['fetch', 'WebSocket', 'EventSource', 'XMLHttpRequest'];
  for (const name of globalsToRemove) {
    if (name in globalThis) {
      try {
        delete globalThis[name];
      } catch {
        // Ignore non-configurable globals.
      }
    }
  }
}

/**
 * Select the temporary file extension matching the code's language/module style.
 *
 * @param {string} code
 * @param {string} language
 * @returns {'.ts' | '.mjs' | '.cjs'}
 */
function resolveExtension(code, language) {
  const normalized = String(language || 'javascript').toLowerCase();
  if (normalized === 'typescript' || normalized === 'ts') {
    return '.ts';
  }

  const hasCommonJs = /\b(require\s*\(|module\.exports|exports\.)/.test(code);
  const hasEsm = /^\s*(import|export)\b/m.test(code) || /\bawait\b/.test(code);
  if (hasCommonJs && !hasEsm) {
    return '.cjs';
  }
  return '.mjs';
}

async function main() {
  const raw = await readStdin();
  if (!raw.trim()) {
    process.stderr.write('Sandbox error: empty execution payload.\n');
    process.exitCode = 2;
    return;
  }

  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    process.stderr.write('Sandbox error: invalid JSON execution envelope.\n');
    process.exitCode = 2;
    return;
  }

  const code = typeof payload?.code === 'string' ? payload.code : '';
  const language = typeof payload?.language === 'string' ? payload.language : 'javascript';
  if (!code.trim()) {
    process.stderr.write('Sandbox error: code must be a non-empty string.\n');
    process.exitCode = 2;
    return;
  }

  const ext = resolveExtension(code, language);
  const targetFile = path.join(TMP_DIR, `sandbox_user${ext}`);
  fs.writeFileSync(targetFile, code, { encoding: 'utf8', mode: 0o400 });

  hardenRuntime();

  try {
    if (ext === '.cjs') {
      require(targetFile);
    } else {
      await import(pathToFileURL(targetFile).href);
    }
  } catch (err) {
    const output = err && err.stack ? err.stack : String(err);
    process.stderr.write(`${output}\n`);
    process.exitCode = 1;
  } finally {
    try {
      fs.unlinkSync(targetFile);
    } catch {
      // Container is ephemeral (--rm); ignore cleanup errors.
    }
  }
}

main().catch((err) => {
  process.stderr.write(`Sandbox error: ${err?.message || String(err)}\n`);
  process.exitCode = 1;
});
