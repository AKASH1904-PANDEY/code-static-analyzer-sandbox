import { spawn } from 'node:child_process';
import { performance } from 'node:perf_hooks';
import {
  SANDBOX_DEFAULTS,
  buildDockerArgs,
  clampTimeoutMs,
} from './config.js';
import {
  forceRemoveContainer,
  generateContainerName,
} from './dockerClient.js';

const OOM_STDERR_PATTERN = /heap out of memory|Allocation failed - JavaScript heap/i;

/**
 * Append a chunk to a bounded UTF-8 buffer, enforcing the combined output byte cap.
 *
 * @param {Buffer} chunk
 * @param {{ usedBytes: number, maxBytes: number }} state
 * @returns {{ text: string, truncated: boolean }}
 */
function sliceWithinLimit(chunk, state) {
  const remaining = state.maxBytes - state.usedBytes;
  if (remaining <= 0) {
    return { text: '', truncated: true };
  }
  if (chunk.length <= remaining) {
    state.usedBytes += chunk.length;
    return { text: chunk.toString('utf8'), truncated: false };
  }
  state.usedBytes = state.maxBytes;
  return {
    text: chunk.subarray(0, remaining).toString('utf8'),
    truncated: true,
  };
}

/**
 * Execute JavaScript/TypeScript code inside an isolated, ephemeral Docker container.
 *
 * Code is piped exclusively over stdin as a JSON envelope — no host bind mounts
 * and no shell invocations are ever used.
 *
 * @param {string} code
 * @param {{
 *   language?: string,
 *   timeoutMs?: number,
 *   image?: string,
 *   cpus?: string,
 *   memory?: string,
 *   pidsLimit?: number,
 *   tmpfsSize?: string,
 *   maxOutputBytes?: number,
 *   maxCodeBytes?: number,
 *   signal?: AbortSignal,
 *   onStart?: (info: { containerName: string, startedAt: string, limits: object }) => void,
 *   onStdout?: (chunk: string) => void,
 *   onStderr?: (chunk: string) => void,
 *   spawnFn?: typeof spawn,
 *   forceRemoveFn?: (containerName: string) => Promise<boolean>
 * }} [options]
 */
export function executeInSandbox(code, options = {}) {
  const {
    language = 'javascript',
    image = SANDBOX_DEFAULTS.image,
    cpus = SANDBOX_DEFAULTS.cpus,
    memory = SANDBOX_DEFAULTS.memory,
    pidsLimit = SANDBOX_DEFAULTS.pidsLimit,
    tmpfsSize = SANDBOX_DEFAULTS.tmpfsSize,
    maxOutputBytes = SANDBOX_DEFAULTS.maxOutputBytes,
    maxCodeBytes = SANDBOX_DEFAULTS.maxCodeBytes,
    signal: abortSignal,
    onStart,
    onStdout,
    onStderr,
    spawnFn = spawn,
    forceRemoveFn = forceRemoveContainer,
  } = options;

  const timeoutMs = clampTimeoutMs(options.timeoutMs);

  if (typeof code !== 'string' || code.trim().length === 0) {
    return Promise.reject(new TypeError('Code must be a non-empty string.'));
  }

  const codeBytes = Buffer.byteLength(code, 'utf8');
  if (codeBytes > maxCodeBytes) {
    return Promise.reject(
      new RangeError(`Code size (${codeBytes} bytes) exceeds maximum limit (${maxCodeBytes} bytes).`)
    );
  }

  if (abortSignal?.aborted) {
    return Promise.reject(new DOMException('Sandbox execution aborted before start.', 'AbortError'));
  }

  const containerName = generateContainerName();
  const dockerArgs = buildDockerArgs({
    containerName,
    image,
    cpus,
    memory,
    pidsLimit,
    tmpfsSize,
  });

  const limits = Object.freeze({
    image,
    cpus,
    memory,
    pidsLimit,
    tmpfsSize,
    timeoutMs,
    maxOutputBytes,
    network: 'none',
    readOnly: true,
    user: SANDBOX_DEFAULTS.user,
  });

  return new Promise((resolve) => {
    const startPerf = performance.now();
    const startedAt = new Date().toISOString();

    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let aborted = false;
    let outputTruncated = false;
    let settled = false;
    let cleanupStarted = false;
    const outputState = { usedBytes: 0, maxBytes: maxOutputBytes };

    onStart?.({ containerName, startedAt, limits });

    const child = spawnFn('docker', dockerArgs, {
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
    });

    const stopContainer = () => {
      if (cleanupStarted) return;
      cleanupStarted = true;

      // Force-remove the container on the Docker daemon so runaway code cannot linger.
      Promise.resolve(forceRemoveFn(containerName)).catch(() => {
        // Best-effort cleanup; container may already have exited via --rm.
      });

      try {
        if (!child.killed) {
          child.kill('SIGKILL');
        }
      } catch {
        // Ignore if process already exited.
      }
    };

    const finish = ({ exitCode = null, signal = null, spawnError = null }) => {
      if (settled) return;
      settled = true;

      clearTimeout(timer);
      if (abortSignal && onAbort) {
        abortSignal.removeEventListener('abort', onAbort);
      }

      if (spawnError) {
        const msg = `Failed to start Docker sandbox: ${spawnError.message}\n`;
        stderr += msg;
        onStderr?.(msg);
      }

      const durationMs = Number((performance.now() - startPerf).toFixed(2));
      const finishedAt = new Date().toISOString();
      const oomKilled =
        !timedOut &&
        !aborted &&
        (exitCode === 137 || OOM_STDERR_PATTERN.test(stderr));

      resolve({
        containerName,
        stdout,
        stderr,
        exitCode,
        signal,
        timedOut,
        aborted,
        oomKilled,
        outputTruncated,
        durationMs,
        limits,
        startedAt,
        finishedAt,
      });
    };

    const timer = setTimeout(() => {
      timedOut = true;
      const notice = `\n[sandbox] Execution timed out after ${timeoutMs}ms; container terminated.\n`;
      stderr += notice;
      onStderr?.(notice);
      stopContainer();
    }, timeoutMs);

    const onAbort = () => {
      aborted = true;
      const notice = '\n[sandbox] Execution aborted by caller; container terminated.\n';
      stderr += notice;
      onStderr?.(notice);
      stopContainer();
    };

    if (abortSignal) {
      abortSignal.addEventListener('abort', onAbort, { once: true });
    }

    child.stdout?.on('data', (rawChunk) => {
      const chunk = Buffer.isBuffer(rawChunk) ? rawChunk : Buffer.from(rawChunk);
      const { text, truncated } = sliceWithinLimit(chunk, outputState);
      if (text) {
        stdout += text;
        onStdout?.(text);
      }
      if (truncated && !outputTruncated) {
        outputTruncated = true;
        const notice = `\n[sandbox] Output truncated at ${maxOutputBytes} bytes; container terminated.\n`;
        stderr += notice;
        onStderr?.(notice);
        stopContainer();
      }
    });

    child.stderr?.on('data', (rawChunk) => {
      const chunk = Buffer.isBuffer(rawChunk) ? rawChunk : Buffer.from(rawChunk);
      const { text, truncated } = sliceWithinLimit(chunk, outputState);
      if (text) {
        stderr += text;
        onStderr?.(text);
      }
      if (truncated && !outputTruncated) {
        outputTruncated = true;
        const notice = `\n[sandbox] Output truncated at ${maxOutputBytes} bytes; container terminated.\n`;
        stderr += notice;
        onStderr?.(notice);
        stopContainer();
      }
    });

    child.stdin?.on('error', () => {
      // Ignore EPIPE when container exits early (e.g., invalid image or immediate crash).
    });

    child.on('error', (err) => {
      finish({ exitCode: null, signal: null, spawnError: err });
    });

    child.on('close', (exitCode, signal) => {
      finish({ exitCode, signal });
    });

    try {
      const envelope = JSON.stringify({ code, language });
      child.stdin?.end(envelope, 'utf8');
    } catch (err) {
      finish({ exitCode: null, signal: null, spawnError: err });
    }
  });
}
