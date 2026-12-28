import { execFile } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { assertSafeContainerName } from './config.js';

/**
 * Generate a unique, CLI-safe ephemeral container name.
 *
 * @returns {string}
 */
export function generateContainerName() {
  return `sandbox-${randomUUID().replaceAll('-', '').slice(0, 16)}`;
}

/**
 * Run a Docker CLI command without invoking a shell.
 *
 * @param {string[]} args
 * @param {number} [timeoutMs=3000]
 * @returns {Promise<{ ok: boolean, stdout: string, stderr: string, error?: Error }>}
 */
function runDockerCommand(args, timeoutMs = 3000) {
  return new Promise((resolve) => {
    execFile(
      'docker',
      args,
      { timeout: timeoutMs, windowsHide: true, encoding: 'utf8' },
      (error, stdout = '', stderr = '') => {
        if (error) {
          resolve({ ok: false, stdout, stderr, error });
          return;
        }
        resolve({ ok: true, stdout, stderr });
      }
    );
  });
}

/**
 * Check whether the Docker daemon is reachable.
 *
 * @param {number} [timeoutMs=3000]
 * @returns {Promise<{ available: boolean, version: string | null, error: string | null }>}
 */
export async function checkDockerHealth(timeoutMs = 3000) {
  const result = await runDockerCommand(
    ['version', '--format', '{{.Server.Version}}'],
    timeoutMs
  );
  if (!result.ok) {
    return {
      available: false,
      version: null,
      error: (result.stderr || result.error?.message || 'Docker daemon unreachable').trim(),
    };
  }
  const version = result.stdout.trim();
  return {
    available: Boolean(version),
    version: version || null,
    error: version ? null : 'Docker daemon returned an empty version string.',
  };
}

/**
 * Check whether the configured sandbox runner image exists locally.
 *
 * @param {string} image
 * @param {number} [timeoutMs=3000]
 * @returns {Promise<boolean>}
 */
export async function isImageAvailable(image, timeoutMs = 3000) {
  const result = await runDockerCommand(['image', 'inspect', image], timeoutMs);
  return result.ok;
}

/**
 * Forcefully remove a container by name to guarantee no orphaned runaway containers.
 * Safe to call if the container has already exited (`--rm`).
 *
 * @param {string} containerName
 * @param {number} [timeoutMs=4000]
 * @returns {Promise<boolean>}
 */
export async function forceRemoveContainer(containerName, timeoutMs = 4000) {
  assertSafeContainerName(containerName);
  const result = await runDockerCommand(['rm', '-f', containerName], timeoutMs);
  return result.ok;
}
