/**
 * Immutable Docker sandbox configuration and hard isolation CLI argument builder.
 */

export const SANDBOX_DEFAULTS = Object.freeze({
  image: 'code-sandbox-runner:latest',
  timeoutMs: 5000,
  minTimeoutMs: 200,
  maxTimeoutMs: 15000,
  cpus: '0.5',
  memory: '128m',
  pidsLimit: 64,
  tmpfsSize: '16m',
  maxOutputBytes: 64 * 1024, // 64 KB combined stdout+stderr cap
  maxCodeBytes: 100 * 1024, // 100 KB source payload cap
  user: '10001:10001',
});

const SAFE_CONTAINER_NAME_RE = /^sandbox-[a-z0-9-]{4,64}$/;
const SAFE_IMAGE_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._/:@-]{0,127}$/;
const SAFE_CPU_RE = /^\d+(\.\d+)?$/;
const SAFE_MEMORY_RE = /^\d+[bkmg]$/i;

/**
 * Clamp timeoutMs into a safe operational range.
 *
 * @param {number | undefined} value
 * @returns {number}
 */
export function clampTimeoutMs(value) {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    return SANDBOX_DEFAULTS.timeoutMs;
  }
  return Math.min(
    SANDBOX_DEFAULTS.maxTimeoutMs,
    Math.max(SANDBOX_DEFAULTS.minTimeoutMs, Math.floor(value))
  );
}

/**
 * Validate container name to prevent flag injection into Docker CLI calls.
 *
 * @param {string} name
 */
export function assertSafeContainerName(name) {
  if (typeof name !== 'string' || !SAFE_CONTAINER_NAME_RE.test(name)) {
    throw new Error(`Invalid container name: ${String(name)}`);
  }
}

/**
 * Build the strict `docker run` argument vector with zero host mounts,
 * no network access, read-only root filesystem, dropped capabilities,
 * non-root execution, and hard CPU/memory/PID limits.
 *
 * @param {{
 *   containerName: string,
 *   image?: string,
 *   cpus?: string,
 *   memory?: string,
 *   pidsLimit?: number,
 *   tmpfsSize?: string,
 *   user?: string
 * }} opts
 * @returns {string[]}
 */
export function buildDockerArgs(opts) {
  const {
    containerName,
    image = SANDBOX_DEFAULTS.image,
    cpus = SANDBOX_DEFAULTS.cpus,
    memory = SANDBOX_DEFAULTS.memory,
    pidsLimit = SANDBOX_DEFAULTS.pidsLimit,
    tmpfsSize = SANDBOX_DEFAULTS.tmpfsSize,
    user = SANDBOX_DEFAULTS.user,
  } = opts;

  assertSafeContainerName(containerName);

  if (typeof image !== 'string' || !SAFE_IMAGE_NAME_RE.test(image)) {
    throw new Error(`Invalid Docker image name: ${String(image)}`);
  }
  if (!SAFE_CPU_RE.test(String(cpus))) {
    throw new Error(`Invalid CPU limit: ${String(cpus)}`);
  }
  if (!SAFE_MEMORY_RE.test(String(memory))) {
    throw new Error(`Invalid memory limit: ${String(memory)}`);
  }
  if (!Number.isInteger(pidsLimit) || pidsLimit < 1 || pidsLimit > 512) {
    throw new Error(`Invalid pids limit: ${String(pidsLimit)}`);
  }
  if (!SAFE_MEMORY_RE.test(String(tmpfsSize))) {
    throw new Error(`Invalid tmpfs size: ${String(tmpfsSize)}`);
  }

  return [
    'run',
    '--rm',
    '-i',
    '--name',
    containerName,
    '--network',
    'none',
    `--cpus=${cpus}`,
    `--memory=${memory}`,
    `--memory-swap=${memory}`,
    '--pids-limit',
    String(pidsLimit),
    '--read-only',
    '--tmpfs',
    `/tmp:rw,noexec,nosuid,size=${tmpfsSize}`,
    '--cap-drop',
    'ALL',
    '--security-opt',
    'no-new-privileges:true',
    '--ipc',
    'private',
    '--user',
    user,
    image,
  ];
}
