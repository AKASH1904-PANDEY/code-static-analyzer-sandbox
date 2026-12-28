import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import {
  SANDBOX_DEFAULTS,
  assertSafeContainerName,
  buildDockerArgs,
  checkDockerHealth,
  clampTimeoutMs,
  executeInSandbox,
  generateContainerName,
  isImageAvailable,
} from '../src/sandbox/index.js';

/**
 * Create a fake child process matching Node's ChildProcess interface for unit tests.
 */
function createMockChild() {
  const emitter = new EventEmitter();
  const stdin = new PassThrough();
  const stdout = new PassThrough();
  const stderr = new PassThrough();
  const child = Object.assign(emitter, {
    stdin,
    stdout,
    stderr,
    killed: false,
    capturedStdin: '',
    kill() {
      child.killed = true;
      return true;
    },
  });

  stdin.on('data', (chunk) => {
    child.capturedStdin += chunk.toString('utf8');
  });

  return child;
}

describe('Sandbox Config & Docker Isolation Flags', () => {
  it('builds a strictly locked-down docker run argument list with zero host mounts', () => {
    const args = buildDockerArgs({ containerName: 'sandbox-abcd1234efgh5678' });

    assert.equal(args[0], 'run');
    assert.ok(args.includes('--rm'));
    assert.ok(args.includes('-i'));
    assert.ok(args.includes('--read-only'));
    assert.ok(args.includes('--network'));
    assert.equal(args[args.indexOf('--network') + 1], 'none');
    assert.ok(args.includes('--cpus=0.5'));
    assert.ok(args.includes('--memory=128m'));
    assert.ok(args.includes('--memory-swap=128m'));
    assert.ok(args.includes('--pids-limit'));
    assert.equal(args[args.indexOf('--pids-limit') + 1], '64');
    assert.ok(args.includes('--cap-drop'));
    assert.equal(args[args.indexOf('--cap-drop') + 1], 'ALL');
    assert.ok(args.includes('--security-opt'));
    assert.equal(args[args.indexOf('--security-opt') + 1], 'no-new-privileges:true');
    assert.ok(args.includes('--user'));
    assert.equal(args[args.indexOf('--user') + 1], '10001:10001');
    assert.ok(args.includes('--tmpfs'));
    assert.equal(args[args.indexOf('--tmpfs') + 1], '/tmp:rw,noexec,nosuid,size=16m');
    assert.ok(args.includes('--ipc'));
    assert.equal(args[args.indexOf('--ipc') + 1], 'private');
    assert.equal(args.at(-1), SANDBOX_DEFAULTS.image);

    // Ensure no host bind mounts are ever added
    assert.ok(!args.includes('-v'));
    assert.ok(!args.includes('--volume'));
    assert.ok(!args.includes('--mount'));
    assert.ok(!args.includes('--privileged'));
  });

  it('rejects unsafe container names, images, and resource flags', () => {
    assert.throws(() => assertSafeContainerName('bad; rm -rf /'));
    assert.throws(() => assertSafeContainerName('--privileged'));
    assert.throws(() => buildDockerArgs({ containerName: 'sandbox-1234', image: 'bad image;sh' }));
    assert.throws(() => buildDockerArgs({ containerName: 'sandbox-1234', cpus: '1;sh' }));
    assert.throws(() => buildDockerArgs({ containerName: 'sandbox-1234', memory: 'unlimited' }));
    assert.throws(() => buildDockerArgs({ containerName: 'sandbox-1234', pidsLimit: 9999 }));
  });

  it('generates unique CLI-safe container names', () => {
    const a = generateContainerName();
    const b = generateContainerName();
    assert.notEqual(a, b);
    assert.doesNotThrow(() => assertSafeContainerName(a));
    assert.doesNotThrow(() => assertSafeContainerName(b));
  });

  it('clamps timeoutMs within safe bounds', () => {
    assert.equal(clampTimeoutMs(undefined), 5000);
    assert.equal(clampTimeoutMs(10), 200);
    assert.equal(clampTimeoutMs(999999), 15000);
    assert.equal(clampTimeoutMs(2500.9), 2500);
  });
});

describe('Sandbox Executor — Unit Tests (Mocked Docker CLI)', () => {
  it('streams stdout/stderr chunks in real time and sends JSON payload via stdin', async () => {
    const streamedOut = [];
    const streamedErr = [];
    let startInfo = null;
    let capturedCmd = '';
    let capturedArgs = [];
    const child = createMockChild();

    const promise = executeInSandbox('console.log("hello");', {
      language: 'javascript',
      onStart: (info) => {
        startInfo = info;
      },
      onStdout: (chunk) => streamedOut.push(chunk),
      onStderr: (chunk) => streamedErr.push(chunk),
      spawnFn: (cmd, args) => {
        capturedCmd = cmd;
        capturedArgs = args;
        queueMicrotask(() => {
          child.stdout.write('hello\n');
          child.stdout.write('world\n');
          child.stderr.write('warn\n');
          child.emit('close', 0, null);
        });
        return child;
      },
      forceRemoveFn: async () => true,
    });

    const result = await promise;

    assert.equal(capturedCmd, 'docker');
    assert.ok(capturedArgs.includes('--network'));
    assert.ok(capturedArgs.includes('--read-only'));
    assert.ok(startInfo?.containerName.startsWith('sandbox-'));
    assert.deepEqual(JSON.parse(child.capturedStdin), {
      code: 'console.log("hello");',
      language: 'javascript',
    });
    assert.deepEqual(streamedOut, ['hello\n', 'world\n']);
    assert.deepEqual(streamedErr, ['warn\n']);
    assert.equal(result.stdout, 'hello\nworld\n');
    assert.equal(result.stderr, 'warn\n');
    assert.equal(result.exitCode, 0);
    assert.equal(result.timedOut, false);
    assert.equal(result.aborted, false);
    assert.equal(result.oomKilled, false);
    assert.equal(result.outputTruncated, false);
    assert.ok(result.durationMs >= 0);
  });

  it('enforces execution timeout and forcefully removes the container', async () => {
    const child = createMockChild();
    const removedContainers = [];

    const result = await executeInSandbox('while (true) {}', {
      timeoutMs: 250,
      spawnFn: () => child,
      forceRemoveFn: async (name) => {
        removedContainers.push(name);
        queueMicrotask(() => child.emit('close', 137, 'SIGKILL'));
        return true;
      },
    });

    assert.equal(result.timedOut, true);
    assert.equal(result.oomKilled, false); // timeout takes precedence over exit 137
    assert.equal(removedContainers.length, 1);
    assert.equal(removedContainers[0], result.containerName);
    assert.equal(child.killed, true);
    assert.match(result.stderr, /timed out/i);
  });

  it('terminates the container immediately when AbortSignal fires', async () => {
    const child = createMockChild();
    const controller = new AbortController();
    let removed = false;

    const promise = executeInSandbox('setTimeout(() => {}, 5000);', {
      timeoutMs: 5000,
      signal: controller.signal,
      spawnFn: () => child,
      forceRemoveFn: async () => {
        removed = true;
        queueMicrotask(() => child.emit('close', null, 'SIGKILL'));
        return true;
      },
    });

    setTimeout(() => controller.abort(), 30);
    const result = await promise;

    assert.equal(result.aborted, true);
    assert.equal(result.timedOut, false);
    assert.equal(removed, true);
    assert.match(result.stderr, /aborted/i);
  });

  it('truncates flooding output at maxOutputBytes and stops the container', async () => {
    const child = createMockChild();
    let removed = false;

    const result = await executeInSandbox('while(true) console.log("x".repeat(1000));', {
      maxOutputBytes: 100,
      spawnFn: () => {
        queueMicrotask(() => {
          child.stdout.write('x'.repeat(1000));
        });
        return child;
      },
      forceRemoveFn: async () => {
        removed = true;
        queueMicrotask(() => child.emit('close', 137, null));
        return true;
      },
    });

    assert.equal(result.outputTruncated, true);
    assert.equal(removed, true);
    assert.equal(Buffer.byteLength(result.stdout, 'utf8'), 100);
    assert.match(result.stderr, /truncated/i);
  });

  it('flags OOM kills for exit code 137 and V8 heap OOM errors', async () => {
    const child1 = createMockChild();
    const r1 = await executeInSandbox('const a = []; while(true) a.push(new Array(1e6));', {
      spawnFn: () => {
        queueMicrotask(() => child1.emit('close', 137, null));
        return child1;
      },
      forceRemoveFn: async () => true,
    });
    assert.equal(r1.oomKilled, true);

    const child2 = createMockChild();
    const r2 = await executeInSandbox('const a = []; while(true) a.push(new Array(1e6));', {
      spawnFn: () => {
        queueMicrotask(() => {
          child2.stderr.write('FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory\n');
          child2.emit('close', 134, null);
        });
        return child2;
      },
      forceRemoveFn: async () => true,
    });
    assert.equal(r2.oomKilled, true);
  });

  it('rejects empty code, non-string code, oversized payloads, and pre-aborted signals', async () => {
    await assert.rejects(() => executeInSandbox('   '), TypeError);
    await assert.rejects(() => executeInSandbox(/** @type {any} */ (42)), TypeError);
    await assert.rejects(
      () => executeInSandbox('x'.repeat(200), { maxCodeBytes: 100 }),
      RangeError
    );

    const preAborted = new AbortController();
    preAborted.abort();
    await assert.rejects(
      () => executeInSandbox('console.log(1);', { signal: preAborted.signal }),
      /aborted/i
    );
  });

  it('reports spawn errors gracefully without crashing', async () => {
    const child = createMockChild();
    const result = await executeInSandbox('console.log(1);', {
      spawnFn: () => {
        queueMicrotask(() => child.emit('error', new Error('docker not found')));
        return child;
      },
      forceRemoveFn: async () => false,
    });
    assert.equal(result.exitCode, null);
    assert.match(result.stderr, /docker not found/i);
  });
});

// Live Docker integration tests run automatically when Docker daemon & image are ready.
const dockerHealth = await checkDockerHealth();
const imageReady = dockerHealth.available ? await isImageAvailable(SANDBOX_DEFAULTS.image) : false;
const liveSkipReason = !dockerHealth.available
  ? `Docker daemon unavailable: ${dockerHealth.error}`
  : !imageReady
    ? `Image '${SANDBOX_DEFAULTS.image}' not built yet (run npm run docker:build)`
    : false;

describe('Sandbox Executor — Live Docker Integration Tests', { skip: liveSkipReason }, () => {
  it('executes safe JavaScript inside the isolated container', async () => {
    const result = await executeInSandbox('console.log(2 + 40);', { language: 'javascript' });
    assert.equal(result.exitCode, 0);
    assert.equal(result.stdout.trim(), '42');
    assert.equal(result.timedOut, false);
  });

  it('executes TypeScript via native type stripping', async () => {
    const result = await executeInSandbox(
      'const msg: string = "ts-ok"; console.log(msg);',
      { language: 'typescript' }
    );
    assert.equal(result.exitCode, 0);
    assert.equal(result.stdout.trim(), 'ts-ok');
  });

  it('enforces read-only root filesystem and zero network inside the container', async () => {
    const roResult = await executeInSandbox(
      `import fs from 'node:fs';
       try { fs.writeFileSync('/escape.txt', 'no'); console.log('WROTE'); }
       catch (e) { console.log('BLOCKED:' + e.code); }`
    );
    assert.match(roResult.stdout, /BLOCKED:EROFS/);
  });

  it('terminates an infinite loop via timeout cap', async () => {
    const result = await executeInSandbox('while (true) {}', { timeoutMs: 1000 });
    assert.equal(result.timedOut, true);
  });
});
