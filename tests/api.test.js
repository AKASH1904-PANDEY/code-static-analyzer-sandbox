import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { startServer } from '../src/api/index.js';
import { MAX_SOURCE_BYTES } from '../src/analyzer/index.js';

/**
 * Parse an SSE text payload into an ordered array of `{ event, data }` objects.
 *
 * @param {string} raw
 * @returns {Array<{ event: string, data: any }>}
 */
function parseSseEvents(raw) {
  const events = [];
  const blocks = raw.split(/\r?\n\r?\n/);
  for (const block of blocks) {
    const trimmed = block.trim();
    if (!trimmed || trimmed.startsWith(':')) continue;
    let event = 'message';
    let dataLine = '';
    for (const line of trimmed.split(/\r?\n/)) {
      if (line.startsWith('event:')) {
        event = line.slice(6).trim();
      } else if (line.startsWith('data:')) {
        dataLine += line.slice(5).trim();
      }
    }
    if (dataLine) {
      events.push({ event, data: JSON.parse(dataLine) });
    }
  }
  return events;
}

/**
 * Start a test server with optional injected dependencies and auto-close after callback.
 */
async function withTestServer(deps, fn) {
  const srv = await startServer({ host: '127.0.0.1', port: 0, deps });
  const baseUrl = `http://127.0.0.1:${srv.port}`;
  try {
    await fn(baseUrl);
  } finally {
    await srv.close();
  }
}

const HEALTHY_DOCKER_DEPS = {
  checkDockerFn: async () => ({ available: true, version: '29.7.2', error: null }),
  checkImageFn: async () => true,
};

describe('Express API — Health, Headers & Routing', () => {
  it('returns healthy status and security headers when Docker and image are ready', async () => {
    await withTestServer(HEALTHY_DOCKER_DEPS, async (baseUrl) => {
      const res = await fetch(`${baseUrl}/health`);
      const body = await res.json();

      assert.equal(res.status, 200);
      assert.equal(body.status, 'ok');
      assert.equal(body.docker.available, true);
      assert.equal(body.sandboxImage.ready, true);
      assert.equal(body.activeContainers, 0);
      assert.equal(body.limits.network, 'none');
      assert.equal(body.limits.readOnly, true);

      // Security headers
      assert.equal(res.headers.get('x-powered-by'), null);
      assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(res.headers.get('x-frame-options'), 'DENY');
      assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
      assert.ok(res.headers.get('content-security-policy')?.includes("default-src 'self'"));
    });
  });

  it('reports degraded status when Docker daemon is unavailable', async () => {
    await withTestServer(
      {
        checkDockerFn: async () => ({ available: false, version: null, error: 'daemon offline' }),
        checkImageFn: async () => false,
      },
      async (baseUrl) => {
        const res = await fetch(`${baseUrl}/health`);
        const body = await res.json();

        assert.equal(res.status, 200);
        assert.equal(body.status, 'degraded');
        assert.equal(body.docker.available, false);
        assert.equal(body.sandboxImage.ready, false);
      }
    );
  });

  it('returns structured JSON 404 for unknown /api routes', async () => {
    await withTestServer(HEALTHY_DOCKER_DEPS, async (baseUrl) => {
      const res = await fetch(`${baseUrl}/api/does-not-exist`);
      const body = await res.json();

      assert.equal(res.status, 404);
      assert.equal(body.error, 'Not found');
    });
  });
});

describe('Express API — POST /api/analyze', () => {
  it('analyzes safe JavaScript and TypeScript code', async () => {
    await withTestServer(HEALTHY_DOCKER_DEPS, async (baseUrl) => {
      const res = await fetch(`${baseUrl}/api/analyze`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          code: 'const double = (n: number): number => n * 2; console.log(double(21));',
          language: 'typescript',
        }),
      });
      const body = await res.json();

      assert.equal(res.status, 200);
      assert.equal(body.valid, true);
      assert.equal(body.allowed, true);
      assert.equal(body.blocked, false);
      assert.equal(body.language, 'typescript');
      assert.equal(body.summary.complexity, 1);
    });
  });

  it('flags blocked code patterns with allowed: false', async () => {
    await withTestServer(HEALTHY_DOCKER_DEPS, async (baseUrl) => {
      const res = await fetch(`${baseUrl}/api/analyze`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ code: "const cp = require('child_process'); eval('1');" }),
      });
      const body = await res.json();

      assert.equal(res.status, 200);
      assert.equal(body.blocked, true);
      assert.equal(body.allowed, false);
      assert.ok(body.summary.blockingFindings >= 2);
    });
  });

  it('rejects malformed JSON, missing code, unsupported language, and oversized payloads', async () => {
    await withTestServer(HEALTHY_DOCKER_DEPS, async (baseUrl) => {
      // Malformed JSON
      const badJson = await fetch(`${baseUrl}/api/analyze`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{ not valid json',
      });
      assert.equal(badJson.status, 400);

      // Missing code field
      const missingCode = await fetch(`${baseUrl}/api/analyze`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({}),
      });
      assert.equal(missingCode.status, 400);

      // Unsupported language
      const badLang = await fetch(`${baseUrl}/api/analyze`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ code: 'console.log(1)', language: 'python' }),
      });
      assert.equal(badLang.status, 400);

      // Oversized source code
      const tooBig = await fetch(`${baseUrl}/api/analyze`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ code: 'a'.repeat(MAX_SOURCE_BYTES + 10) }),
      });
      assert.equal(tooBig.status, 413);
    });
  });
});

describe('Express API — POST /api/execute (SSE Streaming)', () => {
  it('refuses blocked code with 422 and never invokes the Docker executor', async () => {
    let executorCalled = false;
    await withTestServer(
      {
        ...HEALTHY_DOCKER_DEPS,
        executeFn: async () => {
          executorCalled = true;
          throw new Error('Should never execute blocked code');
        },
      },
      async (baseUrl) => {
        const res = await fetch(`${baseUrl}/api/execute`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ code: "const fs = require('fs'); fs.readFileSync('/etc/passwd');" }),
        });
        const body = await res.json();

        assert.equal(res.status, 422);
        assert.equal(body.status, 'blocked');
        assert.equal(body.analysis.blocked, true);
        assert.equal(executorCalled, false);
      }
    );
  });

  it('refuses syntax-invalid code with 422 before calling Docker', async () => {
    let executorCalled = false;
    await withTestServer(
      {
        ...HEALTHY_DOCKER_DEPS,
        executeFn: async () => {
          executorCalled = true;
        },
      },
      async (baseUrl) => {
        const res = await fetch(`${baseUrl}/api/execute`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ code: 'function broken( {' }),
        });
        const body = await res.json();

        assert.equal(res.status, 422);
        assert.equal(body.status, 'blocked');
        assert.equal(body.analysis.valid, false);
        assert.equal(executorCalled, false);
      }
    );
  });

  it('returns 503 when Docker daemon is offline or sandbox image is missing', async () => {
    await withTestServer(
      {
        checkDockerFn: async () => ({ available: false, version: null, error: 'pipe missing' }),
        checkImageFn: async () => false,
      },
      async (baseUrl) => {
        const res = await fetch(`${baseUrl}/api/execute`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ code: 'console.log(1);' }),
        });
        assert.equal(res.status, 503);
      }
    );

    await withTestServer(
      {
        checkDockerFn: async () => ({ available: true, version: '29.7.2', error: null }),
        checkImageFn: async () => false,
      },
      async (baseUrl) => {
        const res = await fetch(`${baseUrl}/api/execute`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ code: 'console.log(1);' }),
        });
        const body = await res.json();
        assert.equal(res.status, 503);
        assert.equal(body.error, 'Sandbox image missing');
      }
    );
  });

  it('streams analysis, start, stdout, stderr, exit, and done SSE events in order', async () => {
    await withTestServer(
      {
        ...HEALTHY_DOCKER_DEPS,
        executeFn: async (_code, opts) => {
          opts.onStart({
            containerName: 'sandbox-test1234',
            startedAt: '2026-01-01T00:00:00.000Z',
            limits: { cpus: '0.5', memory: '128m' },
          });
          opts.onStdout('line 1\n');
          opts.onStderr('warn 1\n');
          opts.onStdout('line 2\n');
          return {
            containerName: 'sandbox-test1234',
            stdout: 'line 1\nline 2\n',
            stderr: 'warn 1\n',
            exitCode: 0,
            signal: null,
            timedOut: false,
            aborted: false,
            oomKilled: false,
            outputTruncated: false,
            durationMs: 12.34,
            finishedAt: '2026-01-01T00:00:00.012Z',
          };
        },
      },
      async (baseUrl) => {
        const res = await fetch(`${baseUrl}/api/execute`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ code: 'console.log("line 1");' }),
        });

        assert.equal(res.status, 200);
        assert.match(res.headers.get('content-type') || '', /text\/event-stream/);
        const raw = await res.text();
        const events = parseSseEvents(raw);
        const names = events.map((e) => e.event);

        assert.deepEqual(names, ['analysis', 'start', 'stdout', 'stderr', 'stdout', 'exit', 'done']);
        assert.equal(events[0].data.allowed, true);
        assert.equal(events[1].data.containerName, 'sandbox-test1234');
        assert.equal(events[2].data.chunk, 'line 1\n');
        assert.equal(events[3].data.chunk, 'warn 1\n');
        assert.equal(events[5].data.exitCode, 0);
        assert.equal(events[6].data.status, 'completed');
      }
    );
  });

  it('reports timeout and oom status in the done SSE event', async () => {
    for (const scenario of [
      { flag: { timedOut: true, oomKilled: false, exitCode: 137 }, expected: 'timeout' },
      { flag: { timedOut: false, oomKilled: true, exitCode: 137 }, expected: 'oom' },
    ]) {
      await withTestServer(
        {
          ...HEALTHY_DOCKER_DEPS,
          executeFn: async () => ({
            containerName: 'sandbox-scenario',
            stdout: '',
            stderr: '',
            signal: null,
            aborted: false,
            outputTruncated: false,
            durationMs: 500,
            finishedAt: '2026-01-01T00:00:00.500Z',
            ...scenario.flag,
          }),
        },
        async (baseUrl) => {
          const res = await fetch(`${baseUrl}/api/execute`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ code: 'while (true) {}' }),
          });
          const events = parseSseEvents(await res.text());
          const doneEvent = events.find((e) => e.event === 'done');
          assert.equal(doneEvent?.data.status, scenario.expected);
        }
      );
    }
  });

  it('enforces maxConcurrentExecutions with 429', async () => {
    let releaseFirst;
    const gate = new Promise((resolve) => {
      releaseFirst = resolve;
    });

    await withTestServer(
      {
        ...HEALTHY_DOCKER_DEPS,
        maxConcurrentExecutions: 1,
        executeFn: async (_code, opts) => {
          opts.onStart({ containerName: 'sandbox-busy', startedAt: new Date().toISOString(), limits: {} });
          await gate;
          return {
            containerName: 'sandbox-busy',
            stdout: '',
            stderr: '',
            exitCode: 0,
            signal: null,
            timedOut: false,
            aborted: false,
            oomKilled: false,
            outputTruncated: false,
            durationMs: 10,
            finishedAt: new Date().toISOString(),
          };
        },
      },
      async (baseUrl) => {
        const firstPromise = fetch(`${baseUrl}/api/execute`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ code: 'console.log("first");' }),
        });

        // Wait briefly for first request to acquire the slot and enter executeFn
        await new Promise((r) => setTimeout(r, 40));

        const secondRes = await fetch(`${baseUrl}/api/execute`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ code: 'console.log("second");' }),
        });
        assert.equal(secondRes.status, 429);

        releaseFirst();
        const firstRes = await firstPromise;
        assert.equal(firstRes.status, 200);
        await firstRes.text();
      }
    );
  });

  it('aborts the running sandbox when the SSE client disconnects', async () => {
    let signalAborted = false;
    let resolveStarted;
    const started = new Promise((resolve) => {
      resolveStarted = resolve;
    });

    await withTestServer(
      {
        ...HEALTHY_DOCKER_DEPS,
        executeFn: (_code, opts) =>
          new Promise((resolve) => {
            opts.onStart({ containerName: 'sandbox-abort', startedAt: new Date().toISOString(), limits: {} });
            resolveStarted();
            opts.signal.addEventListener(
              'abort',
              () => {
                signalAborted = true;
                resolve({
                  containerName: 'sandbox-abort',
                  stdout: '',
                  stderr: '',
                  exitCode: null,
                  signal: 'SIGKILL',
                  timedOut: false,
                  aborted: true,
                  oomKilled: false,
                  outputTruncated: false,
                  durationMs: 25,
                  finishedAt: new Date().toISOString(),
                });
              },
              { once: true }
            );
          }),
      },
      async (baseUrl) => {
        const controller = new AbortController();
        const resPromise = fetch(`${baseUrl}/api/execute`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ code: 'while (true) {}' }),
          signal: controller.signal,
        });

        await started;
        controller.abort();
        await assert.rejects(() => resPromise);

        // Give the server socket close handler a moment to fire
        await new Promise((r) => setTimeout(r, 40));
        assert.equal(signalAborted, true);
      }
    );
  });

  it('enforces the API rate limiter with 429 and Retry-After header', async () => {
    await withTestServer(
      {
        ...HEALTHY_DOCKER_DEPS,
        rateLimitWindowMs: 60_000,
        rateLimitMaxRequests: 2,
      },
      async (baseUrl) => {
        const req = () =>
          fetch(`${baseUrl}/api/analyze`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ code: 'const x = 1; console.log(x);' }),
          });

        assert.equal((await req()).status, 200);
        assert.equal((await req()).status, 200);
        const limited = await req();
        assert.equal(limited.status, 429);
        assert.ok(Number(limited.headers.get('retry-after')) >= 1);
      }
    );
  });
});
