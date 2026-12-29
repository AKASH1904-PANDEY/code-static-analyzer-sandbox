import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import { analyzeCode } from '../analyzer/index.js';
import {
  SANDBOX_DEFAULTS,
  checkDockerHealth,
  executeInSandbox,
  isImageAvailable,
} from '../sandbox/index.js';
import {
  createRateLimiter,
  errorHandler,
  securityHeaders,
  validateCodePayload,
} from './middleware.js';
import { initSse, sendSseComment, sendSseEvent } from './sse.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_PUBLIC_DIR = path.resolve(__dirname, '../../public');

/**
 * Determine final high-level execution status string from sandbox result.
 *
 * @param {{ timedOut: boolean, aborted: boolean, oomKilled: boolean, exitCode: number | null }} result
 * @returns {'completed' | 'timeout' | 'aborted' | 'oom' | 'error'}
 */
function resolveExecutionStatus(result) {
  if (result.aborted) return 'aborted';
  if (result.timedOut) return 'timeout';
  if (result.oomKilled) return 'oom';
  if (result.exitCode === 0) return 'completed';
  return 'error';
}

/**
 * Create the configured Express application wiring Stage 1 (AST analyzer)
 * and Stage 2 (Docker execution sandbox) with SSE streaming.
 *
 * Supports dependency injection for deterministic API/SSE testing.
 *
 * @param {{
 *   analyzeFn?: typeof analyzeCode,
 *   executeFn?: typeof executeInSandbox,
 *   checkDockerFn?: typeof checkDockerHealth,
 *   checkImageFn?: typeof isImageAvailable,
 *   sandboxImage?: string,
 *   publicDir?: string,
 *   maxConcurrentExecutions?: number,
 *   rateLimitWindowMs?: number,
 *   rateLimitMaxRequests?: number,
 *   heartbeatIntervalMs?: number
 * }} [deps]
 */
export function createApp(deps = {}) {
  const {
    analyzeFn = analyzeCode,
    executeFn = executeInSandbox,
    checkDockerFn = checkDockerHealth,
    checkImageFn = isImageAvailable,
    sandboxImage = SANDBOX_DEFAULTS.image,
    publicDir = DEFAULT_PUBLIC_DIR,
    maxConcurrentExecutions = 4,
    rateLimitWindowMs = 60_000,
    rateLimitMaxRequests = 60,
    heartbeatIntervalMs = 15_000,
  } = deps;

  const app = express();
  let activeContainers = 0;

  app.disable('x-powered-by');
  app.use(securityHeaders);
  app.use(express.json({ limit: '256kb', strict: true }));

  const apiRateLimiter = createRateLimiter({
    windowMs: rateLimitWindowMs,
    maxRequests: rateLimitMaxRequests,
  });

  // Health endpoint checking API state, active containers, Docker daemon, and sandbox image.
  app.get('/health', async (_req, res, next) => {
    try {
      const docker = await checkDockerFn();
      const imageReady = docker.available ? await checkImageFn(sandboxImage) : false;
      const healthy = docker.available && imageReady;

      res.status(200).json({
        status: healthy ? 'ok' : 'degraded',
        uptimeSeconds: Number(process.uptime().toFixed(2)),
        activeContainers,
        maxConcurrentExecutions,
        docker,
        sandboxImage: {
          name: sandboxImage,
          ready: imageReady,
        },
        limits: {
          cpus: SANDBOX_DEFAULTS.cpus,
          memory: SANDBOX_DEFAULTS.memory,
          pidsLimit: SANDBOX_DEFAULTS.pidsLimit,
          timeoutMs: SANDBOX_DEFAULTS.timeoutMs,
          network: 'none',
          readOnly: true,
        },
        timestamp: new Date().toISOString(),
      });
    } catch (err) {
      next(err);
    }
  });

  // Stage 1: AST static analysis endpoint (never executes code).
  app.post('/api/analyze', apiRateLimiter, (req, res, next) => {
    try {
      const validated = validateCodePayload(req.body);
      if (!validated.ok) {
        res.status(validated.status).json({
          error: validated.error,
          message: validated.message,
        });
        return;
      }

      const analysis = analyzeFn(validated.code, { language: validated.language });
      res.status(200).json(analysis);
    } catch (err) {
      next(err);
    }
  });

  // Stage 1 + Stage 2: Analyze first, refuse unsafe code, then stream Docker execution via SSE.
  app.post('/api/execute', apiRateLimiter, async (req, res, next) => {
    let slotAcquired = false;
    let heartbeatTimer = null;

    try {
      const validated = validateCodePayload(req.body);
      if (!validated.ok) {
        res.status(validated.status).json({
          error: validated.error,
          message: validated.message,
        });
        return;
      }

      if (!validated.code.trim()) {
        res.status(400).json({
          error: 'Empty code',
          message: 'Code cannot be empty or whitespace only.',
        });
        return;
      }

      // Mandatory Stage 1 gate before touching Docker.
      const analysis = analyzeFn(validated.code, { language: validated.language });
      if (!analysis.valid || analysis.blocked) {
        res.status(422).json({
          status: 'blocked',
          message: !analysis.valid
            ? 'Execution refused: source code contains syntax errors.'
            : 'Execution refused: AST static analysis detected unsafe patterns.',
          analysis,
        });
        return;
      }

      // Enforce global concurrency cap to prevent container exhaustion.
      if (activeContainers >= maxConcurrentExecutions) {
        res.status(429).json({
          error: 'Sandbox busy',
          message: `Maximum concurrent executions (${maxConcurrentExecutions}) reached. Try again shortly.`,
        });
        return;
      }

      // Verify Docker daemon & runner image before opening SSE stream.
      const docker = await checkDockerFn();
      if (!docker.available) {
        res.status(503).json({
          error: 'Docker unavailable',
          message: 'Docker Engine is not reachable. Start Docker Desktop to execute code.',
          details: docker.error,
          analysis,
        });
        return;
      }

      const imageReady = await checkImageFn(sandboxImage);
      if (!imageReady) {
        res.status(503).json({
          error: 'Sandbox image missing',
          message: `Docker image '${sandboxImage}' is not built yet. Run 'npm run docker:build' first.`,
          analysis,
        });
        return;
      }

      // Reserve concurrency slot after pre-flight checks succeed.
      if (activeContainers >= maxConcurrentExecutions) {
        res.status(429).json({
          error: 'Sandbox busy',
          message: `Maximum concurrent executions (${maxConcurrentExecutions}) reached. Try again shortly.`,
        });
        return;
      }
      activeContainers += 1;
      slotAcquired = true;

      // Switch to SSE streaming mode.
      initSse(res);
      sendSseEvent(res, 'analysis', analysis);

      const abortController = new AbortController();
      const handleClientDisconnect = () => {
        if (!res.writableEnded) {
          abortController.abort();
        }
      };
      // Use `res.on('close')` (not `req.on('close')`, which fires after body parse in Node 18+).
      res.on('close', handleClientDisconnect);

      heartbeatTimer = setInterval(() => {
        sendSseComment(res, 'keepalive');
      }, heartbeatIntervalMs);
      heartbeatTimer.unref?.();

      const execLanguage = analysis.language === 'typescript' || analysis.language === 'tsx'
        ? 'typescript'
        : 'javascript';

      const result = await executeFn(validated.code, {
        language: execLanguage,
        image: sandboxImage,
        timeoutMs: validated.timeoutMs,
        signal: abortController.signal,
        onStart: (info) => {
          sendSseEvent(res, 'start', info);
        },
        onStdout: (chunk) => {
          sendSseEvent(res, 'stdout', { chunk });
        },
        onStderr: (chunk) => {
          sendSseEvent(res, 'stderr', { chunk });
        },
      });

      res.off('close', handleClientDisconnect);

      const status = resolveExecutionStatus(result);
      sendSseEvent(res, 'exit', {
        containerName: result.containerName,
        exitCode: result.exitCode,
        signal: result.signal,
        timedOut: result.timedOut,
        aborted: result.aborted,
        oomKilled: result.oomKilled,
        outputTruncated: result.outputTruncated,
        durationMs: result.durationMs,
        finishedAt: result.finishedAt,
      });
      sendSseEvent(res, 'done', { status });

      if (!res.writableEnded && !res.destroyed) {
        res.end();
      }
    } catch (err) {
      if (res.headersSent) {
        sendSseEvent(res, 'error', {
          message: err instanceof Error ? err.message : 'Unexpected sandbox error.',
        });
        if (!res.writableEnded && !res.destroyed) {
          res.end();
        }
      } else {
        next(err);
      }
    } finally {
      if (heartbeatTimer) {
        clearInterval(heartbeatTimer);
      }
      if (slotAcquired) {
        activeContainers = Math.max(0, activeContainers - 1);
      }
    }
  });

  // Unknown API routes return structured JSON 404 (Express 5-compatible prefix mount).
  app.use('/api', (req, res) => {
    res.status(404).json({
      error: 'Not found',
      message: `API endpoint '${req.method} ${req.originalUrl}' does not exist.`,
    });
  });

  // Serve Phase 4 dashboard static files directly with no bundler required.
  app.use(express.static(publicDir, { index: 'index.html', dotfiles: 'ignore' }));

  app.use(errorHandler);

  return app;
}
