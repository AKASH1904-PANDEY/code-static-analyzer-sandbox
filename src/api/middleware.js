import { MAX_SOURCE_BYTES } from '../analyzer/index.js';
import { clampTimeoutMs } from '../sandbox/index.js';

const ALLOWED_LANGUAGES = new Set(['auto', 'javascript', 'js', 'jsx', 'typescript', 'ts', 'tsx']);

/**
 * Apply hardened HTTP security headers suitable for a local-first SPA + SSE API.
 *
 * @param {import('express').Request} _req
 * @param {import('express').Response} res
 * @param {import('express').NextFunction} next
 */
export function securityHeaders(_req, res, next) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader(
    'Content-Security-Policy',
    [
      "default-src 'self'",
      "script-src 'self'",
      "style-src 'self' 'unsafe-inline'",
      "img-src 'self' data:",
      "connect-src 'self'",
      "font-src 'self'",
      "object-src 'none'",
      "base-uri 'self'",
      "frame-ancestors 'none'",
    ].join('; ')
  );
  next();
}

/**
 * Create a lightweight in-memory sliding-window rate limiter (zero external dependencies).
 *
 * @param {{ windowMs?: number, maxRequests?: number }} [options]
 */
export function createRateLimiter(options = {}) {
  const windowMs = options.windowMs ?? 60_000;
  const maxRequests = options.maxRequests ?? 60;
  /** @type {Map<string, number[]>} */
  const hits = new Map();

  const pruneInterval = setInterval(() => {
    const cutoff = Date.now() - windowMs;
    for (const [key, timestamps] of hits.entries()) {
      const fresh = timestamps.filter((ts) => ts > cutoff);
      if (fresh.length === 0) {
        hits.delete(key);
      } else {
        hits.set(key, fresh);
      }
    }
  }, windowMs);
  pruneInterval.unref?.();

  /**
   * @param {import('express').Request} req
   * @param {import('express').Response} res
   * @param {import('express').NextFunction} next
   */
  return function rateLimitMiddleware(req, res, next) {
    const key = req.ip || req.socket?.remoteAddress || 'unknown';
    const now = Date.now();
    const cutoff = now - windowMs;
    const recent = (hits.get(key) ?? []).filter((ts) => ts > cutoff);

    if (recent.length >= maxRequests) {
      const retryAfterSec = Math.max(1, Math.ceil((recent[0] + windowMs - now) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      res.status(429).json({
        error: 'Too many requests',
        message: `Rate limit exceeded (${maxRequests} requests per ${Math.round(windowMs / 1000)}s).`,
        retryAfterSec,
      });
      return;
    }

    recent.push(now);
    hits.set(key, recent);
    next();
  };
}

/**
 * Validate incoming `{ code, language, timeoutMs }` request bodies.
 *
 * @param {unknown} body
 * @param {{ maxBytes?: number }} [options]
 * @returns {{
 *   ok: true,
 *   code: string,
 *   language: string,
 *   timeoutMs: number
 * } | {
 *   ok: false,
 *   status: number,
 *   error: string,
 *   message: string
 * }}
 */
export function validateCodePayload(body, options = {}) {
  const maxBytes = options.maxBytes ?? MAX_SOURCE_BYTES;

  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return {
      ok: false,
      status: 400,
      error: 'Invalid request body',
      message: 'Request body must be a JSON object containing a `code` string.',
    };
  }

  const { code, language = 'auto', timeoutMs } = /** @type {Record<string, unknown>} */ (body);

  if (typeof code !== 'string') {
    return {
      ok: false,
      status: 400,
      error: 'Invalid code field',
      message: 'Field `code` is required and must be a string.',
    };
  }

  const byteLength = Buffer.byteLength(code, 'utf8');
  if (byteLength > maxBytes) {
    return {
      ok: false,
      status: 413,
      error: 'Payload too large',
      message: `Code size (${byteLength} bytes) exceeds maximum limit (${maxBytes} bytes).`,
    };
  }

  const normalizedLang = typeof language === 'string' ? language.toLowerCase().trim() : 'auto';
  if (!ALLOWED_LANGUAGES.has(normalizedLang)) {
    return {
      ok: false,
      status: 400,
      error: 'Unsupported language',
      message: `Language '${String(language)}' is not supported. Use one of: auto, javascript, typescript, jsx, tsx.`,
    };
  }

  if (timeoutMs !== undefined && (typeof timeoutMs !== 'number' || !Number.isFinite(timeoutMs))) {
    return {
      ok: false,
      status: 400,
      error: 'Invalid timeoutMs field',
      message: 'Field `timeoutMs` must be a finite number when provided.',
    };
  }

  return {
    ok: true,
    code,
    language: normalizedLang,
    timeoutMs: clampTimeoutMs(timeoutMs),
  };
}

/**
 * Centralized Express error handler preventing internal stack trace leaks.
 *
 * @param {Error & { type?: string, status?: number }} err
 * @param {import('express').Request} _req
 * @param {import('express').Response} res
 * @param {import('express').NextFunction} next
 */
export function errorHandler(err, _req, res, next) {
  if (res.headersSent) {
    next(err);
    return;
  }

  if (err?.type === 'entity.parse.failed') {
    res.status(400).json({
      error: 'Invalid JSON',
      message: 'Request body contains malformed JSON.',
    });
    return;
  }

  if (err?.type === 'entity.too.large') {
    res.status(413).json({
      error: 'Payload too large',
      message: 'Request body exceeds the maximum allowed size.',
    });
    return;
  }

  const status = typeof err?.status === 'number' && err.status >= 400 && err.status < 600 ? err.status : 500;
  res.status(status).json({
    error: status === 500 ? 'Internal server error' : 'Request failed',
    message: status === 500 ? 'An unexpected error occurred.' : err.message,
  });
}
