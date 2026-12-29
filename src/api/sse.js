/**
 * Server-Sent Events (SSE) helpers for live sandbox execution streaming.
 */

/**
 * Configure HTTP headers for an SSE stream and flush headers immediately.
 *
 * @param {import('express').Response} res
 */
export function initSse(res) {
  res.status(200);
  res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders?.();
}

/**
 * Emit a named SSE event with a JSON-serialized payload if the stream is still open.
 *
 * @param {import('express').Response} res
 * @param {string} event
 * @param {unknown} data
 * @returns {boolean} True if written, false if the response was already closed/ended.
 */
export function sendSseEvent(res, event, data) {
  if (res.writableEnded || res.destroyed) return false;
  const safeEvent = String(event).replace(/[^a-zA-Z0-9_-]/g, '');
  const payload = JSON.stringify(data);
  res.write(`event: ${safeEvent}\ndata: ${payload}\n\n`);
  return true;
}

/**
 * Emit an SSE heartbeat comment line to keep intermediate connections alive.
 *
 * @param {import('express').Response} res
 * @param {string} [comment='keepalive']
 * @returns {boolean}
 */
export function sendSseComment(res, comment = 'keepalive') {
  if (res.writableEnded || res.destroyed) return false;
  const sanitized = String(comment).replace(/[\r\n]+/g, ' ');
  res.write(`: ${sanitized}\n\n`);
  return true;
}
