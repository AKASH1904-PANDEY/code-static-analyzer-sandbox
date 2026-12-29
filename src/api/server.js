import http from 'node:http';
import { pathToFileURL } from 'node:url';
import { createApp } from './app.js';

/**
 * Start the Express API server on the configured host and port.
 * Defaults to `127.0.0.1:3000` for secure local-first operation.
 *
 * @param {{ host?: string, port?: number, deps?: Parameters<typeof createApp>[0] }} [options]
 * @returns {Promise<{ server: http.Server, host: string, port: number, close: () => Promise<void> }>}
 */
export function startServer(options = {}) {
  const host = options.host ?? process.env.HOST ?? '127.0.0.1';
  const port = Number(options.port ?? process.env.PORT ?? 3000);
  const app = createApp(options.deps);
  const server = http.createServer(app);

  // Guard against Slowloris-style hung connections without interrupting SSE streams.
  server.headersTimeout = 10_000;
  server.requestTimeout = 30_000;

  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      server.off('error', reject);
      const addr = server.address();
      const actualPort = typeof addr === 'object' && addr ? addr.port : port;

      const close = () =>
        new Promise((resClose, rejClose) => {
          server.close((err) => (err ? rejClose(err) : resClose()));
        });

      resolve({ server, host, port: actualPort, close });
    });
  });
}

// Run directly when executed via `node src/api/server.js`.
const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  startServer()
    .then(({ host, port, close }) => {
      console.log(`Static Analyzer & Sandbox API listening at http://${host}:${port}`);

      const shutdown = async (signal) => {
        console.log(`\nReceived ${signal}, shutting down gracefully...`);
        try {
          await close();
          process.exit(0);
        } catch (err) {
          console.error('Error during shutdown:', err);
          process.exit(1);
        }
      };

      process.once('SIGINT', () => shutdown('SIGINT'));
      process.once('SIGTERM', () => shutdown('SIGTERM'));
    })
    .catch((err) => {
      console.error('Failed to start server:', err);
      process.exit(1);
    });
}
