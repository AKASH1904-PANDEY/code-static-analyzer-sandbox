# Real-Time Codebase Static Analyzer & Execution Sandbox

A zero-cost, local-first security engineering platform that performs **AST-based static analysis** on JavaScript/TypeScript code before executing allowed payloads inside **ephemeral, strictly isolated Docker containers** with **real-time Server-Sent Events (SSE)** streaming to an accessible web dashboard.

> **Core Guarantee:** Untrusted code is **never** executed on the host machine. Every payload passes through a Babel AST security gate first and, if approved, runs exclusively inside a locked-down Docker container piped over `stdin` with zero host bind mounts.

---

## Architecture

```mermaid
flowchart LR
    UI["Browser Dashboard (public/)<br/>Code Editor · AST Panel · Live Console"]
    API["Express 5 API Server (src/api)<br/>CSP · Rate Limit · Concurrency Cap"]
    AST["Stage 1: Babel AST Analyzer (src/analyzer)<br/>Parser · Complexity · Security · Dead Code"]
    GATE{"Allowed?"}
    REJECT["HTTP 422 Blocked<br/>Zero Docker Calls"]
    DOCKER["Stage 2: Docker Sandbox (src/sandbox)<br/>node:24-alpine · non-root 10001<br/>--network none · --read-only · 0.5 CPU · 128m · 5s cap"]
    SSE["SSE Live Stream<br/>analysis → start → stdout/stderr → exit → done"]

    UI -->|"POST /api/analyze"| API
    UI -->|"POST /api/execute"| API
    API --> AST
    AST --> GATE
    GATE -->|"No (syntax / critical / high)"| REJECT --> UI
    GATE -->|"Yes"| DOCKER
    DOCKER -->|"Real-time pipes"| SSE --> UI
```

---

## Features

- **AST Static Analyzer (`src/analyzer`)**
  - Supports **JavaScript, TypeScript, JSX, and TSX** (`@babel/parser` + `@babel/traverse`).
  - **Security Gate:** Blocks `eval` (direct, indirect `(0, eval)`, `globalThis['eval']`, aliased), `Function`/`AsyncFunction` constructors, `.constructor.constructor` escapes, dangerous Node modules (`fs`, `child_process`, `net`, `http`, `https`, `vm`, `worker_threads`, `dns`, `dgram`, `tls`, `module`, etc. including `node:` prefix, ESM imports, re-exports, dynamic `import()`/`require()`, and string-concatenation evasion), `createRequire`, `process.env`/`process.binding`/`process.mainModule`, network globals (`fetch`, `WebSocket`), prototype pollution (`__proto__`, `Object.setPrototypeOf`, `Reflect.construct`), and string-based timers.
  - **Non-blocking Warnings:** Flags `while (true)` / `for (;;)` infinite loop risks (allowing Docker's timeout cap to enforce termination), function-callback timers, `with` statements, high cyclomatic complexity, and warned modules (`os`, `path`, `crypto`).
  - **McCabe Cyclomatic Complexity:** Total file score, per-function breakdown (excluding nested function internals), and risk ratings (`low`, `moderate`, `high`, `very-high`).
  - **Dead & Unreachable Code:** Statements after `return`/`throw`/`break`/`continue` (skipping hoisted declarations), constant conditional branches/loops/ternaries, and unused local declarations (ignoring `_`-prefixed and exported bindings).
- **Hardened Docker Execution Sandbox (`docker/`, `src/sandbox`)**
  - Minimal `node:24-alpine` image with `npm`/`npx`/`yarn`/`corepack` removed.
  - Dedicated unprivileged non-root user (`sandbox`, UID/GID `10001:10001`).
  - Code delivered strictly over **stdin JSON envelope** — no host volume mounts, no shell invocation (`spawn`/`execFile` only).
  - Defense-in-depth runtime hardening: `--disable-proto=delete`, `--max-old-space-size=96`, scrubbed `process.env`, and removed network globals inside `runner.js`.
  - Native Node 24 TypeScript type-stripping (no build/transpile step needed).
  - Guaranteed timeout termination (`docker rm -f <name>`), `AbortSignal` disconnect cleanup, 64 KB output flood truncation, and OOM detection.
- **Express 5 API (`src/api`)**
  - Hardened headers (CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy: same-origin`).
  - Built-in sliding-window rate limiter, global concurrency cap (`4` containers), JSON payload cap, and stack-trace-safe error handler.
- **Web Dashboard (`public/`)**
  - Zero-bundler HTML/CSS/Vanilla JS SPA served directly by Express.
  - Adaptive light/dark theme (`color-scheme` + `light-dark()` + manual toggle).
  - XSS-safe rendering (`textContent` / `document.createElement` only — zero `innerHTML`).
  - 6 built-in presets, synced line numbers, clickable line-jump findings, `Stop` cancellation button, and keyboard shortcuts (`Ctrl+Enter` to run, `Esc` to release Tab indentation).

---

## Defense-in-Depth Isolation Matrix

| Layer | Control | Enforcement |
| :--- | :--- | :--- |
| **AST Gate** | Block `eval`, `Function`, `fs`, `child_process`, network APIs, escapes | Rejected with HTTP `422` before Docker is called |
| **Container FS** | `--read-only` + `--tmpfs /tmp:rw,noexec,nosuid,size=16m` | Zero host bind mounts; root filesystem immutable |
| **Network** | `--network none` | No outbound or inbound sockets at kernel namespace level |
| **Compute Caps** | `--cpus=0.5`, `--memory=128m`, `--memory-swap=128m`, `--pids-limit 64` | Prevents CPU starvation, swap evasion, and fork bombs |
| **Privileges** | `--cap-drop ALL`, `--security-opt no-new-privileges:true`, `--user 10001:10001` | No Linux capabilities, no root, no escalation |
| **IPC & Lifecycle** | `--ipc private`, `--rm`, `docker rm -f` on timeout/abort | Ephemeral containers; zero orphans |
| **Output & Time** | Default `5000ms` timeout (clamped `200ms–15000ms`), `64 KB` output cap | Prevents infinite hangs and log-flooding DoS |

---

## Folder Structure

```text
code-static-analyzer-sandbox/
├── docker/
│   ├── .dockerignore
│   ├── Dockerfile          # Hardened node:24-alpine sandbox image
│   └── runner.js           # In-container stdin runner (JS/TS)
├── public/
│   ├── index.html          # Semantic accessible SPA shell
│   ├── styles.css          # Adaptive light/dark CSS grid layout
│   └── app.js              # XSS-safe Vanilla JS + SSE stream reader
├── src/
│   ├── analyzer/           # Stage 1: Babel AST static analyzer
│   │   ├── rules.js        # Blocklists, severity ranks, thresholds
│   │   ├── parser.js       # Safe JS/TS/JSX/TSX parser + size guard
│   │   ├── complexity.js   # McCabe cyclomatic complexity scorer
│   │   ├── security.js     # Unsafe pattern & escape detector
│   │   ├── deadCode.js     # Unreachable & unused code detector
│   │   └── index.js        # Unified analyzeCode() facade
│   ├── sandbox/            # Stage 2: Docker execution engine
│   │   ├── config.js       # Immutable defaults & docker run flag builder
│   │   ├── dockerClient.js # Shell-free execFile Docker health/cleanup
│   │   ├── executor.js     # Streaming executor, timeout, abort, OOM
│   │   └── index.js        # Public module exports
│   └── api/                # Stage 3: Express 5 orchestrator
│       ├── sse.js          # SSE headers & event helpers
│       ├── middleware.js   # Security headers, rate limit, validation
│       ├── app.js          # Express app factory (/health, /api/*)
│       ├── server.js       # HTTP server (127.0.0.1:3000) + shutdown
│       └── index.js        # Public module exports
├── tests/
│   ├── analyzer.test.js    # Unit tests for AST analyzer
│   ├── sandbox.test.js     # Unit + gated live Docker tests
│   ├── api.test.js         # HTTP & SSE integration tests
│   └── security.test.js    # Attack vector matrix + edge cases
└── package.json
```

---

## Setup & Usage (Windows PowerShell)

### Prerequisites
- **Node.js** `>= 20` (developed on `v24.11.0`)
- **Docker Desktop** (for live container execution; AST analysis works even with Docker offline)

### 1. Install Dependencies
```powershell
npm install
```

### 2. Build the Hardened Sandbox Image
Ensure **Docker Desktop** is running, then build the local image:
```powershell
npm run docker:build
```

### 3. Run the Dashboard & API Server
```powershell
npm start
```
Open **`http://127.0.0.1:3000`** in your browser.

### 4. Run Tests
```powershell
npm test                # Full suite (analyzer + sandbox + API + security)
npm run test:analyzer   # AST static analyzer tests
npm run test:sandbox    # Sandbox config, executor & live Docker tests
npm run test:api        # Express HTTP & SSE streaming tests
npm run test:security   # Attack vector gate & edge-case tests
```
> **Note:** Live Docker integration suites automatically skip when the Docker daemon is stopped or `code-sandbox-runner:latest` hasn't been built yet, and run automatically once both are available.

---

## API Reference

### `GET /health`
Returns server uptime, active container count, Docker Engine status, sandbox image readiness, and enforced isolation limits (`status: "ok" | "degraded"`).

### `POST /api/analyze`
Runs Stage 1 AST static analysis without executing code.

**Request:**
```json
{
  "code": "function add(a, b) { return a + b; }\nconsole.log(add(2, 3));",
  "language": "auto"
}
```
Supported `language` values: `auto`, `javascript`, `typescript`, `jsx`, `tsx`.

**Response (`200 OK`):**
Returns `{ valid, allowed, blocked, language, syntaxErrors, summary, complexity, security, deadCode, findings, analyzedAt, durationMs }`.

### `POST /api/execute`
Runs Stage 1 AST analysis first, returning **`422 Unprocessable Entity`** if syntax-invalid or blocked. Otherwise streams **`text/event-stream`** events from the ephemeral Docker container:

| SSE Event | Payload |
| :--- | :--- |
| `analysis` | Full Stage 1 AST report |
| `start` | `{ containerName, startedAt, limits }` |
| `stdout` | `{ chunk }` |
| `stderr` | `{ chunk }` |
| `exit` | `{ containerName, exitCode, signal, timedOut, aborted, oomKilled, outputTruncated, durationMs, finishedAt }` |
| `done` | `{ status: "completed" \| "timeout" \| "oom" \| "aborted" \| "error" }` |

Error codes: `400` (malformed/invalid payload), `413` (>100 KB source), `422` (blocked/syntax error), `429` (rate limit / max concurrent containers), `503` (Docker offline or image missing).

---

## Known Limitations & Roadmap

- **Language execution:** Currently targets JS/TS (via Node 24 native type stripping). Multi-language runners (Python, Go) can be added as separate hardened images.
- **Static analysis scope:** Single-file AST inspection; cross-file import graph analysis is out of scope for the sandbox runner.
- **Future enhancements:** Optional container runtime hardening with gVisor/Kata on Linux hosts, execution history snapshots, and live container memory/CPU metrics via Docker stats API.

---

## License
MIT
