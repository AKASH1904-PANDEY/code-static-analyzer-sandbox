const MAX_SOURCE_BYTES = 100 * 1024;
const THEME_STORAGE_KEY = 'sandbox-theme-override';
const encoder = new TextEncoder();

const PRESETS = {
  'safe-js': {
    language: 'javascript',
    code: [
      '// Safe JavaScript demo: streams output line-by-line from Docker',
      'function fibonacci(n) {',
      '  const seq = [0, 1];',
      '  for (let i = 2; i < n; i++) {',
      '    seq.push(seq[i - 1] + seq[i - 2]);',
      '  }',
      '  return seq.slice(0, n);',
      '}',
      '',
      'const result = fibonacci(10);',
      'console.log("Fibonacci(10):", result.join(", "));',
    ].join('\n'),
  },
  typescript: {
    language: 'typescript',
    code: [
      '// Native Node 24 TypeScript type-stripping inside sandbox container',
      'interface Task {',
      '  id: number;',
      '  title: string;',
      '  done: boolean;',
      '}',
      '',
      'function summarize<T extends Task>(tasks: T[]): string {',
      '  const completed = tasks.filter((t) => t.done).length;',
      '  return `${completed}/${tasks.length} tasks completed`;',
      '}',
      '',
      'const items: Task[] = [',
      '  { id: 1, title: "Parse AST", done: true },',
      '  { id: 2, title: "Isolate Docker container", done: true },',
      '  { id: 3, title: "Stream SSE logs", done: false },',
      '];',
      '',
      'console.log(summarize(items));',
    ].join('\n'),
  },
  'complexity-dead': {
    language: 'javascript',
    code: [
      '// Demonstrates high cyclomatic complexity, constant branches, and dead code',
      'const unusedToken = "never-read";',
      '',
      'function evaluateScore(score, bonus, flags) {',
      '  if (false) {',
      '    console.log("unreachable branch");',
      '  }',
      '  if (score > 90 && bonus) return "S";',
      '  if (score > 80 || flags.override) return "A";',
      '  if (score > 70 && flags.extra) return "B+";',
      '  if (score > 60) return "B";',
      '  if (score > 50) return "C";',
      '  if (score > 40) return "D";',
      '  if (score > 30) return "E";',
      '  if (score > 20) return "F+";',
      '  if (score > 10) return "F";',
      '  return score >= 0 ? "min" : "invalid";',
      '  console.log("unreachable after return");',
      '}',
      '',
      'console.log(evaluateScore(85, true, { override: false, extra: true }));',
    ].join('\n'),
  },
  'blocked-security': {
    language: 'javascript',
    code: [
      '// AST Security Gate blocks dangerous APIs BEFORE Docker is ever invoked',
      'import { execSync } from "node:child_process";',
      '',
      'const dynamic = eval("2 + 2");',
      'const out = execSync("id").toString();',
      'console.log(dynamic, out, process.env.SECRET_KEY);',
    ].join('\n'),
  },
  'infinite-loop': {
    language: 'javascript',
    code: [
      '// Warning only in AST so Docker timeout cap enforces hard termination',
      'console.log("Starting infinite loop...");',
      'let ticks = 0;',
      'while (true) {',
      '  ticks++;',
      '}',
    ].join('\n'),
  },
  'oom-stress': {
    language: 'javascript',
    code: [
      '// Tests the 128m container memory cap & 96MB V8 heap limit',
      'console.log("Allocating memory chunks...");',
      'const chunks = [];',
      'for (let i = 0; i < 1000; i++) {',
      '  chunks.push(Buffer.alloc(1024 * 1024, 1));',
      '  if (i % 10 === 0) console.log(`Allocated ${i} MB`);',
      '}',
    ].join('\n'),
  },
};

// DOM references
const el = {
  healthPill: document.getElementById('health-pill'),
  healthLabel: document.getElementById('health-label'),
  themeToggle: document.getElementById('theme-toggle'),
  themeLabel: document.getElementById('theme-label'),
  statusBanner: document.getElementById('status-banner'),
  presetSelect: document.getElementById('preset-select'),
  languageSelect: document.getElementById('language-select'),
  timeoutSelect: document.getElementById('timeout-select'),
  analyzeBtn: document.getElementById('analyze-btn'),
  executeBtn: document.getElementById('execute-btn'),
  stopBtn: document.getElementById('stop-btn'),
  detectedLang: document.getElementById('detected-lang'),
  byteCounter: document.getElementById('byte-counter'),
  lineNumbers: document.getElementById('line-numbers'),
  editor: document.getElementById('code-editor'),
  verdictBadge: document.getElementById('verdict-badge'),
  metricComplexity: document.getElementById('metric-complexity'),
  metricRating: document.getElementById('metric-rating'),
  metricMaxFn: document.getElementById('metric-max-fn'),
  metricLoc: document.getElementById('metric-loc'),
  metricBlocking: document.getElementById('metric-blocking'),
  metricWarnings: document.getElementById('metric-warnings'),
  metricDead: document.getElementById('metric-dead'),
  findingsList: document.getElementById('findings-list'),
  functionsSection: document.getElementById('functions-section'),
  functionsTbody: document.getElementById('functions-tbody'),
  execStatusBadge: document.getElementById('exec-status-badge'),
  copyOutputBtn: document.getElementById('copy-output-btn'),
  clearConsoleBtn: document.getElementById('clear-console-btn'),
  metaContainer: document.getElementById('meta-container'),
  metaExit: document.getElementById('meta-exit'),
  metaDuration: document.getElementById('meta-duration'),
  metaLimits: document.getElementById('meta-limits'),
  consoleOutput: document.getElementById('console-output'),
  analysisTiming: document.getElementById('analysis-timing'),
};

let activeAbortController = null;
let editorTabTrapActive = true;
let consoleHasContent = false;

/**
 * Announce a concise status update to polite live region.
 */
function announce(message) {
  el.statusBanner.textContent = '';
  requestAnimationFrame(() => {
    el.statusBanner.textContent = message;
  });
}

/**
 * Set badge text and semantic tone class.
 */
function setBadge(node, text, tone = 'neutral') {
  node.textContent = text;
  node.className = `badge badge-${tone}`;
}

/**
 * Format byte count into readable B / KB.
 */
function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}

/**
 * Theme management respecting prefers-color-scheme and optional manual override.
 */
function applyTheme(override) {
  const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
  const resolved = override || (prefersDark ? 'dark' : 'light');

  if (override === 'dark' || override === 'light') {
    document.documentElement.dataset.theme = override;
  } else {
    delete document.documentElement.dataset.theme;
  }

  el.themeToggle.setAttribute('aria-pressed', String(resolved === 'dark'));
  el.themeLabel.textContent = resolved === 'dark' ? 'Dark' : 'Light';
}

function initTheme() {
  let saved = null;
  try {
    saved = localStorage.getItem(THEME_STORAGE_KEY);
  } catch {
    saved = null;
  }
  applyTheme(saved === 'dark' || saved === 'light' ? saved : null);

  window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => {
    let current = null;
    try {
      current = localStorage.getItem(THEME_STORAGE_KEY);
    } catch {
      current = null;
    }
    if (!current) applyTheme(null);
  });

  el.themeToggle.addEventListener('click', () => {
    const isDarkNow = el.themeToggle.getAttribute('aria-pressed') === 'true';
    const next = isDarkNow ? 'light' : 'dark';
    try {
      localStorage.setItem(THEME_STORAGE_KEY, next);
    } catch {
      // Ignore storage failures.
    }
    applyTheme(next);
  });
}

/**
 * Update line number gutter and byte counter for the editor.
 */
function syncEditorChrome() {
  const text = el.editor.value;
  const lines = text.split('\n').length;
  const nums = [];
  for (let i = 1; i <= lines; i++) {
    nums.push(String(i));
  }
  el.lineNumbers.textContent = nums.join('\n');
  el.lineNumbers.scrollTop = el.editor.scrollTop;

  const bytes = encoder.encode(text).byteLength;
  el.byteCounter.textContent = `${formatBytes(bytes)} / 100 KB`;
}

/**
 * Focus the code editor and select a specific 1-indexed line.
 */
function jumpToLine(lineNumber) {
  const targetLine = Math.max(1, Number(lineNumber) || 1);
  const lines = el.editor.value.split('\n');
  const clamped = Math.min(targetLine, lines.length);

  let start = 0;
  for (let i = 0; i < clamped - 1; i++) {
    start += lines[i].length + 1;
  }
  const end = start + lines[clamped - 1].length;

  el.editor.focus();
  el.editor.setSelectionRange(start, end);

  const lineHeight = parseFloat(getComputedStyle(el.editor).lineHeight) || 21;
  el.editor.scrollTop = Math.max(0, (clamped - 4) * lineHeight);
  el.lineNumbers.scrollTop = el.editor.scrollTop;
}

/**
 * Clear console output and optionally show placeholder text.
 */
function clearConsole(showPlaceholder = true) {
  el.consoleOutput.replaceChildren();
  consoleHasContent = false;
  if (showPlaceholder) {
    const placeholder = document.createElement('span');
    placeholder.className = 'console-placeholder';
    placeholder.textContent = 'Sandbox stdout/stderr will stream here in real time via Server-Sent Events.';
    el.consoleOutput.appendChild(placeholder);
  }
}

/**
 * Append a styled text chunk safely to the console using textContent (zero innerHTML).
 */
function appendConsole(text, streamClass = 'stream-stdout') {
  if (!consoleHasContent) {
    el.consoleOutput.replaceChildren();
    consoleHasContent = true;
  }
  const span = document.createElement('span');
  span.className = streamClass;
  span.textContent = text;
  el.consoleOutput.appendChild(span);
  el.consoleOutput.scrollTop = el.consoleOutput.scrollHeight;
}

/**
 * Toggle running UI state.
 */
function setRunning(running) {
  el.analyzeBtn.disabled = running;
  el.executeBtn.disabled = running;
  el.stopBtn.hidden = !running;
}

/**
 * Reset execution metadata display.
 */
function resetExecMeta() {
  el.metaContainer.textContent = '—';
  el.metaExit.textContent = '—';
  el.metaDuration.textContent = '—';
}

/**
 * Fetch and display `/health` status.
 */
async function refreshHealth() {
  try {
    const res = await fetch('/health', { cache: 'no-store' });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();

    if (data.status === 'ok') {
      el.healthPill.dataset.state = 'ok';
      el.healthLabel.textContent = `Sandbox ready (Docker ${data.docker.version || ''})`.trim();
    } else if (!data.docker?.available) {
      el.healthPill.dataset.state = 'degraded';
      el.healthLabel.textContent = 'Docker offline (AST only)';
    } else {
      el.healthPill.dataset.state = 'degraded';
      el.healthLabel.textContent = 'Image missing (run docker:build)';
    }

    if (data.limits) {
      el.metaLimits.textContent =
        `${data.limits.cpus} CPU · ${data.limits.memory} · --network ${data.limits.network} · --read-only`;
    }
  } catch {
    el.healthPill.dataset.state = 'error';
    el.healthLabel.textContent = 'API unreachable';
  }
}

/**
 * Render an AST analysis report strictly via DOM creation and textContent.
 */
function renderAnalysis(analysis) {
  el.detectedLang.textContent = analysis.language || 'auto';
  el.analysisTiming.textContent =
    typeof analysis.durationMs === 'number' ? `AST analyzed in ${analysis.durationMs} ms` : '';

  if (!analysis.valid) {
    setBadge(el.verdictBadge, 'Syntax Error', 'danger');
  } else if (analysis.blocked) {
    setBadge(el.verdictBadge, 'Blocked', 'danger');
  } else if (analysis.summary.warnings > 0) {
    setBadge(el.verdictBadge, 'Allowed (Warnings)', 'warn');
  } else {
    setBadge(el.verdictBadge, 'Allowed', 'ok');
  }

  const s = analysis.summary;
  el.metricComplexity.textContent = String(s.complexity);
  el.metricRating.textContent = s.complexityRating;
  el.metricComplexity.dataset.tone =
    s.complexityRating === 'low'
      ? 'ok'
      : s.complexityRating === 'moderate'
        ? 'warn'
        : 'danger';

  el.metricMaxFn.textContent = String(s.maxFunctionComplexity);
  el.metricLoc.textContent = `${s.linesOfCode} SLOC`;

  el.metricBlocking.textContent = String(s.blockingFindings);
  el.metricBlocking.dataset.tone = s.blockingFindings > 0 ? 'danger' : 'ok';

  el.metricWarnings.textContent = String(s.warnings);
  el.metricWarnings.dataset.tone = s.warnings > 0 ? 'warn' : 'ok';
  el.metricDead.textContent = `${s.deadCodeFindings} dead code`;

  // Render findings list
  el.findingsList.replaceChildren();
  const findings = Array.isArray(analysis.findings) ? analysis.findings : [];

  if (findings.length === 0) {
    const li = document.createElement('li');
    li.className = 'empty-state empty-state-ok';
    li.textContent = 'No security violations, dead code, or complexity warnings detected.';
    el.findingsList.appendChild(li);
  } else {
    for (const finding of findings) {
      const li = document.createElement('li');
      li.className = 'finding-item';

      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'finding-btn';
      btn.dataset.severity = finding.severity || 'warning';
      btn.addEventListener('click', () => jumpToLine(finding.line));

      const body = document.createElement('div');
      body.className = 'finding-body';

      const head = document.createElement('div');
      head.className = 'finding-head';

      const sev = document.createElement('span');
      const tone = finding.severity === 'critical' || finding.severity === 'high' ? 'danger' : 'warn';
      sev.className = `badge badge-${tone}`;
      sev.textContent = finding.severity;

      const rule = document.createElement('span');
      rule.className = 'finding-rule';
      rule.textContent = finding.ruleId;

      const loc = document.createElement('span');
      loc.className = 'finding-loc';
      loc.textContent = `Line ${finding.line}:${finding.column}`;

      const msg = document.createElement('span');
      msg.className = 'finding-msg';
      msg.textContent = finding.message;

      head.append(sev, rule, loc);
      body.append(head, msg);
      btn.appendChild(body);
      li.appendChild(btn);
      el.findingsList.appendChild(li);
    }
  }

  // Render per-function complexity table
  const fns = analysis.complexity?.functions ?? [];
  el.functionsTbody.replaceChildren();
  if (fns.length > 0) {
    el.functionsSection.hidden = false;
    for (const fn of fns) {
      const tr = document.createElement('tr');

      const nameTd = document.createElement('td');
      nameTd.className = 'mono';
      nameTd.textContent = fn.name;

      const kindTd = document.createElement('td');
      kindTd.textContent = fn.type;

      const lineTd = document.createElement('td');
      lineTd.className = 'num';
      lineTd.textContent = String(fn.line);

      const scoreTd = document.createElement('td');
      scoreTd.className = 'num';
      scoreTd.textContent = String(fn.complexity);

      const ratingTd = document.createElement('td');
      const ratingBadge = document.createElement('span');
      const tone = fn.rating === 'low' ? 'ok' : fn.rating === 'moderate' ? 'warn' : 'danger';
      ratingBadge.className = `badge badge-${tone}`;
      ratingBadge.textContent = fn.rating;
      ratingTd.appendChild(ratingBadge);

      tr.append(nameTd, kindTd, lineTd, scoreTd, ratingTd);
      el.functionsTbody.appendChild(tr);
    }
  } else {
    el.functionsSection.hidden = true;
  }
}

/**
 * Call POST /api/analyze and update AST analysis panel.
 */
async function runAnalyze() {
  const code = el.editor.value;
  const language = el.languageSelect.value;

  setBadge(el.verdictBadge, 'Analyzing…', 'accent');
  try {
    const res = await fetch('/api/analyze', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ code, language }),
    });
    const data = await res.json();
    if (!res.ok) {
      setBadge(el.verdictBadge, 'Error', 'danger');
      announce(`Analysis failed: ${data.message || res.statusText}`);
      return;
    }
    renderAnalysis(data);
    announce(
      data.blocked
        ? `Analysis blocked with ${data.summary.blockingFindings} blocking finding(s).`
        : `Analysis passed. Complexity ${data.summary.complexity}, ${data.summary.warnings} warning(s).`
    );
  } catch (err) {
    setBadge(el.verdictBadge, 'Error', 'danger');
    announce(`Analysis request error: ${err.message}`);
  }
}

/**
 * Handle an individual parsed SSE event from `/api/execute`.
 */
function handleSseEvent(event, data) {
  switch (event) {
    case 'analysis':
      renderAnalysis(data);
      break;
    case 'start':
      setBadge(el.execStatusBadge, 'Running', 'accent');
      el.metaContainer.textContent = data.containerName || '—';
      appendConsole(`[sandbox] Started container ${data.containerName}\n`, 'stream-system');
      break;
    case 'stdout':
      appendConsole(data.chunk ?? '', 'stream-stdout');
      break;
    case 'stderr':
      appendConsole(data.chunk ?? '', 'stream-stderr');
      break;
    case 'exit':
      el.metaExit.textContent = data.exitCode !== null && data.exitCode !== undefined ? String(data.exitCode) : (data.signal || '—');
      el.metaDuration.textContent = typeof data.durationMs === 'number' ? `${data.durationMs} ms` : '—';
      if (data.outputTruncated) {
        appendConsole('[sandbox] Output stream reached maximum size cap.\n', 'stream-system');
      }
      break;
    case 'done': {
      const statusMap = {
        completed: ['Completed', 'ok'],
        timeout: ['Timeout', 'warn'],
        oom: ['OOM Killed', 'danger'],
        aborted: ['Aborted', 'warn'],
        error: ['Exited with Error', 'danger'],
      };
      const [label, tone] = statusMap[data.status] ?? [String(data.status || 'Done'), 'neutral'];
      setBadge(el.execStatusBadge, label, tone);
      appendConsole(`\n[sandbox] Finished with status: ${data.status}\n`, 'stream-system');
      announce(`Execution finished: ${label}.`);
      break;
    }
    case 'error':
      setBadge(el.execStatusBadge, 'Error', 'danger');
      appendConsole(`\n[error] ${data.message || 'Unknown error'}\n`, 'stream-stderr');
      announce(`Execution error: ${data.message || 'Unknown error'}`);
      break;
    default:
      break;
  }
}

/**
 * Consume an SSE ReadableStream chunk-by-chunk from fetch().
 */
async function readSseStream(body) {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';

  while (true) {
    const { value, done } = await reader.read();
    if (done) break;

    buffer += decoder.decode(value, { stream: true });
    const frames = buffer.split(/\r?\n\r?\n/);
    buffer = frames.pop() ?? '';

    for (const frame of frames) {
      const trimmed = frame.trim();
      if (!trimmed || trimmed.startsWith(':')) continue;
      let event = 'message';
      let dataStr = '';
      for (const line of trimmed.split(/\r?\n/)) {
        if (line.startsWith('event:')) {
          event = line.slice(6).trim();
        } else if (line.startsWith('data:')) {
          dataStr += line.slice(5).trim();
        }
      }
      if (!dataStr) continue;
      try {
        handleSseEvent(event, JSON.parse(dataStr));
      } catch {
        appendConsole(`${dataStr}\n`, 'stream-stderr');
      }
    }
  }
}

/**
 * Execute code via POST /api/execute (Stage 1 AST gate + Stage 2 Docker SSE stream).
 */
async function runExecute() {
  if (activeAbortController) return;

  const code = el.editor.value;
  const language = el.languageSelect.value;
  const timeoutMs = Number(el.timeoutSelect.value);

  clearConsole(false);
  resetExecMeta();
  setBadge(el.execStatusBadge, 'Analyzing…', 'accent');
  setRunning(true);

  const controller = new AbortController();
  activeAbortController = controller;

  try {
    const res = await fetch('/api/execute', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        accept: 'text/event-stream',
      },
      body: JSON.stringify({ code, language, timeoutMs }),
      signal: controller.signal,
    });

    const contentType = res.headers.get('content-type') || '';
    if (!res.ok || !contentType.includes('text/event-stream')) {
      const payload = await res.json().catch(() => ({ message: res.statusText }));

      if (payload.analysis) {
        renderAnalysis(payload.analysis);
      }

      if (res.status === 422) {
        setBadge(el.execStatusBadge, 'Blocked', 'danger');
        appendConsole(`[blocked] ${payload.message}\n`, 'stream-blocked');
        const reasons = payload.analysis?.security?.blockedReasons ?? [];
        for (const reason of reasons) {
          appendConsole(`  - ${reason}\n`, 'stream-stderr');
        }
        announce('Execution blocked by static analysis gate.');
      } else {
        setBadge(el.execStatusBadge, res.status === 503 ? 'Unavailable' : 'Error', res.status === 503 ? 'warn' : 'danger');
        appendConsole(`[${res.status}] ${payload.message || payload.error || 'Request failed'}\n`, 'stream-stderr');
        announce(payload.message || 'Execution request failed.');
      }
      return;
    }

    await readSseStream(res.body);
  } catch (err) {
    if (err.name === 'AbortError') {
      setBadge(el.execStatusBadge, 'Aborted', 'warn');
      appendConsole('\n[sandbox] Execution cancelled by user.\n', 'stream-system');
      announce('Execution cancelled.');
    } else {
      setBadge(el.execStatusBadge, 'Error', 'danger');
      appendConsole(`\n[network error] ${err.message}\n`, 'stream-stderr');
      announce(`Network error: ${err.message}`);
    }
  } finally {
    activeAbortController = null;
    setRunning(false);
    refreshHealth();
  }
}

/**
 * Load a built-in code preset into the editor.
 */
function loadPreset(presetKey) {
  const preset = PRESETS[presetKey];
  if (!preset) return;
  el.editor.value = preset.code;
  el.languageSelect.value = preset.language;
  syncEditorChrome();
}

// Wire events
function init() {
  initTheme();
  loadPreset('safe-js');
  refreshHealth();
  setInterval(refreshHealth, 30_000);

  el.healthPill.addEventListener('click', refreshHealth);
  el.presetSelect.addEventListener('change', (e) => {
    loadPreset(e.target.value);
    runAnalyze();
  });

  el.analyzeBtn.addEventListener('click', runAnalyze);
  el.executeBtn.addEventListener('click', runExecute);
  el.stopBtn.addEventListener('click', () => {
    activeAbortController?.abort();
  });

  el.clearConsoleBtn.addEventListener('click', () => {
    clearConsole(true);
    resetExecMeta();
    setBadge(el.execStatusBadge, 'Idle', 'neutral');
  });

  el.copyOutputBtn.addEventListener('click', async () => {
    if (!consoleHasContent) return;
    try {
      await navigator.clipboard.writeText(el.consoleOutput.textContent || '');
      announce('Console output copied to clipboard.');
    } catch {
      announce('Could not copy output to clipboard.');
    }
  });

  el.editor.addEventListener('input', syncEditorChrome);
  el.editor.addEventListener('scroll', () => {
    el.lineNumbers.scrollTop = el.editor.scrollTop;
  });
  el.editor.addEventListener('focus', () => {
    editorTabTrapActive = true;
  });

  el.editor.addEventListener('keydown', (e) => {
    // Ctrl/Cmd + Enter triggers analyze & execute
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
      e.preventDefault();
      runExecute();
      return;
    }

    // Escape releases Tab indentation mode so keyboard navigation stays accessible
    if (e.key === 'Escape') {
      editorTabTrapActive = false;
      return;
    }

    if (e.key === 'Tab' && !e.shiftKey && editorTabTrapActive) {
      e.preventDefault();
      const start = el.editor.selectionStart;
      const end = el.editor.selectionEnd;
      el.editor.setRangeText('  ', start, end, 'end');
      syncEditorChrome();
    }
  });

  // Analyze the initial safe preset right away so the dashboard feels alive on load.
  runAnalyze();
}

init();
