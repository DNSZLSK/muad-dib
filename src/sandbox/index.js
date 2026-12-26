/*
 * MUAD'DIB — Supply-chain threat detection for npm & PyPI
 * Copyright (C) 2026 DNSZLSK
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License version 3,
 * as published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

const { execSync, execFileSync, spawn } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { readManifestFile } = require('../shared/package-manifest.js');
const {
  generateCanaryTokens,
  createCanaryEnvFile,
  createCanaryNpmrc,
  createCanaryAwsCredentials,
  createCanarySshKey,
  createCanaryGitconfig,
  detectCanaryExfiltration,
  detectCanaryInOutput
} = require('../canary-tokens.js');

const { NPM_PACKAGE_REGEX } = require('../shared/constants.js');
const launcher = require('./launcher');
const { analyzePreloadLog } = require('./analyzer.js');
const { classifyDomain } = require('./network-allowlist.js');
const { prepareScannedTarball } = require('./tarball-staging.js');
const { parseGvisorLogs, cleanupGvisorLogs, gvisorLogDir: resolveGvisorLogDir, TRACED_SYSCALLS } = require('./gvisor-parser.js');

// ── Event-loop stall attribution for the sandbox's SYNCHRONOUS docker CLI calls ──
// (2026-07-03) These execFileSync/execSync 'docker' calls run on the MAIN thread.
// When dockerd/runsc is slow or a gVisor container is wedged, they can block the
// daemon's memory-breaker loop (daemon.js) — the suspected source of the un-attributed
// (`op:null`) multi-minute loop-stalls that precede the cgroup OOM kills. Breadcrumb
// each one with the SAME beginOp/endOp mechanism as the extraction sites (queue.js) so
// the next stall NAMES the docker op instead of guessing. Pure observability: no change
// to args, timeouts, return values, or error paths. The require is GUARDED so the shared
// sandbox module stays usable from the CLI one-shot (and any context without the monitor);
// beginOp/endOp are cheap module-var writes that never throw and no-op when the lag
// sampler isn't running.
let _beginOp = () => null;
let _endOp = () => {};
try {
  ({ beginOp: _beginOp, endOp: _endOp } = require('../monitor/event-loop-monitor.js'));
} catch { /* monitor module unavailable (e.g. CLI) — breadcrumbs stay no-op */ }

function dockerSync(label, meta, fn) {
  const _crumb = _beginOp(`docker:${label}`, meta || null);
  try { return fn(); } finally { _endOp(_crumb); }
}

// Same breadcrumb mechanism as dockerSync, for the SYNCHRONOUS post-container
// result-handling that also runs on the main thread (the deferred sandbox worker is a
// setInterval on the main loop — deferred-sandbox.js): JSON.parse of container stdout,
// gVisor kernel-log parse/cleanup, preload-log analysis. Uninstrumented today, so a
// multi-minute stall in any of them mis-attributes to the last docker:* crumb (the
// docker:rm-leurre seen in data/loop-stalls.jsonl with durationMs << lagMs). Leaf-only:
// the wrapped fn must NOT nest another beginOp/dockerSync (single-slot model).
function syncStep(label, meta, fn) {
  const _crumb = _beginOp(label, meta || null);
  try { return fn(); } finally { _endOp(_crumb); }
}

const DOCKER_IMAGE = 'muaddib-sandbox';
const CONTAINER_TIMEOUT = 120000; // 120 seconds
const SINGLE_RUN_TIMEOUT = 90000; // 90 seconds per run in multi-run mode (gVisor ~30% I/O overhead)
const WATCHDOG_GRACE_MS = 15000; // grace after a kill before force-resolving INCONCLUSIVE (anti-hang)

// ── Sandbox concurrency limiter ──
// Prevents Docker container saturation under load (main-path T1a/T1b/T2).
// The deferred worker manages its own dedicated slot outside this semaphore.
// Pattern: same semaphore as src/shared/http-limiter.js.
const SANDBOX_CONCURRENCY_MAX = Math.max(1, parseInt(process.env.MUADDIB_SANDBOX_CONCURRENCY, 10) || 3);

const _sandboxSemaphore = { active: 0, queue: [] };

function acquireSandboxSlot() {
  if (_sandboxSemaphore.active < SANDBOX_CONCURRENCY_MAX) {
    _sandboxSemaphore.active++;
    return Promise.resolve();
  }
  return new Promise(resolve => {
    _sandboxSemaphore.queue.push(resolve);
  });
}

/**
 * Non-blocking slot acquisition. Returns true if slot acquired, false if all busy.
 * Atomic: check + acquire in a single synchronous call — no race condition.
 * Used by T1b/T2 to defer instead of blocking when slots are full.
 */
function tryAcquireSandboxSlot() {
  if (_sandboxSemaphore.active < SANDBOX_CONCURRENCY_MAX) {
    _sandboxSemaphore.active++;
    return true;
  }
  return false;
}

function releaseSandboxSlot() {
  if (_sandboxSemaphore.queue.length > 0) {
    const next = _sandboxSemaphore.queue.shift();
    next(); // Transfers slot to next waiter (active count stays the same)
  } else {
    _sandboxSemaphore.active--;
  }
}

function resetSandboxLimiter() {
  _sandboxSemaphore.active = 0;
  _sandboxSemaphore.queue.length = 0;
}

function getSandboxSemaphore() {
  return _sandboxSemaphore;
}

// ── Live container registry (OOM leak fix) ──
// Tracks the docker container name of every in-flight sandbox run. Bounded by
// SANDBOX_CONCURRENCY_MAX + the deferred slot, so it stays tiny. Lets the daemon's
// memory circuit breaker force-reap orphaned containers under EMERGENCY pressure —
// gVisor (runsc) sandboxes can survive a normal `docker kill`, and a wedged one is
// the dominant off-heap leak. Truncating the in-memory queue does nothing for them.
const _liveContainers = new Set();

/**
 * Force-remove every tracked sandbox container (best-effort). Returns the count
 * a removal was attempted for. Called by daemon.js handleMemoryPressure() at
 * EMERGENCY level.
 */
function killAllSandboxContainers() {
  if (launcher.enabled()) return launcher.stopAll();
  const names = Array.from(_liveContainers);
  for (const name of names) {
    try { dockerSync('rm', { container: name }, () => execFileSync('docker', ['rm', '-f', name], { stdio: 'pipe', timeout: 5000 })); } catch { /* already gone */ }
    _liveContainers.delete(name);
  }
  if (names.length > 0) {
    console.log(`[SANDBOX] killAllSandboxContainers: force-removed ${names.length} orphan container(s)`);
  }
  return names.length;
}

/**
 * Standard INCONCLUSIVE sandbox result (score -1). A timed-out / aborted / killed
 * run MUST map to INCONCLUSIVE — never to CLEAN — so a package that deliberately
 * hangs to evade analysis is not relabelled benign downstream.
 */
function inconclusiveResult(detail, evidence) {
  return {
    score: -1,
    severity: 'INCONCLUSIVE',
    findings: [{ type: 'timeout', severity: 'MEDIUM', detail, evidence: evidence || detail }],
    raw_report: null,
    suspicious: false,
    inconclusive: true
  };
}

/**
 * INCONCLUSIVE result for a run that ended without a usable report (container exit without
 * a report, unreadable report, docker launch error): nothing was observed, so the run is not
 * CLEAN. One journal line per run, in the same format as the other incomplete runs.
 */
function unusableRunResult(kind, reason, evidence, label) {
  console.log(`[SANDBOX] INCONCLUSIVE run: ${kind} - ${reason} | package: ${label} | evidence: ${oneLine(evidence, 200)}`);
  return {
    score: -1,
    severity: 'INCONCLUSIVE',
    findings: [{ type: 'sandbox_incomplete', severity: 'MEDIUM', detail: `${reason} - behavioral analysis incomplete`, evidence: oneLine(evidence, 300) }],
    raw_report: null,
    suspicious: false,
    inconclusive: true
  };
}

// Output over the launcher limit (1 MiB, launcher/engine.go maxOutput; the client bound in
// src/sandbox/launcher.js). The report is bounded by construction (docker/sandbox-runner.sh,
// 5a): on 66 real packages the compact report and the logs were 10 368 bytes at most. Output
// over the limit has no legitimate cause, so it is a scored result that alerts on its own,
// never an INCONCLUSIVE run a package could provoke to escape the analysis.
// Same for the runsc trace (launcher/main.go maxTrace, maxTraceLine): the package controls its
// syscalls, so a trace over the bounds is scored, not a neutral failure. Host-side trace
// failures (TRACE) stay INCONCLUSIVE.
const OUTPUT_LIMIT_SCORE = 60;
const LAUNCHER_LIMITS = {
  OUTPUT_LIMIT: { type: 'output_limit', detail: 'Sandbox output exceeded the launcher limit (1 MiB)' },
  TRACE_LIMIT: { type: 'trace_limit', detail: 'Sandbox syscall trace exceeded the launcher bounds (64 MiB, 1 MiB per line)' }
};
function launcherFailureResult(err, label) {
  const m = /^(?:launcher )?(OUTPUT_LIMIT|TRACE_LIMIT)$/.exec(String(err && err.message));
  if (m) {
    const limit = LAUNCHER_LIMITS[m[1]];
    const findings = [{ type: limit.type, severity: 'HIGH', detail: limit.detail, evidence: m[1] }];
    console.log(`[SANDBOX] Run result: package=${label} score=${OUTPUT_LIMIT_SCORE} severity=${getSeverity(OUTPUT_LIMIT_SCORE)} findings: ${formatSandboxFindings(findings)}`);
    return { score: OUTPUT_LIMIT_SCORE, severity: getSeverity(OUTPUT_LIMIT_SCORE), findings, raw_report: null, suspicious: true };
  }
  const result = unusableRunResult('launcher_error', 'Sandbox launcher incomplete', err.message, label);
  // Still busy after the client's bounded retries: the run never took place (see runSandbox).
  if (launcher.BUSY_REASONS.has(String(err && err.message))) result.launcherBusy = true;
  return result;
}

// ── Journal lines for sandbox results ──
// Finding details and evidence carry strings the analyzed package chose (paths, hosts,
// request bodies): control characters become spaces so one result is one journal line.
function missingPackageFields(report, target) {
  const fields = [];
  for (const key of ['missing_dependency', 'missing_target']) {
    if (!Array.isArray(report[key])) continue;
    for (const value of report[key].slice(0, 8)) {
      if (typeof value !== 'string' || value.length > 599) continue;
      const at = value.lastIndexOf('@');
      if (at < 1 || at > 214) continue;
      const name = value.slice(0, at);
      if (!/^(?:[\w-][\w.-]*|@[\w.-]+\/[\w-][\w.-]*)$/.test(name)) continue;
      if ((name === target) !== (key === 'missing_target')) continue;
      const spec = value.slice(at + 1).replace(/%20|%7C/g, '_');
      if (spec !== '?' && !/^[\w.*^~+<>=-]{1,128}$/.test(spec)) continue;
      fields.push(' | ' + key + '=' + value);
    }
  }
  return fields.join('');
}

function oneLine(s, max) {
  const str = String(s === null || s === undefined ? '' : s).slice(0, max);
  let out = '';
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    out += (c < 0x20 || c === 0x7f) ? ' ' : str[i];
  }
  return out;
}

/** "type/SEVERITY: evidence | ..." for the first `max` findings (journal line, not a report). */
// What ran a process (gVisor trace only): launcher and first arguments, for review.
function processContext(p) {
  const parts = [];
  if (p.launcher) parts.push(`launched by ${p.launcher}`);
  if (Array.isArray(p.argv) && p.argv.length) parts.push(`argv: ${p.argv.join(' ')}`);
  return parts.length ? parts.join('; ') : null;
}

function formatSandboxFindings(findings, max = 8) {
  const list = (findings || []).filter(f => f && f.type);
  const shown = list.slice(0, max).map(f => `${f.type}/${f.severity || '?'}: ${oneLine(f.evidence || f.detail, 120)}${f.context ? ` (${oneLine(f.context, 100)})` : ''}`);
  return shown.join(' | ') + (list.length > max ? ` | +${list.length - max} more` : '');
}

/** Why one run is INCONCLUSIVE: the detail of its incomplete / timeout finding. */
function inconclusiveRunReason(runResult) {
  const f = ((runResult && runResult.findings) || []).find(x => x && (x.type === 'sandbox_incomplete' || x.type === 'timeout'));
  return f ? oneLine(f.detail, 160) : 'unknown';
}

/**
 * Finding for a multi-run result whose runs were all INCONCLUSIVE. It said "All N runs
 * exceeded timeout" whatever the cause (a failed entry point or install too); it now states
 * the distinct reasons, and keeps the `timeout` type only when every run timed out.
 */
function allRunsInconclusiveFinding(allRuns) {
  const reasons = [...new Set(allRuns.map(r => r.reason || 'unknown'))];
  const allTimedOut = allRuns.every(r => r.timedOut);
  return {
    type: allTimedOut ? 'timeout' : 'sandbox_incomplete',
    severity: 'MEDIUM',
    detail: allTimedOut
      ? `All ${allRuns.length} runs exceeded timeout — package too large or slow install`
      : `All ${allRuns.length} runs inconclusive: ${reasons.join(' / ')}`,
    evidence: `All ${allRuns.length} runs inconclusive (${reasons.length} distinct reason(s))`
  };
}

// Alert level of a sandbox score (default webhook threshold, deferred follow-up threshold). A
// multi-run result under it, with a run that observed nothing, is read as INCONCLUSIVE.
const PARTIAL_RESULT_ALERT_SCORE = 20;

/**
 * Why a run that observed nothing ran out of resources, or null: out of memory ('137', the
 * container killed with no report) or out of disk at the install ('ENOSPC'). A deadline kill is a
 * timeout finding, not a resource limit. Pure.
 */
function resourceLimitedRun(runResult) {
  if (!runResult || runResult.score !== -1) return null;
  for (const f of runResult.findings || []) {
    if (!f || f.type !== 'sandbox_incomplete') continue;
    if (/exited with code 137\b/.test(f.detail || '')) return '137';
    if (/npm install failed/.test(f.detail || '') && /ENOSPC|no space left on device/i.test(f.evidence || '')) return 'ENOSPC';
  }
  return null;
}

/**
 * Finding for a multi-run result where some runs only were INCONCLUSIVE, or were never started
 * (`planned` runs, the loop stopped by the abort signal).
 */
function someRunsInconclusiveFinding(allRuns, planned = allRuns.length) {
  const failed = allRuns.filter(r => r.score === -1);
  const reasons = [...new Set(failed.map(r => r.reason || 'unknown'))];
  const notRun = Math.max(0, planned - allRuns.length);
  const parts = [];
  if (failed.length) parts.push(`${failed.length} of ${planned} runs inconclusive: ${reasons.join(' / ')}`);
  if (notRun) parts.push(`${notRun} of ${planned} runs not started (aborted)`);
  return {
    type: 'sandbox_incomplete',
    severity: 'MEDIUM',
    detail: parts.join('; '),
    evidence: `Runs observed: ${allRuns.filter(r => r.score !== -1).map(r => r.run).join(', ') || 'none'} of ${planned}`
  };
}

/**
 * A run that could not observe the package (incompleteRunReasons): INCONCLUSIVE, score -1.
 * Nothing executable (no entry point, no package bin run) is a status of its own, flagged
 * nothing_executed and kept INCONCLUSIVE with score -1: every consumer of the verdict reads a
 * clean run as score 0 (webhook, ML label, deferred queue), so it is never read as one.
 */
function inconclusiveRunResult(incomplete, findings, report) {
  const nothingExecuted = incomplete.kinds.length === 1 && incomplete.kinds[0] === 'nothing_executed';
  return {
    score: -1, severity: 'INCONCLUSIVE', raw_report: report,
    findings: [...findings, {
      type: 'sandbox_incomplete',
      severity: 'MEDIUM',
      detail: `${incomplete.reasons.join('; ')} — behavioral analysis incomplete`,
      evidence: incomplete.evidence
    }],
    suspicious: false, inconclusive: true, ...(nothingExecuted && { nothing_executed: true })
  };
}

/** One entry of all_runs. */
function runSummary(runResult, run, label, timeOffset) {
  const inconclusiveRun = runResult.score === -1;
  return {
    run,
    label,
    timeOffset,
    score: runResult.score,
    severity: runResult.severity,
    findingCount: runResult.findings.length,
    ...(runResult.tarball_fallback && { tarball_fallback: runResult.tarball_fallback }),
    reason: inconclusiveRun ? inconclusiveRunReason(runResult) : null,
    timedOut: inconclusiveRun && (runResult.findings || []).some(f => f && f.type === 'timeout'),
    ...(runResult.nothing_executed && { nothingExecuted: true })
  };
}

/** The result of a multi-run analysis whose runs were all INCONCLUSIVE (never CLEAN). */
function allRunsInconclusiveResult(allRuns) {
  return {
    score: -1,
    severity: 'INCONCLUSIVE',
    findings: [allRunsInconclusiveFinding(allRuns)],
    raw_report: null,
    suspicious: false,
    inconclusive: true,
    ...(allRuns.every(r => r.nothingExecuted) && { nothing_executed: true })
  };
}

/**
 * The result of a multi-run analysis without a finding where at least one run was
 * INCONCLUSIVE: a run that observed nothing is not counted as a clean run.
 */
function someRunsInconclusiveResult(allRuns) {
  if (allRuns.every(r => r.score === -1)) return allRunsInconclusiveResult(allRuns);
  return {
    score: -1,
    severity: 'INCONCLUSIVE',
    findings: [someRunsInconclusiveFinding(allRuns)],
    raw_report: null,
    suspicious: false,
    inconclusive: true
  };
}

// Time offsets for multi-run sandbox execution (ms)
const TIME_OFFSETS = [
  { offset: 0, label: 'immediate' },
  { offset: 259200000, label: '72h offset' },   // 72 hours
  { offset: 604800000, label: '7d offset' }      // 7 days
];

// Domains excluded from network findings (false positives)
const SAFE_DOMAINS = [
  'registry.npmjs.org',
  'github.com',
  'objects.githubusercontent.com',
  'api.github.com',
  'raw.githubusercontent.com',
  'codeload.github.com',
  'npmjs.com',
  'npmjs.org',
  'yarnpkg.com',
  'googleapis.com',
  'cloudflare.com'
];

// IPs/ports excluded from connection findings (false positives)
const SAFE_IPS = ['127.0.0.1'];
const PROBE_PORTS = [65535]; // Node.js internal connectivity checks

// Commands that are always suspicious in a sandbox
const DANGEROUS_CMDS = ['curl', 'wget', 'nc', 'netcat', 'python', 'python3', 'bash', 'sh'];

// Commands that are sandbox infrastructure — not spawned by the package. Exact paths in the
// sandbox image (docker/Dockerfile): the same name at any other path is the package's.
const SAFE_SANDBOX_CMDS = new Set(['/usr/bin/timeout', '/usr/bin/env', '/bin/su', '/usr/local/bin/node', '/usr/local/bin/npm', '/usr/local/bin/npx']);

// Static canary tokens injected by sandbox-runner.sh (fallback honeypots).
// These are searched in the sandbox report as a complement to the dynamic
// tokens from canary-tokens.js (which use random values per session).
// Format-valid: match real service token formats to resist format-based detection.
// ANSSI audit m4: replaced AWS doc examples with project-specific values.
const STATIC_CANARY_TOKENS = {
  GITHUB_TOKEN: 'ghp_mD9kX3pL7vR1wN5qT8yB2cF4hJ6sA0eU3iO9gK',
  NPM_TOKEN: 'npm_7f3e8a2d1b9c4f6e0d5a7b3c8f1e2d4a9b6c0d5e',
  AWS_ACCESS_KEY_ID: 'AKIAMDB7X9R2K4P1N5Q3',
  AWS_SECRET_ACCESS_KEY: 'mDb8xR3kP7vN2qT5yW1cF9hJ4sA6eU0iO3gK7nL',
  SLACK_WEBHOOK_URL: 'https://hooks.example.com/services/TCANARY/BCANARY/canary-slack-token',
  DISCORD_WEBHOOK_URL: 'https://discord.com/api/webhooks/000000000000000000/abcdefghijklmnopqrstuvwxyz'
};

// Patterns indicating data exfiltration in HTTP bodies
const EXFIL_PATTERNS = [
  { pattern: /\bNPM_TOKEN\b/i, label: 'npm token', severity: 'CRITICAL' },
  { pattern: /\bGITHUB_TOKEN\b/i, label: 'GitHub token', severity: 'CRITICAL' },
  { pattern: /\bAWS_SECRET/i, label: 'AWS credentials', severity: 'CRITICAL' },
  { pattern: /npmrc/i, label: '.npmrc content', severity: 'CRITICAL' },
  { pattern: /\bssh-rsa\b|\bssh-ed25519\b/i, label: 'SSH key', severity: 'CRITICAL' },
  { pattern: /BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY/, label: 'private key', severity: 'CRITICAL' },
  { pattern: /\bpassword\b/i, label: 'password', severity: 'CRITICAL' },
  { pattern: /\btoken\b/i, label: 'token', severity: 'CRITICAL' },
  { pattern: /\/etc\/passwd/, label: 'passwd file', severity: 'HIGH' },
  { pattern: /\.env\b/, label: '.env content', severity: 'HIGH' }
];

// ── Docker availability checks ──

function isDockerAvailable() {
  try {
    dockerSync('info', null, () => execSync('docker info', { stdio: 'pipe', timeout: 10000 }));
    return true;
  } catch {
    return false;
  }
}

function imageExists() {
  try {
    dockerSync('image-inspect', null, () => execFileSync('docker', ['image', 'inspect', DOCKER_IMAGE], { stdio: 'pipe', timeout: 10000 }));
    return true;
  } catch {
    return false;
  }
}

// ── gVisor availability check ──

let _gvisorAvailableCache;          // memoized host capability (runsc does not appear mid-process)
let _sandboxRuntimeWarned = false;  // throttle the runtime warning/refusal log to once per process
let _gvisorTelemetryWarned = false; // throttle the missing-gVisor-trace warning to once per process
let _gvisorUnusableWarned = false; // same, for a trace that exists but cannot be read
let _mockDnsWarned = false;         // throttle the mock-network-not-in-DNS-path warning to once per process

// First usable nameserver of a resolv.conf text: loopback addresses (127.0.0.0/8, ::1, the
// systemd-resolved stub 127.0.0.53) are unreachable from inside a container. Pure.
function pickUpstreamNameserver(text) {
  if (typeof text !== 'string') return null;
  for (const line of text.split(/\r?\n/)) {
    const parts = line.trim().split(/\s+/);
    if (parts.length !== 2 || parts[0] !== 'nameserver') continue;
    const ip = parts[1];
    if (ip.startsWith('127.') || ip === '::1') continue;
    const v4 = ip.split('.');
    if (v4.length === 4 && v4.every(o => /^\d{1,3}$/.test(o))) return ip;
    if (ip.includes(':') && /^[0-9A-Fa-f:]+$/.test(ip)) return ip;
  }
  return null;
}

function readTextOrNull(read) {
  try { return read(); } catch { return null; }
}

// Upstream resolver for the sandbox mock DNS, read once per process: MUADDIB_SANDBOX_UPSTREAM_DNS,
// else the host resolv.conf, else the systemd-resolved upstream list, else a public resolver.
let _upstreamDnsCache;
function resolveSandboxUpstreamDns() {
  if (_upstreamDnsCache !== undefined) return _upstreamDnsCache;
  const fromEnv = pickUpstreamNameserver(`nameserver ${process.env.MUADDIB_SANDBOX_UPSTREAM_DNS || ''}`);
  const found = fromEnv
    || pickUpstreamNameserver(readTextOrNull(() => fs.readFileSync('/etc/resolv.conf', 'utf8')))
    || pickUpstreamNameserver(readTextOrNull(() => fs.readFileSync('/run/systemd/resolve/resolv.conf', 'utf8')));
  _upstreamDnsCache = found || '8.8.8.8';
  return _upstreamDnsCache;
}

// A registry version string safe to pass to the runner, where it is interpolated into
// `sh -c`: semver characters only (digits, letters, '.', '-', '+'), bounded length,
// starting with an alphanumeric (no option-like leading '-').
function isSafeVersion(v) {
  return typeof v === 'string' && /^[0-9A-Za-z][0-9A-Za-z.+-]{0,63}$/.test(v);
}

// Why a sandbox run that observed no behavior (score 0) cannot be read as benign.
// Pure: returns { reasons: string[], evidence: string } or null when the run is usable.
//   - npm install failed (non-zero exit: package not found, EACCES, a failing install
//     script...): what was meant to run did not, or did not run to the end;
//   - the entry point could not be loaded (runner prints [ENTRY_ERROR]);
//   - the gVisor runtime produced no trace log (telemetryMissing): the process, file and
//     network sections are empty because nothing was recorded.
function incompleteRunReasons(report, ctx = {}) {
  if (!report) return null;
  const reasons = [];
  const kinds = []; // stable codes, one per reason (journal line per run, load counts)
  let evidence = '';
  if (typeof report.exit_code === 'number' && report.exit_code !== 0) {
    reasons.push(`npm install failed (exit ${report.exit_code})`);
    kinds.push('install_failed');
    // npm prints its errors last.
    evidence = String(report.install_output || '').slice(-300);
  }
  const entryOutput = typeof report.entrypoint_output === 'string' ? report.entrypoint_output : '';
  if (/\[ENTRY_ERROR\]/.test(entryOutput)) {
    reasons.push('Entry point require() failed');
    kinds.push('entry_failed');
    if (!evidence) evidence = entryOutput.substring(0, 300);
  } else if (!/^\[ENTRY_START\]/m.test(entryOutput)) {
    // The entry point step prints [ENTRY_START] before loading the package: without it, the
    // package code never ran at that step, whatever stopped it.
    reasons.push('Entry point step did not start');
    kinds.push('entry_not_started');
    if (!evidence) evidence = entryOutput.substring(0, 300) || 'no entry point output';
  }
  // No entry point ([ENTRY_NONE], runner 3b): the step ran and loaded nothing. The package
  // code then runs through its bin (3b bis), one [BIN_START] t= pid= per start. Without a bin
  // run, nothing executable was observed: a reason of its own, never a clean run.
  const entryRan = !kinds.includes('entry_failed') && !kinds.includes('entry_not_started');
  const binStarts = entryRan && /^\[ENTRY_NONE\] /m.test(entryOutput)
    ? [...entryOutput.matchAll(/^\[BIN_START\] t=(\d+) pid=(\d+)$/gm)].map(m => ({ t: Number(m[1]), pid: m[2] }))
    : null;
  if (binStarts && !binStarts.length) {
    reasons.push('No entry point and no package bin run: nothing executable observed');
    kinds.push('nothing_executed');
    if (!evidence) evidence = (entryOutput.match(/^\[(?:ENTRY_NONE|BIN)\] .*$/gm) || []).join(' ');
  }
  // The preload (docker/preload.js) logs INIT once loaded, with its PID: an entry point step
  // (or a bin) that started without it ran with no runtime logging and no time patches.
  const preloadLog = typeof report.preload_log === 'string' ? report.preload_log : '';
  const preloadPids = new Set([...preloadLog.matchAll(/^\[PRELOAD\] INIT: Preload active\..* PID=(\d+) \(t\+/gm)].map(m => m[1]));
  const binWithoutPreload = (binStarts || []).find(b => !preloadPids.has(b.pid));
  if (!kinds.includes('entry_not_started') && !/^\[PRELOAD\] INIT: Preload active\./m.test(preloadLog)) {
    reasons.push('Preload not loaded at the entry point step');
    kinds.push('preload_missing');
    if (!evidence) evidence = 'no preload INIT line';
  } else if (binWithoutPreload) {
    reasons.push('Preload not loaded in the package bin');
    kinds.push('preload_missing');
    if (!evidence) evidence = `no preload INIT line for bin PID ${binWithoutPreload.pid}`;
  }
  // Honey files (runner section 2d): the runner reports "ok" only when every file was written.
  if (ctx.honeyExpected && report.honey_status !== 'ok') {
    reasons.push('Honey files not deployed');
    kinds.push('honey_missing');
    if (!evidence) evidence = String(report.honey_status || 'no honey status').slice(0, 200);
  }
  // Time offset: the entry point step prints the date the package sees ([ENTRY_START] t=ms).
  if (ctx.timeOffset > 0 && !kinds.includes('entry_not_started')) {
    const m = /^\[ENTRY_START\] t=(\d+)$/m.exec(entryOutput);
    const seen = m ? Number(m[1]) : NaN;
    if (!(seen >= (ctx.runStartMs || 0) + ctx.timeOffset - 3600000)) {
      reasons.push('Time offset not applied at the entry point step');
      kinds.push('time_offset_missing');
      if (!evidence) evidence = m ? `package saw ${new Date(seen).toISOString()}` : 'no entry point date';
    } else {
      // The package bin, when it ran, must have seen the shifted date too.
      const early = (binStarts || []).find(b => !(b.t >= (ctx.runStartMs || 0) + ctx.timeOffset - 3600000));
      if (early) {
        reasons.push('Time offset not applied in the package bin');
        kinds.push('time_offset_missing');
        if (!evidence) evidence = `bin saw ${new Date(early.t).toISOString()}`;
      }
    }
  }
  if (ctx.telemetryMissing) {
    reasons.push('no gVisor trace log (process, file and network telemetry unavailable)');
    kinds.push('trace_missing');
    if (!evidence) evidence = 'runsc produced no --strace/--debug-log output for this container';
  } else if (ctx.telemetryUnusable) {
    reasons.push('gVisor trace unusable (process, file and network telemetry unavailable)');
    kinds.push('trace_unusable');
    if (!evidence) evidence = String(ctx.telemetryUnusable);
  }
  return reasons.length ? { reasons, kinds, evidence } : null;
}

function isGvisorAvailable() {
  if (_gvisorAvailableCache !== undefined) return _gvisorAvailableCache;
  try {
    const info = dockerSync('info', null, () => execSync('docker info', { encoding: 'utf8', stdio: 'pipe', timeout: 10000 }));
    _gvisorAvailableCache = /\brunsc\b/.test(info);
  } catch {
    _gvisorAvailableCache = false;
  }
  return _gvisorAvailableCache;
}

// Pure runtime-selection decision (no I/O) — unit-testable without Docker, unlike
// runSandbox() which early-returns before this point when Docker is absent.
// Inputs: the env object + whether runsc is actually available (isGvisorAvailable()).
// Returns { useGvisor, refuse, warn, reason }:
//   - useGvisor: run under runsc (stronger isolation)
//   - refuse:    caller MUST NOT run — gVisor was REQUIRED but runsc is unavailable
//                (fail CLOSED, opt-in via MUADDIB_REQUIRE_GVISOR). Do not downgrade.
//   - warn:      caller should emit a prominent isolation-downgrade WARNING because
//                gVisor was requested, is unavailable, but was not required (fail OPEN).
// Default (neither env var set) → runc, no warn, no refuse (unchanged behavior).
// MUADDIB_REQUIRE_GVISOR implies wanting gVisor (you cannot require what you don't want).
function resolveSandboxRuntime(env, gvisorAvailable) {
  const wantGvisor = env.MUADDIB_SANDBOX_RUNTIME === 'gvisor';
  const requireGvisor = env.MUADDIB_REQUIRE_GVISOR === '1' || env.MUADDIB_REQUIRE_GVISOR === 'true';
  if (!wantGvisor && !requireGvisor) {
    // gVisor not requested. If runsc IS available on this host, still warn: the operator
    // installed gVisor but this scan is running on weaker runc (the exact VPS gap — runsc
    // present, Docker default runtime is runc, env var never set). Detectable in prod.
    if (gvisorAvailable) {
      return { useGvisor: false, refuse: false, warn: true,
        reason: 'sandbox running under runc although gVisor (runsc) IS available on this host — set MUADDIB_SANDBOX_RUNTIME=gvisor to use the stronger isolation' };
    }
    return { useGvisor: false, refuse: false, warn: false, reason: 'runc (default — gVisor neither requested nor available)' };
  }
  if (gvisorAvailable) {
    return { useGvisor: true, refuse: false, warn: false, reason: 'gvisor (runsc)' };
  }
  if (requireGvisor) {
    return { useGvisor: false, refuse: true, warn: false, reason: 'gVisor REQUIRED (MUADDIB_REQUIRE_GVISOR) but runsc is not available' };
  }
  return { useGvisor: false, refuse: false, warn: true, reason: 'gVisor requested but runsc unavailable — falling back to weaker runc isolation' };
}

// ── Build image (with cache) ──

async function buildSandboxImage() {
  if (!isDockerAvailable()) {
    console.log('[SANDBOX] Docker is not installed or not running. Skipping sandbox analysis.');
    return false;
  }

  if (imageExists()) {
    console.log('[SANDBOX] Using cached Docker image.');
    return true;
  }

  console.log('[SANDBOX] Building Docker image...');

  return new Promise((resolve) => {
    const dockerfilePath = path.join(__dirname, '..', '..', 'docker').replace(/\\/g, '/');
    const proc = spawn('docker', ['build', '-t', DOCKER_IMAGE, dockerfilePath], {
      stdio: 'inherit'
    });

    proc.on('close', (code) => {
      if (code === 0) {
        console.log('[SANDBOX] Image built successfully.');
        resolve(true);
      } else {
        console.log('[SANDBOX] Docker build failed.');
        resolve(false);
      }
    });

    proc.on('error', () => {
      console.log('[SANDBOX] Docker error during build.');
      resolve(false);
    });
  });
}

// ── Docker run argument construction ──

// Build the `docker run` argument vector for a single sandbox execution. Pure: given the run
// options it returns a string[] with no side effects (the canary helpers it calls are themselves
// pure), so the isolation flags, the anti-detection hostname, the canary env injection, the gVisor
// runtime, and the libfaketime/time-offset wiring are all behaviorally testable without spawning
// Docker. Callers compute containerName + fakeHostname (the kill-ladder needs the former) and pass
// them in. KEEP IN SYNC with sandbox-runner.sh (caps, tmpfs, env contract).
// Two fixed resource profiles (same values as the launcher profile, launcher/profile.go): ordinary,
// and escalation for a package that ran out of memory or disk in an ordinary run. Never a limit
// taken from elsewhere.
const SANDBOX_PROFILES = {
  ordinary: { memory: '512m', install: '256m' },
  escalation: { memory: '1024m', install: '768m' }
};
function sandboxProfile(name = 'ordinary') {
  if (typeof name !== 'string' || !Object.prototype.hasOwnProperty.call(SANDBOX_PROFILES, name)) throw new Error('PROFILE');
  return SANDBOX_PROFILES[name];
}

function buildDockerArgs(opts = {}) {
  const res = sandboxProfile(opts.profile === undefined ? 'ordinary' : opts.profile);
  const escalation = opts.profile === 'escalation';
  const {
    strict = false, canaryTokens = null, timeOffset = 0, gvisorMode = false,
    containerName, fakeHostname, local = false, localAbsPath = null, packageName, mode,
    version = null, upstreamDns = null, scannedTarball = null
  } = opts;

  const dockerArgs = [
    'run',
    '--rm',
    `--name=${containerName}`,
    `--hostname=${fakeHostname}`,
    '--network=bridge',
    `--memory=${res.memory}`,
    '--cpus=1',
    '--pids-limit=100',
    '--cap-drop=ALL'
  ];

  // Mock network in the DNS path: the root filesystem is read-only, so the runner cannot
  // rewrite /etc/resolv.conf itself (that write failed silently and every query went to the
  // real resolver). Docker writes the container's resolv.conf at creation time instead; the
  // mock DNS forwards safe domains to upstreamDns (passed by env, unset by the runner).
  // No search domain: Docker would otherwise copy the host's (a cloud host's internal
  // domain), and a lookup that fails would be retried as <name>.<that domain>, logged by the
  // mock DNS and scored as an unknown domain.
  if (upstreamDns) {
    dockerArgs.push('--dns', '127.0.0.1');
    dockerArgs.push('--dns-search', '.');
    dockerArgs.push('-e', `MUADDIB_UPSTREAM_DNS=${upstreamDns}`);
  }

  // gVisor runtime: use runsc instead of default runc.
  // daemon.json must keep the trace flags next to the performance ones, otherwise the
  // runtime writes no trace and the report has no process / file / network data:
  //   "runsc": { "path": "/usr/local/bin/runsc", "runtimeArgs": ["--directfs", "--overlay2=all:memory",
  //     "--strace", "--strace-syscalls=openat,open,connect,execve,execveat,clone,clone3,fork,vfork",
  //     "--debug-log=/var/log/runsc/%ID%/", "--log-packets"] }
  // (see scripts/install-gvisor.sh; the host reports runs without a usable trace - none, an
  // unknown format, or no clone/fork lines to find the package's processes - as INCONCLUSIVE).
  // --directfs: bypass gofer process for direct filesystem access (fewer RPCs, faster I/O)
  // --overlay2=all:memory: sandbox writes go to tmpfs instead of host (faster, isolated)
  // These flags require gVisor >= 2023-06-01.
  // --cgroup-parent: every gVisor sandbox runs in the systemd slice of
  // deploy/muaddib-sandbox.slice, whose memory limit bounds all the sandboxes together (each
  // keeps its own --memory). Same argument, same position as the launcher profile.
  if (gvisorMode) {
    dockerArgs.push('--runtime=runsc');
    dockerArgs.push('--cgroup-parent=muaddib-sandbox.slice');
    dockerArgs.push('-e', 'MUADDIB_GVISOR=1');
  }
  // The escalation container is the first victim when the slice runs out of memory.
  if (escalation) dockerArgs.push('--oom-score-adj=1000');

  // Inject canary tokens as environment variables
  if (canaryTokens) {
    for (const [key, value] of Object.entries(canaryTokens)) {
      dockerArgs.push('-e', `${key}=${value}`);
    }
    // Also inject canary file contents as env vars for the entrypoint to write
    dockerArgs.push('-e', `CANARY_ENV_CONTENT=${createCanaryEnvFile(canaryTokens).replace(/\r?\n/g, '\\n')}`);
    dockerArgs.push('-e', `CANARY_NPMRC_CONTENT=${createCanaryNpmrc(canaryTokens).replace(/\r?\n/g, '\\n')}`);
    dockerArgs.push('-e', `CANARY_AWS_CONTENT=${createCanaryAwsCredentials(canaryTokens).replace(/\r?\n/g, '\\n')}`);
    dockerArgs.push('-e', `CANARY_SSH_KEY=${createCanarySshKey().replace(/\r?\n/g, '\\n')}`);
    dockerArgs.push('-e', `CANARY_GITCONFIG=${createCanaryGitconfig().replace(/\r?\n/g, '\\n')}`);
  }

  // Inject time offset — libfaketime-aware (v2.10.7)
  // Run 1 (offset=0): no libfaketime, preload.js handles JS-level only
  // Runs 2+ (offset>0): libfaketime handles C-level time shift for ALL processes
  //   (Node, Python, bash), preload.js TIME_OFFSET=0 to avoid double acceleration
  const useFaketime = timeOffset > 0;
  dockerArgs.push('-e', `NODE_TIMING_OFFSET=${useFaketime ? 0 : timeOffset}`);

  if (useFaketime) {
    const hours = Math.floor(timeOffset / 3600000);
    const faketimeStr = hours >= 24
      ? `+${Math.floor(hours / 24)}d x1000`
      : `+${hours}h x1000`;
    dockerArgs.push('-e', `MUADDIB_FAKETIME=${faketimeStr}`);
    dockerArgs.push('-e', 'MUADDIB_FAKETIME_ACTIVE=1');
  }

  // Both modes need NET_RAW for tcpdump (runs as root in entrypoint).
  // gVisor mode: no tcpdump needed — gVisor captures via --strace/--log-packets.
  // Strict mode also needs NET_ADMIN for iptables network blocking.
  // SYS_PTRACE is not needed: strace traces its own child (npm install via su).
  // SETUID + SETGID required for su (privilege drop to sandboxuser).
  // CHOWN required for chown in sandbox-runner.sh.
  if (!gvisorMode) {
    dockerArgs.push('--cap-add=NET_RAW');
  }
  dockerArgs.push('--cap-add=SETUID');
  dockerArgs.push('--cap-add=SETGID');
  dockerArgs.push('--cap-add=CHOWN');
  if (strict) {
    dockerArgs.push('--cap-add=NET_ADMIN');
  }

  dockerArgs.push('--tmpfs', '/tmp:rw,nosuid,size=64m');
  // exec: Docker mounts a --tmpfs noexec unless told otherwise, so a package that runs a
  // binary it ships (esbuild, swc...) failed to install (EACCES) and was never analyzed.
  // The container (and gVisor) is the isolation boundary, not this mount option.
  dockerArgs.push('--tmpfs', `/sandbox/install:rw,exec,nosuid,size=${res.install}`);
  dockerArgs.push('--tmpfs', '/home/sandboxuser:rw,noexec,nosuid,size=16m');
  dockerArgs.push('--read-only');

  // /proc/uptime evasion (T1497.003) handled by preload.js monkey-patching
  // (process.uptime, Date.now, performance.now, process.hrtime)

  dockerArgs.push('--security-opt', 'no-new-privileges');

  if (local && localAbsPath) {
    dockerArgs.push('-v', `${localAbsPath}:/sandbox/local-pkg:ro`);
  }
  // Registry mode: the tarball the monitor scanned, installed only when the registry no
  // longer serves the version (runner step 3c). Path checked by validateScannedTarball.
  if (!local && version && scannedTarball) {
    dockerArgs.push('--mount', `type=bind,src=${scannedTarball},dst=/sandbox/target.tgz,readonly`);
  }

  dockerArgs.push(DOCKER_IMAGE);
  dockerArgs.push(local ? '/sandbox/local-pkg' : packageName);
  dockerArgs.push(mode);
  // Exact version to install (registry mode only): the runner installs <name>@<version>
  // instead of resolving `latest` at run time. Validated by the caller (isSafeVersion).
  if (!local && version) dockerArgs.push(version);

  return dockerArgs;
}

// Realistic hostname to evade sandbox detection (T1497.001). The default Docker hostname is a
// 12-char hex hash — trivially fingerprinted; we use a dev-laptop-XXXX shape with random hex.
function generateFakeHostname() {
  return `dev-laptop-${crypto.randomBytes(2).toString('hex')}`;
}

// ── Run single sandbox execution ──

async function runSingleSandbox(packageName, options = {}) {
  const managed = launcher.enabled();
  if (managed && (options.local || !options.version || options.strict || !options.canaryTokens)) {
    return inconclusiveResult('Unsupported launcher profile');
  }
  const strict = options.strict || false;
  const canaryTokens = options.canaryTokens || null;
  const local = options.local || false;
  const localAbsPath = options.localAbsPath || null;
  const displayName = options.displayName || packageName;
  const mode = strict ? 'strict' : 'permissive';
  const version = (!local && options.version) ? options.version : null;
  if (version && !isSafeVersion(version)) {
    return inconclusiveResult(`Invalid version string, sandbox not run: ${String(version).slice(0, 40)}`);
  }
  // Several sandboxes run in parallel: each result line names its package.
  const runLabel = oneLine(version ? `${displayName}@${version}` : displayName, 120);
  const timeOffset = options.timeOffset || 0;
  const runTimeout = options.runTimeout || CONTAINER_TIMEOUT;
  const gvisorMode = managed || options.gvisor || false;
  const signal = options.signal || null;
  const scannedTarball = version ? (options.scannedTarball || null) : null;
  const profile = options.profile || 'ordinary';

  return new Promise((_resolve) => {
    let stdout = '';
    let stderr = '';
    let stdoutBytes = 0;
    let stderrBytes = 0;
    let timedOut = false;
    let settled = false;
    let timer = null;
    let forceTimer = null;
    const containerName = `npm-audit-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;

    // Single-settle wrapper: every resolve(...) below routes through this, so
    // cleanup (timers, abort listener, live-container registry) runs exactly once
    // no matter which path finishes the run.
    const resolve = (result) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (forceTimer) clearTimeout(forceTimer);
      if (signal) { try { signal.removeEventListener('abort', onAbort); } catch { /* not added */ } }
      _liveContainers.delete(containerName);
      if (result.raw_report?.tarball_fallback) result.tarball_fallback = result.raw_report.tarball_fallback;
      _resolve(result);
    };

    // `docker kill` alone leaves the container record, and under gVisor the runsc
    // sandbox can survive it — rm -f reaps both. --rm makes this a no-op on clean exit.
    const killContainer = () => {
      if (managed) return proc.kill();
      try { dockerSync('kill', { container: containerName }, () => execFileSync('docker', ['kill', containerName], { stdio: 'pipe', timeout: 5000 })); } catch { /* may be gone */ }
      try { dockerSync('rm', { container: containerName }, () => execFileSync('docker', ['rm', '-f', containerName], { stdio: 'pipe', timeout: 5000 })); } catch { /* already removed */ }
    };

    // Kill + arm a watchdog that force-resolves INCONCLUSIVE if the docker client
    // never emits 'close' after the kill (wedged runsc gofer / stdio held open by a
    // grandchild — the multi-hour hang that leaked slots and off-heap memory).
    const triggerKill = (reason) => {
      if (settled) return;
      timedOut = true;
      console.log(`[SANDBOX] ${reason} — killing container ${containerName}...`);
      try { killContainer(); } catch { /* best-effort */ }
      if (!forceTimer) {
        forceTimer = setTimeout(() => {
          if (settled) return;
          console.error(`[SANDBOX] Container ${containerName} did not exit after kill — force-resolving INCONCLUSIVE`);
          try { proc.kill('SIGKILL'); } catch { /* already dead */ }
          resolve(inconclusiveResult(`Killed (${reason}) but process did not exit within grace`));
        }, WATCHDOG_GRACE_MS);
      }
    };

    const onAbort = () => triggerKill('Aborted by signal');

    // Early abort: signal already tripped before we spawned anything.
    if (signal && signal.aborted) {
      resolve(inconclusiveResult('Aborted before launch'));
      return;
    }

    const fakeHostname = generateFakeHostname();

    const dockerArgs = managed ? null : buildDockerArgs({
      strict, canaryTokens, timeOffset, gvisorMode, profile,
      containerName, fakeHostname, local, localAbsPath, packageName, mode, version, scannedTarball,
      upstreamDns: resolveSandboxUpstreamDns()
    });

    // The date the package must see at a time-offset run is measured from here.
    const runStartMs = Date.now();
    const proc = managed
      ? launcher.launch({ packageName, version, mode, runTimeout, timeOffset, scannedTarball, canaryTokens, profile })
      : spawn('docker', dockerArgs);
    if (!managed) _liveContainers.add(containerName);
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
    let gvisorContainerId = null;

    // Timeout: kill container + arm anti-hang watchdog (see triggerKill).
    timer = setTimeout(() => triggerKill(`Timeout (${runTimeout / 1000}s)`), runTimeout);

    proc.stdout.on('data', (data) => {
      stdoutBytes += data.length;
      stdout += data.toString();
    });

    // Docker can split one progress event across several chunks.
    let pendingLine = '';
    proc.stderr.on('data', (data) => {
      stderrBytes += data.length;
      stderr += data.toString();

      // Capture container ID for gVisor log retrieval (once, while container is running)
      if (!managed && gvisorMode && !gvisorContainerId) {
        try {
          gvisorContainerId = dockerSync('inspect', { container: containerName }, () => execFileSync('docker', ['inspect', '--format={{.Id}}', containerName], {
            encoding: 'utf8', stdio: 'pipe', timeout: 5000
          })).trim();
        } catch { /* container not yet ready, will retry on next data event */ }
      }

      // Forward sandbox progress logs (sanitize ANSI escape sequences)
      // eslint-disable-next-line no-control-regex -- ESC control byte required to match ANSI sequences
      const text = data.toString().replace(/\x1b\[[0-9;]*[a-zA-Z]/g, '');
      const lines = (pendingLine + text).split(/\r?\n/);
      pendingLine = lines.pop().slice(0, 4096);
      for (const line of lines) {
        if (line.includes('[SANDBOX]')) {
          console.log(line.trim());
        }
      }
    });

    proc.on('close', (code) => {
      if (managed) gvisorContainerId = proc.runId;
      if (pendingLine.includes('[SANDBOX]')) console.log(pendingLine.trim());
      clearTimeout(timer);
      // Every run, clean or not: the output size measured in production (OUTPUT_LIMIT).
      console.log(`[SANDBOX] Run output: package=${runLabel} stdout_bytes=${stdoutBytes} stderr_bytes=${stderrBytes}`);

      // TIMEOUT FIRST: docker kill causes non-zero exit (code 137/SIGKILL),
      // must check before Docker error handler to avoid returning CLEAN on timeout
      if (timedOut) {
        const result = {
          score: -1,
          severity: 'INCONCLUSIVE',
          findings: [{
            type: 'timeout',
            severity: 'MEDIUM',
            detail: `Container exceeded ${runTimeout / 1000}s timeout — package too large or slow install`,
            evidence: `Killed after ${runTimeout}ms`
          }],
          raw_report: null,
          suspicious: false,
          inconclusive: true
        };
        resolve(result);
        return;
      }

      // Docker-level failure (non-timeout): the container exited without a report.
      if (code !== 0 && !stdout.includes('---MUADDIB-REPORT-START---')) {
        const errLines = stderr.split(/\r?\n/).filter(l => l && !l.includes('[SANDBOX]'));
        if (errLines.length > 0) {
          console.log(`[SANDBOX] Docker error (exit ${code}): ${errLines[0]}`);
        } else {
          console.log(`[SANDBOX] Container exited with code ${code} (no output)`);
        }
        resolve(unusableRunResult('container_exit', `Container exited with code ${code} without a report`, errLines[0] || 'no output', runLabel));
        return;
      }

      // Parse JSON from container stdout using delimiter
      let report;
      try {
        const REPORT_DELIMITER = '---MUADDIB-REPORT-START---';
        const delimIdx = stdout.lastIndexOf(REPORT_DELIMITER);
        if (managed && delimIdx < 0) throw new Error('Missing report delimiter');
        let jsonStr;
        if (delimIdx !== -1) {
          // Reliable: use delimiter to skip any package output before the report
          jsonStr = stdout.substring(delimIdx + REPORT_DELIMITER.length).trim();
        } else {
          // Fallback: find first '{' (backward compat with older images)
          const jsonStart = stdout.indexOf('{');
          const jsonEnd = stdout.lastIndexOf('}');
          if (jsonStart === -1 || jsonEnd === -1) {
            throw new Error('No JSON found in output');
          }
          jsonStr = stdout.substring(jsonStart, jsonEnd + 1);
        }
        report = syncStep('sandbox:parse-report', { bytes: jsonStr.length }, () => JSON.parse(jsonStr));
        if (managed && (!report || typeof report !== 'object' || Array.isArray(report) || !report.network || !report.processes)) {
          throw new Error('Invalid launcher report');
        }
        if (local && report) {
          report.package = displayName;
        }
      } catch (e) {
        console.log('[SANDBOX] Failed to parse container output:', e.message);
        // ── Debug: identify what corrupted the JSON report ──
        const dbgDelim = stdout.lastIndexOf('---MUADDIB-REPORT-START---');
        console.log(`[SANDBOX] DEBUG: stdout.length=${stdout.length}, delimiter_pos=${dbgDelim}`);
        if (dbgDelim !== -1) {
          const afterDelim = stdout.substring(dbgDelim);
          // Show first 300 chars after delimiter (where JSON should start)
          console.log('[SANDBOX] DEBUG after delimiter (first 300):', afterDelim.substring(0, 300));
          // Show last 300 chars of stdout (where truncation happened)
          console.log('[SANDBOX] DEBUG stdout tail (last 300):', stdout.substring(Math.max(0, stdout.length - 300)));
          // Check for non-JSON content mixed in
          const jsonPart = afterDelim.substring('---MUADDIB-REPORT-START---'.length).trim();
          const firstBrace = jsonPart.indexOf('{');
          if (firstBrace > 0) {
            console.log('[SANDBOX] DEBUG garbage before JSON:', JSON.stringify(jsonPart.substring(0, firstBrace)));
          }
          const lastBrace = jsonPart.lastIndexOf('}');
          if (lastBrace !== -1 && lastBrace < jsonPart.length - 1) {
            console.log('[SANDBOX] DEBUG garbage after JSON:', JSON.stringify(jsonPart.substring(lastBrace + 1)));
          }
          if (lastBrace === -1) {
            console.log('[SANDBOX] DEBUG no closing brace found — JSON truncated');
          }
        } else {
          // No delimiter at all — show what's in stdout
          console.log('[SANDBOX] DEBUG no delimiter found, stdout preview:', stdout.substring(0, 500));
        }
        resolve(unusableRunResult('report_unreadable', `Sandbox report unreadable (exit ${code})`, e.message, runLabel));
        return;
      }

      // The runner reports whether the mock network was really in the DNS path. When it was
      // not, non-safe domains reached the real resolver and the honeypot saw nothing.
      if (report.mock_network && report.mock_network.dns_in_path === false && !_mockDnsWarned) {
        _mockDnsWarned = true;
        console.warn(`[SANDBOX] WARNING: mock network not in the DNS path (started=${report.mock_network.started}) - DNS went to the real resolver; image or host older than the --dns wiring?`);
      }

      let gvisorTelemetryMissing = false;
      let gvisorTelemetryUnusable = null;
      // In gVisor mode, merge kernel-level strace data from gVisor debug logs.
      // sandbox-runner.sh skips strace/tcpdump in gVisor mode, so file access,
      // connections, and process data come from gVisor's kernel-level tracing.
      if (gvisorMode && gvisorContainerId) {
        const gvisorLogDir = managed ? launcher.traces : resolveGvisorLogDir();
        const parseStart = Date.now();
        const gvisorData = syncStep('sandbox:gvisor-parse', { container: gvisorContainerId }, () => parseGvisorLogs(gvisorContainerId, gvisorLogDir));
        const parseMs = Date.now() - parseStart; // synchronous on the main thread: logged to watch it
        if (!gvisorData.logFiles) {
          // No runsc trace at all: the process / file / network sections below stay empty
          // because nothing was recorded, not because nothing happened.
          gvisorTelemetryMissing = true;
          if (!_gvisorTelemetryWarned) {
            _gvisorTelemetryWarned = true;
            console.warn(`[SANDBOX] WARNING: no gVisor trace log found in ${gvisorLogDir} - process, file and network telemetry unavailable; runsc needs --strace --strace-syscalls=${[...TRACED_SYSCALLS].join(',')} --debug-log=${gvisorLogDir}/%ID%/ --log-packets. Runs with no other signal are reported INCONCLUSIVE.`);
          }
        } else if (gvisorData.unusable) {
          // Logs exist but cannot be read as an observation (unknown format, or no package
          // process tree): empty sections here would read as a clean run.
          gvisorTelemetryUnusable = gvisorData.unusable;
          if (!_gvisorUnusableWarned) {
            _gvisorUnusableWarned = true;
            console.warn(`[SANDBOX] WARNING: gVisor trace unusable - ${gvisorData.unusable} (${gvisorData.logFiles} file(s), ${gvisorData.straceLines} syscall line(s)). Runs with no other signal are reported INCONCLUSIVE.`);
          }
        } else {
          console.log(`[SANDBOX] gVisor trace logs: ${gvisorData.logFiles} file(s), ${gvisorData.straceLines} syscall line(s) parsed in ${parseMs} ms`);
        }

        // Merge gVisor findings into report without duplicating
        if (!report.sensitive_files) report.sensitive_files = { read: [], written: [] };
        if (!report.network) report.network = {};
        if (!report.processes) report.processes = { spawned: [] };

        const existingReads = new Set(report.sensitive_files.read || []);
        for (const f of gvisorData.sensitive_files.read) {
          if (!existingReads.has(f)) report.sensitive_files.read.push(f);
        }

        const existingWrites = new Set(report.sensitive_files.written || []);
        for (const f of gvisorData.sensitive_files.written) {
          if (!existingWrites.has(f)) report.sensitive_files.written.push(f);
        }

        const existingConns = new Set((report.network.http_connections || []).map(c => `${c.host}:${c.port}`));
        if (!report.network.http_connections) report.network.http_connections = [];
        for (const c of gvisorData.network.http_connections) {
          if (!existingConns.has(`${c.host}:${c.port}`)) report.network.http_connections.push(c);
        }

        const existingProcs = new Set((report.processes.spawned || []).map(p => p.command));
        for (const p of gvisorData.processes.spawned) {
          if (!existingProcs.has(p.command)) report.processes.spawned.push(p);
        }

        // Cleanup gVisor logs to prevent disk fill
        if (!managed) syncStep('sandbox:gvisor-cleanup', { container: gvisorContainerId }, () => cleanupGvisorLogs(gvisorContainerId, gvisorLogDir));
      }

      const { score, findings } = scoreFindings(report);

      // Analyze preload log for behavioral findings
      if (report.preload_log) {
        const preloadResult = syncStep('sandbox:preload-analyze', null, () => analyzePreloadLog(report.preload_log));
        for (const finding of preloadResult.findings) {
          findings.push(finding);
        }
        // Add preload score (capped at 100 with the rest)
        report._preloadScore = preloadResult.score;
      }

      // Canary token exfiltration detection (dynamic tokens)
      if (canaryTokens) {
        const networkExfil = detectCanaryExfiltration(report.network || {}, canaryTokens);
        const outputExfil = detectCanaryInOutput(stdout, stderr, canaryTokens);

        for (const exfil of [...networkExfil.exfiltrations, ...outputExfil.exfiltrations]) {
          findings.push({
            type: 'canary_exfiltration',
            severity: 'CRITICAL',
            detail: `Package attempted to exfiltrate ${exfil.token} (${exfil.foundIn})`,
            evidence: exfil.value
          });
        }
      }

      // Static canary token detection (fallback for shell-injected tokens)
      const staticExfil = detectStaticCanaryExfiltration(report);
      for (const { token, value } of staticExfil) {
        const alreadyDetected = findings.some(f =>
          f.type === 'canary_exfiltration' && f.detail && f.detail.includes(token)
        );
        if (!alreadyDetected) {
          findings.push({
            type: 'canary_exfiltration',
            severity: 'CRITICAL',
            detail: `Canary token exfiltration detected: ${token}`,
            evidence: value
          });
        }
      }

      const preloadScore = report._preloadScore || 0;
      const finalScore = Math.min(100, findings.reduce((s, f) => {
        if (f.type === 'canary_exfiltration') return s + 50;
        return s;
      }, score + preloadScore));

      // ── Prevent false CLEAN when sandbox couldn't fully analyze ──
      // If score is 0 but the run could not observe the package (install or entry point
      // failed, or the runtime produced no trace), mark INCONCLUSIVE so downstream
      // (monitor, webhook) doesn't treat this as confirmed benign.
      if (finalScore === 0) {
        const incomplete = incompleteRunReasons(report, {
          telemetryMissing: gvisorTelemetryMissing, telemetryUnusable: gvisorTelemetryUnusable,
          honeyExpected: !!canaryTokens, timeOffset, runStartMs
        });
        if (incomplete) {
          // One line per run (the warnings above are printed once per process).
          const missing = incomplete.kinds.includes('install_failed') ? missingPackageFields(report, packageName) : '';
          console.log(`[SANDBOX] INCONCLUSIVE run: ${incomplete.kinds.join(',')} - ${incomplete.reasons.join('; ')} | package: ${runLabel}${missing} | evidence: ${oneLine(incomplete.evidence, 200)}`);
          resolve(inconclusiveRunResult(incomplete, findings, report));
          return;
        }
      }

      const severity = getSeverity(finalScore);
      const result = { score: finalScore, severity, findings, raw_report: report, suspicious: finalScore > 0 };
      // One line per run with a positive score: the findings were kept nowhere but in the
      // follow-up webhook (top 5), so a sandbox-driven alert could not be reviewed from the host.
      if (finalScore > 0) console.log(`[SANDBOX] Run result: package=${runLabel} score=${finalScore} severity=${severity} stdout_bytes=${stdoutBytes} stderr_bytes=${stderrBytes} findings: ${formatSandboxFindings(findings)}`);

      resolve(result);
    });

    proc.on('error', (err) => {
      clearTimeout(timer);
      if (managed) {
        resolve(launcherFailureResult(err, runLabel));
        return;
      }
      if (err.code === 'ENOENT') {
        console.log('[SANDBOX] Docker not found. Please install Docker.');
      } else {
        console.log(`[SANDBOX] Error: ${err.message}`);
      }
      resolve(unusableRunResult('docker_error', `Docker launch error (${err.code || 'error'})`, err.message, runLabel));
    });
  });
}

// ── Multi-run sandbox orchestrator ──

async function runSandbox(packageName, options = {}) {
  const managed = launcher.enabled();
  if (managed && (options.local || options.strict || options.canary === false || !options.version || !NPM_PACKAGE_REGEX.test(packageName))) {
    return inconclusiveResult('Unsupported launcher profile');
  }
  const cleanResult = { score: 0, severity: 'CLEAN', findings: [], raw_report: null, suspicious: false };

  const strict = options.strict || false;
  const canaryEnabled = options.canary !== false; // enabled by default
  const local = options.local || false;

  // Validate inputs before checking Docker availability
  let localAbsPath = null;
  let displayName = packageName;

  if (local) {
    localAbsPath = path.resolve(packageName);
    if (!fs.existsSync(localAbsPath)) {
      console.log('[SANDBOX] Local path does not exist: ' + localAbsPath);
      return cleanResult;
    }
    // Read package name for display
    const pkgJsonPath = path.join(localAbsPath, 'package.json');
    if (fs.existsSync(pkgJsonPath)) {
      try {
        const pkg = readManifestFile(pkgJsonPath);
        displayName = pkg.name || path.basename(localAbsPath);
      } catch { displayName = path.basename(localAbsPath); }
    } else {
      displayName = path.basename(localAbsPath);
    }
  } else {
    // Nothing ran on these two paths: INCONCLUSIVE, never a CLEAN verdict that clears the package.
    if (!NPM_PACKAGE_REGEX.test(packageName)) {
      console.log('[SANDBOX] Invalid package name: ' + oneLine(packageName, 120));
      return unusableRunResult('invalid_name', 'Invalid package name, sandbox not run', packageName, oneLine(packageName, 120));
    }
  }

  if (!managed && !isDockerAvailable()) {
    console.log('[SANDBOX] Docker is not installed or not running. Skipping.');
    return unusableRunResult('docker_unavailable', 'Docker not available, sandbox not run', 'docker info failed', oneLine(displayName, 120));
  }

  // Detect sandbox runtime (gVisor or default Docker/runc). The decision is a pure,
  // unit-tested function (resolveSandboxRuntime); here we act on it. isGvisorAvailable()
  // is memoized, so this is a per-process `docker info`, not a per-scan one.
  const rt = managed ? { useGvisor: true } : resolveSandboxRuntime(process.env, isGvisorAvailable());
  const useGvisor = rt.useGvisor;
  if (rt.refuse) {
    // Fail CLOSED: operator set MUADDIB_REQUIRE_GVISOR but runsc is unavailable. Do NOT
    // silently downgrade to weaker runc isolation — return INCONCLUSIVE (score -1) so the
    // package is never cleared on weaker isolation than was demanded. Each blocked scan is
    // ledgered (sandbox_inconclusive); the console warning is throttled to once/process.
    if (!_sandboxRuntimeWarned) {
      _sandboxRuntimeWarned = true;
      console.warn(`[SANDBOX] SECURITY: refusing to run — ${rt.reason}. Install gVisor (scripts/install-gvisor.sh) or unset MUADDIB_REQUIRE_GVISOR to allow runc.`);
    }
    return {
      score: -1,
      severity: 'INCONCLUSIVE',
      findings: [{ type: 'gvisor_required_unavailable', severity: 'MEDIUM', detail: rt.reason, evidence: rt.reason }],
      raw_report: null,
      suspicious: false,
      inconclusive: true
    };
  }
  if (rt.warn && !_sandboxRuntimeWarned) {
    // Fail OPEN but LOUD (was a plain console.log before, or nothing when the env var was
    // simply unset on a gVisor-capable host): surface the weaker-than-possible isolation
    // once per process so it is detectable in production logs.
    _sandboxRuntimeWarned = true;
    console.warn(`[SANDBOX] WARNING: ${rt.reason}. Set MUADDIB_REQUIRE_GVISOR=1 to fail closed instead of running on runc.`);
  } else if (useGvisor) {
    console.log('[SANDBOX] Runtime: gvisor (runsc)');
  }

  // Generate canary tokens for this sandbox session
  let canaryTokens = null;
  if (canaryEnabled) {
    canaryTokens = managed ? {} : generateCanaryTokens().tokens;
  }

  const mode = strict ? 'strict' : 'permissive';

  // Acquire sandbox slot — blocks if SANDBOX_CONCURRENCY_MAX containers already running.
  // skipSemaphore: deferred worker manages its own dedicated slot outside this semaphore.
  const skipSem = options.skipSemaphore === true;
  if (!skipSem) {
    const queueLen = _sandboxSemaphore.queue.length;
    if (queueLen > 0) {
      console.log(`[SANDBOX] Waiting for sandbox slot (${_sandboxSemaphore.active}/${SANDBOX_CONCURRENCY_MAX} active, ${queueLen} queued)...`);
    }
    await acquireSandboxSlot();
  }

  let preparedTarball = null;
  try {
    if (!local && options.version && options.tarballPath) {
      preparedTarball = await prepareScannedTarball(options.tarballPath);
      if (!preparedTarball.path) console.log(`[SANDBOX] Scanned tarball not offered for ${packageName}@${options.version}: ${preparedTarball.reason}`);
    }
    const runtimeLabel = useGvisor ? 'gvisor' : 'docker';
    const slotInfo = skipSem ? 'deferred-slot' : `${_sandboxSemaphore.active}/${SANDBOX_CONCURRENCY_MAX}`;
    // maxRuns: cap number of time-offset runs. Default: all TIME_OFFSETS (3 runs).
    // T1b/T2 use maxRuns=1 to reduce 270s→90s — time bomb detection is a luxury under load.
    const effectiveRuns = Math.min(options.maxRuns || TIME_OFFSETS.length, TIME_OFFSETS.length);
    console.log(`[SANDBOX] Analyzing "${displayName}${!local && options.version ? "@" + options.version : ""}" in isolated container (mode: ${mode}, runtime: ${runtimeLabel}${canaryEnabled ? ', canary: on' : ''}${local ? ', local' : ''}, runs: ${effectiveRuns}, slots: ${slotInfo})...`);

    const allRuns = [];
    const profile = options.profile || 'ordinary';
    let resourceStop = null;
    let bestResult = cleanResult;

    for (let i = 0; i < effectiveRuns; i++) {
      if (options.signal && options.signal.aborted) {
        console.log(`[SANDBOX] Aborted — stopping before run ${i + 1}/${effectiveRuns}`);
        break;
      }
      const { offset, label } = TIME_OFFSETS[i];
      console.log(`[SANDBOX] Run ${i + 1}/${TIME_OFFSETS.length} (${label})...`);

      const runResult = await runSingleSandbox(packageName, {
        strict,
        canaryTokens,
        local,
        localAbsPath,
        displayName,
        version: local ? null : (options.version || null),
        scannedTarball: preparedTarball ? preparedTarball.path : null,
        timeOffset: offset,
        runTimeout: SINGLE_RUN_TIMEOUT,
        gvisor: useGvisor,
        signal: options.signal || null,
        profile: options.profile || 'ordinary'
      });

      // No slot for this run: nothing was observed. Without a finding from an earlier run, the
      // caller must run the package again later, not read a neutral or partial result.
      if (runResult.launcherBusy && bestResult.score <= 0) {
        throw Object.assign(new Error('Sandbox launcher busy, run not started'), { code: 'LAUNCHER_BUSY' });
      }

      allRuns.push(runSummary(runResult, i + 1, label, offset));

      // Keep the result with the highest score
      if (runResult.score > bestResult.score) {
        bestResult = runResult;
      }

      // Out of memory or disk without a finding at the alert level: the next runs would fail the
      // same way at the same limits. An ordinary analysis stops and asks for the escalation
      // profile (the planned offsets again, higher limits); an escalation run that runs out is
      // marked, and its queue decides whether to try again.
      const limited = resourceLimitedRun(runResult);
      if (limited && bestResult.score < PARTIAL_RESULT_ALERT_SCORE) {
        resourceStop = limited;
        console.log(`[SANDBOX] Run ${i + 1}/${effectiveRuns}: out of ${limited === '137' ? 'memory (code 137)' : 'disk (ENOSPC)'} at the ${profile} limits - remaining runs skipped`);
        break;
      }

      // Early exit: CRITICAL found, skip remaining runs
      if (runResult.score >= 80) {
        console.log(`[SANDBOX] Critical score (${runResult.score}) detected in run ${i + 1}. Skipping remaining runs.`);
        break;
      }
    }

    // Without a finding, one inconclusive run is enough: a run that observed nothing is not
    // counted as a clean run.
    if (bestResult.score === 0 && allRuns.some(r => r.score === -1)) {
      bestResult = someRunsInconclusiveResult(allRuns);
    } else if (bestResult.score > 0 && bestResult.score < PARTIAL_RESULT_ALERT_SCORE
      && (allRuns.some(r => r.score === -1) || allRuns.length < effectiveRuns)) {
      // A finding under the alert level does not stand for the runs that observed nothing or never
      // started (abort, or a run out of resources): the score is kept, the missing runs are
      // stated, and the result is read as INCONCLUSIVE. (A critical score also stops early, above
      // the alert level.)
      bestResult = {
        ...bestResult,
        severity: 'INCONCLUSIVE',
        findings: [...(bestResult.findings || []), someRunsInconclusiveFinding(allRuns, effectiveRuns)],
        inconclusive: true
      };
    }

    // Aborted before any run could conclude → INCONCLUSIVE, never CLEAN.
    if (options.signal && options.signal.aborted && bestResult.score <= 0) {
      bestResult = inconclusiveResult('Sandbox aborted before completing a run');
    }

    // Attach multi-run metadata
    bestResult.all_runs = allRuns;
    if (resourceStop) {
      if (profile === 'ordinary') bestResult.escalate = { cause: resourceStop, plannedRuns: effectiveRuns };
      else bestResult.resourceLimited = resourceStop;
    }

    displayResults(bestResult);
    return bestResult;
  } finally {
    if (preparedTarball) preparedTarball.cleanup();
    if (!skipSem) releaseSandboxSlot();
  }
}

// ── Static canary detection ──

/**
 * Detect static canary token exfiltration in a sandbox report.
 * Searches HTTP bodies, DNS queries, HTTP request URLs, TLS domains,
 * filesystem changes, process commands, and install output.
 * @param {object} report - Parsed sandbox report JSON
 * @returns {Array<{token: string, value: string}>} Exfiltrated tokens
 */
function detectStaticCanaryExfiltration(report) {
  const exfiltrated = [];
  if (!report) return exfiltrated;

  const searchable = [];

  // Network data
  for (const body of (report.network?.http_bodies || [])) if (body) searchable.push(body);
  for (const domain of (report.network?.dns_queries || [])) if (domain) searchable.push(domain);
  for (const req of (report.network?.http_requests || [])) {
    searchable.push(`${req.method || ''} ${req.host || ''}${req.path || ''}`);
  }
  for (const tls of (report.network?.tls_connections || [])) if (tls.domain) searchable.push(tls.domain);

  // Filesystem + processes
  for (const file of (report.filesystem?.created || [])) if (file) searchable.push(file);
  for (const proc of (report.processes?.spawned || [])) if (proc.command) searchable.push(proc.command);

  // Install + entrypoint output
  if (report.install_output) searchable.push(report.install_output);
  if (report.entrypoint_output) searchable.push(report.entrypoint_output);

  const allOutput = searchable.join('\n');

  for (const [tokenName, tokenValue] of Object.entries(STATIC_CANARY_TOKENS)) {
    if (allOutput.includes(tokenValue)) {
      exfiltrated.push({ token: tokenName, value: tokenValue });
    }
  }

  return exfiltrated;
}

// ── Scoring engine ──

function scoreFindings(report) {
  let score = 0;
  const findings = [];

  // 1. Sensitive file reads
  for (const file of (report.sensitive_files?.read || [])) {
    if (/\.npmrc/.test(file) || /\.ssh/.test(file) || /\.aws/.test(file)) {
      score += 40;
      findings.push({ type: 'sensitive_file_read', severity: 'CRITICAL', detail: `Read credential file: ${file}`, evidence: file });
    } else if (/\/etc\/passwd/.test(file) || /\/etc\/shadow/.test(file)) {
      score += 25;
      findings.push({ type: 'sensitive_file_read', severity: 'HIGH', detail: `Read system file: ${file}`, evidence: file });
    } else if (/\.env/.test(file) || /\.gitconfig/.test(file) || /\.bash_history/.test(file)) {
      score += 15;
      findings.push({ type: 'sensitive_file_read', severity: 'MEDIUM', detail: `Read config file: ${file}`, evidence: file });
    }
  }

  // 2. Sensitive file writes (from strace)
  for (const file of (report.sensitive_files?.written || [])) {
    if (/\.npmrc/.test(file) || /\.ssh/.test(file) || /\.aws/.test(file)) {
      score += 40;
      findings.push({ type: 'sensitive_file_write', severity: 'CRITICAL', detail: `Write to credential file: ${file}`, evidence: file });
    } else if (/\/etc\/passwd/.test(file) || /\/etc\/shadow/.test(file)) {
      score += 25;
      findings.push({ type: 'sensitive_file_write', severity: 'HIGH', detail: `Write to system file: ${file}`, evidence: file });
    } else {
      score += 15;
      findings.push({ type: 'sensitive_file_write', severity: 'MEDIUM', detail: `Write to sensitive file: ${file}`, evidence: file });
    }
  }

  // 3. Filesystem changes — files created in suspicious locations
  for (const file of (report.filesystem?.created || [])) {
    if (/^\/usr\/bin\//.test(file) || /crontab/.test(file) || /\/cron\.d\//.test(file)) {
      score += 50;
      findings.push({ type: 'suspicious_filesystem', severity: 'CRITICAL', detail: `File created in system path: ${file}`, evidence: file });
    } else if (/^\/tmp\//.test(file)) {
      score += 30;
      findings.push({ type: 'suspicious_filesystem', severity: 'HIGH', detail: `File created in /tmp: ${file}`, evidence: file });
    }
  }
  // The runner bounds the filesystem lists (docker/sandbox-runner.sh, 5a) and keeps the
  // paths scored above first: a truncated list cannot hide them, but it is never silent.
  if (report.filesystem?.truncated === true) {
    score += 10;
    const total = Number.isSafeInteger(report.filesystem.created_total) ? report.filesystem.created_total : 'unknown';
    findings.push({ type: 'report_truncated', severity: 'MEDIUM', detail: `Filesystem changes truncated in the report (${total} files created)`, evidence: `created_total=${total}` });
  }

  // 4a. DNS queries — classify via network allowlist
  for (const domain of (report.network?.dns_queries || [])) {
    const cls = classifyDomain(domain);
    if (cls === 'safe') continue;
    if (cls === 'blacklisted') {
      score += 50;
      findings.push({ type: 'sandbox_known_exfil_domain', severity: 'CRITICAL', detail: `DNS query to known exfiltration domain: ${domain}`, evidence: domain });
    } else if (cls === 'tunnel') {
      score += 30;
      findings.push({ type: 'sandbox_network_outlier', severity: 'HIGH', detail: `DNS query to tunnel/proxy domain: ${domain}`, evidence: domain });
    } else {
      score += 20;
      findings.push({ type: 'sandbox_network_outlier', severity: 'HIGH', detail: `DNS query to non-registry domain: ${domain}`, evidence: domain });
    }
  }

  // 4b. DNS resolutions — extra detail
  for (const res of (report.network?.dns_resolutions || [])) {
    const cls = classifyDomain(res.domain);
    if (cls === 'safe') continue;
    // Already scored in 4a via dns_queries, but flag the resolution for reporting
    findings.push({ type: 'dns_resolution', severity: 'INFO', detail: `${res.domain} → ${res.ip}`, evidence: `${res.domain}:${res.ip}` });
  }

  // 5a. TCP connections — classify via network allowlist
  // A connection carries only an IP. An IP that the sandbox resolver handed out for a
  // domain the HOST classifies as safe (mock DNS answers, safe_dns_resolutions; or the
  // tcpdump resolutions in runc mode), on 80/443, is the registry / code-hosting traffic
  // of the install itself: without this every registry install scores 25 per IP.
  // Known trade-off: the safe list includes multi-tenant hosts (GitHub, *.s3.amazonaws.com,
  // storage.googleapis.com, jsDelivr, unpkg) and shared CDN addresses, so an upload to
  // one of them (a gist, a bucket the attacker owns, a site fronted by the same CDN IP) is
  // not seen through the DNS/IP signals - the same blind spot the DNS check (4a) already
  // has for those domains. Payload-level signals (canary tokens in bodies) still apply.
  const safeResolvedIps = new Set();
  for (const r of [...(report.network?.safe_dns_resolutions || []), ...(report.network?.dns_resolutions || [])]) {
    if (r && typeof r.ip === 'string' && classifyDomain(r.domain) === 'safe') safeResolvedIps.add(r.ip);
  }
  for (const conn of (report.network?.http_connections || [])) {
    if (SAFE_IPS.includes(conn.host)) continue;
    if (PROBE_PORTS.includes(conn.port)) continue;
    if (safeResolvedIps.has(conn.host) && (conn.port === 443 || conn.port === 80)) continue;
    const cls = classifyDomain(conn.host);
    if (cls === 'safe') continue;
    if (cls === 'blacklisted') {
      score += 50;
      findings.push({ type: 'sandbox_known_exfil_domain', severity: 'CRITICAL', detail: `TCP connection to known exfiltration host: ${conn.host}:${conn.port}`, evidence: `${conn.host}:${conn.port}` });
    } else {
      score += 25;
      findings.push({ type: 'suspicious_connection', severity: 'HIGH', detail: `TCP connection to ${conn.host}:${conn.port}`, evidence: `${conn.host}:${conn.port}` });
    }
  }

  // 5b. TLS connections — classify via network allowlist
  for (const tls of (report.network?.tls_connections || [])) {
    const cls = classifyDomain(tls.domain);
    if (cls === 'safe') continue;
    if (cls === 'blacklisted') {
      score += 50;
      findings.push({ type: 'sandbox_known_exfil_domain', severity: 'CRITICAL', detail: `TLS to known exfiltration domain: ${tls.domain} (${tls.ip}:${tls.port})`, evidence: tls.domain });
    } else {
      score += 20;
      findings.push({ type: 'suspicious_tls', severity: 'HIGH', detail: `TLS connection to ${tls.domain} (${tls.ip}:${tls.port})`, evidence: tls.domain });
    }
  }

  // 5c. HTTP exfiltration detection — scan body snippets for sensitive data
  for (const body of (report.network?.http_bodies || [])) {
    for (const pat of EXFIL_PATTERNS) {
      if (pat.pattern.test(body)) {
        score += 50;
        findings.push({
          type: 'data_exfiltration',
          severity: pat.severity,
          detail: `HTTP body contains ${pat.label}`,
          evidence: body.substring(0, 200)
        });
        break; // One match per body is enough
      }
    }
  }

  // 5d. HTTP requests — classify via network allowlist
  for (const req of (report.network?.http_requests || [])) {
    const cls = classifyDomain(req.host);
    if (cls === 'safe') continue;
    if (cls === 'blacklisted') {
      score += 50;
      findings.push({ type: 'sandbox_known_exfil_domain', severity: 'CRITICAL', detail: `HTTP request to known exfiltration host: ${req.method} ${req.host}${req.path}`, evidence: `${req.method} ${req.host}${req.path}` });
    } else {
      score += 20;
      findings.push({ type: 'suspicious_http_request', severity: 'HIGH', detail: `${req.method} ${req.host}${req.path}`, evidence: `${req.method} ${req.host}${req.path}` });
    }
  }

  // 5e. Blocked connections (strict mode)
  for (const blocked of (report.network?.blocked_connections || [])) {
    score += 30;
    findings.push({ type: 'blocked_connection', severity: 'HIGH', detail: `Blocked outbound to ${blocked.ip}:${blocked.port}`, evidence: `${blocked.ip}:${blocked.port}` });
  }

  // 6. Suspicious processes
  for (const p of (report.processes?.spawned || [])) {
    const cmd = p.command || '';
    const basename = path.basename(cmd);
    if (SAFE_SANDBOX_CMDS.has(cmd)) continue; // Skip sandbox infrastructure (exact image path)
    const context = processContext(p);
    const extra = context ? { context } : {};
    if (DANGEROUS_CMDS.some(d => basename === d)) {
      score += 40;
      findings.push({ type: 'suspicious_process', severity: 'CRITICAL', detail: `Dangerous command spawned: ${cmd}`, evidence: cmd, ...extra });
    } else if (cmd) {
      score += 15;
      findings.push({ type: 'unknown_process', severity: 'MEDIUM', detail: `Unknown process spawned: ${cmd}`, evidence: cmd, ...extra });
    }
  }

  score = Math.min(100, score);
  return { score, findings };
}

// ── Network report (detailed, colored) ──

function generateNetworkReport(report, useColor = process.stdout.isTTY) {
  const lines = [];
  // Gate ANSI on TTY so piping `sandbox-report` to a file yields clean text
  // (was unconditionally colored — escape codes leaked into redirected output).
  const RED = useColor ? '\x1b[31m' : '';
  const YELLOW = useColor ? '\x1b[33m' : '';
  const GREEN = useColor ? '\x1b[32m' : '';
  const CYAN = useColor ? '\x1b[36m' : '';
  const MAGENTA = useColor ? '\x1b[35m' : '';
  const BOLD = useColor ? '\x1b[1m' : '';
  const DIM = useColor ? '\x1b[2m' : '';
  const RESET = useColor ? '\x1b[0m' : '';

  lines.push('');
  lines.push(`${BOLD}${MAGENTA}╔══════════════════════════════════════════════════╗${RESET}`);
  lines.push(`${BOLD}${MAGENTA}║   MUAD'DIB — Sandbox Network Report              ║${RESET}`);
  lines.push(`${BOLD}${MAGENTA}╚══════════════════════════════════════════════════╝${RESET}`);
  lines.push('');
  lines.push(`  Package: ${BOLD}${report.package}${RESET}`);
  lines.push(`  Mode:    ${report.mode === 'strict' ? RED + 'STRICT' : GREEN + 'permissive'}${RESET}`);
  lines.push(`  Time:    ${report.timestamp}`);
  lines.push(`  Duration: ${report.duration_ms}ms`);

  // DNS Resolutions
  const dnsRes = report.network?.dns_resolutions || [];
  lines.push('');
  lines.push(`${BOLD}${CYAN}── DNS Resolutions (${dnsRes.length}) ──${RESET}`);
  if (dnsRes.length === 0) {
    lines.push(`  ${DIM}No DNS resolutions captured${RESET}`);
  } else {
    for (const r of dnsRes) {
      const safe = isSafeDomain(r.domain);
      const icon = safe ? GREEN + '[OK]' : YELLOW + '[!!]';
      lines.push(`  ${icon}${RESET} ${r.domain} → ${r.ip}`);
    }
  }

  // HTTP Requests
  const httpReqs = report.network?.http_requests || [];
  lines.push('');
  lines.push(`${BOLD}${CYAN}── HTTP Requests (${httpReqs.length}) ──${RESET}`);
  if (httpReqs.length === 0) {
    lines.push(`  ${DIM}No HTTP requests captured${RESET}`);
  } else {
    for (const req of httpReqs) {
      const safe = isSafeDomain(req.host);
      const icon = safe ? GREEN + '[OK]' : RED + '[!!]';
      lines.push(`  ${icon}${RESET} ${req.method} ${req.host}${req.path}`);
    }
  }

  // TLS Connections
  const tlsConns = report.network?.tls_connections || [];
  lines.push('');
  lines.push(`${BOLD}${CYAN}── TLS Connections (${tlsConns.length}) ──${RESET}`);
  if (tlsConns.length === 0) {
    lines.push(`  ${DIM}No TLS connections captured${RESET}`);
  } else {
    for (const tls of tlsConns) {
      const safe = isSafeDomain(tls.domain);
      const icon = safe ? GREEN + '[OK]' : YELLOW + '[!!]';
      lines.push(`  ${icon}${RESET} ${tls.domain} (${tls.ip}:${tls.port})`);
    }
  }

  // Blocked Connections (strict mode)
  const blocked = report.network?.blocked_connections || [];
  if (blocked.length > 0) {
    lines.push('');
    lines.push(`${BOLD}${RED}── Blocked Connections (${blocked.length}) ──${RESET}`);
    for (const b of blocked) {
      lines.push(`  ${RED}[BLOCKED]${RESET} ${b.ip}:${b.port}`);
    }
  }

  // Data Exfiltration Alerts
  const bodies = report.network?.http_bodies || [];
  const exfilAlerts = [];
  for (const body of bodies) {
    for (const pat of EXFIL_PATTERNS) {
      if (pat.pattern.test(body)) {
        exfilAlerts.push({ label: pat.label, severity: pat.severity, snippet: body.substring(0, 100) });
        break;
      }
    }
  }
  if (exfilAlerts.length > 0) {
    lines.push('');
    lines.push(`${BOLD}${RED}── Data Exfiltration Alerts (${exfilAlerts.length}) ──${RESET}`);
    for (const alert of exfilAlerts) {
      lines.push(`  ${RED}[${alert.severity}]${RESET} ${alert.label} detected in HTTP body`);
      lines.push(`    ${DIM}${alert.snippet}...${RESET}`);
    }
  }

  // Raw TCP connections
  const conns = report.network?.http_connections || [];
  if (conns.length > 0) {
    lines.push('');
    lines.push(`${BOLD}${CYAN}── Raw TCP Connections (${conns.length}) ──${RESET}`);
    for (const c of conns) {
      const safe = isSafeHost(c.host);
      const icon = safe ? GREEN + '[OK]' : YELLOW + '[!!]';
      lines.push(`  ${icon}${RESET} ${c.host}:${c.port} (${c.protocol})`);
    }
  }

  lines.push('');
  return lines.join('\n');
}

// ── Helpers ──

function isSafeDomain(domain) {
  return SAFE_DOMAINS.some(safe => domain === safe || domain.endsWith('.' + safe));
}

function isSafeHost(host) {
  return SAFE_DOMAINS.some(safe => host === safe || host.endsWith('.' + safe));
}

function getSeverity(score) {
  if (score === 0) return 'CLEAN';
  if (score <= 20) return 'LOW';
  if (score <= 50) return 'MEDIUM';
  if (score <= 80) return 'HIGH';
  return 'CRITICAL';
}

function displayResults(result) {
  console.log(`\n[SANDBOX] Score: ${result.score}/100 — ${result.severity}`);
  if (result.findings.length === 0) {
    console.log('[SANDBOX] No suspicious behavior detected.');
  } else {
    const actionable = result.findings.filter(f => f.severity !== 'INFO');
    console.log(`[SANDBOX] ${actionable.length} finding(s):`);
    for (const f of actionable) {
      console.log(`  [${f.severity}] ${f.type}: ${f.detail}`);
    }
  }
}

module.exports = { SINGLE_RUN_TIMEOUT, WATCHDOG_GRACE_MS, SANDBOX_PROFILES, resourceLimitedRun, buildSandboxImage, runSandbox, runSingleSandbox, buildDockerArgs, incompleteRunReasons, inconclusiveRunResult, runSummary, allRunsInconclusiveResult, isSafeVersion, pickUpstreamNameserver, resolveSandboxUpstreamDns, generateFakeHostname, scoreFindings, generateNetworkReport, EXFIL_PATTERNS, SAFE_DOMAINS, getSeverity, displayResults, isDockerAvailable, imageExists, isGvisorAvailable, resolveSandboxRuntime, STATIC_CANARY_TOKENS, detectStaticCanaryExfiltration, analyzePreloadLog, TIME_OFFSETS, SAFE_SANDBOX_CMDS, SANDBOX_CONCURRENCY_MAX, acquireSandboxSlot, tryAcquireSandboxSlot, releaseSandboxSlot, resetSandboxLimiter, getSandboxSemaphore, killAllSandboxContainers, formatSandboxFindings, allRunsInconclusiveFinding, inconclusiveRunReason, launcherFailureResult };
