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

/**
 * Queue / scanning / worker functions extracted from monitor.js.
 *
 * All shared mutable state (stats, dailyAlerts, recentlyScanned, downloadsCache,
 * scanQueue, sandboxAvailable) is injected as parameters rather than captured
 * from module scope.
 */

const fs = require('fs');
const path = require('path');
const { readManifestFile } = require('../shared/package-manifest.js');
const os = require('os');
const { Worker } = require('worker_threads');
const { verifyBytes, verifyManifest } = require('./artifact-identity');
const { runSandbox, tryAcquireSandboxSlot } = require('../sandbox/index.js');
const { sendWebhook } = require('../webhook.js');
// queue.js has its own destructured sendWebhook reference (IOC-fallback + temporal
// alert sends), distinct from monitor/webhook.js. Route those sends through a
// mutable seam so tests can intercept them, same as ingestion._deps — otherwise
// the destructured ref is captured at load and a test stub never fires.
const _deps = { sendWebhook };
const { downloadToFile, extractArchiveDetailed, extractionFindings, sanitizePackageName } = require('../shared/download.js');
const { extractInPool } = require('../shared/extract-pool.js');
const { MAX_TARBALL_SIZE, getMaxFileSize } = require('../shared/constants.js');
const { acquireRegistrySlot, releaseRegistrySlot, awaitRateToken: awaitRateTokenForWorker, signal429: signal429ForWorker } = require('../shared/http-limiter.js');
const { loadCachedIOCs } = require('../ioc/updater.js');
const { quickScan } = require('./quick-scan.js');
const { buildTrainingRecord } = require('../ml/feature-extractor.js');
const { floorSignals } = require('../scoring.js');
const { appendWorkerMem } = require('./worker-mem.js');
const { acquireHeavySlot, releaseHeavySlot, isHeavyScan, getHeavyLaneState, heavyWaitMaxMs, HEAVY_REQUEUE_MAX } = require('./heavy-lane.js');
const { isGovernorEnabled, classifyWeight, acquireMemoryTicket, releaseMemoryTicket, isFrozen: isGovernorFrozen, getGovernorState } = require('./memory-governor.js');
const { beginOp, endOp } = require('./event-loop-monitor.js');
const { appendRecord: appendTrainingRecord, relabelRecords } = require('../ml/jsonl-writer.js');

// From ./state.js
const {
  cacheTarball,
  updateScanStats,
  appendDetection,
  appendScanLedger,
  maybePersistDailyStats,
  appendTemporalDetection,
  tarballCacheKey,
  tarballCachePath,
  appendAlert,
  isDailyReportDue,
  MAX_DAILY_ALERTS,
  loadScanMemory,
  shouldSuppressByMemory,
  markSandboxed
} = require('./state.js');

// From ./classify.js
const {
  isSuspectClassification,
  hasHighConfidenceThreat,
  hasStealthObfuscationCompound,
  isSandboxEnabled,
  isCanaryEnabled,
  recordError,
  formatFindings,
  isFirstPublishHighRisk
} = require('./classify.js');

// From ./webhook.js
const {
  shouldSendWebhook,
  trySendWebhook,
  buildAlertData,
  persistAlert,
  sendBurstPreAlert,
  matchVersionedIOC,
  buildCanaryExfiltrationWebhookEmbed,
  getWebhookUrl,
  computeReputationFactor,
  triageRisk,
  sendDailyReport,
  alertedPackageRules
} = require('./webhook.js');

// From ./temporal.js
const {
  getTemporalMaxSeverity,
  tryTemporalAlert,
  tryTemporalAstAlert,
  isSafeLifecycleScript
} = require('./temporal.js');

// From ./ingestion.js
const { getNpmLatestTarball, getPyPITarballUrl, isPrereleaseVersion } = require('./ingestion.js');
const { setAside } = require('./pypi-release-retry.js');
const { isNotServed, triesOf, versionLimit } = require('./npm-release-retry.js');
const { QUIET } = require('./scan-buckets.js');
const { holdWorker, secondPass, wideRecord, countQuiet } = require('./pypi-wide.js');
const { createScanDocument, checksNotDone, isComplete, countIncomplete, countClean, countTooLarge } = require('./scan-document.js');
const { isTooLarge } = require('../shared/too-large.js');
const { checkRelease, withReason } = require('./release-change.js');
const { keptDocuments } = require('./kept-documents.js');
const { isTaken, scanOnce } = require('./scan-marks.js');
const { enqueueScan, dequeueScan, shouldPullNewest } = require('./scan-queue.js');
const { admitBurstExtra, isEstablishedPackage } = require('./burst-extras.js');

// From ./tarball-archive.js
const { archiveSuspectTarball, captureForEvaluation, getArchiveTgzMinScore } = require('./tarball-archive.js');

// From ./deferred-sandbox.js
const { enqueueDeferred, requeueIfLauncherBusy, recordedAlert } = require('./deferred-sandbox.js');
const { escalateIfNeeded } = require('./escalation.js');
const { isSandboxEcosystem } = require('./sandbox-eligibility.js');
const { noSandboxRoute } = require('./sandbox-route.js');

// --- Adaptive concurrency ---

const { BASE_CONCURRENCY, MIN_CONCURRENCY, MAX_CONCURRENCY } = require('./adaptive-concurrency.js');

// SCAN_CONCURRENCY kept as getter for backward compatibility (tests, logging)
let _targetConcurrency = BASE_CONCURRENCY;
let _dequeueSeq = 0; // shared monotonic cursor for fresh-first round-robin (Phase 2)
const SCAN_CONCURRENCY = BASE_CONCURRENCY; // legacy export — tests check this value
let _activeWorkers = 0;
const _workerPromises = new Set();
// Live static-scan Worker threads, mapped to the {name,version,ecosystem} of the scan they
// run — tracked so the daemon's EMERGENCY memory handler can terminate orphaned workers
// (each retains its isolate heap + parsed ASTs) AND name the in-flight scans it kills.
// Bounded by concurrency, so it stays tiny.
const _liveWorkers = new Map();

// Side-channel worker→main messages: anything that is not the scan's terminal
// 'result'/'error'. The dispatch in runScanInWorker NEVER settles the scan
// promise for these types — the handler it replaced called done() on EVERY
// message, so a single non-result message disarmed the static timeout, removed
// the worker from _liveWorkers (invisible to terminateAllWorkers) and left the
// scan pending until the outer 300s abort. Governors register here (phase A:
// 'rate-token-request'/'rate-429'). Handler signature: (worker, msg) => void.
const _workerMessageHandlers = new Map();
function registerWorkerMessageHandler(type, fn) {
  if (_workerMessageHandlers.has(type)) {
    // One handler per type: silently replacing a live handler killed every
    // token grant in-process when a test registered over 'rate-token-request'.
    console.warn(`[MONITOR] registerWorkerMessageHandler: OVERWRITING existing handler for '${type}'`);
  }
  _workerMessageHandlers.set(type, fn);
}
function unregisterWorkerMessageHandler(type) {
  // Inverse of registerWorkerMessageHandler — lets tests (and future governors)
  // remove their handler instead of leaking it into the process-global registry.
  return _workerMessageHandlers.delete(type);
}

// ─── Network-brain glue (governors phase A) ───
// Workers proxy token acquisition and 429 signals to the main thread so the
// whole process shares ONE budget + ONE backoff state per host. Stateless per
// worker by design: a grant racing a worker's death is a caught postMessage
// (one token lost, self-healing) — nothing to purge on 'exit'.
registerWorkerMessageHandler('rate-token-request', (worker, msg) => {
  awaitRateTokenForWorker(msg.host, { maxWaitMs: msg.maxWaitMs })
    .then(({ granted }) => {
      try {
        worker.postMessage({ type: granted ? 'rate-token-grant' : 'rate-token-denied', id: msg.id });
      } catch { /* worker already terminated — token self-heals at next refill */ }
    });
});
registerWorkerMessageHandler('rate-429', (worker, msg) => {
  signal429ForWorker(msg.host);
});

function getTargetConcurrency() { return _targetConcurrency; }
function setTargetConcurrency(n) { _targetConcurrency = Math.max(MIN_CONCURRENCY, Math.min(MAX_CONCURRENCY, n)); }
function getActiveWorkers() { return _activeWorkers; }

/**
 * Terminate every live static-scan Worker (best-effort). Returns the count.
 * Called by daemon.js handleMemoryPressure() at EMERGENCY — a wedged/slow worker
 * holds its isolate heap and parsed ASTs, part of the off-heap RSS leak.
 */
function terminateAllWorkers() {
  let n = 0;
  const dropped = [];
  for (const [w, item] of Array.from(_liveWorkers.entries())) {
    try {
      // Phase C: mark BEFORE terminate so the exit handler rejects with
      // code='SCAN_INTERRUPTED' — processQueueItem then ledgers 'interrupted'
      // and spills the item for a bounded re-scan instead of a terminal
      // scan_error (the killed scans of 2026-06-12 09:43 were never retried).
      w._muaddibInterrupted = true;
      w.terminate(); n++;
      if (item && item.name) dropped.push(`${item.name}@${item.version || '?'}`);
    } catch { /* already gone */ }
    _liveWorkers.delete(w);
  }
  if (dropped.length) {
    // The terminate rejects each scan's worker promise; that reject propagates to
    // scanPackage's catch, which ledgers it (outcome:'error', source scan_error) — so these
    // in-flight scans are NOT lost from the scan-ledger. This line names them for the operator.
    console.error(`[MONITOR] EMERGENCY worker-terminate killed ${dropped.length} in-flight scan(s): ${dropped.slice(0, 20).join(', ')}${dropped.length > 20 ? ` (+${dropped.length - 20} more)` : ''}`);
  }
  return n;
}
const SCAN_TIMEOUT_MS = 300_000; // 5 minutes per package (3 sandbox runs × 90s + static scan headroom)
const STATIC_SCAN_TIMEOUT_MS = 45_000; // 45s for static analysis only
const LARGE_PACKAGE_SIZE = 10 * 1024 * 1024; // 10MB
const RECENTLY_SCANNED_MAX = 50_000; // FIFO cap for the dedup Set (P0c — bounded resource)

// Event-loop-stall fix (2026-06-30): ALL archive extraction runs off the main
// thread via a persistent worker pool (src/shared/extract-pool.js). The previous
// OOM fix only offloaded archives > 4MB (spawn-per-call) and extracted everything
// smaller INLINE — but adm-zip extractAllTo is fully synchronous and slow on
// many-file trees regardless of size, so those inline extractions still wedged the
// loop for seconds-to-minutes (data/loop-stalls.jsonl: extract:prework up to 229s;
// a 2MB many-file package blocked 5s+), starving the RSS breaker / memory governor
// / EMERGENCY purge (all main-thread timers) → restart. The pool's reusable workers
// pay no per-package spawn cost, so there is no longer a reason to extract inline.
// MUADDIB_INLINE_EXTRACT_MB keeps a small inline escape hatch (default 0 = always
// pool). compressedSize is the on-disk tarball size (reliable, unlike registry
// unpackedSize metadata).
const INLINE_EXTRACT_MAX_BYTES = (parseInt(process.env.MUADDIB_INLINE_EXTRACT_MB, 10) || 0) * 1024 * 1024;

// Always returns a Promise so call sites uniformly `await`. Pool for anything above
// the (default 0) inline window; the tiny inline path stays available for operators.
// Resolves to the extraction report ({ dir, partial, ... }): a partial tar extraction is
// scanned, not dropped (partial-extraction evasion, 2026-11-14).
function extractGated(archivePath, destDir, compressedSize, ecosystem) {
  if (compressedSize > INLINE_EXTRACT_MAX_BYTES) {
    return extractInPool(archivePath, destDir, { detailed: true, ecosystem });
  }
  return Promise.resolve(extractArchiveDetailed(archivePath, destDir, { ecosystem }));
}

// First-publish sandbox: max pending sandbox items before deferring first-publish clean scans
// Prevents starving T1a sandbox capacity when many first-publish packages arrive at once
const FIRST_PUBLISH_SANDBOX_MAX_QUEUE = parseInt(process.env.MUADDIB_FIRST_PUBLISH_SANDBOX_MAX_QUEUE, 10) || 10;
const FIRST_PUBLISH_SANDBOX_ENABLED = process.env.MUADDIB_FIRST_PUBLISH_SANDBOX !== '0';

// Phase 2b: burst (Miasma) pre-alert. A burst = >= this many versions of ONE name in the
// recent-publish window (the TRUE uncapped count, selectMostRecentVersion.recentWindowCount).
// Default 10: detection is PER-NAME, so legit multi-PLATFORM publishers (different names,
// e.g. @opencode-ai/cli-*-* binaries) are never caught; legit same-name release days rarely
// reach 10; Miasma's 96-in-72s clears it easily. Per-name + deduped + non-scoring (Discord
// heads-up only, no FPR impact). Env-tunable up if a feed proves noisy.
const BURST_PREALERT_MIN_VERSIONS = (() => {
  const n = parseInt(process.env.MUADDIB_BURST_MIN_VERSIONS, 10);
  return Number.isFinite(n) && n >= 2 ? n : 10;
})();
// Burst ping throttle (FPR/notif audit 2026-06): name -> last burst-alert timestamp.
// Was a lifetime Set (dedup once per process), which both (a) silenced a genuine
// re-burst days later and (b) on a process that runs for weeks accumulated spam from
// every monorepo/CI nightly that re-bursts. Now a 24h-cooldown Map: one alert per
// package per day max. Bounded — cleared at the cap so it can never grow without limit.
const _burstAlerted = new Map();
const BURST_ALERTED_MAX = 20_000;
const BURST_ALERT_COOLDOWN_MS = 24 * 60 * 60 * 1000; // 24h

// Stage 3 — sandbox gate. Static-score threshold below which T1b/T2 packages
// are NOT sandboxed (static result alone is authoritative). Tightens the prior
// "T1b sandbox if score >= 25 or queue < 20" to remove low-signal sandbox runs
// that consume slots without producing actionable findings (the dominant cost
// in the queue-saturation diagnostic). Validated by axon-enterprise@1.0.0
// (static 52, sandbox confirmed 100) — gate >= 40 still catches it.
// T1a (high-confidence malice) bypasses this gate; it's mandatory.
// Override via env var to widen the gate (lower threshold) for a short
// rollback window without redeploying. Clamped to [0, 100].
function computeSandboxScoreThreshold(envValue) {
  const parsed = parseInt(envValue, 10);
  const value = Number.isFinite(parsed) ? parsed : 40;
  return Math.max(0, Math.min(100, value));
}
const SANDBOX_SCORE_THRESHOLD = computeSandboxScoreThreshold(process.env.MUADDIB_SANDBOX_SCORE_THRESHOLD);

// Tier-based sandbox gate, extracted pure so tests exercise THIS function and
// not a hand-maintained replica (audit 2026-07: sandbox-gate.test.js asserted
// on a local copy that nothing kept in lockstep with the inline condition).
// T1a: mandatory. T1b: score-gated. T2: score-gated AND queue must be short.
// Availability preconditions (isSandboxEnabled, sandboxAvailable, large-package
// skip) remain at the call site — they are environment, not tier policy.
function computeSandboxGate(tier, riskScore, queueLen, threshold) {
  return tier === '1a' ||
    (tier === '1b' && riskScore >= threshold) ||
    (tier === 2 && riskScore >= threshold && queueLen < 50);
}

// Post-sandbox label classifier, extracted pure from processQueueItem for the
// same reason (the RELABEL tests — including the @cloudbase/cloudbase-mcp
// regression — re-implemented this formula inline and protected nothing).
// Returns the stat/label decision; the caller performs the side effects.
//   'inconclusive_timeout'       sandbox timed out — keep original label
//   'relabel_blocked_hc'         sandbox clean BUT high-confidence malice types
//   'relabel_blocked_static'     sandbox clean BUT dormant or static score >= 70
//   'unconfirmed'                sandbox clean, low static → relabel to unconfirmed
//   'confirmed'                  sandbox found live behavior → confirm
//   'inconclusive_install_error' sandbox score > 0 with 0 findings (install error)
//   'suspect'                    no usable sandbox verdict — keep suspect
//   null                         static-clean package: nothing to classify
function classifySandboxOutcome({ staticClean, sandboxResult, hasHCThreats, isDormant, staticScore }) {
  if (staticClean) return null;
  if (sandboxResult && sandboxResult.inconclusive) return 'inconclusive_timeout';
  if (sandboxResult && sandboxResult.score === 0) {
    if (hasHCThreats) return 'relabel_blocked_hc';
    if (isDormant || staticScore >= 70) return 'relabel_blocked_static';
    return 'unconfirmed';
  }
  if (sandboxResult && sandboxResult.score > 0) {
    return (sandboxResult.findings && sandboxResult.findings.length > 0)
      ? 'confirmed'
      : 'inconclusive_install_error';
  }
  return 'suspect';
}

// --- Sandbox waste-cut (v2.11.6x): skip sandbox time that yields no new verdict ---
// Two skip paths, both detection-safe, applied BEFORE the tier sandbox decision:
//  (1) memory match — re-sandboxing a package whose static result is equivalent to a
//      remembered scan produces nothing the webhook wouldn't already memory-suppress.
//      The dominant waste source is restart-replay: recentlyScanned is in-memory (lost on
//      restart) but scan-memory persists 30d, so the changes-stream backlog gets
//      re-sandboxed then suppressed. We skip, but re-sandbox at most once per
//      SANDBOX_REVALIDATE_MS so runtime/canary coverage is retained on a slow cadence.
//  (2) native binary shard — platform-specific prebuilt packages (os/cpu constrained or
//      name like `*-linux-x64`) with trivial JS hang the sandbox install and always time
//      out INCONCLUSIVE. Same guard rails as the large-low-signal skip (queue.js ~768):
//      any lifecycle script, HIGH/CRITICAL finding, or temporal signal → sandbox runs.
const SANDBOX_REVALIDATE_MS = (() => {
  const v = parseInt(process.env.MUADDIB_SANDBOX_REVALIDATE_MS, 10);
  return Number.isFinite(v) && v >= 0 ? v : 7 * 24 * 60 * 60 * 1000; // default 7 days
})();
// npm platform-shard naming: <scope>/<pkg>-<os>-<arch>[-<libc/abi>] (esbuild/swc/turbo pattern).
const NATIVE_SHARD_NAME_RE = /-(linux|darwin|win32|freebsd|openbsd|android|sunos|aix)-(x64|arm64|arm|ia32|ppc64|s390x|riscv64|loong64|mips64el)(-(gnu|gnueabihf|musl|eabi|eabihf|msvc))?$/;
const LIFECYCLE_SCRIPT_KEYS = ['preinstall', 'install', 'postinstall', 'prepare', 'prepublish', 'prepublishOnly', 'preuninstall', 'uninstall', 'postuninstall'];
// A genuine prebuilt shard is a thin wrapper around a binary (index.js + index.d.ts at most).
// More JS than this means real logic → not a pure shard → don't skip.
const NATIVE_SHARD_MAX_JS_FILES = 3;

// --- Bundled tooling false-positive filter ---

const KNOWN_BUNDLED_FILES = ['yarn.js', 'webpack.js', 'terser.js', 'esbuild.js', 'polyfills.js'];
const KNOWN_BUNDLED_PATHS = ['_next/static/chunks/', '.next/static/chunks/'];

// --- ML feature extraction constants ---

const ML_EXCLUDED_DIRS = new Set(['node_modules', '.git', '.svn', 'vendor']);
const TEST_PATTERNS = /(?:^|\/)(?:test|tests|spec|specs|__tests__|__test__|__mocks__)\//i;
const TEST_FILE_PATTERN = /\.(?:test|spec)\.[jt]sx?$/i;

// --- Worker path ---

const SCAN_WORKER_PATH = path.join(__dirname, '..', 'scan-worker.js');

// --- Functions ---

function isBundledToolingOnly(threats) {
  if (threats.length === 0) return false;
  return threats.every(t => {
    if (!t.file) return false;
    const basename = path.basename(t.file);
    if (KNOWN_BUNDLED_FILES.includes(basename)) return true;
    const normalized = t.file.replace(/\\/g, '/');
    return KNOWN_BUNDLED_PATHS.some(p => normalized.includes(p));
  });
}

/**
 * Scan-ledger fields for calibrating the score floors against the reputation factor,
 * the mature-package cap and the severity reductions. Read-only; every field is
 * omitted when it does not apply, so most ledger lines are unchanged.
 *   repFactor / preRepScore: reputation factor applied and the score before it
 *   matureCapFrom:           score before the mature-package cap, when it applied
 *   hc:                      at least one HIGH/CRITICAL finding (webhook gate), written
 *                            when one of the adjustments above applied
 *   floor:                   floorSignals() of scoring.js, when a floor signal is present
 */
function ledgerFloorFields(result) {
  const out = {};
  const s = result && result.summary;
  if (!s) return out;
  const rep = typeof s.reputationFactor === 'number' && s.reputationFactor !== 1 && typeof s.preReputationScore === 'number';
  const mature = typeof s.matureCapFrom === 'number';
  if (rep) {
    out.repFactor = Math.round(s.reputationFactor * 1000) / 1000;
    out.preRepScore = s.preReputationScore;
  }
  if (mature) out.matureCapFrom = s.matureCapFrom;
  if (rep || mature) out.hc = (s.critical > 0 || s.high > 0);
  const floor = floorSignals(result.threats);
  if (floor) out.floor = floor;
  return out;
}

/**
 * Record the outcome of a scanned package: a JSONL training sample and the ledger line.
 * Called at each decision point in scanPackage() with the appropriate label.
 * Non-fatal: failures are logged but never crash the monitor, and a sample that
 * cannot be built does not cost the ledger line.
 *
 * @param {Object} result - scan result from run() (can be null for skipped packages)
 * @param {Object} params - { name, version, ecosystem, label, tier, registryMeta, unpackedSize, sandboxResult }
 */
function recordTrainingSample(result, params) {
  if (!result) return; // No scan result (size skip, tarball error) — nothing to record
  try {
    const record = buildTrainingRecord(result, {
      name: params.name,
      version: params.version,
      ecosystem: params.ecosystem,
      unpackedSize: params.unpackedSize || 0,
      registryMeta: params.registryMeta || {},
      npmRegistryMeta: params.npmRegistryMeta || null,
      fileCountTotal: params.fileCountTotal || 0,
      hasTests: params.hasTests || false,
      label: params.label || 'clean',
      tier: params.tier || null,
      sandboxResult: params.sandboxResult || null
    });
    // An incomplete scan proves nothing: it is not a clean sample.
    if (record.label !== 'clean' || isComplete(result)) appendTrainingRecord(record);
  } catch (err) {
    // Non-fatal: ML export must never crash the monitor
    console.error(`[ML] Failed to record training sample for ${params.name}: ${err.message}`);
  }
  try {
    // Phase 0a: per-scan coverage ledger — record this terminal outcome (best-effort;
    // appendScanLedger swallows its own write errors and never throws).
    appendScanLedger({
      name: params.name,
      version: params.version,
      ecosystem: params.ecosystem,
      outcome: params.label || 'clean',
      score: (result.summary && typeof result.summary.riskScore === 'number') ? result.summary.riskScore : null,
      tier: params.tier,
      maxSeverity: result.summary ? result.summary.riskLevel : null,
      analysisStatus: result._identityIssue ? 'INCONCLUSIVE' : (result.summary ? result.summary.analysisStatus : undefined),
      identity: result._identityIssue,
      notDone: result._notDone,
      wide: params.wide,
      ...(params.label === 'suspect' && { alertReason: result._alertReason, alertAlone: result._alertAlone, alert: params.alert }),
      types: [...new Set((result.threats || []).map(t => t.type))],
      sandbox: result._sandboxRan ? 'run' : 'none',
      source: 'scan',
      // AUDIT-A1: stamped on `result` in scanPackage (single source of truth)
      firstPublish: !!(result && result._firstPublish),
      staticMs: result ? result._staticMs : undefined,
      ...ledgerFloorFields(result)
    });
  } catch (err) {
    console.error(`[MONITOR] Failed to record the scan of ${params.name}: ${err.message}`);
  }
}

/**
 * Count total JS files and detect test presence in an extracted package dir.
 * Depth-limited (max 5 levels) to avoid traversal bombs.
 * @param {string} dir - extracted package directory
 * @returns {{ fileCountTotal: number, hasTests: boolean }}
 */
function countPackageFiles(dir) {
  let fileCountTotal = 0;
  let hasTests = false;

  function walk(current, depth) {
    if (depth > 5) return;
    let entries;
    try { entries = fs.readdirSync(current, { withFileTypes: true }); } catch { return; }
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (ML_EXCLUDED_DIRS.has(entry.name)) continue;
        const rel = path.relative(dir, path.join(current, entry.name));
        if (TEST_PATTERNS.test(rel + '/')) hasTests = true;
        walk(path.join(current, entry.name), depth + 1);
      } else if (entry.isFile() && /\.[jt]sx?$/.test(entry.name)) {
        fileCountTotal++;
        if (TEST_FILE_PATTERN.test(entry.name)) hasTests = true;
      }
    }
  }

  walk(dir, 0);
  return { fileCountTotal, hasTests };
}

// C2 heavy-lane measurement bounds. Distinct from countPackageFiles (whose
// depth cap of 5 is an ML-feature contract — do not touch it).
const JS_WEIGHT_MAX_DEPTH = 8;
const JS_WEIGHT_MAX_FILES = 2000;
const JS_WEIGHT_FILE_PATTERN = /\.(?:[cm]?js|[jt]sx?)$/i;
// Minified JS expands SUPER-linearly in the worker (live counter-examples
// from the 16:18 rollout, 2026-06-11: powerlines = 517KB JS of which 449KB
// minified → 1151MB heap, ~2300×; @lethevimlet/sshift = ~1.9MB minified →
// 1.38GB — both sailed under the raw-bytes threshold as 'light'). Plain
// source stays roughly linear (the 12MB-heap mode of the bimodal
// distribution). So minified bytes count ×12 toward the heavy threshold —
// ≥~256KB of minified JS crosses the 3MiB default. Detection: average line
// length over the first 4KB; plain code sits at 40-120 chars, minified
// bundles at 800+ (often a single line). 250 splits cleanly even when a
// license header pads the probe window.
const JS_MINIFIED_WEIGHT = 12;
const JS_MINIFIED_AVG_LINE = 250;
// 64KB, not 4KB: bike4mind sailed under the 4KB probe (a license/banner header
// padded the window; the minified body started later) → mis-classified light →
// 890MB heap. Probe a 64KB window from ~2KB in to skip any header and still
// never load a 30MB file. Cheap (one readSync) at JS_WEIGHT_MAX_FILES files.
const JS_MINIFIED_PROBE_OFFSET = 2048;
const JS_MINIFIED_PROBE_BYTES = 64 * 1024;

/** Probe a 64KB window of a file (never loads the rest) for minification. */
function probeIsMinified(filePath, size) {
  let fd = null;
  try {
    fd = fs.openSync(filePath, 'r');
    const offset = size > JS_MINIFIED_PROBE_OFFSET + JS_MINIFIED_PROBE_BYTES ? JS_MINIFIED_PROBE_OFFSET : 0;
    const buf = Buffer.alloc(JS_MINIFIED_PROBE_BYTES);
    const n = fs.readSync(fd, buf, 0, JS_MINIFIED_PROBE_BYTES, offset);
    if (n <= 0) return false;
    const head = buf.toString('utf8', 0, n);
    return (head.length / head.split('\n').length) > JS_MINIFIED_AVG_LINE;
  } catch {
    return false;
  } finally {
    if (fd !== null) { try { fs.closeSync(fd); } catch { /* best-effort */ } }
  }
}

/**
 * Measure how much parsable JS a package carries — the heavy-lane
 * classification signal. The per-worker isolate heap is driven by the SUM of
 * AST-parsed JS bytes (executor.js skips files > getMaxFileSize()
 * individually, but the AST cache accumulates across files), so we sum the
 * on-disk sizes of parsable JS files, skipping the ones the executor will
 * skip anyway. NEVER use meta.unpackedSize for this — it is absent for PyPI
 * and part of npm (the `|| 0` hole that lets giant bundles bypass the C1
 * size-cap in the first place).
 *
 * Bounded walk; an overflow (depth/file caps) returns truncated:true, which
 * isHeavyScan classifies heavy by default.
 *
 * weightedJsBytes = plain bytes + JS_MINIFIED_WEIGHT × minified bytes — the
 * value isHeavyScan compares against the threshold (raw bytes alone missed
 * the minified explosions, see JS_MINIFIED_WEIGHT above).
 *
 * `oversize` (any single JS file > getMaxFileSize) forces heavy: the AST
 * executor skips such files, but the content scanners (entropy/hash/
 * ioc-strings/deobfuscate) still readFileSync the whole thing — omnius
 * (a 30MB dist/index.js, 39KB of other JS) blew a 'light' worker to 1347MB.
 * So an oversize JS file is the STRONGEST heavy signal, not something to skip.
 *
 * @param {string} dir - extracted package directory
 * @returns {{ totalJsBytes: number, minifiedJsBytes: number, weightedJsBytes: number, maxJsFileBytes: number, oversize: boolean, truncated: boolean }}
 */
function measureJsWeight(dir) {
  let totalJsBytes = 0;
  let minifiedJsBytes = 0;
  let maxJsFileBytes = 0;
  let oversize = false;
  let seen = 0;
  let truncated = false;
  const perFileCap = getMaxFileSize();

  function walk(current, depth) {
    if (truncated) return;
    if (depth > JS_WEIGHT_MAX_DEPTH) { truncated = true; return; }
    let entries;
    try { entries = fs.readdirSync(current, { withFileTypes: true }); } catch { return; }
    for (const entry of entries) {
      if (truncated) return;
      if (entry.isDirectory()) {
        if (ML_EXCLUDED_DIRS.has(entry.name)) continue;
        walk(path.join(current, entry.name), depth + 1);
      } else if (entry.isFile() && JS_WEIGHT_FILE_PATTERN.test(entry.name)) {
        if (++seen > JS_WEIGHT_MAX_FILES) { truncated = true; return; }
        const filePath = path.join(current, entry.name);
        let size;
        try { size = fs.statSync(filePath).size; } catch { continue; }
        if (size > maxJsFileBytes) maxJsFileBytes = size;
        if (size > perFileCap) {
          // The AST skips it, but content scanners load it whole → heap blow-up.
          oversize = true;
          continue;
        }
        totalJsBytes += size;
        if (probeIsMinified(filePath, size)) minifiedJsBytes += size;
      }
    }
  }

  walk(dir, 0);
  const weightedJsBytes = (totalJsBytes - minifiedJsBytes) + JS_MINIFIED_WEIGHT * minifiedJsBytes;
  return { totalJsBytes, minifiedJsBytes, weightedJsBytes, maxJsFileBytes, oversize, truncated };
}

/**
 * Pure classifier: is this a prebuilt native-binary platform shard (the kind that
 * hangs the sandbox install and always times out INCONCLUSIVE)? No I/O — the parsed
 * package.json manifest is passed in so this is unit-testable. Mirrors the extracted
 * pure helpers computeWorkersToSpawn / computeTarget.
 *
 * A package is a shard when it declares a platform constraint (npm `os`/`cpu`) OR its
 * name matches the `*-<os>-<arch>` convention, AND it carries only a trivial amount of
 * JS (a real shard is a thin wrapper around a binary). hasLifecycleScripts is returned
 * separately so the caller can keep sandboxing shards that DO run install hooks — the
 * actual supply-chain vector.
 *
 * @param {string} name - Package name
 * @param {number} fileCountTotal - JS/TS file count from countPackageFiles
 * @param {Object|null} manifest - Parsed package.json (or null if unreadable)
 * @returns {{ isShard: boolean, hasLifecycleScripts: boolean }}
 */
function classifyNativeShard(name, fileCountTotal, manifest) {
  const m = manifest || {};
  const scripts = (m.scripts && typeof m.scripts === 'object') ? m.scripts : {};
  const hasLifecycleScripts = LIFECYCLE_SCRIPT_KEYS.some(
    k => typeof scripts[k] === 'string' && scripts[k].trim().length > 0
  );
  const platformConstrained =
    (Array.isArray(m.os) && m.os.length > 0) ||
    (Array.isArray(m.cpu) && m.cpu.length > 0);
  const nameMatches = NATIVE_SHARD_NAME_RE.test(name || '');
  const lowJs = (fileCountTotal || 0) <= NATIVE_SHARD_MAX_JS_FILES;
  return { isShard: (platformConstrained || nameMatches) && lowJs, hasLifecycleScripts };
}

/**
 * Pure decision: should the sandbox be skipped entirely for this package, BEFORE the
 * tier-level run/defer/gate logic? Returns the skip descriptor or null. No I/O — every
 * input is precomputed, so this is unit-testable without launching a real sandbox.
 *
 * Both skip paths are detection-safe:
 *  - skip-memory: only when shouldSuppressByMemory already holds (the webhook would be
 *    suppressed anyway → the sandbox produces nothing actionable) AND we re-sandboxed
 *    this package within revalidateMs. A memory match that is stale (or never sandboxed)
 *    falls through to run, so canary coverage is revalidated on the revalidateMs cadence.
 *    New threat types / new HC types / score shift / IOC match all make memorySuppress
 *    false upstream → never skipped.
 *  - skip-native: only a native binary shard with NO lifecycle script, NO HIGH/CRITICAL
 *    finding and NO temporal signal — same guard rails as the large-low-signal skip.
 *
 * @param {Object} ctx
 * @param {boolean} ctx.memorySuppress - shouldSuppressByMemory(name, result).suppress
 * @param {number} [ctx.lastSandboxAt] - last real sandbox timestamp from scan memory
 * @param {number} ctx.now - current time (ms)
 * @param {number} ctx.revalidateMs - SANDBOX_REVALIDATE_MS
 * @param {boolean} ctx.isNativeShard
 * @param {boolean} ctx.hasLifecycleScripts
 * @param {boolean} ctx.hasHighOrCritical
 * @param {boolean} ctx.hasTemporal
 * @returns {{ action: 'skip-memory'|'skip-native', reason: string } | null}
 */
function shouldSkipSandbox(ctx) {
  const {
    memorySuppress, lastSandboxAt, now, revalidateMs,
    isNativeShard, hasLifecycleScripts, hasHighOrCritical, hasTemporal
  } = ctx;

  // (1) Memory match — skip only if we sandboxed it recently (else revalidate).
  if (memorySuppress) {
    const sandboxedRecently =
      typeof lastSandboxAt === 'number' && (now - lastSandboxAt) < revalidateMs;
    if (sandboxedRecently) {
      const days = ((now - lastSandboxAt) / 86_400_000).toFixed(1);
      return { action: 'skip-memory', reason: `memory match, last sandbox ${days}d ago` };
    }
    // fall through — stale/never-sandboxed memory match revalidates via the normal path
  }

  // (2) Native binary shard — same guard rails as the large-low-signal skip.
  if (isNativeShard && !hasLifecycleScripts && !hasHighOrCritical && !hasTemporal) {
    return { action: 'skip-native', reason: 'native binary shard, no lifecycle' };
  }

  return null;
}

/**
 * Run the static scan in a Worker thread with a hard timeout.
 * worker.terminate() calls V8::TerminateExecution which can interrupt
 * synchronous code (unlike Promise.race + setTimeout on sync code).
 *
 * @param {string} extractedDir - Path to extracted package
 * @param {number} timeoutMs - Timeout in milliseconds
 * @param {object} [scanContext] - Monitor-side context spread into pipeline options.
 *   Required by opt-in scanners (e.g. trusted-dep-diff) that need name/version/ecosystem
 *   and a monitorMode flag to perform registry queries.
 * @returns {Promise<object>} Scan result (same shape as run(_, {_capture:true}))
 */
function runScanInWorker(extractedDir, timeoutMs, scanContext = null, signal = null, held = null) {
  return new Promise((resolve, reject) => {
    const workerOpts = {
      // rateBrain: opts the worker's http-limiter into proxy mode (tokens and
      // 429s flow through the main-thread brain). ONLY scan workers get this —
      // any other Worker keeps a local bucket and can never hang on a missing brain.
      workerData: { extractedDir, scanContext: scanContext || {}, rateBrain: true, ...(held && { keep: true }) }
    };
    // Per-worker V8 memory limits (OOM durable fix): the 2026-06 RSS spikes
    // (8.2-8.8GB with heap ~550MB) are off-heap allocations inside scan workers —
    // one pathological package could blow the WHOLE process toward the EMERGENCY
    // breaker (queue purge + worker kills). With a per-worker cap, that package
    // OOMs ITS worker only: ERR_WORKER_OUT_OF_MEMORY → rejected → ledgered
    // `worker_oom` (never counted clean) while the daemon and its siblings keep
    // running. This is also what allows raising MUADDIB_SCAN_CONCURRENCY back
    // up (it was clamped 12-16 → 8 on 2026-06-08 as the OOM mitigation).
    // OFF unless MUADDIB_WORKER_MAX_OLD_MB is set (staged rollout; suggested 1024).
    const maxOldMb = parseInt(globalThis.process.env.MUADDIB_WORKER_MAX_OLD_MB, 10);
    if (Number.isFinite(maxOldMb) && maxOldMb > 0) {
      const maxYoungMb = parseInt(globalThis.process.env.MUADDIB_WORKER_MAX_YOUNG_MB, 10);
      workerOpts.resourceLimits = {
        maxOldGenerationSizeMb: maxOldMb,
        maxYoungGenerationSizeMb: Number.isFinite(maxYoungMb) && maxYoungMb > 0 ? maxYoungMb : 128,
        codeRangeSizeMb: 64,
        stackSizeMb: 8
      };
    }
    // MUADDIB_SCAN_WORKER_PATH: test seam (read at call time, same spirit as
    // MUADDIB_SPILL_FILE) — lets the message-dispatch tests spawn a stub worker
    // that emits side-channel message types the real scan-worker never sends.
    const worker = new Worker(process.env.MUADDIB_SCAN_WORKER_PATH || SCAN_WORKER_PATH, workerOpts);
    const _sc = scanContext || {};
    _liveWorkers.set(worker, { name: _sc.name, version: _sc.version, ecosystem: _sc.ecosystem });

    // Off-heap attribution (worker-mem.jsonl, gated MUADDIB_WORKER_MEM=1):
    // process RSS around each worker's lifetime. tid captured now — after
    // 'exit' worker.threadId becomes -1.
    const _wmTid = worker.threadId;
    const _wmSpawnedAt = Date.now();
    appendWorkerMem({
      ev: 'spawn', tid: _wmTid,
      name: _sc.name, version: _sc.version, ecosystem: _sc.ecosystem,
      lane: _sc._lane, jsBytes: _sc._jsBytes, jsMin: _sc._jsMin,
      rss: process.memoryUsage().rss
    });

    let settled = false;
    let timer = null;
    const done = (fn) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (signal) { try { signal.removeEventListener('abort', onAbort); } catch { /* not added */ } }
      _liveWorkers.delete(worker);
      fn();
    };

    // Outer-timeout abort (processQueueItem's SCAN_TIMEOUT_MS): terminate the worker
    // so a static scan that outlives the whole-package budget cannot keep its isolate
    // (heap + ASTs) alive in the background.
    const onAbort = () => done(() => {
      worker.terminate().finally(() => reject(new Error('Static scan aborted (outer timeout — worker terminated)')));
    });

    timer = setTimeout(() => done(() => {
      worker.terminate()
        .then(() => reject(new Error(`Static scan timeout after ${timeoutMs / 1000}s (worker terminated)`)))
        .catch(() => reject(new Error(`Static scan timeout after ${timeoutMs / 1000}s (worker terminate failed)`)));
    }), timeoutMs);

    if (signal) {
      if (signal.aborted) onAbort();
      else signal.addEventListener('abort', onAbort, { once: true });
    }

    worker.on('message', (msg) => {
      // Terminal types settle the scan promise. Every other type is a
      // side-channel message dispatched to its registered handler WITHOUT
      // touching done() — calling done() here for non-terminal messages would
      // disarm the static timeout, hide the worker from terminateAllWorkers
      // and leave the scan pending until the outer abort (the trap this
      // dispatch replaced). Unknown types are deliberately ignored.
      if (!msg || typeof msg.type !== 'string') return;
      if (msg.type === 'result') {
        done(() => {
          // Kept for a second pass (pypi-wide.js): still a live worker, until it exits.
          if (held) { _liveWorkers.set(worker, { name: _sc.name, version: _sc.version, ecosystem: _sc.ecosystem }); held.take(worker); }
          resolve(msg.data);
        });
        return;
      }
      if (msg.type === 'error') { done(() => reject(new Error(msg.message))); return; }
      const handler = _workerMessageHandlers.get(msg.type);
      if (handler) {
        try { handler(worker, msg); } catch { /* a side-channel handler must never break the scan */ }
      }
    });

    worker.on('error', (err) => done(() => reject(err)));

    worker.on('exit', (code) => {
      _liveWorkers.delete(worker);
      // 'exit' fires exactly once per worker (even after terminate/error), so
      // it is the one reliable place to close the spawn/exit RSS pair.
      appendWorkerMem({
        ev: 'exit', tid: _wmTid,
        name: _sc.name, version: _sc.version, code,
        durMs: Date.now() - _wmSpawnedAt,
        rss: process.memoryUsage().rss
      });
      done(() => {
        if (code !== 0) {
          const e = new Error(worker._muaddibInterrupted
            ? 'Scan interrupted (EMERGENCY worker terminate)'
            : `Worker exited with code ${code}`);
          if (worker._muaddibInterrupted) e.code = 'SCAN_INTERRUPTED';
          reject(e);
        }
      });
    });
  });
}

// --- Package scanning ---

/**
 * Registry metadata handed to the scan worker, with `registry_version`: the
 * version named by the registry feed for this queue item. The scanned
 * package.json version is set by the publisher; this one is not. Returns a
 * copy (the metadata object may be shared by the registry cache); null stays null.
 */
function workerRegistryMeta(meta, version) {
  if (!meta || typeof meta !== 'object') return meta;
  if (typeof version !== 'string' || version === '') return meta;
  return { ...meta, registry_version: version };
}

async function scanPackage(name, version, ecosystem, tarballUrl, registryMeta, stats, dailyAlerts, recentlyScanned, downloadsCache, scanQueue, sandboxAvailable, signal = null, document = null) {
  // The sandbox runs npm packages only (sandbox-eligibility.js): every sandbox path below
  // (immediate, deferred, first publish) is gated by sandboxAvailable.
  sandboxAvailable = sandboxAvailable && isSandboxEcosystem(ecosystem);
  const startTime = Date.now();
  const tmpBase = path.join(os.tmpdir(), 'muaddib-monitor');
  if (!fs.existsSync(tmpBase)) fs.mkdirSync(tmpBase, { recursive: true });
  const tmpDir = fs.mkdtempSync(path.join(tmpBase, `${sanitizePackageName(name)}-`));
  const meta = registryMeta || {};
  const cacheTrigger = meta._cacheTrigger || null;
  // Evaluation capture (lot 7), decided in the finally below while the tarball is
  // still on disk: the downloaded tarball, the static score, and whether the
  // suspect archive already keeps this .tgz.
  const evalCapture = { tgzPath: null, score: null, suspectKeepsTarball: false };

  try {
    // Pre-download size check: reject packages known to exceed MAX_TARBALL_SIZE
    // from registry metadata, without wasting a download + 300s timeout.
    // unpackedSize is available from getNpmLatestTarball() after lazy resolution.
    const metaSize = meta.unpackedSize || 0;
    if (metaSize > MAX_TARBALL_SIZE) {
      console.log(`[MONITOR] SIZE_REJECT: ${name}@${version} — metadata size ${(metaSize / 1024 / 1024).toFixed(1)}MB exceeds ${(MAX_TARBALL_SIZE / 1024 / 1024).toFixed(0)}MB limit (skipped without download)`);
      stats.scanned++;
      stats.totalTimeMs += Date.now() - startTime;
      return countTooLarge({ name, version, ecosystem }, stats, updateScanStats);
    }

    // Pick the local filename extension from the URL so adm-zip / tar both
    // read the magic correctly. PyPI wheels arrive as .whl, npm tarballs as
    // .tgz, sdists as .tar.gz. Anything else falls through to .tar.gz
    // (ingestion now returns null for unsupported types, so this branch is
    // a defensive default rather than a real fallback).
    const urlLower = (tarballUrl || '').toLowerCase();
    const isWheel = urlLower.endsWith('.whl') || urlLower.endsWith('.zip');
    const archiveExt = isWheel ? '.whl' : '.tar.gz';
    const tgzPath = path.join(tmpDir, `package${archiveExt}`);
    if (isWheel && ecosystem === 'pypi') {
      stats.pypiWheelsScanned = (stats.pypiWheelsScanned || 0) + 1;
    }

    // Layer 3: Check tarball cache before downloading
    const cacheKey = tarballCacheKey(name, version, ecosystem);
    const cachedPath = tarballCachePath(cacheKey);
    let usedCache = false;

    if (version && fs.existsSync(cachedPath)) {
      try {
        fs.copyFileSync(cachedPath, tgzPath);
        // Verify the private copy, including on hits from the prefetcher.
        await verifyBytes(tgzPath, meta.integrity);
        usedCache = true;
        console.log(`[MONITOR] TARBALL CACHE HIT: ${name}@${version}`);
        stats.tarballCacheHits = (stats.tarballCacheHits || 0) + 1;
      } catch (err) {
        console.warn(`[MONITOR] TARBALL CACHE: read failed for ${name}@${version}: ${err.message}`);
      }
    }

    if (!usedCache) {
      await acquireRegistrySlot();
      try {
        await downloadToFile(tarballUrl, tgzPath);
      } catch (err) {
        if (ecosystem === 'npm' && isNotServed(err)) err.code = 'RELEASE_NOT_SERVED';
        throw err;
      } finally {
        releaseRegistrySlot();
      }
    }
    if (meta.onReceived) meta.onReceived();

    // Check downloaded size
    const fileSize = fs.statSync(tgzPath).size;
    if (fileSize > MAX_TARBALL_SIZE) {
      console.log(`[MONITOR] SKIP: ${name}@${version} — tarball too large (${(fileSize / 1024 / 1024).toFixed(1)}MB)`);
      stats.scanned++;
      stats.totalTimeMs += Date.now() - startTime;
      return countTooLarge({ name, version, ecosystem }, stats, updateScanStats);
    }
    // The publisher controls the archive, so an identity failure never stops the scan:
    // it is recorded, findings are kept, and the release cannot end up CLEAN.
    let identityIssue = null;
    let bytesVerified = usedCache;
    const flagIdentity = err => {
      if (err?.code !== 'ARTIFACT_IDENTITY') throw err;
      identityIssue = identityIssue || err.reason;
      console.warn(`[MONITOR] artifact_unverified package=${name}@${version} reason=${err.reason}`);
    };
    if (!usedCache) {
      try { await verifyBytes(tgzPath, meta.integrity); bytesVerified = true; } catch (err) { flagIdentity(err); }
    }
    const checkIdentity = dir => {
      try { verifyManifest(dir, ecosystem, name, version); } catch (err) { flagIdentity(err); }
      // Unverified bytes are scanned but never stored under this release's name.
      if (!bytesVerified) return;
      evalCapture.tgzPath = tgzPath;
      if (!usedCache && cacheTrigger) {
        try {
          cacheTarball(name, version, tgzPath, cacheTrigger.reason, cacheTrigger.retentionDays, ecosystem);
        } catch (err) {
          console.warn(`[MONITOR] TARBALL CACHE: write failed for ${name}@${version}: ${err.message}`);
        }
      }
    };

    // C1: Size cap — skip full scan for large packages (>10MB unpacked).
    // Malware payloads are tiny (<1MB); 10MB has 10x safety margin.
    // Quick scan: extract + check package.json + shell scripts for lifecycle threats.
    const unpackedSize = meta.unpackedSize || 0;
    let extractedDir = null;
    let extractReport = null;

    if (unpackedSize > LARGE_PACKAGE_SIZE || meta.fastTrack) {
      // Exception 1: IOC match — always full scan
      let isKnownIOC = false;
      try {
        const iocs = loadCachedIOCs();
        isKnownIOC = (iocs.wildcardPackages && iocs.wildcardPackages.has(name)) ||
                     !!matchVersionedIOC(iocs, name, version);
      } catch { /* IOC load failure — proceed with size cap */ }

      if (isKnownIOC) {
        console.log(`[MONITOR] SIZE CAP BYPASS (IOC): ${name}@${version} (${(unpackedSize / 1024 / 1024).toFixed(1)}MB — known IOC)`);
      } else {
        // Exception 2: Quick scan — extract and check package.json + shell scripts.
        // Validates actual tarball contents (not just registry metadata).
        let bypassQuickScan = false;
        try {
          const _crumb = beginOp('extract:quickscan', { name, version, unpackedSizeMb: Math.round(unpackedSize / 1024 / 1024) });
          try { extractReport = await extractGated(tgzPath, tmpDir, fileSize, ecosystem); } finally { endOp(_crumb); }
          extractedDir = extractReport.dir;
          checkIdentity(extractedDir);

          const quick = await quickScan(extractedDir);
          // A hostile archive member (HIGH) forces the full scan below.
          const quickThreats = [...quick.threats, ...extractionFindings(extractReport)];

          bypassQuickScan = identityIssue !== null || quick.incomplete.length > 0 || quickThreats.some(t =>
            t.severity === 'CRITICAL' || t.severity === 'HIGH'
          );

          if (bypassQuickScan) {
            console.log(`[MONITOR] SIZE CAP BYPASS (quick scan): ${name}@${version} (${(unpackedSize / 1024 / 1024).toFixed(1)}MB — ${quickThreats.length} findings)`);
          } else {
            console.log(`[MONITOR] SIZE_SKIP: ${name}@${version} — large package (${(unpackedSize / 1024 / 1024).toFixed(1)}MB, quick scan clean)`);
            stats.scanned++;
            stats.totalTimeMs += Date.now() - startTime;
            countIncomplete(stats, updateScanStats);
            appendScanLedger({ name, version, ecosystem, outcome: 'size_skip', score: 0, source: 'size_skip_quick_clean' });
            return;
          }
        } catch (err) {
          if (!extractedDir) throw err;
          // Extract/quick scan failed — fallback to registry metadata check
          extractedDir = null;
          extractReport = null;
          const scripts = meta.registryScripts || {};
          const DANGEROUS_LIFECYCLE = ['preinstall', 'install', 'postinstall'];
          const hasSuspiciousLifecycle = identityIssue !== null || DANGEROUS_LIFECYCLE.some(hook => {
            const val = scripts[hook];
            return val && !isSafeLifecycleScript(val);
          });

          if (hasSuspiciousLifecycle) {
            console.log(`[MONITOR] SIZE CAP BYPASS (lifecycle fallback): ${name}@${version} (${(unpackedSize / 1024 / 1024).toFixed(1)}MB)`);
          } else {
            console.log(`[MONITOR] SIZE_SKIP: ${name}@${version} — large package (${(unpackedSize / 1024 / 1024).toFixed(1)}MB, extract failed)`);
            stats.scanned++;
            stats.totalTimeMs += Date.now() - startTime;
            countIncomplete(stats, updateScanStats);
            appendScanLedger({ name, version, ecosystem, outcome: 'size_skip', score: 0, source: 'size_skip_extract_failed' });
            return;
          }
        }
      }
    }

    if (!extractedDir) {
      const _crumb = beginOp('extract:prework', { name, version, unpackedSizeMb: Math.round((meta.unpackedSize || 0) / 1024 / 1024) });
      try { extractReport = await extractGated(tgzPath, tmpDir, fileSize, ecosystem); } finally { endOp(_crumb); }
      extractedDir = extractReport.dir;
      checkIdentity(extractedDir);
    }
    if (extractReport && extractReport.partial) {
      if (extractReport.damaged) meta.onDamaged?.(extractReport.damaged);
      const hostile = (extractReport.hostileMembers || []).length;
      console.log(`[MONITOR] EXTRACT_PARTIAL: ${name}@${version} - tar refused part of the archive, scanning the extracted members (${hostile} hostile member(s))`);
    }

    // ML Phase 2a: Count JS files and detect test presence for enriched features
    const { fileCountTotal, hasTests } = countPackageFiles(extractedDir);

    // C2 heavy-lane classification (see heavy-lane.js header): measured on
    // disk, after extraction — registry metadata is not trustworthy here.
    // Measurement failure falls back to the compressed tarball size
    // (conservative: never silently far under the real JS weight).
    let jsWeight;
    try {
      jsWeight = measureJsWeight(extractedDir);
    } catch {
      jsWeight = { totalJsBytes: fileSize, maxJsFileBytes: 0, truncated: false };
    }
    const lane = isHeavyScan(jsWeight) ? 'heavy' : 'light';

    // Hoisted before the worker spawn (per-worker 429-storm fix): fetch the npm
    // registry metadata ONCE on the main thread. The shared http-limiter coordinates
    // it and the temporal cache is warm (npm-registry.js reads it first), so only
    // weekly_downloads + author hit the network. Passed to the worker via scanContext
    // so the worker's processor consumes it instead of re-fetching on its OWN module-
    // level limiter — N worker_threads = N uncoordinated limiters → ~Nx npm throughput
    // → 429 bursts. Also reused below (ML / first-publish / training records /
    // reputation) — previously this was a SECOND main-side fetch after the worker.
    let npmRegistryMeta = null;
    if (ecosystem === 'npm') {
      try {
        const { getPackageMetadata } = require('../scanner/npm-registry.js');
        npmRegistryMeta = await (document ? document.metadata(version) : getPackageMetadata(name));
      } catch (err) {
        console.error(`[ML] npm registry fetch failed for ${name}: ${err.message}`);
      }
    }

    // C2 heavy-lane: serialize the memory-heavy scans. Acquired AFTER the
    // registry fetch above (never hold the slot during network I/O); released
    // in the finally right after the static scan — the slot covers ONLY the
    // worker's lifetime (≤ STATIC_SCAN_TIMEOUT_MS), not the sandbox (which
    // has its own semaphore and runs outside the daemon's heap).
    let heavySlotHeld = false;
    let memTicket = null;
    if (isGovernorEnabled()) {
      // Phase B: the memory governor REPLACES the heavy lane at admission —
      // a heavy is simply a big ticket (2 heavies ≈ the whole heavy budget,
      // which reproduces HEAVY_SCAN_MAX=2 by arithmetic instead of by a
      // dedicated semaphore) and the aggregate of mediums is bounded too
      // (the 09:43 ATO-burst shape: 12 sub-threshold scans = 8GB off-heap).
      const t = classifyWeight(jsWeight);
      if (t.cls === 'heavy') stats.heavyScans = (stats.heavyScans || 0) + 1;
      const gov = getGovernorState();
      if (t.cls !== 'light' && (gov.frozen || gov.waiting > 0)) {
        stats.ticketWaits = (stats.ticketWaits || 0) + 1;
        console.log(`[MONITOR] MEM_GOVERNOR: ${name}@${version} waiting for a ${t.cls} ticket (${t.mb}MB; outstanding=${gov.outstandingMb}MB/${gov.budgetMb}MB, frozen=${gov.frozen})`);
      }
      // Same requeue contract as the heavy lane: bounded waits, final pass
      // unbounded (abort-aware only) so an item cannot loop forever.
      const lastPass = (meta._heavyRetries || 0) >= HEAVY_REQUEUE_MAX;
      const waitStart = Date.now();
      memTicket = await acquireMemoryTicket(t.cls, { signal, maxWaitMs: lastPass ? 0 : heavyWaitMaxMs() });
      stats.ticketWaitMsTotal = (stats.ticketWaitMsTotal || 0) + (Date.now() - waitStart);
    } else if (lane === 'heavy') {
      stats.heavyScans = (stats.heavyScans || 0) + 1;
      const laneState = getHeavyLaneState();
      if (laneState.max > 0 && laneState.active >= laneState.max) {
        stats.heavyLaneWaits = (stats.heavyLaneWaits || 0) + 1;
        console.log(`[MONITOR] HEAVY_LANE: ${name}@${version} waiting for a slot (${(jsWeight.totalJsBytes / 1024 / 1024).toFixed(1)}MB JS, active=${laneState.active}, waiting=${laneState.waiting})`);
      }
      // After HEAVY_REQUEUE_MAX requeues the final pass waits unbounded
      // (abort-aware only, still under the outer SCAN_TIMEOUT_MS) so an item
      // cannot loop in the queue forever.
      const lastPass = (meta._heavyRetries || 0) >= HEAVY_REQUEUE_MAX;
      const waitStart = Date.now();
      heavySlotHeld = await acquireHeavySlot({ signal, maxWaitMs: lastPass ? 0 : heavyWaitMaxMs() });
      stats.heavyLaneWaitMsTotal = (stats.heavyLaneWaitMsTotal || 0) + (Date.now() - waitStart);
    }

    let result;
    let second = null;
    const held = ecosystem === 'pypi' ? holdWorker() : null;
    let staticStart = 0;
    try {
      // scanContext: feeds monitor-side info (name/version/ecosystem) and the
      // monitorMode + trustedDepDiff flags into opt-in pipeline scanners.
      // The trusted-dep-diff scanner needs both name and version to query the
      // registry for the previous-version dependency list — that information
      // is meaningless in offline CLI mode but available here.
      const scanContext = {
        name,
        version,
        ecosystem,
        monitorMode: true,
        trustedDepDiff: true,
        // Stage 2: set by processQueueItem when MUADDIB_TRIAGE_MODE=enforce.
        // Defaults to 'full' so any CLI/test caller that bypasses triage gets
        // the full 20-scanner pipeline (unchanged behaviour).
        scanMode: (meta && meta.scanMode) || 'full',
        // C2 observability: lane + JS weight flow into the worker-mem spawn
        // event (runScanInWorker) so lane×heap-peak cross-checks are possible
        // post-rollout (hard criterion: zero 'light' scans peaking >512MB).
        _lane: lane,
        _jsBytes: jsWeight.totalJsBytes,
        _jsMin: jsWeight.minifiedJsBytes || 0
      };
      // Hand the main-thread-fetched metadata to the worker so its processor skips
      // the per-worker getPackageMetadata fetch (429-storm fix). npm only; the key
      // is set even when null ("main already tried, don't refetch"). pypi leaves it
      // absent so the worker takes the unchanged CLI/else-if path.
      if (document) scanContext.dependencyChange = await document.dependencies(version);
      if (ecosystem === 'npm') scanContext.npmRegistryMeta = workerRegistryMeta(npmRegistryMeta, version);
      const archiveThreats = extractionFindings(extractReport);
      if (archiveThreats.length > 0) scanContext.extractionFindings = archiveThreats;
      staticStart = Date.now();
      result = await runScanInWorker(extractedDir, STATIC_SCAN_TIMEOUT_MS, scanContext, signal, held);
      // Static scan time on the same clock as the STATIC_SCAN_TIMEOUT_MS kill (worker spawn
      // to result), recorded in the scan ledger: the distribution any static-scan time bound
      // must be calibrated on (download, extraction and sandbox are excluded).
      result._staticMs = Date.now() - staticStart;
      if (result && result.summary && typeof result.summary.riskScore === 'number') {
        evalCapture.score = result.summary.riskScore;
      }
      // PyPI: a second pass when this one reports nothing (pypi-wide.js). It never throws, and this result is kept.
      if (held) {
        second = await secondPass({ release: { name, version }, first: result, dir: tmpDir, archive: tgzPath, isToolingOnly: isBundledToolingOnly, signal,
          scan: (dir, time) => held.scan(dir, time, signal) });
        if (second?.mode === 'alert') result = Object.assign(second.result, { _staticMs: result._staticMs });
      }
    } catch (staticErr) {
      if (/static scan timeout/i.test(staticErr.message)) {
        console.error(`[MONITOR] STATIC_TIMEOUT: ${name}@${version} — exceeded ${STATIC_SCAN_TIMEOUT_MS / 1000}s (worker terminated, kept INCONCLUSIVE not clean)`);
        recordError(staticErr, stats);
        stats.scanned++;
        stats.totalTimeMs += Date.now() - startTime;
        // Garde-fou: a static-scan timeout must NOT count as clean — a package that
        // deliberately hangs the parser to evade analysis would otherwise be relabelled
        // benign. Counted as an error, like in the ledger headline.
        updateScanStats('error');
        // Ledger the inconclusive timeout — the 'static_timeout' outcome existed but was
        // emitted nowhere, so a parser-hang evasion vanished from coverage. Best-effort.
        try {
          appendScanLedger({ name, version, ecosystem, outcome: 'static_timeout', source: 'static_timeout',
            staticMs: staticStart ? Date.now() - staticStart : null });
        } catch { /* ledger is best-effort */ }
        return { scanFailed: 'static timeout', unclassified: true, sandboxResult: null, staticClean: false };
      }
      throw staticErr;
    } finally {
      held?.release();
      // Single release point — success, static timeout, EMERGENCY terminate
      // and abort all funnel through here exactly once (heavySlotHeld guard).
      if (memTicket) { releaseMemoryTicket(memTicket); memTicket = null; }
      if (heavySlotHeld) { releaseHeavySlot(); heavySlotHeld = false; }
    }

    // Phase 3 signal — agent-supply-chain lens. Pure observability, no scoring impact.
    // Cisco AI Defense / SkillSieve / Snyk Agent Scan EVO scan skill marketplaces;
    // they don't monitor the npm/PyPI firehose. Tracking which packages bundle a
    // SKILL.md is our unique intersection (npm-package-bundling-malicious-skill).
    try {
      const det = detectSkillMdBundled(extractedDir, result && result.threats);
      if (det.bundled) {
        stats.skillMdBundled = (stats.skillMdBundled || 0) + 1;
        console.log(`[MONITOR] SKILL_MD_BUNDLED: ${name}@${version} (${ecosystem}) — ${det.count} file(s)`);
      }
    } catch { /* observability signal — never let it break the scan */ }

    // First-publish detection: used for sandbox priority below
    const isFirstPublish = cacheTrigger && cacheTrigger.reason === 'first_publish';
    // AUDIT-A1 observability: stamp once so every recordTrainingSample(result, …) call
    // below carries firstPublish into the scan-ledger (all ~10 call sites share this
    // `result`). Pairs with the firstPublish flag on the eviction-drop ledger entries so
    // first-publish coverage (scanned vs dropped) becomes measurable. The "Phase 2a"
    // comment below promised this; the threading was missing until now.
    result._firstPublish = isFirstPublish;
    if (identityIssue) result._identityIssue = identityIssue;
    await checkRelease(document, version, extractedDir, result);
    result._notDone = checksNotDone(document, result);
    if (second?.notDone) result._notDone.push(second.notDone);
    // A release with a reason to alert is not one with findings in bundled tools only.
    const toolingOnly = !result._alertReason && isBundledToolingOnly(result.threats);

    // npm registry metadata was fetched ONCE before the worker spawn (hoisted above
    // to feed scanContext.npmRegistryMeta) and is reused here for: isFirstPublishHigh-
    // Risk, ML classifier features, JSONL training records, and reputation scoring.
    // Clean packages MUST carry metadata to prevent training-data leakage (model
    // learning "metadata=0 → clean" instead of behavioral signals).

    // First-publish sandbox priority: sandbox even with 0 static findings
    // if the package is from a new/unknown maintainer without a linked repository.
    // First-publish sandbox is npm-only: runSandbox does `npm install <name>` and
    // cannot install PyPI sdists/wheels. PyPI first-publish items still carry the
    // flag + cache trigger + ledger firstPublish (Phase 2a) but skip the sandbox.
    const firstPublishSandbox = isFirstPublish &&
      ecosystem === 'npm' &&
      FIRST_PUBLISH_SANDBOX_ENABLED &&
      isFirstPublishHighRisk(cacheTrigger, npmRegistryMeta) &&
      isSandboxEnabled() && sandboxAvailable &&
      require('./npm-reader-runtime').backlogSize(scanQueue) < FIRST_PUBLISH_SANDBOX_MAX_QUEUE;

    // Before the verdicts of the first pass, which had nothing to report. The scores and signals recorded are its own.
    // An archive not proven to be this release keeps its own way out, below: a failed scan, with its fallback alert.
    if (second?.mode === 'quiet' && !identityIssue) {
      const found = second.result, wide = wideRecord(second, shouldSendWebhook(found));
      stats.scanned++;
      stats.totalTimeMs += Date.now() - startTime;
      countQuiet(stats, updateScanStats);
      console.log(`[MONITOR] SUSPECT QUIET (second pass, no alert): ${name}@${version} (score ${wide.firstScore} -> ${wide.score}) ${formatFindings(found)}`);
      if (!meta.fastTrack) {
        archiveSuspectTarball(name, version, tarballUrl, {
          score: wide.score, ecosystem, priority: QUIET, quiet: true, llmVerdict: null,
          rulesTriggered: found.threats.map(t => t.ruleId || t.type).filter(Boolean)
        }).catch(err => console.warn(`[Archive] Failed for ${name}@${version}: ${err.message}`));
      }
      recordTrainingSample(result, { name, version, ecosystem, label: QUIET, wide, registryMeta: meta, unpackedSize: meta.unpackedSize, npmRegistryMeta, fileCountTotal, hasTests });
      return { sandboxResult: null, staticClean: true, unclassified: true, quiet: true };
    }

    // Would-be CLEAN verdicts on an archive that is not proven to be this release.
    const inconclusiveIdentity = (sandboxResult = null) => {
      stats.scanned++;
      stats.totalTimeMs += Date.now() - startTime;
      stats.identityInconclusive = (stats.identityInconclusive || 0) + 1;
      updateScanStats('error');
      console.log(`[MONITOR] INCONCLUSIVE (identity: ${identityIssue}): ${name}@${version} (${result.summary.total} finding(s))`);
      appendScanLedger({ name, version, ecosystem, outcome: 'error', analysisStatus: 'INCONCLUSIVE', identity: identityIssue,
        ...(second?.notDone && { notDone: [second.notDone] }), ...(second?.mode && { wide: wideRecord(second, shouldSendWebhook(second.result)) }),
        score: result.summary.riskScore, maxSeverity: result.summary.riskLevel, types: [...new Set((result.threats || []).map(t => t.type))],
        firstPublish: !!isFirstPublish, staticMs: result._staticMs, sandbox: result._sandboxRan ? 'run' : 'none', source: identityIssue });
      return { scanFailed: identityIssue, unclassified: true, sandboxResult, staticClean: false };
    };
    if (identityIssue && !(firstPublishSandbox && result.summary.total === 0)) {
      const verdict = result.summary.total > 0 && !toolingOnly && withReason(isSuspectClassification(result), result);
      if (!verdict || !verdict.suspect || verdict.tier === 3) return inconclusiveIdentity();
    }

    if (result.summary.total === 0) {
      if (firstPublishSandbox) {
        // First-publish sandbox priority: run sandbox even with 0 static findings
        console.log(`[MONITOR] FIRST-PUBLISH SANDBOX: ${name}@${version} (0 findings, sandboxing anyway)`);
        stats.firstPublishSandboxed = (stats.firstPublishSandboxed || 0) + 1;

        let sandboxResult = null;
        try {
          const canary = isCanaryEnabled();
          console.log(`[MONITOR] SANDBOX (first-publish): launching for ${name}@${version}${canary ? ' (canary: on)' : ''}...`);
          sandboxResult = await runSandbox(name, { canary, signal, version, tarballPath: evalCapture.tgzPath });
          result._sandboxRan = sandboxResult?.all_runs?.length > 0;
          console.log(`[MONITOR] SANDBOX: ${name}@${version} → score: ${sandboxResult.score}, severity: ${sandboxResult.severity}`);
          escalateIfNeeded(sandboxResult, { name, version, ecosystem, tier: 'first-publish', riskScore: 0, staticResult: result });
        } catch (err) {
          console.error(`[MONITOR] SANDBOX ERROR: ${name}@${version} — ${err.message}`);
          requeueIfLauncherBusy(err, { name, version, ecosystem, tier: 'first-publish', riskScore: 0, tarballUrl, staticResult: result, npmRegistryMeta }, stats);
        }

        const sandboxScore = sandboxResult ? (sandboxResult.score || 0) : 0;
        if (sandboxScore > 0) {
          // Sandbox found something — treat as suspect
          stats.suspect++;
          stats.scanned++;
          const elapsed = Date.now() - startTime;
          stats.totalTimeMs += elapsed;
          updateScanStats('suspect');
          recordTrainingSample(result, { name, version, ecosystem, label: 'suspect', alert: recordedAlert(false, name, version), registryMeta: meta, unpackedSize: meta.unpackedSize, npmRegistryMeta, fileCountTotal, hasTests });
          return { sandboxResult, staticClean: false, firstPublishSandbox: true };
        } else if (identityIssue) {
          return inconclusiveIdentity(sandboxResult);
        } else {
          // Sandbox clean — still CLEAN
          stats.scanned++;
          const elapsed = Date.now() - startTime;
          stats.totalTimeMs += elapsed;
          console.log(`[MONITOR] ${countClean(stats, result, updateScanStats)} (first-publish sandbox OK): ${name}@${version} (${(elapsed / 1000).toFixed(1)}s)`);
          recordTrainingSample(result, { name, version, ecosystem, label: 'clean', registryMeta: meta, unpackedSize: meta.unpackedSize, npmRegistryMeta, fileCountTotal, hasTests });
          return { sandboxResult, staticClean: true, incomplete: !isComplete(result), firstPublishSandbox: true };
        }
      } else {
        stats.scanned++;
        const elapsed = Date.now() - startTime;
        stats.totalTimeMs += elapsed;
        console.log(`[MONITOR] ${countClean(stats, result, updateScanStats)}: ${name}@${version} (0 findings, ${(elapsed / 1000).toFixed(1)}s)`);
        recordTrainingSample(result, { name, version, ecosystem, label: 'clean', registryMeta: meta, unpackedSize: meta.unpackedSize, npmRegistryMeta, fileCountTotal, hasTests });
        return { sandboxResult: null, staticClean: true, incomplete: !isComplete(result) };
      }
    } else {
      const counts = [];
      if (result.summary.critical > 0) counts.push(`${result.summary.critical} CRITICAL`);
      if (result.summary.high > 0) counts.push(`${result.summary.high} HIGH`);
      if (result.summary.medium > 0) counts.push(`${result.summary.medium} MEDIUM`);
      if (result.summary.low > 0) counts.push(`${result.summary.low} LOW`);

      // Check if all findings come from bundled tooling files
      if (toolingOnly) {
        stats.scanned++;
        const elapsed = Date.now() - startTime;
        stats.totalTimeMs += elapsed;
        const verdict = countClean(stats, result, updateScanStats);
        console.log(`[MONITOR] ${verdict === 'CLEAN' ? 'SKIPPED' : verdict} (bundled tooling): ${name}@${version} (${counts.join(', ')})`);

        const alert = {
          timestamp: new Date().toISOString(),
          name,
          version,
          ecosystem,
          skipped: true,
          // P7: Exclude LOW-severity findings from alert persistence
          findings: result.threats
            .filter(t => t.severity !== 'LOW')
            .map(t => ({
              rule: t.rule_id || t.type,
              severity: t.severity,
              file: t.file
            })),
          lowCount: result.threats.filter(t => t.severity === 'LOW').length
        };
        appendAlert(alert);
        recordTrainingSample(result, { name, version, ecosystem, label: 'clean', registryMeta: meta, unpackedSize: meta.unpackedSize, npmRegistryMeta, fileCountTotal, hasTests });
        return { sandboxResult: null, staticClean: true, incomplete: !isComplete(result) };
      } else {
        // No popularity-based skip here. The TRUSTED (popular) shortcut that used
        // to live at this point was a whitelist-by-downloads — CLAUDE.md forbids
        // FP-reducing whitelists, and the Shai-Hulud wave-2 ATO attacks of May 2026
        // proved that popular packages are precisely the prime target for ATO.
        // Downstream attenuation handles the FP load via computeReputationFactor()
        // and the graduated webhook threshold (webhook.js:83-87) — popular packages
        // need a higher static score to fire a webhook, but they remain visible in
        // the pipeline (sandbox, persisted detections, training samples) the same
        // way every other package is. The supply-chain dep-diff check that the
        // old block used as bypass logic now runs as a first-class scanner
        // (src/scanner/trusted-dep-diff.js, wired in via executor.js); its findings
        // arrive in result.threats before this point, so isSuspectClassification
        // and the reputation bypass for HIGH_CONFIDENCE_MALICE_TYPES take the
        // package straight to tier 1a + mandatory sandbox + webhook.

        const classification = withReason(isSuspectClassification(result), result);
        if (!classification.suspect) {
          stats.scanned++;
          const elapsed = Date.now() - startTime;
          stats.totalTimeMs += elapsed;
          console.log(`[MONITOR] ${countClean(stats, result, updateScanStats)} (low-signal): ${name}@${version} (${counts.join(', ')})`);
          recordTrainingSample(result, { name, version, ecosystem, label: 'clean', registryMeta: meta, unpackedSize: meta.unpackedSize, npmRegistryMeta, fileCountTotal, hasTests });
          return { sandboxResult: null, staticClean: true, incomplete: !isComplete(result) };
        }

        const tier = classification.tier;

        // Tier 3: logged only, no stats.suspect increment, no sandbox
        if (tier === 3) {
          stats.scanned++;
          const elapsed = Date.now() - startTime;
          stats.totalTimeMs += elapsed;
          stats.suspectByTier.t3++;
          console.log(`[MONITOR] SUSPECT T3 (low-intent): ${name}@${version} (${counts.join(', ')})`);
          console.log(`[MONITOR] FINDINGS: ${name}@${version} → ${formatFindings(result)}`);
          countClean(stats, result, updateScanStats); // T3 does not inflate suspect stats
          recordTrainingSample(result, { name, version, ecosystem, label: 'clean', tier: 3, registryMeta: meta, unpackedSize: meta.unpackedSize, npmRegistryMeta, fileCountTotal, hasTests });
          return { sandboxResult: null, staticClean: true, incomplete: !isComplete(result), tier: 3 };
        }

        // Tier 1a, 1b and Tier 2: count as suspect
        const tierKey = tier === '1a' ? 't1a' : tier === '1b' ? 't1b' : 't2';
        stats.suspectByTier[tierKey]++;
        // Legacy t1 counter: sum of t1a + t1b for backward compat in persisted stats
        if (tier === '1a' || tier === '1b') stats.suspectByTier.t1++;
        const tierLabel = tier === '1a' ? 'T1a' : tier === '1b' ? 'T1b' : 'T2';
        console.log(`[MONITOR] SUSPECT ${tierLabel}: ${name}@${version} (${counts.join(', ')})`);
        console.log(`[MONITOR] FINDINGS: ${name}@${version} → ${formatFindings(result)}`);

        const riskScore = result.summary.riskScore || 0;
        // The metadata feeds the reputation factor below: retry a failed fetch here.
        if ((tier === '1a' || tier === '1b') && riskScore >= 20 && riskScore < 35 && ecosystem === 'npm'
            && !npmRegistryMeta && !document) {
          try {
            const { getPackageMetadata } = require('../scanner/npm-registry.js');
            npmRegistryMeta = await getPackageMetadata(name);
          } catch (fetchErr) {
            console.warn(`[MONITOR] Registry metadata fetch failed for ${name}: ${fetchErr.message}`);
          }
        }

        stats.suspect++;

        // Fire-and-forget tarball archiving — never blocks the pipeline
        // Skip for fast-track packages (large boring enterprise packages — not worth archiving)
        if (meta.fastTrack) {
          console.log(`[MONITOR] FAST-TRACK SKIP: ${name}@${version} — skipping archive + LLM (static-only)`);
        } else {
          evalCapture.suspectKeepsTarball = riskScore >= getArchiveTgzMinScore();
          archiveSuspectTarball(name, version, tarballUrl, {
            score: riskScore,
            ecosystem,
            priority: tierLabel,
            rulesTriggered: (result.threats || []).map(t => t.ruleId || t.type).filter(Boolean),
            llmVerdict: null // LLM runs after this point; updated by webhook if needed
          }).catch(err => {
            console.warn(`[Archive] Failed for ${name}@${version}: ${err.message}`);
          });
        }

        // Sandbox decision based on tier + smart skip for large low-signal packages.
        // Large packages (>15MB or >80 deps) with only MEDIUM/LOW findings timeout
        // systematically (90s × 3 = INCONCLUSIVE = 0 detection). Skipping frees slots
        // for real suspects. Guard-fous: any HIGH/CRITICAL, temporal anomaly, maintainer
        // change, or dormant spike → sandbox runs regardless of size.
        const SANDBOX_SIZE_SKIP_BYTES = 15 * 1024 * 1024; // 15MB
        const SANDBOX_DEPS_SKIP = 80;
        const isLargePackage = (meta.unpackedSize || 0) > SANDBOX_SIZE_SKIP_BYTES ||
          (meta.dependencyCount || 0) > SANDBOX_DEPS_SKIP;
        const hasHighOrCriticalFinding = (result.summary.critical || 0) > 0 || (result.summary.high || 0) > 0;
        const hasTemporalSignal = (result.threats || []).some(t =>
          t.type === 'postinstall_added' || t.type === 'preinstall_added' ||
          t.type === 'install_added' || t.type === 'maintainer_change' ||
          t.type === 'dormant_spike' || t.type === 'publish_anomaly'
        );
        const skipSandboxLargePackage = (isLargePackage || meta.fastTrack) && !hasHighOrCriticalFinding && !hasTemporalSignal;

        if (skipSandboxLargePackage && meta.fastTrack) {
          console.log(`[MONITOR] FAST-TRACK: ${name}@${version} — large package static-only (${((meta.unpackedSize || 0) / 1024 / 1024).toFixed(1)}MB, no lifecycle scripts)`);
        } else if (skipSandboxLargePackage) {
          console.log(`[MONITOR] SANDBOX SKIP (large low-signal): ${name}@${version} (${((meta.unpackedSize || 0) / 1024 / 1024).toFixed(1)}MB, deps=${meta.dependencyCount || '?'}, no HIGH/CRIT, no temporal)`);
        }

        // T1a: mandatory sandbox (HC malice types, TIER1_TYPES non-LOW, lifecycle + intent compound)
        // T1b: conditional sandbox — gated by SANDBOX_SCORE_THRESHOLD (Stage 3).
        //       Previously gated at >= 25 OR queue < 20; tightened to >= 40 by
        //       default because the 25-39 band produced no decisive sandbox
        //       findings in 4 months of prod data (axon-enterprise was at 52).
        // T2:  conditional sandbox — same score gate AND queue < 50.
        let sandboxResult = null;
        const shouldSandbox = !skipSandboxLargePackage && isSandboxEnabled() && sandboxAvailable &&
          computeSandboxGate(tier, riskScore, require('./npm-reader-runtime').backlogSize(scanQueue), SANDBOX_SCORE_THRESHOLD);

        // Waste-cut: skip the sandbox (run AND defer) when re-running it yields no new
        // verdict — a memory match the webhook would suppress anyway (dominant cost:
        // restart-replay of the changes-stream backlog), or a native binary shard that
        // just hangs the install. Both detection-safe (see shouldSkipSandbox). Cheap:
        // one package.json read + a scan-memory lookup.
        let shardManifest = null;
        try {
          shardManifest = readManifestFile(path.join(extractedDir, 'package.json'));
        } catch { /* unreadable manifest → classifyNativeShard treats it as non-shard */ }
        const { isShard: isNativeShard, hasLifecycleScripts: shardHasLifecycle } =
          classifyNativeShard(name, fileCountTotal, shardManifest);
        const memEntry = loadScanMemory()[name];
        const sandboxSkip = (isSandboxEnabled() && sandboxAvailable) ? shouldSkipSandbox({
          memorySuppress: shouldSuppressByMemory(name, result).suppress,
          lastSandboxAt: memEntry && memEntry.lastSandboxAt,
          now: Date.now(),
          revalidateMs: SANDBOX_REVALIDATE_MS,
          isNativeShard,
          hasLifecycleScripts: shardHasLifecycle,
          hasHighOrCritical: hasHighOrCriticalFinding,
          hasTemporal: hasTemporalSignal
        }) : null;

        if (sandboxSkip) {
          console.log(`[MONITOR] SANDBOX SKIP (${sandboxSkip.reason}): ${name}@${version}`);
          stats.sandboxWasteSkipped = (stats.sandboxWasteSkipped || 0) + 1;
          if (sandboxSkip.action === 'skip-memory') stats.sandboxSkipMemory = (stats.sandboxSkipMemory || 0) + 1;
          else stats.sandboxSkipNative = (stats.sandboxSkipNative || 0) + 1;
        } else if (shouldSandbox) {
          try {
            const canary = isCanaryEnabled();
            const maxRuns = tier === '1a' ? undefined : 1;

            if (tier === '1a') {
              // Phase 3 (throughput decoupling): T1a no longer block-waits a scan
              // worker. The high-confidence STATIC alert still fires synchronously
              // below (trySendWebhook, with sandboxResult=null — same as the T1b/T2
              // defer paths today); the sandbox runs ASYNC on the dedicated deferred
              // slot at top priority (processed first, never evicted, keeps multi-run
              // time-bomb detection) and sends a follow-up webhook if it confirms.
              // Crash-safe: the deferred queue is persisted across restarts, unlike
              // the old in-worker await which lost the sandbox on an OOM restart.
              console.log(`[MONITOR] SANDBOX DEFER (T1a, async high-priority): ${name}@${version} (score=${riskScore})`);
              enqueueDeferred({
                name, version, ecosystem, tier, riskScore, tarballUrl,
                enqueuedAt: Date.now(),
                staticResult: result,
                npmRegistryMeta,
                retries: 0
              });
              stats.sandboxDeferred = (stats.sandboxDeferred || 0) + 1;
            } else if (tryAcquireSandboxSlot()) {
              // T1b/T2: non-blocking — slot acquired atomically, run with skipSemaphore
              const reason = tier === 2 ? ' (T2, queue low)' : ' (T1b, conditional)';
              console.log(`[MONITOR] SANDBOX${reason}: launching for ${name}@${version}${canary ? ' (canary: on)' : ''}...`);
              markSandboxed(name); // stamp before the await: an aborted/inconclusive run still spent the time
              sandboxResult = await runSandbox(name, { canary, maxRuns, skipSemaphore: true, signal, version, tarballPath: evalCapture.tgzPath });
              result._sandboxRan = sandboxResult?.all_runs?.length > 0;
              escalateIfNeeded(sandboxResult, { name, version, ecosystem, tier, riskScore, staticResult: result });
            } else {
              // T1b/T2: all sandbox slots busy — defer instead of blocking worker
              console.log(`[MONITOR] SANDBOX DEFER (slots full): ${name}@${version} (tier=${tier}, score=${riskScore})`);
              enqueueDeferred({
                name, version, ecosystem, tier, riskScore, tarballUrl,
                enqueuedAt: Date.now(),
                staticResult: result,
                npmRegistryMeta,
                retries: 0
              });
              stats.sandboxDeferred = (stats.sandboxDeferred || 0) + 1;
            }

            if (sandboxResult) {
              console.log(`[MONITOR] SANDBOX: ${name}@${version} → score: ${sandboxResult.score}, severity: ${sandboxResult.severity}`);

              // Check for canary exfiltration findings and send dedicated alert
              const canaryFindings = (sandboxResult.findings || []).filter(f => f.type === 'canary_exfiltration');
              if (canaryFindings.length > 0) {
                console.log(`[MONITOR] CANARY EXFILTRATION: ${name}@${version} — ${canaryFindings.length} token(s) stolen!`);
                const canaryRuleId = 'canary_exfiltration';
                const previousRules = alertedPackageRules.get(name);
                const alreadyAlerted = previousRules && previousRules.has(canaryRuleId);
                if (alreadyAlerted) {
                  console.log(`[MONITOR] DEDUP: ${name} canary exfiltration (already alerted today)`);
                } else {
                  const url = getWebhookUrl();
                  if (url) {
                    const exfiltrations = canaryFindings.map(f => ({
                      token: f.detail.match(/exfiltrate (\S+)/)?.[1] || 'UNKNOWN',
                      foundIn: f.detail
                    }));
                    const payload = buildCanaryExfiltrationWebhookEmbed(name, version, exfiltrations);
                    try {
                      await _deps.sendWebhook(url, payload, { rawPayload: true });
                      console.log(`[MONITOR] Canary exfiltration webhook sent for ${name}@${version}`);
                      if (previousRules) {
                        previousRules.add(canaryRuleId);
                      } else {
                        alertedPackageRules.set(name, new Set([canaryRuleId]));
                      }
                    } catch (webhookErr) {
                      console.error(`[MONITOR] Canary webhook failed for ${name}@${version}: ${webhookErr.message}`);
                    }
                  }
                }
              }
            }
          } catch (err) {
            console.error(`[MONITOR] SANDBOX error for ${name}@${version}: ${err.message}`);
            requeueIfLauncherBusy(err, { name, version, ecosystem, tier, riskScore, tarballUrl, staticResult: result, npmRegistryMeta }, stats);
          }
        } else if (tier === '1b' && sandboxAvailable && riskScore >= SANDBOX_SCORE_THRESHOLD) {
          // Stage 3 — defer only when the score crosses the gate. Below the
          // threshold, sandbox is skipped entirely (static result is final).
          // This stops the deferred-queue from filling with low-score items
          // that would never produce decisive sandbox findings.
          console.log(`[MONITOR] SANDBOX DEFERRED (T1b, score=${riskScore}, queue ${scanQueue.length}): ${name}@${version}`);
          enqueueDeferred({
            name, version, ecosystem, tier, riskScore, tarballUrl,
            enqueuedAt: Date.now(),
            staticResult: result,
            npmRegistryMeta,
            retries: 0
          });
          stats.sandboxDeferred = (stats.sandboxDeferred || 0) + 1;
        } else if (tier === '1b' && sandboxAvailable) {
          // Below SANDBOX_SCORE_THRESHOLD — no sandbox, no defer.
          console.log(`[MONITOR] SANDBOX GATED (T1b, score=${riskScore} < ${SANDBOX_SCORE_THRESHOLD}): ${name}@${version}`);
          stats.sandboxGated = (stats.sandboxGated || 0) + 1;
        } else if (tier === 2 && sandboxAvailable && riskScore >= SANDBOX_SCORE_THRESHOLD) {
          console.log(`[MONITOR] SANDBOX DEFERRED (T2, score=${riskScore}, queue ${scanQueue.length}): ${name}@${version}`);
          enqueueDeferred({
            name, version, ecosystem, tier, riskScore, tarballUrl,
            enqueuedAt: Date.now(),
            staticResult: result,
            npmRegistryMeta,
            retries: 0
          });
          stats.sandboxDeferred = (stats.sandboxDeferred || 0) + 1;
        } else if (tier === 2 && sandboxAvailable) {
          // Below SANDBOX_SCORE_THRESHOLD — T2 was already passive; staying
          // static-only matches the existing T3 behaviour.
          console.log(`[MONITOR] SANDBOX GATED (T2, score=${riskScore} < ${SANDBOX_SCORE_THRESHOLD}): ${name}@${version}`);
          stats.sandboxGated = (stats.sandboxGated || 0) + 1;
        } else if ((tier === '1b' || tier === 2) && isSandboxEnabled()) {
          // No sandbox for this package now: not applicable (ecosystem) or deferred until the
          // sandbox is back (sandbox-route.js). Never a silent skip.
          const route = noSandboxRoute({ ecosystem, tier, riskScore, threshold: SANDBOX_SCORE_THRESHOLD });
          console.log(`[MONITOR] ${route.line}: ${name}@${version}`);
          if (route.action === 'not-applicable') {
            stats.sandboxNotApplicable = (stats.sandboxNotApplicable || 0) + 1;
          } else if (route.action === 'defer') {
            enqueueDeferred({
              name, version, ecosystem, tier, riskScore, tarballUrl,
              enqueuedAt: Date.now(),
              staticResult: result,
              npmRegistryMeta,
              retries: 0
            });
            stats.sandboxDeferred = (stats.sandboxDeferred || 0) + 1;
          } else {
            stats.sandboxGated = (stats.sandboxGated || 0) + 1;
          }
        }

        stats.scanned++;
        const elapsed = Date.now() - startTime;
        stats.totalTimeMs += elapsed;
        console.log(`[MONITOR] ${name}@${version} total time: ${(elapsed / 1000).toFixed(1)}s`);

        const alert = {
          timestamp: new Date().toISOString(),
          name,
          version,
          ecosystem,
          tier,
          // P7: Exclude LOW-severity findings from alert persistence.
          // LOW findings are FP-reduced noise (bundler artifacts, config loaders, SDK patterns).
          // Storing them inflates monitor-alerts.json and obscures real threats.
          findings: result.threats
            .filter(t => t.severity !== 'LOW')
            .map(t => ({
              rule: t.rule_id || t.type,
              severity: t.severity,
              file: t.file
            })),
          lowCount: result.threats.filter(t => t.severity === 'LOW').length
        };

        if (sandboxResult && sandboxResult.score > 0) {
          alert.sandbox = {
            score: sandboxResult.score,
            severity: sandboxResult.severity,
            findings: sandboxResult.findings
          };
        }

        if (sandboxResult && sandboxResult.score === 0 && (result.summary.riskScore || 0) >= 20) {
          alert.dormant_suspect = true;
        }

        appendAlert(alert);

        const findingTypes = [...new Set(result.threats.map(t => t.type))];
        const maxSeverity = result.summary.critical > 0 ? 'CRITICAL'
          : result.summary.high > 0 ? 'HIGH'
          : result.summary.medium > 0 ? 'MEDIUM' : 'LOW';
        appendDetection(name, version, ecosystem, findingTypes, maxSeverity);

        // Persist alert locally for ALL suspects (independent of webhook filtering)
        const alertData = buildAlertData(name, version, ecosystem, result, sandboxResult);
        persistAlert(name, version, ecosystem, alertData);

        // Reputation scoring (monitor-only, npm only)
        // Adjusts score for webhook decision without mutating persisted alert data.
        // High-confidence malice types BYPASS reputation — supply-chain compromise protection.
        // Reuses npmRegistryMeta fetched earlier (ML Phase 2a) — no duplicate HTTP call.
        // Malice bypass: don't let reputation attenuation re-crush a confirmed-malice
        // detection (the scoring.js Track R floor already lifted it). The stealth+obf
        // compound is included here for the SAME reason as _hasConfirmedMalice — its
        // component types aren't individually high-confidence, so hasHighConfidenceThreat
        // alone misses the asyncapi/specs Miasma ATO and would re-attenuate 20 → 2 for the
        // webhook/ranking decision.
        const _maliceBypass = hasHighConfidenceThreat(result) || hasStealthObfuscationCompound(result);
        let adjustedResult = result;
        if (ecosystem === 'npm' && !_maliceBypass) {
          try {
            const reputationFactor = computeReputationFactor(npmRegistryMeta);
            if (reputationFactor !== 1.0) {
              const originalScore = result.summary.riskScore || 0;
              const adjustedScore = Math.round(originalScore * reputationFactor);
              adjustedResult = {
                ...result,
                summary: { ...result.summary, riskScore: adjustedScore, reputationFactor }
              };
              console.log(`[MONITOR] REPUTATION: ${name} factor=${reputationFactor.toFixed(2)} (${originalScore} → ${adjustedScore})`);
            }
          } catch (err) {
            console.error(`[MONITOR] Reputation error for ${name}: ${err.message}`);
          }
        } else if (ecosystem === 'npm' && _maliceBypass) {
          console.log(`[MONITOR] REPUTATION BYPASS: ${name} has confirmed-malice signal — using raw score`);
        }
        if (result._alertReason) {
          result._alertAlone = !shouldSendWebhook({ ...adjustedResult, _alertReason: null }, sandboxResult);
          console.log(`[MONITOR] ALERT REASON: ${name}@${version}: ${result._alertReason}${result._alertAlone ? ' (alone)' : ''}`);
        }

        // Record daily alert with post-reputation score for top suspects ranking.
        // AUDIT-C: carry the distinct CRITICAL/HIGH threat types so the daily report
        // can annotate MCP suspects with their signals (visual triage, no scoring change).
        if (dailyAlerts.length < MAX_DAILY_ALERTS) {
          const signals = [...new Set((result.threats || [])
            .filter(t => t.severity === 'CRITICAL' || t.severity === 'HIGH')
            .map(t => t.type))].slice(0, 6);
          dailyAlerts.push({ name, version, ecosystem, findingsCount: result.summary.total, score: adjustedResult.summary.riskScore || 0, tier, signals });
        }
        // LLM Detective: AI-powered analysis for T1a/T1b suspects
        // Skip for fast-track (large boring packages — LLM analysis adds 10-30s for no value)
        let llmResult = null;
        if (!meta.fastTrack && (tier === '1a' || tier === '1b') && (adjustedResult.summary.riskScore || 0) >= 25 && !(signal && signal.aborted)) {
          try {
            const { investigatePackage, isLlmEnabled, getLlmMode } = require('../ml/llm-detective.js');
            if (isLlmEnabled()) {
              llmResult = await investigatePackage(extractedDir, result, {
                name, version, ecosystem,
                registryMeta: meta,
                npmRegistryMeta,
                tier
              });
              if (llmResult) {
                const llmMode = getLlmMode();
                console.log(`[LLM] ${name}@${version}: verdict=${llmResult.verdict} confidence=${llmResult.confidence} mode=${llmMode}`);
                stats.llmAnalyzed = (stats.llmAnalyzed || 0) + 1;

                // Safety: never suppress packages with high-confidence threats or positive sandbox
                const hasHC = hasHighConfidenceThreat(result);
                const hasSandboxEvidence = sandboxResult && sandboxResult.score > 0;
                // Phase 3: T1a sandboxes are now deferred (async), so sandboxResult is
                // null here — the sandbox evidence that previously guarded a T1a from
                // LLM suppression hasn't run yet. Never let the LLM clear a T1a before
                // its deferred sandbox confirms; T1a is the highest-confidence tier and
                // MUST get sandbox verification (it can come via the follow-up webhook).
                if (llmMode === 'active' && llmResult.verdict === 'benign' && llmResult.confidence > 0.85
                    && !hasHC && !hasSandboxEvidence && tier !== '1a') {
                  console.log(`[LLM] SUPPRESS: ${name}@${version} cleared (benign, confidence=${llmResult.confidence})`);
                  stats.llmSuppressed = (stats.llmSuppressed || 0) + 1;
                  // Already counted as scanned and suspect above.
                  stats.suspect--;
                  for (const t of tier === 2 ? [tierKey] : [tierKey, 't1']) stats.suspectByTier[t]--;
                  countClean(stats, result, updateScanStats);
                  recordTrainingSample(result, { name, version, ecosystem, label: 'llm_benign', tier, registryMeta: meta, unpackedSize: meta.unpackedSize, npmRegistryMeta, fileCountTotal, hasTests });
                  return { sandboxResult, llmResult, unclassified: true, tier, staticScore: result.summary.riskScore || 0 };
                }
              }
            }
          } catch (err) {
            console.error(`[LLM] Error for ${name}@${version}: ${err.message}`);
          }
        }

        // After the review: one ledger line per scan, with its final outcome.
        recordTrainingSample(result, { name, version, ecosystem, label: 'suspect', tier, wide: second?.mode && wideRecord(second, shouldSendWebhook(adjustedResult, sandboxResult)), alert: recordedAlert(shouldSendWebhook(adjustedResult, sandboxResult), name, version), sandboxResult, registryMeta: meta, unpackedSize: meta.unpackedSize, npmRegistryMeta, fileCountTotal, hasTests });
        await trySendWebhook(name, version, ecosystem, adjustedResult, sandboxResult, llmResult);
        const staticScore = result.summary.riskScore || 0;
        const hasHCThreats = hasHighConfidenceThreat(result);
        const isDormant = sandboxResult && sandboxResult.score === 0 && (result.summary.riskScore || 0) >= 20;
        return { sandboxResult, llmResult, staticClean: false, tier, staticScore, hasHCThreats, isDormant };
      }
    }
  } catch (err) {
    // C2 heavy-lane: a wait-timeout is NOT a scan failure — processQueueItem
    // requeues the item (bounded by HEAVY_REQUEUE_MAX). Re-throw BEFORE any
    // error accounting: this catch otherwise swallows everything into the
    // 'scan_error' ledger path and the requeue would never happen.
    if (err && (err.code === 'HEAVY_LANE_WAIT_TIMEOUT' || err.code === 'TICKET_WAIT_TIMEOUT')) throw err;
    // Phase C: an EMERGENCY-interrupted scan is NOT a scan failure — rethrow
    // so processQueueItem (the only writer for this path) ledgers
    // 'interrupted' + spills for a bounded re-scan. Ledgering scan_error here
    // would double-count and bury the interruption as a terminal error.
    if (err && err.code === 'SCAN_INTERRUPTED') throw err;
    // Not a scan: the caller tries again later or reports the release as not found.
    if (err && err.code === 'RELEASE_NOT_SERVED') throw err;
    const tooLarge = isTooLarge(err);
    if (!tooLarge) recordError(err, stats);
    stats.scanned++;
    stats.totalTimeMs += Date.now() - startTime;
    if (tooLarge) return countTooLarge({ name, version, ecosystem }, stats, updateScanStats, err.message);
    // Per-worker resourceLimits breach: the worker died on ITS V8 cap
    // (ERR_WORKER_OUT_OF_MEMORY) instead of blowing the process RSS. Same
    // garde-fou as static_timeout: a package that OOMs the scanner must NOT
    // count clean — inconclusive, distinct ledger source, distinct log line
    // (the live-validation metric for the limits rollout). No retry: an OOM
    // re-OOMs deterministically.
    // Reactive heap watermark (C2 volet B): the worker self-terminated before
    // blowing the process RSS. Same disposition as a resourceLimits OOM —
    // inconclusive, NOT clean, no retry (a re-scan re-explodes the same way) —
    // but a distinct ledger source so the watchdog's catch rate is measurable
    // separately from the V8 hard-cap OOMs.
    const isHeapWatermark = err && /WORKER_HEAP_WATERMARK/.test(err.message || '');
    if (isHeapWatermark) {
      console.error(`[MONITOR] WORKER_HEAP_WATERMARK: ${name}@${version} — scan worker self-terminated over the heap watermark (kept INCONCLUSIVE, not clean)`);
      stats.workerHeapWatermark = (stats.workerHeapWatermark || 0) + 1;
      updateScanStats('error');
      try {
        appendScanLedger({ name, version, ecosystem, outcome: 'error', source: 'worker_heap_watermark' });
      } catch { /* ledger is best-effort */ }
      return { scanFailed: 'worker heap watermark', unclassified: true, sandboxResult: null, staticClean: false };
    }
    // Per-worker resourceLimits breach: the worker died on ITS V8 cap
    // (ERR_WORKER_OUT_OF_MEMORY) instead of blowing the process RSS. Same
    // garde-fou as static_timeout: a package that OOMs the scanner must NOT
    // count clean — inconclusive, distinct ledger source, distinct log line
    // (the live-validation metric for the limits rollout). No retry: an OOM
    // re-OOMs deterministically.
    const isWorkerOom = err && (err.code === 'ERR_WORKER_OUT_OF_MEMORY' ||
      /ERR_WORKER_OUT_OF_MEMORY|reached its memory limit/i.test(err.message || ''));
    if (isWorkerOom) {
      console.error(`[MONITOR] WORKER_OOM: ${name}@${version} — scan worker hit its resourceLimits cap (kept INCONCLUSIVE, not clean)`);
      stats.workerOom = (stats.workerOom || 0) + 1;
      updateScanStats('error');
      try {
        appendScanLedger({ name, version, ecosystem, outcome: 'error', source: 'worker_oom' });
      } catch { /* ledger is best-effort */ }
      return { scanFailed: 'worker out of memory', unclassified: true, sandboxResult: null, staticClean: false };
    }
    console.error(`[MONITOR] ERROR scanning ${name}@${version}: ${err.message}`);
    // Ledger the terminal failure so the scan-ledger never over-states coverage (an errored
    // package is NOT clean). Also captures EMERGENCY worker-terminate losses, whose reject
    // propagates here (CLAUDE.md "no silent caps"). Best-effort; never throws.
    try {
      appendScanLedger({ name, version, ecosystem, outcome: 'error', source: 'scan_error' });
    } catch { /* ledger is best-effort */ }
    updateScanStats('error');
    return { scanFailed: err.message || 'scan error', unclassified: true, sandboxResult: null, staticClean: false };
  } finally {
    // Evaluation capture (lot 7): random sample or near miss, from the tarball
    // already on disk, before the temp dir goes. Never throws.
    if (evalCapture.tgzPath) {
      await captureForEvaluation({ name, version, ecosystem, ...evalCapture });
    }
    // Cleanup temp dir
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
  }
}

/**
 * Detect whether a package bundles a SKILL.md (Anthropic Agent Skills spec).
 * Pure observability — drives the `stats.skillMdBundled` counter, no scoring effect.
 *
 * Two-pass check: (1) inspect emitted threats for SKILL.md filenames so we catch
 * cases the scanner already touched without re-walking the tree; (2) fall back to
 * a bounded findFiles walk (maxDepth 4, maxFiles 5) for packages where no scanner
 * has flagged anything.
 *
 * @param {string|null} extractedDir - Unpacked tarball root, or null if unknown.
 * @param {Array<{file?:string}>|null} threats - Threats array from the scan result.
 * @returns {{bundled: boolean, count: number}}
 */
function detectSkillMdBundled(extractedDir, threats) {
  const fromThreats = Array.isArray(threats) && threats.some(
    t => /(?:^|[\\/])SKILL\.md$/i.test((t && t.file) || '')
  );
  if (fromThreats) return { bundled: true, count: 1 };
  if (!extractedDir) return { bundled: false, count: 0 };
  try {
    const { findFiles } = require('../utils.js');
    const found = findFiles(extractedDir, { extensions: ['SKILL.md'], maxDepth: 4, maxFiles: 5 });
    return { bundled: found.length > 0, count: found.length };
  } catch {
    return { bundled: false, count: 0 };
  }
}

function timeoutPromise(ms) {
  return new Promise((_, reject) => {
    setTimeout(() => reject(new Error(`Scan timeout after ${ms / 1000}s`)), ms);
  });
}

// isDailyReportDue is the canonical gate in state.js (imported above), called per scan in
// processQueueItem below. Previously a local `parisHour < 8` copy here diverged from the
// daemon's `!== 8` copy; unifying in state.js removes the divergence. Still re-exported below.

/**
 * Alert on a known malicious package whose scan reached no verdict. The pre-alert was
 * fire-and-forget; this ensures at least one webhook lands. Never throws.
 */
async function sendIocFallback(item, reason) {
  if (!item.isIOCMatch) return;
  console.log(`[MONITOR] IOC FALLBACK: scan failed for ${item.name}@${item.version}, sending IOC alert`);
  try {
    const url = getWebhookUrl();
    if (url) {
      const payload = {
        embeds: [{
          title: '\u26a0\ufe0f IOC ALERT - Scan Failed for Known Malicious Package',
          color: 0xe74c3c,
          fields: [
            { name: 'Package', value: `${item.name}@${item.version || '?'}`, inline: true },
            { name: 'Source', value: 'IOC Database Match', inline: true },
            { name: 'Error', value: (reason || 'Unknown error').slice(0, 200), inline: false },
            { name: 'Action', value: 'Manual investigation required.', inline: false }
          ],
          footer: { text: `MUAD'DIB IOC Fallback | ${new Date().toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC')}` },
          timestamp: new Date().toISOString()
        }]
      };
      await _deps.sendWebhook(url, payload, { rawPayload: true });
    }
  } catch (webhookErr) {
    console.error(`[MONITOR] IOC fallback webhook failed: ${webhookErr.message}`);
  }
}

/**
 * Process a single item from the scan queue.
 * Encapsulates the full per-package flow: scan -> sandbox -> reputation -> webhook.
 */
async function processQueueItem(item, stats, dailyAlerts, recentlyScanned, downloadsCache, scanQueue, sandboxAvailable) {
  // AbortController: signals the scan to stop after timeout.
  // Prevents zombie scans from continuing expensive work (HTTP, sandbox) in the background.
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), SCAN_TIMEOUT_MS);
  controller.signal.endsAt = Date.now() + SCAN_TIMEOUT_MS;
  delete item._scanFailure;
  try {
    await Promise.race([
      resolveTarballAndScan(item, stats, dailyAlerts, recentlyScanned, downloadsCache, scanQueue, sandboxAvailable, controller.signal),
      new Promise((_, reject) => {
        controller.signal.addEventListener('abort', () => {
          reject(new Error(`Scan timeout after ${SCAN_TIMEOUT_MS / 1000}s`));
        }, { once: true });
      })
    ]);
    if (item._scanFailure) await sendIocFallback(item, item._scanFailure);
  } catch (err) {
    // C2 heavy-lane: the bounded wait expired while the heavy slots were
    // saturated (typical under a spill-drain burst). Not a failure — put the
    // item back at the queue tail (natural backoff) up to HEAVY_REQUEUE_MAX
    // passes; scanPackage runs the final pass without the wait bound. Note:
    // _heavyRetries does not survive a spill (spillItems strips non-re-enqueue
    // fields) — acceptable, the spill drain runs in calm windows anyway.
    if (err && err.code === 'SCAN_INTERRUPTED') {
      // Phase C (work conservation): a protective interruption (EMERGENCY
      // worker terminate) must never silently kill coverage. Exogenous
      // interruptions ONLY — worker_oom/watermark stay no-retry ("an OOM
      // re-OOMs deterministically"). Bounded: 2 reprises, then an explicit
      // dropped/interrupted_max (never 'clean', never an infinite respill —
      // a package engineered to spike RSS gets exactly 2 extra chances).
      const key = `${item.ecosystem}/${item.name}@${item.version}`;
      recentlyScanned.delete(key); // else the drain dedups the re-scan away (F-C1)
      return require('./npm-reader-runtime').handleInterrupt(scanQueue, item, stats, computeInterruptDisposition);
    }
    if (err && (err.code === 'HEAVY_LANE_WAIT_TIMEOUT' || err.code === 'TICKET_WAIT_TIMEOUT')) {
      const decision = computeHeavyRequeue(item);
      if (decision.requeue) {
        stats.heavyLaneRequeues = (stats.heavyLaneRequeues || 0) + 1;
        console.log(`[MONITOR] HEAVY_LANE: requeued ${item.name}@${item.version || '?'} (wait-timeout pass ${decision.retries}/${HEAVY_REQUEUE_MAX})`);
        enqueueScan(scanQueue, item, stats);
        return;
      }
      // Safety net — should be unreachable (the last pass waits unbounded).
    }
    recordError(err, stats);
    console.error(`[MONITOR] Queue error for ${item.name}: ${err.message}`);
    await sendIocFallback(item, err.message);
  } finally {
    clearTimeout(timeoutId);
  }
  maybePersistDailyStats(stats, dailyAlerts);

  // Check daily report between each package scan (not just between poll cycles).
  // Without this, a queue of 50 packages * 3min/each = 150min delay on the report.
  // The scan is over: a report that fails must not put it back.
  try {
    if (isDailyReportDue(stats)) await sendDailyReport(stats, dailyAlerts, recentlyScanned, downloadsCache);
  } catch (err) { console.error(`[MONITOR] Daily report failed: ${err.message}`); }
}

/**
 * Spawn a single worker that pulls from scanQueue until:
 *   - queue is empty, OR
 *   - activeWorkers exceeds targetConcurrency (soft drain on scale-down)
 *
 * Workers are fire-and-forget: they run as background promises tracked
 * in _workerPromises. Node.js is single-threaded so scanQueue.shift()
 * is atomic — no race conditions between workers.
 */
// Items currently being processed (dequeued, possibly still in download/
// extract — a superset of _liveWorkers' scan phase). Read by the daemon's
// bounded-drain shutdown (C7) to spill what a SIGKILL would otherwise lose.
const _inFlightItems = new Set();
function getInFlightItems() {
  return Array.from(_inFlightItems);
}

async function _spawnWorker(scanQueue, stats, dailyAlerts, recentlyScanned, downloadsCache, sandboxAvailable) {
  _activeWorkers++;
  try {
    while (scanQueue.length > 0 && _activeWorkers <= _targetConcurrency) {
      // Phase B (F-B4): during a governor freeze, do NOT dequeue — a dequeued
      // item gets downloaded+extracted before the ticket gate, so pumping
      // while frozen burns network/disk/tmpdirs on scans that cannot be
      // admitted. One pump lane stays open so the governor's liveness
      // admission (1 scan when nothing is in flight) can still flow.
      if (isGovernorFrozen() && (getGovernorState().outstandingCount > 0 || _activeWorkers > 1)) break;
      // AUDIT A2: FIFO by default; priority dequeue when MUADDIB_PRIORITY_DEQUEUE=1.
      // Phase 2: when MUADDIB_FRESH_FIRST=1 and a backlog exists, most lanes take the
      // newest item (fresh-first) while a reserved few keep draining the oldest.
      const newest = shouldPullNewest(_dequeueSeq++, scanQueue.length, _targetConcurrency);
      const item = dequeueScan(scanQueue, { newest });
      if (!item) break;
      _inFlightItems.add(item);
      try {
        await require('./npm-reader-runtime').runTask(scanQueue, item, () =>
          processQueueItem(item, stats, dailyAlerts, recentlyScanned, downloadsCache, scanQueue, sandboxAvailable));
      } finally {
        _inFlightItems.delete(item);
      }
    }
  } finally {
    _activeWorkers--;
  }
}

/**
 * Pure spawn-count decision: how many workers to start given the target concurrency, the number
 * already active, and the queue depth. Never negative (active can exceed target during scale-down)
 * and never more than the backlog. Extracted so the adaptive worker-pool math is unit-testable
 * without spawning real (network-bound) workers.
 */
/**
 * Phase D coupling: cap NEW spawns while the IOC lean projection is in full
 * fallback — every worker spawned in that mode parses the full 223MB
 * iocs.json (~450MB peak EACH); a 12-worker pool in fallback is the exact
 * RSS bomb the lean projection removed. Pure for tests.
 */
const FALLBACK_WORKER_CAP = 4;
function capWorkersForDegradation(toSpawn, activeWorkers, fullFallbackActive) {
  if (!fullFallbackActive) return toSpawn;
  return Math.max(0, Math.min(toSpawn, FALLBACK_WORKER_CAP - activeWorkers));
}

function computeWorkersToSpawn(targetConcurrency, activeWorkers, queueLength) {
  return Math.max(0, Math.min(targetConcurrency - activeWorkers, queueLength));
}

/**
 * Pure requeue decision for a heavy-lane wait-timeout (same extraction
 * rationale as computeWorkersToSpawn). Mutates item._heavyRetries; once the
 * counter passes HEAVY_REQUEUE_MAX the item is NOT requeued again — its next
 * pass through scanPackage waits unbounded instead.
 */
/**
 * Pure disposition for an interrupted scan (phase C). Mutates
 * item.interruptRetries like computeHeavyRequeue does. Bounded at 2 reprises:
 * an attacker whose package triggers a protective interruption on every scan
 * gets exactly two extra chances, then an explicit dropped/interrupted_max —
 * never an infinite respill loop, never 'clean'.
 */
function computeInterruptDisposition(item) {
  const retries = (item.interruptRetries || 0) + 1;
  item.interruptRetries = retries;
  return { retries, giveUp: retries > 2 };
}

function computeHeavyRequeue(item) {
  const retries = (item._heavyRetries || 0) + 1;
  item._heavyRetries = retries;
  return { requeue: retries <= HEAVY_REQUEUE_MAX, retries };
}

// ── RSS-aware worker admission (P1 OOM durable fix) ──
// The pressure breaker is reactive: it stops spawning at HIGH, but the workers already in
// flight overshoot RSS by ~2GB (each isolate + gVisor sandbox ~0.55GB, draining up to
// SCAN_TIMEOUT) before EMERGENCY truncates the queue + kills them. This caps the OVERSHOOT at
// the source — refuse a new spawn when current RSS + one worker's footprint would breach a
// soft ceiling (default 80% of the EMERGENCY RSS limit), leaving headroom for in-flight drain.
const RSS_SOFT_LIMIT_MB = (() => {
  const parsed = parseInt(process.env.MUADDIB_RSS_SOFT_LIMIT_MB, 10);
  if (Number.isFinite(parsed) && parsed > 0) return parsed;
  const hard = parseInt(process.env.MUADDIB_RSS_LIMIT_MB, 10);
  const base = (Number.isFinite(hard) && hard > 0) ? hard : 8500;
  return Math.round(base * 0.80);
})();
const EST_WORKER_RSS_MB = (() => {
  const parsed = parseInt(process.env.MUADDIB_EST_WORKER_RSS_MB, 10);
  return (Number.isFinite(parsed) && parsed > 0) ? parsed : 600;
})();

/**
 * Pure: how many NEW scan workers the current RSS headroom allows under the soft ceiling.
 * `currentRssBytes` already includes the active workers, so this answers "how many MORE fit".
 * Returns 0 (never negative) once RSS reaches the soft limit — existing workers are NOT killed
 * here, they drain and free memory; ensureWorkers keeps the queue alive with 1 worker if
 * nothing is running. softLimitMb / estWorkerMb are injectable for tests.
 */
function rssAdmissionCap(currentRssBytes, softLimitMb = RSS_SOFT_LIMIT_MB, estWorkerMb = EST_WORKER_RSS_MB) {
  const headroomMb = softLimitMb - (currentRssBytes / 1024 / 1024);
  if (headroomMb <= 0) return 0;
  return Math.max(0, Math.floor(headroomMb / estWorkerMb));
}

/**
 * Ensure the target number of workers are running. Non-blocking: spawns
 * missing workers as background promises. Called from the daemon main loop
 * every PROCESS_LOOP_INTERVAL (2s), and after concurrency adjustments.
 */
function ensureWorkers(scanQueue, stats, dailyAlerts, recentlyScanned, downloadsCache, sandboxAvailable) {
  if (scanQueue.length === 0) return;
  let toSpawn = computeWorkersToSpawn(_targetConcurrency, _activeWorkers, scanQueue.length);
  if (toSpawn <= 0) return;

  // RSS-aware admission (P1 OOM durable fix): cap NEW spawns by memory headroom so the
  // in-flight worker set can't overshoot the soft RSS ceiling. Never fully deadlock: if
  // headroom is gone AND nothing is running, allow exactly one so the queue still makes
  // forward progress (its completion frees memory). Bounds peak RSS BEFORE the reactive breaker.
  const rssNow = process.memoryUsage().rss;
  const rssCap = rssAdmissionCap(rssNow);
  if (toSpawn > rssCap) {
    if (rssCap === 0 && _activeWorkers === 0) {
      toSpawn = 1;
    } else {
      console.log(`[MONITOR] RSS admission: capping spawn ${toSpawn}->${rssCap} (rss=${Math.round(rssNow / 1024 / 1024)}MB soft=${RSS_SOFT_LIMIT_MB}MB active=${_activeWorkers})`);
      toSpawn = rssCap;
    }
  }
  if (toSpawn <= 0) return;

  // Phase D: ioc:full-fallback caps the pool (see capWorkersForDegradation).
  try {
    const { isDegraded } = require('./degradation.js');
    const capped = capWorkersForDegradation(toSpawn, _activeWorkers, isDegraded('ioc:full-fallback'));
    if (capped < toSpawn) {
      console.warn(`[MONITOR] DEGRADATION cap: spawning ${capped} instead of ${toSpawn} (ioc:full-fallback active — each fallback worker costs ~450MB parse)`);
      toSpawn = capped;
    }
  } catch { /* registry optional */ }
  if (toSpawn <= 0) return;

  console.log(`[MONITOR] Spawning ${toSpawn} worker(s) (active: ${_activeWorkers}, target: ${_targetConcurrency}, queue: ${scanQueue.length})`);
  for (let i = 0; i < toSpawn; i++) {
    const p = _spawnWorker(scanQueue, stats, dailyAlerts, recentlyScanned, downloadsCache, sandboxAvailable)
      .catch(err => console.error('[MONITOR] Worker error:', err.message))
      .finally(() => _workerPromises.delete(p));
    _workerPromises.add(p);
  }
}

/**
 * Wait for all active workers to finish. Used for:
 *   - Graceful shutdown (drain in-flight scans)
 *   - Tests (backward-compatible await)
 */
async function drainWorkers() {
  if (_workerPromises.size === 0) return;
  await Promise.all(_workerPromises);
}

/**
 * Backward-compatible processQueue: ensure workers + await completion.
 * Used by tests and the initial sequential scan at startup.
 * The daemon main loop uses ensureWorkers() directly (non-blocking).
 */
async function processQueue(scanQueue, stats, dailyAlerts, recentlyScanned, downloadsCache, sandboxAvailable) {
  if (scanQueue.length === 0) return;
  ensureWorkers(scanQueue, stats, dailyAlerts, recentlyScanned, downloadsCache, sandboxAvailable);
  await drainWorkers();
}

/**
 * Wrapper to resolve PyPI tarball URLs before scanning.
 * For npm packages, tarballUrl is already set from the registry response.
 * For PyPI packages, we need to fetch the JSON API to get the tarball URL.
 */
/**
 * A task that stops before any scan because the registry gave no archive for it: one
 * ledger line on the non-scanned side ('dropped'), never clean, never silent.
 */
function ledgerUnresolved(item, reason, detail) {
  item._scanFailure = detail || reason;
  appendScanLedger({ name: item.name, version: item.version, ecosystem: item.ecosystem, outcome: 'dropped',
    firstPublish: item.firstPublish, source: reason });
}

/** npm answered "not found": try again later, or after the last try report the release as not found. */
function handleNotServed(item, err, stats, scanQueue, signal) {
  if (signal && signal.aborted) return;
  const label = item.version ? `${item.name}@${item.version}` : item.name;
  if (require('./npm-reader-runtime').postpone(scanQueue, item)) {
    console.log(`[MONITOR] NPM RETRY: ${label} not served yet (try ${triesOf(item)})`);
    return;
  }
  console.error(`[MONITOR] ERROR resolving npm tarball for ${label}: ${err.message} - not found after ${triesOf(item)} tries`);
  ledgerUnresolved(item, 'version_introuvable', err.message);
  recordError(err, stats);
}

function registryFailureReason(err) {
  return /HTTP 404\b/.test(err.message || '') ? 'version_introuvable' : 'registry_error';
}

async function resolveTarballAndScan(item, stats, dailyAlerts, recentlyScanned, downloadsCache, scanQueue, sandboxAvailable, signal) {
  if (signal && signal.aborted) return;

  let document = null;
  if (item.ecosystem === 'npm') {
    // Old persisted tasks can have an URL without its digest. Resolve the
    // requested release again, even if the old URL looks plausible.
    let npmInfo = item._npmInfo || null;
    document = createScanDocument(item.name, { signal, kept: keptDocuments.take(item) });
    try {
      if (!item.tarballUrl || item.integrity === undefined) {
        const resolved = await getNpmLatestTarball(item.name, item.version, { ...versionLimit(item), document });
        // Real-time prefetch can win the race while the registry call is pending.
        if (item.tarballUrl && item.integrity !== undefined) {
          npmInfo = item._npmInfo || null;
        } else {
          npmInfo = resolved;
          if (!npmInfo.tarball || (item.version && item.version !== npmInfo.version)) {
            // A waiting release: this may be an old copy of the document.
            if (item.notServed && require('./npm-reader-runtime').postpone(scanQueue, item)) return;
            console.log(`[MONITOR] SKIP: ${item.name} - no tarball URL found on npm for ${item.version || 'latest'}`);
            ledgerUnresolved(item, 'version_introuvable');
            return;
          }
          // A task that already had its URL went through the burst/ATO decisions below when
          // it was first resolved: only its digest is missing, do not take them twice.
          const pinOnly = !!item.tarballUrl;
          item.tarballUrl = npmInfo.tarball;
          item.integrity = npmInfo.integrity;
          if (!item.version) item.version = npmInfo.version;
          item.unpackedSize = npmInfo.unpackedSize;
          item.registryScripts = npmInfo.scripts;
          if (pinOnly) npmInfo = null;
        }
      }

      if (npmInfo) {
        // No history: the burst below cannot be seen.
        if (npmInfo.alone) document.skip('burst');
        // ATO signature: most-recently-published version differs from current
        // dist-tags.latest. Pattern observed in TeamPCP / @antv 2026-05-19:
        // attacker publishes 1-2 versions per package but does NOT bump the latest
        // tag. semver resolution on `npm install <pkg>@^x.y` still pulls the
        // malicious version. The mismatch is a strong ATO signal — legitimate
        // maintainers almost always move latest when publishing. A prerelease is excluded,
        // as in ingestion.js evaluateBurstAtoTrigger: `npm install` and ^x.y.z ranges do not
        // pull it (it is still scanned as this version).
        if (npmInfo.latestTagVersion && item.version && item.version !== npmInfo.latestTagVersion &&
            !isPrereleaseVersion(item.version)) {
          item.atoSignal = true;
          console.log(`[MONITOR] ATO SIGNAL: ${item.name}@${item.version} published but dist-tags.latest=${npmInfo.latestTagVersion}`);
        }

        // Burst-publish coverage: enqueue extra versions published in the same
        // recent window. Single change event in the CouchDB feed can correspond
        // to multiple version publishes when the attacker fires several in a
        // burst (TeamPCP averaged ~2 versions per package). Without this we'd
        // only scan whichever version happened to be the most recent at resolution
        // time, racing the publish stream.
        const recents = Array.isArray(npmInfo.recentVersions) ? npmInfo.recentVersions : [];
        // Phase 2b: burst = TRUE count of versions of this name in the recent window
        // (uncapped recentWindowCount), NOT the capped extras list — so a 96-version Miasma
        // burst is distinguishable from a legit multi-version day. At/above the threshold,
        // flag the item (protects it + its extras from queue-cap eviction) and fire ONE
        // burst pre-alert per name (deduped, bounded).
        const burstCount = Number.isFinite(npmInfo.recentWindowCount) ? npmInfo.recentWindowCount : (recents.length + 1);
        const isBurst = burstCount >= BURST_PREALERT_MIN_VERSIONS;
        if (isBurst) {
          item.isBurst = true;
          // Anti-flood (notification only — the burst versions are STILL queued and scanned
          // below regardless; muting the heads-up never weakens detection):
          //  1) Established packages (mature + many versions) bursting are monorepo / CI
          //     nightly churn, not the Shai-Hulud account-takeover signal (that is a NEW /
          //     low-reputation package suddenly bursting). A real takeover of an established
          //     package is still caught by the per-version scan + the atoSignal above.
          //  2) 24h cooldown per package so a package re-bursting all day pings at most once.
          const _np = item._npmInfo || npmInfo || {};
          const _established = Number.isFinite(_np.age_days) && _np.age_days > 730 &&
            Number.isFinite(_np.version_count) && _np.version_count > 100;
          const _now = Date.now();
          const _last = _burstAlerted.get(item.name);
          const _onCooldown = _last && (_now - _last) < BURST_ALERT_COOLDOWN_MS;
          if (!_established && !_onCooldown) {
            if (_burstAlerted.size >= BURST_ALERTED_MAX) _burstAlerted.clear();
            _burstAlerted.set(item.name, _now);
            stats.burstPreAlerts = (stats.burstPreAlerts || 0) + 1;
            console.log(`[MONITOR] BURST PRE-ALERT: ${item.name} — ${burstCount} versions in the recent window`);
            sendBurstPreAlert(item.name, burstCount, item.ecosystem).catch(err => {
              console.error(`[MONITOR] burst pre-alert webhook failed for ${item.name}: ${err.message}`);
            });
          }
        }
        for (const recent of recents) {
          if (!recent || !recent.tarball || !recent.version) continue;
          // Same key as the scan-time dedup below, else the guard never matches.
          const dedupeKey = `npm/${item.name}@${recent.version}`;
          if (isTaken(recentlyScanned, dedupeKey)) continue;
          if (!admitBurstExtra(recent, {
            parent: item, parentScripts: npmInfo.scripts, isBurst,
            established: isEstablishedPackage(item._npmInfo || npmInfo),
            queueLength: require('./npm-reader-runtime').backlogSize(scanQueue),
          })) continue;
          enqueueScan(scanQueue, {
            _npmSeq: item._npmSeq,
            _npmSource: item._npmSource,
            name: item.name,
            version: recent.version,
            ecosystem: 'npm',
            tarballUrl: recent.tarball,
            integrity: recent.integrity,
            unpackedSize: recent.unpackedSize || 0,
            registryScripts: recent.scripts || null,
            atoSignal: item.atoSignal === true,
            isBurst,
            isATOBurstExtra: true,
          }, stats);
        }

        // Fast-track decision: large packages (>15MB) with no lifecycle scripts and no IOC match.
        // Fast-track packages get: quick static scan (package.json + shell only), no AST,
        // no sandbox, no LLM, no archiving. Exits in ~2-3s instead of 30-300s.
        // ATO-signalled packages bypass fast-track regardless of size — we want
        // the full pipeline (AST + sandbox) on anything that smells like an ATO.
        const FAST_TRACK_SIZE_BYTES = 15 * 1024 * 1024;
        if (!item.isIOCMatch && !item.atoSignal && (item.unpackedSize || 0) > FAST_TRACK_SIZE_BYTES) {
          const scripts = item.registryScripts || {};
          if (!scripts.preinstall && !scripts.postinstall && !scripts.install) {
            item.fastTrack = true;
          }
        }

        // Free the packument-derived metadata once the per-item decisions are
        // made — keeps queue items lean (a 28k-item queue × full packument JSON
        // would be tens of MB of useless heap).
        if (item._npmInfo) delete item._npmInfo;
      }
    } catch (err) {
      if (isNotServed(err)) return handleNotServed(item, err, stats, scanQueue, signal);
      console.error(`[MONITOR] ERROR resolving npm tarball for ${item.name}: ${err.message}`);
      ledgerUnresolved(item, registryFailureReason(err), err.message);
      recordError(err, stats);
      return;
    }
  }
  if (item.ecosystem === 'pypi' && (!item.tarballUrl || item.integrity === undefined)) {
    try {
      const pypiInfo = await getPyPITarballUrl(item.name, item.version || '');
      if (!pypiInfo.url) {
        if (!pypiInfo.releaseFound && setAside(scanQueue, item)) return;
        // No sdist / .tar.gz / wheel — likely a legacy egg or msi-only
        // release. Clean skip: do NOT touch stats.scanned or stats.errors
        // (those would distort the Commit 1 coverage ratios). The dedicated
        // pypiSkippedNoArchive counter surfaces volume in the daily report.
        stats.pypiSkippedNoArchive = (stats.pypiSkippedNoArchive || 0) + 1;
        console.log(`[MONITOR] SKIP: ${item.name} — no tarball URL found on PyPI`);
        ledgerUnresolved(item, pypiInfo.releaseFound ? 'unsupported_archive' : 'version_introuvable');
        return;
      }
      item.tarballUrl = pypiInfo.url;
      item.integrity = pypiInfo.integrity;
      if (!item.version) item.version = pypiInfo.version;
    } catch (err) {
      if (registryFailureReason(err) === 'version_introuvable' && setAside(scanQueue, item)) return;
      console.error(`[MONITOR] ERROR resolving PyPI tarball for ${item.name}: ${err.message}`);
      ledgerUnresolved(item, registryFailureReason(err), err.message);
      recordError(err, stats);
      return;
    }
  }

  // Deferred IOC PRE-ALERT for versioned IOCs (version now known after registry resolution).
  // Wildcard IOCs already triggered PRE-ALERT in changes stream / RSS polling.
  if (item.version && !item.isIOCMatch) {
    try {
      const iocs = loadCachedIOCs();
      const versionMatch = matchVersionedIOC(iocs, item.name, item.version);
      if (versionMatch) {
        item.isIOCMatch = true;
        console.log(`[MONITOR] IOC PRE-ALERT: ${item.name}@${item.version} — versioned IOC match`);
        stats.iocPreAlerts = (stats.iocPreAlerts || 0) + 1;
        require('./npm-prealert-reference').sendVersioned(item).catch(err => {
          console.error(`[MONITOR] IOC pre-alert webhook failed for ${item.name}: ${err.message}`);
        });
      }
    } catch { /* IOC load failure is non-fatal */ }
  }

  // Deduplication: skip if already scanned in the last 24h
  const dedupeKey = `${item.ecosystem}/${item.name}@${item.version}`;
  if (isTaken(recentlyScanned, dedupeKey)) {
    const why = recentlyScanned.has(dedupeKey) ? 'already scanned' : 'scan in progress';
    console.log(`[MONITOR] SKIP (${why}): ${item.name}@${item.version}`);
    return;
  }
  try {
    await scanOnce(recentlyScanned, dedupeKey, RECENTLY_SCANNED_MAX, signal, onReceived =>
      scanResolved(item, stats, dailyAlerts, recentlyScanned, downloadsCache, scanQueue, sandboxAvailable, signal, onReceived, document));
  } catch (err) {
    if (err?.code !== 'RELEASE_NOT_SERVED') throw err;
    handleNotServed(item, err, stats, scanQueue, signal);
  }
}

/** Scan a resolved release. `onReceived` is called once its archive is there. */
async function scanResolved(item, stats, dailyAlerts, recentlyScanned, downloadsCache, scanQueue, sandboxAvailable, signal, onReceived, document) {
  // Abort check: if timeout fired during URL resolution or dedup, bail out
  if (signal && signal.aborted) return;

  // Temporal analysis: check for sudden lifecycle script changes (npm only)
  // Webhooks are deferred until after sandbox confirms the threat
  let temporalResult = null;
  let astResult = null;
  let publishResult = null;
  let maintainerResult = null;

  const TEMPORAL_LOAD_SHED_THRESHOLD = 2000;
  const skipTemporal = item.fastTrack || require('./npm-reader-runtime').backlogSize(scanQueue) > TEMPORAL_LOAD_SHED_THRESHOLD;
  if (item.ecosystem === 'npm' && !skipTemporal) {
    // Run all 4 temporal checks in parallel — each is independent.
    // The AST diff downloads two archives per package.
    // Load-shed when queue > 2000: temporal analysis is a luxury during catch-up.
    [temporalResult, astResult, publishResult, maintainerResult] = await document.temporal(item.version, dailyAlerts);
  } else if (skipTemporal && item.ecosystem === 'npm' && !item.fastTrack) {
    stats.temporalLoadShed = (stats.temporalLoadShed || 0) + 1; // P2.2: count the coverage degradation
    console.log(`[MONITOR] TEMPORAL LOAD-SHED: ${item.name}@${item.version} (queue=${require('./npm-reader-runtime').backlogSize(scanQueue)} > ${TEMPORAL_LOAD_SHED_THRESHOLD})`);
  }

  // Abort check: if timeout fired during temporal checks, skip the expensive scan
  if (signal && signal.aborted) return;

  // Stage 2 — Pass A triage. Decides whether the static scan runs all 20
  // scanners or a quick_scan subset. Defaults to full when:
  //   - env MUADDIB_TRIAGE_MODE !== 'enforce' (off | shadow | unset)
  //   - the item is fastTrack-elected (already a more aggressive subset)
  //   - any suspect signal flips triageRisk to 'full'
  // Shadow mode computes + logs the decision but still runs full — safe way
  // to observe classification share before flipping enforce.
  const triageMode = (process.env.MUADDIB_TRIAGE_MODE || 'off').toLowerCase();
  let effectiveScanMode = 'full';
  if (triageMode !== 'off' && !item.fastTrack) {
    let triageMeta = null;
    if (item.ecosystem === 'npm') {
      // Stage 2.1 — Stage 1 pre-resolve already fetched the packument and
      // (Stage 2.1) computed age_days + version_count, plus parallel-fetched
      // weekly_downloads. Read those directly to skip the second
      // registry round-trip via getPackageMetadata. Fallback to the lazy
      // metadata fetch only when _npmInfo is absent (lazy-resolve path).
      if (item._npmInfo) {
        triageMeta = {
          age_days: item._npmInfo.age_days,
          version_count: item._npmInfo.version_count,
          weekly_downloads: item._npmInfo.weekly_downloads,
        };
      } else {
        try {
          triageMeta = await document.metadata(item.version);
        } catch { /* metadata unavailable → triageRisk will see null and pick 'full' */ }
      }
    } else if (item.ecosystem === 'pypi') {
      triageMeta = item._pypiInfo || null;
    }
    const triage = triageRisk(item, triageMeta);
    item.scanMode = triage.mode;
    stats.triageQuick = (stats.triageQuick || 0) + (triage.mode === 'quick' ? 1 : 0);
    stats.triageFull = (stats.triageFull || 0) + (triage.mode === 'full' ? 1 : 0);
    console.log(`[TRIAGE] ${item.name}@${item.version || '?'}: mode=${triage.mode} reasons=[${triage.reasons.join(',') || 'none'}]${triageMeta?.dependency_change ? ' deps=' + triageMeta.dependency_change.status : ''}`);
    if (triageMode === 'enforce') effectiveScanMode = triage.mode;
  }

  let damaged = null; // compressed data that no installer accepts: scanned as far as it goes, and still a failure for a known malware
  const scanResult = await scanPackage(item.name, item.version, item.ecosystem, item.tarballUrl, {
    onReceived,
    onDamaged: reason => { damaged = reason; },
    integrity: item.integrity,
    unpackedSize: item.unpackedSize || 0,
    registryScripts: item.registryScripts || null,
    _cacheTrigger: item._cacheTrigger || null,
    fastTrack: item.fastTrack || false,
    scanMode: effectiveScanMode,
    // C2 heavy-lane: pass count set by computeHeavyRequeue — at
    // HEAVY_REQUEUE_MAX the final pass waits for its slot unbounded.
    _heavyRetries: item._heavyRetries || 0
  }, stats, dailyAlerts, recentlyScanned, downloadsCache, scanQueue, sandboxAvailable, signal, document);
  // Coverage numerator: one count per unique (ecosystem, name, version) that
  // reaches a scan attempt. Excludes ATO burst extras that lose the dedup
  // race, retries, size-cap rejections - those inflate stats.scanned but
  // would distort the "% of publishes we covered" reading.
  stats.uniqueScanAttempts = (stats.uniqueScanAttempts || 0) + 1;
  if (scanResult?.scanFailed || damaged) item._scanFailure = scanResult?.scanFailed || damaged;
  const sandboxResult = scanResult && scanResult.sandboxResult;
  const staticClean = scanResult && scanResult.staticClean;

  // FP rate tracking + ML label refinement — the decision itself lives in
  // classifySandboxOutcome (pure, exported); this block performs the side effects.
  if (scanResult && !scanResult.unclassified) {
    const outcome = classifySandboxOutcome({
      staticClean,
      sandboxResult,
      hasHCThreats: scanResult.hasHCThreats || false,
      isDormant: scanResult.isDormant || false,
      staticScore: scanResult.staticScore || 0
    });
    switch (outcome) {
      case 'inconclusive_timeout':
        // Sandbox timeout: cannot conclude — do NOT relabel (neither fp nor confirmed)
        updateScanStats('sandbox_inconclusive');
        console.log(`[MONITOR] SANDBOX INCONCLUSIVE (timeout): ${item.name} — keeping original label`);
        break;
      case 'relabel_blocked_hc':
        updateScanStats('sandbox_inconclusive');
        console.log(`[MONITOR] RELABEL BLOCKED (HC threats): ${item.name} — sandbox clean but has high-confidence malice types, keeping suspect label`);
        break;
      case 'relabel_blocked_static':
        updateScanStats('sandbox_inconclusive');
        console.log(`[MONITOR] RELABEL BLOCKED (high static): ${item.name} — static score=${scanResult.staticScore || 0}, keeping suspect label`);
        break;
      case 'unconfirmed':
        updateScanStats('sandbox_unconfirmed');
        relabelRecords({ name: item.name, version: item.version, ecosystem: item.ecosystem }, 'unconfirmed');
        break;
      case 'confirmed':
        updateScanStats('confirmed');
        relabelRecords({ name: item.name, version: item.version, ecosystem: item.ecosystem }, 'confirmed', sandboxResult.findings.length);
        break;
      case 'inconclusive_install_error':
        // Sandbox score > 0 but no detailed findings = install error
        updateScanStats('sandbox_inconclusive');
        console.log(`[MONITOR] SANDBOX INCONCLUSIVE: ${item.name} score=${sandboxResult.score} but 0 findings — probable install error`);
        break;
      case 'suspect':
        updateScanStats('suspect');
        break;
      // null: static-clean package — nothing to classify
    }
  }

  // Temporal anomaly handling: persist findings and send webhooks for CRITICAL/HIGH
  const hasSuspiciousTemporal = (temporalResult && temporalResult.suspicious)
    || (astResult && astResult.suspicious)
    || (publishResult && publishResult.suspicious)
    || (maintainerResult && maintainerResult.suspicious);

  if (hasSuspiciousTemporal) {
    // Collect all temporal findings for persistence
    const temporalFindings = [];
    if (temporalResult && temporalResult.suspicious) temporalFindings.push({ type: 'lifecycle', data: temporalResult });
    if (astResult && astResult.suspicious) temporalFindings.push({ type: 'ast_diff', data: astResult });
    if (publishResult && publishResult.suspicious) temporalFindings.push({ type: 'publish', data: publishResult });
    if (maintainerResult && maintainerResult.suspicious) temporalFindings.push({ type: 'maintainer', data: maintainerResult });

    // Always persist temporal detections
    appendTemporalDetection(item.name, item.version, temporalFindings);

    if (sandboxResult && sandboxResult.score === 0) {
      // DORMANT SUSPECT log is handled by trySendWebhook() (authoritative, uses adjusted score).
      // Only log FALSE POSITIVE here for packages that didn't reach the webhook threshold.
      const riskScore = (scanResult && scanResult.staticScore) || 0;
      if (riskScore < 20) {
        console.log(`[MONITOR] FALSE POSITIVE (sandbox clean, no alert): ${item.name}@${item.version}`);
      }
    } else if (staticClean && !sandboxResult) {
      // Temporal CRITICAL/HIGH with static clean → reclassify as SUSPECT for stats
      const temporalMaxSev = getTemporalMaxSeverity(temporalResult, astResult, publishResult, maintainerResult);
      if (temporalMaxSev === 'CRITICAL' || temporalMaxSev === 'HIGH') {
        console.log(`[MONITOR] Temporal ${temporalMaxSev} preserved despite static clean scan: ${item.name}@${item.version}`);
        console.log(`[MONITOR] SUSPECT (temporal anomaly, logged only): ${item.name}@${item.version}`);
        stats.suspect++;
        stats[scanResult.incomplete ? 'incomplete' : 'clean']--;
        updateScanStats('suspect');
        // Send webhook for CRITICAL/HIGH temporal findings that aren't sandbox-clean
        if (temporalResult && temporalResult.suspicious) await tryTemporalAlert(temporalResult);
        if (astResult && astResult.suspicious) await tryTemporalAstAlert(astResult);
      } else {
        console.log(`[MONITOR] FALSE POSITIVE (static clean, no alert): ${item.name}@${item.version}`);
      }
    } else {
      // Not static-clean and no sandbox / sandbox positive — send webhooks
      if (temporalResult && temporalResult.suspicious) await tryTemporalAlert(temporalResult);
      if (astResult && astResult.suspicious) await tryTemporalAstAlert(astResult);
    }
  }
}

module.exports = {
  ledgerFloorFields,
  workerRegistryMeta,
  // Constants
  SCAN_CONCURRENCY,
  SCAN_TIMEOUT_MS,
  STATIC_SCAN_TIMEOUT_MS,
  LARGE_PACKAGE_SIZE,
  FIRST_PUBLISH_SANDBOX_MAX_QUEUE,
  FIRST_PUBLISH_SANDBOX_ENABLED,
  SANDBOX_SCORE_THRESHOLD,
  computeSandboxScoreThreshold,
  SANDBOX_REVALIDATE_MS,
  KNOWN_BUNDLED_FILES,
  KNOWN_BUNDLED_PATHS,
  ML_EXCLUDED_DIRS,
  TEST_PATTERNS,
  TEST_FILE_PATTERN,
  SCAN_WORKER_PATH,

  // Adaptive concurrency
  getTargetConcurrency,
  setTargetConcurrency,
  getActiveWorkers,
  terminateAllWorkers,
  computeWorkersToSpawn,
  rssAdmissionCap,
  ensureWorkers,
  drainWorkers,

  // Functions
  isBundledToolingOnly,
  recordTrainingSample,
  countPackageFiles,
  measureJsWeight,
  computeHeavyRequeue,
  classifyNativeShard,
  shouldSkipSandbox,
  runScanInWorker,
  _deps,
  registerWorkerMessageHandler,
  unregisterWorkerMessageHandler,
  computeSandboxGate,
  classifySandboxOutcome,
  getInFlightItems,
  computeInterruptDisposition,
  capWorkersForDegradation,
  scanPackage,
  timeoutPromise,
  detectSkillMdBundled,
  isDailyReportDue,
  processQueueItem,
  processQueue,
  resolveTarballAndScan
};
