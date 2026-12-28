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
'use strict';

/**
 * Escalation queue: a package whose ordinary sandbox run ran out of memory (code 137) or of disk
 * (ENOSPC at the install) runs again in the escalation profile (launcher and buildDockerArgs:
 * 1024 MiB, 768 MiB for the install, first victim of the sandbox slice), every time offset
 * planned for it. Until then its result stays INCONCLUSIVE: a package cannot escape the +72 h
 * and +168 h runs by filling the memory at +0 h.
 *
 * One escalation run at a time. Requeues: only an escalation run that runs out again at its own
 * limits counts (ESCALATION_MAX_RETRIES); a busy launcher (no slot, too many clients, the slice too
 * full for an escalation run) and a run killed by the slice limit (the slice's own out-of-memory
 * count rose during the run, sandbox/envelope.js) are not failures of the package and requeue
 * without counting, bounded by the lifetime ESCALATION_TTL_MS. Bounded queue (ESCALATION_QUEUE_MAX), persisted across restarts.
 */

const fs = require('fs');
const path = require('path');
const { runSandbox } = require('../sandbox/index.js');
const { findArchivedTarball } = require('./tarball-archive.js');
const { isCanaryEnabled } = require('./classify.js');
const { atomicWriteFileSync } = require('./state.js');
const { dataPath } = require('../shared/data-dir.js');
const { deferredDeadlineMs, followUpSandboxResult, recordNoSandbox, foundBy } = require('./deferred-sandbox.js');
const { envelopeOomCount } = require('../sandbox/envelope.js');

const ESCALATION_QUEUE_MAX = 200;
const ESCALATION_TTL_MS = 24 * 60 * 60 * 1000;
const ESCALATION_MAX_RETRIES = 2;
const ESCALATION_WORKER_INTERVAL_MS = 30_000;
const ESCALATION_STATE_FILE = dataPath('escalation-queue.json');

const _queue = [];
const _seen = new Set();
let _busy = false;
// The item being processed: off the queue but not done. Saved with the queue, so that a restart
// during its run (or its follow-up) runs it again instead of losing it.
let _inflight = null;
let _timer = null;
let _runSandboxFn = runSandbox;
let _envelopeOomFn = envelopeOomCount;

const keyOf = (item) => `${item.name}@${item.version}`;

/**
 * Queue a package for escalation when its sandbox result asks for it (result.escalate).
 * @returns {boolean} true when queued
 */
function escalateIfNeeded(sandboxResult, item) {
  if (!sandboxResult || !sandboxResult.escalate || !item || !item.name || !item.version) return false;
  const key = keyOf(item);
  if (_seen.has(key)) {
    console.log(`[ESCALATION] DEDUP: ${key} already queued`);
    return false;
  }
  if (_queue.length >= ESCALATION_QUEUE_MAX) {
    console.log(`[ESCALATION] QUEUE FULL: ${key} not queued (${ESCALATION_QUEUE_MAX} items), stays INCONCLUSIVE`);
    return false;
  }
  const { cause, plannedRuns } = sandboxResult.escalate;
  _queue.push({
    name: item.name, version: item.version, ecosystem: item.ecosystem || 'npm', tier: item.tier,
    riskScore: item.riskScore || 0, staticResult: item.staticResult || null, found: foundBy(item),
    plannedRuns: Number.isInteger(plannedRuns) && plannedRuns >= 1 ? plannedRuns : 1,
    cause: cause || 'unknown', enqueuedAt: Date.now(), retries: 0
  });
  _seen.add(key);
  console.log(`[ESCALATION] QUEUED: ${key} (out of ${cause === 'ENOSPC' ? 'disk' : 'memory'} in the ordinary run, ${plannedRuns} run(s) planned, queue=${_queue.length})`);
  return true;
}

/** @returns {boolean} true while the package waits for its escalation run or is in it */
const isQueued = (key) => _seen.has(key) || (_inflight !== null && keyOf(_inflight) === key);

function pruneExpired() {
  const now = Date.now();
  for (let i = _queue.length - 1; i >= 0; i--) {
    if (now - _queue[i].enqueuedAt > ESCALATION_TTL_MS) {
      const [item] = _queue.splice(i, 1);
      _seen.delete(keyOf(item));
      recordNoSandbox(item);
      console.log(`[ESCALATION] EXPIRED: ${keyOf(item)} (age ${((now - item.enqueuedAt) / 3600000).toFixed(1)} h), stays INCONCLUSIVE`);
    }
  }
}

function requeue(item) {
  _queue.push(item);
  _seen.add(keyOf(item));
}

/** Run the next escalation, one at a time. Exported for testing. */
async function processEscalationItem(stats) {
  pruneExpired();
  if (_busy || _queue.length === 0) return null;
  const item = _queue.shift();
  const key = keyOf(item);
  _seen.delete(key);
  _inflight = item;
  try {
    return await runTaken(item, key, stats);
  } finally {
    _inflight = null;
  }
}

async function runTaken(item, key, stats) {
  _busy = true;
  const deadlineMs = deferredDeadlineMs(item.plannedRuns);
  const ac = new AbortController();
  const deadline = setTimeout(() => ac.abort(), deadlineMs);
  const startedAt = Date.now();
  let result = null;
  let outcome = 'error';
  console.log(`[ESCALATION] PROCESSING: ${key} (cause=${item.cause}, runs=${item.plannedRuns}, requeues=${item.retries}/${ESCALATION_MAX_RETRIES})`);
  const oomBefore = _envelopeOomFn();
  let oomAfter;
  try {
    const tarballPath = findArchivedTarball(item.name, item.version, [item.enqueuedAt, Date.now()]);
    result = await _runSandboxFn(item.name, {
      canary: isCanaryEnabled(), skipSemaphore: true, maxRuns: item.plannedRuns, signal: ac.signal,
      version: item.version, tarballPath, profile: 'escalation'
    });
    outcome = ac.signal.aborted ? 'aborted' : 'completed';
    oomAfter = _envelopeOomFn();
  } catch (err) {
    if (err && err.code === 'LAUNCHER_BUSY') {
      outcome = 'busy';
      requeue(item); // not a failure of the package: no requeue counted, bounded by the lifetime
      console.log(`[ESCALATION] BUSY: ${key} requeued (launcher or slice busy, not counted)`);
    } else {
      console.error(`[ESCALATION] ERROR: ${key} — ${err && err.message}, stays INCONCLUSIVE`);
      recordNoSandbox(item);
    }
    return null;
  } finally {
    clearTimeout(deadline);
    _busy = false;
    const started = result && Array.isArray(result.all_runs) ? result.all_runs.length : '-';
    console.log(`[ESCALATION] RUN STATS: ${key} runs=${started}/${item.plannedRuns} duration_ms=${Date.now() - startedAt} deadline_ms=${deadlineMs} outcome=${outcome}`);
  }
  if (stats) stats.escalationProcessed = (stats.escalationProcessed || 0) + 1;

  if (result && result.resourceLimited) {
    // Out of memory while the slice (all the sandboxes) reached its limit: the escalation run is
    // the slice's first victim (oom-score-adj), so the package did not reach its own 1024 MiB.
    // The count covers the whole call, not one run: when both happen, the requeue is not counted
    // (more attempts, bounded by the lifetime). Out of disk is the run's own install limit.
    if (result.resourceLimited === '137') {
      if (oomBefore === null || oomAfter === null) {
        console.log(`[ESCALATION] ${key}: slice out-of-memory count unreadable, out of memory counted as its own limit`);
      } else if (oomAfter > oomBefore) {
        requeue(item);
        console.log(`[ESCALATION] ENVELOPE OOM: ${key} killed while the sandbox slice reached its limit (slice oom +${oomAfter - oomBefore}), requeued (not counted, requeues ${item.retries}/${ESCALATION_MAX_RETRIES})`);
        return result;
      }
    }
    if (item.retries < ESCALATION_MAX_RETRIES) {
      item.retries++;
      requeue(item);
      console.log(`[ESCALATION] REQUEUED: ${key} out of ${result.resourceLimited === 'ENOSPC' ? 'disk' : 'memory'} again (requeue ${item.retries}/${ESCALATION_MAX_RETRIES})`);
    } else {
      console.log(`[ESCALATION] EXHAUSTED: ${key} out of resources at the escalation limits after ${ESCALATION_MAX_RETRIES} requeues, stays INCONCLUSIVE`);
      recordNoSandbox(item);
    }
    return result;
  }
  await followUpSandboxResult(item, result, 'ESCALATION');
  return result;
}

function startEscalationWorker(stats) {
  if (_timer) return;
  _timer = setInterval(() => { processEscalationItem(stats).catch((e) => console.error(`[ESCALATION] WORKER ERROR: ${e.message}`)); }, ESCALATION_WORKER_INTERVAL_MS);
  if (_timer.unref) _timer.unref();
  console.log(`[ESCALATION] Worker started (interval=${ESCALATION_WORKER_INTERVAL_MS / 1000}s, max=${ESCALATION_QUEUE_MAX}, ttl=${ESCALATION_TTL_MS / 3600000}h, requeues=${ESCALATION_MAX_RETRIES})`);
}

function stopEscalationWorker() {
  if (_timer) clearInterval(_timer);
  _timer = null;
}

function persistEscalationQueue() {
  try {
    const items = _inflight && !_queue.includes(_inflight) ? [_inflight, ..._queue] : _queue;
    if (items.length === 0) {
      if (fs.existsSync(ESCALATION_STATE_FILE)) fs.unlinkSync(ESCALATION_STATE_FILE);
      return;
    }
    fs.mkdirSync(path.dirname(ESCALATION_STATE_FILE), { recursive: true });
    atomicWriteFileSync(ESCALATION_STATE_FILE, JSON.stringify({ savedAt: new Date().toISOString(), items }));
  } catch (err) {
    console.error(`[ESCALATION] WARNING: could not persist the queue: ${err.message}`);
  }
}

/** @returns {number} items restored (expired ones dropped) */
function restoreEscalationQueue() {
  try {
    if (!fs.existsSync(ESCALATION_STATE_FILE)) return 0;
    const data = JSON.parse(fs.readFileSync(ESCALATION_STATE_FILE, 'utf8'));
    const now = Date.now();
    let restored = 0;
    for (const it of Array.isArray(data.items) ? data.items : []) {
      if (!it || typeof it.name !== 'string' || typeof it.version !== 'string' || !Number.isFinite(it.enqueuedAt)) continue;
      if (now - it.enqueuedAt > ESCALATION_TTL_MS) { recordNoSandbox(it); continue; }
      if (_seen.has(keyOf(it)) || _queue.length >= ESCALATION_QUEUE_MAX) continue;
      requeue({ ...it, retries: Number.isInteger(it.retries) ? it.retries : 0 });
      restored++;
    }
    if (restored) console.log(`[ESCALATION] Restored ${restored} item(s) (saved at ${data.savedAt})`);
    return restored;
  } catch (err) {
    console.error(`[ESCALATION] WARNING: could not restore the queue: ${err.message}`);
    return 0;
  }
}

function getEscalationQueue() { return _queue; }
function _resetEscalationQueue() { _queue.length = 0; _seen.clear(); _busy = false; _inflight = null; }
function _setRunSandboxForTest(fn) { _runSandboxFn = fn || runSandbox; }
function _setEnvelopeOomReaderForTest(fn) { _envelopeOomFn = fn || envelopeOomCount; }

module.exports = {
  isQueued,
  escalateIfNeeded,
  processEscalationItem,
  startEscalationWorker,
  stopEscalationWorker,
  persistEscalationQueue,
  restoreEscalationQueue,
  getEscalationQueue,
  _resetEscalationQueue,
  _setRunSandboxForTest,
  _setEnvelopeOomReaderForTest,
  ESCALATION_QUEUE_MAX,
  ESCALATION_TTL_MS,
  ESCALATION_MAX_RETRIES,
  ESCALATION_WORKER_INTERVAL_MS,
  ESCALATION_STATE_FILE
};
