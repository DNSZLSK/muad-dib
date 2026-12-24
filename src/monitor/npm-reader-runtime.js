/*
 * MUAD'DIB - Supply-chain threat detection for npm & PyPI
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

const path = require('path');

// No eager imports of ingestion or queue: both use the queue hooks below.
const owners = new WeakMap();
const retrying = new WeakSet();
const { withNpmEvent } = require('../shared/npm-event-key');
const { isSetAside, setAsideItems } = require('./pypi-release-retry');
const scanHistory = require('./scan-history');
// Items of the other producers admitted without the backlog: when each was first noticed.
const noticed = new WeakMap();

function snapshotItems(queue) {
  const aside = setAsideItems(queue);
  const items = aside.length ? aside.concat(queue) : queue;
  return owners.has(queue) ? items.filter(item => !item._decisionKey) : items;
}

function interrupt(queue, item, interrupted = true) {
  const owner = owners.get(queue);
  if (!owner || !item._decisionKey) return false;
  retrying.add(item);
  if (interrupted || item._heavyRetries) owner.reader.retry(item, interrupted);
  else owner.reader.release(item);
  return true;
}

/** Set aside a release npm does not serve yet. False: no more tries, or no journal to keep it. */
function postpone(queue, item) {
  const owner = owners.get(queue);
  if (!owner?.reader.postpone(item)) return false;
  retrying.add(item);
  return true;
}

function admission(queue, item) {
  const owner = owners.get(queue);
  if (!owner) return null;
  if (interrupt(queue, item, false)) return false;
  if (queue.length >= owner.limit) return owner.reader.defer(item);
  return null;
}

function handleInterrupt(queue, item, stats, disposition) {
  if (interrupt(queue, item)) return;
  const { appendScanLedger } = require('./state');
  const { retries, giveUp } = disposition(item);
  stats.interrupted = (stats.interrupted || 0) + 1;
  const { name, version, ecosystem } = item;
  if (giveUp) {
    appendScanLedger({ name, version, ecosystem, outcome: 'dropped', source: 'interrupted_max' });
    console.warn(`[MONITOR] INTERRUPTED_MAX: ${name}@${version || '?'} (ledgered)`);
    return;
  }
  appendScanLedger({ name, version, ecosystem, outcome: 'interrupted', source: 'emergency_terminate' });
  let spilled = false;
  try {
    const sp = require('./spill');
    if (sp.isSpillEnabled()) spilled = sp.spillItems([{ ...item, interrupted: true, interruptRetries: retries }]) === 1;
  } catch { /* the ledger entry remains */ }
  console.warn(`[MONITOR] INTERRUPTED: ${name}@${version || '?'} ${spilled ? 'spilled' : 'ledgered only'}`);
}

// What the load decisions (temporal checks, sandbox, concurrency) must read: with a scan order the
// queue is short on purpose and the backlog waits in the reader.
function backlogSize(queue) {
  const owner = owners.get(queue);
  return queue.length + (owner?.ordered ? owner.reader.pending : 0);
}

const LANE_LOG_MS = 10 * 60 * 1000;
function recordLane(owner, item, started) {
  if (!item._lane) return;
  const s = owner.lanes[item._lane] ??= { n: 0, wait: 0, run: 0 };
  s.n++;
  if (item.seenAt) s.wait += started - item.seenAt;
  s.run += Date.now() - started;
  if (Date.now() - owner.lanesAt < LANE_LOG_MS) return;
  const done = Object.entries(owner.lanes).map(([l, x]) =>
    `${l}:${x.n}/${Math.round(x.run / x.n / 1000)}s/${Math.round(x.wait / x.n / 60000)}min`);
  console.log(`[MONITOR] scan_lanes (scans/mean run/mean wait) ${done.join(' ')} waiting=${JSON.stringify(owner.reader.sizes())}`);
  owner.lanes = {};
  owner.lanesAt = Date.now();
}

function directSeenAt(item) {
  if (!noticed.has(item)) noticed.set(item, Date.now());
  return noticed.get(item);
}

// Every version not finished yet: the backlog, the queue and the scans in progress.
function visitPending(owner, queue, visit) {
  owner.reader.eachPending(visit);
  const direct = new Set([...queue, ...owner.direct].filter(i => !i._decisionKey));
  for (const item of direct) visit(directSeenAt(item), owner.laneOf(item));
}

async function runDirect(owner, queue, item, execute) {
  const history = owner?.history;
  if (!history) return withNpmEvent(item, execute);
  const seenAt = directSeenAt(item), started = Date.now(), laneOf = () => owner.laneOf(item);
  owner.direct.add(item);
  try {
    await scanHistory.track(item, async () => {
      let failed = true;
      try {
        await withNpmEvent(item, execute);
        failed = false;
      } finally {
        // Unlike a backlog task, nobody runs it again after an error: leave a line.
        if (!retrying.has(item) && !isSetAside(item) && !queue.includes(item)) {
          history.scanned(item, { laneOf, seenAt, started, direct: true, failed }, scanHistory.verdict());
        }
      }
    });
  } finally { owner.direct.delete(item); }
}

async function runTask(queue, item, execute) {
  const owner = owners.get(queue);
  if (!owner || !item._decisionKey) return runDirect(owner, queue, item, execute);
  const started = Date.now();
  try {
    let verdict = null;
    if (!owner.history) await withNpmEvent(item, execute);
    else await scanHistory.track(item, async () => {
      await withNpmEvent(item, execute);
      verdict = scanHistory.verdict();
    });
    recordLane(owner, item, started);
    if (!retrying.has(item) && !isSetAside(item)) {
      owner.reader.ack(item);
      owner.history?.scanned(item, { laneOf: () => item._lane, started }, verdict);
    }
  } catch (err) {
    try { owner.reader.fail(item); } catch { /* the journal said it is blocked */ }
    throw err;
  }
}

function attach(state, queue, stats, options = {}) {
  const { createReader } = require('./npm-change-reader');
  const { NPM_SEQ_FILE, appendScanLedger } = require('./state');
  const { SOFT_BACKPRESSURE_THRESHOLD, realtimePrefetchHighRisk, pollNpmRss } = require('./ingestion');
  const { MAX_SCAN_QUEUE } = require('./scan-queue');
  const { spillLimit } = require('./spill');
  const policy = options.policy !== undefined ? options.policy : require('./scan-priority').loadPolicy();
  const limit = options.limit || (policy ? policy.config.queueLimit : Math.min(MAX_SCAN_QUEUE, SOFT_BACKPRESSURE_THRESHOLD));
  const timers = new Set();
  let stopped = false, batchBusy = false, rssBusy = false;
  let owner = null;
  const project = options.project || projectToLedger;
  function projectToLedger(e) {
    if (!e.name || e.outcome === 'filtered' || e.outcome === 'duplicate') return;
    appendScanLedger({ name: e.name, version: e.version, ecosystem: e.ecosystem || 'npm',
      outcome: e.outcome, source: e.reason || 'npm_reader', decisionKey: e.key });
  }
  const reader = createReader({
    file: NPM_SEQ_FILE, limit, spillMax: spillLimit(), queue, stats,
    fallback() {
      if (rssBusy || stopped) return;
      rssBusy = true;
      stats.rssFallbackCount = (stats.rssFallbackCount || 0) + 1;
      pollNpmRss(state, queue, stats)
        .catch(err => console.warn('[MONITOR] npm_rss_error ' + err.message))
        .finally(() => { rssBusy = false; });
    },
    onCursor: seq => { state.npmLastSeq = seq; },
    onAdmit(batch) {
      if (batchBusy) return;
      const candidates = batch.filter(i => i.ecosystem === 'npm');
      if (!candidates.length) return;
      batchBusy = true;
      realtimePrefetchHighRisk(candidates, stats)
        .then(() => require('./tarball-prefetch').schedulePrefetch(candidates, { stats }))
        .catch(err => console.warn('[MONITOR] npm_prefetch_error ' + err.message))
        .finally(() => { batchBusy = false; });
    },
    ...options, policy,
    project(e) {
      project(e);
      owner?.history?.decided(e, () => reader.laneOf(e.key));
    }
  });

  function schedule(fn, defaultMs) {
    async function tick() {
      if (stopped) return;
      let delay;
      try { delay = await fn(); }
      catch (err) { console.error('[ALERT] npm_reader_error ' + err.message); }
      if (!stopped) {
        const handle = setTimeout(() => { timers.delete(handle); tick(); }, delay || defaultMs);
        timers.add(handle);
      }
    }
    tick();
  }

  owner = {
    history: null, direct: new Set(), laneOf: item => policy?.laneOf(item),
    reader, limit, ordered: !!policy, lanes: {}, lanesAt: Date.now(),
    draining: !!options.draining,
    ready: () => !!options.draining && queue.length === 0 && !batchBusy && !rssBusy && reader.drained(),
    start() {
      console.log('[MONITOR] npm_reader_mode=' + (owner.draining ? 'drain' : '1'));
      schedule(() => reader.drain(), 1000);
      if (owner.draining) {
        schedule(() => {
          if (owner.ready() && !require('./queue').getInFlightItems().length) {
            console.log('[MONITOR] npm_reader_drained seq=' + state.npmLastSeq);
          }
        }, 5000);
      } else schedule(reader.read, 60000);
      schedule(reader.deliver, 1000);
      owner.history?.start();
    },
    stop() {
      stopped = true;
      reader.stop();
      for (const handle of timers) clearTimeout(handle);
      timers.clear();
    }
  };
  owners.set(queue, owner);
  if (scanHistory.isEnabled(options.env)) {
    try {
      owner.history = scanHistory.createScanHistory({ dir: path.join(path.dirname(options.file || NPM_SEQ_FILE), 'scan-history'),
        ordered: owner.ordered, pending: visit => visitPending(owner, queue, visit), ...options.history });
    } catch (err) { console.error('[ALERT] scan_history_off reason=' + err.message); }
  }
  // A legacy queue can be larger than the new cap on the first boot.
  while (queue.length > limit) {
    reader.defer(queue[queue.length - 1]);
    require('./queue-coalesce').unregisterQueued(queue.pop());
  }
  return owner;
}

function enable(state, queue, stats) {
  const flag = process.env.MUADDIB_NPM_CHANGE_READER || '0';
  if (flag === '0') {
    console.log('[MONITOR] npm_reader_mode=0');
    return null;
  }
  if (!['1', 'drain'].includes(flag)) throw new Error('Invalid MUADDIB_NPM_CHANGE_READER');
  try {
    return attach(state, queue, stats, { draining: flag === 'drain',
      blocked: () => require('./daemon').getMemoryPressureLevel() >= 3 });
  } catch (err) {
    console.error('[ALERT] npm_reader_start_failed ' + err.message);
    throw err;
  }
}

module.exports = { attach, enable, admission, postpone, interrupt, handleInterrupt, runTask, snapshotItems, backlogSize };
