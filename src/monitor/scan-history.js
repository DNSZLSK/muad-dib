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

// Thirty days of what the monitor did with each version, one JSONL file per UTC day in
// data/scan-history/. Off unless MUADDIB_SCAN_HISTORY=1. Nothing reads it back in the monitor, and
// no failure here may reach the scans: what cannot be written is counted, then reported in the file.
//
// Lines, by `k` (times in milliseconds):
//   b  the monitor started              x  it stopped cleanly, everything before is written
//   s  one finished scan                e  a version given up after too many interruptions
//      alert: 1 or 0, the decision to alert on a suspect
//      why: reason to alert (release-change.js), alone: 1 when nothing else would have sent it,
//      out suspect_quiet: found by the second pass on a PyPI package only (pypi-wide.js), never an alert; `score` is the one
//      of the first pass, ws: of the second one, would: 1 when it would have alerted; wide: why it was not done
//      cmp: why the release could not be compared
//   d  what a sandbox decided after the scan of that version: alert 1 or 0 (late-decision.js)
//   m  one minute: arrivals, versions given up or refused, and per lane the unfinished versions
//      [count, age of the oldest, count older than one hour, count without an arrival date]
//   l  lines lost, with the reason

const fs = require('fs');
const path = require('path');
const { AsyncLocalStorage } = require('async_hooks');
const { LATE_DECISION } = require('./late-decision');
const { WIDE_NOT_DONE } = require('./scan-buckets.js');

const MB = 1024 * 1024;
const LIMITS = { keepDays: 30, dayBytes: 100 * MB, totalBytes: 1024 * MB, minFreeBytes: 5 * 1024 * MB,
  rows: 5000, minutes: 1440 };
// Part of a day file kept for the minute lines and the count of lost ones.
const RESERVE = 0.02;
const FLUSH_MS = 60 * 1000;
const ALERT_MS = 60 * 60 * 1000;
const LATE_MS = 60 * 60 * 1000;
const NAME_MAX = 214;                           // npm limit
const VERSION_MAX = 128;
const DAY_FILE = /^(\d{4}-\d{2}-\d{2})\.jsonl$/;

const current = new AsyncLocalStorage();

// The name and the version are chosen by the package author. The line is plain ASCII: some readers
// also end a line at U+2028, U+2029 or U+0085, which JSON leaves as they are.
function encode(row) {
  return JSON.stringify(row).replace(/[^\x20-\x7e]/g, c => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0')) + '\n';
}

const text = (v, max) => typeof v === 'string' ? v.slice(0, max) : '';
const time = v => Number.isFinite(v) ? v : null;

/** Run one scan; note() then finds which version it belongs to. */
function track(item, run) {
  return current.run({ item, verdict: null }, run);
}

// Failures of note(), which has no history at hand: reported by the next write.
let noteFailures = 0;

// The history of this process, for what is decided outside a scan.
let active = null;

const UNCHECKED = 'release_change:';
const reasonAfter = (notDone, prefix) => Array.isArray(notDone) ? notDone.find(n => String(n).startsWith(prefix))?.slice(prefix.length) : undefined;

/** Called for every scan ledger entry: keeps the last outcome of the version being scanned. Never throws. */
function note(entry, outcome) {
  try {
    if (outcome === LATE_DECISION) { active?.late(entry); return; }
    const scan = current.getStore();
    if (!scan || !entry || entry.name !== scan.item.name) return;
    // Sibling versions can be recorded during the scan of another one.
    if (entry.version && entry.version !== scan.item.version) return;
    scan.verdict = { outcome, score: entry.score, inconclusive: entry.analysisStatus === 'INCONCLUSIVE',
      alert: entry.alert, why: entry.alertReason, alone: entry.alertAlone, unchecked: reasonAfter(entry.notDone, UNCHECKED),
      wide: entry.wide, wideNotDone: reasonAfter(entry.notDone, WIDE_NOT_DONE) };
  } catch { noteFailures++; }
}

const verdict = () => current.getStore()?.verdict || null;

/**
 * @param {object} o
 * @param {string} o.dir
 * @param {function} [o.pending] calls its argument with (seenAt, lane) for each unfinished version
 * @param {boolean} [o.ordered]  false: no scan order, so no lanes to count
 */
function createScanHistory({ dir, pending = () => {}, ordered = true, now = Date.now, log = console.log,
  limits = {}, freeBytes = readFree }) {
  const max = { ...LIMITS, ...limits };
  let rows = [], minutes = [], lost = {}, dropped = 0;
  let arrivals = {}, abandoned = {}, refused = 0;
  let timer = null, closed = false, alertAt = -Infinity;

  const add = (counts, lane) => { const l = lane || 'none'; counts[l] = (counts[l] || 0) + 1; };

  function lose(reason, n) {
    lost[reason] = (lost[reason] || 0) + n;
    dropped += n;
  }

  function alert(reason) {
    try {
      if (now() - alertAt < ALERT_MS) return;
      alertAt = now();
      log(`[ALERT] scan_history_incomplete reason=${reason} lost=${dropped} held=${rows.length}`);
    } catch { /* the loss is already counted */ }
  }

  function push(row) {
    rows.push(encode(row));
    if (rows.length > max.rows) {
      lose('held_too_long', rows.length - max.rows);
      rows = rows.slice(-max.rows);
    }
    if (closed) flush();
  }

  // Never throws: the history is an observer.
  const safe = fn => (...args) => {
    try { fn(...args); return true; } catch (err) { lose('internal', 1); alert(err?.code || err?.name); return false; }
  };

  const describe = (item, lane, seenAt = item.seenAt) => ({ eco: item.ecosystem === 'pypi' ? 'pypi' : 'npm', name: text(item.name, NAME_MAX),
    v: text(item.version, VERSION_MAX), lane: lane || null, seen: time(seenAt) });

  // `laneOf` is a function so that its own failure stays in here.
  /** A decision of the reader about one version. */
  function decided(e, laneOf) {
    if (e.reason === 'abandoned') add(abandoned, e.lane);
    else if (e.outcome === 'dropped') refused++;
    else if (e.reason === 'interrupted_max' || e.reason === 'scan_failed') push({ k: 'e', at: now(), ...describe(e, e.lane), out: e.reason });
    else if (e.task) add(arrivals, laneOf());
  }

  /** A finished scan. `result` is null when the scan left no verdict; `failed`: its run threw. */
  function scanned(item, { laneOf, seenAt, started, direct = false, failed = false }, result) {
    push({ k: 's', at: now(), ...describe(item, laneOf(), seenAt), start: time(started),
      out: result?.outcome || (failed ? 'error' : null), score: time(result?.score),
      ...(typeof result?.alert === 'boolean' && { alert: Number(result.alert) }),
      ...(result?.inconclusive && { inc: 1 }), ...(result?.why && { why: result.why }), ...(result?.alone && { alone: 1 }),
      ...(result?.wide && { ws: time(result.wide.score), ...(result.wide.wouldAlert && { would: 1 }) }), ...(result?.wideNotDone && { wide: result.wideNotDone }),
      ...(result?.unchecked && { cmp: result.unchecked }), ...(direct && { direct: 1 }), ...(failed && { err: 1 }) });
  }

  /** Decided by a sandbox, after the scan. */
  function late(e) {
    const { eco, name, v } = describe(e);
    push({ k: 'd', at: now(), eco, name, v, alert: Number(e.alert === true) });
  }

  function minute() {
    let wait = {};
    const t = now();
    const visit = safe(() => pending((seenAt, lane) => {
      const w = wait[lane || 'none'] ??= [0, 0, 0, 0];
      w[0]++;
      if (!Number.isFinite(seenAt)) { w[3]++; return; }
      const age = t - seenAt;
      if (age > w[1]) w[1] = age;
      if (age > LATE_MS) w[2]++;
    }));
    if (!visit()) wait = null;
    minutes.push(encode({ k: 'm', at: t, arr: ordered ? arrivals : null, ab: abandoned, ref: refused, wait }));
    arrivals = {}; abandoned = {}; refused = 0;
    if (minutes.length > max.minutes) {
      lose('held_too_long', minutes.length - max.minutes);
      minutes = minutes.slice(-max.minutes);
    }
  }

  function prune(day, incoming) {
    const oldest = new Date(now() - max.keepDays * 864e5).toISOString().slice(0, 10);
    const files = [];
    let total = incoming;
    for (const name of fs.readdirSync(dir).sort()) {
      const m = DAY_FILE.exec(name);
      if (!m) continue;
      const file = path.join(dir, name);
      if (m[1] < oldest) { fs.unlinkSync(file); continue; }
      total += fs.statSync(file).size;
      if (m[1] < day) files.push(file);
    }
    while (total > max.totalBytes && files.length) {
      const file = files.shift();
      total -= fs.statSync(file).size;
      fs.unlinkSync(file);
      log('[ALERT] scan_history_day_removed reason=total_limit day=' + path.basename(file, '.jsonl'));
    }
  }

  function write() {
    fs.mkdirSync(dir, { recursive: true, mode: 0o750 });
    if (freeBytes(dir) < max.minFreeBytes) throw Object.assign(new Error('low disk'), { code: 'low_disk' });
    const day = new Date(now()).toISOString().slice(0, 10);
    const file = path.join(dir, day + '.jsonl');
    const fd = fs.openSync(file, 'a+', 0o640);
    try {
      const size = fs.fstatSync(fd).size;
      const last = Buffer.alloc(1);
      // A line cut by a crash stays alone and unreadable instead of spoiling the next one.
      const cut = size > 0 && fs.readSync(fd, last, 0, 1, size - 1) === 1 && last[0] !== 10;
      const head = cut ? '\n' : '';
      const tail = minutes.join('');
      let room = max.dayBytes * (1 - RESERVE) - size - tail.length;
      let n = 0;
      while (n < rows.length && rows[n].length <= room) room -= rows[n++].length;
      if (n < rows.length) { lose('day_limit', rows.length - n); alert('day_limit'); rows.length = n; }
      if (noteFailures) { lose('verdict', noteFailures); noteFailures = 0; }
      const gone = Object.entries(lost).map(([reason, count]) => encode({ k: 'l', at: now(), n: count, reason })).join('');
      const chunk = head + rows.join('') + tail + gone;
      if (size + chunk.length > max.dayBytes) throw Object.assign(new Error('day limit'), { code: 'day_limit' });
      prune(day, chunk.length);
      try { fs.writeFileSync(fd, chunk); }
      catch (err) {
        try { fs.truncateSync(file, size); } catch { /* the next write starts on a new line */ }
        throw err;
      }
      rows = []; minutes = []; lost = {};
    } finally { fs.closeSync(fd); }
  }

  function flush() {
    try { write(); } catch (err) { alert(err?.code || err?.name); }
  }

  // Each step on its own: a failure in one does not cancel the next.
  const steps = (...list) => () => { for (const step of list) safe(step)(); };
  const tick = steps(minute, flush);
  const start = steps(() => push({ k: 'b', at: now() }), tick);
  const close = steps(minute, () => minutes.push(encode({ k: 'x', at: now() })), () => { closed = true; }, flush);

  return active = {
    decided: safe(decided), scanned: safe(scanned), late: safe(late), tick,
    start: safe(() => {
      if (timer) return;
      timer = setInterval(tick, FLUSH_MS);
      timer.unref();
      start();
    }),
    close: safe(() => {
      if (closed) return;
      clearInterval(timer);
      close();
    })
  };
}

function readFree(dir) {
  const s = fs.statfsSync(dir);
  return s.bavail * s.bsize;
}

const isEnabled = (env = process.env) => env.MUADDIB_SCAN_HISTORY === '1';

module.exports = { createScanHistory, track, note, verdict, isEnabled, LIMITS };
