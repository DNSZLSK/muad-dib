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

// The second pass of a PyPI scan. The first one decides, like before. When it reports nothing, the same worker
// applies the wide Python rules to the directory that pip installs, without reading the rest again
// (pipeline/kept-scan.js): what they find is a suspect of its own kind, `suspect_quiet`, that no
// alert, report of suspects or alert memory uses. Provisional: one of the two passes goes away after the review.
//
// MUADDIB_PYPI_WIDE: `off` (one pass), `quiet` (default) or `alert` (a suspect like the others).

const fs = require('fs');
const path = require('path');
const { isSuspectClassification } = require('./classify.js');
const { WIDE_NOT_DONE } = require('./scan-buckets.js');

const MODES = new Set(['off', 'quiet', 'alert']);
const TIMEOUT_MS = 45_000;
const MARGIN_MS = 15_000;                         // left to record the first pass before the scan is given up
const MIN_MS = 1000;
const MAX_TYPES = 12, MAX_WHY = 5, MAX_TEXT = 160;

let warned = null;

/** An unknown value is never `alert` nor `off`: it is the default, and said once. */
function pypiWideMode(env = process.env) {
  const value = String(env.MUADDIB_PYPI_WIDE ?? '').trim().toLowerCase();
  if (MODES.has(value)) return value;
  if (value && warned !== value) {
    warned = value;
    console.warn(`[MONITOR] MUADDIB_PYPI_WIDE=${JSON.stringify(value.slice(0, 40))} is unknown: quiet`);
  }
  return 'quiet';
}

/**
 * The directory that pip installs from: the only one of the archive, or its root when it holds something else. A wheel
 * that only installs others is one `.dist-info` directory: it is read from its root too. A source archive has its PKG-INFO.
 *
 * @param {string} dir - where the archive was extracted
 * @param {string} archive - it can be in that directory
 */
function pipRoot(dir, archive) {
  const entries = fs.readdirSync(dir).filter(e => path.resolve(dir, e) !== path.resolve(archive));
  if (entries.length !== 1) return dir;
  const only = path.join(dir, entries[0]);
  const isWheel = entries[0].endsWith('.dist-info') && !fs.existsSync(path.join(only, 'PKG-INFO'));
  return !isWheel && fs.lstatSync(only).isDirectory() ? only : dir;
}

/** The tier of a result that the monitor reports, or null. */
function reportedTier(result, isToolingOnly) {
  if (!result.threats?.length || isToolingOnly(result.threats)) return null;
  const { suspect, tier } = isSuspectClassification(result);
  return suspect && tier !== 3 ? tier : null;
}

function reasonOf(err) {
  const message = String(err?.message || err);
  if (err?.code === 'SCAN_INTERRUPTED') return 'interrupted';
  if (/aborted/i.test(message)) return 'aborted';
  if (/timeout/i.test(message)) return 'timeout';
  if (/HEAP_WATERMARK|OUT_OF_MEMORY|memory limit/i.test(`${err?.code} ${message}`)) return 'memory';
  return 'error';
}

/**
 * The worker of the first pass, that waits after its result: the modules, the malware list and what this pass found are
 * already there. `release` always has to be called.
 *
 * @returns {null | { take: function, scan: function, release: function }} null: one pass
 */
function holdWorker() {
  if (pypiWideMode() === 'off') return null;
  let worker = null;
  return {
    /** Called with the worker once it has given the result of the first pass. */
    take(w) { worker = w; },
    /** @returns {Promise<object>} the result of the second pass on `dir`; the worker is stopped after `ms` */
    scan(dir, ms, signal) {
      const w = worker;
      worker = null;
      return new Promise((resolve, reject) => {
        if (!w || signal?.aborted) { w?.terminate(); reject(new Error(w ? 'second pass aborted' : 'no worker')); return; }
        const settle = (done, value) => {
          clearTimeout(timer);
          signal?.removeEventListener('abort', onAbort);
          w.off('message', onMessage).off('exit', onExit);
          done(value);
        };
        const stop = why => { settle(reject, new Error(why)); w.terminate(); };
        const onAbort = () => stop('second pass aborted');
        const onExit = () => settle(reject, Object.assign(new Error('the worker left'), w._muaddibInterrupted && { code: 'SCAN_INTERRUPTED' }));
        const onMessage = msg => {
          if (msg?.type === 'again') settle(resolve, msg.data);
          else if (msg?.type === 'error') settle(reject, new Error(msg.message));
        };
        const timer = setTimeout(() => stop('second pass timeout'), ms);
        signal?.addEventListener('abort', onAbort, { once: true });
        w.on('message', onMessage).on('exit', onExit);
        w.postMessage({ type: 'again', dir });
      });
    },
    release() { worker?.postMessage({ type: 'stop' }); worker = null; }
  };
}

/**
 * Never throws: whatever happens here, the first pass keeps its result.
 *
 * @param {object} o
 * @param {{ name: string, version: string }} o.release
 * @param {object} o.first - result of the first pass
 * @param {string} o.dir - where the archive was extracted
 * @param {string} o.archive
 * @param {function(string, number): Promise<object>} o.scan - runs the wide rules on a directory, for this time
 * @param {function(Array): boolean} o.isToolingOnly
 * @param {AbortSignal} [o.signal] - of the whole scan; `endsAt`: when it is given up
 * @returns {Promise<null | { notDone: string } | { mode: 'quiet'|'alert', tier: *, result: object, notDone?: string }>}
 *   null: not needed, or nothing more was found; both `notDone` and `mode`: found, but not everything was read
 */
async function secondPass({ release, first, dir, archive, scan, isToolingOnly, signal }) {
  const mode = pypiWideMode();
  if (mode === 'off') return null;
  const failed = reason => {
    console.warn(`[MONITOR] PYPI SECOND PASS not done (${reason}): ${release.name}@${release.version}`);
    return { notDone: WIDE_NOT_DONE + reason };
  };
  try {
    if (reportedTier(first, isToolingOnly) !== null) return null;
    const time = Math.min(TIMEOUT_MS, signal?.endsAt ? signal.endsAt - Date.now() - MARGIN_MS : Infinity);
    if (time < MIN_MS) return failed('no_time');
    const started = Date.now(), result = await scan(pipRoot(dir, archive), time);
    if (!result?.summary || !Array.isArray(result.threats)) return failed('no_result');
    result._wide = { name: release.name, firstScore: first.summary.riskScore || 0, ms: Date.now() - started };
    const tier = reportedTier(result, isToolingOnly), partial = result.summary.analysisStatus === 'INCONCLUSIVE';
    if (tier !== null) return { mode, tier, result, ...(partial && { notDone: `${WIDE_NOT_DONE}partial` }) };
    return partial && first.summary.analysisStatus !== 'INCONCLUSIVE' ? failed('partial') : null;
  } catch (err) {
    return failed(reasonOf(err));
  }
}

/** What the scan ledger keeps of the second pass. `wouldAlert`: the decision, had the alerts been on. */
function wideRecord({ tier, result }, wouldAlert) {
  const strong = result.threats.filter(t => t.severity === 'HIGH' || t.severity === 'CRITICAL');
  return {
    score: result.summary.riskScore || 0, tier: String(tier), severity: result.summary.riskLevel || null, wouldAlert,
    types: [...new Set(result.threats.map(t => t.type))].slice(0, MAX_TYPES),
    why: [...new Set((strong.length ? strong : result.threats).map(t => `${t.type} ${t.file || ''}`.slice(0, MAX_TEXT)))].slice(0, MAX_WHY),
    firstScore: result._wide.firstScore, ms: result._wide.ms
  };
}

/** Its own counter: neither clean, nor a suspect of the report. */
function countQuiet(stats, updateScanStats) {
  stats.quiet = (stats.quiet || 0) + 1;
  updateScanStats('quiet');
}

module.exports = { TIMEOUT_MS, MARGIN_MS, pypiWideMode, holdWorker, pipRoot, secondPass, wideRecord, countQuiet };
