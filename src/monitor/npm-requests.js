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

// Requests the monitor sends to npm, by kind. The count reads the events Node publishes for
// each HTTP request: a retry counts, and a new call site is counted without a change here.
// Not covered: other processes (sandbox installs, IOC services).

const dc = require('diagnostics_channel');
const { dataPath } = require('../shared/data-dir.js');
const { createAbandonedLog: createDailyLog } = require('./abandoned-scans.js');

const KEEP_DAYS = 90;
const FLUSH_MS = 5 * 60 * 1000;

/** Kind of a request to npm, or null for any other host. */
function kindOf(host, pathname) {
  if (host === 'api.npmjs.org') return 'downloads';
  if (host === 'replicate.npmjs.com') return 'changes';
  if (host !== 'registry.npmjs.org') return null;
  const parts = String(pathname).split('?')[0].replace(/%2f/gi, '/').replace(/%40/g, '@').split('/').filter(Boolean);
  if (parts[0] === '-') return parts[1] === 'rss' ? 'changes' : parts.includes('search') ? 'search' : 'other';
  if (parts.includes('-')) return 'tarball';
  const rest = parts.length - (parts[0] && parts[0].startsWith('@') ? 2 : 1);
  return rest === 0 ? 'packument' : rest === 1 ? 'version' : 'other';
}

/** Calls onRequest(kind, 'sent' | 'refused' | 'failed') in this thread. Returns the stop function. */
function watch(onRequest, kind = kindOf) {
  const listen = (channel, what) => {
    const handler = ({ request, response }) => {
      if (what === 'refused' && response.statusCode !== 429) return;
      const host = request.origin ? new URL(request.origin).hostname : request.host;
      const k = kind(host, request.path);
      if (k) onRequest(k, what);
    };
    dc.subscribe(channel, handler);
    return () => dc.unsubscribe(channel, handler);
  };
  const stops = [
    listen('http.client.request.start', 'sent'), listen('undici:request:create', 'sent'),
    listen('http.client.response.finish', 'refused'), listen('undici:request:headers', 'refused'),
    listen('http.client.request.error', 'failed'), listen('undici:request:error', 'failed')
  ];
  return () => { for (const stop of stops) stop(); };
}

/** One row per interval in <dir>/<day>.jsonl, counting this thread and the scan workers. */
function createCounter({ dir = dataPath('npm-requests'), scanned = () => 0, onWorker, now = Date.now, log = console.log } = {}) {
  const file = createDailyLog(dir, KEEP_DAYS, now);
  const empty = () => ({ sent: {}, refused: {}, failed: {} });
  const add = (to, kind, what, n = 1) => { to[what][kind] = (to[what][kind] || 0) + n; };
  let counts = empty(), hour = empty(), from = now(), scansAt = scanned(), stopped = false;

  const onRequest = (kind, what) => { add(counts, kind, what); add(hour, kind, what); };
  const unwatch = watch(onRequest);
  if (onWorker) onWorker('npm-request', (worker, msg) => onRequest(msg.kind, msg.what));

  function flush() {
    const to = now(), scans = scanned();
    // The scan count starts again at the daily report.
    const row = { from: new Date(from).toISOString(), to: new Date(to).toISOString(),
      scanned: scans >= scansAt ? scans - scansAt : scans, ...counts };
    try { file.append([row]); } catch (err) {
      log('[MONITOR] npm request count not written: ' + err.message);
      return;
    }
    counts = empty(); from = to; scansAt = scans;
  }

  const timer = setInterval(flush, FLUSH_MS);
  timer.unref();
  const total = part => Object.values(part).reduce((a, b) => a + b, 0);

  return {
    flush,
    report() {
      const kinds = Object.entries(hour.sent).sort((a, b) => b[1] - a[1]).map(([k, n]) => `${k}=${n}`).join(', ');
      log(`[MONITOR]   npm requests: ${total(hour.sent)} sent${kinds ? ` (${kinds})` : ''}, ${total(hour.refused)} refused (429), ${total(hour.failed)} failed`);
      hour = empty();
    },
    stop() {
      if (stopped) return;
      stopped = true;
      clearInterval(timer);
      unwatch();
      flush();
    }
  };
}

module.exports = { kindOf, watch, createCounter };
