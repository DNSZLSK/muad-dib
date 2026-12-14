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

const { noticeKey } = require('../shared/npm-event-key');
const { sendIOCPreAlert, sendCampaignPreAlert, getWebhookUrl } = require('./webhook');

async function lookup(name, signal) {
  const response = await fetch('https://registry.npmjs.org/' + encodeURIComponent(name), {
    signal, redirect: 'error', headers: { Accept: 'application/json' }
  });
  if (!response.ok) {
    await response.body?.cancel();
    throw new Error('http_' + response.status);
  }
  const chunks = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.length;
    if (size > 2 * 1024 * 1024) throw new Error('size');
    chunks.push(chunk);
  }
  const doc = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  if (doc.name !== name) throw new Error('identity');
  return doc;
}

function reference(change, version = '') {
  const { id: name, seq } = change;
  const published = version ? Date.parse(change.doc?.time?.[version]) : NaN;
  return { key: noticeKey(seq, name, version, 'ioc'), seq, name, version, rule: 'ioc',
    published: Number.isFinite(published) ? published : null, decided: Date.now() };
}

// The webhook never waits for the registry. A full measurement budget creates
// an explicit missing sample and never an unbounded queue of promises.
function createTiming({ lookup: get = lookup, now = Date.now, maxCalls = 12,
  log = row => console.log('[MONITOR] npm_ioc_timing ' + JSON.stringify(row)) } = {}) {
  let active = 0;
  const requests = [];
  function measure(n, emit) {
    const missing = reason => emit({ phase: 'publication', published: null, reason });
    const time = now();
    while (requests.length && requests[0] <= time - 60000) requests.shift();
    if (active >= 2 || requests.length >= maxCalls) return missing('budget');
    active++;
    requests.push(time);
    setImmediate(async () => {
      const signal = AbortSignal.timeout(4000);
      try {
        const doc = await get(n.name, signal);
        if (!n.version) return missing('unknown_version');
        const date = doc.time?.[n.version];
        const published = typeof date === 'string' ? Date.parse(date) : NaN;
        if (!Number.isFinite(published)) return missing('missing_time');
        if (published > n.decided) return missing('clock_or_version');
        emit({ phase: 'publication', published, latencyMs: n.decided - published });
      } catch (err) {
        missing(signal.aborted ? 'timeout' : /^(http_\d+|identity|size)$/.test(err.message) ? err.message : 'lookup_failed');
      } finally { active--; }
    });
  }

  async function track(n, post) {
    const { key, name, version, mode, decided } = n;
    const emit = row => log({ key, name, version, mode, decided, ...row });
    emit({ phase: 'decision' });
    measure(n, emit);
    const attempted = now();
    try {
      const response = await post();
      emit({ phase: 'webhook', attempted, ended: now(), result: response ? 'accepted' : 'disabled',
        status: response?.status ?? null });
      return response;
    } catch (err) {
      emit({ phase: 'webhook', attempted, ended: now(), result: 'failed', status: err.statusCode || null });
      throw err;
    }
  }
  return { track };
}

const timing = createTiming();
function mode() {
  return ['1', 'drain'].includes(process.env.MUADDIB_NPM_CHANGE_READER) ? 'reader' : 'legacy';
}
function sendMeasured(n) {
  return timing.track(n, () => sendIOCPreAlert(n.name, n.version, 'npm', n.key));
}

function sendReference(change) {
  return sendMeasured({ ...reference(change), mode: 'legacy' });
}

function sendVersioned(item) {
  const { name, version, _npmSeq: seq, _npmSource: source } = item;
  return sendMeasured({ name, version, mode: mode(), decided: Date.now(),
    key: noticeKey(seq, name, version, 'ioc', source) });
}

function sendRss(name, state) {
  return sendMeasured({ name, version: '', mode: mode(), decided: Date.now(),
    key: noticeKey(state.npmLastSeq, name, '', 'ioc', 'npm-rss') });
}

function campaignAlert(name, campaign, seq, source = 'npm', version = '') {
  const key = noticeKey(seq, name, version, 'campaign:' + campaign, source);
  return sendCampaignPreAlert(name, campaign, source === 'pypi' ? 'pypi' : 'npm', key);
}

function pypiAlert(ev) {
  return sendIOCPreAlert(ev.name, ev.version, 'pypi', noticeKey(ev.serial, ev.name, ev.version, 'ioc', 'pypi'));
}

async function notify(n) {
  if (n.rule === 'ioc') {
    await sendMeasured({ ...n, mode: 'reader', decided: n.decided ?? n.ts });
  } else {
    await sendCampaignPreAlert(n.name, n.campaign, 'npm', n.key);
  }
  return getWebhookUrl() ? 'accepted' : 'disabled';
}

module.exports = { createTiming, reference, sendReference, sendVersioned, sendRss, campaignAlert, pypiAlert, notify };
