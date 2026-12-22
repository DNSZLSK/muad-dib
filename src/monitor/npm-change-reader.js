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

const { randomUUID } = require('crypto');
const { openJournal, validSeq } = require('./npm-decision-journal');
const { noticeKey } = require('../shared/npm-event-key');
const { CHANGES_STREAM_URL, CHANGES_LIMIT } = require('./state');
const { matchCampaignPattern, extractTarballFromDoc, SELF_PACKAGE_NAME, httpsGet } = require('./ingestion');
const { quickTyposquatCheck, evaluateCacheTrigger } = require('./classify');
const { loadCachedIOCs } = require('../ioc/updater');
const { matchVersionedIOC } = require('./webhook');
const { registerQueued } = require('./queue-coalesce');

function localChecks(name, version) {
  const iocs = loadCachedIOCs();
  return {
    ioc: !!(iocs.wildcardPackages?.has(name) || matchVersionedIOC(iocs, name, version)),
    campaign: matchCampaignPattern(name),
    typo: quickTyposquatCheck(name),
    indexed: !!iocs.packagesMap?.has(name)
  };
}

const { notify } = require('./npm-prealert-reference');

function createReader({ file, queue, stats, limit = 30000, spillMax = 200000,
  check = localChecks, send = notify, get = httpsGet, log = console.log, fault,
  project = () => {}, onAdmit = () => {}, onCursor = () => {}, blocked = () => false,
  now = Date.now, timeout = 90000, draining = false, fallback = () => {} }) {
  const tasks = new Map(), waiting = new Set(), outbox = new Map();
  let stopped = false, reading = false, delivering = false;
  let delay = 0, pageSize = CHANGES_LIMIT;
  const count = (key, n = 1) => { stats[key] = (stats[key] || 0) + n; };

  function apply(record) {
    for (const id of record.done || []) { tasks.delete(id); waiting.delete(id); }
    for (const key of record.sent || []) outbox.delete(key);
    for (const event of record.events || []) {
      if (event.task) {
        tasks.set(event.key, event.task);
        waiting.add(event.key);
      }
      for (const n of event.alerts || []) outbox.set(n.key, n);
    }
  }

  function *snapshot() {
    let events = [];
    for (const [key, task] of tasks) {
      events.push({ key, task });
      if (events.length === 100) { yield { events }; events = []; }
    }
    for (const n of outbox.values()) {
      events.push({ alerts: [n] });
      if (events.length === 100) { yield { events }; events = []; }
    }
    if (events.length) yield { events };
  }

  const journal = openJournal(file, apply, snapshot, fault, log);
  onCursor(journal.seq);

  function write(record) {
    try { journal.append(record); }
    catch (err) {
      log('[ALERT] npm_journal_blocked reason=' + err.message);
      throw err;
    }
  }

  function drain(max = CHANGES_LIMIT) {
    if (stopped || journal.failed || blocked()) return;
    const batch = [];
    for (const key of waiting) {
      if (queue.length >= limit || batch.length >= max) break;
      const task = tasks.get(key);
      const item = { ...task, _decisionKey: key };
      if (item.ecosystem === 'npm') {
        const trigger = evaluateCacheTrigger(item.name, null, null);
        if (trigger.shouldCache) item._cacheTrigger = trigger;
      }
      waiting.delete(key);
      queue.push(item);
      registerQueued(queue, item);
      batch.push(item);
    }
    if (batch.length) {
      count('changesStreamPackages', batch.filter(i => i.ecosystem === 'npm').length);
      onAdmit(batch);
    }
  }

  function ack(item) {
    const key = item._decisionKey;
    if (tasks.has(key)) write({ done: [key] });
  }

  function release(item) {
    if (tasks.has(item._decisionKey)) waiting.add(item._decisionKey);
  }

  function retry(item, interrupted) {
    const key = item._decisionKey;
    if (!tasks.has(key)) return;
    const task = { ...tasks.get(key), _heavyRetries: item._heavyRetries };
    if (interrupted) {
      count('interrupted');
      task.interruptRetries = (task.interruptRetries || 0) + 1;
      if (task.interruptRetries > 2) {
        write({ done: [key], reason: 'interrupted_max', ts: now() });
        count('npmInterruptedExhausted');
        log('[ALERT] npm_scan_error reason=interrupted_max key=' + key);
        project({ ...task, key, outcome: 'error', reason: 'interrupted_max' });
        return;
      }
    }
    write({ type: 'retry', ts: now(), events: [{ key, task }] });
  }

  // Other producers share the same admission limit. Journal an overflow
  // before returning to their caller, without retaining full packuments.
  function defer(item) {
    const { name, version, ecosystem, tarballUrl, integrity, unpackedSize, isIOCMatch,
      isBurst, isATOBurstExtra, atoSignal, firstPublish, _npmSeq } = item;
    const task = { name, version, ecosystem, tarballUrl, integrity, unpackedSize, isIOCMatch,
      isBurst, isATOBurstExtra, atoSignal, firstPublish, _npmSeq, _npmSource: item._npmSource };
    const e = { key: randomUUID(), name, version, ecosystem, outcome: 'spilled' };
    if (waiting.size >= spillMax) {
      e.outcome = 'dropped';
      e.reason = 'spill_full';
    } else e.task = task;
    write({ type: 'overflow', ts: now(), events: [e] });
    project(e);
    if (!e.task) {
      count('queueHardDrops');
      log('[ALERT] npm_scan_dropped reason=spill_full source=overflow count=1');
    }
    return !e.task;
  }

  function commit({ results, last_seq: to }) {
    if (!Array.isArray(results) || results.length > pageSize || !validSeq(to)) throw new Error('invalid npm page');
    const from = journal.seq;
    if (to === from) return [];
    if (typeof from === 'number' && typeof to === 'number' && to < from) throw new Error('regressing cursor');
    const seen = new Set();
    const ts = now();
    const paused = blocked();
    let free = paused ? 0 : Math.max(0, limit - queue.length - waiting.size);
    let room = Math.max(0, spillMax - waiting.size);
    let alertCount = 0;
    const events = results.map(change => {
      if (!change || !validSeq(change.seq)) throw new Error('invalid event sequence');
      const { id: name, seq } = change;
      if (typeof seq === 'number' && ((typeof to === 'number' && seq > to) ||
          (typeof from === 'number' && seq <= from))) throw new Error('event outside page');
      if (typeof name !== 'string' || !name || name.length > 214 || /[\s\p{Cc}]/u.test(name)) {
        return { seq, outcome: 'filtered', reason: 'invalid_name' };
      }
      const key = noticeKey(seq, name, '', 'change');
      if (seen.has(key) || tasks.has(key)) return { key, seq, name, outcome: 'duplicate' };
      seen.add(key);
      if (name.startsWith('_')) return { key, seq, name, outcome: 'filtered', reason: 'internal' };
      const meta = extractTarballFromDoc(change.doc);
      const version = meta?.version || '';
      const risk = check(name, version);
      const alerts = [];
      const event = { key, seq, name, version, risk, alerts };
      const published = Date.parse(change.doc?.time?.[version]);
      function alert(rule) {
        alerts.push({ key: noticeKey(seq, name, version, rule), seq, name, version, rule,
          campaign: risk.campaign, ts, decided: now(), published: Number.isFinite(published) ? published : null });
        alertCount++;
      }
      if (risk.ioc) alert('ioc');
      if (risk.campaign) alert('campaign:' + risk.campaign);
      if (change.deleted || name === SELF_PACKAGE_NAME || (name.startsWith('@types/') && !risk.ioc)) {
        return { ...event, outcome: 'filtered', reason: change.deleted ? 'deleted' : 'policy' };
      }
      if (free > 0) { event.outcome = 'admitted'; free--; }
      else if (room > 0) {
        event.outcome = paused ? 'deferred_capacity' : 'spilled';
        event.reason = paused ? 'memory_pressure' : 'queue_full';
        room--;
      }
      else return { ...event, outcome: 'dropped', reason: 'spill_full' };
      event.task = { name, version, ecosystem: 'npm', isIOCMatch: risk.ioc, _npmSeq: seq };
      return event;
    });
    if (outbox.size + alertCount > 50000) {
      log('[ALERT] npm_journal_blocked reason=outbox_full');
      throw new Error('outbox capacity');
    }
    write({ type: 'page', to, ts, events });
    onCursor(to);
    count('npmPublishEventsSeen', results.length);
    let drops = 0, risky = 0, spilled = 0, deferred = 0;
    let admitted = 0, filtered = 0, duplicate = 0;
    for (const e of events) {
      if (e.outcome === 'admitted') admitted++;
      if (e.outcome === 'filtered') filtered++;
      if (e.outcome === 'duplicate') duplicate++;
      if (e.outcome === 'dropped') drops++;
      if (e.outcome === 'spilled' || e.outcome === 'deferred_capacity') {
        if (e.outcome === 'spilled') spilled++;
        else deferred++;
        if (Object.values(e.risk).some(Boolean)) risky++;
      }
      for (const n of e.alerts || []) {
        count(n.rule === 'ioc' ? 'iocPreAlerts' : 'campaignPreAlerts');
        log('[MONITOR] npm_prealert ' + JSON.stringify({ ...n, mode: 'reader' }));
      }
      if (e.outcome !== 'admitted') project(e);
    }
    count('npmScanDropped', drops);
    count('npmRiskDeferred', risky);
    count('npmScanDeferred', deferred);
    count('npmScanSpilled', spilled);
    if (drops) log('[ALERT] npm_scan_dropped reason=spill_full count=' + drops);
    log('[MONITOR] npm_decisions read=' + events.length + ' admitted=' + admitted +
      ' filtered=' + filtered + ' duplicate=' + duplicate + ' spilled=' + spilled +
      ' deferred_capacity=' + deferred + ' deferred_risk=' + risky + ' dropped=' + drops + ' pending=' + waiting.size);
    drain();
    return events;
  }

  async function deliver() {
    if (delivering || stopped || journal.failed) return;
    delivering = true;
    try {
      const sent = [];
      for (const n of Array.from(outbox.values()).slice(0, 20)) {
        if (stopped) break;
        try {
          const attempted = now();
          const result = await send(n);
          log('[MONITOR] npm_webhook key=' + n.key + ' attempted=' + attempted +
            ' ended=' + now() + ' result=' + (result || 'accepted'));
          sent.push(n.key);
        } catch {
          log('[ALERT] npm_webhook_retry key=' + n.key);
          outbox.delete(n.key);
          outbox.set(n.key, n);
        }
      }
      if (sent.length) write({ sent });
    } finally { delivering = false; }
  }

  async function read() {
    if (reading || stopped || draining || journal.failed) return;
    reading = true;
    let timer, fetched = false;
    try {
      const url = CHANGES_STREAM_URL + '?since=' + encodeURIComponent(journal.seq) + '&limit=' + pageSize;
      const body = await Promise.race([get(url, 60000, timeout), new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('deadline')), timeout);
      })]);
      if (stopped) return;
      const page = JSON.parse(body);
      fetched = true;
      const n = commit(page).length;
      delay = 0;
      const more = n === pageSize;
      if (!more) pageSize = CHANGES_LIMIT;
      return more ? 1000 : 60000;
    } catch (err) {
      if (/Response exceeded|frame exceeds/.test(err.message)) pageSize = Math.max(1, Math.floor(pageSize / 2));
      delay = Math.min(delay ? delay * 2 : 60000, 960000);
      log('[MONITOR] npm_changes_retry seq=' + journal.seq + ' delay_ms=' + delay + ' reason=' + err.name);
      if (!fetched && !stopped) fallback();
      return delay;
    } finally { clearTimeout(timer); reading = false; }
  }

  return { read, commit, deliver, drain, ack, release, retry, defer, compact: journal.compact,
    drained: () => !tasks.size && !outbox.size && !delivering && !reading && journal.synced(),
    stop() { stopped = true; }, get pending() { return waiting.size; } };
}

module.exports = { createReader, noticeKey };
