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

// Scan order of the npm reader backlog (MUADDIB_SCAN_PRIORITY=1). Lanes, first to last: known
// suspects, widely used packages, packages with few registry revisions, PyPI, sibling versions,
// the rest. Newest first inside a lane. A lane above its share of the recent scans lets the lower
// ones through, and a random draw picks in the rest whatever the lanes hold.
// Thresholds, shares and quotas have no default here: they come from data/scan-priority.json on
// the machine. Without a complete file the reader keeps its former order and says so.

const fs = require('fs');
const path = require('path');
const { randomInt } = require('crypto');
const { createAbandonedLog } = require('./abandoned-scans');

const LANES = ['known', 'popular', 'few', 'pypi', 'siblings', 'rest'];
const SHARED = LANES.slice(0, -1);
// Abandoned first to last when the backlog is full. The other lanes are never abandoned.
const DROP_ORDER = ['rest', 'siblings', 'few', 'pypi'];
const IOC_MAX_AGE_MS = 48 * 36e5;
const REFRESH_MS = 36e5;
const HOUR = 36e5;
const SCOPES_MAX = 50000;

const NUMBERS = { queueLimit: [1, 30000], popularMin: [1, 1e12], popularMaxAgeDays: [1, 365], fewRevisions: [1, 1e6],
  scopePerHour: [1, 1e6], random: [0, 1], window: [10, 1e5], abandonedDays: [1, 3650] };
const INTEGERS = new Set(['queueLimit', 'fewRevisions', 'scopePerHour', 'window']);

function checkConfig(c) {
  const ok = (v, [min, max]) => typeof v === 'number' && v >= min && v <= max;
  for (const k of Object.keys(NUMBERS)) {
    if (!ok(c?.[k], NUMBERS[k]) || (INTEGERS.has(k) && !Number.isInteger(c[k]))) throw new Error('setting ' + k);
  }
  for (const k of SHARED) if (!ok(c.shares?.[k], [0, 1])) throw new Error('setting shares.' + k);
  return c;
}

/** Revision count of a registry change ("12-ab..."), null when it is not readable. */
function revisionOf(change) {
  const n = parseInt(change?.changes?.[0]?.rev, 10);
  return Number.isInteger(n) && n > 0 ? n : null;
}

function createPolicy(config, { popular = new Set(), abandoned, log = console.log, refresh = () => {} } = {}) {
  checkConfig(config);
  const policy = {
    config, popular, abandoned, log, refresh,
    laneOf(task) {
      if (task.known || task.isIOCMatch) return 'known';
      if (task.ecosystem !== 'pypi' && policy.popular.has(task.name)) return 'popular';
      if (task.ecosystem === 'pypi') return 'pypi';
      if (task.isATOBurstExtra) return 'siblings';
      // No `rev` at all: a task queued before this mode. Unreadable: never a lower lane.
      if (task.rev === undefined) return 'rest';
      return task.rev === null || task.rev <= config.fewRevisions ? 'few' : 'rest';
    }
  };
  return policy;
}

/** Backlog of keys with the Set methods the reader uses, plus next() and victims(). */
function createBacklog(policy, now = Date.now) {
  const { config } = policy;
  const live = new Map();                       // key -> entry
  const siblings = new Map();                   // name@version -> key
  const lanes = {};
  for (const l of LANES) lanes[l] = { size: 0, main: [], late: [] };
  const recent = new Array(config.window).fill(null);
  const used = Object.fromEntries(LANES.map(l => [l, 0]));
  let cursor = 0, draw = 0, scopes = new Map(), hour = 0;

  const idOf = task => task.name + '@' + task.version;

  // Tasks of one scope (or one unscoped name) admitted to a fast lane during the current hour.
  function overQuota(task) {
    const h = Math.floor(now() / HOUR);
    if (h !== hour || scopes.size >= SCOPES_MAX) { hour = h; scopes = new Map(); }
    const scope = task.name[0] === '@' ? task.name.split('/')[0] : task.name;
    const n = (scopes.get(scope) || 0) + 1;
    scopes.set(scope, n);
    return n > config.scopePerHour;
  }

  function put(entry, lane, late) {
    const l = lanes[lane];
    entry.lane = lane;
    entry.at = late ? l.late : l.main;
    entry.at.push(entry);
    l.size++;
  }

  function detach(entry) {
    lanes[entry.lane].size--;
    entry.gone = true;
    const list = entry.at;
    list.dead = (list.dead || 0) + 1;
    if (list.dead > 1000 && list.dead * 2 > list.length) {
      let w = 0;
      for (const e of list) if (!e.gone) list[w++] = e;
      list.length = w;
      list.dead = 0;
    }
  }

  function remove(key) {
    const entry = live.get(key);
    if (!entry) return false;
    live.delete(key);
    if (entry.task.isATOBurstExtra && siblings.get(idOf(entry.task)) === key) siblings.delete(idOf(entry.task));
    detach(entry);
    return true;
  }

  function add(key, task) {
    remove(key);
    let lane = policy.laneOf(task), late = false;
    if (task.notServed) {
      // Counted at its first try: neither counted again nor moved up by the wait.
      if (task.notServed.lane === 'rest' && lane !== 'known') lane = 'rest';
    } else if ((lane === 'popular' || lane === 'few') && task.rev !== undefined && overQuota(task)) {
      if (lane === 'popular') late = true;      // served after the others of the lane, never abandoned
      else lane = 'rest';
    }
    const entry = { key, task };
    live.set(key, entry);
    if (task.isATOBurstExtra) siblings.set(idOf(task), key);
    put(entry, lane, late);
  }

  function newest(list) {
    while (list.length && list[list.length - 1].gone) { list.pop(); list.dead--; }
    return list[list.length - 1];
  }

  function pickLane() {
    let over = null;
    for (const l of LANES) {
      if (!lanes[l].size) continue;
      if (l === 'rest' || used[l] < config.shares[l] * config.window) return l;
      over ??= l;
    }
    return over;
  }

  function next() {
    if (!live.size) return null;
    let entry = null;
    draw += config.random;
    if (draw >= 1) {
      draw -= 1;
      const list = lanes.rest.main;
      if (lanes.rest.size) do entry = list[randomInt(list.length)]; while (entry.gone);
    }
    if (!entry) {
      const l = lanes[pickLane()];
      entry = newest(l.main) || newest(l.late);
    }
    const old = recent[cursor];
    if (old) used[old]--;
    recent[cursor] = entry.lane;
    used[entry.lane]++;
    cursor = (cursor + 1) % recent.length;
    remove(entry.key);
    return { key: entry.key, lane: entry.lane };
  }

  /** The n tasks to abandon, oldest low-risk first; `known(task)` moves a hit to the first lane. */
  function victims(n, known) {
    const out = [];
    for (const lane of DROP_ORDER) {
      const list = lanes[lane].main;
      // Moving a hit can compact the list: walk a copy only when there is something to do.
      if (out.length >= n || !lanes[lane].size) continue;
      const hits = [];
      for (const e of list) {
        if (out.length >= n) break;
        if (e.gone) continue;
        if (known(e.task)) hits.push(e);
        else out.push({ key: e.key, task: e.task, lane });
      }
      for (const e of hits) { e.task.known = true; add(e.key, e.task); }
    }
    return out;
  }

  return { add, delete: remove, laneOf: key => live.get(key)?.lane, next, victims, has: key => live.has(key), get size() { return live.size; },
    hasSibling: task => siblings.has(idOf(task)),
    sizes: () => Object.fromEntries(LANES.map(l => [l, lanes[l].size])) };
}

/** The policy, or null for the former order. Never throws: a bad setup is reported. */
function loadPolicy({ env = process.env, dir = require('../shared/data-dir').dataDir(), log = console.log,
  now = Date.now, iocAgeMs = iocAge(now()) } = {}) {
  if (env.MUADDIB_SCAN_PRIORITY !== '1') return null;
  const off = reason => { log('[ALERT] scan_priority_off reason=' + reason); return null; };
  let config;
  try { config = checkConfig(JSON.parse(fs.readFileSync(path.join(dir, 'scan-priority.json'), 'utf8'))); }
  catch (err) { return off(err.code || err.message.split('\n')[0]); }
  // The existing backlog is checked against the IOCs before anything is abandoned.
  if (!(iocAgeMs <= IOC_MAX_AGE_MS)) return off('ioc_missing_or_stale');

  const file = path.join(dir, 'popular-npm.json');
  let loaded = null, last = -Infinity;
  const policy = createPolicy(config, { log,
    abandoned: createAbandonedLog(path.join(dir, 'abandoned-scans'), config.abandonedDays, now) });
  policy.refresh = force => {
    if (!force && now() - last < REFRESH_MS) return;
    last = now();
    try {
      const j = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (!Array.isArray(j.names) || !j.names.length || !Number.isFinite(Date.parse(j.generatedAt))) throw new Error('format');
      loaded = Date.parse(j.generatedAt);
      policy.popular = new Set(j.names);
      if (j.min !== config.popularMin) log('[ALERT] popular_list_threshold_differs');
    } catch (err) {
      log(err.code === 'ENOENT' ? '[ALERT] popular_list_missing' : '[ALERT] popular_list_unreadable reason=' + (err.code || 'format'));
    }
    if (loaded !== null && now() - loaded > config.popularMaxAgeDays * 864e5) {
      log('[ALERT] popular_list_stale days=' + Math.floor((now() - loaded) / 864e5));
    }
  };
  policy.refresh(true);
  log('[MONITOR] scan_priority=1 popular=' + policy.popular.size);
  return policy;
}

function iocAge(now) {
  const { LOCAL_LEAN_FILE, LOCAL_IOC_FILE } = require('../ioc/updater');
  for (const f of [LOCAL_LEAN_FILE, LOCAL_IOC_FILE]) {
    try { return now - fs.statSync(f).mtimeMs; } catch { /* try the next one */ }
  }
  return Infinity;
}

module.exports = { createPolicy, createBacklog, loadPolicy, revisionOf, LANES };
