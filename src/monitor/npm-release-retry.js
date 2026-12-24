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

/**
 * npm announces a release a few minutes before the registry serves it everywhere: its CDN keeps
 * a "not found" answer for up to five minutes. Such a task leaves its scan slot at once and waits
 * here. It stays in the journal of the npm reader with its next date and its number of tries
 * (task.notServed), so a restart changes nothing. After the last try it is reported as not found.
 *
 * npm-change-reader.js owns the list; a due task goes back to the backlog like any other.
 */

const MIN = 60 * 1000;
// The first delay is longer than the life of a cached "not found". All of them end within an hour.
const DELAYS_MS = [6 * MIN, 15 * MIN, 30 * MIN];
const MAX_HELD = 5000;
// Versions published during the wait: the newest is resolved, and up to this many others are queued.
const WAITED_VERSIONS = 20;

/** The next wait of a task, or null after the last try. `lane` is its place in the scan order. */
function nextWait(item, now) {
  const tries = item.notServed?.tries || 0;
  if (tries >= DELAYS_MS.length) return null;
  return { tries: tries + 1, at: now + DELAYS_MS[tries], lane: item.notServed?.lane || item._lane };
}

/** Waiting tasks. `ready(key)` receives those to serve: due, or the next one due when the list is full. */
function createHeld(ready, max = MAX_HELD) {
  const held = new Map();                       // key -> due date
  const serve = key => { held.delete(key); ready(key); };
  return {
    add(key, at) {
      held.set(key, at);
      if (held.size <= max) return;
      let first = key;
      for (const [k, t] of held) if (t < held.get(first)) first = k;
      serve(first);
    },
    serveDue(now) { for (const [key, at] of held) if (at <= now) serve(key); },
    delete: key => held.delete(key),
    has: key => held.has(key)
  };
}

const isNotServed = err => /^HTTP 404 for /.test(err?.message || '');
const triesOf = item => (item.notServed?.tries || 0) + 1;
const versionLimit = item => item.notServed ? { maxRecent: WAITED_VERSIONS } : {};

module.exports = { nextWait, createHeld, isNotServed, triesOf, versionLimit, DELAYS_MS, MAX_HELD };
