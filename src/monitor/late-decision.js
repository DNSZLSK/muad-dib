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

// A sandbox that runs after the scan (deferred-sandbox.js, escalation.js) can decide to alert, or not,
// once the scan is already recorded. That decision is one more line of the scan ledger and of the scan
// history, with the outcome LATE_DECISION: it is not a scan, and every reader goes through this file.

const LATE_DECISION = 'late_decision';
const MAX_VERSIONS = 1_200_000;

const versionOf = e => `${e.ecosystem || 'unknown'}/${e.name}@${e.version || ''}`;

/**
 * Lines in the order they were written -> the same list without the late decisions: an alert becomes a
 * suspect of its own date, and the suspects of that version whose decision was unknown were not alerted.
 */
function settleLateDecisions(lines) {
  const unknown = new Map(), settled = [];
  for (const line of lines) {
    if (!line || !line.name) continue;
    const key = versionOf(line);
    if (line.outcome === LATE_DECISION) {
      for (const at of unknown.get(key) || []) settled[at] = { ...settled[at], alert: false };
      unknown.delete(key);
      if (line.alert === true) settled.push({ ...line, outcome: 'suspect' });
      continue;
    }
    if (line.outcome === 'suspect' && typeof line.alert !== 'boolean') unknown.set(key, [...(unknown.get(key) || []), settled.length]);
    settled.push(line);
  }
  return settled;
}

/**
 * The same for a file read line by line: add() says if the line is one more alert. A version alerted by
 * its scan and again by the sandbox is one alert, whichever line comes first.
 */
function createAlertCounter(maxVersions = MAX_VERSIONS) {
  const alerted = new Set(), early = new Set(), unknown = new Map();
  let decisionUnknown = 0;
  return {
    get decisionUnknown() { return decisionUnknown; },
    add(line) {
      const key = versionOf(line), room = alerted.size + early.size + unknown.size < maxVersions;
      if (line.outcome === LATE_DECISION) {
        const waiting = unknown.get(key) || 0;
        decisionUnknown -= waiting;
        unknown.delete(key);
        if (line.alert !== true || alerted.has(key)) return false;
        if (room) { alerted.add(key); if (!waiting) early.add(key); }
        return true;
      }
      if (line.alert === true) {
        if (early.delete(key)) return false;
        if (room) alerted.add(key);
        return true;
      }
      if (line.alert !== false) {
        decisionUnknown++;
        if (room) unknown.set(key, (unknown.get(key) || 0) + 1);
      }
      return false;
    }
  };
}

module.exports = { LATE_DECISION, settleLateDecisions, createAlertCounter };
