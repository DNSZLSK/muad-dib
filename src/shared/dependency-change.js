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

// Dependencies a release adds to the one published just before it. Shared by the monitor triage
// and the trusted-dep-diff scanner, so that both see the same additions.

const isMap = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const unknown = reason => ({ status: 'unknown', reason, previous: null, added: [] });

/**
 * @param {object} packument - full npm registry document
 * @param {string} version
 * @returns {{status: 'added'|'same'|'first'|'unknown', previous: string|null, added: string[], reason?: string}}
 */
function dependencyChange(packument, version) {
  if (!isMap(packument) || !isMap(packument.versions) || !isMap(packument.time)) return unknown('no_document');
  const { versions, time } = packument;
  if (!Object.hasOwn(versions, version)) return unknown('version_missing');
  const dateOf = v => Object.hasOwn(time, v) ? Date.parse(time[v]) : NaN;
  const at = dateOf(version);
  if (!Number.isFinite(at)) return unknown('date_missing');
  // By publish date, not by number: an older branch can be published last. Same date: document order.
  let previous = null, latest = -Infinity, passed = false;
  for (const v of Object.keys(versions)) {
    if (v === version) { passed = true; continue; }
    const t = dateOf(v);
    if (t >= latest && (t < at || (t === at && !passed))) { previous = v; latest = t; }
  }
  if (previous === null) return { status: 'first', previous, added: [] };
  const before = versions[previous]?.dependencies ?? {}, after = versions[version]?.dependencies ?? {};
  if (!isMap(before) || !isMap(after)) return unknown('dependencies_invalid');
  const added = Object.keys(after).filter(d => !Object.hasOwn(before, d));
  return { status: added.length ? 'added' : 'same', previous, added };
}

module.exports = { dependencyChange };
