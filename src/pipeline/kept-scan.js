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

// The second pass on a PyPI package (monitor/pypi-wide.js) reads the archive that the first one has just read, from the
// directory that pip installs. The scanners below look at the content of the files: what they found is still true, only
// the paths change. The others depend on the directory, or are the Python rules: they run again.

const fs = require('fs');
const path = require('path');
const { getIncomplete, markIncomplete } = require('../shared/completeness.js');

const BY_CONTENT = ['analyzeAST', 'analyzeDataFlow', 'detectObfuscation', 'scanEntropy', 'scanHashes', 'scanShellScripts',
  'scanIocStrings', 'scanAntiForensic', 'scanAntiScannerInjection', 'scanBinarySource'];
// At the root of a package, these change what the JavaScript scanners read, or how.
const CHANGES_READING = ['package.json', 'node_modules', 'vendor'];
const RELEASE_DIR = /^[a-z0-9][\w.+!-]*-\d[\w.+!-]*$/i;

/** Keeps in `kept` what the scanners of this scan found, by name. */
function keepScan(kept, dir, threats) {
  const names = [...BY_CONTENT, 'quickScan', 'moduleGraph'];
  Object.assign(kept, { dir, incomplete: getIncomplete(), threats: Object.fromEntries(names.map(n => [n, threats[n] || []])) });
}

/** The directories between the two scans, or null when the second one may read something else. */
function pathBetween(from, to) {
  const between = path.relative(from, to);
  if (!between) return '';
  if (!RELEASE_DIR.test(between) || CHANGES_READING.some(name => fs.existsSync(path.join(to, name)))) return null;
  return between + path.sep;
}

/**
 * @param {{ dir: string, threats: object, incomplete: Array }} [kept] - by keepScan()
 * @param {string} dir - of this scan
 * @returns {Object<string, Array>|null} what this scan takes from the other one, by scanner; null: everything runs again
 */
function reuseScan(kept, dir) {
  const between = kept?.threats ? pathBetween(kept.dir, dir) : null;
  if (between === null) return null;
  for (const { component, reason, ...details } of kept.incomplete) markIncomplete(component, reason, details);
  const shorter = text => (between && typeof text === 'string' ? text.split(between).join('') : text);
  return Object.fromEntries(Object.entries(kept.threats).map(([name, found]) =>
    [name, found.map(t => ({ ...t, file: shorter(t.file), message: shorter(t.message) }))]));
}

module.exports = { BY_CONTENT, keepScan, reuseScan };
