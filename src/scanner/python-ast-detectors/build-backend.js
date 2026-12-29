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
 * The build backend that a package brings with it (PEP 517): `build-backend` names a module, `backend-path` the
 * directories of the package where it is. pip loads that module and calls its functions, as it runs `setup.py`.
 */

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { parse } = require('smol-toml');
const { markIncomplete } = require('../../shared/completeness.js');

const MAX_SETTINGS_SIZE = 256 * 1024;
const MAX_READ_MS = 5000;
const MAX_PLACES = 400;                          // directories to look in
// smol-toml 1.9.1 loses a quote mark there: a text that ends with one, after a line end that `\` cancels.
const LOST_MARK_RE = /\\[ \t]*\n[ \t\n]*""""/;
const DEFAULT_BACKEND = 'setuptools.build_meta'; // when the settings name none

// Called by pip, whatever the package does with them.
const BACKEND_FUNCTIONS = new Set(['build_wheel', 'build_sdist', 'build_editable', 'get_requires_for_build_wheel', 'get_requires_for_build_sdist',
  'get_requires_for_build_editable', 'prepare_metadata_for_build_wheel', 'prepare_metadata_for_build_editable']);

/** Can the key be there? In a key between quotes, `backend\u002dpath` is `backend-path`. */
const mentionsPath = text => text.includes('backend-path') || text.replace(/\\(?:x([\da-fA-F]{2})|u([\da-fA-F]{4})|U([\da-fA-F]{8}))/g, (all, two, four, eight) => {
  const code = parseInt(two || four || eight, 16);
  return code <= 0x10FFFF ? String.fromCodePoint(code) : all;
}).includes('backend-path');

/** Throws when the text is not TOML, would not be read as Python does, or takes more than `limit` ms to read. */
function readToml(text, limit = MAX_READ_MS) {
  if (LOST_MARK_RE.test(text)) throw new Error('not read as Python does');
  let settings;
  vm.runInNewContext('read()', { read: () => { settings = parse(text, { integersAsBigInt: 'asNeeded' }); } }, { timeout: limit });
  return settings;
}

/** The directories of `backend-path`, as pip goes through it: a list, but also the letters of a text or the keys of a table. */
function directoriesOf(value) {
  const all = typeof value === 'string' ? [...value] : Array.isArray(value) ? value : Object.keys(Object(value));
  const texts = all.filter(d => typeof d === 'string');
  // pip joins them with the separator of the system, then cuts at each one.
  return { directories: new Set(texts.flatMap(d => [d, ...d.split(/[:;]/)])), isRead: texts.length === all.length };
}

/**
 * @param {string} root - directory of the package
 * @returns {string[]} the files of the module that the settings name, when they give a `backend-path`. When it is not
 *   found, or a setting is not understood, the scan is incomplete.
 */
function buildBackendFiles(root) {
  const settings = path.join(root, 'pyproject.toml');
  let size = 0;
  try { const stat = fs.statSync(settings); if (stat.isFile()) size = stat.size; } catch { /* no settings */ }
  if (!size) return [];
  if (size > MAX_SETTINGS_SIZE) { markIncomplete('pythonFiles', 'settings-too-large', { limit: MAX_SETTINGS_SIZE, observed: size }); return []; }
  // Python reads a carriage return as a line end.
  const text = fs.readFileSync(settings, 'utf8').replace(/\r\n?/g, '\n');
  if (!mentionsPath(text)) return [];
  let system;
  try { system = readToml(text)['build-system']; } catch { markIncomplete('pythonFiles', 'build-backend-not-read'); return []; }
  if (system?.['backend-path'] === undefined) return [];
  const { directories, isRead } = directoriesOf(system['backend-path']), backend = system['build-backend'] ?? DEFAULT_BACKEND, files = [];
  if (directories.size > MAX_PLACES) { markIncomplete('pythonFiles', 'build-backend-limit', { limit: MAX_PLACES, observed: directories.size }); return []; }
  for (const directory of typeof backend === 'string' ? directories : []) {
    const base = path.join(root, directory, ...backend.split(':')[0].split('.')), inside = path.relative(root, base);
    if (inside === '..' || inside.startsWith(`..${path.sep}`) || path.isAbsolute(inside)) continue;
    for (const file of [path.join(base, '__init__.py'), `${base}.py`]) {
      try { if (fs.statSync(file).isFile()) files.push(file); } catch { /* the other one */ }
    }
  }
  if (!files.length || !isRead) markIncomplete('pythonFiles', 'build-backend-not-read');
  return files;
}

module.exports = { buildBackendFiles, BACKEND_FUNCTIONS, _internal: { readToml } };
