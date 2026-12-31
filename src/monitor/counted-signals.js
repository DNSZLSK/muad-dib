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

const BUILD_STEPS = new Set(['import_time_subprocess', 'import_time_os_system']);

/**
 * The signals of a scan that say something of their own: a package is suspect when it has two different ones.
 * The score and the report keep them all.
 *
 * - an action without a fixed version, in a workflow that is not run by the installation;
 * - the compiler that a build command of setup.py starts: the command is already a signal;
 * - an import of `os` by its name that only looks at a path: two rules read the same line.
 *
 * @param {Array<{ type: string, severity: string, file: string }>} threats
 * @returns {Array<Object>} those that count
 */
function countedSignals(threats) {
  const has = (type, file, is) => threats.some(t => t.type === type && t.file === file && is(t));
  return threats.filter(t => {
    if (t.type === 'unpinned_action') return t.severity !== 'LOW';
    if (BUILD_STEPS.has(t.type)) return t.severity !== 'MEDIUM' || !has('pyast_setup_cmdclass_override', t.file, o => o.severity === 'HIGH');
    if (t.type === 'dynamic_dangerous_import') return !has('pyast_dynamic_dangerous_import', t.file, o => o.pathOnly);
    return true;
  });
}

// The rules on what a Python file runs when it is loaded, by what they see.
const RUNS = new Map([
  ['import_time_subprocess', 'process'], ['import_time_os_system', 'process'], ['pyast_module_level_subprocess_shell', 'process'],
  ['import_time_exec', 'exec'], ['pyast_module_level_exec', 'exec'],
  ['import_time_deserialization', 'load'], ['pyast_module_level_unsafe_deserialization', 'load']
]);
const ENTRY_RE = /(?:^|[\\/])(?:setup|__init__)\.py$/;
const moduleName = name => name.replace(/[-_.]+/g, '_').toLowerCase();

/** A package can be one file, which has its name: importing the package runs it, like `__init__.py`. */
function isEntry(file, name) {
  return ENTRY_RE.test(file) || !!name && moduleName(file.slice(0, -3)) === moduleName(name);
}

/**
 * Is the only strong signal what a file runs when it is loaded, other than `setup.py`, `__init__.py` and the module of
 * the package or its build backend (`atInstall`), or what a function would run if it was called? The package is suspect,
 * without an alert. A file that downloads or decodes something when it is loaded, and runs a program, is not in that case.
 *
 * @param {Array<{ type: string, severity: string, file: string, bringsCode?: boolean, atInstall?: boolean, notCalled?: boolean }>} threats
 * @param {string} [name] of the package, given by the registry
 */
function isLoneRun(threats, name) {
  const strong = countedSignals(threats).filter(t => t.severity === 'HIGH' || t.severity === 'CRITICAL');
  if (!strong.length || !strong.every(t => t.notCalled || RUNS.has(t.type) && !t.bringsCode && !t.atInstall && !isEntry(t.file, name))) return false;
  return new Set(strong.filter(t => !t.notCalled).map(t => RUNS.get(t.type))).size <= 1;
}

module.exports = { countedSignals, isLoneRun };
