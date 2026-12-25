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

const fs = require('fs');
const path = require('path');
const { getMaxFileSize } = require('../shared/constants.js');
const { analyzeShellCommand, createLimits } = require('../shared/shell-command.js');
const { markIncomplete } = require('../shared/completeness.js');

const INSTALL_HOOKS = ['preinstall', 'install', 'postinstall'];
const MAX_LAUNCHED_FILES = 50;
// Paths looked up on disk, found or not, for the whole package.
const MAX_LOOKUPS = 3000;
// ELF, PE and Mach-O programs: launched, but not readable as commands.
const NATIVE_PROGRAM = /^(?:\x7fELF|MZ[^\n]*\0|\ufffd{4})/;

/** Real path of a file of the package, or null: missing (made during the install), or outside. */
function locate(root, file) {
  try {
    const real = fs.realpathSync(file);
    return real.startsWith(root + path.sep) && fs.statSync(real).isFile() ? real : null;
  } catch { return null; }
}

/**
 * Text of a launched script, or null when it is not a shell script. A script that is there and
 * could not be read is recorded in `reached`.
 */
function readScript(real, viaShell, limits) {
  const { reached } = limits;
  let text;
  try {
    const { size } = fs.statSync(real);
    if (size > getMaxFileSize()) { reached.add('launched-file-too-large'); return null; }
    if (size > limits.work) { reached.add('work-budget'); return null; }
    text = fs.readFileSync(real, 'utf8');
  } catch { reached.add('launched-file-unreadable'); return null; }
  if (NATIVE_PROGRAM.test(text.slice(0, 200))) { reached.add('launched-file-unreadable'); return null; }
  // "sh file" ignores the first line of the file, a direct launch obeys it.
  const firstLine = text.slice(0, 200).split('\n', 1)[0];
  if (!viaShell && firstLine.startsWith('#!') && !/\b(?:ba|z|da|k|a)?sh\b/.test(firstLine)) return null;
  // A shell skips the null bytes.
  return text.replace(/\0/g, '');
}

/**
 * What an install hook really does: its own command, the npm scripts it runs and the shell
 * scripts it launches, read once each and never outside the package. `reached` receives the
 * bounds that stopped the reading.
 * @returns {Array<{hook: string, where: string, remoteShell: boolean, dataSent: string|null}>}
 */
function analyzeInstallHooks(targetPath, scripts, reached) {
  const found = [];
  const limits = createLimits({ reached });
  const located = new Map();
  const find = file => {
    if (!located.has(file)) {
      if (located.size >= MAX_LOOKUPS) { reached.add('launched-file-lookups'); return null; }
      located.set(file, locate(root, file));
    }
    return located.get(file);
  };
  let root;
  try { root = fs.realpathSync(targetPath); } catch { return found; }
  for (const hook of INSTALL_HOOKS) {
    if (typeof scripts[hook] !== 'string' || !scripts[hook]) continue;
    const queue = [{ where: `script "${hook}"`, text: scripts[hook], dir: root }];
    const seenScripts = new Set([hook]);
    const seenFiles = new Set();
    for (let item = queue.shift(); item; item = queue.shift()) {
      // Read when its turn comes: the texts waiting are never all in memory.
      const text = item.file ? readScript(item.file, item.viaShell, limits) : item.text;
      if (text === null) continue;
      const result = analyzeShellCommand(text, limits);
      const again = found.some(f => f.hook === hook && f.where === item.where);
      if ((result.remoteShell || result.dataSent) && !again) found.push({ hook, where: item.where, remoteShell: result.remoteShell, dataSent: result.dataSent });
      for (const run of result.npmRun) {
        for (const name of [`pre${run}`, run, `post${run}`]) {
          if (seenScripts.has(name) || !Object.hasOwn(scripts, name) || typeof scripts[name] !== 'string') continue;
          seenScripts.add(name);
          queue.push({ where: `script "${name}"`, text: scripts[name], dir: root });
        }
      }
      for (const { cwd, file, viaShell } of result.launched) {
        // The directory is not certain (a failed cd, a subshell): every file the name can mean is read.
        for (const base of new Set([path.join(root, cwd), item.dir, root])) {
          const real = find(path.resolve(base, file));
          // Launched directly, then through a shell: the second reading ignores the first line.
          const key = viaShell ? `shell ${real}` : real;
          if (!real || seenFiles.has(key) || seenFiles.has(`shell ${real}`)) continue;
          if (seenFiles.size >= MAX_LAUNCHED_FILES) { reached.add('launched-file-limit'); continue; }
          seenFiles.add(key);
          queue.push({ where: path.relative(root, real), file: real, viaShell, dir: path.dirname(real) });
        }
      }
    }
  }
  return found;
}

const DATA_LABEL = { environment: 'the whole environment', identity: 'the identity of the machine', file: 'a sensitive file' };

/** Findings of the install hooks, on package.json: they describe what installing the package does. */
function scanInstallHooks(targetPath, scripts) {
  const threats = [];
  const reached = new Set();
  for (const { hook, where, remoteShell, dataSent } of analyzeInstallHooks(targetPath, scripts, reached)) {
    if (remoteShell) {
      threats.push({ type: 'reverse_shell', severity: 'CRITICAL', message: `Critical: "${hook}" connects a shell to the network (${where}).`, file: 'package.json' });
    }
    if (dataSent) {
      threats.push({ type: 'curl_env_exfil', severity: 'CRITICAL', message: `Critical: "${hook}" sends ${DATA_LABEL[dataSent]} over the network (${where}).`, file: 'package.json' });
    }
  }
  for (const reason of reached) markIncomplete('installCommands', reason);
  return threats;
}

module.exports = { scanInstallHooks, MAX_LAUNCHED_FILES };
