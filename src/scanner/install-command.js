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
const { analyzeShellCommand } = require('../shared/shell-command.js');

const INSTALL_HOOKS = ['preinstall', 'install', 'postinstall'];
const MAX_LAUNCHED_FILES = 50;

/** Text of a shell script of the package, or null (outside, link, too large, other language). */
function readScript(root, file) {
  try {
    const real = fs.realpathSync(file);
    if (!real.startsWith(root + path.sep)) return null;
    const stat = fs.statSync(real);
    if (!stat.isFile() || stat.size > getMaxFileSize()) return null;
    const text = fs.readFileSync(real, 'utf8');
    const firstLine = text.slice(0, 200).split('\n', 1)[0];
    if (text.includes('\0') || (firstLine.startsWith('#!') && !/\b(?:ba|z|da|k|a)?sh\b/.test(firstLine))) return null;
    return { real, text };
  } catch { return null; }
}

/**
 * What an install hook really does: its own command, the npm scripts it runs and the shell
 * scripts it launches, read once each and never outside the package.
 * @returns {Array<{hook: string, where: string, remoteShell: boolean, dataSent: string|null}>}
 */
function analyzeInstallHooks(targetPath, scripts) {
  const found = [];
  let root;
  try { root = fs.realpathSync(targetPath); } catch { return found; }
  for (const hook of INSTALL_HOOKS) {
    if (typeof scripts[hook] !== 'string' || !scripts[hook]) continue;
    const queue = [{ where: `script "${hook}"`, text: scripts[hook], dir: root }];
    const seenScripts = new Set([hook]);
    const seenFiles = new Set();
    for (let item = queue.shift(); item; item = queue.shift()) {
      const result = analyzeShellCommand(item.text);
      if (result.remoteShell || result.dataSent) found.push({ hook, where: item.where, remoteShell: result.remoteShell, dataSent: result.dataSent });
      for (const run of result.npmRun) {
        for (const name of [`pre${run}`, run, `post${run}`]) {
          if (seenScripts.has(name) || !Object.hasOwn(scripts, name) || typeof scripts[name] !== 'string') continue;
          seenScripts.add(name);
          queue.push({ where: `script "${name}"`, text: scripts[name], dir: root });
        }
      }
      for (const { cwd, file } of result.launched) {
        // "$(dirname "$0")/x.sh" and "$DIR/x.sh": the unknown part is the directory of the script.
        const name = file.replace(/^\0[/\\]/, '');
        if (name.includes('\0')) continue;
        for (const base of [path.join(root, cwd.replace(/\0/g, '.')), item.dir, root]) {
          const script = seenFiles.size < MAX_LAUNCHED_FILES && readScript(root, path.resolve(base, name));
          if (!script) continue;
          if (!seenFiles.has(script.real)) {
            seenFiles.add(script.real);
            queue.push({ where: path.relative(root, script.real), text: script.text, dir: path.dirname(script.real) });
          }
          break;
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
  for (const { hook, where, remoteShell, dataSent } of analyzeInstallHooks(targetPath, scripts)) {
    if (remoteShell) {
      threats.push({ type: 'reverse_shell', severity: 'CRITICAL', message: `Critical: "${hook}" connects a shell to the network (${where}).`, file: 'package.json' });
    }
    if (dataSent) {
      threats.push({ type: 'curl_env_exfil', severity: 'CRITICAL', message: `Critical: "${hook}" sends ${DATA_LABEL[dataSent]} over the network (${where}).`, file: 'package.json' });
    }
  }
  return threats;
}

module.exports = { scanInstallHooks };
