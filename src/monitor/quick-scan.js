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

const { scanPackageJson } = require('../scanner/package.js');
const { scanShellScripts } = require('../scanner/shell.js');
const { withScanRecord, getIncomplete } = require('../shared/completeness.js');

/**
 * Quick scan of a large package: package.json and the shell scripts.
 * @returns {Promise<{threats: Array, incomplete: Array}>} incomplete: bounds reached. A quick scan
 *   that stopped before the end has not shown that the package can skip the full scan.
 */
function quickScan(dir) {
  return withScanRecord(async () => {
    const [pkgThreats, shellThreats] = await Promise.all([scanPackageJson(dir), scanShellScripts(dir)]);
    return { threats: [...pkgThreats, ...shellThreats], incomplete: getIncomplete() };
  });
}

module.exports = { quickScan };
