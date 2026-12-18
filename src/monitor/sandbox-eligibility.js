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

// The sandbox runner installs `name@version` from the npm registry. A package of another
// ecosystem would be replaced there by the npm package of the same name and version, or by
// nothing: its verdict would describe another package, or only occupy a slot. Only npm
// packages are eligible; the others keep their static verdict.
function isSandboxEcosystem(ecosystem) {
  return ecosystem === 'npm';
}

module.exports = { isSandboxEcosystem };
