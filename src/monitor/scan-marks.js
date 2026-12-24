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
'use strict';

// Which versions were already scanned. A version is marked once its archive was received and
// scanned, never before: a task put back after a restart, a release not served yet or a failed
// download is not skipped later. Meanwhile the versions being scanned are kept apart, so that two
// tasks for the same version do not scan it at the same time.

const running = new Set();

const isTaken = (scanned, key) => scanned.has(key) || running.has(key);

/** Run one scan. `scan` returns true when the archive was received and scanned. */
async function scanOnce(scanned, key, max, scan) {
  running.add(key);
  try {
    if (!await scan()) return;
    scanned.add(key);
    // Bounded: a Set keeps the insertion order, the first value is the oldest.
    if (scanned.size > max) scanned.delete(scanned.values().next().value);
  } finally { running.delete(key); }
}

module.exports = { isTaken, scanOnce };
