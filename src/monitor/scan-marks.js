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

// Which versions were already scanned. A version is marked at the end of its scan, never before: a
// task put back after a restart, a release not served yet or a failed download is not skipped
// later. A scan that fails or exceeds its time limit once the archive is there is marked too: the
// failure is reported, and the same archive would fail again at each new request.
// Meanwhile the versions being scanned are kept apart, so that two tasks for the same version do
// not scan it at the same time.

const running = new Map();                      // key -> scan in progress

// The task goes back to the queue: its version must be free for the next turn.
const PUT_BACK = new Set(['SCAN_INTERRUPTED', 'HEAVY_LANE_WAIT_TIMEOUT', 'TICKET_WAIT_TIMEOUT']);

const isTaken = (scanned, key) => scanned.has(key) || running.has(key);

/** Run one scan. `scan` receives the function to call once the archive is there. */
async function scanOnce(scanned, key, max, signal, scan) {
  const own = { received: false };
  running.set(key, own);
  // At the time limit the version is freed at once: the scan itself may never end.
  const close = () => {
    if (running.get(key) !== own) return;
    running.delete(key);
    if (!own.received) return;
    scanned.add(key);
    // Bounded: a Set keeps the insertion order, the first value is the oldest.
    if (scanned.size > max) scanned.delete(scanned.values().next().value);
  };
  signal?.addEventListener('abort', close, { once: true });
  try {
    await scan(() => { own.received = true; });
  } catch (err) {
    if (PUT_BACK.has(err?.code)) own.received = false;
    throw err;
  } finally {
    signal?.removeEventListener('abort', close);
    close();
  }
}

module.exports = { isTaken, scanOnce };
