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

// Feed-specific retry windows survive unrelated RSS and PyPI successes.
// Return -1 during cooldown so the existing RSS fallback remains available.
function createNpmChangesRetry(initialDelay, maxDelay) {
  const changesRetries = new WeakMap();

  return async function withNpmChangesRetry(state, read) {
    const retry = changesRetries.get(state);
    if (retry && Date.now() < retry.until) return -1;

    const lastSeq = state.npmLastSeq;
    try {
      const count = await read(lastSeq);
      changesRetries.delete(state);
      return count;
    } catch (err) {
      const delay = retry ? Math.min(retry.delay * 2, maxDelay) : initialDelay;
      changesRetries.set(state, { delay, until: Date.now() + delay });
      console.warn(`[MONITOR] npm_changes_retry seq=${lastSeq ?? 'init'} delay_ms=${delay} reason=${err.code || err.name}`);
      return -1;
    }
  };
}

module.exports = { createNpmChangesRetry };
