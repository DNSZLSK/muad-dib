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

const fs = require('fs');

/**
 * Out-of-memory events of the sandbox slice itself (deploy/muaddib-sandbox.slice, memory limit
 * shared by all the sandboxes). memory.events.local counts the times the slice's own limit was
 * reached; a container that reaches its own limit is counted in its own cgroup, not here.
 */
const ENVELOPE_EVENTS = '/sys/fs/cgroup/muaddib.slice/muaddib-sandbox.slice/memory.events.local';

/**
 * @returns {number|null} the slice's own out-of-memory count, or null when it cannot be read
 */
function envelopeOomCount(read = fs.readFileSync, file = ENVELOPE_EVENTS) {
  let text;
  try { text = String(read(file, 'utf8')); } catch { return null; }
  const m = /^oom (\d+)$/m.exec(text);
  if (!m) return null;
  const n = Number(m[1]);
  return Number.isSafeInteger(n) ? n : null;
}

module.exports = { envelopeOomCount, ENVELOPE_EVENTS };
