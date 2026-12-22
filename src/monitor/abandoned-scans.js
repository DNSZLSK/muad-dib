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

// List of the versions the monitor gave up on, one JSONL file per day, to be compared later
// with public advisories. Written and synced BEFORE the backlog forgets the task.

const fs = require('fs');
const path = require('path');

const DAY_FILE = /^(\d{4}-\d{2}-\d{2})\.jsonl$/;

function createAbandonedLog(dir, keepDays, now = Date.now) {
  let pruned = '';
  function prune(day) {
    if (pruned === day) return;
    pruned = day;
    const oldest = new Date(now() - keepDays * 864e5).toISOString().slice(0, 10);
    for (const f of fs.readdirSync(dir)) {
      const m = DAY_FILE.exec(f);
      if (m && m[1] < oldest) fs.unlinkSync(path.join(dir, f));
    }
  }
  return {
    append(rows) {
      if (!rows.length) return;
      fs.mkdirSync(dir, { recursive: true });
      const day = new Date(now()).toISOString().slice(0, 10);
      const fd = fs.openSync(path.join(dir, day + '.jsonl'), 'a', 0o640);
      try {
        fs.writeFileSync(fd, rows.map(r => JSON.stringify(r) + '\n').join(''));
        fs.fsyncSync(fd);
      } finally { fs.closeSync(fd); }
      prune(day);
    }
  };
}

module.exports = { createAbandonedLog };
