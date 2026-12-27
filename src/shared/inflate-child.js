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

/*
 * Child process of npm-layout.js: decompresses stdin to stdout and stops at a size, with constant memory.
 * argv: the size in bytes, then the time in ms after which it stops by itself (its parent may be gone).
 */

const fs = require('node:fs');
const zlib = require('node:zlib');

const CUT = 3; // exit code: the size was reached, the rest is not written

async function main(limit, timeout) {
  setTimeout(() => process.exit(1), timeout).unref();
  const input = fs.createReadStream(null, { fd: 0 }), gunzip = zlib.createGunzip({ chunkSize: 256 * 1024, finishFlush: zlib.constants.Z_SYNC_FLUSH });
  input.on('error', err => gunzip.destroy(err));
  let left = limit;
  for await (const chunk of input.pipe(gunzip)) {
    for (let done = 0, size = Math.min(left, chunk.length); done < size;) done += fs.writeSync(1, chunk, done, size - done);
    if (chunk.length > left) process.exit(CUT);
    left -= chunk.length;
  }
}

if (require.main === module) main(Number(process.argv[2]), Number(process.argv[3])).catch(() => process.exit(1));

module.exports = { CUT };
