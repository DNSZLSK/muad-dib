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
 * Child process of bounded-archive.js: decompresses stdin to stdout and stops at a size, with constant memory.
 * argv: the size in bytes, the time in ms after which it stops by itself (its parent may be gone), and 'lenient' to
 * write what comes before a damage, which only the `gzip` program gives.
 */

const { spawn } = require('node:child_process');
const { once } = require('node:events');
const fs = require('node:fs');
const zlib = require('node:zlib');

const CUT = 3; // exit code: the size was reached, the rest is not written
const DAMAGED = 4;
const SHORT = 5; // the compressed data stops too early, what comes before is written

function gunzip() {
  const out = zlib.createGunzip({ chunkSize: 256 * 1024 });
  return fs.createReadStream(null, { fd: 0 }).on('error', err => out.destroy(err)).pipe(out);
}

async function main(limit, timeout, lenient) {
  setTimeout(() => process.exit(1), timeout).unref();
  const gzip = lenient && spawn('gzip', ['-dc'], { stdio: ['inherit', 'pipe', 'ignore'] }), exit = gzip && once(gzip, 'exit');
  let left = limit;
  for await (const chunk of gzip ? gzip.stdout : gunzip()) {
    for (let done = 0, size = Math.min(left, chunk.length); done < size;) done += fs.writeSync(1, chunk, done, size - done);
    if (chunk.length > left) process.exit(CUT);
    left -= chunk.length;
  }
  if (exit && (await exit)[0] !== 0) process.exit(DAMAGED);
}

if (require.main === module) main(Number(process.argv[2]), Number(process.argv[3]), process.argv[4] === 'lenient').catch(err => process.exit(err.code === 'Z_BUF_ERROR' ? SHORT : 1));

module.exports = { CUT, DAMAGED, SHORT };
