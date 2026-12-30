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

/**
 * Reading of a .tar.gz with a limit on what it can write: `tar` alone follows an archive as far as it goes, and the
 * size that an archive declares proves nothing. `tar` then gets the bytes from here.
 */

const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const { MAX_EXTRACTED_SIZE } = require('./constants.js');
const { CUT, DAMAGED, SHORT } = require('./inflate-child.js');

const MAX_IN_MEMORY = 16 * 1024 * 1024;         // a larger archive is decompressed to a file
const INFLATE_TIMEOUT_MS = 45000;
const CHUNK = 1024 * 1024;                       // the most that one read gives
const CUT_SHORT = 'compressed data cut short';

/**
 * Give `use` the uncompressed archive, as { length, read(offset, size), tar, cut, damaged }; at most `total` bytes of it.
 * What `read` gives, CHUNK bytes at most, holds until the next one. `tar` is the stdin of a program that reads it all.
 * An archive whose compressed data stops too early is read as far as it goes (`damaged`). One that is damaged is
 * refused, or with `lenient` read as far as it goes too.
 */
function withArchive(archivePath, destDir, { memory = MAX_IN_MEMORY, total = MAX_EXTRACTED_SIZE, lenient = false, onStart, onFile }, use) {
  const { whole, short } = inflateInMemory(archivePath, Math.min(memory, total), lenient);
  if (whole) {
    try {
      return use({ length: whole.length, read: (off, size) => whole.subarray(off, off + size), tar: { input: whole }, damaged: short && CUT_SHORT });
    } finally { release(whole); }
  }

  const file = path.join(destDir, `.npm-layout-${process.pid}-${Date.now()}.tar`), fds = [];
  const open = (name, flags) => { const fd = fs.openSync(name, flags); fds.push(fd); return fd; };
  try {
    const input = open(archivePath, 'r'), output = open(file, 'wx'), written = open(file, 'r'), scratch = Buffer.alloc(CHUNK);
    // Without a name, the system frees the file with its last user, even a killed one.
    fs.rmSync(file, { force: true });
    onStart?.();
    const { status, error } = spawnSync(process.execPath, [path.join(__dirname, 'inflate-child.js'), String(total), String(INFLATE_TIMEOUT_MS), lenient ? 'lenient' : 'strict'],
      { stdio: [input, output, 'ignore'], timeout: INFLATE_TIMEOUT_MS, killSignal: 'SIGKILL' });
    if (error || ![0, CUT, DAMAGED, SHORT].includes(status)) throw unread(error || { message: `decompression stopped, ${status}` });
    const length = fs.fstatSync(written).size;
    onFile?.(length);
    return use({ length, read: (off, size) => readFully(written, scratch.subarray(0, size), off), tar: { stdin: written },
      cut: status === CUT && `more than ${total} bytes once decompressed`, damaged: status === SHORT ? CUT_SHORT : status === DAMAGED && 'archive damaged' });
  } finally {
    for (const fd of fds) fs.closeSync(fd);
    fs.rmSync(file, { force: true });
  }
}

const unread = err => new Error(`archive not read (${err.code || err.message})`);

/** { whole, short }: the uncompressed archive, null when it is larger than `max`, or damaged and `lenient`. `short`: the data stops too early. */
function inflateInMemory(archivePath, max, lenient) {
  if (fs.statSync(archivePath).size > max) return { whole: null };
  const raw = fs.readFileSync(archivePath);
  // The declared size only chooses the size of the buffer: one that fits is neither grown nor copied.
  const declared = raw.length < 18 ? 0 : raw.readUInt32LE(raw.length - 4);
  if (declared > max) return { whole: null };
  const inflate = more => zlib.gunzipSync(raw, { maxOutputLength: max, chunkSize: Math.max(declared + 1, 64 * 1024), ...more });
  try {
    try { return { whole: inflate(), short: false }; } catch (err) {
      if (err.code !== 'Z_BUF_ERROR') throw err;
      return { whole: inflate({ chunkSize: 64 * 1024, finishFlush: zlib.constants.Z_SYNC_FLUSH }), short: true };
    }
  } catch (err) { if (lenient || err.code === 'ERR_BUFFER_TOO_LARGE') return { whole: null }; throw unread(err); } finally { release(raw); }
}

/** Free a large buffer now (Node 21 and later): each worker would keep tens of MB until its next garbage collection. */
function release(data) {
  if (data?.buffer.byteLength > CHUNK) data.buffer.transfer?.(0);
}

function readFully(fd, data, off) {
  for (let done = 0; done < data.length;) {
    const n = fs.readSync(fd, data, done, data.length - done, off + done);
    if (!n) throw new Error('short read');
    done += n;
  }
  return data;
}

module.exports = { CHUNK, withArchive };
