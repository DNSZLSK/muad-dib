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

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const FRAME_MAX = 8 * 1024 * 1024;
const ROTATE = 256 * 1024 * 1024;
const digest = value => crypto.createHash('sha256').update(value).digest('hex');
const validSeq = n => (Number.isSafeInteger(n) && n >= 0) ||
  (typeof n === 'string' && n.length <= 512 && n.trim() !== '');

function syncDir(file) {
  // Production uses Linux. Windows does not support fsync on a directory fd.
  if (process.platform === 'win32') return;
  const fd = fs.openSync(path.dirname(file), 'r');
  try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}

function replace(file, write, fault = () => {}) {
  const tmp = file + '.next';
  const fd = fs.openSync(tmp, 'w', 0o600);
  try {
    write(fd);
    fs.fsyncSync(fd);
    fault('cursorSynced');
  } finally { fs.closeSync(fd); }
  fs.renameSync(tmp, file);
  syncDir(file);
  fault('cursorRenamed');
}

function encode(record) {
  const body = JSON.stringify(record);
  const bytes = Buffer.byteLength(body);
  if (bytes > FRAME_MAX) throw new Error('npm journal frame exceeds limit');
  return bytes.toString(16).padStart(8, '0') + digest(body) + body + '\n';
}

// Length + checksum lets recovery discard a torn final write without accepting
// a corrupt complete frame. Never load the whole history into memory.
function replay(file, apply) {
  const fd = fs.openSync(file, 'r+');
  try {
    const size = fs.fstatSync(fd).size;
    const header = Buffer.alloc(72);
    let offset = 0;
    while (offset + 72 <= size) {
      if (fs.readSync(fd, header, 0, 72, offset) !== 72) throw new Error('short journal header');
      const hex = header.toString('ascii');
      const len = parseInt(hex.slice(0, 8), 16);
      if (!/^[0-9a-f]{72}$/.test(hex) || len > FRAME_MAX) throw new Error('invalid journal header');
      if (offset + 73 + len > size) break;
      const frame = Buffer.alloc(len + 1);
      if (fs.readSync(fd, frame, 0, len + 1, offset + 72) !== len + 1 ||
          frame[len] !== 10 || digest(frame.subarray(0, len)) !== hex.slice(8)) {
        throw new Error('invalid npm journal checksum');
      }
      apply(JSON.parse(frame.toString('utf8', 0, len)));
      offset += len + 73;
    }
    if (offset !== size) {
      fs.ftruncateSync(fd, offset);
      fs.fsyncSync(fd);
    }
    return offset;
  } finally { fs.closeSync(fd); }
}

// The journal owns both the pending scan backlog and the webhook outbox.
// The cursor is a replaceable projection, never the only copy of a decision.
function openJournal(file, apply, snapshot, fault = () => {}, log = console.error) {
  const journal = file + '.decisions';
  const disk = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (!validSeq(disk.lastSeq)) throw new Error('invalid npm cursor, operator action required');
  let seq = disk.lastSeq;
  let generation = 0;
  let size = 0;
  let failed = false;

  function checkpoint() {
    const value = { lastSeq: seq, generation, updatedAt: new Date().toISOString() };
    try {
      replace(file, fd => fs.writeFileSync(fd, JSON.stringify(value)), fault);
    } catch (err) {
      if (!err.code) throw err;
      log('[ALERT] npm_cursor_stale journal_generation=' + generation + ' reason=' + err.code);
    }
  }

  if (fs.existsSync(journal)) {
    size = replay(journal, record => {
      if (record.type === 'base') {
        // An older poller writes a bare cursor. Only its original bootstrap
        // position may be reconciled with a journal lacking a checkpoint.
        if (disk.generation == null && (record.generation !== 0 || record.seq !== disk.lastSeq)) {
          throw new Error('npm cursor differs from retired journal');
        }
        seq = record.seq;
        generation = record.generation;
      } else if (record.type === 'page') {
        if (record.from !== seq || record.generation !== generation + 1) throw new Error('npm journal gap');
        seq = record.to;
        generation++;
      }
      apply(record);
    });
  }
  if ((disk.generation || 0) > generation || (disk.generation === generation && disk.lastSeq !== seq)) {
    throw new Error('npm cursor ahead of journal');
  }
  if (generation > (disk.generation || 0)) checkpoint();

  function compact() {
    if (failed) throw new Error('journal needs recovery');
    replace(journal, fd => {
      fs.writeFileSync(fd, encode({ type: 'base', seq, generation }));
      for (const record of snapshot()) fs.writeFileSync(fd, encode(record));
    });
    size = fs.statSync(journal).size;
  }
  if (!size) compact();
  let threshold = size + ROTATE;

  function append(record) {
    if (failed) throw new Error('journal needs recovery');
    if (size >= threshold) {
      compact();
      threshold = size + ROTATE;
    }
    if (record.type === 'page') {
      record.from = seq;
      record.generation = generation + 1;
    }
    const frame = encode(record);
    const fd = fs.openSync(journal, 'r+');
    try {
      if (fs.fstatSync(fd).size !== size) {
        failed = true;
        throw new Error('npm journal changed');
      }
      const bytes = Buffer.from(frame);
      let written = 0;
      while (written < bytes.length) {
        const n = fs.writeSync(fd, bytes, written, bytes.length - written, size + written);
        if (!n) throw new Error('short npm journal write');
        written += n;
      }
      fault('beforeJournalSync');
      fs.fsyncSync(fd);
    } catch (err) {
      if (failed) throw err;
      try {
        fs.ftruncateSync(fd, size);
        fs.fsyncSync(fd);
      } catch { failed = true; }
      throw err;
    } finally { fs.closeSync(fd); }
    size += Buffer.byteLength(frame);
    if (record.type === 'page') {
      seq = record.to;
      generation++;
      try {
        fault('journalSynced');
        checkpoint();
      } catch (err) {
        failed = true;
        throw err;
      }
    }
    apply(record);
  }
  function synced() {
    if (failed) return false;
    const diskState = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (diskState.lastSeq === seq && (diskState.generation || 0) === generation) return true;
    checkpoint();
    return false;
  }
  return { append, compact, synced, get seq() { return seq; }, get failed() { return failed; } };
}

module.exports = { openJournal, validSeq, digest };
