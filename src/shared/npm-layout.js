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
 * The files npm installs from an archive. npm (pacote with node-tar) drops the first segment of every
 * name, whatever it is, and skips links and unknown types; the last member with a name wins. The files are written
 * here from the members, so that the scan reads the package.json and the code that npm would run.
 *
 * The system `tar` runs only for an archive that is not plain (one directory, with ordinary names, files and
 * directories), for its report on the members it refuses. A plain archive costs no process.
 *
 * What npm would skip with a warning, or what cannot be followed, is reported: never a complete extraction.
 * At most MAX_EXTRACTED_SIZE is decompressed: the size that an archive declares proves nothing.
 */

const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const { MAX_EXTRACTED_SIZE } = require('./constants.js');
const { CUT } = require('./inflate-child.js');

const MAX_IN_MEMORY = 16 * 1024 * 1024;         // a larger archive is decompressed to a file
const INFLATE_TIMEOUT_MS = 45000;
const MAX_MEMBERS = 200000;
const CHUNK = 1024 * 1024;                       // the most that one read gives
const MAX_META = CHUNK;                          // node-tar ignores a longer extended header
const FILE = new Set(['', '0', '7']);
const LINK = new Set(['1', '2']);

const text = (buf, off, len) => buf.toString('utf8', off, off + len).replace(/\0.*/s, '');

/** Octal, or base 256 when the first byte says so. NaN when it is neither. */
function number(buf, off, len) {
  if (buf[off] & 0x80) return buf[off] === 0x80 ? buf.subarray(off + 1, off + len).reduce((n, b) => n * 256 + b, 0) : NaN;
  const s = text(buf, off, len).trim();
  return /^[0-7]+$/.test(s) ? parseInt(s, 8) : NaN;
}

/** Records of an extended header. npm skips a malformed one; `odd` is called for it. */
function readPax(data, previous, odd) {
  const out = { ...previous };
  for (const line of data.toString('utf8').replace(/\n$/, '').split('\n')) {
    const length = parseInt(line, 10);
    if (length !== Buffer.byteLength(line) + 1) { odd(); continue; }
    const [key, ...value] = line.slice(`${length} `.length).split('=');
    if (key) out[key] = value.join('=');
  }
  return out;
}

function nameOf(buf, extended) {
  if (extended.path) return extended.path;
  const name = text(buf, 0, 100);
  if (buf.toString('latin1', 257, 265) !== 'ustar\u000000') return name;
  const prefix = text(buf, 345, buf[475] ? 155 : 130);
  return prefix ? `${prefix}/${name}` : name;
}

function checksumIsValid(buf) {
  let sum = 8 * 0x20;
  for (let i = 0; i < 512; i++) if (i < 148 || i >= 156) sum += buf[i];
  return sum === number(buf, 148, 8);
}

/** Path of a member once installed, or null when npm refuses it. */
function installedPath(name) {
  const rest = name.split('/').slice(1).join('/').replace(/^\/+/, '');
  if (rest.replace(/\\/g, '/').split('/').includes('..')) return null;
  const clean = path.posix.normalize(rest).replace(/\/$/, '');
  return clean === '.' ? null : clean;
}

const isPlainName = name => name.replace(/\/$/, '').split('/').every(s => s !== '' && s !== '.' && s !== '..');

/**
 * Give `use` the uncompressed archive, as { length, read(offset, size), tar, cut }; at most `total` bytes of it.
 * What `read` gives, CHUNK bytes at most, holds until the next one. `tar` is the stdin of a program that reads it all.
 */
function withArchive(archivePath, destDir, { memory = MAX_IN_MEMORY, total = MAX_EXTRACTED_SIZE, onStart, onFile }, use) {
  const whole = inflateInMemory(archivePath, Math.min(memory, total));
  if (whole) {
    try {
      return use({ length: whole.length, read: (off, size) => whole.subarray(off, off + size), tar: { input: whole } });
    } finally { release(whole); }
  }

  const file = path.join(destDir, `.npm-layout-${process.pid}-${Date.now()}.tar`), fds = [];
  const open = (name, flags) => { const fd = fs.openSync(name, flags); fds.push(fd); return fd; };
  try {
    const input = open(archivePath, 'r'), output = open(file, 'wx'), written = open(file, 'r'), scratch = Buffer.alloc(CHUNK);
    // Without a name, the system frees the file with its last user, even a killed one.
    fs.rmSync(file, { force: true });
    onStart?.();
    const { status, error } = spawnSync(process.execPath, [path.join(__dirname, 'inflate-child.js'), String(total), String(INFLATE_TIMEOUT_MS)],
      { stdio: [input, output, 'ignore'], timeout: INFLATE_TIMEOUT_MS, killSignal: 'SIGKILL' });
    if (error || status !== 0 && status !== CUT) throw unread(error || { message: `decompression stopped, ${status}` });
    const length = fs.fstatSync(written).size;
    onFile?.(length);
    return use({ length, read: (off, size) => readFully(written, scratch.subarray(0, size), off), tar: { stdin: written },
      cut: status === CUT && `more than ${total} bytes once decompressed` });
  } finally {
    for (const fd of fds) fs.closeSync(fd);
    fs.rmSync(file, { force: true });
  }
}

const unread = err => new Error(`archive not read (${err.code || err.message})`);

/** The uncompressed archive, or null when it is larger than `max`. */
function inflateInMemory(archivePath, max) {
  if (fs.statSync(archivePath).size > max) return null;
  const raw = fs.readFileSync(archivePath);
  // The declared size only chooses the size of the buffer: one that fits is neither grown nor copied.
  const declared = raw.length < 18 ? 0 : raw.readUInt32LE(raw.length - 4);
  if (declared > max) return null;
  try {
    return zlib.gunzipSync(raw, { maxOutputLength: max, chunkSize: Math.max(declared + 1, 64 * 1024), finishFlush: zlib.constants.Z_SYNC_FLUSH });
  } catch (err) { if (err.code === 'ERR_BUFFER_TOO_LARGE') return null; throw unread(err); } finally { release(raw); }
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

/**
 * @param {{ length: number, read: function(number, number): Buffer }} archive - uncompressed
 * @returns {{ files: Map<string, {off: number, size: number}>, plain: boolean, root: string, problem: string|null, ended: boolean }}
 */
function readMembers(archive) {
  const files = new Map(), roots = new Set();
  let plain = true, problem = null, extended = {}, shared = {}, zero = false, ended = false, members = 0, off = 0;
  const trouble = what => { problem ||= what; plain = false; }, odd = () => { plain = false; };

  while (off + 512 <= archive.length) {
    const buf = archive.read(off, 512);
    off += 512;
    if (buf.every(b => b === 0)) {
      if (zero) { ended = true; break; }
      zero = true;
      continue;
    }
    if (zero) plain = false;
    zero = false;
    if (++members > MAX_MEMBERS) { trouble('too many members'); break; }
    if (!checksumIsValid(buf)) { trouble('invalid header'); continue; }

    let type = text(buf, 156, 1);
    const name = nameOf(buf, extended), link = extended.linkpath || text(buf, 157, 100);
    if (!name || LINK.has(type) !== !!link && !'xgX'.includes(type || '0')) { trouble('invalid member'); continue; }
    if (FILE.has(type) && name.endsWith('/')) type = '5';
    const size = type === '5' ? 0 : Number(extended.size ?? shared.size ?? number(buf, 124, 12));
    if (!Number.isSafeInteger(size) || size < 0 || off + size > archive.length) { trouble('truncated archive'); break; }
    const start = off;
    off += Math.ceil(size / 512) * 512;

    if ('xXgLNK'.includes(type || '0')) {
      if (size > MAX_META) { trouble('extended header too long'); continue; }
      const data = archive.read(start, size);
      if (type === 'g') shared = readPax(data, shared, odd);
      else if (type === 'K') extended = { ...extended, linkpath: text(data, 0, size) };
      else if (type === 'L' || type === 'N') extended = { ...extended, path: text(data, 0, size) };
      else extended = readPax(data, extended, odd);
      continue;
    }
    extended = {};
    roots.add(name.split('/')[0]);
    if (!isPlainName(name) || !(type === '5' || FILE.has(type) && name.includes('/'))) plain = false;
    const target = FILE.has(type) ? installedPath(name) : null;
    // Windows separators and case: npm reads another file there than here.
    if (FILE.has(type) && (name.includes('\\') || target !== 'package.json' && target?.toLowerCase() === 'package.json')) {
      problem ||= `name read differently on Windows (${name.slice(0, 120)})`;
    }
    if (target) { files.delete(target); files.set(target, { off: start, size }); }
  }
  return { files, plain: plain && roots.size === 1 && files.size > 0, root: [...roots][0], problem, ended };
}

/**
 * @param {string} archivePath - .tar.gz
 * @param {string} destDir - where the directory of the package is created
 * @param {function(Object): {dir: string, partial: boolean}} runTar - given the uncompressed archive ({ input } or { stdin });
 *   its report is returned, with the files that npm sees
 * @returns {{ dir: string, partial: boolean }} the report of download.js, extractArchiveDetailed
 * @throws when it cannot be decompressed (npm uses the same decoder), or when its files pass the size limit. `tar` never
 *   gets the compressed archive: it would write without a limit.
 */
function extractAsNpm(archivePath, destDir, runTar, limits = {}) {
  return withArchive(archivePath, destDir, limits, archive => {
    const { files, plain, root, problem, ended } = readMembers(archive);
    if (archive.cut && !ended) throw new Error(`Tar extract refused: ${archive.cut} (possible decompression bomb)`);
    const report = plain ? { dir: path.join(destDir, root), partial: false } : runTar(archive.tar);
    if (!plain && files.size) report.dir = fs.mkdtempSync(path.join(destDir, 'npm-'));
    const notWritten = writeFiles(archive, files, path.resolve(report.dir)), why = problem || archive.cut || notWritten;
    return why && !report.partial ? { ...report, partial: true, tarError: why, hostileMembers: [] } : report;
  });
}

/** @returns {string|null} the first problem */
function writeFiles(archive, files, dir) {
  const made = new Set();
  let problem = null;
  for (const [name, { off, size }] of files) {
    const file = path.resolve(dir, name), parent = path.dirname(file);
    try {
      if (!file.startsWith(dir + path.sep)) throw new Error('outside');
      if (!made.has(parent)) fs.mkdirSync(parent, { recursive: true });
      made.add(parent);
      const fd = fs.openSync(file, 'wx', 0o644);
      try {
        for (let done = 0; done < size;) done += fs.writeSync(fd, archive.read(off + done, Math.min(CHUNK, size - done)));
      } finally { fs.closeSync(fd); }
    } catch (err) { problem ||= `member not written (${err.code || err.message})`; }
  }
  return problem;
}

module.exports = { extractAsNpm, readMembers };
