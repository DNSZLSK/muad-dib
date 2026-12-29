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
 */

const fs = require('node:fs');
const path = require('node:path');
const { CHUNK, withArchive } = require('./bounded-archive.js');
const { tooLarge } = require('./too-large.js');

const MAX_MEMBERS = 200000;
const MAX_META = CHUNK;                          // node-tar ignores a longer extended header
const TRUNCATED = 'truncated archive';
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
 * @param {{ length: number, read: function(number, number): Buffer }} archive - uncompressed
 * @returns {{ files: Map<string, {off: number, size: number}>, plain: boolean, root: string, problem: string|null, ended: boolean, stop: string|null }}
 *   ended = the two zero blocks were seen; stop = where the data stops otherwise: 'inside' a member, or 'between' two
 */
function readMembers(archive) {
  const files = new Map(), roots = new Set();
  let plain = true, problem = null, extended = {}, shared = {}, zero = false, ended = false, whole = true, members = 0, off = 0;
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
    if (++members > MAX_MEMBERS) { trouble('too many members'); whole = false; break; }
    if (!checksumIsValid(buf)) { trouble('invalid header'); continue; }

    let type = text(buf, 156, 1);
    const name = nameOf(buf, extended), link = extended.linkpath || text(buf, 157, 100);
    if (!name || LINK.has(type) !== !!link && !'xgX'.includes(type || '0')) { trouble('invalid member'); continue; }
    if (FILE.has(type) && name.endsWith('/')) type = '5';
    const size = type === '5' ? 0 : Number(extended.size ?? shared.size ?? number(buf, 124, 12));
    if (!Number.isSafeInteger(size) || size < 0) { trouble(TRUNCATED); whole = false; break; }
    const start = off, left = archive.length - off, cut = size > left;
    if (cut) trouble(TRUNCATED);
    off += Math.ceil(size / 512) * 512;

    if ('xXgLNK'.includes(type || '0')) {
      if (cut) break;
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
    if (target) { files.delete(target); files.set(target, { off: start, size: Math.min(size, left) }); }
  }
  // node-tar says nothing of a header that is cut, and installs what comes before it.
  const inside = () => off > archive.length || Object.keys(extended).length > 0 || archive.read(off, archive.length - off).some(b => b !== 0);
  const stop = ended || !whole ? null : inside() ? 'inside' : zero ? null : 'between';
  if (stop === 'inside') problem ||= TRUNCATED;
  return { files, plain: plain && roots.size === 1 && files.size > 0, root: [...roots][0], problem, ended, stop };
}

/**
 * @param {string} archivePath - .tar.gz
 * @param {string} destDir - where the directory of the package is created
 * @param {function(Object): {dir: string, partial: boolean}} runTar - given the uncompressed archive ({ input } or { stdin });
 *   its report is returned, with the files that npm sees
 * @returns {{ dir: string, partial: boolean }} the report of download.js, extractArchiveDetailed
 * An archive that stops too early is partial, with what comes before: npm refuses it, or installs that part. Between two
 * members nothing is missing for npm, and the placeholders it publishes end there: it is complete.
 * @throws when it is damaged (npm uses the same decoder), or when its files pass the size limit. `tar` never
 *   gets the compressed archive: it would write without a limit.
 */
function extractAsNpm(archivePath, destDir, runTar, limits = {}) {
  return withArchive(archivePath, destDir, limits, archive => {
    const { files, plain, root, problem, ended } = readMembers(archive);
    if (archive.cut && !ended) throw refused(archive);
    const report = plain ? { dir: path.join(destDir, root), partial: false } : runTar(archive.tar);
    if (!plain && files.size) report.dir = fs.mkdtempSync(path.join(destDir, 'npm-'));
    const notWritten = writeFiles(archive, files, path.resolve(report.dir)), why = problem || archive.cut || archive.damaged || notWritten;
    return withReason(report, why, archive.damaged);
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

/**
 * Any other archive (PyPI): the files are the ones `tar` extracts, from at most MAX_EXTRACTED_SIZE bytes. An archive
 * that is damaged is read as far as it goes: pip stops at the end of the members and may not see the damage after it.
 * One that stops without its end mark is partial, even between two members: no build tool leaves it out.
 * @throws when its files pass the size limit
 */
function extractBounded(archivePath, destDir, runTar, limits = {}) {
  return withArchive(archivePath, destDir, { ...limits, lenient: true }, archive => {
    const { ended, stop } = readMembers(archive);
    if (archive.cut && !ended) throw refused(archive);
    const report = runTar(archive.tar), why = archive.cut || archive.damaged || stop && TRUNCATED;
    return withReason(report, why, archive.damaged);
  });
}

/** The report of `tar`, or a partial one when only the reader saw `why`. `damaged`: no installer accepts the compressed data. */
function withReason(report, why, damaged) {
  const out = why && !report.partial ? { ...report, partial: true, tarError: why, hostileMembers: [] } : report;
  return damaged ? { ...out, damaged } : out;
}

const refused = archive => tooLarge(`Tar extract refused: ${archive.cut} (possible decompression bomb)`);

module.exports = { extractAsNpm, extractBounded, readMembers };
