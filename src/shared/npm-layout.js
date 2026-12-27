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
 * name, whatever it is, and skips links and unknown types; the last member with a name wins. The system
 * `tar` agrees on a plain archive: one directory, readable files only. Any other archive is laid out here from its
 * members, so that the scan reads the package.json and the code that npm would run.
 *
 * What npm would skip with a warning, or what cannot be followed, is reported: never a complete extraction.
 */

const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');

const MAX_BYTES = 256 * 1024 * 1024;
const MAX_MEMBERS = 200000;
const MAX_META = 1024 * 1024;                    // node-tar ignores a longer extended header
const FILE = new Set(['', '0', '7']);
const LINK = new Set(['1', '2']);

const text = (buf, off, len) => buf.toString('utf8', off, off + len).replace(/\0.*/s, '');

/** Octal, or base 256 when the first byte says so. NaN when it is neither. */
function number(buf, off, len) {
  if (buf[off] & 0x80) return buf[off] === 0x80 ? buf.subarray(off + 1, off + len).reduce((n, b) => n * 256 + b, 0) : NaN;
  const s = text(buf, off, len).trim();
  return /^[0-7]+$/.test(s) ? parseInt(s, 8) : NaN;
}

function readPax(data, previous) {
  const out = { ...previous };
  for (const line of data.toString('utf8').replace(/\n$/, '').split('\n')) {
    const length = parseInt(line, 10);
    if (length !== Buffer.byteLength(line) + 1) continue;
    const [key, ...value] = line.slice(`${length} `.length).split('=');
    if (key) out[key] = value.join('=');
  }
  return out;
}

function nameOf(buf, off, extended) {
  if (extended.path) return extended.path;
  const name = text(buf, off, 100);
  if (buf.toString('latin1', off + 257, off + 265) !== 'ustar\u000000') return name;
  const prefix = text(buf, off + 345, buf[off + 475] ? 155 : 130);
  return prefix ? `${prefix}/${name}` : name;
}

function checksumIsValid(buf, off) {
  let sum = 8 * 0x20;
  for (let i = 0; i < 512; i++) if (i < 148 || i >= 156) sum += buf[off + i];
  return sum === number(buf, off + 148, 8);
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
 * @param {Buffer} buf - uncompressed archive
 * @returns {{ files: Map<string, Buffer>, plain: boolean, problem: string|null }}
 */
function readMembers(buf) {
  const files = new Map(), roots = new Set();
  let plain = true, problem = null, extended = {}, shared = {}, zero = false, members = 0, off = 0;
  const trouble = what => { problem ||= what; plain = false; };

  while (off + 512 <= buf.length) {
    const at = off;
    off += 512;
    if (buf.subarray(at, off).every(b => b === 0)) {
      if (zero) break;
      zero = true;
      continue;
    }
    if (zero) plain = false;
    zero = false;
    if (++members > MAX_MEMBERS) { trouble('too many members'); break; }
    if (!checksumIsValid(buf, at)) { trouble('invalid header'); continue; }

    let type = text(buf, at + 156, 1);
    const name = nameOf(buf, at, extended), link = extended.linkpath || text(buf, at + 157, 100);
    if (!name || LINK.has(type) !== !!link && !'xgX'.includes(type || '0')) { trouble('invalid member'); continue; }
    if (FILE.has(type) && name.endsWith('/')) type = '5';
    const size = type === '5' ? 0 : Number(extended.size ?? shared.size ?? number(buf, at + 124, 12));
    if (!Number.isSafeInteger(size) || size < 0 || off + size > buf.length) { trouble('truncated archive'); break; }
    const data = buf.subarray(off, off + size);
    off += Math.ceil(size / 512) * 512;

    if ('xXgLNK'.includes(type || '0')) {
      if (size > MAX_META) trouble('extended header too long');
      else if (type === 'g') shared = readPax(data, shared);
      else if (type === 'K') extended = { ...extended, linkpath: text(data, 0, size) };
      else if (type === 'L' || type === 'N') extended = { ...extended, path: text(data, 0, size) };
      else extended = readPax(data, extended);
      continue;
    }
    extended = {};
    roots.add(name.split('/')[0]);
    // npm gives the owner every right on a directory and read on a file; `tar` keeps the ones of the archive.
    const mode = number(buf, at + 100, 8), needed = type === '5' ? 0o700 : 0o400;
    if ((mode & needed) !== needed) plain = false;
    if (!isPlainName(name) || !(type === '5' || FILE.has(type) && name.includes('/'))) plain = false;
    const target = FILE.has(type) ? installedPath(name) : null;
    // Windows separators and case: npm reads another file there than here.
    if (FILE.has(type) && (name.includes('\\') || target !== 'package.json' && target?.toLowerCase() === 'package.json')) {
      problem ||= `name read differently on Windows (${name.slice(0, 120)})`;
    }
    if (target) { files.delete(target); files.set(target, data); }
  }
  return { files, plain: plain && roots.size === 1, problem };
}

/**
 * @param {string} archivePath - .tar.gz
 * @param {string} destDir - where a new directory is created when `tar` did not extract what npm installs
 * @returns {{ dir: string|null, problem: string|null }} dir: null when the extraction of `tar` is the right one
 */
function npmLayout(archivePath, destDir) {
  let members;
  try {
    members = readMembers(zlib.gunzipSync(fs.readFileSync(archivePath), { maxOutputLength: MAX_BYTES, finishFlush: zlib.constants.Z_SYNC_FLUSH }));
  } catch (err) { return { dir: null, problem: `archive not read (${err.code || err.message})` }; }
  let { problem } = members;
  if (members.plain || !members.files.size) return { dir: null, problem };

  const dir = fs.mkdtempSync(path.join(destDir, 'npm-'));
  for (const [name, data] of members.files) {
    const file = path.resolve(dir, name);
    try {
      if (!file.startsWith(dir + path.sep)) throw new Error('outside');
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, data, { flag: 'wx', mode: 0o644 });
    } catch (err) { problem ||= `member not written (${err.code || err.message})`; }
  }
  return { dir, problem };
}

module.exports = { npmLayout, readMembers };
