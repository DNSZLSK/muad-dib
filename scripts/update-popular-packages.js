#!/usr/bin/env node
'use strict';

// Weekly list of the most downloaded npm packages (data/popular-npm.json), read by
// src/monitor/scan-priority.js. The monitor itself makes no request for it.
// Source: the `download-counts` dataset only (monthly totals, all names), two requests a week. The
// downloads API is never asked: it refuses name by name reads (429) and the monitor needs it.
// No second attempt on a refusal. The previous list stays on any failure.

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const { Readable } = require('stream');

const WEEKS = 365.25 / 12 / 7;
const NAMES_MAX = 200000;
const ARCHIVE_MAX = 100 * 1024 * 1024;
const TEXT_MAX = 500 * 1024 * 1024;
const REGISTRY = 'https://registry.npmjs.org';

/** The same chunks, refused once their total length is above `max`. */
async function *bounded(chunks, max, what) {
  let total = 0;
  for await (const chunk of chunks) {
    total += chunk.length;
    if (total > max) throw new Error(what + ' too large');
    yield chunk;
  }
}

/** The archive as decompressed text. It is never extracted to disk, installed or run. */
function textOf(archive, max = TEXT_MAX) {
  return bounded(Readable.from([archive]).pipe(zlib.createGunzip()).setEncoding('utf8'), max, 'text');
}

/** Weekly averages at or above `min`, from the text chunks of the dataset. */
async function readCounts(chunks, min) {
  const out = new Map();
  const pair = /"([^"\\]{1,214})":(\d+)(?=[,}])/g;
  let rest = '';
  for await (const chunk of chunks) {
    rest += chunk;
    let end = 0;
    for (const m of rest.matchAll(pair)) {
      end = m.index + m[0].length;
      const weekly = Number(m[2]) / WEEKS;
      if (weekly >= min) out.set(m[1], weekly);
      if (out.size > NAMES_MAX) throw new Error('too many names');
    }
    rest = rest.slice(Math.max(end, rest.length - 1000));
  }
  return out;
}

function writeList(file, list) {
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(list), { mode: 0o640 });
  fs.renameSync(tmp, file);
}

async function updateList(dir, get = fetch) {
  const min = JSON.parse(fs.readFileSync(path.join(dir, 'scan-priority.json'), 'utf8')).popularMin;
  if (!(min > 0)) throw new Error('popularMin missing in scan-priority.json');
  async function read(url, ms) {
    if (new URL(url).origin !== REGISTRY) throw new Error('dataset at an unexpected address');
    const res = await get(url, { signal: AbortSignal.timeout(ms) });
    if (!res.ok) throw new Error('dataset HTTP ' + res.status);
    return res;
  }
  const meta = await (await read(REGISTRY + '/download-counts/latest', 20000)).json();
  const parts = [];
  for await (const part of bounded((await read(meta.dist.tarball, 300000)).body, ARCHIVE_MAX, 'archive')) parts.push(part);
  const archive = Buffer.concat(parts);
  const digest = 'sha512-' + crypto.createHash('sha512').update(archive).digest('base64');
  if (digest !== meta.dist.integrity) throw new Error('dataset integrity mismatch');
  const names = [...(await readCounts(textOf(archive), min)).keys()].sort();
  if (names.length < 100) throw new Error('dataset format not recognised');
  writeList(path.join(dir, 'popular-npm.json'), { generatedAt: new Date().toISOString(), dataset: meta.version, min, names });
  console.log(`[POPULAR] ${names.length} names, dataset ${meta.version}`);
}

if (require.main === module) {
  updateList(require('../src/shared/data-dir').dataDir()).catch(err => { console.error('[ALERT] popular_list_update_failed ' + err.message); process.exitCode = 1; });
}

module.exports = { bounded, textOf, readCounts, updateList };
