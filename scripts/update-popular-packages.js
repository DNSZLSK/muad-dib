#!/usr/bin/env node
'use strict';

// Weekly list of the most downloaded npm packages (data/popular-npm.json), read by
// src/monitor/scan-priority.js. The monitor itself makes no request for it.
// Base: the `download-counts` dataset (monthly totals, all names). Names whose total is close to
// the threshold are asked again to the downloads API. The previous list stays on any failure.

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const { Readable } = require('stream');

const WEEKS = 365.25 / 12 / 7;
const NAMES_MAX = 200000;
const ARCHIVE_MAX = 100 * 1024 * 1024;
const TEXT_MAX = 500 * 1024 * 1024;
const API = 'https://api.npmjs.org/downloads/point/last-week/';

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

/** Names above `min`: far above the base count is enough, near it the API decides when it answers. */
async function selectPopular(base, min, ask) {
  const names = new Set(), near = [];
  let unanswered = 0;
  for (const [name, weekly] of base) (weekly >= 4 * min ? names.add(name) : near.push(name));
  const plain = near.filter(n => n[0] !== '@'), groups = near.filter(n => n[0] === '@').map(n => [n]);
  for (let i = 0; i < plain.length; i += 128) groups.push(plain.slice(i, i + 128));
  for (const group of groups) {
    const got = await ask(group);
    for (const name of group) {
      const n = got?.[name];
      if (typeof n !== 'number') unanswered++;
      if ((typeof n === 'number' ? n : base.get(name)) >= min) names.add(name);
    }
  }
  return { names: [...names].sort(), unanswered, asked: near.length };
}

function writeList(file, list) {
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(list), { mode: 0o640 });
  fs.renameSync(tmp, file);
}

const wait = ms => new Promise(r => setTimeout(r, ms));

async function askApi(group, paceMs = 250) {
  for (let attempt = 0; attempt < 4; attempt++) {
    await wait(paceMs * 4 ** attempt);
    try {
      const res = await fetch(API + group.join(','), { signal: AbortSignal.timeout(20000) });
      if (res.status === 404) return null;
      if (!res.ok) continue;
      const j = await res.json();
      if (group.length === 1) return { [group[0]]: j.downloads };
      return Object.fromEntries(group.map(n => [n, j[n]?.downloads]));
    } catch { /* next attempt */ }
  }
  return null;
}

async function main() {
  const dir = require('../src/shared/data-dir').dataDir();
  const min = JSON.parse(fs.readFileSync(path.join(dir, 'scan-priority.json'), 'utf8')).popularMin;
  if (!(min > 0)) throw new Error('popularMin missing in scan-priority.json');
  const meta = await (await fetch('https://registry.npmjs.org/download-counts/latest')).json();
  const res = await fetch(meta.dist.tarball, { signal: AbortSignal.timeout(300000) });
  if (!res.ok) throw new Error('dataset HTTP ' + res.status);
  const parts = [];
  for await (const part of bounded(res.body, ARCHIVE_MAX, 'archive')) parts.push(part);
  const archive = Buffer.concat(parts);
  const digest = 'sha512-' + crypto.createHash('sha512').update(archive).digest('base64');
  if (digest !== meta.dist.integrity) throw new Error('dataset integrity mismatch');
  const base = await readCounts(textOf(archive), min / 2);
  if (base.size < 100) throw new Error('dataset format not recognised');
  const { names, unanswered, asked } = await selectPopular(base, min, askApi);
  if (unanswered > asked / 2) console.warn('[ALERT] popular_list_partial unanswered=' + unanswered + '/' + asked);
  writeList(path.join(dir, 'popular-npm.json'), { generatedAt: new Date().toISOString(), dataset: meta.version, min, names });
  console.log(`[POPULAR] ${names.length} names, ${asked} asked, ${unanswered} unanswered`);
}

if (require.main === module) {
  main().catch(err => { console.error('[ALERT] popular_list_update_failed ' + err.message); process.exitCode = 1; });
}

module.exports = { bounded, textOf, readCounts, selectPopular, writeList };
