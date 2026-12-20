'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const net = require('net');
const { setTimeout: delay } = require('timers/promises');
const { EventEmitter } = require('events');
const { sandboxTarballRoot } = require('./scanned-tarball');
const { MAX_TARBALL_SIZE } = require('../shared/constants');
const socket = '/run/muaddib-launcher/run.sock';
const traces = '/var/lib/muaddib-launcher-traces';
const max = 1024 * 1024;
const active = new Set();
const staged = new Map();
const enabled = () => process.env.MUADDIB_LAUNCHER === '1';

function unpack(buf) {
  const size = buf.readUInt32BE();
  if (!size || size > 4096) throw new Error('FRAME');
  const h = JSON.parse(buf.subarray(4, size + 4).toString('utf8'));
  if (h.status !== 'completed') throw new Error('launcher ' + String(h.reason || 'incomplete').slice(0, 40));
  const valid = s => typeof s === 'string' && /^[a-f0-9]{32}$/.test(s);
  if (h.v !== 1 || !Number.isInteger(h.exitCode) || h.exitCode < 0 || h.exitCode > 255 || !valid(h.runId) ||
      !h.tokens || Object.keys(h.tokens).length !== 8 || !Object.values(h.tokens).every(v => typeof v === 'string' && v.length) ||
      ![h.stdout, h.stderr].every(v => Number.isSafeInteger(v) && v >= 0) ||
      h.stdout + h.stderr > max || buf.length !== 4 + size + h.stdout + h.stderr) throw new Error('FRAME');
  const split = 4 + size + h.stdout;
  return { ...h, stdout: buf.subarray(4 + size, split), stderr: buf.subarray(split) };
}

// The daemon opens a single digest basename. Never submit the original host path.
async function stage(source) {
  if (!source) return null;
  const root = sandboxTarballRoot();
  await fs.promises.mkdir(root, { recursive: true, mode: 0o700 });
  const tmp = path.join(root, crypto.randomUUID() + '.tmp');
  await fs.promises.copyFile(source, tmp, fs.constants.COPYFILE_EXCL);
  try {
    const hash = crypto.createHash('sha256');
    let bytes = 0;
    for await (const chunk of fs.createReadStream(tmp)) {
      bytes += chunk.length;
      if (bytes > MAX_TARBALL_SIZE) throw new Error('SOURCE');
      hash.update(chunk);
    }
    const key = hash.digest('hex') + '.tgz';
    if (!staged.has(key)) fs.renameSync(tmp, path.join(root, key));
    staged.set(key, (staged.get(key) || 0) + 1);
    return key;
  } finally { await fs.promises.unlink(tmp).catch(() => {}); }
}
function release(key) {
  if (!key) return;
  if (staged.get(key) > 1) return staged.set(key, staged.get(key) - 1);
  staged.delete(key);
  try { fs.unlinkSync(path.join(sandboxTarballRoot(), key)); } catch { /* already removed */ }
}
function exchange(request, signal) {
  return new Promise((resolve, reject) => {
    const b = Buffer.from(JSON.stringify(request));
    if (b.length > 4096) return reject(new Error('FRAME'));
    const n = Buffer.alloc(4);
    n.writeUInt32BE(b.length);
    const conn = net.createConnection({ path: socket, signal });
    const chunks = [];
    let total = 0;
    let expected = 0;
    const settle = () => {
      try { resolve({ h: unpack(Buffer.concat(chunks)), conn }); } catch (e) { conn.destroy(); reject(e); }
    };
    // A completed run keeps its slot and its trace until this connection closes: the framed
    // response is complete once its announced sizes are read, without an end of stream. The
    // caller closes the connection after analysing the trace. Other answers end the stream.
    conn.on('data', chunk => {
      total += chunk.length;
      if (total > max + 4100) return conn.destroy(new Error('OUTPUT_LIMIT'));
      chunks.push(chunk);
      if (!expected && total >= 4) {
        const buf = Buffer.concat(chunks);
        const size = buf.readUInt32BE();
        if (size && size <= 4096 && total >= 4 + size) {
          let h = null;
          try { h = JSON.parse(buf.subarray(4, 4 + size).toString('utf8')); } catch { /* checked by unpack */ }
          expected = h && h.status === 'completed' && Number.isSafeInteger(h.stdout) && Number.isSafeInteger(h.stderr) &&
            h.stdout >= 0 && h.stderr >= 0 ? 4 + size + h.stdout + h.stderr : -1;
        }
      }
      if (expected > 0 && total >= expected) settle();
    });
    conn.once('error', reject);
    conn.once('end', settle);
    conn.once('close', () => reject(new Error('DISCONNECT')));
    conn.end(Buffer.concat([n, b]));
  });
}

// The monitor runs as many sandboxes as there are slots, and a slot is released just after
// its client closed (or after the removal of a timed-out container, 10 s at most): the next
// run can find the launcher busy. Retry for a bounded time, with a growing delay (each
// refusal is a line in the launcher journal); every other refusal is final. Then the caller
// queues the package again (sandbox/index.js, LAUNCHER_BUSY).
const BUSY_WAIT_MS = 15000;
// Busy answers: no free slot, too many pending clients, or the slice too full for an escalation run.
const BUSY_REASONS = new Set(['launcher CAPACITY', 'launcher CLIENTS', 'launcher ENVELOPE_BUSY']);
const PROFILES = new Set(['ordinary', 'escalation']);
const BUSY_RETRY_MS = 100;
const BUSY_RETRY_MAX_MS = 2000;
// The slice use moves with the other sandboxes, by tens of MiB within seconds: a refusal for a
// full slice is retried after a few seconds, so that the slice can actually change, not within
// milliseconds. Same bounded wait (busyWait).
const ENVELOPE_RETRY_MS = 3000;
async function submit(request, signal, busyWait = BUSY_WAIT_MS, envelopeRetry = ENVELOPE_RETRY_MS) {
  const end = Date.now() + busyWait;
  for (let wait = BUSY_RETRY_MS; ; wait = Math.min(wait * 2, BUSY_RETRY_MAX_MS)) {
    if (signal.aborted) throw new Error('DISCONNECT');
    let pause = wait;
    try { return await exchange(request, signal); } catch (e) {
      if (!BUSY_REASONS.has(e.message) || Date.now() >= end) throw e;
      if (e.message === 'launcher ENVELOPE_BUSY') pause = envelopeRetry;
    }
    // The last pause ends with the wait: one more attempt at the end, never later.
    await delay(Math.max(0, Math.min(pause, end - Date.now())), undefined, { signal }).catch(() => {});
  }
}

// Present the same completion events to the existing report decoder.
function launch(opts) {
  const controller = new AbortController();
  const proc = Object.assign(new EventEmitter(), {
    stdout: new EventEmitter(), stderr: new EventEmitter(), kill: () => controller.abort()
  });
  active.add(proc);
  (async () => {
    const profile = opts.profile === undefined ? 'ordinary' : opts.profile;
    if (!PROFILES.has(profile)) throw new Error('PROFILE');
    const key = await stage(opts.scannedTarball);
    let h, conn;
    try {
      ({ h, conn } = await submit({ op: 'RunSandbox', v: 1, package: opts.packageName,
        version: opts.version, tarballPath: key, mode: opts.mode, timeoutMs: opts.runTimeout,
        offsetHours: opts.timeOffset / 3600000, profile }, controller.signal, opts.busyWait, opts.envelopeRetry));
      proc.runId = h.runId;
      // The launcher draws the canaries of each run; leaks are matched against those.
      Object.assign(opts.canaryTokens, h.tokens);
      proc.stdout.emit('data', h.stdout);
      proc.stderr.emit('data', h.stderr);
      // The close handler analyses the trace synchronously; the slot is released after it.
      proc.emit('close', h.exitCode);
    } finally { if (conn) conn.destroy(); release(key); }
  })().catch(e => proc.emit('error', e)).finally(() => active.delete(proc));
  return proc;
}
function stopAll() {
  const count = active.size;
  for (const p of active) p.kill();
  return count;
}
module.exports = { enabled, traces, launch, stopAll, unpack, BUSY_WAIT_MS, BUSY_REASONS, ENVELOPE_RETRY_MS };
