'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('node:assert/strict');
const { asyncTest } = require('../test-utils');

module.exports = async function runReaderTests() {
  async function scenario(title, run) {
    await asyncTest('npm reader: ' + title, async () => {
      const { createReader } = require('../../src/monitor/npm-change-reader');
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'changes-'));
      try {
        const queue = [], stats = {}, notices = [], logs = [], checks = [];
        const file = path.join(dir, 'npm-seq.json');
        fs.writeFileSync(file, '{"lastSeq":10}');
        const make = (extra = {}) => createReader({
          file, queue, stats, limit: 2, spillMax: 1,
          check: name => { checks.push(name); return { ioc: true, campaign: 'match', typo: true }; },
          send: async notice => notices.push(notice),
          log: msg => logs.push(msg), ...extra
        });
        const page = (...names) => ({
          results: names.map((id, i) => ({ id, seq: 11 + i })), last_seq: 10 + names.length
        });
        const cursor = () => JSON.parse(fs.readFileSync(file, 'utf8')).lastSeq;
        await run({ make, page, cursor, queue, stats, notices, logs, checks, dir, file });
      } finally { fs.rmSync(dir, { recursive: true, force: true }); }
    });
  }

  await scenario('full spill drops only scan, retains all checks and webhook keys', async t => {
    t.queue.push({}, {});
    const r = t.make();
    const events = r.commit(t.page('alpha', 'beta'));
    assert.deepEqual(events.map(e => e.outcome), ['spilled', 'dropped']);
    assert.equal(events[1].reason, 'spill_full');
    assert.equal(t.stats.npmScanDropped, 1);
    assert(t.logs.some(l => l.includes('npm_scan_dropped')));
    assert.deepEqual(t.checks, ['alpha', 'beta']);
    assert.equal(t.cursor(), 12);
    await r.deliver();
    assert.equal(t.notices.length, 4);
    assert.equal(new Set(t.notices.map(n => n.key)).size, 4);
    t.queue.pop();
    r.drain();
    assert.equal(t.queue.at(-1).name, 'alpha');
    assert.equal(t.queue.length, 2);
    const next = r.commit({ results: [{ seq: 13, id: 'gamma' }], last_seq: 13 });
    assert.equal(next[0].outcome, 'spilled');
  });

  await scenario('journal failure blocks cursor and delivery, page precedes cursor', async t => {
    const order = [];
    const r = t.make({ fault: phase => {
      order.push(phase);
      if (phase === 'beforeJournalSync') throw new Error('ENOSPC');
    } });
    assert.throws(() => r.commit(t.page('one')), /ENOSPC/);
    assert.equal(t.cursor(), 10);
    assert.equal(t.queue.length, 0);
    assert(t.logs.some(l => l.includes('npm_journal_blocked')));
    const retry = t.make({ fault: phase => order.push(phase) });
    retry.commit(t.page('one'));
    assert.deepEqual(order.slice(-4), ['beforeJournalSync', 'journalSynced', 'cursorSynced', 'cursorRenamed']);
    assert.equal(t.cursor(), 11);
  });

  await scenario('recover durable page before rename, replay only unacknowledged tasks', async t => {
    const r = t.make({ fault: phase => { if (phase === 'cursorSynced') throw new Error('cut'); } });
    assert.throws(() => r.commit(t.page('one', 'two')), /cut/);
    assert.equal(t.cursor(), 10);
    const recovered = t.make();
    assert.equal(t.cursor(), 12);
    recovered.drain();
    assert.equal(t.queue.length, 2);
    recovered.ack(t.queue.shift());
    await recovered.deliver();
    t.queue.length = 0;
    const restart = t.make();
    restart.drain();
    await restart.deliver();
    assert.deepEqual(t.queue.map(x => x.name), ['two']);
    assert.equal(t.notices.length, 4);
    assert.equal(restart.commit(t.page('one', 'two')).length, 0);
  });

  await scenario('unchanged key on webhook retry, even after restart and compaction', async t => {
    const ids = [];
    const r = t.make({ send: async n => { ids.push(n.key); throw new Error('offline'); } });
    r.commit(t.page('one'));
    await r.deliver();
    r.compact();
    t.queue.length = 0;
    const next = t.make();
    await next.deliver();
    assert.equal(t.notices.length, 2);
    assert.equal(t.notices[0].key, ids[0]);
    assert.match(ids[0], /^[a-f0-9]{64}$/);
  });

  await scenario('one request at a time, no head jump, bad JSON never advances', async t => {
    let calls = 0;
    const r = t.make({ get: async url => {
      calls++;
      assert.match(url, /since=10&limit=1000/);
      return '{';
    } });
    await Promise.all([r.read(), r.read()]);
    assert.equal(calls, 1);
    assert.equal(t.cursor(), 10);
    assert(t.logs.some(l => l.includes('npm_changes_retry')));
    const full = t.make({ get: async url => {
      assert.match(url, /since=10/);
      return JSON.stringify(t.page(...Array(1000).fill('_design/test')));
    } });
    await full.read();
    assert.equal(t.cursor(), 1010);
  });

  await scenario('runtime caps other producers, owns replay and interruption', async t => {
    const { attach, runTask, interrupt, snapshotItems } = require('../../src/monitor/npm-reader-runtime');
    const { enqueueScan } = require('../../src/monitor/scan-queue');
    const runtime = attach({}, t.queue, t.stats, { file: t.file, limit: 1, spillMax: 2,
      check: () => ({}), log: () => {}, onAdmit: () => {}, project: () => {} });
    runtime.reader.commit(t.page('alpha'));
    enqueueScan(t.queue, { name: 'other', ecosystem: 'pypi', version: '1' }, t.stats);
    assert.equal(t.queue.length, 1);
    assert.equal(snapshotItems(t.queue).length, 0);
    const item = t.queue.shift();
    await runTask(t.queue, item, async () => {
      assert(interrupt(t.queue, item));
    });
    runtime.reader.drain();
    assert.equal(t.queue.shift().name, 'other');
    runtime.reader.drain();
    assert.equal(t.queue[0].name, 'alpha');
    await runTask(t.queue, t.queue.shift(), async () => {});
    runtime.stop();
    const restarted = t.make();
    restarted.drain();
    assert.deepEqual(t.queue.map(x => x.name), ['other']);
  });

  await scenario('HTTP transport carries distinct stable keys for both alert types', async () => {
    const hooks = require('../../src/monitor/webhook');
    const old = hooks._deps.sendWebhook;
    const url = process.env.MUADDIB_WEBHOOK_URL;
    const keys = [];
    try {
      process.env.MUADDIB_WEBHOOK_URL = 'https://example.invalid/incoming';
      hooks._deps.sendWebhook = async (_url, _body, opts) => keys.push(opts.idempotencyKey);
      await hooks.sendIOCPreAlert('alpha', '1', 'npm', 'a'.repeat(64));
      await hooks.sendCampaignPreAlert('alpha', 'match', 'npm', 'b'.repeat(64));
      assert.deepEqual(keys, ['a'.repeat(64), 'b'.repeat(64)]);
    } finally {
      hooks._deps.sendWebhook = old;
      if (url === undefined) delete process.env.MUADDIB_WEBHOOK_URL;
      else process.env.MUADDIB_WEBHOOK_URL = url;
    }
  });

  await scenario('recovery ignores torn tail and rejects corruption', async t => {
    t.make().commit(t.page('one'));
    const journal = t.file + '.decisions';
    const size = fs.statSync(journal).size;
    fs.appendFileSync(journal, '000');
    t.make();
    assert.equal(fs.statSync(journal).size, size);
    const data = fs.readFileSync(journal);
    data[size - 3] ^= 1;
    fs.writeFileSync(journal, data);
    assert.throws(() => t.make(), /checksum/);
  });
  await scenario('journal remains authoritative when cursor projection alone fails', async t => {
    const reader = t.make({ fault: phase => {
      if (phase === 'cursorSynced') throw Object.assign(new Error('EIO'), { code: 'EIO' });
    } });
    reader.commit(t.page('alpha'));
    assert.equal(t.cursor(), 10);
    reader.commit({ results: [{ seq: 12, id: 'beta' }], last_seq: 12 });
    assert(t.logs.some(l => l.includes('npm_cursor_stale')));
    t.queue.length = 0;
    t.make().drain();
    assert.equal(t.cursor(), 12);
    assert.deepEqual(t.queue.map(x => x.name), ['alpha', 'beta']);
  });

  await scenario('downstream HTTP POST inherits scan identity and rule', async t => {
    const { attach, runTask } = require('../../src/monitor/npm-reader-runtime');
    const { sendWebhook } = require('../../src/integrations/webhook');
    const https = require('https'), dns = require('dns').promises;
    const { EventEmitter } = require('events');
    const old = [https.request, dns.resolve4, dns.resolve6];
    const keys = [];
    try {
      dns.resolve4 = async () => ['192.0.2.1'];
      dns.resolve6 = async () => [];
      https.request = (opts, callback) => {
        keys.push(opts.headers['Idempotency-Key']);
        const req = new EventEmitter();
        req.setTimeout = req.write = () => {};
        req.end = () => {
          const res = new EventEmitter();
          res.statusCode = 204;
          callback(res);
          res.emit('end');
        };
        return req;
      };
      const runtime = attach({}, t.queue, {}, { file: t.file, check: () => ({}),
        log: () => {}, onAdmit: () => {} });
      runtime.reader.commit(t.page('xyz'));
      await runTask(t.queue, t.queue.shift(), () => sendWebhook('https://discord.com/mock',
        { embeds: [{ title: 'IOC' }] }, { rawPayload: true }));
      assert.match(keys[0], /^[a-f0-9]{64}$/);
    } finally { [https.request, dns.resolve4, dns.resolve6] = old; }
  });

  await scenario('invalid sequence cannot move cursor or enqueue tasks', async t => {
    const r = t.make();
    assert.throws(() => r.commit({ last_seq: 11, results: [{ seq: 12, id: 'pkg' }] }));
    assert.equal(t.cursor(), 10);
    assert.equal(t.queue.length, 0);
  });
  await scenario('memory pressure delays admission without suspending checks', async t => {
    let blocked = true;
    const r = t.make({ blocked: () => blocked });
    const [e] = r.commit(t.page('alpha'));
    assert.equal(e.outcome, 'deferred_capacity');
    assert.equal(t.cursor(), 11);
    assert.deepEqual(t.checks, ['alpha']);
    assert.equal(t.stats.npmRiskDeferred, 1);
    blocked = false;
    r.drain();
    assert.equal(t.queue.length, 1);
  });

  await scenario('baseline keeps missing dates explicit and never substitutes latest', async () => {
    const { reference } = require('../../src/monitor/npm-prealert-reference');
    const change = { id: 'alpha', seq: 44, doc: { time: { '1.2.3': '2026-12-01T10:00:00Z' } } };
    const unknown = reference(change);
    assert.equal(unknown.published, null);
    assert.equal(unknown.version, '');
    const exact = reference(change, '1.2.3');
    assert.equal(exact.published, Date.parse('2026-12-01T10:00:00Z'));
    assert.notEqual(unknown.key, exact.key);
  });

  await scenario('sustained saturation: 30k queue and two full pages, all alerts retained', async t => {
    const queue = new Array(30000).fill({});
    const r = t.make({ queue, limit: 30000, spillMax: 10, check: () => ({ ioc: true }) });
    for (let i = 0; i < 2; i++) {
      const first = 11 + i * 1000;
      r.commit({ results: Array.from({ length: 1000 }, (_, j) => ({ id: 'x' + j, seq: first + j })), last_seq: first + 999 });
    }
    assert.equal(t.cursor(), 2010);
    assert.equal(queue.length, 30000);
    assert.equal(t.stats.npmScanDropped, 1990);
    assert.equal(t.stats.npmScanSpilled, 10);
    for (let i = 0; i < 100; i++) await r.deliver();
    assert.equal(new Set(t.notices.map(n => n.key)).size, 2000);
  });
  await scenario('RSS fallback on network error leaves cursor alone', async t => {
    let calls = 0;
    const r = t.make({ get: async () => { throw new Error('offline'); }, fallback: () => { calls++; } });
    assert.equal(await r.read(), 60000);
    assert.equal(calls, 1);
    assert.equal(t.cursor(), 10);
    const broken = t.make({ get: async () => JSON.stringify(t.page('alpha')),
      fallback: () => { calls++; }, fault: () => { throw new Error('ENOSPC'); } });
    await broken.read();
    assert.equal(calls, 1);
    assert.equal(t.cursor(), 10);
  });

  await scenario('pre-alerts never promise a scan admission', async () => {
    const hooks = require('../../src/monitor/webhook');
    for (const msg of [hooks.buildIOCPreAlertEmbed('xyz'), hooks.buildCampaignPreAlertEmbed('xyz', 'xyz')]) {
      assert.doesNotMatch(JSON.stringify(msg), /full scan queued/i);
    }
  });

  await scenario('interruption budget survives journal recovery', async t => {
    const { attach, runTask, interrupt } = require('../../src/monitor/npm-reader-runtime');
    const config = { file: t.file, check: () => ({}), log: () => {}, onAdmit: () => {}, project: () => {} };
    for (let i = 0; i < 3; i++) {
      const runtime = attach({}, t.queue, t.stats, config);
      if (i === 0) runtime.reader.commit(t.page('alpha'));
      runtime.reader.drain();
      const item = t.queue.shift();
      assert(item);
      await runTask(t.queue, item, async () => { interrupt(t.queue, item); });
      runtime.stop();
    }
    const last = t.make();
    last.drain();
    assert.equal(t.queue.length, 0);
    assert.equal(t.stats.npmInterruptedExhausted, 1);
  });
  await scenario('source identity prevents a collision across feeds with the same sequence', async () => {
    const { noticeKey } = require('../../src/shared/npm-event-key');
    const key = noticeKey(8, 'alpha', '1', 'ioc');
    assert.equal(key, noticeKey(8, 'alpha', '1', 'ioc', 'npm'));
    assert.notEqual(key, noticeKey(8, 'alpha', '1', 'ioc', 'npm-rss'));
    assert.notEqual(key, noticeKey(8, 'alpha', '1', 'ioc', 'pypi'));
    assert.notEqual(key, noticeKey(9, 'alpha', '1', 'ioc'));
    assert.notEqual(key, noticeKey(8, 'alpha', '2', 'ioc'));
    assert.notEqual(key, noticeKey(8, 'beta', '1', 'ioc'));
  });
  await scenario('IOC timing: delayed registry never delays POST and time is exact on both paths', async () => {
    const { createTiming } = require('../../src/monitor/npm-prealert-reference');
    for (const mode of ['legacy', 'reader']) {
      const rows = [];
      let release;
      const timing = createTiming({ log: row => rows.push(row), now: () => 5000,
        lookup: () => new Promise(resolve => { release = resolve; }) });
      const n = { key: 'id', name: '@scope/pkg', version: '1.0.0', decided: 4000, mode };
      let posted = false;
      const result = timing.track(n, async () => { posted = true; return { status: 204 }; });
      assert(posted);
      await result;
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(rows.find(r => r.phase === 'webhook').status, 204);
      release({ time: { '1.0.0': new Date(1000).toISOString(), '2.0.0': new Date(2000).toISOString() } });
      await new Promise(resolve => setImmediate(resolve));
      assert(rows.every(r => r.key === 'id' && r.mode === mode));
      const pub = rows.find(r => r.phase === 'publication');
      assert.equal(pub.published, 1000);
      assert.equal(pub.latencyMs, 3000);
    }
  });

  await scenario('IOC timing: no latest approximation, explicit budgets and failed POST', async () => {
    const { createTiming } = require('../../src/monitor/npm-prealert-reference');
    const rows = [];
    let calls = 0;
    const timing = createTiming({ log: row => rows.push(row), maxCalls: 1,
      lookup: async () => { calls++; return { time: { '2.0.0': new Date(500).toISOString() } }; } });
    const event = { key: 'evt', name: 'pkg', version: '', decided: 1000 };
    await assert.rejects(timing.track(event, async () => { throw new Error('offline'); }), /offline/);
    await timing.track({ ...event, key: 'two' }, async () => undefined);
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(calls, 1);
    assert(rows.some(r => r.key === 'evt' && r.reason === 'unknown_version' && r.published === null));
    assert(rows.some(r => r.key === 'two' && r.reason === 'budget'));
    assert(rows.some(r => r.phase === 'webhook' && r.result === 'failed'));
  });

  await scenario('drain disables new reads and waits for both tasks and webhook acknowledgements', async t => {
    const { attach } = require('../../src/monitor/npm-reader-runtime');
    const config = { file: t.file, check: () => ({ ioc: true }), log: () => {},
      get: async () => { throw new Error('must not fetch'); }, onAdmit: () => {}, project: () => {} };
    t.make().commit(t.page('alpha'));
    t.queue.length = 0;
    const runtime = attach({}, t.queue, {}, { ...config, draining: true, send: async () => {} });
    assert.equal(runtime.ready(), false);
    runtime.reader.drain();
    const item = t.queue.shift();
    assert.equal(runtime.ready(), false);
    runtime.reader.ack(item);
    assert.equal(runtime.ready(), false);
    await runtime.reader.deliver();
    assert.equal(runtime.ready(), true);
    assert.equal(await runtime.reader.read(), undefined);
    assert.equal(t.cursor(), 11);
    runtime.stop();
  });
  await scenario('legacy cursor newer than retired journal cannot rewind', async t => {
    const reader = t.make();
    reader.commit(t.page('alpha'));
    fs.writeFileSync(t.file, '{"lastSeq":500}');
    assert.throws(() => t.make(), /retired journal/);
    assert.equal(t.cursor(), 500);
  });

  await scenario('page accounting separates admissions, duplicates, filters and capacity', async t => {
    const r = t.make({ limit: 1 });
    const data = t.page('one', '_design/config', 'two', 'three');
    data.results.push(data.results[3]);
    r.commit(data);
    assert(t.logs.some(s => s.includes('read=5 admitted=1 filtered=1 duplicate=1 spilled=1')));
  });
  await scenario('stop invalidates late responses and corrupt cursors fail closed', async t => {
    let resolve;
    const r = t.make({ get: () => new Promise(done => { resolve = done; }) });
    const pending = r.read();
    r.stop();
    resolve(JSON.stringify(t.page('late')));
    await pending;
    assert.equal(t.cursor(), 10);
    fs.writeFileSync(t.file, '{');
    assert.throws(() => t.make());
  });
};
