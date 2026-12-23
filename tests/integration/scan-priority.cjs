'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('node:assert/strict');
const { asyncTest } = require('../test-utils');

// Illustrative values only.
const CONFIG = { queueLimit: 2, popularMin: 7, popularMaxAgeDays: 10, fewRevisions: 4, scopePerHour: 3,
  random: 0, window: 10, abandonedDays: 30,
  shares: { known: 1, popular: 1, few: 1, pypi: 1, siblings: 1 } };

module.exports = async function runPriorityTests() {
  async function scenario(title, run) {
    await asyncTest('PRIORITY: ' + title, async () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'priority-'));
      try {
        const file = path.join(dir, 'npm-seq.json');
        fs.writeFileSync(file, '{"lastSeq":0}');
        const queue = [], stats = {}, logs = [], projected = [], known = new Set();
        let seq = 0;
        const policy = (over = {}, popular = ['big']) => {
          const p = require('../../src/monitor/scan-priority');
          return p.createPolicy({ ...CONFIG, ...over }, { popular: new Set(popular),
            abandoned: require('../../src/monitor/abandoned-scans').createAbandonedLog(path.join(dir, 'abandoned'), 30),
            log: m => logs.push(m) });
        };
        const make = (extra = {}) => require('../../src/monitor/npm-change-reader').createReader({ file, queue, stats,
          limit: 1, spillMax: 100, policy: policy(), send: async () => {}, log: m => logs.push(m),
          project: e => projected.push(e),
          check: name => ({ ioc: known.has(name), campaign: null, typo: false, indexed: false }), ...extra });
        const page = (...list) => {
          const results = list.map(([id, rev]) => ({ id, seq: ++seq, changes: rev ? [{ rev: rev + '-ab' }] : undefined }));
          return { results, last_seq: seq };
        };
        // Admit and acknowledge one task at a time: the scan order.
        const order = (r, n = 100) => {
          const names = [];
          while (names.length < n) {
            r.drain();
            const item = queue.shift();
            if (!item) break;
            names.push(item.version && item.isATOBurstExtra ? item.name + '@' + item.version : item.name);
            r.ack(item);
          }
          return names;
        };
        const abandoned = () => {
          const d = path.join(dir, 'abandoned');
          if (!fs.existsSync(d)) return [];
          return fs.readdirSync(d).flatMap(f => fs.readFileSync(path.join(d, f), 'utf8').trim().split('\n').map(l => JSON.parse(l)));
        };
        // Tasks stay in the backlog until drained by order().
        const hold = r => ({ ...r, commit: p => { queue.push({}); const e = r.commit(p); queue.pop(); return e; },
          defer: i => r.defer(i) });
        await run({ dir, file, queue, stats, logs, projected, known, policy, make, page, order, abandoned, hold });
      } finally { fs.rmSync(dir, { recursive: true, force: true }); }
    });
  }

  await scenario('known, popular, few revisions, then newest first', async t => {
    const r = t.hold(t.make());
    t.known.add('bad');
    r.commit(t.page(['old', 90], ['recent', 90], ['fresh', 2], ['big', 500], ['bad', 90]));
    assert.deepEqual(t.order(r), ['bad', 'big', 'fresh', 'recent', 'old']);
  });

  await scenario('an unknown revision count never lowers the priority', async t => {
    const r = t.hold(t.make());
    r.commit(t.page(['noinfo', 0], ['mature', 90]));
    assert.deepEqual(t.order(r), ['noinfo', 'mature']);
  });

  await scenario('a full backlog abandons the oldest low-risk task and records it', async t => {
    const r = t.hold(t.make({ spillMax: 4 }));
    t.known.add('bad');
    r.commit(t.page(['bad', 90], ['big', 90], ['old', 90], ['mid', 90]));
    r.commit(t.page(['new', 90]));
    const rows = t.abandoned();
    assert.deepEqual(rows.map(x => [x.name, x.lane, x.ecosystem, x.rev]), [['old', 'rest', 'npm', 90]]);
    assert(rows[0].seq > 0 && Date.parse(rows[0].at) && Date.parse(rows[0].seenAt));
    assert.equal(t.stats.npmScanDropped, 1);
    assert(t.projected.some(e => e.name === 'old' && e.outcome === 'dropped' && e.reason === 'abandoned'));
    assert.deepEqual(t.order(r), ['bad', 'big', 'new', 'mid']);
  });

  await scenario('few revisions go only after the rest; known and popular are never abandoned', async t => {
    const r = t.hold(t.make({ spillMax: 3 }));
    t.known.add('bad');
    r.commit(t.page(['bad', 90], ['big', 90], ['fresh', 1]));
    r.commit(t.page(['low', 90]));
    assert.deepEqual(t.abandoned().map(x => x.name), ['fresh']);
    const full = t.hold(t.make({ spillMax: 2 }));
    full.commit(t.page(['late', 90]));
    assert(!t.abandoned().some(x => x.name === 'bad' || x.name === 'big'));
    assert.deepEqual(t.order(full).slice(0, 2), ['bad', 'big']);
  });

  await scenario('nothing left to abandon: the refused version is on the list too', async t => {
    const r = t.hold(t.make({ spillMax: 1 }));
    t.known.add('bad');
    r.commit(t.page(['bad', 90]));
    r.commit(t.page(['refused', 90]));
    r.defer({ name: 'wheel', version: '2', ecosystem: 'pypi' });
    assert.deepEqual(t.abandoned().map(x => [x.name, x.version, x.lane]), [['refused', '', 'refused'], ['wheel', '2', 'refused']]);
    assert(t.logs.some(l => l.includes('[ALERT] npm_scan_dropped')));
    assert.deepEqual(t.order(r), ['bad']);
  });

  await scenario('a task is checked against current IOCs before it is abandoned', async t => {
    const r = t.hold(t.make({ spillMax: 2 }));
    r.commit(t.page(['turned', 90], ['plain', 90]));
    t.known.add('turned');
    r.commit(t.page(['new', 90]));
    assert.deepEqual(t.abandoned().map(x => x.name), ['plain']);
    assert.deepEqual(t.order(r), ['turned', 'new']);
  });

  await scenario('the existing backlog is checked again when the mode is enabled', async t => {
    const old = t.hold(t.make({ policy: null }));
    old.commit(t.page(['stock-a', 90], ['stock-bad', 90], ['big', 90], ['stock-b', 90]));
    t.known.add('stock-bad');
    const r = t.hold(t.make());
    r.commit(t.page(['fresh', 1]));
    assert.deepEqual(t.order(r), ['stock-bad', 'big', 'fresh', 'stock-b', 'stock-a']);
  });

  await scenario('no trace, no abandonment: the page is not committed', async t => {
    const policy = t.policy();
    policy.abandoned = { append() { throw new Error('ENOSPC'); } };
    const r = t.hold(t.make({ spillMax: 1, policy }));
    r.commit(t.page(['a', 90]));
    const before = fs.readFileSync(t.file, 'utf8');
    assert.throws(() => r.commit(t.page(['b', 90])), /ENOSPC/);
    assert.equal(fs.readFileSync(t.file, 'utf8'), before);
    t.queue.length = 0;
    assert.deepEqual(t.order(r), ['a']);
  });

  await scenario('a lane at its share leaves room for the lower ones', async t => {
    const policy = t.policy({ shares: { ...CONFIG.shares, few: 0.5 } });
    const r = t.hold(t.make({ policy }));
    r.commit(t.page(...Array.from({ length: 12 }, (_, i) => ['f' + i, 1]), ...Array.from({ length: 6 }, (_, i) => ['r' + i, 90])));
    const got = t.order(r, 10);
    assert.equal(got.filter(n => n[0] === 'f').length, 5);
    assert.equal(got.filter(n => n[0] === 'r').length, 5);
    assert.equal(t.order(r).length, 8);
  });

  await scenario('random draw reaches old low-risk tasks behind a busy lane', async t => {
    const r = t.hold(t.make({ policy: t.policy({ random: 0.25 }) }));
    r.commit(t.page(['r0', 90], ['r1', 90], ...Array.from({ length: 20 }, (_, i) => ['f' + i, 1])));
    assert.equal(t.order(r, 8).filter(n => n[0] === 'r').length, 2);
  });

  await scenario('scope quota: a mass publisher does not hold the fast lane', async t => {
    const names = Array.from({ length: 6 }, (_, i) => '@mass/p' + i);
    const r = t.hold(t.make({ policy: t.policy({}, [...names, 'big']), spillMax: 7 }));
    r.commit(t.page(['big', 90], ...names.map(n => [n, 90])));
    const got = t.order(r);
    assert(got.indexOf('big') < 4, got.join());
    assert.equal(got.length, 7);
    const few = t.hold(t.make());
    few.commit(t.page(['solo', 1], ...Array.from({ length: 6 }, (_, i) => ['@flood/q' + i, 1])));
    assert(t.order(few).indexOf('solo') < 4);
  });

  await scenario('PyPI and sibling versions have their own lanes; a sibling is queued once', async t => {
    const r = t.hold(t.make());
    const sib = v => ({ name: 'pkg', version: v, ecosystem: 'npm', tarballUrl: 'https://x/' + v, isATOBurstExtra: true });
    r.commit(t.page(['mature', 90], ['fresh', 1]));
    r.defer(sib('1.0.0'));
    r.defer(sib('1.0.1'));
    r.defer(sib('1.0.0'));
    r.defer({ name: 'wheel', version: '1', ecosystem: 'pypi' });
    r.defer({ name: 'bad-wheel', version: '1', ecosystem: 'pypi', isIOCMatch: true });
    assert.deepEqual(t.order(r), ['bad-wheel', 'fresh', 'wheel', 'pkg@1.0.1', 'pkg@1.0.0', 'mature']);
  });

  await scenario('order survives a restart, and the switch returns to the former order', async t => {
    const r = t.hold(t.make());
    t.known.add('bad');
    r.commit(t.page(['one', 90], ['bad', 90], ['fresh', 1], ['two', 90]));
    r.compact();
    assert.deepEqual(t.order(t.make(), 2), ['bad', 'fresh']);
    assert.deepEqual(t.order(t.make({ policy: null })), ['one', 'two']);
  });

  await scenario('released task returns to its lane', async t => {
    const r = t.hold(t.make());
    r.commit(t.page(['mature', 90], ['fresh', 1]));
    r.drain();
    r.release(t.queue.shift());
    assert.deepEqual(t.order(r), ['fresh', 'mature']);
  });

  await scenario('switch off by default; incomplete settings are reported and keep the former order', async t => {
    const { loadPolicy } = require('../../src/monitor/scan-priority');
    const config = path.join(t.dir, 'scan-priority.json'), list = path.join(t.dir, 'popular-npm.json');
    const env = { MUADDIB_SCAN_PRIORITY: '1' };
    const load = (e = env, extra = {}) => { t.logs.length = 0;
      return loadPolicy({ env: e, dir: t.dir, iocAgeMs: 0, log: m => t.logs.push(m), ...extra }); };
    fs.writeFileSync(config, JSON.stringify(CONFIG));
    fs.writeFileSync(list, JSON.stringify({ generatedAt: new Date().toISOString(), min: 7, names: ['big'] }));
    assert.equal(load({}), null);
    assert.equal(t.logs.length, 0);
    assert(load());
    assert(!t.logs.some(l => l.includes('[ALERT]')));
    for (const bad of ['{', JSON.stringify({ ...CONFIG, fewRevisions: undefined }),
      JSON.stringify({ ...CONFIG, random: 2 }), JSON.stringify({ ...CONFIG, shares: { known: 1 } })]) {
      fs.writeFileSync(config, bad);
      assert.equal(load(), null);
      assert(t.logs.some(l => l.includes('[ALERT] scan_priority_off')), bad);
    }
    fs.rmSync(config);
    assert.equal(load(), null);
    fs.writeFileSync(config, JSON.stringify(CONFIG));
    assert.equal(load(env, { iocAgeMs: 72 * 36e5 }), null);
    assert(t.logs.some(l => l.includes('ioc')));
  });

  await scenario('popular list: missing or stale is reported, the last list is still used', async t => {
    const { loadPolicy } = require('../../src/monitor/scan-priority');
    const list = path.join(t.dir, 'popular-npm.json');
    fs.writeFileSync(path.join(t.dir, 'scan-priority.json'), JSON.stringify(CONFIG));
    const load = now => loadPolicy({ env: { MUADDIB_SCAN_PRIORITY: '1' }, dir: t.dir, iocAgeMs: 0, now, log: m => t.logs.push(m) });
    const p = load(Date.now);
    assert(t.logs.some(l => l.includes('[ALERT] popular_list_missing')));
    fs.writeFileSync(list, JSON.stringify({ generatedAt: '2026-01-01T00:00:00Z', min: 7, names: ['big'] }));
    t.logs.length = 0;
    p.refresh(true);
    assert(t.logs.some(l => l.includes('[ALERT] popular_list_stale')));
    assert.equal(p.laneOf({ name: 'big', ecosystem: 'npm', rev: 90 }), 'popular');
    fs.writeFileSync(list, '{');
    p.refresh(true);
    assert(t.logs.some(l => l.includes('[ALERT] popular_list_unreadable')));
    assert.equal(p.laneOf({ name: 'big', ecosystem: 'npm', rev: 90 }), 'popular');
  });

  await scenario('abandoned list: one file per day, old files removed', async t => {
    const { createAbandonedLog } = require('../../src/monitor/abandoned-scans');
    const dir = path.join(t.dir, 'ab');
    let now = Date.parse('2026-03-01T12:00:00Z');
    const log = createAbandonedLog(dir, 2, () => now);
    log.append([{ name: 'a' }]);
    fs.writeFileSync(path.join(dir, 'notes.txt'), 'keep');
    now += 5 * 864e5;
    log.append([{ name: 'b' }]);
    assert.deepEqual(fs.readdirSync(dir).sort(), ['2026-03-06.jsonl', 'notes.txt']);
  });

  await scenario('load decisions keep seeing the whole backlog', async t => {
    const { attach, backlogSize } = require('../../src/monitor/npm-reader-runtime');
    const opts = { file: t.file, spillMax: 50, check: () => ({}), log: () => {}, onAdmit: () => {}, project: () => {} };
    const on = attach({}, t.queue, t.stats, { ...opts, policy: t.policy() });
    on.reader.commit(t.page(...Array.from({ length: 9 }, (_, i) => ['n' + i, 90])));
    assert.equal(t.queue.length, 2);
    assert.equal(backlogSize(t.queue), 9);
    on.stop();
    const plain = [1, 2, 3];
    assert.equal(backlogSize(plain), 3);
    const legacy = [];
    const off = attach({}, legacy, {}, { ...opts, limit: 1, policy: null });
    off.reader.drain();
    assert.equal(backlogSize(legacy), 1);
    off.stop();
  });

  await scenario('weekly list: built from one public file, no request per package, no retry', async t => {
    const { readCounts, updateList } = require('../../scripts/update-popular-packages');
    const zlib = require('zlib'), crypto = require('crypto');
    const small = JSON.stringify({ big: 9000, '@s/near': 700, tiny: 5 });
    assert.deepEqual([...(await readCounts(small.match(/.{1,7}/g), 50)).keys()], ['big', '@s/near']);

    // 150 names above the threshold, 50 just below: none of them may cause a request.
    const counts = Object.fromEntries(Array.from({ length: 200 }, (_, i) => [(i % 2 ? '@s/p' : 'p') + i, i < 150 ? 1000 : 400]));
    const archive = zlib.gzipSync(JSON.stringify(counts));
    const integrity = 'sha512-' + crypto.createHash('sha512').update(archive).digest('base64');
    const tarball = 'https://registry.npmjs.org/download-counts/-/a.tgz';
    const list = path.join(t.dir, 'popular-npm.json');
    fs.writeFileSync(path.join(t.dir, 'scan-priority.json'), JSON.stringify({ popularMin: 100 }));
    const urls = [];
    const serve = (o = {}) => async url => {
      urls.push(String(url));
      if (o.status) return new Response('', { status: o.status });
      return String(url).endsWith('/latest')
        ? new Response(JSON.stringify({ version: '2.1', dist: { tarball: o.tarball || tarball, integrity: o.integrity || integrity } }))
        : new Response(archive);
    };
    await updateList(t.dir, serve());
    assert.deepEqual(urls, ['https://registry.npmjs.org/download-counts/latest', tarball]);
    const written = fs.readFileSync(list, 'utf8'), got = JSON.parse(written);
    assert.equal(got.names.length, 150);
    assert.deepEqual([got.min, got.dataset], [100, '2.1']);

    // A refusal: one request, no second attempt, the previous list stays.
    urls.length = 0;
    await assert.rejects(updateList(t.dir, serve({ status: 429 })), /HTTP 429/);
    assert.equal(urls.length, 1);
    await assert.rejects(updateList(t.dir, serve({ integrity: 'sha512-x' })), /integrity/);
    urls.length = 0;
    await assert.rejects(updateList(t.dir, serve({ tarball: 'https://example.com/a.tgz' })), /unexpected address/);
    assert.equal(urls.length, 1);
    assert.equal(fs.readFileSync(list, 'utf8'), written);
  });

  await scenario('weekly list: a download or a decompressed text above its limit is refused', async () => {
    const { bounded, textOf, readCounts } = require('../../scripts/update-popular-packages');
    const zlib = require('zlib');
    const all = async it => { const out = []; for await (const c of it) out.push(c); return out.join(''); };
    assert.equal(await all(bounded(['abc', 'def'], 6, 'archive')), 'abcdef');
    await assert.rejects(all(bounded(['abc', 'def', 'g'], 6, 'archive')), /archive too large/);
    const small = JSON.stringify({ big: 9000 });
    assert.deepEqual([...await readCounts(textOf(zlib.gzipSync(small), 1000), 50)], [...await readCounts([small], 50)]);
    const bomb = zlib.gzipSync(' '.repeat(5e6) + small);
    assert.ok(bomb.length < 10000);
    await assert.rejects(readCounts(textOf(bomb, 1e6), 50), /text too large/);
  });

  await scenario('switching the scan order off, then on again, keeps every task', async t => {
    const key = i => i.name + '@' + (i.version || '');
    const r = t.hold(t.make());
    t.known.add('bad');
    r.commit(t.page(['a', 90], ['b', 2], ['big', 500], ['bad', 90], ['c', 0], ['d', 90]));
    r.defer({ name: 'py', version: '1.0', ecosystem: 'pypi' });
    r.defer({ name: 'sib', version: '2.0', ecosystem: 'npm', isATOBurstExtra: true });
    r.drain();                                   // one task is being scanned when the process stops
    assert.equal(t.queue.length, 1);
    t.queue.length = 0;
    const all = ['a@', 'b@', 'bad@', 'big@', 'c@', 'd@', 'py@1.0', 'sib@2.0'];

    const off = t.make({ policy: null, limit: 100 });
    assert.equal(off.pending, 8);
    off.drain();
    assert.deepEqual(t.queue.map(key).sort(), all);
    assert.equal(key(t.queue[0]), 'a@');         // former order: arrival
    off.ack(t.queue[0]);
    t.queue.length = 0;

    const on = t.make({ limit: 100 });
    on.drain();
    assert.deepEqual(t.queue.map(key).sort(), all.slice(1));
    assert.equal(key(t.queue[0]), 'bad@');
    assert.deepEqual(t.abandoned(), []);
  });
};
