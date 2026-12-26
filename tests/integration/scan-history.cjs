'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const readline = require('readline');
const assert = require('node:assert/strict');
const { asyncTest } = require('../test-utils');
const { createScanHistory } = require('../../src/monitor/scan-history');

const CONFIG = { queueLimit: 2, popularMin: 7, popularMaxAgeDays: 10, fewRevisions: 4, scopePerHour: 1000,
  random: 0, window: 10, abandonedDays: 30,
  shares: { known: 1, popular: 1, few: 1, pypi: 1, siblings: 1 } };
const HOUR = 36e5, DAY = 864e5, T0 = Date.UTC(2026, 0, 10, 12);

module.exports = async function runHistoryTests() {
  async function scenario(title, run) {
    await asyncTest('HISTORY: ' + title, async () => {
      const root = fs.mkdtempSync(path.join(os.tmpdir(), 'history-'));
      const dir = path.join(root, 'scan-history');
      const logs = [];
      const clock = { now: T0 };
      const lines = () => !fs.existsSync(dir) ? [] : fs.readdirSync(dir).sort()
        .flatMap(f => fs.readFileSync(path.join(dir, f), 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l)));
      const history = (over = {}) => createScanHistory({ dir, now: () => clock.now, log: m => logs.push(m),
        freeBytes: () => 1e12, ...over });
      const owners = [];
      // The real reader and runtime, with an illustrative scan order.
      const monitor = (opts = {}) => {
        const file = path.join(root, 'npm-seq.json');
        if (!fs.existsSync(file)) fs.writeFileSync(file, '{"lastSeq":0}');
        const queue = [];
        const runtime = require('../../src/monitor/npm-reader-runtime');
        const policy = require('../../src/monitor/scan-priority').createPolicy(CONFIG, { popular: new Set(['big']),
          abandoned: require('../../src/monitor/abandoned-scans').createAbandonedLog(path.join(root, 'abandoned'), 30), log: () => {} });
        const owner = runtime.attach({}, queue, {}, { file, spillMax: 100, check: n => ({ ioc: n === 'bad' }), log: () => {},
          onAdmit: () => {}, project: () => {}, now: () => clock.now, policy, env: { MUADDIB_SCAN_HISTORY: '1' },
          history: { now: () => clock.now, log: m => logs.push(m), freeBytes: () => 1e12 }, ...opts });
        owners.push(owner);
        let seq = 0;
        const commit = (...list) => {
          const results = list.map(([id, rev]) => ({ id, seq: ++seq, changes: [{ rev: rev + '-ab' }] }));
          return owner.reader.commit({ results, last_seq: seq });
        };
        const scan = (fn = () => {}) => {
          owner.reader.drain();
          const item = queue.shift();
          return runtime.runTask(queue, item, async () => fn(item)).then(() => item);
        };
        return { owner, queue, runtime, commit, scan };
      };
      const ledger = e => require('../../src/monitor/state').appendScanLedger(e);
      try { await run({ dir, root, logs, clock, lines, history, monitor, ledger }); }
      finally {
        for (const o of owners) { o.stop(); o.history?.close(); }
        fs.rmSync(root, { recursive: true, force: true });
      }
    });
  }
  const of = (rows, k) => rows.filter(r => r.k === k);
  const row = (h, i, extra = {}) => h.scanned({ name: 'p' + i, version: '1.0.0', ecosystem: 'npm', ...extra },
    { laneOf: () => 'rest', started: 1 }, { outcome: 'clean', score: 0 });

  await scenario('a scan leaves its lane, times, verdict and score', async t => {
    const m = t.monitor();
    m.commit(['bad', 90], ['fresh', 1]);
    t.clock.now += 5 * 60e3;
    await m.scan(item => {
      item.version = '2.0.0';
      t.ledger({ name: 'bad', version: '9.9.9', ecosystem: 'npm', outcome: 'clean', score: 1 });
      t.ledger({ name: 'bad', version: '2.0.0', ecosystem: 'npm', outcome: 'suspect', score: 80 });
      t.ledger({ name: 'bad', version: '9.9.9', ecosystem: 'npm', outcome: 'dropped' });
    });
    m.owner.history.tick();
    const [s] = of(t.lines(), 's');
    assert.deepEqual([s.name, s.v, s.eco, s.lane, s.out, s.score, s.seen, s.at], ['bad', '2.0.0', 'npm', 'known', 'suspect', 80, T0, t.clock.now]);
    const [min] = of(t.lines(), 'm');
    assert.deepEqual(min.arr, { known: 1, few: 1 });
    assert.deepEqual(min.wait, { few: [1, 5 * 60e3, 0, 0] });
  });

  await scenario('PyPI, inconclusive scan, scan without a verdict', async t => {
    const m = t.monitor();
    m.owner.reader.defer({ name: 'wheel', version: '1', ecosystem: 'pypi' });
    m.commit(['silent', 90]);
    await m.scan(i => t.ledger({ name: i.name, version: i.version, ecosystem: 'pypi', outcome: 'clean', score: 3, analysisStatus: 'INCONCLUSIVE' }));
    await m.scan();
    m.owner.history.tick();
    assert.deepEqual(of(t.lines(), 's').map(s => [s.eco, s.name, s.lane, s.out, s.inc]),
      [['pypi', 'wheel', 'pypi', 'incomplete', 1], ['npm', 'silent', 'rest', null, undefined]]);
  });

  await scenario('why a release was alerted, and the comparison that could not be made', async t => {
    const m = t.monitor();
    m.commit(['one', 90], ['two', 90], ['three', 90]);
    const suspect = { version: '1', ecosystem: 'npm', outcome: 'suspect', score: 20 };
    await m.scan(i => t.ledger({ ...suspect, name: i.name, version: i.version, alertReason: 'new_install_command', alertAlone: true }));
    await m.scan(i => t.ledger({ ...suspect, name: i.name, version: i.version, alertReason: 'suspect_new_dependency' }));
    await m.scan(i => t.ledger({ ...suspect, name: i.name, version: i.version, outcome: 'clean', notDone: ['lifecycle', 'release_change:http_503'] }));
    m.owner.history.tick();
    assert.deepEqual(of(t.lines(), 's').map(s => [s.out, s.why, s.alone, s.cmp]),
      [['suspect', 'new_install_command', 1, undefined], ['suspect', 'suspect_new_dependency', undefined, undefined], ['incomplete', undefined, undefined, 'http_503']]);
  });

  await scenario('a task admitted without the backlog is recorded too', async t => {
    const m = t.monitor();
    m.queue.push({ name: 'direct', version: '1', ecosystem: 'pypi' });
    m.owner.history.tick();
    assert.equal(of(t.lines(), 'm')[0].wait.pypi[0], 1);
    const item = m.queue.shift();
    await m.runtime.runTask(m.queue, item, async () => t.ledger({ name: 'direct', version: '1', ecosystem: 'pypi', outcome: 'suspect', score: 40 }));
    m.owner.history.tick();
    const [s] = of(t.lines(), 's');
    assert.deepEqual([s.name, s.lane, s.out, s.direct], ['direct', 'pypi', 'suspect', 1]);
    assert.deepEqual(of(t.lines(), 'm')[1].wait, {});
  });

  await scenario('a version that never finishes is visible: waiting, in the queue, then in progress', async t => {
    const m = t.monitor();
    m.commit(['bad', 90], ['x', 90], ['y', 90], ['z', 90]);
    const known = () => { t.clock.now += 2 * HOUR; m.owner.history.tick(); return of(t.lines(), 'm').at(-1).wait.known; };
    assert.deepEqual(known(), [1, 2 * HOUR, 1, 0], 'handed to the queue');
    let release;
    const blocked = m.runtime.runTask(m.queue, m.queue.shift(), () => new Promise(r => { release = r; }));
    assert.deepEqual(known(), [1, 4 * HOUR, 1, 0], 'scan in progress');
    release();
    await blocked;
    assert.equal(known(), undefined, 'finished');
    assert.equal(of(t.lines(), 'm').at(-1).wait.rest[2], 3);
  });

  await scenario('an interrupted scan has no line until it is given up', async t => {
    const m = t.monitor();
    m.commit(['bad', 90]);
    for (let i = 0; i < 3; i++) {
      await m.scan(item => { m.runtime.interrupt(m.queue, item); });
      m.owner.history.tick();
      assert.equal(of(t.lines(), 's').length, 0);
      assert.equal(of(t.lines(), 'e').length, i === 2 ? 1 : 0);
    }
    assert.deepEqual([of(t.lines(), 'e')[0].name, of(t.lines(), 'e')[0].lane], ['bad', 'known']);
  });

  await scenario('versions given up and refused are counted by lane', async t => {
    const m = t.monitor({ spillMax: 2 });
    m.queue.push({}, {});                       // nothing is handed out
    m.commit(['bad', 90], ['fresh', 1]);
    m.commit(['bad', 91]);
    m.commit(['bad', 92]);
    m.queue.length = 0;
    m.owner.history.tick();
    const [min] = of(t.lines(), 'm');
    assert.deepEqual([min.ab, min.ref], [{ few: 1 }, 1]);
  });

  await scenario('off by default: no file, same order, same acknowledgements', async t => {
    const names = async m => {
      m.commit(['old', 90], ['fresh', 1], ['big', 90], ['bad', 90]);
      const out = [];
      for (let i = 0; i < 4; i++) out.push((await m.scan()).name);
      return [out, m.owner.reader.pending, m.queue.length];
    };
    const off = t.monitor({ env: {}, ...seqFile(t.root, 'off') });
    assert.equal(off.owner.history, null);
    const a = await names(off);
    assert(!fs.existsSync(path.join(t.root, 'off', 'scan-history')));
    assert.deepEqual(await names(t.monitor()), a);
  });

  await scenario('hostile name and version stay on one short line', async t => {
    const h = t.history();
    const evil = 'a\n{"k":"x"}\r\u2028\u2029\u0085"\\\ud800\0' + 'é'.repeat(5000);
    row(h, 0, { name: evil, version: evil });
    row(h, 1, { name: { toString: () => 'x' }, version: ['1'] });
    h.tick();
    const file = path.join(t.dir, fs.readdirSync(t.dir)[0]);
    const raw = fs.readFileSync(file, 'latin1');
    assert(/^[\x20-\x7e\n]*$/.test(raw));
    assert(raw.split('\n').every(l => l.length < 4096));
    const read = [];
    for await (const l of readline.createInterface({ input: fs.createReadStream(file) })) read.push(JSON.parse(l));
    assert.deepEqual(read.map(r => r.k), ['s', 's', 'm']);
    assert.equal(read[0].name, evil.slice(0, 214));
    assert.equal(read[0].v, evil.slice(0, 128));
    assert.deepEqual([read[1].name, read[1].v], ['', '']);
  });

  await scenario('low disk: lines are held, then written; nothing is lost', async t => {
    let free = 1e6;
    const h = t.history({ freeBytes: () => free });
    row(h, 1);
    h.tick();
    assert.equal(t.lines().length, 0);
    assert(t.logs[0].startsWith('[ALERT] scan_history_incomplete reason=low_disk'));
    h.tick();
    assert.equal(t.logs.length, 1, 'one alert an hour');
    free = 1e12;
    h.tick();
    assert.deepEqual(t.lines().map(r => r.k), ['s', 'm', 'm', 'm']);
  });

  await scenario('too many held lines: the loss is counted and written later', async t => {
    let free = 0;
    const h = t.history({ freeBytes: () => free, limits: { rows: 10 } });
    for (let i = 0; i < 25; i++) row(h, i);
    h.tick();
    free = 1e12;
    h.tick();
    h.tick();
    assert.equal(of(t.lines(), 's').length, 10);
    assert.deepEqual(of(t.lines(), 'l').map(l => [l.n, l.reason]), [[15, 'held_too_long']]);
  });

  await scenario('day limit: lost lines are counted in the same file, the next day starts again', async t => {
    const h = t.history({ limits: { dayBytes: 20000 } });
    for (let i = 0; i < 200; i++) row(h, i);
    h.tick();
    const kept = of(t.lines(), 's').length;
    assert(kept > 50 && kept < 200);
    assert.deepEqual(of(t.lines(), 'l').map(l => [l.n, l.reason]), [[200 - kept, 'day_limit']]);
    assert.equal(of(t.lines(), 'm').length, 1);
    assert(fs.statSync(path.join(t.dir, '2026-01-10.jsonl')).size <= 20000);
    t.clock.now += DAY;
    row(h, 'next');
    h.tick();
    assert.equal(of(t.lines(), 's').length, kept + 1);
  });

  await scenario('failed write: the file goes back to its size, the lines are written once', async t => {
    const h = t.history();
    row(h, 1);
    h.tick();
    row(h, 2);
    const real = fs.writeFileSync;
    fs.writeFileSync = (fd, data) => {
      if (typeof fd !== 'number') return real(fd, data);
      real(fd, String(data).slice(0, 30));
      throw Object.assign(new Error('full'), { code: 'ENOSPC' });
    };
    try { h.tick(); } finally { fs.writeFileSync = real; }
    assert(t.logs.some(l => l.includes('reason=ENOSPC')));
    assert.deepEqual(t.lines().map(r => r.k), ['s', 'm']);
    h.tick();
    assert.deepEqual(of(t.lines(), 's').map(s => s.name), ['p1', 'p2']);
  });

  await scenario('a line cut by a crash does not spoil the next one', async t => {
    fs.mkdirSync(t.dir, { recursive: true });
    const file = path.join(t.dir, '2026-01-10.jsonl');
    fs.writeFileSync(file, '{"k":"s","na');
    const h = t.history();
    row(h, 1);
    h.tick();
    const [bad, ...good] = fs.readFileSync(file, 'utf8').trim().split('\n');
    assert.throws(() => JSON.parse(bad));
    assert.deepEqual(good.map(l => JSON.parse(l).k), ['s', 'm']);
  });

  await scenario('days: 30 kept, oldest removed at the total limit, other files left alone', async t => {
    fs.mkdirSync(t.dir, { recursive: true });
    for (const d of ['2025-12-10', '2025-12-11', '2026-01-08', '2026-01-09']) fs.writeFileSync(path.join(t.dir, d + '.jsonl'), 'x'.repeat(999) + '\n');
    fs.writeFileSync(path.join(t.dir, 'notes.txt'), 'x');
    t.history().tick();
    assert.deepEqual(fs.readdirSync(t.dir).sort(), ['2025-12-11.jsonl', '2026-01-08.jsonl', '2026-01-09.jsonl', '2026-01-10.jsonl', 'notes.txt']);
    t.history({ limits: { totalBytes: 1500 } }).tick();
    assert.deepEqual(fs.readdirSync(t.dir).sort(), ['2026-01-09.jsonl', '2026-01-10.jsonl', 'notes.txt']);
    assert(t.logs.some(l => l === '[ALERT] scan_history_day_removed reason=total_limit day=2025-12-11'));
  });

  await scenario('an unusable directory never reaches the scans', async t => {
    const m = t.monitor();
    fs.writeFileSync(t.dir, 'a file, not a directory');
    m.commit(['plain', 90]);
    await m.scan();
    m.owner.history.tick();
    assert.equal(m.owner.reader.drained(), true);
    assert(t.logs.some(l => l.includes('[ALERT] scan_history_incomplete')));
    fs.rmSync(t.dir);
  });

  // The inside of the module fails at each of its call sites: the monitor must not notice.
  const boom = () => { throw new Error('broken history'); };
  const ledgerRows = name => {
    const { SCAN_LEDGER_FILE } = require('../../src/monitor/state');
    return !fs.existsSync(SCAN_LEDGER_FILE) ? [] : fs.readFileSync(SCAN_LEDGER_FILE, 'utf8').split('\n').filter(l => l.includes('"' + name + '"'));
  };
  const lostRows = t => of(t.lines(), 'l').reduce((n, l) => n + l.n, 0);

  await scenario('failure in note(): the ledger line is written, the loss is counted', async t => {
    const { track } = require('../../src/monitor/scan-history');
    const name = 'note-' + process.pid + '-' + Date.now();
    const hostile = { get name() { return boom(); } };
    await track(hostile, async () => t.ledger({ name, version: '1', ecosystem: 'npm', outcome: 'clean', score: 0 }));
    assert.equal(ledgerRows(name).length, 1);
    t.history().tick();
    assert.equal(lostRows(t), 1);
  });

  await scenario('the verdict is kept when the ledger cannot be written', async t => {
    const m = t.monitor();
    m.commit(['plain', 90]);
    const real = fs.appendFileSync;
    await m.scan(item => {
      fs.appendFileSync = () => { throw Object.assign(new Error('full'), { code: 'ENOSPC' }); };
      try { t.ledger({ name: item.name, version: item.version, ecosystem: 'npm', outcome: 'suspect', score: 70 }); }
      finally { fs.appendFileSync = real; }
    });
    m.owner.history.tick();
    assert.deepEqual([of(t.lines(), 's')[0].out, of(t.lines(), 's')[0].score], ['suspect', 70]);
  });

  await scenario('failure in decided() and scanned(): page committed, scan acknowledged, losses counted', async t => {
    let broken = true;
    const m = t.monitor({ history: { now: () => broken ? boom() : t.clock.now, log: boom, freeBytes: () => 1e12 } });
    const laneOf = m.owner.reader.laneOf;
    m.owner.reader.laneOf = boom;                       // decided()
    m.commit(['plain', 90]);
    m.owner.reader.laneOf = laneOf;
    await m.scan();                                     // scanned()
    assert.equal(m.owner.reader.drained(), true, 'acknowledged');
    const direct = { name: 'direct', version: '1', ecosystem: 'pypi' };
    m.owner.laneOf = boom;
    let ran = 0;
    await m.runtime.runTask(m.queue, direct, async () => { ran++; });
    assert.equal(ran, 1);
    broken = false;
    m.owner.laneOf = () => 'pypi';
    m.owner.history.tick();
    assert.equal(lostRows(t), 3);
  });

  await scenario('failure in the visit of the waiting versions: the minute and the scans are still written', async t => {
    const m = t.monitor();
    m.commit(['plain', 90]);
    await m.scan();
    const visit = m.owner.reader.eachPending;
    m.owner.reader.eachPending = boom;
    m.owner.history.tick();
    m.owner.reader.eachPending = visit;
    assert.deepEqual(t.lines().map(r => r.k), ['s', 'm', 'l']);
    assert.equal(of(t.lines(), 'm')[0].wait, null);
    assert.equal(lostRows(t), 1);
  });

  await scenario('failure in start() and close(): neither throws, the stop is still marked when it can be', async t => {
    const m = t.monitor();
    m.owner.reader.eachPending = boom;
    m.owner.history.start();
    m.owner.history.close();
    assert.deepEqual(t.lines().map(r => r.k).filter(k => k !== 'l'), ['b', 'm', 'm', 'x']);
    assert.equal(lostRows(t), 2);
    const all = t.history({ now: boom, log: boom });
    all.start();
    all.tick();
    all.close();
  });

  await scenario('a history that cannot be created leaves the monitor running', async t => {
    const m = t.monitor({ history: { get now() { return boom(); } } });
    assert.equal(m.owner.history, null);
    m.commit(['plain', 90]);
    await m.scan();
    assert.equal(m.owner.reader.drained(), true);
  });

  await scenario('a direct task whose run fails leaves an error line; the error still reaches the caller', async t => {
    const m = t.monitor();
    const run = (name, fn) => m.runtime.runTask(m.queue, { name, version: '1', ecosystem: 'pypi' }, fn);
    await assert.rejects(run('early', async () => { throw new Error('report failed'); }), /report failed/);
    await assert.rejects(run('late', async () => {
      t.ledger({ name: 'late', version: '1', ecosystem: 'pypi', outcome: 'suspect', score: 60 });
      throw new Error('report failed');
    }), /report failed/);
    m.owner.history.tick();
    assert.deepEqual(of(t.lines(), 's').map(s => [s.name, s.out, s.score, s.err]), [['early', 'error', null, 1], ['late', 'suspect', 60, 1]]);
  });

  await scenario('a backlog task whose run fails goes back to the backlog and stays visible', async t => {
    const m = t.monitor();
    m.commit(['plain', 90]);
    await assert.rejects(m.scan(() => { throw new Error('report failed'); }), /report failed/);
    m.owner.history.tick();
    assert.equal(of(t.lines(), 's').length, 0);
    assert.deepEqual(of(t.lines(), 'm')[0].wait.rest, [1, 0, 0, 0]);
  });

  await scenario('clean stop, restart: both are marked, a late scan is still written', async t => {
    const first = t.monitor();
    first.owner.history.start();
    first.commit(['bad', 90], ['fresh', 1]);
    first.owner.reader.drain();
    first.owner.stop();
    first.owner.history.close();
    await first.runtime.runTask(first.queue, first.queue.shift(), async () => {});
    assert.deepEqual(t.lines().map(r => r.k), ['b', 'm', 'm', 'x', 's']);
    t.clock.now += 2 * HOUR;
    const second = t.monitor();
    second.owner.history.start();
    assert.deepEqual(t.lines().map(r => r.k).slice(5), ['b', 'm']);
    assert.deepEqual(t.lines().at(-1).wait, { few: [1, 2 * HOUR, 1, 0] }, 'the arrival date survives');
  });

  await scenario('volume: 230 000 unfinished versions, one day of lines', async t => {
    const tasks = Array.from({ length: 230000 }, (_, i) => T0 - i);
    const h = t.history({ pending: visit => { for (const s of tasks) visit(s, 'rest'); } });
    let start = process.hrtime.bigint();
    h.tick();
    const full = Number(process.hrtime.bigint() - start) / 1e6;
    tasks.length = 0;
    start = process.hrtime.bigint();
    for (let i = 0; i < 1440; i++) {
      t.clock.now += 60e3;
      for (let j = 0; j < 44; j++) h.scanned({ name: '@scope/some-package-name', version: '10.20.30', ecosystem: 'npm', seenAt: T0 },
        { laneOf: () => 'popular', started: T0 }, { outcome: 'clean_low_signal', score: 12 });
      h.tick();
    }
    const ms = Number(process.hrtime.bigint() - start) / 1e6;
    const bytes = fs.readdirSync(t.dir).reduce((n, f) => n + fs.statSync(path.join(t.dir, f)).size, 0);
    assert.equal(of(t.lines(), 's').length, 1440 * 44);
    assert(bytes < 20 * 1024 * 1024, bytes + ' bytes a day');
    if (process.env.MUADDIB_HISTORY_VERBOSE) console.log(`  ${(bytes / 1048576).toFixed(1)} MB a day, ${(ms / 1440).toFixed(2)} ms a minute, ${full.toFixed(0)} ms with the full backlog`);
  });
};

function seqFile(root, name) {
  const dir = path.join(root, name);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'npm-seq.json'), '{"lastSeq":0}');
  return { file: path.join(dir, 'npm-seq.json') };
}
