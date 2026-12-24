'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const assert = require('node:assert/strict');
const { execFile, execFileSync } = require('node:child_process');
const { asyncTest } = require('../test-utils');

const MIN = 60 * 1000;

// Runs in its own process: the real reader, runtime, queue and scan, with a fake registry.
const DRIVER = `
  const fs = require('node:fs'), path = require('node:path'), dir = process.argv[1];
  const src = f => require(path.resolve('src', f));
  const state = src('monitor/state'), ingestion = src('monitor/ingestion');
  src('scanner/npm-registry').getPackageMetadata = async () => null;
  const reg = { fiche: 404, archive: 404, versions: ['1.0.0'], hold: null, times: {} };
  const calls = { fiche: 0, archive: [] };
  const integrity = 'sha512-' + require('node:crypto').createHash('sha512').update(fs.readFileSync(path.join(dir, 'late.tgz'))).digest('base64');
  ingestion._deps.httpsGet = async url => {
    calls.fiche++;
    if (reg.fiche !== 200) throw new Error('HTTP ' + reg.fiche + ' for ' + url);
    return JSON.stringify({ name: 'late', 'dist-tags': { latest: reg.versions.at(-1) },
      time: Object.fromEntries(reg.versions.map((v, i) => [v, reg.times[v] || new Date(1e12 + i * 864e5 * 9).toISOString()])),
      versions: Object.fromEntries(reg.versions.map(v => [v, { name: 'late', version: v,
        dist: { tarball: 'https://registry.npmjs.org/late/-/late-' + v + '.tgz', integrity } }])) });
  };
  src('shared/download').downloadToFile = async (url, dest) => {
    calls.archive.push(url.match(/late-(.+)\\.tgz/)[1]);
    if (reg.hold) await reg.hold;
    if (reg.archive !== 200) throw new Error('HTTP ' + reg.archive + ' for ' + url);
    fs.copyFileSync(path.join(dir, 'late.tgz'), dest);
  };
  const runtime = src('monitor/npm-reader-runtime'), q = src('monitor/queue');
  const file = path.join(dir, 'seq.json');
  fs.writeFileSync(file, '{"lastSeq":0}');
  const clock = { now: Date.now() }, seen = new Set(), logs = [];
  for (const k of ['log', 'warn', 'error']) { const o = console[k]; console[k] = (...a) => { logs.push(a.join(' ')); o(...a); }; }
  const stats = { errorsByType: { http_error: 0, other: 0 }, scanned: 0, clean: 0, suspect: 0, totalTimeMs: 0, errors: 0,
    suspectByTier: { t1: 0, t1a: 0, t1b: 0, t2: 0, t3: 0 }, lastReportTime: Date.now(), lastDailyReportDate: state.getParisDateString() };
  let owner, queue, seq = 0;
  const boot = () => { if (owner) owner.stop(); queue = [];
    owner = runtime.attach({}, queue, stats, { file, limit: 5, spillMax: 100, now: () => clock.now, policy: null,
      check: () => ({}), onAdmit() {}, log() {} }); };
  const publish = (id = 'late') => owner.reader.commit({ results: [{ id, seq: ++seq, changes: [{ rev: '1-a' }] }], last_seq: seq });
  const run = item => runtime.runTask(queue, item, () => q.processQueueItem(item, stats, [], seen, new Map(), queue, false));
  // One pass of the monitor: everything that is due, one after the other.
  const pass = async () => { let n = 0; owner.reader.drain(); while (queue.length) { n++; await run(queue.shift()); owner.reader.drain(); } return n; };
  const ledger = () => state.loadScanLedger().map(e => [e.version, e.outcome, e.source]);
  const wait = min => { clock.now += min * 60000; };
  const done = () => owner.reader.drained();
  (async () => { const out = await (async () => { SCENARIO })(); console.log('CASES ' + JSON.stringify(out)); process.exit(0); })()
    .catch(e => { console.error(e); process.exit(1); });
`;

function drive(scenario) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-npm-retry-'));
  fs.mkdirSync(path.join(dir, 'package'));
  fs.writeFileSync(path.join(dir, 'package/package.json'), JSON.stringify({ name: 'late', version: '1.0.0' }));
  execFileSync('tar', ['czf', 'late.tgz', 'package'], { cwd: dir });
  return new Promise((resolve, reject) => {
    execFile(process.execPath, ['-e', DRIVER.replace('SCENARIO', () => scenario), dir], { encoding: 'utf8', timeout: 90000,
      env: { ...process.env, MUADDIB_DATA_DIR: dir, MUADDIB_TARBALL_CACHE_DIR: path.join(dir, 'cache'), MUADDIB_NPM_CACHE_DIR: '',
        MUADDIB_SCAN_LEDGER_FILE: path.join(dir, 'ledger.jsonl'), MUADDIB_NO_REGISTRY_FETCH: '1', MUADDIB_WEBHOOK_URL: '',
        MUADDIB_EVAL_SAMPLE_RATE: '0', MUADDIB_ARCHIVE_DIR: path.join(dir, 'archive') } }, (err, stdout, stderr) => {
      fs.rmSync(dir, { recursive: true, force: true });
      const m = /^CASES (.+)$/m.exec(stdout || '');
      if (m) resolve(JSON.parse(m[1])); else reject(new Error((err && err.message) + '\n' + stderr));
    });
  });
}

module.exports = async function npmReleaseRetryTests() {
  const { DELAYS_MS, MAX_HELD } = require('../../src/monitor/npm-release-retry');
  const minutes = DELAYS_MS.map(ms => ms / MIN);
  const scenarios = {
    document: `
      publish(); await pass();
      const first = [stats.errors, ledger().filter(e => e[1] !== 'spilled').length, seen.size, done(), queue.length];
      wait(${minutes[0]} - 0.1); const early = await pass();
      reg.fiche = reg.archive = 200; wait(0.2); const due = await pass();
      return { first, early, due, end: [stats.errors, ledger().at(-1)[1], [...seen], done()] };`,
    archive: `
      reg.fiche = 200; publish(); await pass();
      const first = [stats.errors, stats.scanned, seen.size, done()];
      // A newer version published meanwhile must not hide the one that was announced.
      reg.archive = 200; reg.versions.push('2.0.0'); wait(${minutes[0]}); await pass();
      return { first, archive: calls.archive.slice(0, 2), seen: [...seen], errors: stats.errors, attempts: stats.uniqueScanAttempts };`,
    never: `
      const rows = [];
      for (const kind of ['fiche', 'archive']) {
        reg.fiche = kind === 'fiche' ? 404 : 200; stats.errors = 0; logs.length = 0; calls.fiche = 0; calls.archive = [];
        const before = ledger().length, errors = [];
        publish(); await pass(); errors.push(stats.errors);
        for (const m of ${JSON.stringify(minutes)}) { wait(m); await pass(); errors.push(stats.errors); }
        wait(1e4); const after = await pass();
        rows.push({ errors, after, tries: kind === 'fiche' ? calls.fiche : calls.archive.length, done: done(), seen: seen.size, clean: stats.clean, scanned: stats.scanned,
          ledger: ledger().slice(before).filter(e => e[1] !== 'spilled').map(e => e.slice(1)), lines: logs.filter(l => /\\] ERROR /.test(l)) });
      }
      return rows;`,
    restart: `
      publish(); await pass(); wait(${minutes[0]}); await pass();
      boot(); const early = await pass();
      wait(${minutes[1]}); boot(); reg.fiche = reg.archive = 200; const due = await pass();
      const served = [early, due, ledger().at(-1)[1], done()];
      // The number of tries is kept too: a restart does not start the count again.
      reg.fiche = 404; publish('gone'); let passes = 0;
      while (!done() && passes < 20) { await pass(); passes++; wait(1e3); boot(); }
      return { served, passes, errors: stats.errors };`,
    others: `
      publish(); await pass(); reg.fiche = reg.archive = 200; publish('other');
      return { n: await pass(), waiting: !done() };`,
    outage: `
      reg.fiche = 503; publish(); await pass(); const fiche = [stats.errors, done()];
      reg.fiche = 200; reg.archive = 503; publish(); await pass();
      const failed = [stats.errors, seen.size, done()];
      reg.archive = 200; publish(); await pass();
      return { fiche, failed, end: [ledger().at(-1)[1], [...seen]] };`,
    shutdown: `
      reg.fiche = reg.archive = 200; let open; reg.hold = new Promise(r => { open = r; });
      publish(); owner.reader.drain(); const item = queue.shift(), running = run(item);
      while (!calls.archive.length) await new Promise(r => setTimeout(r, 5));
      // Same version asked twice at once: one scan only.
      const twin = { name: 'late', version: '1.0.0', ecosystem: 'npm' }; await run(twin);
      const during = [seen.size, calls.archive.length];
      runtime.interrupt(queue, item, false); state.saveRecentlyScanned(seen); owner.stop();
      const next = new Set(); state.loadRecentlyScanned(next); reg.hold = null;
      const old = { queue, seen: [...next] }; boot(); owner.reader.drain();
      const again = queue.length; open(); await running;
      return { during, marks: old.seen, again };`,
    direct: `
      // A version queued by another producer has no journal entry yet.
      const item = { name: 'late', version: '1.0.0', ecosystem: 'npm', isATOBurstExtra: true };
      await run(item); const held = !done(); boot();
      reg.fiche = reg.archive = 200; wait(${minutes[0]}); const n = await pass();
      return { held, n, last: ledger().at(-1)[1], errors: stats.errors };`
  };
  scenarios.stale = `
      // The archive is late, then the document read is an old copy without the version.
      reg.fiche = 200; reg.versions.push('2.0.0'); publish(); await pass();
      reg.versions.pop(); wait(${minutes[0]}); await pass(); const waiting = !done();
      reg.versions.push('2.0.0'); reg.archive = 200; wait(${minutes[1]}); await pass();
      return { waiting, version: ledger().at(-1)[0], errors: stats.errors };`;
  scenarios.requeue = `
      reg.fiche = 200; reg.archive = 200;
      reg.hold = { then(ok, no) { reg.hold = null; no(Object.assign(new Error('wait'), { code: 'TICKET_WAIT_TIMEOUT' })); } };
      publish(); await pass(); await pass();
      return [ledger().at(-1)[1], [...seen]];`;
  scenarios.ioc = `
      // A known malicious version found at resolution: one alert, whatever the number of tries.
      src('ioc/updater').loadCachedIOCs().packagesMap?.set('late', [{ name: 'late', version: '1.0.0' }]);
      reg.fiche = 200; publish(); await pass(); wait(${minutes[0]}); await pass();
      return [stats.iocPreAlerts, stats.errors];`;
  scenarios.afterwards = `
      // Something fails after the scan: one error, and the version is not scanned again.
      reg.fiche = reg.archive = 200;
      Object.defineProperty(stats, 'uniqueScanAttempts', { get: () => 0, set() { throw new Error('afterwards'); } });
      publish(); const n = await pass(); publish(); await pass();
      return { n, done: done(), errors: stats.errors, seen: [...seen], archive: calls.archive.length };`;
  scenarios.broken = `
      // The task itself fails each time, across a restart.
      publish(); let n = 0;
      for (; n < 20; n++) {
        if (n === 1) boot();
        owner.reader.drain(); const item = queue.shift(); if (!item) break;
        await runtime.runTask(queue, item, async () => { throw new Error('broken'); }).catch(() => {});
      }
      return { n, done: done(), last: ledger().at(-1).slice(1) };`;
  scenarios.report = `
      // A daily report that fails is not a failure of the scan.
      const D = Date; globalThis.Date = class extends D { constructor(...a) { if (a.length) super(...a); else super('2026-12-24T12:00:00Z'); } };
      Object.defineProperty(stats, 'lastDailyReportDate', { get() { throw new Error('report'); }, set() {} });
      reg.fiche = reg.archive = 200; publish(); await pass();
      return [ledger().at(-1)[1], done(), [...seen]];`;
  scenarios.hang = `
      // A scan that never ends: its time limit frees the version, the next request scans it.
      const later = setTimeout; globalThis.setTimeout = (f, ms, ...a) => later(f, ms === 300000 ? 200 : ms, ...a);
      reg.fiche = reg.archive = 200; reg.hold = new Promise(() => {});
      publish(); await pass(); const first = [stats.errors, seen.size, done()];
      globalThis.setTimeout = later; reg.hold = null; publish(); await pass();
      return { first, last: ledger().at(-1)[1], seen: [...seen] };`;
  scenarios.interrupted = `
      // Put back during a scan: the version is free before its next turn.
      reg.fiche = reg.archive = 200;
      reg.hold = { then(ok, no) { reg.hold = null; no(Object.assign(new Error('stop'), { code: 'SCAN_INTERRUPTED' })); } };
      publish(); const n = await pass();
      const skips = logs.filter(l => /SKIP/.test(l)).length;
      return { n, skips, last: ledger().at(-1)[1], seen: [...seen] };`;
  // The document is missing, so the version is unknown; others follow during the wait, on a loaded queue.
  const during = count => `
      process.env.MUADDIB_BURST_EXTRA_MAX_QUEUE = '1';
      publish(); publish('other'); await pass();
      reg.versions = Array.from({ length: ${count} }, (_, i) => '1.0.' + i);
      reg.versions.forEach((v, i) => { reg.times[v] = new Date(Date.now() - (${count} - i) * 1000).toISOString(); });
      reg.fiche = reg.archive = 200; wait(${minutes[0]}); await pass();
      return { seen: [...seen].filter(k => k.startsWith('npm/late@')).sort(), lost: ledger().filter(e => e[1] === 'dropped') };`;
  scenarios.two = during(2);
  scenarios.eight = during(8);
  // Independent processes, at most four at a time.
  const jobs = Object.entries(scenarios), results = {};
  await Promise.all([0, 1, 2, 3].map(async () => {
    for (let j = jobs.shift(); j; j = jobs.shift()) {
      results[j[0]] = await drive('boot(); ' + j[1]).then(value => ({ value }), error => ({ error }));
    }
  }));
  const check = (title, key, verify) => asyncTest('NPM-RETRY: ' + title, async () => {
    if (results[key].error) throw results[key].error;
    verify(results[key].value);
  });

  await check('a document not served yet is tried again later, without an error', 'document', r => {
    assert.deepEqual(r.first, [0, 0, 0, false, 0]);
    assert.deepEqual([r.early, r.due], [0, 1]);
    assert.deepEqual(r.end, [0, 'clean', ['npm/late@1.0.0'], true]);
  });
  await check('an archive not served yet keeps its version and is not marked as scanned', 'archive', r => {
    assert.deepEqual(r.first, [0, 0, 0, false]);
    assert.deepEqual(r.archive, ['1.0.0', '1.0.0']);
    assert.ok(r.seen.includes('npm/late@1.0.0'));
    assert.equal(r.errors, 0);
    assert.equal(r.attempts, r.seen.length, 'one attempt counted for each version');
  });
  await check('a release never served ends as not found: one error, never clean', 'never', rows => {
    for (const r of rows) {
      assert.deepEqual(r.errors, [...minutes.map(() => 0), 1]);
      assert.deepEqual([r.after, r.tries, r.done, r.seen, r.clean, r.scanned], [0, minutes.length + 1, true, 0, 0, 0]);
      assert.deepEqual(r.ledger, [['dropped', 'version_introuvable']]);
      assert.equal(r.lines.length, 1);
      assert.match(r.lines[0], new RegExp(`HTTP 404 .*not found after ${minutes.length + 1} tries`));
    }
  });
  await check('the wait and the number of tries survive a restart', 'restart', r => {
    assert.deepEqual(r.served, [0, 1, 'clean', true]);
    assert.deepEqual([r.passes, r.errors], [minutes.length + 1, 1]);
  });
  await check('a waiting release does not hold the others', 'others', r => assert.deepEqual(r, { n: 1, waiting: true }));
  await check('an outage is not a missing release, and leaves the version unmarked', 'outage', r => {
    assert.deepEqual([r.fiche, r.failed], [[1, true], [2, 0, true]]);
    assert.deepEqual(r.end, ['clean', ['npm/late@1.0.0']]);
  });
  await check('a scan cut by a restart is done again, and never runs twice at once', 'shutdown', r => {
    assert.deepEqual(r.during, [0, 1]);
    assert.deepEqual([r.marks, r.again], [[], 1]);
  });
  await check('a version queued outside the journal is kept too', 'direct', r =>
    assert.deepEqual(r, { held: true, n: 1, last: 'clean', errors: 0 }));

  await check('an old copy of the document does not end the tries of a known version', 'stale', r =>
    assert.deepEqual(r, { waiting: true, version: '2.0.0', errors: 0 }));
  await check('a task put back for lack of a scan slot is scanned at its next turn', 'requeue', r =>
    assert.deepEqual(r, ['clean', ['npm/late@1.0.0']]));
  await check('a known malicious version alerts once', 'ioc', r => assert.deepEqual(r, [1, 0]));

  await check('an error after the scan does not scan the version again', 'afterwards', r =>
    assert.deepEqual(r, { n: 1, done: true, errors: 1, seen: ['npm/late@1.0.0'], archive: 1 }));
  await check('a task that always fails ends after three turns, with an error', 'broken', r =>
    assert.deepEqual(r, { n: 3, done: true, last: ['error', 'scan_failed'] }));
  await check('a failed daily report does not put the scan back', 'report', r =>
    assert.deepEqual(r, ['clean', true, ['npm/late@1.0.0']]));
  await check('a scan that never ends does not hold its version', 'hang', r =>
    assert.deepEqual(r, { first: [1, 0, true], last: 'clean', seen: ['npm/late@1.0.0'] }));
  await check('an interrupted scan is done at its next turn, not skipped', 'interrupted', r =>
    assert.deepEqual(r, { n: 2, skips: 0, last: 'clean', seen: ['npm/late@1.0.0'] }));
  for (const [key, count] of [['two', 2], ['eight', 8]]) {
    await check(`every version published during the wait is scanned (${count})`, key, r =>
      assert.deepEqual(r, { seen: Array.from({ length: count }, (_, i) => 'npm/late@1.0.' + i), lost: [] }));
  }

  await asyncTest('NPM-RETRY: marks: a time limit marks a received archive, a task put back is never marked', async () => {
    const { isTaken, scanOnce } = require('../../src/monitor/scan-marks');
    const seen = new Set(), hang = () => new Promise(() => {});
    const start = (key, scan) => { const c = new AbortController(); const p = scanOnce(seen, key, 9, c.signal, scan); return { c, p }; };
    const a = start('received', received => { received(); return hang(); });
    const b = start('waiting', hang);
    assert.ok(isTaken(seen, 'received') && isTaken(seen, 'waiting'));
    a.c.abort(); b.c.abort();
    assert.deepEqual([[...seen], isTaken(seen, 'waiting')], [['received'], false]);
    for (const code of ['SCAN_INTERRUPTED', 'HEAVY_LANE_WAIT_TIMEOUT', 'TICKET_WAIT_TIMEOUT']) {
      await assert.rejects(start(code, async received => { received(); throw Object.assign(new Error(code), { code }); }).p);
      assert.equal(isTaken(seen, code), false, code);
    }
    // The end of an old scan does not free the version for the one that replaced it.
    let end; const old = start('twice', () => new Promise(r => { end = r; })); old.c.abort();
    start('twice', hang); end(); await old.p;
    assert.equal(isTaken(seen, 'twice'), true);
  });

  // The reader alone: limits and order.
  async function reader(title, run) {
    await asyncTest('NPM-RETRY: ' + title, async () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npm-retry-'));
      try {
        const file = path.join(dir, 'seq.json');
        fs.writeFileSync(file, '{"lastSeq":0}');
        const clock = { now: 1e12 }, queue = [];
        const { createPolicy } = require('../../src/monitor/scan-priority');
        const policy = createPolicy({ queueLimit: 1, popularMin: 7, popularMaxAgeDays: 10, fewRevisions: 4, scopePerHour: 1,
          random: 0, window: 10, abandonedDays: 30, shares: { known: 1, popular: 1, few: 1, pypi: 1, siblings: 1 } },
        { abandoned: { append() {} } });
        const make = (extra = {}) => require('../../src/monitor/npm-change-reader').createReader({ file, queue, stats: {}, limit: 1, spillMax: 1000,
          policy, check: () => ({}), send: async () => {}, log: () => {}, now: () => clock.now, ...extra });
        const page = (first, ...names) => ({ results: names.map((id, i) => ({ id, seq: first + i, changes: [{ rev: '1-a' }] })), last_seq: first + names.length - 1 });
        await run({ make, page, queue, clock, next: r => { r.drain(); return queue.shift(); } });
      } finally { fs.rmSync(dir, { recursive: true, force: true }); }
    });
  }

  await reader('a full waiting list serves the next one early, and loses none', async t => {
    const r = t.make({ heldMax: 2 });
    r.commit(t.page(1, 'a', 'b', 'c'));
    const tried = [t.queue.shift(), t.next(r), t.next(r)];
    for (const item of tried) { t.clock.now += 1000; assert.equal(r.postpone(item), true); }
    const early = t.next(r);
    assert.equal(early.name, tried[0].name, 'the one due first');
    assert.equal(t.next(r), undefined);
    t.clock.now += DELAYS_MS[0];
    assert.deepEqual([t.next(r).name, t.next(r).name].sort(), tried.slice(1).map(i => i.name).sort());
    assert.ok(MAX_HELD >= 1000 && DELAYS_MS[0] > 5 * MIN && DELAYS_MS.reduce((a, b) => a + b) < 60 * MIN);
  });

  await reader('a second try keeps the place of the first one in the scan order', async t => {
    const r = t.make();
    r.commit(t.page(1, '@s/one', '@s/two', 'other'));      // one task of a scope per hour in the fast lane
    const items = [t.queue.shift(), t.next(r), t.next(r)];
    const lanes = Object.fromEntries(items.map(i => [i.name, i._lane]));
    assert.deepEqual(Object.values(lanes).sort(), ['few', 'few', 'rest']);
    for (const item of items) r.postpone(item);
    assert.deepEqual(r.sizes(), { known: 0, popular: 0, few: 0, pypi: 0, siblings: 0, rest: 0 }, 'not in the backlog meanwhile');
    t.clock.now += DELAYS_MS[0];
    for (let i = 0; i < 3; i++) { const item = t.next(r); assert.equal(item._lane, lanes[item.name], item.name); }
  });

  await reader('a task already closed cannot come back', async t => {
    const r = t.make();
    r.commit(t.page(1, 'a'));
    const item = t.queue.shift();
    r.ack(item);
    assert.equal(r.postpone(item), false);
    assert.equal(r.drained(), true);
  });
};
