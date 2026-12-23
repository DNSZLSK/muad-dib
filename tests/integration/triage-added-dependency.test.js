'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
const { test, asyncTest, assert, cleanupTemp } = require('../test-utils');

const ROOT = path.join(__dirname, '..', '..');
const load = () => require('../../src/shared/dependency-change.js').dependencyChange;
const { triageRisk } = require('../../src/monitor/webhook.js');

// Registry document: { version: [publish date, dependencies] }
const doc = releases => ({
  time: Object.fromEntries(Object.entries(releases).map(([v, [t]]) => [v, t])),
  versions: Object.fromEntries(Object.entries(releases).map(([v, [, dependencies]]) => [v, { version: v, dependencies }]))
});
const POPULAR = { age_days: 4000, version_count: 200, weekly_downloads: 100_000_000 };
const triage = change => triageRisk({ ecosystem: 'npm' }, { ...POPULAR, ...(change && { dependency_change: change }) });

// Runs the real monitor path (resolution, triage, scan worker) on an invented popular package.
// Only the network is replaced; the preload also applies inside the scan worker.
function monitorCase({ dependencies, childAgeDays }) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-triage-dep-'));
  try {
    const name = 'popular-fixture-parent', url = 'https://registry.npmjs.org/' + name;
    fs.mkdirSync(path.join(dir, 'package'));
    fs.writeFileSync(path.join(dir, 'package', 'package.json'), JSON.stringify({ name, version: '1.14.1', main: 'index.js', dependencies }));
    fs.writeFileSync(path.join(dir, 'package', 'index.js'), 'module.exports = () => 1;\n');
    execFileSync('tar', ['czf', 'p.tgz', 'package'], { cwd: dir });
    const integrity = 'sha512-' + require('crypto').createHash('sha512').update(fs.readFileSync(path.join(dir, 'p.tgz'))).digest('base64');
    const at = days => new Date(Date.now() - days * 864e5).toISOString();
    const dist = { tarball: url + '/-/p.tgz', integrity, unpackedSize: 200 };
    const old = Object.fromEntries(Array.from({ length: 60 }, (_, i) => ['1.' + (i % 14) + '.' + (100 + i), 1000 + i]));
    const replies = {
      [url]: { name, 'dist-tags': { latest: '1.14.1' }, maintainers: [{ name: 'someone' }],
        time: { created: at(4000), ...Object.fromEntries(Object.entries(old).map(([v, d]) => [v, at(d)])), '1.14.0': at(30), '1.14.1': at(0.01) },
        versions: { ...Object.fromEntries(Object.keys(old).map(v => [v, { name, version: v }])),
          '1.14.0': { name, version: '1.14.0', dependencies: { established: '^1.0.0' }, dist },
          '1.14.1': { name, version: '1.14.1', dependencies, dist } } },
      'https://registry.npmjs.org/popular-fixture-child': { time: { created: at(childAgeDays) } }
    };
    fs.writeFileSync(path.join(dir, 'preload.cjs'), `
      const { EventEmitter } = require('events');
      const replies = ${JSON.stringify(replies)};
      const answer = u => replies[u] || (String(u).includes('api.npmjs.org/downloads') ? { downloads: 100000000 } : String(u).includes('/-/v1/search') ? { total: 40 } : null);
      require('https').get = (u, o, cb) => {
        const req = new EventEmitter(); req.destroy = () => {};
        setImmediate(() => { const body = answer(String(u)), res = new EventEmitter();
          res.statusCode = body ? 200 : 404; res.headers = {}; res.resume = () => {}; (cb || o)(res);
          if (body) res.emit('data', Buffer.from(JSON.stringify(body))); res.emit('end'); });
        return req;
      };
      globalThis.fetch = async u => { const body = answer(String(u));
        return { ok: !!body, status: body ? 200 : 404, headers: new Map(), json: async () => body, text: async () => JSON.stringify(body) }; };
    `);
    fs.writeFileSync(path.join(dir, 'driver.cjs'), `
      const fs = require('fs'), path = require('path');
      const src = f => require(path.join(${JSON.stringify(ROOT)}, 'src', f));
      const state = src('monitor/state');
      src('shared/download').downloadToFile = async (_, dest) => { fs.copyFileSync(path.join(__dirname, 'p.tgz'), dest); };
      const q = src('monitor/queue');
      const stats = { errorsByType: {}, scanned: 0, clean: 0, suspect: 0, totalTimeMs: 0, errors: 0,
        suspectByTier: { t1: 0, t1a: 0, t1b: 0, t2: 0, t3: 0 }, lastReportTime: Date.now(), lastDailyReportDate: state.getParisDateString() };
      (async () => {
        await q.resolveTarballAndScan({ name: '${name}', version: '1.14.1', ecosystem: 'npm' }, stats, [], new Set(), new Map(), [], false);
        const l = state.loadScanLedger().at(-1) || {};
        console.log('CASE ' + JSON.stringify({ outcome: l.outcome, score: l.score, types: l.types, quick: stats.triageQuick, full: stats.triageFull }));
        process.exit(0);
      })().catch(e => { console.error(e); process.exit(1); });
    `);
    const env = { ...process.env, MUADDIB_TRIAGE_MODE: 'enforce', MUADDIB_DATA_DIR: dir, MUADDIB_WEBHOOK_URL: '',
      MUADDIB_SCAN_LEDGER_FILE: path.join(dir, 'ledger.jsonl'), MUADDIB_TARBALL_CACHE_DIR: path.join(dir, 'cache'),
      MUADDIB_ARCHIVE_DIR: path.join(dir, 'archive'), MUADDIB_EVAL_SAMPLE_RATE: '0' };
    delete env.MUADDIB_NO_REGISTRY_FETCH;
    const out = execFileSync(process.execPath, ['--require', path.join(dir, 'preload.cjs'), path.join(dir, 'driver.cjs')],
      { cwd: ROOT, encoding: 'utf8', timeout: 90000, stdio: ['ignore', 'pipe', 'pipe'], env });
    return { ...JSON.parse(out.match(/^CASE (.+)$/m)[1]), triage: (out.match(/^\[TRIAGE\].*$/m) || [''])[0] };
  } finally { cleanupTemp(dir); }
}

async function runTriageAddedDependencyTests() {
  console.log('\n=== TRIAGE: ADDED DEPENDENCY TESTS ===\n');

  test('DEP-CHANGE: a dependency absent from the previous publication is added', () => {
    const r = load()(doc({ '1.0.0': ['2026-01-01', { a: '1' }], '1.0.1': ['2026-01-02', { a: '1', b: '1' }] }), '1.0.1');
    assert(r.status === 'added' && r.added.join() === 'b' && r.previous === '1.0.0', JSON.stringify(r));
  });

  test('DEP-CHANGE: a changed range or a removed dependency is not an addition', () => {
    const r = load()(doc({ '1.0.0': ['2026-01-01', { a: '1', b: '1' }], '1.0.1': ['2026-01-02', { a: '2' }] }), '1.0.1');
    assert(r.status === 'same' && r.added.length === 0, JSON.stringify(r));
  });

  test('DEP-CHANGE: previous means published before, not a lower number', () => {
    const r = load()(doc({ '2.0.0': ['2026-01-01', {}], '1.9.0': ['2026-01-02', { b: '1' }], '2.0.1': ['2026-01-03', { b: '1' }] }), '1.9.0');
    assert(r.status === 'added' && r.previous === '2.0.0', JSON.stringify(r));
  });

  test('DEP-CHANGE: a first publication is its own case', () => {
    const r = load()(doc({ '1.0.0': ['2026-01-01', { a: '1' }] }), '1.0.0');
    assert(r.status === 'first', JSON.stringify(r));
  });

  test('DEP-CHANGE: a comparison that cannot be made says why', () => {
    const two = doc({ '1.0.0': ['2026-01-01', {}], '1.0.1': ['2026-01-02', {}] });
    const noDate = { ...two, time: { '1.0.0': '2026-01-01' } };
    const badDate = { ...two, time: { '1.0.0': '2026-01-01', '1.0.1': 'x' } };
    const badDeps = doc({ '1.0.0': ['2026-01-01', 'x'], '1.0.1': ['2026-01-02', {}] });
    for (const [d, v, reason] of [[null, '1.0.1', 'no_document'], [{}, '1.0.1', 'no_document'], [two, '9.9.9', 'version_missing'],
      [noDate, '1.0.1', 'date_missing'], [badDate, '1.0.1', 'date_missing'], [badDeps, '1.0.1', 'dependencies_invalid']]) {
      const r = load()(d, v);
      assert(r.status === 'unknown' && r.reason === reason, reason + ': ' + JSON.stringify(r));
    }
  });

  test('DEP-CHANGE: a dependency named like an object property is still an addition', () => {
    const r = load()(doc({ '1.0.0': ['2026-01-01', {}], '1.0.1': ['2026-01-02', { constructor: '1' }] }), '1.0.1');
    assert(r.status === 'added' && r.added.join() === 'constructor', JSON.stringify(r));
  });

  test('TRIAGE: an added dependency sends an established package to the full scan', () => {
    const r = triage({ status: 'added', added: ['b'] });
    assert(r.mode === 'full' && r.reasons.join() === 'dependency_added', JSON.stringify(r));
  });

  test('TRIAGE: a comparison that failed or was never made goes to the full scan', () => {
    for (const change of [{ status: 'unknown', reason: 'version_missing' }, null]) {
      const r = triage(change);
      assert(r.mode === 'full' && r.reasons[0].startsWith('dependency_unknown='), JSON.stringify(r));
    }
  });

  test('TRIAGE: same dependencies or a first publication do not change the triage', () => {
    for (const status of ['same', 'first']) {
      const r = triage({ status, added: [] });
      assert(r.mode === 'quick' && r.reasons.length === 0, status + ': ' + JSON.stringify(r));
    }
  });

  await asyncTest('TRIAGE: a popular package that adds a fresh dependency is fully scanned and flagged', async () => {
    const r = monitorCase({ dependencies: { established: '^1.0.0', 'popular-fixture-child': '^4.2.1' }, childAgeDays: 1 });
    assert(r.full === 1 && r.outcome === 'suspect' && r.types.includes('trusted_new_unknown_dependency'), JSON.stringify(r));
  });

  await asyncTest('TRIAGE: the same popular package without a new dependency stays quick and clean', async () => {
    const r = monitorCase({ dependencies: { established: '^1.2.0' }, childAgeDays: 1 });
    assert(r.quick === 1 && r.outcome === 'clean' && / deps=same$/.test(r.triage), JSON.stringify(r));
  });
}

module.exports = { runTriageAddedDependencyTests };
