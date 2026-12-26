'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const assert = require('node:assert/strict');
const { execFile, execFileSync } = require('node:child_process');
const { asyncTest } = require('../test-utils');

const VERSIONS = ['1.0.0', '1.1.0', '1.2.0'];

// Runs in its own process: the real queue, scan and scan worker, with a fake registry. Every
// request is recorded, the ones of the scan worker included.
const DRIVER = `
  const fs = require('node:fs'), path = require('node:path'), dir = process.argv[1];
  const src = f => require(path.resolve('src', f));
  // Replaced first: the other modules take it when they load.
  src('shared/download').downloadToFile = async (url, dest) => {
    const v = url.match(/one-doc-(.+)\\.tgz/)[1];
    if (reg.broken === v) throw new Error('HTTP 503 for ' + url);
    fs.copyFileSync(path.join(dir, v + '.tgz'), dest);
  };
  const state = src('monitor/state'), ingestion = src('monitor/ingestion');
  const requests = [];
  const sha = v => 'sha512-' + require('node:crypto').createHash('sha512').update(fs.readFileSync(path.join(dir, v + '.tgz'))).digest('base64');
  const manifest = v => ({ name: 'one-doc', version: v, scripts: {}, dependencies: reg.dependencies[v] || {}, maintainers: [{ name: 'someone' }],
    dist: { tarball: 'https://registry.npmjs.org/one-doc/-/one-doc-' + v + '.tgz', integrity: sha(v) } });
  const reg = { status: 200, shown: ${JSON.stringify(VERSIONS)}, dependencies: {}, alone: true, broken: null, latest: '1.2.0' };
  const published = v => new Date(Date.now() - (3 - ${JSON.stringify(VERSIONS)}.indexOf(v)) * 30 * 864e5).toISOString();
  ingestion._deps.httpsGet = async (url, t, d, headers) => {
    const p = decodeURIComponent(new URL(url).pathname).split('/').filter(Boolean);
    const short = headers?.accept === 'application/vnd.npm.install-v1+json';
    requests.push(p.length > 1 ? 'version' : short ? 'short document' : 'document');
    if (p.length === 2) { if (!reg.alone) throw new Error('HTTP 404 for ' + url); return JSON.stringify(manifest(p[1])); }
    // The short document has no dates; its versions are in the order of the publications.
    if (short && reg.status === 'large') return JSON.stringify({ name: 'one-doc', 'dist-tags': { latest: reg.latest }, modified: published('1.2.0'),
      versions: Object.fromEntries(reg.shown.map(v => [v, manifest(v)])) });
    if (reg.status === 'large' || reg.status === 'larger') throw Object.assign(new Error('Response exceeded'), { code: 'RESPONSE_TOO_LARGE' });
    if (reg.status !== 200) throw new Error('HTTP ' + reg.status + ' for ' + url);
    return JSON.stringify({ name: 'one-doc', 'dist-tags': { latest: reg.shown.at(-1) }, readme: 'x'.repeat(500),
      time: { created: published('1.0.0'), ...Object.fromEntries(reg.shown.map(v => [v, published(v)])) },
      versions: Object.fromEntries(reg.shown.map(v => [v, manifest(v)])) });
  };
  // Every other way to reach the registry.
  require('node:https').request = o => { requests.push('other ' + (o.path || o)); throw new Error('no network'); };
  globalThis.fetch = async url => { const u = String(url);
    requests.push(u.includes('/downloads/') ? 'downloads' : u.includes('/-/v1/search') ? 'search' : 'other ' + u);
    return new Response(JSON.stringify({ downloads: 5, total: 2 })); };
  const q = src('monitor/queue');
  q.registerWorkerMessageHandler('npm-request', (worker, m) => requests.push('worker ' + m.kind));
  const seen = new Set();
  const stats = { errorsByType: { http_error: 0, other: 0 }, scanned: 0, clean: 0, suspect: 0, totalTimeMs: 0, errors: 0,
    suspectByTier: { t1: 0, t1a: 0, t1b: 0, t2: 0, t3: 0 }, lastReportTime: Date.now(), lastDailyReportDate: state.getParisDateString() };
  const scan = async (version, more = {}) => {
    requests.length = 0; const clean = stats.clean, queue = Array(reg.waiting || 0).fill({ name: 'other', version: '1.0.0', ecosystem: 'npm' });
    await q.processQueueItem(more.item || { name: 'one-doc', version, ecosystem: 'npm', ...more }, stats, [], seen, new Map(), queue, false);
    const e = state.loadScanLedger().filter(l => !version || l.version === version).at(-1) || {};
    const counted = state.loadScanStats(), day = counted.daily.at(-1) || {};
    let training = []; try { training = fs.readFileSync(path.join(dir, 'ml-training.jsonl'), 'utf8').trim().split('\\n').map(l => JSON.parse(l).label); } catch { /* nothing written */ }
    return { training, version: e.version, ato: atoOf(), counted: [counted.stats, day].map(c => [c.clean, c.sandbox_inconclusive, c.incomplete || 0]), requests: requests.filter(r => r !== 'downloads' && r !== 'search'), outcome: e.outcome, status: e.analysisStatus, notDone: e.notDone, clean: stats.clean - clean, errors: stats.errors };
  };
  const said = []; const log = console.log; console.log = (...a) => { said.push(a.join(' ')); log(...a); };
  const atoOf = () => said.splice(0).some(l => l.includes('ATO SIGNAL'));
  // Queued, read early, then taken by a worker.
  const early = async change => {
    const { enqueueScan, dequeueScan } = src('monitor/scan-queue'), item = { name: 'one-doc', version: '', ecosystem: 'npm' }, waiting = [];
    process.env.MUADDIB_REALTIME_PREFETCH = '1'; requests.length = 0;
    enqueueScan(waiting, item, stats);
    await ingestion.realtimePrefetchHighRisk([item], stats);
    const read = [...requests], { keptDocuments } = src('monitor/kept-documents'), kept = keptDocuments.size().items;
    dequeueScan(waiting); change?.(item);
    return { read, kept, scan: await scan(item.version, { item }), left: keptDocuments.size() };
  };
  const resolved = v => ({ tarballUrl: manifest(v).dist.tarball, integrity: sha(v) });
  (async () => { const out = await (async () => { SCENARIO })(); console.log('CASES ' + JSON.stringify(out)); process.exit(0); })()
    .catch(e => { console.error(e); process.exit(1); });
`;

function drive(scenario) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-scan-doc-'));
  for (const v of VERSIONS) {
    fs.mkdirSync(path.join(dir, v, 'package'), { recursive: true });
    fs.writeFileSync(path.join(dir, v, 'package/package.json'), JSON.stringify({ name: 'one-doc', version: v }));
    execFileSync('tar', ['czf', path.join('..', v + '.tgz'), 'package'], { cwd: path.join(dir, v) });
  }
  const env = { ...process.env, MUADDIB_DATA_DIR: dir, MUADDIB_TARBALL_CACHE_DIR: path.join(dir, 'cache'), MUADDIB_NPM_CACHE_DIR: '',
    MUADDIB_SCAN_LEDGER_FILE: path.join(dir, 'ledger.jsonl'), MUADDIB_WEBHOOK_URL: '', MUADDIB_TRIAGE_MODE: 'enforce',
    MUADDIB_EVAL_SAMPLE_RATE: '0', MUADDIB_ARCHIVE_DIR: path.join(dir, 'archive') };
  for (const k of Object.keys(env)) if (k === 'MUADDIB_NO_REGISTRY_FETCH' || k.startsWith('MUADDIB_MONITOR_TEMPORAL')) delete env[k];
  return new Promise((resolve, reject) => {
    execFile(process.execPath, ['-e', DRIVER.replace('SCENARIO', () => scenario), dir], { encoding: 'utf8', timeout: 90000, env }, (err, stdout, stderr) => {
      fs.rmSync(dir, { recursive: true, force: true });
      const m = /^CASES (.+)$/m.exec(stdout || '');
      if (m) resolve(JSON.parse(m[1])); else reject(new Error((err && err.message) + '\n' + stdout + stderr));
    });
  });
}

const HISTORY = ['ast', 'dependencies', 'lifecycle', 'maintainer', 'publish'];
const sorted = r => [...(r.notDone || [])].sort();

module.exports = async function scanDocumentTests() {
  const scenarios = {
    once: `return [await scan('1.2.0'), await scan('1.1.0', resolved('1.1.0'))];`,
    early: `reg.dependencies['1.2.0'] = { added: '1.0.0' }; return early();`,
    notEarly: `reg.dependencies['1.2.0'] = { added: '1.0.0' }; return scan('');`,
    earlyOther: `return early(item => Object.assign(item, { version: '1.1.0', _npmInfo: null }, resolved('1.1.0')));`,
    earlyLarge: `reg.status = 'large'; return early();`,
    late: `reg.shown = ['1.0.0', '1.1.0']; return scan('1.2.0');`,
    unserved: `reg.shown = ['1.0.0', '1.1.0']; reg.alone = false; return scan('1.2.0');`,
    large: `reg.status = 'large'; return scan('1.2.0');`,
    outage: `reg.status = 503; return scan('1.2.0', resolved('1.2.0'));`,
    first: `reg.shown = ['1.0.0']; return scan('1.0.0');`,
    loaded: `reg.shown = ['1.0.0']; reg.waiting = 2001; return scan('1.0.0');`,
    nameOnly: `reg.status = 'large'; const a = await scan(''); reg.shown = ['1.0.0', '1.2.0', '1.1.0']; return [a, await scan('')];`,
    tooLargeTwice: `reg.status = 'larger'; return scan('');`,
    stale: `reg.shown = ['1.0.0', '1.1.0']; return scan('1.2.0', resolved('1.2.0'));`,
    previous: `reg.broken = '1.1.0'; return scan('1.2.0');`
  };
  const jobs = Object.entries(scenarios), results = {};
  await Promise.all([0, 1, 2].map(async () => {
    for (let j = jobs.shift(); j; j = jobs.shift()) results[j[0]] = await drive(j[1]).then(value => ({ value }), error => ({ error }));
  }));
  const check = (title, key, verify) => asyncTest('SCAN DOCUMENT: ' + title, async () => {
    if (results[key].error) throw results[key].error;
    verify(results[key].value);
  });

  await check('one document per scan, read again for another scan of the package', 'once', rows => {
    for (const r of rows) {
      assert.deepEqual(r.requests, ['document']);
      assert.deepEqual([r.outcome, r.notDone, r.status, r.clean], ['clean', undefined, undefined, 1]);
    }
    assert.deepEqual([rows[1].training, rows[1].counted], [['clean'], [[2, 0, 0], [2, 0, 0]]]);
  });
  await check('a queued release read early is not read again by its scan, with the same result', 'early', r => {
    assert.deepEqual([r.read, r.kept, r.scan.requests, r.left], [['document'], 1, ['worker packument'], { items: 0, bytes: 0 }]);
    if (results.notEarly.error) throw results.notEarly.error;
    assert.deepEqual({ ...r.scan, requests: null }, { ...results.notEarly.value, requests: null });
    // The worker asks for the added dependency, seen in the document in both cases.
    assert.deepEqual(results.notEarly.value.requests, ['document', 'worker packument']);
  });
  await check('a release read early under another version is read again', 'earlyOther', r =>
    assert.deepEqual([r.kept, r.scan.version, r.scan.requests, r.left.items], [1, '1.1.0', ['document'], 0]));
  await check('a document without a history is not kept', 'earlyLarge', r =>
    assert.deepEqual([r.kept, r.scan.outcome], [0, 'incomplete']));

  const { createKeeper, keptDocuments } = require('../../src/monitor/kept-documents.js');
  const task = (name = 'kept', version = '1.0.0') => ({ name, version, ecosystem: 'npm' });
  const extract = (text = 'x', version = '1.0.0') => ({ version, data: { text } });
  await asyncTest('KEPT DOCUMENTS: an extract serves its own item once, for its version', async () => {
    const k = createKeeper(), item = task(), twin = task();
    assert.equal(k.keep(item, extract(), Date.now()), true);
    assert.equal(k.take(twin), null);
    assert.deepEqual(k.take(item), extract());
    assert.equal(k.take(item), null);
    k.keep(item, extract('x', '2.0.0'), Date.now());
    assert.equal(k.take(item), null);
    assert.deepEqual(k.size(), { items: 0, bytes: 0 });
  });
  await asyncTest('KEPT DOCUMENTS: five minutes from the request, then it is gone', async () => {
    let now = 1e6; const k = createKeeper({ now: () => now }), a = task(), b = task();
    k.keep(a, extract(), 1e6); k.keep(b, extract(), 1e6);
    now += 299_999; assert.deepEqual(k.take(a), extract());
    now += 1; assert.equal(k.take(b), null);
    assert.equal(k.keep(a, extract(), 1e6), false);
    const short = createKeeper({ maxAgeMs: 20 });
    short.keep(a, extract(), Date.now());
    await new Promise(r => setTimeout(r, 80));
    assert.deepEqual(short.size(), { items: 0, bytes: 0 });
  });
  await asyncTest('KEPT DOCUMENTS: nothing is kept for an item whose scan started during the early read', async () => {
    const ingestion = require('../../src/monitor/ingestion.js'), { enqueueScan, dequeueScan } = require('../../src/monitor/scan-queue.js');
    const real = ingestion._deps.httpsGet, on = process.env.MUADDIB_REALTIME_PREFETCH;
    const document = { name: 'kept', 'dist-tags': { latest: '1.0.0' }, time: { '1.0.0': '2026-01-01' },
      versions: { '1.0.0': { dist: { tarball: 'https://registry.npmjs.org/kept/-/kept-1.0.0.tgz' } } } };
    try {
      process.env.MUADDIB_REALTIME_PREFETCH = '1';
      for (const started of [false, true]) {
        const queue = [], item = task('kept', '');
        enqueueScan(queue, item, {});
        ingestion._deps.httpsGet = async () => { if (started) dequeueScan(queue); return JSON.stringify(document); };
        await ingestion.realtimePrefetchHighRisk([item], {});
        assert.equal(keptDocuments.size().items, started ? 0 : 1);
        if (!started) dequeueScan(queue);
        keptDocuments.drop(item);
      }
    } finally {
      ingestion._deps.httpsGet = real;
      if (on === undefined) delete process.env.MUADDIB_REALTIME_PREFETCH; else process.env.MUADDIB_REALTIME_PREFETCH = on;
    }
  });
  await asyncTest('KEPT DOCUMENTS: the total size has a fixed limit, in bytes', async () => {
    const one = Buffer.byteLength(JSON.stringify(extract('é'.repeat(100)).data));
    const k = createKeeper({ maxBytes: 2 * one }), items = [task(), task(), task()];
    assert.deepEqual(items.map(i => k.keep(i, extract('é'.repeat(100)), Date.now())), [true, true, false]);
    assert.deepEqual([k.size(), k.take(items[2])], [{ items: 2, bytes: 2 * one }, null]);
    k.drop(items[0]);
    assert.equal(k.keep(items[2], extract('é'.repeat(100)), Date.now()), true);
  });
  await asyncTest('KEPT DOCUMENTS: an item that leaves the queue without a scan loses its extract', async () => {
    const { enqueueScan, evictFromScanQueueBulk } = require('../../src/monitor/scan-queue.js');
    const spill = process.env.MUADDIB_QUEUE_SPILL; delete process.env.MUADDIB_QUEUE_SPILL;
    try {
      const queue = [], items = ['kept-a', 'kept-b', 'kept-c'].map(n => task(n));
      for (const i of items) { enqueueScan(queue, i, {}, 3); keptDocuments.keep(i, extract(), Date.now()); }
      assert.equal(keptDocuments.size().items, 3);
      enqueueScan(queue, task('kept-d'), {}, 3);
      assert.equal(keptDocuments.size().items, 2);
      evictFromScanQueueBulk(queue, 0, 'test', () => {});
      assert.deepEqual(keptDocuments.size(), { items: 0, bytes: 0 });
    } finally { if (spill !== undefined) process.env.MUADDIB_QUEUE_SPILL = spill; }
  });

  const incomplete = (r, requests, notDone) => {
    assert.deepEqual(r.requests, requests);
    assert.deepEqual([r.outcome, r.status, r.clean, r.errors], ['incomplete', 'INCONCLUSIVE', 0, 0]);
    assert.deepEqual(sorted(r), notDone);
    // Neither a clean training sample, nor an inconclusive sandbox.
    assert.deepEqual([r.training, r.counted], [[], [[0, 0, 1], [0, 0, 1]]]);
  };
  await check('a first publication has no history to miss: the scan is complete', 'first', r =>
    assert.deepEqual([r.requests, r.outcome, r.notDone, r.clean, r.training], [['document'], 'clean', undefined, 1, ['clean']]));
  await check('a first publication is complete without the temporal checks too', 'loaded', r =>
    assert.deepEqual([r.outcome, r.notDone, r.clean], ['clean', undefined, 1]));
  await check('a document too large, version unknown: the last publication is scanned, even beside "latest"', 'nameOnly', ([a, b]) => {
    const asked = ['document', 'short document', 'version'];
    assert.deepEqual([a.requests, a.version, a.ato, a.outcome, sorted(a)], [asked, '1.2.0', false, 'incomplete', [...HISTORY, 'burst'].sort()]);
    assert.deepEqual([b.requests, b.version, b.ato, b.outcome], [asked, '1.1.0', true, 'incomplete']);
  });
  await check('a short document too large as well is an error, not a clean scan', 'tooLargeTwice', r =>
    assert.deepEqual([r.requests, r.clean, r.errors], [['document', 'short document'], 0, 1]));
  await check('a release missing from an old document is scanned, without its history', 'late', r =>
    incomplete(r, ['document', 'version'], [...HISTORY, 'burst'].sort()));
  await check('a release npm does not serve is not scanned', 'unserved', r => {
    assert.deepEqual(r.requests, ['document', 'version']);
    assert.deepEqual([r.outcome, r.clean], ['dropped', 0]);
  });
  await check('a document too large is asked once, the release is scanned', 'large', r =>
    incomplete(r, ['document', 'version'], [...HISTORY, 'burst'].sort()));
  await check('an outage is tried three times, then the checks are not done', 'outage', r =>
    incomplete(r, ['document', 'document', 'document'], HISTORY));
  await check('the history of an old document is not used for a release already resolved', 'stale', r =>
    incomplete(r, ['document'], HISTORY));
  await check('a previous archive that cannot be read leaves one check not done', 'previous', r =>
    incomplete(r, ['document'], ['ast']));

  await asyncTest('SCAN DOCUMENT: the metadata is the same with a document already read', async () => {
    const registry = require('../../src/scanner/npm-registry.js');
    const time = { created: '2025-01-01T00:00:00.000Z', '1.0.0': '2025-01-01T00:00:00.000Z', '1.1.0': '2025-03-01T00:00:00.000Z' };
    const document = { name: 'scan-document-fixture', readme: 'y'.repeat(200), time, 'dist-tags': { latest: '1.1.0' }, maintainers: [{ name: 'a', email: 'A@example.org' }],
      versions: { '1.0.0': { dist: { attestations: {} }, maintainers: [{ name: 'a' }] }, '1.1.0': { description: 'd', maintainers: [{ name: 'b' }], dependencies: { x: '1' } } } };
    const before = globalThis.fetch;
    let documents = 0;
    globalThis.fetch = async url => {
      const own = String(url).endsWith('.org/scan-document-fixture');
      if (own) documents++;
      return new Response(JSON.stringify(own ? document : { downloads: 7, total: 3 }));
    };
    try {
      const asked = await registry.getPackageMetadata('scan-document-fixture');
      const given = await registry.getPackageMetadata('scan-document-fixture', null, { document: registry.describePackument(document) });
      assert.deepEqual(given, asked);
      assert.deepEqual([documents, given.readme_size, given.provenance_regressed, given.version_count], [1, 200, true, 2]);
    } finally { globalThis.fetch = before; }
  });

  // Characterization: the two sources of the signals are kept as they were, whatever they are worth.
  await asyncTest('SCAN DOCUMENT: with the temporal checks, the signals come from the reduced document', async () => {
    const { createScanDocument } = require('../../src/monitor/scan-document.js');
    const registry = require('../../src/scanner/npm-registry.js');
    const temporal = ['', '_AST', '_PUBLISH', '_MAINTAINER'].map(k => 'MUADDIB_MONITOR_TEMPORAL' + k);
    const env = temporal.map(k => process.env[k]), real = registry.getPackageMetadata;
    const versions = {}, time = { created: '2020-01-01T00:00:00.000Z' };
    for (let i = 0; i < 6; i++) { versions['1.0.' + i] = { maintainers: [{ name: 'same' }] }; time['1.0.' + i] = `2026-01-0${i + 1}T00:00:00.000Z`; }
    const document = { name: 'n', time, versions, 'dist-tags': { latest: '1.0.5' }, readme: 'z'.repeat(300) };
    registry.getPackageMetadata = async (name, version, given) => given.document.fields;
    for (const k of temporal) process.env[k] = 'false';
    try {
      const seen = [];
      for (const checks of [false, true]) {
        const d = createScanDocument('n');
        d.give(document, '1.0.5');
        if (checks) await d.temporal('1.0.5', []);
        const m = await d.metadata('1.0.5');
        seen.push([m.readme_size, m.maintainer_change_recent, m.version_count, m.dependency_change.status, d.notDone().length]);
      }
      assert.deepEqual(seen, [[300, false, 6, 'same', 0], [0, true, 6, 'same', 0]]);
    } finally {
      registry.getPackageMetadata = real;
      temporal.forEach((k, i) => { if (env[i] === undefined) delete process.env[k]; else process.env[k] = env[i]; });
    }
  });

  await asyncTest('SCAN DOCUMENT: a document read for another version is not used', async () => {
    const { createScanDocument } = require('../../src/monitor/scan-document.js');
    const { _deps } = require('../../src/monitor/ingestion.js');
    const real = _deps.httpsGet, offline = process.env.MUADDIB_NO_REGISTRY_FETCH;
    const time = { '1.0.0': '2026-01-01', '1.1.0': '2026-01-02', '1.2.0': '2026-01-03' };
    const document = { name: 'n', time, versions: { '1.0.0': {}, '1.1.0': {}, '1.2.0': { dependencies: { added: '*' } } } };
    let asked = 0;
    try {
      delete process.env.MUADDIB_NO_REGISTRY_FETCH;
      _deps.httpsGet = async () => { asked++; return JSON.stringify(document); };
      const d = createScanDocument('n');
      d.give(document, '1.1.0');
      const seen = [await d.dependencies('1.1.0'), asked, await d.dependencies('1.2.0'), asked, await d.dependencies('1.2.0'), asked];
      assert.deepEqual(seen.map(s => s.status ? [s.status, s.previous] : s), [['same', '1.0.0'], 0, ['added', '1.1.0'], 1, ['added', '1.1.0'], 1]);
    } finally {
      _deps.httpsGet = real;
      if (offline !== undefined) process.env.MUADDIB_NO_REGISTRY_FETCH = offline;
    }
  });

  await asyncTest('SCAN DOCUMENT: a release alone must be the one requested', async () => {
    const { releaseAlone } = require('../../src/monitor/scan-document.js');
    const m = { name: '@s/n', version: '1.0.0', dist: { tarball: 'https://registry.npmjs.org/a.tgz', integrity: 'sha512-x' } };
    const ask = more => releaseAlone('@s/n', '1.0.0', async url => {
      assert.equal(url, 'https://registry.npmjs.org/%40s%2Fn/1.0.0');
      return JSON.stringify({ ...m, ...more });
    });
    assert.deepEqual([(await ask()).tarball, (await ask()).integrity, (await ask()).age_days], [m.dist.tarball, 'sha512-x', null]);
    for (const other of [{ name: 'other' }, { version: '2.0.0' }, { dist: {} }]) assert.equal(await ask(other), null);
  });

  await asyncTest('SCAN DOCUMENT: a response over the limit has its own error', async () => {
    const { EventEmitter } = require('node:events');
    const { _deps } = require('../../src/monitor/ingestion.js');
    const real = _deps.https;
    const fake = (type, reply) => ({ get: (url, options, onResponse) => {
      const req = new EventEmitter(); let destroyed = 0; req.destroy = () => { destroyed++; };
      setImmediate(() => { const res = new EventEmitter(); Object.assign(res, { statusCode: 200, headers: {}, resume() {} }); onResponse(res); reply(res); assert.equal(destroyed, type); });
      return req;
    } });
    try {
      _deps.https = fake(1, res => res.emit('data', { length: 65 * 1024 * 1024 }));
      await assert.rejects(_deps.httpsGet('https://registry.npmjs.org/big'), { code: 'RESPONSE_TOO_LARGE' });
      _deps.https = fake(0, res => { res.emit('data', Buffer.from('ok')); res.emit('end'); });
      assert.equal(await _deps.httpsGet('https://registry.npmjs.org/small'), 'ok');
    } finally { _deps.https = real; }
  });
};
