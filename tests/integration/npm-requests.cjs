'use strict';

const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const assert = require('node:assert/strict');
const { asyncTest } = require('../test-utils');

const load = () => require('../../src/monitor/npm-requests');

module.exports = async function runNpmRequestTests() {
  async function scenario(title, run) {
    await asyncTest('NPM REQUESTS: ' + title, async () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npm-requests-'));
      const answers = [];
      const server = http.createServer((q, r) => { r.statusCode = answers.shift() || 200; r.end('{}'); });
      await new Promise(done => server.listen(0, '127.0.0.1', done));
      const port = server.address().port;
      // The real host name in a real Node request, answered by the local server.
      const get = (host, p) => new Promise(done => {
        const q = http.get({ host, path: p, port, agent: false,
          lookup: (h, o, cb) => (o.all ? cb(null, [{ address: '127.0.0.1', family: 4 }]) : cb(null, '127.0.0.1', 4)) },
        r => { r.resume(); r.on('close', done); });
        q.on('error', done);
      });
      const rows = () => {
        const d = path.join(dir, 'npm-requests');
        return !fs.existsSync(d) ? [] : fs.readdirSync(d).sort()
          .flatMap(f => fs.readFileSync(path.join(d, f), 'utf8').trim().split('\n').map(l => JSON.parse(l)));
      };
      try { await run({ dir, port, answers, get, rows, out: path.join(dir, 'npm-requests') }); } finally {
        await new Promise(done => server.close(done));
        fs.rmSync(dir, { recursive: true, force: true });
      }
    });
  }

  await scenario('the kind comes from the host and the path', async () => {
    const { kindOf } = load();
    const r = 'registry.npmjs.org';
    const cases = [
      [r, '/left-pad', 'packument'], [r, '/@s%2Fn', 'packument'], [r, '/%40s%2Fn', 'packument'], [r, '/%40s%2Fn/1.0.0', 'version'], [r, '/%40s/n/1.0.0', 'version'], [r, '/@s/n', 'packument'], [r, '/left-pad?write=1', 'packument'],
      [r, '/left-pad/1.0.0', 'version'], [r, '/@s%2Fn/1.0.0', 'version'], [r, '/@s/n/latest', 'version'],
      [r, '/left-pad/-/left-pad-1.0.0.tgz', 'tarball'], [r, '/@s/n/-/n-1.0.0.tgz', 'tarball'],
      [r, '/-/v1/search?text=maintainer:x', 'search'], [r, '/-/rss?limit=200', 'changes'],
      ['api.npmjs.org', '/downloads/point/last-week/left-pad', 'downloads'],
      ['replicate.npmjs.com', '/registry/_changes?since=1', 'changes'], [r, '/', 'other']
    ];
    for (const [host, p, kind] of cases) assert.equal(kindOf(host, p), kind, host + p);
    for (const host of ['pypi.org', 'registry.npmjs.org.example.net', 'example.net', '', undefined]) {
      assert.equal(kindOf(host, '/left-pad'), null, String(host));
    }
  });

  await scenario('every attempt counts, a refusal and a failure are apart, other hosts are ignored', async t => {
    const c = load().createCounter({ dir: t.out, log: () => {} });
    try {
      t.answers.push(429, 200, 404);
      await t.get('registry.npmjs.org', '/a');
      await t.get('registry.npmjs.org', '/a');
      await t.get('api.npmjs.org', '/downloads/point/last-week/a');
      await t.get('pypi.org', '/pypi/a/json');
      await new Promise(done => http.get({ host: 'registry.npmjs.org', path: '/b', agent: false,
        lookup: (h, o, cb) => cb(new Error('no address')) }).on('error', done));
      c.flush();
    } finally { c.stop(); }
    const [row] = t.rows();
    // The request without an address never left.
    assert.deepEqual(row.sent, { packument: 2, downloads: 1 });
    assert.deepEqual(row.refused, { packument: 1 });
    assert.deepEqual(row.failed, { packument: 1 });
  });

  await scenario('requests made with fetch count too', async t => {
    const seen = [];
    const stop = load().watch((kind, what) => seen.push(kind + ' ' + what), host => (host === '127.0.0.1' ? 'packument' : null));
    try {
      t.answers.push(429);
      await (await fetch(`http://127.0.0.1:${t.port}/a`)).text();
    } finally { stop(); }
    await (await fetch(`http://127.0.0.1:${t.port}/a`)).text();
    assert.deepEqual(seen, ['packument sent', 'packument refused']);
  });

  await scenario('a row covers one interval, with its scans, and an idle interval is written', async t => {
    let clock = Date.parse('2026-01-02T00:00:00Z'), scanned = 10;
    const c = load().createCounter({ dir: t.out, now: () => clock, scanned: () => scanned, log: () => {} });
    try {
      await t.get('registry.npmjs.org', '/a');
      scanned = 14; clock += 60000; c.flush();
      clock += 60000; c.flush();
      scanned = 3; clock += 60000; c.flush(); // the daily report starts the scan count again
    } finally { c.stop(); }
    assert.deepEqual(t.rows().slice(0, 3), [
      { from: '2026-01-02T00:00:00.000Z', to: '2026-01-02T00:01:00.000Z', scanned: 4, sent: { packument: 1 }, refused: {}, failed: {} },
      { from: '2026-01-02T00:01:00.000Z', to: '2026-01-02T00:02:00.000Z', scanned: 0, sent: {}, refused: {}, failed: {} },
      { from: '2026-01-02T00:02:00.000Z', to: '2026-01-02T00:03:00.000Z', scanned: 3, sent: {}, refused: {}, failed: {} }
    ]);
  });

  await scenario('a failed write keeps the counts for the next row', async t => {
    fs.writeFileSync(t.out, 'in the way');
    const logs = [];
    const c = load().createCounter({ dir: t.out, log: m => logs.push(m) });
    try {
      await t.get('registry.npmjs.org', '/a');
      c.flush();
      assert.equal(logs.filter(l => l.includes('npm request count not written')).length, 1);
      fs.rmSync(t.out);
      c.flush();
    } finally { c.stop(); }
    assert.deepEqual(t.rows()[0].sent, { packument: 1 });
  });

  await scenario('stop writes the last row and stops counting', async t => {
    const c = load().createCounter({ dir: t.out, log: () => {} });
    await t.get('registry.npmjs.org', '/a');
    c.stop();
    await t.get('registry.npmjs.org', '/a');
    c.stop();
    assert.equal(t.rows().length, 1);
    assert.deepEqual(t.rows()[0].sent, { packument: 1 });
  });

  await scenario('the hourly line gives the last hour, then starts again', async t => {
    const logs = [];
    const c = load().createCounter({ dir: t.out, log: m => logs.push(m) });
    try {
      t.answers.push(429);
      await t.get('registry.npmjs.org', '/a');
      await t.get('registry.npmjs.org', '/a/-/a-1.0.0.tgz');
      c.flush();
      c.report();
      c.report();
    } finally { c.stop(); }
    assert.deepEqual(logs, [
      '[MONITOR]   npm requests: 2 sent (packument=1, tarball=1), 1 refused (429), 0 failed',
      '[MONITOR]   npm requests: 0 sent, 0 refused (429), 0 failed'
    ]);
  });

  await scenario('requests of a real scan worker reach the count', async t => {
    const queue = require('../../src/monitor/queue.js');
    const pkg = path.join(t.dir, 'pkg');
    fs.mkdirSync(pkg);
    fs.writeFileSync(path.join(pkg, 'package.json'), '{"name":"npm-requests-probe","version":"1.0.0"}');
    fs.writeFileSync(path.join(pkg, 'index.js'), 'module.exports = 1;\n');
    const before = { worker: process.env.MUADDIB_SCAN_WORKER_PATH, port: process.env.NPM_REQUESTS_TEST_PORT, noFetch: process.env.MUADDIB_NO_REGISTRY_FETCH };
    // The test runner turns registry requests off; here a local server answers them.
    delete process.env.MUADDIB_NO_REGISTRY_FETCH;
    process.env.MUADDIB_SCAN_WORKER_PATH = path.join(__dirname, '..', 'fixtures', 'npm-requests-worker.js');
    process.env.NPM_REQUESTS_TEST_PORT = String(t.port);
    const c = load().createCounter({ dir: t.out, log: () => {}, onWorker: queue.registerWorkerMessageHandler });
    try {
      t.answers.push(429);
      await queue.runScanInWorker(pkg, 60000, { name: 'npm-requests-probe', version: '1.0.0', ecosystem: 'npm', monitorMode: true,
        npmRegistryMeta: { age_days: 900, weekly_downloads: 900, version_count: 9 } });
      c.flush();
    } finally {
      c.stop();
      queue.unregisterWorkerMessageHandler('npm-request');
      for (const [k, v] of [['MUADDIB_SCAN_WORKER_PATH', before.worker], ['NPM_REQUESTS_TEST_PORT', before.port],
        ['MUADDIB_NO_REGISTRY_FETCH', before.noFetch]]) {
        if (v === undefined) delete process.env[k]; else process.env[k] = v;
      }
    }
    const [row] = t.rows();
    assert.deepEqual(row.sent, { packument: 1 });
    assert.deepEqual(row.refused, { packument: 1 });
  });

  await scenario('the monitor counts from its start and writes the last row when it stops', async t => {
    const root = path.join(__dirname, '..', '..');
    const r = spawnSync(process.execPath, ['-r', path.join(root, 'tests', 'fixtures', 'monitor-offline-preload.js'),
      '-e', `require(${JSON.stringify(path.join(root, 'src', 'monitor.js'))}).startMonitor()`], {
      cwd: t.dir, encoding: 'utf8', timeout: 30000,
      env: { ...process.env, HOME: t.dir, USERPROFILE: t.dir, MUADDIB_DATA_DIR: t.dir, MUADDIB_ARCHIVE_DIR: path.join(t.dir, 'archive'),
        MUADDIB_MONITOR_SANDBOX: 'false', MUADDIB_HEALTHCHECK_URL: '', MUADDIB_WEBHOOK_URL: '' }
    });
    const out = (r.stdout || '') + (r.stderr || '');
    assert.equal(r.status, 0, out.slice(-800));
    assert.match(out, /npm requests: [1-9]\d* sent \(changes=/);
    const [row] = t.rows();
    assert.ok(row && row.sent.changes > 0, JSON.stringify(row));
  });
};
