'use strict';

// A test file run alone must not write into the data/ or logs/ of the checkout (tests/isolate.js).
// These tests run in a copy of the sources: a failure here does not touch the real files.

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { test, assert, cleanupTemp } = require('../test-utils');

const ROOT = path.join(__dirname, '..', '..');

// A shell without any MUADDIB_ variable, as when a file is started by hand.
function bareEnv(more = {}) {
  const env = { ...process.env, NODE_PATH: path.join(ROOT, 'node_modules'), ...more };
  for (const k of Object.keys(env)) if (k.startsWith('MUADDIB_') && !(k in more)) delete env[k];
  return env;
}

function inCopy(run) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-isolation-')));
  try {
    fs.cpSync(path.join(ROOT, 'src'), path.join(dir, 'src'), { recursive: true, filter: f => path.relative(ROOT, f) !== path.join('src', 'ioc', 'data') });
    for (const f of ['package.json', 'tests/isolate.js', 'tests/test-utils.js', 'data/kept.json', 'logs/alerts/kept.json']) {
      fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true });
      if (f.endsWith('kept.json')) fs.writeFileSync(path.join(dir, f), '{"real":true}'); else fs.copyFileSync(path.join(ROOT, f), path.join(dir, f));
    }
    const node = (script, more) => {
      const tmp = path.join(dir, 'tmp');
      fs.rmSync(tmp, { recursive: true, force: true });
      fs.mkdirSync(tmp);
      const r = spawnSync(process.execPath, ['-e', script], { cwd: dir, encoding: 'utf8', timeout: 60000,
        env: bareEnv({ TMPDIR: tmp, TEMP: tmp, TMP: tmp, ...more }) });
      return { code: r.status, err: r.stderr, tmp: fs.readdirSync(tmp, { recursive: true }).map(f => f.split(path.sep).join('/')) };
    };
    run({ dir, node, files: () => ['data', 'logs'].flatMap(d => fs.readdirSync(path.join(dir, d), { recursive: true, withFileTypes: true })
      .filter(e => e.isFile()).map(e => e.name)).join() });
  } finally { cleanupTemp(dir); }
}

const WRITERS = `
  require('./tests/test-utils');
  const s = require('./src/monitor/state.js'), w = require('./src/monitor/webhook.js');
  s.appendAlert({ name: 'isolation-fixture', version: '1' });
  s.appendDetection('isolation-fixture', '1', 'npm', ['x'], 'HIGH');
  s.appendScanLedger({ name: 'isolation-fixture', version: '1', ecosystem: 'npm', outcome: 'clean' });
  s.updateScanStats('clean'); s.savePypiSerial(5); s.saveNpmSeq(5);
  w.persistAlert('isolation-fixture', '1', 'npm', {}); w.persistDailyReport({}, {});
`;

async function runIsolationTests() {
  console.log('\n=== TEST ISOLATION ===\n');

  test('ISOLATION: a test file run alone writes its state, alerts and reports outside the checkout', () => {
    inCopy(({ dir, node, files }) => {
      for (const more of [{}, { MUADDIB_DATA_DIR: path.join(dir, 'data'), MUADDIB_LOG_DIR: path.join(dir, 'logs'),
        MUADDIB_PYPI_SERIAL_FILE: path.join(dir, 'data', 'pypi-serial.json'), MUADDIB_SCAN_LEDGER_FILE: path.join(dir, 'data', 'l.jsonl') }]) {
        const r = node(WRITERS, more);
        assert(r.code === 0, 'exit ' + r.code + ': ' + r.err);
        assert(files() === 'kept.json,kept.json', 'written in the checkout: ' + files());
        // Without this the test would pass because nothing is written at all.
        for (const f of [/scan-ledger\.jsonl$/, /monitor-alerts\.jsonl$/, /detections\.jsonl$/, /scan-stats\.json$/, /pypi-serial/, /npm-seq/, /logs-\d+\/alerts\/.+json$/, /logs-\d+\/daily-reports\/.+json$/]) {
          assert(r.tmp.some(x => f.test(x)), f + ' not written: ' + r.tmp.join(' '));
        }
      }
    });
  });

  test('ISOLATION: a run that changes data/ or logs/ of the checkout fails, and names the file', () => {
    inCopy(({ node }) => {
      const start = `require('./tests/isolate'); const fs = require('fs'); `;
      const cases = [
        ['', 0, ''],
        [`fs.writeFileSync('other.json', '');`, 0, ''],
        [`fs.appendFileSync('data/kept.json', ' ');`, 1, 'kept.json'],
        [`fs.writeFileSync('logs/alerts/new.json', '');`, 1, 'new.json'],
        [`fs.mkdirSync('data/deep/er', { recursive: true }); fs.writeFileSync('data/deep/er/new.json', ''); process.exit(0);`, 1, 'new.json'],
        [`fs.unlinkSync('logs/alerts/kept.json');`, 1, 'kept.json'],
        [`process.exit(3);`, 3, '']
      ];
      for (const [action, code, name] of cases) {
        const r = node(start + action);
        assert(r.code === code && r.err.includes(name), `${action || 'nothing'}: exit ${r.code}, ${r.err}`);
      }
    });
  });

  test('ISOLATION: every test file is isolated before it loads a module of src/', () => {
    const script = `
      const fs = require('fs'), path = require('path'), M = require('module');
      const tests = path.resolve('tests'), src = path.resolve('src') + path.sep, late = [], files = [];
      const skip = ['samples', 'fixtures', 'malware-samples', 'ground-truth', 'node_modules'];
      (function walk(d) { for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        const p = path.join(d, e.name);
        if (e.isDirectory()) { if (!skip.includes(e.name)) walk(p); } else if (/\\.test\\.js$|\\.cjs$/.test(e.name) || (e.name.endsWith('.js') && !e.name.startsWith('run-tests') && /require\\([^)]*src\\//.test(fs.readFileSync(p, 'utf8')))) files.push(p);
      } })(tests);
      // isolate.js is loaded again for each file: no need to list data/ and logs/ every time.
      const list = fs.readdirSync, kept = ['data', 'logs'].map(d => path.resolve(d));
      fs.readdirSync = (d, ...a) => { if (kept.includes(String(d))) throw new Error('not listed'); return list(d, ...a); };
      const load = M._load; let first = null;
      const any = new Proxy(function () {}, { get: (t, k) => (k === Symbol.toPrimitive ? () => '' : any), apply: () => any, construct: () => any });
      M._load = function (request, parent, isMain) {
        if (!String(M._resolveFilename(request, parent, isMain)).startsWith(src)) return load.apply(this, arguments);
        // Only the order matters: the module itself is not loaded.
        if (!process.env.MUADDIB_LOG_DIR) first = first || request;
        return any;
      };
      const end = process.exit, log = console.log;
      for (const f of files) {
        for (const k of Object.keys(require.cache)) if (k.startsWith(tests)) delete require.cache[k];
        for (const k of Object.keys(process.env)) if (k.startsWith('MUADDIB_')) delete process.env[k];
        process.removeAllListeners('exit'); first = null;
        console.log = console.error = () => {}; process.exit = () => { throw new Error('exit'); };
        try { require(f); } catch { /* a standalone file ends by itself */ }
        process.exit = end; console.log = log;
        if (first) late.push(path.relative(tests, f));
      }
      log(JSON.stringify({ files: files.length, late })); process.removeAllListeners('exit'); process.exit(0);`;
    const r = spawnSync(process.execPath, ['-e', script], { cwd: ROOT, encoding: 'utf8', timeout: 120000, env: bareEnv() });
    const out = JSON.parse(r.stdout.trim().split('\n').pop());
    assert(out.files > 150, 'files found: ' + out.files);
    assert(!out.late.length, `add require('../isolate') first in: ${out.late.join(', ')}`);
  });
}

module.exports = { runIsolationTests };
