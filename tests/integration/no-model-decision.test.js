'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const assert = require('node:assert/strict');
const { execFile, execFileSync } = require('node:child_process');
const { asyncTest } = require('../test-utils');

const ROOT = path.join(__dirname, '..', '..');

// Any trained model that gets loaded is replaced by one that always answers "malicious", and is noted.
const TRAP = `
  const Module = require('node:module'), load = Module._load;
  globalThis.modelsLoaded = [];
  Module._load = function (request, parent, isMain) {
    let file = ''; try { file = Module._resolveFilename(request, parent, isMain); } catch {}
    const m = /[\\\\/]src[\\\\/]ml[\\\\/]((?:classifier|model-)[^\\\\/]*)$/.exec(file);
    if (!m) return load.apply(this, arguments);
    globalThis.modelsLoaded.push(m[1]);
    if (m[1] !== 'classifier.js') return { features: ['score'], threshold: 0.5, trees: [[{ f: -1, v: 50 }]] };
    return load.apply(this, arguments);
  };
  process.on('exit', () => console.error('MODELS ' + JSON.stringify(globalThis.modelsLoaded)));
`;

const finding = (type, severity) => ({ type, severity, file: 'index.js', message: type, rule_id: type });
const CASES = {
  'low-zone': { score: 28, threats: [finding('dangerous_exec', 'HIGH'), finding('staged_payload', 'HIGH')] },
  'listed-type': { score: 30, threats: [finding('typosquat_detected', 'HIGH'), finding('dangerous_exec', 'HIGH')] },
  'high-zone': { score: 50, threats: [finding('dangerous_exec', 'HIGH'), finding('staged_payload', 'HIGH')] }
};
const WORKER = `
  const { parentPort, workerData } = require('node:worker_threads'), cases = ${JSON.stringify(CASES)};
  const a = cases[require('node:fs').readFileSync(require('node:path').join(workerData.extractedDir, 'case'), 'utf8')];
  parentPort.postMessage({ type: 'result', data: { threats: a.threats, analysis: { incomplete: [] },
    summary: { total: 2, critical: 0, high: 2, medium: 0, low: 0, riskScore: a.score, riskLevel: 'HIGH', analysisStatus: 'COMPLETE' } } });`;

// The real queue, with the worker above, a fixed registry and no network.
const DRIVER = `
  const fs = require('node:fs'), path = require('node:path'), dir = process.argv[1], src = f => require(path.resolve('src', f));
  const file = c => path.join(dir, c + '.tgz'); let current;
  src('shared/download').downloadToFile = async (url, dest) => fs.copyFileSync(file(current.kind), dest);
  const sent = []; src('webhook').sendWebhook = async (url, data) => { sent.push(data.summary.riskScore); };
  src('monitor/ingestion')._deps.httpsGet = async () => {
    const day = 864e5, first = Date.now() - current.age * day, versions = Array.from({ length: current.count }, (_, i) => '1.0.' + i);
    const integrity = 'sha512-' + require('node:crypto').createHash('sha512').update(fs.readFileSync(file(current.kind))).digest('base64');
    return JSON.stringify({ name: current.name, 'dist-tags': { latest: versions.at(-1) },
      time: { created: new Date(first).toISOString(), ...Object.fromEntries(versions.map((v, i) => [v, new Date(first + i * 1000).toISOString()])) },
      versions: Object.fromEntries(versions.map(v => [v, { name: current.name, version: v, dist: { tarball: 'https://registry.npmjs.org/' + current.name + '/-/' + v + '.tgz', integrity } }])) });
  };
  require('node:https').request = () => { throw new Error('no network'); };
  globalThis.fetch = async () => new Response(JSON.stringify({ downloads: current.downloads, total: 2 }));
  const training = []; src('ml/jsonl-writer').appendRecord = r => { training.push({ label: r.label, score: r.score, downloads: r.weekly_downloads }); };
  const state = src('monitor/state'), q = src('monitor/queue');
  const stats = { errorsByType: {}, scanned: 0, clean: 0, incomplete: 0, suspect: 0, totalTimeMs: 0, errors: 0,
    suspectByTier: { t1: 0, t1a: 0, t1b: 0, t2: 0, t3: 0 }, lastReportTime: Date.now(), lastDailyReportDate: state.getParisDateString() };
  (async () => {
    const out = {};
    for (const kind of ${JSON.stringify(Object.keys(CASES))}) for (const [who, more] of Object.entries({ known: { age: 2200, count: 80, downloads: 500000 }, fresh: { age: 1, count: 1, downloads: 5 } })) {
      current = { kind, name: who + '-' + kind, ...more };
      await q.processQueueItem({ name: current.name, version: '1.0.' + (current.count - 1), ecosystem: 'npm' }, stats, [], new Set(), new Map(), [], false);
      out[current.name] = { sent: sent.splice(0), training: training.splice(0) };
    }
    const report = src('monitor/webhook').buildDailyReportEmbed(stats, []);
    console.log('OUT ' + JSON.stringify({ out, suspects: stats.suspect, fields: report.embeds[0].fields.map(f => f.name) })); process.exit(0);
  })().catch(e => { console.error(e); process.exit(1); });`;

function node(args, env) {
  return new Promise(resolve => execFile(process.execPath, args, { cwd: ROOT, encoding: 'utf8', timeout: 90000, env: { ...process.env, ...env } },
    (err, stdout, stderr) => resolve({ err, stdout, stderr, models: JSON.parse(/^MODELS (.+)$/m.exec(stderr)?.[1] || 'null') })));
}

async function runNoModelDecisionTests() {
  console.log('\n=== NO MODEL IN DECISIONS TESTS ===\n');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-no-model-')), trap = path.join(dir, 'trap.js');
  fs.writeFileSync(trap, TRAP);
  fs.writeFileSync(path.join(dir, 'worker.js'), WORKER);
  for (const kind of Object.keys(CASES)) {
    fs.mkdirSync(path.join(dir, kind, 'package'), { recursive: true });
    for (const who of ['known', 'fresh']) fs.writeFileSync(path.join(dir, kind, 'package/package.json'), JSON.stringify({ name: who + '-' + kind, version: '1.0.0' }));
    fs.writeFileSync(path.join(dir, kind, 'package/case'), kind);
    execFileSync('tar', ['czf', path.join('..', kind + '.tgz'), 'package'], { cwd: path.join(dir, kind) });
  }
  try {
    const off = Object.fromEntries(['', '_AST', '_PUBLISH', '_MAINTAINER'].map(k => ['MUADDIB_MONITOR_TEMPORAL' + k, 'false']));
    const [monitor, scan] = await Promise.all([
      node(['-r', trap, '-e', DRIVER, dir], { ...off, MUADDIB_DATA_DIR: dir, MUADDIB_TARBALL_CACHE_DIR: path.join(dir, 'cache'), MUADDIB_NPM_CACHE_DIR: '', MUADDIB_SCAN_LEDGER_FILE: path.join(dir, 'ledger.jsonl'),
        MUADDIB_LOG_DIR: path.join(dir, 'logs'), MUADDIB_WEBHOOK_URL: 'https://hooks.example.com/x', MUADDIB_TRIAGE_MODE: 'off', MUADDIB_EVAL_SAMPLE_RATE: '0', MUADDIB_ARCHIVE_DIR: path.join(dir, 'archive'),
        MUADDIB_SCAN_WORKER_PATH: path.join(dir, 'worker.js'), ANTHROPIC_API_KEY: '' }),
      node(['-r', trap, 'bin/muaddib.js', 'scan', 'tests/samples/ast', '--json'], {})
    ]);
    const found = /^OUT (.+)$/m.exec(monitor.stdout);
    const { out, suspects, fields } = found ? JSON.parse(found[1]) : {};

    await asyncTest('NO-MODEL: an established package under its threshold sends no alert, whatever a model would say', async () => {
      assert.ok(out, monitor.stdout + monitor.stderr);
      assert.equal(suspects, 6);
      for (const kind of Object.keys(CASES)) assert.deepEqual(out['known-' + kind].sent, [], kind);
    });
    await asyncTest('NO-MODEL: a new package over its threshold still sends its alert', async () => {
      for (const kind of Object.keys(CASES)) assert.equal(out['fresh-' + kind].sent.length, 1, kind);
    });
    await asyncTest('NO-MODEL: the monitor and its daily report load no model', async () => {
      assert.deepEqual(monitor.models, []);
      assert.ok(!fields.includes('ML'), fields.join());
    });
    await asyncTest('NO-MODEL: muaddib scan loads no model', async () => {
      assert.ok(JSON.parse(scan.stdout).summary.riskScore > 0);
      assert.deepEqual(scan.models, []);
    });
    await asyncTest('NO-MODEL: training records are still written, with the score of the scan', async () => {
      for (const [kind, c] of Object.entries(CASES)) assert.deepEqual(out['known-' + kind].training, [{ label: 'suspect', score: c.score, downloads: 500000 }], kind);
    });
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}

module.exports = { runNoModelDecisionTests };
if (require.main === module) runNoModelDecisionTests().then(() => { process.exitCode = require('../test-utils').getCounters?.().failed ? 1 : 0; });
