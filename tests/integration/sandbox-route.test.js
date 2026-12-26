'use strict';
// A suspect package that the sandbox cannot run now: never "SKIPPED (no Docker)".
//  - not an npm package (PyPI): no sandbox exists for it, the line says so (N/A) and is counted;
//  - an npm package while the sandbox is unavailable: it goes to the deferred queue (score at the
//    sandbox gate) or is gated below it, like an available sandbox would do.
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync, spawnSync } = require('child_process');
const { test, assert } = require('../test-utils');

function runSandboxRouteTests() {
  console.log('\n=== SANDBOX ROUTE WITHOUT SANDBOX ===\n');
  const { noSandboxRoute } = require('../../src/monitor/sandbox-route.js');

  test('SANDBOX-ROUTE: a PyPI package is not applicable, whatever its score or tier', () => {
    for (const tier of ['1b', 2]) {
      const r = noSandboxRoute({ ecosystem: 'pypi', tier, riskScore: 90, threshold: 40 });
      assert(r.action === 'not-applicable' && /SANDBOX N\/A \(pypi/.test(r.line) && !/Docker/.test(r.line), JSON.stringify(r));
    }
  });

  test('SANDBOX-ROUTE: an npm package without sandbox is deferred at the gate, gated below', () => {
    const hi = noSandboxRoute({ ecosystem: 'npm', tier: '1b', riskScore: 45, threshold: 40 });
    assert(hi.action === 'defer' && /SANDBOX DEFERRED \(T1b, sandbox unavailable/.test(hi.line), JSON.stringify(hi));
    const t2 = noSandboxRoute({ ecosystem: 'npm', tier: 2, riskScore: 40, threshold: 40 });
    assert(t2.action === 'defer' && /T2/.test(t2.line), JSON.stringify(t2));
    const lo = noSandboxRoute({ ecosystem: 'npm', tier: '1b', riskScore: 30, threshold: 40 });
    assert(lo.action === 'gated' && /SANDBOX GATED/.test(lo.line), JSON.stringify(lo));
  });

  // The real scanPackage (child process, deterministic scan worker): T1b at score 45.
  const scan = (pkg, ecosystem, sandboxAvailable) => {
    const work = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-route-'));
    const src = (rel) => JSON.stringify(path.resolve(__dirname, '../../src', rel));
    try {
      fs.mkdirSync(path.join(work, 'package'), { recursive: true });
      fs.writeFileSync(path.join(work, 'package', 'package.json'), JSON.stringify({ name: pkg, version: '1.0.0' }));
      if (ecosystem === 'pypi') fs.writeFileSync(path.join(work, 'package', 'PKG-INFO'), `Name: ${pkg}\nVersion: 1.0.0\n`);
      fs.writeFileSync(path.join(work, 'package', 'index.js'), 'module.exports = 1;\n');
      execFileSync('tar', ['czf', 'fixture.tgz', 'package'], { cwd: work });
      const data = { threats: [{ type: 'prototype_pollution', severity: 'HIGH', file: 'index.js', message: 'fixture' }], summary: { total: 1, critical: 0, high: 1, medium: 0, low: 0, riskScore: 45 } };
      const workerPath = path.join(work, 'scan-worker.cjs');
      fs.writeFileSync(workerPath, `require('worker_threads').parentPort.postMessage({type:'result',data:${JSON.stringify(data)}});`);
      const driver = `
        const fs = require('fs'), path = require('path');
        require(${src('monitor/tarball-archive.js')}).archiveSuspectTarball = async (n, v, u, r) => { console.log('ARCHIVED ' + r.ecosystem); return false; };
        const sb = require(${src('sandbox/index.js')});
        sb.runSandbox = async () => { console.log('SANDBOX RAN'); return { score: 0, severity: 'CLEAN', findings: [], all_runs: [{}] }; };
        const state = require(${src('monitor/state.js')});
        const queue = require(${src('monitor/queue.js')});
        const cache = state.tarballCachePath(state.tarballCacheKey(${JSON.stringify(pkg)}, '1.0.0', ${JSON.stringify(ecosystem)}));
        fs.mkdirSync(path.dirname(cache), { recursive: true });
        fs.copyFileSync(process.argv[1], cache);
        const integrity = 'sha256-' + require('crypto').createHash('sha256').update(fs.readFileSync(cache)).digest('base64');
        const stats = { scanned: 0, clean: 0, suspect: 0, errors: 0, suspectByTier: { t1: 0, t1a: 0, t1b: 0, t2: 0, t3: 0 },
          errorsByType: { too_large: 0, tar_failed: 0, archive_failed: 0, unsupported_format: 0, http_error: 0, timeout: 0, static_timeout: 0, other: 0 },
          totalTimeMs: 0, mlFiltered: 0, lastReportTime: Date.now() };
        queue.scanPackage(${JSON.stringify(pkg)}, '1.0.0', ${JSON.stringify(ecosystem)}, 'http://127.0.0.1:1/x-1.0.0.tgz', { integrity }, stats, [], new Set(), new Map(), [], ${sandboxAvailable})
          .then(() => { const d = require(${src('monitor/deferred-sandbox.js')});
            console.log('DEFERRED ' + JSON.stringify(d.getDeferredQueue().map(i => i.name)));
            console.log('STATS ' + JSON.stringify({ na: stats.sandboxNotApplicable || 0, deferred: stats.sandboxDeferred || 0 }));
            process.exit(0); }, (e) => { console.log('FAIL ' + e.message); process.exit(1); });`;
      const env = { ...process.env,
        MUADDIB_ARCHIVE_DIR: path.join(work, 'archive'), MUADDIB_DATA_DIR: path.join(work, 'data'),
        MUADDIB_TARBALL_CACHE_DIR: path.join(work, 'cache'), MUADDIB_SCAN_LEDGER_FILE: path.join(work, 'ledger.jsonl'),
        MUADDIB_EVAL_SAMPLE_RATE: '0', MUADDIB_SANDBOX_SCORE_THRESHOLD: '40', MUADDIB_NO_REGISTRY_FETCH: '1',
        MUADDIB_SCAN_WORKER_PATH: workerPath };
      delete env.MUADDIB_MONITOR_SANDBOX;
      const out = spawnSync(process.execPath, ['-e', driver, path.join(work, 'fixture.tgz')], { encoding: 'utf8', env, timeout: 90000 });
      assert(out.status === 0, `scanPackage must finish: ${out.stdout.slice(-400)} ${out.stderr.slice(-400)}`);
      return out.stdout;
    } finally {
      fs.rmSync(work, { recursive: true, force: true });
    }
  };

  test('SANDBOX-ROUTE: scanPackage, PyPI T1b: N/A line and counter, never "no Docker", not deferred', () => {
    const out = scan('py-route', 'pypi', true);
    assert(out.includes('SUSPECT T1b:'), 'must exercise T1b: ' + out.slice(-400));
    assert(/SANDBOX N\/A \(pypi/.test(out) && !/no Docker/.test(out), out.slice(-600));
    assert(out.includes('ARCHIVED pypi'), out.slice(-600));
    assert(out.includes('DEFERRED []') && out.includes('"na":1') && !out.includes('SANDBOX RAN'), out.slice(-400));
  });

  test('SANDBOX-ROUTE: scanPackage, npm T1b with the sandbox unavailable: deferred, never skipped', () => {
    const out = scan('npm-route', 'npm', false);
    assert(out.includes('SUSPECT T1b:'), 'must exercise T1b: ' + out.slice(-400));
    assert(!/SKIPPED|no Docker/.test(out) && /SANDBOX DEFERRED \(T1b, sandbox unavailable/.test(out), out.slice(-600));
    assert(out.includes('ARCHIVED npm'), out.slice(-600));
    assert(out.includes('DEFERRED ["npm-route"]') && out.includes('"deferred":1'), out.slice(-400));
  });
}

module.exports = { runSandboxRouteTests };
