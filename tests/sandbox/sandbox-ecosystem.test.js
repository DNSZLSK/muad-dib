'use strict';
// A package of another ecosystem never runs in the sandbox: the runner installs `name@version`
// from the npm registry, so a PyPI package was replaced by the npm package of the same name and
// version (a clean verdict on another package), or by nothing (an inconclusive run on a slot).
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync, execFileSync } = require('child_process');
const { test, assert } = require('../test-utils');

function runSandboxEcosystemTests() {
  console.log('\n=== SANDBOX ECOSYSTEM TESTS ===\n');
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-sandbox-eco-'));
  const src = (rel) => JSON.stringify(path.resolve(__dirname, '../../src', rel));
  try {
    test('SANDBOX-ECO: only npm packages are eligible for the sandbox', () => {
      const { isSandboxEcosystem } = require('../../src/monitor/sandbox-eligibility.js');
      assert(isSandboxEcosystem('npm') === true, 'npm is eligible');
      for (const e of ['pypi', 'PyPI', '', undefined, null, 'npm ']) {
        assert(isSandboxEcosystem(e) === false, `${JSON.stringify(e)} is not eligible`);
      }
    });

    // Deferred queue, in a child process (data directories are read at module load).
    const deferred = (ecosystem, how) => {
      const driver = `
        const d = require(${src('monitor/deferred-sandbox.js')});
        d._setRunSandboxForTest(async (n, o) => { console.log('RUN ' + n + '@' + o.version); return { score: 0, severity: 'CLEAN', findings: [] }; });
        const item = { name: 'twin-pkg', version: '1.0.0', tier: '1a', riskScore: 60, tarballUrl: 'https://r/x.tgz',
          enqueuedAt: Date.now(), staticResult: { threats: [], summary: {} }, npmRegistryMeta: null, retries: 0 };
        if (${JSON.stringify(ecosystem)} !== null) item.ecosystem = ${JSON.stringify(ecosystem)};
        if (${JSON.stringify(how)} === 'restored') d.getDeferredQueue().push(item); // as read back from disk
        else console.log('ENQUEUED ' + d.enqueueDeferred(item));
        console.log('QUEUE ' + d.getDeferredQueue().length);
        d.processDeferredItem({}).then(() => { console.log('AFTER ' + d.getDeferredQueue().length); process.exit(0); },
          (e) => { console.log('FAIL ' + e.message); process.exit(1); });`;
      const env = { ...process.env, MUADDIB_DATA_DIR: path.join(base, `d-${ecosystem}-${how}`), MUADDIB_ARCHIVE_DIR: path.join(base, 'arch') };
      const out = spawnSync(process.execPath, ['-e', driver], { encoding: 'utf8', env, timeout: 60000 });
      assert(out.status === 0, `child failed: ${out.stdout} ${out.stderr}`);
      return out.stdout;
    };

    test('SANDBOX-ECO: a PyPI package is not queued for the deferred sandbox', () => {
      const out = deferred('pypi', 'enqueue');
      assert(out.includes('ENQUEUED false') && out.includes('QUEUE 0'), 'pypi must be refused at enqueue: ' + out);
      assert(!out.includes('RUN '), 'runSandbox must not be called: ' + out);
    });

    test('SANDBOX-ECO: a PyPI package read back from the persisted queue is dropped, not run', () => {
      const out = deferred('pypi', 'restored');
      assert(!out.includes('RUN '), 'runSandbox must not be called for a restored pypi item: ' + out);
      assert(out.includes('AFTER 0'), 'the item must leave the queue: ' + out);
    });

    test('SANDBOX-ECO: npm items, and items without ecosystem (older queue files), still run', () => {
      for (const [eco, how] of [['npm', 'enqueue'], [null, 'restored']]) {
        const out = deferred(eco, how);
        assert(out.includes('RUN twin-pkg@1.0.0'), `${eco || 'no ecosystem'} must run: ${out}`);
      }
    });

    // scanPackage: real queue classification with a deterministic worker result.
    for (const [ecosystem, tier] of [['pypi', '1a'], ['pypi', '1b'], ['npm', '1a'], ['npm', '1b']]) {
      test(`SANDBOX-ECO: scanPackage ${ecosystem} T${tier} ${ecosystem === 'npm' ? 'reaches' : 'never reaches'} the sandbox`, () => {
        const work = path.join(base, `scan-${ecosystem}-${tier}`);
        fs.mkdirSync(path.join(work, 'package'), { recursive: true });
        fs.writeFileSync(path.join(work, 'package', 'package.json'), '{"name":"twin-pkg","version":"1.0.0"}');
        if (ecosystem === 'pypi') fs.writeFileSync(path.join(work, 'package', 'PKG-INFO'), `Name: twin-pkg\nVersion: 1.0.0\n`);
        fs.writeFileSync(path.join(work, 'package', 'index.js'), 'module.exports = 1;\n');
        execFileSync('tar', ['czf', 'fixture.tgz', 'package'], { cwd: work });
        const threats = tier === '1a'
          ? [{ type: 'reverse_shell', severity: 'CRITICAL', file: 'index.js', message: 'fixture' }]
          : [{ type: 'prototype_pollution', severity: 'HIGH', file: 'index.js', message: 'fixture' }];
        const data = { threats, summary: { total: 1, critical: tier === '1a' ? 1 : 0, high: tier === '1b' ? 1 : 0, medium: 0, low: 0, riskScore: tier === '1a' ? 80 : 45 } };
        const workerPath = path.join(work, 'scan-worker.cjs');
        fs.writeFileSync(workerPath, `require('worker_threads').parentPort.postMessage({type:'result',data:${JSON.stringify(data)}});`);
        const driver = `
          const fs = require('fs'), path = require('path');
          require(${src('monitor/tarball-archive.js')}).archiveSuspectTarball = async () => false;
          const sb = require(${src('sandbox/index.js')});
          sb.tryAcquireSandboxSlot = () => true;
          sb.runSandbox = async (n, o) => { console.log('RUN ' + n + '@' + o.version); return { score: 0, severity: 'CLEAN', findings: [], raw_report: null, suspicious: false }; };
          const state = require(${src('monitor/state.js')});
          const queue = require(${src('monitor/queue.js')});
          const cache = state.tarballCachePath(state.tarballCacheKey('twin-pkg', '1.0.0', ${JSON.stringify(ecosystem)}));
          fs.mkdirSync(path.dirname(cache), { recursive: true });
          fs.copyFileSync(process.argv[1], cache);
          const integrity = 'sha256-' + require('crypto').createHash('sha256').update(fs.readFileSync(cache)).digest('base64');
          const stats = { scanned: 0, clean: 0, suspect: 0, errors: 0, suspectByTier: { t1: 0, t1a: 0, t1b: 0, t2: 0, t3: 0 },
            errorsByType: { too_large: 0, tar_failed: 0, archive_failed: 0, unsupported_format: 0, http_error: 0, timeout: 0, static_timeout: 0, other: 0 },
            totalTimeMs: 0, mlFiltered: 0, lastReportTime: Date.now() };
          queue.scanPackage('twin-pkg', '1.0.0', ${JSON.stringify(ecosystem)}, 'http://127.0.0.1:1/twin-pkg-1.0.0.tgz', { integrity }, stats, [], new Set(), new Map(), [], true)
            .then(() => { console.log('QUEUE ' + JSON.stringify(require(${src('monitor/deferred-sandbox.js')}).getDeferredQueue().map(i => i.name))); process.exit(0); },
              (e) => { console.log('FAIL ' + e.message); process.exit(1); });`;
        const env = { ...process.env,
          MUADDIB_ARCHIVE_DIR: path.join(work, 'archive'), MUADDIB_DATA_DIR: path.join(work, 'data'),
          MUADDIB_TARBALL_CACHE_DIR: path.join(work, 'cache'), MUADDIB_SCAN_LEDGER_FILE: path.join(work, 'ledger.jsonl'),
          MUADDIB_EVAL_SAMPLE_RATE: '0', MUADDIB_SANDBOX_SCORE_THRESHOLD: '40', MUADDIB_NO_REGISTRY_FETCH: '1',
          MUADDIB_SCAN_WORKER_PATH: workerPath };
        delete env.MUADDIB_MONITOR_SANDBOX;
        const out = spawnSync(process.execPath, ['-e', driver, path.join(work, 'fixture.tgz')], { encoding: 'utf8', env, timeout: 90000 });
        assert(out.status === 0, `scanPackage must finish: ${out.stdout} ${out.stderr}`);
        assert(out.stdout.includes(`SUSPECT T${tier}:`), `must exercise T${tier}: ${out.stdout.slice(-600)}`);
        const ran = out.stdout.includes('RUN twin-pkg@1.0.0');
        const queued = out.stdout.includes('QUEUE ["twin-pkg"]');
        if (ecosystem === 'npm') {
          assert(tier === '1a' ? queued : ran, `npm T${tier} must reach the sandbox (ran=${ran}, queued=${queued})`);
        } else {
          assert(!ran && !queued, `pypi must never reach the sandbox (ran=${ran}, queued=${queued}): ${out.stdout.slice(-600)}`);
        }
      });
    }
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
}

module.exports = { runSandboxEcosystemTests };
