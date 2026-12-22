'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync, execFileSync } = require('child_process');
const { test, asyncTest, assert } = require('../test-utils');

// The escalation queue (src/monitor/escalation.js): packages whose ordinary sandbox run ran out of
// memory or disk run again in the escalation profile, every planned time offset. Only a run that
// runs out again counts against the requeues; a busy launcher never does.
function item(overrides = {}) {
  return {
    name: overrides.name || 'heavy-pkg', version: overrides.version || '1.0.0', ecosystem: 'npm',
    tier: overrides.tier || '1a', riskScore: overrides.riskScore ?? 40, staticResult: { threats: [], summary: {} },
    plannedRuns: overrides.plannedRuns ?? 3, cause: overrides.cause || '137', enqueuedAt: overrides.enqueuedAt
  };
}
const escalated = (plannedRuns = 3, cause = '137') => ({ score: -1, severity: 'INCONCLUSIVE', inconclusive: true, findings: [], escalate: { cause, plannedRuns } });
const busyError = () => Object.assign(new Error('Sandbox launcher busy, run not started'), { code: 'LAUNCHER_BUSY' });
const exhausted = (cause = '137') => ({ score: -1, severity: 'INCONCLUSIVE', inconclusive: true, findings: [], resourceLimited: cause, all_runs: [{ run: 1, score: -1 }] });

async function quiet(fn) {
  const lines = [];
  const log = console.log, err = console.error;
  console.log = (...a) => lines.push(a.join(' '));
  console.error = (...a) => lines.push(a.join(' '));
  try { await fn(lines); } finally { console.log = log; console.error = err; }
  return lines;
}

async function runEscalationTests() {
  console.log('\n=== ESCALATION QUEUE TESTS ===\n');
  const e = require('../../src/monitor/escalation.js');
  const d = require('../../src/monitor/deferred-sandbox.js');

  await asyncTest('ESCALATION: a completed escalation runs the planned offsets in the escalation profile, then the follow-up', async () => {
    e._resetEscalationQueue();
    const calls = [], sent = [];
    d._setFollowUpDepsForTest({ sendWebhook: async () => { sent.push(1); }, persistAlert: () => {} });
    const url = process.env.MUADDIB_WEBHOOK_URL;
    process.env.MUADDIB_WEBHOOK_URL = 'https://example.invalid/hook';
    try {
      e._setRunSandboxForTest((name, o) => { calls.push(o); return Promise.resolve({ score: 60, severity: 'HIGH', findings: [{ type: 'canary_exfiltration' }], all_runs: [{}, {}, {}] }); });
      assert(e.escalateIfNeeded(escalated(3), item()) === true, 'queued');
      const lines = await quiet(() => e.processEscalationItem({}));
      assert(calls.length === 1 && calls[0].profile === 'escalation' && calls[0].maxRuns === 3 && calls[0].version === '1.0.0', JSON.stringify(calls[0]));
      assert(calls[0].signal && calls[0].skipSemaphore === true, 'signal and own slot');
      assert(sent.length === 1 && lines.some(l => /\[ESCALATION\] FOLLOW-UP WEBHOOK: heavy-pkg@1\.0\.0/.test(l)), lines.join(' | '));
      assert(e.getEscalationQueue().length === 0, 'done');
    } finally {
      if (url === undefined) delete process.env.MUADDIB_WEBHOOK_URL; else process.env.MUADDIB_WEBHOOK_URL = url;
      d._setFollowUpDepsForTest(null); e._setRunSandboxForTest(null); e._resetEscalationQueue();
    }
  });

  await asyncTest('ESCALATION: a run that runs out again is requeued twice at most, then stays INCONCLUSIVE', async () => {
    e._resetEscalationQueue();
    let runs = 0;
    try {
      e._setRunSandboxForTest(() => { runs++; return Promise.resolve(exhausted(runs === 2 ? 'ENOSPC' : '137')); });
      e.escalateIfNeeded(escalated(), item());
      const lines = await quiet(async () => { for (let i = 0; i < 6; i++) await e.processEscalationItem({}); });
      assert(runs === 3, 'three attempts (two requeues), got ' + runs);
      assert(e.getEscalationQueue().length === 0, 'dropped after the requeues');
      assert(lines.some(l => /\[ESCALATION\] EXHAUSTED: heavy-pkg@1\.0\.0 .*INCONCLUSIVE/.test(l)), lines.join(' | '));
      assert(!lines.some(l => /\[ESCALATION\] CLEAN:/.test(l)), 'never CLEAN');
    } finally { e._setRunSandboxForTest(null); e._resetEscalationQueue(); }
  });

  // A busy launcher (CAPACITY, CLIENTS, ENVELOPE_BUSY: LAUNCHER_BUSY after the client retries) is
  // not a failure of the package: requeued without counting, bounded by the 24 h lifetime.
  await asyncTest('ESCALATION: busy refusals requeue without counting, then a run out of resources still gets its requeues', async () => {
    e._resetEscalationQueue();
    let calls = 0;
    try {
      e._setRunSandboxForTest(() => { calls++; return calls <= 10 ? Promise.reject(busyError()) : Promise.resolve(exhausted()); });
      e.escalateIfNeeded(escalated(), item());
      await quiet(async () => { for (let i = 0; i < 10; i++) await e.processEscalationItem({}); });
      const q = e.getEscalationQueue();
      assert(q.length === 1 && q[0].retries === 0, 'still queued, no requeue counted: ' + JSON.stringify(q.map(x => x.retries)));
      await quiet(async () => { for (let i = 0; i < 5; i++) await e.processEscalationItem({}); });
      assert(calls === 13, 'ten busy answers, then three attempts: ' + calls);
    } finally { e._setRunSandboxForTest(null); e._resetEscalationQueue(); }
  });

  // Killed by the slice limit (all the sandboxes together), not by its own 1024 MiB limit: not a
  // failure of the package, requeued without counting like a busy refusal. The slice's own
  // out-of-memory count (memory.events.local) is read before and after the escalation run.
  const oomReader = (values) => { let i = 0; return () => values[Math.min(i++, values.length - 1)]; };
  await asyncTest('ESCALATION: out of memory while the slice reached its limit requeues without counting', async () => {
    e._resetEscalationQueue();
    let calls = 0;
    try {
      e._setRunSandboxForTest(() => { calls++; return Promise.resolve(exhausted('137')); });
      e._setEnvelopeOomReaderForTest(oomReader([4, 5, 5, 6, 6, 7]));
      e.escalateIfNeeded(escalated(), item());
      const lines = await quiet(async () => { for (let i = 0; i < 3; i++) await e.processEscalationItem({}); });
      const q = e.getEscalationQueue();
      assert(calls === 3 && q.length === 1 && q[0].retries === 0, 'requeued, not counted: ' + calls + ' ' + JSON.stringify(q.map(x => x.retries)));
      assert(lines.some(l => /\[ESCALATION\] ENVELOPE OOM: heavy-pkg@1\.0\.0 .*not counted/.test(l)), lines.join(' | '));
      assert(!lines.some(l => /EXHAUSTED/.test(l)), 'never exhausted by the slice');
    } finally { e._setRunSandboxForTest(null); e._setEnvelopeOomReaderForTest(null); e._resetEscalationQueue(); }
  });

  await asyncTest('ESCALATION: out of memory at its own limit (slice count unchanged) counts', async () => {
    e._resetEscalationQueue();
    try {
      e._setRunSandboxForTest(() => Promise.resolve(exhausted('137')));
      e._setEnvelopeOomReaderForTest(oomReader([4]));
      e.escalateIfNeeded(escalated(), item());
      await quiet(() => e.processEscalationItem({}));
      assert(e.getEscalationQueue()[0].retries === 1, 'counted');
    } finally { e._setRunSandboxForTest(null); e._setEnvelopeOomReaderForTest(null); e._resetEscalationQueue(); }
  });

  await asyncTest('ESCALATION: out of memory with the slice count unreadable counts, and says so', async () => {
    e._resetEscalationQueue();
    try {
      e._setRunSandboxForTest(() => Promise.resolve(exhausted('137')));
      e._setEnvelopeOomReaderForTest(oomReader([4, null]));
      e.escalateIfNeeded(escalated(), item());
      const lines = await quiet(() => e.processEscalationItem({}));
      assert(e.getEscalationQueue()[0].retries === 1, 'counted');
      assert(lines.some(l => /slice out-of-memory count unreadable/.test(l)), lines.join(' | '));
    } finally { e._setRunSandboxForTest(null); e._setEnvelopeOomReaderForTest(null); e._resetEscalationQueue(); }
  });

  await asyncTest('ESCALATION: out of disk counts even when the slice reached its limit', async () => {
    e._resetEscalationQueue();
    try {
      e._setRunSandboxForTest(() => Promise.resolve(exhausted('ENOSPC')));
      e._setEnvelopeOomReaderForTest(oomReader([4, 5]));
      e.escalateIfNeeded(escalated(), item());
      await quiet(() => e.processEscalationItem({}));
      assert(e.getEscalationQueue()[0].retries === 1, 'counted');
    } finally { e._setRunSandboxForTest(null); e._setEnvelopeOomReaderForTest(null); e._resetEscalationQueue(); }
  });

  test('ESCALATION: the slice out-of-memory count is read from memory.events.local, null when absent', () => {
    const { envelopeOomCount, ENVELOPE_EVENTS } = require('../../src/sandbox/envelope.js');
    assert(ENVELOPE_EVENTS === '/sys/fs/cgroup/muaddib.slice/muaddib-sandbox.slice/memory.events.local', ENVELOPE_EVENTS);
    const events = 'low 0\nhigh 0\nmax 12\noom 3\noom_kill 0\noom_group_kill 0\n';
    assert(envelopeOomCount(() => events) === 3, 'oom line');
    assert(envelopeOomCount(() => 'low 0\noom_kill 2\n') === null, 'no oom line');
    assert(envelopeOomCount(() => { throw new Error('ENOENT'); }) === null, 'unreadable');
  });

  await asyncTest('ESCALATION: a package busy for more than 24 h leaves the queue (lifetime)', async () => {
    e._resetEscalationQueue();
    let calls = 0;
    try {
      e._setRunSandboxForTest(() => { calls++; return Promise.reject(busyError()); });
      e.escalateIfNeeded(escalated(), item());
      e.getEscalationQueue()[0].enqueuedAt = Date.now() - e.ESCALATION_TTL_MS - 1000;
      const lines = await quiet(() => e.processEscalationItem({}));
      assert(calls === 0 && e.getEscalationQueue().length === 0, 'expired, not run');
      assert(lines.some(l => /\[ESCALATION\] EXPIRED: heavy-pkg@1\.0\.0/.test(l)), lines.join(' | '));
    } finally { e._setRunSandboxForTest(null); e._resetEscalationQueue(); }
  });

  await asyncTest('ESCALATION: another error is final (INCONCLUSIVE), not requeued', async () => {
    e._resetEscalationQueue();
    let calls = 0;
    try {
      e._setRunSandboxForTest(() => { calls++; return Promise.reject(new Error('boom')); });
      e.escalateIfNeeded(escalated(), item());
      await quiet(async () => { for (let i = 0; i < 3; i++) await e.processEscalationItem({}); });
      assert(calls === 1 && e.getEscalationQueue().length === 0, 'calls ' + calls);
    } finally { e._setRunSandboxForTest(null); e._resetEscalationQueue(); }
  });

  // A restart during an escalation run: the item is off the queue but not done. The saved queue
  // holds it with its requeue count, so it runs again after the restart instead of being lost.
  await asyncTest('ESCALATION: an escalation in progress is saved and comes back after a restart', async () => {
    e._resetEscalationQueue();
    try { fs.unlinkSync(e.ESCALATION_STATE_FILE); } catch { /* absent */ }
    const log = console.log, err = console.error;
    console.log = () => {}; console.error = () => {};
    let release = null;
    let running = null;
    try {
      e._setRunSandboxForTest(() => new Promise((resolve) => { release = () => resolve(exhausted()); }));
      e.escalateIfNeeded(escalated(3), item());
      e.getEscalationQueue()[0].retries = 1;
      running = e.processEscalationItem({});
      await new Promise((r) => setImmediate(r));
      assert(e.getEscalationQueue().length === 0, 'taken off the queue while running');
      e.persistEscalationQueue();
      // Restart: the process memory is gone, the file stays.
      e._resetEscalationQueue();
      const restored = e.restoreEscalationQueue();
      const q = e.getEscalationQueue();
      assert(restored === 1 && q.length === 1 && q[0].name === 'heavy-pkg', 'restored ' + restored);
      assert(q[0].retries === 1 && q[0].plannedRuns === 3, 'requeues and planned runs kept: ' + JSON.stringify(q[0]));
    } finally {
      // End the simulated run (its deadline timer would keep the process alive).
      if (release) release();
      if (running) await running.catch(() => {});
      console.log = log; console.error = err;
      e._setRunSandboxForTest(null);
      try { fs.unlinkSync(e.ESCALATION_STATE_FILE); } catch { /* absent */ }
      e._resetEscalationQueue();
    }
  });

  test('ESCALATION: the queue is bounded (200) and holds a package once', () => {
    e._resetEscalationQueue();
    try {
      for (let i = 0; i < e.ESCALATION_QUEUE_MAX; i++) assert(e.escalateIfNeeded(escalated(), item({ name: 'p' + i })) === true, 'queued ' + i);
      assert(e.escalateIfNeeded(escalated(), item({ name: 'one-more' })) === false, 'over the bound');
      e._resetEscalationQueue();
      assert(e.escalateIfNeeded(escalated(), item()) && e.escalateIfNeeded(escalated(), item()) === false, 'duplicate refused');
      assert(e.getEscalationQueue().length === 1, 'once');
    } finally { e._resetEscalationQueue(); }
  });

  test('ESCALATION: only a result that asks for it is queued, with its planned runs', () => {
    e._resetEscalationQueue();
    try {
      assert(e.escalateIfNeeded({ score: -1, severity: 'INCONCLUSIVE', findings: [] }, item()) === false, 'no escalate flag');
      assert(e.escalateIfNeeded(null, item()) === false, 'no result');
      assert(e.escalateIfNeeded(escalated(1, 'ENOSPC'), item({ tier: '1b' })) === true, 'queued');
      const q = e.getEscalationQueue()[0];
      assert(q.plannedRuns === 1 && q.cause === 'ENOSPC' && q.retries === 0, JSON.stringify(q));
    } finally { e._resetEscalationQueue(); }
  });

  await asyncTest('ESCALATION: the deferred queue sends a run out of memory to the escalation queue', async () => {
    e._resetEscalationQueue(); d._resetDeferredQueue();
    try {
      d._setRunSandboxForTest(() => Promise.resolve({ ...escalated(3), all_runs: [{ run: 1, score: -1 }] }));
      d.enqueueDeferred({ name: 'def-heavy', version: '2.0.0', ecosystem: 'npm', tier: '1a', riskScore: 45, tarballUrl: 'https://r/x.tgz', enqueuedAt: Date.now(), staticResult: { threats: [], summary: {} }, npmRegistryMeta: null, retries: 0 });
      const lines = await quiet(() => d.processDeferredItem({}));
      const q = e.getEscalationQueue();
      assert(q.length === 1 && q[0].name === 'def-heavy' && q[0].plannedRuns === 3, JSON.stringify(q));
      assert(lines.some(l => /\[DEFERRED\] INCONCLUSIVE: def-heavy@2\.0\.0/.test(l)), 'the deferred result stays INCONCLUSIVE');
    } finally { d._setRunSandboxForTest(null); d._resetDeferredQueue(); e._resetEscalationQueue(); }
  });

  // The immediate paths of scanPackage (T1b, and the first publish of a new package with no
  // static finding): a sandbox result that asks for escalation queues the package. Child process:
  // real queue classification, deterministic scan worker and sandbox.
  const scanWithEscalation = (pkg, data, registryMeta) => {
    const work = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-escalation-'));
    const src = (rel) => JSON.stringify(path.resolve(__dirname, '../../src', rel));
    try {
      fs.mkdirSync(path.join(work, 'package'), { recursive: true });
      fs.writeFileSync(path.join(work, 'package', 'package.json'), JSON.stringify({ name: pkg, version: '1.0.0' }));
      fs.writeFileSync(path.join(work, 'package', 'index.js'), 'module.exports = 1;\n');
      execFileSync('tar', ['czf', 'fixture.tgz', 'package'], { cwd: work });
      const workerPath = path.join(work, 'scan-worker.cjs');
      fs.writeFileSync(workerPath, `require('worker_threads').parentPort.postMessage({type:'result',data:${JSON.stringify(data)}});`);
      const driver = `
        const fs = require('fs'), path = require('path');
        require(${src('monitor/tarball-archive.js')}).archiveSuspectTarball = async () => false;
        const sb = require(${src('sandbox/index.js')});
        sb.tryAcquireSandboxSlot = () => true;
        sb.runSandbox = async (n, o) => { console.log('SANDBOX maxRuns=' + o.maxRuns); return { score: -1, severity: 'INCONCLUSIVE', inconclusive: true, findings: [], raw_report: null, suspicious: false, all_runs: [{ run: 1, score: -1 }], escalate: { cause: '137', plannedRuns: o.maxRuns || 3 } }; };
        const state = require(${src('monitor/state.js')});
        const queue = require(${src('monitor/queue.js')});
        const cache = state.tarballCachePath(state.tarballCacheKey(${JSON.stringify(pkg)}, '1.0.0'));
        fs.mkdirSync(path.dirname(cache), { recursive: true });
        fs.copyFileSync(process.argv[1], cache);
        const integrity = 'sha256-' + require('crypto').createHash('sha256').update(fs.readFileSync(cache)).digest('base64');
        const stats = { scanned: 0, clean: 0, suspect: 0, errors: 0, suspectByTier: { t1: 0, t1a: 0, t1b: 0, t2: 0, t3: 0 },
          errorsByType: { too_large: 0, tar_failed: 0, archive_failed: 0, unsupported_format: 0, http_error: 0, timeout: 0, static_timeout: 0, other: 0 },
          totalTimeMs: 0, mlFiltered: 0, lastReportTime: Date.now() };
        queue.scanPackage(${JSON.stringify(pkg)}, '1.0.0', 'npm', 'http://127.0.0.1:1/x-1.0.0.tgz', { ...${JSON.stringify(registryMeta)}, integrity }, stats, [], new Set(), new Map(), [], true)
          .then(() => { console.log('ESCALATION ' + JSON.stringify(require(${src('monitor/escalation.js')}).getEscalationQueue().map(i => [i.name, i.plannedRuns, i.cause]))); process.exit(0); },
            (e) => { console.log('FAIL ' + e.message); process.exit(1); });`;
      const env = { ...process.env,
        MUADDIB_ARCHIVE_DIR: path.join(work, 'archive'), MUADDIB_DATA_DIR: path.join(work, 'data'),
        MUADDIB_TARBALL_CACHE_DIR: path.join(work, 'cache'), MUADDIB_SCAN_LEDGER_FILE: path.join(work, 'ledger.jsonl'),
        MUADDIB_EVAL_SAMPLE_RATE: '0', MUADDIB_SANDBOX_SCORE_THRESHOLD: '40', MUADDIB_NO_REGISTRY_FETCH: '1',
        MUADDIB_SCAN_WORKER_PATH: workerPath };
      delete env.MUADDIB_MONITOR_SANDBOX;
      delete env.MUADDIB_FIRST_PUBLISH_SANDBOX;
      const out = spawnSync(process.execPath, ['-e', driver, path.join(work, 'fixture.tgz')], { encoding: 'utf8', env, timeout: 90000 });
      assert(out.status === 0, `scanPackage must finish: ${out.stdout.slice(-400)} ${out.stderr.slice(-400)}`);
      return out.stdout;
    } finally {
      fs.rmSync(work, { recursive: true, force: true });
    }
  };

  test('ESCALATION: scanPackage T1b queues a package whose sandbox run ran out of memory', () => {
    const out = scanWithEscalation('heavy-scan', { threats: [{ type: 'prototype_pollution', severity: 'HIGH', file: 'index.js', message: 'fixture' }], summary: { total: 1, critical: 0, high: 1, medium: 0, low: 0, riskScore: 45 } }, {});
    assert(out.includes('SUSPECT T1b:'), 'must exercise T1b: ' + out.slice(-400));
    assert(out.includes('ESCALATION [["heavy-scan",1,"137"]]'), 'queued for escalation: ' + out.slice(-600));
  });

  // First publish of a package with no static finding (no registry metadata: high risk by default):
  // the sandbox runs every offset; out of memory, the package goes to the escalation queue.
  test('ESCALATION: scanPackage first publish queues a package whose sandbox run ran out of memory', () => {
    const out = scanWithEscalation('fp-heavy', { threats: [], summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0, riskScore: 0 } }, { _cacheTrigger: { reason: 'first_publish' } });
    assert(out.includes('FIRST-PUBLISH SANDBOX: fp-heavy@1.0.0'), 'must exercise the first publish sandbox: ' + out.slice(-600));
    assert(out.includes('SANDBOX maxRuns=undefined'), 'every planned offset: ' + out.slice(-400));
    assert(out.includes('ESCALATION [["fp-heavy",3,"137"]]'), 'queued for escalation: ' + out.slice(-600));
  });

  test('ESCALATION: the queue is saved and restored, expired items dropped', () => {
    e._resetEscalationQueue();
    try {
      e.escalateIfNeeded(escalated(), item({ name: 'kept' }));
      e.escalateIfNeeded(escalated(), item({ name: 'old' }));
      e.getEscalationQueue()[1].enqueuedAt = Date.now() - e.ESCALATION_TTL_MS - 1000;
      e.persistEscalationQueue();
      assert(fs.existsSync(e.ESCALATION_STATE_FILE), 'state file written');
      e._resetEscalationQueue();
      const n = e.restoreEscalationQueue();
      const q = e.getEscalationQueue();
      assert(n === 1 && q.length === 1 && q[0].name === 'kept', JSON.stringify(q.map(x => x.name)));
    } finally { e._resetEscalationQueue(); try { fs.unlinkSync(e.ESCALATION_STATE_FILE); } catch { /* absent */ } }
  });
}

module.exports = { runEscalationTests };
