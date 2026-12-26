'use strict';

require('../isolate');
const fs = require('fs');
const path = require('path');
const os = require('os');
const https = require('https');
const { EventEmitter } = require('events');
const { computeGroupScore, calculateRiskScore } = require('../../src/scoring.js');
const { isSuspectClassification } = require('../../src/monitor/classify.js');
const { test, asyncTest, assert, cleanupTemp, runScanDirect } = require('../test-utils');
const {
  scanTrustedDepDiff,
  checkDepDiff,
  checkTrustedDepDiff,
  TRUSTED_DEP_AGE_THRESHOLD_MS
} = require('../../src/scanner/trusted-dep-diff.js');

async function scanWithRegistry(downloads, created) {
  const original = https.get;
  const offline = process.env.MUADDIB_NO_REGISTRY_FETCH;
  const log = console.log;
  const messages = [];
  let requests = 0;
  try {
    delete process.env.MUADDIB_NO_REGISTRY_FETCH;
    console.log = message => messages.push(message);
    https.get = (url, opts, callback) => {
      requests++;
      const req = new EventEmitter();
      setImmediate(() => {
        const parent = url.endsWith('/fixture-parent');
        if (!parent && created === null) return req.emit('error', new Error('timeout'));
        const res = new EventEmitter();
        res.statusCode = 200;
        callback(res);
        res.emit('data', Buffer.from(JSON.stringify(parent ? {
          time: { '1.0.0': '2025-01-01', '1.0.1': '2025-01-02' },
          versions: { '1.0.0': {}, '1.0.1': { dependencies: { child: '*' } } }
        } : { time: { created } })));
        res.emit('end');
      });
      return req;
    };
    const findings = await scanTrustedDepDiff('.', {
      monitorMode: true, name: 'fixture-parent', version: '1.0.1',
      npmRegistryMeta: { weekly_downloads: downloads }
    });
    return { findings, requests, messages };
  } finally {
    console.log = log;
    https.get = original;
    if (offline === undefined) delete process.env.MUADDIB_NO_REGISTRY_FETCH;
    else process.env.MUADDIB_NO_REGISTRY_FETCH = offline;
  }
}

async function runTrustedDepDiffTests() {
  console.log('\n=== TRUSTED DEP DIFF SCANNER TESTS ===\n');

  // --- Constants + API surface ---

  test('TRUSTED-DEP-DIFF: TRUSTED_DEP_AGE_THRESHOLD_MS is 7 days', () => {
    assert(TRUSTED_DEP_AGE_THRESHOLD_MS === 7 * 24 * 60 * 60 * 1000,
      `Should be 7 days in ms, got ${TRUSTED_DEP_AGE_THRESHOLD_MS}`);
  });

  test('TRUSTED-DEP-DIFF: checkTrustedDepDiff is an alias of checkDepDiff', () => {
    assert(checkTrustedDepDiff === checkDepDiff,
      'checkTrustedDepDiff should be the exact same function as checkDepDiff (alias)');
  });

  // --- Phase 2 of the per-worker 429-storm fix: registry I/O now goes through the
  // shared http-limiter. Placed FIRST among the async tests so no sibling asyncTest
  // (all fire-and-forget after this awaited call) holds a slot concurrently while we
  // sample the semaphore. Proves the slot is released in `finally` even when the
  // registry call rejects (404 / network error) — i.e. no semaphore leak. ---
  await asyncTest('TRUSTED-DEP-DIFF: releases the shared registry slot on 404 (no leak)', async () => {
    const lim = require('../../src/shared/http-limiter.js');
    const before = lim.getActiveSemaphore().active;
    const findings = await checkDepDiff('__muaddib_test_pkg_does_not_exist__', '0.0.1');
    assert(Array.isArray(findings) && findings.length === 0, 'returns [] on 404');
    assert(lim.getActiveSemaphore().active === before,
      `registry slot must be released in finally (no leak): active=${lim.getActiveSemaphore().active} != baseline=${before}`);
  });

  // --- Gate (FN cases) — opt-in matters ---

  await asyncTest('TRUSTED-DEP-DIFF: returns [] without opt-in flag', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-tdd-'));
    fs.writeFileSync(path.join(tmpDir, 'package.json'),
      JSON.stringify({ name: 'lodash', version: '4.17.21' }));
    try {
      const findings = await scanTrustedDepDiff(tmpDir, {});
      assert(Array.isArray(findings), 'Should return an array');
      assert(findings.length === 0,
        `Without trustedDepDiff/monitorMode flag, scanner must short-circuit. Got ${findings.length} findings.`);
    } finally {
      cleanupTemp(tmpDir);
    }
  });

  await asyncTest('TRUSTED-DEP-DIFF: returns [] for non-npm ecosystem even when opt-in', async () => {
    const findings = await scanTrustedDepDiff('.', {
      monitorMode: true,
      ecosystem: 'pypi',
      name: 'requests',
      version: '2.31.0'
    });
    assert(findings.length === 0,
      'PyPI ecosystem must short-circuit — this scanner is npm-only by design');
  });

  await asyncTest('TRUSTED-DEP-DIFF: returns [] when package.json is missing and no name/version override', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-tdd-empty-'));
    try {
      const findings = await scanTrustedDepDiff(tmpDir, { trustedDepDiff: true });
      assert(findings.length === 0,
        'Missing package.json with no name/version override should return []');
    } finally {
      cleanupTemp(tmpDir);
    }
  });

  await asyncTest('TRUSTED-DEP-DIFF: returns [] when package.json is malformed', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-tdd-bad-'));
    fs.writeFileSync(path.join(tmpDir, 'package.json'), '{ not valid json');
    try {
      const findings = await scanTrustedDepDiff(tmpDir, { trustedDepDiff: true });
      assert(findings.length === 0,
        'Malformed package.json should be caught and return [] gracefully');
    } finally {
      cleanupTemp(tmpDir);
    }
  });

  await asyncTest('TRUSTED-DEP-DIFF: returns [] when name or version cannot be resolved', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-tdd-nameless-'));
    fs.writeFileSync(path.join(tmpDir, 'package.json'),
      JSON.stringify({ description: 'no name no version' }));
    try {
      const findings = await scanTrustedDepDiff(tmpDir, { trustedDepDiff: true });
      assert(findings.length === 0,
        'Missing name/version without overrides should return []');
    } finally {
      cleanupTemp(tmpDir);
    }
  });

  // --- Graceful failure (FN cases) — registry unreachable ---

  await asyncTest('TRUSTED-DEP-DIFF: returns [] gracefully on registry 404 / network error', async () => {
    // The nonexistent name returns HTTP 404 from npm; the function must catch and return []
    const findings = await checkDepDiff('__muaddib_nonexistent_test_pkg_xyz__', '1.0.0');
    assert(Array.isArray(findings), 'Should return an array');
    assert(findings.length === 0,
      `On registry 404, the function must catch and return []. Got ${findings.length} findings.`);
  });

  // --- Positive case (TP) — name/version override path activates registry I/O ---
  // NOTE: this test exercises the I/O path but does not assert a finding shape
  // (that requires registry-state mocking, out of scope for this PR — the
  // finding shape itself is identical to the pre-refactor function and is
  // already covered by tests/integration/monitor.test.js #checkTrustedDepDiff*).

  await asyncTest('TRUSTED-DEP-DIFF: without network only a scan that opted in is incomplete, never a CLI scan', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-tdd-offline-'));
    const real = https.get, offline = process.env.MUADDIB_NO_REGISTRY_FETCH, log = console.log;
    let asked = 0;
    const scan = options => runScanDirect(dir, options)
      .then(r => ({ asked, score: r.summary.riskScore, gaps: r.analysis.incomplete.filter(e => e.component === 'scanTrustedDepDiff').map(e => e.reason).join() }));
    try {
      fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'fixture-parent', version: '1.0.1', dependencies: { child: '*' } }));
      https.get = () => { asked++; const req = new EventEmitter(); req.destroy = () => {}; setImmediate(() => req.emit('error', new Error('offline'))); return req; };
      delete process.env.MUADDIB_NO_REGISTRY_FETCH;
      console.log = () => {};
      const cli = await scan({}), monitor = await scan({ trustedDepDiff: true });
      assert(cli.asked === 0 && cli.gaps === '', 'CLI scan: ' + JSON.stringify(cli));
      assert(monitor.asked === 1 && monitor.gaps === 'registry-error' && monitor.score === cli.score, 'opted in: ' + JSON.stringify([cli, monitor]));
    } finally {
      https.get = real; console.log = log;
      if (offline !== undefined) process.env.MUADDIB_NO_REGISTRY_FETCH = offline;
      cleanupTemp(dir);
    }
  });

  await asyncTest('TRUSTED-DEP-DIFF: opt-in + name/version override triggers checkDepDiff path', async () => {
    // muaddib_test_ scope is reserved; npm always returns 404. The scanner must
    // not crash, must return [], and must NOT pre-empt itself before reaching
    // checkDepDiff (we test that by passing override values — no package.json
    // needed).
    const findings = await scanTrustedDepDiff('/tmp/does_not_matter_path', {
      trustedDepDiff: true,
      ecosystem: 'npm',
      name: '__muaddib_test_pkg_does_not_exist__',
      version: '0.0.1'
    });
    assert(Array.isArray(findings),
      'With opt-in + overrides, scanner must invoke checkDepDiff and return [] on 404');
    assert(findings.length === 0,
      `Nonexistent override package must return [] gracefully. Got ${findings.length}.`);
  });

  await asyncTest('TRUSTED: a fresh dependency is reported whatever the downloads of the parent', async () => {
    for (const n of [undefined, null, NaN, 0, 233, 50000, 50001]) {
      const { findings, messages } = await scanWithRegistry(n, new Date().toISOString());
      assert(findings.length === 1 && findings[0].rule_id === 'MUADDIB-TRUSTED-001'
        && findings[0].severity === 'CRITICAL', 'downloads=' + n + ': ' + JSON.stringify(findings));
      const summary = calculateRiskScore(findings);
      assert(isSuspectClassification({ threats: findings, summary }).suspect, 'suspect for downloads=' + n);
      assert(!messages.some(m => m.includes('trusted_check_skipped')), 'never skipped');
    }
  });

  await asyncTest('TRUSTED: an established or undated dependency stays context, whatever the downloads', async () => {
    for (const n of [undefined, 0, 50001]) {
      for (const [date, id] of [['2020-01-01', 'MUADDIB-TRUSTED-002'], [null, 'MUADDIB-TRUSTED-003']]) {
        const { findings } = await scanWithRegistry(n, date);
        assert(findings.length === 1 && findings[0].rule_id === id && findings[0].severity === 'MEDIUM',
          n + ' ' + date + ': ' + JSON.stringify(findings));
      }
    }
  });

  test('TRUSTED: unknown age is registered outside high-confidence types', () => {
    const type = 'trusted_dependency_age_unknown';
    const rule = require('../../src/rules').getRule(type);
    assert(rule.id === 'MUADDIB-TRUSTED-003' && rule.confidence === 'low', 'context rule');
    assert(!require('../../src/monitor/classify').HIGH_CONFIDENCE_MALICE_TYPES.has(type), 'no HC');
  });

  await asyncTest('TRUSTED: age_inconnu on network failure or invalid date', async () => {
    for (const date of [null, undefined, 'invalid', '2999-01-01']) {
      const { findings: [t] } = await scanWithRegistry(50001, date);
      assert(t?.type === 'trusted_dependency_age_unknown' && t.reason === 'age_inconnu'
        && t.confidence === 'low' && t.severity === 'MEDIUM', JSON.stringify(t));
    }
  });

  test('TRUSTED: scanner confidence reaches both scoring paths', () => {
    const prev = process.env.MUADDIB_DECAY;
    try {
      for (const mode of ['0', '1']) {
        process.env.MUADDIB_DECAY = mode;
        const t = { type: 'trusted_new_unknown_dependency', file: 'package.json', severity: 'CRITICAL' };
        assert(computeGroupScore([t]) === 25, 'rule default');
        assert(computeGroupScore([{ ...t, confidence: 'low' }]) === 15, 'scanner override mode=' + mode);
      }
    } finally {
      if (prev === undefined) delete process.env.MUADDIB_DECAY;
      else process.env.MUADDIB_DECAY = prev;
    }
  });

  await asyncTest('TRUSTED: isolated context stays below alert and outside the critical floor', async () => {
    for (const date of [null, '2020-01-01']) {
      const { findings: threats } = await scanWithRegistry(50001, date);
      const summary = calculateRiskScore(threats);
      assert(threats.length === 1 && summary.riskScore < 20 &&
        !isSuspectClassification({ threats, summary }).suspect, 'isolated context ' + date);
    }
  });

  await asyncTest('TRUSTED: verified fresh dependency keeps critical floor', async () => {
    const { findings } = await scanWithRegistry(50001, new Date().toISOString());
    assert(findings[0]?.rule_id === 'MUADDIB-TRUSTED-001' && calculateRiskScore(findings).packageScore === 50,
      'expected 50 for verified fresh dependency');
  });
}

module.exports = { runTrustedDepDiffTests };
