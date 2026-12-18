'use strict';
const path = require('path');
const { spawnSync } = require('child_process');
const { test, assert, skipTest } = require('../test-utils');

function runTestHarnessTests() {
  for (const async of [false, true]) {
    for (const outcome of ['pass', 'fail', 'skip']) {
      test(`HARNESS: ${async ? 'async' : 'sync'} ${outcome} has exactly one counter`, () => {
        const driver = `
          const h = require(${JSON.stringify(path.resolve(__dirname, '../test-utils.js'))});
          (async () => {
            const body = () => {
              if (${JSON.stringify(outcome)} === 'skip') h.skipTest('fixture unavailable');
              h.assert(${JSON.stringify(outcome)} !== 'fail', 'expected assertion failure');
            };
            if (${async}) await h.asyncTest('fixture', async () => body());
            else h.test('fixture', body);
            console.log('COUNTERS ' + JSON.stringify(h.getCounters()));
          })().catch(e => { console.error(e); process.exitCode = 1; });`;
        const child = spawnSync(process.execPath, ['-e', driver], { encoding: 'utf8', timeout: 10000 });
        assert(child.status === 0, `child failed: ${child.error || ''} ${child.stderr}`);
        const line = child.stdout.split('\n').find(l => l.startsWith('COUNTERS '));
        assert(line, child.stdout);
        const c = JSON.parse(line.slice(9));
        assert(c.passed === Number(outcome === 'pass') && c.failed === Number(outcome === 'fail') && c.skipped === Number(outcome === 'skip'),
          `expected only ${outcome}, got ${JSON.stringify(c)}`);
        if (outcome === 'skip') {
          assert(child.stdout.includes('[SKIP] fixture: fixture unavailable'), 'skip reason must be visible');
          assert(!child.stdout.includes('[PASS] fixture'), 'a skipped test must not print PASS');
        }
      });
    }
  }
  // The run must reach its tally. A module under test (src/monitor.js) installs an
  // unhandledRejection handler that only logs: without runMain, a suite throwing between
  // tests or an event loop emptied before the end left the process with exit code 0.
  const utils = JSON.stringify(path.resolve(__dirname, '../test-utils.js'));
  for (const [label, body, wantCode, wantText] of [
    ['a suite that throws between tests', "h.test('first', () => {}); throw new Error('suite broke');", 1, 'Test run aborted'],
    ['an event loop emptied before the tally', 'await new Promise(() => {});', 1, 'ended before its results'],
    ['a complete run with failures', 'return 1;', 1, ''],
    ['a complete run without failures', 'return 0;', 0, '']
  ]) {
    test(`HARNESS: runMain exits ${wantCode} on ${label}`, () => {
      const driver = `
        const h = require(${utils});
        process.on('unhandledRejection', (r) => console.error('[MONITOR] Unhandled rejection:', r.message));
        h.runMain(async () => { ${body} console.log('AFTER'); });`;
      const child = spawnSync(process.execPath, ['-e', driver], { encoding: 'utf8', timeout: 10000 });
      assert(child.status === wantCode, `expected exit ${wantCode}, got ${child.status}: ${child.stderr}`);
      if (wantText) assert(child.stderr.includes(wantText), `expected "${wantText}" in stderr, got: ${child.stderr}`);
      if (wantCode === 1 && wantText) assert(!child.stdout.includes('AFTER'), 'nothing may run after the failure');
    });
  }

  // CI guard on the test log: the job fails without a RESULTS line or under the floor.
  const checker = path.resolve(__dirname, '../../scripts/ci/check-test-results.js');
  for (const [label, log, wantCode, wantText] of [
    ['a log without RESULTS', '[PASS] a\n[PASS] b\n[MONITOR] Unhandled rejection: boom\n', 1, 'no RESULTS line'],
    ['passed under the floor', 'RESULTS: 4999 passed, 0 failed, 3 skipped (12.0s)\n', 1, 'under the floor'],
    ['a failed test', 'RESULTS: 5470 passed, 1 failed, 3 skipped (12.0s)\n', 1, '1 failed'],
    ['a complete run', '[PASS] a\nRESULTS: 5470 passed, 0 failed, 35 skipped (175.3s)\n', 0, '5470 passed']
  ]) {
    test(`HARNESS: check-test-results exits ${wantCode} on ${label}`, () => {
      const fs = require('fs');
      const os = require('os');
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-results-'));
      try {
        const file = path.join(dir, 'test-output.log');
        fs.writeFileSync(file, log);
        const env = { ...process.env, MUADDIB_MIN_PASSED: '5000' };
        const child = spawnSync(process.execPath, [checker, file], { encoding: 'utf8', timeout: 10000, env });
        assert(child.status === wantCode, `expected exit ${wantCode}, got ${child.status}: ${child.stdout}${child.stderr}`);
        assert((child.stdout + child.stderr).includes(wantText), `expected "${wantText}", got: ${child.stdout}${child.stderr}`);
      } finally { fs.rmSync(dir, { recursive: true, force: true }); }
    });
  }

  for (const [file, run] of [['refresh-sandbox-image', 'runRefreshSandboxImageTests'], ['runsc-log-cleanup', 'runRunscLogCleanupTests']]) {
    test(`HARNESS: ${file} skips without bash instead of throwing`, () => {
      // PATH without bash: the suite takes its "tools unavailable" branch.
      const driver = `
        const h = require(${utils});
        Promise.resolve(require(${JSON.stringify(path.resolve(__dirname, file + '.test.js'))})[${JSON.stringify(run)}]())
          .then(() => console.log('COUNTERS ' + JSON.stringify(h.getCounters())), (e) => { console.error('THREW ' + e.message); process.exitCode = 1; });`;
      const env = {};
      for (const [k, v] of Object.entries(process.env)) if (!/^path$/i.test(k)) env[k] = v;
      env.PATH = path.dirname(process.execPath);
      const child = spawnSync(process.execPath, ['-e', driver], { encoding: 'utf8', timeout: 20000, env });
      assert(child.status === 0, `suite threw: ${child.stderr}`);
      const line = child.stdout.split('\n').find(l => l.startsWith('COUNTERS '));
      assert(line, child.stdout);
      const c = JSON.parse(line.slice(9));
      assert(c.skipped >= 1 && c.failed === 0, `expected a skip and no failure, got ${JSON.stringify(c)}`);
    });
  }

  for (const [file, run] of [
    ['scanned-tarball', 'runScannedTarballTests'],
    ['removed-version', 'runRemovedVersionTests']
  ]) {
    for (const code of ['EPERM', 'EIO']) {
      test(`HARNESS: ${file} symlink ${code} is ${code === 'EPERM' ? 'skipped' : 'failed'}`, () => {
        if (file === 'removed-version' && spawnSync('bash', ['-c', 'command -v node'], { encoding: 'utf8' }).status !== 0) skipTest('bash or node unavailable');
        const driver = `
          const fs = require('fs');
          const h = require(${JSON.stringify(path.resolve(__dirname, '../test-utils.js'))});
          const original = h.test;
          h.test = (name, fn) => { if (name.includes('symbolic link')) original(name, fn); };
          fs.symlinkSync = () => { const e = new Error('forced link failure'); e.code = ${JSON.stringify(code)}; throw e; };
          require(${JSON.stringify(path.resolve(__dirname, '../sandbox', file + '.test.js'))})[${JSON.stringify(run)}]();
          console.log('COUNTERS ' + JSON.stringify(h.getCounters()));`;
        const child = spawnSync(process.execPath, ['-e', driver], { encoding: 'utf8', timeout: 10000 });
        assert(child.status === 0, `child failed: ${child.error || ''} ${child.stderr}`);
        const line = child.stdout.split('\n').find(l => l.startsWith('COUNTERS '));
        assert(line, child.stdout);
        const c = JSON.parse(line.slice(9));
        assert(c.passed === 0 && c.failed === Number(code === 'EIO') && c.skipped === Number(code === 'EPERM'),
          `expected one ${code === 'EPERM' ? 'skip' : 'failure'} and no pass, got ${JSON.stringify(c)}`);
      });
    }
  }
}

module.exports = { runTestHarnessTests };
