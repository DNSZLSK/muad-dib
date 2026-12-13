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
