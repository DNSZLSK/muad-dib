'use strict';
// A package without an entry point (a CLI with only a "bin", platform binaries...) loads
// nothing at the entry point step. Its bin is run instead (runner 3b bis); without a bin run,
// nothing executable was observed: a status of its own that no consumer reads as clean.
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { test, asyncTest, assert } = require('../test-utils');

const BIN_PICK = path.resolve(__dirname, '../../docker/bin-pick.js');
const INIT = pid => `[PRELOAD] INIT: Preload active. TIME_OFFSET=0ms (0.0h). PID=${pid} (t+0ms)\n`;

async function runEntryNoneTests() {
  console.log('\n=== SANDBOX ENTRY NONE TESTS ===\n');
  const sb = require('../../src/sandbox/index.js');
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-entry-none-'));
  const src = (rel) => JSON.stringify(path.resolve(__dirname, '../../src', rel));
  try {
    // ── bin choice (docker/bin-pick.js): reads files, runs no package code ──
    let n = 0;
    const pkg = (manifest, files = {}) => {
      const dir = path.join(base, 'p' + (n++));
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify(manifest));
      for (const [f, c] of Object.entries(files)) {
        fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true });
        fs.writeFileSync(path.join(dir, f), c);
      }
      return dir;
    };
    const pick = (dir, cwd) => {
      const r = spawnSync(process.execPath, [BIN_PICK], { encoding: 'utf8', cwd: cwd || base, env: { ...process.env, ENTRY_SPEC: dir }, timeout: 20000 });
      assert(r.status === 0, 'bin-pick must exit 0: ' + r.stderr);
      return r.stdout.trim();
    };

    test('SANDBOX-BIN: a .js bin is chosen, relative to the package directory', () => {
      assert(pick(pkg({ name: 'a', bin: 'bin/cli.js' }, { 'bin/cli.js': 'console.log(1)\n' })) === 'js bin/cli.js');
    });

    test('SANDBOX-BIN: among several bins, the one named like the package is chosen', () => {
      const dir = pkg({ name: '@s/tool', bin: { other: 'o.js', tool: 't.cjs' } }, { 'o.js': '', 't.cjs': '' });
      assert(pick(dir) === 'js t.cjs', 'got ' + pick(dir));
    });

    test('SANDBOX-BIN: a bin without extension and a node shebang is JS', () => {
      for (const shebang of ['#!/usr/bin/env node', '#!/usr/bin/node', '#!/usr/bin/env -S node --no-warnings', '#!/usr/bin/env node\r']) {
        const dir = pkg({ name: 'b', bin: { b: 'bin/b' } }, { 'bin/b': shebang + '\nconsole.log(1)\n' });
        assert(pick(dir) === 'js bin/b', `${JSON.stringify(shebang)} -> ${pick(dir)}`);
      }
    });

    test('SANDBOX-BIN: an ESM bin (type=module) is JS', () => {
      const dir = pkg({ name: 'm', type: 'module', bin: { m: './cli' } }, { cli: '#!/usr/bin/env node\nimport fs from "fs";\n' });
      assert(pick(dir) === 'js cli', 'got ' + pick(dir));
      assert(pick(pkg({ name: 'm2', type: 'module', bin: 'cli.mjs' }, { 'cli.mjs': 'export {}\n' })) === 'js cli.mjs');
    });

    test('SANDBOX-BIN: a shell script, a ts-node shebang or a .ts bin is not JS', () => {
      assert(pick(pkg({ name: 'c', bin: 'run' }, { run: '#!/bin/sh\necho hi\n' })) === 'not_js no_node_shebang');
      assert(pick(pkg({ name: 'd', bin: 'run' }, { run: '#!/usr/bin/env ts-node\n' })) === 'not_js no_node_shebang');
      assert(pick(pkg({ name: 'e', bin: 'run.ts' }, { 'run.ts': '#!/usr/bin/env node\n' })) === 'not_js extension');
    });

    test('SANDBOX-BIN: no bin, or a missing bin file', () => {
      assert(pick(pkg({ name: 'f' })) === 'none');
      assert(pick(pkg({ name: 'g', bin: 'nope.js' })) === 'not_js missing');
      assert(pick(path.join(base, 'not-installed')) === 'none');
    });

    test('SANDBOX-BIN: a bin outside the package or with unsafe characters is refused', () => {
      fs.writeFileSync(path.join(base, 'outside.js'), '');
      assert(pick(pkg({ name: 'h', bin: '../outside.js' })) === 'unsafe', 'path escape');
      assert(pick(pkg({ name: 'i', bin: "x'$(id).js" }, { "x'$(id).js": '' })) === 'unsafe', 'quote in the path');
      assert(pick(pkg({ name: 'j', bin: 'my cli.js' }, { 'my cli.js': '' })) === 'unsafe', 'space in the path');
    });

    test('SANDBOX-BIN: registry mode reads node_modules/<name> under the current directory', () => {
      const root = path.join(base, 'install');
      fs.mkdirSync(path.join(root, 'node_modules', '@s', 'cli', 'bin'), { recursive: true });
      fs.writeFileSync(path.join(root, 'node_modules', '@s', 'cli', 'package.json'), JSON.stringify({ name: '@s/cli', bin: { cli: 'bin/cli.js' } }));
      fs.writeFileSync(path.join(root, 'node_modules', '@s', 'cli', 'bin', 'cli.js'), '');
      assert(pick('@s/cli', root) === 'js bin/cli.js', 'got ' + pick('@s/cli', root));
    });

    // ── reading the markers (incompleteRunReasons) ──
    const reasons = (entry, preload = INIT(7), ctx = {}) =>
      sb.incompleteRunReasons({ exit_code: 0, entrypoint_output: entry, preload_log: preload, honey_status: 'ok' }, { honeyExpected: true, ...ctx });

    test('SANDBOX-BIN: no entry point and no bin run is "nothing executed", not a clean run', () => {
      for (const bin of ['[BIN] none', '[BIN] not_js', '[BIN] unsafe', '']) {
        const r = reasons(`[ENTRY_START] t=1\n[ENTRY_NONE] no_main\n${bin}\n`);
        assert(r && r.kinds.join() === 'nothing_executed', `${bin || 'no [BIN] line'} -> ${JSON.stringify(r && r.kinds)}`);
      }
    });

    test('SANDBOX-BIN: a bin that started with the preload makes the run usable', () => {
      const r = reasons('[ENTRY_START] t=1\n[ENTRY_NONE] no_main\n[BIN] js\n[BIN_START] t=2 pid=40\nUsage: cli\n[BIN_START] t=3 pid=41\n1.0.0\n', INIT(7) + INIT(40) + INIT(41));
      assert(r === null, 'got ' + JSON.stringify(r && r.kinds));
    });

    test('SANDBOX-BIN: a bin started without the preload is INCONCLUSIVE', () => {
      const r = reasons('[ENTRY_START] t=1\n[ENTRY_NONE] no_main\n[BIN] js\n[BIN_START] t=2 pid=40\n[BIN_START] t=3 pid=41\n', INIT(7) + INIT(40));
      assert(r && r.kinds.join() === 'preload_missing' && /41/.test(r.evidence), 'got ' + JSON.stringify(r));
    });

    test('SANDBOX-BIN: at an offset run the bin must see the shifted date', () => {
      const start = 1000000000000, off = 259200000;
      const shifted = start + off;
      const ok = reasons(`[ENTRY_START] t=${shifted}\n[ENTRY_NONE] no_main\n[BIN] js\n[BIN_START] t=${shifted + 5} pid=40\n`, INIT(7) + INIT(40), { timeOffset: off, runStartMs: start });
      assert(ok === null, 'shifted bin: got ' + JSON.stringify(ok && ok.kinds));
      const late = reasons(`[ENTRY_START] t=${shifted}\n[ENTRY_NONE] no_main\n[BIN] js\n[BIN_START] t=${start + 5} pid=40\n`, INIT(7) + INIT(40), { timeOffset: off, runStartMs: start });
      assert(late && late.kinds.join() === 'time_offset_missing', 'unshifted bin: got ' + JSON.stringify(late && late.kinds));
    });

    test('SANDBOX-BIN: an entry point error wins over an [ENTRY_NONE] line', () => {
      const r = reasons('[ENTRY_START] t=1\n[ENTRY_NONE] no_main\n[ENTRY_ERROR] MODULE_NOT_FOUND: x\n');
      assert(r && r.kinds.includes('entry_failed') && !r.kinds.includes('nothing_executed'), 'got ' + JSON.stringify(r && r.kinds));
    });

    test('SANDBOX-BIN: a package with an entry point is read as before', () => {
      assert(reasons('[ENTRY_START] t=1\n') === null, 'loaded entry point');
      const r = reasons('[ENTRY_START] t=1\n', '');
      assert(r && r.kinds.join() === 'preload_missing', 'no preload: ' + JSON.stringify(r && r.kinds));
    });

    // ── the verdict and its consumers ──
    // A run with score 0 is a clean run; with incompleteRunReasons, it is INCONCLUSIVE
    // (runSingleSandbox, "Prevent false CLEAN").
    const runOf = report => {
      const inc = sb.incompleteRunReasons(report, { honeyExpected: true });
      return inc ? sb.inconclusiveRunResult(inc, [], report) : { score: 0, severity: 'CLEAN', findings: [], raw_report: report, suspicious: false };
    };
    const noEntry = { exit_code: 0, entrypoint_output: '[ENTRY_START] t=1\n[ENTRY_NONE] no_main\n[BIN] none\n', preload_log: INIT(7), honey_status: 'ok' };
    const verdict = () => {
      const runs = [0, 1, 2].map(i => sb.runSummary(runOf(noEntry), i + 1, 'run', 0));
      const best = runs.every(r => r.score === -1) ? sb.allRunsInconclusiveResult(runs) : { score: 0, severity: 'CLEAN', findings: [] };
      best.all_runs = runs;
      return best;
    };

    test('SANDBOX-BIN: "nothing executed" is its own status, INCONCLUSIVE with score -1', () => {
      const v = verdict();
      assert(v.score === -1 && v.severity === 'INCONCLUSIVE' && v.inconclusive === true, JSON.stringify(v));
      assert(v.nothing_executed === true && v.all_runs.every(r => r.nothingExecuted), 'flagged nothing_executed: ' + JSON.stringify(v));
      assert(/nothing executable observed/.test(v.findings[0].detail), v.findings[0].detail);
    });

    test('SANDBOX-BIN: an entry point failure is not flagged "nothing executed"', () => {
      const r = runOf({ ...noEntry, entrypoint_output: '[ENTRY_START] t=1\n[ENTRY_ERROR] MODULE_NOT_FOUND: x\n' });
      assert(r.score === -1 && !r.nothing_executed, JSON.stringify(r));
    });

    test('SANDBOX-BIN: ML label - "nothing executed" never relabels the package unconfirmed', () => {
      const { classifySandboxOutcome } = require('../../src/monitor/queue.js');
      for (const staticScore of [5, 25, 45]) {
        const o = classifySandboxOutcome({ staticClean: false, sandboxResult: verdict(), hasHCThreats: false, isDormant: false, staticScore });
        assert(o === 'inconclusive_timeout', `static ${staticScore}: got ${o}`);
      }
    });

    await asyncTest('SANDBOX-BIN: webhook - no sandbox data and no "sandbox clean" suppression in the alert', async () => {
      const wh = require('../../src/monitor/webhook.js');
      const result = { threats: [{ type: 'obfuscation_detected', severity: 'MEDIUM', file: 'cli.js' }], summary: { riskScore: 12, total: 1, medium: 1 } };
      const data = wh.buildAlertData('cli', '1.0.0', 'npm', result, verdict());
      assert(data.sandbox === undefined, 'no sandbox block: ' + JSON.stringify(data.sandbox));
      // No webhook URL: nothing is sent, the suppression decision is only logged.
      const url = process.env.MUADDIB_WEBHOOK_URL;
      delete process.env.MUADDIB_WEBHOOK_URL;
      const logs = [];
      const orig = console.log;
      console.log = (...a) => { logs.push(a.join(' ')); };
      try {
        await wh.trySendWebhook('cli', '1.0.0', 'npm', result, verdict(), null, null);
      } finally {
        console.log = orig;
        if (url !== undefined) process.env.MUADDIB_WEBHOOK_URL = url;
      }
      assert(!logs.some(l => /sandbox clean|DORMANT SUSPECT/.test(l)), 'read as sandbox clean: ' + logs.join(' | '));
    });

    test('SANDBOX-BIN: deferred queue - "nothing executed" is logged INCONCLUSIVE, never CLEAN', () => {
      const driver = `
        const sb = require(${src('sandbox/index.js')});
        const report = ${JSON.stringify(noEntry)};
        const runOf = r => { const inc = sb.incompleteRunReasons(r, { honeyExpected: true }); return inc ? sb.inconclusiveRunResult(inc, [], r) : { score: 0, severity: 'CLEAN', findings: [] }; };
        const runs = [1, 2, 3].map(i => sb.runSummary(runOf(report), i, 'run', 0));
        const v = runs.every(r => r.score === -1) ? sb.allRunsInconclusiveResult(runs) : { score: 0, severity: 'CLEAN', findings: [] };
        const d = require(${src('monitor/deferred-sandbox.js')});
        d._setRunSandboxForTest(async () => v);
        d.getDeferredQueue().push({ name: 'cli', version: '1.0.0', ecosystem: 'npm', tier: '1a', riskScore: 45, tarballUrl: 'https://r/x.tgz',
          enqueuedAt: Date.now(), staticResult: { threats: [], summary: {} }, npmRegistryMeta: null, retries: 0 });
        d.processDeferredItem({}).then(() => process.exit(0), (e) => { console.log('FAIL ' + e.message); process.exit(1); });`;
      const env = { ...process.env, MUADDIB_DATA_DIR: path.join(base, 'deferred'), MUADDIB_ARCHIVE_DIR: path.join(base, 'arch') };
      const out = spawnSync(process.execPath, ['-e', driver], { encoding: 'utf8', env, timeout: 60000 });
      assert(out.status === 0, `child failed: ${out.stdout} ${out.stderr}`);
      assert(/\[DEFERRED\] INCONCLUSIVE: cli@1\.0\.0/.test(out.stdout), 'must be logged INCONCLUSIVE: ' + out.stdout);
      assert(!/\[DEFERRED\] CLEAN:|FOLLOW-UP/.test(out.stdout), 'never CLEAN, no follow-up: ' + out.stdout);
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
}

module.exports = { runEntryNoneTests };
