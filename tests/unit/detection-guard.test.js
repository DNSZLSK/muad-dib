'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { spawn, spawnSync } = require('child_process');
const https = require('https');
const { test, asyncTest, assert, cleanupTemp, skipTest } = require('../test-utils');
const { needsGuard, compare, statusOf } = require('../../scripts/detection-guard/compare');
const { install } = require('../../scripts/detection-guard/registry-replay');
const { scanOne } = require('../../scripts/detection-guard/worker');
const { versionsOf, merge } = require('../../scripts/detection-guard/corpus');
const { guard } = require('../../scripts/detection-guard/index');

const ROOT = path.join(__dirname, '..', '..');
const DAY = 864e5;
const row = (k, score, suspect = true, more = {}) => ({ k, score, suspect, types: [], ...more });
const items = (...keys) => keys.map(k => ({ k, rules: [] }));

// An invented package that adds a dependency created two days before the alert.
function recording(created = '2026-01-08T00:00:00.000Z') {
  const url = 'https://registry.npmjs.org/';
  return {
    date: '2026-01-10T00:00:00.000Z',
    responses: {
      [url + 'guard-fixture-parent']: { status: 200, body: {
        time: { '1.0.0': '2025-01-01T00:00:00.000Z', '1.0.1': '2026-01-09T00:00:00.000Z' },
        versions: { '1.0.0': { dependencies: {} }, '1.0.1': { dependencies: { 'guard-fixture-child': '1.0.0' } } } } },
      [url + 'guard-fixture-child']: { status: 200, body: { time: { created } } }
    }
  };
}

// Fields of getPackageMetadata; null = unknown at recording time.
const META = { created_at: '2025-01-01T00:00:00.000Z', weekly_downloads: 120 };
const urls = r => r.missing.filter(m => m.startsWith('http'));

async function scanFixture(rec) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-guard-'));
  try {
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'guard-fixture-parent', version: '1.0.1',
      dependencies: { 'guard-fixture-child': '1.0.0' } }));
    return await scanOne(ROOT, { k: 'guard-fixture-parent@1.0.1', name: 'guard-fixture-parent', version: '1.0.1', ecosystem: 'npm' }, dir, rec);
  } finally { cleanupTemp(dir); }
}

const CANARY = 'c850';
// Runs the real command on a temporary corpus. Only git, the scan and GitHub are replaced.
// scans: one function per scan, (key, commit) => row, or an exit code (results complete, then that code).
async function command({ keys = ['a@1', 'z@1'], argv = [], files = ['src/x.js'], scans, sendStatus = 0, dirtyGuard = '', dir: kept, protectedKeys }) {
  const dir = kept || fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-guard-'));
  const calls = { scans: [], sent: [], dir };
  const ids = { HEAD: 'head000', 'origin/master': 'base000', [CANARY]: CANARY, [CANARY + '^']: 'c849' };
  const log = console.log;
  try {
    fs.writeFileSync(path.join(dir, 'iocs-compact.json'), '{}');
    fs.mkdirSync(path.join(dir, 'registry'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'registry', 'r.json'), '{}');
    fs.writeFileSync(path.join(dir, 'corpus.json'), JSON.stringify({ until: 'x', entries: keys.map(k => ({ k, ids: ['MAL-1'], rules: [], sha256: k,
      ...(k.startsWith('r') ? { registry: 'r.json', supposed: ['dep'] } : {}) })) }));
    if (protectedKeys) fs.writeFileSync(path.join(dir, 'protected.json'), JSON.stringify(protectedKeys));
    console.log = () => {};
    calls.code = await guard(['--no-update', ...argv], {
      cfg: { dir, archives: dir }, canary: CANARY,
      git: (cmd, ...a) => {
        if (cmd === 'rev-parse') { const [c, p] = a[0].replace('^{commit}', '').split(':'); return p ? c + '/' + p : ids[c] || c; }
        if (cmd === 'merge-base') return 'base000';
        if (cmd === 'diff') return a.includes('--') ? dirtyGuard : files.join('\n');
        return '';
      },
      scan: job => {
        const plan = scans[calls.scans.length];
        calls.scans.push(job.runs.map(r => r.items.map(i => i.k)));
        const stopped = typeof plan !== 'function', rowOf = stopped ? good : plan;
        for (const r of job.runs) fs.writeFileSync(r.out, r.items.map(i => rowOf(i.k, path.basename(r.tar, '.tar'))).filter(Boolean).map(x => JSON.stringify(x) + '\n').join(''));
        return stopped ? plan : 0;
      },
      gh: args => { calls.sent.push(args.join(' ')); return { status: sendStatus, stderr: 'refused' }; }
    });
  } catch (err) { calls.error = err.message; } finally { console.log = log; if (!kept) cleanupTemp(dir); }
  return calls;
}
const good = k => row(k, 50);
const lostOnHead = (k, commit) => (k === 'a@1' && commit === 'head000' ? row(k, 0, false) : row(k, 50));

const sleep = ms => new Promise(r => setTimeout(r, ms));
async function until(check, ms = 15000) {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(50)) if (check()) return true;
  return check();
}
// Every process, whatever its parent, that was started with this home directory.
const processesOf = home => fs.readdirSync('/proc').filter(p => /^\d+$/.test(p)).filter(p => {
  try { return fs.readFileSync('/proc/' + p + '/environ', 'utf8').includes(home); } catch { return false; }
}).map(p => { try { return p + ' ' + fs.readFileSync('/proc/' + p + '/cmdline', 'utf8').replace(/\0/g, ' ').trim(); } catch { return p; } });

// Runs the real runner and workers on an invented scanner that leaves a process behind, then
// ends as `after` says. `act(runner)` happens once that process is there.
async function runnerCase({ after, limitMs, act }) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-guard-run-'));
  const file = (name, text) => { fs.mkdirSync(path.dirname(path.join(home, name)), { recursive: true }); fs.writeFileSync(path.join(home, name), text); return path.join(home, name); };
  try {
    file('code/src/monitor/classify.js', 'exports.isSuspectClassification = () => ({ suspect: true, tier: 1 });');
    file('code/src/index.js', `exports.run = async () => {
      require('child_process').spawn('sleep', ['600'], { stdio: 'ignore' });
      require('fs').writeFileSync(${JSON.stringify(path.join(home, 'started'))}, '');
      await new Promise(r => setTimeout(r, 500));
      ${after}
      return { summary: { riskScore: 50 }, threats: [] };
    };`);
    file('pack/package/package.json', '{}');
    const tar = path.join(home, 'code.tar'), archive = path.join(home, 'a.tgz'), out = path.join(home, 'out.jsonl'), lock = path.join(home, 'lock');
    spawnSync('tar', ['-cf', tar, '-C', path.join(home, 'code'), 'src']);
    spawnSync('tar', ['-czf', archive, '-C', path.join(home, 'pack'), 'package']);
    fs.mkdirSync(path.join(home, '.cache', 'muaddib-detection-guard', 'deps', 'node_modules'), { recursive: true });
    const sha256 = crypto.createHash('sha256').update(fs.readFileSync(archive)).digest('hex');
    const job = file('job.json', JSON.stringify({ lock, workers: 1, limitMs, iocs: file('iocs.json', '{}'),
      runs: [{ tar, out, lockHash: 'deps', items: [{ k: 'a@1', name: 'a', version: '1', ecosystem: 'npm', sha256, archive }] }] }));
    const runner = spawn(process.execPath, [path.join(ROOT, 'scripts', 'detection-guard', 'runner.js'), job], { stdio: 'ignore', env: { PATH: process.env.PATH, HOME: home } });
    const ended = new Promise(r => runner.on('exit', (code, signal) => r(signal || code)));
    assert(await until(() => fs.existsSync(path.join(home, 'started'))), 'the scan never started');
    // Without this the test would pass because it cannot see the processes.
    assert(processesOf(home).some(p => p.includes('sleep 600')), 'the process left behind is not visible: ' + processesOf(home));
    if (act) act(runner);
    const end = await Promise.race([ended, sleep(20000).then(() => 'still running')]);
    await until(() => !processesOf(home).length, 3000);
    const left = processesOf(home);
    return { end, left, rows: fs.existsSync(out) ? fs.readFileSync(out, 'utf8') : '', locked: fs.existsSync(lock),
      work: fs.readdirSync(home).filter(f => f.startsWith('detection-guard-')) };
  } finally {
    for (const p of processesOf(home)) try { process.kill(Number(p.split(' ')[0]), 'SIGKILL'); } catch {}
    cleanupTemp(home);
  }
}

async function runDetectionGuardTests() {
  console.log('\n=== DETECTION GUARD TESTS ===\n');

  test('GUARD: runs for code that can change a score, not for docs, tests or deployment', () => {
    for (const f of ['src/scoring.js', 'bin/muaddib.js', 'package.json', 'package-lock.json']) {
      assert(needsGuard(['README.md', f]), f + ' must start the guard');
    }
    for (const f of ['scripts/detection-guard/compare.js', '.github/workflows/detection-guard.yml']) assert(needsGuard([f]), f + ' must start the guard');
    assert(!needsGuard(['scripts/other.js', '.github/workflows/scan.yml', 'README.md', 'tests/unit/a.test.js', 'deploy/x.sh', 'vscode-extension/package.json', 'docs/src/a.md']), 'not needed here');
  });

  test('GUARD: one lost detection blocks and is named', () => {
    const r = compare({ items: items('a@1', 'b@1', 'c@1'), base: [row('a@1', 50), row('b@1', 40), row('c@1', 30)],
      head: [row('a@1', 50), row('b@1', 40, false), row('c@1', 19)] });
    assert(r.lost.map(x => x.k).join() === 'b@1,c@1', 'lost: ' + JSON.stringify(r.lost));
    const s = statusOf(r);
    assert(s.state === 'failure' && s.description.includes('2 lost'), JSON.stringify(s));
  });

  test('GUARD: equal or better results pass', () => {
    const r = compare({ items: items('a@1', 'b@1'), base: [row('a@1', 20), row('b@1', 6)], head: [row('a@1', 20), row('b@1', 60)] });
    assert(statusOf(r).state === 'success' && r.protected === 2, JSON.stringify(r));
  });

  test('GUARD: a large score drop is shown and does not block', () => {
    const r = compare({ items: items('a@1', 'b@1'), base: [row('a@1', 90), row('b@1', 40)], head: [row('a@1', 45), row('b@1', 35)] });
    assert(r.drops.map(x => x.k).join() === 'a@1', JSON.stringify(r.drops));
    assert(statusOf(r).state === 'success', 'a drop alone passes');
  });

  test('GUARD: an unscanned version or an unrecorded registry answer blocks', () => {
    // z@1 stays detected: the verdict must not rely on an empty corpus.
    const z = row('z@1', 50), base = [row('a@1', 50), z];
    for (const head of [[], [{ k: 'a@1', error: 'crash' }], [row('a@1', 50, true, { missing: ['https://registry.npmjs.org/x'] })]]) {
      const s = statusOf(compare({ items: items('a@1', 'z@1'), base, head: [...head, z] }));
      assert(s.state === 'failure', 'must block: ' + JSON.stringify(head));
    }
    assert(statusOf(compare({ items: items('a@1', 'z@1'), base: [z], head: [row('a@1', 50), z] })).state === 'failure', 'reference missing');
    assert(statusOf(compare({ items: [], base: [], head: [] })).state === 'failure', 'empty corpus');
  });

  test('GUARD: only a registry request added by the change blocks', () => {
    const asks = (...m) => [row('a@1', 50, true, { missing: m })];
    const same = compare({ items: items('a@1'), base: asks('u1'), head: asks('u1') });
    assert(statusOf(same).state === 'success' && same.missingBefore.length === 1, 'same request on both sides: ' + JSON.stringify(same));
    const more = compare({ items: items('a@1'), base: asks('u1'), head: asks('u1', 'u2') });
    assert(statusOf(more).state === 'failure' && more.missing[0].urls.join() === 'u2', 'new request: ' + JSON.stringify(more));
  });

  test('GUARD: versions not protected are listed with a reason, and past protections are remembered', () => {
    const list = [{ k: 'a@1', rules: ['trusted_new_unknown_dependency'] }, { k: 'b@1', rules: ['x_rule'] }, { k: 'c@1', rules: [] }];
    const low = list.map(i => row(i.k, 3, false));
    const r = compare({ items: list, base: low, head: low, known: ['c@1'] });
    assert(r.unprotected.length === 3 && /registry/.test(r.unprotected[0].reason) && /x_rule/.test(r.unprotected[1].reason), JSON.stringify(r.unprotected));
    assert(r.lostBefore.join() === 'c@1', 'lost before this change: ' + r.lostBefore);
    assert(statusOf(r).state === 'failure', 'nothing protected: never green');
  });

  await asyncTest('GUARD: registry answers are replayed at the date of the alert, unknown requests are recorded', async () => {
    const original = https.get;
    const replay = install(recording(), Date.now());
    try {
      const body = await (await fetch('https://registry.npmjs.org/guard-fixture-child')).json();
      const age = (Date.now() - Date.parse(body.time.created)) / DAY;
      assert(age > 1.9 && age < 2.1, 'age ' + age);
      const viaGet = await new Promise((resolve, reject) => https.get('https://registry.npmjs.org/guard-fixture-child', {}, res => {
        let s = '';
        res.on('data', c => { s += c; });
        res.on('end', () => resolve(res.statusCode + s));
      }).on('error', reject));
      assert(viaGet.startsWith('200{'), viaGet);
      let failed = false;
      try { await fetch('https://api.npmjs.org/downloads/point/last-week/guard-fixture-parent'); } catch { failed = true; }
      assert(failed && replay.missing.length === 1 && replay.missing[0].includes('downloads'), 'missing: ' + replay.missing);
    } finally { replay.restore(); }
    assert(https.get === original, 'network functions restored');
  });

  test('GUARD: a metadata field that was not recorded is reported', () => {
    const replay = install({ ...recording(), meta: META });
    try {
      assert(replay.meta.weekly_downloads === 120 && replay.missing.length === 0, 'recorded field');
      assert(replay.meta.another_field === undefined && replay.missing.join() === 'metadata field another_field', replay.missing.join());
    } finally { replay.restore(); }
  });

  await asyncTest('GUARD: a fresh dependency added by an ordinary package stays detected', async () => {
    const r = await scanFixture({ ...recording(), meta: META });
    assert(!r.error && urls(r).length === 0, JSON.stringify(r));
    assert(r.suspect && r.score >= 20 && r.types.includes('trusted_new_unknown_dependency'), JSON.stringify(r));
  });

  await asyncTest('GUARD: the same package with an established dependency is not suspect', async () => {
    const r = await scanFixture(recording('2020-01-01T00:00:00.000Z'));
    assert(!r.error && !r.suspect && r.score < 20, JSON.stringify(r));
  });

  await asyncTest('GUARD CLI: a scan error blocks and is scanned again by the next run', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-guard-'));
    try {
      const first = await command({ dir, scans: [k => (k === 'a@1' ? { k, error: 'crash' } : row(k, 50))] });
      assert(first.code === 1, 'a scan error blocks: ' + JSON.stringify(first));
      const next = await command({ dir, scans: [good] });
      assert(next.code === 0 && JSON.stringify(next.scans) === '[[["a@1"],["a@1"]]]', 'only the error is scanned again: ' + JSON.stringify(next));
      const last = await command({ dir, scans: [] });
      assert(last.code === 0 && last.scans.length === 0, 'then nothing: ' + JSON.stringify(last));
    } finally { cleanupTemp(dir); }
  });

  test('GUARD CLI: a lock already held stops the run and is left in place', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-guard-'));
    try {
      const lock = path.join(dir, 'lock'), job = path.join(dir, 'job.json');
      fs.writeFileSync(lock, 'session=other\n');
      fs.writeFileSync(job, JSON.stringify({ lock, workers: 1, runs: [] }));
      const r = spawnSync(process.execPath, [path.join(ROOT, 'scripts', 'detection-guard', 'runner.js'), job], { encoding: 'utf8' });
      assert(r.status === 75 && r.stderr.includes('session=other'), r.status + r.stderr);
      assert(fs.readFileSync(lock, 'utf8') === 'session=other\n', 'the lock of another run stays');
    } finally { cleanupTemp(dir); }
  });

  await asyncTest('GUARD CLI: a scan that was stopped, busy or partial never gives a pass', async () => {
    for (const status of [75, 130, null]) {
      const r = await command({ argv: ['--send'], scans: [status] });
      assert(r.error && r.code === undefined && r.sent.length === 0, status + ': ' + JSON.stringify(r));
    }
    const partial = await command({ argv: ['--send'], scans: [k => (k === 'a@1' ? null : row(k, 50))] });
    assert(partial.code === 1 && partial.sent[0].includes('state=failure'), JSON.stringify(partial));
  });

  await asyncTest('GUARD CLI: the verdict goes to the exact commit, a refused sending is an error', async () => {
    const r = await command({ argv: ['--send'], scans: [good] });
    assert(r.code === 0 && r.sent.length === 1 && r.sent[0].includes('/statuses/head000 ') && r.sent[0].includes('state=success')
      && r.sent[0].includes('context=detection-guard'), JSON.stringify(r));
    const refused = await command({ argv: ['--send'], scans: [good], sendStatus: 1 });
    assert(refused.code === undefined && /not sent/.test(refused.error), JSON.stringify(refused));
    const silent = await command({ scans: [good] });
    assert(silent.code === 0 && silent.sent.length === 0, 'nothing is sent without --send');
    const docs = await command({ argv: ['--send'], files: ['README.md'], scans: [] });
    assert(docs.code === 0 && docs.scans.length === 0 && docs.sent[0].includes('Not needed'), JSON.stringify(docs));
  });

  await asyncTest('GUARD CLI: a loss is scanned a second time before it blocks', async () => {
    const lost = await command({ argv: ['--send'], scans: [lostOnHead, lostOnHead] });
    assert(lost.code === 1 && JSON.stringify(lost.scans[1]) === '[["a@1"],["a@1"]]' && lost.sent[0].includes('1 lost'), JSON.stringify(lost));
    const unstable = await command({ scans: [lostOnHead, good] });
    assert(unstable.code === 0 && unstable.scans.length === 2, 'not confirmed: ' + JSON.stringify(unstable));
    const stopped = await command({ scans: [lostOnHead, 130] });
    assert(stopped.error && stopped.code === undefined, 'second scan stopped: ' + JSON.stringify(stopped));
  });

  await asyncTest('GUARD CLI: a change of the guard must still catch a known regression', async () => {
    const files = ['scripts/detection-guard/compare.js'], keys = ['r@1', 'z@1'];
    const catches = (k, commit) => (k === 'r@1' && commit === CANARY ? row(k, 0, false) : row(k, 50));
    const ok = await command({ files, keys, scans: [catches, catches] });
    assert(ok.code === 0 && JSON.stringify(ok.scans[1]) === '[["r@1"],["r@1"]]', 'recorded versions only: ' + JSON.stringify(ok));
    const blind = await command({ files, keys, argv: ['--send'], scans: [good, good] });
    assert(blind.code === 1 && blind.sent[0].includes('known regression'), JSON.stringify(blind));
    const less = await command({ files, keys, scans: [(k, c) => (k === 'z@1' ? row(k, 0, false) : catches(k, c)), catches], protectedKeys: ['z@1'] });
    assert(less.code === 1, 'a version protected before must stay protected: ' + JSON.stringify(less));
  });

  await asyncTest('GUARD CLI: no verdict is sent by a guard that differs from the commit', async () => {
    const r = await command({ argv: ['--send'], scans: [good], dirtyGuard: 'scripts/detection-guard/compare.js' });
    assert(/differs/.test(r.error) && r.sent.length === 0 && r.scans.length === 0, JSON.stringify(r));
  });

  test('GUARD: the corpus takes exact versions from public advisories, and only a withdrawn one leaves', () => {
    const adv = { id: 'MAL-1', affected: [{ package: { ecosystem: 'npm', name: 'p' }, versions: ['1.0.0'] },
      { package: { ecosystem: 'npm', name: 'all' }, ranges: [{ events: [{ introduced: '0' }] }] }] };
    assert(versionsOf(adv).join() === 'p@1.0.0', versionsOf(adv).join());
    const one = merge([], [{ k: 'p@1.0.0', id: 'MAL-1' }], []);
    assert(one.length === 1 && !one[0].withdrawn, JSON.stringify(one));
    assert(merge(one, [], []).length === 1, 'a version never leaves on its own');
    assert(merge(one, [], ['MAL-1'])[0].withdrawn === true, 'its only advisory is withdrawn');
    const two = merge(one, [{ k: 'p@1.0.0', id: 'MAL-2' }], ['MAL-1']);
    assert(two.length === 1 && !two[0].withdrawn, 'another advisory still stands');
    const out = merge(one, [], ['MAL-1']);
    assert(!merge(out, [{ k: 'p@1.0.0', id: 'MAL-1' }], [])[0].withdrawn, 'a restored advisory brings it back');
  });

  // The guard also runs older versions of the code, which may keep a result by path.
  test('GUARD WORKER: one directory per package, removed after its scan', () => {
    if (process.platform === 'win32') skipTest('the worker runs on Linux');
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-guard-dir-'));
    const file = (name, text) => { fs.mkdirSync(path.dirname(path.join(home, name)), { recursive: true }); fs.writeFileSync(path.join(home, name), text); return path.join(home, name); };
    try {
      file('code/src/monitor/classify.js', 'exports.isSuspectClassification = () => ({ suspect: false, tier: null });');
      file('code/src/index.js', 'exports.run = async dir => ({ summary: { riskScore: 0 }, threats: [{ type: dir }] });');
      file('pack/package/package.json', '{}');
      fs.mkdirSync(path.join(home, 'tmp'));
      spawnSync('tar', ['-czf', 'a.tgz', '-C', 'pack', 'package'], { cwd: home });
      const archive = path.join(home, 'a.tgz'), out = path.join(home, 'out.jsonl');
      const sha256 = crypto.createHash('sha256').update(fs.readFileSync(archive)).digest('hex');
      const job = file('job.json', JSON.stringify({ items: ['a@1', 'b@1'].map(k => ({ k, name: k[0], version: '1', ecosystem: 'npm', sha256, archive })) }));
      spawnSync(process.execPath, [path.join(ROOT, 'scripts', 'detection-guard', 'worker.js'), path.join(home, 'code'), job, out, path.join(home, 'tmp'), '0'], { cwd: home });
      const rows = fs.readFileSync(out, 'utf8').trim().split('\n').map(l => JSON.parse(l));
      const dirs = rows.map(r => r.types && r.types[0]);
      assert(dirs.length === 2 && dirs[0] && dirs[1] && dirs[0] !== dirs[1], 'directories: ' + JSON.stringify(rows));
      const left = fs.readdirSync(path.join(home, 'tmp')).filter(f => !f.startsWith('claim-'));
      assert(!left.length, 'left behind: ' + left);
    } finally { cleanupTemp(home); }
  });

  // The workers need Linux with user namespaces, like the guard itself.
  const runnable = process.platform === 'linux' && spawnSync('unshare', ['-rn', 'true']).status === 0;
  const HANG = 'for (;;) {}';
  for (const [name, options, expected] of [
    ['a normal end', { after: '' }, r => r.end === 0 && r.rows.includes('"score":50') && !r.locked && !r.work.length],
    ['Ctrl+C', { after: HANG, act: p => p.kill('SIGINT') }, r => r.end === 130 && !r.locked && !r.work.length],
    ['a time limit', { after: HANG, limitMs: 1500 }, r => r.end === 0 && !r.rows && !r.locked && !r.work.length],
    ['a worker crash', { after: 'process.abort();' }, r => r.end === 0 && !r.rows && !r.locked && !r.work.length],
    // Nothing can be cleaned by a killed runner: its lock stays and refuses the next run.
    ['a killed runner', { after: HANG, act: p => p.kill('SIGKILL') }, r => r.end === 'SIGKILL' && r.locked]
  ]) {
    await asyncTest('GUARD RUNNER: no process left after ' + name, async () => {
      if (!runnable) skipTest('needs Linux user namespaces');
      const r = await runnerCase(options);
      assert(!r.left.length, 'still there: ' + r.left.join(' | '));
      assert(expected(r), JSON.stringify(r));
    });
  }
}

module.exports = { runDetectionGuardTests };
