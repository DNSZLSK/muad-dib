'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { test, asyncTest } = require('../test-utils');
const { CLASSES, classifyCoverage, readArchive, readHistory, readLedger, runAudit } = require('../../scripts/coverage-audit.js');

const DAY = 864e5;
const PUBLISHED = Date.UTC(2026, 5, 10, 12);
const iso = ms => new Date(ms).toISOString();
const advisory = (name, more = {}) => ({ ecosystem: 'npm', name, versionRange: '= 1.0.0', published_at: iso(PUBLISHED), withdrawn: false, ...more });
const event = (name, more = {}) => ({ ecosystem: 'npm', name, version: '1.0.0', at: PUBLISHED - DAY, outcome: 'suspect', score: 40, alert: true, ...more });
const classOf = (advisories, events) => {
  const r = classifyCoverage([].concat(advisories), [].concat(events));
  assert.equal(r.total, CLASSES.reduce((n, c) => n + r[c], 0), 'the classes add up to the total');
  return CLASSES.filter(c => r[c]).join(',');
};

function withDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-coverage-'));
  const clean = () => fs.rmSync(dir, { recursive: true, force: true });
  let out;
  try { out = fn(dir); } catch (err) { clean(); throw err; }
  return out && out.then ? out.finally(clean) : (clean(), out);
}
const lines = rows => rows.map(r => JSON.stringify(r) + '\n').join('');

async function runCoverageAuditTests() {
  console.log('\n=== Coverage Audit Tests ===\n');

  test('COVERAGE: an alert counts before the advisory only', () => {
    assert.equal(classOf(advisory('p'), event('p', { at: PUBLISHED - 60000 })), 'alertedBefore');
    assert.equal(classOf(advisory('p'), event('p', { at: PUBLISHED + 60000 })), 'alertedAfter');
    assert.equal(classOf(advisory('p'), event('p', { at: PUBLISHED })), 'alertedAfter');
    // The first alert decides.
    assert.equal(classOf(advisory('p'), [event('p', { at: PUBLISHED + DAY }), event('p')]), 'alertedBefore');
    const r = classifyCoverage([advisory('a'), advisory('b'), advisory('c'), advisory('d')], [event('a'), event('b', { at: PUBLISHED + 1 })]);
    assert.deepEqual([r.alertedBefore, r.alertedAfter, r.noTrace, r.operationalTPR], [1, 1, 2, 0.25]);
  });

  test('COVERAGE: what a sandbox decided after the scan counts from its own date', () => withDir(dir => {
    const file = path.join(dir, 'ledger.jsonl'), wanted = new Set(['npm/p']);
    const scan = more => ({ ts: iso(PUBLISHED - DAY), ecosystem: 'npm', name: 'p', version: '1.0.0', outcome: 'suspect', ...more });
    const late = (at, alert, more) => ({ ...scan({ outcome: 'late_decision', alert }), ts: iso(at), ...more });
    const history = r => ({ k: r.outcome === 'late_decision' ? 'd' : 's', at: Date.parse(r.ts), eco: r.ecosystem, name: r.name, v: r.version, out: r.outcome, alert: { false: 0, true: 1 }[r.alert] });
    const cases = [
      [[scan()], 'decisionUnknown'],
      [[scan(), late(PUBLISHED - 1, true)], 'alertedBefore'],
      [[scan(), late(PUBLISHED + 1, true)], 'alertedAfter'],
      [[scan({ alert: true }), late(PUBLISHED + 1, true)], 'alertedBefore'],
      [[scan(), late(PUBLISHED - 1, false)], 'suspectNoAlert'],
      [[scan({ outcome: 'clean' }), late(PUBLISHED - 1, true)], 'alertedBefore'],
      [[scan({ outcome: 'clean' }), late(PUBLISHED - 1, false)], 'scannedClean'],
      // Another version, and a scan made after the decision.
      [[scan(), late(PUBLISHED - 1, false, { version: '2.0.0' })], 'decisionUnknown'],
      [[late(PUBLISHED - 2, false), scan()], 'decisionUnknown']
    ];
    fs.mkdirSync(path.join(dir, 'history'));
    for (const [rows, cls] of cases) {
      fs.writeFileSync(file, lines(rows));
      fs.writeFileSync(path.join(dir, 'history', '2026-06-10.jsonl'), lines(rows.map(history)));
      assert.deepEqual([readLedger(file, wanted), readHistory(path.join(dir, 'history'), wanted)].map(r => classOf(advisory('p'), r.events)), [cls, cls], JSON.stringify(rows));
    }
  }));

  test('COVERAGE: an alert without a known date, version or ecosystem is counted apart, with the reason', () => {
    const cases = [
      [advisory('p'), event('p', { at: null }), 'date'],
      [advisory('p', { published_at: null }), event('p'), 'date'],
      [advisory('p'), event('p', { version: null }), 'version'],
      [advisory('p', { versionRange: '>= 1.0.0, < 2.0.0' }), event('p'), 'version'],
      [advisory('p'), event('p', { ecosystem: null }), 'ecosystem']
    ];
    for (const [a, e, reason] of cases) {
      assert.equal(classOf(a, e), 'alertedUncertain', reason);
      assert.deepEqual(classifyCoverage([a], [e]).uncertain, { [reason]: 1 });
    }
    // A dated alert is preferred to an undated one.
    assert.equal(classOf(advisory('p'), [event('p', { at: null }), event('p')]), 'alertedBefore');
  });

  test('COVERAGE: only the version named by the advisory counts', () => {
    assert.equal(classOf(advisory('p'), event('p', { version: '1.0.1' })), 'otherVersion');
    assert.equal(classOf(advisory('p'), event('p', { version: '1.0.1', outcome: 'clean', score: 0 })), 'otherVersion');
    for (const versionRange of ['>= 0', '> 0', '*']) assert.equal(classOf(advisory('p', { versionRange }), event('p', { version: '9.9.9' })), 'alertedBefore');
    // Two versions, two advisories: each alert is compared with the date of its own.
    const two = [advisory('p'), advisory('p', { versionRange: '= 2.0.0', published_at: iso(PUBLISHED + 5 * DAY) })];
    assert.equal(classOf(two, event('p', { version: '2.0.0', at: PUBLISHED + DAY })), 'alertedBefore');
    assert.equal(classOf(two, event('p', { version: '1.0.0', at: PUBLISHED + DAY })), 'alertedAfter');
  });

  test('COVERAGE: the same name in another ecosystem is another package', () => {
    assert.equal(classOf(advisory('p'), event('p', { ecosystem: 'pypi' })), 'noTrace');
    assert.equal(classOf(advisory('My_Pkg', { ecosystem: 'pypi' }), event('my-pkg', { ecosystem: 'pypi' })), 'alertedBefore');
    assert.equal(classOf(advisory('My_Pkg'), event('my-pkg')), 'noTrace');
    const r = classifyCoverage([advisory('a'), advisory('a'), advisory('b', { ecosystem: 'pypi' })], [event('a')]);
    assert.deepEqual([r.total, r.byEcosystem.npm.total, r.byEcosystem.npm.alertedBefore, r.byEcosystem.pypi.noTrace], [2, 1, 1, 1]);
  });

  test('COVERAGE: the recorded decision makes the alert, not the score', () => {
    assert.equal(classOf(advisory('p'), event('p', { score: 4, alert: true })), 'alertedBefore');
    assert.equal(classOf(advisory('p'), event('p', { score: 90, alert: false })), 'suspectNoAlert');
  });

  test('COVERAGE: a suspect in silent mode is counted apart, and is never a detection', () => withDir(dir => {
    const quiet = { outcome: 'suspect_quiet', score: 0, alert: undefined }, at = PUBLISHED - DAY, wanted = new Set(['pypi/p']), pypi = advisory('p', { ecosystem: 'pypi' });
    const r = classifyCoverage([advisory('p')], [event('p', quiet)]);
    assert.deepEqual([r.suspectQuiet, r.alertedBefore, r.suspectNoAlert, r.decisionUnknown, r.scannedClean, r.operationalTPR], [1, 0, 0, 0, 0, 0]);
    assert.equal(classOf(advisory('p'), [event('p', quiet), event('p', { outcome: 'clean', score: 0, alert: undefined })]), 'suspectQuiet');
    assert.equal(classOf(advisory('p'), [event('p', quiet), event('p')]), 'alertedBefore');
    // The three places that it is recorded in.
    const day = path.join(dir, 'archive', '2026-06-09'), history = path.join(dir, 'history'), ledger = path.join(dir, 'ledger.jsonl');
    fs.mkdirSync(day, { recursive: true }); fs.mkdirSync(history);
    const record = more => fs.writeFileSync(path.join(day, 'p-1.0.0.json'), JSON.stringify({ package: 'p', version: '1.0.0', ecosystem: 'pypi', timestamp: iso(at), score: 50, priority: 'suspect_quiet', ...more }));
    fs.writeFileSync(ledger, lines([{ ts: iso(at), ecosystem: 'pypi', name: 'p', version: '1.0.0', outcome: 'suspect_quiet', score: 0, wide: { score: 50, wouldAlert: true } }]));
    fs.writeFileSync(path.join(history, '2026-06-09.jsonl'), lines([{ k: 's', at, eco: 'pypi', name: 'p', v: '1.0.0', out: 'suspect_quiet', score: 0, ws: 50, would: 1 }]));
    record({ quiet: true });
    for (const events of [readLedger(ledger, wanted).events, readHistory(history, wanted).events, readArchive(path.join(dir, 'archive'))]) assert.equal(classOf(pypi, events), 'suspectQuiet');
    record({ quiet: true, capture_reasons: ['random'] });
    assert.equal(classOf(pypi, readArchive(path.join(dir, 'archive'))), 'suspectQuiet', 'also kept for evaluation');
    record({});
    assert.equal(classOf(pypi, readArchive(path.join(dir, 'archive'))), 'decisionUnknown', 'the suspects of the first pass');
  }));

  test('COVERAGE: a suspect without a recorded decision is never a detection', () => {
    for (const more of [{ score: 90 }, { score: null }, { score: 90, outcome: 'confirmed' }]) {
      const r = classifyCoverage([advisory('p')], [event('p', { ...more, alert: undefined })]);
      assert.deepEqual([r.decisionUnknown, r.alertedBefore, r.operationalTPR], [1, 0, 0]);
    }
    // An alert wins over a decision not known, which wins over a scan not alerted.
    assert.equal(classOf(advisory('p'), [event('p', { alert: undefined }), event('p')]), 'alertedBefore');
    assert.equal(classOf(advisory('p', { versionRange: '*' }), [event('p', { alert: undefined }), event('p', { alert: false, version: '1.0.1' })]), 'decisionUnknown');
    assert.equal(classOf(advisory('p'), [event('p', { alert: undefined }), event('p', { outcome: 'clean' })]), 'decisionUnknown');
  });

  test('COVERAGE: a miss is a complete scan without an alert', () => {
    for (const outcome of ['clean', 'clean_low_signal', 'clean_tooling', 'ml_clean', 'llm_benign']) {
      assert.equal(classOf(advisory('p'), event('p', { outcome, score: 0 })), 'scannedClean', outcome);
      assert.equal(classOf(advisory('p'), event('p', { outcome, score: 0, inconclusive: true })), 'notFullyRead', outcome);
    }
    for (const outcome of ['incomplete', 'size_skip', 'static_timeout', 'sandbox_inconclusive', 'sandbox_unconfirmed']) assert.equal(classOf(advisory('p'), event('p', { outcome, score: 0 })), 'notFullyRead', outcome);
    for (const outcome of ['spilled', 'deferred_capacity']) assert.equal(classOf(advisory('p'), event('p', { outcome })), 'waiting', outcome);
    for (const outcome of ['dropped', 'interrupted', 'error', 'unknown', null]) assert.equal(classOf(advisory('p'), event('p', { outcome })), 'noVerdict', String(outcome));
    // A verdict wins over a wait, an alert over everything else.
    assert.equal(classOf(advisory('p'), ['spilled', 'dropped', 'clean'].map(outcome => event('p', { outcome, score: 0 }))), 'scannedClean');
    assert.equal(classOf(advisory('p'), ['clean', 'suspect'].map(outcome => event('p', { outcome }))), 'alertedBefore');
    assert.equal(classOf(advisory('p'), ['spilled', 'dropped'].map(outcome => event('p', { outcome }))), 'noVerdict');
  });

  test('COVERAGE: no advisory, no rate', () => {
    assert.deepEqual([classifyCoverage([], []).total, classifyCoverage([], []).operationalTPR], [0, null]);
  });

  await asyncTest('COVERAGE: a package kept by the random sample is not a detection, an alerted one is', async () => {
    await withDir(async dir => {
      const script = `
        const fs = require('fs'), path = require('path');
        // Replaced first: the archive takes it when it loads.
        require('./src/shared/download.js').downloadToFile = async (url, dest) => fs.writeFileSync(dest, 'x');
        const a = require('./src/monitor/tarball-archive.js'), { isEvalRandomSample } = require('./src/monitor/eval-sample.js');
        let n = 0; while (!isEvalRandomSample('npm', 'sampled-' + n, '1.0.0')) n++;
        const tgz = path.join(process.env.MUADDIB_ARCHIVE_DIR, 'in.tgz'); fs.writeFileSync(tgz, 'x');
        (async () => {
          const kept = await a.captureForEvaluation({ name: 'sampled-' + n, version: '1.0.0', ecosystem: 'npm', tgzPath: tgz, score: 0, suspectKeepsTarball: false });
          await a.archiveSuspectTarball('low', '1.0.0', 'https://registry.npmjs.org/low.tgz', { score: 5, priority: 'T2', rulesTriggered: ['r'], ecosystem: 'npm' });
          await a.archiveSuspectTarball('high', '1.0.0', 'https://registry.npmjs.org/high.tgz', { score: 60, priority: 'T1a', rulesTriggered: ['r'], ecosystem: 'npm' });
          console.log(JSON.stringify([ 'sampled-' + n, kept ]));
        })();`;
      const r = spawnSync(process.execPath, ['-e', script], { cwd: path.join(__dirname, '../..'), encoding: 'utf8',
        env: { ...process.env, MUADDIB_ARCHIVE_DIR: dir, MUADDIB_EVAL_CAPTURE_MIN_FREE_GB: '1', MUADDIB_ARCHIVE_MIN_FREE_GB: '1' } });
      const [sampled, kept] = JSON.parse(r.stdout.trim().split('\n').pop() || r.stderr);
      assert.deepEqual(kept, ['random']);
      const day = path.join(dir, fs.readdirSync(dir).find(d => /^\d{4}-/.test(d)));
      const card = (name, more) => fs.writeFileSync(path.join(day, name.replace(/\W/g, '_') + '.json'), JSON.stringify({ package: name, version: '1.0.0', timestamp: iso(PUBLISHED - DAY), score: 60, priority: 'T1a', ...more }));
      card('malware', { ecosystem: 'npm' }); card('@old/malware'); card('old-malware'); card('undated', { ecosystem: 'npm', timestamp: undefined });
      const archive = readArchive(dir);
      const seen = name => classOf(advisory(name), [...archive, event(name, { outcome: 'clean', score: 0 })]);
      assert.equal(seen(sampled), 'scannedClean');
      // A record says that the scan was a suspect, not that it was alerted.
      assert.equal(seen('malware'), 'decisionUnknown');
      // The scan of that version says it.
      const scanned = more => classOf(advisory('malware'), [...archive, event('malware', { alert: false, ...more })]);
      assert.deepEqual([scanned(), scanned({ version: '1.0.1' })], ['suspectNoAlert', 'decisionUnknown']);
      // Records written before the ecosystem was kept: a scope only exists on npm.
      assert.deepEqual(['@old/malware', 'old-malware'].map(n => archive.find(e => e.name === n).ecosystem), ['npm', null]);
      // The records the monitor really writes, with and without the tarball.
      const written = ['low', 'high'].map(n => archive.find(e => e.name === n));
      assert.deepEqual(written.map(e => [e.ecosystem, e.outcome, e.score]), [['npm', 'suspect', 5], ['npm', 'suspect', 60]]);
    });
  });

  test('COVERAGE: the history gives the scans and the period really covered', () => withDir(dir => {
    const at = PUBLISHED - 2 * DAY, minute = 60000;
    fs.writeFileSync(path.join(dir, '2026-06-08.jsonl'), lines([
      { k: 'b', at }, { k: 'm', at: at + minute },
      { k: 's', at: at + minute, eco: 'npm', name: 'p', v: '1.0.0', out: 'suspect', score: 30, alert: 0 },
      { k: 's', at: at + minute, eco: 'npm', name: 'q', v: '1.0.0', out: 'clean', score: 0, inc: 1 },
      { k: 's', at: at + minute, eco: 'npm', name: 'not-asked', v: '1.0.0', out: 'clean', score: 0 },
      { k: 'm', at: at + 2 * minute }, { k: 'l', at: at + 2 * minute, n: 7, reason: 'day_limit' }]) + '{"k":"s","at":');
    fs.writeFileSync(path.join(dir, '2026-06-09.jsonl'), lines([{ k: 'b', at: at + 62 * minute }, { k: 'e', at: at + 62 * minute, eco: 'pypi', name: 'r', v: '1', out: 'interrupted_max' }, { k: 'm', at: at + 63 * minute }]));
    fs.writeFileSync(path.join(dir, 'notes.txt'), 'x');
    const { events, covered } = readHistory(dir, new Set(['npm/p', 'npm/q', 'pypi/r']));
    assert.deepEqual(events.map(e => [e.ecosystem, e.name, e.version, e.at, e.outcome, e.score, e.inconclusive, e.alert]), [
      ['npm', 'p', '1.0.0', at + minute, 'suspect', 30, false, false], ['npm', 'q', '1.0.0', at + minute, 'clean', 0, true, undefined], ['pypi', 'r', '1', at + 62 * minute, 'interrupted_max', null, false, undefined]]);
    assert.deepEqual(covered, { source: 'history', from: at, to: at + 63 * minute, gapMs: 60 * minute, linesLost: 7 });
    assert.equal(readHistory(path.join(dir, 'missing'), new Set()).covered, null);
  }));

  // The whole audit, on files, with the advisories given by the test.
  const audit = async (dir, rows, more = {}) => {
    const said = [], log = console.log, error = console.error;
    console.log = (...a) => said.push(a.join(' ')); console.error = console.log;
    try {
      const code = await runAudit({ dataDir: dir, archiveDir: path.join(dir, 'archive'), historyDir: path.join(dir, 'scan-history'), ledgerFile: path.join(dir, 'ledger.jsonl'),
        fetchAll: async eco => { if (rows[eco] instanceof Error) throw rows[eco]; return rows[eco] || []; }, args: { json: false, all: false, since: null, maxPages: 30, ...more } });
      const read = f => { try { return JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8')); } catch { return null; } };
      return { code, text: said.join('\n'), report: read('coverage-audit.json'), proposals: read('gt-proposals.json') };
    } finally { console.log = log; console.error = error; }
  };
  const fill = dir => {
    const at = PUBLISHED - 2 * DAY;
    fs.mkdirSync(path.join(dir, 'scan-history')); fs.mkdirSync(path.join(dir, 'abandoned-scans'));
    fs.writeFileSync(path.join(dir, 'scan-history/2026-06-08.jsonl'), lines([{ k: 'b', at },
      ...[['caught', 'suspect', 50], ['missed', 'clean', 0], ['large', 'size_skip', 0]].map(([name, out, score]) => ({ k: 's', at: at + 1000, eco: 'npm', name, v: '1.0.0', out, score, ...(out === 'suspect' && { alert: 1 }) })),
      { k: 'm', at: at + 60000 }]));
    fs.writeFileSync(path.join(dir, 'abandoned-scans/2026-06-08.jsonl'), lines([{ at: iso(at), name: 'given-up', version: '1.0.0', ecosystem: 'npm' }]));
    fs.writeFileSync(path.join(dir, 'ledger.jsonl'), lines([{ ts: iso(PUBLISHED - 3600000), name: 'late', version: '1.0.0', ecosystem: 'npm', outcome: 'spilled', score: null },
      { ts: iso(PUBLISHED - 3600000), name: 'large', version: '1.0.0', ecosystem: 'npm', outcome: 'clean', score: 0, analysisStatus: 'INCONCLUSIVE' }]));
  };
  const ROWS = { npm: [...['caught', 'missed', 'large', 'given-up', 'late', 'absent'].map(n => advisory(n)), advisory('gone', { withdrawn: true }),
    advisory('old', { published_at: iso(PUBLISHED - 30 * DAY) }), advisory('undated', { published_at: null })] };

  await asyncTest('COVERAGE: the audit reads the history, the ledger and the abandoned versions', () => withDir(async dir => {
    fill(dir);
    const { code, report, proposals, text } = await audit(dir, ROWS);
    assert.equal(code, 0);
    assert.deepEqual(CLASSES.map(c => [c, report[c]]).filter(c => c[1]), [['alertedBefore', 1], ['scannedClean', 1], ['notFullyRead', 1], ['noVerdict', 1], ['waiting', 1], ['noTrace', 1]]);
    assert.deepEqual([report.total, report.operationalTPR, report.excluded], [6, 1 / 6, { withdrawn: 1, beforeWindow: 1, noDate: 1 }]);
    assert.deepEqual([report.covered.source, report.covered.from, report.window], ['history', iso(PUBLISHED - 2 * DAY), iso(PUBLISHED - 2 * DAY)]);
    assert.deepEqual(proposals.candidates, ['npm/missed']);
    assert.match(text, /covered[^\n]*2026-06-08T12:00:00/);
    assert.match(text, /1\/6/);
    // The limits of the rate are next to it, on screen and in the file.
    assert.match(text, /1\/6[^\n]*\n[^\n]*published before 2026-06-08T12:00:00[^\n]*no trace/);
    assert.match(text, /only the packages with a GitHub malware advisory/i);
    assert.equal(report.limits.length, 2);
    assert.match(report.limits.join(), /before 2026-06-08T12:00:00[^,]*no trace/);
  }));

  await asyncTest('COVERAGE: a missing advisory list gives no rate and keeps the last report', () => withDir(async dir => {
    fill(dir);
    fs.writeFileSync(path.join(dir, 'coverage-audit.json'), '{"last":true}');
    const cut = rows => ({ npm: Object.assign([...rows], { truncated: true }) });
    for (const rows of [{ ...ROWS, pypi: new Error('HTTP 403') }, cut([advisory('caught')])]) {
      const { code, report, proposals, text } = await audit(dir, rows);
      assert.deepEqual([code, report, proposals], [1, { last: true }, null]);
      assert.match(text, /no rate/i);
      assert.doesNotMatch(text, /\d%/);
    }
    // The list was cut after the start of the period: nothing is missing.
    assert.equal((await audit(dir, cut(ROWS.npm))).code, 0);
    assert.equal((await audit(dir, cut(ROWS.npm), { all: true })).code, 1);
  }));

  test('COVERAGE: 0.0.0 is not known to be above 0', () => {
    for (const version of ['0.0.0', '0.0.0-abc']) {
      assert.equal(classOf([advisory('p', { versionRange: '> 0' })], [event('p', { version })]), 'alertedUncertain');
      assert.equal(classOf([advisory('p', { versionRange: '>= 0' })], [event('p', { version })]), 'alertedBefore');
    }
  });

  test('COVERAGE: a wrong date is refused with its reason', () => {
    for (const script of ['coverage-audit.js', 'coverage-summary.js']) {
      const { status, stderr } = spawnSync(process.execPath, [path.join(__dirname, '../../scripts', script), '--since', 'nope'], { encoding: 'utf8' });
      assert.equal(status, 2, stderr);
      assert.match(stderr, /^\[coverage-[a-z]+\] no (rate|summary): .*date/);
    }
  });

  await asyncTest('COVERAGE: without any scan data there is no rate, without a history the ledger is used', () => withDir(async dir => {
    assert.equal((await audit(dir, ROWS)).code, 1);
    fs.writeFileSync(path.join(dir, 'ledger.jsonl'), lines([{ ts: iso(PUBLISHED - DAY), name: 'caught', version: '1.0.0', ecosystem: 'npm', outcome: 'suspect', score: 50, alert: true }]));
    const { code, report } = await audit(dir, ROWS);
    assert.deepEqual([code, report.covered.source, report.alertedBefore, report.total], [0, 'ledger', 1, 6]);
  }));
}

module.exports = { runCoverageAuditTests };
