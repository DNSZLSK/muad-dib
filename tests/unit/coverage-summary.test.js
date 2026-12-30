'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const assert = require('node:assert/strict');
const AdmZip = require('adm-zip');
const { test, asyncTest } = require('../test-utils');
const { fetchOsv, readOsv } = require('../../scripts/osv-malware.js');
const { MISSED, RESULTS, summarize, readAlertLines, runSummary, originOf } = require('../../scripts/coverage-summary.js');

const HOUR = 3600e3, DAY = 24 * HOUR;
const PUBLISHED = Date.UTC(2026, 5, 10, 12);
const iso = ms => new Date(ms).toISOString();
const advisory = (name, more = {}) => ({ ecosystem: 'npm', name, versionRange: '= 1.0.0', published_at: iso(PUBLISHED), ...more });
const suspect = (name, more = {}) => ({ ecosystem: 'npm', name, version: '1.0.0', at: PUBLISHED - DAY, outcome: 'suspect', alert: true, ...more });
const line = (name, rules, more = {}) => suspect(name, { alert: undefined, line: true, rules, ...more });
const sum = o => Object.values(o).reduce((a, b) => a + b, 0);
const one = (advisories, events, period) => {
  const r = summarize([].concat(advisories), [].concat(events), period);
  for (const c of [r.packages, r.versions]) assert.equal(c.total, sum(c) - c.total, 'the results add up to the total');
  assert.equal(r.attacks.length, r.packages.total);
  return r.attacks[0];
};
const why = a => a.result === 'notJudgeable' ? a.reason : a.result;

const origin = (versions, at, more = {}) => ({ source: 's', modified_time: iso(at), import_time: iso(at + HOUR), versions, ...more });
const ALL = [{ type: 'SEMVER', events: [{ introduced: '0' }] }];
const osv = (id, name, more = {}) => {
  const { versions = ['1.0.0'], ranges, origins, ecosystem = 'npm', ...rest } = more;
  return { id, published: iso(PUBLISHED), modified: iso(PUBLISHED + 60 * DAY), affected: [{ package: { ecosystem, name }, versions, ranges }],
    ...(origins && { database_specific: { 'malicious-packages-origins': origins } }), ...rest };
};
function withDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-summary-')), clean = () => fs.rmSync(dir, { recursive: true, force: true });
  let out;
  try { out = fn(dir); } catch (err) { clean(); throw err; }
  return out && out.then ? out.finally(clean) : (clean(), out);
}
function zipOf(file, advisories) {
  const zip = new AdmZip();
  for (const a of advisories) zip.addFile(`${a.id}.json`, Buffer.from(JSON.stringify(a)));
  zip.writeZip(file);
  return file;
}
const readRows = (advisories, options = {}) => withDir(dir => readOsv(zipOf(path.join(dir, 'a.zip'), advisories), { since: PUBLISHED - DAY, wanted: new Set(), ...options }));

async function runCoverageSummaryTests() {
  console.log('\n=== Coverage Summary Tests ===\n');

  test('SUMMARY: a version classified suspect before the advisory has a lead, after it has none', () => {
    const lead = more => { const a = one(advisory('p'), suspect('p', more)); return [a.result, a.leadHours]; };
    assert.deepEqual(lead(), ['suspectBefore', 24]);
    assert.deepEqual(lead({ at: PUBLISHED - 90 * 60e3 }), ['suspectBefore', 1.5]);
    assert.deepEqual(lead({ at: PUBLISHED }), ['suspectAfter', undefined]);
    assert.deepEqual(lead({ at: PUBLISHED + 1 }), ['suspectAfter', undefined]);
    // The first time counts.
    assert.equal(one(advisory('p'), [suspect('p', { at: PUBLISHED + DAY }), suspect('p')]).leadHours, 24);
    const r = summarize([advisory('a'), advisory('b'), advisory('c')], [suspect('a'), suspect('b', { at: PUBLISHED - 3 * HOUR }), suspect('c', { at: PUBLISHED - 2 * HOUR })]);
    assert.equal(r.medianLeadHours, 3);
  });

  test('SUMMARY: the median lead is between the two middle ones when their number is even', () => {
    const median = (...hours) => summarize(hours.map((h, i) => advisory(`p${i}`)), hours.map((h, i) => suspect(`p${i}`, { at: PUBLISHED - h * HOUR }))).medianLeadHours;
    assert.deepEqual([median(3, 1), median(10, 1, 2, 4), median(9, 1, 2), median(5), median(), median(0.01, 0.02)], [2, 3, 2, 5, null, 0.02]);
  });

  test('SUMMARY: the oldest advisory gives the date', () => {
    const later = advisory('p', { published_at: iso(PUBLISHED + 5 * DAY) });
    const at = PUBLISHED + DAY;
    assert.equal(one(later, suspect('p', { at })).result, 'suspectBefore');
    for (const older of [advisory('p'), advisory('p', { versionRange: '*' })]) assert.equal(one([later, older], suspect('p', { at })).result, 'suspectAfter');
    // An advisory about another version says nothing about this one.
    assert.equal(one([later, advisory('p', { versionRange: '= 9.0.0' })], suspect('p', { at })).result, 'suspectBefore');
  });

  test('SUMMARY: a version added later, or without a reliable date, is never a lead', () => {
    for (const doubt of ['versionAddedLater', 'noReliableDate']) {
      for (const at of [PUBLISHED - DAY, PUBLISHED + DAY]) {
        const a = one(advisory('p', { doubt }), suspect('p', { at }));
        assert.deepEqual([a.result, a.reason, a.leadHours], ['suspectUncertain', doubt, undefined]);
      }
      const r = summarize([advisory('p', { doubt })], [suspect('p')]);
      assert.deepEqual([r.packages.suspectBefore, r.versions.suspectBefore, r.medianLeadHours, r.uncertain], [0, 0, null, { [doubt]: 1 }]);
      // Another advisory named it from the start: the oldest date is safe, the lead can only be too short.
      const sure = one([advisory('p', { doubt }), advisory('p', { published_at: iso(PUBLISHED + DAY) })], suspect('p'));
      assert.deepEqual([sure.result, sure.leadHours], ['suspectBefore', 24]);
      // Between the two dates, nothing says which one counts.
      const between = at => one([advisory('p', { doubt }), advisory('p', { published_at: iso(PUBLISHED + 2 * DAY) })], suspect('p', { at })).result;
      assert.deepEqual([PUBLISHED, PUBLISHED + DAY, PUBLISHED + 2 * DAY].map(between), ['suspectUncertain', 'suspectUncertain', 'suspectAfter']);
    }
    const reason = (a, e) => { const x = one(a, e); return [x.result, x.reason]; };
    assert.deepEqual(reason(advisory('p'), suspect('p', { at: null })), ['suspectUncertain', 'suspectDate']);
    assert.deepEqual(reason(advisory('p'), suspect('p', { ecosystem: null })), ['suspectUncertain', 'ecosystem']);
    assert.deepEqual(reason(advisory('p', { versionRange: '>= 1.0.0, < 2.0.0' }), suspect('p')), ['suspectUncertain', 'versionRange']);
  });

  test('SUMMARY: each miss has its reason, and a suspect is not a miss', () => {
    const cases = { scannedClean: 'clean', notFullyRead: 'size_skip', abandoned: 'dropped', noVerdict: 'error', waiting: 'spilled' };
    for (const [result, outcome] of Object.entries(cases)) {
      assert.equal(one(advisory('p'), suspect('p', { outcome, alert: undefined })).result, result);
      assert.equal(one(advisory('p'), [suspect('p', { outcome, alert: undefined }), suspect('p')]).result, 'suspectBefore');
    }
    // A failed scan, then a complete one.
    assert.equal(one(advisory('p'), ['error', 'clean'].map(outcome => suspect('p', { outcome }))).result, 'scannedClean');
    assert.equal(one(advisory('p'), suspect('p', { version: '2.0.0' })).result, 'otherVersion');
    assert.equal(one(advisory('p', { versionRange: '*' }), suspect('p', { version: '2.0.0' })).result, 'suspectBefore');
    assert.equal(one(advisory('p'), ['interrupted_max', 'dropped'].map(outcome => suspect('p', { outcome }))).result, 'abandoned');
    assert.equal(one(advisory('p'), suspect('p', { outcome: 'confirmed' })).result, 'suspectBefore');
    assert.equal(one(advisory('p'), []).result, 'noTrace');
    assert.equal(one(advisory('p', { versionRange: '*' }), []).result, 'noTrace');
    assert.equal(one(advisory('p'), suspect('p', { ecosystem: 'pypi' })).result, 'noTrace');
    assert.deepEqual(MISSED, ['scannedClean', 'notFullyRead', 'abandoned', 'noVerdict', 'waiting', 'otherVersion', 'noTrace']);
    // The date of the advisory does not matter for a miss.
    assert.equal(one(advisory('p', { doubt: 'versionAddedLater' }), suspect('p', { outcome: 'clean' })).result, 'scannedClean');
  });

  test('SUMMARY: a suspect of the silent mode is neither a suspect that counts nor a miss', () => {
    const quiet = more => suspect('p', { ecosystem: 'pypi', outcome: 'suspect_quiet', alert: undefined, ...more }), pypi = advisory('p', { ecosystem: 'pypi' });
    const r = summarize([pypi], [quiet()]);
    assert.deepEqual([r.attacks[0].result, r.missed, r.packages.suspectBefore, r.medianLeadHours], ['suspectQuiet', 0, 0, null]);
    // Better than another scan of the version without a finding, and not as good as a suspect.
    assert.equal(one(pypi, [quiet({ outcome: 'clean' }), quiet()]).result, 'suspectQuiet');
    assert.equal(one(pypi, [quiet(), quiet({ outcome: 'suspect', alert: true })]).result, 'suspectBefore');
    assert.equal(one(pypi, quiet({ version: '2.0.0' })).result, 'otherVersion');
  });

  test('SUMMARY: classified suspect and decision to alert are two facts', () => {
    const decided = (...events) => { const a = one(advisory('p'), events); return [a.result, a.alertDecided]; };
    assert.deepEqual(decided(suspect('p')), ['suspectBefore', 'before']);
    assert.deepEqual(decided(suspect('p', { alert: false })), ['suspectBefore', 'no']);
    assert.deepEqual(decided(suspect('p', { alert: undefined })), ['suspectBefore', 'unknown']);
    assert.deepEqual(decided(line('p', ['r'])), ['suspectBefore', 'unknown']);
    assert.deepEqual(decided(line('p', ['r']), suspect('p', { alert: false })), ['suspectBefore', 'no']);
    assert.deepEqual(decided(suspect('p', { alert: false }), suspect('p', { at: PUBLISHED + 1 })), ['suspectBefore', 'after']);
    assert.deepEqual(decided(suspect('p', { alert: false }), suspect('p', { alert: undefined })), ['suspectBefore', 'unknown']);
    // Each time it was suspect must have its decision: a line or an archive record of another scan has none.
    for (const more of [{ line: true }, { archived: true }]) {
      const other = at => suspect('p', { ...more, alert: undefined, at });
      assert.deepEqual(decided(other(PUBLISHED - 60 * DAY), suspect('p', { alert: false })), ['suspectBefore', 'unknown']);
      assert.deepEqual(decided(other(PUBLISHED - DAY - 60e3), suspect('p', { alert: false })), ['suspectBefore', 'no']);
    }
    const r = summarize([advisory('a'), advisory('b'), advisory('c')], [suspect('a'), suspect('b', { alert: false }), line('c', ['r'])]);
    assert.deepEqual(r.before.alertDecided, { before: 1, no: 1, unknown: 1 });
  });

  test('SUMMARY: our rules and a list already known are told apart', () => {
    assert.equal(originOf(['MUADDIB-AST-006', 'lifecycle_script']), 'rules');
    for (const rule of ['known_malicious_package', 'MUADDIB-DEP-001', 'MUADDIB-PYPI-001', 'MUADDIB-HASH-001', 'MUADDIB-IOC-001']) {
      assert.equal(originOf([rule]), 'list', rule);
      assert.equal(originOf([rule, 'MUADDIB-AST-006']), 'both', rule);
    }
    for (const none of [[], ['MUADDIB-UNK-001']]) assert.equal(originOf(none), 'unknown');
    // The rules of the first time only: a list that names the package later is not the reason.
    const listed = line('p', ['MUADDIB-DEP-001'], { at: PUBLISHED + DAY });
    assert.equal(one(advisory('p'), [listed, line('p', ['MUADDIB-AST-006'])]).origin, 'rules');
    assert.equal(one(advisory('p'), [line('p', ['MUADDIB-AST-006']), suspect('p', { at: PUBLISHED - DAY + 1000 })]).origin, 'rules');
    assert.equal(one(advisory('p'), suspect('p')).origin, 'unknown');
  });

  test('SUMMARY: only what was made public in the period is counted', () => {
    const period = { since: PUBLISHED, until: PUBLISHED + DAY };
    const total = at => summarize([advisory('p', { published_at: at })], [], period).packages.total;
    assert.deepEqual([PUBLISHED - 1, PUBLISHED, PUBLISHED + DAY - 1, PUBLISHED + DAY].map(at => total(iso(at))), [0, 1, 1, 0]);
    // An advisory of the period counts, whatever came before it. The oldest one still gives the lead.
    const twice = summarize([advisory('p'), advisory('p', { published_at: iso(PUBLISHED - 3 * DAY) })], [suspect('p')], period);
    assert.deepEqual([twice.packages.total, twice.packages.suspectAfter, twice.alreadyNamed], [1, 1, 1]);
    assert.equal(summarize([advisory('p')], [], period).alreadyNamed, 0);
    const older = advisory('p', { versionRange: '= 0.9.0', published_at: iso(PUBLISHED - 40 * DAY) });
    assert.equal(summarize([advisory('p'), older], [], period).alreadyNamed, 1, 'an older advisory about another version');
    // `named_at`: when an older advisory gained the version. It gives the period, not the lead.
    const added = summarize([advisory('p', { published_at: iso(PUBLISHED - 90 * DAY), named_at: PUBLISHED + HOUR, doubt: 'versionAddedLater' }),
      advisory('p', { published_at: iso(PUBLISHED + 2 * HOUR) })], [suspect('p')], period);
    assert.deepEqual([added.packages.total, added.packages.suspectUncertain], [1, 1]);
  });

  test('SUMMARY: an older advisory about another version does not hide the recent one', () => {
    const period = { since: PUBLISHED, until: PUBLISHED + DAY };
    const old = advisory('p', { published_at: iso(PUBLISHED - 40 * DAY) }), recent = advisory('p', { versionRange: '>= 2.0.0, < 2.0.2' });
    for (const rows of [[recent], [old, recent]]) assert.deepEqual([summarize(rows, [], period).packages.total, summarize(rows, [], period).packages.noTrace], [1, 1]);
    // What was seen of the old version says nothing about the recent advisory.
    const seen = more => summarize([old, recent], [suspect('p', more)], period).attacks[0];
    const early = seen({ at: PUBLISHED - 50 * DAY });
    assert.deepEqual([early.result, early.reason], ['suspectUncertain', 'versionRange']);
    assert.equal(why(seen({ outcome: 'clean' })), 'versionUncertain');
  });

  // The period starts before the scan history: PUBLISHED - 2 days, then PUBLISHED - 1 day.
  const HISTORY = { since: PUBLISHED - 2 * DAY, until: PUBLISHED + DAY, historyFrom: PUBLISHED - DAY };
  const clean = more => suspect('p', { outcome: 'clean', alert: undefined, at: PUBLISHED - HOUR, ...more });
  const judged = (rows, events = []) => why(one(rows, events, HISTORY));

  test('SUMMARY: without a trace, an advisory older than the scan history is not a miss', () => {
    const at = ms => advisory('p', { published_at: iso(ms) });
    assert.deepEqual([PUBLISHED - 2 * DAY, PUBLISHED - DAY - 1, PUBLISHED - DAY, PUBLISHED].map(ms => judged(at(ms))), ['beforeHistory', 'beforeHistory', 'noTrace', 'noTrace']);
    assert.equal(judged(at(PUBLISHED - 2 * DAY), clean({ version: '2.0.0' })), 'beforeHistory', 'another version says nothing');
    assert.equal(judged([advisory('p', { versionRange: '?', published_at: iso(PUBLISHED - 2 * DAY) })]), 'beforeHistory');
    // The oldest date counts: the other source came after the start of the history.
    assert.equal(judged([at(PUBLISHED), at(PUBLISHED - 2 * DAY)]), 'beforeHistory');
    assert.equal(one(at(PUBLISHED - 2 * DAY), [], { ...HISTORY, historyFrom: undefined }).result, 'noTrace');
  });

  test('SUMMARY: an older advisory is not enough to leave out a new version', () => {
    const old = more => advisory('p', { published_at: iso(PUBLISHED - 40 * DAY), ...more }), two = more => advisory('p', { versionRange: '= 2.0.0', ...more });
    const added = old({ versionRange: '= 2.0.0', doubt: 'versionAddedLater', named_at: PUBLISHED });
    // An old advisory completed in the period: nothing says when the version was there.
    assert.equal(judged([old(), added]), 'olderAdvisory');
    assert.equal(judged([old(), added], clean()), 'olderAdvisory', 'the version of the old advisory');
    // The version is new, and in the history.
    assert.equal(judged([old(), added], clean({ version: '2.0.0' })), 'scannedClean');
    // A new advisory names a version that the old one does not.
    for (const rows of [[old(), two()], [old(), added, two()], [old({ versionRange: '?' }), two()], [old({ versionRange: '?' }), advisory('p', { versionRange: '?' })], [old(), advisory('p', { versionRange: '>= 2.0.0, < 2.0.2' })]]) assert.equal(judged(rows), 'noTrace', JSON.stringify(rows));
    // It names what the old one already did.
    for (const rows of [[old(), advisory('p')], [old({ versionRange: '*' }), two()], [old({ versionRange: '*' }), advisory('p', { versionRange: '*' })], [old({ versionRange: '< 3' }), advisory('p', { versionRange: '< 3' })]]) {
      assert.equal(judged(rows), 'olderAdvisory', JSON.stringify(rows));
    }
    // A version added to the old advisory before the period, or before the history, was already named then.
    const addedAt = ms => ({ ...added, named_at: ms });
    assert.deepEqual([PUBLISHED - 20 * DAY, PUBLISHED - 2 * DAY, PUBLISHED - DAY].map(ms => judged([old(), addedAt(ms), two()])), ['olderAdvisory', 'beforeHistory', 'noTrace']);
    // A new advisory from before the history, about a package that had one.
    assert.equal(judged([old(), two({ published_at: iso(PUBLISHED - 2 * DAY) })]), 'beforeHistory');
  });

  test('SUMMARY: a new advisory without a version that can be compared is not hidden by another one', () => {
    const early = more => advisory('p', { published_at: iso(PUBLISHED - 2 * DAY), ...more }), range = { versionRange: '>= 2.0.0, < 2.0.2' }, unknown = { versionRange: '?' };
    const old = advisory('p', { published_at: iso(PUBLISHED - 40 * DAY) });
    for (const rows of [[early(), advisory('p', range)], [old, advisory('p'), advisory('p', unknown)], [early(unknown), advisory('p', unknown)], [early({ versionRange: '< 1.0.5' }), advisory('p', range)]]) {
      for (const list of [rows, rows.toReversed()]) assert.equal(judged(list), 'noTrace', JSON.stringify(list));
    }
    // Each version has its own answer.
    for (const rows of [[early(range), advisory('p', { versionRange: '= 3.0.0' })], [old, { ...old, versionRange: '= 2.5.0', doubt: 'versionAddedLater', named_at: PUBLISHED }, advisory('p', range)]]) {
      const { total, noTrace, notJudgeable } = summarize(rows, [], HISTORY).versions;
      assert.deepEqual([total, noTrace, notJudgeable], [2, 1, 1], JSON.stringify(rows));
    }
    // The other source repeats the same range.
    assert.equal(judged([early(range), advisory('p', range)]), 'beforeHistory');
  });

  test('SUMMARY: a version added to an advisory is judged when the history covers all of it', () => {
    const period = { since: PUBLISHED - 2 * DAY, until: PUBLISHED + DAY }, days = n => PUBLISHED - n * DAY;
    const rows = [advisory('p', { published_at: iso(days(8)) }), advisory('p', { published_at: iso(days(8)), versionRange: '= 2.0.0', doubt: 'versionAddedLater', named_at: PUBLISHED })];
    const result = historyFrom => why(one(rows, [], { ...period, historyFrom }));
    assert.deepEqual([days(30), days(8), days(8) + 1, days(1)].map(result), ['noTrace', 'noTrace', 'olderAdvisory', 'olderAdvisory']);
  });

  test('SUMMARY: a suspect without its version is not something that cannot be judged', () => {
    const events = [clean(), suspect('p', { version: '' })];
    const a = one(advisory('p', { versionRange: '?' }), events, HISTORY);
    assert.deepEqual([a.result, a.reason], ['suspectUncertain', 'versionRange']);
  });

  test('SUMMARY: the reason of a package does not depend on the order of the advisories', () => {
    const rows = [advisory('p', { published_at: iso(PUBLISHED - 40 * DAY) }), advisory('p'), advisory('p', { versionRange: '= 2.0.0', published_at: iso(PUBLISHED - 2 * DAY) })];
    for (const list of [rows, rows.toReversed()]) assert.equal(judged(list), 'olderAdvisory');
  });

  test('SUMMARY: what was recorded is always judged, whatever the date of the advisory', () => {
    const cases = { scannedClean: { outcome: 'clean' }, notFullyRead: { outcome: 'size_skip' }, abandoned: { outcome: 'dropped' }, noVerdict: { outcome: 'error' }, waiting: { outcome: 'spilled' } };
    const older = [advisory('p', { published_at: iso(PUBLISHED - 2 * DAY) })], named = [advisory('p', { published_at: iso(PUBLISHED - 40 * DAY) }), advisory('p')];
    for (const rows of [older, named]) {
      for (const [result, more] of Object.entries(cases)) assert.equal(judged(rows, clean(more)), result);
      for (const result of ['abandoned', 'noVerdict', 'waiting']) assert.equal(judged(rows, clean({ ...cases[result], version: '' })), result, 'without its version');
      for (const at of [PUBLISHED - 50 * DAY, PUBLISHED - 3 * DAY, PUBLISHED + HOUR]) assert.match(judged(rows, suspect('p', { at })), /^suspect(Before|After)$/);
      for (const more of [{ at: null }, { ecosystem: null }]) assert.equal(one(rows, suspect('p', more), HISTORY).result, 'suspectUncertain');
    }
  });

  test('SUMMARY: a package with a miss is a miss, whatever cannot be judged', () => {
    const rows = [advisory('p', { published_at: iso(PUBLISHED - 2 * DAY) }), advisory('p', { versionRange: '= 2.0.0' })];
    for (const [events, result] of [[[], 'noTrace'], [clean({ version: '3.0.0' }), 'otherVersion'], [clean({ version: '2.0.0' }), 'scannedClean'], [clean(), 'scannedClean']]) {
      for (const list of [rows, rows.toReversed()]) assert.equal(judged(list, events), result);
    }
    const r = summarize(rows, [], HISTORY);
    assert.deepEqual([r.packages.notJudgeable, r.versions.notJudgeable, r.missed, r.notJudgeable], [0, 1, 1, {}]);
    const apart = summarize([rows[0], advisory('q')], [], HISTORY);
    assert.deepEqual([apart.packages.total, apart.missed, apart.packages.notJudgeable, apart.notJudgeable], [2, 1, 1, { beforeHistory: 1 }]);
  });

  test('SUMMARY: every package is in one group, and the start of the history only moves what has no trace', () => {
    let seed = 7;
    const pick = list => list[(seed = seed * 48271 % 2147483647) % list.length];
    const reasons = new Set(), known = r => r.attacks.filter(a => !['noTrace', 'otherVersion', 'notJudgeable'].includes(a.result));
    for (let i = 0; i < 1500; i++) {
      const rows = Array.from({ length: 1 + i % 5 }, () => advisory(pick(['p', 'q']), { versionRange: pick(['*', '?', '> 0', '= 1.0.0', '= 2.0.0', '>= 2.0.0, < 2.0.2']), published_at: iso(PUBLISHED + pick([-90, -2, -1, 0, 2]) * DAY),
        ...pick([{}, {}, { doubt: 'noReliableDate' }, { doubt: 'versionAddedLater', named_at: PUBLISHED + pick([-20, -2, 0]) * DAY }]) }));
      const events = Array.from({ length: i % 4 }, () => suspect(pick(['p', 'q']), { version: pick(['1.0.0', '2.0.0', '3.0.0', '']), outcome: pick(['suspect', 'suspect_quiet', 'clean', 'dropped', 'error']), at: PUBLISHED + pick([-100, -1, 1]) * DAY }));
      const r = summarize(rows, events, HISTORY), text = JSON.stringify({ rows, events }), p = r.packages;
      assert.equal(p.suspectBefore + p.suspectAfter + p.suspectUncertain + p.suspectQuiet + r.missed + p.notJudgeable, p.total, text);
      assert.equal(sum(r.notJudgeable), p.notJudgeable, text);
      assert.equal(new Set(r.attacks.map(a => a.package)).size, p.total, text);
      for (const a of r.attacks.filter(x => x.result === 'notJudgeable')) {
        reasons.add(a.reason);
        const own = events.filter(e => `npm/${e.name}` === a.package && e.version && e.version === a.version);
        assert.ok(!own.some(e => e.outcome === 'suspect') && (!own.length || a.reason === 'versionUncertain'), text);
      }
      const without = summarize(rows, events, { since: HISTORY.since, until: HISTORY.until });
      assert.equal(without.packages.total, p.total, text);
      assert.deepEqual(known(r), known(without), text);
      assert.ok(r.missed <= without.missed, text);
    }
    assert.deepEqual([...reasons].sort(), ['beforeHistory', 'olderAdvisory', 'versionUncertain']);
  });

  test('SUMMARY: the total never goes down when an advisory is added', () => {
    let seed = 1;
    const pick = list => list[(seed = seed * 48271 % 2147483647) % list.length];
    const period = { since: PUBLISHED - DAY, until: PUBLISHED + DAY };
    for (let i = 0; i < 400; i++) {
      const row = () => advisory(pick(['p', 'q']), { versionRange: pick(['*', '?', '> 0', '>= 0', '= 0.0.0', '= 1.0.0', '= 2.0.0', '>= 2.0.0, < 2.0.2']), published_at: iso(PUBLISHED + pick([-90, -2, 0, 0, 2]) * DAY),
        ...pick([{}, {}, { doubt: 'noReliableDate' }, { doubt: 'versionAddedLater', named_at: PUBLISHED + pick([-20, 0]) * DAY }, { withdrawn: true }]) });
      const events = Array.from({ length: i % 4 }, () => suspect(pick(['p', 'q']), { version: pick(['0.0.0', '1.0.0', '2.0.0', '3.0.0', '']), outcome: pick(['suspect', 'clean', 'dropped', 'error']), at: PUBLISHED + pick([-100, -1, 1]) * DAY }));
      const rows = [];
      let last = 0;
      for (let n = 0; n < 6; n++) {
        rows.push(row());
        const { packages } = summarize(rows, events, period);
        assert.ok(packages.total >= last, `${last} -> ${packages.total}\n${JSON.stringify({ rows, events })}`);
        assert.equal(packages.total, RESULTS.reduce((s, r) => s + packages[r], 0));
        last = packages.total;
      }
    }
  });

  test('SUMMARY: 0.0.0 and what comes before it are not above 0', () => {
    const result = (versionRange, version, outcome = 'suspect') => { const a = one(advisory('p', { versionRange }), suspect('p', { version, outcome })); return a.reason || a.result; };
    for (const version of ['0.0.0', '0.0.0-abc', '0.0.0.dev1', '0.0.0+b']) {
      for (const range of ['> 0', '> 0.0.0']) assert.deepEqual([result(range, version), result(range, version, 'clean')], ['versionRange', 'versionUncertain'], range + version);
      assert.deepEqual([result(`= ${version}`, version), result('>= 0', version)], ['suspectBefore', 'suspectBefore']);
    }
    assert.deepEqual([result('>= 0.0.0', '0.0.0'), result('>= 0.0.0', '0.0.0-abc')], ['suspectBefore', 'versionRange']);
    for (const version of ['0.0.1', '0.1.0', '1.0.0', '0.0.1-abc']) assert.deepEqual([result('> 0.0.0', version), result('> 0', version, 'clean')], ['suspectBefore', 'scannedClean'], version);
  });

  test('SUMMARY: in doubt, a version is not a miss, whatever else was recorded', () => {
    for (const [range, version] of [['?', '1.0.0'], ['> 0', '0.0.0']]) {
      for (const outcome of ['error', 'dropped', 'spilled']) {
        const found = [suspect('p', { version, outcome: 'clean' }), suspect('p', { version: '', outcome })];
        assert.equal(why(one(advisory('p', { versionRange: range }), found)), 'versionUncertain', `${range} ${outcome}`);
      }
    }
  });

  test('SUMMARY: a package given up before its version was read is given up', () => {
    const r = (outcome, range = '= 1.0.0', ...more) => one(advisory('p', { versionRange: range }), [suspect('p', { version: '', alert: undefined, outcome }), ...more]).result;
    for (const range of ['= 1.0.0', '*', '?']) assert.deepEqual([r('dropped', range), r('spilled', range), r('error', range)], ['abandoned', 'waiting', 'noVerdict'], range);
    const scanned = version => suspect('p', { version, outcome: 'clean' });
    assert.deepEqual([r('dropped', '= 1.0.0', scanned('2.0.0')), r('dropped', '= 1.0.0', scanned('1.0.0'))], ['abandoned', 'scannedClean']);
  });

  test('SUMMARY: a package whose only advisories are withdrawn or without a date is reported apart', () => {
    const r = summarize([advisory('p', { withdrawn: true }), advisory('q', { published_at: null, named_at: PUBLISHED }), advisory('r', { withdrawn: true }), advisory('r')], []);
    assert.deepEqual([r.packages.total, r.excluded], [1, { withdrawn: 1, noDate: 1 }]);
    const old = summarize([advisory('p', { withdrawn: true })], [], { since: PUBLISHED + 1 });
    assert.equal(old.excluded.withdrawn, 0);
    assert.equal(summarize([advisory('p', { withdrawn: true })], [], { until: PUBLISHED }).excluded.withdrawn, 0);
  });

  test('SUMMARY: a version that is not known is never taken for the one of the advisory', () => {
    const r = (a, e) => { const s = summarize([a], [e]); return [s.versions.total, why(s.attacks[0])]; };
    assert.deepEqual(r(advisory('p'), suspect('p', { version: undefined, outcome: 'clean' })), [1, 'noVerdict']);
    assert.deepEqual(r(advisory('p', { versionRange: '>= 2.0.0, < 2.0.2' }), suspect('p', { outcome: 'clean' })), [1, 'versionUncertain']);
    const unknown = suspect('p', { version: undefined, at: PUBLISHED - 5 * DAY });
    assert.equal(one(advisory('p'), [unknown, suspect('p', { at: PUBLISHED + DAY })]).result, 'suspectAfter');
    assert.equal(one(advisory('p'), [unknown, suspect('p')]).leadHours, 24);
    assert.equal(one(advisory('p', { versionRange: '*' }), [unknown, suspect('p', { outcome: 'clean' })]).result, 'scannedClean');
    assert.equal(one(advisory('p', { versionRange: '*' }), unknown).result, 'noVerdict');
  });

  test('SUMMARY: an older advisory that does not date the version never gives a lead', () => {
    const period = { since: PUBLISHED - DAY, until: PUBLISHED + DAY };
    for (const older of [{ versionRange: '?' }, { versionRange: '>= 0.1.0, < 3.0.0' }, { doubt: 'noReliableDate' }]) {
      const rows = [advisory('p', { published_at: iso(PUBLISHED - 90 * DAY), ...older }), advisory('p')];
      const result = at => one(rows, suspect('p', { at }), period).result;
      assert.deepEqual([PUBLISHED - 91 * DAY, PUBLISHED - DAY, PUBLISHED].map(result), ['suspectBefore', 'suspectUncertain', 'suspectAfter']);
    }
  });

  test('SUMMARY: a suspect cleared by the review of the same scan is not a suspect', () => {
    const cleared = suspect('p', { outcome: 'llm_benign', alert: undefined, at: PUBLISHED - DAY + 1000 });
    assert.equal(one(advisory('p'), [line('p', ['r']), cleared]).result, 'scannedClean');
    assert.equal(one(advisory('p'), [line('p', ['r'], { at: PUBLISHED - 9 * DAY }), cleared]).result, 'suspectBefore');
  });

  test('SUMMARY: a package counts once, with its best version', () => {
    const versions = ['1.0.0', '2.0.0', '3.0.0'].map(v => advisory('p', { versionRange: `= ${v}` }));
    const r = summarize([...versions, versions[0]], [suspect('p', { version: '2.0.0', outcome: 'clean' }), suspect('p', { version: '3.0.0' })]);
    assert.deepEqual([r.packages.total, r.packages.suspectBefore, r.versions.total, r.versions.suspectBefore, r.versions.scannedClean, r.versions.otherVersion], [1, 1, 3, 1, 1, 1]);
    assert.deepEqual([r.attacks[0].package, r.attacks[0].version], ['npm/p', '3.0.0']);
    // Equal results: the first one seen.
    const two = [suspect('p', { version: '2.0.0' }), suspect('p', { version: '3.0.0', at: PUBLISHED - 2 * DAY })];
    for (const events of [two, two.toReversed()]) assert.equal(summarize(versions, events).attacks[0].version, '3.0.0');
  });

  test('OSV: the versions, and whether the advisory named them from the start', () => {
    const rows = readRows([
      osv('MAL-1', 'p', { versions: ['1.0.0', '1.1.0'], origins: [origin(['1.0.0'], PUBLISHED), origin(['1.1.0'], PUBLISHED + 2 * DAY)] }),
      osv('MAL-2', 'whole', { versions: [], ranges: ALL, origins: [origin(undefined, PUBLISHED, { ranges: ALL })] }),
      osv('MAL-3', 'widened', { ranges: ALL, origins: [origin(['1.0.0'], PUBLISHED), origin(undefined, PUBLISHED + DAY, { ranges: ALL })] }),
      osv('MAL-4', 'silent', {}), osv('MAL-5', 'untouched', { modified: iso(PUBLISHED) }),
      osv('MAL-6', 'My_Pkg', { ecosystem: 'PyPI', origins: [origin(['1.0.0'], PUBLISHED)] }),
      // The first source names both, but it was edited since the publication: not known. A second one adds a version.
      osv('MAL-9', 'edited', { versions: ['1.0.0', '1.1.0'], origins: [origin(['1.0.0'], PUBLISHED + 2 * HOUR), origin(['1.1.0'], PUBLISHED + 4 * HOUR)] }),
      osv('MAL-7', 'single', { versions: [], ranges: [{ events: [{ introduced: '3.0.0' }, { last_affected: '3.0.0' }] }], origins: [origin(['3.0.0'], PUBLISHED)] }),
      osv('GHSA-1', 'vulnerable', {}), osv('MAL-8', 'gone', { withdrawn: iso(PUBLISHED) })
    ]).rows.filter(r => !r.withdrawn).map(r => [r.ecosystem, r.name, r.versionRange, r.doubt]);
    assert.deepEqual(rows, [
      ['npm', 'p', '= 1.0.0', null], ['npm', 'p', '= 1.1.0', 'versionAddedLater'],
      ['npm', 'whole', '*', null],
      ['npm', 'widened', '= 1.0.0', null], ['npm', 'widened', '*', 'versionAddedLater'],
      ['npm', 'silent', '= 1.0.0', 'noReliableDate'], ['npm', 'untouched', '= 1.0.0', null],
      ['pypi', 'My_Pkg', '= 1.0.0', null], ['npm', 'single', '= 3.0.0', null],
      ['npm', 'edited', '= 1.0.0', 'noReliableDate'], ['npm', 'edited', '= 1.1.0', 'versionAddedLater']
    ]);
  });

  test('OSV: a range without a list of versions is not decided, and not lost', () => {
    const ranges = (...events) => readRows([osv('MAL-1', 'p', { versions: [], ranges: [{ type: 'SEMVER', events }], origins: [origin([], PUBLISHED)] })]).rows.map(r => r.versionRange);
    for (const events of [[{ introduced: '1.2.3' }, { fixed: '1.2.5' }], [{ introduced: '0' }, { fixed: '1.2.5' }], [{ introduced: '1.2.3' }], [{ introduced: '0.0.0' }], [{ fixed: '1.2.5' }, { introduced: '0' }]]) assert.deepEqual(ranges(...events), ['?']);
    assert.deepEqual(ranges({ introduced: '1.0.0' }, { last_affected: '1.0.0' }, { introduced: '2.0.0' }, { last_affected: '2.0.0' }), ['= 1.0.0', '= 2.0.0']);
    assert.equal(one(readRows([osv('MAL-1', 'p', { versions: [], ranges: [{ events: [{ introduced: '1.2.3' }] }] })]).rows, suspect('p')).result, 'suspectUncertain');
  });

  test('OSV: listed versions with an open range from 0.0.0 leave the others in doubt', () => {
    const { rows } = readRows([osv('MAL-1', 'p', { ranges: [{ type: 'SEMVER', events: [{ introduced: '0.0.0' }] }] })]);
    assert.deepEqual(rows.map(r => r.versionRange), ['= 1.0.0', '?']);
    const zero = readRows([osv('MAL-1', 'p', { versions: ['0.0.0'], ranges: [{ type: 'SEMVER', events: [{ introduced: '0.0.0' }] }] })]).rows;
    assert.deepEqual(zero.map(r => r.versionRange), ['= 0.0.0', '?'], 'even when 0.0.0 is listed');
    assert.equal(summarize(rows, [suspect('p', { version: '1.0.1', outcome: 'clean' })]).versions.notJudgeable, 1);
  });

  test('OSV: the sources of one publication are recorded within the hour', () => {
    const doubts = (...more) => readRows([osv('MAL-1', 'p', { versions: ['1.0.0', '1.1.0'], origins: more })]).rows.map(r => r.doubt);
    assert.deepEqual(doubts(origin(['1.0.0'], PUBLISHED + HOUR), origin(['1.1.0'], PUBLISHED + HOUR + 1)), [null, 'noReliableDate']);
    assert.deepEqual(doubts(origin(['1.0.0'], PUBLISHED + 2 * HOUR), origin(['1.1.0'], PUBLISHED + 3 * HOUR)), ['noReliableDate', 'noReliableDate']);
    assert.deepEqual(doubts(origin(['1.0.0'], PUBLISHED + 2 * HOUR), origin(['1.1.0'], PUBLISHED + 3 * HOUR + 1)), ['noReliableDate', 'versionAddedLater']);
  });

  test('OSV: an advisory without a date is reported apart', () => {
    assert.deepEqual(summarize(readRows([osv('MAL-1', 'p', { published: undefined })]).rows, []).excluded, { withdrawn: 0, noDate: 1 });
  });

  test('OSV: a version that an old advisory gained in the period is counted, apart', () => {
    const old = osv('MAL-1', 'p', { published: iso(PUBLISHED - 90 * DAY), versions: ['0.9.0', '1.0.0'], origins: [origin(['0.9.0'], PUBLISHED - 90 * DAY), origin(['1.0.0'], PUBLISHED)] });
    const r = summarize(readRows([old]).rows, [suspect('p')], { since: PUBLISHED - DAY, until: PUBLISHED + DAY });
    assert.deepEqual([r.versions.total, r.attacks[0].version, r.attacks[0].result, r.attacks[0].reason], [1, '1.0.0', 'suspectUncertain', 'versionAddedLater']);
  });

  test('OSV: a range that an old advisory gained in the period is counted, apart', () => {
    const OLD = PUBLISHED - 90 * DAY, period = { since: PUBLISHED - DAY, until: PUBLISHED + DAY };
    const read = (events, listed, known) => readRows([osv('MAL-1', 'p', { published: iso(OLD), versions: listed, ranges: [{ type: 'SEMVER', events }],
      origins: [origin(known, OLD), origin(listed.filter(v => !known.includes(v)), PUBLISHED, { ranges: [{ type: 'SEMVER', events }] })] })]).rows;
    for (const events of [[{ introduced: '0.0.0' }], [{ introduced: '2.0.0' }, { fixed: '2.1.0' }], [{ introduced: '2.0.0' }], [{ introduced: '2.0.0' }, { last_affected: '2.0.5' }], [{ introduced: '0' }, { fixed: '2.1.0' }]]) {
      const what = JSON.stringify(events), rows = read(events, ['1.0.0'], ['1.0.0']);
      assert.deepEqual(rows.map(r => [r.versionRange, r.doubt, r.named_at]), [['= 1.0.0', null, undefined], ['?', 'versionAddedLater', PUBLISHED]], what);
      const total = more => summarize(rows, more, period).packages;
      assert.deepEqual([total([]).total, total([]).noTrace, total([suspect('p', { version: '2.0.1', outcome: 'clean' })]).notJudgeable], [1, 1, 1], what);
      assert.equal(summarize(rows, [suspect('p', { version: '2.0.1' })], period).attacks[0].reason, 'versionRange', what);
      assert.equal(summarize(rows, [], { since: OLD, until: OLD + DAY }).packages.total, 1, `${what}: the period of the advisory`);
    }
    // The range of the listed versions, named with them, leaves no other in doubt. Named later, it does.
    const closed = [{ introduced: '1.0.0' }, { fixed: '1.0.2' }];
    assert.deepEqual(read(closed, ['0.9.0', '1.0.0', '1.0.1'], ['0.9.0']).map(r => r.versionRange), ['= 0.9.0', '= 1.0.0', '= 1.0.1']);
    assert.deepEqual(read(closed, ['1.0.0'], ['1.0.0']).map(r => r.versionRange), ['= 1.0.0', '?']);
  });

  test('OSV: an advisory is counted when it was published, even if a later source is the first to name what it covers', () => {
    const range = [{ introduced: '2.0.0' }, { fixed: '2.1.0' }], ranges = [{ type: 'SEMVER', events: range }], recent = { since: PUBLISHED - DAY, until: PUBLISHED + DAY };
    const total = (more, period) => summarize(readRows([osv('MAL-1', 'p', { versions: [], ...more })]).rows, [], period).packages.total;
    const late = origin([], PUBLISHED + 20 * DAY, { ranges }), others = [origin([], PUBLISHED), origin([], PUBLISHED, { ranges: [{ events: [{ introduced: '2.0.0' }, { last_affected: '2.0.9' }] }] })];
    for (const first of others) {
      assert.deepEqual([[first], [first, late], [first, { ...late, modified_time: undefined }]].map(origins => total({ ranges, origins }, recent)), [1, 1, 1], JSON.stringify(first));
      assert.equal(total({ ranges, origins: [first, late] }, { since: PUBLISHED + 19 * DAY, until: PUBLISHED + 21 * DAY }), 1, 'and when the range was added');
    }
    assert.equal(total({ versions: ['1.0.0'], origins: [origin([], PUBLISHED), origin(['1.0.0'], PUBLISHED + 20 * DAY)] }, recent), 1, 'the same for a version');
  });

  test('OSV: a range that repeats the listed versions says nothing new', () => {
    const OLD = PUBLISHED - 90 * DAY, ranges = (...events) => [{ type: 'SEMVER', events }];
    const names = (versions, events, at, more = []) => readRows([osv('MAL-1', 'p', { published: iso(OLD), versions, ranges: ranges(...events), origins: [origin(versions, OLD), origin([], at, { ranges: ranges(...events) }), ...more] })], { since: OLD }).rows.map(r => r.versionRange);
    const both = ['1.0.0', '1.0.1'];
    assert.deepEqual(names(both, [{ introduced: '1.0.0' }, { last_affected: '1.0.1' }], PUBLISHED), ['= 1.0.0', '= 1.0.1']);
    // What is between a listed version and one that is not is not known, nor is what follows an open range.
    for (const events of [[{ introduced: '1.0.0' }, { last_affected: '1.0.2' }], [{ introduced: '1.0.0' }, { fixed: '1.0.2' }], [{ introduced: '1.0.0' }], [{ introduced: '0' }, { fixed: '1.0.2' }]]) {
      assert.deepEqual(names(both, events, PUBLISHED), ['= 1.0.0', '= 1.0.1', '?'], JSON.stringify(events));
      // Named with the versions, or just after.
      for (const at of [OLD, OLD + 5 * 60e3, OLD + HOUR]) assert.deepEqual(names(both, events, at), ['= 1.0.0', '= 1.0.1'], JSON.stringify(events));
    }
    // A range that no source names has no date: it only sums up the listed versions.
    const alone = readRows([osv('MAL-1', 'p', { published: iso(OLD), versions: both, ranges: ranges({ introduced: '1.0.0' }), origins: [origin(both, OLD + 8 * DAY)] })], { since: OLD }).rows;
    assert.deepEqual(alone.map(r => r.versionRange), ['= 1.0.0', '= 1.0.1']);
    // An advisory about every version gains nothing with a range.
    const whole = readRows([osv('MAL-1', 'p', { published: iso(OLD), versions: [], ranges: [...ALL, ...ranges({ introduced: '2.0.0' }, { fixed: '2.1.0' })], origins: [origin([], OLD, { ranges: ALL }), origin([], PUBLISHED, { ranges: ranges({ introduced: '2.0.0' }, { fixed: '2.1.0' }) })] })], { since: OLD }).rows;
    assert.deepEqual(whole.map(r => [r.versionRange, r.named_at]), [['*', undefined]]);
    // Even when the advisory was then restricted to that range.
    const restricted = readRows([osv('MAL-1', 'p', { published: iso(OLD), versions: [], ranges: ranges({ introduced: '2.0.0' }, { fixed: '2.1.0' }), origins: [origin([], OLD, { ranges: ALL }), origin([], PUBLISHED, { ranges: ranges({ introduced: '2.0.0' }, { fixed: '2.1.0' }) })] })], { since: OLD }).rows;
    assert.deepEqual(restricted.map(r => [r.versionRange, r.named_at]), [['?', undefined]]);
  });

  test('OSV: a range from 0 that comes with its versions does not hide a miss', () => {
    const range = [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '2.1.0' }] }], versions = ['1.0.0', '2.0.0'];
    const { rows } = readRows([osv('MAL-1', 'p', { versions, ranges: range, origins: [origin(versions, PUBLISHED, { ranges: range })] })]);
    const r = summarize(rows, [suspect('p', { outcome: 'clean' }), suspect('p', { version: '3.0.0' })]);
    assert.deepEqual([r.attacks[0].result, r.versions.total], ['scannedClean', 2]);
  });

  test('OSV: a range that an old advisory gained later does not make the date of another advisory older', () => {
    const events = [{ introduced: '2.0.0' }, { fixed: '2.1.0' }], ranges = [{ type: 'SEMVER', events }], OLD = PUBLISHED - 90 * DAY;
    const read = at => readRows([osv('MAL-1', 'p', { published: iso(OLD), ranges, origins: [origin(['1.0.0'], OLD), origin([], at, { ranges })] }), osv('MAL-2', 'p', { versions: ['3.0.0'], origins: [origin(['3.0.0'], PUBLISHED)] })]).rows;
    const lead = at => { const a = summarize(read(at), [suspect('p', { version: '3.0.0' })], { since: PUBLISHED - DAY, until: PUBLISHED + DAY }).attacks[0]; return [a.result, a.reason, a.leadHours]; };
    assert.deepEqual(lead(PUBLISHED), ['suspectBefore', undefined, 24]);
    // Named before the suspect, the range may be about it.
    assert.deepEqual(lead(PUBLISHED - 3 * DAY), ['suspectUncertain', 'versionRange', undefined]);
  });

  test('OSV: the total never goes down when an advisory gains a source or a range', () => {
    let seed = 1;
    const pick = list => list[(seed = seed * 48271 % 2147483647) % list.length];
    const RANGES = [[{ introduced: '0' }], [{ introduced: '0.0.0' }], [{ introduced: '0' }, { fixed: '1.5.0' }], [{ introduced: '1.0.0' }, { fixed: '1.5.0' }], [{ introduced: '2.0.0' }, { fixed: '2.1.0' }],
      [{ introduced: '2.0.0' }], [{ introduced: '2.0.0' }, { last_affected: '2.0.0' }], [{ introduced: '1.0.0' }, { fixed: '1.5.0' }, { introduced: '2.0.0' }]];
    const recent = { since: PUBLISHED - DAY, until: PUBLISHED + DAY }, periods = [{}, recent, { since: PUBLISHED - 90 * DAY, until: PUBLISHED - 30 * DAY }];
    const source = (versions, at, range) => origin(versions, at, range && { ranges: [{ type: 'SEMVER', events: range }] });
    // Never named before, unless a source names every version. A first source without its date, or edited since, does not say it.
    const news = [source(['7.0.0'], PUBLISHED), source([], PUBLISHED, [{ introduced: '7.0.0' }, { fixed: '7.1.0' }]), source(['1.0.0'], PUBLISHED, [{ introduced: '7.0.0' }])];
    const advisories = [], checks = [];
    const add = (published, sources, alone) => {
      const name = `p${advisories.length}`;
      advisories.push(osv(`MAL-${name}`, name, { published: iso(published), versions: [...new Set([...alone.versions, ...sources.flatMap(s => s.versions)])], ranges: [...alone.ranges, ...sources.flatMap(s => s.ranges || [])], origins: sources }));
      return name;
    };
    for (let i = 0; i < 600; i++) {
      const published = PUBLISHED - pick([0, 40, 80]) * DAY, sources = [], steps = [], gains = [];
      // What no source names, and a source without a date.
      const alone = { versions: pick([[], [], ['1.0.0']]), ranges: pick([[], [], [{ type: 'SEMVER', events: pick(RANGES) }]]) };
      let at = published;
      for (let n = 0; n < 5; n++) {
        at += pick([0, 0.5 * HOUR, 2 * HOUR, DAY, 20 * DAY, 40 * DAY, 40 * DAY]); // added after the others
        const versions = pick([[], ['1.0.0'], ['2.0.0'], ['1.0.0', '2.0.0']]);
        sources.push(source(versions, at, versions.length ? pick([null, ...RANGES]) : pick(RANGES)));
        if (!pick([1, 1, 1, 0])) delete sources.at(-1).modified_time;
        steps.push(add(published, sources, alone));
        const every = [alone, ...sources].some(s => s.ranges?.some(r => r.events.length === 1 && r.events[0].introduced === '0'));
        const dated = sources.every(s => s.modified_time) && (published === PUBLISHED || Date.parse(sources[0].modified_time) < PUBLISHED - HOUR);
        if (at <= PUBLISHED && !every && dated) gains.push(...news.map(more => add(published, [...sources, more], alone)));
      }
      const events = Array.from({ length: i % 3 }, () => ({ version: pick(['0.0.0', '1.0.0', '2.0.1', '3.0.0', '']), outcome: pick(['suspect', 'clean', 'dropped']), at: PUBLISHED + pick([-100, -1, 1]) * DAY }));
      checks.push({ steps, gains, events });
    }
    const rows = new Map(advisories.map(a => [a.affected[0].package.name, []]));
    for (const r of readRows(advisories, { since: -Infinity }).rows) rows.get(r.name).push(r);
    const total = (name, events, period) => summarize(rows.get(name), events.map(e => suspect(name, e)), period).packages.total;
    const of = name => JSON.stringify(advisories[Number(name.slice(1))]);
    let grew = 0;
    for (const { steps, gains, events } of checks) {
      for (const period of periods) {
        steps.reduce((last, name) => {
          const now = total(name, events, period);
          assert.ok(now >= last, `${last} -> ${now} ${JSON.stringify(period)} ${of(name)}`);
          if (last === 0 && now && name !== steps[0]) grew++;
          return now;
        }, 0);
      }
      for (const name of gains) assert.equal(total(name, events, recent), 1, of(name));
    }
    assert.ok(grew > 20 && checks.some(c => c.gains.length), `${grew} totals that grow`);
  });

  test('OSV: an older advisory is read when the package is in the period', () => {
    const old = more => osv('MAL-1', 'p', { published: iso(PUBLISHED - 90 * DAY), ...more });
    assert.equal(readRows([old()]).rows.length, 0);
    assert.equal(readRows([old()], { wanted: new Set(['npm/p']) }).rows.length, 1);
    assert.equal(readRows([old(), osv('MAL-2', 'p')]).rows.length, 2);
  });

  test('OSV: an unreadable advisory is counted, an incomplete file is refused', () => withDir(dir => {
    const zip = new AdmZip(), file = path.join(dir, 'a.zip');
    zip.addFile('MAL-1.json', Buffer.from('{"id":')); zip.addFile('MAL-2.json', Buffer.from(JSON.stringify(osv('MAL-2', 'p'))));
    zip.writeZip(file);
    const options = { since: 0, wanted: new Set() }, r = readOsv(file, options);
    assert.deepEqual([r.rows.length, r.unreadable], [1, 1]);
    const bytes = fs.readFileSync(file);
    fs.writeFileSync(file, bytes.subarray(0, bytes.length - 40));
    assert.throws(() => readOsv(file, options), /incomplete/);
    const patched = (at, value) => { const b = Buffer.from(bytes); b.writeUInt32LE(value, at); fs.writeFileSync(file, b); };
    patched(bytes.lastIndexOf('PK\x01\x02', undefined, 'latin1') + 20, 65 * 1024 * 1024); // an entry over the limit
    assert.throws(() => readOsv(file, options), /no malware/); // none is left to read
    patched(bytes.length - 6, 0xFFFFFFFF); // the list is said to be past the end
    assert.throws(() => readOsv(file, options), /incomplete/);
    fs.writeFileSync(file, bytes.subarray(10)); // the start is missing
    assert.throws(() => readOsv(file, options), /incomplete/);
    zipOf(file, []);
    assert.throws(() => readOsv(file, options), /no malware/);
  }));

  await asyncTest('OSV: the size of the download is checked first, and no package is named', () => withDir(async dir => {
    const real = globalThis.fetch, asked = [], file = path.join(dir, 'a.zip');
    const answer = (length, status = 200) => { globalThis.fetch = async (url, { redirect }) => { assert.equal(redirect, 'error'); asked.push(String(url)); return new Response('zip', { status, headers: length === null ? {} : { 'content-length': length } }); }; };
    try {
      answer('3'); await fetchOsv('npm', file);
      assert.equal(fs.readFileSync(file, 'utf8'), 'zip');
      for (const length of [String(5 * 1024 ** 3), null]) { answer(length); await assert.rejects(fetchOsv('pypi', file), /size/); }
      answer('3', 503); await assert.rejects(fetchOsv('npm', file), /503/);
    } finally { globalThis.fetch = real; }
    assert.ok(asked.every(u => /^https:\/\/osv-vulnerabilities\.storage\.googleapis\.com\/(npm|PyPI)\/all\.zip$/.test(u)), asked.join());
  }));

  test('SUMMARY: the alert lines are suspects, whatever was decided next', () => withDir(dir => {
    const row = (name, more) => JSON.stringify({ timestamp: iso(PUBLISHED - DAY), name, version: '1.0.0', ecosystem: 'npm', findings: [{ rule: 'MUADDIB-AST-006' }], ...more }) + '\n';
    fs.writeFileSync(path.join(dir, 'monitor-alerts.jsonl'), row('p') + row('tooling', { skipped: true }) + row('not-asked'));
    // The checks between two versions write there too, before the scan.
    fs.appendFileSync(path.join(dir, 'monitor-alerts.jsonl'), row('q', { temporalPublish: true, version: 'N/A' }) + row('q', { temporal: true }) + row('q', { temporalAst: true }) + row('q', { temporalMaintainer: true, version: 'N/A' }));
    const old = path.join(dir, 'monitor-alerts-2026-01-01T00-00-00-000Z.jsonl');
    fs.writeFileSync(old, row('p', { version: '0.9.0' }));
    const read = from => readAlertLines(dir, new Set(['npm/p', 'npm/q', 'npm/tooling']), from);
    assert.deepEqual(read(PUBLISHED - 30 * DAY), [{ ecosystem: 'npm', name: 'p', version: '1.0.0', at: PUBLISHED - DAY, outcome: 'suspect', line: true, rules: ['MUADDIB-AST-006'] }]);
    assert.equal(read(0).length, 2);
    assert.equal(read(PUBLISHED + 200 * DAY).length, 1); // a closed file is skipped, never the current one
  }));

  // The whole calculation, on files, with the lists given by the test.
  const run = async (dir, { github = [], truncated = '', osvRows = {}, args = {}, freeGb = 5 } = {}) => {
    const said = [], log = console.log, error = console.error, statfs = fs.statfsSync;
    fs.statfsSync = () => ({ bavail: freeGb * 1024, bsize: 1024 ** 2 }); // not the disk of this machine
    console.log = (...a) => said.push(a.join(' ')); console.error = console.log;
    try {
      const code = await runSummary({ dataDir: dir, archiveDir: path.join(dir, 'archive'), historyDir: path.join(dir, 'scan-history'), ledgerFile: path.join(dir, 'ledger.jsonl'),
        fetchAll: async eco => Object.assign(github.filter(a => a.ecosystem === eco), { truncated: eco === truncated }),
        fetchOsv: async (eco, file) => { if (osvRows[eco] instanceof Error) throw osvRows[eco]; zipOf(file, osvRows[eco]); },
        args: { json: false, since: PUBLISHED - DAY, until: PUBLISHED + DAY, maxPages: 30, ...args } });
      let report = null;
      try { report = JSON.parse(fs.readFileSync(path.join(dir, 'coverage-summary.json'), 'utf8')); } catch { /* none */ }
      return { code, report, text: said.join('\n') };
    } finally { console.log = log; console.error = error; fs.statfsSync = statfs; }
  };
  const LISTS = { npm: [osv('MAL-1', 'caught', { origins: [origin(['1.0.0'], PUBLISHED)] }), osv('MAL-2', 'missed')], pypi: [osv('MAL-3', 'absent', { ecosystem: 'PyPI' })] };
  const fill = dir => {
    fs.mkdirSync(path.join(dir, 'scan-history'));
    const at = PUBLISHED - 2 * DAY, scan = (name, out, more) => JSON.stringify({ k: 's', at: at + 1000, eco: 'npm', name, v: '1.0.0', out, ...more }) + '\n';
    fs.writeFileSync(path.join(dir, 'scan-history/2026-06-08.jsonl'), JSON.stringify({ k: 'b', at }) + '\n' + scan('caught', 'suspect', { alert: 0 }) + scan('missed', 'clean'));
    fs.writeFileSync(path.join(dir, 'monitor-alerts.jsonl'), JSON.stringify({ timestamp: iso(at), name: 'caught', version: '1.0.0', ecosystem: 'npm', findings: [{ rule: 'MUADDIB-AST-006' }] }) + '\n');
  };

  await asyncTest('SUMMARY: the whole calculation, with words that keep the two facts apart', () => withDir(async dir => {
    fill(dir);
    // GitHub names the same version a day later.
    const { code, report, text } = await run(dir, { osvRows: LISTS, github: [{ ...advisory('caught', { published_at: iso(PUBLISHED + HOUR), updated_at: iso(PUBLISHED + HOUR) }) }] });
    assert.equal(code, 0, text);
    assert.deepEqual([report.packages.total, report.packages.suspectBefore, report.packages.scannedClean, report.packages.noTrace], [3, 1, 1, 1]);
    const { package: name, leadHours, alertDecided, origin: from } = report.attacks.find(a => a.result === 'suspectBefore');
    assert.deepEqual([name, leadHours, alertDecided, from], ['npm/caught', 48, 'no', 'rules']);
    assert.match(text, /classified suspect before the advisory/i);
    assert.match(text, /alert decided/i);
    assert.match(text, /0 already named before/);
    assert.doesNotMatch(text, /could not be read/);
    assert.match(text, /does not say whether a message was sent/i);
    assert.doesNotMatch(text, /could not be read|no alert line/i);
    assert.deepEqual(fs.readdirSync(dir).filter(f => /osv/i.test(f)), []);
    assert.doesNotMatch(text, /caught|missed\b.*npm\//);
  }));

  await asyncTest('SUMMARY: the file and the text give the same groups, from the real start of the history', () => withDir(async dir => {
    fill(dir);
    const from = (await run(dir, { osvRows: LISTS })).report.covered.from, day = ms => ({ published: iso(ms), modified: iso(ms), origins: [origin(['1.0.0'], ms)] });
    const npm = [...LISTS.npm, osv('MAL-7', 'early', day(Date.parse(from) - HOUR)), osv('MAL-8', 'late', day(Date.parse(from) + HOUR)), osv('MAL-9', 'late', { ...day(Date.parse(from) + HOUR), versions: ['2.0.0'] })];
    const { report, text } = await run(dir, { osvRows: { ...LISTS, npm }, args: { since: Date.parse(from) - DAY } });
    const p = report.packages, of = name => why(report.attacks.find(a => a.package === `npm/${name}`));
    assert.deepEqual([of('early'), of('late'), report.notJudgeable], ['beforeHistory', 'noTrace', { beforeHistory: 1 }]);
    assert.equal(p.suspectBefore + p.suspectAfter + p.suspectUncertain + report.missed + p.notJudgeable, p.total);
    assert.match(text, new RegExp(`Missed: ${report.missed}\\n`));
    assert.match(text, /Not judgeable: 1 \(beforeHistory 1\)/);
    assert.match(text, /no detection rate/i);
  }));

  await asyncTest('SUMMARY: the scan ledger can start before the history', () => withDir(async dir => {
    fill(dir);
    const from = PUBLISHED - 2 * DAY, day = { published: iso(from - DAY), modified: iso(from - DAY), origins: [origin(['1.0.0'], from - DAY)] };
    const lists = { osvRows: { ...LISTS, npm: [...LISTS.npm, osv('MAL-7', 'early', day)] }, args: { since: from - 2 * DAY } };
    const early = async at => {
      if (at) fs.writeFileSync(path.join(dir, 'ledger.jsonl'), JSON.stringify({ ts: iso(at), name: 'other', version: '1.0.0', ecosystem: 'npm', outcome: 'clean' }) + '\n');
      const { report, text } = await run(dir, lists);
      assert.match(text, new RegExp(`before the scan history \\(${report.recordedFrom}\\)`));
      return [why(report.attacks.find(a => a.package === 'npm/early')), report.recordedFrom];
    };
    assert.deepEqual(await early(), ['beforeHistory', iso(from)]);
    assert.deepEqual(await early(from + HOUR), ['beforeHistory', iso(from)]);
    assert.deepEqual(await early(from - 2 * DAY), ['noTrace', iso(from - 2 * DAY)]);
  }));

  await asyncTest('SUMMARY: a GitHub list that was not read to its end is said', () => withDir(async dir => {
    fill(dir);
    const github = [advisory('other', { published_at: iso(PUBLISHED - 2 * DAY) })];
    const text = async truncated => { const r = await run(dir, { github, truncated, osvRows: LISTS }); assert.equal(r.code, 0, r.text); return r.text; };
    assert.match(await text('npm'), /not every GitHub advisory was read/i);
    assert.doesNotMatch(await text(''), /not every GitHub advisory/i);
  }));

  await asyncTest('SUMMARY: nothing is downloaded without 5 GB free', () => withDir(async dir => {
    fill(dir);
    const code = async freeGb => (await run(dir, { osvRows: LISTS, freeGb })).code;
    assert.deepEqual([await code(4), await code(5)], [1, 0]);
  }));

  await asyncTest('SUMMARY: the alert lines of the 90 days before the period are read', () => withDir(async dir => {
    fill(dir);
    const old = days => { const day = iso(PUBLISHED - days * DAY); fs.writeFileSync(path.join(dir, `monitor-alerts-${day.replace(/[:.]/g, '-')}.jsonl`), JSON.stringify({ timestamp: day, name: 'missed', version: '1.0.0', ecosystem: 'npm', findings: [] }) + '\n'); };
    const github = [advisory('missed', { updated_at: iso(PUBLISHED) })];
    const result = async () => (await run(dir, { github, osvRows: LISTS })).report.attacks.find(a => a.package === 'npm/missed');
    old(120); assert.equal((await result()).result, 'scannedClean');
    old(85); assert.equal((await result()).leadHours, 85 * 24);
  }));

  await asyncTest('SUMMARY: what is missing from the calculation is said', () => withDir(async dir => {
    fill(dir); fs.unlinkSync(path.join(dir, 'monitor-alerts.jsonl'));
    const { code, text } = await run(dir, { osvRows: { ...LISTS, npm: [...LISTS.npm, { id: 'MAL-9', affected: 3 }] } });
    assert.equal(code, 0, text);
    assert.match(text, /1 OSV advisories could not be read/); assert.match(text, /no alert line/i);
  }));

  // An older OSV advisory about a package that only GitHub names in the period.
  await asyncTest('SUMMARY: the date comes from the other source, even before the period', () => withDir(async dir => {
    fill(dir);
    const old = osv('MAL-1', 'caught', { published: iso(PUBLISHED - 30 * DAY), modified: iso(PUBLISHED - 30 * DAY) });
    const { report } = await run(dir, { github: [advisory('caught', { updated_at: iso(PUBLISHED) })], osvRows: { ...LISTS, npm: [old, LISTS.npm[1]] } });
    const { result, publishedAt } = report.attacks.find(a => a.package === 'npm/caught');
    assert.deepEqual([result, publishedAt], ['suspectAfter', iso(PUBLISHED - 30 * DAY)]);
  }));

  await asyncTest('SUMMARY: an archive record says which rules found the version', () => withDir(async dir => {
    fill(dir);
    fs.mkdirSync(path.join(dir, 'archive/2026-06-08'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'archive/2026-06-08/a.json'), JSON.stringify({ package: 'absent', ecosystem: 'pypi', version: '1.0.0', timestamp: iso(PUBLISHED - DAY), priority: 'T2', rules_triggered: ['pypi_malicious_package'] }));
    const { report } = await run(dir, { osvRows: { ...LISTS, pypi: [osv('MAL-3', 'absent', { ecosystem: 'PyPI', origins: [origin(['1.0.0'], PUBLISHED)] })] } });
    const { result, alertDecided, origin: from } = report.attacks.find(a => a.package === 'pypi/absent');
    assert.deepEqual([result, alertDecided, from], ['suspectBefore', 'unknown', 'list']);
  }));

  await asyncTest('SUMMARY: a GitHub advisory edited after its publication does not date a version alone', () => withDir(async dir => {
    fill(dir);
    const result = async (updated_at, osvRows = [LISTS.npm[1]]) => (await run(dir, { github: [advisory('caught', { updated_at })], osvRows: { ...LISTS, npm: osvRows } }))
      .report.attacks.find(a => a.package === 'npm/caught').result;
    for (const unsure of [iso(PUBLISHED + 3 * DAY), null]) {
      assert.equal(await result(unsure), 'suspectUncertain');
      assert.equal(await result(unsure, LISTS.npm), 'suspectBefore');
    }
    assert.equal(await result(iso(PUBLISHED)), 'suspectBefore');
  }));

  await asyncTest('SUMMARY: without every list there is no summary, and the last one stays', () => withDir(async dir => {
    assert.equal((await run(dir, { osvRows: LISTS })).code, 1); // no scan data
    fill(dir);
    fs.writeFileSync(path.join(dir, 'coverage-summary.json'), '{"last":true}');
    for (const lists of [{ osvRows: { ...LISTS, pypi: new Error('HTTP 503') } }, { osvRows: LISTS, github: [advisory('p')], truncated: 'npm' }]) {
      const { code, report, text } = await run(dir, lists);
      assert.deepEqual([code, report], [1, { last: true }]);
      assert.match(text, /no summary/i);
    }
  }));
}

module.exports = { runCoverageSummaryTests };
