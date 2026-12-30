#!/usr/bin/env node
/**
 * scripts/coverage-summary.js - the packages confirmed malicious by a public advisory in a period, and what the
 * monitor made of them: classified suspect before or after the advisory, or missed and why.
 *
 * Same data as coverage-audit.js, plus the alert lines and OSV. The oldest advisory of the two sources gives the date.
 *
 * Two facts are kept apart:
 *   classified suspect  the scan reported the version (`suspectBefore`, `suspectAfter`)
 *   alert decided       the scan, or the sandbox after it, decided to alert (`alertDecided`). Nothing records whether
 *                       a message was sent.
 *
 * `suspectUncertain` is never a lead: the date of the version in the advisory is not known (see osv-malware.js), or
 * the date, the version range or the ecosystem of the suspect. `origin` says what the first scan reported: `rules`
 * (ours), `list` (a name, hash, domain or string already known as malicious), `both`.
 *
 * Usage: node scripts/coverage-summary.js [--since DATE] [--until DATE] [--json] [--max-pages 30]
 *   default: the last 7 days. Written to data/coverage-summary.json. No package name is sent.
 */
'use strict';

const fs = require('fs');
const path = require('path');
const { CLASSES, classOfEvent, defaultSources, eachLine, groupEvents, inRange, isoOf, keyOf, listDir, readAdvisories, readEvents, timeOf } = require('./coverage-audit.js');
const { SAME_TIME_MS, fetchOsv, readOsv } = require('./osv-malware.js');
const { RULES } = require('../src/rules/index.js');

const DAY_MS = 24 * 60 * 60 * 1000;
const LOOK_BACK_MS = 90 * DAY_MS;            // alert lines read before the period
const MIN_FREE_BYTES = 5 * 1024 ** 3;
const SAME_SCAN_MS = 10 * 60 * 1000;         // the sandbox runs between the archive record and the alert line

const MISSED = CLASSES.slice(CLASSES.indexOf('scannedClean')).flatMap(c => c === 'noVerdict' ? ['abandoned', c] : c); // noVerdict: failed or filtered
// Best first. `suspectQuiet`: found by the second pass of the monitor, that never alerts (pypi-wide.js): not a suspect that
// counts, not a miss. `notJudgeable` is last: a package with a miss is a miss. Its reasons: see notJudged, and `versionUncertain`
// (recorded, not suspect, and nothing says if the advisory is about that version).
const RESULTS = ['suspectBefore', 'suspectAfter', 'suspectUncertain', 'suspectQuiet', ...MISSED, 'notJudgeable'];
const REASONS = ['versionUncertain', 'olderAdvisory', 'beforeHistory'];

const LIST_TYPES = ['known_malicious_package', 'pypi_malicious_package', 'dependency_ioc_match', 'known_malicious_hash', 'ioc_match', 'ioc_string_match',
  'stub_with_string_ioc', 'shai_hulud_marker', 'sandbox_known_exfil_domain'];
const LIST_RULES = new Set(LIST_TYPES.flatMap(t => [t, RULES[t]?.id]));

/** When the advisory named the version: gives the period. The lead uses the date of the advisory. */
const namedAt = row => row.named_at ?? timeOf(row.published_at);

function originOf(rules) {
  const known = rules.filter(r => r !== 'MUADDIB-UNK-001'), listed = known.filter(r => LIST_RULES.has(r)).length;
  if (!known.length) return 'unknown';
  return !listed ? 'rules' : listed === known.length ? 'list' : 'both';
}

const sameScan = (a, b) => Math.abs(a.at - b.at) <= SAME_SCAN_MS;

/** `no` needs a recorded decision for each time the version was suspect: an alert line or an archive record has none. */
function alertDecided(suspects, published) {
  const yes = suspects.filter(e => e.alert === true), no = suspects.filter(e => e.alert === false);
  if (yes.length) return yes.some(e => e.at < published) ? 'before' : 'after';
  return suspects.every(e => e.alert === false || ((e.line || e.archived) && no.some(n => sameScan(n, e)))) ? 'no' : 'unknown';
}

const isSuspect = e => e.outcome === 'suspect' || e.outcome === 'confirmed';
const classOfScan = e => e.outcome === 'dropped' ? 'abandoned' : classOfEvent({ versionRange: '*' }, e)[0];

/**
 * Why a version without a trace says nothing about the monitor, or null when it is a miss. `olderAdvisory`: named before
 * the period. `beforeHistory`: named before the first scan recorded. A new advisory about a new version is judged,
 * whatever older ones say of the package. `asking`: the advisories of the period that ask about this version.
 */
function notJudged(rows, asking, version, { since, historyFrom }) {
  const names = r => inRange(r.versionRange, version) === true;
  const reasonOf = naming => {
    // Only added to an advisory: the version may be as old as it is. With an advisory of its own, the addition has its date.
    const onlyAdded = naming.every(r => r.doubt === 'versionAddedLater');
    const date = Math.min(...naming.map(r => onlyAdded ? timeOf(r.published_at) : namedAt(r)));
    if (date >= historyFrom && (onlyAdded || date >= since)) return null;
    return date < since ? 'olderAdvisory' : 'beforeHistory';
  };
  // Each advisory asks its own question. A range is only the same as itself; `?` is not even that.
  const reasons = asking.map(a => reasonOf(rows.filter(r => r === a || names(r) || (r.versionRange === a.versionRange && a.versionRange !== '?'))));
  return reasons.includes(null) ? null : REASONS.find(r => reasons.includes(r));
}

/**
 * What happened to one version. `rows`: every advisory that may name it, for the date. `certain`: one of the period
 * does name it. `events`: everything recorded about the package. `unjudged`: see notJudged, asked without a trace only.
 */
function assess(rows, version, certain, events, unjudged) {
  // A range that may name the version cannot have done it before it was added to its advisory.
  const oldest = list => Math.min(...list.map(r => r.doubt === 'versionRange' ? namedAt(r) : timeOf(r.published_at)));
  const published = oldest(rows), sure = oldest(rows.filter(r => !r.doubt)); // Infinity without a sure date
  // The line and the archive record are written before the review that can clear the scan.
  const cleared = events.filter(e => e.outcome === 'llm_benign' && e.version === version);
  const mine = events.filter(e => e.version && e.version === version && !((e.line || e.archived) && cleared.some(c => sameScan(c, e))));
  const suspects = mine.filter(isSuspect), base = { version, publishedAt: isoOf(published) };
  if (!suspects.length) {
    const unsure = !certain && mine.length > 0;
    if (unsure && events.some(e => !e.version && isSuspect(e))) return { ...base, result: 'suspectUncertain', reason: 'versionRange' };
    // A package can be given up, or wait, before its version is read.
    const unread = events.filter(e => !e.version).map(classOfScan).map(c => c === 'abandoned' || c === 'waiting' ? c : 'noVerdict');
    const seen = [...unread, ...mine.map(classOfScan)], reason = unsure ? 'versionUncertain' : seen.length ? null : unjudged();
    if (reason) return { ...base, result: 'notJudgeable', reason };
    return { ...base, result: RESULTS.find(c => seen.includes(c)) || (events.length ? 'otherVersion' : 'noTrace') };
  }
  const known = suspects.filter(e => e.ecosystem && Number.isFinite(e.at)).sort((a, b) => a.at - b.at), first = known[0];
  const reason = !certain ? 'versionRange'
    : !first ? (suspects.some(e => e.ecosystem) ? 'suspectDate' : 'ecosystem')
      : sure === Infinity || (first.at >= published && first.at < sure) ? (rows.find(r => r.doubt === 'versionAddedLater') || rows.find(r => r.doubt)).doubt : null;
  if (reason) return { ...base, result: 'suspectUncertain', reason };
  const before = first.at < published;
  return { ...base, result: before ? 'suspectBefore' : 'suspectAfter', firstSuspectAt: isoOf(first.at),
    ...(before && { leadHours: Math.round((published - first.at) / 36e3) / 100 }), alertDecided: alertDecided(known, published),
    origin: originOf(known.filter(e => sameScan(e, first)).flatMap(e => e.rules || [])) };
}

const count = (list, field) => { const n = {}; for (const x of list) n[x[field]] = (n[x[field]] || 0) + 1; return n; };
const byResult = list => ({ total: list.length, ...Object.fromEntries(RESULTS.map(r => [r, 0])), ...count(list, 'result') });

/**
 * Pure core. Every package with an advisory in the period counts, once, with the best result of the versions those
 * advisories name, and with its first suspect when two are equal. An older advisory only makes the date older.
 * @param {Array<{ecosystem,name,versionRange,published_at,withdrawn,doubt,named_at}>} advisories
 * @param {Array} events  see classifyCoverage; `line`: an alert line, `rules`: what it reported
 * @param {{since,until,historyFrom}} period  `historyFrom`: the start of the scan history
 */
function summarize(advisories, events, { since = -Infinity, until = Infinity, historyFrom = -Infinity } = {}) {
  const excluded = { withdrawn: new Set(), noDate: new Set() }, byPackage = new Map(), seen = groupEvents(events), versions = [], attacks = [];
  let alreadyNamed = 0;
  for (const a of advisories) {
    const key = keyOf(a.ecosystem, a.name), at = namedAt(a);
    if (timeOf(a.published_at) === null) { excluded.noDate.add(key); continue; }
    if (a.withdrawn) { if (at >= since && at < until) excluded.withdrawn.add(key); continue; }
    if (!byPackage.has(key)) byPackage.set(key, []);
    byPackage.get(key).push(a);
  }
  for (const [key, rows] of byPackage) {
    const current = rows.filter(r => namedAt(r) >= since && namedAt(r) < until);
    if (!current.length) continue;
    if (rows.some(r => timeOf(r.published_at) < since)) alreadyNamed++;
    const found = seen.get(key) || [], scanned = found.map(e => e.version).filter(Boolean);
    const named = [...scanned, ...rows.map(r => /^= (\S+)$/.exec(r.versionRange)?.[1]).filter(Boolean)];
    // Each advisory of the period counts: one that names no version we know still stands for a version (null).
    const versionsOf = r => [...named.filter(v => inRange(r.versionRange, v)), ...scanned.filter(v => inRange(r.versionRange, v) === null)];
    const names = new Set(current.flatMap(r => versionsOf(r).length ? versionsOf(r) : [null]));
    const results = [...names].map(version => {
      const naming = rows.filter(r => inRange(r.versionRange, version) !== false)
        .map(r => inRange(r.versionRange, version) ? r : { ...r, doubt: 'versionRange' });
      const asking = current.filter(r => version ? inRange(r.versionRange, version) : !versionsOf(r).length);
      return { package: key, ...assess(naming, version, current.some(r => inRange(r.versionRange, version)), found, () => notJudged(rows, asking, version, { since, historyFrom })) };
    });
    versions.push(...results);
    attacks.push(results.reduce((a, b) => (RESULTS.indexOf(a.result) - RESULTS.indexOf(b.result) || REASONS.indexOf(a.reason) - REASONS.indexOf(b.reason) || (timeOf(a.firstSuspectAt) ?? 0) - (timeOf(b.firstSuspectAt) ?? 0)) <= 0 ? a : b));
  }
  const of = result => attacks.filter(a => a.result === result), leads = of('suspectBefore').map(a => a.leadHours).sort((a, b) => a - b);
  const facts = list => ({ origin: count(list, 'origin'), alertDecided: count(list, 'alertDecided') });
  // The groups: suspectBefore, suspectAfter, suspectUncertain, suspectQuiet, missed and notJudgeable. Every package is in one of them.
  return { alreadyNamed, packages: byResult(attacks), versions: byResult(versions), missed: attacks.filter(a => MISSED.includes(a.result)).length, notJudgeable: count(of('notJudgeable'), 'reason'), medianLeadHours: leads.length ? Math.round((leads[(leads.length - 1) >> 1] + leads[leads.length >> 1]) * 50) / 100 : null,
    before: facts(of('suspectBefore')), after: facts(of('suspectAfter')), uncertain: count(of('suspectUncertain'), 'reason'),
    // Packages without any other advisory.
    excluded: Object.fromEntries(Object.entries(excluded).map(([why, keys]) => [why, [...keys].filter(k => !byPackage.has(k)).length])), attacks };
}

/** One line for each version classified suspect, written before the decision to alert. The checks between two versions write there too. */
function readAlertLines(dir, wanted, from) {
  const events = [];
  for (const file of listDir(dir).filter(f => /^monitor-alerts[\dTZ-]*\.jsonl$/.test(f)).sort()) {
    const closed = /-(\d{4}-\d\d-\d\d)T/.exec(file);
    if (closed && timeOf(closed[1]) + DAY_MS < from) continue;
    eachLine(path.join(dir, file), r => {
      if (r.skipped || r.temporal || r.temporalAst || r.temporalPublish || r.temporalMaintainer || typeof r.name !== 'string' || !wanted.has(keyOf(r.ecosystem, r.name))) return;
      events.push({ ecosystem: r.ecosystem, name: r.name, version: r.version, at: timeOf(r.timestamp), outcome: 'suspect', line: true,
        rules: [...new Set((r.findings || []).map(f => f.rule).filter(Boolean))] });
    });
  }
  return events;
}

function print(r) {
  const p = r.packages, list = o => Object.entries(o).map(([k, n]) => `${k} ${n}`).join(', ') || 'none';
  console.log(`\n  Packages with a public malware advisory, ${r.since} to ${r.until}: ${p.total} (${r.versions.total} versions), ${r.alreadyNamed} already named before`);
  for (const [result, when] of [['suspectBefore', 'before'], ['suspectAfter', 'after']]) {
    console.log(`\n  Classified suspect ${when} the advisory: ${p[result]} (${r.versions[result]} versions)${when === 'before' && p[result] ? `, median lead ${r.medianLeadHours} h` : ''}`);
    console.log(`    found by     : ${list(r[when].origin)}\n    alert decided: ${list(r[when].alertDecided)}`);
  }
  console.log(`\n  Classified suspect, not comparable with the advisory: ${p.suspectUncertain} (${list(r.uncertain)})`);
  console.log(`\n  Suspect in silent mode only, never alerted: ${p.suspectQuiet}`);
  console.log(`\n  Missed: ${r.missed}\n${MISSED.map(c => `    ${c.padEnd(13)}: ${p[c]}`).join('\n')}`);
  console.log(`\n  Not judgeable: ${p.notJudgeable} (${list(r.notJudgeable)})\n`);
  console.log(`  Not counted: ${r.excluded.withdrawn} withdrawn, ${r.excluded.noDate} without a date\n`);
  for (const limit of r.limits) console.log(`  ${limit}`);
}

/** Without every list, or without scan data, there is no summary and the last one stays. */
async function runSummary({ fetchAll, fetchOsv: download, args: { since, until, maxPages, json }, ...sources }) {
  const stop = reason => { console.error(`[coverage-summary] no summary: ${reason}. The last one is kept.`); return 1; };
  const file = path.join(sources.dataDir, 'coverage-summary-osv.zip');
  try {
    const { bavail, bsize } = fs.statfsSync(sources.dataDir);
    if (bavail * bsize < MIN_FREE_BYTES) return stop('less than 5 GB free');
    let github;
    try { github = await readAdvisories(fetchAll, maxPages); } catch (err) { return stop(err.message); }
    if (github.short(since)) return stop(`the ${github.short(since)} advisories stop before the start of the period (--max-pages)`);
    // An edited GitHub advisory does not say what changed.
    const rows = github.rows.map(r => ({ ...r, doubt: (timeOf(r.updated_at) ?? Infinity) <= timeOf(r.published_at) + SAME_TIME_MS ? null : 'noReliableDate' }));
    const recent = new Set(rows.filter(r => timeOf(r.published_at) >= since).map(r => keyOf(r.ecosystem, r.name)));
    let unreadable = 0;
    for (const eco of ['npm', 'pypi']) {
      try {
        await download(eco, file);
        const osv = readOsv(file, { since, wanted: recent });
        for (const r of osv.rows) rows.push(r);
        unreadable += osv.unreadable;
      } catch (err) { return stop(`the OSV ${eco} list could not be read (${err.message})`); }
    }
    const wanted = new Set(rows.map(r => keyOf(r.ecosystem, r.name)));
    const { covered, recordedFrom, events } = readEvents(sources, wanted);
    if (!covered) return stop('no scan history and no scan ledger');
    const lines = readAlertLines(sources.dataDir, wanted, since - LOOK_BACK_MS);
    const report = { generatedAt: isoOf(Date.now()), since: isoOf(since), until: isoOf(until), covered: { ...covered, from: isoOf(covered.from), to: isoOf(covered.to) }, recordedFrom: isoOf(recordedFrom), unreadable,
      limits: ['"alert decided" is the decision of the scan. It does not say whether a message was sent.',
        `"noTrace": not scanned, or published before the scan history (${isoOf(recordedFrom)}).`,
        '"Not judgeable": nothing was recorded, and the version was named before the scan history ("beforeHistory") or by an advisory older than the period ("olderAdvisory"); or a version was recorded, and the advisory may be about another one ("versionUncertain").',
        'A suspect counts whatever its date, a miss does not: they give no detection rate.',
        ...(github.short(null) ? ['Not every GitHub advisory was read (--max-pages): an older date may be missing, and a lead may be too long.'] : []),
        ...(unreadable ? [`${unreadable} OSV advisories could not be read.`] : []),
        ...(lines.length ? [] : ['No alert line about these packages: "found by" may be unknown.'])],
      ...summarize(rows, [...events, ...lines], { since, until, historyFrom: recordedFrom }) };
    require('../src/monitor/state.js').atomicWriteFileSync(path.join(sources.dataDir, 'coverage-summary.json'), JSON.stringify(report, null, 2));
    if (json) console.log(JSON.stringify(report, null, 2)); else print(report);
    return 0;
  } finally { fs.rmSync(file, { force: true }); }
}

function parseArgs(argv, now = Date.now()) {
  const { values } = require('util').parseArgs({ args: argv.slice(2), options: { since: { type: 'string' }, until: { type: 'string' }, json: { type: 'boolean' }, 'max-pages': { type: 'string' } } });
  const date = (v, otherwise) => { const t = v === undefined ? otherwise : timeOf(v); if (t === null) throw new Error(`not a date: ${v}`); return t; };
  const until = date(values.until, now);
  return { until, since: date(values.since, until - 7 * DAY_MS), json: Boolean(values.json), maxPages: Number(values['max-pages']) || 30 };
}

if (require.main === module) {
  Promise.resolve().then(() => runSummary({ args: parseArgs(process.argv), ...defaultSources(), fetchOsv }))
    .then(code => process.exit(code)).catch(err => { console.error(`[coverage-summary] no summary: ${err.message}`); process.exit(2); });
}

module.exports = { MISSED, RESULTS, originOf, parseArgs, readAlertLines, runSummary, summarize };
