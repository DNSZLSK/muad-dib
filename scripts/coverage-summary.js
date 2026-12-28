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
const RESULTS = ['suspectBefore', 'suspectAfter', 'suspectUncertain', ...MISSED]; // best first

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

/** What happened to one version named by `rows`. `events`: everything recorded about the package. */
function assess(rows, version, events) {
  const oldest = list => Math.min(...list.map(r => timeOf(r.published_at)));
  const published = oldest(rows), sure = oldest(rows.filter(r => !r.doubt)); // Infinity without a sure date
  const named = e => rows.some(r => inRange(r.versionRange, e.version));
  // The line and the archive record are written before the review that can clear the scan.
  const cleared = events.filter(e => e.outcome === 'llm_benign' && e.version === version);
  const mine = events.filter(e => (!e.version || e.version === version) && !((e.line || e.archived) && cleared.some(c => sameScan(c, e))));
  const isSuspect = e => e.outcome === 'suspect' || e.outcome === 'confirmed', suspects = mine.filter(e => e.version && isSuspect(e));
  const dating = rows.filter(r => !r.doubt || r.named_at); // the other ones do not say when the version was named
  const base = { version, publishedAt: isoOf(published), namedAt: isoOf(Math.min(...(dating.length ? dating : rows).map(namedAt))) };
  if (!suspects.length) {
    const seen = mine.map(e => !named(e) || isSuspect(e) ? 'noVerdict' : e.outcome === 'dropped' ? 'abandoned' : classOfEvent({ versionRange: '*' }, e)[0]);
    return { ...base, result: MISSED.find(c => seen.includes(c)) || (events.length ? 'otherVersion' : 'noTrace') };
  }
  const known = suspects.filter(e => e.ecosystem && Number.isFinite(e.at)).sort((a, b) => a.at - b.at), first = known[0];
  const reason = !suspects.some(named) ? 'versionRange'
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
 * Pure core. A version is in the period where an advisory first named it. A package counts once, with the
 * best result of its versions, and with its first suspect when two are equal.
 * @param {Array<{ecosystem,name,versionRange,published_at,withdrawn,doubt,named_at}>} advisories
 * @param {Array} events  see classifyCoverage; `line`: an alert line, `rules`: what it reported
 */
function summarize(advisories, events, { since = -Infinity, until = Infinity } = {}) {
  const excluded = { withdrawn: new Set(), noDate: new Set() }, byPackage = new Map(), seen = groupEvents(events), versions = [], attacks = [];
  for (const a of advisories) {
    const key = keyOf(a.ecosystem, a.name), at = namedAt(a);
    if (timeOf(a.published_at) === null) { excluded.noDate.add(key); continue; }
    if (a.withdrawn) { if (at >= since && at < until) excluded.withdrawn.add(key); continue; }
    if (!byPackage.has(key)) byPackage.set(key, []);
    byPackage.get(key).push(a);
  }
  for (const [key, rows] of byPackage) {
    const found = seen.get(key) || [], names = new Set([...rows.map(r => /^= (\S+)$/.exec(r.versionRange)?.[1]).filter(Boolean), ...found.map(e => e.version).filter(Boolean)]);
    const results = [];
    for (const version of names.size ? names : [null]) {
      const naming = rows.filter(r => inRange(r.versionRange, version) !== false)
        .map(r => inRange(r.versionRange, version) ? r : { ...r, doubt: 'versionRange', named_at: undefined });
      if (!naming.length) continue;
      const r = { package: key, ...assess(naming, version, found) }, at = timeOf(r.namedAt);
      if (at >= since && at < until) results.push(r);
    }
    if (!results.length) continue;
    versions.push(...results);
    attacks.push(results.reduce((a, b) => (RESULTS.indexOf(a.result) - RESULTS.indexOf(b.result) || (timeOf(a.firstSuspectAt) ?? 0) - (timeOf(b.firstSuspectAt) ?? 0)) <= 0 ? a : b));
  }
  const of = result => attacks.filter(a => a.result === result), leads = of('suspectBefore').map(a => a.leadHours).sort((a, b) => a - b);
  const facts = list => ({ origin: count(list, 'origin'), alertDecided: count(list, 'alertDecided') });
  return { packages: byResult(attacks), versions: byResult(versions), medianLeadHours: leads.length ? leads[leads.length >> 1] : null,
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
  console.log(`\n  Packages with a public malware advisory, ${r.since} to ${r.until}: ${p.total} (${r.versions.total} versions)`);
  for (const [result, when] of [['suspectBefore', 'before'], ['suspectAfter', 'after']]) {
    console.log(`\n  Classified suspect ${when} the advisory: ${p[result]} (${r.versions[result]} versions)${when === 'before' && p[result] ? `, median lead ${r.medianLeadHours} h` : ''}`);
    console.log(`    found by     : ${list(r[when].origin)}\n    alert decided: ${list(r[when].alertDecided)}`);
  }
  console.log(`\n  Classified suspect, not comparable with the advisory: ${p.suspectUncertain} (${list(r.uncertain)})`);
  console.log(`\n  Missed: ${MISSED.reduce((n, c) => n + p[c], 0)}\n${MISSED.map(c => `    ${c.padEnd(13)}: ${p[c]}`).join('\n')}\n`);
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
    const { covered, events } = readEvents(sources, wanted);
    if (!covered) return stop('no scan history and no scan ledger');
    const lines = readAlertLines(sources.dataDir, wanted, since - LOOK_BACK_MS);
    const report = { generatedAt: isoOf(Date.now()), since: isoOf(since), until: isoOf(until), covered: { ...covered, from: isoOf(covered.from), to: isoOf(covered.to) }, unreadable,
      limits: ['"alert decided" is the decision of the scan. It does not say whether a message was sent.',
        `"noTrace": not scanned, or published before the scan history (${isoOf(covered.from)}).`,
        ...(unreadable ? [`${unreadable} OSV advisories could not be read.`] : []),
        ...(lines.length ? [] : ['No alert line about these packages: "found by" may be unknown.'])],
      ...summarize(rows, [...events, ...lines], { since, until }) };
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

module.exports = { MISSED, originOf, parseArgs, readAlertLines, runSummary, summarize };
