#!/usr/bin/env node
/**
 * scripts/coverage-audit.js - what the monitor did with the npm and PyPI packages that a GitHub
 * malware advisory names. Each package is in one class, the best one over its advisories:
 *
 *   alertedBefore     alert on the version of the advisory, before it was published (the rate)
 *   alertedAfter      alert, but not before the advisory
 *   alertedUncertain  alert whose date, version or ecosystem is not known (see `uncertain`)
 *   decisionUnknown   suspect whose decision to alert is not recorded
 *   suspectNoAlert    suspect, not alerted
 *   scannedClean      read entirely, nothing reported: a detection miss
 *   notFullyRead      read in part, nothing reported
 *   noVerdict         dropped, given up, failed, or no usable outcome
 *   waiting           still on the waiting list
 *   otherVersion      only other versions were seen
 *   noTrace           nothing recorded in the period covered
 *
 * Sources: the scan history (30 days), the scan ledger (hours, but the only one that names dropped
 * and waiting versions), the versions given up, and the tarball archive. The archive also keeps
 * versions for evaluation: being in it is not an alert.
 *
 * Only advisories published since the start of the recorded period are counted (--since, --all).
 * Missed packages go to data/gt-proposals.json for review: nothing is added to the ground truth.
 *
 * Usage: node scripts/coverage-audit.js [--all | --since 2026-06-01T00:00:00Z] [--json] [--max-pages 30]
 */
'use strict';

const fs = require('fs');
const path = require('path');
const { LATE_DECISION, settleLateDecisions } = require('../src/monitor/late-decision.js');
const { QUIET } = require('../src/monitor/scan-buckets.js');

const GAP_MS = 5 * 60 * 1000; // the history writes one line per minute
const DAY_FILE = /^\d{4}-\d{2}-\d{2}\.jsonl$/;

const CLEAN = new Set(['clean', 'clean_low_signal', 'clean_tooling', 'ml_clean', 'llm_benign']);
const PARTIAL = new Set(['incomplete', 'size_skip', 'static_timeout', 'sandbox_inconclusive', 'sandbox_unconfirmed']);
const WAITING = new Set(['spilled', 'deferred_capacity']);

// Best first: a package takes the first class that one of its events reaches.
const CLASSES = ['alertedBefore', 'alertedAfter', 'alertedUncertain', 'decisionUnknown', 'suspectNoAlert', 'suspectQuiet', 'scannedClean',
  'notFullyRead', 'noVerdict', 'waiting', 'otherVersion', 'noTrace'];

const LABELS = {
  alertedBefore: 'alerted before the advisory',
  alertedAfter: 'alerted after the advisory',
  alertedUncertain: 'alerted, date, version or ecosystem unknown',
  decisionUnknown: 'suspect, decision to alert unknown',
  suspectNoAlert: 'suspect, not alerted',
  suspectQuiet: 'suspect in silent mode, never alerted',
  scannedClean: 'scanned clean (missed)',
  notFullyRead: 'not read entirely',
  noVerdict: 'no verdict (dropped, given up, failed)',
  waiting: 'waiting',
  otherVersion: 'only another version seen',
  noTrace: 'no trace in the period'
};

const nameOf = (ecosystem, name) => ecosystem === 'pypi' ? name.toLowerCase().replace(/[-_.]+/g, '-') : name;
const keyOf = (ecosystem, name) => `${ecosystem}/${nameOf(ecosystem, name)}`;
const timeOf = v => { const t = typeof v === 'string' ? Date.parse(v) : v; return Number.isFinite(t) ? t : null; };

const ZERO = /^[0.]+(?=[a-z+-]|$)/i; // 0.0.0, and what is built on it

/** Is this version in the range of the advisory? null when that cannot be told. */
function inRange(range, version) {
  if (range === '*' || range === '>= 0') return true;
  // A pre-release of 0.0.0 comes before it, but the authors of the advisories may well mean it too.
  if (/^>=? 0(\.0)*$/.test(range)) return ZERO.test(version) && !(range[1] === '=' && /^[0.]+$/.test(version)) ? null : true;
  const exact = /^= ([^\s,]+)$/.exec(range);
  return exact && version ? exact[1] === version : null;
}

/** Class of one event for one advisory: [class, reason of the doubt]. */
function classOfEvent(advisory, event) {
  const version = inRange(advisory.versionRange, event.version);
  if (version === false) return ['otherVersion'];
  const suspect = event.outcome === 'suspect' || event.outcome === 'confirmed';
  if (suspect && event.alert === true) {
    const published = timeOf(advisory.published_at);
    if (!event.ecosystem) return ['alertedUncertain', 'ecosystem'];
    if (version === null) return ['alertedUncertain', 'version'];
    if (published === null || timeOf(event.at) === null) return ['alertedUncertain', 'date'];
    return [event.at < published ? 'alertedBefore' : 'alertedAfter'];
  }
  if (version === null || !event.ecosystem) return ['noVerdict'];
  if (suspect) return [event.alert === false ? 'suspectNoAlert' : 'decisionUnknown'];
  if (event.outcome === QUIET) return ['suspectQuiet'];
  if (CLEAN.has(event.outcome)) return [event.inconclusive ? 'notFullyRead' : 'scannedClean'];
  if (PARTIAL.has(event.outcome)) return ['notFullyRead'];
  return [WAITING.has(event.outcome) ? 'waiting' : 'noVerdict'];
}

/** Events by package. Without an ecosystem, the event may be about either package of that name. */
function groupEvents(events) {
  const byKey = new Map();
  for (const e of events) {
    for (const eco of e.ecosystem ? [e.ecosystem] : ['npm', 'pypi']) {
      const key = keyOf(eco, e.name);
      if (!byKey.has(key)) byKey.set(key, []);
      byKey.get(key).push(e);
    }
  }
  return byKey;
}

const emptyCounts = () => ({ total: 0, ...Object.fromEntries(CLASSES.map(c => [c, 0])) });

/**
 * Pure core.
 * @param {Array<{ecosystem,name,versionRange,published_at}>} advisories
 * @param {Array<{ecosystem,name,version,at,outcome,score,alert,inconclusive}>} events  `at` in milliseconds;
 *   `alert` is the decision taken by the scan, undefined when it was not recorded
 */
function classifyCoverage(advisories, events) {
  const byKey = groupEvents(events);
  const best = new Map();
  for (const a of advisories) {
    const key = keyOf(a.ecosystem, a.name);
    const seen = byKey.get(key) || [], decided = new Set(seen.filter(e => e.outcome === 'suspect' && typeof e.alert === 'boolean').map(e => e.version));
    // An archive record never has the decision: the one of its scan replaces it.
    const found = seen.filter(e => !e.archived || !decided.has(e.version)).map(e => classOfEvent(a, e));
    for (const [cls, reason] of [...found, ['noTrace']]) {
      const rank = CLASSES.indexOf(cls);
      if (!best.has(key) || rank < best.get(key).rank) best.set(key, { rank, cls, reason, ecosystem: a.ecosystem });
    }
  }
  const counts = emptyCounts(), byEcosystem = {}, uncertain = {};
  const packages = Object.fromEntries(CLASSES.map(c => [c, []]));
  for (const [key, { cls, reason, ecosystem }] of best) {
    for (const node of [counts, byEcosystem[ecosystem] ??= emptyCounts()]) { node.total++; node[cls]++; }
    packages[cls].push(key);
    if (reason) uncertain[reason] = (uncertain[reason] || 0) + 1;
  }
  return { ...counts, operationalTPR: counts.total ? counts.alertedBefore / counts.total : null, uncertain, byEcosystem, packages };
}

const listDir = (dir, options) => {
  try { return fs.readdirSync(dir, options); } catch (err) { if (err.code === 'ENOENT') return []; throw err; }
};

function eachLine(file, fn) {
  require('../src/monitor/state.js')._iterateJsonlSync(file, row => { if (row && typeof row === 'object') fn(row); });
}

const asked = (wanted, ecosystem, name) => typeof name === 'string' && wanted.has(keyOf(ecosystem, name));

/** Scans of the wanted packages, and the period for which the monitor wrote its minutes. */
function readHistory(dir, wanted) {
  const events = [];
  let from = null, to = null, gapMs = 0, linesLost = 0;
  for (const file of listDir(dir).filter(f => DAY_FILE.test(f)).sort()) {
    eachLine(path.join(dir, file), r => {
      if (r.k === 's' || r.k === 'e') {
        if (asked(wanted, r.eco, r.name)) events.push({ ecosystem: r.eco, name: r.name, version: r.v, at: r.at, outcome: r.out, score: r.score ?? null, alert: { 0: false, 1: true }[r.alert], inconclusive: r.inc === 1 });
      } else if (r.k === 'd') {
        if (asked(wanted, r.eco, r.name)) events.push({ ecosystem: r.eco, name: r.name, version: r.v, at: r.at, outcome: LATE_DECISION, score: null, alert: r.alert === 1 });
      } else if (r.k === 'l') linesLost += r.n || 0;
      else if (Number.isFinite(r.at)) {
        from ??= r.at;
        if (to !== null && r.at - to > GAP_MS) gapMs += r.at - to;
        to = Math.max(to ?? r.at, r.at);
      }
    });
  }
  return { events: settleLateDecisions(events), covered: from === null ? null : { source: 'history', from, to, gapMs, linesLost } };
}

function readLedger(file, wanted) {
  const events = [];
  let from = null, to = null;
  eachLine(file, r => {
    const at = timeOf(r.ts);
    if (at !== null) { from = Math.min(from ?? at, at); to = Math.max(to ?? at, at); }
    if (asked(wanted, r.ecosystem, r.name)) events.push({ ecosystem: r.ecosystem, name: r.name, version: r.version, at, outcome: r.outcome, score: r.score, alert: r.alert, inconclusive: r.analysisStatus === 'INCONCLUSIVE' });
  });
  return { events: settleLateDecisions(events), covered: from === null ? null : { source: 'ledger', from, to, gapMs: null, linesLost: null } };
}

function readAbandoned(dir, wanted) {
  const events = [];
  for (const file of listDir(dir).filter(f => DAY_FILE.test(f))) {
    eachLine(path.join(dir, file), r => {
      if (asked(wanted, r.ecosystem, r.name)) events.push({ ecosystem: r.ecosystem, name: r.name, version: r.version, at: timeOf(r.at), outcome: 'dropped', score: null });
    });
  }
  return events;
}

/** Archive records. A suspect has a priority; a version kept only for evaluation has none. None says if it was alerted. */
function readArchive(dir) {
  const events = [];
  for (const day of listDir(dir, { withFileTypes: true })) {
    if (!day.isDirectory()) continue;
    for (const file of listDir(path.join(dir, day.name))) {
      if (!file.endsWith('.json')) continue;
      let r;
      try { r = JSON.parse(fs.readFileSync(path.join(dir, day.name, file), 'utf8')); } catch { continue; }
      if (typeof r?.package !== 'string') continue;
      // Older records have no ecosystem; a scope only exists on npm.
      const ecosystem = r.ecosystem || (r.package.startsWith('@') ? 'npm' : null);
      events.push({ ecosystem, name: r.package, version: r.version, at: timeOf(r.timestamp),
        outcome: r.capture_reasons && !r.priority ? null : r.quiet ? QUIET : 'suspect', score: r.score, archived: true, rules: r.rules_triggered });
    }
  }
  return events;
}

function parseArgs(argv) {
  const a = { json: false, all: false, since: null, maxPages: 30 };
  for (let i = 2; i < argv.length; i++) {
    if (argv[i] === '--json') a.json = true;
    else if (argv[i] === '--all') a.all = true;
    else if (argv[i] === '--since') {
      a.since = timeOf(argv[++i]);
      if (a.since === null) throw new Error('--since needs a date');
    } else if (argv[i] === '--max-pages') a.maxPages = parseInt(argv[++i], 10) || 30;
  }
  return a;
}

const percent = n => n === null ? 'n/a' : (n * 100).toFixed(1) + '%';
const isoOf = ms => new Date(ms).toISOString();

function print(report) {
  const c = report.covered;
  console.log('\n  Operational coverage (GitHub malware advisories, npm and PyPI)');
  console.log(`  covered   : ${c.from} to ${c.to} (${c.source}${c.gapMs ? `, ${Math.round(c.gapMs / 60000)} min without data` : ''}${c.linesLost ? `, ${c.linesLost} lines lost` : ''})`);
  console.log(`  advisories: ${report.window ? 'published since ' + report.window : 'all'}; not counted: ${report.excluded.withdrawn} withdrawn, ${report.excluded.beforeWindow} older, ${report.excluded.noDate} without a date`);
  console.log(`\n  Alerted before the advisory: ${report.alertedBefore}/${report.total}  ${percent(report.operationalTPR)}`);
  for (const limit of report.limits) console.log(`    ${limit}`);
  console.log('');
  for (const cls of CLASSES) console.log(`    ${LABELS[cls].padEnd(46)} ${report[cls]}`);
  for (const [reason, n] of Object.entries(report.uncertain)) console.log(`      ${reason} unknown: ${n}`);
  for (const [eco, n] of Object.entries(report.byEcosystem)) {
    console.log(`\n  ${eco}: ${n.total} packages; ${CLASSES.filter(k => n[k]).map(k => `${LABELS[k]} ${n[k]}`).join('; ')}`);
  }
  if (report.packages.scannedClean.length) {
    console.log('\n  Missed (written to gt-proposals.json, to be reviewed):');
    for (const p of report.packages.scannedClean.slice(0, 15)) console.log(`    - ${p}`);
  }
  console.log('');
}

/** Every GitHub advisory, npm and PyPI. `short(since)` names the list that stops before that date. Throws when one cannot be read. */
async function readAdvisories(fetchAll, maxPages) {
  const rows = [], lists = [];
  for (const eco of ['npm', 'pypi']) {
    try {
      const list = await fetchAll(eco, { maxPages });
      lists.push({ eco, truncated: list.truncated, oldest: Math.min(...list.map(r => timeOf(r.published_at) ?? Infinity)) });
      rows.push(...list);
    } catch (err) { throw new Error(`the ${eco} advisories could not be read (${err.message})`, { cause: err }); }
  }
  return { rows, short: since => lists.find(l => l.truncated && (since === null || !(l.oldest < since)))?.eco };
}

/** Everything the monitor recorded about the wanted packages. `covered` is null without a history and a ledger. `recordedFrom`: the first scan of either. */
function readEvents({ dataDir, archiveDir, historyDir, ledgerFile }, wanted) {
  const history = readHistory(historyDir, wanted), ledger = readLedger(ledgerFile, wanted), covered = history.covered || ledger.covered;
  return { covered, recordedFrom: Math.min(history.covered?.from ?? Infinity, ledger.covered?.from ?? Infinity), events: covered && [...history.events, ...ledger.events, ...readAbandoned(path.join(dataDir, 'abandoned-scans'), wanted), ...readArchive(archiveDir)] };
}

/** Without every advisory list, or without scan data, there is no rate and the last report stays. */
async function runAudit({ fetchAll, args, ...sources }) {
  const stop = reason => { console.error(`[coverage-audit] no rate: ${reason}. The last report is kept.`); return 1; };

  let rows, short;
  try { ({ rows, short } = await readAdvisories(fetchAll, args.maxPages)); } catch (err) { return stop(err.message); }
  const { covered, events } = readEvents(sources, new Set(rows.map(r => keyOf(r.ecosystem, r.name))));
  if (!covered) return stop('no scan history and no scan ledger');

  const since = args.all ? null : args.since ?? covered.from;
  if (short(since)) return stop(`the ${short(since)} advisories stop before the start of the period (--max-pages)`);

  const excluded = { withdrawn: 0, beforeWindow: 0, noDate: 0 };
  const advisories = rows.filter(r => {
    const published = timeOf(r.published_at);
    const why = r.withdrawn ? 'withdrawn' : since === null ? null : published === null ? 'noDate' : published < since ? 'beforeWindow' : null;
    if (why) excluded[why]++;
    return !why;
  });
  const generatedAt = new Date().toISOString(), window = since === null ? null : isoOf(since);
  const report = { generatedAt, window, covered: { ...covered, from: isoOf(covered.from), to: isoOf(covered.to) }, excluded,
    limits: [`A version published before ${isoOf(covered.from)} was not recorded: it counts as "no trace" and lowers the rate.`,
      'Only the packages with a GitHub malware advisory are counted, not everything that is published.'],
    ...classifyCoverage(advisories, events) };

  const { atomicWriteFileSync } = require('../src/monitor/state.js');
  atomicWriteFileSync(path.join(sources.dataDir, 'coverage-audit.json'), JSON.stringify(report, null, 2));
  atomicWriteFileSync(path.join(sources.dataDir, 'gt-proposals.json'), JSON.stringify({ generatedAt, window,
    note: 'To be reviewed one by one before any is added to tests/ground-truth/attacks.json.',
    candidates: report.packages.scannedClean }, null, 2));
  if (args.json) console.log(JSON.stringify(report, null, 2)); else print(report);
  return 0;
}

/** Where the monitor writes, and the GitHub advisories. */
function defaultSources() {
  const { dataDir, dataPath } = require('../src/shared/data-dir.js');
  const { NPM_SEQ_FILE } = require('../src/monitor/state.js');
  return { dataDir: dataDir(),
    archiveDir: process.env.MUADDIB_ARCHIVE_DIR || path.join(__dirname, '..', 'archive'),
    historyDir: path.join(path.dirname(NPM_SEQ_FILE), 'scan-history'),
    ledgerFile: process.env.MUADDIB_SCAN_LEDGER_FILE || dataPath('scan-ledger.jsonl'),
    fetchAll: require('../src/ioc/ghsa-poller.js').fetchAllGhsaMalware };
}

if (require.main === module) {
  Promise.resolve().then(() => runAudit({ args: parseArgs(process.argv), ...defaultSources() })).then(code => process.exit(code)).catch(err => { console.error(`[coverage-audit] no rate: ${err.message}`); process.exit(2); });
}

module.exports = { CLASSES, classifyCoverage, classOfEvent, defaultSources, eachLine, groupEvents, inRange, isoOf, keyOf, listDir, readAdvisories, readArchive, readEvents, readHistory, readLedger, runAudit, timeOf };
