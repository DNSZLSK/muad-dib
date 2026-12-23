#!/usr/bin/env node
'use strict';

/**
 * Detection guard: no change may lose a known malicious package that was detected before it.
 *
 *   npm run guard              compare HEAD with its base on master, print the verdict
 *   npm run guard -- --send    same, then attach the verdict to the commit on GitHub
 *
 * Other options: --base <commit>, --head <commit>, --no-update (corpus left as it is).
 *
 * Works on commits, never on the working tree. The corpus (real malware) stays outside the
 * repository; ~/.muaddib/detection-guard.json says where: { dir, archives, lock, distro, node, workers }.
 * Static analysis only: nothing is installed or executed.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { spawnSync } = require('child_process');
const { needsGuard, changesGuard, compare, statusOf } = require('./compare');
const { versionsOf, merge, readFeed } = require('./corpus');

const REPO = path.join(__dirname, '..', '..');
const CONTEXT = 'detection-guard';
const NOT_NEEDED = 'Not needed: no file that can change a score or the guard';
const KEEP = 60;          // cached results and reports kept, newest first
// A change that lost detections (fixed since). A change of the guard must still catch it.
const CANARY = 'a453d5c97907';
const CODE = ['src', 'bin', 'package.json', 'package-lock.json'];
const hash = (...parts) => { const h = crypto.createHash('sha256'); for (const p of parts) h.update(p).update('\0'); return h.digest('hex'); };
const linux = p => process.platform === 'win32' ? path.resolve(p).replace(/^([A-Za-z]):/, (_, d) => '/mnt/' + d.toLowerCase()).replace(/\\/g, '/') : p;

function run(cmd, args, options = {}) {
  const r = spawnSync(cmd, args, { cwd: REPO, encoding: 'utf8', maxBuffer: 1 << 28, ...options });
  if (r.status !== 0 && !options.allowFailure) throw new Error([cmd, ...args].join(' ') + ': ' + (r.error?.message || r.stderr || 'exit ' + r.status));
  return options.allowFailure ? r : (r.stdout || '').trim();
}
const readJson = (file, fallback) => fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : fallback;
function writeJson(file, value) {
  fs.writeFileSync(file + '.tmp', JSON.stringify(value, null, 1));
  fs.renameSync(file + '.tmp', file);
}

/** Add the versions confirmed since the last run whose archive is already here. */
async function updateCorpus(cfg, file, update) {
  const corpus = readJson(file, null);
  if (!corpus) throw new Error('no corpus at ' + file);
  if (!update) return corpus;
  let feed;
  try { feed = await readFeed(corpus.until); } catch (err) {
    console.log('WARNING: corpus not updated (' + err.message + '), ' + corpus.entries.length + ' versions as of ' + corpus.until);
    return corpus;
  }
  const known = new Set(corpus.entries.map(e => e.k));
  // name-version of every archive -> its day; only read when an advisory names a new version.
  let index = null;
  const dayOf = base => {
    index ||= new Map(fs.readdirSync(cfg.archives).filter(d => /^\d{4}-\d\d-\d\d$/.test(d))
      .flatMap(d => fs.readdirSync(path.join(cfg.archives, d)).filter(f => f.endsWith('.tgz')).map(f => [f.slice(0, -4), d])));
    return index.get(base);
  };
  const found = [];
  for (const advisory of feed.advisories.filter(a => !a.withdrawn)) {
    for (const k of versionsOf(advisory)) {
      if (known.has(k)) { found.push({ k, id: advisory.id }); continue; }
      const at = k.lastIndexOf('@'), name = k.slice(0, at), version = k.slice(at + 1);
      const base = name.replace(/^@/, '').replace('/', '__') + '-' + version;
      if (/[\\/]/.test(base)) continue;
      const day = dayOf(base);
      const card = day && readJson(path.join(cfg.archives, day, base + '.json'), null);
      if (!card || card.package !== name || card.version !== version || card.ecosystem === 'pypi' || !/^[a-f0-9]{64}$/.test(card.tarball_sha256 || '')) continue;
      const source = path.join(cfg.archives, day, base + '.tgz');
      // From the card: the archive itself is only read (and checked) on the Linux side.
      const sha256 = card.tarball_sha256;
      // A hard link: the retention of the day directories cannot take the archive away.
      const kept = path.join(cfg.dir, 'archives', sha256 + '.tgz');
      if (!fs.existsSync(kept)) fs.linkSync(source, kept);
      found.push({ k, id: advisory.id, name, version, ecosystem: 'npm', sha256, rules: [...new Set(card.rules_triggered || [])], added: new Date().toISOString() });
      known.add(k);
    }
  }
  const before = corpus.entries.length;
  corpus.entries = merge(corpus.entries, found, feed.advisories.filter(a => a.withdrawn).map(a => a.id));
  corpus.until = feed.until;
  writeJson(file, corpus);
  console.log('Corpus: ' + corpus.entries.length + ' versions, ' + (corpus.entries.length - before) + ' new, ' + corpus.entries.filter(e => e.withdrawn).length + ' withdrawn');
  return corpus;
}
const hash256 = file => crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');

function prune(dir) {
  const files = fs.readdirSync(dir).map(f => path.join(dir, f)).sort((a, b) => fs.statSync(b).mtimeMs - fs.statSync(a).mtimeMs);
  for (const f of files.slice(KEEP)) fs.rmSync(f, { force: true });
}

function codeOf(git, commit) {
  const trees = CODE.map(p => git('rev-parse', commit + ':' + p));
  return { commit, trees: hash(...trees), lockHash: hash(git('rev-parse', commit + ':package-lock.json'), process.platform).slice(0, 16) };
}

/** Runs runner.js on the Linux side; returns its exit code. */
function scanOnLinux(job, cfg) {
  const file = path.join(cfg.dir, 'work', 'job.json');
  writeJson(file, { ...job, lock: job.lock && linux(job.lock), iocs: linux(job.iocs),
    runs: job.runs.map(r => ({ ...r, tar: linux(r.tar), out: linux(r.out),
      items: r.items.map(i => ({ ...i, archive: linux(i.archive), registry: i.registry && linux(i.registry) })) })) });
  const target = [linux(path.join(__dirname, 'runner.js')), linux(file)];
  return process.platform === 'win32'
    ? spawnSync('wsl', ['-d', cfg.distro, '--', cfg.node, ...target], { stdio: 'inherit' }).status
    : spawnSync(cfg.node || process.execPath, target, { stdio: 'inherit' }).status;
}

function scanAll({ cfg, git, scan }, jobs, workers) {
  const work = path.join(cfg.dir, 'work');
  fs.mkdirSync(work, { recursive: true });
  const todo = jobs.filter(j => j.items.length);
  if (!todo.length) return;
  for (const j of todo) {
    j.tar = path.join(work, j.code.commit + '.tar');
    j.out = path.join(work, j.code.trees.slice(0, 16) + '.jsonl');
    fs.rmSync(j.out, { force: true });
    git('archive', '--format=tar', '-o', j.tar, j.code.commit, ...CODE);
  }
  const status = scan({ lock: cfg.lock, workers, iocs: path.join(cfg.dir, 'iocs-compact.json'),
    runs: todo.map(j => ({ tar: j.tar, out: j.out, lockHash: j.code.lockHash,
      items: j.items.map(e => ({ k: e.k, name: e.name, version: e.version, ecosystem: e.ecosystem, sha256: e.sha256,
        archive: path.join(cfg.dir, 'archives', e.sha256 + '.tgz'), registry: e.registry && path.join(cfg.dir, 'registry', e.registry) })) })) }, cfg);
  if (status !== 0) throw new Error('scan stopped (exit ' + status + '), nothing was concluded');
  for (const j of todo) {
    j.rows = fs.readFileSync(j.out, 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l));
    fs.rmSync(j.tar, { force: true });
    fs.rmSync(j.out, { force: true });
  }
}

/** Results of one version of the code, kept by code + archive + recording, so nothing is scanned twice. */
function cacheOf(cfg, code, engine) {
  const file = path.join(cfg.dir, 'results', code.trees.slice(0, 24) + '-' + engine.slice(0, 12) + '.json');
  const rows = readJson(file, {});
  const errors = new Map();
  const id = e => hash(e.sha256, e.registry ? hash256(path.join(cfg.dir, 'registry', e.registry)) : '');
  return {
    missing: list => list.filter(e => !rows[id(e)]),
    // An error is reported but not kept: the next run scans the package again.
    add(list, scanned) {
      const byKey = new Map(list.map(e => [e.k, e]));
      for (const r of scanned) if (r.error) errors.set(r.k, r); else rows[id(byKey.get(r.k))] = r;
      writeJson(file, rows);
    },
    rows: list => list.map(e => rows[id(e)] ? { ...rows[id(e)], k: e.k } : errors.get(e.k) || { k: e.k, error: 'no result' })
  };
}

function print(r, verdict) {
  const list = (title, rows, show) => { if (rows.length) { console.log('\n' + title + ' (' + rows.length + ')'); for (const x of rows) console.log('  ' + show(x)); } };
  const move = x => x.k + '  ' + x.before + ' -> ' + x.after + (x.suspect ? '' : ', no longer suspect');
  list('LOST', r.lost, move);
  list('NOT SCANNED', r.unscanned, x => x.k + '  ' + x.side + ': ' + x.error);
  const byUrl = rows => { const m = new Map(); for (const x of rows) for (const u of x.urls) m.set(u, [...(m.get(u) || []), x.k]); return [...m]; };
  const request = ([u, ks]) => u + '  (' + ks.length + ' versions: ' + ks.slice(0, 3).join(', ') + (ks.length > 3 ? ', ...' : '') + ')';
  list('REGISTRY DATA NOT RECORDED, asked by the change', byUrl(r.missing), request);
  list('Registry data not recorded on both sides, not blocking', byUrl(r.missingBefore), request);
  list('Large score drops, not blocking', r.drops, move);
  list('Protected with a supposed dependency date', r.supposed, x => x.k + '  ' + x.dependencies.join(', '));
  list('Lost before this change', r.lostBefore, x => x);
  list('Results that changed between two scans', r.unstable || [], x => x);
  console.log('\nProtected: ' + r.protected + ' of ' + r.total + ' (' + r.unprotected.length + ' not protected: see the report)');
  console.log((verdict.state === 'success' ? 'PASS: ' : 'BLOCKED: ') + verdict.description);
}

function send(gh, commit, verdict) {
  const r = gh(['api', '--method', 'POST', 'repos/{owner}/{repo}/statuses/' + commit, '-f', 'context=' + CONTEXT,
    '-f', 'state=' + verdict.state, '-f', 'description=' + verdict.description.slice(0, 140)]);
  if (r.status !== 0) throw new Error('verdict not sent, push the branch then run the same command again: ' + (r.stderr || r.error?.message));
  console.log('Verdict sent to GitHub for ' + commit.slice(0, 8));
}

/** Reference and change, scanned where the cache has no result. */
function scanBoth(tools, engine, commits, items) {
  const arms = commits.map(c => { const code = codeOf(tools.git, c); return { code, cache: cacheOf(tools.cfg, code, engine) }; });
  if (arms[0].code.trees === arms[1].code.trees) arms[1] = arms[0];
  const jobs = [...new Set(arms)].map(a => ({ ...a, items: a.cache.missing(items) }));
  console.log('To scan: ' + jobs.map(j => j.items.length).join(' + ') + ' of ' + items.length);
  scanAll(tools, jobs, tools.cfg.workers || 4);
  for (const j of jobs) if (j.rows) j.cache.add(j.items, j.rows);
  return arms;
}

/** The command. `tools` replaces the outside world in the tests: { cfg, git, scan, gh, canary }. */
async function guard(argv, tools = {}) {
  const started = Date.now();
  const option = name => { const i = argv.indexOf(name); return i < 0 ? null : argv[i + 1]; };
  tools = { git: (...args) => run('git', args), scan: scanOnLinux, gh: args => run('gh', args, { allowFailure: true }), canary: CANARY, ...tools };
  const { git, gh } = tools;
  if (!tools.cfg) {
    const cfgFile = path.join(os.homedir(), '.muaddib', 'detection-guard.json');
    tools.cfg = readJson(cfgFile, null);
    if (!tools.cfg) throw new Error('missing ' + cfgFile);
  }
  const { cfg } = tools;
  for (const d of ['archives', 'registry', 'results', 'reports']) fs.mkdirSync(path.join(cfg.dir, d), { recursive: true });
  const head = git('rev-parse', (option('--head') || 'HEAD') + '^{commit}');
  if (!option('--base')) git('fetch', '--quiet', 'origin', 'master');
  const base = option('--base') ? git('rev-parse', option('--base') + '^{commit}') : git('merge-base', 'origin/master', head);
  const files = git('diff', '--name-only', '--no-renames', base, head).split('\n').filter(Boolean);
  console.log('Reference ' + base.slice(0, 8) + ', change ' + head.slice(0, 8));
  // The guard runs from the working tree: it must be the one of the commit it speaks for.
  if (argv.includes('--send') && git('diff', '--name-only', head, '--', 'scripts/detection-guard')) throw new Error('scripts/detection-guard differs from ' + head.slice(0, 8) + ': commit it before sending a verdict');
  if (!option('--head') && git('status', '--porcelain', '--', ...CODE, ':!src/ioc/data')) console.log('WARNING: uncommitted changes are not tested');
  if (base !== head && !needsGuard(files)) {
    console.log(NOT_NEEDED);
    if (argv.includes('--send')) send(gh, head, { state: 'success', description: NOT_NEEDED });
    return 0;
  }

  const corpus = await updateCorpus(cfg, path.join(cfg.dir, 'corpus.json'), !argv.includes('--no-update'));
  const items = corpus.entries.filter(e => !e.withdrawn);
  const engine = hash(...['worker.js', 'registry-replay.js', 'runner.js'].map(f => fs.readFileSync(path.join(__dirname, f))),
    fs.readFileSync(path.join(cfg.dir, 'iocs-compact.json')), String(cfg.node));
  const arms = scanBoth(tools, engine, [base, head], items);

  const knownFile = path.join(cfg.dir, 'protected.json');
  const known = readJson(knownFile, []);
  let rows = arms.map(a => a.cache.rows(items));
  let result = compare({ items, base: rows[0], head: rows[1], known });
  // A loss is confirmed by a second scan of both versions, one package at a time.
  if (result.lost.length && result.lost.length <= 100) {
    const again = items.filter(e => result.lost.some(x => x.k === e.k));
    console.log('Second scan of the ' + again.length + ' losses');
    const second = arms.map(a => ({ ...a, items: again }));
    scanAll(tools, second, 1);
    second.forEach((a, i) => arms[i].cache.add(again, a.rows));
    const unstable = new Set();
    rows = rows.map((list, i) => list.map(r => {
      const s = second[i].rows.find(x => x.k === r.k);
      if (s && (s.score !== r.score || s.suspect !== r.suspect)) unstable.add(r.k);
      return s || r;
    }));
    result = compare({ items, base: rows[0], head: rows[1], known });
    result.unstable = [...unstable];
  }
  if (changesGuard(files)) {
    console.log('The guard itself changed: replay of a known regression');
    const recorded = items.filter(e => e.registry);
    const [before, after] = scanBoth(tools, engine, [tools.canary + '^', tools.canary].map(c => git('rev-parse', c + '^{commit}')), recorded);
    result.canary = compare({ items: recorded, base: before.cache.rows(recorded), head: after.cache.rows(recorded) }).lost.length;
  }
  const verdict = statusOf(result);
  print(result, verdict);
  const report = path.join(cfg.dir, 'reports', head.slice(0, 12) + '.json');
  writeJson(report, { date: new Date().toISOString(), base, head, corpus: items.length, verdict, ...result });
  console.log('Report: ' + report + '\nDuration: ' + Math.round((Date.now() - started) / 1000) + ' s');
  for (const x of ['results', 'reports']) prune(path.join(cfg.dir, x));
  if (!option('--base') && !option('--head')) {
    const now = rows[0].filter(r => !r.error && (r.suspect || r.score >= 20)).map(r => r.k);
    writeJson(knownFile, [...new Set([...known, ...now])].sort());
  }
  if (argv.includes('--send')) send(gh, head, verdict);
  return verdict.state === 'success' ? 0 : 1;
}

if (require.main === module) guard(process.argv.slice(2)).then(code => { process.exitCode = code; }, err => { console.error('[detection-guard] ' + err.message); process.exitCode = 2; });

module.exports = { guard };
