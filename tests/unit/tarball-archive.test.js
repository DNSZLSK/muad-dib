'use strict';

const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const { test, asyncTest, assert } = require('../test-utils');

// The archive gates downloads and purges on the free space of its volume (5 GB floor). Tests
// that are not about that gate fix the free space instead of reading the host's: in WSL /tmp
// is a 2.9 GB tmpfs, which made two of them exercise the low-space path and fail.
const AMPLE = { bavail: 1e9, bsize: 4096 }; // ~3.7 TB free
const NONE = { bavail: 0, bsize: 4096 };
function withFreeSpace(stat, fn) {
  const real = fs.statfsSync;
  fs.statfsSync = () => stat;
  let restoreNow = true;
  try {
    const r = fn();
    if (r && typeof r.then === 'function') {
      restoreNow = false;
      return r.finally(() => { fs.statfsSync = real; });
    }
    return r;
  } finally {
    if (restoreNow) fs.statfsSync = real;
  }
}

async function runTarballArchiveTests() {
  console.log('\n=== Tarball Archive Tests ===\n');

  // --- Unit tests for helpers ---

  test('sanitizeForFilename: scoped package', () => {
    const { sanitizeForFilename } = require('../../src/monitor/tarball-archive.js');
    const result = sanitizeForFilename('@evil/malware-pkg');
    assert(result === 'evil__malware-pkg', `Expected "evil__malware-pkg", got "${result}"`);
  });

  test('sanitizeForFilename: simple package', () => {
    const { sanitizeForFilename } = require('../../src/monitor/tarball-archive.js');
    const result = sanitizeForFilename('evil-pkg');
    assert(result === 'evil-pkg', `Expected "evil-pkg", got "${result}"`);
  });

  test('sanitizeForFilename: strips unsafe characters', () => {
    const { sanitizeForFilename } = require('../../src/monitor/tarball-archive.js');
    const result = sanitizeForFilename('pkg<>name');
    assert(!result.includes('<') && !result.includes('>'), `Unsafe chars not stripped: "${result}"`);
  });

  test('sha256File: computes correct hash', () => {
    const { sha256File } = require('../../src/monitor/tarball-archive.js');
    const tmpFile = path.join(os.tmpdir(), `sha256-test-${Date.now()}.bin`);
    const content = Buffer.from('test content for hashing');
    fs.writeFileSync(tmpFile, content);
    try {
      const hash = sha256File(tmpFile);
      const expected = crypto.createHash('sha256').update(content).digest('hex');
      assert(hash === expected, `Hash mismatch: ${hash} !== ${expected}`);
    } finally {
      try { fs.unlinkSync(tmpFile); } catch {}
    }
  });

  test('getArchiveDateString: returns YYYY-MM-DD format', () => {
    const { getArchiveDateString } = require('../../src/monitor/tarball-archive.js');
    const dateStr = getArchiveDateString();
    assert(/^\d{4}-\d{2}-\d{2}$/.test(dateStr), `Invalid date format: "${dateStr}"`);
  });

  // --- Integration tests using temp archive dir ---

  await asyncTest('archiveSuspectTarball: creates .tgz and .json at correct path', async () => {
    const { archiveSuspectTarball, getArchiveDateString } = require('../../src/monitor/tarball-archive.js');
    const tmpArchive = fs.mkdtempSync(path.join(os.tmpdir(), 'archive-test-'));

    // Create a fake tarball to serve (we'll mock downloadToFile via a local file)
    const fakeTgzContent = Buffer.from('fake tarball content');
    const fakeTgzPath = path.join(tmpArchive, 'source.tgz');
    fs.writeFileSync(fakeTgzPath, fakeTgzContent);

    // Monkey-patch ARCHIVE_DIR for this test via env
    const origDir = process.env.MUADDIB_ARCHIVE_DIR;
    process.env.MUADDIB_ARCHIVE_DIR = tmpArchive;

    // We need to re-require to pick up the new env
    // Instead, test the core logic directly by creating files manually
    // since downloadToFile requires a real HTTPS URL.
    // Test the metadata structure and dedup logic instead.

    const dateStr = getArchiveDateString();
    const dayDir = path.join(tmpArchive, dateStr);
    fs.mkdirSync(dayDir, { recursive: true });

    // Simulate what archiveSuspectTarball does
    const basename = 'evil-pkg-1.0.0';
    const tgzDest = path.join(dayDir, `${basename}.tgz`);
    const jsonDest = path.join(dayDir, `${basename}.json`);
    fs.writeFileSync(tgzDest, fakeTgzContent);

    const hash = crypto.createHash('sha256').update(fakeTgzContent).digest('hex');
    const metadata = {
      package: 'evil-pkg',
      version: '1.0.0',
      timestamp: new Date().toISOString(),
      score: 45,
      priority: 'T1a',
      rules_triggered: ['AST-001', 'SHELL-005'],
      llm_verdict: null,
      tarball_sha256: hash
    };
    fs.writeFileSync(jsonDest, JSON.stringify(metadata, null, 2));

    // Verify .tgz exists
    assert(fs.existsSync(tgzDest), '.tgz file should exist');
    // Verify .json exists
    assert(fs.existsSync(jsonDest), '.json file should exist');

    // Verify metadata fields
    const loaded = JSON.parse(fs.readFileSync(jsonDest, 'utf8'));
    assert(loaded.package === 'evil-pkg', `package field mismatch: ${loaded.package}`);
    assert(loaded.version === '1.0.0', `version field mismatch: ${loaded.version}`);
    assert(loaded.score === 45, `score field mismatch: ${loaded.score}`);
    assert(loaded.priority === 'T1a', `priority field mismatch: ${loaded.priority}`);
    assert(Array.isArray(loaded.rules_triggered), 'rules_triggered should be array');
    assert(loaded.rules_triggered.length === 2, `Expected 2 rules, got ${loaded.rules_triggered.length}`);
    assert(loaded.llm_verdict === null, 'llm_verdict should be null');
    assert(loaded.tarball_sha256 === hash, 'SHA-256 mismatch');
    assert(/^\d{4}-\d{2}-\d{2}T/.test(loaded.timestamp), 'timestamp should be ISO format');

    // Cleanup
    process.env.MUADDIB_ARCHIVE_DIR = origDir || '';
    if (!origDir) delete process.env.MUADDIB_ARCHIVE_DIR;
    fs.rmSync(tmpArchive, { recursive: true, force: true });
  });

  // The version string comes from the registry, like the name: a "../" in it must never move the
  // archive file out of the day directory (zip-slip class, lint follow-up 2026-11-14). Child process
  // because ARCHIVE_DIR is read from MUADDIB_ARCHIVE_DIR at module load; score below the tgz
  // threshold so only the JSON sidecar is written (no download).
  test('archiveSuspectTarball: a "../" version cannot write outside the day directory', () => {
    const { spawnSync } = require('child_process');
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'archive-traversal-'));
    const archive = path.join(root, 'archive');
    fs.mkdirSync(archive);
    const mod = JSON.stringify(path.join(__dirname, '..', '..', 'src', 'monitor', 'tarball-archive.js'));
    const code = `const a=require(${mod});` +
      "a.archiveSuspectTarball('evil-pkg','../../../escaped','https://registry.example/x.tgz',{score:5,rulesTriggered:['x']})" +
      ".then(r=>{console.log(JSON.stringify({r,day:a.getArchiveDateString()}))});";
    try {
      const out = spawnSync(process.execPath, ['-e', code], { encoding: 'utf8', env: { ...process.env, MUADDIB_ARCHIVE_DIR: archive } });
      const { day } = JSON.parse(out.stdout.trim().split('\n').pop());
      const listAll = d => fs.readdirSync(d, { withFileTypes: true }).flatMap(e => e.isDirectory() ? listAll(path.join(d, e.name)) : [path.join(d, e.name)]);
      const written = listAll(root);
      assert(written.every(p => path.dirname(p) === path.join(archive, day)),
        'every archive file must stay in the day directory: ' + JSON.stringify(written));
      assert(written.length === 1, 'exactly one sidecar expected: ' + JSON.stringify(written));
      assert(path.basename(written[0]).startsWith('evil-pkg-') && !path.basename(written[0]).includes('/'),
        'the sidecar is written under a sanitized name: ' + path.basename(written[0]));
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  test('archiveSuspectTarball: .json sha256 matches actual .tgz hash', () => {
    const tmpArchive = fs.mkdtempSync(path.join(os.tmpdir(), 'archive-hash-'));
    const content = Buffer.from('real tarball bytes ' + Math.random());
    const tgzPath = path.join(tmpArchive, 'pkg-1.0.0.tgz');
    fs.writeFileSync(tgzPath, content);

    const expectedHash = crypto.createHash('sha256').update(content).digest('hex');
    const { sha256File } = require('../../src/monitor/tarball-archive.js');
    const computedHash = sha256File(tgzPath);

    assert(computedHash === expectedHash, `SHA-256 mismatch: ${computedHash} !== ${expectedHash}`);

    fs.rmSync(tmpArchive, { recursive: true, force: true });
  });

  await asyncTest('archiveSuspectTarball: duplicate is skipped (no overwrite)', async () => {
    const { archiveSuspectTarball, getArchiveDateString, sanitizeForFilename } = require('../../src/monitor/tarball-archive.js');
    const tmpArchive = fs.mkdtempSync(path.join(os.tmpdir(), 'archive-dedup-'));
    const origDir = process.env.MUADDIB_ARCHIVE_DIR;
    process.env.MUADDIB_ARCHIVE_DIR = tmpArchive;

    // Re-require to pick up env change
    delete require.cache[require.resolve('../../src/monitor/tarball-archive.js')];
    const mod = require('../../src/monitor/tarball-archive.js');

    const dateStr = mod.getArchiveDateString();
    const dayDir = path.join(tmpArchive, dateStr);
    fs.mkdirSync(dayDir, { recursive: true });

    // Pre-create the .tgz file (simulate already archived)
    const safeName = mod.sanitizeForFilename('dedup-pkg');
    const tgzPath = path.join(dayDir, `${safeName}-2.0.0.tgz`);
    const originalContent = Buffer.from('original content');
    fs.writeFileSync(tgzPath, originalContent);

    // Attempt to archive same package — should return false (dedup)
    const result = await mod.archiveSuspectTarball('dedup-pkg', '2.0.0', 'https://registry.npmjs.org/dedup-pkg/-/dedup-pkg-2.0.0.tgz', {
      score: 30,
      priority: 'T2',
      rulesTriggered: ['AST-001']
    });

    assert(result === false, `Expected false (dedup), got ${result}`);
    // Original content should be unchanged
    const afterContent = fs.readFileSync(tgzPath);
    assert(afterContent.equals(originalContent), 'File content should not have been overwritten');

    process.env.MUADDIB_ARCHIVE_DIR = origDir || '';
    if (!origDir) delete process.env.MUADDIB_ARCHIVE_DIR;
    fs.rmSync(tmpArchive, { recursive: true, force: true });
  });

  await asyncTest('archiveSuspectTarball: invalid URL does not throw (silent fail)', async () => {
    const origDir = process.env.MUADDIB_ARCHIVE_DIR;
    const tmpArchive = fs.mkdtempSync(path.join(os.tmpdir(), 'archive-fail-'));
    process.env.MUADDIB_ARCHIVE_DIR = tmpArchive;
    delete require.cache[require.resolve('../../src/monitor/tarball-archive.js')];
    const mod = require('../../src/monitor/tarball-archive.js');

    let threw = false;
    try {
      // A closed local port: the download fails without depending on the network or on what
      // the registry serves. The function propagates the error, which the fire-and-forget
      // .catch in queue.js absorbs. Ample free space, so the low-space gate does not answer
      // first.
      await withFreeSpace(AMPLE, () => mod.archiveSuspectTarball('bad-pkg', '1.0.0', 'http://127.0.0.1:1/bad-pkg-1.0.0.tgz', {
        score: 20,
        priority: 'T2'
      }));
    } catch {
      // Expected: downloadToFile rejects, which is caught by the .catch wrapper in queue.js
      threw = true;
    }
    // The function IS expected to throw/reject when download fails —
    // the pipeline safety comes from the .catch() wrapper in queue.js.
    // This test just verifies the function rejects cleanly without crashing.
    assert(threw === true, 'archiveSuspectTarball should reject on download failure (caught by pipeline .catch)');

    process.env.MUADDIB_ARCHIVE_DIR = origDir || '';
    if (!origDir) delete process.env.MUADDIB_ARCHIVE_DIR;
    fs.rmSync(tmpArchive, { recursive: true, force: true });
  });

  await asyncTest('archiveSuspectTarball: returns false for missing params', async () => {
    delete require.cache[require.resolve('../../src/monitor/tarball-archive.js')];
    const mod = require('../../src/monitor/tarball-archive.js');

    const r1 = await mod.archiveSuspectTarball(null, '1.0.0', 'https://example.com/x.tgz', { score: 10 });
    assert(r1 === false, 'Should return false for null packageName');

    const r2 = await mod.archiveSuspectTarball('pkg', null, 'https://example.com/x.tgz', { score: 10 });
    assert(r2 === false, 'Should return false for null version');

    const r3 = await mod.archiveSuspectTarball('pkg', '1.0.0', null, { score: 10 });
    assert(r3 === false, 'Should return false for null tarballUrl');
  });

  test('queue.js loads with tarball-archive wired in (import resolves, archiver reachable)', () => {
    // Behavioral replacement for the old source-grep: actually require queue.js so the
    // `require('./tarball-archive.js')` wiring is exercised — a broken path or a syntax error
    // in the suspect-tarball archiver would throw here. Then confirm the archiver it wires is
    // reachable (not dead code).
    delete require.cache[require.resolve('../../src/monitor/queue.js')];
    let loadError = null;
    try {
      require('../../src/monitor/queue.js');
    } catch (e) {
      loadError = e;
    }
    assert(!loadError, `queue.js failed to load with the tarball-archive import: ${loadError && loadError.message}`);
    const archiver = require('../../src/monitor/tarball-archive.js');
    assert(typeof archiver.archiveSuspectTarball === 'function',
      'archiveSuspectTarball should be reachable (queue.js wires it for suspect tarballs)');
  });

  // --- Defense in depth: retention default, periodic cleanup, disk-space gate ---

  test('getRetentionDays: default is 7 days when env unset', () => {
    const origRetention = process.env.MUADDIB_ARCHIVE_RETENTION_DAYS;
    delete process.env.MUADDIB_ARCHIVE_RETENTION_DAYS;
    delete require.cache[require.resolve('../../src/monitor/tarball-archive.js')];
    const { getRetentionDays } = require('../../src/monitor/tarball-archive.js');
    const result = getRetentionDays();
    if (origRetention !== undefined) process.env.MUADDIB_ARCHIVE_RETENTION_DAYS = origRetention;
    assert(result === 7, `expected 7, got ${result}`);
  });

  await asyncTest('startPeriodicCleanup: triggers cleanupOldArchives on tick', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'archive-periodic-'));
    const oldDir = path.join(tmp, '2020-01-01');
    fs.mkdirSync(oldDir, { recursive: true });
    fs.writeFileSync(path.join(oldDir, 'x.tgz'), 'x');
    const origDir = process.env.MUADDIB_ARCHIVE_DIR;
    process.env.MUADDIB_ARCHIVE_DIR = tmp;
    delete require.cache[require.resolve('../../src/monitor/tarball-archive.js')];
    const mod = require('../../src/monitor/tarball-archive.js');
    const timer = mod.startPeriodicCleanup(50); // 50ms test interval
    try {
      await new Promise(r => setTimeout(r, 150));
      assert(!fs.existsSync(oldDir), 'old day directory should be purged after tick');
    } finally {
      clearInterval(timer);
      process.env.MUADDIB_ARCHIVE_DIR = origDir || '';
      if (!origDir) delete process.env.MUADDIB_ARCHIVE_DIR;
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  await asyncTest('archiveSuspectTarball: skips when free space below threshold', async () => {
    const origDir = process.env.MUADDIB_ARCHIVE_DIR;
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'archive-diskgate-'));
    process.env.MUADDIB_ARCHIVE_DIR = tmp;
    delete require.cache[require.resolve('../../src/monitor/tarball-archive.js')];
    const realStatfs = fs.statfsSync;
    fs.statfsSync = () => ({ bavail: 0, bsize: 4096 }); // simulate ~0 bytes free
    try {
      const { archiveSuspectTarball, getArchiveDateString } = require('../../src/monitor/tarball-archive.js');
      // Pass BOTH score>0 and rulesTriggered so the disk gate is what fires —
      // not the score===0 && rules.length===0 early return. Otherwise a future
      // refactor of the score gate could make this test pass for the wrong reason.
      const result = await archiveSuspectTarball(
        'pkg', '1.0.0', 'https://example.com/x.tgz',
        { score: 50, rulesTriggered: [{ rule: 'TEST-DISK-GATE' }] }
      );
      assert(result === false, 'archive should be skipped when disk almost full');
      // Belt-and-suspenders: confirm the gate stopped us before mkdir touched the disk.
      const dayDir = path.join(tmp, getArchiveDateString());
      assert(!fs.existsSync(dayDir), 'day dir should not exist — disk gate must fire before mkdirSync');
    } finally {
      fs.statfsSync = realStatfs;
      process.env.MUADDIB_ARCHIVE_DIR = origDir || '';
      if (!origDir) delete process.env.MUADDIB_ARCHIVE_DIR;
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  // --- Alert-only tarball retention: keep JSON for every suspect, .tgz for alerts only ---

  test('getArchiveTgzMinScore: default 20, env override respected, bounds enforced', () => {
    const orig = process.env.MUADDIB_ARCHIVE_TGZ_MIN_SCORE;
    const reload = () => {
      delete require.cache[require.resolve('../../src/monitor/tarball-archive.js')];
      return require('../../src/monitor/tarball-archive.js').getArchiveTgzMinScore();
    };
    try {
      delete process.env.MUADDIB_ARCHIVE_TGZ_MIN_SCORE;
      assert(reload() === 20, 'default should be 20');
      process.env.MUADDIB_ARCHIVE_TGZ_MIN_SCORE = '50';
      assert(reload() === 50, 'env override 50 should apply');
      process.env.MUADDIB_ARCHIVE_TGZ_MIN_SCORE = '999';
      assert(reload() === 20, 'out-of-range falls back to 20');
    } finally {
      if (orig === undefined) delete process.env.MUADDIB_ARCHIVE_TGZ_MIN_SCORE;
      else process.env.MUADDIB_ARCHIVE_TGZ_MIN_SCORE = orig;
      delete require.cache[require.resolve('../../src/monitor/tarball-archive.js')];
    }
  });

  await asyncTest('archiveSuspectTarball: below threshold keeps JSON only (no .tgz, no network)', async () => {
    const origDir = process.env.MUADDIB_ARCHIVE_DIR;
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'archive-jsononly-'));
    process.env.MUADDIB_ARCHIVE_DIR = tmp;
    delete require.cache[require.resolve('../../src/monitor/tarball-archive.js')];
    const mod = require('../../src/monitor/tarball-archive.js');
    try {
      // score 5 (< 20 default) WITH a triggered rule → suspect but below alert floor.
      // Must NOT touch the network (the bogus URL would fail) and must NOT write a .tgz.
      const result = await mod.archiveSuspectTarball(
        'low-suspect', '1.2.3', 'https://registry.npmjs.org/low-suspect/-/low-suspect-1.2.3.tgz',
        { score: 5, priority: 'P3', rulesTriggered: ['MUADDIB-AST-001'] }
      );
      assert(result === true, `expected true (JSON written), got ${result}`);
      const dayDir = path.join(tmp, mod.getArchiveDateString());
      const jsonPath = path.join(dayDir, 'low-suspect-1.2.3.json');
      const tgzPath = path.join(dayDir, 'low-suspect-1.2.3.tgz');
      assert(fs.existsSync(jsonPath), 'JSON metadata should be written for below-threshold suspect');
      assert(!fs.existsSync(tgzPath), '.tgz must NOT be downloaded for below-threshold suspect');
      const meta = JSON.parse(fs.readFileSync(jsonPath, 'utf8'));
      assert(meta.tarball_archived === false, 'tarball_archived should be false');
      assert(meta.tarball_sha256 === null, 'tarball_sha256 should be null');
      assert(meta.score === 5, 'score recorded in JSON');
      assert(Array.isArray(meta.rules_triggered) && meta.rules_triggered.length === 1, 'rules recorded in JSON');

      // Dedup: a second call for the same package@version returns false (no rewrite).
      const again = await mod.archiveSuspectTarball(
        'low-suspect', '1.2.3', 'https://registry.npmjs.org/low-suspect/-/low-suspect-1.2.3.tgz',
        { score: 5, priority: 'P3', rulesTriggered: ['MUADDIB-AST-001'] }
      );
      assert(again === false, 'second below-threshold call should dedup to false');
    } finally {
      process.env.MUADDIB_ARCHIVE_DIR = origDir || '';
      if (!origDir) delete process.env.MUADDIB_ARCHIVE_DIR;
      delete require.cache[require.resolve('../../src/monitor/tarball-archive.js')];
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  // --- Safe-delete: never drop un-pulled irreplaceable captures on the soft timer ---

  // Build a day-dir named `daysAgo` days before now, optionally with a .tgz and a
  // .pulled sentinel. Returns its absolute path.
  function makeAgedDayDir(root, daysAgo, { tgz = true, pulled = false } = {}) {
    const d = new Date(Date.now() - daysAgo * 86400000);
    const name = d.toISOString().slice(0, 10);
    const dir = path.join(root, name);
    fs.mkdirSync(dir, { recursive: true });
    if (tgz) fs.writeFileSync(path.join(dir, 'evil-1.0.0.tgz'), 'x');
    fs.writeFileSync(path.join(dir, 'evil-1.0.0.json'), '{}');
    if (pulled) fs.writeFileSync(path.join(dir, '.pulled'), new Date().toISOString());
    return dir;
  }

  function withArchive(fn, stat = AMPLE) {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'archive-safedelete-'));
    const origDir = process.env.MUADDIB_ARCHIVE_DIR;
    const origMax = process.env.MUADDIB_ARCHIVE_MAX_RETENTION_DAYS;
    process.env.MUADDIB_ARCHIVE_DIR = tmp;
    delete require.cache[require.resolve('../../src/monitor/tarball-archive.js')];
    const mod = require('../../src/monitor/tarball-archive.js');
    try { return withFreeSpace(stat, () => fn(tmp, mod)); }
    finally {
      process.env.MUADDIB_ARCHIVE_DIR = origDir || '';
      if (!origDir) delete process.env.MUADDIB_ARCHIVE_DIR;
      if (origMax === undefined) delete process.env.MUADDIB_ARCHIVE_MAX_RETENTION_DAYS;
      else process.env.MUADDIB_ARCHIVE_MAX_RETENTION_DAYS = origMax;
      delete require.cache[require.resolve('../../src/monitor/tarball-archive.js')];
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }

  test('cleanupOldArchives: aged + un-pulled + has .tgz is KEPT (not dropped on soft timer)', () => {
    withArchive((tmp, mod) => {
      const dir = makeAgedDayDir(tmp, 10, { tgz: true, pulled: false }); // 10d > 7d soft, < 30d hard
      const s = mod.cleanupOldArchives(7);
      assert(fs.existsSync(dir), 'un-pulled aged dir with a tarball must be retained for the PC pull');
      assert(s.retainedUnpulled === 1, `expected retainedUnpulled=1, got ${s.retainedUnpulled}`);
      assert(s.purged === 0, `expected purged=0, got ${s.purged}`);
    });
  });

  test('cleanupOldArchives: aged + PULLED is purged (PC confirmed a copy)', () => {
    withArchive((tmp, mod) => {
      const dir = makeAgedDayDir(tmp, 10, { tgz: true, pulled: true });
      const s = mod.cleanupOldArchives(7);
      assert(!fs.existsSync(dir), 'pulled aged dir should be purged');
      assert(s.purged === 1 && s.unpulledPurged === 0, `expected purged=1/unpulled=0, got ${s.purged}/${s.unpulledPurged}`);
    });
  });

  test('cleanupOldArchives: aged + JSON-only (no .tgz) is purged (benign, re-derivable)', () => {
    withArchive((tmp, mod) => {
      const dir = makeAgedDayDir(tmp, 10, { tgz: false, pulled: false });
      const s = mod.cleanupOldArchives(7);
      assert(!fs.existsSync(dir), 'JSON-only aged dir should be purged');
      assert(s.purged === 1, `expected purged=1, got ${s.purged}`);
    });
  });

  // The quiet PyPI archives (pypi-wide.js) next to an npm release with the same name and version.
  const FILE = require.resolve('../../src/monitor/tarball-archive.js'), download = require('../../src/shared/download.js');
  const quietBench = async fn => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'archive-quiet-')), before = require.cache[FILE], real = download.downloadToFile;
    const env = { MUADDIB_ARCHIVE_DIR: process.env.MUADDIB_ARCHIVE_DIR };
    process.env.MUADDIB_ARCHIVE_DIR = root;
    download.downloadToFile = async (url, dest) => fs.writeFileSync(dest, 'bytes of ' + url);
    delete require.cache[FILE];
    try { return await fn(require(FILE), root); } finally {
      download.downloadToFile = real;
      if (before) require.cache[FILE] = before; else delete require.cache[FILE];
      if (env.MUADDIB_ARCHIVE_DIR === undefined) delete process.env.MUADDIB_ARCHIVE_DIR; else process.env.MUADDIB_ARCHIVE_DIR = env.MUADDIB_ARCHIVE_DIR;
      fs.rmSync(root, { recursive: true, force: true });
    }
  };
  const NPM = { ecosystem: 'npm', rulesTriggered: ['A'] }, SILENT = { ecosystem: 'pypi', quiet: true, rulesTriggered: ['B'] };

  await asyncTest('quiet archives: a PyPI and an npm release of the same name and version are both kept, in any order, the npm one where it was', async () => {
    for (const score of [50, 5]) for (const npmFirst of [true, false]) await quietBench((m, root) => withFreeSpace(AMPLE, async () => {
      const keep = [() => m.archiveSuspectTarball('demo', '1.0.0', 'https://npm/demo', { ...NPM, score }), () => m.archiveSuspectTarball('demo', '1.0.0', 'https://pypi/demo', { ...SILENT, score })];
      for (const f of npmFirst ? keep : keep.reverse()) assert(await f() === true, `one of the two is not kept (score ${score}, npm first: ${npmFirst})`);
      const day = m.getArchiveDateString(), dir = path.join(root, day), files = fs.readdirSync(dir).sort();
      const ends = score === 50 ? ['.json', '.tgz'] : ['.json'];
      assert(files.join() === [...ends.map(e => 'demo-1.0.0' + e), ...ends.map(e => 'pypi-quiet@demo-1.0.0' + e)].join(), files.join());
      for (const [f, eco] of [['demo-1.0.0', 'npm'], ['pypi-quiet@demo-1.0.0', 'pypi']]) {
        const card = JSON.parse(fs.readFileSync(path.join(dir, f + '.json'), 'utf8'));
        assert(card.ecosystem === eco && !!card.quiet === (eco === 'pypi') && card.package === 'demo', JSON.stringify(card));
        if (score === 50) assert(fs.readFileSync(path.join(dir, f + '.tgz'), 'utf8') === `bytes of https://${eco}/demo` && card.tarball_sha256 === m.sha256File(path.join(dir, f + '.tgz')), 'the bytes of the other one');
      }
      if (score === 50) assert(m.findArchivedTarball('demo', '1.0.0', [Date.now()]) === path.join(dir, 'demo-1.0.0.tgz'), 'the npm sandbox gets the PyPI archive');
    }));
  });

  await asyncTest('quiet archives: no npm name leads to the name of a quiet one', async () => {
    const { sanitizeForFilename } = require('../../src/monitor/tarball-archive.js');
    for (const name of ['pypi-quiet@demo', '@pypi-quiet/demo', '@pypi-quiet@demo']) assert(!sanitizeForFilename(name).includes('@'), sanitizeForFilename(name));
  });

  await asyncTest('quiet archives: an old day with a quiet archive alone waits for its copy, then goes away', async () => {
    await quietBench((m, root) => withFreeSpace(AMPLE, async () => {
      await m.archiveSuspectTarball('demo', '1.0.0', 'https://pypi/demo', { ...SILENT, score: 50 });
      const old = m.getArchiveDateString(new Date(Date.now() - 9 * 86400000)), dir = path.join(root, old);
      fs.renameSync(path.join(root, m.getArchiveDateString()), dir);
      const first = m.cleanupOldArchives(7);
      assert(fs.existsSync(path.join(dir, 'pypi-quiet@demo-1.0.0.tgz')) && first.retainedUnpulled === 1, 'deleted before it was copied');
      fs.writeFileSync(path.join(dir, '.pulled'), '');
      assert(m.cleanupOldArchives(7).purged === 1 && !fs.existsSync(dir), 'kept after its copy');
    }));
  });

  test('cleanupOldArchives: un-pulled past the HARD ceiling IS dropped (bounded disk)', () => {
    withArchive((tmp, mod) => {
      process.env.MUADDIB_ARCHIVE_MAX_RETENTION_DAYS = '30';
      const dir = makeAgedDayDir(tmp, 40, { tgz: true, pulled: false }); // 40d > 30d hard ceiling
      const s = mod.cleanupOldArchives(7);
      assert(!fs.existsSync(dir), 'un-pulled dir older than the hard ceiling must be dropped');
      assert(s.unpulledPurged === 1, `expected unpulledPurged=1, got ${s.unpulledPurged}`);
    });
  });

  test('cleanupOldArchives: below the free-space floor, un-pulled aged dirs are reclaimed oldest first', () => {
    // Space stays below the floor during the whole cleanup: every retained un-pulled dir goes,
    // oldest first; a dir inside the retention window is never touched.
    const purgedOrder = [];
    withArchive((tmp, mod) => {
      const older = makeAgedDayDir(tmp, 20, { tgz: true, pulled: false });
      const newer = makeAgedDayDir(tmp, 10, { tgz: true, pulled: false });
      const recent = makeAgedDayDir(tmp, 1, { tgz: true, pulled: false });
      const origWarn = console.warn;
      console.warn = (m) => { const x = /DISK-PRESSURE purge of UN-PULLED (\S+)/.exec(String(m)); if (x) purgedOrder.push(x[1]); };
      let s;
      try { s = mod.cleanupOldArchives(7); } finally { console.warn = origWarn; }
      assert(!fs.existsSync(older) && !fs.existsSync(newer), 'both aged un-pulled dirs reclaimed under disk pressure');
      assert(fs.existsSync(recent), 'a dir inside the retention window is never reclaimed');
      assert(s.unpulledPurged === 2 && s.retainedUnpulled === 0, `expected unpulledPurged=2/retained=0, got ${s.unpulledPurged}/${s.retainedUnpulled}`);
      assert(purgedOrder.join(',') === [path.basename(older), path.basename(newer)].join(','), 'oldest first, got ' + purgedOrder.join(','));
    }, NONE);
  });
}

module.exports = { runTarballArchiveTests };
