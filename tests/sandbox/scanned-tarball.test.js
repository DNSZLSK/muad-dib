'use strict';
// The scanned tarball offered to the sandbox for a version the registry no longer serves:
// host-side path check (validateScannedTarball) and its read-only mount (buildDockerArgs).
const fs = require('fs');
const os = require('os');
const path = require('path');
const { test, assert, skipTest } = require('../test-utils');
const { validateScannedTarball, allowedTarballRoots } = require('../../src/sandbox/scanned-tarball.js');
const { buildDockerArgs } = require('../../src/sandbox/index.js');

function runScannedTarballTests() {
  console.log('\n=== SANDBOX SCANNED TARBALL TESTS ===\n');
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'scanned-tarball-'));
  const root = path.join(base, 'root');
  const outside = path.join(base, 'outside');
  fs.mkdirSync(root);
  fs.mkdirSync(outside);
  const roots = [root];
  const write = (p, bytes = 16) => { fs.writeFileSync(p, Buffer.alloc(bytes, 1)); return p; };
  try {
    test('SCANNED-TGZ: a regular file under an allowed directory is accepted', () => {
      const p = write(path.join(root, 'pkg-1.0.0.tgz'));
      const r = validateScannedTarball(p, { roots });
      assert(r.ok === true && r.path === fs.realpathSync(p), 'expected ok with the real path, got ' + JSON.stringify(r));
    });

    test('SCANNED-TGZ: a relative path is refused', () => {
      const r = validateScannedTarball('pkg.tgz', { roots });
      assert(r.ok === false && r.reason === 'relative path', JSON.stringify(r));
    });

    test('SCANNED-TGZ: a file outside the allowed directories is refused', () => {
      const r = validateScannedTarball(write(path.join(outside, 'x.tgz')), { roots });
      assert(r.ok === false && r.reason === 'outside the tarball directories', JSON.stringify(r));
    });

    test('SCANNED-TGZ: a path that climbs out of an allowed directory is refused', () => {
      write(path.join(outside, 'y.tgz'));
      const r = validateScannedTarball(root + path.sep + '..' + path.sep + 'outside' + path.sep + 'y.tgz', { roots });
      assert(r.ok === false && r.reason === 'outside the tarball directories', JSON.stringify(r));
    });

    test('SCANNED-TGZ: the allowed directory itself (not a file) is refused', () => {
      const r = validateScannedTarball(root, { roots });
      assert(r.ok === false && r.reason === 'not a regular file', JSON.stringify(r));
    });

    test('SCANNED-TGZ: a symbolic link to a file outside is refused', () => {
      const target = write(path.join(outside, 'secret.tgz'));
      const link = path.join(root, 'link.tgz');
      try { fs.symlinkSync(target, link); } catch (e) {
        if (e.code === 'EPERM' || e.code === 'EACCES' || e.code === 'ENOSYS') skipTest('symlink creation not permitted');
        throw e;
      }
      const r = validateScannedTarball(link, { roots });
      assert(r.ok === false && r.reason === 'symbolic link', JSON.stringify(r));
    });

    test('SCANNED-TGZ: an empty file and a file over the size limit are refused', () => {
      const empty = write(path.join(root, 'empty.tgz'), 0);
      const big = write(path.join(root, 'big.tgz'), 101);
      assert(validateScannedTarball(empty, { roots }).reason === 'empty file', 'empty file');
      assert(validateScannedTarball(big, { roots, maxBytes: 100 }).reason === 'too large', 'over the limit');
      assert(validateScannedTarball(write(path.join(root, 'max.tgz'), 100), { roots, maxBytes: 100 }).ok === true, 'at the limit');
    });

    const linkDirectory = (target, link) => {
      try { fs.symlinkSync(target, link, process.platform === 'win32' ? 'junction' : 'dir'); } catch (e) {
        if (e.code === 'EPERM' || e.code === 'EACCES' || e.code === 'ENOSYS') skipTest('directory links not permitted');
        throw e;
      }
    };

    test('SCANNED-TGZ: a linked parent inside the root is accepted, an escape is refused', () => {
      const inner = path.join(root, 'inner');
      fs.mkdirSync(inner);
      const p = write(path.join(inner, 'linked.tgz'));
      linkDirectory(inner, path.join(root, 'inside-link'));
      const accepted = validateScannedTarball(path.join(root, 'inside-link', 'linked.tgz'), { roots });
      assert(accepted.ok && accepted.path === fs.realpathSync(p), JSON.stringify(accepted));
      write(path.join(outside, 'linked.tgz'));
      linkDirectory(outside, path.join(root, 'outside-link'));
      assert(validateScannedTarball(path.join(root, 'outside-link', 'linked.tgz'), { roots }).reason === 'outside the tarball directories', 'parent link must not escape the allowed root');
    });

    test('SCANNED-TGZ: mount separators in the resolved path are refused', () => {
      const target = path.join(root, 'comma,dir');
      fs.mkdirSync(target);
      write(path.join(target, 'pkg.tgz'));
      linkDirectory(target, path.join(root, 'plain-alias'));
      const r = validateScannedTarball(path.join(root, 'plain-alias', 'pkg.tgz'), { roots });
      assert(r.ok === false && r.reason === 'unsupported character in path', 'resolved mount path must be refused: ' + JSON.stringify(r));
    });

    test('SCANNED-TGZ: a path with a comma (a --mount separator) is refused', () => {
      const p = write(path.join(root, 'a,b.tgz'));
      const r = validateScannedTarball(p, { roots });
      assert(r.ok === false && r.reason === 'unsupported character in path', JSON.stringify(r));
    });

    test('SCANNED-TGZ: a missing file is refused', () => {
      const r = validateScannedTarball(path.join(root, 'none.tgz'), { roots });
      assert(r.ok === false && r.reason === 'not found', JSON.stringify(r));
    });

    test('SCANNED-TGZ: the default directories are the monitor scan, cache and archive directories', () => {
      const saved = { c: process.env.MUADDIB_TARBALL_CACHE_DIR, a: process.env.MUADDIB_ARCHIVE_DIR };
      delete process.env.MUADDIB_TARBALL_CACHE_DIR;
      delete process.env.MUADDIB_ARCHIVE_DIR;
      try {
        const { TARBALL_CACHE_DIR } = require('../../src/monitor/state.js');
        const { ARCHIVE_DIR } = require('../../src/monitor/tarball-archive.js');
        const r = allowedTarballRoots();
        assert(r.includes(require('../../src/shared/data-dir.js').dataPath('sandbox-tarballs')), 'shared sandbox tarball directory, got ' + JSON.stringify(r));
        // Both modules read their environment at load time: compare under the same env only.
        if (!saved.c) assert(r.includes(TARBALL_CACHE_DIR), 'tarball cache, got ' + JSON.stringify(r) + ' vs ' + TARBALL_CACHE_DIR);
        if (!saved.a) assert(r.includes(ARCHIVE_DIR), 'suspect archive, got ' + JSON.stringify(r) + ' vs ' + ARCHIVE_DIR);
        assert(allowedTarballRoots({ MUADDIB_ARCHIVE_DIR: '/x/arch' }).includes('/x/arch'), 'archive directory from the environment');
      } finally {
        if (saved.c !== undefined) process.env.MUADDIB_TARBALL_CACHE_DIR = saved.c;
        if (saved.a !== undefined) process.env.MUADDIB_ARCHIVE_DIR = saved.a;
      }
    });

    const args = (o) => buildDockerArgs({ containerName: 't', fakeHostname: 'h', mode: 'permissive', packageName: 'pkg', ...o });
    const mountOf = (a) => { const i = a.indexOf('--mount'); return i < 0 ? null : a[i + 1]; };

    test('SCANNED-TGZ: registry mode with a version mounts the tarball read-only at /sandbox/target.tgz, before the image', () => {
      const a = args({ version: '1.0.0', scannedTarball: '/opt/muaddib/archive/2026-12-12/pkg-1.0.0.tgz' });
      assert(mountOf(a) === 'type=bind,src=/opt/muaddib/archive/2026-12-12/pkg-1.0.0.tgz,dst=/sandbox/target.tgz,readonly', 'mount, got ' + mountOf(a));
      assert(a.indexOf('--mount') < a.indexOf('muaddib-sandbox'), 'mount must come before the image');
      assert(a.slice(-3).join(' ') === 'pkg permissive 1.0.0', 'runner arguments unchanged, got ' + a.slice(-3).join(' '));
    });

    test('SCANNED-TGZ: no mount without a version, in local mode, or without a tarball', () => {
      assert(mountOf(args({ scannedTarball: '/t/p.tgz' })) === null, 'no version');
      assert(mountOf(args({ version: '1.0.0', scannedTarball: '/t/p.tgz', local: true, localAbsPath: '/l' })) === null, 'local mode');
      assert(mountOf(args({ version: '1.0.0' })) === null, 'no tarball');
    });

    // --- Archive lookup for the deferred sandbox ---
    const { findArchivedTarball, getArchiveDateString } = require('../../src/monitor/tarball-archive.js');
    const archive = path.join(base, 'archive');

    test('SCANNED-TGZ: the archived tarball is found in the day directory of the enqueue time or of now', () => {
      const yesterday = Date.now() - 36 * 3600 * 1000;
      const dayDir = path.join(archive, getArchiveDateString(new Date(yesterday)));
      fs.mkdirSync(dayDir, { recursive: true });
      const p = write(path.join(dayDir, 'scope__gone-1.0.0.tgz'));
      assert(findArchivedTarball('@scope/gone', '1.0.0', [yesterday, Date.now()], archive) === p, 'enqueue day');
      assert(findArchivedTarball('@scope/gone', '1.0.0', [Date.now()], archive) === null, 'not in today\'s directory');
      assert(findArchivedTarball('@scope/gone', '1.0.1', [yesterday], archive) === null, 'another version');
    });

    test('SCANNED-TGZ: a directory or a missing name/version is not an archived tarball', () => {
      const dayDir = path.join(archive, getArchiveDateString());
      fs.mkdirSync(path.join(dayDir, 'dir-1.0.0.tgz'), { recursive: true });
      assert(findArchivedTarball('dir', '1.0.0', [Date.now()], archive) === null, 'directory');
      assert(findArchivedTarball('', '1.0.0', [Date.now()], archive) === null, 'no name');
      assert(findArchivedTarball('x', null, [Date.now()], archive) === null, 'no version');
    });

    // --- Wiring: the deferred worker and queue.js scanPackage pass the tarball to runSandbox ---
    // Child processes: ARCHIVE_DIR and the data directories are read at module load.
    const { spawnSync, execFileSync } = require('child_process');
    const src = (rel) => JSON.stringify(path.resolve(__dirname, '../../src', rel));

    test('SCANNED-TGZ: the deferred sandbox passes the archived tarball, and null when none is archived', () => {
      const arch = path.join(base, 'deferred-archive');
      const driver = `
        const fs = require('fs'), path = require('path');
        const a = require(${src('monitor/tarball-archive.js')});
        const d = require(${src('monitor/deferred-sandbox.js')});
        const name = process.argv[1];
        if (name === 'archived-pkg') {
          const dir = path.join(process.env.MUADDIB_ARCHIVE_DIR, a.getArchiveDateString());
          fs.mkdirSync(dir, { recursive: true });
          fs.writeFileSync(path.join(dir, 'archived-pkg-1.0.0.tgz'), 'x');
        }
        d._setRunSandboxForTest(async (n, o) => { console.log('OPTS ' + JSON.stringify({ n, v: o.version, t: o.tarballPath })); return { score: 0, severity: 'CLEAN', findings: [] }; });
        d.enqueueDeferred({ name, version: '1.0.0', ecosystem: 'npm', tier: '1b', riskScore: 30, tarballUrl: 'https://r/x.tgz', enqueuedAt: Date.now(),
          staticResult: { threats: [], summary: { critical: 0, high: 1, medium: 0, low: 0 } }, npmRegistryMeta: null, retries: 0 });
        d.processDeferredItem({}).then(() => process.exit(0), (e) => { console.log('FAIL ' + e.message); process.exit(1); });`;
      const env = { ...process.env, MUADDIB_ARCHIVE_DIR: arch, MUADDIB_DATA_DIR: path.join(base, 'deferred-data') };
      const opts = (name) => {
        const out = spawnSync(process.execPath, ['-e', driver, name], { encoding: 'utf8', env, timeout: 60000 });
        const line = (out.stdout || '').split('\n').find(l => l.startsWith('OPTS '));
        assert(line, `runSandbox must be called; stdout=${String(out.stdout).slice(-300)} stderr=${String(out.stderr).slice(-300)}`);
        return JSON.parse(line.slice(5));
      };
      const hit = opts('archived-pkg');
      assert(hit.v === '1.0.0' && typeof hit.t === 'string' && hit.t.endsWith(path.join(path.basename(path.dirname(hit.t)), 'archived-pkg-1.0.0.tgz')) && hit.t.startsWith(arch), 'archived tarball passed, got ' + JSON.stringify(hit));
      const miss = opts('other-pkg');
      assert(miss.t === null, 'null when nothing is archived, got ' + JSON.stringify(miss));
    });

    for (const scenario of [
      { tier: 'first-publish', sandbox: true },
      { tier: '1b', score: 40, sandbox: true },
      { tier: 2, score: 40, sandbox: true },
      { tier: '1b', score: 39, sandbox: false },
      { tier: 2, score: 39, sandbox: false },
      { tier: 'first-publish', sandbox: true, busy: true },
      { tier: '1b', score: 40, sandbox: true, busy: true }
    ]) {
      test(`SCANNED-TGZ: scanPackage ${scenario.tier} score=${scenario.score || 0} ${scenario.sandbox ? 'passes its on-disk tarball' : 'does not launch below the sandbox threshold'}${scenario.busy ? ', and is requeued when the launcher is busy' : ''}`, () => {
        const work = path.join(base, `queue-${scenario.tier}-${scenario.score || 0}${scenario.busy ? '-busy' : ''}`);
        const pkgDir = path.join(work, 'package');
        fs.mkdirSync(pkgDir, { recursive: true });
        fs.writeFileSync(path.join(pkgDir, 'package.json'), '{"name":"fp-clean","version":"1.0.0"}');
        fs.writeFileSync(path.join(pkgDir, 'index.js'), 'module.exports = function add(a, b) { return a + b; };\n');
        // Relative paths: GNU tar reads "C:\..." as a remote host (host:path) on Windows.
        execFileSync('tar', ['czf', 'fixture.tgz', 'package'], { cwd: work });
        const workerPath = path.join(work, 'scan-worker.cjs');
        if (scenario.tier !== 'first-publish') {
          // Exercise real queue classification and routing, with a deterministic worker result.
          const threats = scenario.tier === '1b'
            ? [{ type: 'prototype_pollution', severity: 'HIGH', file: 'index.js', message: 'fixture' }]
            : ['dangerous_call_eval', 'suspicious_domain'].map(type => ({ type, severity: 'MEDIUM', file: 'index.js', message: 'fixture' }));
          const data = { threats, summary: { total: threats.length, critical: 0, high: scenario.tier === '1b' ? 1 : 0,
            medium: scenario.tier === 2 ? 2 : 0, low: 0, riskScore: scenario.score } };
          fs.writeFileSync(workerPath, `require('worker_threads').parentPort.postMessage({type:'result',data:${JSON.stringify(data)}});`);
        }
        const driver = `
          const fs = require('fs'), path = require('path');
          require(${src('monitor/tarball-archive.js')}).archiveSuspectTarball = async () => false;
          const sb = require(${src('sandbox/index.js')});
          sb.tryAcquireSandboxSlot = () => true;
          sb.runSandbox = async (n, o) => {
            console.log('OPTS ' + JSON.stringify({ n, v: o.version, t: o.tarballPath, onDisk: !!o.tarballPath && fs.existsSync(o.tarballPath), sameBytes: !!o.tarballPath && fs.readFileSync(o.tarballPath).equals(fs.readFileSync(process.argv[1])), maxRuns: o.maxRuns, skipSemaphore: o.skipSemaphore }));
            if (${!!scenario.busy}) throw Object.assign(new Error('busy'), { code: 'LAUNCHER_BUSY' });
            return { score: 0, severity: 'CLEAN', findings: [], raw_report: null, suspicious: false };
          };
          const state = require(${src('monitor/state.js')});
          const queue = require(${src('monitor/queue.js')});
          const cache = state.tarballCachePath(state.tarballCacheKey('fp-clean', '1.0.0'));
          fs.mkdirSync(path.dirname(cache), { recursive: true });
          fs.copyFileSync(process.argv[1], cache);
          const integrity = 'sha256-' + require('crypto').createHash('sha256').update(fs.readFileSync(cache)).digest('base64');
          const stats = { scanned: 0, clean: 0, suspect: 0, errors: 0,
            suspectByTier: { t1: 0, t1a: 0, t1b: 0, t2: 0, t3: 0 },
            errorsByType: { too_large: 0, tar_failed: 0, archive_failed: 0, unsupported_format: 0, http_error: 0, timeout: 0, static_timeout: 0, other: 0 },
            totalTimeMs: 0, mlFiltered: 0, lastReportTime: Date.now() };
          const meta = ${scenario.tier === 'first-publish' ? "{ _cacheTrigger: { shouldCache: true, reason: 'first_publish', retentionDays: 7 } }" : '{}'};
          queue.scanPackage('fp-clean', '1.0.0', 'npm', 'http://127.0.0.1:1/fp-clean-1.0.0.tgz', { ...meta, integrity }, stats, [], new Set(), new Map(), [], true)
            .then(() => { console.log('STATS ' + JSON.stringify(stats)); console.log('QUEUE ' + JSON.stringify(require(${src('monitor/deferred-sandbox.js')}).getDeferredQueue().map(i => i.name + '@' + i.version))); process.exit(stats.errors ? 1 : 0); }, (e) => { console.log('FAIL ' + e.message); process.exit(1); });`;
        const env = { ...process.env,
          MUADDIB_ARCHIVE_DIR: path.join(work, 'archive'),
          MUADDIB_DATA_DIR: path.join(work, 'data'),
          MUADDIB_TARBALL_CACHE_DIR: path.join(work, 'cache'),
          MUADDIB_SCAN_LEDGER_FILE: path.join(work, 'ledger.jsonl'),
          MUADDIB_EVAL_SAMPLE_RATE: '0',
          MUADDIB_SANDBOX_SCORE_THRESHOLD: '40',
          MUADDIB_NO_REGISTRY_FETCH: '1' };
        if (scenario.tier !== 'first-publish') env.MUADDIB_SCAN_WORKER_PATH = workerPath;
        else delete env.MUADDIB_SCAN_WORKER_PATH;
        delete env.MUADDIB_MONITOR_SANDBOX;
        delete env.MUADDIB_FIRST_PUBLISH_SANDBOX;
        const out = spawnSync(process.execPath, ['-e', driver, path.join(work, 'fixture.tgz')], { encoding: 'utf8', env, timeout: 90000 });
        assert(out.status === 0, `scanPackage must finish without error: ${out.stdout} ${out.stderr} ${out.error || ''}`);
        if (scenario.tier !== 'first-publish') assert(out.stdout.includes(`SUSPECT T${scenario.tier}:`), 'must exercise the requested tier: ' + out.stdout);
        const line = (out.stdout || '').split('\n').find(l => l.startsWith('OPTS '));
        if (!scenario.sandbox) {
          assert(!line, 'no immediate sandbox below threshold: ' + line);
          return;
        }
        assert(line, `the sandbox must run; stdout=${String(out.stdout).slice(-400)} stderr=${String(out.stderr).slice(-400)}`);
        const queued = out.stdout.includes('QUEUE ["fp-clean@1.0.0"]');
        assert(queued === !!scenario.busy, `requeued only when the launcher is busy, got ${out.stdout.match(/^QUEUE.*$/m)}`);
        const o = JSON.parse(line.slice(5));
        assert(o.n === 'fp-clean' && o.v === '1.0.0', 'name and version, got ' + line);
        assert(typeof o.t === 'string' && path.isAbsolute(o.t) && o.onDisk === true && o.sameBytes === true, 'the scanned tarball, unchanged and on disk during the run, got ' + line);
        assert(o.t.startsWith(path.join(require('os').tmpdir(), 'muaddib-monitor')), 'from the scan temporary directory, got ' + o.t);
        if (scenario.tier !== 'first-publish') assert(o.maxRuns === 1 && o.skipSemaphore === true, 'must use the acquired immediate sandbox slot');
      });
    }
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
}

module.exports = { runScannedTarballTests };
