'use strict';
// The scanned tarball offered to the sandbox for a version the registry no longer serves:
// host-side path check (validateScannedTarball) and its read-only mount (buildDockerArgs).
const fs = require('fs');
const os = require('os');
const path = require('path');
const { test, assert } = require('../test-utils');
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
      try { fs.symlinkSync(target, link); } catch { console.log('  [SKIP] symlink creation not permitted'); return; }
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
        assert(r.includes(path.join(os.tmpdir(), 'muaddib-monitor')), 'scan temporary directory, got ' + JSON.stringify(r));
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
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
}

module.exports = { runScannedTarballTests };
