'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const { asyncTest, test, assert, skipTest } = require('../test-utils');
const { validateScannedTarball } = require('../../src/sandbox/scanned-tarball');
const staging = () => require('../../src/sandbox/tarball-staging');

async function runTarballStagingTests() {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'tarball-staging-'));
  const data = path.join(base, 'data');
  const root = path.join(data, 'sandbox-tarballs');
  const scanRoot = path.join(os.tmpdir(), 'muaddib-monitor');
  fs.mkdirSync(scanRoot, { recursive: true });
  const scan = fs.mkdtempSync(path.join(scanRoot, 'staging-test-'));
  const source = path.join(scan, 'package.tgz');
  const bytes = Buffer.from('scanned tarball fixture');
  fs.writeFileSync(source, bytes);
  fs.mkdirSync(root, { recursive: true });
  const envKeys = ['MUADDIB_DATA_DIR', 'MUADDIB_TARBALL_CACHE_DIR', 'MUADDIB_ARCHIVE_DIR'];
  const saved = Object.fromEntries(envKeys.map(k => [k, process.env[k]]));
  process.env.MUADDIB_DATA_DIR = data;
  process.env.MUADDIB_TARBALL_CACHE_DIR = path.join(data, 'tarball-cache');
  process.env.MUADDIB_ARCHIVE_DIR = path.join(data, 'archive');
  try {
    test('STAGING: mount validation accepts the shared root and refuses the private scan root', () => {
      const shared = path.join(root, 'fixture.tgz');
      fs.writeFileSync(shared, bytes);
      assert(validateScannedTarball(shared).ok === true, 'new shared root must be accepted');
      assert(validateScannedTarball(source).ok === false, 'private scan root must never be mounted directly');
      fs.unlinkSync(shared);
    });

    await asyncTest('STAGING: copies only the tarball and cleans it without deleting the scanned source', async () => {
      fs.writeFileSync(path.join(scan, 'extracted.js'), 'fixture');
      const prepared = await staging().prepareScannedTarball(source);
      assert(prepared.path && path.dirname(path.dirname(prepared.path)) === root, 'copy must be under the shared root');
      assert(validateScannedTarball(prepared.path).ok === true, 'staged path must pass mount validation');
      assert(fs.readFileSync(prepared.path).equals(bytes), 'the exact scanned bytes must be copied');
      assert(!fs.existsSync(path.join(path.dirname(prepared.path), 'extracted.js')), 'extracted files must stay private');
      prepared.cleanup();
      assert(!fs.existsSync(prepared.path) && fs.existsSync(source), 'only the copy must be deleted');
    });

    await asyncTest('STAGING: cache and archive files stay in place', async () => {
      for (const dir of [process.env.MUADDIB_TARBALL_CACHE_DIR, process.env.MUADDIB_ARCHIVE_DIR]) {
        fs.mkdirSync(dir, { recursive: true });
        const file = path.join(dir, 'pkg.tgz');
        fs.writeFileSync(file, bytes);
        const prepared = await staging().prepareScannedTarball(file);
        assert(prepared.path === fs.realpathSync(file), 'host-visible roots need no copy');
        prepared.cleanup();
        assert(fs.existsSync(file), 'cache and archive must remain');
      }
    });

    await asyncTest('STAGING: a full disk leaves no copy and does not lose the source', async () => {
      const copy = fs.promises.copyFile;
      let called = false;
      fs.promises.copyFile = async (_source, target) => { called = true; fs.writeFileSync(target, 'partial'); const e = new Error('disk full'); e.code = 'ENOSPC'; throw e; };
      try {
        const prepared = await staging().prepareScannedTarball(source);
        assert(called && prepared.path === null && /ENOSPC/.test(prepared.reason), 'disk failure must disable only the optional mount');
        assert(fs.existsSync(source), 'source must remain');
        assert(fs.readdirSync(root).length === 0, 'failed copy must leave no staging directory');
      } finally { fs.promises.copyFile = copy; }
    });

    await asyncTest('STAGING: failure while writing the ownership marker leaves no orphan', async () => {
      const write = fs.writeFileSync;
      fs.writeFileSync = (file, ...args) => {
        if (typeof file !== 'number' && path.basename(file) !== '.owner') return write(file, ...args);
        write(file, '');
        const e = new Error('disk full'); e.code = 'ENOSPC'; throw e;
      };
      try {
        const prepared = await staging().prepareScannedTarball(source);
        assert(prepared.path === null && /ENOSPC/.test(prepared.reason), 'marker failure must disable the mount');
        assert(fs.readdirSync(root).length === 0, 'partial marker must not leave an orphan');
        assert(fs.existsSync(source), 'source must remain');
      } finally { fs.writeFileSync = write; }
    });

    await asyncTest('STAGING: startup cleanup deletes owned copies and leaves neighboring data', async () => {
      const prepared = await staging().prepareScannedTarball(source);
      const neighbor = path.join(data, 'keep.tgz');
      fs.writeFileSync(neighbor, bytes);
      assert(staging().cleanupStagedTarballs() === 1, 'one owned orphan must be removed');
      assert(!fs.existsSync(prepared.path) && fs.existsSync(neighbor), 'neighboring data must remain');
    });

    await asyncTest('STAGING: cleanup requires an absolute direct child, its prefix and its marker', async () => {
      const prepared = await staging().prepareScannedTarball(source);
      const dir = path.dirname(prepared.path);
      assert(staging().cleanupStagedTarball(path.relative(process.cwd(), dir)) === false, 'relative paths must be refused');
      const neighbor = path.join(data, path.basename(dir));
      fs.renameSync(dir, neighbor);
      assert(staging().cleanupStagedTarball(neighbor) === false && fs.existsSync(neighbor), 'neighboring directory must be refused even with a valid marker');
      const noPrefix = path.join(root, 'foreign');
      fs.renameSync(neighbor, noPrefix);
      assert(staging().cleanupStagedTarball(noPrefix) === false && fs.existsSync(noPrefix), 'prefix is required');
      fs.renameSync(noPrefix, dir);
      const marker = path.join(dir, '.owner');
      const owner = fs.readFileSync(marker);
      fs.writeFileSync(marker, Buffer.alloc(owner.length, 65));
      assert(staging().cleanupStagedTarball(dir) === false && fs.existsSync(prepared.path), 'marker is required');
      fs.writeFileSync(marker, owner);
      fs.mkdirSync(path.join(dir, 'unexpected'));
      assert(staging().cleanupStagedTarball(dir) === false && fs.existsSync(prepared.path), 'unknown entries must prevent cleanup');
      fs.rmdirSync(path.join(dir, 'unexpected'));
      prepared.cleanup();
    });

    await asyncTest('STAGING: a relative data override cannot select a cleanup root', async () => {
      const prepared = await staging().prepareScannedTarball(source);
      process.env.MUADDIB_DATA_DIR = path.relative(process.cwd(), data);
      try {
        assert(staging().cleanupStagedTarballs() === 0 && fs.existsSync(prepared.path), 'relative root must leave copies intact');
      } finally { process.env.MUADDIB_DATA_DIR = data; prepared.cleanup(); }
    });

    await asyncTest('STAGING: directory links cannot redirect cleanup to neighboring data', async () => {
      const prepared = await staging().prepareScannedTarball(source);
      const dir = path.dirname(prepared.path);
      const outside = path.join(base, 'outside');
      fs.renameSync(dir, outside);
      try { fs.symlinkSync(outside, dir, process.platform === 'win32' ? 'junction' : 'dir'); } catch (e) {
        if (e.code === 'EPERM' || e.code === 'EACCES' || e.code === 'ENOSYS') skipTest('directory links not permitted');
        throw e;
      }
      assert(staging().cleanupStagedTarball(dir) === false, 'linked child must be refused');
      assert(fs.existsSync(path.join(outside, 'target.tgz')), 'link target must remain');
      fs.unlinkSync(dir);
      const movedRoot = path.join(base, 'moved-root');
      fs.renameSync(root, movedRoot);
      fs.renameSync(outside, path.join(movedRoot, path.basename(dir)));
      fs.symlinkSync(movedRoot, root, process.platform === 'win32' ? 'junction' : 'dir');
      assert(staging().cleanupStagedTarballs() === 0, 'linked root must be refused');
      assert(fs.existsSync(path.join(movedRoot, path.basename(dir), 'target.tgz')), 'root link target must remain');
      fs.unlinkSync(root);
      fs.renameSync(movedRoot, root);
      prepared.cleanup();
    });
  } finally {
    for (const key of envKeys) {
      if (saved[key] === undefined) delete process.env[key]; else process.env[key] = saved[key];
    }
    fs.rmSync(scan, { recursive: true, force: true });
    fs.rmSync(base, { recursive: true, force: true });
  }
}

module.exports = { runTarballStagingTests };
