'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const { validateScannedTarball, sandboxTarballRoot } = require('./scanned-tarball');

const OWNER = 'muaddib-sandbox-tarball-v1\n';
const PREFIX = /^run-[A-Za-z0-9]{6}$/;
const empty = (reason) => ({ path: null, reason, cleanup() {} });

function plainDirectory(dir) {
  if (!dir) return false;
  try {
    const st = fs.lstatSync(dir);
    return st.isDirectory() && !st.isSymbolicLink() && fs.realpathSync(dir) === path.resolve(dir);
  } catch { return false; }
}

// No recursive removal: only a direct, marked directory created by this module, with
// exactly its two regular files. Links, relative paths and unexpected entries are refused.
function cleanupStagedTarball(dir) {
  const root = sandboxTarballRoot();
  if (typeof dir !== 'string' || !path.isAbsolute(dir) || path.dirname(dir) !== root) return false;
  if (!PREFIX.test(path.basename(dir)) || !plainDirectory(root) || !plainDirectory(dir)) return false;
  try {
    const marker = path.join(dir, '.owner');
    const st = fs.lstatSync(marker);
    if (!st.isFile() || st.size !== OWNER.length || fs.readFileSync(marker, 'utf8') !== OWNER) return false;
    const entries = fs.opendirSync(dir);
    let hasTarget = false;
    try {
      let file;
      while ((file = entries.readSync()) !== null) {
        if (file.name === '.owner') continue;
        if (file.name !== 'target.tgz' || !file.isFile()) return false;
        hasTarget = true;
      }
    } finally { entries.closeSync(); }
    if (hasTarget) fs.unlinkSync(path.join(dir, 'target.tgz'));
    fs.unlinkSync(marker);
    fs.rmdirSync(dir);
    return true;
  } catch { return false; }
}

function cleanupStagedTarballs() {
  const root = sandboxTarballRoot();
  if (!plainDirectory(root)) return 0;
  let entries;
  let removed = 0;
  try {
    entries = fs.opendirSync(root);
    let entry;
    while ((entry = entries.readSync()) !== null) {
      if (entry.isDirectory() && cleanupStagedTarball(path.join(root, entry.name))) removed++;
    }
  } catch { /* best effort; never prevent monitor startup */ }
  finally { if (entries) { try { entries.closeSync(); } catch { /* already closed */ } } }
  return removed;
}

// Called only after a sandbox slot is acquired. Cache/archive sources are already host
// visible. A private scan tarball gets one bounded copy, held until all sandbox runs end.
async function prepareScannedTarball(source) {
  const direct = validateScannedTarball(source);
  if (direct.ok) return { path: direct.path, cleanup() {} };
  const privateSource = validateScannedTarball(source, { roots: [path.join(os.tmpdir(), 'muaddib-monitor')] });
  if (!privateSource.ok) return empty(privateSource.reason);
  const root = sandboxTarballRoot();
  if (!root) return empty('relative data directory');
  let dir;
  try {
    fs.mkdirSync(path.dirname(root), { recursive: true });
    if (!plainDirectory(path.dirname(root))) return empty('linked data directory');
    fs.mkdirSync(root, { recursive: true, mode: 0o700 });
    if (!plainDirectory(root)) return empty('linked staging directory');
    dir = fs.mkdtempSync(path.join(root, 'run-'));
    const marker = path.join(dir, '.owner');
    const fd = fs.openSync(marker, 'wx', 0o600);
    try {
      try { fs.writeFileSync(fd, OWNER); } finally { fs.closeSync(fd); }
    } catch (err) {
      // Exclusive creation succeeded. Only this call can discard its incomplete marker.
      if (plainDirectory(dir)) fs.unlinkSync(marker);
      throw err;
    }
    const target = path.join(dir, 'target.tgz');
    await fs.promises.copyFile(privateSource.path, target, fs.constants.COPYFILE_EXCL);
    // Docker binds the file itself, bypassing its private host parent; sandboxuser must
    // be able to read it even when the monitor's source file was created with mode 0600.
    fs.chmodSync(target, 0o644);
    const check = validateScannedTarball(target);
    if (!check.ok) throw new Error(check.reason);
    return { path: check.path, cleanup: () => cleanupStagedTarball(dir) };
  } catch (e) {
    if (dir && !cleanupStagedTarball(dir) && plainDirectory(dir)) {
      // Marker creation itself may fail on ENOSPC. This directory was just created by
      // this call; rmdir only removes it if empty, and never traverses another directory.
      try { fs.rmdirSync(dir); } catch { /* leave anything unexpected untouched */ }
    }
    return empty(`tarball copy unavailable: ${e.code || e.message}`);
  }
}

module.exports = { prepareScannedTarball, cleanupStagedTarball, cleanupStagedTarballs };
