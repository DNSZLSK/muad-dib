'use strict';
// Host-side check of the scanned tarball offered to the sandbox.
//
// A version removed from the registry (unpublished, or replaced by a security holding
// package) can no longer be installed by name, so the sandbox could not run it although
// the monitor had downloaded and scanned its tarball. The sandbox can mount that tarball
// read-only and install it when the registry no longer serves the version
// (docker/sandbox-runner.sh, step 3c).
//
// The mount gives a container read access to a host file, so the path is checked here
// before it reaches `docker run`: an absolute path to a regular file (not a symbolic link),
// under a directory where the monitor keeps tarballs, within the scan size limit, and
// without the characters that would change the meaning of the --mount value.
const fs = require('fs');
const path = require('path');
const { dataPath } = require('../shared/data-dir.js');
const { MAX_TARBALL_SIZE } = require('../shared/constants.js');

// Host-visible tarball directories. The service's private scan /tmp is deliberately
// excluded: tarball-staging.js copies that source before Docker can mount it.
// KEEP IN SYNC with state.js TARBALL_CACHE_DIR and tarball-archive.js ARCHIVE_DIR.
function allowedTarballRoots(env = process.env) {
  return [
    sandboxTarballRoot(),
    env.MUADDIB_TARBALL_CACHE_DIR || dataPath('tarball-cache'),
    env.MUADDIB_ARCHIVE_DIR || '/opt/muaddib/archive'
  ].filter(Boolean);
}

function sandboxTarballRoot() {
  const override = (process.env.MUADDIB_DATA_DIR || '').trim();
  if (override && !path.isAbsolute(override)) return null;
  return dataPath('sandbox-tarballs');
}

function isInside(child, parent) {
  const rel = path.relative(parent, child);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

/**
 * @param {string} p - candidate tarball path
 * @param {{roots?: string[], maxBytes?: number}} [opts]
 * @returns {{ok: true, path: string} | {ok: false, reason: string}}
 */
function validateScannedTarball(p, opts = {}) {
  const roots = opts.roots || allowedTarballRoots();
  const maxBytes = opts.maxBytes || MAX_TARBALL_SIZE;
  if (typeof p !== 'string' || p === '') return { ok: false, reason: 'no path' };
  if (!path.isAbsolute(p)) return { ok: false, reason: 'relative path' };
  // --mount is a comma-separated list of key=value pairs, with quoting.
  if (/[,"\n\r\0]/.test(p)) return { ok: false, reason: 'unsupported character in path' };
  let st;
  try { st = fs.lstatSync(p); } catch { return { ok: false, reason: 'not found' }; }
  if (st.isSymbolicLink()) return { ok: false, reason: 'symbolic link' };
  if (!st.isFile()) return { ok: false, reason: 'not a regular file' };
  if (st.size === 0) return { ok: false, reason: 'empty file' };
  if (st.size > maxBytes) return { ok: false, reason: 'too large' };
  // The file itself is not a link (lstat above); realpath resolves its parent directories,
  // so a linked directory cannot lead outside the allowed roots.
  let real;
  try { real = fs.realpathSync(p); } catch { return { ok: false, reason: 'not found' }; }
  // Docker receives the resolved path: a parent link can introduce mount separators.
  if (/[,"\n\r\0]/.test(real)) return { ok: false, reason: 'unsupported character in path' };
  const inRoot = roots.some((r) => {
    let rr;
    try { rr = fs.realpathSync(r); } catch { return false; }
    return isInside(real, rr);
  });
  if (!inRoot) return { ok: false, reason: 'outside the tarball directories' };
  return { ok: true, path: real };
}

module.exports = { validateScannedTarball, allowedTarballRoots, sandboxTarballRoot };
