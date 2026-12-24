'use strict';

// Loaded first by the runners and by test-utils.js, before any module of src/: a test file run
// alone gets the same isolation as the full suite. The monitor files (data/) and its reports and
// alerts (logs/) go to a temporary directory. When the process ends, a file created, changed or
// removed in the data/ or logs/ of the checkout makes the run fail.

const fs = require('fs');
const os = require('os');
const path = require('path');
const { isMainThread } = require('worker_threads');

const ROOT = path.join(__dirname, '..');
const KEPT = ['data', 'logs'];

const inCheckout = p => KEPT.some(d => {
  const rel = path.relative(path.join(ROOT, d), path.resolve(p));
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
});

// A value already set is kept (a parent test run, a harness), unless it points at the checkout.
function redirect(name, file) {
  const value = process.env[name];
  if (!value || inCheckout(value)) process.env[name] = path.join(os.tmpdir(), file);
}
redirect('MUADDIB_DATA_DIR', `muaddib-test-data-${process.pid}`);
redirect('MUADDIB_LOG_DIR', `muaddib-test-logs-${process.pid}`);
redirect('MUADDIB_PYPI_SERIAL_FILE', `muaddib-test-pypi-serial-${process.pid}.json`);
redirect('MUADDIB_NPM_SEQ_FILE', `muaddib-test-npm-seq-${process.pid}.json`);
redirect('MUADDIB_TARBALL_CACHE_DIR', `muaddib-test-tarball-cache-${process.pid}`);
// Defaults to /opt/muaddib/archive.
redirect('MUADDIB_ARCHIVE_DIR', `muaddib-test-archive-${process.pid}`);
// Optional overrides, one per file: they win over MUADDIB_DATA_DIR.
for (const name of ['MUADDIB_DETECTIONS_FILE', 'MUADDIB_SCAN_LEDGER_FILE']) {
  if (process.env[name] && inCheckout(process.env[name])) delete process.env[name];
}
// Fixtures use invented package names: no registry request for them.
if (!process.env.MUADDIB_NO_REGISTRY_FETCH) process.env.MUADDIB_NO_REGISTRY_FETCH = '1';

function snapshot(root = ROOT) {
  const files = new Map();
  const walk = dir => {
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) { walk(p); continue; }
      try { const s = fs.lstatSync(p); files.set(path.relative(root, p), s.size + ':' + s.mtimeMs); } catch { /* gone meanwhile */ }
    }
  };
  for (const d of KEPT) walk(path.join(root, d));
  return files;
}

function changes(before, after) {
  return [...new Set([...before.keys(), ...after.keys()])].filter(f => before.get(f) !== after.get(f)).sort();
}

if (isMainThread) {
  const before = snapshot();
  process.on('exit', code => {
    const changed = changes(before, snapshot());
    if (!changed.length) return;
    console.error(`[ISOLATION] ${changed.length} file(s) of the checkout changed during the tests: ${changed.slice(0, 10).join(', ')}`);
    if (!code) process.exitCode = 1;
  });
}

module.exports = { ROOT, snapshot, changes, inCheckout };
