'use strict';
// Behavioral tests of scripts/gvisor-fetch-runsc.sh: gVisor publishes runsc inside an archive
// (<release>/<arch>/gvisor.tar.bz2 + .sha512). The script runs against a local release tree
// served over file:// (MUADDIB_GVISOR_BASE_URL), so download, checksum and extraction are
// observed from the outside.
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { test, assert, addSkipped } = require('../test-utils');

const SCRIPT = path.join(__dirname, '..', '..', 'scripts', 'gvisor-fetch-runsc.sh');
const fwd = p => p.replace(/\\/g, '/');
const ARCH = 'x86_64';

function canRun() {
  const r = spawnSync('bash', ['-c', 'command -v tar && command -v bzip2 && command -v sha512sum && command -v curl'], { encoding: 'utf8' });
  return r.status === 0;
}

function sh(cwd, cmd) {
  const r = spawnSync('bash', ['-c', cmd], { cwd, encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`fixture command failed: ${cmd}: ${r.stderr}`);
}

// Builds <base>/<release>/<arch>/gvisor.tar.bz2 (+ .sha512) with the given members.
function release(base, name, { members = { runsc: '#!/bin/sh\necho runsc-fixture\n' }, tamper = false, sumName = 'gvisor.tar.bz2' } = {}) {
  const dir = path.join(base, name, ARCH);
  const stage = path.join(base, `stage-${name}`);
  fs.mkdirSync(dir, { recursive: true });
  fs.mkdirSync(stage, { recursive: true });
  for (const [m, body] of Object.entries(members)) fs.writeFileSync(path.join(stage, m), body, { mode: 0o755 });
  // Relative names only: GNU tar reads 'C:/...' as a remote host on Windows.
  sh(stage, `tar cjf gvisor.tar.bz2 ${Object.keys(members).join(' ')}`);
  fs.renameSync(path.join(stage, 'gvisor.tar.bz2'), path.join(dir, 'gvisor.tar.bz2'));
  // Same format as the real gvisor.tar.bz2.sha512: '<hex>  gvisor.tar.bz2'.
  const hex = require('crypto').createHash('sha512').update(fs.readFileSync(path.join(dir, 'gvisor.tar.bz2'))).digest('hex');
  fs.writeFileSync(path.join(dir, 'gvisor.tar.bz2.sha512'), `${hex}  ${sumName}
`);
  if (tamper) fs.appendFileSync(path.join(dir, 'gvisor.tar.bz2'), 'x');
}

function setup() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-gvisor-fetch-'));
  const base = path.join(dir, 'releases');
  const dest = path.join(dir, 'bin');
  fs.mkdirSync(base);
  fs.mkdirSync(dest);
  return { dir, base, dest };
}

function run(env, extra = {}) {
  const baseUrl = 'file://' + (fwd(env.base).startsWith('/') ? '' : '/') + fwd(env.base);
  return spawnSync('bash', [fwd(SCRIPT), fwd(env.dest)], {
    encoding: 'utf8',
    env: { ...process.env, MUADDIB_GVISOR_BASE_URL: baseUrl, MUADDIB_GVISOR_ARCH: ARCH, ...extra },
  });
}

const runscPath = env => path.join(env.dest, 'runsc');

function runGvisorFetchTests() {
  console.log('\n=== GVISOR FETCH (scripts/gvisor-fetch-runsc.sh) TESTS ===\n');
  if (!canRun()) {
    addSkipped(7);
    console.log('  [SKIP] bash, tar, bzip2, sha512sum or curl not available');
    return;
  }

  test('GVISOR-FETCH: a valid archive installs runsc', () => {
    const env = setup();
    release(env.base, 'latest');
    const r = run(env);
    assert(r.status === 0, `exit 0 expected, got ${r.status}: ${r.stderr}`);
    assert(fs.existsSync(runscPath(env)), 'runsc installed in the destination');
    assert(fs.readFileSync(runscPath(env), 'utf8').includes('runsc-fixture'), 'runsc is the archive member');
    if (process.platform !== 'win32') assert((fs.statSync(runscPath(env)).mode & 0o111) !== 0, 'runsc is executable');
  });

  test('GVISOR-FETCH: a checksum mismatch fails and installs nothing', () => {
    const env = setup();
    release(env.base, 'latest', { tamper: true });
    const r = run(env);
    assert(r.status !== 0, 'non-zero exit on a bad checksum');
    assert(!fs.existsSync(runscPath(env)), 'nothing installed');
  });

  test('GVISOR-FETCH: a checksum file naming another file fails', () => {
    const env = setup();
    release(env.base, 'latest', { sumName: 'other.tar.bz2' });
    const r = run(env);
    assert(r.status !== 0 && !fs.existsSync(runscPath(env)), `must fail, got ${r.status}`);
  });

  test('GVISOR-FETCH: an archive without runsc fails', () => {
    const env = setup();
    release(env.base, 'latest', { members: { 'containerd-shim-runsc-v1': 'x' } });
    const r = run(env);
    assert(r.status !== 0 && !fs.existsSync(runscPath(env)), `must fail, got ${r.status}`);
  });

  test('GVISOR-FETCH: a missing archive fails', () => {
    const env = setup();
    const r = run(env);
    assert(r.status !== 0 && !fs.existsSync(runscPath(env)), `must fail, got ${r.status}`);
  });

  test('GVISOR-FETCH: MUADDIB_GVISOR_RELEASE pins the release directory', () => {
    const env = setup();
    release(env.base, '20261123.2', { members: { runsc: '#!/bin/sh\necho pinned\n' } });
    const r = run(env, { MUADDIB_GVISOR_RELEASE: '20261123.2' });
    assert(r.status === 0 && fs.readFileSync(runscPath(env), 'utf8').includes('pinned'), `pinned release installed, got ${r.status}: ${r.stderr}`);
  });

  test('GVISOR-FETCH: a failed download keeps the runsc already installed', () => {
    const env = setup();
    fs.writeFileSync(runscPath(env), 'old-runsc', { mode: 0o755 });
    release(env.base, 'latest', { tamper: true });
    run(env);
    assert(fs.readFileSync(runscPath(env), 'utf8') === 'old-runsc', 'the installed runsc is untouched');
  });
}

module.exports = { runGvisorFetchTests };
