'use strict';
// Section 3a of docker/sandbox-runner.sh: when npm refuses the analysed package for its own
// os/cpu/libc fields, the runner reinstalls it from its tarball without those fields. The
// section's shell functions are run by bash on real npm output (behavior, not text).
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { test, assert, addSkipped } = require('../test-utils');

// Real npm 11 output (EBADPLATFORM on a darwin-only package, installed on linux).
const EBADPLATFORM_LOG = (spec) => [
  'npm error code EBADPLATFORM',
  `npm error notsup Unsupported platform for ${spec}: wanted {"os":"darwin"} (current: {"os":"linux","cpu":"x64"})`,
  'npm error notsup Valid os:  darwin',
  'npm error notsup Actual os: linux',
  '',
].join('\n');

function section() {
  const script = fs.readFileSync(path.join(__dirname, '..', '..', 'docker', 'sandbox-runner.sh'), 'utf8');
  const start = script.indexOf('# ── 3a. Platform fields of the analysed package');
  const end = script.indexOf('# ── 3a end', start);
  if (start < 0 || end <= start) throw new Error('section 3a not found in sandbox-runner.sh');
  return script.slice(start, end);
}

function bash(cmd) {
  return spawnSync('bash', ['-c', section() + '\n' + cmd], { encoding: 'utf8' });
}

function runPlatformFieldsTests() {
  console.log('\n=== SANDBOX PLATFORM FIELDS (runner section 3a) TESTS ===\n');
  if (spawnSync('bash', ['-c', 'command -v node'], { encoding: 'utf8' }).status !== 0) {
    addSkipped(8);
    console.log('  [SKIP] bash or node not available');
    return;
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'platform-fields-'));
  const fwd = p => p.replace(/\\/g, '/');
  const file = name => fwd(path.join(dir, name));
  try {
    test('PLATFORM: os, cpu and libc are removed; name and scripts are kept', () => {
      fs.writeFileSync(file('a.json'), JSON.stringify({ name: 'p', version: '1.0.0', os: ['darwin'], cpu: ['arm64'], libc: ['glibc'], scripts: { postinstall: 'node x.js' } }));
      const r = bash(`strip_platform_fields '${file('a.json')}'`);
      assert(r.status === 0, 'strip failed: ' + r.stderr);
      const p = JSON.parse(fs.readFileSync(file('a.json'), 'utf8'));
      assert(!('os' in p) && !('cpu' in p) && !('libc' in p), 'platform fields removed, got ' + JSON.stringify(p));
      assert(p.name === 'p' && p.scripts.postinstall === 'node x.js', 'name and scripts kept, got ' + JSON.stringify(p));
    });

    test('PLATFORM: a package.json without platform fields is left byte for byte', () => {
      const raw = '{ "name": "q",   "version": "1.0.0", "scripts": {"install": "node i.js"} }';
      fs.writeFileSync(file('b.json'), raw);
      const r = bash(`strip_platform_fields '${file('b.json')}'`);
      assert(r.status === 0 && fs.readFileSync(file('b.json'), 'utf8') === raw, 'file must be untouched');
    });

    const refused = (log, name) => {
      fs.writeFileSync(file('install.log'), log);
      return bash(`platform_refused_for_target '${file('install.log')}' '${name}'`).status === 0;
    };

    test('PLATFORM: EBADPLATFORM on the analysed package triggers the reinstall', () => {
      assert(refused(EBADPLATFORM_LOG('fsevents@2.3.3'), 'fsevents') === true, 'must be true');
    });

    test('PLATFORM: EBADPLATFORM on a dependency does not (no platform check lifted for dependencies)', () => {
      assert(refused(EBADPLATFORM_LOG('fsevents@2.3.3'), 'chokidar') === false, 'must be false');
    });

    test('PLATFORM: another npm error does not', () => {
      assert(refused('npm error code E404\nnpm error 404 Not Found - GET https://registry.npmjs.org/x\n', 'x') === false, 'must be false');
    });

    test('PLATFORM: a scoped analysed package is recognised', () => {
      assert(refused(EBADPLATFORM_LOG('@scope/x@1.0.0'), '@scope/x') === true, 'must be true');
    });

    test('PLATFORM: a name that is the prefix of the refused package does not match', () => {
      assert(refused(EBADPLATFORM_LOG('fsevents@2.3.3'), 'fse') === false, 'must be false');
    });

    // Step 3a bis prepares the tarball (npm pack, tar, the field strip, rm and mkdir): runner
    // code, not package code. It goes through the runner step launcher, so su execs that
    // program and not a shell, and the gVisor parser does not attribute it to the package
    // (src/sandbox/gvisor-parser.js). npm is faked by a script on PATH that "packs" a fixture.
    test('PLATFORM: the reinstall tarball is prepared through the runner step launcher, without platform fields', () => {
      const STEP = fwd(path.join(__dirname, '..', '..', 'docker', 'runner-step.sh'));
      const FAKE_SU = 'su() { [ "$1" = sandboxuser ] && [ "$2" = -s ] && [ "$4" = -c ] && [ $# -eq 5 ] || return 99; printf "%s\\n" "$3" >> su.rec; "$3" -c "$5"; }';
      fs.mkdirSync(path.join(dir, 'src', 'package'), { recursive: true });
      fs.writeFileSync(path.join(dir, 'src', 'package', 'package.json'), JSON.stringify({ name: 'darwin-only', version: '1.0.0', os: ['darwin'], scripts: { postinstall: 'node x.js' } }));
      fs.mkdirSync(path.join(dir, 'bin'), { recursive: true });
      // Relative paths for tar: GNU tar reads "C:/..." as a remote host.
      fs.writeFileSync(path.join(dir, 'bin', 'npm'), '#!/bin/sh\n[ "$1" = pack ] && tar czf darwin-only-1.0.0.tgz -C ../src package\n', { mode: 0o755 });
      const r = spawnSync('bash', ['-c', `${section()}\n${FAKE_SU}\nRUNNER_STEP='${STEP}'\nexport PATH="$PWD/bin:$PATH"\nplatform_tarball work darwin-only@1.0.0`], { encoding: 'utf8', cwd: dir });
      const rec = fs.existsSync(path.join(dir, 'su.rec')) ? fs.readFileSync(path.join(dir, 'su.rec'), 'utf8').trim() : '';
      assert(rec === STEP, 'the preparation must run through the runner step launcher, got shell=' + JSON.stringify(rec) + ' status ' + r.status + ' ' + String(r.stderr).slice(0, 200));
      assert(r.status === 0 && fs.existsSync(path.join(dir, 'work', 'target.tgz')), 'target.tgz must be written, status ' + r.status + ' ' + String(r.stderr).slice(0, 200));
      const x = spawnSync('tar', ['xzOf', 'work/target.tgz', 'package/package.json'], { encoding: 'utf8', cwd: dir });
      const p = JSON.parse(x.stdout);
      assert(!('os' in p) && p.scripts.postinstall === 'node x.js', 'platform fields removed, scripts kept, got ' + x.stdout);
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

module.exports = { runPlatformFieldsTests };
