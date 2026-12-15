'use strict';
// Section 3c of docker/sandbox-runner.sh: when the registry no longer serves the analysed
// version (E404 / ETARGET on the analysed package), the runner installs the tarball the
// host scanned, after checking its package.json declares the analysed name and version.
// The section's shell functions are run by bash on real npm output (behavior, not text).
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { test, assert, addSkipped, skipTest } = require('../test-utils');

// Real npm 11.14 output.
const E404_LOG = (spec, urlName) => [
  'npm error code E404',
  `npm error 404 Not Found - GET https://registry.npmjs.org/${urlName} - Not found`,
  'npm error 404',
  `npm error 404  The requested resource '${spec}' could not be found or you do not have permission to access it.`,
  'npm error 404',
  'npm error 404 Note that you can also install from a',
  'npm error 404 tarball, folder, http url, or git url.',
  '',
].join('\n');
// Older npm wording of the same error.
const E404_LEGACY_LOG = (spec) => `npm ERR! code E404\nnpm ERR! 404  '${spec}' is not in this registry.\n`;
const ETARGET_LOG = (spec) => [
  'npm error code ETARGET',
  `npm error notarget No matching version found for ${spec}.`,
  'npm error notarget In most cases you or one of your dependencies are requesting a package version that doesn\'t exist.',
  '',
].join('\n');

function section() {
  const script = fs.readFileSync(path.join(__dirname, '..', '..', 'docker', 'sandbox-runner.sh'), 'utf8');
  const start = script.indexOf('# ── 3c. Analysed version no longer in the registry');
  const end = script.indexOf('# ── 3c end', start);
  if (start < 0 || end <= start) throw new Error('section 3c not found in sandbox-runner.sh');
  return script.slice(start, end);
}

function bash(cmd) {
  return spawnSync('bash', ['-c', section() + '\n' + cmd], { encoding: 'utf8' });
}

function runRemovedVersionTests() {
  console.log('\n=== SANDBOX REMOVED VERSION (runner section 3c) TESTS ===\n');
  if (spawnSync('bash', ['-c', 'command -v node'], { encoding: 'utf8' }).status !== 0) {
    addSkipped(9);
    console.log('  [SKIP] bash or node not available');
    return;
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'removed-version-'));
  const file = name => path.join(dir, name).replace(/\\/g, '/');
  const missing = (log, name) => {
    fs.writeFileSync(file('install.log'), log);
    const result = bash(`missing_from_registry_for_target '${file('install.log')}' '${name}'`);
    if (result.status === 0) assert(result.stdout.trim() === (log.includes('code E404') ? 'E404' : 'ETARGET'), 'wrong registry reason');
    return result.status === 0;
  };
  const declares = (pkg, name, version) => {
    if (pkg !== null) fs.writeFileSync(file('package.json'), typeof pkg === 'string' ? pkg : JSON.stringify(pkg));
    return bash(`scanned_tarball_declares '${file('package.json')}' '${name}' '${version}'`).status === 0;
  };
  try {
    test('REMOVED-VERSION: E404 on the analysed package triggers the fallback (current and older npm wording)', () => {
      assert(missing(E404_LOG('gone-pkg@1.0.0', 'gone-pkg'), 'gone-pkg') === true, 'npm 11 wording');
      assert(missing(E404_LEGACY_LOG('gone-pkg@1.0.0'), 'gone-pkg') === true, 'older wording');
    });

    test('REMOVED-VERSION: ETARGET on the analysed version triggers the fallback', () => {
      assert(missing(ETARGET_LOG('kept-pkg@2.0.1'), 'kept-pkg') === true, 'must be true');
    });

    test('REMOVED-VERSION: a scoped analysed package is recognised', () => {
      assert(missing(E404_LOG('@scope/gone@1.0.0', '@scope%2fgone'), '@scope/gone') === true, 'must be true');
    });

    test('REMOVED-VERSION: E404 or ETARGET on a dependency does not trigger it', () => {
      assert(missing(E404_LOG('left-dep@^1.0.0', 'left-dep'), 'gone-pkg') === false, 'E404 dependency');
      assert(missing(ETARGET_LOG('left-dep@9.9.9'), 'gone-pkg') === false, 'ETARGET dependency');
      assert(missing(E404_LOG('@scope/gone@1.0.0', '@scope%2fgone'), 'gone') === false, 'same name in another scope');
    });

    test('REMOVED-VERSION: a name that is the prefix of the missing package does not match', () => {
      assert(missing(E404_LOG('gone-pkg@1.0.0', 'gone-pkg'), 'gone') === false, 'must be false');
    });

    test('REMOVED-VERSION: another npm error does not trigger it', () => {
      const ebadplatform = 'npm error code EBADPLATFORM\nnpm error notsup Unsupported platform for gone-pkg@1.0.0: wanted {"os":"darwin"}\n';
      assert(missing(ebadplatform, 'gone-pkg') === false, 'EBADPLATFORM');
      assert(missing('npm error code ERESOLVE\nnpm error While resolving: gone-pkg@1.0.0\n', 'gone-pkg') === false, 'ERESOLVE');
    });

    test('REMOVED-VERSION: the tarball declaring the analysed name and version is accepted', () => {
      assert(declares({ name: '@scope/gone', version: '1.0.0', scripts: { postinstall: 'node x.js' } }, '@scope/gone', '1.0.0') === true, 'must be accepted');
    });

    test('REMOVED-VERSION: a tarball declaring another name or another version is refused', () => {
      assert(declares({ name: 'other', version: '1.0.0' }, 'gone-pkg', '1.0.0') === false, 'other name');
      assert(declares({ name: 'gone-pkg', version: '1.0.1' }, 'gone-pkg', '1.0.0') === false, 'other version');
      assert(declares('{ not json', 'gone-pkg', '1.0.0') === false, 'unparsable package.json');
      fs.rmSync(file('package.json'));
      assert(declares(null, 'gone-pkg', '1.0.0') === false, 'no package.json');
    });

    test('REMOVED-VERSION: a package.json that is a symbolic link is refused', () => {
      fs.writeFileSync(file('real.json'), JSON.stringify({ name: 'gone-pkg', version: '1.0.0' }));
      try { fs.rmSync(file('package.json'), { force: true }); fs.symlinkSync(file('real.json'), file('package.json')); } catch (e) {
        if (e.code === 'EPERM' || e.code === 'EACCES' || e.code === 'ENOSYS') skipTest('symlink creation not permitted');
        throw e;
      }
      assert(declares(null, 'gone-pkg', '1.0.0') === false, 'must be refused');
    });

    // The check of step 3c bis runs no package code. It goes through the runner step
    // launcher, so su execs that program and not a shell: the gVisor parser only treats a
    // shell exec'd by su as the root of the package's processes (gvisor-parser.js), and
    // the check's tar, mkdir and rm are not attributed to the package.
    const STEP = path.join(__dirname, '..', '..', 'docker', 'runner-step.sh').replace(/\\/g, '/');
    const FAKE_SU = 'su() { [ "$1" = sandboxuser ] && [ "$2" = -s ] && [ "$4" = -c ] && [ $# -eq 5 ] || return 99; printf "%s\\n" "$3" >> su.rec; "$3" -c "$5"; }';
    const check = (declared, name, version) => {
      fs.rmSync(path.join(dir, 'pkg'), { recursive: true, force: true });
      fs.rmSync(path.join(dir, 'su.rec'), { force: true });
      fs.mkdirSync(path.join(dir, 'pkg', 'package'), { recursive: true });
      fs.writeFileSync(path.join(dir, 'pkg', 'package', 'package.json'), JSON.stringify(declared));
      fs.writeFileSync(path.join(dir, 'pkg', 'package', 'index.js'), 'module.exports = 1;\n');
      // Relative paths: GNU tar reads "C:/..." as a remote host.
      const r = spawnSync('bash', ['-c', `${section()}\n${FAKE_SU}\nRUNNER_STEP='${STEP}'\ntar czf target.tgz -C pkg package && scanned_tarball_check target.tgz scanned '${name}' '${version}'`], { encoding: 'utf8', cwd: dir });
      const rec = fs.existsSync(path.join(dir, 'su.rec')) ? fs.readFileSync(path.join(dir, 'su.rec'), 'utf8').trim() : '';
      return { accepted: r.status === 0, status: r.status, shell: rec, stderr: r.stderr };
    };

    test('REMOVED-VERSION: the scanned tarball check accepts the declared version through the runner step launcher', () => {
      const r = check({ name: 'gone-pkg', version: '1.0.0' }, 'gone-pkg', '1.0.0');
      assert(r.shell === STEP, 'the check must run through the runner step launcher, got shell=' + JSON.stringify(r.shell) + ' ' + r.stderr.slice(0, 200));
      assert(r.accepted, 'the tarball declaring the analysed version must be accepted, status ' + r.status + ' ' + r.stderr.slice(0, 200));
    });

    test('REMOVED-VERSION: the scanned tarball check refuses another version through the runner step launcher', () => {
      const r = check({ name: 'gone-pkg', version: '1.0.1' }, 'gone-pkg', '1.0.0');
      assert(r.shell === STEP, 'the check must run through the runner step launcher, got shell=' + JSON.stringify(r.shell));
      assert(!r.accepted && r.status !== 99, 'another version must be refused by the check itself, status ' + r.status);
    });

    test('REMOVED-VERSION: the runner step launcher only accepts -c <command>', () => {
      const run = (...args) => spawnSync('bash', [STEP, ...args], { encoding: 'utf8' });
      assert(run('-c', 'exit 3').status === 3, 'the command exit code must be kept');
      assert(run('-c', 'echo ok').stdout === 'ok\n', 'the command must run');
      assert(run('-l').status === 64 && run().status === 64 && run('-c', 'true', 'extra').status === 64, 'any other form must be refused with 64');
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

module.exports = { runRemovedVersionTests };
