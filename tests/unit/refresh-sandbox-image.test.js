'use strict';
// Behavioral tests of deploy/refresh-sandbox-image.sh: the script runs against a temporary git
// checkout with a fake `docker` (DOCKER=...) that records its calls and keeps the image label
// state, so the decision (rebuild or not, keep the previous image, survive a failed build) is
// observed from the outside.
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { test, assert, addSkipped } = require('../test-utils');

const SCRIPT = path.join(__dirname, '..', '..', 'deploy', 'refresh-sandbox-image.sh');
const fwd = p => p.replace(/\\/g, '/');

// The candidate (muaddib-sandbox:candidate) is kept apart from the image; a build records the
// checkout HEAD at that moment (FAKE_INSTALL), so a test can tell a build before the pull.
const FAKE_DOCKER = `#!/usr/bin/env bash
S="$FAKE_DOCKER_STATE"
echo "$*" >> "$S/calls"
case "$1" in
  image)
    img="\${@: -1}"
    if [ "$img" = "muaddib-sandbox:candidate" ]; then
      [ -f "$S/candidate_label" ] || exit 1
      if [ "\${3:-}" = "--format" ]; then cat "$S/candidate_label"; echo; fi
      exit 0
    fi
    [ -f "$S/exists" ] || exit 1
    if [ "\${3:-}" = "--format" ]; then cat "$S/label" 2>/dev/null; echo; fi
    exit 0 ;;
  build)
    [ -n "\${FAKE_INSTALL:-}" ] && git -C "$FAKE_INSTALL" rev-parse HEAD > "$S/build-head"
    [ -f "$S/fail" ] && exit 1
    for a in "$@"; do case "$a" in muaddib.docker-tree=*) echo "\${a#muaddib.docker-tree=}" > "$S/candidate_label" ;; esac; done
    exit 0 ;;
  tag)
    if [ "$2" = "muaddib-sandbox:candidate" ]; then
      [ -f "$S/tagfail" ] && exit 1
      cp "$S/candidate_label" "$S/label"; touch "$S/exists"
    fi
    exit 0 ;;
esac
exit 0
`;

function hasBash() {
  const r = spawnSync('bash', ['-c', 'echo ok'], { encoding: 'utf8' });
  return r.status === 0 && /ok/.test(r.stdout || '');
}

function setup() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-refresh-'));
  const repo = path.join(dir, 'repo');
  const state = path.join(dir, 'state');
  fs.mkdirSync(path.join(repo, 'docker'), { recursive: true });
  fs.mkdirSync(state);
  fs.writeFileSync(path.join(repo, 'docker', 'Dockerfile'), 'FROM scratch\n');
  const git = (...a) => spawnSync('git', ['-C', repo, ...a], { encoding: 'utf8' });
  git('init', '-q');
  git('add', '-A');
  git('-c', 'user.email=t@t', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'x');
  const tree = git('rev-parse', 'HEAD:docker').stdout.trim();
  const fake = path.join(dir, 'fake-docker');
  fs.writeFileSync(fake, FAKE_DOCKER, { mode: 0o755 });
  return { dir, repo, state, tree, fake };
}

function run(env) {
  const log = path.join(env.dir, 'update.log');
  const r = spawnSync('bash', [fwd(SCRIPT), fwd(env.repo), fwd(log)], {
    encoding: 'utf8',
    env: { ...process.env, DOCKER: fwd(env.fake), FAKE_DOCKER_STATE: fwd(env.state) },
  });
  const calls = fs.existsSync(path.join(env.state, 'calls')) ? fs.readFileSync(path.join(env.state, 'calls'), 'utf8') : '';
  const label = fs.existsSync(path.join(env.state, 'label')) ? fs.readFileSync(path.join(env.state, 'label'), 'utf8').trim() : null;
  return { status: r.status, calls, label, log: fs.existsSync(log) ? fs.readFileSync(log, 'utf8') : '' };
}

function runRefreshSandboxImageTests() {
  console.log('\n=== REFRESH SANDBOX IMAGE TESTS ===\n');
  if (!hasBash()) { addSkipped(1, 'refresh-sandbox-image: bash not available'); return; }

  const cases = [];
  const withEnv = fn => () => { const env = setup(); cases.push(env.dir); fn(env); };

  test('SANDBOX-IMAGE: no image yet → built with the docker/ tree label, nothing kept as previous', withEnv(env => {
    const r = run(env);
    assert(r.status === 0, `exit 0 expected, got ${r.status} log=${r.log}`);
    assert(/build -q --label muaddib\.docker-tree=/.test(r.calls), 'a build must run, calls=' + r.calls);
    assert(r.label === env.tree, `image label must be the docker/ tree ${env.tree}, got ${r.label}`);
    assert(!/muaddib-sandbox:previous/.test(r.calls), 'no previous image to keep');
  }));

  test('SANDBOX-IMAGE: image built from the current docker/ tree → no rebuild', withEnv(env => {
    fs.writeFileSync(path.join(env.state, 'exists'), '');
    fs.writeFileSync(path.join(env.state, 'label'), env.tree + '\n');
    const r = run(env);
    assert(r.status === 0, `exit 0 expected, got ${r.status}`);
    assert(!/(^|\n)build /.test(r.calls), 'no build when the label matches, calls=' + r.calls);
  }));

  test('SANDBOX-IMAGE: stale or unlabelled image → rebuilt, previous kept for rollback', withEnv(env => {
    fs.writeFileSync(path.join(env.state, 'exists'), '');
    fs.writeFileSync(path.join(env.state, 'label'), '\n'); // e.g. an image built before labels existed
    const r = run(env);
    assert(r.status === 0, `exit 0 expected, got ${r.status} log=${r.log}`);
    assert(/tag muaddib-sandbox muaddib-sandbox:previous/.test(r.calls), 'the replaced image must be kept as :previous, calls=' + r.calls);
    assert(/tag muaddib-sandbox:candidate muaddib-sandbox/.test(r.calls), 'the candidate must be promoted');
    assert(r.label === env.tree, `label must now be the current tree, got ${r.label}`);
  }));

  test('SANDBOX-IMAGE: failed build → current image untouched, exit 1', withEnv(env => {
    fs.writeFileSync(path.join(env.state, 'exists'), '');
    fs.writeFileSync(path.join(env.state, 'label'), 'oldtree\n');
    fs.writeFileSync(path.join(env.state, 'fail'), '');
    const r = run(env);
    assert(r.status === 1, `exit 1 expected on build failure, got ${r.status}`);
    assert(!/(^|\n)tag /.test(r.calls), 'no tag after a failed build, calls=' + r.calls);
    assert(r.label === 'oldtree', `label must be unchanged, got ${r.label}`);
    assert(/build FAILED/.test(r.log), 'the failure must be logged');
  }));

  test('SANDBOX-IMAGE: promote refuses a candidate built from another docker/ tree', withEnv(env => {
    fs.writeFileSync(path.join(env.state, 'exists'), '');
    fs.writeFileSync(path.join(env.state, 'label'), 'oldtree\n');
    fs.writeFileSync(path.join(env.state, 'candidate_label'), 'othertree\n');
    const log = path.join(env.dir, 'promote.log');
    const r = spawnSync('bash', [fwd(SCRIPT), fwd(env.repo), fwd(log), 'promote'], {
      encoding: 'utf8', env: { ...process.env, DOCKER: fwd(env.fake), FAKE_DOCKER_STATE: fwd(env.state) }
    });
    const label = fs.readFileSync(path.join(env.state, 'label'), 'utf8').trim();
    assert(r.status === 1 && label === 'oldtree', `exit ${r.status}, label ${label}`);
    assert(/promotion FAILED: candidate built from docker\/ tree othertree/.test(fs.readFileSync(log, 'utf8')), 'logged');
  }));

  // scripts/deploy.sh builds the image through refresh-sandbox-image.sh: one build path, the
  // label always set. The deploy runs against a clone of a temporary origin, with fake sudo,
  // systemctl and docker on PATH.
  const DEPLOY = path.join(__dirname, '..', '..', 'scripts', 'deploy.sh');
  // Fake sudo: records `-u <user>`, and models fs.protected_regular (Ubuntu default): the
  // elevated process cannot write a file the deploy user created in the shared temp directory.
  const FAKE_SUDO = [
    '#!/usr/bin/env bash',
    'if [ "$1" = "-u" ]; then echo "sudo -u $2 ${*:3}" >> "$FAKE_DOCKER_STATE/calls"; shift 2; fi',
    'for a in "$@"; do case "$a" in /tmp/*|"${TMPDIR:-/nonexistent}"/*) [ -f "$a" ] && chmod a-w "$a" ;; esac; done',
    'exec "$@"',
    '',
  ].join('\n');
  const FAKE_CHOWN = '#!/usr/bin/env bash\necho "chown $*" >> "$FAKE_DOCKER_STATE/calls"\nexit 0\n';
  // `started` holds the start time of the monitor, as `systemctl show --timestamp=unix` gives it.
  const FAKE_SYSTEMCTL = [
    '#!/usr/bin/env bash',
    'echo "systemctl $*" >> "$FAKE_DOCKER_STATE/calls"',
    'case "$1" in',
    '  show) cat "$FAKE_DOCKER_STATE/started" 2>/dev/null ;;',
    '  restart) echo "@$(date +%s)" > "$FAKE_DOCKER_STATE/started" ;;',
    '  is-active) [ ! -f "$FAKE_DOCKER_STATE/inactive" ] ;;',
    'esac',
    '',
  ].join('\n');
  const FAKE_NPM = '#!/usr/bin/env bash\necho "npm $*" >> "$FAKE_DOCKER_STATE/calls"\ntest ! -f "$FAKE_DOCKER_STATE/npm-fail" || exit 1\n[ ! -f "$FAKE_DOCKER_STATE/npm-fail-again" ] || [ "$(grep -c "^npm ci" "$FAKE_DOCKER_STATE/calls")" = 1 ]\n';
  // Launcher update: exit 1 with launcher-fail; exit 75 (lock busy) as many times as launcher-busy says.
  const FAKE_LAUNCHER = [
    'echo "launcher $1" >> "$FAKE_DOCKER_STATE/calls"',
    'n=$(cat "$FAKE_DOCKER_STATE/launcher-busy" 2>/dev/null || echo 0)',
    'if [ "$n" -gt 0 ]; then echo $((n - 1)) > "$FAKE_DOCKER_STATE/launcher-busy"; exit 75; fi',
    'test ! -f "$FAKE_DOCKER_STATE/launcher-fail"',
    '',
  ].join('\n');

  function setupDeploy() {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-deploy-'));
    const origin = path.join(dir, 'origin');
    const state = path.join(dir, 'state');
    const bin = path.join(dir, 'bin');
    for (const d of [path.join(origin, 'docker'), path.join(origin, 'deploy'), state, bin]) fs.mkdirSync(d, { recursive: true });
    fs.writeFileSync(path.join(origin, 'docker', 'Dockerfile'), 'FROM scratch\n');
    fs.copyFileSync(SCRIPT, path.join(origin, 'deploy', 'refresh-sandbox-image.sh'));
    fs.writeFileSync(path.join(origin, 'deploy', 'install-launcher.sh'), FAKE_LAUNCHER);
    fs.writeFileSync(path.join(origin, 'package.json'), '{"name":"x","version":"0.0.0"}\n');
    fs.mkdirSync(path.join(origin, 'scripts'));
    fs.writeFileSync(path.join(origin, 'scripts', 'fix-permissions.sh'), 'echo permissions >> "$FAKE_DOCKER_STATE/calls"\n');
    const git = (cwd, ...a) => spawnSync('git', ['-C', cwd, '-c', 'user.email=t@t', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', ...a], { encoding: 'utf8' });
    git(origin, 'init', '-q', '-b', 'master');
    git(origin, 'add', '-A');
    git(origin, 'commit', '-q', '-m', 'v1');
    const install = path.join(dir, 'install');
    // The checkout is 1000 s old and the monitor started 500 s ago: it runs the code on disk.
    const now = Math.floor(Date.now() / 1000);
    spawnSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', 'clone', '-q', origin, install], { encoding: 'utf8', env: { ...process.env, GIT_COMMITTER_DATE: `@${now - 1000} +0000` } });
    fs.writeFileSync(path.join(state, 'started'), `@${now - 500}\n`);
    fs.writeFileSync(path.join(bin, 'npm'), FAKE_NPM, { mode: 0o755 });
    fs.writeFileSync(path.join(bin, 'docker'), FAKE_DOCKER, { mode: 0o755 });
    fs.writeFileSync(path.join(bin, 'sudo'), FAKE_SUDO, { mode: 0o755 });
    fs.writeFileSync(path.join(bin, 'systemctl'), FAKE_SYSTEMCTL, { mode: 0o755 });
    fs.writeFileSync(path.join(bin, 'chown'), FAKE_CHOWN, { mode: 0o755 });
    const commit = (file, content) => {
      fs.writeFileSync(path.join(origin, file), content);
      git(origin, 'add', '-A');
      git(origin, 'commit', '-q', '-m', 'change ' + file);
    };
    const tree = () => git(origin, 'rev-parse', 'HEAD:docker').stdout.trim();
    return { dir, origin, install, state, bin, commit, tree, v1Tree: tree() };
  }

  function deploy(env) {
    const r = spawnSync('bash', [fwd(DEPLOY)], {
      encoding: 'utf8',
      env: { ...process.env, PATH: fwd(env.bin) + path.delimiter + process.env.PATH, MUADDIB_DIR: fwd(env.install), FAKE_DOCKER_STATE: fwd(env.state), FAKE_INSTALL: fwd(env.install) },
      timeout: 60000
    });
    return outcome(env, r);
  }
  function outcome(env, r) {
    const read = (f) => fs.existsSync(path.join(env.state, f)) ? fs.readFileSync(path.join(env.state, f), 'utf8').trim() : null;
    const head = spawnSync('git', ['-C', env.install, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).stdout.trim();
    return { status: r.status, calls: read('calls') || '', label: read('label'), buildHead: read('build-head'), head, out: (r.stdout || '') + (r.stderr || '') };
  }
  const originHead = (env) => spawnSync('git', ['-C', env.origin, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).stdout.trim();
  const withDeploy = fn => () => { const env = setupDeploy(); cases.push(env.dir); fn(env); };

  test('SANDBOX-IMAGE: deploy with docker/ changed builds the image with its tree label and keeps the previous one', withDeploy(env => {
    fs.writeFileSync(path.join(env.state, 'exists'), '');
    fs.writeFileSync(path.join(env.state, 'label'), env.v1Tree + '\n');
    env.commit('docker/Dockerfile', 'FROM scratch\nLABEL x=2\n');
    const before = spawnSync('git', ['-C', env.install, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).stdout.trim();
    const r = deploy(env);
    assert(r.status === 0, `deploy exit 0 expected, got ${r.status}: ${r.out.slice(-1200)}`);
    assert(r.label === env.tree(), `image label must be the new docker/ tree ${env.tree()}, got ${r.label}`);
    assert(/tag muaddib-sandbox muaddib-sandbox:previous/.test(r.calls), 'the replaced image must be kept as :previous, calls=' + r.calls);
    assert(/systemctl restart muaddib-monitor/.test(r.calls), 'the monitor must be restarted');
    // Built from the target commit before the code was pulled; promoted before the restart.
    assert(r.buildHead === before && r.head === originHead(env), `build at ${r.buildHead}, checkout ${before} -> ${r.head}`);
    const promote = r.calls.indexOf('tag muaddib-sandbox:candidate muaddib-sandbox');
    assert(promote >= 0 && promote < r.calls.indexOf('launcher update') && promote < r.calls.indexOf('systemctl restart'), 'promote before the launcher pin check and the restart: ' + r.calls);
  }));

  test('SANDBOX-IMAGE: deploy without docker/ change still labels an unlabelled image', withDeploy(env => {
    fs.writeFileSync(path.join(env.state, 'exists'), '');
    fs.writeFileSync(path.join(env.state, 'label'), '\n');
    env.commit('README.md', 'x\n');
    const r = deploy(env);
    assert(r.status === 0, `deploy exit 0 expected, got ${r.status}: ${r.out.slice(-1200)}`);
    assert(r.label === env.tree(), `an unlabelled image must be rebuilt with the label, got ${JSON.stringify(r.label)}`);
  }));

  test('SANDBOX-IMAGE: deploy with an up-to-date image does not build', withDeploy(env => {
    fs.writeFileSync(path.join(env.state, 'exists'), '');
    fs.writeFileSync(path.join(env.state, 'label'), env.v1Tree + '\n');
    env.commit('README.md', 'x\n');
    const r = deploy(env);
    assert(r.status === 0, `deploy exit 0 expected, got ${r.status}: ${r.out.slice(-1200)}`);
    assert(!/(^|\n)build /.test(r.calls), 'no build when the label matches, calls=' + r.calls);
    assert(/\[deploy\].*up to date/.test(r.out), 'the image check must be in the deploy output, out=' + r.out.slice(-800));
  }));

  test('SANDBOX-IMAGE: deploy whose image build fails stops before restarting the monitor', withDeploy(env => {
    fs.writeFileSync(path.join(env.state, 'exists'), '');
    fs.writeFileSync(path.join(env.state, 'label'), env.v1Tree + '\n');
    fs.writeFileSync(path.join(env.state, 'fail'), '');
    env.commit('docker/Dockerfile', 'FROM scratch\nLABEL x=3\n');
    const before = spawnSync('git', ['-C', env.install, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).stdout.trim();
    const r = deploy(env);
    assert(r.status !== 0, 'deploy must fail when the image build fails');
    assert(!/systemctl restart/.test(r.calls), 'the monitor must not be restarted on new code with the old image, calls=' + r.calls);
    assert(r.label === env.v1Tree, 'the current image stays, label ' + r.label);
    assert(/\[deploy\].*build FAILED/.test(r.out), 'the build failure must be in the deploy output, out=' + r.out.slice(-800));
    // Nothing changed: the code was not pulled.
    assert(r.head === before && !/permissions|launcher update/.test(r.calls), `checkout moved or steps ran: ${before} -> ${r.head}, calls=${r.calls}`);
  }));

  test('SANDBOX-IMAGE: deploy whose promotion fails puts the code back and does not restart', withDeploy(env => {
    fs.writeFileSync(path.join(env.state, 'exists'), '');
    fs.writeFileSync(path.join(env.state, 'label'), env.v1Tree + '\n');
    fs.writeFileSync(path.join(env.state, 'tagfail'), '');
    env.commit('docker/Dockerfile', 'FROM scratch\nLABEL x=4\n');
    const before = spawnSync('git', ['-C', env.install, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).stdout.trim();
    const r = deploy(env);
    assert(r.status !== 0 && !/systemctl restart/.test(r.calls), 'no restart after a failed promotion: ' + r.calls);
    assert(r.head === before, `code put back: ${before} -> ${r.head}`);
    assert(r.label === env.v1Tree, 'the current image stays, label ' + r.label);
  }));

  test('DEPLOY: reconcile permissions even without new commits', withDeploy(env => {
    const r = deploy(env);
    assert(r.status === 0, r.out);
    assert(r.calls.includes('permissions'), 'permissions skipped on unchanged HEAD');
    assert(r.calls.includes('launcher update'), 'launcher check skipped on unchanged HEAD');
    assert(!r.calls.includes('systemctl restart'), 'unchanged deploy restarted monitor');
  }));
  test('DEPLOY: failed launcher update stops the monitor restart', withDeploy(env => {
    env.commit('README.md', 'update\n');
    fs.writeFileSync(path.join(env.state, 'launcher-fail'), '');
    const r = deploy(env);
    assert(r.status !== 0 && r.calls.includes('launcher update') && !r.calls.includes('systemctl restart'), 'ignored launcher failure');
  }));
  const count = (r, re) => (r.calls.match(re) || []).length;
  const LAUNCHER = /launcher update/g;
  const RESTART = /systemctl restart muaddib-monitor/g;

  test('DEPLOY: a launcher lock busy twice is tried again, then the monitor restarts', withDeploy(env => {
    env.commit('README.md', 'update\n');
    fs.writeFileSync(path.join(env.state, 'launcher-busy'), '2');
    const r = deploy(env);
    assert(r.status === 0 && count(r, LAUNCHER) === 3 && count(r, RESTART) === 1, `exit ${r.status}, calls=${r.calls}`);
    assert(/launcher busy \(try 2 of 6\)/.test(r.out), 'each busy try is reported: ' + r.out.slice(-800));
  }));
  test('DEPLOY: a launcher error other than a busy lock is not tried again, and the stop is explained', withDeploy(env => {
    env.commit('README.md', 'update\n');
    fs.writeFileSync(path.join(env.state, 'launcher-fail'), '');
    const r = deploy(env);
    assert(r.status === 1 && count(r, LAUNCHER) === 1, `exit ${r.status}, calls=${r.calls}`);
    assert(/STOPPED during: launcher update \(exit 1\)/.test(r.out) && /monitor was not restarted/.test(r.out), r.out.slice(-800));
  }));
  test('DEPLOY: stopped after the pull, the next run finishes the job and the one after does nothing', withDeploy(env => {
    const before = originHead(env);
    env.commit('package-lock.json', '{}\n');
    fs.writeFileSync(path.join(env.state, 'launcher-busy'), '6');
    const calls = path.join(env.state, 'calls');
    const first = deploy(env);
    assert(first.status !== 0 && count(first, LAUNCHER) === 6 && count(first, RESTART) === 0, `exit ${first.status}, calls=${first.calls}`);
    assert(/STOPPED during: launcher update/.test(first.out) && first.head === originHead(env), first.out.slice(-800));
    fs.unlinkSync(calls);
    const second = deploy(env);
    assert(second.status === 0 && count(second, RESTART) === 1, `exit ${second.status}, calls=${second.calls} ${second.out.slice(-800)}`);
    assert(second.out.includes(`runs ${before.slice(0, 8)}`) && !/Already up to date/.test(second.out), second.out.slice(-800));
    assert(/npm ci/.test(second.calls), 'dependencies changed since the running code: ' + second.calls);
    fs.unlinkSync(calls);
    const third = deploy(env);
    assert(third.status === 0 && count(third, RESTART) === 0 && /Already up to date/.test(third.out), `exit ${third.status}, calls=${third.calls}`);
  }));
  test('DEPLOY: dependencies left by an interrupted deployment are installed with the next commit', withDeploy(env => {
    env.commit('package-lock.json', '{}\n');
    fs.writeFileSync(path.join(env.state, 'launcher-fail'), '');
    deploy(env);
    for (const f of ['launcher-fail', 'calls']) fs.unlinkSync(path.join(env.state, f));
    env.commit('README.md', 'next\n');
    const r = deploy(env);
    assert(r.status === 0 && /npm ci/.test(r.calls) && count(r, RESTART) === 1, `exit ${r.status}, calls=${r.calls}`);
  }));
  // The monitor was restarted by something else (a crash, a reboot): it now runs the code on disk.
  const restarted = env => {
    for (const f of ['launcher-fail', 'npm-fail', 'calls']) fs.rmSync(path.join(env.state, f), { force: true });
    fs.writeFileSync(path.join(env.state, 'started'), `@${Math.floor(Date.now() / 1000) + 1}\n`);
  };
  for (const [stop, step] of [['npm-fail', 'npm ci'], ['launcher-fail', 'launcher update']]) {
    test(`DEPLOY: stopped during ${step}, then a monitor restarted by itself: the next run finishes the job`, withDeploy(env => {
      env.commit('package-lock.json', '{}\n');
      fs.writeFileSync(path.join(env.state, stop), '');
      const first = deploy(env);
      assert(first.out.includes('STOPPED during: ' + step) && first.head === originHead(env), first.out.slice(-800));
      restarted(env);
      const second = deploy(env);
      assert(!/Already up to date/.test(second.out), 'the steps left were skipped: ' + second.out.slice(-800));
      assert(second.status === 0 && /npm ci/.test(second.calls) && count(second, RESTART) === 1, `exit ${second.status}, calls=${second.calls}`);
      fs.unlinkSync(path.join(env.state, 'calls'));
      const third = deploy(env);
      assert(third.status === 0 && /Already up to date/.test(third.out) && !/npm ci/.test(third.calls) && count(third, RESTART) === 0, `exit ${third.status}, calls=${third.calls}`);
    }));
  }
  test('DEPLOY: the steps left by a stopped run, after a restart of the monitor, are done with the next commit', withDeploy(env => {
    env.commit('package-lock.json', '{}\n');
    fs.writeFileSync(path.join(env.state, 'npm-fail'), '');
    deploy(env);
    restarted(env);
    env.commit('README.md', 'next\n');
    const r = deploy(env);
    assert(r.status === 0 && /npm ci/.test(r.calls) && count(r, RESTART) === 1, `exit ${r.status}, calls=${r.calls}`);
  }));
  test('DEPLOY: dependencies of a commit put back, then reverted upstream, are installed again', withDeploy(env => {
    env.commit('package-lock.json', '{"v":2}\n');
    env.commit('docker/Dockerfile', 'FROM scratch\nLABEL v=2\n');
    for (const f of ['tagfail', 'npm-fail-again']) fs.writeFileSync(path.join(env.state, f), '');
    const first = deploy(env);
    assert(first.status !== 0 && (first.calls.match(/npm ci/g) || []).length === 2, 'the dependencies could not be put back: ' + first.calls);
    for (const f of ['tagfail', 'npm-fail-again']) fs.unlinkSync(path.join(env.state, f));
    restarted(env);
    spawnSync('git', ['-C', env.origin, 'rm', '-q', 'package-lock.json']);
    env.commit('README.md', 'reverted\n');
    const r = deploy(env);
    assert(r.status === 0 && /npm ci/.test(r.calls), `exit ${r.status}, calls=${r.calls}`);
  }));
  test('DEPLOY: a trace of the stopped deployment that cannot be read runs every step, the unit file too', withDeploy(env => {
    env.commit('package-lock.json', '{}\n');
    fs.writeFileSync(path.join(env.state, 'npm-fail'), '');
    deploy(env);
    fs.writeFileSync(path.join(env.install, '.git', 'muaddib-deploy-pending'), '\0\0');
    // Stopped once more: what was lost must not be forgotten by the next run either.
    fs.writeFileSync(path.join(env.state, 'started'), `@${Math.floor(Date.now() / 1000) + 1}\n`);
    assert(/npm ci/.test(deploy(env).calls), 'npm ci was skipped');
    restarted(env);
    // The bench has no unit file and cannot write in /etc: reaching that step is the proof.
    const r = deploy(env);
    assert(/npm ci/.test(r.calls) && r.out.includes('systemd unit file changed'), `exit ${r.status}, calls=${r.calls}`);
  }));
  test('DEPLOY: a deployment put back after a failed promotion leaves nothing to finish', withDeploy(env => {
    env.commit('package-lock.json', '{}\n');
    env.commit('docker/Dockerfile', 'FROM scratch\nLABEL v=2\n');
    fs.writeFileSync(path.join(env.state, 'tagfail'), '');
    const before = spawnSync('git', ['-C', env.install, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).stdout.trim();
    const first = deploy(env);
    assert(first.status !== 0 && first.head === before && /promotion failed/.test(first.out), first.out.slice(-800));
    assert(!fs.existsSync(path.join(env.install, '.git', 'muaddib-deploy-pending')), 'the code and the dependencies are back');
  }));
  test('DEPLOY: unchanged HEAD with a stopped monitor or an unknown start time fails without a restart', withDeploy(env => {
    fs.writeFileSync(path.join(env.state, 'inactive'), '');
    const stopped = deploy(env);
    assert(stopped.status !== 0 && count(stopped, RESTART) === 0 && /not active/.test(stopped.out) && /permissions/.test(stopped.calls), stopped.calls + stopped.out.slice(-800));
    fs.unlinkSync(path.join(env.state, 'inactive'));
    fs.writeFileSync(path.join(env.state, 'started'), '');
    const unknown = deploy(env);
    assert(unknown.status !== 0 && count(unknown, RESTART) === 0 && /cannot tell which code/.test(unknown.out), unknown.out.slice(-800));
  }));
  test('DEPLOY: failed reconciliation stops deployment', withDeploy(env => {
    env.commit('scripts/fix-permissions.sh', 'exit 1\n');
    const r = deploy(env);
    assert(r.status !== 0 && !r.calls.includes('systemctl restart'), 'ignored permission failure');
  }));

  // deploy/auto-update.sh (the unattended update, as root): same order as deploy.sh. Fake
  // runuser and npm on PATH; the checkout and the log are the test's (MUADDIB_DIR,
  // MUADDIB_UPDATE_LOG).
  const AUTO = path.join(__dirname, '..', '..', 'deploy', 'auto-update.sh');
  function autoUpdate(env) {
    fs.writeFileSync(path.join(env.bin, 'runuser'), '#!/usr/bin/env bash\nshift 3\nexec "$@"\n', { mode: 0o755 });
    fs.writeFileSync(path.join(env.bin, 'npm'), '#!/usr/bin/env bash\necho "npm $*" >> "$FAKE_DOCKER_STATE/calls"\n', { mode: 0o755 });
    const logFile = path.join(env.state, 'update.log');
    const r = spawnSync('bash', [fwd(AUTO)], {
      encoding: 'utf8', cwd: env.install, timeout: 60000,
      env: { ...process.env, PATH: fwd(env.bin) + path.delimiter + process.env.PATH, MUADDIB_DIR: fwd(env.install),
        MUADDIB_UPDATE_LOG: fwd(logFile), FAKE_DOCKER_STATE: fwd(env.state), FAKE_INSTALL: fwd(env.install) }
    });
    const o = outcome(env, r);
    o.log = fs.existsSync(logFile) ? fs.readFileSync(logFile, 'utf8') : '';
    return o;
  }

  test('AUTO-UPDATE: docker/ changed -> image built from the target before the pull, promoted before the restart', withDeploy(env => {
    fs.writeFileSync(path.join(env.state, 'exists'), '');
    fs.writeFileSync(path.join(env.state, 'label'), env.v1Tree + '\n');
    env.commit('docker/Dockerfile', 'FROM scratch\nLABEL x=5\n');
    const before = spawnSync('git', ['-C', env.install, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).stdout.trim();
    const r = autoUpdate(env);
    assert(r.status === 0, `exit 0 expected, got ${r.status}: ${r.out.slice(-800)} ${r.log.slice(-800)}`);
    assert(r.buildHead === before && r.head === originHead(env), `build at ${r.buildHead}, checkout ${before} -> ${r.head}`);
    assert(r.label === env.tree(), 'image promoted, label ' + r.label);
    const promote = r.calls.indexOf('tag muaddib-sandbox:candidate muaddib-sandbox');
    assert(promote >= 0 && promote < r.calls.indexOf('launcher update') && promote < r.calls.indexOf('systemctl restart'), 'promote before the pin check and the restart: ' + r.calls);
  }));

  test('AUTO-UPDATE: a failed image build stops the update with nothing changed', withDeploy(env => {
    fs.writeFileSync(path.join(env.state, 'exists'), '');
    fs.writeFileSync(path.join(env.state, 'label'), env.v1Tree + '\n');
    fs.writeFileSync(path.join(env.state, 'fail'), '');
    env.commit('docker/Dockerfile', 'FROM scratch\nLABEL x=6\n');
    const before = spawnSync('git', ['-C', env.install, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).stdout.trim();
    const r = autoUpdate(env);
    assert(r.status !== 0 && /REFUSED: sandbox image build failed/.test(r.log), 'refused and logged: ' + r.log.slice(-600));
    assert(r.head === before && !/systemctl restart|npm ci|permissions/.test(r.calls), `nothing changed: ${before} -> ${r.head}, calls=${r.calls}`);
    assert(r.label === env.v1Tree, 'current image kept, label ' + r.label);
  }));

  test('AUTO-UPDATE: a failed promotion puts the code back and does not restart', withDeploy(env => {
    fs.writeFileSync(path.join(env.state, 'exists'), '');
    fs.writeFileSync(path.join(env.state, 'label'), env.v1Tree + '\n');
    fs.writeFileSync(path.join(env.state, 'tagfail'), '');
    env.commit('docker/Dockerfile', 'FROM scratch\nLABEL x=7\n');
    const before = spawnSync('git', ['-C', env.install, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).stdout.trim();
    const r = autoUpdate(env);
    assert(r.status !== 0 && !/systemctl restart/.test(r.calls) && r.head === before, `code put back, no restart: ${before} -> ${r.head}, calls=${r.calls}`);
    assert(/promotion failed/.test(r.log) && r.label === env.v1Tree, 'logged, image kept: ' + r.log.slice(-600));
  }));

  for (const d of cases) { try { fs.rmSync(d, { recursive: true, force: true }); } catch { /* ignore */ } }
}

module.exports = { runRefreshSandboxImageTests };
