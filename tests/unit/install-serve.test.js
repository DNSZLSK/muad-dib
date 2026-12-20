'use strict';
// Behavioral tests of deploy/install-serve.sh: the script runs against temporary unit, checkout
// and /proc directories, with fake systemctl, curl, ss, id, getent and journalctl on PATH. The
// fake systemctl "starts" the process the installed unit describes (user, groups, no new
// privileges, read-only mount), so the witness and the rollback are observed from the outside.
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { test, assert, addSkipped } = require('../test-utils');

const ROOT = path.join(__dirname, '..', '..');
const SCRIPT = path.join(ROOT, 'deploy', 'install-serve.sh');
const UNIT = path.join(ROOT, 'deploy', 'muaddib-serve.service');
const fwd = p => p.replace(/\\/g, '/');
const OLD_UNIT = '[Unit]\nDescription=old\n[Service]\nUser=ubuntu\nWorkingDirectory=/opt/muaddib\nExecStart=/usr/bin/node bin/muaddib.js serve --port 3000\n';

// FAKE: state directory. Scenario files: groups-docker, nnp0, mount-rw, wide, route500, notroot,
// verifyfail, envwarn.
const FAKES = {
  id: `case "$*" in
  "-u") [ -f "$FAKE/notroot" ] && echo 1000 || echo 0 ;;
  "-u muaddib") echo 998 ;;
  "muaddib") echo "uid=998(muaddib)" ;;
  *) exit 1 ;;
esac`,
  getent: `case "$2" in docker) echo "docker:x:999:" ;; sudo) echo "sudo:x:27:ubuntu" ;; *) exit 2 ;; esac`,
  systemctl: `echo "systemctl $*" >> "$FAKE/calls"
case "$1" in
  restart)
    pid=$(( $(cat "$FAKE/pid" 2>/dev/null || echo 4000) + 1 )); echo $pid > "$FAKE/pid"
    d="$SERVE_PROC/$pid"; mkdir -p "$d"
    if grep -qx 'User=muaddib' "$SERVE_UNIT_DIR/muaddib-serve.service"; then
      uid=998; groups=998; nnp=1; ro=ro; envline="1 2 0:5 / /opt/muaddib/.env ro,nosuid - tmpfs tmpfs ro"; echo new > "$FAKE/running"
      [ -f "$FAKE/groups-docker" ] && groups="998 999"
      [ -f "$FAKE/nnp0" ] && nnp=0
      [ -f "$FAKE/mount-rw" ] && ro=rw
    else
      uid=1000; groups="4 27 999 1000"; nnp=0; ro=rw; envline=""; echo old > "$FAKE/running"
    fi
    printf 'Name:\\tnode\\nUid:\\t%s\\t%s\\t%s\\t%s\\nGroups:\\t%s\\nNoNewPrivs:\\t%s\\nCapEff:\\t0000000000000000\\n' $uid $uid $uid $uid "$groups" $nnp > "$d/status"
    { echo "22 1 8:1 / / $ro,relatime shared:1 - ext4 /dev/sda1 rw"; [ -n "$envline" ] && echo "$envline"; true; } > "$d/mountinfo" ;;
  show) cat "$FAKE/pid" 2>/dev/null || echo 0 ;;
  *) : ;;
esac`,
  curl: `url="\${@: -1}"
if [ "$(cat "$FAKE/running" 2>/dev/null)" = new ] && [ -f "$FAKE/route500" ] && [[ $url == */monitor/stats ]]; then echo "500 30"; else echo "200 600"; fi`,
  ss: `pid=$(cat "$FAKE/pid" 2>/dev/null || echo 0); a=127.0.0.1
[ "$(cat "$FAKE/running" 2>/dev/null)" = new ] && [ -f "$FAKE/wide" ] && a=0.0.0.0
echo "LISTEN 0 511 $a:3000 0.0.0.0:* users:((\\"node\\",pid=$pid,fd=21))"`,
  journalctl: `[ -f "$FAKE/envwarn" ] && echo "muaddib-serve.service:9: Invalid environment assignment, ignoring: abc"; exit 0`,
  'systemd-analyze': `[ -f "$FAKE/verifyfail" ] && { echo "bad unit" >&2; exit 1; }; exit 0`,
  sleep: ':'
};

function hasBash() {
  const r = spawnSync('bash', ['-c', 'echo ok'], { encoding: 'utf8' });
  return r.status === 0 && /ok/.test(r.stdout || '');
}

function setup(scenarios = [], envFile = null) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-serve-'));
  const d = { dir, bin: path.join(dir, 'bin'), fake: path.join(dir, 'fake'), units: path.join(dir, 'units'), proc: path.join(dir, 'proc'), repo: path.join(dir, 'repo') };
  for (const k of ['bin', 'fake', 'units', 'proc']) fs.mkdirSync(d[k]);
  fs.mkdirSync(path.join(d.repo, 'deploy'), { recursive: true });
  fs.copyFileSync(UNIT, path.join(d.repo, 'deploy', 'muaddib-serve.service'));
  if (envFile !== null) fs.writeFileSync(path.join(d.repo, '.env'), envFile);
  fs.writeFileSync(path.join(d.units, 'muaddib-serve.service'), OLD_UNIT);
  for (const [name, body] of Object.entries(FAKES)) fs.writeFileSync(path.join(d.bin, name), '#!/usr/bin/env bash\n' + body + '\n', { mode: 0o755 });
  for (const s of scenarios) fs.writeFileSync(path.join(d.fake, s), '');
  // The old server is running before the change.
  run(d, ['--start-old']);
  return d;
}

function run(d, args = ['install']) {
  if (args[0] === '--start-old') {
    return spawnSync('bash', ['-c', `"$0" restart muaddib-serve`, fwd(path.join(d.bin, 'systemctl'))], { encoding: 'utf8', env: envOf(d) });
  }
  const r = spawnSync('bash', [fwd(SCRIPT), ...args], { encoding: 'utf8', env: envOf(d) });
  const installed = fs.readFileSync(path.join(d.units, 'muaddib-serve.service'), 'utf8');
  const prev = path.join(d.units, 'muaddib-serve.service.previous');
  const calls = fs.existsSync(path.join(d.fake, 'calls')) ? fs.readFileSync(path.join(d.fake, 'calls'), 'utf8') : '';
  return { status: r.status, out: (r.stdout || '') + (r.stderr || ''), installed, previous: fs.existsSync(prev) ? fs.readFileSync(prev, 'utf8') : null, calls };
}

function envOf(d) {
  return {
    ...process.env, PATH: fwd(d.bin) + path.delimiter + process.env.PATH, FAKE: fwd(d.fake),
    SERVE_UNIT_DIR: fwd(d.units), SERVE_PROC: fwd(d.proc), SERVE_REPO: fwd(d.repo)
  };
}

function runInstallServeTests() {
  console.log('\n=== INSTALL SERVE TESTS ===\n');
  if (!hasBash()) { addSkipped(10, 'install-serve: bash not available'); return; }
  const unit = fs.readFileSync(UNIT, 'utf8');

  test('INSTALL-SERVE: the hardened unit is installed when the witness passes, the old one kept', () => {
    const d = setup([], 'GITHUB_TOKEN=x\n');
    const r = run(d);
    assert(r.status === 0 && /SERVE OK/.test(r.out), r.out);
    assert(r.installed === unit, 'repo unit installed');
    assert(r.previous === OLD_UNIT, 'old unit kept as .previous');
  });

  // Each witness failure puts the old unit back and restarts it.
  for (const [scenario, why] of [
    ['groups-docker', /docker/], ['nnp0', /NoNewPrivs/], ['route500', /monitor\/stats/],
    ['mount-rw', /read-only/], ['wide', /127\.0\.0\.1/], ['envwarn', /Invalid environment/]
  ]) {
    test(`INSTALL-SERVE: witness failure (${scenario}) restores the old unit`, () => {
      const d = setup([scenario], 'GITHUB_TOKEN=x\n');
      const r = run(d);
      assert(r.status === 1 && /STOP/.test(r.out) && why.test(r.out), r.out);
      assert(r.installed === OLD_UNIT, 'old unit restored');
      assert(/ROLLBACK OK/.test(r.out), r.out);
    });
  }

  test('INSTALL-SERVE: a .env that moves the data or sets the token is refused before any change', () => {
    for (const env of ['MUADDIB_DATA_DIR=/srv/x\n', 'export MUADDIB_FEED_TOKEN=abc\n', ' MUADDIB_DETECTIONS_FILE=/x\n']) {
      const d = setup([], env);
      const r = run(d);
      assert(r.status === 1 && /\.env/.test(r.out), r.out);
      assert(r.installed === OLD_UNIT && !/daemon-reload/.test(r.calls), 'nothing changed: ' + r.calls);
    }
  });

  test('INSTALL-SERVE: refused without root or with an invalid unit, nothing changed', () => {
    for (const s of ['notroot', 'verifyfail']) {
      const d = setup([s]);
      const r = run(d);
      assert(r.status === 1 && r.installed === OLD_UNIT && !/daemon-reload/.test(r.calls), s + ': ' + r.out);
    }
  });

  test('INSTALL-SERVE: rollback puts the previous unit back; a second install keeps the first backup', () => {
    const d = setup();
    assert(run(d).status === 0, 'first install');
    const again = run(d);
    assert(again.status === 0 && again.previous === OLD_UNIT, 'backup not overwritten by the new unit');
    const back = run(d, ['rollback']);
    assert(back.status === 0 && back.installed === OLD_UNIT && /ROLLBACK OK/.test(back.out), back.out);
  });
}

module.exports = { runInstallServeTests };
