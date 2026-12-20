'use strict';
// The monitor never runs "clean by default": with the sandbox enabled, it starts only if the
// launcher is selected or Docker answers. Otherwise it refuses to start with a visible error,
// instead of a static-only run announced by one warning line.
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { test, assert } = require('../test-utils');

const ROOT = path.join(__dirname, '..', '..');

function runSandboxAvailabilityTests() {
  console.log('\n=== SANDBOX AVAILABILITY AT MONITOR START ===\n');
  const { resolveSandboxAvailability } = require('../../src/monitor/sandbox-availability.js');
  const never = () => { throw new Error('Docker must not be probed'); };

  test('SANDBOX-AVAILABILITY: the launcher is enough, Docker is not probed', () => {
    const r = resolveSandboxAvailability({ enabled: true, launcherEnabled: true, dockerAvailable: never });
    assert(r.available === true && /launcher/.test(r.line), JSON.stringify(r));
  });

  test('SANDBOX-AVAILABILITY: Docker without the launcher is enough', () => {
    const r = resolveSandboxAvailability({ enabled: true, launcherEnabled: false, dockerAvailable: () => true });
    assert(r.available === true && /Docker/.test(r.line), JSON.stringify(r));
  });

  test('SANDBOX-AVAILABILITY: sandbox disabled on purpose runs static only, without probing', () => {
    const r = resolveSandboxAvailability({ enabled: false, launcherEnabled: false, dockerAvailable: never });
    assert(r.available === false && /MUADDIB_MONITOR_SANDBOX=false/.test(r.line), JSON.stringify(r));
  });

  test('SANDBOX-AVAILABILITY: enabled without launcher nor Docker is refused', () => {
    let err = null;
    try { resolveSandboxAvailability({ enabled: true, launcherEnabled: false, dockerAvailable: () => false }); } catch (e) { err = e; }
    assert(err && err.code === 'SANDBOX_UNAVAILABLE' && /MUADDIB_MONITOR_SANDBOX=false/.test(err.message), String(err && err.message));
  });

  // The real monitor, without Docker on PATH and without the launcher: it stops at once, exit 1,
  // with the reason on stderr, before any other start-up step. It runs in a temporary directory
  // with a temporary data directory: if the refusal ever regressed, the started monitor would
  // write there, not in the checkout, and be stopped after 20 s.
  test('SANDBOX-AVAILABILITY: the monitor refuses to start without launcher nor Docker', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-avail-'));
    const env = { ...process.env, PATH: path.dirname(process.execPath), MUADDIB_DATA_DIR: path.join(tmp, 'data') };
    delete env.MUADDIB_MONITOR_SANDBOX;
    delete env.MUADDIB_LAUNCHER;
    const code = 'require(' + JSON.stringify(path.join(ROOT, 'src', 'monitor.js')) + ').startMonitor()' +
      ".then(() => { console.log('STARTED'); process.exit(0); })" +
      ".catch((e) => { console.error('REFUSED ' + e.code + ' ' + e.message); process.exit(1); })";
    const r = spawnSync(process.execPath, ['-e', code], { cwd: tmp, env, encoding: 'utf8', timeout: 20000 });
    try { fs.rmSync(tmp, { recursive: true, force: true }); } catch { /* best effort */ }
    const out = (r.stdout || '') + (r.stderr || '');
    assert(r.status === 1 && /REFUSED SANDBOX_UNAVAILABLE/.test(out), 'status ' + r.status + ': ' + out.slice(-600));
    assert(!/Cleaned up|Restored|running static analysis only|Disk space/.test(out), 'refused before any start-up step: ' + out.slice(-600));
  });
}

module.exports = { runSandboxAvailabilityTests };
