'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { test, assert } = require('../test-utils');

function runScannedTarballMountTests() {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'scanned-mount-'));
  try {
    const root = path.join(base, 'cache');
    fs.mkdirSync(root);
    const valid = path.join(root, 'pkg.tgz');
    const outside = path.join(base, 'outside.tgz');
    fs.writeFileSync(valid, 'fixture');
    fs.writeFileSync(outside, 'fixture');
    const privateTmp = path.join(base, 'private');
    const source = path.join(privateTmp, 'muaddib-monitor', 'scan', 'package.tgz');
    fs.mkdirSync(path.dirname(source), { recursive: true });
    fs.writeFileSync(source, 'private fixture', { mode: 0o600 });
    for (const scenario of [
      { name: 'private scan', tarballPath: source, mount: true, staged: true },
      { name: 'failed private copy', tarballPath: source, diskFull: true },
      { name: 'validated tarball', tarballPath: valid, mount: true },
      { name: 'outside root', tarballPath: outside },
      { name: 'directory', tarballPath: root },
      { name: 'missing file', tarballPath: path.join(root, 'absent.tgz') },
      { name: 'relative path', tarballPath: 'pkg.tgz' },
      { name: 'no version', tarballPath: valid, version: null },
      { name: 'local mode', tarballPath: valid, local: true },
      { name: 'unvalidated internal option', scannedTarball: outside }
    ]) {
      test(`SCANNED-MOUNT: runSandbox ${scenario.name} ${scenario.mount ? 'mounts read-only' : 'does not mount a tarball'}`, () => {
        // Intercept the process boundary, not runSandbox or buildDockerArgs. No real Docker.
        const driver = `
          const cp = require('child_process'), { EventEmitter } = require('events'), fs = require('fs');
          if (${!!scenario.diskFull}) fs.promises.copyFile = async () => { throw Object.assign(new Error('full'), { code: 'ENOSPC' }); };
          cp.execSync = cmd => { if (cmd !== 'docker info') throw new Error('unexpected command ' + cmd); return ''; };
          cp.execFileSync = cmd => { if (cmd !== 'docker') throw new Error('unexpected executable ' + cmd); return ''; };
          cp.spawn = (cmd, args) => {
            if (cmd !== 'docker' || args[0] !== 'run') throw new Error('unexpected spawn ' + cmd);
            console.log('DOCKER ' + JSON.stringify(args));
            if (${!!scenario.staged}) {
              const file = args[args.indexOf('--mount') + 1].split(',')[1].slice(4);
              if (fs.readFileSync(file, 'utf8') !== 'private fixture') throw new Error('wrong mounted bytes');
            }
            const child = new EventEmitter();
            child.stdout = new EventEmitter(); child.stderr = new EventEmitter();
            setImmediate(() => child.emit('close', 1));
            return child;
          };
          const { runSandbox } = require(${JSON.stringify(path.resolve(__dirname, '../../src/sandbox/index.js'))});
          const opts = { version: '1.0.0', canary: false, maxRuns: 1, skipSemaphore: true, ...${JSON.stringify(scenario)} };
          runSandbox(opts.local ? ${JSON.stringify(root)} : 'fixture-pkg', opts)
            .then(() => process.exit(0), e => { console.error(e); process.exit(1); });`;
        const child = spawnSync(process.execPath, ['-e', driver], { encoding: 'utf8', timeout: 15000,
          env: { ...process.env, TMPDIR: privateTmp, TMP: privateTmp, TEMP: privateTmp,
            MUADDIB_TARBALL_CACHE_DIR: root, MUADDIB_DATA_DIR: path.join(base, 'data'),
            MUADDIB_SANDBOX_RUNTIME: 'docker', MUADDIB_REQUIRE_GVISOR: '0' } });
        assert(child.status === 0, `child failed: ${child.error || ''} ${child.stderr} ${child.stdout}`);
        const calls = child.stdout.split('\n').filter(l => l.startsWith('DOCKER '));
        assert(calls.length === 1, 'exactly one docker run expected: ' + child.stdout);
        const args = JSON.parse(calls[0].slice(7));
        const i = args.indexOf('--mount');
        if (scenario.staged) {
          const mount = args[i + 1];
          const shared = path.join(base, 'data', 'sandbox-tarballs');
          assert(i >= 0 && mount.startsWith('type=bind,src=' + shared + path.sep) && mount.endsWith(',dst=/sandbox/target.tgz,readonly'), 'only the shared copy should reach Docker');
          assert(fs.existsSync(source) && fs.readdirSync(shared).length === 0, 'copy must be removed after container failure');
        } else if (scenario.mount) {
          assert(i >= 0 && args[i + 1] === `type=bind,src=${fs.realpathSync(valid)},dst=/sandbox/target.tgz,readonly`, 'validated file must reach Docker read-only: ' + JSON.stringify(args));
          assert(i < args.indexOf('muaddib-sandbox'), 'mount must precede the image');
        } else {
          assert(i === -1, 'unvalidated or inapplicable tarball must never reach Docker: ' + JSON.stringify(args));
        }
      });
    }
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
}

module.exports = { runScannedTarballMountTests };
