'use strict';

// Linux side of the guard: scans a list of packages with a list of code trees.
// runner.js <job.json>: { work, lock, workers, iocs, limitMs, runs: [{ tar, lockHash, items, out }] }
// One heavy run at a time on the machine (lock file), workers without network, everything
// temporary deleted at the end.

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn, spawnSync } = require('child_process');

const RUN_LIMIT_MS = 20 * 60000;
// The kernel kills the command if the process that started it dies, even by SIGKILL.
const WITH_PARENT = ['setpriv', '--pdeathsig', 'KILL'];
// A worker has no network and its own process namespace: when it ends, for any reason, the kernel
// kills everything it started. (setpriv comes after unshare -r, which would reset it.)
const WORKER = ['unshare', '-rn', ...WITH_PARENT, 'unshare', '--pid', '--fork', '--kill-child', process.execPath];
const sh = (cmd, args, options = {}) => {
  const r = spawnSync(WITH_PARENT[0], [...WITH_PARENT.slice(1), cmd, ...args], { encoding: 'utf8', ...options });
  if (r.status !== 0) throw new Error(cmd + ' failed: ' + (r.error?.message || r.stderr || r.status));
  return r.stdout;
};

// Same convention as the other heavy runs: create or refuse, remove only our own.
function takeLock(file) {
  if (!file) return () => {};
  const stamp = 'session=detection-guard\nstart=' + new Date().toISOString() + '\npid=' + process.pid + '\n';
  try { fs.writeFileSync(file, stamp, { flag: 'wx' }); } catch (err) {
    if (err.code !== 'EEXIST') throw err;
    console.error('Another heavy run holds the lock, try again later:\n' + fs.readFileSync(file, 'utf8'));
    process.exit(75);
  }
  return () => { try { if (fs.readFileSync(file, 'utf8') === stamp) fs.unlinkSync(file); } catch {} };
}

// Dependencies of the scanned commit, from its own lockfile, without install scripts.
function dependencies(tree, lockHash) {
  const root = path.join(os.homedir(), '.cache', 'muaddib-detection-guard');
  const dir = path.join(root, lockHash);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(root, { recursive: true });
    const tmp = fs.mkdtempSync(path.join(root, 'install-'));
    for (const f of ['package.json', 'package-lock.json']) fs.copyFileSync(path.join(tree, f), path.join(tmp, f));
    const bin = path.dirname(process.execPath);
    sh(path.join(bin, 'npm'), ['ci', '--omit=dev', '--ignore-scripts', '--no-audit', '--no-fund'], { cwd: tmp, env: { ...process.env, PATH: bin + ':' + process.env.PATH } });
    fs.renameSync(tmp, dir);
  }
  fs.symlinkSync(path.join(dir, 'node_modules'), path.join(tree, 'node_modules'));
}

const rowsOf = file => fs.existsSync(file) ? fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l)) : [];

async function scan(tree, items, tmp, workers, heapMb, children, limitMs = RUN_LIMIT_MS) {
  fs.rmSync(tmp, { recursive: true, force: true });
  fs.mkdirSync(path.join(tmp, 'home'), { recursive: true });
  const list = path.join(tmp, 'list.json'), out = path.join(tmp, 'out.jsonl');
  fs.writeFileSync(list, JSON.stringify({ items }));
  const progress = setInterval(() => console.log('  ' + (fs.existsSync(out) ? fs.readFileSync(out, 'utf8').split('\n').length - 1 : 0) + '/' + items.length), 60000);
  await Promise.all(Array.from({ length: Math.min(workers, items.length) }, (_, id) => new Promise(resolve => {
    const child = spawn(WORKER[0], [...WORKER.slice(1), '--max-old-space-size=' + heapMb, path.join(__dirname, 'worker.js'), tree, list, out, tmp, String(id)],
      { stdio: 'ignore', cwd: tmp, env: { PATH: process.env.PATH, HOME: path.join(tmp, 'home') } });
    children.add(child);
    const timer = setTimeout(() => child.kill('SIGKILL'), limitMs);
    const end = () => { clearTimeout(timer); children.delete(child); resolve(); };
    child.on('error', end);
    child.on('exit', end);
  })));
  clearInterval(progress);
  return rowsOf(out);
}

async function main(jobFile) {
  const job = JSON.parse(fs.readFileSync(jobFile, 'utf8'));
  const children = new Set();
  const unlock = takeLock(job.lock);
  const work = fs.mkdtempSync(path.join(os.homedir(), 'detection-guard-'));
  const clean = () => {
    for (const c of children) c.kill('SIGKILL');
    fs.rmSync(work, { recursive: true, force: true });
    unlock();
  };
  for (const s of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(s, () => { clean(); process.exit(130); });
  try {
    for (const [n, r] of job.runs.entries()) {
      const t = Date.now(), tree = path.join(work, 'code' + n);
      fs.mkdirSync(tree);
      sh('tar', ['-xf', r.tar, '-C', tree]);
      dependencies(tree, r.lockHash);
      const data = path.join(tree, 'src', 'ioc', 'data');
      fs.mkdirSync(data, { recursive: true });
      fs.copyFileSync(job.iocs, path.join(data, 'iocs-compact.json'));
      let rows = await scan(tree, r.items, path.join(work, 'tmp'), job.workers, 1100, children, job.limitMs);
      // A worker that died takes its package with it: once more, alone, with more memory.
      const left = r.items.filter(i => !rows.some(x => x.k === i.k && !x.error));
      if (left.length) {
        rows = rows.filter(x => !x.error);
        rows.push(...await scan(tree, left, path.join(work, 'tmp'), 1, 3000, children, job.limitMs));
      }
      fs.writeFileSync(r.out, rows.map(x => JSON.stringify(x) + '\n').join(''));
      console.log('  ' + rows.length + '/' + r.items.length + ' scanned in ' + Math.round((Date.now() - t) / 1000) + ' s');
    }
  } finally { clean(); }
}

main(process.argv[2]).catch(err => { console.error('[detection-guard] ' + err.message); process.exit(2); });
