'use strict';

// Static scan of archived packages with one version of the code, as the monitor does it.
// Nothing is installed or executed: tar extraction, analysis, deletion.
// worker.js <codeRoot> <job.json> <out.jsonl> <tmpDir> <id>

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const { install } = require('./registry-replay');

async function scanOne(root, item, dir, recording) {
  const { run } = require(path.join(root, 'src', 'index.js'));
  const { isSuspectClassification } = require(path.join(root, 'src', 'monitor', 'classify.js'));
  const offline = process.env.MUADDIB_NO_REGISTRY_FETCH;
  // Without a recording the registry rules are skipped, not failed.
  if (recording) delete process.env.MUADDIB_NO_REGISTRY_FETCH;
  else process.env.MUADDIB_NO_REGISTRY_FETCH = '1';
  const replay = install(recording);
  try {
    const result = await run(dir, { _capture: true, name: item.name, version: item.version, ecosystem: item.ecosystem,
      monitorMode: true, trustedDepDiff: true, sandbox: false, npmRegistryMeta: replay.meta });
    const { suspect, tier } = isSuspectClassification(result);
    return { k: item.k, score: result.summary.riskScore, suspect, tier, types: [...new Set(result.threats.map(t => t.type))], missing: replay.missing };
  } catch (err) {
    return { k: item.k, error: String(err && err.stack).slice(0, 400) };
  } finally {
    replay.restore();
    if (offline === undefined) delete process.env.MUADDIB_NO_REGISTRY_FETCH;
    else process.env.MUADDIB_NO_REGISTRY_FETCH = offline;
  }
}

function extract(file, sha256, dir) {
  const bytes = fs.readFileSync(file);
  if (crypto.createHash('sha256').update(bytes).digest('hex') !== sha256) throw new Error('archive digest mismatch');
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true });
  // A damaged archive is scanned as far as tar reads it, like in the monitor corpus.
  try { execFileSync('tar', ['-xzf', '-', '--no-same-owner', '--no-same-permissions', '-C', dir], { input: bytes, stdio: ['pipe', 'ignore', 'ignore'], timeout: 60000 }); } catch {}
  const top = fs.readdirSync(dir);
  if (!top.length) throw new Error('empty extraction');
  const one = top.includes('package') ? 'package' : top.length === 1 ? top[0] : '';
  const root = path.join(dir, one);
  const st = fs.lstatSync(root);
  return st.isDirectory() && !st.isSymbolicLink() ? root : dir;
}

async function main([root, jobFile, out, tmp, id]) {
  const { items } = JSON.parse(fs.readFileSync(jobFile, 'utf8'));
  console.log = console.warn = console.error = () => {};
  for (let i = 0; i < items.length; i++) {
    // One claim file per item: the workers share the list without talking to each other.
    try { fs.closeSync(fs.openSync(path.join(tmp, 'claim-' + i), 'wx')); } catch { continue; }
    const item = items[i], dir = path.join(tmp, 'w' + id + '-' + i), t = Date.now();
    let row;
    try {
      const recording = item.registry ? JSON.parse(fs.readFileSync(item.registry, 'utf8')) : null;
      row = await scanOne(root, item, extract(item.archive, item.sha256, dir), recording);
    } catch (err) { row = { k: item.k, error: String(err && err.message) }; }
    // One directory per package, as in the monitor: a version of the code may keep a result by path.
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* the runner deletes the rest */ }
    fs.appendFileSync(out, JSON.stringify({ ...row, ms: Date.now() - t }) + '\n');
  }
  process.exit(0);
}

if (require.main === module) main(process.argv.slice(2));

module.exports = { scanOne };
