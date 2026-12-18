'use strict';
// Picks the bin to run at the entry point step of a package that has no entry point
// (sandbox-runner.sh, 3b). Reads package.json and the first line of the bin file only: no
// package code runs here (it goes through the runner step launcher, as sandboxuser).
// Prints one line: "js <path relative to the package directory>", "not_js <why>", "unsafe"
// or "none". The package directory is $ENTRY_SPEC when absolute (local mode), else
// node_modules/$ENTRY_SPEC under the current directory (/sandbox/install).
const fs = require('fs');
const path = require('path');

const spec = process.env.ENTRY_SPEC || '';
const dir = path.isAbsolute(spec) ? spec : path.join(process.cwd(), 'node_modules', spec);
// The path goes into a shell command line: plain characters only.
const SAFE_PATH = /^[A-Za-z0-9._@+-][A-Za-z0-9._@+/-]*$/;
const JS_EXTENSIONS = new Set(['.js', '.cjs', '.mjs']);
// #!/usr/bin/env node, #!/usr/bin/node, #!/usr/bin/env -S node --flag; not ts-node or nodemon.
function isNodeShebang(line) {
  if (!line.startsWith('#!')) return false;
  const words = line.slice(2).trim().split(/\s+/);
  const command = words[0].split('/').pop();
  if (command === 'node') return true;
  if (command !== 'env') return false;
  const next = words.slice(1).find(w => !w.startsWith('-'));
  return next === 'node';
}

function pick() {
  let pkg;
  try { pkg = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8')); } catch { return 'none'; }
  const bin = pkg && pkg.bin;
  let declared = null;
  if (typeof bin === 'string') {
    declared = bin;
  } else if (bin && typeof bin === 'object') {
    const names = Object.keys(bin).filter(k => typeof bin[k] === 'string' && bin[k]);
    const own = String(pkg.name || '').replace(/^@[^/]+\//, '');
    const name = names.includes(own) ? own : names[0];
    if (name) declared = bin[name];
  }
  if (!declared) return 'none';
  let root, file;
  try {
    root = fs.realpathSync(dir);
    file = fs.realpathSync(path.resolve(dir, declared));
  } catch { return 'not_js missing'; }
  if (!file.startsWith(root + path.sep)) return 'unsafe';
  const rel = path.relative(root, file).split(path.sep).join('/');
  if (!SAFE_PATH.test(rel) || rel.split('/').includes('..')) return 'unsafe';
  if (!fs.statSync(file).isFile()) return 'not_js missing';
  const ext = path.extname(file).toLowerCase();
  if (JS_EXTENSIONS.has(ext)) return 'js ' + rel;
  if (ext !== '') return 'not_js extension';
  // No extension: JS only with a node shebang (#!/usr/bin/env node, #!/usr/bin/node...).
  const head = Buffer.alloc(256);
  const fd = fs.openSync(file, 'r');
  let n;
  try { n = fs.readSync(fd, head, 0, head.length, 0); } finally { fs.closeSync(fd); }
  const first = head.subarray(0, n).toString('utf8').split('\n')[0];
  return isNodeShebang(first) ? 'js ' + rel : 'not_js no_node_shebang';
}

let line;
try { line = pick(); } catch { line = 'not_js unreadable'; }
process.stdout.write(line + '\n');
