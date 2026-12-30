'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const assert = require('node:assert/strict');
const acorn = require('acorn');
const walk = require('acorn-walk');
const { asyncTest, test } = require('../test-utils');

const BOM = '\uFEFF';
const HOOK = { name: 'manifest-fixture', version: '1.0.0', main: 'index.js', scripts: { postinstall: 'node setup.js' } };
const SETUP = "const cp = require('child_process');\ncp.exec(process.env.SETUP_COMMAND);\n";

async function runPackageManifestTests() {
  console.log('\n=== PACKAGE MANIFEST TESTS ===\n');
  const { parseManifest, readManifestFile } = require('../../src/shared/package-manifest.js');
  const { run } = require('../../src/index.js');

  async function scan(manifest, files = {}, at = 'package.json') {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-manifest-'));
    try {
      if (manifest !== null) fs.writeFileSync(path.join(dir, at), manifest);
      for (const [f, text] of Object.entries(files)) fs.writeFileSync(path.join(dir, f), text);
      const r = await run(dir, { _capture: true });
      return { types: r.threats.map(t => t.type + ':' + t.severity).sort(), score: r.summary.riskScore, status: r.summary.analysisStatus,
        why: r.analysis.incomplete.filter(e => e.component === 'packageJson').map(e => e.reason) };
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  }

  test('MANIFEST: one byte order mark is skipped, as npm does, and nothing else', () => {
    assert.deepEqual(parseManifest(BOM + '{"a":1}'), { a: 1 });
    assert.deepEqual(parseManifest(Buffer.from('\n {"a":1}\n')), { a: 1 });
    for (const bad of [BOM + BOM + '{}', '// x\n{}', '{"a":1,}', '{}\0', '', '\uFFFD{}']) assert.throws(() => parseManifest(bad), SyntaxError, JSON.stringify(bad));
  });
  test('MANIFEST: a value that is not an object is refused', () => {
    for (const bad of ['[]', 'null', '"x"', '1']) assert.throws(() => parseManifest(bad), /not an object/, bad);
  });
  test('MANIFEST: the file reader gives the manifest or throws', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-manifest-')), file = path.join(dir, 'package.json');
    try {
      assert.throws(() => readManifestFile(file), { code: 'ENOENT' });
      fs.writeFileSync(file, BOM + JSON.stringify(HOOK));
      assert.deepEqual(readManifestFile(file), HOOK);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });

  await asyncTest('MANIFEST: the scan of a package is the same with and without a byte order mark', async () => {
    const files = { 'setup.js': SETUP, 'index.js': 'module.exports = 1;\n' }, text = JSON.stringify(HOOK);
    const plain = await scan(text, files), marked = await scan(BOM + text, files);
    assert.ok(plain.types.some(t => t.startsWith('lifecycle_script')), JSON.stringify(plain));
    assert.deepEqual(marked, plain);
  });
  await asyncTest('MANIFEST: a package.json that cannot be read makes the scan incomplete, with the reason', async () => {
    for (const [bad, reason] of [['{', 'invalid-json'], [BOM + BOM + '{}', 'invalid-json'], ['', 'invalid-json'], ['[]', 'not-an-object']]) {
      const r = await scan(bad, { 'index.js': 'module.exports = 1;\n' });
      assert.deepEqual([r.status, r.why], ['INCONCLUSIVE', [reason]], JSON.stringify([bad, r]));
    }
  });
  await asyncTest('MANIFEST: a package.json that is not a file makes the scan incomplete', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-manifest-'));
    try {
      fs.mkdirSync(path.join(dir, 'package.json'));
      const r = await run(dir, { _capture: true });
      assert.deepEqual(r.analysis.incomplete.filter(e => e.component === 'packageJson').map(e => e.reason), ['unreadable']);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
  await asyncTest('MANIFEST: a readable package.json, or a project without one, changes nothing', async () => {
    assert.deepEqual((await scan('{"name":"x","version":"1.0.0"}')).why, []);
    assert.deepEqual((await scan(null, { 'setup.py': 'print(1)\n' })).why, []);
  });
  test('MANIFEST: the ledger of the monitor says that package.json was not read', () => {
    const { checksNotDone } = require('../../src/monitor/scan-document.js');
    const kept = new Set(), document = { skip: c => kept.add(c), notDone: () => [...kept] };
    assert.deepEqual(checksNotDone(document, { analysis: { incomplete: [{ component: 'packageJson', reason: 'invalid-json' }] } }), ['package_json:invalid-json']);
  });

  // Two checks that every analysed package.json goes through package-manifest.js: one on the code, one on real reads.
  test('MANIFEST: no other code parses a package.json by itself', () => {
    const root = path.join(__dirname, '..', '..');
    const files = ['src', 'bin'].flatMap(d => fs.readdirSync(path.join(root, d), { recursive: true }).filter(f => /\.[cm]?js$/.test(f)).map(f => path.join(d, f)));
    const found = files.flatMap(f => directReaders(fs.readFileSync(path.join(root, f), 'utf8')).map(call => `${f.replace(/\\/g, '/')} ${call}`));
    assert.ok(files.length > 200, String(files.length));
    assert.deepEqual(found.filter(f => !OTHER_JSON.has(f)), [], 'use readManifestFile or parseManifest; if this is not the package.json of an analysed package, add it to OTHER_JSON');
    assert.deepEqual([...OTHER_JSON.keys()].filter(f => !found.includes(f)), [], 'no longer in the code: remove it from OTHER_JSON');
  });
  test('MANIFEST: the check on the code sees the usual ways to parse a package.json', () => {
    for (const code of ["function f(d) { const file = d + '/package.json'; return JSON.parse(fs.readFileSync(file)); }", 'const f = pkgText => JSON.parse(pkgText);',
      'const f = d => read(d).then(JSON.parse);', 'const { parse } = JSON;', "const p = JSON['parse'](x);", "const f = d => require(path.join(d, 'package.json'));"]) assert.equal(directReaders(code).length, 1, code);
    for (const code of ['JSON.parse(line);', "const v = require('../../package.json').version;", 'JSON.stringify(pkg);']) assert.deepEqual(directReaders(code), [], code);
  });
  await asyncTest('MANIFEST: during a scan, a quick scan and the checks of the monitor, only this reader parses the package.json', async () => {
    const { quickScan } = require('../../src/monitor/quick-scan.js'), { verifyManifest } = require('../../src/monitor/artifact-identity.js');
    const { readManifest } = require('../../src/monitor/release-change.js');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-manifest-')), original = JSON.parse, readers = [];
    const nested = path.join(dir, 'node_modules', 'manifest-probe-nested');
    try {
      fs.mkdirSync(nested, { recursive: true });
      const manifest = { ...HOOK, name: 'manifest-probe', dependencies: { 'manifest-probe-nested': '1.0.0' }, workspaces: ['a'], bin: { x: 'index.js' } };
      fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify(manifest));
      fs.writeFileSync(path.join(nested, 'package.json'), JSON.stringify({ ...HOOK, name: 'manifest-probe-nested' }));
      for (const d of [dir, nested]) { fs.writeFileSync(path.join(d, 'setup.js'), SETUP); fs.writeFileSync(path.join(d, 'index.js'), 'module.exports = 1;\n'); }
      JSON.parse = function (text, ...rest) {
        if (/^\s*\{"name":"manifest-probe/.test(String(text))) readers.push(new Error().stack.split('\n')[2]);
        return original.call(this, text, ...rest);
      };
      await run(dir, { _capture: true });
      const scan = readers.length;
      await quickScan(dir);
      const quick = readers.length;
      verifyManifest(dir, 'npm', 'manifest-probe', '1.0.0');
      readManifest(dir);
      assert.ok(scan > 3 && quick > scan && readers.length === quick + 2, JSON.stringify([scan, quick, readers.length]));
    } finally { JSON.parse = original; fs.rmSync(dir, { recursive: true, force: true }); }
    assert.deepEqual(readers.filter(line => !line.includes('package-manifest.js')), []);
  });
}

// JSON that is not the package.json of an analysed package.
const OWN = "JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', 'package.json'), 'utf8'))";
const OTHER_JSON = new Map([
  [`src/commands/hooks-init.js ${OWN}`, 'our own version'],
  [`src/output/cyclonedx.js ${OWN}`, 'our own version'],
  [`src/output/sarif.js ${OWN}`, 'our own version'],
  ["src/commands/evaluate.js JSON.parse(fs.readFileSync(lf, 'utf8'))", 'labels of the corpus'],
  ["src/commands/evaluate.js JSON.parse(fs.readFileSync(sc, 'utf8'))", 'sidecar of an archive'],
  ["src/ioc/bootstrap.js JSON.parse(fs.readFileSync(P.homeManifest, 'utf8'))", 'manifest of the IOC database'],
  ["src/ioc/ioc-db-signature.js JSON.parse(manifestBytes.toString('utf8'))", 'manifest of the IOC database'],
  ["src/scanner/monorepo.js JSON.parse(fs.readFileSync(filePath, 'utf8'))", 'lerna.json; package.json takes the other branch'],
  ['src/scanner/trusted-dep-diff.js JSON.parse(body)', 'answer of the registry'],
  ['src/scanner/trusted-dep-diff.js JSON.parse(depBody)', 'answer of the registry'],
  ["src/shared/package-manifest.js JSON.parse(String(text).replace(/^\\uFEFF/, ''))", 'the reader itself']
]);

/** Calls that may parse a package.json: named so in the function or in the argument, or `parse` passed around. */
function directReaders(code) {
  const tree = acorn.parse(code, { ecmaVersion: 'latest', allowHashBang: true, allowReturnOutsideFunction: true }), found = [];
  const source = n => code.slice(n.start, n.end).replace(/\s+/g, ' ');
  walk.ancestor(tree, {
    Identifier(node, _state, ancestors) {
      if (node.name === 'JSON' && ancestors.at(-2)?.type !== 'MemberExpression') found.push(source(ancestors.at(-2)));
    },
    MemberExpression(node, _state, ancestors) {
      if (source(node.object) !== 'JSON' || (node.property.name ?? node.property.value) !== 'parse') return;
      const call = ancestors.at(-2), around = ancestors.find(n => /Function/.test(n.type)) || node;
      if (call.type !== 'CallExpression' || call.callee !== node || node.computed || /package\.json/.test(source(around)) || /pkg|package|manifest/i.test(source(call))) found.push(source(call));
    },
    CallExpression(node) {
      if (node.callee.name === 'require' && node.arguments[0]?.type !== 'Literal' && /package\.json/.test(source(node))) found.push(source(node));
    }
  });
  return found;
}

module.exports = { runPackageManifestTests };
if (require.main === module) runPackageManifestTests().then(() => { process.exitCode = require('../test-utils').getCounters().failed ? 1 : 0; });
