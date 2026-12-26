'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const assert = require('node:assert/strict');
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
}

module.exports = { runPackageManifestTests };
if (require.main === module) runPackageManifestTests().then(() => { process.exitCode = require('../test-utils').getCounters().failed ? 1 : 0; });
