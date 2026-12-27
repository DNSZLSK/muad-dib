'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const zlib = require('node:zlib');
const assert = require('node:assert/strict');
const { asyncTest, test } = require('../test-utils');

/** One tar member. `more`: { type, link, size, badSum, prefix, mode }. */
function member(name, data = '', more = {}) {
  const body = Buffer.from(data), h = Buffer.alloc(512);
  h.write(name, 0, 100); h.write((more.mode ?? '0000644') + '\0', 100); h.write('0000000\0', 108); h.write('0000000\0', 116);
  h.write((more.size ?? body.length).toString(8).padStart(11, '0') + '\0', 124); h.write('00000000000\0', 136);
  h.fill(' ', 148, 156); h.write(more.type ?? '0', 156); if (more.link) h.write(more.link, 157, 100);
  h.write('ustar\u000000', 257); if (more.prefix) h.write(more.prefix, 345, 155);
  h.write((h.reduce((a, b) => a + b, 0) + (more.badSum ? 1 : 0)).toString(8).padStart(6, '0') + '\0 ', 148);
  return Buffer.concat([h, body, Buffer.alloc((512 - body.length % 512) % 512)]);
}
const pax = records => {
  const text = Object.entries(records).map(([k, v]) => {
    let n = k.length + String(v).length + 3; n += String(n).length; if (String(n).length + k.length + String(v).length + 3 !== n) n++;
    return `${n} ${k}=${v}\n`;
  }).join('');
  return member('PaxHeader/x', text, { type: 'x' });
};
const ZERO = Buffer.alloc(512);
const REAL = '{"name":"x","version":"1.0.0","scripts":{"postinstall":"node real.js"}}', DECOY = '{"name":"x","version":"1.0.0"}';
const real = (name, more) => member(name, REAL, more), decoy = (name, more) => member(name, DECOY, more), code = member('package/index.js', 'module.exports = 1;\n');

// What npm 11 installs as package.json for each archive (checked with real installs).
const CASES = {
  'one directory': [[real('package/package.json'), code], REAL],
  'another directory name': [[real('x/package.json')], REAL],
  'two directories, the last one wins': [[decoy('package/package.json'), code, real('other/package.json')], REAL],
  'two directories, the decoy is last': [[real('other/package.json'), decoy('package/package.json')], DECOY],
  'a file beside the directory is not installed': [[real('x/package.json'), decoy('package.json')], REAL],
  'a dot counts as a directory': [[decoy('package/package.json'), real('./package.json')], REAL],
  'a dot before the directory moves the file': [[real('package/package.json'), decoy('./package/package.json')], REAL],
  'an absolute name': [[decoy('package/package.json'), real('/package.json')], REAL],
  'an empty segment': [[decoy('package/package.json'), real('package//package.json')], REAL],
  'a symbolic link is not installed': [[real('package/package.json'), decoy('package/other.json'), member('package/package.json', '', { type: '2', link: 'other.json' })], REAL],
  'a hard link is not installed': [[real('package/package.json'), decoy('package/other.json'), member('package/package.json', '', { type: '1', link: 'package/other.json' })], REAL],
  'an unknown type is not installed': [[real('package/package.json'), decoy('package/package.json', { type: 'Z' })], REAL],
  'a long name record': [[decoy('package/package.json'), pax({ path: 'z/package.json' }), real('package/ignored.json')], REAL],
  'a prefix': [[decoy('package/package.json'), real('package.json', { prefix: 'y' })], REAL],
  'one zero block is not the end': [[decoy('package/package.json'), ZERO, real('package/package.json')], REAL],
  'two zero blocks are the end': [[real('package/package.json'), ZERO, ZERO, decoy('package/package.json')], REAL],
  'a dot-dot name is not installed': [[real('package/package.json'), decoy('package/a/../package.json')], REAL]
};

async function runNpmLayoutTests() {
  console.log('\n=== NPM ARCHIVE LAYOUT TESTS ===\n');
  const { extractArchiveDetailed, extractionFindings } = require('../../src/shared/download.js');
  const { extractInPool } = require('../../src/shared/extract-pool.js');

  async function inside(parts, use, options = { ecosystem: 'npm' }, extract = extractArchiveDetailed) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-layout-')), out = path.join(dir, 'out'), file = path.join(dir, 'a.tgz');
    try {
      fs.mkdirSync(out);
      fs.writeFileSync(file, zlib.gzipSync(Buffer.concat([...parts, ZERO, ZERO])));
      return use(await extract(file, out, options), out);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  }
  const manifest = r => fs.readFileSync(path.join(r.dir, 'package.json'), 'utf8');

  for (const [title, [parts, expected]] of Object.entries(CASES)) {
    await asyncTest('NPM LAYOUT: ' + title, () => inside(parts, r => assert.equal(manifest(r), expected)));
  }
  await asyncTest('NPM LAYOUT: the files of every directory are there, and only what npm installs', () =>
    inside([decoy('package/package.json'), code, member('other/lib/evil.js', 'evil'), member('README', 'x'), member('package/../../up.js', 'x')], (r, out) => {
      assert.equal(fs.readFileSync(path.join(r.dir, 'lib', 'evil.js'), 'utf8'), 'evil');
      assert.deepEqual(fs.readdirSync(r.dir).sort(), ['index.js', 'lib', 'package.json']);
      assert.ok(r.dir.startsWith(out) && !fs.existsSync(path.join(out, '..', 'up.js')));
    }));
  await asyncTest('NPM LAYOUT: a plain archive is extracted as before', () =>
    inside([real('package/package.json'), code], (r, out) => assert.deepEqual(r, { dir: path.join(out, 'package'), partial: false })));
  await asyncTest('NPM LAYOUT: other ecosystems are extracted as before', () =>
    inside([decoy('package/package.json'), real('other/package.json')], (r, out) => assert.deepEqual(r, { dir: path.join(out, 'package'), partial: false }), {}));
  await asyncTest('NPM LAYOUT: an archive that cannot be followed is a partial extraction, never a complete one', async () => {
    for (const parts of [[real('package/package.json'), decoy('package/package.json', { badSum: true })], [pax({ size: 9 }).fill('9', 512, 514), real('package/package.json')], [real('package/package.json'), member('package/b.js', 'x', { size: 9000 })]]) {
      let types;
      try { types = await inside(parts, r => extractionFindings(r).map(t => t.type)); } catch { continue; }
      assert.ok(types.includes('archive_partial_extraction'), JSON.stringify(types));
    }
  });
  await asyncTest('NPM LAYOUT: a name that npm reads differently on Windows is reported', async () => {
    for (const name of ['package\\package.json', 'package/lib\\setup.js', 'package/Package.JSON']) {
      const types = await inside([decoy('package/package.json'), real(name)], r => extractionFindings(r).map(t => t.type));
      assert.ok(types.includes('archive_partial_extraction'), JSON.stringify([name, types]));
    }
    assert.deepEqual(await inside([decoy('package/package.json'), member('package/lib/Package.json', '{}')], extractionFindings), []);
  });
  await asyncTest('NPM LAYOUT: a file or directory without read permission is readable, as npm makes it', async () => {
    for (const parts of [[real('package/package.json'), member('package/a.js', 'evil', { mode: '0000000' })],
      [real('package/package.json'), member('package/lib/', '', { type: '5', mode: '0000000' }), member('package/lib/a.js', 'evil')]]) {
      await inside(parts, (r, out) => {
        try {
          const file = fs.readdirSync(r.dir, { recursive: true }).find(f => f.endsWith('a.js'));
          assert.ok(file && fs.readFileSync(path.join(r.dir, file), 'utf8') === 'evil');
        } finally { for (const p of ['package/lib', 'package/a.js']) try { fs.chmodSync(path.join(out, p), 0o755); } catch { /* not in this archive */ } }
      });
    }
  });
  await asyncTest('NPM LAYOUT: a dot before every name leaves the directory in place, as npm does', () =>
    inside([real('./package/package.json')], r => assert.deepEqual(fs.readdirSync(r.dir, { recursive: true }).map(f => f.replace(/\\/g, '/')).sort(), ['package', 'package/package.json'])));
  test('NPM LAYOUT: the reader itself says what it could not follow', () => {
    const { readMembers } = require('../../src/shared/npm-layout.js');
    const problem = parts => {
      const all = Buffer.concat(parts);
      return readMembers({ length: all.length, read: (off, size) => all.subarray(off, off + size) }).problem;
    };
    assert.equal(problem([real('package/package.json'), ZERO, ZERO]), null);
    assert.equal(problem([real('package/package.json'), decoy('package/package.json', { badSum: true })]), 'invalid header');
    assert.equal(problem([real('package/package.json'), member('package/b.js', 'x', { size: 9000 })]), 'truncated archive');
    assert.equal(problem([member('package/b.js', '', { type: '2' })]), 'invalid member');
  });
  await asyncTest('NPM LAYOUT: an archive too large for memory is read from a file, with the same result', () =>
    inside(CASES['two directories, the last one wins'][0], (r, out) => {
      const { npmLayout } = require('../../src/shared/npm-layout.js');
      const small = npmLayout(path.join(out, '..', 'a.tgz'), out, 100), before = fs.readdirSync(out).length;
      assert.equal(small.problem, null);
      assert.equal(manifest(small), REAL);
      npmLayout(path.join(out, '..', 'a.tgz'), out, 100);
      assert.equal(fs.readdirSync(out).length, before + 1, 'the decompressed file is removed');
    }));
  await asyncTest('NPM LAYOUT: the extraction pool of the monitor gives the same view', () =>
    inside(CASES['two directories, the last one wins'][0], r => assert.equal(manifest(r), REAL), { ecosystem: 'npm', detailed: true }, extractInPool));
  test('NPM LAYOUT: a pax record is well formed', () => assert.match(pax({ path: 'z/package.json' }).subarray(512).toString(), /^23 path=z\/package\.json\n/));
}

module.exports = { runNpmLayoutTests, CASES, ZERO };
if (require.main === module) runNpmLayoutTests().then(() => { process.exit(require('../test-utils').getCounters().failed ? 1 : 0); });
