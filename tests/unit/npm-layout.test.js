'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const zlib = require('node:zlib');
const assert = require('node:assert/strict');
const { asyncTest, test } = require('../test-utils');

/** One tar member. `more`: { type, link, size, badSum, prefix, mode, magic }. */
function member(name, data = '', more = {}) {
  const body = Buffer.from(data), h = Buffer.alloc(512);
  h.write(name, 0, 100); h.write((more.mode ?? '0000644') + '\0', 100); h.write('0000000\0', 108); h.write('0000000\0', 116);
  h.write((more.size ?? body.length).toString(8).padStart(11, '0') + '\0', 124); h.write('00000000000\0', 136);
  h.fill(' ', 148, 156); h.write(more.type ?? '0', 156); if (more.link) h.write(more.link, 157, 100);
  h.write(more.magic ?? 'ustar\u000000', 257); if (more.prefix) h.write(more.prefix, 345, 155);
  h.write((h.reduce((a, b) => a + b, 0) + (more.badSum ? 1 : 0)).toString(8).padStart(6, '0') + '\0 ', 148);
  return Buffer.concat([h, body, Buffer.alloc((512 - body.length % 512) % 512)]);
}
const pax = (records, type = 'x') => {
  const text = Object.entries(records).map(([k, v]) => {
    let n = k.length + String(v).length + 3; n += String(n).length; if (String(n).length + k.length + String(v).length + 3 !== n) n++;
    return `${n} ${k}=${v}\n`;
  }).join('');
  return member('PaxHeader/x', text, { type });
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
  // Names that `tar` follows and npm does not, or the reverse.
  'a sparse name': [[decoy('package/package.json'), pax({ 'GNU.sparse.major': 0, 'GNU.sparse.minor': 1, 'GNU.sparse.name': 'package/x.txt', 'GNU.sparse.size': REAL.length, 'GNU.sparse.numblocks': 1, 'GNU.sparse.map': `0,${REAL.length}`, path: 'package/package.json' }), real('package/y')], REAL],
  'a global name': [[decoy('package/package.json'), pax({ path: 'package/x.txt' }, 'g'), real('package/package.json')], REAL],
  'a prefix with another version': [[decoy('package/package.json'), real('package/package.json', { prefix: 'y', magic: 'ustar\0xx' })], REAL],
  'a long name after a name record': [[decoy('package/package.json'), pax({ path: 'package/x.txt' }), member('L', 'package/package.json\0', { type: 'L' }), real('package/y')], REAL],
  'an old long name record': [[decoy('package/package.json'), member('N', 'package/package.json\0', { type: 'N' }), real('package/x.txt')], REAL],
  'a record inside a value': [[decoy('package/package.json'), pax({ comment: 'a\n29 path=package/package.json' }), real('package/x.txt')], REAL],
  'a dot-dot name is not installed': [[real('package/package.json'), decoy('package/a/../package.json')], REAL]
};

async function runNpmLayoutTests() {
  console.log('\n=== NPM ARCHIVE LAYOUT TESTS ===\n');
  const { extractArchiveDetailed, extractionFindings } = require('../../src/shared/download.js');
  const { extractInPool } = require('../../src/shared/extract-pool.js');
  const { extractAsNpm, extractBounded } = require('../../src/shared/npm-layout.js');
  const MB = 1024 * 1024;

  async function withFile(bytes, use) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-layout-')), out = path.join(dir, 'out'), file = path.join(dir, 'a.tgz');
    try {
      fs.mkdirSync(out);
      fs.writeFileSync(file, bytes);
      return await use(file, out);
    } finally { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5 }); }
  }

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
  await asyncTest('NPM LAYOUT: `tar` runs only for an archive that is not plain', async () => {
    const runs = parts => withFile(zlib.gzipSync(Buffer.concat([...parts, ZERO, ZERO])), (file, out) => {
      let n = 0;
      const r = extractAsNpm(file, out, given => { n++; assert.ok(Buffer.isBuffer(given.input)); return { dir: out, partial: false }; });
      return [n, r.partial, fs.readdirSync(r.dir).sort().join()];
    });
    assert.deepEqual(await runs([member('package/', '', { type: '5', mode: '0000755' }), real('package/package.json'), member('package/lib/a.js', 'x')]), [0, false, 'lib,package.json']);
    for (const extra of [member('package/../../up.js', 'x'), member('package/link', '', { type: '2', link: '/etc' }), member('README', 'x')]) {
      assert.deepEqual(await runs([real('package/package.json'), extra]), [1, false, 'package.json']);
    }
  });
  await asyncTest('NPM LAYOUT: a member that cannot be written makes the extraction partial, and the others are there', () =>
    inside([real('package/package.json'), member('package/a', 'x'), member('package/a/b.js', 'x'), code], r => {
      assert.equal(r.partial, true);
      assert.match(r.tarError, /member not written/);
      assert.deepEqual(fs.readdirSync(r.dir).sort(), ['a', 'index.js', 'package.json']);
    }));
  await asyncTest('NPM LAYOUT: what `tar` refuses is still reported', () =>
    inside([real('package/package.json'), member('package/../../up.js', 'x')], r => assert.deepEqual(extractionFindings(r).map(t => t.type), ['archive_hostile_member', 'archive_partial_extraction'])));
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
      const before = fs.readdirSync(out).length, limits = { memory: 100 };
      const large = extractAsNpm(path.join(out, '..', 'a.tgz'), out, () => ({ dir: null, partial: false }), limits);
      assert.equal(large.partial, false);
      assert.equal(manifest(large), REAL);
      assert.equal(fs.readdirSync(out).length, before + 1, 'the decompressed file is removed');
    }));
  // What follows the end of an archive: `tar` stops before it, a decompressor does not.
  const tail = [zlib.gzipSync(Buffer.concat([real('package/package.json'), ZERO, ZERO])), zlib.gzipSync(Buffer.alloc(8 * MB)), zlib.gzipSync(ZERO)];
  await asyncTest('NPM LAYOUT: data after the end of the archive is read up to the limit, then the extraction is partial', () =>
    withFile(Buffer.concat(tail), (file, out) => {
      for (const memory of [100, 64 * MB]) {
        const seen = [], total = 4 * MB;
        fs.rmSync(path.join(out, 'package'), { recursive: true, force: true });
        const r = extractAsNpm(file, out, () => extractArchiveDetailed(file, out), { memory, total, onFile: size => seen.push(size) });
        assert.equal(manifest(r), REAL);
        assert.equal(r.partial, true, 'never a complete extraction');
        assert.match(r.tarError, /more than 4194304 bytes/);
        assert.ok(seen.every(size => size <= total), `written: ${seen}`);
        assert.equal(seen.length, 1);
      }
      fs.rmSync(path.join(out, 'package'), { recursive: true, force: true });
      assert.equal(extractAsNpm(file, out, () => extractArchiveDetailed(file, out), {}).partial, false, 'below the limit, complete');
    }));
  await asyncTest('NPM LAYOUT: an archive whose files pass the limit is refused before `tar` writes them', () =>
    withFile(Buffer.concat([zlib.gzipSync(Buffer.concat([real('package/package.json'), member('package/big', '', { size: 8 * MB })])), zlib.gzipSync(Buffer.alloc(8 * MB)), zlib.gzipSync(Buffer.alloc(1024))]), (file, out) => {
      let ran = 0;
      assert.throws(() => extractAsNpm(file, out, () => { ran++; }, { total: 4 * MB }), /more than 4194304 bytes/);
      assert.equal(ran, 0);
      assert.deepEqual(fs.readdirSync(out), []);
    }));
  await asyncTest('NPM LAYOUT: an archive that cannot be decompressed is refused, and `tar` never gets it', () => {
    const bad = Buffer.concat([tail[0], tail[1]]);
    bad[bad.length - 6] ^= 1; // checksum of the last part: a command-line gzip has already written the rest
    return withFile(bad, (file, out) => {
      for (const memory of [100, 64 * MB]) assert.throws(() => extractAsNpm(file, out, () => assert.fail('tar ran'), { memory }), /archive not read/);
      assert.deepEqual(fs.readdirSync(out), []);
    });
  });
  // An archive that stops too early, at every byte. Four files, the last one named by a record; `starts`: where each member begins.
  const cutParts = [real('package/package.json'), member('package/a.js', 'a'.repeat(600)), code, Buffer.concat([pax({ path: 'package/last.js' }), member('package/short', 'last')])];
  const starts = cutParts.map((_, i) => Buffer.concat(cutParts.slice(0, i)).length), body = Buffer.concat(cutParts), uncut = Buffer.concat([body, ZERO, ZERO]);
  const FILES = ['package.json', 'a.js', 'index.js', 'last.js'];
  const everyCut = async (extract, expected) => {
    for (let k = 1; k <= uncut.length; k++) {
      if (k % 512 > 2 && k % 512 < 510 && k % 61) continue; // every byte around each block, one in 61 elsewhere
      const whole = expected(k);
      await withFile(zlib.gzipSync(uncut.subarray(0, k)), (file, out) => {
        assert.equal(extract(file, out).partial, !whole, `cut at ${k}`);
      });
    }
  };
  const noTar = (file, out) => () => ({ dir: out, partial: false }); // `tar` alone may see nothing wrong
  await asyncTest('NPM LAYOUT: an archive cut anywhere is partial, unless npm installs the same whole files', () =>
    // Between two members npm has all it was given: the placeholders that npm publishes (0.0.0-stage) end there.
    everyCut((file, out) => extractAsNpm(file, out, noTar(file, out)), k => starts.slice(1).includes(k) || k >= body.length));
  await asyncTest('BOUNDED: an archive cut anywhere is partial', () =>
    everyCut((file, out) => extractBounded(file, out, noTar(file, out)), k => k >= body.length + 512));
  for (const name of ['extractAsNpm', 'extractBounded']) await asyncTest(`NPM LAYOUT: compressed data cut anywhere is never a complete extraction (${name})`, async () => {
    const extract = { extractAsNpm, extractBounded }[name], gz = zlib.gzipSync(uncut);
    // Most of these reads are a process: the ten last bytes (the trailer), and one byte in 25 before them.
    for (let k = 1; k <= gz.length; k++) if (k > gz.length - 10 || k % 25 === 0) await withFile(gz.subarray(0, k), (file, out) => {
      for (const memory of k % 25 ? [64 * MB] : [64 * MB, 10]) {
        const dir = fs.mkdtempSync(path.join(out, 'd-'));
        assert.equal(extract(file, dir, noTar(file, dir), { memory }).partial, k < gz.length, `cut at ${k}, memory ${memory}`);
      }
    });
  });
  await asyncTest('NPM LAYOUT: what comes before the cut is read, up to the last byte', () => {
    const cut = starts[1] + 512 + 300, noise = require('node:crypto').randomBytes(3 * MB), large = zlib.gzipSync(Buffer.concat([...cutParts, member('package/noise', noise), ZERO, ZERO]));
    return withFile(zlib.gzipSync(uncut.subarray(0, cut)), (file, out) => {
      const r = extractAsNpm(file, out, noTar(file, out));
      assert.deepEqual([manifest(r), fs.readFileSync(path.join(r.dir, 'a.js'), 'utf8'), r.partial], [REAL, 'a'.repeat(300), true]);
      // The last bytes of a cut archive are read as its size: here they give one that fits in memory, for both ways to read.
      let end = 2 * MB;
      while (large.readUInt32LE(end - 4) > 64 * MB) end--;
      fs.writeFileSync(file, large.subarray(0, end));
      const sizes = [10, 64 * MB].map(memory => {
        const part = extractAsNpm(file, out, noTar(file, out), { memory });
        assert.deepEqual([part.partial, FILES.every(f => fs.existsSync(path.join(part.dir, f)))], [true, true]);
        return fs.statSync(path.join(part.dir, 'noise')).size;
      });
      assert.ok(sizes[0] > 2 * MB - 64 * 1024 && sizes[0] === sizes[1], `read: ${sizes}`);
    });
  });
  await asyncTest('NPM LAYOUT: a cut archive gives an incomplete scan, for npm and for the others', async () => {
    const gz = zlib.gzipSync(uncut), cases = { header: zlib.gzipSync(uncut.subarray(0, starts[2] + 100)), padding: zlib.gzipSync(uncut.subarray(0, starts[3] - 100)), gzip: gz.subarray(0, gz.length - 4) };
    for (const [k, bytes] of Object.entries(cases)) for (const ecosystem of ['npm', 'pypi']) await withFile(bytes, (file, out) => {
      const r = extractArchiveDetailed(file, out, { ecosystem });
      assert.equal(manifest(r), REAL);
      assert.deepEqual(extractionFindings(r).map(t => t.type), ['archive_partial_extraction'], `${k}, ${ecosystem}`);
    });
  });
  // The other ecosystems (PyPI): the files `tar` extracts, under the same limit.
  const tarOnly = (file, out, limits) => {
    const dir = fs.mkdtempSync(path.join(out, 'x-'));
    return extractBounded(file, dir, given => {
      const from = given.input ? { input: given.input } : { stdio: [given.stdin, 'pipe', 'pipe'] };
      require('node:child_process').spawnSync('tar', ['xf', '-'], { cwd: dir, ...from });
      return { dir: path.join(dir, 'package'), partial: false };
    }, limits);
  };
  await asyncTest('BOUNDED: data after the end of the archive is read up to the limit, then the extraction is partial', () =>
    withFile(Buffer.concat(tail), (file, out) => {
      for (const memory of [100, 64 * MB]) {
        const seen = [], r = tarOnly(file, out, { memory, total: 4 * MB, onFile: size => seen.push(size) });
        assert.equal(manifest(r), REAL);
        assert.deepEqual([r.partial, seen], [true, [4 * MB]]);
        assert.match(r.tarError, /more than 4194304 bytes/);
      }
      assert.equal(tarOnly(file, out, {}).partial, false, 'below the limit, complete');
      assert.equal(tarOnly(file, out, { memory: 100 }).partial, false, 'the same from a file');
    }));
  await asyncTest('BOUNDED: data after the end of the archive, below the limit, leaves the extraction complete', () =>
    withFile(Buffer.concat(tail), (file, out) => {
      const r = extractArchiveDetailed(file, out); // `tar` stops at the end and closes its input
      assert.deepEqual([manifest(r), r.partial, r.tarError], [REAL, false, undefined]);
    }));
  await asyncTest('BOUNDED: an archive whose files pass the limit is refused before `tar` writes them', () =>
    withFile(Buffer.concat([zlib.gzipSync(Buffer.concat([real('package/package.json'), member('package/big', '', { size: 8 * MB })])), zlib.gzipSync(Buffer.alloc(8 * MB)), zlib.gzipSync(Buffer.alloc(1024))]), (file, out) => {
      assert.throws(() => extractBounded(file, out, () => assert.fail('tar ran'), { total: 4 * MB }), /more than 4194304 bytes/);
      assert.deepEqual(fs.readdirSync(out), []);
    }));
  await asyncTest('BOUNDED: a damaged archive is read as far as it goes, as pip does, and is partial', () => {
    const bad = Buffer.concat([tail[0]]);
    bad[bad.length - 6] ^= 1;
    return withFile(bad, (file, out) => {
      const r = extractArchiveDetailed(file, out);
      assert.equal(manifest(r), REAL);
      assert.equal(r.partial, true);
      assert.throws(() => extractArchiveDetailed(file, out, { ecosystem: 'npm' }), /archive not read/, 'npm refuses it');
    });
  });
  await asyncTest('BOUNDED: every extraction of a .tar.gz goes through a limit', async () => {
    const seen = [];
    await withFile(Buffer.concat(tail), (file, out) => {
      const layout = require('../../src/shared/npm-layout.js'), saved = { ...layout };
      try {
        for (const name of ['extractAsNpm', 'extractBounded']) layout[name] = (...args) => { seen.push(name); return saved[name](...args); };
        const { extractArchive, extractTarGz } = require('../../src/shared/download.js');
        extractArchive(file, out);
        extractTarGz(file, fs.mkdtempSync(path.join(out, 'y-')));
      } finally { Object.assign(layout, saved); }
    });
    assert.deepEqual(seen, ['extractBounded', 'extractAsNpm']);
  });
  await asyncTest('BOUNDED: a zip cannot write more than it declares', () => {
    const AdmZip = require('adm-zip'), zip = new AdmZip();
    zip.addFile('x/setup.py', Buffer.alloc(MB));
    const bytes = zip.toBuffer(), entry = bytes.indexOf(Buffer.from('PK\x01\x02', 'latin1'));
    for (const at of [22, entry + 24]) bytes.writeUInt32LE(10, at); // declared size, in both headers
    return withFile(bytes, (file, out) => {
      assert.throws(() => extractArchiveDetailed(file, out, { format: 'zip' }));
      assert.deepEqual(fs.readdirSync(out, { recursive: true }).filter(f => f.endsWith('.py')), []);
    });
  });
  for (const name of ['extractAsNpm', 'extractBounded']) await asyncTest(`NPM LAYOUT: extractions at the same time each stay under the limit (${name})`, async () => {
    const { Worker } = require('node:worker_threads');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-layout-')), file = path.join(dir, 'a.tgz');
    try {
      fs.writeFileSync(file, Buffer.concat(tail));
      const run = i => new Promise((resolve, reject) => {
        const out = path.join(dir, `out${i}`); fs.mkdirSync(out);
        new Worker(`const { workerData: d, parentPort } = require('node:worker_threads'); const sizes = [];
          const r = require(d.code).${name}(d.file, d.out, () => ({ dir: d.out, partial: false }), { memory: 100, total: ${4 * MB}, onFile: n => sizes.push(n) });
          parentPort.postMessage({ partial: r.partial, sizes });`,
        { eval: true, workerData: { code: require.resolve('../../src/shared/npm-layout.js'), file, out } }).once('message', m => resolve({ ...m, left: fs.readdirSync(out) })).once('error', reject);
      });
      for (const r of await Promise.all([0, 1, 2, 3].map(run))) assert.deepEqual(r, { partial: true, sizes: [4 * MB], left: name === 'extractAsNpm' ? ['package'] : [] });
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
  await asyncTest('NPM LAYOUT: a file larger than one read is written whole, from memory and from a file', () => {
    const big = Buffer.alloc(5 * MB / 2, 'abcdefg');
    return withFile(zlib.gzipSync(Buffer.concat([real('package/package.json'), member('package/big', big), code, ZERO, ZERO])), (file, out) => {
      for (const memory of [100, 64 * MB]) {
        const r = extractAsNpm(file, out, () => assert.fail('plain'), { memory });
        assert.equal(r.partial, false);
        assert.ok(fs.readFileSync(path.join(r.dir, 'big')).equals(big) && fs.existsSync(path.join(r.dir, 'index.js')));
        fs.rmSync(r.dir, { recursive: true });
      }
    });
  });
  for (const name of ['extractAsNpm', 'extractBounded']) await asyncTest(`NPM LAYOUT: nothing is left when the process is killed while it decompresses (${name})`, async () => {
    const { spawn } = require('node:child_process');
    await withFile(Buffer.concat([tail[0], ...Array(8).fill(zlib.gzipSync(Buffer.alloc(64 * MB)))]), async (file, out) => {
      const child = spawn(process.execPath, ['-e', `require(process.argv[1]).${name}(process.argv[2], process.argv[3], () => ({}), { onStart: () => require('node:fs').writeSync(1, 'started') });`,
      require.resolve('../../src/shared/npm-layout.js'), file, out], { stdio: ['ignore', 'pipe', 'inherit'] });
      const closed = new Promise(resolve => { child.once('exit', (code, signal) => resolve({ code, signal })); });
      await new Promise((resolve, reject) => { child.stdout.once('data', resolve); child.once('error', reject); });
      child.kill('SIGKILL');
      assert.notEqual((await closed).code, 0);
      assert.deepEqual(fs.readdirSync(out), []);
    });
  });
  await asyncTest('NPM LAYOUT: the extraction pool of the monitor gives the same view', () =>
    inside(CASES['two directories, the last one wins'][0], r => assert.equal(manifest(r), REAL), { ecosystem: 'npm', detailed: true }, extractInPool));
  test('NPM LAYOUT: a pax record is well formed', () => assert.match(pax({ path: 'z/package.json' }).subarray(512).toString(), /^23 path=z\/package\.json\n/));
}

module.exports = { runNpmLayoutTests, CASES, ZERO };
if (require.main === module) runNpmLayoutTests().then(() => { process.exit(require('../test-utils').getCounters().failed ? 1 : 0); });
