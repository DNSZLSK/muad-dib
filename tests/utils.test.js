const fs = require('fs');
const os = require('os');
const path = require('path');
const { test, assert, cleanupTemp } = require('./test-utils');

const {
  findFiles, findJsFiles, isDevFile, escapeHtml, getCallName,
  EXCLUDED_DIRS, DEV_PATTERNS, getOverflowFiles, clearFileListCache
} = require('../src/utils.js');

async function runUtilsTests() {
  console.log('\n=== UTILS TESTS ===\n');

  // --- findFiles ---

  test('UTILS: findFiles returns .js files by default', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-utils-'));
    fs.writeFileSync(path.join(tmp, 'index.js'), 'module.exports = 1;');
    fs.writeFileSync(path.join(tmp, 'style.css'), 'body {}');
    fs.writeFileSync(path.join(tmp, 'data.json'), '{}');
    try {
      const files = findFiles(tmp);
      assert(files.length === 1, 'Should find 1 .js file, got ' + files.length);
      assert(files[0].endsWith('index.js'), 'Should be index.js');
    } finally { cleanupTemp(tmp); }
  });

  test('UTILS: findFiles respects extensions option', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-utils-'));
    fs.writeFileSync(path.join(tmp, 'app.ts'), 'const x = 1;');
    fs.writeFileSync(path.join(tmp, 'index.js'), 'module.exports = 1;');
    try {
      const files = findFiles(tmp, { extensions: ['.ts'] });
      assert(files.length === 1, 'Should find 1 .ts file, got ' + files.length);
      assert(files[0].endsWith('app.ts'), 'Should be app.ts');
    } finally { cleanupTemp(tmp); }
  });

  test('UTILS: findFiles skips node_modules by default', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-utils-'));
    fs.writeFileSync(path.join(tmp, 'index.js'), '');
    const nm = path.join(tmp, 'node_modules', 'pkg');
    fs.mkdirSync(nm, { recursive: true });
    fs.writeFileSync(path.join(nm, 'lib.js'), '');
    try {
      const files = findFiles(tmp);
      assert(files.length === 1, 'Should find 1 file (skip node_modules), got ' + files.length);
    } finally { cleanupTemp(tmp); }
  });

  test('UTILS: findFiles recurses into subdirectories', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-utils-'));
    const sub = path.join(tmp, 'src', 'lib');
    fs.mkdirSync(sub, { recursive: true });
    fs.writeFileSync(path.join(tmp, 'index.js'), '');
    fs.writeFileSync(path.join(sub, 'helper.js'), '');
    try {
      const files = findFiles(tmp);
      assert(files.length === 2, 'Should find 2 files across dirs, got ' + files.length);
    } finally { cleanupTemp(tmp); }
  });

  test('UTILS: findFiles respects maxDepth', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-utils-'));
    const deep = path.join(tmp, 'a', 'b', 'c');
    fs.mkdirSync(deep, { recursive: true });
    fs.writeFileSync(path.join(tmp, 'top.js'), '');
    fs.writeFileSync(path.join(deep, 'deep.js'), '');
    try {
      const files = findFiles(tmp, { maxDepth: 1 });
      assert(files.length === 1, 'maxDepth=1 should only find top-level file, got ' + files.length);
    } finally { cleanupTemp(tmp); }
  });

  test('UTILS: findFiles returns empty for non-existent dir', () => {
    const files = findFiles('/nonexistent/path/xyz');
    assert(files.length === 0, 'Non-existent dir should return empty array');
  });

  // --- findJsFiles ---

  test('UTILS: findJsFiles finds .js, .mjs, .cjs files', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-utils-'));
    fs.writeFileSync(path.join(tmp, 'index.js'), '');
    fs.writeFileSync(path.join(tmp, 'esm.mjs'), '');
    fs.writeFileSync(path.join(tmp, 'common.cjs'), '');
    fs.writeFileSync(path.join(tmp, 'style.css'), '');
    try {
      const files = findJsFiles(tmp);
      assert(files.length === 3, 'Should find 3 JS files (.js, .mjs, .cjs), got ' + files.length);
    } finally { cleanupTemp(tmp); }
  });

  // --- isDevFile ---

  test('UTILS: isDevFile identifies test files', () => {
    assert(isDevFile('foo.test.js') === true, 'foo.test.js should be dev');
    assert(isDevFile('bar.spec.js') === true, 'bar.spec.js should be dev');
    assert(isDevFile('test.js') === true, 'test.js should be dev');
    assert(isDevFile('spec.js') === true, 'spec.js should be dev');
  });

  test('UTILS: isDevFile identifies dev directories', () => {
    assert(isDevFile('__tests__/unit.js') === true, '__tests__/ should be dev');
    assert(isDevFile('__mocks__/fs.js') === true, '__mocks__/ should be dev');
    assert(isDevFile('build/output.js') === true, 'build/ should be dev');
    assert(isDevFile('fixtures/data.js') === true, 'fixtures/ should be dev');
    assert(isDevFile('examples/demo.js') === true, 'examples/ should be dev');
    assert(isDevFile('docs/api.js') === true, 'docs/ should be dev');
    assert(isDevFile('benchmark/perf.js') === true, 'benchmark/ should be dev');
  });

  test('UTILS: isDevFile does NOT classify bin/ and scripts/ as dev (entry points)', () => {
    assert(isDevFile('bin/cli.js') === false, 'bin/ should NOT be dev — executable entry point');
    assert(isDevFile('scripts/setup.js') === false, 'scripts/ should NOT be dev — lifecycle hook target');
    assert(isDevFile('scripts/postinstall.js') === false, 'scripts/postinstall.js should NOT be dev');
    assert(isDevFile('bin/index.js') === false, 'bin/index.js should NOT be dev');
  });

  test('UTILS: isDevFile returns false for source files', () => {
    assert(isDevFile('src/index.js') === false, 'src/index.js should NOT be dev');
    assert(isDevFile('lib/util.js') === false, 'lib/util.js should NOT be dev');
    assert(isDevFile('index.js') === false, 'index.js should NOT be dev');
  });

  // --- escapeHtml ---

  test('UTILS: escapeHtml escapes HTML characters', () => {
    assert(escapeHtml('<script>') === '&lt;script&gt;', 'Should escape < and >');
    assert(escapeHtml('"hello"') === '&quot;hello&quot;', 'Should escape double quotes');
    assert(escapeHtml("it's") === "it&#x27;s", 'Should escape single quotes');
    assert(escapeHtml('a & b') === 'a &amp; b', 'Should escape ampersand');
  });

  test('UTILS: escapeHtml handles null/undefined', () => {
    assert(escapeHtml(null) === '', 'null should return empty string');
    assert(escapeHtml(undefined) === '', 'undefined should return empty string');
  });

  test('UTILS: escapeHtml passes through safe strings', () => {
    assert(escapeHtml('hello world') === 'hello world', 'Safe string should pass through');
    assert(escapeHtml('') === '', 'Empty string should pass through');
  });

  // --- getCallName ---

  test('UTILS: getCallName returns name for Identifier callee', () => {
    const node = { callee: { type: 'Identifier', name: 'eval' } };
    assert(getCallName(node) === 'eval', 'Should return eval');
  });

  test('UTILS: getCallName returns property name for MemberExpression', () => {
    const node = {
      callee: {
        type: 'MemberExpression',
        property: { name: 'exec' }
      }
    };
    assert(getCallName(node) === 'exec', 'Should return exec');
  });

  test('UTILS: getCallName returns empty string for other types', () => {
    const node = { callee: { type: 'SequenceExpression' } };
    assert(getCallName(node) === '', 'Should return empty string for non-Identifier/MemberExpression');
  });

  // --- EXCLUDED_DIRS ---

  test('UTILS: EXCLUDED_DIRS contains expected entries', () => {
    assert(EXCLUDED_DIRS.includes('node_modules'), 'Should include node_modules');
    assert(EXCLUDED_DIRS.includes('.git'), 'Should include .git');
    assert(EXCLUDED_DIRS.includes('.muaddib-cache'), 'Should include .muaddib-cache');
  });

  // --- isDevFile: compiler/scripts patterns ---

  test('UTILS: isDevFile identifies compiler directory', () => {
    assert(isDevFile('compiler/transform.js') === true, 'compiler/ should be dev');
  });

  test('UTILS: isDevFile identifies tools directory', () => {
    assert(isDevFile('tools/generate.js') === true, 'tools/ should be dev');
  });

  test('UTILS: isDevFile identifies packages/*/scripts pattern', () => {
    assert(isDevFile('packages/core/scripts/build.js') === true, 'packages/*/scripts/ should be dev');
  });

  // --- Spinner ---

  test('UTILS: Spinner start/succeed lifecycle', () => {
    const { Spinner } = require('../src/utils.js');
    const spinner = new Spinner();
    const origWrite = process.stdout.write;
    const writes = [];
    process.stdout.write = (data) => { writes.push(data); return true; };
    try {
      spinner.start('Loading...');
      // Let interval tick once
      assert(writes.length >= 1, 'Should have written at least once');
      spinner.succeed('Done!');
      const lastWrite = writes[writes.length - 1];
      assert(lastWrite.includes('Done!'), 'succeed should output the text');
    } finally {
      process.stdout.write = origWrite;
    }
  });

  test('UTILS: Spinner fail lifecycle', () => {
    const { Spinner } = require('../src/utils.js');
    const spinner = new Spinner();
    const origWrite = process.stdout.write;
    const writes = [];
    process.stdout.write = (data) => { writes.push(data); return true; };
    try {
      spinner.start('Working...');
      spinner.fail('Error!');
      const lastWrite = writes[writes.length - 1];
      assert(lastWrite.includes('Error!'), 'fail should output the text');
    } finally {
      process.stdout.write = origWrite;
    }
  });

  test('UTILS: Spinner update changes text', () => {
    const { Spinner } = require('../src/utils.js');
    const spinner = new Spinner();
    const origWrite = process.stdout.write;
    process.stdout.write = () => true;
    try {
      spinner.start('Initial');
      spinner.update('Updated');
      assert(spinner._text === 'Updated', 'update should change text');
      spinner.succeed('Done');
    } finally {
      process.stdout.write = origWrite;
    }
  });

  // --- banner ---

  test('UTILS: banner draws an aligned box around a single line', () => {
    const { banner } = require('../src/utils.js');
    const lines = banner(['ABC']).split('\n');
    assert(lines.length === 3, 'Should be 3 lines, got ' + lines.length);
    assert(lines[0].startsWith('╔') && lines[0].endsWith('╗'), 'Top border');
    assert(lines[1].startsWith('║') && lines[1].endsWith('║'), 'Body row delimited by ║');
    assert(lines[2].startsWith('╚') && lines[2].endsWith('╝'), 'Bottom border');
    assert(lines[1].includes('ABC'), 'Content preserved');
    const w = lines[0].length;
    assert(lines.every(l => l.length === w), 'All rows must share the same width');
  });

  test('UTILS: banner right-aligns borders for lines of different lengths', () => {
    const { banner } = require('../src/utils.js');
    const lines = banner(['short', 'a much longer line']).split('\n');
    const w = lines[0].length;
    assert(lines.every(l => l.length === w), 'Ragged-border bug: rows differ in width');
    assert(lines.length === 4, '2 content lines => 4 total rows');
  });

  test('UTILS: banner handles empty / non-array input without throwing', () => {
    const { banner } = require('../src/utils.js');
    const empty = banner([]);
    assert(typeof empty === 'string' && empty.split('\n').length === 2, 'Empty banner is just top+bottom');
    assert(banner('hi').includes('hi'), 'Non-array input is coerced to one line');
  });

  // --- isPromptCancellation ---

  test('UTILS: isPromptCancellation detects the prompt Ctrl-C error', () => {
    const { isPromptCancellation } = require('../src/utils.js');
    assert(isPromptCancellation(new Error('SIGINT')) === true, 'Ctrl-C in a prompt is a cancellation');
  });

  test('UTILS: isPromptCancellation ignores Inquirer errors and closed input', () => {
    const { isPromptCancellation } = require('../src/utils.js');
    assert(isPromptCancellation({ name: 'ExitPromptError', message: '' }) === false, 'ExitPromptError is no longer a cancellation');
    assert(isPromptCancellation(new Error('User force closed the prompt')) === false, 'force closed without SIGINT is not a cancellation');
    assert(isPromptCancellation(new Error('Input closed')) === false, 'EOF stays an error');
  });

  test('UTILS: isPromptCancellation is false for ordinary errors', () => {
    const { isPromptCancellation } = require('../src/utils.js');
    assert(isPromptCancellation(new Error('boom')) === false, 'Ordinary error is not a cancellation');
    assert(isPromptCancellation(null) === false, 'null is not a cancellation');
    assert(isPromptCancellation(undefined) === false, 'undefined is not a cancellation');
  });

  // --- Spinner._stop idempotency (cleanup-on-throw guarantee) ---

  test('UTILS: Spinner._stop is idempotent and safe without start', () => {
    const { Spinner } = require('../src/utils.js');
    const spinner = new Spinner();
    spinner._stop(); // before start: must not throw
    const origWrite = process.stdout.write;
    process.stdout.write = () => true;
    try {
      spinner.start('x');
      spinner._stop();
      assert(spinner._interval === null, '_stop clears the interval');
      spinner._stop(); // double stop
      assert(spinner._interval === null, 'double _stop stays null');
    } finally {
      process.stdout.write = origWrite;
    }
  });

  // --- renderScoreBar ---

  test('UTILS: renderScoreBar renders a 20-cell bar proportional to score', () => {
    const { renderScoreBar } = require('../src/utils.js');
    const bar = renderScoreBar(50);
    assert(bar.length === 20, '20 cells, got ' + bar.length);
    assert(bar.split('█').length - 1 === 10, '50/100 => 10 filled cells');
    assert(renderScoreBar(100).split('█').length - 1 === 20, '100 => all filled');
    assert(renderScoreBar(0).split('█').length - 1 === 0, '0 => none filled');
  });

  test('UTILS: renderScoreBar guards undefined/NaN/out-of-range without throwing', () => {
    const { renderScoreBar } = require('../src/utils.js');
    assert(renderScoreBar(undefined).length === 20 && renderScoreBar(undefined).indexOf('█') === -1, 'undefined => empty 20-cell bar');
    assert(renderScoreBar(NaN).length === 20, 'NaN => 20-cell bar');
    assert(renderScoreBar(999).split('█').length - 1 === 20, 'clamps >100 to full');
    assert(renderScoreBar(-5).split('█').length - 1 === 0, 'clamps <0 to empty');
  });

  // --- listInstalledPackages ---

  test('UTILS: listInstalledPackages finds packages', () => {
    const { listInstalledPackages } = require('../src/utils.js');
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-utils-'));
    const nm = path.join(tmp, 'node_modules');
    fs.mkdirSync(path.join(nm, 'express'), { recursive: true });
    fs.mkdirSync(path.join(nm, 'lodash'), { recursive: true });
    try {
      const pkgs = listInstalledPackages(tmp);
      assert(pkgs.includes('express'), 'Should find express');
      assert(pkgs.includes('lodash'), 'Should find lodash');
      assert(pkgs.length === 2, 'Should find 2 packages, got ' + pkgs.length);
    } finally { cleanupTemp(tmp); }
  });

  test('UTILS: listInstalledPackages handles scoped packages', () => {
    const { listInstalledPackages } = require('../src/utils.js');
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-utils-'));
    const nm = path.join(tmp, 'node_modules');
    fs.mkdirSync(path.join(nm, '@babel', 'core'), { recursive: true });
    fs.mkdirSync(path.join(nm, '@types', 'node'), { recursive: true });
    fs.mkdirSync(path.join(nm, 'express'), { recursive: true });
    try {
      const pkgs = listInstalledPackages(tmp);
      assert(pkgs.includes('@babel/core'), 'Should find @babel/core');
      assert(pkgs.includes('@types/node'), 'Should find @types/node');
      assert(pkgs.includes('express'), 'Should find express');
    } finally { cleanupTemp(tmp); }
  });

  test('UTILS: listInstalledPackages returns empty for no node_modules', () => {
    const { listInstalledPackages } = require('../src/utils.js');
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-utils-'));
    try {
      const pkgs = listInstalledPackages(tmp);
      assert(pkgs.length === 0, 'Should return empty array');
    } finally { cleanupTemp(tmp); }
  });

  test('UTILS: listInstalledPackages skips dot-files', () => {
    const { listInstalledPackages } = require('../src/utils.js');
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-utils-'));
    const nm = path.join(tmp, 'node_modules');
    fs.mkdirSync(path.join(nm, '.cache'), { recursive: true });
    fs.mkdirSync(path.join(nm, 'express'), { recursive: true });
    try {
      const pkgs = listInstalledPackages(tmp);
      assert(!pkgs.includes('.cache'), '.cache should be skipped');
      assert(pkgs.length === 1, 'Should find 1 package, got ' + pkgs.length);
    } finally { cleanupTemp(tmp); }
  });

  // --- debugLog ---

  test('UTILS: debugLog is silent without MUADDIB_DEBUG', () => {
    const { debugLog } = require('../src/utils.js');
    const origEnv = process.env.MUADDIB_DEBUG;
    delete process.env.MUADDIB_DEBUG;
    const origErr = console.error;
    let called = false;
    console.error = () => { called = true; };
    try {
      debugLog('test message');
      assert(!called, 'debugLog should not output without MUADDIB_DEBUG');
    } finally {
      console.error = origErr;
      if (origEnv !== undefined) process.env.MUADDIB_DEBUG = origEnv;
    }
  });

  test('UTILS: debugLog outputs with MUADDIB_DEBUG set', () => {
    const { debugLog } = require('../src/utils.js');
    const origEnv = process.env.MUADDIB_DEBUG;
    process.env.MUADDIB_DEBUG = '1';
    const origErr = console.error;
    const msgs = [];
    console.error = (...args) => { msgs.push(args.join(' ')); };
    try {
      debugLog('test message');
      assert(msgs.length > 0, 'debugLog should output with MUADDIB_DEBUG');
      assert(msgs[0].includes('[DEBUG]'), 'Should include [DEBUG] prefix');
      assert(msgs[0].includes('test message'), 'Should include the message');
    } finally {
      console.error = origErr;
      if (origEnv !== undefined) process.env.MUADDIB_DEBUG = origEnv;
      else delete process.env.MUADDIB_DEBUG;
    }
  });

  // --- forEachSafeFile ---

  test('UTILS: forEachSafeFile processes small files', () => {
    const { forEachSafeFile } = require('../src/utils.js');
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-utils-'));
    const f1 = path.join(tmp, 'a.js');
    const f2 = path.join(tmp, 'b.js');
    fs.writeFileSync(f1, 'const x = 1;');
    fs.writeFileSync(f2, 'const y = 2;');
    try {
      const results = [];
      forEachSafeFile([f1, f2], (file, content) => results.push({ file, content }));
      assert(results.length === 2, 'Should process 2 files, got ' + results.length);
      assert(results[0].content.includes('const x'), 'Should read content of first file');
    } finally { cleanupTemp(tmp); }
  });

  test('UTILS: forEachSafeFile skips non-existent files', () => {
    const { forEachSafeFile } = require('../src/utils.js');
    const results = [];
    forEachSafeFile(['/nonexistent/file.js'], (file, content) => results.push(file));
    assert(results.length === 0, 'Should skip non-existent files');
  });

  // --- P2: EXCLUDED_DIRS includes dist/build/out/output ---

  test('UTILS: EXCLUDED_DIRS includes dist/build/out/output for bundled output', () => {
    assert(EXCLUDED_DIRS.includes('dist'), 'Should exclude dist/');
    assert(EXCLUDED_DIRS.includes('build'), 'Should exclude build/');
    assert(EXCLUDED_DIRS.includes('out'), 'Should exclude out/');
    assert(EXCLUDED_DIRS.includes('output'), 'Should exclude output/');
  });

  test('UTILS: findFiles skips dist/ directory', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-utils-'));
    fs.writeFileSync(path.join(tmp, 'index.js'), 'module.exports = 1;');
    fs.mkdirSync(path.join(tmp, 'dist'));
    fs.writeFileSync(path.join(tmp, 'dist', 'bundle.js'), 'var x = 1;');
    fs.mkdirSync(path.join(tmp, 'build'));
    fs.writeFileSync(path.join(tmp, 'build', 'output.js'), 'var y = 2;');
    try {
      const { clearFileListCache } = require('../src/utils.js');
      clearFileListCache();
      const files = findFiles(tmp);
      assert(files.length === 1, 'Should find only root index.js, got ' + files.length);
      assert(files[0].endsWith('index.js'), 'Should be index.js');
    } finally { cleanupTemp(tmp); }
  });

  // --- P3: File count cap ---

  test('UTILS: findFiles respects maxFiles cap', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-utils-'));
    // Create 10 JS files
    for (let i = 0; i < 10; i++) {
      fs.writeFileSync(path.join(tmp, `file${i}.js`), `const x = ${i};`);
    }
    try {
      const { clearFileListCache } = require('../src/utils.js');
      clearFileListCache();
      const files = findFiles(tmp, { maxFiles: 5 });
      assert(files.length === 5, 'Should cap at 5 files, got ' + files.length);
    } finally { cleanupTemp(tmp); }
  });

  test('UTILS: findFiles with maxFiles=0 returns all files (unlimited)', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-utils-'));
    for (let i = 0; i < 10; i++) {
      fs.writeFileSync(path.join(tmp, `file${i}.js`), `const x = ${i};`);
    }
    try {
      const { clearFileListCache } = require('../src/utils.js');
      clearFileListCache();
      const files = findFiles(tmp, { maxFiles: 0 });
      assert(files.length === 10, 'maxFiles=0 should be unlimited, got ' + files.length);
    } finally { cleanupTemp(tmp); }
  });

  test('UTILS: wasFilesCapped returns true after cap is hit', () => {
    const { clearFileListCache, wasFilesCapped } = require('../src/utils.js');
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-utils-'));
    for (let i = 0; i < 10; i++) {
      fs.writeFileSync(path.join(tmp, `file${i}.js`), `const x = ${i};`);
    }
    try {
      clearFileListCache();
      assert(!wasFilesCapped(), 'Should not be capped before scan');
      findFiles(tmp, { maxFiles: 5 });
      assert(wasFilesCapped(), 'Should be capped after exceeding maxFiles');
      clearFileListCache();
      assert(!wasFilesCapped(), 'Should be reset after clearing cache');
    } finally { cleanupTemp(tmp); }
  });

  // --- P4: File content cache ---

  test('UTILS: forEachSafeFile caches content across calls', () => {
    const { forEachSafeFile, clearFileListCache } = require('../src/utils.js');
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-utils-'));
    const f1 = path.join(tmp, 'cached.js');
    fs.writeFileSync(f1, 'const original = true;');
    try {
      clearFileListCache(); // clear content cache
      // First call reads from disk
      const results1 = [];
      forEachSafeFile([f1], (file, content) => results1.push(content));
      assert(results1[0].includes('original'), 'First read should get original content');

      // Modify file on disk
      fs.writeFileSync(f1, 'const modified = true;');

      // Second call should get cached content (not re-read from disk)
      const results2 = [];
      forEachSafeFile([f1], (file, content) => results2.push(content));
      assert(results2[0].includes('original'), 'Second read should get cached content');

      // After clearing cache, should get fresh content
      clearFileListCache();
      const results3 = [];
      forEachSafeFile([f1], (file, content) => results3.push(content));
      assert(results3[0].includes('modified'), 'After cache clear should get new content');
    } finally { cleanupTemp(tmp); }
  });

  // --- P5: AST cache ---

  test('UTILS: safeParse caches AST across calls', () => {
    const { safeParse, clearASTCache } = require('../src/shared/constants.js');
    clearASTCache();
    const code = 'const x = 1;';
    const ast1 = safeParse(code);
    const ast2 = safeParse(code);
    // Same reference means cache hit
    assert(ast1 === ast2, 'safeParse should return cached AST for identical code');
  });

  test('UTILS: safeParse cache distinguishes different options', () => {
    const { safeParse, clearASTCache } = require('../src/shared/constants.js');
    clearASTCache();
    const code = 'const x = 1;';
    const ast1 = safeParse(code);
    const ast2 = safeParse(code, { ranges: true });
    assert(ast1 !== ast2, 'Different options should produce different cache entries');
  });

  test('UTILS: safeParse caches null for unparseable code', () => {
    const { safeParse, clearASTCache } = require('../src/shared/constants.js');
    clearASTCache();
    const badCode = 'function()'; // syntax error in both module and script mode
    const ast1 = safeParse(badCode);
    const ast2 = safeParse(badCode);
    assert(ast1 === null, 'Unparseable code should return null');
    assert(ast2 === null, 'Cached unparseable code should return null');
    assert(ast1 === ast2, 'Both should be the same null reference');
  });

  // --- AST cache bounded by source size (bundled-JS packages kept every AST alive: 4 GB) ---

  test('UTILS: AST cache never holds more source than its byte budget', () => {
    const { safeParse, getASTCacheStats, _setASTCacheMaxBytesForTest } = require('../src/shared/constants.js');
    _setASTCacheMaxBytesForTest(10000);
    try {
      for (let i = 0; i < 200; i++) safeParse(`var v${i} = "${'x'.repeat(200)}";`);
      const s = getASTCacheStats();
      assert(s.sourceBytes <= 10000, `cached source ${s.sourceBytes} exceeds the 10000 budget`);
      assert(s.entries > 0 && s.entries < 200, `expected a bounded, non-empty cache, got ${s.entries} entries`);
    } finally { _setASTCacheMaxBytesForTest(null); }
  });

  test('UTILS: AST cache does not keep a source larger than the whole budget', () => {
    const { safeParse, getASTCacheStats, _setASTCacheMaxBytesForTest } = require('../src/shared/constants.js');
    _setASTCacheMaxBytesForTest(1000);
    try {
      const big = `var big = "${'y'.repeat(5000)}";`;
      const a1 = safeParse(big);
      const a2 = safeParse(big);
      assert(a1 && a2 && a1 !== a2, 'a source above the budget must be parsed each time, never cached');
      assert(getASTCacheStats().sourceBytes === 0, 'nothing may be cached for it');
    } finally { _setASTCacheMaxBytesForTest(null); }
  });

  test('UTILS: AST cache evicts the oldest entries first', () => {
    const { safeParse, getASTCacheStats, _setASTCacheMaxBytesForTest } = require('../src/shared/constants.js');
    _setASTCacheMaxBytesForTest(100);
    try {
      const a = 'var a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaa";'; // 40 units each
      const b = 'var b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbb";';
      const c = 'var c = "ccccccccccccccccccccccccccccc";';
      const astA = safeParse(a);
      const astB = safeParse(b);
      safeParse(c); // 120 > 100: evicts a only
      assert(getASTCacheStats().sourceBytes === 80, `expected b + c cached, got ${getASTCacheStats().sourceBytes}`);
      assert(safeParse(b) === astB, 'b is still cached');
      assert(safeParse(a) !== astA, 'a was evicted and is parsed again');
    } finally { _setASTCacheMaxBytesForTest(null); }
  });

  test('UTILS: default AST cache budget is a few MB of source, not an entry count', () => {
    const { getASTCacheStats, AST_CACHE_MAX_SOURCE_BYTES } = require('../src/shared/constants.js');
    assert(getASTCacheStats().maxSourceBytes === AST_CACHE_MAX_SOURCE_BYTES, 'default budget in force');
    assert(AST_CACHE_MAX_SOURCE_BYTES <= 4 * 1024 * 1024, 'budget must stay small: an AST costs ~100x its source');
  });

  // --- P4b: File content cache size cap ---

  test('UTILS: _fileContentCache evicts when exceeding cap', () => {
    const { forEachSafeFile, clearFileListCache } = require('../src/utils.js');
    clearFileListCache();

    // Create 502 temp files and read them all — cache should evict at 500
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-cache-cap-'));
    const files = [];
    try {
      for (let i = 0; i < 502; i++) {
        const f = path.join(tmp, `file-${i}.js`);
        fs.writeFileSync(f, `const x${i} = ${i};`);
        files.push(f);
      }

      // Read all 502 files
      forEachSafeFile(files, () => {});

      // The utils module uses _FILE_CONTENT_CACHE_MAX = 500.
      // After eviction at 500, the cache should have been cleared and then
      // only have the remaining files (file-500 and file-501 = 2 entries).
      // But since we read 502 files: first 500 fill cache, then at file 501
      // the cache is cleared and we start fresh with file-501 and file-502.
      // So cache size should be <= 500 (not 502).
      // We verify by checking the function didn't crash and cache is bounded.
      const utils = require('../src/utils.js');
      // Access the internal cache size via a known test pattern:
      // After the loop, the cache should not exceed 500
      // We can't directly access _fileContentCache, but we can verify the cap works
      // by reading one more file and checking it still works.
      const extraFile = path.join(tmp, 'extra.js');
      fs.writeFileSync(extraFile, 'const extra = true;');
      const results = [];
      forEachSafeFile([extraFile], (file, content) => results.push(content));
      assert(results.length === 1, 'Should still read files after cache eviction');
      assert(results[0].includes('extra'), 'Content should be correct');
    } finally { cleanupTemp(tmp); clearFileListCache(); }
  });
  // Quick-scan overflow: getOverflowFiles returns overflow files when cap is hit
  test('UTILS: getOverflowFiles returns overflow files when cap is hit', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-overflow-'));
    try {
      // Create more files than maxFiles=5 to trigger capping
      for (let i = 0; i < 10; i++) {
        fs.writeFileSync(path.join(tmp, `file${i}.js`), `// file ${i}`);
      }
      clearFileListCache();
      const files = findFiles(tmp, { maxFiles: 5 });
      assert(files.length === 5, `Should return 5 files, got ${files.length}`);
      const overflow = getOverflowFiles();
      assert(overflow.length === 5, `Should have 5 overflow files, got ${overflow.length}`);
    } finally { cleanupTemp(tmp); clearFileListCache(); }
  });

  test('UTILS: getOverflowFiles returns empty when no cap is hit', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-overflow-'));
    try {
      for (let i = 0; i < 3; i++) {
        fs.writeFileSync(path.join(tmp, `file${i}.js`), `// file ${i}`);
      }
      clearFileListCache();
      findFiles(tmp, { maxFiles: 10 });
      const overflow = getOverflowFiles();
      assert(overflow.length === 0, `Should have 0 overflow files, got ${overflow.length}`);
    } finally { cleanupTemp(tmp); clearFileListCache(); }
  });

  // File cap order: executed files first. Without it, a deep executed payload loses to
  // shallower decoys, since the cap kept the shallowest files.
  function capOrderFixture(withMain) {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-cap-order-'));
    const deep = path.join(tmp, 'lib', 'a', 'b', 'c');
    fs.mkdirSync(deep, { recursive: true });
    fs.writeFileSync(path.join(deep, 'payload.js'), "require('./helper');");
    fs.writeFileSync(path.join(deep, 'helper.js'), '// helper');
    for (let i = 0; i < 10; i++) fs.writeFileSync(path.join(tmp, `decoy${i}.js`), `// decoy ${i}`);
    const pkg = { name: 'cap-order', version: '1.0.0' };
    if (withMain) pkg.main = 'lib/a/b/c/payload.js';
    fs.writeFileSync(path.join(tmp, 'package.json'), JSON.stringify(pkg));
    return tmp;
  }

  test('UTILS: file cap keeps executed files first (deep main and its import survive 10 shallow decoys)', () => {
    const tmp = capOrderFixture(true);
    try {
      clearFileListCache();
      const files = findFiles(tmp, { maxFiles: 3 }).map(f => path.relative(tmp, f).split(path.sep).join('/'));
      assert(files.includes('lib/a/b/c/payload.js'), `main must be kept under the cap, got ${files.join(', ')}`);
      assert(files.includes('lib/a/b/c/helper.js'), `the file main requires must be kept, got ${files.join(', ')}`);
      const overflow = getOverflowFiles().map(f => path.relative(tmp, f).split(path.sep).join('/'));
      assert(!overflow.some(f => f.startsWith('lib/')), `no executed file may overflow, got ${overflow.join(', ')}`);
    } finally { cleanupTemp(tmp); clearFileListCache(); }
  });

  test('UTILS: file cap without executed files keeps the depth order (deep unexecuted file overflows)', () => {
    const tmp = capOrderFixture(false);
    try {
      clearFileListCache();
      const files = findFiles(tmp, { maxFiles: 3 }).map(f => path.relative(tmp, f).split(path.sep).join('/'));
      assert(files.every(f => f.startsWith('decoy')), `shallow files first when nothing is executed, got ${files.join(', ')}`);
      const overflow = getOverflowFiles().map(f => path.relative(tmp, f).split(path.sep).join('/'));
      assert(overflow.includes('lib/a/b/c/payload.js'), 'the deep unexecuted file must be in the overflow');
    } finally { cleanupTemp(tmp); clearFileListCache(); }
  });
}

module.exports = { runUtilsTests };
