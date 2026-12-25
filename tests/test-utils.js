require('./isolate'); // first: before any module of src/
const fs = require('fs');
const path = require('path');
const os = require('os');
const { execSync } = require('child_process');

const TESTS_DIR = path.join(__dirname, 'samples');
const BIN = path.join(__dirname, '..', 'bin', 'muaddib.js');

// Shared counters
let passed = 0;
let failed = 0;
let skipped = 0;
const failures = [];

class SkippedTest extends Error {}

// Stop the current test without reporting success or hiding assertion failures.
function skipTest(reason) {
  throw new SkippedTest(reason);
}

function test(name, fn) {
  const t0 = Date.now();
  try {
    // Harness guard: test() runs fn synchronously and never awaits. An async
    // fn (or a returned Promise) would be marked PASS before its assertions
    // execute — the test could never fail. Fail loudly instead (audit 2026-07:
    // fpr-live.test.js had 7 always-green tests this way).
    if (fn.constructor.name === 'AsyncFunction') {
      throw new Error('async callback passed to test() — use "await asyncTest(...)" instead');
    }
    const ret = fn();
    if (ret && typeof ret.then === 'function') {
      ret.catch(() => {}); // avoid a stray unhandledRejection on top of the failure
      throw new Error('test() callback returned a Promise — use "await asyncTest(...)" instead');
    }
    const ms = Date.now() - t0;
    const tag = ms > 5000 ? ` [SLOW ${(ms/1000).toFixed(1)}s]` : ms > 1000 ? ` [${(ms/1000).toFixed(1)}s]` : '';
    console.log(`[PASS] ${name}${tag}`);
    passed++;
  } catch (e) {
    if (e instanceof SkippedTest) {
      addSkipped(1, `${name}: ${e.message}`);
      return;
    }
    const ms = Date.now() - t0;
    console.log(`[FAIL] ${name} [${ms}ms]`);
    console.log(`       ${e.message}`);
    const _stk = e.stack ? e.stack.split('\n').slice(1, 5).map(l => '      ' + l.trim()).join('\n') : '';
    if (_stk) console.log(_stk);
    failures.push({ name, error: e.message + (_stk ? '\n' + _stk : '') });
    failed++;
  }
}

// Every asyncTest invocation registers its promise here until it settles.
// run-tests.js drains this set before the final tally so a floating
// `asyncTest(...)` call (missing `await`) can never have its failure
// silently killed by the runner's synchronous process.exit.
const _pendingAsync = new Set();

async function asyncTest(name, fn) {
  const promise = _asyncTestBody(name, fn);
  _pendingAsync.add(promise);
  try {
    return await promise;
  } finally {
    _pendingAsync.delete(promise);
  }
}

async function drainPendingAsync() {
  const pending = [..._pendingAsync];
  if (pending.length > 0) {
    await Promise.allSettled(pending);
  }
  return pending.length;
}

async function _asyncTestBody(name, fn) {
  const t0 = Date.now();
  let unhandled = null;
  const handler = (reason) => { unhandled = reason; };
  process.on('unhandledRejection', handler);
  try {
    await fn();
    // Let microtask queue drain so unhandled rejections surface
    await new Promise(resolve => setImmediate(resolve));
    if (unhandled) {
      throw unhandled instanceof Error ? unhandled : new Error(String(unhandled));
    }
    const ms = Date.now() - t0;
    const tag = ms > 5000 ? ` [SLOW ${(ms/1000).toFixed(1)}s]` : ms > 1000 ? ` [${(ms/1000).toFixed(1)}s]` : '';
    console.log(`[PASS] ${name}${tag}`);
    passed++;
  } catch (e) {
    if (e instanceof SkippedTest) {
      addSkipped(1, `${name}: ${e.message}`);
      return;
    }
    const ms = Date.now() - t0;
    console.log(`[FAIL] ${name} [${ms}ms]`);
    console.log(`       ${e.message}`);
    const _stk = e.stack ? e.stack.split('\n').slice(1, 5).map(l => '      ' + l.trim()).join('\n') : '';
    if (_stk) console.log(_stk);
    failures.push({ name, error: e.message + (_stk ? '\n' + _stk : '') });
    failed++;
  } finally {
    process.removeListener('unhandledRejection', handler);
  }
}

function assert(condition, message) {
  if (!condition) {
    throw new Error(message || 'Assertion failed');
  }
}

function assertIncludes(str, substr, message) {
  if (!str.includes(substr)) {
    throw new Error(message || `Expected "${substr}" in output`);
  }
}

function assertNotIncludes(str, substr, message) {
  if (str.includes(substr)) {
    throw new Error(message || `Unexpected "${substr}" in output`);
  }
}

// Cache for runScan/runCommand results — eliminates duplicate process spawns
const _scanCache = new Map();
const _cmdCache = new Map();

function runScan(target, options = '') {
  // Skip cache for commands that produce file side-effects
  const hasSideEffect = /--(?:sarif|html)\s/.test(options) || /--(?:sarif|html)$/.test(options);
  const key = `${target}::${options}`;
  if (!hasSideEffect && _scanCache.has(key)) return _scanCache.get(key);
  let result;
  try {
    const cmd = `node "${BIN}" scan "${target}" ${options}`;
    result = execSync(cmd, { encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] });
  } catch (e) {
    result = e.stdout || e.stderr || '';
  }
  if (!hasSideEffect) _scanCache.set(key, result);
  return result;
}

function runCommand(cmd) {
  if (_cmdCache.has(cmd)) return _cmdCache.get(cmd);
  let result;
  try {
    result = execSync(`node "${BIN}" ${cmd}`, { encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] });
  } catch (e) {
    result = e.stdout || e.stderr || '';
  }
  _cmdCache.set(cmd, result);
  return result;
}

/**
 * In-process scan — calls run() directly without spawning a child process.
 * Returns the scan result object (same shape as --json output).
 * Use with asyncTest() since it's async.
 */
async function runScanDirect(target, options = {}) {
  const { run } = require('../src/index.js');
  return await run(target, { ...options, _capture: true });
}

// Cache for runScanDirect results — eliminates duplicate in-process scans
const _directCache = new Map();

/**
 * Cached in-process scan — wraps runScanDirect with a Map cache.
 * Returns the scan result object. Use with asyncTest().
 * Options object is serialized as cache key.
 */
async function runScanCached(target, options = {}) {
  const key = `${target}::${JSON.stringify(options)}`;
  if (_directCache.has(key)) return _directCache.get(key);
  const result = await runScanDirect(target, options);
  _directCache.set(key, result);
  return result;
}

/**
 * Flatten a scan result object into a searchable text string.
 * Includes threat types, messages, severities, files, rule IDs — for assertIncludes checks.
 */
function resultToText(result) {
  const parts = [];
  for (const t of (result.threats || [])) {
    parts.push(`${t.severity || ''} ${t.type || ''} ${t.message || ''} ${t.file || ''} ${t.rule_id || ''}`);
  }
  if (result.summary) {
    parts.push(`riskScore=${result.summary.riskScore}`);
    if (result.summary.mostSuspiciousFile) parts.push(`Max file: ${result.summary.mostSuspiciousFile}`);
  }
  return parts.join('\n');
}

/**
 * runScanFast: async, cached, returns text string compatible with assertIncludes.
 * Drop-in replacement for runScan() in tests that check text output keywords.
 */
async function runScanFast(target, options = {}) {
  const result = await runScanCached(target, options);
  return resultToText(result);
}

function createTempPkg(packages) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-test-'));
  const nmDir = path.join(tmpDir, 'node_modules');
  fs.mkdirSync(nmDir, { recursive: true });
  for (const pkg of packages) {
    const pkgDir = path.join(nmDir, ...pkg.name.split('/'));
    fs.mkdirSync(pkgDir, { recursive: true });
    if (!pkg.skipPkgJson) {
      const content = pkg.rawPkgJson || JSON.stringify({
        name: pkg.name,
        version: pkg.version || '1.0.0'
      });
      fs.writeFileSync(path.join(pkgDir, 'package.json'), content);
    }
    if (pkg.files) {
      for (const f of pkg.files) {
        fs.writeFileSync(path.join(pkgDir, f.name), f.content || '');
      }
    }
  }
  return tmpDir;
}

function cleanupTemp(tmpDir) {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

function getCounters() {
  return { passed, failed, skipped, failures };
}

function addSkipped(n, reason) {
  // Harness guard: a string here silently corrupts the skipped counter into
  // a concatenated string ("2Docker not available…"), mangling the final tally.
  if (typeof n !== 'number' || !Number.isFinite(n)) {
    throw new Error(`addSkipped(n, reason?) requires a numeric count, got ${typeof n}`);
  }
  if (reason) console.log(`[SKIP] ${reason}`);
  skipped += n;
}

// Runs the test-suite body and exits with the code it returns. The run must reach its tally:
// a suite that throws between tests, or an event loop emptied before the end, is a failed run.
// A module under test (src/monitor.js) installs an unhandledRejection handler that only logs,
// so a rejected or pending main promise would otherwise end the process with exit code 0.
function runMain(fn) {
  let finished = false;
  process.on('exit', (code) => {
    if (!finished && code === 0) {
      console.error('[RUNNER] The test run ended before its results: failed run.');
      process.exitCode = 1;
    }
  });
  return Promise.resolve().then(fn).then((code) => {
    finished = true;
    process.exit(code);
  }, (err) => {
    finished = true;
    console.error(`[RUNNER] Test run aborted: ${(err && err.stack) || err}`);
    process.exit(1);
  });
}

function assertThrows(fn, message) {
  try {
    fn();
  } catch (e) {
    return e;
  }
  throw new Error(message || 'Expected function to throw');
}

async function assertRejects(fn, message) {
  try {
    await fn();
  } catch (e) {
    return e;
  }
  throw new Error(message || 'Expected promise to reject');
}

function clearScanCache() {
  _scanCache.clear();
  _cmdCache.clear();
}

/**
 * spyOn(obj, method[, impl]) — replace obj[method] with a recording spy so tests can
 * assert BEHAVIOR (was this called? with what?) instead of grepping the source for a
 * function name. Omit `impl` for a no-op stub (e.g. intercept fs.appendFileSync so a
 * write never touches disk); pass `impl` to route the call to a fake. Works on a callee
 * that captured the module at load time because we mutate a property on the shared
 * (cached) module object — the same monkey-patch pattern as tests/ioc/scraper.test.js.
 *
 * Returns the spy with: spy.calls (array of arg-arrays), spy.callCount (getter),
 * spy.restore() (put the original back — always call it in a finally block).
 */
function spyOn(obj, method, impl) {
  const original = obj[method];
  function spy(...args) {
    spy.calls.push(args);
    return typeof impl === 'function' ? impl.apply(this, args) : undefined;
  }
  spy.calls = [];
  Object.defineProperty(spy, 'callCount', { get() { return spy.calls.length; } });
  spy.original = original;
  spy.restore = () => { obj[method] = original; };
  obj[method] = spy;
  return spy;
}

module.exports = {
  TESTS_DIR,
  BIN,
  test,
  asyncTest,
  drainPendingAsync,
  assert,
  assertIncludes,
  assertNotIncludes,
  assertThrows,
  assertRejects,
  runScan,
  runScanDirect,
  runScanCached,
  runScanFast,
  resultToText,
  runCommand,
  createTempPkg,
  cleanupTemp,
  clearScanCache,
  getCounters,
  addSkipped,
  runMain,
  skipTest,
  spyOn
};
