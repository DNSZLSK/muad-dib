'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const assert = require('node:assert/strict');
const { test } = require('../test-utils');

const DAY = 864e5;
const at = days => new Date(Date.UTC(2026, 0, 100) - days * DAY).toISOString();

/** versions: { version: [days before the release, manifest] }; gone: { version: days } keeps the date only. */
function packument(versions, gone = {}) {
  const dates = Object.entries(versions).map(([v, [days]]) => [v, at(days)]).concat(Object.entries(gone).map(([v, days]) => [v, at(days)]));
  return { versions: Object.fromEntries(Object.entries(versions).map(([v, [, m]]) => [v, m || {}])),
    time: { created: dates.map(d => d[1]).sort()[0], modified: at(-1), ...Object.fromEntries(dates) } };
}

const HOOK = { scripts: { preinstall: 'node a.js' } };
const finding = (type, more = {}) => ({ type, severity: 'HIGH', file: 'package.json', ...more });
const scan = (threats = [finding('lifecycle_file_exec')], summary = {}) => ({ threats, summary: { riskScore: 8, preReputationScore: 27, critical: 0, high: 1, ...summary } });

function runReleaseChangeTests() {
  console.log('\n=== RELEASE CHANGE TESTS ===\n');
  const { projectRelease, readManifest, compareRelease } = require('../../src/monitor/release-change.js');
  const { shouldSendWebhook } = require('../../src/monitor/webhook.js');
  const reasonOf = (versions, manifest, result = scan(), gone) => compareRelease(projectRelease(packument(versions, gone), '2.0.0'), manifest, result).reason;

  test('RELEASE CHANGE: the base is the last version published seven days before, not the previous one', () => {
    const p = packument({ '1.0.0': [90, {}], '1.1.0': [7, { dependencies: { a: '1' } }], '1.2.0': [6.9, HOOK], '2.0.0': [0, HOOK] });
    assert.deepEqual(projectRelease(p, '2.0.0'), { status: 'known', base: '1.1.0', own: { preinstall: 'node a.js' }, commands: {}, dependencies: { a: '1' } });
  });
  test('RELEASE CHANGE: a young package has no base; removed old versions are not the same thing', () => {
    assert.equal(projectRelease(packument({ '1.0.0': [2], '2.0.0': [0] }), '2.0.0').status, 'first');
    const p = projectRelease(packument({ '1.9.0': [2], '2.0.0': [0] }, { '1.0.0': 90 }), '2.0.0');
    assert.deepEqual([p.status, p.reason], ['unknown', 'old_versions_missing']);
    for (const broken of [null, {}, { versions: { '2.0.0': {} }, time: {} }, packument({ '1.0.0': [90] })]) assert.equal(projectRelease(broken, '2.0.0').status, 'unknown');
  });

  test('RELEASE CHANGE: an install command that is new or changed is a reason', () => {
    assert.equal(reasonOf({ '1.0.0': [90], '2.0.0': [0] }, HOOK), 'new_install_command');
    assert.equal(reasonOf({ '1.0.0': [90, { scripts: { preinstall: 'node b.js' } }], '2.0.0': [0] }, HOOK), 'new_install_command');
    assert.equal(reasonOf({ '1.0.0': [90, { scripts: { test: 'node a.js' } }], '2.0.0': [0] }, HOOK), 'new_install_command');
  });
  test('RELEASE CHANGE: a command published several times within seven days is still new', () =>
    assert.equal(reasonOf({ '1.0.0': [90], '1.1.0': [3, HOOK], '1.2.0': [1, HOOK], '2.0.0': [0, HOOK] }, HOOK), 'new_install_command'));
  test('RELEASE CHANGE: a known command, or another script, is not a reason', () => {
    assert.equal(reasonOf({ '1.0.0': [90, HOOK], '2.0.0': [0, HOOK] }, HOOK), null);
    assert.equal(reasonOf({ '1.0.0': [90], '2.0.0': [0] }, { scripts: { test: 'node a.js', prepare: 'node a.js' } }), null);
  });
  test('RELEASE CHANGE: a command absent from the archive or from the registry is seen in the other one', () => {
    assert.equal(reasonOf({ '1.0.0': [90], '2.0.0': [0, HOOK] }, {}), 'new_install_command');
    assert.equal(reasonOf({ '1.0.0': [90], '2.0.0': [0, {}] }, HOOK), 'new_install_command');
  });
  test('RELEASE CHANGE: a score of 20 before the reputation and a HIGH finding are both needed', () => {
    const v = { '1.0.0': [90], '2.0.0': [0] };
    assert.equal(reasonOf(v, HOOK, scan(undefined, { preReputationScore: 20 })), 'new_install_command');
    assert.equal(reasonOf(v, HOOK, scan(undefined, { preReputationScore: 19 })), null);
    assert.equal(reasonOf(v, HOOK, scan(undefined, { preReputationScore: undefined, riskScore: 20 })), 'new_install_command');
    assert.equal(reasonOf(v, HOOK, scan(undefined, { high: 0 })), null);
  });

  const base = { '1.0.0': [90, { dependencies: { old: '^1.0.0', git: 'github:a/b#1', tar: 'https://a.example/x-1.tgz' } }], '2.0.0': [0] };
  const deps = (dependencies, ...threats) => reasonOf(base, { dependencies }, scan(threats));
  test('RELEASE CHANGE: an added dependency with one of the listed findings is a reason', () => {
    for (const t of ['dependency_ioc_match', 'external_tarball_dep', 'git_dependency_rce']) assert.equal(deps({ added: 'x' }, finding(t, { matchedDep: 'added' })), 'suspect_new_dependency', t);
    assert.equal(deps({ added: 'x' }, finding('trusted_new_unknown_dependency', { dep: 'added' })), 'suspect_new_dependency');
    assert.equal(reasonOf(base, { optionalDependencies: { added: 'x' } }, scan([finding('git_dependency_rce', { matchedDep: 'added' })])), 'suspect_new_dependency');
  });
  test('RELEASE CHANGE: the finding must be about the added dependency itself', () => {
    assert.equal(deps({ added: '1', old: '^1.0.0' }, finding('dependency_ioc_match', { matchedDep: 'old', matchedVersion: '*' })), null);
    assert.equal(deps({ added: '1' }, finding('trusted_new_dependency', { dep: 'added' })), null);
    assert.equal(deps({ added: '1' }, finding('git_dependency_rce', { matchedDep: 'added', severity: 'LOW' })), null);
    assert.equal(reasonOf(base, { devDependencies: { added: 'x' } }, scan([finding('git_dependency_rce', { matchedDep: 'added' })])), null);
  });
  test('RELEASE CHANGE: a known dependency that changes source or takes a listed version counts as added', () => {
    assert.equal(deps({ old: 'https://evil.example/x.tgz' }, finding('external_tarball_dep', { matchedDep: 'old' })), 'suspect_new_dependency');
    assert.equal(deps({ git: 'github:evil/b#1' }, finding('git_dependency_rce', { matchedDep: 'git' })), 'suspect_new_dependency');
    assert.equal(deps({ old: '1.0.1' }, finding('dependency_ioc_match', { matchedDep: 'old', matchedVersion: '1.0.1' })), 'suspect_new_dependency');
    assert.equal(deps({ git: 'github:a/b#2' }, finding('git_dependency_rce', { matchedDep: 'git' })), null);
    assert.equal(deps({ tar: 'https://a.example/x-2.tgz' }, finding('external_tarball_dep', { matchedDep: 'tar' })), null);
  });

  test('RELEASE CHANGE: a comparison that could not be made is reported', () => {
    const checked = (release, manifest, result = scan([], { high: 0 })) => { const c = compareRelease(release, manifest, result); return [c.reason, c.unchecked]; };
    const gone = projectRelease(packument({ '2.0.0': [0] }, { '1.0.0': 90 }), '2.0.0'), lost = { status: 'unknown', reason: 'http_503' };
    assert.deepEqual(checked(gone, HOOK), [null, 'old_versions_missing']);
    assert.deepEqual(checked(gone, HOOK, scan()), ['new_install_command', 'old_versions_missing']);
    assert.deepEqual(checked(lost, HOOK, scan()), [null, 'http_503']);
    assert.deepEqual(checked(lost, { dependencies: { a: '1' } }), [null, 'http_503']);
    // Nothing to compare: nothing is missing.
    assert.deepEqual(checked(lost, {}), [null, null]);
    assert.deepEqual(checked(projectRelease(packument({ '2.0.0': [0] }), '2.0.0'), HOOK), [null, null]);
    assert.deepEqual(checked({ status: 'unknown', reason: 'offline' }, HOOK), [null, null]);
    assert.deepEqual(checked(projectRelease(packument(base), '2.0.0'), null), [null, 'no_manifest']);
    assert.deepEqual(checked(projectRelease(packument(base), '2.0.0'), { dependencies: { a: '1' } }, scan([finding('trusted_dependency_age_unknown', { dep: 'a' })], { high: 0 })), [null, 'dependency_age']);
  });
  test('RELEASE CHANGE: the manifest of the archive is read, or null', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-release-'));
    try {
      assert.equal(readManifest(dir), null);
      for (const bad of ['{', '[]', 'null']) { fs.writeFileSync(path.join(dir, 'package.json'), bad); assert.equal(readManifest(dir), null); }
      fs.writeFileSync(path.join(dir, 'package.json'), '\uFEFF' + JSON.stringify(HOOK));
      assert.deepEqual(readManifest(dir), HOOK);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
  test('RELEASE CHANGE: a reason sends the alert whatever the reputation, its absence changes nothing', () => {
    const url = process.env.MUADDIB_WEBHOOK_URL;
    process.env.MUADDIB_WEBHOOK_URL = 'https://hooks.example.com/x';
    try {
      const low = scan(undefined, { reputationFactor: 0.1 });
      assert.equal(shouldSendWebhook(low, null), false);
      assert.equal(shouldSendWebhook({ ...low, _alertReason: 'new_install_command' }, null), true);
      assert.equal(shouldSendWebhook({ ...low, _alertReason: 'new_install_command' }, { score: 0 }), true);
    } finally { if (url === undefined) delete process.env.MUADDIB_WEBHOOK_URL; else process.env.MUADDIB_WEBHOOK_URL = url; }
  });

  const changesOf = (manifest, threats) => compareRelease(projectRelease(packument({ '1.0.0': [90], '2.0.0': [0] }), '2.0.0'), manifest, scan(threats)).changes;
  test('RELEASE CHANGE: the same change has the same key, another command, hook, dependency or source has its own', () => {
    const git = (name, spec) => [{ dependencies: { [name]: spec } }, [finding('git_dependency_rce', { matchedDep: name })]];
    const list = [[HOOK], [{ scripts: { preinstall: 'node b.js' } }], [{ scripts: { install: 'node a.js' } }], git('a', 'github:x/a'), git('b', 'github:x/a'), git('a', 'github:y/a')].map(a => changesOf(...a));
    assert.ok(list.every(c => c.length === 1), JSON.stringify(list));
    assert.equal(new Set(list.flat()).size, list.length);
    assert.deepEqual(changesOf(HOOK), list[0]);
    assert.deepEqual(changesOf(...git('a', 'github:x/a#other')), list[3]);
    // Both kinds are kept, and nothing without a reason to alert.
    assert.equal(changesOf({ ...HOOK, ...git('a', 'github:x/a')[0] }, git('a', 'github:x/a')[1]).length, 2);
    assert.deepEqual(compareRelease(projectRelease(packument({ '1.0.0': [90, HOOK], '2.0.0': [0] }), '2.0.0'), HOOK, scan()).changes, []);
  });
  test('RELEASE CHANGE: the scan memory holds back a known change only, for the alert and for the sandbox', () => {
    const state = require('../../src/monitor/state.js'), kept = state.getScanMemoryCache();
    const release = (...changes) => ({ ...scan(), _releaseChanges: changes }), record = r => state.recordScanMemory('pkg', 8, ['lifecycle_file_exec'], [], r._releaseChanges);
    const held = r => state.shouldSuppressByMemory('pkg', r).suppress;
    try {
      state.setScanMemoryCache(Object.create(null));
      record(release('a'));
      assert.deepEqual([held(release('a')), held(release('b')), held(release('a', 'b')), held(scan())], [true, false, false, true]);
      record(release('b')); record(scan());
      assert.deepEqual([held(release('a')), held(release('b')), held(release('c'))], [true, true, false]);
      for (let i = 0; i < 500; i++) record(release('n' + i));
      assert.ok(state.loadScanMemory().pkg.changes.length <= 200);
      assert.deepEqual([held(release('n499')), held(release('a'))], [true, false]);
    } finally { state.setScanMemoryCache(kept); }
  });
}

module.exports = { runReleaseChangeTests };
if (require.main === module) runReleaseChangeTests();
