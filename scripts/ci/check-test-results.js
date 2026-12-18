#!/usr/bin/env node
'use strict';
// CI guard on the npm test log: the run must have printed its tally, with no failure and at
// least MUADDIB_MIN_PASSED passing tests. A run that stops between suites without a RESULTS
// line, or that silently runs a fraction of the suite, fails the job even if npm exited 0.
// Usage: node scripts/ci/check-test-results.js <test-output.log>
const fs = require('fs');

const file = process.argv[2];
const floor = Number(process.env.MUADDIB_MIN_PASSED || 5000);
const fail = (msg) => { console.error(`::error::check-test-results: ${msg}`); process.exit(1); };

if (!file) fail('usage: check-test-results.js <test-output.log>');
if (!Number.isFinite(floor) || floor < 1) fail(`invalid MUADDIB_MIN_PASSED: ${process.env.MUADDIB_MIN_PASSED}`);
let log;
try { log = fs.readFileSync(file, 'utf8'); } catch (e) { fail(`cannot read ${file}: ${e.message}`); }

const all = [...log.matchAll(/^RESULTS: (\d+) passed, (\d+) failed, (\d+) skipped/gm)];
if (all.length === 0) fail('no RESULTS line: the test run stopped before its tally');
const [, passed, failed, skipped] = all[all.length - 1].map(Number);
if (failed > 0) fail(`${failed} failed`);
if (passed < floor) fail(`${passed} passed, under the floor of ${floor}: part of the suite did not run`);
console.log(`check-test-results: ${passed} passed, ${failed} failed, ${skipped} skipped (floor ${floor})`);
