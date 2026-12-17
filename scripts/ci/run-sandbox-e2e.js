'use strict';
// Runs the sandbox runner end-to-end test alone (CI workflow sandbox-e2e.yml).
// A skipped run (no Docker, image build failed) is a failure here: the job exists to run it.
const { runSandboxRunnerE2ETests } = require('../../tests/integration/sandbox-runner-e2e.test');
const { getCounters } = require('../../tests/test-utils');

(async () => {
  await runSandboxRunnerE2ETests();
  const { passed, failed, skipped, failures } = getCounters();
  console.log(`RESULTS: ${passed} passed, ${failed} failed, ${skipped} skipped`);
  for (const f of failures || []) console.log(` - ${f.name || ''}: ${String(f.error || f.message || f).split('\n')[0]}`);
  process.exitCode = failed > 0 || skipped > 0 || passed === 0 ? 1 : 0;
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
