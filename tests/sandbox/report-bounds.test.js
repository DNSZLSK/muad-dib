'use strict';
// Section 5a of docker/sandbox-runner.sh: the filesystem lists of the report are bounded by
// construction (count and bytes). Paths the host scoring uses are kept first, so a package
// that creates thousands of files cannot push them out; a truncated list is reported and
// scored, never silent. The section is run by bash on generated lists (behavior, not text).
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { test, assert, addSkipped } = require('../test-utils');

function section() {
  const script = fs.readFileSync(path.join(__dirname, '..', '..', 'docker', 'sandbox-runner.sh'), 'utf8');
  const start = script.indexOf('# ── 5a. Bounded path lists');
  const end = script.indexOf('# ── 5a end', start);
  if (start < 0 || end <= start) throw new Error('section 5a not found in sandbox-runner.sh');
  return script.slice(start, end);
}

// Paths the host scoring flags (suspicious_filesystem), placed after the flood in sort order.
const SCORED = ['/usr/bin/zz-dropper', '/home/sandboxuser/zz/crontab', '/home/sandboxuser/zz/etc/cron.d/zz-job'];

function runReportBoundsTests() {
  console.log('\n=== SANDBOX REPORT BOUNDS (runner section 5a) TESTS ===\n');
  // The pipeline turns a sandbox finding into the threat 'sandbox_' + type
  // (src/pipeline/processor.js): the types emitted here must resolve to their rule.
  {
    const { scoreFindings, launcherFailureResult } = require('../../src/sandbox/index.js');
    const { getRule } = require('../../src/rules/index.js');
    const { PLAYBOOKS } = require('../../src/response/playbooks.js');
    const emitted = (r, t) => (r.findings.find(f => f.type === t) || {}).type;
    const cases = [
      ['sandbox_report_truncated', emitted(scoreFindings({ filesystem: { created: [], truncated: true } }), 'report_truncated'), 'MUADDIB-SANDBOX-017', 'MEDIUM'],
      ['sandbox_output_limit', emitted(launcherFailureResult(new Error('launcher OUTPUT_LIMIT'), 'x@1.0.0'), 'output_limit'), 'MUADDIB-SANDBOX-018', 'HIGH'],
      ['sandbox_trace_limit', emitted(launcherFailureResult(new Error('launcher TRACE_LIMIT'), 'x@1.0.0'), 'trace_limit'), 'MUADDIB-SANDBOX-019', 'HIGH']
    ];
    for (const [threat, type, id, severity] of cases) {
      test(`REPORT-BOUNDS: the emitted finding resolves to ${threat} (${id}, ${severity}) with a playbook`, () => {
        assert('sandbox_' + type === threat, `emitted type ${type} does not map to ${threat}`);
        const rule = getRule(threat);
        assert(rule.id === id && rule.severity === severity, 'rule ' + JSON.stringify({ id: rule.id, severity: rule.severity }));
        assert(typeof PLAYBOOKS[threat] === 'string' && PLAYBOOKS[threat].length > 0, 'missing playbook');
      });
    }
  }
  if (spawnSync('bash', ['-c', 'command -v jq'], { encoding: 'utf8' }).status !== 0) {
    addSkipped(6);
    console.log('  [SKIP] bash or jq not available');
    return;
  }
  const { scoreFindings } = require('../../src/sandbox/index.js');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'report-bounds-'));
  const bound = (lines, extra = '') => {
    fs.writeFileSync(path.join(dir, 'in.txt'), lines.join('\n') + (lines.length ? '\n' : ''));
    fs.rmSync(path.join(dir, 'out.json'), { force: true });
    const r = spawnSync('bash', ['-c', `${section()}\n${extra}\nbounded_paths in.txt out.json`], { encoding: 'utf8', cwd: dir });
    let out = null;
    try { out = JSON.parse(fs.readFileSync(path.join(dir, 'out.json'), 'utf8')); } catch { /* asserted by the caller */ }
    return { status: r.status, stderr: r.stderr, out, bytes: fs.existsSync(path.join(dir, 'out.json')) ? fs.statSync(path.join(dir, 'out.json')).size : -1 };
  };
  const flood = Array.from({ length: 50000 }, (_, i) => `/home/sandboxuser/flood/${String(i).padStart(5, '0')}.txt`);
  try {
    test('REPORT-BOUNDS: 50 000 created files are bounded and every scored path is kept', () => {
      const r = bound([...flood, ...SCORED].sort());
      assert(r.out, 'bounded_paths must write its JSON, status ' + r.status + ' ' + String(r.stderr).slice(0, 200));
      assert(r.out.total === 50003 && r.out.truncated === true, 'total and truncated, got ' + JSON.stringify({ total: r.out.total, truncated: r.out.truncated }));
      for (const p of SCORED) assert(r.out.items.includes(p), 'scored path dropped by the truncation: ' + p);
      assert(r.out.items.length <= 1000 && r.bytes <= 140 * 1024, `the list must stay bounded, got ${r.out.items.length} items, ${r.bytes} bytes`);
    });

    test('REPORT-BOUNDS: a list under the bound is kept whole and not marked truncated', () => {
      const few = ['/dev/shm/a', '/home/sandboxuser/.npm/_logs/x.log', ...SCORED];
      const r = bound(few);
      assert(r.out && r.out.truncated === false && r.out.total === few.length, 'got ' + JSON.stringify(r.out));
      assert(JSON.stringify(r.out.items) === JSON.stringify(few), 'every path kept in order');
    });

    test('REPORT-BOUNDS: after a flood, the host still scores every kept scored path', () => {
      const r = bound([...flood, ...SCORED].sort());
      const s = scoreFindings({ filesystem: { created: r.out.items, truncated: r.out.truncated } });
      const flagged = s.findings.filter(f => f.type === 'suspicious_filesystem').map(f => f.evidence).sort();
      assert(JSON.stringify(flagged) === JSON.stringify([...SCORED].sort()), 'each scored path must still produce its finding, got ' + JSON.stringify(flagged));
    });

    test('REPORT-BOUNDS: a failed bound is reported as truncated, never as an empty clean list', () => {
      const r = bound(['/dev/shm/a'], 'jq() { return 1; }');
      assert(r.out && r.out.truncated === true && r.out.items.length === 0, 'got ' + JSON.stringify(r.out));
    });

    test('REPORT-BOUNDS: a truncated filesystem list is a MEDIUM finding under the alert threshold', () => {
      const s = scoreFindings({ filesystem: { created: ['/dev/shm/a'], truncated: true } });
      const f = s.findings.find(x => x.type === 'report_truncated');
      assert(f && f.severity === 'MEDIUM', 'truncation must be reported, got ' + JSON.stringify(s.findings));
      assert(s.score > 0 && s.score < 20, 'visible but under the alert threshold alone, got ' + s.score);
    });

    test('REPORT-BOUNDS: an untruncated filesystem list adds no finding', () => {
      const s = scoreFindings({ filesystem: { created: ['/dev/shm/a'], truncated: false } });
      assert(!s.findings.some(x => x.type === 'report_truncated') && s.score === 0, 'got ' + JSON.stringify(s));
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

module.exports = { runReportBoundsTests };
