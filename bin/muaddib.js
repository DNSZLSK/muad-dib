#!/usr/bin/env node
/*
 * MUAD'DIB — Supply-chain threat detection for npm & PyPI
 * Copyright (C) 2026 DNSZLSK
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License version 3,
 * as published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

if (!process.argv[2] && (!process.stdin.isTTY || !process.stdout.isTTY)) {
  console.error('Usage: muaddib <command> [options] | muaddib --help');
  process.exit(1);
}

// Auto-respawn with memory flags for evaluate command (OOM prevention)
if (process.argv[2] === 'evaluate') {
  const hasMaxOld = process.execArgv.some(a => a.includes('--max-old-space-size'));
  const hasGC = process.execArgv.some(a => a === '--expose-gc');
  if (!hasMaxOld || !hasGC) {
    const { execFileSync } = require('child_process');
    const flags = [];
    if (!hasMaxOld) flags.push('--max-old-space-size=8192');
    if (!hasGC) flags.push('--expose-gc');
    try {
      execFileSync(process.execPath, [...flags, __filename, ...process.argv.slice(2)], {
        stdio: 'inherit',
        env: process.env
      });
      process.exit(0);
    } catch (e) {
      process.exit(e.status || 1);
    }
  }
}

// Load /opt/muaddib/.env (project root) if present, BEFORE anything reads env, so
// one-shot CLI invocations (notably `report --now` / `report --resend`) see
// MUADDIB_WEBHOOK_URL even when not launched by the systemd unit that sets
// EnvironmentFile. Real environment variables are never overwritten. Optional file.
try {
  const { loadDotEnv } = require('../src/env-loader.js');
  loadDotEnv(require('path').join(__dirname, '..', '.env'));
} catch { /* non-fatal: .env is optional */ }

const { run } = require('../src/index.js');
const { updateIOCs } = require('../src/ioc/updater.js');
const { watch } = require('../src/watch.js');
const { runScraper } = require('../src/ioc/scraper.js');
const { safeInstall } = require('../src/safe-install.js');
const { buildSandboxImage, runSandbox, generateNetworkReport } = require('../src/sandbox/index.js');
const { diff, showRefs } = require('../src/diff.js');
const { initHooks, removeHooks } = require('../src/hooks-init.js');
const { showHelp, commandHelp } = require('../src/commands/help.js');
const { interactiveMenu } = require('../src/commands/interactive.js');
const { isPromptCancellation } = require('../src/utils.js');

// Global safety net: turn an unhandled async error into a clean one-line message
// instead of a raw stack trace. Ctrl-C inside an interactive prompt exits 130
// (POSIX SIGINT convention); any other error exits 1. Set MUADDIB_DEBUG=1 to see
// the full stack.
function handleFatal(err) {
  if (isPromptCancellation(err)) {
    console.log('\nCancelled.');
    process.exit(130);
  }
  console.error('[ERROR]', err && err.message ? err.message : String(err));
  if (process.env.MUADDIB_DEBUG && err && err.stack) console.error(err.stack);
  process.exit(1);
}
process.on('unhandledRejection', handleFatal);
process.on('uncaughtException', handleFatal);

const args = process.argv.slice(2);
const command = args[0];
const options = args.slice(1);

// Helper: detect --help / -h in options
const wantHelp = options.includes('--help') || options.includes('-h');

// Parse options
let target = '.';
let jsonOutput = false;
let htmlOutput = null;
let sarifOutput = null;
let cyclonedxOutput = null;
let explainMode = false;
let failLevel = 'high';
// Fail-closed opt-in (incompleteness contract): a boolean flag with no value, read
// outside the option loop (unknown '-' flags are ignored by the loop).
const failOnInconclusive = options.includes('--fail-on-inconclusive');
let webhookUrl = null;
let paranoidMode = false;
let excludeDirs = [];
let entropyThreshold = null;
let temporalMode = false;
let temporalAstMode = false;
let temporalPublishMode = false;
let temporalMaintainerMode = false;
let temporalFullMode = false;
let breakdownMode = false;
let domainFilter = null;  // P0a: --domain malware,author → filter output by risk domain
let noDeobfuscate = false;
let noModuleGraph = false;
let noReachability = false;
let configPath = null;
let autoSandbox = false;
let feedLimit = null;
let feedSeverity = null;
let feedSince = null;
let servePort = null;

for (let i = 0; i < options.length; i++) {
  if (options[i] === '--json') {
    jsonOutput = true;
  } else if (options[i] === '--html') {
    const htmlPath = options[i + 1] || 'muaddib-report.html';
    // CLI-001: Block path traversal
    if (htmlPath.includes('..')) {
      console.error('[ERROR] --html path must not contain path traversal (..)');
      process.exit(1);
    }
    htmlOutput = htmlPath;
    i++;
  } else if (options[i] === '--sarif') {
    const sarifPath = options[i + 1] || 'muaddib-results.sarif';
    // CLI-001: Block path traversal
    if (sarifPath.includes('..')) {
      console.error('[ERROR] --sarif path must not contain path traversal (..)');
      process.exit(1);
    }
    sarifOutput = sarifPath;
    i++;
  } else if (options[i] === '--cyclonedx') {
    // P1b: CycloneDX 1.5 SBOM export (https://cyclonedx.org)
    const bomPath = options[i + 1] || 'muaddib-bom.cdx.json';
    // CLI-001: Block path traversal
    if (bomPath.includes('..')) {
      console.error('[ERROR] --cyclonedx path must not contain path traversal (..)');
      process.exit(1);
    }
    cyclonedxOutput = bomPath;
    i++;
  } else if (options[i] === '--explain') {
    explainMode = true;
  } else if (options[i] === '--fail-on') {
    const val = (options[i + 1] || 'high').toLowerCase();
    const validLevels = ['critical', 'high', 'medium', 'low', 'none'];
    if (!validLevels.includes(val)) {
      console.error(`[ERROR] --fail-on must be one of: ${validLevels.join(', ')} (got: "${val}")`);
      process.exit(1);
    }
    failLevel = val;
    i++;
  } else if (options[i] === '--webhook') {
    const rawUrl = options[i + 1];
    // CLI-002: Validate webhook URL (HTTPS only, no private IPs)
    if (rawUrl) {
      try {
        const parsed = new URL(rawUrl);
        if (parsed.protocol !== 'https:') {
          console.error('[ERROR] --webhook URL must use HTTPS');
          process.exit(1);
        }
        const host = parsed.hostname.toLowerCase();
        if (/^(127\.|10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|0\.|169\.254\.|localhost$|::1$)/.test(host)) {
          console.error('[ERROR] --webhook URL must not point to a private/local address');
          process.exit(1);
        }
      } catch {
        console.error('[ERROR] --webhook URL is invalid');
        process.exit(1);
      }
    }
    webhookUrl = rawUrl;
    i++;
  } else if (options[i] === '--exclude') {
    if (options[i + 1] && !options[i + 1].startsWith('-')) {
      excludeDirs.push(options[i + 1]);
      i++;
    }
  } else if (options[i] === '--entropy-threshold') {
    const val = parseFloat(options[i + 1]);
    if (!isNaN(val) && val > 0 && val <= 8) {
      entropyThreshold = val;
    } else {
      console.error('[ERROR] --entropy-threshold must be a number between 0 and 8');
      process.exit(1);
    }
    i++;
  } else if (options[i] === '--paranoid') {
    paranoidMode = true;
  } else if (options[i] === '--temporal-full') {
    temporalFullMode = true;
  } else if (options[i] === '--temporal-ast') {
    temporalAstMode = true;
  } else if (options[i] === '--temporal-publish') {
    temporalPublishMode = true;
  } else if (options[i] === '--temporal-maintainer') {
    temporalMaintainerMode = true;
  } else if (options[i] === '--breakdown') {
    breakdownMode = true;
  } else if (options[i] === '--domain') {
    // P0a: comma-separated list of risk domains to DISPLAY (filter only, not
    // a score modifier). Valid values: malware, author, engineering,
    // vulnerability, license, unknown. Example: --domain malware,author
    const val = options[i + 1];
    if (!val || val.startsWith('-')) {
      console.error('[ERROR] --domain requires a comma-separated list (e.g. malware,author)');
      process.exit(1);
    }
    const VALID = new Set(['malware', 'author', 'engineering', 'vulnerability', 'license', 'unknown']);
    const parts = val.split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
    const invalid = parts.filter(p => !VALID.has(p));
    if (invalid.length > 0) {
      console.error('[ERROR] --domain invalid value(s): ' + invalid.join(',') + ' (valid: ' + Array.from(VALID).join('|') + ')');
      process.exit(1);
    }
    domainFilter = parts;
    i++;
  } else if (options[i] === '--no-deobfuscate') {
    noDeobfuscate = true;
  } else if (options[i] === '--no-module-graph') {
    noModuleGraph = true;
  } else if (options[i] === '--no-reachability') {
    noReachability = true;
  } else if (options[i] === '--config') {
    const cfgPath = options[i + 1];
    if (!cfgPath || cfgPath.startsWith('-')) {
      console.error('[ERROR] --config requires a file path argument');
      process.exit(1);
    }
    if (cfgPath.includes('..')) {
      console.error('[ERROR] --config path must not contain path traversal (..)');
      process.exit(1);
    }
    configPath = cfgPath;
    i++;
  } else if (options[i] === '--auto-sandbox') {
    autoSandbox = true;
  } else if (options[i] === '--temporal') {
    temporalMode = true;
  } else if (options[i] === '--limit') {
    const val = parseInt(options[i + 1], 10);
    if (!isNaN(val) && val > 0) {
      feedLimit = val;
    }
    i++;
  } else if (options[i] === '--severity') {
    feedSeverity = options[i + 1] || null;
    i++;
  } else if (options[i] === '--since') {
    feedSince = options[i + 1] || null;
    i++;
  } else if (options[i] === '--port') {
    const val = parseInt(options[i + 1], 10);
    if (!isNaN(val) && val >= 1 && val <= 65535) {
      servePort = val;
    } else {
      console.error('[ERROR] --port must be a number between 1 and 65535');
      process.exit(1);
    }
    i++;
  } else if (options[i] === '--strict') {
    // Sandbox strict mode flag (parsed here, used by sandbox commands)
  } else if (options[i] === '--no-canary') {
    // Sandbox canary disable flag (parsed here, used by sandbox commands)
  } else if (!options[i].startsWith('-')) {
    target = options[i];
  }
}

// Version check (truly non-blocking, skip for machine-readable and short-lived commands)
// Uses HTTPS to npm registry directly — no shell, no exec, works on all platforms.
// Previous approach used execFile('npm.cmd') which throws EINVAL on Windows
// because .cmd batch files require a shell to execute.
const _skipUpdate = jsonOutput || sarifOutput ||
  ['feed', 'serve', 'version', '--version', '-v', 'update', 'scrape', '--help', '-h'].includes(command);
if (!_skipUpdate) {
  try {
    const currentVersion = require('../package.json').version;
    const _https = require('https');
    const req = _https.get('https://registry.npmjs.org/muaddib-scanner/latest', { timeout: 5000 }, (res) => {
      if (res.statusCode !== 200) { res.resume(); return; }
      let data = '';
      res.on('data', chunk => { data += chunk; });
      res.on('end', () => {
        try {
          const latest = JSON.parse(data).version;
          if (!latest || latest === currentVersion) return;
          const parse = v => v.split('.').map(Number);
          const [cM, cm, cp] = parse(currentVersion);
          const [lM, lm, lp] = parse(latest);
          const isNewer = lM > cM || (lM === cM && (lm > cm || (lm === cm && lp > cp)));
          if (isNewer) {
            console.log(`\n[UPDATE] New version available: ${currentVersion} -> ${latest}`);
            console.log(`  Run: npm install -g muaddib-scanner@latest\n`);
          }
        } catch { /* ignore JSON parse errors */ }
      });
    });
    req.on('error', () => {}); // No network — skip silently
    req.setTimeout(5000, () => req.destroy());
  } catch {
    // Skip silently
  }
}


// Main
if (command === 'version' || command === '--version' || command === '-v') {
  const pkg = require('../package.json');
  console.log(`muaddib-scanner v${pkg.version}`);
  process.exit(0);
} else if (!command || command === '--help' || command === '-h') {
  if (command === '--help' || command === '-h') {
    showHelp();
  }
  interactiveMenu().catch(handleFatal);
} else if (command === 'scan') {
  if (wantHelp) showHelp('scan');
  // Hard wall-clock bound (MUADDIB_SCAN_HARD_TIMEOUT_S, default 600 s): the synchronous
  // scanners cannot be interrupted from this thread, so a watchdog thread kills the process
  // past the limit (non-zero exit, fail closed). Disarmed as soon as the scan settles.
  const disarmHardTimeout = require('../src/shared/hard-timeout.js').armHardTimeout();
  run(target, {
    json: jsonOutput,
    html: htmlOutput,
    sarif: sarifOutput,
    cyclonedx: cyclonedxOutput,
    explain: explainMode,
    failLevel: failLevel,
    failOnInconclusive: failOnInconclusive,
    webhook: webhookUrl,
    paranoid: paranoidMode,
    temporal: temporalMode || temporalFullMode,
    temporalAst: temporalAstMode || temporalFullMode,
    temporalPublish: temporalPublishMode || temporalFullMode,
    temporalMaintainer: temporalMaintainerMode || temporalFullMode,
    exclude: excludeDirs,
    entropyThreshold: entropyThreshold,
    breakdown: breakdownMode,
    domainFilter: domainFilter,
    noDeobfuscate: noDeobfuscate,
    noModuleGraph: noModuleGraph,
    noReachability: noReachability,
    configPath: configPath,
    autoSandbox: autoSandbox
  }).then(exitCode => {
    disarmHardTimeout();
    // Use process.exitCode instead of process.exit() to let pending async work
    // (the non-blocking version update check) complete before the process exits.
    process.exitCode = exitCode;
  }).catch(err => {
    disarmHardTimeout();
    console.error('[ERROR]', err.message);
    process.exitCode = 1;
  });
} else if (command === 'feed') {
  if (wantHelp) showHelp('feed');
  const { getFeed } = require('../src/threat-feed.js');
  const feedOpts = {};
  if (feedLimit) feedOpts.limit = feedLimit;
  if (feedSeverity) feedOpts.severity = feedSeverity;
  if (feedSince) feedOpts.since = feedSince;
  const result = getFeed(feedOpts);
  console.log(JSON.stringify(result, null, 2));
  process.exit(0);
} else if (command === 'serve') {
  if (wantHelp) showHelp('serve');
  const { startServer } = require('../src/serve.js');
  startServer({ port: servePort || 3000 });
  // Server runs indefinitely — no process.exit
} else if (command === 'watch') {
  if (wantHelp) showHelp('watch');
  watch(target);
} else if (command === 'update') {
  if (wantHelp) showHelp('update');
  updateIOCs().then(() => {
    process.exit(0);
  }).catch(err => {
    console.error('[ERROR]', err.message);
    process.exit(1);
  });
} else if (command === 'scrape') {
  if (wantHelp) showHelp('scrape');
  runScraper().then(result => {
    console.log(`[OK] ${result.added} new IOCs (total: ${result.total})`);
    process.exit(0);
  }).catch(err => {
    console.error('[ERROR]', err.message);
    process.exit(1);
  });
} else if (command === 'monitor') {
  if (wantHelp) showHelp('monitor');
  const testPkg = options.filter(o => !o.startsWith('-'));
  const isTemporal = options.includes('--temporal');
  const isTemporalAst = options.includes('--temporal-ast');
  const isTest = options.includes('--test');

  if (isTemporalAst && isTest) {
    const actualPkg = options.filter(o => !o.startsWith('-')).pop();
    if (!actualPkg) {
      console.log('Usage: muaddib monitor --temporal-ast --test <package-name>');
      process.exit(1);
    }
    const { detectSuddenAstChanges } = require('../src/temporal-ast-diff.js');
    console.log(`[TEMPORAL-AST] Analyzing ${actualPkg}...\n`);
    detectSuddenAstChanges(actualPkg).then(result => {
      console.log(`Package:          ${result.packageName}`);
      console.log(`Latest version:   ${result.latestVersion || 'N/A'}`);
      console.log(`Previous version: ${result.previousVersion || 'N/A'}`);
      console.log(`Suspicious:       ${result.suspicious ? 'YES' : 'NO'}`);
      if (result.metadata.latestPublishedAt) {
        console.log(`Published:        ${result.metadata.latestPublishedAt}`);
      }
      if (result.findings.length > 0) {
        console.log(`\nFindings:`);
        for (const f of result.findings) {
          console.log(`  [${f.severity}] ${f.pattern}: ${f.description}`);
        }
      } else {
        console.log(`\nNo dangerous API changes detected between the last two versions.`);
      }
      process.exit(result.suspicious ? 1 : 0);
    }).catch(err => {
      console.error(`[ERROR] ${err.message}`);
      process.exit(1);
    });
  } else if (isTemporal && isTest && testPkg.length > 0) {
    const { detectSuddenLifecycleChange } = require('../src/temporal-analysis.js');
    // Find the package name: it's the non-flag argument
    const actualPkg = options.filter(o => !o.startsWith('-')).pop();
    if (!actualPkg) {
      console.log('Usage: muaddib monitor --temporal --test <package-name>');
      process.exit(1);
    }
    console.log(`[TEMPORAL] Analyzing ${actualPkg}...\n`);
    detectSuddenLifecycleChange(actualPkg).then(result => {
      console.log(`Package:          ${result.packageName}`);
      console.log(`Latest version:   ${result.latestVersion || 'N/A'}`);
      console.log(`Previous version: ${result.previousVersion || 'N/A'}`);
      console.log(`Suspicious:       ${result.suspicious ? 'YES' : 'NO'}`);
      if (result.metadata.note) {
        console.log(`Note:             ${result.metadata.note}`);
      }
      if (result.metadata.latestPublishedAt) {
        console.log(`Published:        ${result.metadata.latestPublishedAt}`);
      }
      if (result.metadata.maintainers && result.metadata.maintainers.length > 0) {
        const names = result.metadata.maintainers.map(m => m.name || m.email).join(', ');
        console.log(`Maintainers:      ${names}`);
      }
      if (result.findings.length > 0) {
        console.log(`\nFindings:`);
        for (const f of result.findings) {
          const action = f.type === 'lifecycle_added' ? 'ADDED' : f.type === 'lifecycle_modified' ? 'MODIFIED' : 'REMOVED';
          const value = f.type === 'lifecycle_modified' ? f.newValue : f.value;
          console.log(`  [${f.severity}] ${f.script} script ${action}: "${value}"`);
        }
      } else {
        console.log(`\nNo lifecycle script changes detected between the last two versions.`);
      }
      process.exit(result.suspicious ? 1 : 0);
    }).catch(err => {
      console.error(`[ERROR] ${err.message}`);
      process.exit(1);
    });
  } else if (isTemporal && isTest) {
    console.log('Usage: muaddib monitor --temporal --test <package-name>');
    process.exit(1);
  } else {
    // Start full monitor
    const { startMonitor } = require('../src/monitor.js');
    const monitorOpts = {
      verbose: options.includes('--verbose')
    };
    startMonitor(monitorOpts).catch(err => {
      console.error('[ERROR]', err.message);
      process.exit(1);
    });
  }
} else if (command === 'daemon') {
  if (wantHelp) showHelp('daemon');
  const { startDaemon } = require('../src/daemon.js');
  startDaemon({ webhook: webhookUrl });
} else if (command === 'install' || command === 'i') {
  if (wantHelp) showHelp('install');
  const packages = options.filter(o => !o.startsWith('-'));
  const isDev = options.includes('--save-dev') || options.includes('-D');
  const isGlobal = options.includes('-g') || options.includes('--global');
  const force = options.includes('--force');
  
  if (packages.length === 0) {
    console.log('Usage: muaddib install <package> [<package>...] [--save-dev] [-g] [--force]');
    process.exit(1);
  }
  
  safeInstall(packages, { isDev, isGlobal, force }).then(result => {
    if (result.blocked && !force) {
      process.exit(1);
    }
    process.exit(0);
  }).catch(err => {
    console.error('[ERROR]', err.message);
    process.exit(1);
  });
} else if (command === 'sandbox') {
  if (wantHelp) showHelp('sandbox');
  const sandboxOpts = options.filter(o => !o.startsWith('-'));
  const packageName = sandboxOpts[0];
  const strict = options.includes('--strict');
  const canary = !options.includes('--no-canary');
  const local = options.includes('--local');
  if (!packageName) {
    console.log(commandHelp['sandbox']);
    process.exit(1);
  }

  buildSandboxImage()
    .then(() => runSandbox(packageName, { strict, canary, local }))
    .then((results) => {
      process.exit(results.suspicious ? 1 : 0);
    })
    .catch((err) => {
      console.error('[ERROR]', err.message);
      process.exit(1);
    });
} else if (command === 'sandbox-report') {
  if (wantHelp) showHelp('sandbox-report');
  const sandboxOpts = options.filter(o => !o.startsWith('-'));
  const packageName = sandboxOpts[0];
  const strict = options.includes('--strict');
  const canary = !options.includes('--no-canary');
  const local = options.includes('--local');
  if (!packageName) {
    console.log(commandHelp['sandbox-report']);
    process.exit(1);
  }

  buildSandboxImage()
    .then(() => runSandbox(packageName, { strict, canary, local }))
    .then((results) => {
      if (results.raw_report) {
        console.log(generateNetworkReport(results.raw_report));
      }
      process.exit(results.suspicious ? 1 : 0);
    })
    .catch((err) => {
      console.error('[ERROR]', err.message);
      process.exit(1);
    });
} else if (command === 'diff') {
  if (wantHelp) showHelp('diff');
  // Parse diff arguments: muaddib diff <ref> [path] [options]
  const diffArgs = options.filter(o => !o.startsWith('-'));
  const baseRef = diffArgs[0];
  const diffTarget = diffArgs[1] || '.';

  if (!baseRef) {
    showRefs('.');
    process.exit(0);
  }

  diff(diffTarget, baseRef, {
    json: jsonOutput,
    explain: explainMode,
    failLevel: failLevel,
    paranoid: paranoidMode
  }).then(exitCode => {
    process.exit(exitCode);
  }).catch(err => {
    console.error('[ERROR]', err.message);
    process.exit(1);
  });
} else if (command === 'detections') {
  if (wantHelp) showHelp('detections');
  const { loadDetections, getDetectionStats } = require('../src/monitor.js');
  const wantStats = options.includes('--stats');
  const wantJson = options.includes('--json');

  if (wantJson) {
    const data = loadDetections();
    console.log(JSON.stringify(data, null, 2));
    process.exit(0);
  }

  if (wantStats) {
    const s = getDetectionStats();
    console.log('\n  MUAD\'DIB Detection Stats\n');
    console.log(`  Total detections: ${s.total}`);
    if (Object.keys(s.bySeverity).length > 0) {
      console.log('  By severity:');
      for (const [sev, count] of Object.entries(s.bySeverity)) {
        console.log(`    ${sev}: ${count}`);
      }
    }
    if (Object.keys(s.byEcosystem).length > 0) {
      console.log('  By ecosystem:');
      for (const [eco, count] of Object.entries(s.byEcosystem)) {
        console.log(`    ${eco}: ${count}`);
      }
    }
    if (s.leadTime) {
      console.log(`  Lead time (hours): avg=${s.leadTime.avg.toFixed(1)}, min=${s.leadTime.min.toFixed(1)}, max=${s.leadTime.max.toFixed(1)} (${s.leadTime.count} entries)`);
    } else {
      console.log('  Lead time: no advisory data yet');
    }
    console.log('');
    process.exit(0);
  }

  // Default: list recent detections
  const data = loadDetections();
  const recent = data.detections.slice(-20).reverse();
  if (recent.length === 0) {
    console.log('\n  No detections recorded yet.\n');
    process.exit(0);
  }
  console.log(`\n  MUAD'DIB Recent Detections (${recent.length} of ${data.detections.length})\n`);
  for (const d of recent) {
    const lead = d.lead_time_hours != null ? ` | lead: ${d.lead_time_hours.toFixed(1)}h` : '';
    console.log(`  [${d.severity}] ${d.ecosystem}/${d.package}@${d.version} — ${d.first_seen_at}${lead}`);
    console.log(`         findings: ${d.findings.join(', ')}`);
  }
  console.log('');
  process.exit(0);
} else if (command === 'stats') {
  if (wantHelp) showHelp('stats');
  const { loadScanStats } = require('../src/monitor.js');
  const wantDaily = options.includes('--daily');
  const wantJson = options.includes('--json');

  const { storedCounts } = require('../src/monitor/scan-buckets.js');
  const data = loadScanStats();

  if (wantJson) {
    console.log(JSON.stringify(data, null, 2));
    process.exit(0);
  }

  if (wantDaily) {
    const last7 = data.daily.slice(-7);
    console.log('\n  MUAD\'DIB Scan Stats — Daily Breakdown\n');
    if (last7.length === 0) {
      console.log('  No daily data recorded yet.\n');
      process.exit(0);
    }
    console.log('  Date         Scanned  Clean  Incomplete  Suspect  Errors  FP  Confirmed  FP Rate');
    console.log('  ' + '-'.repeat(80));
    for (const d of last7) {
      const c = storedCounts(d);
      const fpRate = (d.fp_rate * 100).toFixed(1) + '%';
      console.log(`  ${d.date}   ${String(d.scanned).padStart(5)}  ${String(c.clean).padStart(5)}  ${String(c.incomplete).padStart(10)}  ${String(c.suspect).padStart(7)}  ${String(c.errors).padStart(6)}  ${String(d.false_positive).padStart(2)}  ${String(d.confirmed).padStart(9)}  ${fpRate.padStart(7)}`);
    }
    console.log('');
    process.exit(0);
  }

  // Default: global stats
  const s = data.stats, c = storedCounts(s);
  const globalDenom = s.false_positive + s.confirmed_malicious;
  const globalFpRate = globalDenom > 0 ? ((s.false_positive / globalDenom) * 100).toFixed(1) + '%' : 'N/A';

  console.log('\n  MUAD\'DIB Scan Stats\n');
  console.log(`  Total scanned:      ${s.total_scanned}`);
  console.log(`  Clean:              ${c.clean}`);
  console.log(`  Incomplete:         ${c.incomplete}`);
  console.log(`  Suspect:            ${c.suspect}`);
  console.log(`    confirmed by the sandbox:     ${c.sandbox.confirmed}`);
  console.log(`    not confirmed by the sandbox: ${c.sandbox.unconfirmed}`);
  console.log(`    sandbox without a verdict:    ${c.sandbox.inconclusive}`);
  if (c.quiet) console.log(`  Suspect, silent:    ${c.quiet} (second pass on PyPI, never alerted)`);
  console.log(`  Errors:             ${c.errors}`);
  if (c.unclassified) console.log(`  Not classified:     ${c.unclassified} (counted by an older version)`);
  console.log(`  FP rate:            ${globalFpRate}`);
  console.log('');
  process.exit(0);
} else if (command === 'fpr-live') {
  const { runFprLive } = require('../src/commands/fpr-live.js');
  const fprOpts = { json: jsonOutput };
  for (let i = 0; i < options.length; i++) {
    if (options[i] === '--since' && options[i + 1]) { fprOpts.since = options[i + 1]; i++; }
    else if (options[i] === '--trend-days' && options[i + 1]) { fprOpts.trendDays = parseInt(options[i + 1], 10); i++; }
  }
  runFprLive(fprOpts).then(() => {
    process.exit(0);
  }).catch(err => {
    console.error('[ERROR]', err.message);
    process.exit(1);
  });
} else if (command === 'shadow-report') {
  const { runShadowReport } = require('../src/commands/shadow-report.js');
  const shOpts = { json: jsonOutput };
  for (let i = 0; i < options.length; i++) {
    if (options[i] === '--since' && options[i + 1]) { shOpts.since = options[i + 1]; i++; }
    else if (options[i] === '--detector' && options[i + 1]) { shOpts.detector = options[i + 1]; i++; }
  }
  runShadowReport(shOpts).then(() => {
    process.exit(0);
  }).catch(err => {
    console.error('[ERROR]', err.message);
    process.exit(1);
  });
} else if (command === 'evaluate') {
  if (wantHelp) showHelp('evaluate');
  const { evaluate } = require('../src/commands/evaluate.js');
  const evalOpts = { json: jsonOutput };
  for (let i = 0; i < options.length; i++) {
    if (options[i] === '--benign-limit' && options[i + 1]) {
      evalOpts.benignLimit = parseInt(options[i + 1], 10);
      i++;
    } else if (options[i] === '--refresh-benign') {
      evalOpts.refreshBenign = true;
    } else if (options[i] === '--corpus-dir' && options[i + 1]) {
      evalOpts.corpusDir = options[i + 1];
      i++;
    }
  }
  evaluate(evalOpts).then(() => {
    process.exit(0);
  }).catch(err => {
    console.error('[ERROR]', err.message);
    process.exit(1);
  });
} else if (command === 'init-hooks') {
  if (wantHelp) showHelp('init-hooks');
  // Parse init-hooks arguments
  let hookType = 'auto';
  let hookMode = 'scan';

  for (let i = 0; i < options.length; i++) {
    if (options[i] === '--type' && options[i + 1]) {
      hookType = options[i + 1];
      i++;
    } else if (options[i] === '--mode' && options[i + 1]) {
      hookMode = options[i + 1];
      i++;
    }
  }

  initHooks(target, { type: hookType, mode: hookMode }).then(success => {
    process.exit(success ? 0 : 1);
  }).catch(err => {
    console.error('[ERROR]', err.message);
    process.exit(1);
  });
} else if (command === 'remove-hooks') {
  if (wantHelp) showHelp('remove-hooks');
  removeHooks(target).then(success => {
    process.exit(success ? 0 : 1);
  }).catch(err => {
    console.error('[ERROR]', err.message);
    process.exit(1);
  });
} else if (command === 'replay' || command === 'ground-truth') {
  if (wantHelp) showHelp('replay');
  const { replay } = require('../tests/ground-truth/replay.js');
  const replayOpts = {};
  for (const o of options) {
    if (o === '--verbose' || o === '-v') replayOpts.verbose = true;
    else if (o === '--json') replayOpts.json = true;
    else if (o.startsWith('GT-')) replayOpts.filterId = o;
  }
  replay(replayOpts).then(result => {
    if (!replayOpts.json) {
      process.exit(result.missed > 0 ? 1 : 0);
    }
    process.exit(0);
  }).catch(err => {
    console.error('[ERROR]', err.message);
    process.exit(1);
  });
} else if (command === 'report') {
  if (wantHelp) showHelp('report');
  if (options.includes('--now')) {
    const { sendReportNow } = require('../src/monitor.js');
    sendReportNow().then(result => {
      const color = process.stdout.isTTY;
      if (result.sent) {
        const check = color ? '\x1b[32m\u2713\x1b[0m' : '\u2713';
        console.log(`\n  ${check} ${result.message}\n`);
      } else {
        const warn = color ? '\x1b[33m!\x1b[0m' : '!';
        console.log(`\n  ${warn} ${result.message}\n`);
      }
      process.exit(result.sent ? 0 : 1);
    }).catch(err => {
      console.error('[ERROR]', err.message);
      process.exit(1);
    });
  } else if (options.includes('--resend')) {
    // Redeliver an already-persisted daily report (default: the latest) to the
    // webhook — for when the original send failed (e.g. a DNS blip). No stats
    // reconstruction; the exact persisted embed is re-sent.
    const { resendReport } = require('../src/monitor.js');
    const dateArg = options.find(o => !o.startsWith('--')) || null;
    resendReport(dateArg).then(result => {
      const color = process.stdout.isTTY;
      if (result.sent) {
        const check = color ? '\x1b[32m✓\x1b[0m' : '✓';
        console.log(`\n  ${check} ${result.message}\n`);
      } else {
        const warn = color ? '\x1b[33m!\x1b[0m' : '!';
        console.log(`\n  ${warn} ${result.message}\n`);
      }
      process.exit(result.sent ? 0 : 1);
    }).catch(err => {
      console.error('[ERROR]', err.message);
      process.exit(1);
    });
  } else if (options.includes('--status')) {
    const { getReportStatus } = require('../src/monitor.js');
    const status = getReportStatus();
    console.log('\n  MUAD\'DIB Report Status\n');
    console.log(`  Last report sent:     ${status.lastDailyReportDate || 'Never'}`);
    console.log(`  Packages scanned since: ${status.scannedSince}`);
    console.log(`  Next scheduled report:  ${status.nextReport}`);
    console.log('');
    process.exit(0);
  } else {
    console.log('Usage: muaddib report --now | --resend [YYYY-MM-DD] | --status');
    process.exit(1);
  }
} else if (command === 'relabel') {
  if (wantHelp) {
    console.log('Usage: muaddib relabel [--input <path>] [--output <path>] [--dry-run]');
    console.log('');
    console.log('Auto-relabel ML training data by checking registry takedown status.');
    console.log('Verifies each package against npm/PyPI registries:');
    console.log('  - npm 0.0.1-security → confirmed_malicious');
    console.log('  - HTTP 404 + score >= 50 → confirmed_malicious');
    console.log('  - Alive > 30 days + score < 20 → confirmed_benign');
    console.log('');
    console.log('Options:');
    console.log('  --input <path>   Input JSONL file (default: data/ml-training.jsonl)');
    console.log('  --output <path>  Output JSONL file (default: data/ml-training-relabeled.jsonl)');
    console.log('  --dry-run        Log changes without writing');
    process.exit(0);
  }
  const { relabelDataset } = require('../src/monitor/auto-labeler.js');
  let inputPath, outputPath;
  for (let i = 0; i < options.length; i++) {
    if (options[i] === '--input' && options[i + 1]) { inputPath = options[++i]; }
    else if (options[i] === '--output' && options[i + 1]) { outputPath = options[++i]; }
  }
  const dryRun = options.includes('--dry-run');
  relabelDataset({ input: inputPath, output: outputPath, dryRun }).then(summary => {
    console.log(JSON.stringify(summary, null, 2));
    process.exit(0);
  }).catch(err => {
    console.error('[ERROR]', err.message);
    process.exit(1);
  });
} else if (command === 'help') {
  // muaddib help <command> — show per-command help
  const helpCmd = options.filter(o => !o.startsWith('-'))[0];
  showHelp(helpCmd);
} else {
  // eslint-disable-next-line no-control-regex -- strips control chars from untrusted command before display
  console.log(`Unknown command: ${String(command).replace(/[\x00-\x1f\x7f-\x9f]/g, '')}`);
  console.log('Type "muaddib help" to see available commands.');
  process.exit(1);
}
