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

const fs = require('fs');
const path = require('path');
const { readManifestFile } = require('../shared/package-manifest.js');
const { getRule, getRuleDomain } = require('../rules/index.js');
const { getPlaybook } = require('../response/playbooks.js');
const { computeReachableFiles, computeReachableFunctions } = require('../scanner/reachability.js');
const { correlatePhantomGyp } = require('../scanner/phantom-gyp.js');
const { correlateInstallNativeDropExec } = require('../scanner/native-drop-exec.js');
const { applyFPReductions, applyCompoundBoosts, calculateRiskScore, getSeverityWeights, getFindingConfidence, CONFIDENCE_FACTORS, applyContextualFPCaps, applySingleFireCriticalFloor, applyReputationFactor, applyMatureStableCap, applySandboxVerdict, applyDeltaMultiplier, applyStringIocCorroboration } = require('../scoring.js');
const { loadPriorVersionSignatures, computeSignatures, saveCachedSignatures } = require('../scoring/delta-multiplier.js');
const { annotateConfidenceTiers } = require('../rules/confidence-tiers.js');
const { buildIntentPairs } = require('../intent-graph.js');
const { networkDestinationsAllBenign } = require('../sdk-destination.js');
const { debugLog } = require('../utils.js');
const { getPackageMetadata } = require('../scanner/npm-registry.js');
const { checkReleaseZero } = require('../scanner/release-zero.js');
const { checkUnclaimedMaintainerEmail, checkCompromisedDomain } = require('../scanner/email-domain.js');
const { getPyPIPackageMetadata } = require('../scanner/pypi-registry.js');
const { runPyPIMaintainerChecks } = require('../scanner/pypi-maintainer.js');
const { checkPyPIReleaseZero } = require('../scanner/pypi-release-zero.js');
const { detectScannedPackageName } = require('../scanner/python.js');
const { getIncomplete, describe: describeIncomplete } = require('../shared/completeness.js');

// Auto-sandbox compound trigger : optional out-of-tree dependency. Lazy-load
// it so the pipeline still works when the file is absent (some dev machines
// have it untracked, CI does not). When missing, evaluateSandboxTrigger
// degrades to a no-op {shouldRun:false} so the auto-sandbox branch skips.
let _sandboxTriggerCache = null;
function evaluateSandboxTrigger(threats, prelimScore) {
  if (_sandboxTriggerCache === null) {
    try {
      _sandboxTriggerCache = require('../sandbox/compound-triggers.js').evaluateSandboxTrigger;
    } catch {
      _sandboxTriggerCache = () => ({ shouldRun: false });
    }
  }
  return _sandboxTriggerCache(threats, prelimScore);
}

/**
 * Process raw threats: sandbox integration, dedup, compounds, FP reductions,
 * intent analysis, enrichment, and scoring.
 * @param {Array} threats - Raw threats array (mutated: sandbox threats pushed)
 * @param {string} targetPath - Directory being scanned
 * @param {object} options - CLI options
 * @param {Array} pythonDeps - Detected Python dependencies
 * @param {string[]} warnings - Warnings array
 * @returns {Promise<{result: object, deduped: Array, enrichedThreats: Array, sandboxData: object|null, pythonInfo: object|null, breakdown: Array, mostSuspiciousFile: string|null, maxFileScore: number, packageScore: number, globalRiskScore: number, scannerErrors: Array}>}
 */
async function process(threats, targetPath, options, pythonDeps, warnings, scannerErrors) {
  // Auto-sandbox: surgical trigger only when a sandbox-friendly compound
  // matches AND the preliminary score is in the borderline window [15, 35].
  // See src/sandbox/compound-triggers.js for the 6 compounds and rationale.
  // Score < 15 = clean, no need to run; score > 35 = already definitive,
  // no second-tier verdict needed. The verdict is then applied below via
  // applySandboxVerdict (floor at 75/60 for malicious, -8 for clean).
  if (options.autoSandbox && !options.sandboxResult) {
    const critCount = threats.filter(t => t.severity === 'CRITICAL').length;
    const highCount = threats.filter(t => t.severity === 'HIGH').length;
    const prelimScore = Math.min(100, critCount * 25 + highCount * 10);
    const sandboxTrigger = evaluateSandboxTrigger(threats, prelimScore);
    if (sandboxTrigger.shouldRun) {
      try {
        const { isDockerAvailable, buildSandboxImage, runSandbox } = require('../sandbox/index.js');
        if (isDockerAvailable()) {
          console.log(`\n[AUTO-SANDBOX] Compound "${sandboxTrigger.compound}" matched (score ~${prelimScore}) - triggering sandbox analysis...`);
          const built = await buildSandboxImage();
          if (built) {
            const sbResult = await runSandbox(targetPath, {
              local: true,
              strict: false,
              compound: sandboxTrigger.compound,
              watchpoints: sandboxTrigger.watchpoints
            });
            if (sbResult && Array.isArray(sbResult.findings)) {
              if (sbResult.meta) {
                sbResult.meta.compound = sandboxTrigger.compound;
                sbResult.meta.watchpoints = sandboxTrigger.watchpoints;
              } else {
                sbResult.meta = { compound: sandboxTrigger.compound, watchpoints: sandboxTrigger.watchpoints };
              }
              options.sandboxResult = sbResult;
            }
          }
        } else {
          debugLog('[AUTO-SANDBOX] Docker not available - skipping sandbox');
        }
      } catch (e) {
        debugLog('[AUTO-SANDBOX] Error:', e && e.message);
      }
    } else {
      debugLog('[AUTO-SANDBOX] No compound matched (score ~' + prelimScore + ') - ' + sandboxTrigger.reason);
    }
  }

  // Sandbox integration
  let sandboxData = null;
  if (options.sandboxResult && Array.isArray(options.sandboxResult.findings)) {
    const sr = options.sandboxResult;
    const pkg = sr.raw_report?.package || 'unknown';
    sandboxData = {
      package: pkg,
      score: sr.score,
      severity: sr.severity,
      findings: sr.findings,
      network: sr.raw_report?.network || null
    };
    for (const f of sr.findings) {
      threats.push({
        type: 'sandbox_' + f.type,
        severity: f.severity,
        message: f.detail,
        file: `[SANDBOX] ${pkg}`
      });
    }
  }

  // Deduplicate: same file + same type + same message = show once with count
  const deduped = [];
  const seen = new Map();
  for (const t of threats) {
    const key = `${t.file}::${t.type}::${t.message}`;
    if (seen.has(key)) {
      seen.get(key).count++;
    } else {
      const entry = { ...t, count: 1 };
      seen.set(key, entry);
      deduped.push(entry);
    }
  }

  // Reachability analysis: determine which files are reachable from entry points
  // For the second pass on a PyPI package (monitor/pypi-wide.js), package.json is a file like another one: it does not
  // say what pip runs, nor which package this is.
  const { pypiWide } = options;
  let reachableFiles = null;
  let reachableFunctions = null; // FPR plan C2 : intra-file fn-level reachability
  if (!options.noReachability && !pypiWide) {
    try {
      const reachability = computeReachableFiles(targetPath);
      if (!reachability.skipped) {
        reachableFiles = reachability.reachableFiles;
      }
    } catch (e) {
      debugLog('[REACHABILITY] error:', e?.message);
      // Graceful fallback — treat all files as reachable
    }
    // FPR plan C2 : function-level reachability. Default ON since v2.11.9 after
    // measuring -2.0 pp FPR (curated 11.4% -> 9.4%) with zero TPR/ADR regression
    // on the full evaluation corpus (1054 packages). Opt-out via
    // MUADDIB_FN_REACHABILITY=0. Activated only when file-level reachability
    // succeeded (otherwise no entry-point context to seed from).
    if (reachableFiles && globalThis.process.env.MUADDIB_FN_REACHABILITY !== '0') {
      try {
        reachableFunctions = computeReachableFunctions(targetPath, reachableFiles);
      } catch (e) {
        debugLog('[FN-REACHABILITY] error:', e?.message);
        reachableFunctions = null;
      }
    }
  }

  // Read package name and dependencies for FP reduction heuristics
  let packageName = null;
  let packageDeps = null;
  let packageVersion = null;
  let _pkgMeta = null; // v2.10.97: full pkg metadata for contextual FP caps
  try {
    const pkgPath = path.join(targetPath, 'package.json');
    if (fs.existsSync(pkgPath)) {
      const pkgData = readManifestFile(pkgPath);
      packageName = pkgData.name || null;
      packageDeps = pkgData.dependencies || null;
      packageVersion = (typeof pkgData.version === 'string') ? pkgData.version : null;
      _pkgMeta = {
        name: pkgData.name,
        version: packageVersion,
        scripts: pkgData.scripts || {},
        description: pkgData.description || '',
        homepage: pkgData.homepage || (typeof pkgData.repository === 'string' ? pkgData.repository : (pkgData.repository && pkgData.repository.url) || ''),
        dependencies: pkgData.dependencies,
        devDependencies: pkgData.devDependencies,
        // v2.11.22 — used by F9 (mcp_server_env_access) identity check.
        keywords: Array.isArray(pkgData.keywords) ? pkgData.keywords : undefined,
        bin: pkgData.bin,
      };
    }
  } catch { /* graceful fallback */ }

  // FPR plan Chantier 4 + 5 wiring : fetch npm registry packument and attach
  // it as _pkgMeta.npmRegistryMeta so applyReputationFactor, applyMatureStable-
  // Cap, and applyDeltaMultiplier can fire. getPackageMetadata has an in-
  // process cache, so repeated scans of the same package hit the cache and
  // never re-fetch. Network failure / unknown package -> returns null and all
  // downstream functions degrade gracefully.
  //
  // Default ON since v2.11.9. To skip the fetch entirely (air-gap, offline CI,
  // perf-critical batch), set MUADDIB_NO_REGISTRY_FETCH=1 — this disables the
  // 3 metadata-dependent gates (METADATA_FACTOR, MATURE_CAP, DELTA_MODE) in
  // one shot. Individual gates can still be turned off via their own =0 flag.
  if (pypiWide) {
    // No npm package to ask about: the name in package.json may be the one of any other package.
  } else if (
    packageName &&
    _pkgMeta &&
    options &&
    Object.prototype.hasOwnProperty.call(options, 'npmRegistryMeta')
  ) {
    // The monitor fetched the registry metadata ONCE on the main thread (shared
    // http-limiter, warm temporal cache) and passed it via scanContext.npmRegistry-
    // Meta. Consume it here instead of re-fetching: a per-worker getPackageMetadata()
    // runs on the worker's OWN module-level limiter, so N worker_threads = N
    // uncoordinated limiters → ~Nx npm throughput → 429 storms. Strict semantics —
    // the key being present (even null) means "main already handled it"; a null
    // value (main fetch failed) leaves the gates to no-op, identical to a failed
    // fetch (best-effort metadata signals stay silent). CLI / `muaddib replay`
    // never set the key → the else-if fetch path below is unchanged.
    const injected = options.npmRegistryMeta;
    if (injected) {
      // Attach the scanned version (getPackageMetadata never sets it) so
      // applyMatureStableCap can require scan_version === latest_version — a
      // historical compromised version must not inherit live "stable" reputation.
      if (injected.scan_version == null && packageVersion != null) {
        injected.scan_version = packageVersion;
      }
      _pkgMeta.npmRegistryMeta = injected;
    }
  } else if (
    packageName &&
    _pkgMeta &&
    globalThis.process.env.MUADDIB_NO_REGISTRY_FETCH !== '1' &&
    (
      globalThis.process.env.MUADDIB_METADATA_FACTOR !== '0' ||
      globalThis.process.env.MUADDIB_MATURE_CAP !== '0' ||
      globalThis.process.env.MUADDIB_DELTA_MODE !== '0'
    )
  ) {
    try {
      const meta = await getPackageMetadata(packageName);
      if (meta) {
        // Attach the scanned version so applyMatureStableCap can require
        // scan_version === latest_version. Without this gate, scanning a
        // historical compromised version (e.g. eslint-scope 3.7.2, chalk
        // 5.6.1) would inherit the live registry's "stable" reputation and
        // mask the attack.
        meta.scan_version = packageVersion;
        _pkgMeta.npmRegistryMeta = meta;
      }
    } catch (err) {
      debugLog('[REGISTRY-META] fetch failed for ' + packageName + ': ' + err.message);
    }
  }

  // F2 — release_zero detection. Fires when local package.json version is
  // "0", "0.0", or "0.0.0" AND EITHER install scripts are present OR registry
  // says publish age <30d. Helper returns null when conjunction unmet → no FP
  // on abandoned-but-honest placeholders. See src/scanner/release-zero.js.
  try {
    const rz = checkReleaseZero(packageVersion, _pkgMeta && _pkgMeta.scripts, _pkgMeta && _pkgMeta.npmRegistryMeta);
    if (rz) deduped.push(rz);
  } catch (err) {
    debugLog('[RELEASE-ZERO] check failed: ' + err.message);
  }

  // F3 — unclaimed maintainer email domain (DNS MX). Best-effort, silent on
  // network failure (per feedback_weak_signals_composite_scoring). Severity
  // HIGH × confidence medium = 8.5 points isolated → composite-only signal.
  // Skipped automatically when MUADDIB_NO_REGISTRY_FETCH=1 (no meta available)
  // or MUADDIB_EMAIL_DOMAIN_CHECK=0 (explicit opt-out).
  //
  // F1 — RDAP compromised email domain. Same best-effort + silent contract.
  // Severity HIGH × confidence high = 10 points isolated → composite-only.
  // Opt-out via MUADDIB_RDAP_CHECK=0.
  if (_pkgMeta && _pkgMeta.npmRegistryMeta) {
    try {
      const emailThreats = await checkUnclaimedMaintainerEmail(_pkgMeta.npmRegistryMeta);
      for (const t of emailThreats) deduped.push(t);
    } catch (err) {
      debugLog('[EMAIL-DOMAIN] check failed: ' + err.message);
    }
    try {
      // shadowCtx identifies the package in shadow-divergence records (V2
      // candidate semantics logged alongside V1 — zero effect on threats).
      const rdapThreats = await checkCompromisedDomain(_pkgMeta.npmRegistryMeta, {
        shadowCtx: { name: packageName, version: packageVersion, ecosystem: 'npm' }
      });
      for (const t of rdapThreats) deduped.push(t);
    } catch (err) {
      debugLog('[RDAP] check failed: ' + err.message);
    }
  }

  // ───── PyPI side — same shape as the npm block above (v2.11.47, Phase 2) ─────
  // Fetch PyPI registry metadata for the scanned package iff we can identify it
  // (pyproject.toml / setup.py / setup.cfg). Same MUADDIB_NO_REGISTRY_FETCH
  // master switch. Failure mode: silent (returns null), all downstream PyPI
  // checks degrade gracefully.
  if (
    _pkgMeta &&
    globalThis.process.env.MUADDIB_NO_REGISTRY_FETCH !== '1'
  ) {
    let pypiPackageName = null;
    try {
      pypiPackageName = detectScannedPackageName(targetPath);
    } catch (err) {
      debugLog('[PYPI-NAME] detect failed: ' + err.message);
    }
    if (pypiPackageName) {
      try {
        const pypiMeta = await getPyPIPackageMetadata(pypiPackageName);
        if (pypiMeta) {
          _pkgMeta.pypiPackageName = pypiPackageName;
          _pkgMeta.pypiRegistryMeta = pypiMeta;
        }
      } catch (err) {
        debugLog('[PYPI-REGISTRY-META] fetch failed for ' + pypiPackageName + ': ' + err.message);
      }
    }
  }

  if (_pkgMeta && _pkgMeta.pypiRegistryMeta) {
    // PYPI-003 — release-zero (v0.x.x + age <30d). MEDIUM, composite-only.
    try {
      const rz = checkPyPIReleaseZero(_pkgMeta.pypiRegistryMeta.latest_version, _pkgMeta.pypiRegistryMeta);
      if (rz) deduped.push(rz);
    } catch (err) {
      debugLog('[PYPI-RELEASE-ZERO] check failed: ' + err.message);
    }
    // MAINTAINER-005 + MAINTAINER-006, PyPI-flavoured (file → pyproject.toml,
    // wording mentions PyPI). Same env opt-outs as npm
    // (MUADDIB_EMAIL_DOMAIN_CHECK=0, MUADDIB_RDAP_CHECK=0).
    try {
      const pypiThreats = await runPyPIMaintainerChecks(
        _pkgMeta.pypiPackageName,
        _pkgMeta.pypiRegistryMeta
      );
      for (const t of pypiThreats) deduped.push(t);
    } catch (err) {
      debugLog('[PYPI-MAINTAINER] check failed: ' + err.message);
    }
  }

  // Cross-scanner compound: detached_process + suspicious_dataflow in same file
  // Catches cases where credential flow is detected by dataflow scanner, not AST scanner
  {
    const DIST_RE = /(?:^|[/\\])(?:dist|build|out|output)[/\\]|\.min\.js$|\.bundle\.js$/i;
    const fileMap = Object.create(null);
    for (const t of deduped) {
      if (t.file) {
        if (!fileMap[t.file]) fileMap[t.file] = [];
        fileMap[t.file].push(t);
      }
    }
    for (const file of Object.keys(fileMap)) {
      // Skip dist/build files — bundler aggregation creates coincidental co-occurrence
      // of detached_process + suspicious_dataflow. Real DPRK attacks target root files.
      if (DIST_RE.test(file)) continue;
      const fileThreats = fileMap[file];
      const hasDetached = fileThreats.some(t => t.type === 'detached_process');
      const hasCredFlow = fileThreats.some(t => t.type === 'suspicious_dataflow');
      const alreadyCompound = fileThreats.some(t => t.type === 'detached_credential_exfil');
      if (hasDetached && hasCredFlow && !alreadyCompound) {
        // FP gate (segment A): skip when the file's network destinations are ALL
        // first-party/local/provider (legit SDK/agent), not exfil. Unknown/suspicious/
        // public-IP host — or unreadable file — keeps it firing (confirmed-benign only).
        let destAllBenign = false;
        try { destAllBenign = networkDestinationsAllBenign(fs.readFileSync(path.join(targetPath, file), 'utf8')); } catch { /* unreadable → not benign */ }
        if (!destAllBenign) {
          deduped.push({
            type: 'detached_credential_exfil',
            severity: 'CRITICAL',
            message: 'Detached process + credential dataflow — background exfiltration (cross-scanner compound).',
            file,
            count: 1
          });
        }
      }
    }
  }

  // Audit v3 B6: lifecycle_file_exec compound — lifecycle script referencing a local JS file
  // that contains HIGH/CRITICAL threats is a strong indicator of install-time malware.
  {
    const lifecycleThreats = deduped.filter(t => t.type === 'lifecycle_script' && t.file === 'package.json');
    if (lifecycleThreats.length > 0) {
      // Extract referenced JS files from lifecycle script messages
      // Pattern: "node xxx.js", "node ./xxx.js", "node lib/setup.js"
      const NODE_FILE_RE = /\bnode\s+(?:\.\/)?([^\s"';&|]+\.(?:js|mjs|cjs))\b/;
      const referencedFiles = new Set();
      for (const lt of lifecycleThreats) {
        const match = lt.message && NODE_FILE_RE.exec(lt.message);
        if (match) referencedFiles.add(match[1]);
      }
      // Also check raw package.json scripts for file references
      try {
        const pkgPath = path.join(targetPath, 'package.json');
        if (fs.existsSync(pkgPath)) {
          const pkgData = readManifestFile(pkgPath);
          const scripts = pkgData.scripts || {};
          const LIFECYCLE_NAMES = ['preinstall', 'install', 'postinstall', 'preuninstall', 'postuninstall', 'prepare'];
          for (const name of LIFECYCLE_NAMES) {
            if (scripts[name]) {
              const m = NODE_FILE_RE.exec(scripts[name]);
              if (m) referencedFiles.add(m[1]);
            }
          }
        }
      } catch { /* ignore */ }

      if (referencedFiles.size > 0) {
        // Check if any referenced file has HIGH/CRITICAL threats
        const HIGH_SEV = new Set(['HIGH', 'CRITICAL']);
        for (const refFile of referencedFiles) {
          const normalizedRef = refFile.replace(/\\/g, '/');
          const fileThreats = deduped.filter(t =>
            t.file && t.file.replace(/\\/g, '/') === normalizedRef &&
            HIGH_SEV.has(t.severity)
          );
          if (fileThreats.length > 0) {
            const threatTypes = [...new Set(fileThreats.map(t => t.type))].join(', ');
            deduped.push({
              type: 'lifecycle_file_exec',
              severity: 'CRITICAL',
              message: `Lifecycle script executes ${refFile} which contains ${fileThreats.length} HIGH/CRITICAL threat(s): ${threatTypes}`,
              file: 'package.json',
              count: 1,
              compound: true
            });
            break; // One compound per package is enough
          }
        }
      }
    }
  }

  // FP reduction: legitimate frameworks produce high volumes of certain threat types.
  // A malware package typically has 1-3 occurrences, not dozens.
  // A repository checkout runs its .github/workflows (CI of the scanned project); a downloaded
  // package never does for its consumer. npm pack never ships .git, and a crafted archive that
  // adds one can only raise workflow findings, never lower anything. The monitor scans
  // downloaded archives: always package context there.
  const repositoryCheckout = !options.monitorMode && fs.existsSync(path.join(targetPath, '.git'));
  applyFPReductions(deduped, reachableFiles, pypiWide ? null : packageName, pypiWide ? null : packageDeps, reachableFunctions, { repositoryCheckout });

  // FPR plan Chantier 3 - delta-aware decay. Threats present in the last 3
  // published versions (and not HC/IOC) decay to LOW. Default ON since v2.11.9.
  // Opt-out: MUADDIB_DELTA_MODE=0 (or set MUADDIB_NO_REGISTRY_FETCH=1 to skip
  // the registry fetch upstream). No-op when registry meta is absent (CLI
  // scans on private packages, offline, or unknown package).
  let _deltaResult = null;
  if (
    packageName && packageVersion &&
    _pkgMeta && _pkgMeta.npmRegistryMeta &&
    globalThis.process.env.MUADDIB_DELTA_MODE !== '0'
  ) {
    try {
      const packument = _pkgMeta.npmRegistryMeta.packument || _pkgMeta.npmRegistryMeta;
      const priorSigs = loadPriorVersionSignatures(packageName, packageVersion, packument);
      _deltaResult = applyDeltaMultiplier(deduped, priorSigs);
    } catch (e) {
      debugLog('[DELTA] error:', e?.message);
      _deltaResult = null;
    }
  }

  // Compound scoring: inject synthetic CRITICAL threats when co-occurring types
  // indicate unambiguous malice. Applied AFTER FP reductions to recover signals
  // that were individually downgraded (count-based, dist, reachability, delta).
  applyCompoundBoosts(deduped, targetPath);

  // Phase 1b — Phantom-Gyp compound: a configure-time <!(node x.js) sink in binding.gyp
  // × the invoked file's INDEPENDENT malice verdict (from the AST/dataflow/module-graph
  // findings already in `deduped`) → CRITICAL gyp_phantom_exec. Runs here so it sees the
  // full post-scan, post-FP-reduction verdict set. FP≈0 by construction (it only ever
  // ADDS a finding when the invoked file is independently judged malicious).
  correlatePhantomGyp(deduped, targetPath);

  // install_native_drop_exec compound (COMPOUND-020): a preinstall/install/postinstall
  // hook running `node x.js`, where x.js reads package-BUNDLED bytes (local read /
  // decompress / inline base64), writes them to an executable file, and spawns that
  // written path — with NO network fetch (the stealthy bundled variant, distinct from
  // download-and-execute). The jscrambler@8.14.0 shape (Socket 2026-07-11), which trips
  // zero per-file rules. FP≈0 by construction. Runs here on the full post-FP verdict set.
  correlateInstallNativeDropExec(deduped, targetPath);

  // Intent coherence analysis: detect source→sink pairs within files
  // Pass targetPath for destination-aware SDK pattern detection
  const intentResult = buildIntentPairs(deduped, targetPath);
  // Add intent threats to deduped before enrichment so they get rules/playbooks
  if (intentResult.intentThreats) {
    for (const it of intentResult.intentThreats) {
      // Respect reachability: downgrade intent threats in unreachable files
      if (reachableFiles && reachableFiles.size > 0 && it.file) {
        const normalizedFile = it.file.replace(/\\/g, '/');
        if (!reachableFiles.has(normalizedFile)) {
          it.severity = 'LOW';
          it.unreachable = true;
        }
      }
      deduped.push(it);
    }
  }

  // String-IOC corroboration (package level): decides whether CRITICAL
  // ioc_string_match findings are decisive (score floor, MT-1 bypass) or, for
  // an uncorroborated multi-family IOC catalog, informational. Runs on the full
  // verdict set (compounds and intent threats included), before tiering and
  // enrichment so the downgrade is reflected in points.
  applyStringIocCorroboration(deduped);

  // FPR plan Chantier 6 - tag every threat with its confidence tier so the
  // CLI / JSON / SARIF formatters can filter to verified+high by default and
  // evaluate.js can report a "FPR perceived" headline alongside "FPR all".
  // Annotation reads severity AFTER all FP reductions, so reductions trail
  // (count_threshold, unreachable, delta_stable, ...) influences the tier.
  annotateConfidenceTiers(deduped);

  // Enrich each threat with rules
  const enrichedThreats = deduped.map(t => {
    const rule = getRule(t.type);
    const confidence = getFindingConfidence(t, rule);
    const confFactor = CONFIDENCE_FACTORS[confidence] || 1.0;
    const points = Math.round((getSeverityWeights()[t.severity] || 0) * confFactor);
    return {
      ...t,
      rule_id: rule.id || t.type,
      rule_name: rule.name || t.type,
      confidence: confidence || 'medium',
      confidenceTier: t.confidenceTier || 'medium',
      // P0a — Risk Domains taxonomy (inspired by Phylum's 5-domain model).
      // Lets downstream tooling filter by risk category (malware/author/
      // engineering/vulnerability/license) without re-mapping threat types.
      domain: getRuleDomain(t.type),
      references: rule.references || [],
      mitre: t.mitre || rule.mitre,
      playbook: getPlaybook(t.type),
      points
    };
  });

  // Build score breakdown sorted by impact (descending)
  const breakdown = enrichedThreats
    .map(t => ({ rule: t.rule_id, type: t.type, points: t.points, reason: t.message }))
    .sort((a, b) => b.points - a.points);

  // Per-file max scoring (v2.2.11) with intent graph bonus
  const {
    riskScore, riskLevel, globalRiskScore,
    maxFileScore, packageScore, mostSuspiciousFile, fileScores,
    criticalCount, highCount, mediumCount, lowCount
  } = calculateRiskScore(deduped, intentResult);

  // v2.10.96: stat each file that carries a threat and expose sizes on the
  // scan result. Used by ML cluster-FP features (bundle_without_install_scripts)
  // to replace the bundle-path-shape proxy with a real ">100KB" check.
  // Cost: one statSync per unique threatened file (typically <30); same
  // operation already runs elsewhere in the pipeline (executor.js:251).
  const fileSizes = {};
  for (const rel of Object.keys(fileScores)) {
    if (!rel || rel === '(unknown)' || rel.startsWith('[SANDBOX]')) continue;
    try {
      const abs = path.isAbsolute(rel) ? rel : path.join(targetPath, rel);
      const st = fs.statSync(abs);
      if (st.isFile()) fileSizes[rel] = st.size;
    } catch {
      // File removed between scan and stat, or unreadable: skip silently.
    }
  }

  // Python scan metadata
  const pythonInfo = pythonDeps.length > 0 ? {
    dependencies: pythonDeps.length,
    files: [...new Set(pythonDeps.map(d => path.relative(targetPath, d.file) || d.file))],
    threats: threats.filter(t => t.type === 'pypi_malicious_package' || t.type === 'pypi_typosquat_detected').length
  } : null;

  // FPR plan Chantier 6 - tier counts let downstream metrics report FPR
  // perceived (verified + high) alongside FPR all. The CLI reads these to
  // decide whether to print a finding by default vs hide behind --show-low.
  const tierCounts = { verified: 0, high: 0, medium: 0, low: 0 };
  for (const t of deduped) {
    const tier = t.confidenceTier || 'medium';
    if (tierCounts[tier] !== undefined) tierCounts[tier]++;
  }
  const perceivedFlagged = tierCounts.verified + tierCounts.high;

  // Incompleteness contract (architecture lot 1): a bound or timeout hit during
  // the scan makes the analysis INCONCLUSIVE. Score and riskLevel are unchanged
  // (orthogonal); the outputs must never present such a scan as SAFE.
  const incomplete = getIncomplete();
  const analysisStatus = incomplete.length > 0 ? 'INCONCLUSIVE' : 'COMPLETE';
  if (incomplete.length > 0) {
    warnings.push('Analysis INCONCLUSIVE - an internal bound was reached, findings may be missing: ' +
      incomplete.map(describeIncomplete).join('; '));
  }

  const result = {
    target: targetPath,
    timestamp: new Date().toISOString(),
    threats: enrichedThreats,
    python: pythonInfo,
    summary: {
      total: deduped.length,
      critical: criticalCount,
      high: highCount,
      medium: mediumCount,
      low: lowCount,
      riskScore,
      riskLevel,
      analysisStatus,
      globalRiskScore,
      maxFileScore,
      packageScore,
      mostSuspiciousFile,
      fileScores,
      fileSizes,
      breakdown,
      // C6 : confidence tier rollup
      tierCounts,
      perceivedFlagged
    },
    sandbox: sandboxData,
    analysis: { status: analysisStatus, incomplete },
    warnings: warnings.length > 0 ? warnings : undefined,
    scannerErrors: scannerErrors.length > 0 ? scannerErrors : undefined
  };

  // v2.10.97: contextual FP post-filter — deterministic score caps for
  // packages matching well-known FP clusters (100% precision, 302 human labels).
  const fpCaps = applyContextualFPCaps(result, pypiWide ? null : _pkgMeta);
  if (fpCaps.length > 0) {
    debugLog('[FP-CAP] ' + (packageName || targetPath) + ': ' +
      fpCaps.map(c => c.feature + (c.cap > 0 ? '→MAX' + c.cap : '→suppress')).join(', ') +
      ' → score=' + result.summary.riskScore);
  }

  // FPR plan Chantier 5 : mature stable cap — caps mature, well-owned, high-
  // traffic packages at MEDIUM unless an HC type or IOC is present. Sits
  // BETWEEN the contextual caps (which it composes with) and the single-fire
  // floor (which can override on hard signals). Default ON since v2.11.9.
  // Opt-out: MUADDIB_MATURE_CAP=0. No-op when registry meta is absent.
  if (globalThis.process.env.MUADDIB_MATURE_CAP !== '0') {
    const matureCap = applyMatureStableCap(result, _pkgMeta && _pkgMeta.npmRegistryMeta);
    if (matureCap && matureCap.applied) {
      // Score before this cap, kept for the monitor scan ledger (floor calibration).
      result.summary.matureCapFrom = matureCap.oldScore;
      debugLog('[MATURE-CAP] ' + (packageName || targetPath) + ': ' +
        matureCap.oldScore + ' -> ' + matureCap.newScore + ' (' +
        Object.entries(matureCap.reasons).map(([k, v]) => k + '=' + v).join(', ') + ')');
    }
  }

  // Hybrid v3 Phase 1: single-fire critical floor — applied AFTER contextual
  // caps so a deterministic IOC match (known_malicious_hash, lifecycle_shell_pipe…)
  // stays CRITICAL even if the package also matches a benign FP cluster.
  const sfTriggers = applySingleFireCriticalFloor(result);
  if (sfTriggers.length > 0) {
    debugLog('[SF-FLOOR] ' + (packageName || targetPath) + ': ' +
      sfTriggers.map(t => t.type + '/' + t.severity).join(', ') +
      ' → score=' + result.summary.riskScore);
  }

  // Hybrid v3 Phase 4: metadata-first reputation factor — multiplies the score
  // by a factor in [0.10, 1.5] derived from npm registry signals. Applied LAST
  // so all severity logic completes first; the factor is the final, package-
  // wide context filter. Default ON since v2.11.9. Opt-out:
  // MUADDIB_METADATA_FACTOR=0. No-op when metadata is absent (CLI scans on
  // unknown package, offline, MUADDIB_NO_REGISTRY_FETCH=1).
  // NOTE: this module's exported function is named `process`, which shadows
  // the global `process` inside its body. Use globalThis.process.env to reach
  // the real environment.
  if (globalThis.process.env.MUADDIB_METADATA_FACTOR !== '0') {
    const repAdjust = applyReputationFactor(result, _pkgMeta && _pkgMeta.npmRegistryMeta);
    if (repAdjust) {
      // Score before the factor, kept for the monitor scan ledger (floor calibration).
      result.summary.preReputationScore = repAdjust.oldScore;
      debugLog('[META-FACTOR] ' + (packageName || targetPath) + ': factor=' +
        repAdjust.factor.toFixed(2) + ' (' + repAdjust.oldScore + ' → ' + repAdjust.newScore + ')');
    }
  }

  // Sandbox verdict: meta-layer applied after every other scoring step.
  // MALICIOUS_CONFIRMED floors the score at 75 (any honey READ correlated
  // outbound, or critical preload signal). MALICIOUS_CHAIN floors at 60
  // (>=2 high preload signals). CLEAN_HIGH_CONFIDENCE applies a -8 delta when
  // the sandbox completed cleanly with no fingerprint detected. INCONCLUSIVE
  // leaves the score unchanged with a warning attached.
  if (options.sandboxResult) {
    const verdict = applySandboxVerdict(result, options.sandboxResult);
    if (verdict) {
      debugLog('[SANDBOX-VERDICT] ' + (packageName || targetPath) + ': ' +
        verdict.verdict + ' ' + verdict.oldScore + ' -> ' + verdict.newScore +
        (verdict.signals.length > 0 ? ' [' + verdict.signals.slice(0, 3).join(', ') + ']' : ''));
    }
  }

  // FPR plan Chantier 3 : persist this version's signature set so future scans
  // (or future versions) can use it as a baseline for delta decay. Best-effort
  // and idempotent ; cache misses on read are silent so a missed write never
  // blocks scoring. Write whenever delta-mode is enabled (default ON) AND we
  // have a concrete package@version pair.
  if (
    !pypiWide && globalThis.process.env.MUADDIB_DELTA_MODE !== '0' &&
    packageName && packageVersion
  ) {
    try {
      const sigs = computeSignatures(deduped);
      saveCachedSignatures(packageName, packageVersion, sigs);
      debugLog('[DELTA] cached ' + sigs.size + ' signatures for ' + packageName + '@' + packageVersion);
    } catch (e) {
      debugLog('[DELTA] cache write failed:', e?.message);
    }
  }

  if (_deltaResult && _deltaResult.downgraded > 0) {
    debugLog('[DELTA] ' + (packageName || targetPath) + ': ' +
      _deltaResult.downgraded + ' threats decayed to LOW (baseline=' +
      _deltaResult.baselineSize + ', new=' + _deltaResult.newThreats + ')');
  }

  return {
    result,
    deduped,
    enrichedThreats,
    sandboxData,
    pythonInfo,
    breakdown,
    mostSuspiciousFile,
    maxFileScore,
    packageScore,
    globalRiskScore
  };
}

module.exports = { process };
