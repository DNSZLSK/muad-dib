// Test environment hardening — MUST be set BEFORE any scanner module is required.
// Reason: since v2.11.9 the FPR-plan gates are default ON, which means each scan
// triggers a `getPackageMetadata()` fetch to the npm registry to populate
// MATURE_CAP / METADATA_FACTOR / DELTA_MODE. Test fixtures use synthetic package
// names ("evil-pkg", "test-foo", etc.) that 404 on npm with a 1-2s timeout per
// fetch. On a CI run with hundreds of scan-based tests this adds 15+ minutes of
// pointless network round-trips. We force NO_REGISTRY_FETCH=1 here so tests
// stay fast and offline-clean. Individual tests that need the registry path
// can still set their own env via runScan options or sub-process env.
//
// Per-CLI-user usage is unaffected: this hardening only applies when the
// in-process test runner imports the scanner modules.
if (!process.env.MUADDIB_NO_REGISTRY_FETCH) {
  process.env.MUADDIB_NO_REGISTRY_FETCH = '1';
}

// Prod-state isolation — MUST be set BEFORE any monitor module is required.
// Reason (2026-06-11 incident): the pollPyPIChangelog integration tests stub
// the HTTP seam but run the REAL savePypiSerial, which wrote a fixture serial
// (1002) into data/pypi-serial.json. The next daemon restart loaded it and
// replayed the PyPI changelog from 2011 — ~15K ancient packages queued every
// poll, queue 45K, EMERGENCY evictions all afternoon. Point the daemon state
// files at tmp so no test, present or future, can clobber prod state.
{
  const os = require('os');
  const path = require('path');
  if (!process.env.MUADDIB_PYPI_SERIAL_FILE) {
    process.env.MUADDIB_PYPI_SERIAL_FILE = path.join(os.tmpdir(), `muaddib-test-pypi-serial-${process.pid}.json`);
  }
  if (!process.env.MUADDIB_NPM_SEQ_FILE) {
    process.env.MUADDIB_NPM_SEQ_FILE = path.join(os.tmpdir(), `muaddib-test-npm-seq-${process.pid}.json`);
  }
  // Same isolation rationale for the tarball cache: purgeTarballCache now has an
  // orphan-file GC pass (state.js Phase 3) that unlinks untracked .tgz on disk. The
  // existing purge tests call purgeTarballCache() against the real TARBALL_CACHE_DIR,
  // so without this redirect a `npm test` on a host with a populated cache would
  // reclaim production tarballs as a side effect. Point it at a per-pid tmp dir.
  if (!process.env.MUADDIB_TARBALL_CACHE_DIR) {
    process.env.MUADDIB_TARBALL_CACHE_DIR = path.join(os.tmpdir(), `muaddib-test-tarball-cache-${process.pid}`);
  }
  // Every other monitor / feed / ML state file (detections, alerts, ledger, stats, queue
  // state, cursors...) through one switch (src/shared/data-dir.js): the suite used to append
  // test detections and alerts to the real data/ files of the checkout it ran in.
  if (!process.env.MUADDIB_DATA_DIR) {
    process.env.MUADDIB_DATA_DIR = path.join(os.tmpdir(), `muaddib-test-data-${process.pid}`);
  }
  // The tarball archive (suspects >= 20, evaluation random sample and near misses) defaults
  // to /opt/muaddib/archive: a test that drives scanPackage must never write there.
  if (!process.env.MUADDIB_ARCHIVE_DIR) {
    process.env.MUADDIB_ARCHIVE_DIR = path.join(os.tmpdir(), `muaddib-test-archive-${process.pid}`);
  }
}

const { getCounters, runMain } = require('./test-utils');

// Scanner tests (fast — pure unit tests, no process spawns)
const { runAstTests } = require('./scanner/ast.test');
const { runShellTests } = require('./scanner/shell.test');
const { runObfuscationTests } = require('./scanner/obfuscation.test');
const { runBundleDetectTests } = require('./scanner/bundle-detect.test');
const { runDataflowTests } = require('./scanner/dataflow.test');
const { runPackageTests } = require('./scanner/package.test');
const { runPackageTypeGuardTests } = require('./scanner/package-type-guards.test');
const { runInstallCommandTests } = require('./scanner/install-command.test');
const { runPhantomGypTests } = require('./scanner/phantom-gyp.test');
const { runNativeDropExecTests } = require('./scanner/native-drop-exec.test');
const { runBinarySourceTests } = require('./scanner/binary-source.test');
const { runTyposquatTests } = require('./scanner/typosquat.test');
const { runAuditTyposquatFindingsTests } = require('./audit-2026-05/typosquat-findings.test');
const { runAuditMonorepoFindingsTests } = require('./audit-2026-05/monorepo-findings.test');
const { runDependencyTests } = require('./scanner/dependency.test');
const { runIocStringsTests } = require('./scanner/ioc-strings.test');
const { runAntiForensicTests } = require('./scanner/anti-forensic.test');
const { runStubPackageTests } = require('./scanner/stub-package.test');
const { runHashTests } = require('./scanner/hash.test');
const { runEntropyTests } = require('./scanner/entropy.test');
const { runPythonTests } = require('./scanner/python.test');
const { runPythonSourceTests } = require('./scanner/python-source.test');
const { runPythonAstTests } = require('./scanner/python-ast.test');
const { runPyprojectCmdclassTests } = require('./scanner/pyproject-cmdclass.test');
const { runPthPayloadTests } = require('./scanner/pth-payload.test');
const { runPyPIRegistryTests } = require('./scanner/pypi-registry.test');
const { runPyPIMaintainerTests } = require('./scanner/pypi-maintainer.test');
const { runPyPIReleaseZeroTests } = require('./scanner/pypi-release-zero.test');
const { runAIConfigTests } = require('./scanner/ai-config.test');
const { runAntiScannerInjectionTests } = require('./scanner/anti-scanner-injection.test');
const { runElectronInjectionTests } = require('./scanner/electron-injection.test');
const { runDeobfuscateTests } = require('./scanner/deobfuscate.test');
const { runModuleGraphTests } = require('./scanner/module-graph.test');
const { runReachabilityTests } = require('./scanner/reachability.test');
const { runGitHubActionsTests } = require('./scanner/github-actions.test');
const { runNpmRegistryTests } = require('./scanner/npm-registry.test');
const { runReleaseZeroTests } = require('./scanner/release-zero.test');
const { runSilentStealthTests } = require('./scanner/silent-stealth.test');
const { runSensitiveFilesCoverageTests } = require('./scanner/sensitive-files-coverage.test');
const { runEmailDomainTests } = require('./scanner/email-domain.test');
const { runRdapCompromisedDomainTests } = require('./scanner/rdap-compromised-domain.test');
const { runMcp3TierTests } = require('./scanner/mcp-3tier.test');
const { runRiskDomainsTests } = require('./scanner/risk-domains.test');
const { runCyclonedxTests } = require('./scanner/cyclonedx.test');
const { runAstNegativeTests } = require('./scanner/ast-negative.test');
const { runAstReconTests } = require('./scanner/ast-recon.test');
const { runCryptoExfilTests } = require('./scanner/crypto-exfil.test');
const { runCryptoExfilPythonTests } = require('./scanner/crypto-exfil-python.test');
const { runAstBypassRegressionTests } = require('./scanner/ast-bypass-regression.test');
const { runAstParserDivergenceTests } = require('./scanner/ast-parser-divergence.test');
const { runIntentGraphTests } = require('./scanner/intent-graph.test');
const { runTrustedDepDiffTests } = require('./scanner/trusted-dep-diff.test');

// Utility tests
const { runUtilsTests } = require('./utils.test');

// IOC tests
const { runUpdaterTests } = require('./ioc/updater.test');
const { runScraperTests } = require('./ioc/scraper.test');

// Report tests
const { runWebhookTests } = require('./report/webhook.test');

// Sandbox tests
const { runSandboxTests } = require('./sandbox/sandbox.test');
const { runGvisorTests } = require('./sandbox/gvisor.test');
const { runPlatformFieldsTests } = require('./sandbox/platform-fields.test');
const { runScannedTarballTests } = require('./sandbox/scanned-tarball.test');
const { runScannedTarballMountTests } = require('./sandbox/scanned-tarball-mount.test');
const { runSandboxEcosystemTests } = require('./sandbox/sandbox-ecosystem.test');
const { runEntryNoneTests } = require('./sandbox/entry-none.test');
const { runTarballStagingTests } = require('./sandbox/tarball-staging.test');
const { runTestHarnessTests } = require('./unit/test-harness.test');
const { runRemovedVersionTests } = require('./sandbox/removed-version.test');
const { runReportBoundsTests } = require('./sandbox/report-bounds.test');
const { runPreloadTests } = require('./unit/preload.test');
const { runSandboxSafeDomainsTests } = require('./unit/sandbox-safe-domains.test');
const { runRegistryFixturesTests } = require('./unit/registry-fixtures.test');
const { runMetadataLaneExtractTests } = require('./unit/metadata-lane-extract.test');
const { runMetadataLaneFetchTests } = require('./unit/metadata-lane-fetch.test');
const { runStringIocCorroborationTests } = require('./unit/string-ioc-corroboration.test');
const { runMLFeatureExtractorTests } = require('./unit/ml-feature-extractor.test');
const { runFpCapVetoTests } = require('./unit/fp-cap-vetoes.test');
const { runScoringGuardTests } = require('./unit/scoring-guards.test');
const { runIncompletenessTests } = require('./unit/incompleteness.test');
const { runScannerBudgetTests } = require('./unit/scanner-budget.test');
const { runDataDirTests } = require('./unit/data-dir.test');
const { runRefreshSandboxImageTests } = require('./unit/refresh-sandbox-image.test');
const { runInstallServeTests } = require('./unit/install-serve.test');
const { runSandboxAvailabilityTests } = require('./unit/sandbox-availability.test');
const { runGvisorFetchTests } = require('./unit/gvisor-fetch-runsc.test');
const { runRunscLogCleanupTests } = require('./unit/runsc-log-cleanup.test');
const { runIocDbTests } = require('./unit/ioc-db.test');
const { runCheckOverridesTests } = require('./unit/check-overrides.test');
const { runDilutionThresholdTests } = require('./unit/dilution-thresholds.test');
const { runE2EScoringGuardTests } = require('./integration/e2e-scoring-guards.test');
const { runE2EFpCapTests } = require('./integration/e2e-fp-caps.test');
const { runExecutedFilesTests } = require('./integration/executed-files.test');
const { runMLClassifierTests } = require('./unit/ml-classifier.test');
const { runFpClustersTests } = require('./unit/fp-clusters.test');
const { runRegressionCheckTests } = require('./unit/regression-check.test');
const { runRegistrySignalsTests } = require('./unit/registry-signals.test');
const { runMatureStableCapTests } = require('./unit/mature-stable-cap.test');
const { runTarballPrefetchTests } = require('./unit/tarball-prefetch.test');
const { runReachabilityFunctionsTests } = require('./unit/reachability-functions.test');
const { runFeedHealthTests } = require('./unit/feed-health.test');
const { runGhsaPollerTests } = require('./unit/ghsa-poller.test');
const { runCoverageAuditTests } = require('./unit/coverage-audit.test');
const { runDifferentiatorAuditTests } = require('./unit/differentiator-audit.test');
const { runDeltaMultiplierTests } = require('./unit/delta-multiplier.test');
const { runConfidenceTiersTests } = require('./unit/confidence-tiers.test');
const { runCompoundTighteningTests } = require('./unit/compound-tightening.test');
const { runStagedRemoteLoaderTests } = require('./unit/staged-remote-loader.test');
const { runSinkCouplingTests } = require('./unit/sink-coupling.test');
const { runFprBandGatesTests } = require('./unit/fpr-band-gates.test');
const { runSdkDestinationTests } = require('./unit/sdk-destination.test');
const { runLlmDetectiveTests } = require('./unit/llm-detective.test');
const { runTarballArchiveTests } = require('./unit/tarball-archive.test');
const { runEvalCaptureTests } = require('./unit/eval-capture.test');
const { runScanLedgerTests } = require('./unit/scan-ledger.test');
const { runShadowTests } = require('./unit/shadow.test');
const { runSpillTests } = require('./unit/spill.test');
const { runBurstExtrasTests } = require('./unit/burst-extras.test');
const { runQueueCoalesceTests } = require('./unit/queue-coalesce.test');
const { runAtoSignalTests } = require('./unit/ato-signal.test');
const { runWorkerMemTests } = require('./unit/worker-mem.test');
const { runPypiCatchupTests } = require('./integration/pypi-catchup.test');
const { runHeavyLaneTests } = require('./unit/heavy-lane.test');
const { runSandboxPreloadTests } = require('./integration/sandbox-preload.test');
const { runSandboxRunnerE2ETests } = require('./integration/sandbox-runner-e2e.test');

// Integration tests (fast subset — CLI, monitor, diff)
const { runCliTests } = require('./integration/cli.test');
const { runMonitorTests } = require('./integration/monitor.test');
const { runDailyReportResilienceTests } = require('./integration/daily-report-resilience.test');
const { runRecentlyScannedPersistenceTests } = require('./integration/recently-scanned-persistence.test');
const { runScanQueueCapTests } = require('./integration/scan-queue-cap.test');
const { runWriteTestRaceTests } = require('./integration/write-test-race.test');
const { runMemTrendInstrumentationTests } = require('./integration/mem-trend-instrumentation.test');
const { runRestartTrackingTests } = require('./integration/restart-tracking.test');
const { runDiffTests } = require('./integration/diff.test');
const { runOutputFormatterTests } = require('./integration/output-formatter.test');
const { runSafeInstallTests } = require('./integration/safe-install.test');
const { runDownloadTests } = require('./integration/download.test');
const { runExtractPoolTests } = require('./integration/extract-pool.test');
const { runDaemonWatchTests } = require('./integration/daemon-watch.test');
const { runReportTests } = require('./integration/report.test');
const { runHooksInitTests } = require('./integration/hooks-init.test');
const { runSarifTests } = require('./integration/sarif.test');
const { runAuditFixTests } = require('./integration/audit-fixes.test');
const { runScoringHardeningTests } = require('./integration/scoring-hardening.test');
const { runGroundTruthSmokeTests } = require('./integration/ground-truth-smoke.test');
const { runV266FixesTests } = require('./integration/v266-fixes.test');
const { runEvaluationSmokeTests } = require('./integration/evaluation-smoke.test');
const { runCompoundScoringTests } = require('./integration/compound-scoring.test');
const { runF10VendorCliE2ETests } = require('./integration/f10-vendor-cli-e2e.test');
const { runSingleFireCriticalFloorTests } = require('./integration/single-fire-critical-floor.test');
const { runDecayAggregationTests } = require('./integration/decay-aggregation.test');
const { runCompoundReplacementTests } = require('./integration/compound-replacement.test');
const { runReputationFactorTests } = require('./integration/reputation-factor.test');
const { runFprLiveTests } = require('./integration/fpr-live.test');
const { runGapRemediationTests } = require('./integration/gap-remediation.test');
const { runConfigTests } = require('./integration/config.test');
const { runActionReportTests } = require('./integration/action-report.test');
const { runEvaluateCorpusDirTests } = require('./integration/evaluate-corpus-dir.test');
const { runBenignRandomTests } = require('./integration/benign-random.test');
const { runAuditV2RemediationTests } = require('./integration/audit-v2-remediation.test');
const { runMLPipelineTests } = require('./integration/ml-pipeline.test');
const runAuditV3BypassTests = require('./integration/audit-v3-bypasses.test');
const { runSandboxImprovementTests } = require('./integration/sandbox-improvements.test');
const { runBlueTeamV8bTests } = require('./integration/blue-team-v8b.test');
const { runHealthcheckTests } = require('./integration/healthcheck.test');
const { runMonitorWiringTests } = require('./integration/monitor-wiring.test');
const { runDeferredSandboxTests } = require('./integration/deferred-sandbox.test');
const { runEscalationTests } = require('./integration/escalation.test');
const { runSandboxRouteTests } = require('./integration/sandbox-route.test');
const { runMonitorMemoryTests } = require('./integration/monitor-memory.test');
const { runMonitorPreResolveTests } = require('./integration/monitor-pre-resolve.test');
const { runTriageTests } = require('./integration/triage.test');
const { runTriageAddedDependencyTests } = require('./integration/triage-added-dependency.test');
const { runTriageGtTests } = require('./integration/triage-gt.test');
const { runSandboxGateTests } = require('./integration/sandbox-gate.test');
const { runSandboxDecisionTests } = require('./unit/sandbox-decision.test');
const { runSandboxCompoundTriggersTests } = require('./unit/sandbox-compound-triggers.test');
const { runMonitorFeedTests } = require('./integration/monitor-feed.test');
const { runOomDetectionsJsonlTests } = require('./integration/oom-detections-jsonl.test');
const { runAutoLabelerTests } = require('./integration/auto-labeler.test');

// Meta tests (test-suite quality guards)
const { runNoSourceGrepTests } = require('./meta/no-source-grep.test');
const { runNoOrphanTestsTests } = require('./meta/no-orphan-tests.test');
const { runRuleTestCoverageTests } = require('./meta/rule-test-coverage.test');

// Temporal analysis tests
const { runTemporalAnalysisTests } = require('./temporal/temporal-analysis.test');
const { runTemporalAstDiffTests } = require('./temporal/temporal-ast-diff.test');
const { runPublishAnomalyTests } = require('./temporal/publish-anomaly.test');
const { runMaintainerChangeTests } = require('./temporal/maintainer-change.test');
const { runCanaryTokensTests } = require('./temporal/canary-tokens.test');
const { runTemporalRunnerTests } = require('./temporal/temporal-runner.test');
const { runHttpLimiterTests } = require('./unit/http-limiter.test');
const { runBurstPreAlertWebhookTests } = require('./unit/burst-prealert-webhook.test');
const { runWorkerMessageDispatchTests } = require('./unit/worker-message-dispatch.test');
const { runNetworkBrainTests } = require('./unit/network-brain.test');
const { runMemoryGovernorTests } = require('./unit/memory-governor.test');
const { runEventLoopMonitorTests } = require('./unit/event-loop-monitor.test');
const { runInterruptedRecoveryTests } = require('./unit/interrupted-recovery.test');
const { runDegradationTests } = require('./unit/degradation.test');
const { runDetectionGuardTests } = require('./unit/detection-guard.test');

// NOTE: ground-truth.test.js and evaluate.test.js are EXCLUDED from npm test
// because they scan 51+ real samples (takes 20+ minutes).
// Run them via: npm run test:integration

async function timed(name, fn) {
  const t0 = Date.now();
  await fn();
  const s = ((Date.now() - t0) / 1000).toFixed(1);
  console.log(`  [suite ${name}: ${s}s]\n`);
}

// runMain: a suite that throws between tests or a run that ends before the tally exits 1.
runMain(async () => {
  const start = Date.now();

  // Scanner unit tests
  await timed('ast', runAstTests);
  await timed('shell', runShellTests);
  await timed('obfuscation', runObfuscationTests);
  await timed('bundle-detect', runBundleDetectTests);
  await timed('dataflow', runDataflowTests);
  await timed('package', runPackageTests);
  await timed('package-type-guards', runPackageTypeGuardTests);
  await timed('install-command', runInstallCommandTests);
  await timed('phantom-gyp', runPhantomGypTests);
  await timed('native-drop-exec', runNativeDropExecTests);
  await timed('binary-source', runBinarySourceTests);
  await timed('typosquat', runTyposquatTests);
  // Audit 2026-05 FIXED guards (RT-C1 compound, F13 cap end to end, monorepo scanner).
  await timed('audit-typosquat-findings', runAuditTyposquatFindingsTests);
  await timed('audit-monorepo-findings', runAuditMonorepoFindingsTests);

  // Integration tests (CLI spawns processes but uses small fixtures)
  await timed('cli', runCliTests);

  // IOC / report / sandbox
  await timed('updater', runUpdaterTests);
  await timed('dependency', runDependencyTests);
  await timed('ioc-strings', runIocStringsTests);
  await timed('anti-forensic', runAntiForensicTests);
  await timed('stub-package', runStubPackageTests);
  await timed('hash', runHashTests);
  await timed('webhook', runWebhookTests);
  await timed('python', runPythonTests);
  await timed('python-source', runPythonSourceTests);
  await timed('python-ast', runPythonAstTests);
  await timed('pyproject-cmdclass', runPyprojectCmdclassTests);
  await timed('pth-payload', runPthPayloadTests);
  await timed('pypi-registry', runPyPIRegistryTests);
  await timed('pypi-maintainer', runPyPIMaintainerTests);
  await timed('pypi-release-zero', runPyPIReleaseZeroTests);
  await timed('sandbox', runSandboxTests);
  await timed('gvisor', runGvisorTests);
  await timed('platform-fields', runPlatformFieldsTests);
  await timed('scanned-tarball', runScannedTarballTests);
  await timed('scanned-tarball-mount', runScannedTarballMountTests);
  await timed('sandbox-ecosystem', runSandboxEcosystemTests);
  await timed('entry-none', runEntryNoneTests);
  await timed('tarball-staging', runTarballStagingTests);
  await timed('removed-version', runRemovedVersionTests);
  await timed('report-bounds', runReportBoundsTests);
  await timed('preload', runPreloadTests);
  await timed('sandbox-safe-domains', runSandboxSafeDomainsTests);
  await timed('registry-fixtures', runRegistryFixturesTests);
  await timed('metadata-lane-extract', runMetadataLaneExtractTests);
  await timed('metadata-lane-fetch', runMetadataLaneFetchTests);
  await timed('string-ioc-corroboration', runStringIocCorroborationTests);
  await timed('sandbox-preload', runSandboxPreloadTests);
  await timed('sandbox-runner-e2e', runSandboxRunnerE2ETests);
  await timed('entropy', runEntropyTests);

  // Monitor + diff
  await timed('monitor', runMonitorTests);
  await timed('daily-report-resilience', runDailyReportResilienceTests);
  await timed('recently-scanned-persistence', runRecentlyScannedPersistenceTests);
  await timed('scan-queue-cap', runScanQueueCapTests);
  await timed('write-test-race', runWriteTestRaceTests);
  await timed('mem-trend-instrumentation', runMemTrendInstrumentationTests);
  await timed('restart-tracking', runRestartTrackingTests);
  await timed('monitor-pre-resolve', runMonitorPreResolveTests);
  await timed('triage', runTriageTests);
  await timed('triage-added-dependency', runTriageAddedDependencyTests);
  await timed('triage-gt', runTriageGtTests);
  await timed('sandbox-gate', runSandboxGateTests);
  await timed('diff', runDiffTests);

  // Temporal analysis
  await timed('temporal-analysis', runTemporalAnalysisTests);
  await timed('temporal-ast-diff', runTemporalAstDiffTests);
  await timed('publish-anomaly', runPublishAnomalyTests);
  await timed('maintainer-change', runMaintainerChangeTests);
  await timed('canary-tokens', runCanaryTokensTests);

  // Scanner unit tests (continued)
  await timed('ai-config', runAIConfigTests);
  await timed('anti-scanner-injection', runAntiScannerInjectionTests);
  await timed('electron-injection', runElectronInjectionTests);
  await timed('deobfuscate', runDeobfuscateTests);
  await timed('module-graph', runModuleGraphTests);
  await timed('reachability', runReachabilityTests);
  await timed('github-actions', runGitHubActionsTests);
  await timed('npm-registry', runNpmRegistryTests);
  await timed('release-zero', runReleaseZeroTests);
  await timed('silent-stealth', runSilentStealthTests);
  await timed('sensitive-files-coverage', runSensitiveFilesCoverageTests);
  await timed('email-domain', runEmailDomainTests);
  await timed('rdap-compromised-domain', runRdapCompromisedDomainTests);
  await timed('mcp-3tier', runMcp3TierTests);
  await timed('risk-domains', runRiskDomainsTests);
  await timed('cyclonedx', runCyclonedxTests);
  await timed('ast-negative', runAstNegativeTests);
  await timed('ast-recon', runAstReconTests);
  await timed('crypto-exfil', runCryptoExfilTests);
  await timed('crypto-exfil-python', runCryptoExfilPythonTests);
  await timed('ast-bypass-regression', runAstBypassRegressionTests);
  await timed('ast-parser-divergence', runAstParserDivergenceTests);
  await timed('trusted-dep-diff', runTrustedDepDiffTests);

  // IOC scraper tests (Phase 3)
  await timed('scraper', runScraperTests);

  // New integration tests (Phase 2+3)
  await timed('output-formatter', runOutputFormatterTests);
  await timed('safe-install', runSafeInstallTests);
  await timed('download', runDownloadTests);
  await timed('extract-pool', runExtractPoolTests);
  await timed('temporal-runner', runTemporalRunnerTests);
  await timed('daemon-watch', runDaemonWatchTests);
  await timed('report', runReportTests);
  await timed('hooks-init', runHooksInitTests);
  await timed('sarif', runSarifTests);

  // Audit fix tests
  await timed('audit-fixes', runAuditFixTests);

  // Scoring hardening tests (v2.5.13)
  await timed('scoring-hardening', runScoringHardeningTests);

  // Intent graph tests (v2.6.0)
  await timed('intent-graph', runIntentGraphTests);

  // v2.6.6 bug fix verification + scanner hardening tests
  await timed('v266-fixes', runV266FixesTests);

  // Ground truth smoke tests (5 representative samples, fast)
  await timed('ground-truth-smoke', runGroundTruthSmokeTests);

  // Evaluation methodology smoke tests (v2.6.9)
  await timed('evaluation-smoke', runEvaluationSmokeTests);

  // Compound scoring tests (v2.9.2)
  await timed('compound-scoring', runCompoundScoringTests);
  await timed('f10-vendor-cli-e2e', runF10VendorCliE2ETests);

  // Hybrid v3 Phase 1: single-fire critical floor
  await timed('single-fire-critical-floor', runSingleFireCriticalFloorTests);

  // Hybrid v3 Phase 2: per-type bounded decay aggregation
  await timed('decay-aggregation', runDecayAggregationTests);

  // Hybrid v3 Phase 3: compound-replacement (no additive double-count)
  await timed('compound-replacement', runCompoundReplacementTests);

  // Hybrid v3 Phase 4: metadata-first reputation factor
  await timed('reputation-factor', runReputationFactorTests);
  // FPR programme: live operational alert-rate / FPR measurement
  await timed('fpr-live', runFprLiveTests);

  // GAP remediation tests (v2.9.6)
  await timed('gap-remediation', runGapRemediationTests);

  // Config system tests (v2.9.7)
  await timed('config', runConfigTests);

  // GitHub Action reporter tests (scripts/action-report.cjs)
  await timed('action-report', runActionReportTests);

  // evaluate --corpus-dir tests (offline re-scan of a local archive)
  await timed('evaluate-corpus-dir', runEvaluateCorpusDirTests);

  // Benign random corpus tests (v2.9.7)
  await timed('benign-random', runBenignRandomTests);

  // Audit v2 remediation tests (v2.9.9)
  await timed('audit-v2-remediation', runAuditV2RemediationTests);

  // ML feature extraction tests (v2.8.7)
  await timed('ml-feature-extractor', runMLFeatureExtractorTests);
  await timed('fp-cap-vetoes', runFpCapVetoTests);
  await timed('scoring-guards', runScoringGuardTests);
  await timed('incompleteness', runIncompletenessTests);
  await timed('scanner-budget', runScannerBudgetTests);
  await timed('data-dir', runDataDirTests);
  await timed('refresh-sandbox-image', runRefreshSandboxImageTests);
  await timed('install-serve', runInstallServeTests);
  await timed('sandbox-availability', runSandboxAvailabilityTests);
  await timed('gvisor-fetch-runsc', runGvisorFetchTests);
  await timed('runsc-log-cleanup', runRunscLogCleanupTests);
  await timed('ioc-db', runIocDbTests);
  await timed('check-overrides', runCheckOverridesTests);
  await timed('dilution-thresholds', runDilutionThresholdTests);
  await timed('e2e-scoring-guards', runE2EScoringGuardTests);
  await timed('e2e-fp-caps', runE2EFpCapTests);
  await timed('executed-files', runExecutedFilesTests);

  // FP cluster aggregation (FPR Improvement Plan - Chantier 1)
  await timed('fp-clusters', runFpClustersTests);

  // Regression check helpers (FPR Improvement Plan - Chantier 8)
  await timed('regression-check', runRegressionCheckTests);

  // Advanced npm registry signals (FPR Improvement Plan - Chantier 4)
  await timed('registry-signals', runRegistrySignalsTests);

  // Mature stable cap (FPR Improvement Plan - Chantier 5)
  await timed('mature-stable-cap', runMatureStableCapTests);
  await timed('tarball-prefetch', runTarballPrefetchTests);

  // Function-level reachability (FPR Improvement Plan - Chantier 2)
  await timed('reachability-functions', runReachabilityFunctionsTests);
  await timed('feed-health', runFeedHealthTests);
  await timed('ghsa-poller', runGhsaPollerTests);
  await timed('coverage-audit', runCoverageAuditTests);
  await timed('differentiator-audit', runDifferentiatorAuditTests);

  // Delta-aware decay multiplier (FPR Improvement Plan - Chantier 3)
  await timed('delta-multiplier', runDeltaMultiplierTests);

  // Multi-tier confidence (FPR Improvement Plan - Chantier 6)
  await timed('confidence-tiers', runConfidenceTiersTests);

  // Compound precision tightening (FPR Improvement Plan - Chantier 7)
  await timed('compound-tightening', runCompoundTighteningTests);

  // Staged remote loader compound (chai-* / poxios-chain campaign 2026-05)
  await timed('staged-remote-loader', runStagedRemoteLoaderTests);

  // FPR sink-coupling gate (credential_regex_harvest — chantier 2026-06)
  await timed('sink-coupling', runSinkCouplingTests);
  // FPR band-20-49 precision gates (dataflow-SDK + dynimport-bounded — chantier 2026-06-15)
  await timed('fpr-band-gates', runFprBandGatesTests);
  // FPR destination-awareness gate (segment A taint FPs — chantier 2026-06)
  await timed('sdk-destination', runSdkDestinationTests);

  // ML classifier tests (v2.10.0)
  await timed('ml-classifier', runMLClassifierTests);
  await timed('llm-detective', runLlmDetectiveTests);

  // Tarball archive tests
  await timed('tarball-archive', runTarballArchiveTests);
  await timed('eval-capture', runEvalCaptureTests);
  await timed('scan-ledger', runScanLedgerTests);
  await timed('shadow', runShadowTests);
  await timed('spill', runSpillTests);
  await timed('burst-extras', runBurstExtrasTests);
  await timed('queue-coalesce', runQueueCoalesceTests);
  await timed('ato-signal', runAtoSignalTests);
  await timed('worker-mem', runWorkerMemTests);
  await timed('pypi-catchup', runPypiCatchupTests);
  await timed('heavy-lane', runHeavyLaneTests);

  // ML pipeline integration tests (v2.10.0)
  await timed('ml-pipeline', runMLPipelineTests);

  // Audit v3 bypass fix tests
  await timed('audit-v3-bypasses', runAuditV3BypassTests);

  // Sandbox improvements tests (v2.10.2)
  await timed('sandbox-improvements', runSandboxImprovementTests);

  // Blue Team v8b detection tests
  await timed('blue-team-v8b', runBlueTeamV8bTests);

  // Healthcheck tests
  await timed('healthcheck', runHealthcheckTests);

  // Monitor wiring tests (post-refactoring regression guard, v2.10.30)
  await timed('monitor-wiring', runMonitorWiringTests);

  // Deferred sandbox queue tests (v2.10.46)
  await timed('deferred-sandbox', runDeferredSandboxTests);
  await timed('escalation', runEscalationTests);
  await timed('sandbox-route', runSandboxRouteTests);

  // Sandbox waste-cut decision tests (memory-skip + native-binary-shard skip)
  await timed('sandbox-decision', runSandboxDecisionTests);

  // Sandbox compound triggers (src/sandbox/compound-triggers.js, wired in processor.js)
  // and the monitor threat feed. Both files existed since v2.11.7 but were never
  // registered here, so `npm test` never ran them (test audit 2026-11).
  await timed('sandbox-compound-triggers', runSandboxCompoundTriggersTests);
  await timed('monitor-feed', runMonitorFeedTests);

  // Monitor memory management tests (OOM prevention)
  await timed('monitor-memory', runMonitorMemoryTests);

  // OOM detections JSONL fix (append-only persistence, streaming reads, migration)
  await timed('oom-detections-jsonl', runOomDetectionsJsonlTests);

  // Auto-labeler tests (registry takedown-based ML label correction)
  await timed('auto-labeler', runAutoLabelerTests);

  // Utility tests
  await timed('utils', runUtilsTests);
  await timed('http-limiter', runHttpLimiterTests);
  await timed('burst-prealert-webhook', runBurstPreAlertWebhookTests);
  await timed('worker-message-dispatch', runWorkerMessageDispatchTests);
  await timed('network-brain', runNetworkBrainTests);
  await timed('memory-governor', runMemoryGovernorTests);
  await timed('event-loop-monitor', runEventLoopMonitorTests);
  await timed('interrupted-recovery', runInterruptedRecoveryTests);
  await timed('degradation', runDegradationTests);
  await timed('detection-guard', runDetectionGuardTests);

  // Meta tests (test-suite quality guards — runs last, fast, no fixtures)
  await timed('test-harness', runTestHarnessTests);
  await timed('meta-no-source-grep', runNoSourceGrepTests);
  await timed('meta-no-orphan-tests', runNoOrphanTestsTests);
  await timed('meta-rule-test-coverage', runRuleTestCoverageTests);

  // Drain any still-pending asyncTest promises before the tally — a floating
  // asyncTest (missing await) must never have its result killed by process.exit.
  const { drainPendingAsync } = require('./test-utils.js');
  const drained = await drainPendingAsync();
  if (drained > 0) {
    console.log(`\n[WARN] ${drained} asyncTest promise(s) were still pending at the end of the run — a test file is missing an "await asyncTest(...)". Fix the call site.`);
  }

  // Results
  const elapsed = ((Date.now() - start) / 1000).toFixed(1);
  const { passed, failed, skipped, failures } = getCounters();

  console.log('\n========================================');
  console.log(`RESULTS: ${passed} passed, ${failed} failed, ${skipped} skipped (${elapsed}s)`);
  console.log('========================================\n');

  if (failures.length > 0) {
    console.log('Failures:');
    failures.forEach(f => {
      console.log(`  - ${f.name}: ${f.error}`);
    });
    console.log('');
  }

  return failed > 0 ? 1 : 0;
});
