'use strict';

const { asyncTest, assert } = require('../test-utils');

// ATO signal set by queue.js resolveTarballAndScan: the most recently published version
// differs from dist-tags.latest. Prerelease and canary pairs are real versions from the
// production journal (2026-11-29); the release pairs reproduce the shape of each class.
const CASES = {
  prerelease: [
    ['@tempoxyz/id', '0.0.0-pr-1199.sha-ef0c0ae', '0.0.0-main.sha-9fd02c3e8052dcf9481ad8ab277d460542388727'],
    ['@skyramp/testbot-core', '0.13.6-v3.640', '0.13.5'],
  ],
  canary: [
    ['pi-sleep-agent', '0.8.24-dev.20261128022501', '0.8.23'],
    ['@johngaynor/entourage', '0.4.1-next.66', '0.4.0'],
  ],
  sameMajorNewer: [['ato-shape-pkg', '4.1.3', '4.1.2']],
  majorNewer: [['ato-major-pkg', '5.0.0', '4.9.1']],
  backport: [['ato-backport-pkg', '3.4.12', '4.1.0'], ['ato-backport-minor', '4.0.9', '4.1.0']],
  buildMetadata: [['ato-build-pkg', '4.1.3+build-7', '4.1.2']],
};

// Runs the registry-decision part of resolveTarballAndScan (the scan itself is skipped:
// the version is already in the dedup set). Returns the ATO flag of the item and of its extra.
async function atoFlags(name, version, latest) {
  const queueMod = require('../../src/monitor/queue.js');
  const queue = [];
  const item = {
    name, version, ecosystem: 'npm', integrity: null, tarballUrl: `https://registry.example/${name}-${version}.tgz`,
    _npmInfo: {
      version, latestTagVersion: latest, recentWindowCount: 1, scripts: {},
      recentVersions: [{ version: '0.0.1', tarball: `https://registry.example/${name}-0.0.1.tgz`, scripts: {} }],
    },
  };
  const origLog = console.log;
  console.log = () => {};
  try {
    await queueMod.resolveTarballAndScan(item, {}, [], new Set([`npm/${name}@${version}`]), new Map(), queue, false, null);
  } finally {
    console.log = origLog;
  }
  return { item: item.atoSignal === true, extra: queue.length === 1 && queue[0].atoSignal === true };
}

async function runAtoSignalTests() {
  console.log('\n=== ATO SIGNAL TESTS ===\n');

  // A prerelease or canary is not installed by `npm install` or a ^x.y.z range, so it does
  // not carry the ATO protection (same definition as ingestion.js evaluateBurstAtoTrigger).
  // It is still scanned as the parent version.
  for (const cls of ['prerelease', 'canary']) {
    for (const [name, version, latest] of CASES[cls]) {
      await asyncTest(`ATO: ${cls} ${name}@${version} (latest ${latest}) is no longer flagged, nor its extra`, async () => {
        const f = await atoFlags(name, version, latest);
        assert(!f.item && !f.extra, `${cls} is no longer ATO, got ${JSON.stringify(f)}`);
      });
    }
  }

  for (const cls of ['sameMajorNewer', 'majorNewer', 'backport', 'buildMetadata']) {
    for (const [name, version, latest] of CASES[cls]) {
      await asyncTest(`ATO: ${cls} ${name}@${version} (latest ${latest}) is still flagged, and its extra too`, async () => {
        const f = await atoFlags(name, version, latest);
        assert(f.item && f.extra, `${cls} stays ATO, got ${JSON.stringify(f)}`);
      });
    }
  }

  await asyncTest('ATO: the version tagged latest is not flagged', async () => {
    const f = await atoFlags('ato-latest-pkg', '4.1.2', '4.1.2');
    assert(!f.item && !f.extra, `latest is not ATO, got ${JSON.stringify(f)}`);
  });
}

module.exports = { runAtoSignalTests };
