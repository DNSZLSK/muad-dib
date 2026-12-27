/*
 * MUAD'DIB - Supply-chain threat detection for npm & PyPI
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

'use strict';

/**
 * The registry document of one release, read once for its scan: the resolution, the triage, the
 * temporal checks, the reputation and the added-dependency check share it. Only what they need is
 * kept, and it goes away with the scan. Two scans never share a document.
 *
 * Without the history of the package these checks cannot run. They are then listed as not done
 * and the scan is not counted as clean.
 */

const { dependencyChange } = require('../shared/dependency-change.js');
const { projectPackument } = require('../scanner/temporal-analysis.js');
const { projectRelease } = require('./release-change.js');
const temporal = require('./temporal.js');

const REGISTRY_URL = 'https://registry.npmjs.org';
const TRIES = 3;
const RETRY_MS = 2000;
const INACTIVE_MS = 10_000;
const DEADLINE_MS = 60_000;

const CHECKS = [
  ['lifecycle', temporal.isTemporalEnabled, temporal.runTemporalCheck],
  ['ast', temporal.isTemporalAstEnabled, temporal.runTemporalAstCheck],
  ['publish', temporal.isTemporalPublishEnabled, temporal.runTemporalPublishCheck],
  ['maintainer', temporal.isTemporalMaintainerEnabled, temporal.runTemporalMaintainerCheck]
];

const nothing = reason => ({ missing: reason, history: null, registry: null, reduced: null,
  release: { status: 'unknown', reason },
  dependencies: { status: 'unknown', reason, previous: null, added: [] } });

/** What the checks need from a full document. */
function reduce(packument, version) {
  const { describePackument } = require('../scanner/npm-registry.js');
  const dependencies = dependencyChange(packument, version);
  const history = projectPackument(packument);
  return {
    // An old copy of the document: its history is not the one of this release.
    missing: ['no_document', 'version_missing', 'date_missing'].includes(dependencies.reason) ? dependencies.reason : null,
    history, dependencies,
    release: projectRelease(packument, version),
    registry: describePackument(packument),
    // The reputation signals of a scan with temporal checks come from the reduced document.
    reduced: describePackument(history)
  };
}

function reasonOf(err) {
  if (err?.code === 'RESPONSE_TOO_LARGE') return 'document_too_large';
  const status = /^HTTP (\d+)/.exec(err?.message || '');
  return status ? 'http_' + status[1] : 'registry_error';
}

function createScanDocument(name, { signal = null, kept = null, retryMs = RETRY_MS, now = Date.now } = {}) {
  let loaded = kept && Promise.resolve(kept.data), loadedFor = kept && kept.version, metadata = null, withTemporal = false;
  const skipped = new Set();

  async function read(version) {
    // Offline runs (tests, measurements) send nothing.
    if (process.env.MUADDIB_NO_REGISTRY_FETCH === '1') return nothing('offline');
    const { readPackument } = require('./ingestion.js');
    const end = now() + DEADLINE_MS;
    for (let attempt = 1; ; attempt++) {
      try { return reduce(await readPackument(name, INACTIVE_MS, DEADLINE_MS), version); } catch (err) {
        const reason = reasonOf(err);
        if (attempt >= TRIES || now() >= end || signal?.aborted || ['http_404', 'document_too_large'].includes(reason)) {
          console.error(`[MONITOR] npm document not read for ${name}@${version}: ${err.message}`);
          return nothing(reason);
        }
        await new Promise(r => setTimeout(r, retryMs * attempt));
      }
    }
  }
  // The early read of a queued release and its scan can see two different "last" versions.
  const load = version => {
    if (!loaded || (loadedFor !== null && loadedFor !== version)) { loadedFor = version; loaded = read(version); }
    return loaded;
  };

  return {
    /** The document was just read by the resolution of the release. */
    give(packument, version) { loadedFor = version; loaded = Promise.resolve(reduce(packument, version)); },
    /** It cannot be read: do not ask for it again. */
    lost(reason) { loadedFor = null; loaded = Promise.resolve(nothing(reason)); },
    /** What this document holds, for the scan of the same release (kept-documents.js). Null without a history. */
    async extract() {
      const data = await loaded;
      return data && !data.missing ? { version: loadedFor, data } : null;
    },
    skip(check) { skipped.add(check); },
    notDone: () => [...skipped],

    /** Results of the temporal checks, null for a check that is disabled or not done. */
    async temporal(version, dailyAlerts) {
      withTemporal = true;
      const { missing, history } = await load(version);
      const results = await Promise.all(CHECKS.map(async ([check, enabled, run]) => {
        if (!enabled()) return null;
        const result = missing ? null : await run(name, dailyAlerts, history).catch(() => null);
        if (!result || result.partial) skipped.add(check);
        return result;
      }));
      if (skipped.size) console.log(`[MONITOR] NOT DONE: ${name}@${version}: ${[...skipped].join(', ')}${missing ? ` (${missing})` : ''}`);
      return results;
    },

    /** Registry metadata of the package, null when unknown. Computed once. */
    metadata(version) {
      metadata ||= load(version).then(async doc => {
        const { getPackageMetadata } = require('../scanner/npm-registry.js');
        if (doc.missing === 'offline') return getPackageMetadata(name, version);
        const document = withTemporal ? doc.reduced : doc.registry;
        const found = document && await getPackageMetadata(name, null, { document });
        return found ? { ...found, dependency_change: doc.dependencies } : null;
      });
      return metadata;
    },

    /** Dependencies added since the previous publication; undefined offline (the scanner decides). */
    async dependencies(version) {
      const doc = await load(version);
      return doc.missing === 'offline' ? undefined : doc.dependencies;
    },

    /** The release beside the last version published seven days before it (release-change.js). */
    release: async version => (await load(version)).release
  };
}

/**
 * The last version published, and the one "latest" points to, from the short document: for a package
 * whose full document is too large. It has no dates, but keeps the versions in the order they were
 * published. "latest" alone would miss a version published beside it.
 */
async function lastPublished(name, get) {
  const body = await get(`${REGISTRY_URL}/${encodeURIComponent(name)}`, undefined, undefined, { accept: 'application/vnd.npm.install-v1+json' });
  const document = JSON.parse(body);
  const latest = document['dist-tags']?.latest;
  return { version: Object.keys(document.versions || {}).at(-1) || null, latest: typeof latest === 'string' ? latest : null };
}

/** One release alone, when the full document is too large or does not have it yet. Null if npm does not serve it. */
async function releaseAlone(name, version, get) {
  const { npmIntegrity } = require('./artifact-identity.js');
  try {
    const m = JSON.parse(await get(`${REGISTRY_URL}/${encodeURIComponent(name)}/${encodeURIComponent(version)}`));
    if (m.name !== name || m.version !== version || typeof m.dist?.tarball !== 'string') return null;
    return {
      version, integrity: npmIntegrity(m.dist), tarball: m.dist.tarball, unpackedSize: m.dist.unpackedSize || 0,
      scripts: m.scripts || {}, homepage: typeof m.homepage === 'string' ? m.homepage : '',
      description: typeof m.description === 'string' ? m.description : '',
      // No dates: the other versions of a burst cannot be seen.
      alone: true, latestTagVersion: null, recentVersions: [], droppedBurstVersions: [], age_days: null, version_count: null
    };
  } catch { return null; }
}

/** The checks a scan could not make: those of the document, and the one made by the scan worker. */
function checksNotDone(document, result) {
  if (!document) return [];
  if (result?.analysis?.incomplete?.some(e => e.component === 'scanTrustedDepDiff')) document.skip('dependencies');
  for (const e of result?.analysis?.incomplete || []) if (e.component === 'packageJson') document.skip(`package_json:${e.reason}`);
  return document.notDone();
}

/** Everything was read (summary.analysisStatus) and every check was made (_notDone). */
function isComplete(result) {
  return !result?._notDone?.length && result?.summary?.analysisStatus !== 'INCONCLUSIVE';
}

/** Count a scan that read only a part of the package, without a finding to report. */
function countIncomplete(stats, updateScanStats) {
  stats.incomplete = (stats.incomplete || 0) + 1;
  updateScanStats('incomplete');
}

/** Was the archive refused for its size, during the download or when it was opened? */
function isTooLarge(err) {
  return /^(Package too large|Zip extract refused: total uncompressed size)/.test(err?.message || '');
}

/** Count an archive too large to be read. Without a verdict, the caller still treats it as a scan that failed. */
function countTooLarge(release, stats, updateScanStats, reason = 'archive too large') {
  countIncomplete(stats, updateScanStats);
  require('./state.js').appendScanLedger({ ...release, outcome: 'size_skip', source: 'archive_too_large' });
  return { scanFailed: reason, unclassified: true };
}

/** Count a scan without a finding to report. An incomplete scan is not clean. */
function countClean(stats, result, updateScanStats) {
  if (isComplete(result)) {
    stats.clean++;
    updateScanStats('clean');
    return 'CLEAN';
  }
  countIncomplete(stats, updateScanStats);
  return `INCOMPLETE (not done: ${result._notDone?.length ? result._notDone.join(', ') : 'analysis'})`;
}

module.exports = { createScanDocument, releaseAlone, lastPublished, checksNotDone, isComplete, countIncomplete, countClean, isTooLarge, countTooLarge };
