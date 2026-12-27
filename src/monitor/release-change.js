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
 * What a release changes at install time, compared with the last version published at least seven
 * days before it: a new install command, or an added dependency that has a finding of its own.
 * Such a change is a reason to alert whatever the reputation of the package. The previous version
 * is not the base: several versions published in a row would make a command look known.
 *
 * A comparison that cannot be made is reported, so that the scan is not counted as complete.
 */

const { createHash } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { hasHighOrCritical } = require('./classify.js');

const DAY_MS = 24 * 60 * 60 * 1000;
const BASE_AGE_MS = 7 * DAY_MS;
const MIN_SCORE = 20;
const MAX_MANIFEST_BYTES = 5 * 1024 * 1024;
const HOOKS = ['preinstall', 'install', 'postinstall'];
const DEPENDENCY_FINDINGS = new Set(['dependency_ioc_match', 'external_tarball_dep', 'git_dependency_rce', 'trusted_new_unknown_dependency']);

const isMap = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const strings = v => isMap(v) ? Object.fromEntries(Object.entries(v).filter(([, s]) => typeof s === 'string')) : {};

function commandsOf(manifest) {
  const scripts = strings(manifest?.scripts);
  return Object.fromEntries(HOOKS.filter(h => scripts[h]?.trim()).map(h => [h, scripts[h].trim()]));
}
/** The dependencies an install brings, not the development ones. */
const dependenciesOf = manifest => ({ ...strings(manifest?.dependencies), ...strings(manifest?.optionalDependencies) });

/** What the comparison needs from the npm document of the package. */
function projectRelease(packument, version) {
  const { versions, time } = packument || {};
  const unknown = reason => ({ status: 'unknown', reason });
  if (!isMap(versions) || !isMap(time)) return unknown('no_document');
  const dateOf = v => Object.hasOwn(time, v) ? Date.parse(time[v]) : NaN;
  const published = dateOf(version);
  if (!Object.hasOwn(versions, version) || !Number.isFinite(published)) return unknown('version_missing');
  const isOld = v => published - dateOf(v) >= BASE_AGE_MS;

  let base = null;
  for (const v of Object.keys(versions)) {
    if (v !== version && isOld(v) && (base === null || dateOf(v) >= dateOf(base))) base = v;
  }
  const own = commandsOf(versions[version]);
  if (base !== null) return { status: 'known', base, own, commands: commandsOf(versions[base]), dependencies: dependenciesOf(versions[base]) };
  // npm keeps the dates of the versions that were removed.
  const removed = Object.keys(time).some(v => v !== 'modified' && isOld(v));
  return { ...(removed ? unknown('old_versions_missing') : { status: 'first' }), base, own, commands: {}, dependencies: {} };
}

/** package.json of the extracted archive: the one npm runs. Null when it cannot be read. */
function readManifest(dir) {
  try {
    const file = path.join(dir, 'package.json');
    if (fs.statSync(file).size > MAX_MANIFEST_BYTES) return null;
    const manifest = JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, ''));
    return isMap(manifest) ? manifest : null;
  } catch { return null; }
}

/** Where a dependency comes from: a host, a repository, or '' for the registry. */
function sourceOf(spec) {
  const host = /^https?:\/\/([^/?#]+)/i.exec(spec);
  if (host) return host[1].toLowerCase();
  return /[:/]/.test(spec) ? spec.split('#')[0] : '';
}

function isAdded(threat, dependencies, base) {
  const name = threat.matchedDep ?? threat.dep;
  if (typeof name !== 'string' || !Object.hasOwn(dependencies, name)) return false;
  // Created less than seven days ago: it cannot be in the base.
  if (threat.type === 'trusted_new_unknown_dependency' || !Object.hasOwn(base, name)) return true;
  if (threat.type === 'dependency_ioc_match') return threat.matchedVersion !== '*' && base[name] !== dependencies[name];
  return sourceOf(base[name]) !== sourceOf(dependencies[name]);
}

/** A short key for one change: the same change in the next release is not alerted again. */
const keyOf = (...parts) => createHash('sha256').update(JSON.stringify(parts)).digest('hex').slice(0, 16);

function dependencyKey(threat, dependencies) {
  const name = threat.matchedDep ?? threat.dep;
  return keyOf('dependency', name, sourceOf(dependencies[name]), threat.type === 'dependency_ioc_match' ? threat.matchedVersion : null);
}

/**
 * @param {object} release - projectRelease() of this release
 * @param {object|null} manifest - readManifest() of its archive
 * @param {object} result - its scan
 * @returns {{reason: 'new_install_command'|'suspect_new_dependency'|null, changes: string[], unchecked: string|null}}
 *   changes: one key per new command and per added dependency, when there is a reason
 */
function compareRelease(release, manifest, result) {
  if (release.reason === 'offline') return { reason: null, changes: [], unchecked: null };
  const threats = result?.threats || [];
  const commands = [...Object.entries(release.own || {}), ...Object.entries(commandsOf(manifest))];
  const dependencies = dependenciesOf(manifest);

  let unchecked = null;
  if (!manifest) unchecked = 'no_manifest';
  else if (release.status === 'unknown' && (commands.length || Object.keys(dependencies).length)) unchecked = release.reason;
  else if (threats.some(t => t.type === 'trusted_dependency_age_unknown')) unchecked = 'dependency_age';

  let reason = null, changes = [];
  const score = result?.summary?.preReputationScore ?? result?.summary?.riskScore ?? 0;
  if (release.commands && score >= MIN_SCORE && hasHighOrCritical(result)) {
    const added = commands.filter(([hook, command]) => release.commands[hook] !== command);
    const brought = threats.filter(t => DEPENDENCY_FINDINGS.has(t.type) && t.severity !== 'LOW' && isAdded(t, dependencies, release.dependencies));
    if (added.length) reason = 'new_install_command';
    else if (brought.length) reason = 'suspect_new_dependency';
    changes = [...new Set([...added.map(c => keyOf('command', ...c)), ...brought.map(t => dependencyKey(t, dependencies))])];
  }
  return { reason, changes, unchecked };
}

/**
 * Compare a scanned release and keep the outcome with its result: `_alertReason`, `_releaseChanges`, and
 * the check when it was not made. Never throws: a failure here costs the comparison, not the scan and its other alerts.
 */
async function checkRelease(document, version, dir, result) {
  if (!document) return;
  let step = 'document_error';
  try {
    const release = await document.release(version);
    step = 'comparison_error';
    const { reason, changes, unchecked } = compareRelease(release, readManifest(dir), result);
    if (reason) Object.assign(result, { _alertReason: reason, _releaseChanges: changes });
    if (unchecked) document.skip(`release_change:${unchecked}`);
  } catch (err) {
    console.error(`[MONITOR] Release not compared (${step}): ${version}: ${err?.message}`);
    document.skip(`release_change:${step}`);
  }
}

/** A release with a reason to alert is a suspect, whatever its reputation left of the score. */
function withReason(classification, result) {
  if (!result._alertReason || (classification.suspect && classification.tier !== 3)) return classification;
  return { suspect: true, tier: '1b' };
}

module.exports = { projectRelease, readManifest, compareRelease, checkRelease, withReason };
