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

'use strict';

/**
 * JSONL Writer — appends training records to data/ml-training.jsonl.
 *
 * One JSON object per line, newline-delimited (JSONL format).
 * Uses append mode for crash-safe incremental writes.
 * Auto-creates data/ directory if missing.
 *
 * File rotation: when the file exceeds MAX_JSONL_SIZE (100MB),
 * it is renamed to ml-training-{timestamp}.jsonl and a fresh file starts.
 */

const fs = require('fs');
const path = require('path');
const { dataPath } = require('../shared/data-dir.js');

const DEFAULT_TRAINING_FILE = dataPath('ml-training.jsonl');
let TRAINING_FILE = DEFAULT_TRAINING_FILE;
const MAX_JSONL_SIZE = 100 * 1024 * 1024; // 100MB rotation threshold

// Benign down-sampling: 'clean' records are ~88% of the stream and near-identical
// (the same popular packages re-scanned on every backlog replay / monitor restart).
// They balloon the file without adding ML signal — negatives are re-derived from
// GHSA/GT at retrain time, not from these self-labels. Keep 1 in CLEAN_SAMPLE_RATE
// clean records; every non-clean outcome (suspect/confirmed/unconfirmed/…) is always
// written. Gating here (the single write chokepoint) rather than in the monitor's
// recordTrainingSample keeps the separate scan-ledger (coverage/throughput) complete.
const CLEAN_SAMPLE_RATE = 100; // 1% of 'clean' records are persisted
let _cleanCounter = 0;

// Rotation retention: keep only the MAX_ROTATED_SNAPSHOTS most recent rotated files
// on disk; prune the rest at each rotation (see pruneOldSnapshots).
const MAX_ROTATED_SNAPSHOTS = 7;

// In-memory line counter. null = needs recompute (cold boot, file rewrite, or
// path swap). Maintained incrementally by appendRecord and invalidated by
// relabelRecords and setTrainingFile. Prior to this cache, getStats read the
// entire JSONL into RAM on every daily report (72MB allocation × ~30K records).
let _cachedLineCount = null;

/**
 * Override the training file path (for testing).
 * @param {string} filePath - new file path
 */
function setTrainingFile(filePath) {
  TRAINING_FILE = filePath;
  _cachedLineCount = null; // different file → recompute on next getStats
  _cleanCounter = 0;       // reset benign-sampling counter for test isolation
}

/**
 * Reset the training file path to the default.
 */
function resetTrainingFile() {
  TRAINING_FILE = DEFAULT_TRAINING_FILE;
  _cachedLineCount = null;
  _cleanCounter = 0;       // reset benign-sampling counter for test isolation
}

/**
 * Append a single record to the JSONL training file.
 * @param {Object} record - training record from buildTrainingRecord()
 */
function appendRecord(record) {
  try {
    // Down-sample benign records (see CLEAN_SAMPLE_RATE). Every non-clean outcome
    // is always persisted; only 1 in CLEAN_SAMPLE_RATE 'clean' records is kept.
    if (record && record.label === 'clean' && (_cleanCounter++ % CLEAN_SAMPLE_RATE) !== 0) {
      return;
    }

    const dir = path.dirname(TRAINING_FILE);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }

    // Rotate if file is too large
    maybeRotate();

    const line = JSON.stringify(record) + '\n';
    fs.appendFileSync(TRAINING_FILE, line, 'utf8');
    if (_cachedLineCount !== null) _cachedLineCount++;
  } catch (err) {
    // Non-fatal: JSONL export failure should never crash the monitor
    // Log permission errors so they are visible in journalctl (was silent before v2.10.27)
    if (err.code === 'EROFS' || err.code === 'EACCES' || err.code === 'EPERM') {
      console.warn(`[ML] Permission denied writing ${TRAINING_FILE}: ${err.code} — run: sudo chown $(whoami) ${path.dirname(TRAINING_FILE)}`);
      return;
    }
    console.error(`[ML] Failed to append JSONL record: ${err.message}`);
  }
}

/**
 * Rotate the JSONL file if it exceeds MAX_JSONL_SIZE.
 * Renames to ml-training-{ISO timestamp}.jsonl.
 */
function maybeRotate() {
  try {
    if (!fs.existsSync(TRAINING_FILE)) return;
    const stat = fs.statSync(TRAINING_FILE);
    if (stat.size < MAX_JSONL_SIZE) return;

    const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
    const rotatedName = TRAINING_FILE.replace('.jsonl', `-${timestamp}.jsonl`);
    fs.renameSync(TRAINING_FILE, rotatedName);
    _cachedLineCount = 0; // fresh file starts empty
    console.log(`[ML] Rotated training file → ${path.basename(rotatedName)} (${(stat.size / 1024 / 1024).toFixed(1)}MB)`);
    pruneOldSnapshots();
  } catch (err) {
    console.error(`[ML] Rotation failed: ${err.message}`);
  }
}

/**
 * Delete rotated snapshots beyond the MAX_ROTATED_SNAPSHOTS most recent.
 * Matches ONLY timestamped rotation files (`<base>-<ISO>.jsonl`, e.g.
 * ml-training-2026-07-08T08-28-49-263Z.jsonl) so the live file and sibling data
 * files (ml-training-datadog.jsonl, ml-training-relabeled.jsonl,
 * ml-corpus-consolidated.jsonl, …) are never touched.
 */
function pruneOldSnapshots() {
  try {
    const dir = path.dirname(TRAINING_FILE);
    const base = path.basename(TRAINING_FILE, '.jsonl'); // e.g. 'ml-training'
    const escBase = base.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const rotatedRe = new RegExp(`^${escBase}-\\d{4}-\\d{2}-\\d{2}T[0-9-]+Z\\.jsonl$`);

    const rotated = fs.readdirSync(dir)
      .filter(f => rotatedRe.test(f))
      .map(f => {
        const full = path.join(dir, f);
        try { return { full, mtime: fs.statSync(full).mtimeMs }; }
        catch { return null; }
      })
      .filter(Boolean)
      .sort((a, b) => b.mtime - a.mtime); // most recent first

    for (const { full } of rotated.slice(MAX_ROTATED_SNAPSHOTS)) {
      try {
        fs.unlinkSync(full);
        console.log(`[ML] Pruned old snapshot → ${path.basename(full)}`);
      } catch (e) {
        console.warn(`[ML] Prune failed for ${path.basename(full)}: ${e.message}`);
      }
    }
  } catch (err) {
    console.error(`[ML] Snapshot prune failed: ${err.message}`);
  }
}

/**
 * Read all records from the current JSONL file.
 * Useful for offline analysis and model training.
 * @returns {Object[]} array of parsed records
 */
function readRecords() {
  try {
    if (!fs.existsSync(TRAINING_FILE)) return [];
    const content = fs.readFileSync(TRAINING_FILE, 'utf8');
    return content
      .split('\n')
      .filter(line => line.trim())
      .map((line, i) => {
        try {
          return JSON.parse(line);
        } catch {
          console.warn(`[ML] Skipping malformed JSONL line ${i + 1}`);
          return null;
        }
      })
      .filter(Boolean);
  } catch (err) {
    console.error(`[ML] Failed to read JSONL: ${err.message}`);
    return [];
  }
}

/**
 * Stream-count newlines in a file using 64KB chunks. Counts non-empty
 * logical records: each `\n`-terminated line that contains at least one
 * non-whitespace byte. Matches the semantics of the old split-based count
 * while avoiding the full-file readFileSync.
 *
 * @param {string} filePath
 * @returns {number}
 */
function countLinesStreaming(filePath) {
  const BUFFER_SIZE = 64 * 1024;
  let fd;
  try {
    fd = fs.openSync(filePath, 'r');
  } catch {
    return 0;
  }
  try {
    const buf = Buffer.alloc(BUFFER_SIZE);
    let count = 0;
    let sawContent = false;
    let bytesRead;
    while ((bytesRead = fs.readSync(fd, buf, 0, BUFFER_SIZE, null)) > 0) {
      for (let i = 0; i < bytesRead; i++) {
        const b = buf[i];
        if (b === 0x0A) {            // '\n'
          if (sawContent) count++;
          sawContent = false;
        } else if (b !== 0x20 && b !== 0x09 && b !== 0x0D) {
          // any non-whitespace byte (space, tab, CR are still whitespace)
          sawContent = true;
        }
      }
    }
    if (sawContent) count++; // trailing record without final newline
    return count;
  } finally {
    try { fs.closeSync(fd); } catch {}
  }
}

/**
 * Get stats about the current JSONL file. Uses an in-memory line counter
 * that is maintained incrementally by appendRecord and invalidated by
 * rewrite operations — so getStats is O(1) on the hot path of the daily
 * report (previously O(file size) via readFileSync on a 72MB+ file).
 *
 * @returns {{ recordCount: number, fileSizeBytes: number, fileSizeMB: string }}
 */
function getStats() {
  try {
    if (!fs.existsSync(TRAINING_FILE)) {
      _cachedLineCount = 0;
      return { recordCount: 0, fileSizeBytes: 0, fileSizeMB: '0.0' };
    }
    const stat = fs.statSync(TRAINING_FILE);
    if (_cachedLineCount === null) {
      _cachedLineCount = countLinesStreaming(TRAINING_FILE);
    }
    return {
      recordCount: _cachedLineCount,
      fileSizeBytes: stat.size,
      fileSizeMB: (stat.size / 1024 / 1024).toFixed(1)
    };
  } catch {
    return { recordCount: _cachedLineCount || 0, fileSizeBytes: 0, fileSizeMB: '0.0' };
  }
}

// Valid labels for ML training records
const VALID_LABELS = new Set(['fp', 'confirmed', 'unconfirmed']);

/**
 * Update the label of the records of ONE package version in ONE ecosystem (the one the
 * sandbox judged). A verdict on one version says nothing about another version or about a
 * package of the same name in the other ecosystem: matching by name alone let a clean later
 * version clear an earlier malicious one. A 'confirmed' record is never relabeled to another
 * label. A record without ecosystem is an npm record (buildTrainingRecord default).
 *
 * @param {{name: string, version: string, ecosystem: string}} target - the judged package version
 * @param {string} newLabel - 'fp', 'confirmed', or 'unconfirmed'
 * @param {number} [sandboxFindingCount] - number of sandbox findings (defense-in-depth for 'confirmed')
 * @param {boolean} [manualReview] - required for 'fp' label (prevents automated contamination)
 * @returns {number} number of records updated
 */
function relabelRecords(target, newLabel, sandboxFindingCount, manualReview) {
  const ok = target && typeof target === 'object' && [target.name, target.version, target.ecosystem]
    .every(v => typeof v === 'string' && v !== '');
  if (!ok) {
    console.warn(`[ML] BLOCKED relabel to '${newLabel}': name, version and ecosystem are required, got ${JSON.stringify(target)}`);
    return 0;
  }
  const packageName = `${target.ecosystem}/${target.name}@${target.version}`;
  // Validate label
  if (!VALID_LABELS.has(newLabel)) {
    console.warn(`[ML] BLOCKED relabel to '${newLabel}' for ${packageName}: invalid label (valid: ${[...VALID_LABELS].join(', ')})`);
    return 0;
  }

  // Defense-in-depth: 'fp' requires explicit manual review flag to prevent
  // automated sandbox-clean → fp contamination (8176 records in 3 months)
  if (newLabel === 'fp' && manualReview !== true) {
    console.warn(`[ML] BLOCKED relabel to 'fp' for ${packageName}: manualReview required (use 'unconfirmed' for automated relabeling)`);
    return 0;
  }

  // Defense-in-depth: never write 'confirmed' without real sandbox findings
  if (newLabel === 'confirmed' && (!sandboxFindingCount || sandboxFindingCount === 0)) {
    console.warn(`[ML] BLOCKED relabel to 'confirmed' for ${packageName}: sandbox_finding_count=${sandboxFindingCount || 0}`);
    return 0;
  }
  try {
    if (!fs.existsSync(TRAINING_FILE)) return 0;
    const content = fs.readFileSync(TRAINING_FILE, 'utf8');
    const lines = content.split('\n');
    let updated = 0;
    let keptConfirmed = 0;
    const newLines = lines.map(line => {
      if (!line.trim()) return line;
      try {
        const record = JSON.parse(line);
        if (record.name !== target.name || record.version !== target.version ||
            (record.ecosystem || 'npm') !== target.ecosystem) return line;
        if (record.label === 'confirmed' && newLabel !== 'confirmed') { keptConfirmed++; return line; }
        if (record.label !== newLabel) {
          record.label = newLabel;
          updated++;
          return JSON.stringify(record);
        }
        return line;
      } catch {
        return line;
      }
    });

    if (updated > 0) {
      fs.writeFileSync(TRAINING_FILE, newLines.join('\n'), 'utf8');
      // File was rewritten — line count cache must be recomputed on next read.
      _cachedLineCount = null;
      console.log(`[ML] Relabeled ${updated} records for ${packageName} → ${newLabel}`);
    }
    if (keptConfirmed > 0) {
      console.warn(`[ML] KEPT confirmed label on ${keptConfirmed} record(s) of ${packageName}: not relabeled to '${newLabel}'`);
    }
    return updated;
  } catch (err) {
    console.error(`[ML] Failed to relabel records: ${err.message}`);
    return 0;
  }
}

module.exports = {
  appendRecord,
  readRecords,
  getStats,
  relabelRecords,
  maybeRotate,
  get TRAINING_FILE() { return TRAINING_FILE; },
  setTrainingFile,
  resetTrainingFile,
  MAX_JSONL_SIZE
};
