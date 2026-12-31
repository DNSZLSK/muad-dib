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

// Every scan is in one of four counters, the same in the daily report, the statistics, the feed and
// `muaddib stats`: clean, incomplete (not read entirely, nothing reported), suspect, or error (no
// result). `quiet`, of the second pass on the PyPI packages (pypi-wide.js), is a fifth one: never an alert nor a suspect
// of the report. What the sandbox said of a suspect is a detail of the suspects, not another counter.

// The outcome of these scans, and what the scan ledger notes when the second pass was not done, before the reason.
const QUIET = 'suspect_quiet';
const WIDE_NOT_DONE = 'pypi_wide:';

/** Counters of an entry of scan-stats.json, all time or one day. */
function storedCounts(entry) {
  const n = key => entry[key] || 0;
  const sandbox = { confirmed: n('confirmed_malicious') + n('confirmed'), unconfirmed: n('sandbox_unconfirmed') + n('false_positive'), inconclusive: n('sandbox_inconclusive') };
  const quiet = n('quiet');
  const counts = { scanned: n('total_scanned') + n('scanned'), clean: n('clean'), incomplete: n('incomplete'),
    suspect: n('suspect') + sandbox.confirmed + sandbox.unconfirmed + sandbox.inconclusive, errors: n('errors') };
  // Old versions left some scans out of every counter.
  return { ...counts, quiet, sandbox, unclassified: Math.max(0, counts.scanned - quiet - counts.clean - counts.incomplete - counts.suspect - counts.errors) };
}

/** Counters of the running monitor. stats.errors also counts packages that were never scanned. */
function runningCounts(stats) {
  const { scanned = 0, clean = 0, incomplete = 0, suspect = 0, quiet = 0 } = stats;
  return { scanned, clean, incomplete, suspect, quiet, errors: Math.max(0, scanned - clean - incomplete - suspect - quiet) };
}

module.exports = { QUIET, WIDE_NOT_DONE, storedCounts, runningCounts };
