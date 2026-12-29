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

const { calculateRiskScore } = require('../scoring.js');
const { isLoneRun } = require('./counted-signals.js');

// The name of a dependency that looks like a known one, and the settings of an editor, that no installation reads:
// suspect, never an alert, alone or by what they add to the score.
const NEVER_ALERTS = new Set(['pypi_typosquat_detected', 'ide_hook_autoexec']);

/**
 * Do the static signals of a PyPI package stay without an alert? Those that never alert are taken out, with what they
 * add to the score: what is left must be enough.
 *
 * @param {Array<Object>} threats
 * @param {{ name?: string, score: number, threshold: number, factor?: number }} result - name given by the registry;
 *   score of the package, the one that it takes for an alert, and what its reputation multiplies the points by
 */
function staysQuiet(threats, { name, score, threshold, factor = 1 }) {
  const left = threats.filter(t => !NEVER_ALERTS.has(t.type));
  if (left.length === threats.length) return isLoneRun(threats, name);
  if (!left.some(t => t.severity === 'HIGH' || t.severity === 'CRITICAL') || isLoneRun(left, name)) return true;
  const points = list => calculateRiskScore(list.map(t => ({ ...t }))).riskScore;
  return score - (points(threats) - points(left)) * factor < threshold;
}

module.exports = { staysQuiet };
