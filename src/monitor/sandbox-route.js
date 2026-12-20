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

const { isSandboxEcosystem } = require('./sandbox-eligibility.js');

/**
 * Route of a T1b/T2 suspect when scanPackage has no sandbox for it. Two different cases, never
 * "skipped":
 *  - not-applicable: the ecosystem has no sandbox (the sandbox installs npm packages only,
 *    sandbox-eligibility.js); the static verdict is final, and the line says why;
 *  - defer / gated: an npm package while the sandbox is unavailable (Docker direct mode whose
 *    Docker went away; the launcher mode always reports it available): at the sandbox score gate
 *    it goes to the deferred queue, which runs it once the sandbox is back; below the gate it is
 *    gated, as with an available sandbox.
 * @param {{ecosystem: string, tier: string|number, riskScore: number, threshold: number}} p
 * @returns {{action: 'not-applicable'|'defer'|'gated', line: string}}
 */
function noSandboxRoute({ ecosystem, tier, riskScore, threshold }) {
  const t = tier === '1b' ? 'T1b' : 'T' + tier;
  if (!isSandboxEcosystem(ecosystem)) {
    return { action: 'not-applicable', line: `SANDBOX N/A (${ecosystem || 'unknown'}: no sandbox for this ecosystem, ${t}, score=${riskScore})` };
  }
  if (riskScore >= threshold) {
    return { action: 'defer', line: `SANDBOX DEFERRED (${t}, sandbox unavailable, score=${riskScore})` };
  }
  return { action: 'gated', line: `SANDBOX GATED (${t}, sandbox unavailable, score=${riskScore} < ${threshold})` };
}

module.exports = { noSandboxRoute };
