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
 * Sandbox availability at monitor start. With the sandbox enabled, the monitor needs the
 * launcher or Docker; without either it refuses to start (SANDBOX_UNAVAILABLE) instead of
 * running static analysis only with one warning line: the packages it would have sent to the
 * sandbox would get no sandbox verdict at all, not even INCONCLUSIVE. Running static only is an
 * explicit choice: MUADDIB_MONITOR_SANDBOX=false.
 *
 * @param {{enabled: boolean, launcherEnabled: boolean, dockerAvailable: () => boolean}} opts
 *   dockerAvailable is called only when needed (it runs `docker info`).
 * @returns {{available: boolean, line: string}} the start-up journal line
 */
function resolveSandboxAvailability({ enabled, launcherEnabled, dockerAvailable }) {
  if (!enabled) return { available: false, line: '[MONITOR] Sandbox disabled (MUADDIB_MONITOR_SANDBOX=false)' };
  if (launcherEnabled) return { available: true, line: '[MONITOR] Sandbox launcher selected' };
  if (dockerAvailable()) return { available: true, line: '[MONITOR] Docker detected — sandbox enabled for HIGH/CRITICAL findings' };
  throw Object.assign(new Error('Sandbox enabled but neither the sandbox launcher (MUADDIB_LAUNCHER=1) nor Docker is ' +
    'available: refusing to start. Set MUADDIB_MONITOR_SANDBOX=false to run static analysis only.'), { code: 'SANDBOX_UNAVAILABLE' });
}

module.exports = { resolveSandboxAvailability };
