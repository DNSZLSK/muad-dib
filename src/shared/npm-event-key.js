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

const { AsyncLocalStorage } = require('async_hooks');
const { createHash } = require('crypto');

const active = new AsyncLocalStorage();

function noticeKey(seq, name, version, rule, source = 'npm') {
  return createHash('sha256')
    .update(JSON.stringify([source, seq, name, version || null, rule]))
    .digest('hex');
}

function withNpmEvent(item, run) {
  if (item._npmSeq == null) return run();
  return active.run(item, run);
}

function eventKey(payload) {
  const item = active.getStore();
  if (!item) return undefined;
  const rule = payload.rule || payload.embeds?.[0]?.title || 'scan';
  return noticeKey(item._npmSeq, item.name, item.version, rule, item._npmSource);
}

module.exports = { noticeKey, withNpmEvent, eventKey };
