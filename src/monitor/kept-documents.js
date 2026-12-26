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
 * The early read of a queued release (realtimePrefetchHighRisk, ingestion.js) keeps here what its
 * scan needs from the npm document, so that the scan does not ask for it again.
 *
 * An extract belongs to one queued item. It leaves with the item: taken by its scan, or dropped when
 * the item leaves the queue another way. It is used only for the version it was read for and for
 * MAX_AGE_MS, the time npm lets its own answers be cached. Extracts are kept as text, so that their
 * total size is known: over MAX_BYTES a new one is not kept. In all these cases the scan reads the
 * document again.
 */

const MAX_AGE_MS = 5 * 60 * 1000;
const MAX_BYTES = 16 * 1024 * 1024;

function createKeeper({ maxBytes = MAX_BYTES, maxAgeMs = MAX_AGE_MS, now = Date.now } = {}) {
  const kept = new Map();
  let bytes = 0;

  function drop(item) {
    const entry = kept.get(item);
    if (!entry) return;
    clearTimeout(entry.timer);
    kept.delete(item);
    bytes -= entry.body.length;
  }

  /** `at`: when the document was asked for. Returns false when the extract is not kept. */
  function keep(item, extract, at) {
    drop(item);
    const left = at + maxAgeMs - now();
    if (!extract || left <= 0) return false;
    const body = Buffer.from(JSON.stringify(extract.data));
    if (bytes + body.length > maxBytes) return false;
    const timer = setTimeout(() => drop(item), left);
    timer.unref();
    kept.set(item, { version: extract.version, body, at, timer });
    bytes += body.length;
    return true;
  }

  /** The extract of this item for its scan, or null. It is not kept any longer. */
  function take(item) {
    const entry = kept.get(item);
    drop(item);
    if (!entry || !item.version || entry.version !== item.version || now() - entry.at >= maxAgeMs) return null;
    return { version: entry.version, data: JSON.parse(entry.body) };
  }

  return { keep, take, drop, size: () => ({ items: kept.size, bytes }) };
}

module.exports = { createKeeper, keptDocuments: createKeeper(), MAX_AGE_MS, MAX_BYTES };
