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
 * package.json read the way npm reads it (json-parse-even-better-errors): UTF-8 text, one byte
 * order mark skipped, then strict JSON. A stricter reader would miss commands that npm runs.
 */

const fs = require('node:fs');

/** @returns {object} the manifest; throws when npm could not read it either, or when it is not an object */
function parseManifest(text) {
  const manifest = JSON.parse(String(text).replace(/^\uFEFF/, ''));
  if (manifest === null || typeof manifest !== 'object' || Array.isArray(manifest)) {
    throw Object.assign(new Error('package.json is not an object'), { code: 'MANIFEST_NOT_AN_OBJECT' });
  }
  return manifest;
}

const readManifestFile = file => parseManifest(fs.readFileSync(file, 'utf8'));

/** Why a manifest could not be read, for the incompleteness record. */
function unreadableReason(err) {
  if (err?.code === 'MANIFEST_NOT_AN_OBJECT') return 'not-an-object';
  return err instanceof SyntaxError ? 'invalid-json' : 'unreadable';
}

module.exports = { parseManifest, readManifestFile, unreadableReason };
