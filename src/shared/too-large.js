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

// An archive refused for its size is not a failure: the release is counted as not read. Every refusal
// has this code, whatever its message says. An extraction worker sends it with the message.
const TOO_LARGE = 'ARCHIVE_TOO_LARGE';

const tooLarge = message => Object.assign(new Error(message), { code: TOO_LARGE });
const isTooLarge = err => err?.code === TOO_LARGE;

module.exports = { TOO_LARGE, tooLarge, isTooLarge };
