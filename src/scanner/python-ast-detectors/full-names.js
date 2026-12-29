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
 * `from os import system as s` then `s("...")`: the call is written with the full name that the rules look for.
 * Only imports are followed, and only for the functions below.
 */

const FUNCTIONS = new Map([
  ['os', /^(?:system|popen[234]?|spawn[a-z]+|exec[a-z]+)$/],
  ['subprocess', /^(?:Popen|run|call|check_output|check_call|getoutput|getstatusoutput)$/],
  ['builtins', /^(?:exec|eval)$/],
  ['setuptools', /^setup$/],
  ['distutils.core', /^setup$/]
]);
const IMPORT_RE = /(?:^|[\n;:])[ \t]*(?:from[ \t]+([\w.]+)[ \t]+import[ \t]*(?:\(([^)]*)(?:\)|$)|([^\n;]*))|import[ \t]+([^\n;]*))/g;
// eslint-disable-next-line security/detect-unsafe-regex -- linear: tests/scanner/python-full-names.test.js
const PART_RE = /^\s*([\w.]+)(?:\s+as\s+([\p{L}_][\p{L}\p{N}_]*))?\s*$/u;
// A comment, or a text with its prefix, up to the end of the line when it is not closed.
const TEXT_RE = /#[^\n]*|(?<![\p{L}\p{N}_])([A-Za-z]{0,2})(?:("""|''')(?:\\[\s\S]|(?!\2)[^\\])*(?:\2|\\?$)|(['"])(?:\\[\s\S]|(?!\3)[^\\\n])*(?:\3|(?=\n)|$))/gu;
// A name that is called, or a function of it: not a method.
// eslint-disable-next-line security/detect-unsafe-regex -- linear: tests/scanner/python-full-names.test.js
const CALL_RE = /(?<![\p{L}\p{N}_.])([\p{L}_][\p{L}\p{N}_]*)(?:(\.)([A-Za-z_]\w*))?(?=[ \t]*\()/gu;

const DEFINITION_RE = /\b(?:def|class)[ \t]+$/;

const full = (module, name) => (module === 'builtins' ? name : `${module}.${name}`);

/** What the imports of the file give: a name -> the library, or its function. */
function importedNames(source) {
  const names = new Map(), code = source.replace(/\\\r?\n/g, ' ').replace(/#.*$/gm, '');
  for (const [, from, inside, list, modules] of code.matchAll(IMPORT_RE)) {
    if (from && !FUNCTIONS.has(from)) continue;
    for (const part of (inside ?? list ?? modules).split(',')) {
      const [, real, alias] = PART_RE.exec(part) || [];
      if (!real) continue;
      if (from) { if (FUNCTIONS.get(from).test(real)) names.set(alias || real, { call: full(from, real) }); }
      else if (FUNCTIONS.has(real) && (alias || real === 'builtins')) names.set(alias || real, { module: real });
    }
  }
  return names;
}

/**
 * @param {string} source - Python code
 * @returns {string} the same lines, with the full name of the functions above where they are called
 */
function withFullNames(source) {
  const names = importedNames(source);
  if (!names.size) return source;
  const write = code => code.replace(CALL_RE, (text, name, dot, member, start) => {
    const held = names.get(name);
    if (!held || DEFINITION_RE.test(code.slice(Math.max(0, start - 100), start))) return text;
    if (held.module) return member && FUNCTIONS.get(held.module).test(member) ? full(held.module, member) : text;
    return dot ? text : held.call;
  });
  let out = '', at = 0;
  for (const m of source.matchAll(TEXT_RE)) {
    if (/f/i.test(m[1] || '')) continue;         // f"{s('id')}" is run
    out += write(source.slice(at, m.index)) + m[0];
    at = m.index + m[0].length;
  }
  return out + write(source.slice(at));
}

module.exports = { withFullNames };
