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
 * Where the text that a Python file gives to `exec` comes from: a download, a decoding, or neither. Followed inside
 * the file: variables, attributes, what the functions give back, and the arguments that they receive.
 */

const FETCH_CALL = /(?:^|\.)(?:urlopen|urlretrieve|HTTPS?Connection|create_connection|recv|recvfrom)$|(?:^|\.)(?:requests|httpx|urllib3|aiohttp|session|_?s|client)\.(?:get|post|request)$/i;
const DECODE_CALL = /(?:^|\.)(?:(?:standard_|urlsafe_)?b(?:16|32|64|85)decode|a85decode|decodebytes|decompress|unhexlify|fromhex)$|(?:^|\.)(?:codecs\.decode|marshal\.loads)$/;
const PUT = new Set(['append', 'extend', 'insert', 'add', 'update', 'write', 'setdefault']);
const MAX_STEPS = 20000;

const field = (node, name) => node.childForFieldName(name);

/** Dotted name of what is called, with `()` for a call inside: `Session().get` -> `Session().get`. */
const called = call => {
  const fn = field(call, 'function'), last = fn?.type === 'attribute' ? field(fn, 'attribute') : fn;
  if (!fn || last.endIndex - last.startIndex > 200) return '';
  return fn.endIndex - fn.startIndex > 500 ? `.${last.text}` : fn.text.replace(/\s+/g, '');
};
const lastName = name => name.slice(name.lastIndexOf('.') + 1);

class Origins {
  constructor(root) {
    this.held = new Map();                       // scope:name, or .attribute -> nodes given to it
    this.returns = new Map();                    // function -> what it gives back
    this.parameters = new Map();                 // scope of a function -> its name and parameters
    this.calls = new Map();                      // function -> calls of it
    this.runs = [];
    this.steps = 0;
    this.visit(root, [0]);
  }

  add(map, key, value) { if (map.has(key)) map.get(key).push(value); else map.set(key, [value]); }

  give(target, value, scope) {
    if (!target) return;
    if (target.type === 'identifier') this.add(this.held, `${scope[0]}:${target.text}`, { node: value, scope });
    else if (target.type === 'attribute') this.add(this.held, `.${field(target, 'attribute').text}`, { node: value, scope });
    else if (target.type === 'subscript') this.give(field(target, 'value'), value, scope);
    else for (const child of target.namedChildren) this.give(child, value, scope);
  }

  visit(node, scope) {
    let inner = scope;
    switch (node.type) {
      case 'function_definition': case 'lambda': {
        inner = [node.id, ...scope];
        const name = field(node, 'name')?.text;
        if (name) this.parameters.set(node.id, { name, names: (field(node, 'parameters')?.namedChildren || []).map(p => (p.type === 'identifier' ? p : field(p, 'name') || p.namedChildren[0])?.text).filter(n => n !== 'self' && n !== 'cls') });
        for (const p of field(node, 'parameters')?.namedChildren || []) if (field(p, 'value')) this.give(field(p, 'name'), field(p, 'value'), inner);
        this.current = [name, this.current];
        for (const child of node.namedChildren) this.visit(child, inner);
        this.current = this.current[1];
        return;
      }
      case 'return_statement': case 'yield':
        if (this.current?.[0]) this.add(this.returns, this.current[0], { node, scope });
        break;
      case 'assignment': case 'named_expression': case 'augmented_assignment':
        if (field(node, 'right') || field(node, 'value')) this.give(field(node, 'left') || field(node, 'name'), field(node, 'right') || field(node, 'value'), scope);
        break;
      case 'for_statement': case 'for_in_clause': this.give(field(node, 'left'), field(node, 'right'), scope); break;
      case 'as_pattern': this.give(field(node, 'alias')?.namedChildren[0], node.namedChildren[0], scope); break;
      case 'call': {
        const name = called(node), args = field(node, 'arguments'), fn = field(node, 'function');
        this.add(this.calls, lastName(name), { args, scope });
        if (fn?.type === 'attribute' && PUT.has(lastName(name))) this.give(field(fn, 'object'), args, scope);
        const first = args?.namedChildren[0];
        if (first && ['exec', 'eval', 'builtins.exec', 'builtins.eval', '__builtins__.exec'].includes(name)) this.runs.push({ node: first, scope });
      }
    }
    for (const child of node.namedChildren) this.visit(child, inner);
  }

  /** Is one of the calls that make the value of `start` such that `is` accepts its name? */
  comesFrom(start, is) {
    const queue = [start], seen = new Set();
    const follow = (key, values) => { if (!seen.has(key)) { seen.add(key); queue.push(...values || []); } };
    const look = (node, scope) => {
      if (++this.steps > MAX_STEPS) return true; // too much to follow: kept
      if (node.type === 'call') {
        const name = called(node);
        if (is.test(name)) return true;
        follow(`${lastName(name)}()`, this.returns.get(lastName(name)));
      }
      if (node.type === 'identifier') {
        const at = scope.find(s => this.held.has(`${s}:${node.text}`));
        if (at !== undefined) follow(`${at}:${node.text}`, this.held.get(`${at}:${node.text}`));
        for (const own of scope) {
          const { name, names = [] } = this.parameters.get(own) || {}, position = names.indexOf(node.text);
          if (position < 0) continue;
          follow(`${own}(${node.text})`, (this.calls.get(name) || []).map(c => ({ ...c, node: this.argument(c.args, position, node.text) })).filter(c => c.node));
          break;
        }
      }
      if (node.type === 'attribute') {
        const name = field(node, 'attribute').text;
        follow(`.${name}`, this.held.get(`.${name}`));
        return look(field(node, 'object'), scope);
      }
      if (node.type === 'keyword_argument') return look(field(node, 'value'), scope);
      return node.namedChildren.some(child => look(child, scope));
    };
    while (queue.length) {
      const { node, scope } = queue.pop();
      if (look(node, scope)) return true;
    }
    return false;
  }

  argument(args, position, name) {
    const given = args?.namedChildren || [];
    return field(given.find(a => a.type === 'keyword_argument' && field(a, 'name').text === name) || {childForFieldName: () => null}, 'value') || (given[position]?.type === 'keyword_argument' ? null : given[position]);
  }
}

/**
 * @param {string} source
 * @param {Object|null} parser - tree-sitter parser for Python
 * @returns {{ fetches: boolean, decodes: boolean }|null} null when the file cannot be parsed
 */
function originsOfRunText(source, parser) {
  let tree = null;
  try {
    tree = parser?.parse(source);
    if (!tree || tree.rootNode.hasError) return null;
    const origins = new Origins(tree.rootNode);
    return { fetches: origins.runs.some(r => origins.comesFrom(r, FETCH_CALL)), decodes: origins.runs.some(r => origins.comesFrom(r, DECODE_CALL)) };
  } catch { return null; } finally { tree?.delete?.(); }
}

module.exports = { originsOfRunText };
