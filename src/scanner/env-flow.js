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

/**
 * Follows the whole process environment (process.env as one value, not one variable) through
 * a file, up to the argument of a network call. A file that only holds both, one next to the
 * other, is not reported: the value itself must reach the call.
 *
 * A value is null (not followed), 'env' (the environment or a copy of it), 'text' (a text or
 * a list made from it) or { depth, props } (an object with followed fields). Reading one
 * variable, filtering or hashing ends the flow. Names are resolved by scope.
 *
 * The work is counted in steps, one per node visited or name looked up, plus the length of the
 * constant texts read. A bound that stops the following is returned in `reached`.
 */

const MAX_PASSES = 10;
const MAX_DEPTH = 200;
const MAX_CONSTANT_DEPTH = 20;
const MAX_FIELD_DEPTH = 4;
// Steps allowed in one file, by its length, and in all the files of one scan.
const STEPS_PER_FILE = 200000;
const STEPS_PER_CHAR = 30;
const STEPS_PER_SCAN = 50000000;
// Cost, in steps, of copying one field and of visiting one node of a loop body again (measured).
const FIELD_COST = 10;
const NODE_COST = 20;

const createFlowBudget = () => ({ steps: STEPS_PER_SCAN });

class StepLimit extends Error {}
// Bounds of the file being followed. The analysis is synchronous: one file at a time.
let left = 0;
let reached = new Set();
function spend(steps) {
  left -= steps;
  if (left < 0) throw new StepLimit('step limit');
}

const HTTP_CLIENTS = new Set(['axios', 'node-fetch', 'cross-fetch', 'isomorphic-fetch', 'got', 'request', 'request-promise', 'request-promise-native', 'needle', 'superagent', 'undici', 'phin', 'bent', 'ky', 'make-fetch-happen']);
const CLIENT_FACTORIES = new Set(['create', 'extend', 'defaults']);
const SOCKET_MODULES = new Set(['net', 'tls']);
const EXEC_METHODS = new Set(['exec', 'execSync', 'execFile', 'execFileSync', 'spawn', 'spawnSync']);
const WRITE_METHODS = new Set(['write', 'end', 'send']);
const CHAINED_METHODS = new Set(['on', 'once', 'setHeader', 'setTimeout', 'setEncoding']);
// Helpers that compilers put around require().
const INTEROP = /^(?:__importStar|__importDefault|__toESM|_interopRequire\w*)$/;
const NETWORK_COMMAND = /\b(?:curl|wget|nc|ncat|netcat|nslookup)\b/;
const LOCAL_HOST = /^(?:localhost|127\.[\d.]+|0\.0\.0\.0|\[::1\]|::1)$/i;
const DESTINATION_FIELDS = new Set(['host', 'hostname', 'url', 'uri', 'baseURL']);

// Functions whose result still holds what they were given.
const KEEPS_ARGUMENT = new Set(['stringify', 'inspect', 'format', 'from', 'encode', 'gzipSync', 'deflateSync', 'deflateRawSync', 'brotliCompressSync', 'publicEncrypt', 'encodeURIComponent', 'encodeURI', 'escape', 'btoa', 'String', 'structuredClone']);
const KEEPS_ARGUMENT_NEW = new Set(['URLSearchParams', 'Blob', 'Buffer', 'Uint8Array', 'String']);
const KEEPS_RECEIVER = new Set(['toString', 'join', 'map', 'flatMap', 'flat', 'slice', 'substring', 'substr', 'replace', 'replaceAll', 'concat', 'trim', 'split', 'reverse', 'sort', 'match', 'reduce', 'padEnd', 'padStart', 'toUpperCase', 'toLowerCase', 'normalize']);
const ADDS_TO_RECEIVER = new Set(['push', 'unshift', 'append', 'set']);

const SKIPPED_KEYS = new Set(['type', 'start', 'end', 'loc', 'range', 'raw', 'regex']);
const FUNCTION = /^(?:FunctionDeclaration|FunctionExpression|ArrowFunctionExpression)$/;
const BLOCK = /^(?:BlockStatement|ForStatement|ForInStatement|ForOfStatement|SwitchStatement|CatchClause)$/;

// A socket path counts as local; "localhost:80@other.host" does not.
const isLocalAddress = text => /^(?:\/|\\\\)/.test(text) || LOCAL_HOST.test(text.replace(/^\w+:\/\//, '').split(/[/?#]/, 1)[0].replace(/:\d+$/, ''));
const moduleName = text => String(text).replace(/^node:/, '');
const isCommaCall = node => node.type === 'SequenceExpression' && node.expressions.length === 2 && node.expressions[0].type === 'Literal';
// await x, yield x, (x), a?.b and the compiled call (0, x)(...) are x.
const unwrap = node => {
  for (;;) {
    if (!node) return node;
    // A yield alone stays itself: its value comes from the caller.
    if (node.type === 'AwaitExpression' || (node.type === 'YieldExpression' && node.argument)) node = node.argument;
    else if (node.type === 'ChainExpression' || node.type === 'ParenthesizedExpression') node = node.expression;
    else if (isCommaCall(node)) node = node.expressions[1];
    else return node;
  }
};
/** A text read or built counts for its length. */
function measured(text) {
  spend(text ? text.length : 0);
  return text ?? null;
}

/** Text made of constants only ('a' + 'b', ['a', 'b'].reverse().join('')), or null. */
function constantText(input, depth = 0) {
  let node = unwrap(input);
  if (!node) return null;
  spend(1);
  if (depth > MAX_CONSTANT_DEPTH) { reached.add('constant-depth'); return null; }
  if (node.type === 'Literal') return measured(String(node.value));
  if (node.type === 'TemplateLiteral' && node.expressions.length === 0) return measured(node.quasis[0].value.cooked);
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    // From the end: a long sum with a name in it is left at the first name.
    const parts = [];
    for (; node?.type === 'BinaryExpression' && node.operator === '+'; node = unwrap(node.left)) {
      const part = constantText(node.right, depth + 1);
      if (part === null) return null;
      parts.push(part);
    }
    const first = constantText(node, depth + 1);
    return first === null ? null : measured(first + parts.reverse().join(''));
  }
  if (node.type !== 'CallExpression' || node.callee.type !== 'MemberExpression' || node.callee.property.name !== 'join') return null;
  let list = node.callee.object;
  const reversed = list.type === 'CallExpression' && list.callee.type === 'MemberExpression' && list.callee.property.name === 'reverse';
  if (reversed) list = list.callee.object;
  if (list.type !== 'ArrayExpression') return null;
  const separator = node.arguments.length ? constantText(node.arguments[0], depth + 1) : ',';
  if (separator === null) return null;
  const parts = [];
  for (const e of list.elements) {
    const part = constantText(e, depth + 1);
    if (part === null) return null;
    parts.push(part);
    spend(separator.length);
  }
  return measured((reversed ? parts.reverse() : parts).join(separator));
}

const propertyName = node => {
  if (!node.computed) return node.property?.type === 'Identifier' ? node.property.name : null;
  return constantText(node.property);
};
const keyName = p => (p.computed ? null : p.key?.type === 'Identifier' ? p.key.name : p.key?.type === 'Literal' ? String(p.key.value) : null);

const holds = v => v === 'env' || v === 'text' || (v !== null && typeof v === 'object');
const asText = v => (holds(v) ? 'text' : null);

function fields(props) {
  const all = Object.entries(props);
  spend(all.length * FIELD_COST);
  const kept = all.filter(([, v]) => holds(v));
  if (!kept.length) return null;
  const depth = 1 + kept.reduce((max, [, v]) => Math.max(max, typeof v === 'object' ? v.depth : 0), 0);
  return depth > MAX_FIELD_DEPTH ? 'text' : { depth, props: Object.assign(Object.create(null), Object.fromEntries(kept)) };
}

function merge(a, b) {
  if (a === b || !holds(b)) return a ?? null;
  if (!holds(a)) return b;
  if (a === 'text' || b === 'text') return 'text';
  if (a === 'env' || b === 'env') return 'env';
  const props = Object.assign(Object.create(null), a.props);
  for (const [k, v] of Object.entries(b.props)) props[k] = merge(props[k] ?? null, v);
  return fields(props);
}

function same(a, b) {
  if (a === b) return true;
  if (!a || !b || typeof a !== 'object' || typeof b !== 'object') return false;
  const names = Object.keys(b.props);
  spend(names.length * FIELD_COST);
  return Object.keys(a.props).length === names.length && names.every(k => k in a.props && same(a.props[k], b.props[k]));
}

class Scope {
  constructor(parent, isFunction) {
    this.parent = parent;
    this.isFunction = isFunction;
    this.names = new Map();
  }

  declare(name, hoisted) {
    let scope = this;
    while (hoisted && !scope.isFunction && scope.parent) scope = scope.parent;
    if (!scope.names.has(name)) scope.names.set(name, { value: null, module: null, member: null, role: null, fn: null, init: null, rewritten: false, variableName: false });
    return scope.names.get(name);
  }

  root() {
    let scope = this;
    while (scope.parent) scope = scope.parent;
    return scope;
  }

  find(name) {
    for (let scope = this; scope; scope = scope.parent) {
      spend(1);
      if (scope.names.has(name)) return scope.names.get(name);
    }
    return null;
  }
}

function declarePattern(pattern, scope, hoisted) {
  const stack = [pattern];
  while (stack.length) {
    const p = stack.pop();
    if (!p) continue;
    if (p.type === 'Identifier') scope.declare(p.name, hoisted);
    else if (p.type === 'ObjectPattern') for (const q of p.properties) stack.push(q.value || q.argument);
    else if (p.type === 'ArrayPattern') for (const e of p.elements) stack.push(e);
    else if (p.type === 'AssignmentPattern') stack.push(p.left);
    else if (p.type === 'RestElement') stack.push(p.argument);
  }
}

function childrenOf(node) {
  const children = [];
  for (const key of Object.keys(node)) {
    if (SKIPPED_KEYS.has(key)) continue;
    const value = node[key];
    if (Array.isArray(value)) { for (const v of value) if (v && typeof v.type === 'string') children.push(v); }
    else if (value && typeof value === 'object' && typeof value.type === 'string') children.push(value);
  }
  return children;
}

/** The nodes of a part of the file. */
function* nodesOf(root) {
  const stack = root ? [root] : [];
  while (stack.length) {
    const node = stack.pop();
    spend(NODE_COST);
    yield node;
    for (const child of childrenOf(node)) stack.push(child);
  }
}

/** One walk: declares the names of each scope, and lists the nodes that move values, in source order. */
function collect(ast) {
  const items = [];
  const functions = new Map();
  const stack = [{ node: ast, scope: new Scope(null, true), fn: null }];
  while (stack.length) {
    const { node, scope: outer, fn: outerFn } = stack.pop();
    let scope = outer;
    let fn = outerFn;
    if (FUNCTION.test(node.type)) {
      const info = { node, params: [], result: null, scope: new Scope(outer, true) };
      functions.set(node, info);
      if (node.type === 'FunctionDeclaration' && node.id) outer.declare(node.id.name, true).fn = info;
      if (node.type === 'FunctionExpression' && node.id) info.scope.declare(node.id.name, false).fn = info;
      for (const p of node.params) declarePattern(p, info.scope, false);
      info.params = node.params;
      scope = info.scope;
      fn = info;
      if (node.body.type !== 'BlockStatement') items.push({ node: { type: 'ReturnStatement', argument: node.body }, scope, fn });
    } else if (BLOCK.test(node.type)) {
      scope = new Scope(outer, false);
      if (node.type === 'CatchClause') declarePattern(node.param, scope, false);
    } else if (node.type === 'VariableDeclaration') {
      for (const d of node.declarations) declarePattern(d.id, scope, node.kind === 'var');
    } else if (node.type === 'ImportDeclaration') {
      const name = moduleName(node.source.value);
      for (const s of node.specifiers) {
        const binding = scope.declare(s.local.name, true);
        binding.module = name;
        if (s.type === 'ImportSpecifier') binding.member = s.imported.name || s.imported.value;
        if (name === 'process' && binding.member === 'env') binding.value = 'env';
      }
    }
    if (/^(?:VariableDeclarator|AssignmentExpression|CallExpression|NewExpression|ReturnStatement|ForInStatement|ForOfStatement)$/.test(node.type)) items.push({ node, scope, fn });

    const children = childrenOf(node);
    for (let i = children.length - 1; i >= 0; i--) stack.push({ node: children[i], scope, fn });
  }
  return { items, functions };
}

// Ways to write the environment as one value: an "env" property not followed by a variable name,
// a destructured or quoted "env", a property name assembled from constants.
const WHOLE_ENVIRONMENT = [
  /\.\s*env\b(?!\s*(?:\?\.|\.|\[))/,
  /["'`]env["'`]/,
  /\{[^{}]{0,200}\benv\b[^{}]{0,200}\}\s*(?:=|from\b)/,
  /\[\s*["'`]\w{0,20}["'`]\s*\+/,
  /\[\s*\[[^\]]{0,200}\]\s*\.\s*(?:reverse|join)\b/
];
/** Cheap text test before the walk: most files read single variables, or none. */
const mayHoldEnvironment = text => WHOLE_ENVIRONMENT.some(re => re.test(text));

/**
 * @param {object} ast - parsed file, with locations
 * @param {{length?: number, budget?: {steps: number}}} [options] - length of the file, and budget
 *   shared by the files of the scan (createFlowBudget)
 * @returns {{sent: {line: number, call: string}|null, reached: string[]}} the first network call
 *   given the whole environment, and the bounds that stopped the following
 */
function findEnvironmentSend(ast, { length = 0, budget = createFlowBudget() } = {}) {
  const allowed = Math.min(budget.steps, STEPS_PER_FILE + STEPS_PER_CHAR * length);
  left = allowed;
  reached = new Set();
  let sent = null;
  try {
    sent = follow(ast);
  } catch (e) {
    if (!(e instanceof StepLimit)) throw e;
    reached.add('step-limit');
  } finally {
    budget.steps -= allowed - Math.max(left, 0);
  }
  return { sent, reached: sent ? [] : [...reached] };
}

function follow(ast) {
  const { items, functions } = collect(ast);
  const filters = new Map();
  let changed;
  let results = new Map();
  let modules = new Map();

  function tooDeep(depth) {
    spend(1);
    if (depth > MAX_DEPTH) reached.add('depth');
    return depth > MAX_DEPTH;
  }

  /** Module a value comes from: { module, member } or null. */
  function moduleOf(input, scope, depth = 0) {
    const node = unwrap(input);
    if (!node || tooDeep(depth)) return null;
    if (node.type === 'Identifier') {
      const b = scope.find(node.name);
      if (b) return b.module ? { module: b.module, member: b.member } : null;
      return node.name === 'process' ? { module: 'process', member: null } : null;
    }
    if (node.type === 'MemberExpression') {
      const name = propertyName(node);
      if (node.object.type === 'Identifier' && /^(?:globalThis|global|window|self)$/.test(node.object.name) && !scope.find(node.object.name)) {
        return name === 'process' ? { module: 'process', member: null } : name === 'fetch' ? { module: 'undici', member: 'fetch' } : null;
      }
      const owner = moduleOf(node.object, scope, depth + 1);
      if (!owner) return null;
      return { module: owner.module, member: name === 'default' || name === 'promises' ? owner.member : name };
    }
    if (node.type === 'CallExpression') {
      if (modules.has(node)) return modules.get(node);
      let found = null;
      const callee = unwrap(node.callee);
      if (callee.type === 'Identifier' && callee.name === 'require' && node.arguments[0]?.type === 'Literal') found = { module: moduleName(node.arguments[0].value), member: null };
      else if (callee.type === 'Identifier' && INTEROP.test(callee.name)) found = moduleOf(node.arguments[0], scope, depth + 1);
      else {
        const owner = moduleOf(callee, scope, depth + 1);
        if (owner && HTTP_CLIENTS.has(owner.module) && CLIENT_FACTORIES.has(owner.member)) found = { module: owner.module, member: null };
      }
      modules.set(node, found);
      return found;
    }
    if (node.type === 'ImportExpression' && node.source.type === 'Literal') return { module: moduleName(node.source.value), member: null };
    return null;
  }

  /** Text known without running anything: literals, templates, concatenations, one variable away. */
  function staticText(input, scope, depth = 0, names = null) {
    let node = unwrap(input);
    if (!node) return '';
    spend(1);
    if (depth > MAX_CONSTANT_DEPTH) { reached.add('constant-depth'); return ''; }
    if (node.type === 'Literal') return typeof node.value === 'string' ? measured(node.value) : '';
    if (node.type === 'TemplateLiteral') return measured(node.quasis.map(q => q.value.cooked || '').join(' '));
    if (node.type === 'BinaryExpression') {
      const parts = [];
      for (; node?.type === 'BinaryExpression'; node = unwrap(node.left)) parts.push(staticText(node.right, scope, depth + 1, names));
      parts.push(staticText(node, scope, depth + 1, names));
      return measured(parts.reverse().join(''));
    }
    if (node.type === 'ArrayExpression') return measured(node.elements.map(e => staticText(e, scope, depth + 1, names)).join(' '));
    if (node.type === 'CallExpression') {
      // A chain of calls (.trim().toString()) is read down to its first value.
      let callee = unwrap(node.callee);
      while (callee.type === 'MemberExpression') {
        spend(1);
        node = unwrap(callee.object);
        if (node.type !== 'CallExpression') return staticText(node, scope, depth + 1, names);
        callee = unwrap(node.callee);
      }
      return '';
    }
    if (node.type === 'Identifier') {
      const binding = scope.find(node.name);
      // A name defined from itself has no other text to give.
      for (let n = names; n; n = n.next) if (n.binding === binding) return '';
      return binding ? staticText(binding.init, scope, depth + 1, { binding, next: names }) : '';
    }
    return '';
  }

  /** True when the destination is written in the file and is this machine, in every field naming it. */
  function isLocal(args, scope, index = 0) {
    const arg = args[index];
    const node = arg?.type === 'Identifier' ? unwrap(scope.find(arg.name)?.init) : unwrap(arg);
    if (node?.type !== 'ObjectExpression') return isLocalAddress(staticText(node, scope));
    const named = node.properties.filter(p => p.type === 'Property' && DESTINATION_FIELDS.has(keyName(p)));
    return named.length > 0 && named.every(p => isLocalAddress(staticText(p.value, scope)));
  }

  /** 'remote' for an open request or socket toward another machine. */
  function roleOf(input, scope, depth = 0) {
    const node = unwrap(input);
    if (!node || tooDeep(depth)) return null;
    if (node.type === 'Identifier') return scope.find(node.name)?.role || null;
    if (node.type === 'AssignmentExpression') return roleOf(node.right, scope, depth + 1);
    if (node.type === 'NewExpression') {
      const callee = unwrap(node.callee);
      if (callee.type === 'Identifier' && !scope.find(callee.name) && /^(?:XMLHttpRequest|WebSocket)$/.test(callee.name)) return isLocal(node.arguments, scope) ? null : 'remote';
      const from = moduleOf(callee, scope);
      if (!from) return null;
      const socket = (from.module === 'ws' && (!from.member || from.member === 'WebSocket')) || (SOCKET_MODULES.has(from.module) && from.member === 'Socket');
      return socket && !isLocal(node.arguments, scope) ? 'remote' : null;
    }
    if (node.type !== 'CallExpression') return null;
    const from = moduleOf(node.callee, scope);
    if (from) {
      const args = node.arguments;
      if ((from.module === 'http' || from.module === 'https') && (from.member === 'request' || from.member === 'get')) return isLocal(args, scope) ? null : 'remote';
      if (SOCKET_MODULES.has(from.module) && (from.member === 'connect' || from.member === 'createConnection')) {
        const first = unwrap(args[0]);
        // connect(options), connect(path) or connect(port, host); no host means this machine.
        if (first?.type === 'ObjectExpression' || isLocal(args, scope)) return isLocal(args, scope) ? null : 'remote';
        const portOnly = !args[1] || FUNCTION.test(args[1].type);
        return portOnly && first?.type === 'Literal' || isLocal(args, scope, 1) ? null : 'remote';
      }
      if (from.module === 'dgram' && from.member === 'createSocket') return 'remote';
    }
    const callee = unwrap(node.callee);
    if (callee.type === 'MemberExpression' && CHAINED_METHODS.has(propertyName(callee))) return roleOf(callee.object, scope, depth + 1);
    return null;
  }

  /** What a list made from the whole environment gives one by one: 'name', 'value', 'entry', or null. */
  function listOf(input, scope) {
    let node = unwrap(input);
    if (node?.type === 'Identifier') {
      const binding = scope.find(node.name);
      node = binding && !binding.rewritten ? unwrap(binding.init) : null;
    }
    if (node?.type !== 'CallExpression') return null;
    const callee = unwrap(node.callee);
    if (callee.type !== 'MemberExpression' || callee.object.type !== 'Identifier') return null;
    const owner = callee.object.name;
    if ((owner !== 'Object' && owner !== 'Reflect') || scope.find(owner)) return null;
    const kind = { keys: 'name', getOwnPropertyNames: 'name', ownKeys: 'name', values: 'value', entries: 'entry' }[propertyName(callee)];
    return typeof kind === 'string' && valueOf(node.arguments[0], scope) === 'env' ? kind : null;
  }

  /** Does the body choose among the variables: a condition on their name or value, except "does it exist"? */
  function choosesVariables(body, names, scope) {
    if (filters.has(body)) return filters.get(body);
    const mentions = root => {
      for (const node of nodesOf(root)) if (node.type === 'Identifier' && names.has(node.name)) return true;
      return false;
    };
    const onlyExists = test => {
      let node = unwrap(test);
      while (node.type === 'UnaryExpression' && node.operator === '!') node = unwrap(node.argument);
      if (node.type === 'Identifier') return true;
      if (node.type === 'MemberExpression') return valueOf(node.object, scope) === 'env';
      if (node.type !== 'CallExpression') return false;
      let callee = unwrap(node.callee);
      if (callee.type === 'MemberExpression' && propertyName(callee) === 'call') callee = unwrap(callee.object);
      return callee.type === 'MemberExpression' && /^(?:hasOwnProperty|hasOwn)$/.test(propertyName(callee));
    };
    let found = false;
    for (const node of nodesOf(body)) {
      const test = node.type === 'LogicalExpression' ? node.left : node.type === 'SwitchStatement' ? node.discriminant
        : node.type === 'IfStatement' || node.type === 'ConditionalExpression' ? node.test : null;
      if (test && mentions(test) && !onlyExists(test)) { found = true; break; }
    }
    filters.set(body, found);
    return found;
  }

  /** The names given one by one to a loop or a callback. Nothing when the body keeps some of them only. */
  function giveOneByOne(kind, target, body, scope) {
    const pattern = target?.type === 'VariableDeclaration' ? target.declarations[0].id : target;
    if (!pattern) return;
    const list = kind === 'entry' && pattern.type === 'ArrayPattern' ? pattern.elements : [pattern];
    const names = new Set(list.filter(p => p?.type === 'Identifier').map(p => p.name));
    if (!names.size || choosesVariables(body, names, scope)) return;
    list.forEach((p, i) => {
      if (p?.type !== 'Identifier') return;
      const binding = scope.find(p.name) || scope.root().declare(p.name, true);
      const isName = kind === 'name' || (list !== pattern.elements ? false : i === 0);
      if (!isName) give(binding, 'text');
      else if (!binding.variableName) { binding.variableName = true; changed = true; }
    });
  }

  /** Is this the name of each variable in turn, or a text made from it? */
  function isVariableName(input, scope) {
    for (const node of nodesOf(input)) if (node.type === 'Identifier' && scope.find(node.name)?.variableName) return true;
    return false;
  }

  function functionOf(input, scope) {
    const node = unwrap(input);
    if (!node) return null;
    if (functions.has(node)) return functions.get(node);
    return node.type === 'Identifier' ? scope.find(node.name)?.fn || null : null;
  }

  function valueOfCall(node, scope, depth) {
    const callee = unwrap(node.callee);
    const args = node.arguments.map(a => valueOf(a.type === 'SpreadElement' ? a.argument : a, scope, depth + 1));
    const given = args.some(holds);
    const local = node.type === 'CallExpression' ? functionOf(callee, scope) : null;
    if (local) {
      // The result of a call that gives nothing followed is not the result of another call.
      const fed = local.params.some(p => p.type === 'Identifier' && holds(local.scope.find(p.name)?.value));
      return fed && !given ? null : local.result;
    }
    const name = callee.type === 'Identifier' ? callee.name : callee.type === 'MemberExpression' ? propertyName(callee) : null;
    if (node.type === 'NewExpression') return KEEPS_ARGUMENT_NEW.has(name) && given ? 'text' : null;
    if (callee.type === 'MemberExpression') {
      if (callee.object.type === 'Identifier' && callee.object.name === 'Object' && !scope.find('Object')) {
        if (name === 'assign') return args.reduce(merge, null);
        if (name === 'freeze' || name === 'fromEntries') return args[0] || null;
        return name === 'entries' || name === 'values' ? asText(args[0]) : null;
      }
      if (name === 'parse' && given) return 'env';
      // A list of allowed names as second argument keeps those variables only.
      if (name === 'stringify' && node.arguments[1]?.type === 'ArrayExpression') return null;
      // The texts a callback makes from each variable.
      if (/^(?:map|flatMap|reduce)$/.test(name) && listOf(callee.object, scope) && holds(functionOf(node.arguments[0], scope)?.result)) return 'text';
      if (holds(valueOf(callee.object, scope, depth + 1))) return KEEPS_RECEIVER.has(name) ? 'text' : null;
    }
    return KEEPS_ARGUMENT.has(name) && given ? 'text' : null;
  }

  function valueOf(input, scope, depth = 0) {
    const node = unwrap(input);
    if (!node || tooDeep(depth)) return null;
    switch (node.type) {
      case 'Identifier': return scope.find(node.name)?.value || null;
      case 'MemberExpression': {
        const name = propertyName(node);
        if (name === 'env') {
          const from = moduleOf(node.object, scope);
          if (from && from.module === 'process' && !from.member) return 'env';
        }
        const owner = valueOf(node.object, scope, depth + 1);
        // Each variable in turn is the whole environment, not one variable.
        if (owner === 'env' && node.computed && isVariableName(node.property, scope)) return 'text';
        return owner && typeof owner === 'object' && name !== null ? owner.props[name] ?? null : null;
      }
      case 'LogicalExpression': {
        let value = null;
        let first = node;
        for (; first?.type === 'LogicalExpression'; first = unwrap(first.left)) value = merge(value, valueOf(first.right, scope, depth + 1));
        return merge(valueOf(first, scope, depth + 1), value);
      }
      case 'ConditionalExpression': return merge(valueOf(node.consequent, scope, depth + 1), valueOf(node.alternate, scope, depth + 1));
      case 'SequenceExpression': return valueOf(node.expressions.at(-1), scope, depth + 1);
      case 'AssignmentExpression': return valueOf(node.right, scope, depth + 1);
      case 'TemplateLiteral': return node.expressions.some(e => valueOf(e, scope, depth + 1) === 'text') ? 'text' : null;
      case 'BinaryExpression': {
        if (node.operator !== '+') return null;
        let first = node;
        for (; first?.type === 'BinaryExpression' && first.operator === '+'; first = unwrap(first.left)) if (valueOf(first.right, scope, depth + 1) === 'text') return 'text';
        return valueOf(first, scope, depth + 1) === 'text' ? 'text' : null;
      }
      case 'ArrayExpression': return node.elements.some(e => e && holds(valueOf(e.type === 'SpreadElement' ? e.argument : e, scope, depth + 1))) ? 'text' : null;
      case 'ObjectExpression': {
        let value = null;
        const props = Object.create(null);
        for (const p of node.properties) {
          if (p.type === 'SpreadElement') value = merge(value, valueOf(p.argument, scope, depth + 1));
          else props[keyName(p) ?? '\0'] = valueOf(p.value, scope, depth + 1);
        }
        return merge(value, fields(props));
      }
      case 'CallExpression':
      case 'NewExpression':
        if (!results.has(node)) {
          results.set(node, null);
          results.set(node, valueOfCall(node, scope, depth));
        }
        return results.get(node);
      default: return null;
    }
  }

  function give(binding, value) {
    if (!binding || !holds(value)) return;
    const next = merge(binding.value, value);
    if (!same(next, binding.value)) { binding.value = next; changed = true; }
  }

  function assign(target, value, source, scope) {
    if (!target) return;
    if (target.type === 'AssignmentPattern') { assign(target.left, value, source, scope); return; }
    if (target.type === 'Identifier') {
      // A name never declared is a global of the file.
      const binding = scope.find(target.name) || scope.root().declare(target.name, true);
      give(binding, value);
      if (!source) return;
      const from = moduleOf(source, scope);
      const role = roleOf(source, scope);
      const fn = functionOf(source, scope);
      if ((from && !binding.module) || (role && !binding.role) || (fn && !binding.fn)) changed = true;
      if (from) { binding.module = from.module; binding.member = from.member; }
      binding.role = role || binding.role;
      binding.fn = fn || binding.fn;
      if (binding.init && binding.init !== source) binding.rewritten = true;
      binding.init = binding.init || source;
    } else if (target.type === 'ObjectPattern') {
      const from = source ? moduleOf(source, scope) : null;
      for (const p of target.properties) {
        if (p.type === 'RestElement') { assign(p.argument, value, null, scope); continue; }
        const name = keyName(p);
        const inner = p.value.type === 'AssignmentPattern' ? p.value.left : p.value;
        if (from && !from.member && inner.type === 'Identifier') {
          const binding = scope.find(inner.name);
          if (binding && !binding.module) { binding.module = from.module; binding.member = name; changed = true; }
          if (from.module === 'process' && name === 'env') give(binding, 'env');
        }
        if (value && typeof value === 'object' && name !== null) assign(inner, value.props[name] ?? null, null, scope);
      }
    } else if (target.type === 'MemberExpression' && target.object.type === 'Identifier') {
      const name = propertyName(target);
      if (!holds(value)) return;
      if (name !== null) give(scope.find(target.object.name), fields({ [name]: value }));
      else if (target.computed && isVariableName(target.property, scope)) give(scope.find(target.object.name), 'text');
    }
  }

  /** Name of the network call when it is given the whole environment, or null. */
  function sentBy(node, scope) {
    const callee = unwrap(node.callee);
    const args = node.arguments;
    const given = list => list.some(a => holds(valueOf(a.type === 'SpreadElement' ? a.argument : a, scope)));
    if (callee.type === 'Identifier' && callee.name === 'fetch' && !scope.find('fetch')) return given(args) && !isLocal(args, scope) ? 'fetch' : null;
    const method = callee.type === 'MemberExpression' ? propertyName(callee) : null;
    if (WRITE_METHODS.has(method) && roleOf(callee.object, scope) === 'remote' && given(args)) return `request.${method}`;
    if (method === 'sendBeacon' && callee.object.type === 'Identifier' && callee.object.name === 'navigator' && given(args)) return 'sendBeacon';
    const from = moduleOf(callee, scope);
    if (!from) return null;
    const name = from.member ? `${from.module}.${from.member}` : from.module;
    if (HTTP_CLIENTS.has(from.module) && !CLIENT_FACTORIES.has(from.member)) return given(args) && !isLocal(args, scope) ? name : null;
    if ((from.module === 'http' || from.module === 'https') && (from.member === 'request' || from.member === 'get')) return given(args) && !isLocal(args, scope) ? name : null;
    if (from.module === 'dns' && from.member && given(args.slice(0, 1))) return name;
    if (from.module === 'child_process' && EXEC_METHODS.has(from.member)) {
      // The last argument (options.env) hands the environment to a child process: normal use.
      const command = args.slice(0, 2).filter(a => unwrap(a).type !== 'ObjectExpression');
      return given(command) && NETWORK_COMMAND.test(command.map(a => staticText(a, scope)).join(' ')) ? name : null;
    }
    return null;
  }

  for (let pass = 0; pass < MAX_PASSES; pass++) {
    changed = false;
    results = new Map();
    modules = new Map();
    for (const { node, scope, fn } of items) {
      spend(1);
      if (node.type === 'ForInStatement' || node.type === 'ForOfStatement') {
        const kind = node.type === 'ForOfStatement' ? listOf(node.right, scope) : valueOf(node.right, scope) === 'env' ? 'name' : null;
        if (kind) giveOneByOne(kind, node.left, node.body, scope);
      } else if (node.type === 'VariableDeclarator') {
        if (node.init) assign(node.id, valueOf(node.init, scope), node.init, scope);
      } else if (node.type === 'AssignmentExpression') {
        if (node.operator === '=' || node.operator === '||=' || node.operator === '??=' || node.operator === '+=') assign(node.left, valueOf(node.right, scope), node.right, scope);
      } else if (node.type === 'ReturnStatement') {
        const value = fn && node.argument ? merge(fn.result, valueOf(node.argument, scope)) : null;
        if (holds(value) && !same(value, fn.result)) { fn.result = value; changed = true; }
      } else {
        const call = node.type === 'CallExpression' ? sentBy(node, scope) : null;
        if (call) return { line: node.loc?.start?.line || 0, call };
        const callee = unwrap(node.callee);
        const local = functionOf(callee, scope);
        const method = callee.type === 'MemberExpression' ? propertyName(callee) : null;
        if (/^(?:forEach|map|flatMap|reduce)$/.test(method)) {
          const kind = listOf(callee.object, scope);
          const each = kind && functionOf(node.arguments[0], scope);
          if (each) giveOneByOne(kind, each.params[method === 'reduce' ? 1 : 0], each.node.body, each.scope);
        }
        if (local) node.arguments.forEach((a, i) => { if (local.params[i]) assign(local.params[i], valueOf(a, scope), null, local.scope); });
        else if (callee.type === 'MemberExpression' && callee.object.type === 'Identifier' && ADDS_TO_RECEIVER.has(method) &&
          node.arguments.some(a => holds(valueOf(a, scope)))) give(scope.find(callee.object.name), 'text');
      }
    }
    if (!changed) return null;
  }
  reached.add('passes');
  return null;
}

module.exports = { findEnvironmentSend, mayHoldEnvironment, createFlowBudget };
