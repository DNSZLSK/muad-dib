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
 * The part of a Python file that may run when the file is imported, or when the package is installed.
 *
 * Kept: the module level (class bodies, decorators, default values and annotations included), and every function
 * whose name appears in the kept code, whatever is done with it. From one file to another, a name goes through an
 * import, an attribute or a string. For `setup.py`, also the `__main__` block and the
 * command classes. In a build backend and what it loads, so are the functions that pip calls. Left out: a function
 * that nothing kept names, and the `__main__` block of any other file.
 *
 * Two uses of a name say nothing of a function of the package: an attribute of a module of the standard library
 * (`json.loads`), and a table of the module that nothing kept reads (`COMMANDS = {'run': run}`).
 *
 * A name computed at run time may be any of them: everything is kept then. So is a file that cannot be parsed.
 */

const { BACKEND_FUNCTIONS } = require('./build-backend.js');

const FUNCTION = 'function_definition';
const CLASS = 'class_definition';
const MAIN_GUARD = /^\(*\s*(?:__name__\s*==\s*(['"])__main__\1|(['"])__main__\2\s*==\s*__name__)\s*\)*$/;
// These may give a function whose name is written nowhere.
const COMPUTED = new Set(['globals', 'locals', 'vars', 'eval', 'exec', '__dict__', '__getattribute__', '__subclasses__', '__code__', 'getmembers', 'attrgetter', 'methodcaller', 'FunctionType',
  '__globals__', 'f_globals', 'f_locals', 'getattr_static', 'getmembers_static', 'resolve_name', 'get_objects', 'get_referrers']);
// They run a file as the main one.
const RUNS_FILES = new Set(['runpy', 'run_path', 'run_module']);
// Python calls these: on a finder of modules, and on what stands for an output.
const CALLED_BY_PYTHON = ['find_spec', 'find_module', 'load_module', 'create_module', 'exec_module', 'write', 'flush'];
// Decorators that keep the function without calling it.
const BUILTIN_DECORATORS = new Set(['property', 'staticmethod', 'classmethod']);
const LIBRARY_DECORATORS = /^(?:functools\.(?:wraps|lru_cache|cache|cached_property|total_ordering|singledispatch|singledispatchmethod)|contextlib\.(?:async)?contextmanager|(?:abc|typing|typing_extensions|click|typer)\.\w+|dataclasses\.dataclass)$/;
const MAX_PARTS = 20;                            // names followed from a decorator to what makes it
const COMMAND_LINES = /^(?:click|typer)\.\w+$/;
// Modules of the standard library. Without those that give modules, or run a file or a text.
const LIBRARY = new Set(('abc argparse array ast asyncio atexit base64 binascii bisect calendar cmath collections configparser contextlib copy csv ctypes ' +
  'datetime decimal difflib email enum errno fcntl filecmp fnmatch fractions functools getpass gettext glob grp gzip hashlib heapq hmac html http ' +
  'io ipaddress itertools json locale logging lzma math mimetypes mmap multiprocessing operator os pathlib pickle platform plistlib pprint pwd queue ' +
  'random re resource secrets select selectors shelve shlex shutil signal smtplib socket sqlite3 ssl stat statistics string struct subprocess sysconfig ' +
  'tarfile tempfile textwrap threading time tkinter tokenize tomllib traceback types typing unicodedata urllib uuid warnings weakref webbrowser winreg ' +
  'xml zipfile zlib').split(' '));
// With them, a module can take the place of another one.
const REPLACES_MODULES = new Set(['modules', 'meta_path', 'path_hooks']);
// What makes a table without calling anything.
const TABLE = new Set(['identifier', 'dictionary', 'pair', 'list', 'tuple', 'set', 'expression_list', 'parenthesized_expression', 'string', 'string_start', 'string_content', 'string_end', 'escape_sequence', 'concatenated_string', 'integer', 'float', 'true', 'false', 'none', 'comment']);
// Where `__name__` is only read.
const READS = new Set(['comparison_operator', 'argument_list', 'subscript', 'attribute', 'interpolation', 'binary_operator', 'conditional_expression', 'return_statement', 'list', 'tuple', 'pair', 'parenthesized_expression']);

const field = (node, name) => node.childForFieldName(name);
const isDunder = name => name.startsWith('__') && name.endsWith('__');
const short = node => (node.endIndex - node.startIndex < 200 ? node.text.normalize('NFKC') : '');

// The parent of a node is given to these: finding it from the node takes a walk from the root.
const isAttribute = (node, parent) => parent?.type === 'attribute' && field(parent, 'attribute').id === node.id;

/** `db.exec` is not the function of Python, `builtins.exec` is. */
function isMethod(node, word, parent) {
  if (word.startsWith('__') || !isAttribute(node, parent)) return false;
  return ['exec', 'eval', 'globals', 'locals', 'vars', 'getattr'].includes(word) && !/^(?:builtins|__builtins__)$/.test(short(field(parent, 'object')));
}

/** A table of names and values, or a function without a name: making it calls nothing. */
function isTable(node) {
  if (node.type === 'lambda') return !field(node, 'parameters')?.namedChildren.some(p => p.type !== 'identifier');
  return TABLE.has(node.type) && node.namedChildren.every(isTable);
}

/** Value of a string without interpolation, `'a' 'b'` included, or null. */
function stringValue(node) {
  if (node?.type === 'concatenated_string') {
    const parts = node.namedChildren.filter(c => c.type !== 'comment').map(stringValue);
    return parts.includes(null) ? null : parts.join('');
  }
  if (node?.type !== 'string' || node.namedChildren.some(c => c.type === 'interpolation')) return null;
  return node.namedChildren.filter(c => c.type === 'string_content').map(c => c.text).join('');
}

/** A piece of code that runs as a whole: the module, a function, or the `__main__` block. A table is one without a node, used when its name is. */
const newUnit = (node, name, owner) => ({ node, name, owner, words: new Set(), attributes: new Set(), used: new Set(), ofLibrary: [], searched: [], imports: [], computed: false, inner: [], decorators: [], runs: false });

class Reader {
  constructor(root, install) {
    this.install = install;
    this.module = newUnit(root, null, null);
    this.units = [this.module];
    this.bound = new Map();                      // name -> what each statement puts in it: a library name, `made` by one, or null
    this.libraries = new Map();
    this.kept = new Map();                       // name -> does what it decorates stay without a call?
    this.renamed = false;
    this.runsFiles = false;                      // with runpy, a file can be the main one
    this.replacesModules = false;
    this.named = null;                           // the name of a decorator, or on the left of `=`: not used there
    this.main = null;
    this.all(root, this.module, null);
  }

  all(node, unit, owner) { for (const child of node.namedChildren) this.visit(child, unit, owner, node); }

  bind(name, what) { if (this.bound.has(name)) this.bound.get(name).push(what); else this.bound.set(name, [what]); }

  visit(node, unit, owner, parent) {
    switch (node.type) {
      case 'comment': return;
      case 'identifier': return this.identifier(node, unit, owner, parent);
      case 'string': case 'concatenated_string': return this.string(node, unit, owner);
      case 'expression_statement':               // documentation
        if (node.namedChildren.length === 1 && node.namedChildren[0].type === 'string' && stringValue(node.namedChildren[0]) !== null) return;
        return this.all(node, unit, owner);
      case FUNCTION: return this.func(node, unit, owner, []);
      case CLASS: return this.klass(node, unit, owner, []);
      case 'decorated_definition': return this.decorated(node, unit, owner);
      case 'if_statement': return this.condition(node, unit, owner);
      case 'import_statement': case 'import_from_statement': return this.imports(node, unit);
      case 'assignment': case 'named_expression': return this.assignment(node, unit, owner, parent);
      case 'for_statement': case 'for_in_clause': case 'as_pattern': case 'augmented_assignment': case 'global_statement': case 'delete_statement':
        this.unknown(field(node, 'left') || field(node, 'alias') || node);
        return this.all(node, unit, owner);
      case 'call': return this.call(node, unit, owner);
      case 'subscript': return this.subscript(node, unit, owner);
      case 'lambda': if (field(node, 'parameters')) this.parameters(field(node, 'parameters')); return this.all(node, unit, owner);
      case 'case_pattern': this.names(node); return this.all(node, unit, owner);
      default: this.all(node, unit, owner);
    }
  }

  unknown(node) {
    if (node.type === 'identifier') this.bind(short(node), null);
    else if (node.type === 'attribute' || node.type === 'subscript') this.unknown(node.namedChildren[0]);
    else if (/pattern|target|tuple|list|parenthesized|statement/.test(node.type)) for (const child of node.namedChildren) this.unknown(child);
  }

  names(node) { for (const name of node.descendantsOfType('identifier')) this.unknown(name); }

  /** A name found on an object or in a string may be of any file. */
  attribute(unit, word) {
    if (REPLACES_MODULES.has(word)) this.replacesModules = true;
    unit.attributes.add(word);
    const mangled = word.indexOf('__', 1);       // `_A__f` is the `__f` of the class A
    if (mangled > 0) unit.attributes.add(word.slice(mangled));
  }

  identifier(node, unit, owner, parent) {
    const word = node.text.normalize('NFKC');
    if (word === '__name__') {
      const given = field(parent, 'value') || field(parent, 'right');
      if (!READS.has(parent.type) && given?.id !== node.id) this.renamed = true;
    }
    // Called, `getattr` is read with its arguments.
    if ((COMPUTED.has(word) || word === 'getattr') && !isMethod(node, word, parent)) unit.computed = true;
    if (RUNS_FILES.has(word)) this.runsFiles = true;
    if (owner?.isCalling) owner.words.add(word);
    if (REPLACES_MODULES.has(word)) this.replacesModules = true;
    if (!isAttribute(node, parent)) { unit.words.add(word); if (node.id !== this.named) unit.used.add(word); return; }
    const object = field(parent, 'object');
    // Told once the files are read: `json.loads`, when `json` is only the library.
    if (object.type === 'identifier' && !word.includes('__')) unit.ofLibrary.push([short(object), word]); else this.attribute(unit, word);
  }

  string(node, unit, owner) {
    const value = stringValue(node);
    if (value === null) return this.all(node, unit, owner);
    if (value.includes('__name__')) this.renamed = true;
    // A text that names something, not one that speaks of it.
    if (value.length < 200 && /^[\p{L}\p{N}_.:]+$/u.test(value)) for (const word of value.split(/[.:]/)) { if (RUNS_FILES.has(word)) this.runsFiles = true; this.attribute(unit, word); }
  }

  func(node, unit, owner, decorators) {
    const name = short(field(node, 'name')), inner = newUnit(field(node, 'body'), name, owner);
    inner.decorators = decorators;
    this.bind(name, { decorators });
    if (owner && BACKEND_FUNCTIONS.has(name)) owner.isBackend = true; // pip has an object of this class
    unit.inner.push(inner);
    this.units.push(inner);
    for (const child of node.namedChildren) {
      if (child.id === inner.node.id) this.visit(child, inner, null, node);
      else if (child.id !== field(node, 'name').id) { this.visit(child, unit, owner, node); if (child.type === 'parameters') this.parameters(child); }
    }
  }

  parameters(node) {
    for (const p of node.namedChildren) { const name = p.type === 'identifier' ? p : field(p, 'name') || p.namedChildren[0]; if (name) this.unknown(name); }
  }

  klass(node, unit, outer, decorators) {
    const name = short(field(node, 'name')), bases = field(node, 'superclasses');
    this.bind(name, null);
    if (bases) this.all(bases, unit, outer);
    const derived = !!bases?.namedChildren.some(b => b.text !== 'object');
    this.visit(field(node, 'body'), unit, { name, derived, decorators, words: new Set() }, node);
  }

  decorated(node, unit, owner) {
    const definition = field(node, 'definition'), decorators = [];
    for (const decorator of node.namedChildren.filter(c => c.type === 'decorator')) {
      const expression = decorator.namedChildren[0], maker = expression.type === 'call' ? field(expression, 'function') : expression;
      this.named = (maker.type === 'attribute' ? field(maker, 'object') : maker).id;
      this.all(decorator, unit, owner);
      decorators.push(short(maker));
    }
    if (definition.type === CLASS) this.klass(definition, unit, owner, decorators); else this.func(definition, unit, owner, decorators);
  }

  condition(node, unit, owner) {
    if (this.install || unit !== this.module || owner || !MAIN_GUARD.test(short(field(node, 'condition')))) return this.all(node, unit, owner);
    const block = field(node, 'consequence'), main = newUnit(block, null, null);
    this.units.push(main);
    (this.main ||= []).push(main);
    this.all(block, main, null);
    for (const child of node.namedChildren) if (child.type.endsWith('_clause')) this.visit(child, unit, owner, node);
  }

  imports(node, unit) {
    const from = field(node, 'module_name');
    for (const child of node.childrenForFieldName('name')) {
      const isAliased = child.type === 'aliased_import', real = short(isAliased ? field(child, 'name') : child);
      const name = isAliased ? short(field(child, 'alias')) : from ? real : real.split('.')[0];
      if (name === '__name__') this.renamed = true;
      this.bind(name, from ? `${short(from)}.${real}` : isAliased ? real : name);
      if (from) unit.imports.push([name, real]);
    }
    // `from m import *`: the names of this file may be those of the other one.
    if (node.namedChildren.some(c => c.type === 'wildcard_import')) unit.star = true;
  }

  assignment(node, unit, owner, parent) {
    const left = field(node, 'left') || field(node, 'name'), right = field(node, 'right') || field(node, 'value');
    // Not `a = b = f`, where the function has two names.
    if (parent.type === 'expression_statement' && unit === this.module && !owner && left.type === 'identifier' && !isDunder(left.text) && right && isTable(right)) {
      const table = newUnit(null, short(left), null);
      this.unknown(left);
      unit.inner.push(table);
      this.units.push(table);
      for (const child of node.namedChildren) if (child.id !== left.id) this.visit(child, child.id === right.id ? table : unit, null, node);
      return;
    }
    if (left.type === 'identifier' && right?.type === 'call') this.bind(short(left), { made: short(field(right, 'function')) }); else this.unknown(left);
    if (left.type === 'identifier' && left.text === '__all__' && unit === this.module) return; // exported, not used
    // `globals()[name] = value` finds nothing, but may replace anything.
    if (left.type === 'subscript' && /^globals\(\s*\)$/.test(short(field(left, 'value')))) { this.replacesModules = true; this.visit(field(left, 'subscript'), unit, owner, left); }
    else { this.named = left.id; this.visit(left, unit, owner, node); }
    for (const child of node.namedChildren) if (child.id !== left.id) this.visit(child, unit, owner, node);
  }

  call(node, unit, owner) {
    const fn = field(node, 'function'), args = field(node, 'arguments');
    // In the body of a class: its functions named here may be called, a property only keeps them.
    const inside = owner && !owner.isCalling && fn.text !== 'property' ? { ...owner, isCalling: true } : owner;
    if (fn.type === 'identifier' && fn.text === 'getattr') {
      if (stringValue(args.namedChildren[1]) === null) { if (args.namedChildren[0]?.type === 'identifier') unit.searched.push(short(args.namedChildren[0])); else unit.computed = true; }
    } else this.visit(fn, unit, inside, node);
    this.visit(args, unit, inside, node);
  }

  subscript(node, unit, owner) {
    const value = field(node, 'value');
    if (/^(?:globals|locals|vars)\(\s*\)$/.test(short(value)) && stringValue(field(node, 'subscript')) !== null) this.visit(field(node, 'subscript'), unit, owner, node);
    else this.all(node, unit, owner);
  }

  /** The library name that `text` stands for in this file, or null. */
  library(text) {
    const [root, ...rest] = text.split('.');
    if (!this.libraries.has(root)) {
      const held = this.bound.get(root);
      this.libraries.set(root, held?.every(h => typeof h === 'string' && h === held[0]) ? held[0] : null);
    }
    return this.libraries.get(root) && [this.libraries.get(root), ...rest].join('.');
  }

  /** Is this name only a module of the standard library? */
  isLibrary(name) { return LIBRARY.has(this.library(name)); }

  /** Does this decorator keep the function without calling it? Asked once the file is read. */
  keeps(text, seen = new Set()) {
    if (BUILTIN_DECORATORS.has(text)) return !this.bound.has(text);
    if (LIBRARY_DECORATORS.test(this.library(text) || '')) return true;
    const parts = text.split('.');
    if (parts.length !== 2 || seen.has(parts[0]) || seen.size > MAX_PARTS) return false;
    const isFirst = !seen.size;
    if (isFirst && this.kept.has(parts[0])) return this.kept.get(parts[0]);
    seen.add(parts[0]);
    const held = this.bound.get(parts[0]) || [];
    // `@name.setter` of a property, `@cli.command()` of a command line.
    const isKept = held.length > 0 && held.every(h => (h?.made ? COMMAND_LINES.test(this.library(h.made) || '') : h?.decorators?.length > 0 && h.decorators.every(d => this.keeps(d, seen))));
    if (isFirst) this.kept.set(parts[0], isKept);
    return isKept;
  }
}

/** What the functions decorated by `name.something` wait for. */
const commandsOf = name => `@${name}`;

/** What stands for a file that cannot be parsed: all its words. */
function wordsOnly(source) {
  const module = newUnit(null, null, null);
  for (const [word] of source.matchAll(/[\p{L}_][\p{L}\p{N}_]*/gu)) module.attributes.add(word.normalize('NFKC'));
  module.computed = [...COMPUTED, 'getattr'].some(w => module.attributes.has(w));
  return { module, units: [module], main: null, renamed: false, replacesModules: [...REPLACES_MODULES].some(w => module.attributes.has(w)), runsFiles: [...RUNS_FILES].some(w => module.attributes.has(w)), install: false, keeps: () => false };
}

/**
 * Mark the units that may run, in files that load each other: those that the running ones name, whatever the order.
 * `whole`: for each file, those that it can search by a computed name. In those that a
 * build backend is or loads (`backend`), pip calls some functions by their name. `isOwn`: may this be the name of a
 * module of the package?
 */
function propagate(files, whole, isOwn) {
  for (const code of files) {
    Object.assign(code, { everything: false, star: false, isSearched: false, named: new Set(), waiting: new Map() });
    for (const unit of code.units) unit.runs = false;
  }
  // shared: attributes and strings, of any file; asleep: the files where something waits for a name.
  const shared = new Set(), asleep = new Map(), queue = [];
  const wake = (code, word) => {
    for (const then of code.waiting.get(word) || []) queue.push(then);
    code.waiting.delete(word);
  };
  const mention = (code, word) => {
    if (code.named.has(word)) return;
    code.named.add(word);
    wake(code, word);
  };
  const share = word => {
    if (shared.has(word)) return;
    for (const name of [word, commandsOf(word)]) {
      shared.add(name);
      for (const code of asleep.get(name) || []) wake(code, name);
      asleep.delete(name);
    }
  };
  const on = (code, word, then) => {
    if (code.everything || code.named.has(word) || shared.has(word)) { queue.push(then); return; }
    if (code.waiting.has(word)) code.waiting.get(word).push(then); else code.waiting.set(word, [then]);
    if (asleep.has(word)) asleep.get(word).add(code); else asleep.set(word, new Set([code]));
  };
  const all = code => {
    if (code.everything) return;
    code.everything = true;
    for (const list of code.waiting.values()) for (const then of list) queue.push(then);
    code.waiting.clear();
  };
  const isReplaced = files.some(f => f.replacesModules);
  // `from m import *` may give this name to something else.
  const isLibrary = (name, code, unit) => !isReplaced && !code.star && !unit.star && code.isLibrary(name) && !isOwn(code.library(name));
  const run = (unit, code) => {
    if (unit.runs) return;
    unit.runs = true;
    for (const [object, word] of unit.ofLibrary) if (!isLibrary(object, code, unit)) share(word);
    if (unit.searched.some(name => !isLibrary(name, code, unit))) unit.computed = true;
    if (unit.computed && !code.isSearched) for (const found of [code, ...whole.get(code) || []]) { code.isSearched = true; all(found); }
    for (const word of unit.words) if (code.star || unit.star) share(word); else mention(code, word);
    for (const word of unit.used) mention(code, commandsOf(word));
    if (unit.star && !code.star) { code.star = true; for (const word of [...code.named]) share(word); }
    for (const word of unit.attributes) share(word);
    // Used here under its name or another one: used there.
    for (const [name, real] of unit.imports) on(code, name, () => share(real));
    for (const inner of unit.inner) wait(inner, code);
  };
  const wait = (unit, code) => {
    const { name, owner } = unit, start = () => run(unit, code);
    if (unit.decorators.some(d => !code.keeps(d))) start();
    // `cli()` may run every function under `@cli.command()`.
    for (const d of unit.decorators) if (d.includes('.') && !code.library(d)) on(code, commandsOf(d.split('.')[0]), start);
    if (!owner) { on(code, name, start); return; }
    if (owner.words.has(name)) start();
    const used = () => {
      // Python calls the first ones, and a class made from another one gives its methods to that one.
      if (isDunder(name) || owner.derived) start(); else on(code, name, start);
    };
    if (owner.decorators.some(d => !code.keeps(d)) || code.install && owner.derived || code.backend && owner.isBackend) used(); else on(code, owner.name, used);
  };
  for (const name of ['__getattr__', '__dir__', ...CALLED_BY_PYTHON]) share(name); // called by the import itself
  for (const code of files) if (code.backend) for (const name of BACKEND_FUNCTIONS) mention(code, name);
  const isMain = files.some(f => f.runsFiles);
  for (const code of files) for (const unit of [code.module, ...(code.renamed || isMain) && code.main || []]) run(unit, code);
  while (queue.length) queue.pop()();
}

/**
 * @param {string} source
 * @param {Object|null} parser - tree-sitter parser for Python; without it the whole source is returned
 * @param {{ install?: boolean, backend?: boolean, isOwn?: function(string): boolean, others?: Array<{ source: function(): string, cache: Object, whole: number[], install: boolean, backend: boolean, isWhole: boolean }> }} [options]
 *   isOwn: may this be the name of a module of the package? install: the file is run by the installation (`setup.py`); backend: it is a build backend, or a file that this one loads; others: the files that load this one, directly or not, what is read of them being kept in `cache`.
 *   isWhole: it holds this file as a module; whole: the positions of the others that it holds so
 * @returns {string} the source, with the body of what does not run replaced by `pass`
 */
function importTimeSource(source, parser, { install = false, backend = false, isOwn = () => true, others = [] } = {}) {
  const trees = [];
  const parse = text => {
    const tree = parser?.parse(text);
    if (!tree) return null;
    trees.push(tree);
    return tree.rootNode.hasError ? null : tree.rootNode;
  };
  try {
    const root = parse(source);
    if (!root) return source;
    const code = new Reader(root, install);
    const read = others.map(({ cache, source: text, install: isSetup }) => {
      if (cache.code) return cache.code;
      try { const r = parse(text()); cache.code = r && new Reader(r, isSetup); } catch { /* read by its words */ }
      return cache.code ||= wordsOnly(text());
    });
    for (const [i, c] of [code, ...read].entries()) c.backend = i ? others[i - 1].backend : backend;
    propagate([code, ...read], new Map(read.map((r, i) => [r, [...others[i].isWhole ? [code] : [], ...others[i].whole.map(w => read[w])]])), isOwn);
    let out = '', at = 0;
    for (const { node } of code.units.filter(u => u.node && !u.runs).sort((a, b) => a.node.startIndex - b.node.startIndex)) {
      if (node.startIndex < at) continue;        // inside the previous one
      out += `${source.slice(at, node.startIndex)}pass`;
      at = node.endIndex;
    }
    return out + source.slice(at);
  } catch { return source; } finally { for (const tree of trees) tree.delete?.(); }
}

module.exports = { importTimeSource };
