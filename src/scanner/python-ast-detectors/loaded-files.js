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
 * The Python files of a package that an import or an installation loads: from `__init__.py` and `setup.py`, the
 * modules that they import, wherever the import is, those named by a string, and the files given to `exec`.
 */

const fs = require('node:fs');
const path = require('node:path');
const { findFiles } = require('../../utils.js');
const { markIncomplete } = require('../../shared/completeness.js');
const { stripInvisibleUnicode } = require('../../shared/unicode-invisibles.js');
const { originsOfRunText } = require('./text-origin.js');

const MAX_FILE_SIZE = 1024 * 1024;
const MAX_PARTS = 40;                            // directories in a path, names in a dotted one
// links: files loaded, by all; steps: names of files looked for; loaders: characters of the files that load one file; parsed: the same for all the package, each file once; walked: each time.
let limits = { files: 4000, characters: 48 * 1024 * 1024, links: 300000, steps: 3000000, loaders: 2 * 1024 * 1024, parsed: 6 * 1024 * 1024, walked: 64 * 1024 * 1024 };

const FETCH_RE = /\b(?:urlopen|urlretrieve|HTTPS?Connection|create_connection)\s*\(|\b(?:requests|httpx|urllib3|aiohttp|session|_?s|client)\.(?:get|post|request)\s*\(/i;
const DECODE_RE = /\b(?:(?:standard_|urlsafe_)?b(?:16|32|64|85)decode|a85decode|decodebytes|decompress|unhexlify|fromhex)\s*\(|\bcodecs\.decode\s*\(|\bmarshal\.loads\s*\(/;
// `exec` of anything but a plain string.
const RUNS_TEXT_RE = /(?<![.\w]|\bdef )(?:exec\s*\(|eval\s*\(\s*compile\s*\()(?!\s*[rbuRBU]{0,2}(['"])(?:\\.|(?!\1)[^\\\n])*\1\s*[,)])/;

const NAME = '[\\p{L}\\p{N}_.]';
const STATEMENT_RE = /(?:^|[\n;:])[ \t]*(from|import)[ \t]+/g;
const FROM_RE = new RegExp(`(${NAME}+)[ \\t]+import[ \\t]*`, 'uy');
const STRING_RE = new RegExp(`(['"])((?:${NAME}|[/\\\\-]){1,200})\\1`, 'gu');
const MODULE_RE = new RegExp(`^${NAME}+$`, 'u');
const BY_NAME_RE = /\b(?:import_module|__import__|run_module|find_spec)\b/;

/** Without comments and texts of several lines. */
const strip = source => source.replace(/"""[\s\S]*?"""|'''[\s\S]*?'''/g, '""').replace(/^[ \t]*#.*$/gm, '').replace(/\\\r?\n/g, ' ');

const posix = file => file.split(path.sep).join('/');

/** For Python, a carriage return ends a line; for the parser, only before a line feed. */
const withLines = source => source.replace(/\r\n?/g, '\n');

class LoadedFiles {
  constructor(root) {
    this.root = root;
    this.infos = new Map();
    this.characters = 0;
    this.links = 0;
    this.steps = 0;
    this.data = new Map();
    this.byName = null;
    this.loaders = null;
    this.parsed = limits.parsed;
    this.walked = limits.walked;
    this.searched = limits.characters;
  }

  /** The .py files of the package: relative path -> file, and those of each base name. */
  index() {
    if (this.byName) return this.byName;
    this.all = new Map();
    this.byName = new Map();
    this.directories = new Set(['']);
    this.parts = new Set(['__init__']);          // the names that a module of the package may have
    for (const file of findFiles(this.root, { extensions: ['.py'], excludedDirs: ['.git'], maxFiles: 0 })) {
      const relative = posix(path.relative(this.root, file)), name = path.posix.basename(relative);
      this.all.set(relative, file);
      for (const part of relative.slice(0, -3).split('/')) this.parts.add(part);
      for (let d = path.posix.dirname(relative); d !== '.' && !this.directories.has(d); d = path.posix.dirname(d)) this.directories.add(d);
      if (this.byName.has(name)) this.byName.get(name).push(relative); else this.byName.set(name, [relative]);
    }
    return this.byName;
  }

  read(relative) {
    const file = this.all.get(relative), { size } = fs.statSync(file);
    if (size > MAX_FILE_SIZE) { markIncomplete('pythonFiles', 'file-too-large', { limit: MAX_FILE_SIZE, observed: size }); return null; }
    return withLines(stripInvisibleUnicode(fs.readFileSync(file, 'utf8')));
  }

  isFull() { return this.links >= limits.links || this.steps >= limits.steps; }

  /** What a file loads and does; null when it cannot be read. */
  info(relative) {
    if (this.infos.has(relative)) return this.infos.get(relative);
    let info = null;
    try {
      const source = this.read(relative);
      if (source !== null) {
        this.characters += source.length;
        const code = strip(source);
        info = { length: source.length, loads: this.loads(relative, code), runsText: RUNS_TEXT_RE.test(code), fetches: FETCH_RE.test(code), decodes: DECODE_RE.test(code) };
      }
    } catch { /* not readable: nothing to follow */ }
    this.infos.set(relative, info);
    return info;
  }

  /** The files that `code`, of the file `from`, loads. For each: the names taken from it, `*` when it may be any. */
  loads(from, code) {
    const found = new Map(), directory = path.posix.dirname(from) === '.' ? [] : path.posix.dirname(from).split('/').slice(0, MAX_PARTS);
    const add = (file, names) => {
      this.steps++;
      if (!this.all.has(file) || this.isFull()) return;
      if (!found.has(file)) { found.set(file, new Set()); this.links++; }
      for (const n of names) found.get(file).add(n);
    };
    const module = (name, members, isWhole) => {
      const dots = /^\.*/.exec(name)[0].length, all = name.slice(dots).split('.', MAX_PARTS).filter(Boolean);
      const missing = all.findIndex(p => !this.parts.has(p)), parts = missing < 0 ? all : all.slice(0, missing);
      if (!parts.length && !dots) return;
      const modules = missing < 0 ? members.filter(m => this.parts.has(m)) : [];
      // An import by the full name starts from a directory above the file.
      const bases = dots ? [directory.slice(0, Math.max(0, directory.length - dots + 1))] : directory.map((_, i) => directory.slice(0, i + 1)).concat([[], ['src']]);
      for (const base of bases) {
        if (this.isFull()) return;
        let at = base.join('/'), above = null;
        for (const [i, part] of ['', ...parts].entries()) {
          if (part) { above = at; at = under(at, part); }
          if (!this.directories.has(at)) { above = i === all.length ? above : null; at = null; break; }
          if (dots || part) add(under(at, '__init__.py'), isWhole ? ['*'] : i === all.length ? members : []);
        }
        if (all.length && missing < 0 && above !== null) add(under(above, `${all.at(-1)}.py`), isWhole ? ['*'] : members);
        if (at !== null) for (const member of modules) {
          add(under(at, `${member}.py`), ['*']);
          add(under(at, `${member}/__init__.py`), ['*']);
        }
      }
    };
    const under = (directory, name) => (directory ? `${directory}/${name}` : name);
    const names = list => list.replace(/#.*$/gm, '').split(',').map(n => n.trim().split(/\s+/)[0]).filter(Boolean);
    STATEMENT_RE.lastIndex = 0;
    for (let m = STATEMENT_RE.exec(code); m; m = STATEMENT_RE.exec(code)) {
      let start = STATEMENT_RE.lastIndex, name = null;
      if (m[1] === 'from') {
        FROM_RE.lastIndex = start;
        name = FROM_RE.exec(code)?.[1];
        if (!name) continue;
        start = FROM_RE.lastIndex;
      }
      const isOpen = code[start] === '(';
      const end = isOpen ? code.indexOf(')', start) : code.slice(start).search(/[\n;]|$/) + start;
      if (end < 0) break;
      const list = names(code.slice(isOpen ? start + 1 : start, end));
      if (name) module(name, list, false); else for (const n of list) module(n, [], true);
      STATEMENT_RE.lastIndex = Math.max(end, STATEMENT_RE.lastIndex);
    }
    const byName = BY_NAME_RE.test(code), own = directory[directory[0] === 'src' ? 1 : 0];
    const texts = new Set(Array.from(code.matchAll(STRING_RE), m => m[2]));
    for (const base of new Set(Array.from(texts, t => t.split(/[\\/]/).pop()))) for (const file of this.byName.get(base) || []) add(file, ['*']);
    for (const text of texts) {
      if (MODULE_RE.test(text) && (byName || /^\.+[^.]/.test(text) || text === own || text.startsWith(`${own}.`))) module(text, [], true);
    }
    return found;
  }

  /** `files` and all that they load, in the order of the loading. */
  from(files) {
    const seen = new Set(files);
    let reached = null;
    for (const file of seen) {
      const reason = { files: this.infos.size, characters: this.characters, links: this.links, steps: this.steps };
      reached = Object.keys(reason).find(r => reason[r] >= limits[r]);
      if (reached) break;
      for (const loaded of this.info(file)?.loads.keys() || []) seen.add(loaded);
    }
    if (!reached && this.isFull()) reached = this.links >= limits.links ? 'links' : 'steps';
    if (reached) markIncomplete('pythonLoadedFiles', `${reached}-limit`, { limit: limits[reached] });
    return seen;
  }

  /**
   * The files that load `target`, directly or not, among those loaded from `files`. Null when they are too many to be
   * read, for this one or with the ones before.
   */
  loadersOf(target, files, backend) {
    if (this.isFull()) return null;
    if (!this.loaders) {
      this.loaders = new Map();
      for (const file of this.from(files)) {
        for (const loaded of this.infos.get(file)?.loads.keys() || []) {
          if (loaded === file) continue;
          if (this.loaders.has(loaded)) this.loaders.get(loaded).push(file); else this.loaders.set(loaded, [file]);
        }
      }
    }
    if (this.isFull()) return null;
    const found = new Set([target]);
    for (const file of found) for (const loader of this.loaders.get(file) || []) found.add(loader);
    found.delete(target);
    const at = new Map(Array.from(found, (name, i) => [name, i])), infos = Array.from(found, name => this.infos.get(name));
    const size = of => of.reduce((sum, info) => sum + info.length, 0), all = size(infos), fresh = size(infos.filter(i => !i.cache));
    if (all > limits.loaders || all > this.walked || fresh > this.parsed) return null;
    this.walked -= all;
    this.parsed -= fresh;
    return Array.from(found, name => {
      const info = this.infos.get(name), loads = info.loads, isWhole = file => loads.get(file).has('*');
      info.cache ||= {};
      return { cache: info.cache, install: path.posix.basename(name) === 'setup.py', backend: backend.has(name), source: () => this.read(name), isWhole: loads.has(target) && isWhole(target), whole: Array.from(loads.keys()).filter(f => at.has(f) && isWhole(f)).map(f => at.get(f)) };
    });
  }
}

// They speak of a script without running it: the documentation, and the lists of what an archive holds.
const TELLS_RE = /\.(?:md|rst|html?)$|(?:^|\/)(?:PKG-INFO|METADATA|RECORD|SOURCES\.txt|MANIFEST(?:\.in)?)$/i;
const ALL_SCRIPTS_RE = /\*\.py\b|['"]\.py['"]/;
const RUNS_FILES_RE = /\b(?:runpy|run_path|exec|eval|execfile|importlib|import_module|__import__|spec_from_file_location|SourceFileLoader|subprocess|system|popen\w*|exec[lv]\w*|spawn\w*|getattr)\b/;

/** Is `name` in this text, other than inside a longer one? */
function hasName(text, name) {
  for (let at = text.indexOf(name); at >= 0; at = text.indexOf(name, at + 1)) {
    if (!/[\w-]/.test(text.charAt(at - 1)) && !/[\w-]/.test(text.charAt(at + name.length))) return true;
  }
  return false;
}

/**
 * May something run the script `relative`? Yes when a file of the package names it, when one of `running` looks for
 * all the scripts, when one of `installing` can run a file whose name is not written, or when that cannot be told.
 */
function isNamed(loaded, relative, running, installing) {
  if (/[^ -~]/.test(relative)) return true;      // written in several ways
  const name = path.posix.basename(relative, '.py');
  try {
    for (const file of findFiles(loaded.root, { extensions: [''], excludedDirs: ['.git'], maxFiles: 0 })) {
      const other = posix(path.relative(loaded.root, file));
      if (other === relative || TELLS_RE.test(other)) continue;
      const { size } = fs.statSync(file);
      loaded.searched -= size + 1000;   // shared by all the scripts of the package
      if (size > MAX_FILE_SIZE || loaded.searched < 0) return true;
      const text = fs.readFileSync(file, 'latin1').replace(/\0/g, ''); // UTF-16 too
      if (hasName(text, name) || running.has(other) && ALL_SCRIPTS_RE.test(text) || installing.has(other) && RUNS_FILES_RE.test(text)) return true;
    }
    return hasLinks(loaded.root);
  } catch { return true; }
}

const field = (node, name) => node.childForFieldName(name);
const PATH_FUNCTIONS = ['join', 'dirname', 'abspath', 'realpath', 'normpath'];
const FUNCTIONS = new Set([...['', 'path.', 'os.path.'].flatMap(p => PATH_FUNCTIONS.map(f => p + f)), 'Path', 'pathlib.Path', 'str', 'open', 'io.open', 'codecs.open', 'compile']);
const METHODS = new Set(['read', 'read_text', 'read_bytes', 'decode', 'encode', 'joinpath', 'resolve', 'absolute']);
const LIBRARIES = /^(?:os|os\.path|io|codecs|pathlib)$/;
const SETTINGS = /^(?:r[bt]?|utf[-_]?8(?:[-_]sig)?|ascii|latin[-_]?1|)$/i;
// What could change the file, or the functions that read it, before the `exec`.
const CHANGES_RE = /\b(?:globals|locals|vars)\s*\(\s*\)\s*[.[]|\b(?:setattr|getattr|delattr|builtins|__builtins__|__import__|import_module|__dict__|eval|modules)\b|\.(?:write\w*|rename|symlink_to|hardlink_to|link_to)\s*\(|\bfile\s*=|\bos\.(?!path\b|environ\b|getenv\b|getcwd\b|listdir\b|walk\b|sep\b|name\b|linesep\b|pathsep\b|fspath\b)/;
const MAX_RUNS = 20;                             // `exec` in one file
const PLAIN_IMPORTS = new Set(['os', 'os.path', 'sys', 'io', 're', 'codecs', 'pathlib', 'platform', '__future__', 'typing', 'setuptools', 'setuptools.command', 'distutils.core', 'pkg_resources']);

/** What each name of the file holds: the nodes given to it, `library`, or null when it cannot be told. */
function bindings(root) {
  const held = new Map();
  const bind = (name, value) => { if (held.has(name)) held.get(name).push(value); else held.set(name, [value]); };
  const unknown = node => { for (const id of node.type === 'identifier' ? [node] : node.descendantsOfType('identifier')) bind(id.text, null); };
  const visit = node => {
    const left = field(node, 'left') || field(node, 'name');
    switch (node.type) {
      case 'assignment': case 'named_expression': {
        const right = field(node, 'right') || field(node, 'value');
        if (left.type === 'identifier' && right) bind(left.text, right); else unknown(left);
        break;
      }
      case 'as_pattern': {
        const alias = field(node, 'alias')?.namedChildren[0];
        if (alias?.type === 'identifier') bind(alias.text, node.namedChildren[0]); else if (alias) unknown(alias);
        break;
      }
      case 'import_statement': case 'import_from_statement': {
        const from = field(node, 'module_name')?.text;
        for (const child of node.childrenForFieldName('name')) {
          const real = child.type === 'aliased_import' ? field(child, 'name').text : child.text;
          const name = child.type === 'aliased_import' ? field(child, 'alias').text : real.split('.')[0];
          // Under another name, the functions of a library are not recognized.
          bind(name, name === real.split('.')[0] && LIBRARIES.test(from || real) ? 'library' : null);
        }
        break;
      }
      case 'augmented_assignment': case 'for_statement': case 'for_in_clause': unknown(left); break;
      case 'function_definition': case 'class_definition': unknown(left); if (field(node, 'parameters')) unknown(field(node, 'parameters')); break;
      case 'lambda': if (field(node, 'parameters')) unknown(field(node, 'parameters')); break;
      case 'case_pattern': case 'delete_statement': unknown(node); break;
    }
    for (const child of node.namedChildren) visit(child);
  };
  visit(root);
  return held;
}

/** The file that `with ... as name:` opens, when `node` is that name in the first statement of the block, or null. */
function openedAround(node) {
  let statement = node;
  while (statement.parent && statement.parent.type !== 'block') statement = statement.parent;
  const block = statement.parent, opens = block?.parent;
  if (opens?.type !== 'with_statement' || block.namedChildren[0].id !== statement.id || statement.type !== 'expression_statement') return null;
  const items = opens.namedChildren[0].namedChildren, value = items.length === 1 && field(items[0], 'value');
  return value && value.type === 'as_pattern' && field(value, 'alias')?.text === node.text ? value.namedChildren[0] : null;
}

/**
 * The texts that make the path of the file whose content `node` is, or null when it may be something else: only the
 * functions that build a path and read a file are followed.
 */
function pathTexts(node, held, budget) {
  if (!budget.steps--) return null;
  const all = nodes => {
    const texts = [];
    for (const n of nodes) {
      if (budget.steps <= 0) return null;
      const t = pathTexts(n, held, budget); if (!t) return null; texts.push(...t); }
    return texts;
  };
  const setting = arg => {
    const value = arg.type === 'keyword_argument' ? field(arg, 'value') : arg;
    return ['integer', 'none', 'true', 'false'].includes(value.type) || value.type === 'string' && SETTINGS.test(value.text.replace(/^['"]|['"]$/g, ''));
  };
  switch (node.type) {
    case 'string': {
      const value = /^[ruRU]?(['"])([^'"\\]*)\1$/.exec(node.text);
      return value && [value[2]];
    }
    case 'integer': return [];
    case 'binary_operator': return field(node, 'operator').type === '/' ? all(node.namedChildren) : null;
    case 'parenthesized_expression': return all(node.namedChildren);
    case 'subscript': return field(node, 'subscript').type === 'integer' ? all([field(node, 'value')]) : null;
    case 'attribute': return ['parent', 'parents'].includes(field(node, 'attribute').text) ? all([field(node, 'object')]) : null;
    case 'identifier': {
      if (node.text === '__file__' && !held.has('__file__')) return [];
      const around = openedAround(node), values = around ? [around] : held.get(node.text);
      if (values?.length !== 1 || !values[0] || values[0] === 'library') return null;
      budget.steps -= 5;                         // a name that holds itself ends here
      return all(values);
    }
    case 'call': {
      const fn = field(node, 'function'), args = field(node, 'arguments').namedChildren;
      if (FUNCTIONS.has(fn.text)) {
        const root = fn.text.split('.')[0], values = held.get(root);
        const isKnown = values ? values.every(v => v === 'library') : ['open', 'str', 'compile'].includes(root);
        if (!isKnown || !args.length) return null;
        if (/join$|Path$/.test(fn.text)) return all(args);
        return fn.text === 'compile' || args.slice(1).every(setting) ? all(args.slice(0, 1)) : null;
      }
      if (fn.type !== 'attribute' || !METHODS.has(field(fn, 'attribute').text)) return null;
      if (field(fn, 'attribute').text === 'joinpath') return all([field(fn, 'object'), ...args]);
      return args.every(setting) ? all([field(fn, 'object')]) : null;
    }
    default: return null;
  }
}

/** The files of the package that these texts may name: none when the path does not end with a .py file of it. */
function named(texts, loaded) {
  const file = texts.at(-1) || '';
  if (!/\.py$/.test(file) || texts.some((t, i) => /^[/~]|[:\\]|(?:^|\/)\.\.(?:\/|$)/.test(t) || i < texts.length - 1 && /\.py$/.test(t))) return [];
  // All the texts of the path: the file of another directory may have the same name.
  const wanted = path.posix.normalize(texts.filter(Boolean).join('/'));
  return (loaded.index().get(path.posix.basename(wanted)) || []).filter(f => f === wanted || f.endsWith(`/${wanted}`));
}

const ENCODINGS = new Set(['utf-8', 'utf8', 'ascii', 'us-ascii', 'latin-1', 'latin1', 'iso-8859-1']);

/** Python reads this file with an encoding of its own, given on one of the first two lines. */
function hasOtherEncoding(text) {
  return (text || '').split('\n', 2).some(line => {
    const encoding = /^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)/i.exec(line);
    return encoding && !ENCODINGS.has(encoding[1].toLowerCase());
  });
}

const DATA_NODES = new Set(['module', 'comment', 'expression_statement', 'assignment', 'identifier', 'type', 'string', 'string_start', 'string_content', 'string_end', 'escape_sequence', 'concatenated_string', 'integer', 'float', 'true', 'false', 'none', 'unary_operator', 'binary_operator', 'boolean_operator', 'comparison_operator', 'tuple', 'list', 'dictionary', 'pair', 'expression_list', 'pattern_list', 'parenthesized_expression', 'subscript', 'slice', 'interpolation', 'format_specifier', 'call', 'argument_list', 'attribute', 'generator_expression', 'list_comprehension', 'for_in_clause', 'if_statement', 'else_clause', 'block', 'pass_statement']);
const DATA_FUNCTIONS = new Set(['str', 'int', 'float', 'tuple', 'list', 'map', 'len']);
const DATA_METHODS = new Set(['join', 'format', 'split', 'strip', 'lstrip', 'rstrip', 'replace', 'startswith', 'endswith']);

/** Does this file only give values to its names (`__version__ = "1.0"`)? */
function isData(source, parser) {
  if (source === null || hasOtherEncoding(source)) return false;
  let tree = null;
  try {
    tree = parser.parse(source);
    if (tree.rootNode.hasError) return false;
    const given = new Set(), read = [];
    const visit = node => {
      if (node.type === 'future_import_statement') return true;
      if (!DATA_NODES.has(node.type)) return false;
      if (node.type === 'assignment' || node.type === 'for_in_clause') {
        const left = field(node, 'left');
        if (!['identifier', 'pattern_list', 'tuple_pattern'].includes(left.type)) return false;
        for (const id of left.type === 'identifier' ? [left] : left.namedChildren) given.add(id.text);
      }
      if (node.type === 'identifier') read.push(node.text);
      if (node.type === 'call' && !DATA_FUNCTIONS.has(field(node, 'function').text) && field(node, 'function').type !== 'attribute') return false;
      if (node.type === 'attribute') return DATA_METHODS.has(field(node, 'attribute').text) && visit(field(node, 'object'));
      return node.namedChildren.every(visit);
    };
    return visit(tree.rootNode) && read.every(n => given.has(n) !== DATA_FUNCTIONS.has(n));
  } catch { return false; } finally { tree?.delete?.(); }
}

/** Only imports of the standard library or of setuptools, that no file of the package replaces. */
function hasPlainImports(root, loaded) {
  return root.descendantsOfType(['import_statement', 'import_from_statement']).every(node => {
    const from = field(node, 'module_name')?.text;
    if (node.namedChildren.some(c => c.type === 'wildcard_import')) return false;
    if (from === 'os' && node.childrenForFieldName('name').some(n => n.text !== 'path')) return false;
    const modules = from ? [from] : node.childrenForFieldName('name').map(n => (n.type === 'aliased_import' ? field(n, 'name') : n).text);
    return modules.every(m => PLAIN_IMPORTS.has(m) && !loaded.all.has(`${m.split('.')[0]}.py`) && !loaded.all.has(`${m.split('.')[0]}/__init__.py`));
  });
}

/** `text.replace(a, b)` gives a text, `path.replace(b)` moves a file. */
function movesFiles(root) {
  const texts = new Set();
  for (const call of root.descendantsOfType('call')) {
    const fn = field(call, 'function'), args = field(call, 'arguments').namedChildren;
    if (fn.type === 'attribute' && args.length > 1 && !args.some(a => a.type.endsWith('_splat')) && !/Path$/.test(field(fn, 'object').text.slice(-20))) texts.add(fn.id);
  }
  return root.descendantsOfType('attribute').some(a => field(a, 'attribute').text === 'replace' && !texts.has(a.id));
}

/** Is there a link in the package? Its files are not those that `index` knows. */
function hasLinks(root) {
  const queue = [root];
  let left = 50000;
  while (queue.length) {
    for (const entry of fs.readdirSync(queue.pop(), { withFileTypes: true })) {
      if (entry.isSymbolicLink() || !left--) return true;
      if (entry.isDirectory()) queue.push(path.join(entry.parentPath || entry.path, entry.name));
    }
  }
  return false;
}

/**
 * `source` without the `exec` of a file of the package that only holds data (`exec(open("pkg/version.py").read())`):
 * written `read(`. Nothing changes when the call may run something else.
 */
function withoutDataFiles(source, loaded, parser) {
  if (!parser || !/\bexec\s*\(/.test(source) || !/\.py['"]/.test(source)) return source;
  if (CHANGES_RE.test(strip(source))) return source;
  let tree = null;
  try {
    tree = parser.parse(source);
    loaded.index();
    if (tree.rootNode.hasError || !hasPlainImports(tree.rootNode, loaded)) return source;
    const held = bindings(tree.rootNode);
    const runs = tree.rootNode.descendantsOfType('call').filter(c => field(c, 'function').type === 'identifier' && field(c, 'function').text === 'exec');
    if (held.has('exec') || runs.length > MAX_RUNS || movesFiles(tree.rootNode) || hasLinks(loaded.root)) return source;
    const isDataFile = f => {
      if (!loaded.data.has(f)) loaded.data.set(f, isData(loaded.read(f), parser));
      return loaded.data.get(f);
    };
    let out = source;
    for (const call of runs) {
      const fn = field(call, 'function'), first = field(call, 'arguments').namedChildren[0];
      if (!first) continue;
      const files = named(pathTexts(first, held, { steps: 200 }) || [], loaded);
      if (!files.length || files.length > 20 || !files.every(isDataFile)) continue;
      out = `${out.slice(0, fn.startIndex)}read${out.slice(fn.endIndex)}`;
    }
    return out;
  } catch { return source; } finally { tree?.delete?.(); }
}

/**
 * @param {string} root - directory of the package
 * @param {string[]} files - those that the import or the installation runs
 * @param {Object|null} parser - tree-sitter parser for Python
 * @param {Set<string>} [backend] - those of the build backend
 * @returns {{ isOfBackend: function(string): boolean, isOwn: function(string): boolean, isNamed: function(string): boolean, read: function(string): string, loadersOf: function(string): Array<Object>|null, dangerous: function(): Array<{ file: string, fetches: boolean, decodes: boolean }> }}
 *   isOfBackend: is it a file of the build backend, or one that it loads; isOwn: may a module of the package have this name; isNamed: may a file of the package run this script; read: the source to look at, for a source;
 *   loadersOf: the loaded files that load one of these, for importTimeSource; null when they are too many to be read;
 *   dangerous: the loaded files that run a text and download or decode one
 */
function followPython(root, files, parser, backend = new Set()) {
  const loaded = new LoadedFiles(root), name = f => posix(path.relative(root, f)), relative = files.map(name);
  let built = backend.size ? null : backend;
  const ofBackend = () => {
    if (!built) { loaded.index(); built = loaded.from(Array.from(backend, name)); }
    return built;
  };
  return {
    isOfBackend: file => ofBackend().has(name(file)),
    isOwn(module) { loaded.index(); return loaded.parts.has(module); },
    isNamed(file) {
      if (loaded.searched < 0) return true;
      loaded.index();
      const others = relative.filter(f => f !== name(file));
      return isNamed(loaded, name(file), loaded.from(others), new Set([...loaded.from(others.filter(f => f === 'setup.py')), ...ofBackend()]));
    },
    read: source => withoutDataFiles(withLines(source), loaded, parser),
    loadersOf(file) {
      loaded.index();
      return loaded.loadersOf(name(file), relative, ofBackend());
    },
    dangerous() {
      loaded.index();
      return [...loaded.from(relative)]
        .map(f => ({ name: f, file: loaded.all.get(f), ...loaded.infos.get(f) }))
        .filter(f => f.file && f.runsText && (f.fetches || f.decodes))
        // A file that cannot be parsed is judged on its words.
        .map(f => ({ ...f, ...originsOfRunText(loaded.read(f.name), parser) }))
        .filter(f => f.fetches || f.decodes);
    }
  };
}

function _setLimitsForTest(changed) {
  const before = limits;
  limits = { ...limits, ...changed };
  return before;
}

module.exports = { followPython, _setLimitsForTest };
