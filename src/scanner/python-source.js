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
 * Python Source Scanner — detects import-time / install-time RCE patterns.
 *
 * Created v2.11.25 (TrapDoor PyPI gap, mai 2026). `python.js` is a manifest
 * parser (requirements.txt, setup.py, pyproject.toml — extracts dep names) ;
 * it never reads package source. `ast.js` / `dataflow.js` use acorn (JS only)
 * and skip `.py`. Only `ioc-strings.js` opens `.py` files, just for literal
 * IOC matching. → A malicious `__init__.py` that fetches + execs a payload at
 * import time was invisible to MUAD'DIB. This scanner closes that gap.
 *
 * Pas d'AST Python (CLAUDE.md interdit les deps runtime hors acorn / js-yaml /
 * adm-zip). Détection par regex ciblées sur les API
 * dangereuses, avec préprocessing :
 *  - strip des full-line comments (`^\s*#.*$`)
 *  - strip des triple-quoted strings (docstrings, block strings — réduit les
 *    FPs sur les docs qui mentionnent `exec`)
 *  - strip des chars Unicode invisibles via le helper partagé (mirror du fix
 *    AICONF-004 : empêche `e<ZWSP>xec(` de bypass — bien que Python rejette
 *    cet identifier comme SyntaxError, des invisibles dans des strings/comments
 *    restent un signal d'obfuscation valide).
 *
 * PYSRC-001 à 006 lisent tout le fichier. Avec l'option `pypiWide` (le second
 * passage du moniteur, monitor/pypi-wide.js), elles ne lisent que le code lancé
 * à l'import ou à l'installation (python-ast-detectors/import-time.js), et
 * suivent les fichiers qu'il charge.
 *
 * Rules : PYSRC-001 à PYSRC-008. Voir src/rules/index.js pour le détail.
 *
 * Références :
 *  - https://socket.dev/blog/trapdoor-crypto-stealer-npm-pypi-crates (mai 2026)
 *  - https://attack.mitre.org/techniques/T1059/006/ (Command Scripting Interpreter: Python)
 */

const fs = require('fs');
const path = require('path');
const { countInvisibleUnicode, stripInvisibleUnicode } = require('../shared/unicode-invisibles.js');
const { detectAnalyzerHoneytoken } = require('./ast-detectors/anti-evasion.js');
const { findFiles } = require('../utils.js');
const { importTimeSource } = require('./python-ast-detectors/import-time.js');
const { followPython } = require('./python-ast-detectors/loaded-files.js');
const { withFullNames } = require('./python-ast-detectors/full-names.js');
const { buildBackendFiles } = require('./python-ast-detectors/build-backend.js');

const MAX_FILE_SIZE = 1024 * 1024; // 1 MB cap, cohérent avec ai-config.js

const PYSRC_UNICODE_THRESHOLD = 5;

// Dirs to skip when looking for __init__.py at depth-1. Couvre les patterns
// classiques (virtualenv, caches, tests, docs, build artifacts).
const EXCLUDED_DIRS = new Set([
  'tests', 'test', '__pycache__', '.pytest_cache', '.tox', '.nox',
  '.venv', 'venv', 'env', '.env',
  '.git', '.hg', '.svn',
  'node_modules',
  'examples', 'example', 'sample', 'samples',
  'docs', 'doc',
  'build', 'dist', 'site-packages',
  '.mypy_cache', '.ruff_cache', '.pytype', '.pyre',
  '.muaddib-cache', '.idea', '.vscode'
]);

// Files explicitly targeted at root (always scanned if present).
const ROOT_TARGET_FILES = ['__init__.py', 'setup.py'];

/**
 * Locate Python files that execute at import or install time.
 *
 * @param {string} targetPath
 * @returns {string[]} Absolute file paths, deduplicated.
 */
function findTargetPythonFiles(targetPath) {
  const targets = new Set();

  let rootEntries;
  try {
    rootEntries = fs.readdirSync(targetPath);
  } catch {
    return [];
  }

  // 1. ROOT_TARGET_FILES + every *.py at root (single-module packages)
  for (const entry of rootEntries) {
    if (!entry.endsWith('.py') && !ROOT_TARGET_FILES.includes(entry)) continue;
    const full = path.join(targetPath, entry);
    try {
      if (fs.statSync(full).isFile()) targets.add(full);
    } catch { /* ignore */ }
  }

  // 2. <subdir>/__init__.py at depth 1 (covers <pkg>/__init__.py layout)
  for (const entry of rootEntries) {
    if (EXCLUDED_DIRS.has(entry)) continue;
    if (entry.startsWith('.') && entry !== '.') continue; // skip hidden dirs by default
    const subdir = path.join(targetPath, entry);
    try {
      if (!fs.statSync(subdir).isDirectory()) continue;
    } catch { continue; }

    const initPy = path.join(subdir, '__init__.py');
    try {
      if (fs.statSync(initPy).isFile()) targets.add(initPy);
    } catch { /* not a file */ }

    // 3. src/<pkg>/__init__.py for PEP-518 src-layout
    if (entry === 'src') {
      let innerEntries;
      try {
        innerEntries = fs.readdirSync(subdir);
      } catch { continue; }
      for (const inner of innerEntries) {
        if (EXCLUDED_DIRS.has(inner)) continue;
        if (inner.startsWith('.')) continue;
        const innerDir = path.join(subdir, inner);
        try {
          if (!fs.statSync(innerDir).isDirectory()) continue;
        } catch { continue; }
        const innerInit = path.join(innerDir, '__init__.py');
        try {
          if (fs.statSync(innerInit).isFile()) targets.add(innerInit);
        } catch { /* not a file */ }
      }
    }
  }

  return [...targets];
}

/**
 * The files to read, and how. The wide rules follow what pip and an import run in a PyPI package. Only the second
 * pass of the monitor asks for them (monitor/pypi-wide.js): the other scans keep the rules on the text of the files.
 *
 * @param {string} targetPath
 * @param {{ pypiWide?: boolean }} [options]
 * @returns {{ files: string[], wide: boolean, backend: Set<string> }} backend: those that pip loads to build the package
 */
function pythonFiles(targetPath, { pypiWide } = {}) {
  const wide = pypiWide === true, loaded = wide ? buildBackendFiles(targetPath) : [];
  return { files: [...new Set([...findTargetPythonFiles(targetPath), ...loaded])], wide, backend: new Set(loaded) };
}

/**
 * Strip full-line Python comments (lines whose first non-whitespace char is `#`).
 * Inline trailing comments are kept to avoid the complexity of a tokenizer.
 *
 * @param {string} content
 * @returns {string}
 */
function stripPythonComments(content) {
  return content.split(/\r?\n/).map(line => {
    const trimmed = line.trimStart();
    if (trimmed.startsWith('#')) return '';
    return line;
  }).join('\n');
}

/**
 * Strip triple-quoted strings (`"""..."""` and `'''...'''`). These are
 * typically docstrings or block-string literals containing free-form text
 * that may mention keywords like `exec` or `subprocess` without being a real
 * call site. Single-quoted strings are preserved (an attacker often hides
 * the payload inside `exec("import os; ...")`).
 *
 * @param {string} content
 * @returns {string}
 */
function stripTripleQuotedStrings(content) {
  return content
    .replace(/"""[\s\S]*?"""/g, '""')
    .replace(/'''[\s\S]*?'''/g, "''");
}

// --- Pattern detectors. All operate on a content string that has already
// been Unicode-normalized + comment-stripped + docstring-stripped.

function detectImportTimeExec(content) {
  // exec(...) or eval(...). Lookbehind excludes obj.exec(, ast.literal_eval(.
  return /(?<![.\w])(exec|eval)\s*\(/.test(content);
}

/** The same, without the definition of a function that has this name. */
const detectExecCall = content => /(?<![.\w]|\bdef )(exec|eval)\s*\(/.test(content);

function detectImportTimeSubprocess(content) {
  return /\bsubprocess\.(Popen|run|call|check_output|check_call|getoutput|getstatusoutput)\s*\(/.test(content);
}

function detectImportTimeOsSystem(content) {
  // os.system, os.popen, os.spawn*, os.execv/exec*
  return /\bos\.(system|popen[234]?|spawn[a-z]+|exec[a-z]+)\s*\(/.test(content);
}

function detectNetworkFetch(content) {
  if (/\burllib\.request\.urlopen\s*\(/.test(content)) return true;
  if (/\burllib2\.urlopen\s*\(/.test(content)) return true;
  if (/\brequests\.(get|post|put|delete|patch|head|options|request)\s*\(/.test(content)) return true;
  if (/\bhttp\.client\.HTTPS?Connection\b/.test(content)) return true;
  if (/\bhttpx\.(get|post|put|delete|patch|head|options|request|Client|AsyncClient)\b/.test(content)) return true;
  if (/\baiohttp\.ClientSession\b/.test(content)) return true;
  return false;
}

function detectBase64Decode(content) {
  if (/\bbase64\.(b64|b32|b16|standard_b64|urlsafe_b64)decode\s*\(/.test(content)) return true;
  if (/\bcodecs\.decode\s*\(/.test(content)) return true;
  return false;
}

function detectDeserialization(content) {
  return /\b(pickle|cPickle|marshal|dill|cloudpickle|jsonpickle|shelve)\.loads?\s*\(/.test(content);
}

function detectDynamicDangerousImport(content) {
  return /__import__\s*\(\s*['"](subprocess|os|requests|urllib|urllib2|socket|http|ssl|ctypes|importlib)['"]/.test(content);
}

// PYSRC-009 — fork-exec d'un interpréteur inline. Pattern :
//   subprocess.{Popen,run,call,check_output,check_call,getoutput}(
//       [ "<interpreter>", "<inline-flag>", <code>, ... ], ...)
// Le premier élément de la liste est un nom d'interpréteur (literal string),
// le deuxième est un flag d'exécution inline (-e, -c, --eval, --command, -r).
// C'est le signe canonique d'un staging multi-langage (Python ouvre un
// interpréteur Node/Bash/Ruby/... et lui passe du code dans argv).
// Référence : TrapDoor (mai 2026) — `subprocess.run(["node", "-e", payload])`
// avec payload fetched depuis le C2 — pattern qui échappe à PYAST-005 parce
// qu'il n'y a pas d'`exec()`/`eval()` Python, l'exécution est côté interpréteur
// forked.
const FORK_EXEC_INLINE_INTERPRETER_RE = (() => {
  const SUBPROC_CALLEES = 'Popen|run|call|check_output|check_call|getoutput|getstatusoutput';
  const INTERPRETERS = 'node|nodejs|deno|bun|python|python2|python3|python3\\.\\d+|bash|sh|zsh|dash|ksh|ash|ruby|perl|php|lua|powershell|pwsh|cmd';
  const INLINE_FLAGS = '-e|-c|--eval|--command|-r';
  // All template inputs above are file-local constants — no user input flows
  // here, so the security/detect-non-literal-regexp warning is a false positive.
  // eslint-disable-next-line security/detect-non-literal-regexp
  return new RegExp(
    String.raw`\bsubprocess\.(?:${SUBPROC_CALLEES})\s*\(\s*\[\s*['"](?:${INTERPRETERS})['"]\s*,\s*['"](?:${INLINE_FLAGS})['"]`,
    'i'
  );
})();

function detectForkExecInlineInterpreter(content) {
  return FORK_EXEC_INLINE_INTERPRETER_RE.test(content);
}

// ── Python anti-evasion (M2 follow-up, 2026-07): PyPI parity for AST-096 ──
// analyzer_honeytoken_reference. Two FP-safe forms mirroring the JS side
// (ast-detectors/anti-evasion.js), BOTH reusing the existing CRITICAL AST-096
// rule (no new rule → rule count unchanged):
//   1. os.environ ENUMERATION (for-in / .keys() / .items()) coupled with a
//      MUADDIB-prefix key test (.startswith / == / in). NOT a direct read:
//      MUAD'DIB tooling reads specific MUADDIB_* config vars directly (verified
//      across the repo), while evasion enumerates the whole env looking for our
//      sandbox tripwire prefix. FP-safe by the distinctive marker + enumeration.
//   2. base64 / hex / charcode-encoded analyzer marker — handled by REUSING the
//      shared detectAnalyzerHoneytoken() (language-agnostic decoder; it already
//      matches Python byte-array, base64 and hex-escape encodings of the marker).
// Deliberately NOT covered (honest blind spots): plaintext direct reads of the
// honeytoken (legit security tooling references markers in the clear — same
// stance as the JS side); /proc fingerprinting such as reading the kernel
// version file (legit container-detection reads it — the Python equivalent of
// the gVisor FP); and shell/bash install hooks (this scanner only reads .py).
const PY_ENV_ENUM_RE = /\bfor\s+\w+\s+in\s+os\.environ\b|\bos\.environ\.(?:keys|items)\s*\(\s*\)/;
const PY_ENV_MARKER_TEST_RE = /\.startswith\s*\(\s*['"]MUADDIB|['"]MUADDIB\w*['"]\s*(?:==|!=)|(?:==|!=)\s*['"]MUADDIB|['"]MUADDIB\w*['"]\s+in\b/;

/**
 * Python parity for the JS detectEnvMarkerEnumeration. Returns 'MUADDIB' if the
 * file enumerates os.environ AND tests keys against the distinctive MUADDIB
 * prefix, else null. FP-safe: MUAD'DIB reads its own MUADDIB_* vars directly
 * (os.environ.get), never via enumerate+startswith (verified across the repo).
 */
function detectPythonEnvMarkerEnumeration(content) {
  if (!content || content.indexOf('os.environ') === -1) return null;
  if (!PY_ENV_ENUM_RE.test(content)) return null;
  return PY_ENV_MARKER_TEST_RE.test(content) ? 'MUADDIB' : null;
}

/**
 * Scan Python source files under targetPath for import-time / install-time RCE.
 *
 * @param {string} targetPath
 * @param {{ pypiWide?: boolean }} [options] - see pythonFiles()
 * @returns {Array<{type: string, severity: string, message: string, file: string}>}
 */
// PYSRC-011: executable line of a shipped .pth file. site.py runs every .pth line that
// starts with "import " or "import\t" (no leading whitespace) at EVERY interpreter start,
// in every process, not only at install. LiteLLM 1.107.0 (2026-03) shipped litellm_init.pth
// with a base64 exec stealer; until now .pth files were only hashed, never read, so any new
// variant was invisible. Benign shipped .pth files exist (coverage a1_coverage.pth exec of a
// string literal, setuptools distutils-precedence.pth __import__('_distutils_hack'),
// namespace *-nspkg.pth __import__('importlib.util')), so a bare executable line is not
// reported: only one that decodes, spawns a process, opens the network, or runs dynamic code.
const PTH_EXEC_LINE_RE = /^import[ \t]/;
const PTH_DANGER_RES = [
  ['decoding', /\b(?:b64decode|b32decode|b16decode|b85decode|a85decode|decodebytes|base64|zlib|marshal|lzma|bz2|fromhex|rot_?13|codecs\.decode)\b/],
  ['process', /\b(?:subprocess|os\.system|os\.popen|os\.exec\w*|os\.spawn\w*|os\.posix_spawn\w*|pty\.spawn|ctypes)\b/],
  ['network', /\b(?:urllib|urlopen|socket|http\.client|requests|httpx|aiohttp)\b/],
  // exec/eval/compile of anything but a plain (non f-) string literal.
  ['dynamic code', /\b(?:exec|eval|compile)\s*\(\s*(?![rbuRBU]{0,2}['"])/],
  // getattr(__import__('os'), 'sys' + 'tem'): attribute access by computed name.
  ['dynamic attribute', /\bgetattr\s*\(/],
  // __import__ of anything but a single dotted-name literal (concatenation, variable, chr()...).
  ['dynamic import', /\b__import__\s*\(\s*(?![rbuRBU]{0,2}(['"])[\w.]+\1\s*\))/]
];
const MAX_PTH_FILES = 200;

// Python string literal (single-line forms), with its prefix. Content of non-f strings is
// replaced by "s" before matching, so words inside text ("Failed to setup subprocess
// coverage" in pytest-cov.pth) are not read as code. f-strings are evaluated, so they are
// kept as they are.
const PY_STRING_RE = /([rbuRBUfF]{0,2})(['"])((?:\\.|(?!\2).)*)\2/g;
// Body of exec/eval/compile called on a plain string literal: that body IS code, analyzed
// in turn (so exec('import subprocess') still fires).
const PY_EXEC_LITERAL_RE = /\b(?:exec|eval|compile)\s*\(\s*[rbuRBU]{0,2}(['"])((?:\\.|(?!\1).)*)\1/g;
const MAX_EXEC_NESTING = 3;

function neutralizeStrings(code) {
  return code.replace(PY_STRING_RE, (m, prefix, q) => (/[fF]/.test(prefix) ? m : `${q}s${q}`));
}

function unescapePy(s) {
  return s.replace(/\\(n|t|r|\\|'|")/g, (m, c) => ({ n: '\n', t: '\t', r: '\r', '\\': '\\', '\'': '\'', '"': '"' }[c]));
}

// The line plus the code bodies of literal exec/eval/compile calls, nested up to 3 levels.
function pthCodeSegments(line) {
  const segments = [line];
  let frontier = [line];
  for (let depth = 0; depth < MAX_EXEC_NESTING && frontier.length > 0; depth++) {
    const next = [];
    for (const seg of frontier) {
      for (const m of seg.matchAll(PY_EXEC_LITERAL_RE)) next.push(unescapePy(m[2]));
    }
    segments.push(...next);
    frontier = next;
  }
  return segments;
}

function pthDangerHits(line) {
  const hits = new Set();
  for (const seg of pthCodeSegments(line)) {
    const code = neutralizeStrings(seg);
    for (const [label, re] of PTH_DANGER_RES) if (re.test(code)) hits.add(label);
  }
  return [...hits];
}

function scanPthFiles(targetPath) {
  const threats = [];
  let files;
  try {
    files = findFiles(targetPath, { extensions: ['.pth'], excludedDirs: ['node_modules', '.git', '.muaddib-cache'], maxFiles: MAX_PTH_FILES });
  } catch {
    return threats;
  }
  for (const file of files) {
    let content;
    try {
      const st = fs.lstatSync(file);
      if (!st.isFile() || st.size === 0 || st.size > MAX_FILE_SIZE) continue;
      content = fs.readFileSync(file, 'utf8');
    } catch { continue; }
    const relPath = path.relative(targetPath, file);
    for (const rawLine of content.split('\n')) {
      const line = rawLine.replace(/\s+$/, '');
      if (!PTH_EXEC_LINE_RE.test(line)) continue;
      const hits = pthDangerHits(line);
      if (hits.length === 0) continue;
      threats.push({
        type: 'pth_exec_payload',
        severity: 'CRITICAL',
        message: `${relPath}: executable .pth line (run by site.py at every Python start) with ${hits.join(', ')}: "${line.slice(0, 120)}"`,
        file: relPath
      });
      break; // one finding per file
    }
  }
  return threats;
}

function clean(content) {
  return stripPythonComments(stripTripleQuotedStrings(content));
}

const pythonParser = () => require('./python-ast.js').getPythonParser(); // here: python-ast.js requires this module

const RUNNING_RULES = [detectExecCall, detectImportTimeSubprocess, detectImportTimeOsSystem, detectDeserialization];

/** The cleaned code that runs at import. The file is only parsed when one of the rules on that code could match. */
function importTimeCode(normalized, cleaned, file, program) {
  const found = code => RUNNING_RULES.filter(d => d(code)).length;
  if (!found(cleaned)) return cleaned;
  const install = path.basename(file) === 'setup.py', parser = pythonParser(), backend = program.isOfBackend(file), { isOwn } = program;
  const own = clean(importTimeSource(normalized, parser, { install, backend, isOwn }));
  // What this file does not call, another one may.
  if (install || found(own) === found(cleaned)) return own;
  const others = program.loadersOf(file);
  return others ? clean(importTimeSource(normalized, parser, { install, backend, isOwn, others })) : cleaned;
}

/** Is the `exec` of this file only in functions that the import does not call? */
function isExecNotCalled(file, program) {
  try {
    const normalized = withFullNames(program.read(stripInvisibleUnicode(fs.readFileSync(file, 'utf8')))), cleaned = clean(normalized);
    return detectExecCall(cleaned) && !detectExecCall(importTimeCode(normalized, cleaned, file, program));
  } catch { return false; }
}

// Code given to an interpreter on its command line, and a program that starts with the session.
const INLINE_CODE_RE = /\[\s*(?:sys\.executable|str\(sys\.executable\)|\w+|['"][^'"]*['"])\s*,\s*['"](?:-c|-e|--eval|-r|-[Ee]nc\w*|-[Cc]ommand)['"]/;
const OWN_MODULE_RE = /\[\s*(?:str\()?sys\.executable\)?\s*,\s*['"]-m['"]/;
const HIDDEN_PROCESS_RE = /\b(?:CREATE_NO_WINDOW|DETACHED_PROCESS|creationflags|start_new_session|STARTUPINFO|setsid|nohup)\b/;
const AUTOSTART_RE = /CurrentVersion\\+Run\b|LaunchAgents|systemd[\\/]+user|\bcrontab\b|\bschtasks\b/i;

/**
 * A process started by a function of the package that the import does not call: counted when it is given code, when
 * it is a hidden Python module, or when the file makes a program start with the session.
 */
function detectLoaderProcess(cleaned) {
  return detectImportTimeSubprocess(cleaned) && (INLINE_CODE_RE.test(cleaned) || AUTOSTART_RE.test(cleaned) ||
    OWN_MODULE_RE.test(cleaned) && HIDDEN_PROCESS_RE.test(cleaned));
}

const DECODING_RE = /\b(?:b16decode|b32decode|b85decode|a85decode|decodebytes|decompress|unhexlify|fromhex|marshal|rot_?13)\b/;
const NETWORK_RE = /\b(?:requests|urllib\w*|http|httpx|aiohttp|socket|ftplib|telnetlib|paramiko)\b/;
const PROCESS_RE = /\b(?:(subprocess\.(?:Popen|run|call|check_output|check_call|getoutput|getstatusoutput))|os\.(?:system|popen[234]?|spawn[a-z]+|exec[a-z]+))\s*\(\s*/g;
// Programs that download, connect or run a text, and characters put together to hide them.
const COMMAND_RE = /\b(?:curl|wget|powershell|pwsh|certutil|bitsadmin|mshta|invoke-\w+|iwr|iex|nc|ncat|netcat|socat|telnet|ssh|scp|osascript|rundll32|regsvr32|wscript|cscript)\b|\/dev\/(?:tcp|udp)\/|\b(?:python[\d.]*|bash|sh|zsh|node|perl|ruby|php|cmd(?:\.exe)?)["']?[\s,]+["']?(?:-\w*[ceir]\b|\/c\b)|\bchr\s*\(|\[\s*::\s*-1\s*\]|\bbytes\s*\(\s*\[/i;

/** The arguments of a call that starts at `start`, or null when they are too long. */
function argumentsAt(code, start) {
  let depth = 1, at = start;
  for (const end = Math.min(code.length, start + 1000); at < end && depth; at++) depth += code[at] === '(' ? 1 : code[at] === ')' ? -1 : 0;
  return depth ? null : code.slice(start, at - 1);
}

/** `'cu' 'rl'` and `'cu' + 'rl'` as one text. */
// eslint-disable-next-line security/detect-unsafe-regex -- linear: tests/scanner/python-import-time.test.js
const joined = code => code.replace(/(['"])[ \t]*(?:\+[ \t]*)?\1/g, '');

// What brings a program from outside, by a function or by a command.
const DOWNLOAD_RE = /\b(?:urlopen|urlretrieve)\s*\(|\b(?:curl|wget|certutil|bitsadmin|mshta|iwr|irm|iex|invoke-\w+|downloadstring|downloadfile)\b|\/dev\/(?:tcp|udp)\//i;

/** Does this code download or decode something? */
function bringsCode(running) {
  const code = joined(running);
  return detectNetworkFetch(code) || detectBase64Decode(code) || DECODING_RE.test(code) || DOWNLOAD_RE.test(code);
}

// What can call a function whose name is in a text.
const BY_NAME_RE = /\b(?:getattr|attrgetter|methodcaller|vars|globals|locals|exec|eval)\b|(?<!\w)__\w+__\s*(?:\[|\.|\()|\]\s*\(/;
const FIXED_NAME_RE = /\bgetattr\s*\(\s*[\w.]+\s*,\s*(['"])(\w+)\1\s*(?=[,)])/g;

/** `setup.py` starts compilers and tools: a process counts in full when something else goes with it. */
function isBuildStep(running) {
  const code = joined(running);
  const byName = BY_NAME_RE.test(code.replace(FIXED_NAME_RE, (call, quote, name) => (DECODING_RE.test(name) ? call : '(')));
  if (DECODING_RE.test(byName ? code : neutralizeStrings(code))) return false;
  if ([NETWORK_RE, INLINE_CODE_RE, HIDDEN_PROCESS_RE, AUTOSTART_RE, COMMAND_RE].some(re => re.test(code)) || detectBase64Decode(code)) return false;
  return Array.from(code.matchAll(PROCESS_RE)).every(m => {
    const args = argumentsAt(code, m.index + m[0].length);
    if (args === null || /:\/\//.test(args) || /^\[?\s*[rbf]*['"](?:\.{0,2}[/~]|\.\\)/.test(args)) return false;
    // Given to a shell: a fixed command, without what sends its output or runs another one.
    return !!m[1] && !/\bshell\s*=\s*(?!False)/.test(args) || /^(['"])(?:(?!\1)[^|;`$<>\\])*\1\s*(?:,|$)/.test(args);
  });
}

// At the root of a source archive, the tools of Python run these by their name.
const RUN_BY_TOOLS = new Set(['setup.py', 'hatch_build.py', 'conftest.py']);

/** The modules at the root of an sdist that the package installs: its own name, and those that its settings name. */
function rootModules(targetPath, info) {
  const read = file => { try { return fs.readFileSync(path.join(targetPath, file), 'utf8').slice(0, MAX_FILE_SIZE); } catch { return ''; } };
  const name = /^Name:[ \t]*(\S+)/mi.exec(read(info))?.[1] || '';
  return new Set([name.replace(/[-.]/g, '_').toLowerCase(), ...['setup.py', 'setup.cfg', 'pyproject.toml'].flatMap(f => /\bpy[-_]modules\b/.test(read(f)) ? read(f).match(/\w+/g) : [])]);
}

function scanPythonSource(targetPath, options) {
  const threats = scanPthFiles(targetPath);

  const { files, wide, backend } = pythonFiles(targetPath, options);
  if (files.length === 0) return threats;
  const isSdist = wide && fs.existsSync(path.join(targetPath, 'PKG-INFO')), modules = isSdist ? rootModules(targetPath, 'PKG-INFO') : null;
  const program = wide ? followPython(targetPath, files, pythonParser(), backend) : null;

  for (const file of files) {
    let stat;
    try {
      stat = fs.statSync(file);
    } catch { continue; }
    if (!stat.isFile() || stat.size === 0 || stat.size > MAX_FILE_SIZE) continue;

    let rawContent;
    try {
      rawContent = fs.readFileSync(file, 'utf8');
    } catch { continue; }

    const relPath = path.relative(targetPath, file);

    // 1. PYSRC-008 — Unicode obfuscation (computed on raw content, before strip).
    const invisibleCount = countInvisibleUnicode(rawContent);
    if (invisibleCount >= PYSRC_UNICODE_THRESHOLD) {
      threats.push({
        type: 'python_source_unicode_obfuscation',
        severity: 'CRITICAL',
        message: `${relPath}: ${invisibleCount} invisible Unicode chars (zero-width / directional / variation selectors) — possible obfuscation hiding payload content from human review.`,
        file: relPath
      });
    }

    // 2. Normalize Unicode, strip docstrings + full-line comments.
    const written = invisibleCount > 0 ? stripInvisibleUnicode(rawContent) : rawContent;
    const normalized = wide ? withFullNames(program.read(written)) : written;
    const cleaned = clean(normalized);
    const running = wide ? importTimeCode(normalized, cleaned, file, program) : cleaned;
    const base = path.basename(file, '.py'), isPackageCode = wide && (base === '__init__' || !isSdist || modules.has(base) || modules.has(base.toLowerCase()));

    // 3. Atomic detectors.
    const hasExec = wide ? detectExecCall(running) : detectImportTimeExec(running);
    const hasSubprocess = detectImportTimeSubprocess(running) || isPackageCode && detectLoaderProcess(cleaned);
    const hasOsSystem = detectImportTimeOsSystem(running);
    const processSeverity = wide && path.basename(file) === 'setup.py' && isBuildStep(running) ? 'MEDIUM' : 'CRITICAL';
    const hasFetch = detectNetworkFetch(cleaned);
    const hasDeser = detectDeserialization(running);
    const hasDynImport = detectDynamicDangerousImport(cleaned);
    const hasForkExecInline = detectForkExecInlineInterpreter(cleaned);

    if (hasExec) {
      threats.push({
        type: 'import_time_exec',
        severity: 'CRITICAL',
        message: `${relPath}: exec()/eval() at module level — direct code execution on import or pip install (RCE).`,
        file: relPath
      });
    }
    if (hasSubprocess) {
      threats.push({
        type: 'import_time_subprocess',
        severity: processSeverity,
        message: `${relPath}: subprocess.Popen/run/call/check_output — spawns external process on import or install.`,
        file: relPath
      });
    }
    if (hasOsSystem) {
      threats.push({
        type: 'import_time_os_system',
        severity: processSeverity,
        message: `${relPath}: os.system()/os.popen()/os.spawn*()/os.exec*() — shell execution on import or install.`,
        file: relPath
      });
    }
    if (hasDeser) {
      threats.push({
        type: 'import_time_deserialization',
        severity: 'CRITICAL',
        message: `${relPath}: pickle/marshal/dill/cloudpickle/jsonpickle .loads() — unsafe deserialization, trivially RCE if input is attacker-controlled.`,
        file: relPath
      });
    }
    if (hasDynImport) {
      threats.push({
        type: 'dynamic_dangerous_import',
        severity: 'HIGH',
        message: `${relPath}: __import__() with hardcoded dangerous module name (subprocess/os/requests/urllib/socket/...) — obfuscation pattern to evade static analysis.`,
        file: relPath
      });
    }

    if (wide && bringsCode(running)) for (const t of threats) if (t.file === relPath) t.bringsCode = true; // see monitor/counted-signals.js
    if (backend.has(file)) for (const t of threats) if (t.file === relPath) t.atInstall = true;

    // A script beside the package, that nothing in it names: suspect, never an alert of its own.
    const isScript = isSdist && !isPackageCode && relPath === path.basename(file) && !RUN_BY_TOOLS.has(relPath);
    const started = isScript ? threats.filter(t => t.file === relPath && /^import_time_/.test(t.type)) : [];
    if (started.length && !program.isNamed(file)) for (const t of started) t.notCalled = true;

    // A function that the import does not call, a command of the package for example: suspect, never an alert of its own.
    if (isPackageCode && path.basename(file) !== 'setup.py' && !hasSubprocess && !hasOsSystem && bringsCode(cleaned) &&
        (detectImportTimeSubprocess(cleaned) || detectImportTimeOsSystem(cleaned))) {
      threats.push({
        type: 'import_time_subprocess',
        severity: 'CRITICAL',
        message: `${relPath}: downloads or decodes something and starts a process, in a function that the import does not call.`,
        file: relPath,
        notCalled: true
      });
    }

    // 4. Compound detectors (in addition to individual fires).
    if (hasExec && detectNetworkFetch(running)) {
      threats.push({
        type: 'import_time_fetch_exec',
        severity: 'CRITICAL',
        message: `${relPath}: network fetch (urllib/requests/http.client/httpx/aiohttp) AND exec/eval in same file — TrapDoor-style remote-payload-then-RCE.`,
        file: relPath
      });
    }
    if (hasExec && detectBase64Decode(running)) {
      threats.push({
        type: 'import_time_base64_exec',
        severity: 'CRITICAL',
        message: `${relPath}: base64/codecs decode AND exec/eval in same file — obfuscated payload execution pattern.`,
        file: relPath
      });
    }
    // PYSRC-009: fork-exec inline interpreter — pattern transversal (node -e,
    // python -c, bash -c, ...). HIGH because it's structurally suspicious in
    // __init__.py / setup.py but has some legit uses (build scripts).
    if (hasForkExecInline) {
      threats.push({
        type: 'fork_exec_inline_interpreter',
        severity: 'HIGH',
        message: `${relPath}: subprocess.X(['<interpreter>', '-e|-c', ...]) — fork-exec of an inline interpreter (node/python/bash/ruby/perl/...). Canonical staging pattern for multi-language malware.`,
        file: relPath
      });
    }
    // PYSRC-010: fetch + fork-exec inline = TrapDoor signature exact. CRITICAL
    // because the file fetches remote bytes and feeds them to a forked
    // interpreter — RCE-equivalent without using Python's exec/eval.
    if (hasFetch && hasForkExecInline) {
      threats.push({
        type: 'fetch_to_fork_exec_inline',
        severity: 'CRITICAL',
        message: `${relPath}: network fetch (urllib/requests/...) AND subprocess.X(['<interpreter>', '-e', ...]) in same file — TrapDoor signature: fetch remote payload then fork-exec it through an inline interpreter. Escapes PYAST-005 (which only tracks Python exec/eval) because execution is on the forked interpreter side.`,
        file: relPath
      });
    }

    // Anti-evasion (AST-096 reused) — Python parity. Runs on cleaned content so
    // a base64 example inside a stripped docstring/comment cannot fire.
    const honeytokenMarker = detectAnalyzerHoneytoken(cleaned);
    const envEnumMarker = honeytokenMarker ? null : detectPythonEnvMarkerEnumeration(cleaned);
    if (honeytokenMarker || envEnumMarker) {
      threats.push({
        type: 'analyzer_honeytoken_reference',
        severity: 'CRITICAL',
        message: honeytokenMarker
          ? `${relPath}: obfuscated (base64/hex/charcode) reference to the analysis-environment honeytoken '${honeytokenMarker}' — sandbox-evasion reconnaissance. No legitimate PyPI package encodes a check for this tripwire.`
          : `${relPath}: os.environ enumeration testing keys against a MUADDIB prefix (marker-agnostic) — sandbox/analyzer evasion. No legitimate package scans the environment for this tripwire.`,
        file: relPath
      });
    }
  }

  // 5. The modules that these files load, whatever function calls the exec: suspect, without an alert of its own when the import does not call it.
  for (const { file, fetches } of program ? program.dangerous() : []) {
    const relPath = path.relative(targetPath, file), type = fetches ? 'import_time_fetch_exec' : 'import_time_base64_exec';
    if (threats.some(t => t.type === type && t.file === relPath)) continue;
    threats.push({
      type,
      severity: 'CRITICAL',
      message: `${relPath}: loaded by the package, runs a text with exec and ${fetches ? 'downloads' : 'decodes'} one in the same file.`,
      file: relPath,
      ...(isExecNotCalled(file, program) && { notCalled: true })
    });
  }

  return threats;
}

module.exports = {
  scanPythonSource,
  // Exported for unit testing of the helpers in isolation.
  _internal: {
    scanPthFiles,
    findTargetPythonFiles,
    pythonFiles,
    stripPythonComments,
    stripTripleQuotedStrings,
    detectImportTimeExec,
    detectImportTimeSubprocess,
    detectImportTimeOsSystem,
    detectNetworkFetch,
    detectBase64Decode,
    detectDeserialization,
    detectDynamicDangerousImport,
    detectForkExecInlineInterpreter,
    detectPythonEnvMarkerEnumeration,
    joined
  }
};
