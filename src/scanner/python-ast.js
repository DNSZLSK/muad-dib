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
 * Python AST Scanner (MUADDIB-PYAST-001 .. 008).
 *
 * Created v2.11.42+ to close the npm/PyPI parity gap on deep static analysis.
 * Until now the only Python coverage was:
 *  - `python.js` (manifest dependency parsing — requirements.txt, setup.py text,
 *    pyproject.toml — extracts dep NAMES, never reads source)
 *  - `python-source.js` (regex-based import-time RCE on __init__.py / setup.py)
 *  - `ioc-strings.js` (literal string IOC match in .py)
 *
 * None of these is AST-aware, so a malicious `setup.py` that puts the payload
 * inside `cmdclass.install.run()` (the canonical TrapDoor pattern) was caught
 * weakly at best (PYSRC-002 fires on subprocess, but with no scope-precision
 * on whether the subprocess actually executes at install time).
 *
 * This scanner parses `.py` files into a tree-sitter CST and walks it with
 * scope tracking. At depth 0 (module body) we flag patterns that execute on
 * import / pip install:
 *  - PYAST-001 `setup(cmdclass={...})` overrides on install-time commands
 *  - PYAST-002 `setup(entry_points=...)` with suspicious console_scripts
 *  - PYAST-003 `exec()` / `eval()` at module level
 *  - PYAST-004 `subprocess.*(..., shell=True)` at module level
 *  - PYAST-007 `pickle/marshal/dill .loads()` at module level
 *  - PYAST-008 `__import__('subprocess'|'os'|...)` (any scope)
 *
 * IDs 005, 006, 009, 010 are RESERVED for Phase 1b (taint-aware detectors:
 * fetch→exec, base64→exec, ctypes shellcode, env→network). Those require a
 * mini intra-procedural symbol table — separate PR.
 *
 * Coexistence with `python-source.js` regex-based detectors: BOTH scanners
 * run. Defense in depth. AST findings are more precise (scope-aware) ; regex
 * findings are a fast-path safety net.
 */

const fs = require('fs');
const path = require('path');

const { countInvisibleUnicode, stripInvisibleUnicode } = require('../shared/unicode-invisibles.js');
const { walk } = require('./python-ast-detectors/helpers.js');
const { visitors } = require('./python-ast-detectors/index.js');

const MAX_FILE_SIZE = 1024 * 1024; // 1 MB cap, identique python-source.js

const WASM_PATH = path.join(__dirname, '..', 'vendor', 'tree-sitter-python.wasm');

// Dirs to skip — identical set to python-source.js. The walker reuses
// pythonFiles() from python-source.js below.
const { _internal: pysrcInternal } = require('./python-source.js');
const { pythonFiles } = pysrcInternal;
const { networkDestinationsAllBenign } = require('../sdk-destination.js');
const { scanPyprojectCmdclass } = require('./python-ast-detectors/pyproject-cmdclass.js');
const { followPython } = require('./python-ast-detectors/loaded-files.js');
const { withFullNames } = require('./python-ast-detectors/full-names.js');

// ---------------------------------------------------------------------------
// Async tree-sitter init (lazy, cached).
// Pattern: pre-analysis stage in pipeline executor calls initPythonParser()
// once before the parallel batch. That populates `parserInstance`. The actual
// scanPythonAST() function is sync from the caller's POV but pulls from the
// cached parser. If init failed (web-tree-sitter not installed, WASM missing),
// scanPythonAST() returns [] gracefully so the pipeline never crashes.
// ---------------------------------------------------------------------------

let parserInstance = null;
let initPromise = null;
let initError = null;

async function initPythonParser() {
  if (parserInstance) return parserInstance;
  if (initError) return null;
  if (initPromise) return initPromise;

  initPromise = (async () => {
    try {
      // web-tree-sitter exports { Parser, Language } at module level.
      const tsModule = require('web-tree-sitter');
      const Parser = tsModule.Parser || tsModule.default?.Parser || tsModule;
      const Language = tsModule.Language || tsModule.default?.Language;
      if (!Parser || !Language) {
        throw new Error('web-tree-sitter exports missing Parser/Language');
      }
      await Parser.init();
      if (!fs.existsSync(WASM_PATH)) {
        throw new Error(`tree-sitter-python.wasm not found at ${WASM_PATH}`);
      }
      const lang = await Language.load(WASM_PATH);
      const parser = new Parser();
      parser.setLanguage(lang);
      parserInstance = parser;
      return parser;
    } catch (e) {
      initError = e;
      if (process.env.MUADDIB_DEBUG) {
        console.error('[python-ast] init failed — Python AST scanner disabled:', e.message);
      }
      return null;
    }
  })();

  return initPromise;
}

// ---------------------------------------------------------------------------
// Main scanner. Synchronous from the caller (`executor.js`) because the
// parser is initialised at pre-analysis stage. If the parser failed to init,
// returns [] silently.
// ---------------------------------------------------------------------------

/**
 * @param {string} targetPath
 * @param {{ pypiWide?: boolean }} [options] - see pythonFiles()
 */
function scanPythonAST(targetPath, options) {
  // pyproject.toml cmdclass needs no Python parser: run it even if the WASM init failed.
  const threats = scanPyprojectCmdclass(targetPath);
  if (!parserInstance) return threats; // init didn't run or failed, Python AST part skipped

  const { files, wide } = pythonFiles(targetPath, options);
  if (files.length === 0) return threats;
  const program = wide ? followPython(targetPath, files, parserInstance) : null;

  for (const file of files) {
    let stat;
    try {
      stat = fs.statSync(file);
    } catch { continue; }
    if (!stat.isFile() || stat.size === 0 || stat.size > MAX_FILE_SIZE) continue;

    let content;
    try {
      content = fs.readFileSync(file, 'utf8');
    } catch { continue; }

    // Normalise invisible Unicode before parsing — same defense-in-depth as
    // python-source.js. ZW in identifiers actually breaks the Python parser
    // (PEP 3131), but it can hide payload content in strings/comments and
    // mislead the human reviewer. We strip ONLY if any invisibles present.
    const invisibleCount = countInvisibleUnicode(content);
    const written = invisibleCount > 0 ? stripInvisibleUnicode(content) : content;
    const source = wide ? withFullNames(program.read(written)) : written;

    let tree;
    try {
      tree = parserInstance.parse(source);
    } catch (e) {
      if (process.env.MUADDIB_DEBUG) {
        console.error(`[python-ast] parse failed on ${file}:`, e.message);
      }
      continue;
    }
    if (!tree || !tree.rootNode) continue;

    const ctx = {
      threats,
      relFile: path.relative(targetPath, file),
      source,
      invisibleCount,
      // Per-file taint map populated by handle-assignment.js at scope_depth==0
      // and read by handle-call-expression.js for compound detections
      // (PYAST-005/006/009/010). See python-ast-detectors/taint-tracker.js.
      moduleTaint: new Map(),
      // crypto_exfil (PyPI mirror of MUADDIB-COMPOUND-019) file-level flags, set during the
      // walk by handle-call-expression.js / handle-assignment.js, read in the finalize below.
      hasCryptoEncryptPy: false,
      hasNetworkWritePy: false,
      hasSensitiveHarvestPy: false,
      wide,
      pathImports: wide ? 0 : -1
    };

    walk(tree.rootNode, ctx, visitors);

    // Every `__import__` of the file only looks at a path: see monitor/counted-signals.js.
    if (ctx.pathImports > 0 && ctx.pathImports === source.split('__import__').length - 1) {
      for (const t of threats) if (t.file === ctx.relFile && t.type === 'pyast_dynamic_dangerous_import') t.pathOnly = true;
    }

    // crypto_exfil finalize (same-file compound): secret harvest + encryption (RSA/AES) +
    // network write, to a destination that is NOT entirely first-party/trusted. Mirror of the
    // JS handle-post-walk compound; emits the SAME 'crypto_exfil' type (MUADDIB-COMPOUND-019),
    // inheriting its rule/playbook/HIGH_CONFIDENCE_MALICE plumbing. destAllBenign reuses the
    // shared host-reputation engine on the .py source (suppresses SDKs posting to their own API).
    if (ctx.hasCryptoEncryptPy && ctx.hasNetworkWritePy && ctx.hasSensitiveHarvestPy &&
        !networkDestinationsAllBenign(source)) {
      threats.push({
        type: 'crypto_exfil',
        severity: 'CRITICAL',
        message: `${ctx.relFile}: hybrid-crypto exfiltration (PyPI) — secret harvesting (env var / credential file) + encryption (RSA/AES via pycryptodome/cryptography/rsa/nacl) + network write in the same file, to a non-first-party destination. Stolen secrets are encrypted before exfil to evade DLP/taint inspection (litellm/Hades pattern).`,
        file: ctx.relFile
      });
    }
  }

  return threats;
}

/** The parser, or null before initPythonParser() has succeeded. */
const getPythonParser = () => parserInstance;

module.exports = {
  initPythonParser,
  getPythonParser,
  scanPythonAST,
  // Exposed for tests + audit hook.
  _internal: {
    WASM_PATH,
    _resetForTests() {
      parserInstance = null;
      initPromise = null;
      initError = null;
    }
  }
};
