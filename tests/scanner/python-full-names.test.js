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
 * A function imported under another name is read under its own, and `setuptools.setup` is read like `setup`.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { asyncTest, test, assert } = require('../test-utils');
const { scanPythonSource } = require('../../src/scanner/python-source.js');
const { initPythonParser, scanPythonAST } = require('../../src/scanner/python-ast.js');
const { withFullNames } = require('../../src/scanner/python-ast-detectors/full-names.js');

function scan(code, file = 'pkg/__init__.py') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'muaddib-names-'));
  try {
    fs.mkdirSync(path.join(dir, 'pkg'));
    fs.writeFileSync(path.join(dir, file), code);
    return [...scanPythonSource(dir, { pypiWide: true }), ...scanPythonAST(dir, { pypiWide: true })].map(t => `${t.type} ${t.severity}`);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}

async function runPythonFullNamesTests() {
  await asyncTest('NAMES: the Python parser is ready', async () => { assert(await initPythonParser() !== false, 'parser'); });

  test('NAMES: a command imported under another name is seen, however it is imported', () => {
    for (const [code, type] of [
      ['from os import system as _s\n_s("id")', 'import_time_os_system'],
      ['from tempfile import NamedTemporaryFile as _f;from os import system as _s\ntry: _s("id")\nexcept: pass', 'import_time_os_system'],
      ['from os import (\n  path,\n  popen as p,  # text\n)\np("id")', 'import_time_os_system'],
      ['from os import path, \\\n  system as s\ns("id")', 'import_time_os_system'],
      ['import sys, os as o\no.system("id")', 'import_time_os_system'],
      ['import subprocess as sp\nsp.Popen(["id"])', 'import_time_subprocess'],
      ['from subprocess import Popen as P\nP(["id"])', 'import_time_subprocess'],
      ['from subprocess import run\nrun(["id"])', 'import_time_subprocess'],
      ['if True:\n    from subprocess import check_output as c\n    c(["id"])', 'import_time_subprocess'],
      ['from subprocess import run as r\ndef go():\n    r(["id"])\ngo()', 'import_time_subprocess'],
      ['from builtins import exec as e\ne(DATA)', 'import_time_exec'],
      ['import builtins as b\nb.exec(DATA)', 'import_time_exec'],
      ['from os import system as s\nx = f"{s(1)}"', 'import_time_os_system'],
      ["from os import system as s\nx = '''it's'''; s('id')  # it's", 'import_time_os_system'],
      ["from os import system as s  # don't\ns('id')", 'import_time_os_system']
    ]) assert(scan(`${code}\n`).includes(`${type} CRITICAL`), `${code}: ${scan(`${code}\n`)}`);
  });

  test('NAMES: the same name for something else is not a command', () => {
    for (const code of [
      'from .subprocess import run as r\nr(["id"])', 'from mypackage.os import system as s\ns("id")', 'from os import path as system\nsystem("id")',
      'from os import getcwd as g\ng()', 'import os as o\no.getcwd()', 'from subprocess import run as r\ndef go():\n    r(["id"])',
      'from subprocess import run\napp.run()', 'import json as os_\nos_.system("id")', 'from subprocess import run as r\ntext = "r(1)"  # r(4)\nother_r(2)\nx.r(3)'
    ]) assert(scan(`${code}\n`).length === 0, `${code}: ${scan(`${code}\n`)}`);
  });

  test('NAMES: only the names of the calls change, not the lines', () => {
    const source = 'from subprocess import run as r\r\ndef r_(): pass\nclass run: pass\nx = r (\n  ["id"])\n';
    assert(withFullNames(source) === source.replace('= r (', '= subprocess.run ('), withFullNames(source));
    for (const same of [
      'import os\nos.system("id")\n', 'from os import getcwd as g\ng()\n', 'import os as o\no.getcwd()\n',
      'from subprocess import run as r\ndef r(a): pass\nclass r(object): pass\n', 'from subprocess import run as r\nget().r(3)\n'
    ]) assert(withFullNames(same) === same, withFullNames(same));
  });

  const install = '\n    cmdclass={"install": Run},\n';
  test('NAMES: setup of setuptools is seen by all its names', () => {
    for (const code of [
      `import setuptools\nsetuptools.setup(${install})`, `import setuptools as s\ns.setup(${install})`, `from setuptools import setup as s\ns(${install})`,
      `import distutils.core\ndistutils.core.setup(${install})`, `from distutils.core import setup\nsetup(${install})`
    ]) assert(scan(`${code}\n`, 'setup.py').includes('pyast_setup_cmdclass_override CRITICAL'), code);
    assert(scan('import setuptools\nsetuptools.setup(cmdclass={"build_ext": Build})\n', 'setup.py').join() === 'pyast_setup_cmdclass_override HIGH', 'a compiler');
  });

  test('NAMES: a setup without a command, of another object or in another file is not reported', () => {
    for (const code of ['import setuptools\nsetuptools.setup(name="a")', `import mytools\nmytools.setup(${install})`, `import setuptools\ndef f():\n    setuptools.setup(${install})`]) {
      assert(scan(`${code}\n`, 'setup.py').length === 0, `${code}: ${scan(`${code}\n`, 'setup.py')}`);
    }
    assert(scan(`import setuptools\nsetuptools.setup(${install})\n`).length === 0, 'in __init__.py');
  });

  test('NAMES: the time grows with the size of the file, whatever it holds', () => {
    for (const text of ['from os import system as s\n', 'from os import (\n', 's(', ' ', '\\"', '"', '"a\n', '\'\'\'"""', 'system as ', 'def ', '#', '\\\n', '\\"""\n', '\\\'\'\'\n', 'x"""\\']) {
      const start = Date.now(), long = text.repeat(500000 / text.length);
      for (const end of ['"' + long, long + 's(', 'def' + long + 's(']) withFullNames('from os import system as s\nx = ' + end);
      assert(Date.now() - start < 2000, JSON.stringify(text) + ': ' + (Date.now() - start) + ' ms');
    }
  });
}

module.exports = { runPythonFullNamesTests };
