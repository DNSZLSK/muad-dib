'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const path = require('node:path');
const bin = path.resolve(__dirname, '../../bin/muaddib.js');

// Preload in a child so real readline, process.exit and SIGINT handling are exercised.
if (process.env.MENU_TEST_KEYS) {
  const keys = JSON.parse(process.env.MENU_TEST_KEYS);
  const input = new (require('node:stream').PassThrough)();
  Object.defineProperty(process, 'stdin', { value: input });
  input.isTTY = process.stdout.isTTY = true;
  require('node:https').get = () => { throw new Error('offline'); };
  const emit = data => { console.log('RESULT ' + JSON.stringify(data)); return 0; };
  require('../../src/index.js').run = (dir, opts) => emit([dir, opts.json, opts.paranoid]);
  require('../../src/daemon.js').startDaemon = opts => emit(opts);
  const proto = require('node:readline/promises').Interface.prototype;
  const question = proto.question;
  proto.question = function (...args) {
    const reply = question.apply(this, args);
    const key = keys.shift();
    setImmediate(() => key == null ? input.end() : input.write(key + (key === '\x03' ? '' : '\r')));
    return reply;
  };
}

function menu(keys, code) {
  const args = keys ? ['-r', __filename, bin] : [bin];
  const r = spawnSync(process.execPath, args, {
    env: { ...process.env, MENU_TEST_KEYS: keys ? JSON.stringify(keys) : '' },
    encoding: 'utf8', input: '1\n', timeout: 5000
  });
  assert.ifError(r.error);
  assert.equal(r.signal, null);
  assert.equal(r.status, code, r.stderr + r.stdout);
  return r;
}

function runMenuTests(test) {
  test('CLI: numbered quit', () => {
    const { stdout } = menu(['13'], 0);
    assert.match(stdout, /13\) Quit/);
    assert.match(stdout, /Bye!/);
  });
  test('CLI: invalid choices retry before scan', () => {
    const { stdout } = menu(['0', '14', '2x', '2', 'a b', '2'], 0);
    assert.equal(stdout.match(/Invalid choice/g)?.length, 3);
    assert.match(stdout, /RESULT \["a b",true,true\]/);
  });
  test('CLI: default action, path and format', () => {
    assert.match(menu(['', '', ''], 0).stdout, /RESULT \["\.",false,false\]/);
  });
  test('CLI: confirmation accepts no and defaults to no', () => {
    assert.match(menu(['6', 'n'], 0).stdout, /RESULT \{"webhook":null\}/);
    assert.match(menu(['6', ''], 0).stdout, /RESULT \{"webhook":null\}/);
  });
  test('CLI: confirmation retries then accepts yes', () => {
    const { stdout } = menu(['6', 'maybe', 'YES', 'https://example.org'], 0);
    assert.match(stdout, /Please answer/);
    assert.ok(stdout.includes('RESULT {"webhook":"https://example.org"}'));
  });
  test('CLI: Ctrl+C cancels with 130', () => {
    const { stdout } = menu(['1', '\x03'], 130);
    assert.match(stdout, /Cancelled/);
    assert.doesNotMatch(stdout, /RESULT/);
  });
  test('CLI: EOF during a prompt cancels the action', () => {
    const r = menu(['1'], 1);
    assert.match(r.stderr, /Input closed/);
    assert.doesNotMatch(r.stdout, /RESULT/);
  });
  test('CLI: redirected input shows usage and exits immediately', () => {
    const r = menu(null, 1);
    assert.match(r.stderr, /Usage: muaddib.*--help/);
    assert.equal(r.stdout, '');
  });
}

module.exports = { runMenuTests };
