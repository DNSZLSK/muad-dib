'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const client = require('../../src/sandbox/launcher');
const { runSandbox } = require('../../src/sandbox');
const header = { v: 1, runId: 'a'.repeat(32), session: 'b'.repeat(32), status: 'completed', exitCode: 0,
  tokens: require('../../src/integrations/canary-tokens').generateCanaryTokens().tokens, stdout: 3, stderr: 1 };
function wire(h, data = 'abcd') {
  const b = Buffer.from(JSON.stringify(h));
  const size = Buffer.alloc(4);
  size.writeUInt32BE(b.length);
  return Buffer.concat([size, b, Buffer.from(data)]);
}
test('opaque bytes and exact boundaries', () => {
  for (const exitCode of [1, 42, 125, 126, 127, 137, 255]) {
    assert.equal(client.unpack(wire({...header, exitCode})).exitCode, exitCode);
  }
  for (const exitCode of [-1, 256, '42', 1.5]) {
    assert.throws(() => client.unpack(wire({...header, exitCode})));
  }
  const r = client.unpack(wire(header));
  assert.equal(r.stdout.toString(), 'abc');
  assert.equal(r.stderr.toString(), 'd');
  for (const patch of [{v:2},{stdout:4},{stderr:0},{status:'busy'},{runId:'../host'},{tokens:null},{session:null},{exitCode:null}]) {
    assert.throws(() => client.unpack(wire({...header,...patch})));
  }
  assert.throws(() => client.unpack(wire({...header,stdout:1048576}, 'a'.repeat(1048577))));
});
test('no Docker fallback on unavailable service', async t => {
  const net = require('node:net');
  const { PassThrough } = require('node:stream');
  const original = process.env.MUADDIB_LAUNCHER;
  const connect = t.mock.method(net, 'createConnection', () => {
    const stream = new PassThrough();
    process.nextTick(() => stream.destroy(new Error('unavailable')));
    return stream;
  });
  process.env.MUADDIB_LAUNCHER = '1';
  try {
    const result = await runSandbox('fixture', {version:'1.0.0',maxRuns:1});
    assert.equal(result.score, -1);
    assert.equal(connect.mock.callCount(), 1);
  } finally {
    if (original === undefined) delete process.env.MUADDIB_LAUNCHER;
    else process.env.MUADDIB_LAUNCHER = original;
  }
});

test('one framed request per run with the same session and no Docker options', async t => {
  const net = require('node:net');
  const { Duplex } = require('node:stream');
  const original = process.env.MUADDIB_LAUNCHER;
  const received = [];
  const report = '---MUADDIB-REPORT-START---\n' + JSON.stringify({
    package: 'fixture', network: {}, processes: {spawned: []}, exit_code: 1,
    tarball_fallback: {attempted: true, reason: 'E404'}
  });
  t.mock.method(net, 'createConnection', () => new Duplex({
    read() {},
    write(b, enc, cb) {
      assert.equal(b.readUInt32BE(), b.length - 4);
      received.push(JSON.parse(b.subarray(4)));
      const data = wire({...header, exitCode: 42, stdout: Buffer.byteLength(report), stderr: 0}, report);
      this.push(data.subarray(0, 3));
      this.push(data.subarray(3));
      this.push(null);
      cb();
    }
  }));
  process.env.MUADDIB_LAUNCHER = '1';
  try {
    const r = await runSandbox('fixture', {version:'1.0.0'});
    assert.equal(r.score, -1);
    assert.equal(r.all_runs.length, 3);
    for (const run of r.all_runs) assert.equal(run.tarball_fallback.reason, 'E404');
    assert.deepEqual(received, [0,72,168].map(offsetHours => ({
      v:1, op:'RunSandbox', package:'fixture', version:'1.0.0', tarballPath:null,
      session: offsetHours ? header.session : null, mode:'permissive', timeoutMs:90000, offsetHours
    })));
  } finally {
    if (original === undefined) delete process.env.MUADDIB_LAUNCHER;
    else process.env.MUADDIB_LAUNCHER = original;
  }
});

test('only an explicit value of 1 enables the launcher', () => {
  const original = process.env.MUADDIB_LAUNCHER;
  try {
    delete process.env.MUADDIB_LAUNCHER;
    assert.equal(client.enabled(), false);
    for (const value of ['', '0', 'true', 'yes', '01', '1']) {
      process.env.MUADDIB_LAUNCHER = value;
      assert.equal(client.enabled(), value === '1');
    }
  } finally {
    if (original === undefined) delete process.env.MUADDIB_LAUNCHER;
    else process.env.MUADDIB_LAUNCHER = original;
  }
});

test('without opt-in runSandbox probes Docker and never opens the launcher socket', async t => {
  const net = require('node:net');
  const cp = require('node:child_process');
  const original = process.env.MUADDIB_LAUNCHER;
  const file = require.resolve('../../src/sandbox/index.js');
  const previous = require.cache[file];
  const docker = t.mock.method(cp, 'execSync', () => { throw new Error('test probe'); });
  const socket = t.mock.method(net, 'createConnection', () => { throw new Error('unexpected connection'); });
  try {
    delete require.cache[file];
    delete process.env.MUADDIB_LAUNCHER;
    const direct = require(file);
    await direct.runSandbox('fixture', { version: '1.0.0', maxRuns: 1 });
    assert.deepEqual(docker.mock.calls.map(call => call.arguments[0]), ['docker info']);
    assert.equal(socket.mock.callCount(), 0);
  } finally {
    require.cache[file] = previous;
    if (original === undefined) delete process.env.MUADDIB_LAUNCHER;
    else process.env.MUADDIB_LAUNCHER = original;
  }
});

// A report is about 10 KB at most on real packages (66 measured, compact report, max 10 368
// bytes): output over the 1 MiB limit has no legitimate cause. It is a scored HIGH result
// that alerts on its own, never a neutral INCONCLUSIVE a package could use to hide.
async function runWith(t, respond) {
  const net = require('node:net');
  const { Duplex } = require('node:stream');
  const original = process.env.MUADDIB_LAUNCHER;
  t.mock.method(net, 'createConnection', () => new Duplex({
    read() {},
    write(b, enc, cb) { respond(this); cb(); }
  }));
  process.env.MUADDIB_LAUNCHER = '1';
  try {
    return await runSandbox('fixture', { version: '1.0.0', maxRuns: 1 });
  } finally {
    if (original === undefined) delete process.env.MUADDIB_LAUNCHER;
    else process.env.MUADDIB_LAUNCHER = original;
  }
}
const incomplete = reason => ({ ...header, status: 'incomplete', reason, exitCode: null, tokens: null, stdout: 0, stderr: 0 });

test('output over the launcher limit is a HIGH finding that alerts alone', async t => {
  const r = await runWith(t, s => { s.push(wire(incomplete('OUTPUT_LIMIT'), '')); s.push(null); });
  assert.ok(r.score >= 20, 'must reach the alert threshold alone, got ' + r.score);
  assert.equal(r.inconclusive, undefined);
  assert.ok(r.findings.some(f => f.type === 'output_limit' && f.severity === 'HIGH'), JSON.stringify(r.findings));
});

test('output over the client bound is the same HIGH finding', async t => {
  const r = await runWith(t, s => { s.push(Buffer.alloc(1024 * 1024 + 8192)); s.push(null); });
  assert.ok(r.score >= 20 && r.findings.some(f => f.type === 'output_limit'), JSON.stringify(r.findings));
});

test('another incomplete reason stays INCONCLUSIVE', async t => {
  const r = await runWith(t, s => { s.push(wire(incomplete('ENGINE'), '')); s.push(null); });
  assert.equal(r.score, -1);
  assert.ok(!r.findings.some(f => f.type === 'output_limit'));
});

test('a trace over the launcher bounds is a HIGH finding that alerts alone', async t => {
  const r = await runWith(t, s => { s.push(wire(incomplete('TRACE_LIMIT'), '')); s.push(null); });
  assert.ok(r.score >= 20, 'must reach the alert threshold alone, got ' + r.score);
  assert.equal(r.inconclusive, undefined);
  assert.ok(r.findings.some(f => f.type === 'trace_limit' && f.severity === 'HIGH'), JSON.stringify(r.findings));
});

test('a host-side trace failure stays INCONCLUSIVE', async t => {
  const r = await runWith(t, s => { s.push(wire(incomplete('TRACE'), '')); s.push(null); });
  assert.equal(r.score, -1);
  assert.ok(!r.findings.some(f => f.type === 'trace_limit'));
});

// A completed run keeps its slot (and its published trace) until the client closes: the client
// reads the framed response without waiting for the end of the stream, analyses the trace, and
// only then closes the connection.
test('a completed response is read without end of stream, and the connection closes after the run result', async t => {
  const net = require('node:net');
  const { Duplex } = require('node:stream');
  const original = process.env.MUADDIB_LAUNCHER;
  const events = [];
  const log = t.mock.method(console, 'log', (...a) => events.push(String(a[0])));
  t.mock.method(net, 'createConnection', () => new Duplex({
    read() {},
    write(b, enc, cb) {
      const report = '---MUADDIB-REPORT-START---\n' + JSON.stringify({ package: 'fixture', network: {}, processes: { spawned: [] }, exit_code: 0 });
      this.push(wire({ ...header, stdout: Buffer.byteLength(report), stderr: 0 }, report));
      cb();
    },
    destroy(err, cb) { events.push('closed'); cb(err); }
  }));
  process.env.MUADDIB_LAUNCHER = '1';
  try {
    const r = await Promise.race([
      runSandbox('fixture', { version: '1.0.0', maxRuns: 1 }),
      new Promise((_, reject) => setTimeout(() => reject(new Error('waited for the end of stream')), 5000))
    ]);
    assert.ok(r);
    const closed = events.indexOf('closed');
    const result = events.findIndex(e => /\[SANDBOX\] (Run result|INCONCLUSIVE run|Run output)/.test(e));
    assert.ok(closed > 0 && result >= 0 && result < closed, events.join(' | ').slice(0, 600));
  } finally {
    log.mock.restore();
    if (original === undefined) delete process.env.MUADDIB_LAUNCHER;
    else process.env.MUADDIB_LAUNCHER = original;
  }
});
