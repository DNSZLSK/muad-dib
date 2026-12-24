'use strict';
require('../isolate');
const test = require('node:test');
const assert = require('node:assert/strict');
const client = require('../../src/sandbox/launcher');
const { runSandbox } = require('../../src/sandbox');
const header = { v: 1, runId: 'a'.repeat(32), status: 'completed', exitCode: 0,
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
  for (const patch of [{v:2},{stdout:4},{stderr:0},{status:'busy'},{runId:'../host'},{tokens:null},{exitCode:null}]) {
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

test('one framed request per run, without session or Docker options', async t => {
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
      mode:'permissive', timeoutMs:90000, offsetHours, profile:'ordinary'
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

// The launcher refuses a name or version outside its own rules (SPEC): a name npm accepts and
// the monitor lets through, such as one starting with "-", gets no run. Never a clean result.
test('a request the launcher refuses (SPEC) stays INCONCLUSIVE', async t => {
  const r = await runWith(t, s => { s.push(wire({ v: 1, status: 'refused', reason: 'SPEC' }, '')); s.push(null); });
  assert.equal(r.score, -1);
  assert.equal(r.severity, 'INCONCLUSIVE');
  assert.equal(r.inconclusive, true);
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

// The monitor runs as many sandboxes as the launcher has slots, and a slot is released just
// after its client closed: the next run can arrive first. A busy answer is retried for a
// bounded time, it is not the result of the run.
function scripted(t, answers) {
  const net = require('node:net');
  const { Duplex } = require('node:stream');
  const sent = [];
  t.mock.method(net, 'createConnection', () => new Duplex({
    read() {},
    write(b, enc, cb) {
      sent.push(JSON.parse(b.subarray(4)));
      const h = answers[Math.min(sent.length, answers.length) - 1];
      if (h === 'report') {
        const report = '---MUADDIB-REPORT-START---\n' + JSON.stringify({ package: 'fixture', network: {}, processes: { spawned: [] }, exit_code: 0 });
        this.push(wire({ ...header, stdout: Buffer.byteLength(report), stderr: 0 }, report));
      } else { this.push(wire(h, '')); this.push(null); }
      cb();
    }
  }));
  return sent;
}
async function launched(opts = {}) {
  const proc = client.launch({ packageName: 'fixture', version: '1.0.0', mode: 'permissive', runTimeout: 90000, timeOffset: 0, canaryTokens: {}, ...opts });
  if (opts.abortAfter) setTimeout(() => proc.kill(), opts.abortAfter);
  return new Promise(resolve => { proc.on('close', code => resolve({ code })); proc.on('error', e => resolve({ error: e.message })); });
}
const busy = { ...incomplete('CAPACITY'), status: 'busy' };

test('a busy launcher is retried with the same request, then the run completes', async t => {
  const sent = scripted(t, [busy, busy, 'report']);
  assert.deepEqual(await launched(), { code: 0 });
  assert.equal(sent.length, 3);
  assert.deepEqual(sent[2], sent[0]);
});

test('a launcher that stays busy fails after a bounded wait', async t => {
  const sent = scripted(t, [busy]);
  const start = Date.now();
  assert.deepEqual(await launched({ busyWait: 300 }), { error: 'launcher CAPACITY' });
  assert.ok(Date.now() - start < 2000 && sent.length > 1 && sent.length < 10, 'attempts ' + sent.length);
});

test('the retry delay grows: a long busy period does not flood the launcher journal', async t => {
  const sent = scripted(t, [busy]);
  await launched({ busyWait: 3000 });
  assert.ok(sent.length >= 4 && sent.length <= 7, 'attempts ' + sent.length);
});

test('another refusal is not retried, and an abort ends the wait', async t => {
  const sent = scripted(t, [incomplete('ENGINE')]);
  assert.deepEqual(await launched(), { error: 'launcher ENGINE' });
  assert.equal(sent.length, 1);
  t.mock.restoreAll();
  scripted(t, [busy]);
  const start = Date.now();
  assert.deepEqual(await launched({ abortAfter: 250 }), { error: 'DISCONNECT' });
  assert.ok(Date.now() - start < 1500);
});

test('the request names its profile: ordinary by default, escalation when asked', async t => {
  const sent = scripted(t, ['report', 'report']);
  assert.deepEqual(await launched(), { code: 0 });
  assert.deepEqual(await launched({ profile: 'escalation' }), { code: 0 });
  assert.equal(sent[0].profile, 'ordinary');
  assert.equal(sent[1].profile, 'escalation');
  assert.ok(!('memory' in sent[1]) && !('installSize' in sent[1]), 'no numeric limit in the request');
});

test('an unknown profile is never sent', async t => {
  const sent = scripted(t, ['report']);
  assert.deepEqual(await launched({ profile: 'big' }), { error: 'PROFILE' });
  assert.equal(sent.length, 0);
});

test('a refusal for pending clients or for the slice is retried like a busy slot', async t => {
  const sent = scripted(t, [{ ...incomplete('CLIENTS'), status: 'busy' }, { ...incomplete('ENVELOPE_BUSY'), status: 'busy' }, 'report']);
  assert.deepEqual(await launched({ profile: 'escalation', envelopeRetry: 50 }), { code: 0 });
  assert.equal(sent.length, 3);
});

// The slice use moves with the other sandboxes: a refusal for a full slice is retried after a
// few seconds, not within milliseconds, in the same bounded wait.
test('a refusal for the slice is retried after a pause of seconds, in the same bounded wait', async t => {
  const envelopeBusy = { ...incomplete('ENVELOPE_BUSY'), status: 'busy' };
  const sent = scripted(t, [envelopeBusy, envelopeBusy, 'report']);
  const start = Date.now();
  assert.deepEqual(await launched({ profile: 'escalation', envelopeRetry: 400 }), { code: 0 });
  assert.equal(sent.length, 3);
  assert.ok(Date.now() - start >= 800, 'retried after ' + (Date.now() - start) + ' ms');
  assert.ok(client.ENVELOPE_RETRY_MS >= 2000 && client.ENVELOPE_RETRY_MS < client.BUSY_WAIT_MS, String(client.ENVELOPE_RETRY_MS));
  t.mock.restoreAll();
  scripted(t, [envelopeBusy]);
  const t0 = Date.now();
  // The last pause stops at the end of the wait: the busy wait stays a bound.
  assert.deepEqual(await launched({ profile: 'escalation', envelopeRetry: 900, busyWait: 1000 }), { error: 'launcher ENVELOPE_BUSY' });
  assert.ok(Date.now() - t0 < 1500, 'bounded: ' + (Date.now() - t0) + ' ms');
});

// Still busy after the bounded wait (a quarantined slot, for instance): the run never took
// place. runSandbox says so instead of returning a neutral result, so the caller requeues.
async function runsWith(t, outcomes) {
  const { EventEmitter } = require('node:events');
  const original = process.env.MUADDIB_LAUNCHER;
  let i = 0;
  t.mock.restoreAll(); // a mock of a mock is not fully restored
  t.mock.method(client, 'launch', () => {
    const proc = Object.assign(new EventEmitter(), { stdout: new EventEmitter(), stderr: new EventEmitter(), kill() {} });
    const message = outcomes[i++];
    setImmediate(() => proc.emit('error', new Error(message)));
    return proc;
  });
  process.env.MUADDIB_LAUNCHER = '1';
  try { return await runSandbox('fixture', { version: '1.0.0' }); } finally {
    if (original === undefined) delete process.env.MUADDIB_LAUNCHER;
    else process.env.MUADDIB_LAUNCHER = original;
  }
}
test('a launcher still busy rejects with LAUNCHER_BUSY, whatever the run', async t => {
  await assert.rejects(runsWith(t, ['launcher CAPACITY']), { code: 'LAUNCHER_BUSY' });
  await assert.rejects(runsWith(t, ['launcher ENGINE', 'launcher CAPACITY']), { code: 'LAUNCHER_BUSY' });
  await assert.rejects(runsWith(t, ['launcher CLIENTS']), { code: 'LAUNCHER_BUSY' });
  await assert.rejects(runsWith(t, ['launcher ENVELOPE_BUSY']), { code: 'LAUNCHER_BUSY' });
});
test('a finding already obtained is kept when a later run is busy', async t => {
  const r = await runsWith(t, ['launcher OUTPUT_LIMIT', 'launcher CAPACITY', 'launcher CAPACITY']);
  assert.ok(r.score >= 20 && r.findings.some(f => f.type === 'output_limit'), JSON.stringify(r));
});

// Each run stands alone: the runs at +72 h and +168 h do not depend on the first one.
test('the later runs take place after a first run without a result', async t => {
  const original = process.env.MUADDIB_LAUNCHER;
  const sent = scripted(t, [{ ...incomplete('DEADLINE'), status: 'timeout' }, 'report', 'report']);
  process.env.MUADDIB_LAUNCHER = '1';
  try {
    const r = await runSandbox('fixture', { version: '1.0.0' });
    assert.deepEqual(sent.map(x => x.offsetHours), [0, 72, 168]);
    assert.ok(sent.every(x => !('session' in x)));
    assert.equal(r.all_runs.length, 3);
    assert.ok(!r.all_runs.slice(1).some(x => /launcher/i.test(x.reason || '')), JSON.stringify(r.all_runs));
  } finally {
    if (original === undefined) delete process.env.MUADDIB_LAUNCHER;
    else process.env.MUADDIB_LAUNCHER = original;
  }
});

test('a leak is matched against the canaries of its own run', async t => {
  const net = require('node:net');
  const { Duplex } = require('node:stream');
  const original = process.env.MUADDIB_LAUNCHER;
  let n = 0;
  const stolen = [];
  t.mock.method(net, 'createConnection', () => new Duplex({
    read() {},
    write(b, enc, cb) {
      const tokens = require('../../src/integrations/canary-tokens').generateCanaryTokens().tokens;
      const leak = ++n === 2;
      if (leak) stolen.push(tokens.NPM_TOKEN);
      const report = '---MUADDIB-REPORT-START---\n' + JSON.stringify({ package: 'fixture', exit_code: 0, processes: { spawned: [] },
        network: { http_bodies: leak ? ['x=' + tokens.NPM_TOKEN] : [] } });
      this.push(wire({ ...header, tokens, stdout: Buffer.byteLength(report), stderr: 0 }, report));
      cb();
    }
  }));
  process.env.MUADDIB_LAUNCHER = '1';
  try {
    const r = await runSandbox('fixture', { version: '1.0.0' });
    assert.ok(r.findings.some(f => f.type === 'canary_exfiltration' && f.evidence === stolen[0]), JSON.stringify(r.findings));
  } finally {
    if (original === undefined) delete process.env.MUADDIB_LAUNCHER;
    else process.env.MUADDIB_LAUNCHER = original;
  }
});
