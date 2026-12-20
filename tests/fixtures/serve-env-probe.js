'use strict';
// Probe for tests/unit/install-serve.test.js. Runs `muaddib serve` in this process, asks its five
// routes, and prints, as one JSON line:
//   reads:  every MUADDIB_* name read from process.env, with the phases it was read in
//           (load: requiring the server; request: answering the routes);
//   opened: the paths the routes opened while answering;
//   codes:  the HTTP status of each route.
// Usage: node serve-env-probe.js <checkout> <port>
const fs = require('fs');
const http = require('http');
const [repo, port] = process.argv.slice(2);

let phase = 'load';
const reads = {};
const real = process.env;
const note = (k) => {
  if (typeof k === 'string' && k.startsWith('MUADDIB_')) (reads[k] = reads[k] || new Set()).add(phase);
};
process.env = new Proxy(real, {
  get(t, k) { note(k); return Reflect.get(t, k); },
  has(t, k) { note(k); return Reflect.has(t, k); }
});
const opened = new Set();
for (const fn of ['readFileSync', 'existsSync', 'statSync', 'lstatSync', 'openSync', 'readdirSync', 'accessSync', 'createReadStream']) {
  const orig = fs[fn];
  fs[fn] = function (p, ...rest) {
    if (phase === 'request' && (typeof p === 'string' || p instanceof URL)) opened.add(String(p));
    return orig.call(this, p, ...rest);
  };
}

process.chdir(repo);
const { startServer } = require(repo + '/src/serve.js');
const server = startServer({ port: Number(port) });
const get = (p) => new Promise((resolve) => {
  http.get(`http://127.0.0.1:${port}${p}`, (res) => { res.resume(); res.on('end', () => resolve(res.statusCode)); })
    .on('error', (e) => resolve(e.code || 'error'));
});
server.on('listening', async () => {
  phase = 'request';
  const codes = {};
  for (const p of ['/health', '/feed?limit=1', '/monitor/daily', '/monitor/window?range=7d', '/monitor/stats']) codes[p] = await get(p);
  phase = 'done';
  const out = { reads: Object.fromEntries(Object.entries(reads).map(([k, v]) => [k, [...v]])), opened: [...opened], codes };
  process.stdout.write('PROBE ' + JSON.stringify(out) + '\n');
  server.close();
  process.exit(0);
});
