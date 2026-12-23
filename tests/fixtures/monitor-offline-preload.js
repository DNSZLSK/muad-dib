'use strict';

// Preload for a real monitor without any outside request: every host name keeps its name but
// leads to a closed local port. The monitor is asked to stop after its first poll.
const http = require('http');
const https = require('https');

const send = (url, options, onResponse) => {
  if (typeof url !== 'string' && !(url instanceof URL)) return send(`https://${url.hostname || url.host}${url.path || '/'}`, url, options);
  if (typeof options === 'function') return send(url, {}, options);
  const u = new URL(url);
  return http.request({ method: (options && options.method) || 'GET', agent: false, host: u.hostname, path: u.pathname + u.search, port: 1,
    lookup: (h, o, cb) => (o.all ? cb(null, [{ address: '127.0.0.1', family: 4 }]) : cb(null, '127.0.0.1', 4)) }, onResponse);
};
https.request = send;
https.get = (...args) => { const q = send(...args); q.end(); return q; };
globalThis.fetch = async () => { throw new Error('offline'); };

const log = console.log;
console.log = (...args) => {
  log(...args);
  if (String(args[0]).includes('Initial poll complete')) setTimeout(() => process.emit('SIGTERM'), 100);
};
