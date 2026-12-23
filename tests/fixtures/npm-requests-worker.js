'use strict';

// The real scan worker, with its registry requests answered by a local server
// (port in NPM_REQUESTS_TEST_PORT). The host name of the request is unchanged.
const http = require('http');
const https = require('https');

https.get = (url, options, onResponse) => {
  const u = new URL(url);
  return http.get({ ...options, host: u.hostname, path: u.pathname + u.search, port: process.env.NPM_REQUESTS_TEST_PORT, agent: false,
    lookup: (h, o, cb) => (o.all ? cb(null, [{ address: '127.0.0.1', family: 4 }]) : cb(null, '127.0.0.1', 4)) }, onResponse);
};

globalThis.fetch = async () => { throw new Error('offline'); };

require('../../src/pipeline/scan-worker.js');
