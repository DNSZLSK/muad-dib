'use strict';

// Answers registry requests from a recording and refuses every other request, so a rule that
// reads the registry is replayed without network. Dates move with the clock: a dependency that
// was two days old when the package was flagged is two days old in the replay.
// recording: { date, responses: { url: { status, body } }, meta }  (meta: npm-registry.js fields)

const http = require('http');
const https = require('https');
const { Readable } = require('stream');

const ISO = /^\d{4}-\d\d-\d\d(T[\d:.]+Z?)?$/;

function shift(value, delta) {
  if (typeof value === 'string') return ISO.test(value) ? new Date(Date.parse(value) + delta).toISOString() : value;
  if (Array.isArray(value)) return value.map(v => shift(v, delta));
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, shift(v, delta)]));
  return value;
}

const keyOf = url => decodeURIComponent(String(url));

function urlOf(target) {
  if (typeof target === 'string' || target instanceof URL) return String(target);
  return (target.protocol || 'https:') + '//' + (target.hostname || target.host) + (target.path || '/');
}

function install(recording, now = Date.now()) {
  const delta = recording ? now - Date.parse(recording.date) : 0;
  const answers = new Map(Object.entries(recording?.responses || {}).map(([u, r]) => [keyOf(u), r]));
  const saved = { fetch: globalThis.fetch, get: https.get, request: https.request, httpGet: http.get, httpRequest: http.request };
  const missing = [];

  function answer(url) {
    const r = answers.get(keyOf(url));
    if (r) return { status: r.status, body: JSON.stringify(shift(r.body ?? null, delta)) };
    if (!missing.includes(url)) missing.push(url);
    return null;
  }

  function request(target, options, callback) {
    const cb = typeof options === 'function' ? options : callback;
    const { EventEmitter } = require('events');
    const req = new EventEmitter();
    let started = false;
    req.setTimeout = () => req;
    req.write = () => true;
    req.destroy = () => req;
    req.end = () => {
      if (started) return req;
      started = true;
      setImmediate(() => {
        const a = answer(urlOf(target));
        if (!a) return req.emit('error', new Error('registry data not recorded'));
        const res = Readable.from([Buffer.from(a.body)]);
        res.statusCode = a.status;
        res.headers = {};
        if (cb) cb(res);
        req.emit('response', res);
      });
      return req;
    };
    return req;
  }

  const get = (...args) => request(...args).end();
  globalThis.fetch = async target => {
    const a = answer(typeof target === 'object' && 'url' in target ? target.url : String(target));
    if (!a) throw new Error('registry data not recorded');
    return new Response(a.body, { status: a.status });
  };
  Object.assign(https, { get, request });
  Object.assign(http, { get, request });
  // A field the recording does not have is reported like an unrecorded request.
  const meta = recording?.meta ? new Proxy(shift(recording.meta, delta), { get(target, key) {
    if (typeof key === 'string' && !(key in target)) {
      const field = 'metadata field ' + key;
      if (!missing.includes(field)) missing.push(field);
    }
    return target[key];
  } }) : null;
  return {
    missing,
    meta,
    restore() {
      globalThis.fetch = saved.fetch;
      Object.assign(https, { get: saved.get, request: saved.request });
      Object.assign(http, { get: saved.httpGet, request: saved.httpRequest });
    }
  };
}

module.exports = { install };
