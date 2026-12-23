'use strict';

// Corpus index (corpus.json, kept outside the repository): one entry per exact version named by a
// public advisory and archived here. `ids` are its advisories. An entry leaves the comparison only
// when every advisory is withdrawn; it is never deleted.

const FEED = 'https://osv-vulnerabilities.storage.googleapis.com/npm/';

/** name@version keys named one by one by an advisory ("every version" is not a confirmation). */
function versionsOf(advisory) {
  return (advisory.affected || []).filter(a => a.package?.ecosystem === 'npm')
    .flatMap(a => (a.versions || []).map(v => a.package.name + '@' + v));
}

function merge(entries, found, withdrawnIds) {
  const out = new Map(entries.map(e => [e.k, { ...e, ids: [...(e.ids || [])] }]));
  for (const { k, id, ...more } of found) {
    const e = out.get(k) || { k, ids: [], ...more };
    if (!e.ids.includes(id)) e.ids.push(id);
    out.set(k, e);
  }
  const gone = new Set(withdrawnIds);
  const back = new Set(found.map(f => f.id));
  for (const e of out.values()) {
    e.withdrawnIds = [...new Set([...(e.withdrawnIds || []).filter(id => !back.has(id)), ...e.ids.filter(id => gone.has(id))])];
    e.withdrawn = e.ids.length > 0 && e.ids.every(id => e.withdrawnIds.includes(id));
  }
  return [...out.values()];
}

async function get(url) {
  const r = await fetch(url, { signal: AbortSignal.timeout(60000) });
  if (!r.ok) throw new Error('HTTP ' + r.status + ' ' + url);
  return r.text();
}

/** Malware advisories changed after `since`, oldest first: { advisories, until }. */
async function readFeed(since, max = 5000) {
  const lines = (await get(FEED + 'modified_id.csv')).split('\n').map(l => l.trim().split(','))
    .filter(([date, id]) => id && /^MAL-[\w-]+$/.test(id) && date > since).reverse().slice(0, max);
  const advisories = [];
  let i = 0;
  await Promise.all(Array.from({ length: 16 }, async () => {
    while (i < lines.length) advisories.push(JSON.parse(await get(FEED + lines[i++][1] + '.json')));
  }));
  return { advisories, until: lines.length ? lines[lines.length - 1][0] : since };
}

module.exports = { versionsOf, merge, readFeed };
