'use strict';

// Verdict of the detection guard: rows of the reference code against rows of the changed code.
// A row is { k, score, suspect, tier, types, missing?, error? }.

const ALERT_SCORE = 20;   // same threshold as the ADR (CLAUDE.md)
const LARGE_DROP = 20;
const REGISTRY_RULE = /^(trusted_|temporal_|publish_|maintainer_|unclaimed_|compromised_email|release_zero)/;

/** True when a changed file belongs to the guard itself. */
function changesGuard(files) {
  return files.some(f => f.startsWith('scripts/detection-guard/') || f === '.github/workflows/detection-guard.yml');
}

/** True when a changed file can change a score (code, entry point, dependencies) or the guard. */
function needsGuard(files) {
  return changesGuard(files) || files.some(f => /^(src|bin)\//.test(f) || f === 'package.json' || f === 'package-lock.json');
}

const scanned = r => !!r && !r.error && typeof r.score === 'number';
const detected = r => scanned(r) && (r.suspect || r.score >= ALERT_SCORE);

function reasonOf(item, row) {
  const gone = (item.rules || []).filter(t => !(row.types || []).includes(t));
  if (!item.registry && gone.some(t => REGISTRY_RULE.test(t))) return 'relied on registry data that was not recorded: ' + gone.filter(t => REGISTRY_RULE.test(t)).join(', ');
  if (gone.some(t => /known_malicious|ioc/.test(t))) return 'was flagged by the IOC database, which the guard leaves out';
  if (gone.length) return 'rules that no longer fire: ' + gone.join(', ');
  return 'too weak: ' + ((row.types || []).join(', ') || 'no finding');
}

/** `known`: versions protected at some point in the past (a loss accepted earlier stays visible). */
function compare({ items, base, head, known = [] }) {
  const B = new Map(base.map(r => [r.k, r]));
  const H = new Map(head.map(r => [r.k, r]));
  const out = { total: items.length, protected: 0, lost: [], drops: [], unscanned: [], missing: [], missingBefore: [], unprotected: [], lostBefore: [], supposed: [] };
  const past = new Set(known);
  for (const item of items) {
    const { k } = item;
    const b = B.get(k), h = H.get(k);
    if (!scanned(b) || !scanned(h)) {
      out.unscanned.push({ k, side: scanned(b) ? 'change' : 'reference', error: (scanned(b) ? h : b)?.error || 'no result' });
      continue;
    }
    // Without an answer on both sides the comparison stays like for like; a new request cannot be judged.
    const added = (h.missing || []).filter(u => !b.missing?.includes(u));
    if (added.length) out.missing.push({ k, urls: added });
    else if (h.missing?.length) out.missingBefore.push({ k, urls: h.missing });
    if (!detected(b)) {
      if (past.has(k) && !detected(h)) out.lostBefore.push(k);
      if (!detected(h)) out.unprotected.push({ k, score: b.score, reason: reasonOf(item, b) });
      continue;
    }
    out.protected++;
    if (item.supposed?.length) out.supposed.push({ k, dependencies: item.supposed });
    const move = { k, before: b.score, after: h.score, suspect: h.suspect };
    if ((b.suspect && !h.suspect) || (b.score >= ALERT_SCORE && h.score < ALERT_SCORE)) out.lost.push(move);
    else if (b.score - h.score >= LARGE_DROP) out.drops.push(move);
  }
  return out;
}

/**
 * GitHub commit status. Anything the guard could not check is a failure, never a pass.
 * r.canary, only when the guard itself changed: losses it finds in a known regression.
 */
function statusOf(r) {
  const bad = [];
  if (r.lost.length) bad.push(r.lost.length + ' lost');
  if (r.unscanned.length) bad.push(r.unscanned.length + ' not scanned');
  if (r.missing.length) bad.push(r.missing.length + ' without recorded registry data');
  if (r.canary !== undefined) {
    if (!r.canary) bad.push('the guard misses a known regression');
    if (r.lostBefore.length) bad.push(r.lostBefore.length + ' no longer protected by the guard');
  }
  if (!r.protected) bad.push('no protected version');
  return bad.length ? { state: 'failure', description: bad.join(', ') }
    : { state: 'success', description: r.protected + ' known malicious versions still detected' };
}

// CI: git diff --name-only --no-renames A B | node compare.js   -> needed=true|false
if (require.main === module) {
  const files = require('fs').readFileSync(0, 'utf8').split('\n').filter(Boolean);
  console.log('needed=' + needsGuard(files));
}

module.exports = { needsGuard, changesGuard, compare, statusOf, detected, ALERT_SCORE, LARGE_DROP };
