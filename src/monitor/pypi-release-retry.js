'use strict';

/**
 * PyPI announces a release in its changelog a few seconds before the project page served by
 * its CDN lists it. Such a task is set aside: its scan slot is released at once, and it goes
 * back to the head of the queue after a growing delay, a bounded number of times. It stays
 * in the reader journal (not acknowledged) or in the saved queue (snapshotItems) meanwhile.
 */

const DELAYS_MS = [5000, 15000];
const MAX_SET_ASIDE = 1000;

const _deps = { schedule: (fn, ms) => { setTimeout(fn, ms).unref(); } };
const _aside = new Map(); // item -> its queue

/** @returns {boolean} false when the retries are used up or too many tasks are set aside */
function setAside(scanQueue, item) {
  const attempt = item._pypiRetries || 0;
  if (!item.version || attempt >= DELAYS_MS.length || _aside.size >= MAX_SET_ASIDE) return false;
  item._pypiRetries = attempt + 1;
  _aside.set(item, scanQueue);
  console.log(`[MONITOR] PYPI RETRY: ${item.name}@${item.version} not served yet, pass ${attempt + 2} in ${DELAYS_MS[attempt] / 1000}s`);
  _deps.schedule(() => {
    _aside.delete(item);
    scanQueue.unshift(item);
  }, DELAYS_MS[attempt]);
  return true;
}

const isSetAside = item => _aside.has(item);
const setAsideItems = scanQueue => [..._aside].filter(([, queue]) => queue === scanQueue).map(([item]) => item);

module.exports = { setAside, isSetAside, setAsideItems, DELAYS_MS, MAX_SET_ASIDE, _deps };
