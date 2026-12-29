'use strict';
// Stub scan worker for tests/integration/pypi-wide.test.js. MUADDIB_TEST_WIDE: { package: { first, second } }, each a
// result, or the name of a failure. Like scan-worker.js, it waits for the second pass only when it is told to.
const fs = require('fs');
const { parentPort, workerData, threadId } = require('worker_threads');

const { name } = workerData.scanContext, plan = JSON.parse(process.env.MUADDIB_TEST_WIDE)[name];

function play(pass, dir, type) {
  const what = plan[pass];
  fs.appendFileSync(process.env.MUADDIB_TEST_CALLS, `${name} ${pass} ${fs.readdirSync(dir).sort().join('+')} ${threadId}\n`);
  if (what === 'hang') setInterval(() => {}, 1000);
  else if (what === 'busy') for (;;);
  else if (what === 'exit') process.exit(1);
  else if (what === 'leave') process.exit(0);
  else if (what === 'throw') throw new Error('simulated failure');
  else if (what === 'memory') parentPort.postMessage({ type: 'error', message: 'WORKER_HEAP_WATERMARK: simulated' });
  else parentPort.postMessage({ type, data: what === 'nothing' ? null : what });
}

play('first', workerData.extractedDir, 'result');
if (workerData.keep) {
  parentPort.once('message', order => {
    if (order.type === 'again') play('second', order.dir, 'again');
    else fs.appendFileSync(process.env.MUADDIB_TEST_CALLS, `${name} ${order.type} - ${threadId}\n`);
  });
}
