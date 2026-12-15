'use strict';

const { createInterface } = require('node:readline/promises');

// Release the terminal before starting a scan, watcher or daemon.
async function ask(prompt) {
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  const controller = new AbortController();
  const interrupt = () => controller.abort(new Error('SIGINT'));
  const close = () => controller.abort(new Error('Input closed'));
  rl.once('SIGINT', interrupt);
  rl.once('close', close);
  try {
    const answer = await rl.question(prompt, { signal: controller.signal });
    return answer.trim();
  } catch (error) {
    throw controller.signal.reason || error;
  } finally {
    rl.off('close', close);
    rl.off('SIGINT', interrupt);
    rl.close();
  }
}

async function input({ message, default: fallback = '' }) {
  const suffix = fallback ? ` (${fallback})` : '';
  return (await ask(`${message}${suffix} `)) || fallback;
}

async function select({ message, choices }) {
  console.log(message);
  choices.forEach(({ name }, i) => console.log(`  ${i + 1}) ${name}`));
  for (;;) {
    const answer = await input({ message: 'Choice:', default: '1' });
    if (/^[1-9]\d*$/.test(answer) && Number(answer) <= choices.length) {
      return choices[Number(answer) - 1].value;
    }
    console.log(`Invalid choice. Enter 1 to ${choices.length}.`);
  }
}

async function confirm({ message, default: fallback = false }) {
  for (;;) {
    const answer = await ask(`${message} ${fallback ? '[Y/n]' : '[y/N]'} `);
    if (!answer) return fallback;
    if (/^y(es)?$/i.test(answer)) return true;
    if (/^n(o)?$/i.test(answer)) return false;
    console.log('Please answer yes or no.');
  }
}

module.exports = { input, select, confirm };
