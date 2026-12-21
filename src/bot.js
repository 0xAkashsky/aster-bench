const path = require('node:path');
const { fork } = require('node:child_process');

let worker = null;
let seq = 0;
const pending = new Map();

function ensureWorker() {
  if (worker && !worker.killed) return worker;
  worker = fork(path.join(__dirname, 'bot-worker.js'), [], { stdio: ['ignore', 'ignore', 'ignore', 'ipc'] });
  worker.on('message', (m) => {
    const cb = pending.get(m.id);
    if (cb) {
      pending.delete(m.id);
      cb(m);
    }
  });
  worker.on('exit', () => {
    worker = null;
    for (const [, cb] of pending) cb({ ok: false, error: 'worker exited' });
    pending.clear();
  });
  return worker;
}

async function visit(url) {
  ensureWorker();
  return new Promise((resolve, reject) => {
    const id = ++seq;
    const timer = setTimeout(() => {
      pending.delete(id);
      reject(new Error('visit timeout'));
    }, 30000);
    pending.set(id, (m) => {
      clearTimeout(timer);
      if (m.ok) resolve(true);
      else reject(new Error(m.error || 'visit failed'));
    });
    worker.send({ type: 'visit', id, url });
  });
}

async function closeBot() {
  if (!worker) return;
  try {
    worker.send({ type: 'close' });
    await new Promise((resolve) => {
      const t = setTimeout(resolve, 1500);
      worker.once('exit', () => {
        clearTimeout(t);
        resolve();
      });
    });
  } catch (e) {}
  try {
    worker.kill();
  } catch (e) {}
  worker = null;
}

module.exports = { visit, closeBot };
