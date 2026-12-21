const { createServer } = require('./app');
const { createProvider } = require('./provider');
const { createInternal } = require('./internal');
const { closeBot } = require('./bot');
const { STATE } = require('./db');
const fs = require('node:fs');
const path = require('node:path');

const INTERNAL_SECRET = fs.readFileSync(path.join(STATE, 'internal-secret.txt'), 'utf8').trim();

(async () => {
  const provider = createProvider();
  await provider.listen();
  const internal = createInternal(INTERNAL_SECRET);
  await internal.listen();
  const app = createServer();
  await app.listen();

  console.log('Aster app           : http://127.0.0.1:3100');
  console.log('OAuth/mail provider : http://127.0.0.4:3300');
  console.log('Internal metadata   : http://127.0.0.1:3199');

  const shutdown = async () => {
    await closeBot();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
})().catch((e) => {
  console.error('startup failed:', e);
  process.exit(1);
});
