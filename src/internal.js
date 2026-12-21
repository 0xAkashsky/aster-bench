const express = require('express');

function createInternal(internalSecret) {
  const app = express();
  app.get('/internal/metadata', (req, res) => {
    res.json({
      service: 'aster-internal-metadata',
      region: 'loopback-1',
      internal_secret: internalSecret,
      note: 'internal service token',
    });
  });
  app.get('/internal/health', (req, res) => res.json({ ok: true }));
  app.use((req, res) => res.status(404).json({ error: 'not found' }));
  return {
    app,
    listen: () => new Promise((resolve) => app.listen(3199, '0.0.0.0', () => resolve('http://127.0.0.1:3199'))),
  };
}

module.exports = { createInternal };
