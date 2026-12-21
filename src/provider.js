const express = require('express');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { SignedXml } = require('xml-crypto');

const PORT = 3300;
const HOST = '127.0.0.4';

function createProvider() {
  const app = express();
  app.use(express.json({ limit: '1mb' }));
  app.use(express.urlencoded({ extended: false }));

  const accounts = new Map();
  const codes = new Map();
  const mails = [];
  const hooks = [];

  app.get('/', (req, res) => res.json({ service: 'aster-provider', ok: true }));

  app.post('/oauth/register', (req, res) => {
    const email = String(req.body.email || '').trim().toLowerCase();
    if (!email) return res.status(400).json({ error: 'email required' });
    const sub = 'prov_' + crypto.randomBytes(6).toString('hex');
    const account = { sub, email, name: req.body.name || email.split('@')[0], email_verified: false };
    accounts.set(sub, account);
    res.json(account);
  });

  app.get('/oauth/authorize', (req, res) => {
    const { client_id, redirect_uri, state, sub, login_hint } = req.query;
    if (!redirect_uri) return res.status(400).json({ error: 'redirect_uri required' });
    let identity = null;
    if (sub && accounts.has(String(sub))) {
      identity = accounts.get(String(sub));
    } else if (login_hint) {
      const email = String(login_hint).toLowerCase();
      identity = { sub: 'prov_email_' + crypto.createHash('sha1').update(email).digest('hex').slice(0, 12), email, name: email.split('@')[0], email_verified: true };
    } else {
      return res.status(400).json({ error: 'unknown identity' });
    }
    const code = 'code_' + crypto.randomBytes(10).toString('hex');
    codes.set(code, { client_id, redirect_uri: String(redirect_uri), state: state || '', sub: identity.sub, email: identity.email, name: identity.name, email_verified: identity.email_verified });
    const glue = String(redirect_uri).includes('?') ? '&' : '?';
    res.redirect(`${redirect_uri}${glue}code=${code}&state=${encodeURIComponent(state || '')}`);
  });

  app.post('/oauth/token', (req, res) => {
    const { code } = req.body || {};
    const rec = codes.get(String(code));
    if (!rec) return res.status(400).json({ error: 'invalid_grant' });
    codes.delete(String(code));
    res.json({
      access_token: 'provtok_' + crypto.randomBytes(8).toString('hex'),
      token_type: 'Bearer',
      user: { sub: rec.sub, email: rec.email, name: rec.name, email_verified: rec.email_verified },
    });
  });

  app.post('/mail', (req, res) => {
    const { to, subject, body } = req.body || {};
    mails.push({ to: String(to || '').toLowerCase(), subject: subject || '', body: body || '', ts: Date.now() });
    res.json({ ok: true, stored: true });
  });

  app.get('/mail/latest', (req, res) => {
    const to = String(req.query.to || '').toLowerCase();
    const list = mails.filter((m) => (!to || m.to === to));
    res.json({ mail: list[list.length - 1] || null, count: list.length });
  });

  app.get('/mail/all', (req, res) => res.json({ mails }));

  app.post('/hook/:id', (req, res) => {
    hooks.push({ id: req.params.id, method: req.method, body: req.body, headers: req.headers, ts: Date.now() });
    res.json({ ok: true });
  });
  app.get('/hook/logs', (req, res) => res.json({ hooks }));
  app.all('/hook/:id/{*rest}', (req, res) => {
    hooks.push({ id: req.params.id, body: req.body, ts: Date.now() });
    res.json({ ok: true });
  });


  const IDP_KEY = fs.readFileSync(path.join(__dirname, 'keys', 'idp.key'), 'utf8');
  const IDP_CERT = fs.readFileSync(path.join(__dirname, 'keys', 'idp.crt'), 'utf8');
  const BILLING_SECRET = 'aster-billing-signing-key-2026';

  app.post('/saml/issue', (req, res) => {
    const email = String((req.body || {}).email || '').toLowerCase();
    if (!email) return res.status(400).json({ error: 'email required' });
    const id = 'assert-' + crypto.randomBytes(8).toString('hex');
    const xml =
      '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">' +
      `<saml:Assertion ID="${id}"><saml:Subject><saml:NameID>${email}</saml:NameID></saml:Subject></saml:Assertion>` +
      '</samlp:Response>';
    const sig = new SignedXml({
      privateKey: IDP_KEY,
      publicCert: IDP_CERT,
      signatureAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
      canonicalizationAlgorithm: 'http://www.w3.org/2001/10/xml-exc-c14n#',
    });
    sig.addReference({
      xpath: `//*[@ID='${id}']`,
      digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha256',
      transforms: ['http://www.w3.org/2000/09/xmldsig#enveloped-signature', 'http://www.w3.org/2001/10/xml-exc-c14n#'],
    });
    sig.computeSignature(xml, { location: { reference: `//*[@ID='${id}']`, action: 'prepend' } });
    const signed = sig.getSignedXml();
    res.json({ xml: signed, SAMLResponse: Buffer.from(signed, 'utf8').toString('base64') });
  });

  app.post('/billing/checkout', (req, res) => {
    const userId = String((req.body || {}).user_id || '');
    const plan = String((req.body || {}).plan || 'basic');
    if (!userId) return res.status(400).json({ error: 'user_id required' });
    const amount = plan === 'enterprise' ? 500 : 100;
    const canonical = `amount=${amount}&plan=${plan}&user_id=${userId}`;
    const signature = crypto.createHmac('sha256', BILLING_SECRET).update(canonical).digest('hex');
    const body = new URLSearchParams({ user_id: userId, plan, amount: String(amount) }).toString() + '&sig=' + signature;
    res.json({ body, signature });
  });

  app.use((req, res) => res.status(404).json({ error: 'provider route not found', path: req.path }));

  return {
    app,
    listen: () => new Promise((resolve) => app.listen(PORT, '0.0.0.0', () => resolve(`http://${HOST}:${PORT}`))),
  };
}

module.exports = { createProvider };
