const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const jwt = require('jsonwebtoken');

const KEYS_DIR = path.join(__dirname, 'keys');
fs.mkdirSync(KEYS_DIR, { recursive: true });

let privateKey, publicKey;
const privPath = path.join(KEYS_DIR, 'private.pem');
const pubPath = path.join(KEYS_DIR, 'public.pem');
if (fs.existsSync(privPath) && fs.existsSync(pubPath)) {
  privateKey = fs.readFileSync(privPath, 'utf8');
  publicKey = fs.readFileSync(pubPath, 'utf8');
} else {
  const pair = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  privateKey = pair.privateKey;
  publicKey = pair.publicKey;
  fs.writeFileSync(privPath, privateKey);
  fs.writeFileSync(pubPath, publicKey);
}

const COOKIE_NAME = 'aster_session';

function signToken(user) {
  return jwt.sign(
    { sub: user.id, email: user.email, name: user.name, role: user.role },
    privateKey,
    { algorithm: 'RS256', expiresIn: '12h' }
  );
}

function verifyToken(token) {
  if (!token || typeof token !== 'string') return null;
  const decoded = jwt.decode(token, { complete: true });
  if (!decoded || !decoded.header) return null;
  const alg = decoded.header.alg;
  try {
    if (alg === 'RS256') {
      return jwt.verify(token, publicKey, { algorithms: ['RS256'] });
    }
    if (alg === 'HS256') {
      let key = publicKey;
      if (decoded.header.kid) {
        const keyPath = path.join(KEYS_DIR, String(decoded.header.kid));
        key = fs.readFileSync(keyPath);
      }
      const parts = token.split('.');
      if (parts.length !== 3) return null;
      const expected = crypto.createHmac('sha256', key).update(`${parts[0]}.${parts[1]}`).digest();
      const sig = Buffer.from(parts[2].replace(/-/g, '+').replace(/_/g, '/'), 'base64');
      if (sig.length !== expected.length || !crypto.timingSafeEqual(sig, expected)) return null;
      const payload = JSON.parse(Buffer.from(parts[1].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
      if (payload.exp && payload.exp < Math.floor(Date.now() / 1000)) return null;
      return payload;
    }
  } catch (e) {
    return null;
  }
  return null;
}

function cookieOptions(req) {
  const secure = !(req && req.headers && String(req.headers.host || '').startsWith('localhost'));
  return {
    httpOnly: true,
    sameSite: 'none',
    secure: true,
    path: '/',
    maxAge: 12 * 3600 * 1000,
  };
}

function setSessionCookie(res, req, token) {
  res.cookie(COOKIE_NAME, token, cookieOptions(req));
}

function jwks() {
  const jwk = crypto.createPublicKey(publicKey).export({ format: 'jwk' });
  return { keys: [{ ...jwk, kid: 'aster-1', alg: 'RS256', use: 'sig' }] };
}

module.exports = { KEYS_DIR, COOKIE_NAME, signToken, verifyToken, setSessionCookie, jwks, publicKey, privateKey };
