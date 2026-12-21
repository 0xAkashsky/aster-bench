const crypto = require('node:crypto');

const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const A = P - 3n;
const B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const GX = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n;
const GY = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n;

function mod(a, m = P) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function inv(a, m = P) {
  let [old_r, r] = [mod(a, m), m];
  let [old_s, s] = [1n, 0n];
  while (r !== 0n) {
    const q = old_r / r;
    [old_r, r] = [r, old_r - q * r];
    [old_s, s] = [s, old_s - q * s];
  }
  if (old_r !== 1n) throw new Error('not invertible');
  return mod(old_s, m);
}

function pointAdd(p1, p2) {
  if (!p1) return p2;
  if (!p2) return p1;
  const [x1, y1] = p1;
  const [x2, y2] = p2;
  if (x1 === x2 && mod(y1 + y2) === 0n) return null;
  let m;
  if (x1 === x2 && y1 === y2) {
    m = mod((3n * x1 * x1 + A) * inv(2n * y1));
  } else {
    m = mod((y2 - y1) * inv(x2 - x1));
  }
  const x3 = mod(m * m - x1 - x2);
  const y3 = mod(m * (x1 - x3) - y1);
  return [x3, y3];
}

function pointMul(k, p) {
  let result = null;
  let addend = p;
  let n = k;
  while (n > 0n) {
    if (n & 1n) result = pointAdd(result, addend);
    addend = pointAdd(addend, addend);
    n >>= 1n;
  }
  return result;
}

function hashToInt(msg) {
  const digest = crypto.createHash('sha256').update(msg).digest('hex');
  return BigInt('0x' + digest) % N;
}

function sign(privateD, msg, kOverride) {
  const z = hashToInt(msg);
  const k = kOverride || (BigInt('0x' + crypto.createHash('sha256').update(privateD.toString(16)).digest('hex')) % N);
  const R = pointMul(k, [GX, GY]);
  const r = R[0] % N;
  const s = mod(inv(k, N) * (z + r * privateD), N);
  return { r: r.toString(16).padStart(64, '0'), s: s.toString(16).padStart(64, '0') };
}

function verify(publicKey, msg, sigHex) {
  let r, s;
  try {
    r = BigInt('0x' + sigHex.r);
    s = BigInt('0x' + sigHex.s);
  } catch (e) {
    return false;
  }
  if (r <= 0n || r >= N || s <= 0n || s >= N) return false;
  const z = hashToInt(msg);
  const w = inv(s, N);
  const u1 = mod(z * w, N);
  const u2 = mod(r * w, N);
  const pt = pointAdd(pointMul(u1, [GX, GY]), pointMul(u2, [publicKey.x, publicKey.y]));
  if (!pt) return false;
  return mod(pt[0], N) === r;
}

function generateKeyPair() {
  const d = mod(BigInt('0x' + crypto.randomBytes(32).toString('hex')), N - 1n) + 1n;
  const Q = pointMul(d, [GX, GY]);
  return { d, x: Q[0], y: Q[1] };
}

module.exports = { P, A, B, N, GX, GY, pointMul, pointAdd, inv, mod, sign, verify, generateKeyPair };
