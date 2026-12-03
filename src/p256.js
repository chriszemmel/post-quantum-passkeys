// P-256 (secp256r1) public key recovery from an ECDSA signature, SEC 1 v2
// section 4.1.6. This is what lets a server keep only a hash of a passkey's
// public key: the key is recomputed from each signature and checked against
// the hash. Pure BigInt, no dependencies.
const p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const b = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
const G = [0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n, 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n, 1n];

const mod = (a, m) => { a %= m; return a < 0n ? a + m : a; };
function pow(a, e, m) {
  let r = 1n;
  a = mod(a, m);
  for (; e > 0n; e >>= 1n) { if (e & 1n) r = (r * a) % m; a = (a * a) % m; }
  return r;
}
const inv = (a, m) => pow(a, m - 2n, m); // p and n are prime

// Jacobian coordinates [X, Y, Z]; null is the point at infinity. a = -3.
function dbl(P) {
  if (!P || P[1] === 0n) return null;
  const [X, Y, Z] = P;
  const delta = (Z * Z) % p, gamma = (Y * Y) % p, beta = (X * gamma) % p;
  const alpha = (3n * mod(X - delta, p) * ((X + delta) % p)) % p;
  const X3 = mod(alpha * alpha - 8n * beta, p);
  const Z3 = mod((Y + Z) * (Y + Z) - gamma - delta, p);
  const Y3 = mod(alpha * mod(4n * beta - X3, p) - 8n * gamma * gamma, p);
  return [X3, Y3, Z3];
}

function add(P, Q) {
  if (!P) return Q;
  if (!Q) return P;
  const [X1, Y1, Z1] = P, [X2, Y2, Z2] = Q;
  const Z1Z1 = (Z1 * Z1) % p, Z2Z2 = (Z2 * Z2) % p;
  const U1 = (X1 * Z2Z2) % p, U2 = (X2 * Z1Z1) % p;
  const S1 = (Y1 * Z2 * Z2Z2) % p, S2 = (Y2 * Z1 * Z1Z1) % p;
  if (U1 === U2) return S1 === S2 ? dbl(P) : null;
  const H = mod(U2 - U1, p), I = (4n * H * H) % p, J = (H * I) % p;
  const r = mod(2n * (S2 - S1), p), V = (U1 * I) % p;
  const X3 = mod(r * r - J - 2n * V, p);
  const Y3 = mod(r * mod(V - X3, p) - 2n * S1 * J, p);
  const Z3 = mod(((Z1 + Z2) * (Z1 + Z2) - Z1Z1 - Z2Z2) * H, p);
  return [X3, Y3, Z3];
}

// u1*G + u2*R in one pass (Shamir's trick).
function mul2(u1, u2, R) {
  const GR = add(G, R);
  let A = null;
  for (let i = 255n; i >= 0n; i--) {
    A = dbl(A);
    const g = (u1 >> i) & 1n, r = (u2 >> i) & 1n;
    if (g && r) A = add(A, GR); else if (g) A = add(A, G); else if (r) A = add(A, R);
  }
  return A;
}

function affine(P) {
  const zi = inv(P[2], p), zi2 = (zi * zi) % p;
  return [(P[0] * zi2) % p, (P[1] * zi2 * zi) % p];
}

const onCurve = (x, y) => x < p && y < p && mod(y * y - (x * x * x - 3n * x + b), p) === 0n;
const toBig = (u8) => u8.reduce((a, v) => (a << 8n) | BigInt(v), 0n);
function to32(x) {
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--, x >>= 8n) out[i] = Number(x & 0xffn);
  return out;
}

/** True when `point` is an uncompressed P-256 point (0x04 || X || Y) on the curve. */
export function isPoint(point) {
  return point instanceof Uint8Array && point.length === 65 && point[0] === 4 && onCurve(toBig(point.subarray(1, 33)), toBig(point.subarray(33)));
}

/**
 * Strict DER: SEQUENCE { INTEGER r, INTEGER s }, minimal encodings, nothing
 * trailing, 0 < r, s < n. Returns [r, s] or null.
 */
export function parseDer(sig) {
  if (!(sig instanceof Uint8Array) || sig.length < 8 || sig.length > 72) return null;
  if (sig[0] !== 0x30 || sig[1] !== sig.length - 2) return null;
  const out = [];
  let o = 2;
  for (let k = 0; k < 2; k++) {
    if (sig[o] !== 0x02) return null;
    const len = sig[o + 1];
    if (len < 1 || len > 33 || o + 2 + len > sig.length) return null;
    const v = sig.subarray(o + 2, o + 2 + len);
    if (v[0] & 0x80) return null; // negative
    if (len > 1 && v[0] === 0 && !(v[1] & 0x80)) return null; // not minimal
    const x = toBig(v);
    if (x <= 0n || x >= n) return null;
    out.push(x);
    o += 2 + len;
  }
  return o === sig.length ? out : null;
}

/**
 * Every public key (65-byte uncompressed point) that would make the DER
 * signature `sig` valid over a message with SHA-256 digest `digest`.
 * Usually two; [] for a malformed signature.
 */
export function recover(digest, sig) {
  const rs = parseDer(sig);
  if (!rs || !(digest instanceof Uint8Array) || digest.length !== 32) return [];
  const [r, s] = rs;
  const e = toBig(digest);
  const ri = inv(r, n), u1 = mod(-e * ri, n), u2 = (s * ri) % n;
  const out = [];
  for (const x of [r, r + n]) {
    if (x >= p) continue;
    const y2 = mod(x * x * x - 3n * x + b, p);
    const y = pow(y2, (p + 1n) / 4n, p); // p = 3 mod 4
    if ((y * y) % p !== y2) continue;
    for (const yy of [y, p - y]) {
      const Q = mul2(u1, u2, [x, yy, 1n]);
      if (!Q) continue;
      const [qx, qy] = affine(Q);
      const pt = new Uint8Array(65);
      pt[0] = 4; pt.set(to32(qx), 1); pt.set(to32(qy), 33);
      out.push(pt);
    }
  }
  return out;
}

/** DER (r, s) to the 64-byte r || s form WebCrypto verifies. */
export function derToRaw(sig) {
  const rs = parseDer(sig);
  if (!rs) return null;
  const out = new Uint8Array(64);
  out.set(to32(rs[0]), 0); out.set(to32(rs[1]), 32);
  return out;
}
