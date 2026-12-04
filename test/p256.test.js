// The recovery core: every real key comes back, Google's Wycheproof vectors
// for ECDSA P-256 / SHA-256 pass in full, and malformed input is rejected.
import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign, createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { recover, parseDer, isPoint, derToRaw } from "../src/p256.js";

const h = (m) => new Uint8Array(createHash("sha256").update(m).digest());
const n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const der = (r, s) => {
  const int = (x) => { let hx = x.toString(16); if (hx.length % 2) hx = "0" + hx; let b = Buffer.from(hx, "hex"); if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]); return Buffer.concat([Buffer.from([2, b.length]), b]); };
  const body = Buffer.concat([int(r), int(s)]);
  return new Uint8Array(Buffer.concat([Buffer.from([0x30, body.length]), body]));
};
const has = (cands, pub) => cands.some((c) => Buffer.from(c).equals(pub));

test("recovers the real key for 200 fresh key pairs, low-s and high-s", () => {
  for (let i = 0; i < 200; i++) {
    const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const pub = publicKey.export({ format: "der", type: "spki" }).subarray(-65);
    assert.equal(isPoint(new Uint8Array(pub)), true);
    const m = randomBytes(1 + (i % 64));
    const sig = new Uint8Array(sign("sha256", m, privateKey));
    assert.equal(has(recover(h(m), sig), pub), true, `key ${i}`);
    const [r, s] = parseDer(sig);
    assert.equal(has(recover(h(m), der(r, n - s)), pub), true, `key ${i}, other s`);
    assert.equal(has(recover(h(Buffer.concat([m, Buffer.from([1])])), sig), pub), false, `key ${i}, other message`);
  }
});

test("Wycheproof ecdsa_secp256r1_sha256: all 174 valid found, all 310 invalid refused", () => {
  const v = JSON.parse(readFileSync(new URL("./vectors/wycheproof-ecdsa-p256-sha256.json", import.meta.url), "utf8"));
  let valid = 0, invalid = 0;
  for (const g of v.testGroups) {
    const pub = Buffer.from(g.publicKey.uncompressed, "hex");
    for (const tc of g.tests) {
      const hit = has(recover(h(Buffer.from(tc.msg, "hex")), new Uint8Array(Buffer.from(tc.sig, "hex"))), pub);
      assert.equal(hit, tc.result === "valid", `tcId ${tc.tcId}: ${tc.comment}`);
      if (tc.result === "valid") valid++;
      else invalid++;
    }
  }
  assert.deepEqual([valid, invalid], [174, 310]);
});

test("strict DER: non-canonical encodings and out-of-range values are refused", () => {
  const ok = der(5n, 7n);
  assert.deepEqual(parseDer(ok), [5n, 7n]);
  const bad = {
    trailing: [...ok, 0],
    "junk inside the sequence": [0x30, ok[1] + 1, ...ok.slice(2), 0],
    "length too long": [0x30, ok[1] + 1, ...ok.slice(2)],
    "leading zero": [0x30, 0x07, 0x02, 0x02, 0x00, 0x05, 0x02, 0x01, 0x07],
    negative: [0x30, 0x06, 0x02, 0x01, 0x85, 0x02, 0x01, 0x07],
    "r = 0": [0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x07],
    "wrong tag": [0x31, ...ok.slice(1)],
    "long-form length": [0x30, 0x81, 0x06, ...ok.slice(2)],
  };
  for (const [name, b] of Object.entries(bad)) assert.equal(parseDer(new Uint8Array(b)), null, name);
  assert.equal(parseDer(der(n, 7n)), null, "r = n");
  assert.equal(parseDer(der(5n, n)), null, "s = n");
  assert.equal(derToRaw(new Uint8Array([1, 2, 3])), null);
});

test("never throws on garbage", () => {
  for (let i = 0; i < 500; i++) {
    const sig = new Uint8Array(randomBytes(i % 80));
    if (i % 3 === 0 && sig.length > 2) { sig[0] = 0x30; sig[1] = sig.length - 2; }
    assert.doesNotThrow(() => recover(new Uint8Array(randomBytes(32)), sig));
  }
  for (const x of [undefined, null, "sig", [], new Uint8Array(0)]) assert.deepEqual(recover(new Uint8Array(32), x), []);
  assert.deepEqual(recover(new Uint8Array(31), der(5n, 7n)), []);
  assert.equal(isPoint(new Uint8Array(65)), false);
});

test("a point written with a coordinate >= p is refused, even though it reduces onto the curve", () => {
  const p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
  const b = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
  const pow = (a, e) => { let r = 1n; for (a %= p; e; e >>= 1n) { if (e & 1n) r = (r * a) % p; a = (a * a) % p; } return r; };
  const hex = (v) => Buffer.from(v.toString(16).padStart(64, "0"), "hex");
  // The smallest x on the curve, so x + p still fits in 32 bytes.
  let x = 0n, y;
  for (;; x++) {
    const y2 = (((x * x * x - 3n * x + b) % p) + p) % p;
    y = pow(y2, (p + 1n) / 4n);
    if ((y * y) % p === y2) break;
  }
  const point = (px) => new Uint8Array([4, ...hex(px), ...hex(y)]);
  assert.equal(isPoint(point(x)), true);
  assert.equal(isPoint(point(x + p)), false);
});

test("every candidate is a point on the curve, for any (r, s) in range", () => {
  for (let i = 0; i < 50; i++) {
    const r = BigInt("0x" + randomBytes(32).toString("hex")) % (n - 1n) + 1n, s = BigInt("0x" + randomBytes(32).toString("hex")) % (n - 1n) + 1n;
    for (const c of recover(h(randomBytes(8)), der(r, s))) assert.equal(isPoint(c), true, `signature ${i}`);
  }
});

test("a signature crafted so one candidate is the point at infinity: no throw, only real points", () => {
  const pow = (x, e, m) => { let r = 1n; x %= m; for (; e > 0n; e >>= 1n, x = (x * x) % m) if (e & 1n) r = (r * x) % m; return r; };
  for (let i = 0; i < 5; i++) {
    const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const k = BigInt("0x" + Buffer.from(privateKey.export({ format: "jwk" }).d, "base64url").toString("hex"));
    const x = BigInt("0x" + publicKey.export({ format: "der", type: "spki" }).subarray(-64, -32).toString("hex"));
    const digest = h(randomBytes(8)), e = BigInt("0x" + Buffer.from(digest).toString("hex"));
    // R = kG and s = e / k make s*R - e*G vanish for one candidate.
    const r = x % n, s = (e * pow(k, n - 2n, n)) % n;
    const cands = recover(digest, der(r, s));
    assert.ok(cands.length >= 1, `signature ${i}`);
    for (const c of cands) assert.equal(isPoint(c), true, `signature ${i}`);
  }
});
