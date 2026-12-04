// The API a WebAuthn server integrates: protect() at registration, reveal() at
// login, with assertions shaped exactly like WebAuthn ones.
import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign, createHash, createPublicKey, randomBytes } from "node:crypto";
import { protect, reveal, reseal, markExposed, POST_QUANTUM_TLS } from "../src/index.js";
import { decodeCoseKey, encodeP256 } from "../src/cose.js";
import { commit, pickKey } from "../src/match.js";
import { derToRaw } from "../src/p256.js";

const sha = (b) => createHash("sha256").update(b).digest();
function passkey() {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const spki = new Uint8Array(publicKey.export({ format: "der", type: "spki" }));
  return { privateKey, spki, cose: encodeP256(spki.subarray(-65)) };
}
function assertion(pk, challenge = randomBytes(16).toString("base64url"), unsigned = false) {
  const authenticatorData = new Uint8Array(Buffer.concat([sha("example.com"), Buffer.from([0x05, 0, 0, 0, 1])]));
  const clientDataJSON = new TextEncoder().encode(JSON.stringify({ type: "webauthn.get", challenge, origin: "https://example.com" }));
  if (unsigned) return { authenticatorData, clientDataJSON };
  const signature = new Uint8Array(sign("sha256", Buffer.concat([authenticatorData, sha(clientDataJSON)]), pk.privateKey));
  return { authenticatorData, clientDataJSON, signature };
}
const secret = new Uint8Array(randomBytes(32));
const alice = passkey(), bob = passkey();

test("an ES256 key becomes a hash; the record holds nothing of the key", async () => {
  const rec = await protect(alice.cose);
  assert.deepEqual(Object.keys(rec).sort(), ["alg", "commitment", "v"]);
  const text = JSON.stringify(rec);
  for (const part of [alice.spki.subarray(-64, -32), alice.spki.subarray(-32)]) {
    assert.equal(text.includes(Buffer.from(part).toString("base64url").slice(0, 12)), false);
    assert.equal(text.includes(Buffer.from(part).toString("hex").slice(0, 12)), false);
  }
  assert.deepEqual(await protect(alice.spki), rec, "COSE and SPKI give the same record");
  assert.deepEqual(await protect(Buffer.from(alice.cose).toString("base64url")), rec, "base64url input");
});

test("reveal hands back exactly the stored COSE key, which verifies the login", async () => {
  const rec = await protect(alice.cose);
  const a = assertion(alice);
  const key = await reveal(rec, a);
  assert.deepEqual(key, alice.cose);
  const jwk = { kty: "EC", crv: "P-256", x: Buffer.from(decodeCoseKey(key).get(-2)).toString("base64url"), y: Buffer.from(decodeCoseKey(key).get(-3)).toString("base64url") };
  assert.equal(createPublicKey({ key: jwk, format: "jwk" }).export({ format: "der", type: "spki" }).equals(Buffer.from(alice.spki)), true);
});

test("reveal accepts the shapes WebAuthn libraries pass: base64url and ArrayBuffer", async () => {
  const rec = await protect(alice.cose);
  const a = assertion(alice);
  const b64 = Object.fromEntries(Object.entries(a).map(([k, v]) => [k, Buffer.from(v).toString("base64url")]));
  const ab = Object.fromEntries(Object.entries(a).map(([k, v]) => [k, v.slice().buffer]));
  assert.deepEqual(await reveal(rec, b64), alice.cose);
  assert.deepEqual(await reveal(rec, ab), alice.cose);
});

test("another passkey, or any changed byte, reveals nothing", async () => {
  const rec = await protect(alice.cose);
  assert.equal(await reveal(rec, assertion(bob)), null, "Bob cannot log in as Alice");
  const a = assertion(alice);
  for (const field of ["authenticatorData", "clientDataJSON", "signature"]) {
    for (const i of [0, Math.floor(a[field].length / 2), a[field].length - 1]) {
      const bad = { ...a, [field]: a[field].slice() };
      bad[field][i] ^= 1;
      assert.equal(await reveal(rec, bad), null, `${field}[${i}]`);
    }
  }
});

test("bad assertion input is a plain no, never an exception", async () => {
  const rec = await protect(alice.cose);
  const a = assertion(alice);
  for (const junk of [undefined, null, 42, "!!", "", new Uint8Array(0), {}]) {
    for (const field of ["authenticatorData", "clientDataJSON", "signature"]) {
      assert.equal(await reveal(rec, { ...a, [field]: junk }), null, `${field} = ${String(junk)}`);
    }
  }
  for (let i = 0; i < 200; i++) assert.equal(await reveal(rec, { ...a, signature: new Uint8Array(randomBytes(i % 75)) }), null);
});

test("a broken record is a server fault and throws", async () => {
  const rec = await protect(alice.cose);
  for (const bad of [null, {}, { ...rec, v: 2 }, { ...rec, commitment: "AAAA" }, { ...rec, commitment: "%%" }, { ...rec, alg: -8 }]) {
    await assert.rejects(reveal(bad, assertion(alice)), TypeError);
  }
});

test("protect refuses a malformed or off-curve key", async () => {
  const off = alice.cose.slice();
  off[off.length - 1] ^= 1; // y no longer on the curve
  await assert.rejects(protect(off), TypeError);
  await assert.rejects(protect(alice.cose.subarray(0, 40)), TypeError);
  await assert.rejects(protect(new Uint8Array([0xa1, 0x01, 0x02, 0x00])), TypeError, "trailing byte");
  await assert.rejects(protect(new Uint8Array([0xa2, 0x01, 0x02, 0x01, 0x02])), TypeError, "duplicate label");
  await assert.rejects(protect(42), TypeError);
});

test("the COSE reader refuses duplicate labels and trailing bytes", () => {
  assert.throws(() => decodeCoseKey(new Uint8Array([0xa2, 0x01, 0x02, 0x01, 0x02])), /duplicate/);
  assert.throws(() => decodeCoseKey(new Uint8Array([0xa1, 0x01, 0x02, 0x00])), /trailing/);
  assert.throws(() => decodeCoseKey(new Uint8Array([0xa1, 0x01])), /truncated/);
  assert.throws(() => decodeCoseKey(new Uint8Array([0x81, 0x01])), /not a CBOR map/);
  assert.equal(decodeCoseKey(alice.cose).get(3), -7);
});

test("a key protect cannot verify is refused, never sealed blind", async () => {
  const notSpki = new Uint8Array(randomBytes(91));
  notSpki[0] = 0x30;
  const p384 = new Uint8Array(generateKeyPairSync("ec", { namedCurve: "P-384" }).publicKey.export({ format: "der", type: "spki" }));
  const es384 = new Uint8Array([0xa5, 0x01, 0x02, 0x03, 0x38, 0x22, 0x20, 0x02, 0x21, 0x41, 0, 0x22, 0x41, 0]); // EC2 / ES384
  const x25519 = new Uint8Array([0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x04, 0x21, 0x58, 0x20, ...randomBytes(32)]); // OKP but X25519, not Ed25519
  for (const key of [notSpki, p384, es384, x25519, new Uint8Array(0), new Uint8Array([0xa0])]) {
    await assert.rejects(protect(key, { secret }), /unsupported public key|truncated/);
  }
});

// Ed25519 and RSA passkeys, with COSE keys as authenticators send them.
const cbor = (n) => n < 24 ? [n] : n < 256 ? [24, n] : [25, n >> 8, n & 255];
const bstr = (b) => [...cbor(b.length).map((v, i) => (i ? v : v | 0x40)), ...b];
function other(type) {
  const { publicKey, privateKey } = generateKeyPairSync(type, type === "rsa" ? { modulusLength: 2048 } : {});
  const spki = new Uint8Array(publicKey.export({ format: "der", type: "spki" }));
  const jwk = publicKey.export({ format: "jwk" });
  const cose = type === "ed25519"
    ? new Uint8Array([0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, ...bstr(Buffer.from(jwk.x, "base64url"))])
    : new Uint8Array([0xa4, 0x01, 0x03, 0x03, 0x39, 0x01, 0x00, 0x20, ...bstr(Buffer.from(jwk.n, "base64url")), 0x21, ...bstr(Buffer.from(jwk.e, "base64url"))]);
  const sig = (data) => new Uint8Array(sign(type === "rsa" ? "sha256" : null, data, privateKey));
  return { spki, cose, alg: type === "rsa" ? -257 : -8, assertion() {
    const a = assertion({ privateKey: null }, undefined, true);
    return { ...a, signature: sig(Buffer.concat([a.authenticatorData, sha(a.clientDataJSON)])) };
  } };
}

test("EdDSA and RS256 keys are sealed under a secret kept elsewhere, and still check the signature", async () => {
  const keys = [other("ed25519"), other("rsa")];
  for (const pk of keys) {
    for (const key of [pk.cose, pk.spki]) {
      const rec = await protect(key, { secret });
      assert.deepEqual(Object.keys(rec).sort(), ["alg", "sealed", "v"]);
      assert.equal(rec.alg, pk.alg);
      assert.notDeepEqual(await protect(key, { secret }), rec, "fresh IV each time");
      const a = pk.assertion();
      assert.deepEqual(await reveal(rec, a, { secret }), pk.cose, "always COSE, as WebAuthn libraries verify with, also when SPKI was stored");
      assert.equal(await reveal(rec, assertion(alice), { secret }), null, "another passkey's signature");
      assert.equal(await reveal(rec, keys.find((k) => k !== pk).assertion(), { secret }), null, "another algorithm's signature");
      for (const field of ["authenticatorData", "clientDataJSON", "signature"]) {
        const bad = { ...a, [field]: a[field].slice() };
        bad[field][bad[field].length - 1] ^= 1;
        assert.equal(await reveal(rec, bad, { secret }), null, field);
      }
      for (const junk of [undefined, null, {}, { ...a, signature: "!!" }]) assert.equal(await reveal(rec, junk, { secret }), null);
      await assert.rejects(reveal(rec, a, { secret: new Uint8Array(randomBytes(32)) }), /wrong secret or an altered record/);
      await assert.rejects(reveal(rec, a, {}), TypeError);
      await assert.rejects(reveal({ ...rec, alg: pk.alg === -8 ? -257 : -8 }, a, { secret }), /altered/, "the algorithm is bound to the seal");
      await assert.rejects(reveal({ ...rec, commitment: "AAAA" }, a, { secret }), TypeError, "both sealed and hashed");
      const altered = Buffer.from(rec.sealed, "base64url"); altered[20] ^= 1;
      await assert.rejects(reveal({ ...rec, sealed: altered.toString("base64url") }, a, { secret }), /altered/);
      await assert.rejects(reveal({ ...rec, sealed: "AAAA" }, a, { secret }), /truncated/);
    }
  }
  await assert.rejects(protect(keys[0].cose), TypeError, "no secret, no sealing");
  await assert.rejects(protect(keys[0].cose, { secret: secret.subarray(1) }), TypeError);
});

test("reseal moves sealed records to a new secret and leaves hashes alone", async () => {
  const pk = other("ed25519"), next = new Uint8Array(randomBytes(32));
  const rec = markExposed(await protect(pk.cose, { secret }), "test");
  const moved = await reseal(rec, { secret, newSecret: next });
  assert.equal(moved.exposed, rec.exposed, "the exposure note survives");
  assert.deepEqual(await reveal(moved, pk.assertion(), { secret: next }), pk.cose);
  await assert.rejects(reveal(moved, pk.assertion(), { secret }), /wrong secret/);
  const hashed = await protect(alice.cose);
  assert.equal(await reseal(hashed, { secret, newSecret: next }), hashed);
  await assert.rejects(reseal({}, { secret, newSecret: next }), TypeError);
});

test("reveal without an assertion is a plain no", async () => {
  assert.equal(await reveal(await protect(alice.cose), undefined), null);
  assert.equal(await reveal(await protect(alice.cose), null), null);
});

test("markExposed records the first exposure only", () => {
  const rec = { v: 1, alg: -7, commitment: "x" };
  const once = markExposed(rec, "cross-device login", new Date("2026-12-03T00:00:00Z"));
  assert.deepEqual(once.exposed, { at: "2026-12-03T00:00:00.000Z", reason: "cross-device login" });
  assert.equal(markExposed(once, "again"), once);
  assert.equal(rec.exposed, undefined, "the input is not changed");
});

test("POST_QUANTUM_TLS names the hybrid ML-KEM group and cannot be changed by accident", () => {
  assert.equal(POST_QUANTUM_TLS.ecdhCurve, "X25519MLKEM768");
  assert.equal(Object.isFrozen(POST_QUANTUM_TLS), true);
});

test("the safety net: even the right key is refused when the signature does not verify under it", async () => {
  // reveal() can only reach this through a bug in recover(), so feed pickKey directly.
  const point = alice.spki.subarray(-65), commitment = await commit(point);
  const a = assertion(alice);
  const signed = new Uint8Array(Buffer.concat([a.authenticatorData, sha(a.clientDataJSON)]));
  const raw = derToRaw(a.signature);
  assert.deepEqual(await pickKey([point], commitment, raw, signed), alice.cose, "right key, right signature");
  const wrong = signed.slice(); wrong[0] ^= 1;
  assert.equal(await pickKey([point], commitment, raw, wrong), null, "right key, signature over other data");
  assert.equal(await pickKey([point], commitment, derToRaw(assertion(bob).signature), signed), null, "right key, someone else's signature");
  assert.equal(await pickKey([bob.spki.subarray(-65)], commitment, raw, signed), null, "a key that does not match the hash");
  assert.deepEqual(await pickKey([bob.spki.subarray(-65), point], commitment, raw, signed), alice.cose, "the matching candidate is found among others");
});

test("the commitment is the documented hash, and a change in any of its bytes reveals nothing", async () => {
  const rec = await protect(alice.cose);
  const point = alice.spki.subarray(-65);
  assert.equal(rec.commitment, sha(Buffer.concat([Buffer.from("post-quantum-passkeys/v1\0es256\0"), point])).toString("base64url"));
  const a = assertion(alice);
  for (const i of [0, 15, 31]) {
    const c = Buffer.from(rec.commitment, "base64url"); c[i] ^= 1;
    assert.equal(await reveal({ ...rec, commitment: c.toString("base64url") }, a), null, `byte ${i}`);
  }
});
