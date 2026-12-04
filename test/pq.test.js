// Layer two against a simulated passkey: its PRF is HMAC-SHA-256 under a
// secret inside the authenticator (one with user verification, one without,
// as CTAP2 hmac-secret defines it). The browser half is pqProof, which
// withPqProof calls with the PRF output.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHmac, createHash, randomBytes, generateKeyPairSync, createPrivateKey, createECDH, hkdfSync } from "node:crypto";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import { PQ_EXTENSION, pqEnroll, pqVerify, protect, reseal, markExposed } from "../src/index.js";
import { pqProof } from "../src/pq.js";
import { withPqProof } from "../src/browser.js";

const b64 = (b) => Buffer.from(b).toString("base64url");
const sha = (b) => createHash("sha256").update(b).digest();
const base = { v: 1, alg: -7, commitment: b64(randomBytes(32)) };

function passkey() {
  const uv = randomBytes(32), noUv = randomBytes(32);
  const prf = (verified = true) => createHmac("sha256", verified ? uv : noUv).update(Buffer.from(PQ_EXTENSION.prf.eval.first, "base64url")).digest();
  let counter = 0;
  const ceremony = async (type, { verified = true, withPq = true } = {}) => {
    const clientDataJSON = Buffer.from(JSON.stringify({ type, challenge: b64(randomBytes(32)), origin: "https://example.com" }));
    const authenticatorData = Buffer.concat([sha("example.com"), Buffer.from([verified ? 0x05 : 0x01, 0, 0, 0, ++counter])]);
    const response = type === "webauthn.get"
      ? { authenticatorData: b64(authenticatorData), clientDataJSON: b64(clientDataJSON), signature: "MEUCIQ" }
      : { clientDataJSON: b64(clientDataJSON), attestationObject: "o2NmbXRkbm9uZQ" };
    const json = { id: "cred", type: "public-key", response, clientExtensionResults: {} };
    if (withPq) json.pq = await pqProof({ prf: prf(verified), clientDataJSON, authenticatorData: type === "webauthn.get" ? authenticatorData : undefined });
    return json;
  };
  return { register: (o) => ceremony("webauthn.create", o), login: (o) => ceremony("webauthn.get", o), ceremony, prf };
}
async function enrolled(pk) {
  const r = await pqEnroll(base, await pk.register(), { userVerified: true });
  assert.equal(r.ok, true);
  return r.record;
}

test("enroll at registration, then every login carries a valid ML-DSA-44 signature", async () => {
  const pk = passkey();
  const rec = await enrolled(pk);
  assert.deepEqual(Object.keys(rec.pq).sort(), ["alg", "key", "via"]);
  assert.equal(rec.pq.alg, "ML-DSA-44");
  assert.equal(rec.commitment, base.commitment, "the rest of the record is kept");
  for (let i = 0; i < 5; i++) assert.deepEqual(await pqVerify(rec, await pk.login(), { userVerified: true }), { ok: true, quantumSafe: true });
});

test("the key follows from the passkey alone: synced copies sign with the same key, others cannot", async () => {
  const pk = passkey();
  const a = await pk.login(), b = await pk.login();
  assert.equal(a.pq.publicKey, b.pq.publicKey);
  assert.notEqual(a.pq.signature, b.pq.signature, "a fresh signature per ceremony");
  assert.notEqual((await passkey().login()).pq.publicKey, a.pq.publicKey);
});

test("an attacker with the ES256 private key but not the passkey is refused", async () => {
  const rec = await enrolled(passkey());
  const attacker = passkey(); // anyone else's PRF: a valid ML-DSA signature under the wrong key
  assert.deepEqual(await pqVerify(rec, await attacker.login(), { userVerified: true }), { ok: false, reason: "pq-wrong-key" });
  assert.deepEqual(await pqVerify(rec, await attacker.login({ withPq: false }), { userVerified: true }), { ok: false, reason: "pq-missing" });
});

test("nothing is replayable: an old login's proof fails on a new ceremony", async () => {
  const pk = passkey();
  const rec = await enrolled(pk);
  const old = await pk.login(), next = await pk.login();
  const replay = { ...next, pq: old.pq };
  assert.deepEqual(await pqVerify(rec, replay, { userVerified: true }), { ok: false, reason: "pq-invalid" });
  const reg = await pk.register();
  assert.deepEqual(await pqVerify(rec, { ...next, pq: reg.pq }, { userVerified: true }), { ok: false, reason: "pq-invalid" }, "a registration proof is not a login proof");
  assert.deepEqual(await pqVerify(rec, reg, { userVerified: true }), { ok: false, reason: "pq-invalid" }, "a registration is not a login");
});

test("every changed byte is refused", async () => {
  const pk = passkey();
  const rec = await enrolled(pk);
  const good = await pk.login();
  const flip = (s, i) => { const b = Buffer.from(s, "base64url"); b[i % b.length] ^= 1; return b64(b); };
  for (const i of [0, 700, 1311]) assert.deepEqual(await pqVerify(rec, { ...good, pq: { ...good.pq, publicKey: flip(good.pq.publicKey, i) } }, { userVerified: true }), { ok: false, reason: "pq-wrong-key" });
  for (const i of [0, 1200, 2419]) assert.deepEqual(await pqVerify(rec, { ...good, pq: { ...good.pq, signature: flip(good.pq.signature, i) } }, { userVerified: true }), { ok: false, reason: "pq-invalid" });
  for (const field of ["authenticatorData", "clientDataJSON"]) {
    const bad = { ...good, response: { ...good.response, [field]: flip(good.response[field], 40) } };
    const r = await pqVerify(rec, bad, { userVerified: true }).catch((e) => e);
    assert.ok(r instanceof TypeError || (r.ok === false && r.reason === "pq-invalid"), field);
  }
});

test("junk is a plain no, never an exception, and the PRF output is never sent", async () => {
  const pk = passkey();
  const rec = await enrolled(pk);
  const good = await pk.login();
  for (const pq of [null, 42, "x", {}, { publicKey: "!!", signature: good.pq.signature }, { publicKey: good.pq.publicKey }, { publicKey: good.pq.publicKey, signature: b64(randomBytes(2419)) }, { publicKey: b64(randomBytes(1311)), signature: good.pq.signature }]) {
    const r = await pqVerify(rec, { ...good, pq }, { userVerified: true });
    assert.equal(r.ok, false, JSON.stringify(pq));
    assert.match(r.reason, /^pq-(missing|invalid|wrong-key)$/);
  }
  assert.deepEqual(await pqVerify(rec, { ...good, response: { ...good.response, authenticatorData: undefined } }, { userVerified: true }), { ok: false, reason: "pq-invalid" });
  const text = JSON.stringify(good);
  assert.equal(text.includes(b64(pk.prf())), false, "the PRF output is not in what the browser sends");
  assert.equal(JSON.stringify(rec).includes(good.pq.publicKey.slice(0, 40)), false, "the record keeps a hash of the ML-DSA key");
});

test("user verification is required: without it the passkey's PRF is a different function", async () => {
  const pk = passkey();
  const rec = await enrolled(pk);
  assert.deepEqual(await pqVerify(rec, await pk.login(), { userVerified: false }), { ok: false, reason: "user-verification-required" });
  assert.deepEqual(await pqVerify(rec, await pk.login({ verified: false }), { userVerified: true }), { ok: false, reason: "pq-wrong-key" });
  assert.deepEqual(await pqEnroll(base, await pk.register(), { userVerified: false }), { ok: false, reason: "user-verification-required" });
  await assert.rejects(pqVerify(rec, await pk.login()), /userVerified/, "the flag must be passed, not guessed");
  await assert.rejects(pqEnroll(base, await pk.register(), { userVerified: 1 }), TypeError);
});

test("a passkey without PRF keeps working, reported as not quantum-safe", async () => {
  const pk = passkey();
  assert.deepEqual(await pqEnroll(base, await pk.register({ withPq: false }), { userVerified: true }), { ok: false, reason: "pq-missing" });
  assert.deepEqual(await pqVerify(base, await pk.login({ withPq: false }), { userVerified: true }), { ok: true, quantumSafe: false });
});

test("enrolling refuses a proof that does not verify, and an existing user can enroll at a login", async () => {
  const pk = passkey();
  const reg = await pk.register();
  const forged = { ...reg, pq: { ...reg.pq, signature: (await pk.register()).pq.signature } };
  assert.deepEqual(await pqEnroll(base, forged, { userVerified: true }), { ok: false, reason: "pq-invalid" });
  for (const publicKey of [b64(randomBytes(1311)), b64(randomBytes(1313)), ""]) {
    assert.deepEqual(await pqEnroll(base, { ...reg, pq: { ...reg.pq, publicKey } }, { userVerified: true }), { ok: false, reason: "pq-invalid" }, "a wrong-length key is a no, not a crash");
  }
  const viaLogin = await pqEnroll(base, await pk.login(), { userVerified: true });
  assert.equal(viaLogin.ok, true);
  assert.deepEqual(await pqVerify(viaLogin.record, await pk.login(), { userVerified: true }), { ok: true, quantumSafe: true });
});

test("broken records and responses are server faults and throw", async () => {
  const pk = passkey();
  const rec = await enrolled(pk);
  const good = await pk.login();
  for (const bad of [null, {}, { v: 2 }]) {
    await assert.rejects(pqVerify(bad, good, { userVerified: true }), TypeError);
    await assert.rejects(pqEnroll(bad, good, { userVerified: true }), TypeError);
  }
  for (const pq of [{ alg: "ML-DSA-65", key: rec.pq.key }, { alg: "ML-DSA-44", key: "AAAA" }, { alg: "ML-DSA-44", key: "%%" }]) {
    await assert.rejects(pqVerify({ ...rec, pq }, good, { userVerified: true }), TypeError);
  }
  for (const response of [undefined, {}, { response: {} }, { response: { clientDataJSON: "!!" } }]) {
    await assert.rejects(pqVerify(rec, response, { userVerified: true }), /clientDataJSON/);
  }
});

test("the PRF salt is the documented constant, and the record survives reseal and markExposed", async () => {
  assert.equal(PQ_EXTENSION.prf.eval.first, b64(sha(Buffer.from("post-quantum-passkeys/v1\0ml-dsa-44 prf salt"))));
  assert.equal(Object.isFrozen(PQ_EXTENSION.prf.eval), true);
  const { generateKeyPairSync } = await import("node:crypto");
  const secret = new Uint8Array(randomBytes(32));
  const ed = new Uint8Array(generateKeyPairSync("ed25519").publicKey.export({ format: "der", type: "spki" }));
  const pk = passkey();
  const rec = markExposed((await pqEnroll(await protect(ed, { secret }), await pk.register(), { userVerified: true })).record, "test");
  const moved = await reseal(rec, { secret, newSecret: new Uint8Array(randomBytes(32)) });
  assert.deepEqual([moved.pq, moved.exposed], [rec.pq, rec.exposed]);
});

test("the signature is a standard ML-DSA-44 signature over the documented message", async () => {
  const pk = passkey();
  const login = await pk.login();
  const ad = Buffer.from(login.response.authenticatorData, "base64url"), cd = Buffer.from(login.response.clientDataJSON, "base64url");
  const msg = Buffer.concat([Buffer.from("post-quantum-passkeys/v1\0ml-dsa-44 login\0"), ad, sha(cd)]);
  assert.equal(ml_dsa44.verify(Buffer.from(login.pq.signature, "base64url"), msg, Buffer.from(login.pq.publicKey, "base64url")), true);
  const seed = sha(Buffer.concat([Buffer.from("post-quantum-passkeys/v1\0ml-dsa-44 seed\0"), pk.prf()]));
  assert.equal(b64(ml_dsa44.keygen(seed).publicKey), login.pq.publicKey, "key = ML-DSA-44.KeyGen(SHA-256(tag || PRF output))");
});

test("an enrolled key is never replaced: re-enrolling is how an attacker would take over", async () => {
  const pk = passkey();
  const rec = await enrolled(pk);
  const attacker = passkey();
  assert.deepEqual(await pqEnroll(rec, await attacker.login(), { userVerified: true }), { ok: false, reason: "already-enrolled" });
  assert.deepEqual(await pqEnroll(rec, await pk.register(), { userVerified: true }), { ok: false, reason: "already-enrolled" }, "not even by the owner");
  for (const pq of [null, 0, "", false]) {
    assert.deepEqual(await pqEnroll({ ...base, pq }, await pk.register(), { userVerified: true }), { ok: false, reason: "already-enrolled" });
    await assert.rejects(pqVerify({ ...base, pq }, await pk.login(), { userVerified: true }), /broken pq entry/, "a falsy pq is a broken record, not an unenrolled one");
  }
});

test("require: true refuses passkeys that have no ML-DSA key", async () => {
  const pk = passkey();
  assert.deepEqual(await pqVerify(base, await pk.login(), { userVerified: true, require: true }), { ok: false, reason: "pq-not-enrolled" });
  assert.deepEqual(await pqVerify(await enrolled(pk), await pk.login(), { userVerified: true, require: true }), { ok: true, quantumSafe: true });
});

test("a response that still carries the PRF output is refused: the client skipped withPqProof", async () => {
  const pk = passkey();
  const rec = await enrolled(pk);
  const leaky = { ...(await pk.login()), clientExtensionResults: { prf: { results: { first: b64(pk.prf()) } } } };
  assert.deepEqual(await pqVerify(rec, leaky, { userVerified: true }), { ok: false, reason: "prf-output-sent" });
  const leakyReg = { ...(await pk.register()), clientExtensionResults: { prf: { results: { first: b64(pk.prf()) } } } };
  assert.deepEqual(await pqEnroll(base, leakyReg, { userVerified: true }), { ok: false, reason: "prf-output-sent" });
});

test("pqProof takes exactly a 32-byte PRF output", async () => {
  const clientDataJSON = Buffer.from("{}");
  for (const prf of [new Uint8Array(0), new Uint8Array(31), new Uint8Array(33)]) await assert.rejects(pqProof({ prf, clientDataJSON }), /32 bytes/);
});

test("withPqProof: from a credential or from a library's JSON, the PRF output is stripped and the proof verifies", async () => {
  const pk = passkey();
  const plain = await pk.login({ withPq: false });
  const prfBuf = new Uint8Array(pk.prf()).buffer;
  // @simplewebauthn/browser style: base64url fields, extension results as returned by the browser.
  const libJson = { ...plain, clientExtensionResults: { prf: { results: { first: prfBuf } } } };
  // A PublicKeyCredential stand-in.
  const cred = { toJSON: () => structuredClone({ ...plain, clientExtensionResults: { prf: { results: { first: b64(pk.prf()) } } } }), getClientExtensionResults: () => ({ prf: { results: { first: prfBuf } } }) };
  const rec = (await pqEnroll(base, await withPqProof({ ...(await pk.register({ withPq: false })), clientExtensionResults: { prf: { results: { first: prfBuf } } } }), { userVerified: true })).record;
  for (const sent of [await withPqProof(libJson), await withPqProof(cred)]) {
    assert.equal(sent.clientExtensionResults.prf.results, undefined, "PRF output stripped");
    assert.equal(JSON.stringify(sent).includes(b64(pk.prf())), false);
    assert.deepEqual(await pqVerify(rec, sent, { userVerified: true }), { ok: true, quantumSafe: true });
  }
  assert.equal(libJson.clientExtensionResults.prf.results.first, prfBuf, "the caller's object is not changed");
  const noPrf = await withPqProof(plain);
  assert.equal(noPrf.pq, undefined, "no PRF, no proof");
  await assert.rejects(withPqProof({ getClientExtensionResults: () => ({}) }), /toJSON/);
});

test("atLogin: a login may enroll by default, never with false, and only until the given date", async () => {
  const pk = passkey();
  const login = await pk.login();
  assert.equal((await pqEnroll(base, login, { userVerified: true })).ok, true);
  assert.deepEqual(await pqEnroll(base, login, { userVerified: true, atLogin: false }), { ok: false, reason: "login-enroll-closed" });
  assert.deepEqual(await pqEnroll(base, login, { userVerified: true, atLogin: new Date(Date.now() - 1000) }), { ok: false, reason: "login-enroll-closed" });
  assert.equal((await pqEnroll(base, login, { userVerified: true, atLogin: new Date(Date.now() + 60_000).toISOString() })).ok, true);
  assert.equal((await pqEnroll(base, await pk.register(), { userVerified: true, atLogin: false })).ok, true, "registration always enrolls");
  for (const bad of [null, "soon", 0, {}]) await assert.rejects(pqEnroll(base, login, { userVerified: true, atLogin: bad }), TypeError);
});


test("the stored key is the documented hash, and a change in any of its bytes is a different key", async () => {
  const pk = passkey();
  const reg = await pk.register();
  const rec = (await pqEnroll(base, reg, { userVerified: true })).record;
  assert.equal(rec.pq.key, b64(sha(Buffer.concat([Buffer.from("post-quantum-passkeys/v1\0ml-dsa-44 key\0"), Buffer.from(reg.pq.publicKey, "base64url")]))));
  const login = await pk.login();
  for (const i of [0, 15, 31]) {
    const k = Buffer.from(rec.pq.key, "base64url"); k[i] ^= 1;
    assert.deepEqual(await pqVerify({ ...rec, pq: { ...rec.pq, key: b64(k) } }, login, { userVerified: true }), { ok: false, reason: "pq-wrong-key" }, `byte ${i}`);
  }
});

test("a ceremony that is neither a registration nor a login enrolls nothing", async () => {
  const pk = passkey();
  for (const type of ["webauthn.foo", "payment.get", ""]) {
    assert.deepEqual(await pqEnroll(base, await pk.ceremony(type), { userVerified: true }), { ok: false, reason: "pq-invalid" }, type);
  }
});

test("withPqProof signs a registration as a registration, also when the JSON carries authenticatorData", async () => {
  const pk = passkey();
  const reg = await pk.register({ withPq: false });
  // Browsers' toJSON() and @simplewebauthn/browser include authenticatorData in a registration.
  reg.response.authenticatorData = b64(Buffer.concat([sha("example.com"), Buffer.from([0x45, 0, 0, 0, 0])]));
  const sent = await withPqProof({ ...reg, clientExtensionResults: { prf: { results: { first: b64(pk.prf()) } } } });
  const r = await pqEnroll(base, sent, { userVerified: true });
  assert.equal(r.ok, true);
  assert.deepEqual(await pqVerify(r.record, await pk.login(), { userVerified: true }), { ok: true, quantumSafe: true });
});

test("via records how the key was enrolled, and a record without via still verifies", async () => {
  const pk = passkey();
  const atReg = (await pqEnroll(base, await pk.register(), { userVerified: true })).record;
  assert.equal(atReg.pq.via, "registration");
  const atLogin = (await pqEnroll(base, await pk.login(), { userVerified: true })).record;
  assert.equal(atLogin.pq.via, "login");
  const old = { ...atReg, pq: { alg: atReg.pq.alg, key: atReg.pq.key } };
  assert.deepEqual(await pqVerify(old, await pk.login(), { userVerified: true }), { ok: true, quantumSafe: true }, "a record from before 0.1.4");
});

test("known limit: when the provider derives the PRF secret from the private key, the ES256 key gives the ML-DSA key too", async () => {
  // Google Password Manager's enclave does this for passkeys stored without a
  // PRF secret (Chromium, third_party/cloud_authenticator/processor/src/passkeys.rs):
  // secret = HKDF-SHA256(PKCS#8 of the private key, no salt, "derived PRF HMAC secret"),
  // PRF answer = HMAC-SHA256(secret, SHA-256("WebAuthn PRF\0" || salt)).
  const salt = Buffer.from(PQ_EXTENSION.prf.eval.first, "base64url");
  const prfFrom = (pkcs8) => createHmac("sha256", Buffer.from(hkdfSync("sha256", pkcs8, Buffer.alloc(0), "derived PRF HMAC secret", 32))).update(sha(Buffer.concat([Buffer.from("WebAuthn PRF\0"), salt]))).digest();
  const login = async (prf) => {
    const clientDataJSON = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge: b64(randomBytes(32)), origin: "https://example.com" }));
    const authenticatorData = Buffer.concat([sha("example.com"), Buffer.from([0x05, 0, 0, 0, 0])]);
    return { id: "cred", type: "public-key", clientExtensionResults: {},
      response: { authenticatorData: b64(authenticatorData), clientDataJSON: b64(clientDataJSON), signature: "MEUCIQ" },
      pq: await pqProof({ prf, clientDataJSON, authenticatorData }) };
  };
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const stored = privateKey.export({ format: "der", type: "pkcs8" });
  const rec = (await pqEnroll(base, await login(prfFrom(stored)), { userVerified: true })).record;
  assert.equal(rec.pq.via, "login", "the enroll-at-login case");

  // The attacker has only the private scalar d, as a quantum computer would give it.
  const d = Buffer.from(privateKey.export({ format: "jwk" }).d, "base64url");
  const ecdh = createECDH("prime256v1");
  ecdh.setPrivateKey(d);
  const pub = ecdh.getPublicKey();
  const rebuilt = createPrivateKey({ key: { kty: "EC", crv: "P-256", d: b64(d), x: b64(pub.subarray(1, 33)), y: b64(pub.subarray(33)) }, format: "jwk" }).export({ format: "der", type: "pkcs8" });
  assert.equal(rebuilt.equals(stored), true, "PKCS#8 rebuilt byte for byte");
  assert.deepEqual(await pqVerify(rec, await login(prfFrom(rebuilt)), { userVerified: true }), { ok: true, quantumSafe: true }, "accepted: the ML-DSA layer cannot tell");
});
