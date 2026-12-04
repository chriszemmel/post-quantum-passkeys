// End to end in Chromium with a virtual passkey and @simplewebauthn/server,
// the way an app integrates this: the database row never holds the passkey's
// public key, and every login also carries an ML-DSA-44 signature from a key
// the browser derives from the passkey's PRF output.
// Run: npm run test:browser (needs the `playwright` package and its Chromium).
import { createRequire } from "node:module";
import { createServer } from "node:http";
import https from "node:https";
import { readFileSync } from "node:fs";
import { createHash, createPrivateKey, sign, randomBytes } from "node:crypto";
import assert from "node:assert/strict";
import { generateRegistrationOptions, verifyRegistrationResponse, generateAuthenticationOptions, verifyAuthenticationResponse } from "@simplewebauthn/server";
import { protect, reveal, PQ_EXTENSION, pqEnroll, pqVerify, POST_QUANTUM_TLS } from "../src/index.js";
import { pqProof } from "../src/pq.js";

const { chromium } = createRequire(import.meta.url)("playwright");
const secret = globalThis.crypto.getRandomValues(new Uint8Array(32));
const root = new URL("../", import.meta.url);

// The page loads the package's browser half as an app would, unbundled.
const noble = Object.fromEntries(["post-quantum", "hashes", "curves", "ciphers"].map((p) => [`@noble/${p}/`, `/node_modules/@noble/${p}/`]));
noble["@simplewebauthn/browser"] = "/node_modules/@simplewebauthn/browser/esm/index.js";
const page = `<!DOCTYPE html><script type="importmap">${JSON.stringify({ imports: noble })}</script><script type="module">
import { withPqProof } from "/src/browser.js";
import { startRegistration, startAuthentication } from "@simplewebauthn/browser";
// @simplewebauthn/browser passes extensions through unchanged: the PRF salt must be bytes.
const salt = (o) => ({ ...o, extensions: { prf: { eval: { first: Uint8Array.from(atob(o.extensions.prf.eval.first.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0)) } } } });
window.libRegister = async (json) => withPqProof(await startRegistration({ optionsJSON: salt(json) }));
window.libLogin = async (json) => withPqProof(await startAuthentication({ optionsJSON: salt(json) }));
window.register = async (json) => withPqProof(await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(json) }));
window.login = async (json) => withPqProof(await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(json) }));
window.ready = true;
</script>`;
const http = createServer((q, r) => {
  if (q.url === "/") { r.writeHead(200, { "content-type": "text/html" }); return r.end(page); }
  if (!/^\/(src|node_modules\/@noble|node_modules\/@simplewebauthn\/browser\/esm)\/[\w@./-]+\.js$/.test(q.url) || q.url.includes("..")) { r.writeHead(404); return r.end(); }
  r.writeHead(200, { "content-type": "text/javascript" });
  r.end(readFileSync(new URL(`.${q.url}`, root)));
});
await new Promise((r) => http.listen(0, "localhost", r));
const origin = `http://localhost:${http.address().port}`;
const fx = (f) => readFileSync(new URL(`./fixtures/${f}`, import.meta.url));
const pq = https.createServer({ key: fx("localhost.key"), cert: fx("localhost.crt"), ...POST_QUANTUM_TLS }, (_q, r) => r.end("ok"));
await new Promise((r) => pq.listen(0, "localhost", r));

const browser = await chromium.launch();
try {
  const p = await browser.newPage();
  const cdp = await p.context().newCDPSession(p);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, hasPrf: true } });
  await p.goto(origin);
  await p.waitForFunction(() => window.ready);

  // The database: what a server keeps per credential. No public key column.
  const db = new Map();
  const register = async (algs, via = "register") => {
    const options = await generateRegistrationOptions({ rpName: "demo", rpID: "localhost", userName: "alice", supportedAlgorithmIDs: algs, authenticatorSelection: { residentKey: "required", userVerification: "required" } });
    options.extensions = { ...options.extensions, ...PQ_EXTENSION };
    const response = await p.evaluate(([f, o]) => window[f](o), [via, options]);
    assert.equal(response.clientExtensionResults.prf?.results, undefined, "the PRF output is not sent");
    const v = await verifyRegistrationResponse({ response, expectedChallenge: options.challenge, expectedOrigin: origin, expectedRPID: "localhost" });
    assert.equal(v.verified, true);
    const { id, publicKey, counter } = v.registrationInfo.credential;
    const enrolled = await pqEnroll(await protect(publicKey, { secret }), response, { userVerified: v.registrationInfo.userVerified });
    assert.equal(enrolled.ok, true, `enrolled at registration: ${enrolled.reason}`);
    db.set(id, { record: enrolled.record, counter });
    return id;
  };

  let recorded; // the last real login as it crossed the wire, for the replay attack below
  // The server's login handler. `forge` stands in for the browser, as an attacker would.
  const login = async (id, forge, via = "login") => {
    const options = await generateAuthenticationOptions({ rpID: "localhost", allowCredentials: id ? [{ id }] : [], userVerification: "required" });
    options.extensions = PQ_EXTENSION;
    const response = forge ? await forge(options) : await p.evaluate(([f, o]) => window[f](o), [via, options]);
    if (!forge) recorded = response;
    const row = db.get(response.id);
    const publicKey = await reveal(row.record, response.response, { secret });
    if (!publicKey) return { verified: false, stage: "reveal" };
    const v = await verifyAuthenticationResponse({ response, expectedChallenge: options.challenge, expectedOrigin: origin, expectedRPID: "localhost", requireUserVerification: true, credential: { id: response.id, publicKey, counter: row.counter } });
    if (!v.verified) return { verified: false, stage: "signature" };
    const q = await pqVerify(row.record, response, { userVerified: v.authenticationInfo.userVerified });
    if (!q.ok) return { verified: false, stage: "pq", reason: q.reason, es256Accepted: true };
    row.counter = v.authenticationInfo.newCounter;
    return { verified: true, quantumSafe: q.quantumSafe, id: response.id };
  };

  const es256 = await register([-7]);
  assert.deepEqual(Object.keys(db.get(es256).record).sort(), ["alg", "commitment", "pq", "v"], "ES256: two hashes, no key");
  for (let i = 1; i <= 3; i++) {
    const r = await login(es256);
    assert.deepEqual(r, { verified: true, quantumSafe: true, id: es256 }, `ES256 login ${i}`);
    console.log(`Login ${i}: ES256 key from the stored hash, ML-DSA-44 signature verified`);
  }
  const usernameless = await login(undefined);
  assert.deepEqual(usernameless, { verified: true, quantumSafe: true, id: es256 }, "usernameless login: one PRF salt for every credential");
  console.log("Usernameless login: ES256 and ML-DSA-44 verified");

  // The quantum attacker: assume the ES256 private key itself has been computed.
  // CDP hands out the virtual passkey's private key, which no real one would.
  const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
  const stolen = createPrivateKey({ key: Buffer.from(credentials.find((c) => Buffer.from(c.credentialId, "base64").toString("base64url") === es256).privateKey, "base64"), format: "der", type: "pkcs8" });
  const forged = (pqFrom) => async (options) => {
    const clientDataJSON = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge: options.challenge, origin, crossOrigin: false }));
    const authenticatorData = Buffer.concat([createHash("sha256").update("localhost").digest(), Buffer.from([0x05, 0, 0, 0x10, 0])]);
    const signature = sign("sha256", Buffer.concat([authenticatorData, createHash("sha256").update(clientDataJSON).digest()]), stolen);
    const b64 = (b) => b.toString("base64url");
    const json = { id: es256, rawId: es256, type: "public-key", authenticatorAttachment: "platform", clientExtensionResults: {},
      response: { authenticatorData: b64(authenticatorData), clientDataJSON: b64(clientDataJSON), signature: b64(signature) } };
    if (pqFrom?.signature) json.pq = pqFrom; // replay a recorded proof
    else if (pqFrom) json.pq = await pqProof({ prf: pqFrom, clientDataJSON, authenticatorData });
    return json;
  };
  const attacks = [[null, "pq-missing", "no proof"], [randomBytes(32), "pq-wrong-key", "own ML-DSA key"], [recorded.pq, "pq-invalid", "replayed real proof"]];
  for (const [pqFrom, reason, how] of attacks) {
    const r = await login(es256, forged(pqFrom));
    assert.deepEqual(r, { verified: false, stage: "pq", reason, es256Accepted: true }, "the forged ES256 signature passes, ML-DSA refuses");
    console.log(`Forged login, stolen ES256 key + ${how}: ES256 accepted, refused by ML-DSA-44 (${reason})`);
  }
  // Swapping in the attacker's ML-DSA key through enrollment is refused too.
  const takeover = await pqEnroll(db.get(es256).record, await forged(randomBytes(32))((await generateAuthenticationOptions({ rpID: "localhost" }))), { userVerified: true });
  assert.deepEqual(takeover, { ok: false, reason: "already-enrolled" });
  console.log("Re-enrolling the attacker's own ML-DSA key: refused (already-enrolled)");
  assert.equal((await login(es256)).verified, true, "the real passkey still logs in after the attack");

  // Another credential's record must not unlock this one.
  const other = await register([-7]);
  const saved = db.get(es256).record;
  db.get(es256).record = db.get(other).record;
  assert.equal((await login(es256)).verified, false, "a foreign record reveals nothing");
  db.get(es256).record = { ...saved, pq: db.get(other).record.pq };
  assert.deepEqual(await login(es256), { verified: false, stage: "pq", reason: "pq-wrong-key", es256Accepted: true }, "a foreign ML-DSA key is refused");
  db.get(es256).record = saved;

  // RS256 cannot be recovered from a signature: sealed instead, still works.
  const rs256 = await register([-257]);
  assert.deepEqual(Object.keys(db.get(rs256).record).sort(), ["alg", "pq", "sealed", "v"]);
  assert.deepEqual(await login(rs256), { verified: true, quantumSafe: true, id: rs256 }, "RS256 through the sealed key, ML-DSA-44 verified");
  console.log("RS256 login: sealed key, ML-DSA-44 signature verified");

  // The same flow through @simplewebauthn/browser, whose registration JSON
  // also carries authenticatorData.
  // Chromium's virtual authenticator refuses a fourth passkey in this run, so
  // this flow gets a fresh one.
  await cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId });
  await cdp.send("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, hasPrf: true } });
  const viaLib = await register([-7], "libRegister");
  assert.deepEqual(await login(viaLib, undefined, "libLogin"), { verified: true, quantumSafe: true, id: viaLib }, "@simplewebauthn/browser");
  console.log("@simplewebauthn/browser: enrolled at registration, ES256 and ML-DSA-44 verified at login");

  // The browser reaches a post-quantum-only TLS server.
  const tls = await browser.newPage({ ignoreHTTPSErrors: true });
  assert.equal((await tls.goto(`https://localhost:${pq.address().port}/`)).status(), 200);
  console.log("Chromium connected to a POST_QUANTUM_TLS server (X25519MLKEM768 only)");
  console.log("browser e2e: ok");
} finally {
  await browser.close();
  http.close();
  pq.close();
}
