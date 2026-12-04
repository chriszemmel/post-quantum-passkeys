// Layer two: a post-quantum signature on every login, from the passkey people
// already have.
//
// A passkey with the WebAuthn PRF extension returns HMAC-SHA-256 of a salt
// under a secret that only the passkey holds. In the browser that output
// becomes the seed of an ML-DSA-44 key (FIPS 204), which signs the same
// authenticatorData and clientDataJSON the passkey's ES256 signature covers.
// The server keeps a hash of the ML-DSA public key and verifies both
// signatures. Someone who computes the ES256 private key with a quantum
// computer still cannot sign with ML-DSA: that needs the passkey itself.
// The server never sees the PRF output, only signatures. The page's own
// JavaScript does see it: a script injected into the page (XSS, a hostile
// extension or dependency) can take it, and then this key is lost for good.
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import { TAG, b64url, bytes, sha256, concat, equal } from "./util.js";

const enc = new TextEncoder();
const label = (s) => enc.encode(`ml-dsa-44 ${s}\0`);
// SHA-256(TAG || "ml-dsa-44 prf salt"), fixed for every credential so that
// usernameless and autofill logins work (no per-credential salt to look up).
const PRF_SALT = "l5XF2vTRcxuECiQvn1x7BgktffPiTfUmsw-uEUy0MbM";

/** Merge into the `extensions` of both registration and login options. */
export const PQ_EXTENSION = Object.freeze({ prf: Object.freeze({ eval: Object.freeze({ first: PRF_SALT }) }) });

// What the ML-DSA signature covers: the ceremony itself, so it cannot be replayed.
async function message(clientDataJSON, authenticatorData) {
  const cd = await sha256(clientDataJSON);
  return authenticatorData ? concat(TAG, label("login"), authenticatorData, cd) : concat(TAG, label("register"), cd);
}

/**
 * The browser half: sign a ceremony with the ML-DSA key derived from the PRF
 * output. `authenticatorData` is given for a login, omitted at registration.
 * Our copies of the seed and secret key are zeroed afterwards; the browser
 * keeps its own copy of the PRF output on the credential object.
 */
export async function pqProof({ prf, clientDataJSON, authenticatorData }) {
  const out = bytes(prf);
  if (out.length !== 32) throw new TypeError("a PRF output is 32 bytes");
  const seed = await sha256(TAG, label("seed"), out);
  const { publicKey, secretKey } = ml_dsa44.keygen(seed);
  try {
    const signature = ml_dsa44.sign(await message(bytes(clientDataJSON), authenticatorData && bytes(authenticatorData)), secretKey);
    return { publicKey: b64url(publicKey), signature: b64url(signature) };
  } finally {
    seed.fill(0);
    secretKey.fill(0);
  }
}

const keyHash = async (publicKey) => b64url(await sha256(TAG, label("key"), publicKey));

// The ceremony as signed, or a reason it cannot be checked.
async function ceremony(response) {
  let cdj, type, pk, sig, ad;
  try {
    cdj = bytes(response.response.clientDataJSON);
    type = JSON.parse(new TextDecoder().decode(cdj)).type;
  } catch {
    throw new TypeError("response has no readable clientDataJSON: pass the verified credential JSON");
  }
  // The PRF output in what reached the server means the client skipped withPqProof.
  if (response.clientExtensionResults?.prf?.results) return { reason: "prf-output-sent" };
  if (!response.pq) return { reason: "pq-missing" };
  try {
    pk = bytes(response.pq.publicKey);
    sig = bytes(response.pq.signature);
    if (type === "webauthn.get") ad = bytes(response.response.authenticatorData);
    else if (type !== "webauthn.create") return { reason: "pq-invalid" };
  } catch {
    return { reason: "pq-invalid" };
  }
  if (pk.length !== 1312 || sig.length !== 2420) return { reason: "pq-invalid" };
  return { type, pk, sig, msg: await message(cdj, ad) };
}

// The last moment a login may enroll, as a time in ms: Infinity, -Infinity or a date.
function loginWindow(atLogin) {
  if (atLogin === true) return Infinity;
  if (atLogin === false) return -Infinity;
  const t = atLogin instanceof Date ? atLogin.getTime() : typeof atLogin === "string" ? Date.parse(atLogin) : NaN;
  if (Number.isNaN(t)) throw new TypeError("atLogin is true, false or a date");
  return t;
}
function check(userVerified) {
  if (typeof userVerified !== "boolean") throw new TypeError("pass userVerified from your WebAuthn library's verification result");
}

/**
 * Attach the ML-DSA key to a record, from a ceremony your WebAuthn library has
 * already verified. Call it at registration, or at a login if the passkey gave
 * no PRF at registration (many do not). Enrolling at a login trusts that
 * login, so it is only safe while nobody can forge ES256 yet: enroll everyone
 * now. A record that has a key is refused ("already-enrolled"): a key is never
 * replaced, because whoever could replace it could take the account. To start
 * over, the user registers a new passkey.
 * `atLogin` decides whether a login may enroll: true (the default), false
 * (only registration enrolls), or a date after which logins no longer do.
 * Only a missing `pq` means "not enrolled yet". Any other value, null
 * included, counts as enrolled, so a damaged record never reads as empty.
 * The new `pq.via` says how the key was enrolled: "registration" or "login".
 * Records from before 0.1.4 have no `via`.
 * Returns { ok: true, record } or { ok: false, reason }.
 */
export async function pqEnroll(record, response, { userVerified, atLogin = true } = {}) {
  check(userVerified);
  const until = loginWindow(atLogin);
  if (!record || record.v !== 1) throw new TypeError("not a post-quantum-passkeys record");
  if (record.pq !== undefined) return { ok: false, reason: "already-enrolled" };
  if (!userVerified) return { ok: false, reason: "user-verification-required" };
  const c = await ceremony(response);
  if (c.reason) return { ok: false, reason: c.reason };
  if (c.type === "webauthn.get" && !(Date.now() < until)) return { ok: false, reason: "login-enroll-closed" };
  if (!ml_dsa44.verify(c.sig, c.msg, c.pk)) return { ok: false, reason: "pq-invalid" };
  return { ok: true, record: { ...record, pq: { alg: "ML-DSA-44", key: await keyHash(c.pk), via: c.type === "webauthn.get" ? "login" : "registration" } } };
}

/**
 * Check a login's ML-DSA signature, after your WebAuthn library has verified
 * the ES256 one. Never changes the record. Returns
 *   { ok: true, quantumSafe: true }   both signatures hold,
 *   { ok: true, quantumSafe: false }  the record has no ML-DSA key (yet),
 *   { ok: false, reason }             refuse: once a record has a key, never
 *                                     fall back to the ES256 signature alone.
 * With `require: true` a record without a key is refused ("pq-not-enrolled"):
 * an account is only as strong as its weakest passkey, so require it once
 * every passkey on the account is enrolled.
 */
export async function pqVerify(record, response, { userVerified, require = false } = {}) {
  check(userVerified);
  if (!record || record.v !== 1) throw new TypeError("not a post-quantum-passkeys record");
  if (record.pq === undefined) return require ? { ok: false, reason: "pq-not-enrolled" } : { ok: true, quantumSafe: false };
  if (!record.pq || record.pq.alg !== "ML-DSA-44" || bytes(record.pq.key).length !== 32) throw new TypeError("record has a broken pq entry");
  if (!userVerified) return { ok: false, reason: "user-verification-required" };
  const c = await ceremony(response);
  if (c.reason) return { ok: false, reason: c.reason };
  if (c.type !== "webauthn.get") return { ok: false, reason: "pq-invalid" };
  if (!equal(bytes(await keyHash(c.pk)), bytes(record.pq.key))) return { ok: false, reason: "pq-wrong-key" };
  if (!ml_dsa44.verify(c.sig, c.msg, c.pk)) return { ok: false, reason: "pq-invalid" };
  return { ok: true, quantumSafe: true };
}
