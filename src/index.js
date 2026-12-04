// Store a hash of each passkey's public key instead of the key. A quantum
// computer needs the public key to forge a passkey's signature; a leaked
// database of hashes gives it nothing. At login the key is recovered from the
// signature, checked against the hash, and handed to your WebAuthn library.
import { recover, isPoint, derToRaw } from "./p256.js";
import { decodeCoseKey, encodeCoseKey, p256Point } from "./cose.js";
import { commit, pickKey } from "./match.js";
import { TAG, subtle, b64url, unb64url, bytes, sha256, concat, equal } from "./util.js";
export { PQ_EXTENSION, pqEnroll, pqVerify } from "./pq.js";

const SPKI_P256 = Uint8Array.from([0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00]);
const SPKI_ED25519 = Uint8Array.from([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00]);
const RS256 = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };

/** TLS options for a Node https server that accepts only hybrid post-quantum key exchange. */
export const POST_QUANTUM_TLS = Object.freeze({ ecdhCurve: "X25519MLKEM768", minVersion: "TLSv1.3" });


const aad = (alg) => concat(TAG, new TextEncoder().encode(`sealed\0${alg}`));
function sealKey(secret) {
  if (!(secret instanceof Uint8Array) || secret.length !== 32) throw new TypeError("secret must be 32 random bytes, kept outside the database");
  return subtle.importKey("raw", secret, "AES-GCM", false, ["encrypt", "decrypt"]);
}

/** The P-256 point a stored public key stands for, or null for any other key type. */
function pointOf(key) {
  if (key.length === 91 && equal(key.subarray(0, 26), SPKI_P256)) return key.slice(26);
  if (key[0] >> 5 === 5) return p256Point(decodeCoseKey(key));
  return null;
}

/** A WebCrypto verifier for a key that cannot be recovered from a signature: EdDSA (Ed25519) or RS256. */
async function verifier(key) {
  try {
    if (key.length === 44 && equal(key.subarray(0, 12), SPKI_ED25519)) return { alg: -8, key: await subtle.importKey("raw", key.slice(12), "Ed25519", false, ["verify"]) };
    if (key[0] >> 5 === 5) {
      const m = decodeCoseKey(key), x = m.get(-2), n = m.get(-1);
      if (m.get(1) === 1 && m.get(3) === -8 && n === 6 && x instanceof Uint8Array && x.length === 32) return { alg: -8, key: await subtle.importKey("raw", x, "Ed25519", false, ["verify"]) };
      if (m.get(1) === 3 && m.get(3) === -257 && n instanceof Uint8Array && x instanceof Uint8Array) return { alg: -257, key: await subtle.importKey("jwk", { kty: "RSA", n: b64url(n), e: b64url(x) }, RS256, false, ["verify"]) };
      return null;
    }
    return { alg: -257, key: await subtle.importKey("spki", key, RS256, false, ["verify"]) };
  } catch {
    return null;
  }
}

/**
 * A sealed key as COSE_Key bytes, the form WebAuthn libraries verify with:
 * stored COSE comes back unchanged, SPKI (as browsers' getPublicKey() gives
 * it) is re-encoded, so reveal() always returns COSE, as it does for ES256.
 */
async function asCose(key, alg) {
  if (key[0] >> 5 === 5) return key;
  if (alg === -8) return encodeCoseKey([[1, 1], [3, -8], [-1, 6], [-2, key.slice(12)]]);
  const jwk = await subtle.exportKey("jwk", await subtle.importKey("spki", key, RS256, true, ["verify"]));
  return encodeCoseKey([[1, 3], [3, -257], [-1, unb64url(jwk.n)], [-2, unb64url(jwk.e)]]);
}

// The signed bytes and signature of a WebAuthn assertion, or null if it is not one.
async function signedData(assertion) {
  try {
    const { authenticatorData, clientDataJSON, signature } = assertion;
    return { signed: concat(bytes(authenticatorData), await sha256(bytes(clientDataJSON))), sig: bytes(signature) };
  } catch {
    return null;
  }
}

async function unseal(record, secret) {
  if ("commitment" in record) throw new TypeError("record is both sealed and hashed");
  const blob = unb64url(record.sealed);
  if (blob.length < 12 + 16) throw new TypeError("sealed record is truncated");
  try {
    return new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: blob.subarray(0, 12), additionalData: aad(record.alg) }, await sealKey(secret), blob.subarray(12)));
  } catch (e) {
    if (e instanceof TypeError) throw e;
    throw new Error("could not unseal the public key: wrong secret or an altered record");
  }
}

/**
 * The record to store instead of `publicKey` (COSE_Key bytes as WebAuthn
 * libraries keep them, or SPKI DER as browsers' getPublicKey() returns).
 * ES256 keys become a hash. EdDSA (Ed25519) and RS256 keys cannot be
 * recovered from a signature, so they are sealed with AES-256-GCM under
 * `secret`, which must live outside the database. Other key types throw.
 */
export async function protect(publicKey, { secret } = {}) {
  const key = bytes(publicKey);
  const point = pointOf(key);
  if (point) {
    if (!isPoint(point)) throw new TypeError("not a valid P-256 public key");
    return { v: 1, alg: -7, commitment: b64url(await commit(point)) };
  }
  const v = await verifier(key);
  if (!v) throw new TypeError("unsupported public key: ES256, EdDSA (Ed25519) or RS256 only");
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad(v.alg) }, await sealKey(secret), key));
  return { v: 1, alg: v.alg, sealed: b64url(concat(iv, ct)) };
}

/**
 * The public key for this login, or null when the assertion's signature does
 * not verify under this record's key. Non-null is NOT a successful login: pass
 * the key to your WebAuthn library, which still checks challenge, origin,
 * rpId, flags and counter. Never store the returned key. Bad assertion data
 * gives null; a broken record or a wrong `secret` throws (a server fault).
 */
export async function reveal(record, assertion, { secret } = {}) {
  if (!record || record.v !== 1) throw new TypeError("not a post-quantum-passkeys record");
  if (typeof record.sealed === "string") {
    const key = await unseal(record, secret);
    const v = await verifier(key);
    if (!v) throw new TypeError("sealed key no longer imports");
    const a = await signedData(assertion);
    if (!a) return null;
    const ok = await subtle.verify(v.alg === -8 ? "Ed25519" : RS256, v.key, a.sig, a.signed).catch(() => false);
    return ok ? asCose(key, v.alg) : null;
  }
  const commitment = unb64url(record.commitment);
  if (record.alg !== -7 || commitment.length !== 32) throw new TypeError("record has no valid commitment");
  const a = await signedData(assertion);
  const raw = a && derToRaw(a.sig);
  if (!raw) return null;
  return pickKey(recover(await sha256(a.signed), a.sig), commitment, raw, a.signed);
}

/** Move a sealed record to a new secret (rotation); everything else in the record is kept. Hashed records need no secret and come back unchanged. */
export async function reseal(record, { secret, newSecret }) {
  if (!record || record.v !== 1) throw new TypeError("not a post-quantum-passkeys record");
  if (typeof record.sealed !== "string") return record;
  return { ...record, ...(await protect(await unseal(record, secret), { secret: newSecret })) };
}

/**
 * Note that this passkey's public key may have been seen outside a
 * post-quantum channel (for example a cross-device QR login, or a login over
 * classic TLS). Ask the user for a new passkey and retire this one in time.
 */
export const markExposed = (record, reason, now = new Date()) =>
  record.exposed ? record : { ...record, exposed: { at: now.toISOString(), reason: String(reason) } };
