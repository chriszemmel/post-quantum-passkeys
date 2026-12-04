// Mutation check for the test suite: each mutant below is one deliberate,
// security-meaningful bug. For each, a copy of the repo gets that one change
// and `node --test` runs on it; the suite must fail ("killed"). A mutant the
// suite does not notice ("survived") is a gap in the tests.
//
//   node test/mutants.mjs            run every mutant
//   node test/mutants.mjs <repo>     run against another checkout
//
// Zero dependencies. Every `find` must occur exactly once in its file, or the
// run stops before testing anything (a mutant that changes nothing proves nothing).
import { execFile } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { availableParallelism, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = process.argv[2] ? resolve(process.argv[2]) : fileURLToPath(new URL("..", import.meta.url));
const TIMEOUT_MS = 120_000;

const M = (file, find, replace, why) => ({ file, find, replace, why });
const mutants = [
  // P-256 curve arithmetic and key recovery (src/p256.js)
  M("src/p256.js", "3n * mod(X - delta, p)", "2n * mod(X - delta, p)", "doubling formula wrong (curve a = -3 broken)"),
  M("src/p256.js", "27d2604bn", "27d2604cn", "curve constant b off by one"),
  M("src/p256.js", "if (!P) return Q;", "if (!P) return null;", "point at infinity absorbs every addition"),
  M("src/p256.js", "for (const x of [r, r + n])", "for (const x of [r])", "r + n candidate for R.x never tried"),
  M("src/p256.js", "if (x >= p) continue;", "", "R.x >= p not skipped (reduced into a wrong point)"),
  M("src/p256.js", "if ((y * y) % p !== y2) continue;", "", "no square-root check: R may be off the curve"),
  M("src/p256.js", "for (const yy of [y, p - y])", "for (const yy of [y])", "only one y parity for R"),
  M("src/p256.js", "if (!Q) continue;", "", "recovered point at infinity not skipped (throws on a crafted signature)"),
  M("src/p256.js", "const e = toBig(digest);", "const e = toBig(digest.subarray(0, 31));", "hash-to-integer truncated"),
  M("src/p256.js", "x <= 0n || x >= n", "x <= 0n || x > n", "r or s equal to n accepted"),
  M("src/p256.js", "if (sig[0] !== 0x30 || sig[1] !== sig.length - 2) return null;", "if (sig[0] !== 0x30) return null;", "DER: SEQUENCE length not checked"),
  M("src/p256.js", "return o === sig.length ? out : null;", "return out;", "DER: bytes after the two INTEGERs accepted"),
  M("src/p256.js", "if (v[0] & 0x80) return null; // negative", "", "DER: negative INTEGER accepted"),
  M("src/p256.js", "if (len > 1 && v[0] === 0 && !(v[1] & 0x80)) return null; // not minimal", "", "DER: non-minimal INTEGER accepted"),
  M("src/p256.js", "if (sig[o] !== 0x02) return null;", "", "DER: INTEGER tag not checked"),
  M("src/p256.js", "x < p && y < p && mod", "y < p && mod", "point with x >= p accepted"),
  M("src/p256.js", "mod(y * y - (x * x * x - 3n * x + b), p) === 0n", "true", "off-curve point accepted"),

  // Commitment and the WebCrypto safety net (src/match.js, src/util.js)
  M("src/match.js", '"es256\\0"', '"ES256\\0"', "commitment domain tag changed (stored records stop matching)"),
  M("src/match.js", "if (!equal(await commit(point), commitment)) continue;", "", "commitment hash check skipped"),
  M("src/match.js", '(await subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, raw, signed))', "true", "WebCrypto second verification skipped"),
  M("src/util.js", '"post-quantum-passkeys/v1\\0"', '"post-quantum-passkeys/v2\\0"', "global domain tag changed"),
  M("src/util.js", "d |= a[i] ^ b[i]", "d = a[i] ^ b[i]", "equal() compares only the last byte"),

  // COSE / CBOR strictness (src/cose.js)
  M("src/cose.js", 'typeof k !== "number" || map.has(k)', 'typeof k !== "number"', "duplicate COSE label accepted"),
  M("src/cose.js", 'if (o !== bytes.length) throw new TypeError("trailing bytes after COSE key");', "", "trailing bytes after COSE key accepted"),

  // protect / reveal / reseal (src/index.js)
  M("src/index.js", "`sealed\\0${alg}`", "`sealed\\0`", "AES-GCM AAD no longer binds the algorithm"),
  M("src/index.js", 'return subtle.importKey("raw", secret, "AES-GCM"', 'return subtle.importKey("raw", new Uint8Array(32), "AES-GCM"', "seal key ignores the secret (wrong secret accepted)"),
  M("src/index.js", " || secret.length !== 32", "", "secret length not enforced"),
  M("src/index.js", 'if ("commitment" in record) throw new TypeError("record is both sealed and hashed");', "", "record both sealed and hashed accepted"),
  M("src/index.js", "return ok ? asCose(key, v.alg) : null;", "return asCose(key, v.alg);", "sealed key returned without checking the signature"),
  M("src/index.js", "record.alg !== -7 || commitment.length", "commitment.length", "hashed record's alg not checked"),
  M("src/index.js", "key.length === 91 && equal(key.subarray(0, 26), SPKI_P256)", "key.length === 91", "SPKI prefix not checked: any 91 bytes read as P-256"),
  M("src/index.js", 'if (!isPoint(point)) throw new TypeError("not a valid P-256 public key");', "", "protect accepts an off-curve key"),
  M("src/index.js", "n === 6 && ", "", "OKP key with a non-Ed25519 curve (X25519) accepted as Ed25519"),
  M("src/index.js", "{ ...record, ...(await protect(await unseal(record, secret), { secret: newSecret })) }", "{ ...(await protect(await unseal(record, secret), { secret: newSecret })), ...record }", "reseal keeps the old seal (rotation is a no-op)"),

  // ML-DSA layer (src/pq.js)
  M("src/pq.js", 'concat(TAG, label("login"), authenticatorData, cd)', 'concat(TAG, label("register"), authenticatorData, cd)', "login message uses the registration label"),
  M("src/pq.js", 'concat(TAG, label("login"), authenticatorData, cd)', 'concat(TAG, label("login"), cd)', "proof does not cover authenticatorData"),
  M("src/pq.js", "const cd = await sha256(clientDataJSON);", "const cd = await sha256(new Uint8Array(0));", "proof does not cover clientDataJSON (challenge)"),
  M("src/pq.js", 'label("seed")', 'label("key")', "seed derivation label changed"),
  M("src/pq.js", 'sha256(TAG, label("key"), publicKey)', 'sha256(TAG, label("pk"), publicKey)', "stored key-hash label changed (enrolled records stop matching)"),
  M("src/pq.js", 'if (out.length !== 32) throw new TypeError("a PRF output is 32 bytes");', "", "PRF output of any length used as seed"),
  M("src/pq.js", 'if (response.clientExtensionResults?.prf?.results) return { reason: "prf-output-sent" };', "", "PRF output sent to the server not refused"),
  M("src/pq.js", 'else if (type !== "webauthn.create") return { reason: "pq-invalid" };', "", "any non-login clientDataJSON type treated as registration"),
  M("src/pq.js", 'if (pk.length !== 1312 || sig.length !== 2420) return { reason: "pq-invalid" };', "", "ML-DSA key/signature lengths not checked"),
  M("src/pq.js", 'if (record.pq !== undefined) return { ok: false, reason: "already-enrolled" };', "", "enroll replaces an existing ML-DSA key"),
  M("src/pq.js", "record.pq !== undefined", "record.pq", "enroll overwrites a damaged (falsy) pq entry"),
  M("src/pq.js", 'return { ok: false, reason: "already-enrolled" };\n  if (!userVerified) return { ok: false, reason: "user-verification-required" };', 'return { ok: false, reason: "already-enrolled" };', "enroll skips user verification"),
  M("src/pq.js", 'typeof userVerified !== "boolean"', "userVerified === undefined", 'userVerified accepted as any truthy value ("false", 1)'),
  M("src/pq.js", 'if (c.type === "webauthn.get" && !(Date.now() < until)) return { ok: false, reason: "login-enroll-closed" };', "", "atLogin window ignored"),
  M("src/pq.js", "if (atLogin === false) return -Infinity;", "if (atLogin === false) return Infinity;", "atLogin: false still lets a login enroll"),
  M("src/pq.js", 'if (!ml_dsa44.verify(c.sig, c.msg, c.pk)) return { ok: false, reason: "pq-invalid" };\n  return { ok: true, record:', "return { ok: true, record:", "enroll skips the ML-DSA signature check"),
  M("src/pq.js", 'via: c.type === "webauthn.get" ? "login" : "registration"', 'via: "registration"', "a key enrolled at a login recorded as enrolled at registration"),
  M("src/pq.js", "if (record.pq === undefined) return require", "if (!record.pq) return require", "damaged (falsy) pq entry reads as not enrolled"),
  M("src/pq.js", 'require ? { ok: false, reason: "pq-not-enrolled" } : { ok: true, quantumSafe: false }', "{ ok: true, quantumSafe: false }", "require: true ignored"),
  M("src/pq.js", 'record.pq.alg !== "ML-DSA-44" || ', "", "record pq alg not checked"),
  M("src/pq.js", 'throw new TypeError("record has a broken pq entry");\n  if (!userVerified) return { ok: false, reason: "user-verification-required" };', 'throw new TypeError("record has a broken pq entry");', "verify skips user verification"),
  M("src/pq.js", 'if (c.reason) return { ok: false, reason: c.reason };\n  if (c.type !== "webauthn.get")', 'if (c.reason) return { ok: true, quantumSafe: false };\n  if (c.type !== "webauthn.get")', "enrolled record falls back to ES256 when the proof is missing"),
  M("src/pq.js", 'if (c.type !== "webauthn.get") return { ok: false, reason: "pq-invalid" };', "", "a registration proof accepted as a login"),
  M("src/pq.js", 'if (!equal(bytes(await keyHash(c.pk)), bytes(record.pq.key))) return { ok: false, reason: "pq-wrong-key" };', "", "key hash compare skipped (any ML-DSA key accepted)"),
  M("src/pq.js", 'if (!ml_dsa44.verify(c.sig, c.msg, c.pk)) return { ok: false, reason: "pq-invalid" };\n  return { ok: true, quantumSafe: true };', "return { ok: true, quantumSafe: true };", "verify skips the ML-DSA signature check"),

  // Browser half (src/browser.js)
  M("src/browser.js", "if (json.clientExtensionResults?.prf) delete json.clientExtensionResults.prf.results;", "", "PRF output left in the JSON sent to the server"),
  M("src/browser.js", "delete json.clientExtensionResults.prf.results;", "delete json.clientExtensionResults.prf.results.first;", "second PRF output left in the JSON"),
  M("src/browser.js", '"signature" in r ? r.authenticatorData : undefined', "r.authenticatorData", "registration signed as a login when its JSON has authenticatorData"),
];

// Refuse to run if any mutant would not change exactly one place.
const sources = new Map();
const source = (f) => sources.get(f) ?? sources.set(f, readFileSync(join(ROOT, f), "utf8")).get(f);
for (const [i, m] of mutants.entries()) {
  const count = source(m.file).split(m.find).length - 1;
  if (count !== 1 || m.find === m.replace) {
    console.error(`mutant ${i + 1} (${m.why}): "${m.find}" occurs ${count} times in ${m.file}, expected exactly once`);
    process.exit(2);
  }
}

// A fresh copy of the repo with at most one mutant applied; resolves to true when the suite passes.
async function suitePasses(m) {
  const dir = mkdtempSync(join(tmpdir(), "pqp-mutant-"));
  try {
    for (const p of ["src", "test", "package.json"]) cpSync(join(ROOT, p), join(dir, p), { recursive: true });
    symlinkSync(join(ROOT, "node_modules"), join(dir, "node_modules"), "dir");
    if (m) writeFileSync(join(dir, m.file), source(m.file).replace(m.find, () => m.replace));
    return await new Promise((done) => execFile(process.execPath, ["--test", "test/*.test.js"], { cwd: dir, timeout: TIMEOUT_MS }, (err) => done(!err)));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const started = Date.now();
if (!(await suitePasses(null))) {
  console.error("the unmutated suite fails: fix that first, every mutant would read as killed");
  process.exit(2);
}

const results = new Array(mutants.length);
let next = 0;
const worker = async () => {
  while (next < mutants.length) {
    const i = next++;
    results[i] = !(await suitePasses(mutants[i]));
  }
};
await Promise.all(Array.from({ length: Math.max(1, Math.min(4, availableParallelism() - 1)) }, worker));

mutants.forEach((m, i) => console.log(`${results[i] ? "killed  " : "SURVIVED"} ${String(i + 1).padStart(2)} ${m.file.padEnd(14)} ${m.why}`));
const killed = results.filter(Boolean).length;
console.log(`\n${killed} of ${mutants.length} killed in ${((Date.now() - started) / 1000).toFixed(0)} s`);
process.exit(killed === mutants.length ? 0 : 1);
