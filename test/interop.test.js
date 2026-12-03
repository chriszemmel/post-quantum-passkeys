// Cross-check against a second, independent ML-DSA implementation: OpenSSL
// 3.5 through WebCrypto (Node 24.7+). Same seed, same key; each verifies the
// other's signatures. Skipped where the runtime has no native ML-DSA.
import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";

const subtle = globalThis.crypto.subtle;
const native = await subtle.generateKey({ name: "ML-DSA-44" }, false, ["sign", "verify"]).then(() => true, () => false);

test("ML-DSA-44 agrees with OpenSSL: keys from seeds and signatures both ways", { skip: !native && "no native ML-DSA in this runtime (needs Node 24.7+)" }, async () => {
  for (let i = 0; i < 20; i++) {
    const seed = new Uint8Array(randomBytes(32)), msg = new Uint8Array(randomBytes(i * 37));
    const ours = ml_dsa44.keygen(seed);
    const priv = await subtle.importKey("raw-seed", seed, { name: "ML-DSA-44" }, true, ["sign"]);
    const jwk = await subtle.exportKey("jwk", priv);
    delete jwk.priv;
    jwk.key_ops = ["verify"];
    const theirs = await subtle.importKey("jwk", jwk, { name: "ML-DSA-44" }, true, ["verify"]);
    assert.deepEqual(new Uint8Array(await subtle.exportKey("raw-public", theirs)), ours.publicKey, "same public key from the same seed");
    assert.equal(await subtle.verify({ name: "ML-DSA-44" }, theirs, ml_dsa44.sign(msg, ours.secretKey), msg), true, "OpenSSL verifies ours");
    assert.equal(ml_dsa44.verify(new Uint8Array(await subtle.sign({ name: "ML-DSA-44" }, priv, msg)), msg, ours.publicKey), true, "ours verifies OpenSSL");
  }
});
