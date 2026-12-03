// The last step of reveal(), kept apart so its safety net can be tested on
// its own: a recovered key is used only if its hash matches the record AND
// WebCrypto verifies the signature with it. For a correct recover() the
// second check always passes; it is there in case recover() is ever wrong.
import { TAG, sha256, equal, subtle } from "./util.js";
import { encodeP256 } from "./cose.js";

export const commit = (point) => sha256(TAG, new TextEncoder().encode("es256\0"), point);

/** The COSE key of the first candidate point matching `commitment`, if the signature verifies under it; else null. */
export async function pickKey(candidates, commitment, raw, signed) {
  for (const point of candidates) {
    if (!equal(await commit(point), commitment)) continue;
    const key = await subtle.importKey("raw", point, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    return (await subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, raw, signed)) ? encodeP256(point) : null;
  }
  return null;
}
