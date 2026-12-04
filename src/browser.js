// The browser half. Use it where you would send credential.toJSON() to your
// server after navigator.credentials.create() or .get().
import { PQ_EXTENSION, pqProof } from "./pq.js";
import { bytes } from "./util.js";

export { PQ_EXTENSION };

/**
 * The credential's JSON plus `pq`: an ML-DSA-44 signature over this ceremony
 * from a key derived from the passkey's PRF output. The PRF output is removed
 * from the JSON, so the server never receives it. A passkey that gave no PRF
 * output yields plain JSON (the server then reports it as not quantum-safe).
 *
 * Pass the PublicKeyCredential itself, or the JSON your WebAuthn browser
 * library made of it (for example @simplewebauthn/browser's result), as long
 * as that JSON still holds the PRF output.
 */
export async function withPqProof(credential) {
  let json, first;
  if (typeof credential?.getClientExtensionResults === "function") {
    if (typeof credential.toJSON !== "function") throw new TypeError("this browser has no PublicKeyCredential.toJSON(): pass the JSON your WebAuthn library made");
    json = credential.toJSON();
    first = credential.getClientExtensionResults().prf?.results?.first;
  } else {
    json = structuredClone(credential);
    first = json?.clientExtensionResults?.prf?.results?.first;
  }
  if (json.clientExtensionResults?.prf) delete json.clientExtensionResults.prf.results;
  if (!first) return json;
  const prf = new Uint8Array(bytes(first));
  const r = json.response;
  try {
    json.pq = await pqProof({ prf, clientDataJSON: r.clientDataJSON, authenticatorData: "signature" in r ? r.authenticatorData : undefined });
  } finally {
    // Best effort: the browser, the caller's object and the hash and ML-DSA
    // code keep copies of their own that JavaScript cannot wipe.
    prf.fill(0);
  }
  return json;
}
