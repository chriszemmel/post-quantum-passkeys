// Live demo of post-quantum-passkeys: a tiny server with a real database
// (Workers KV), so one passkey can be tested from several devices.
// Uses the library exactly as an app would, next to @simplewebauthn/server.
import { generateRegistrationOptions, verifyRegistrationResponse, generateAuthenticationOptions, verifyAuthenticationResponse } from "@simplewebauthn/server";
import { protect, reveal, PQ_EXTENSION, pqEnroll, pqVerify } from "../src/index.js";
import { unb64url, equal, concat } from "../src/util.js";
import PAGE from "./dist/page.html";

const enc = new TextEncoder();
// Cloudflare's free plan allows a fixed number of KV reads and writes per day.
const LIMIT = "The demo hit today's free Cloudflare limit. Try again tomorrow.";
const isLimit = (e) => /limit exceeded|too many requests|\b429\b/i.test(String(e?.message || e));
const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", "cache-control": "no-store" } });

async function macKey(env) {
  return crypto.subtle.importKey("raw", unb64url(env.SEAL), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
}
async function mac(env, ...parts) {
  return new Uint8Array(await crypto.subtle.sign("HMAC", await macKey(env), concat(...parts))).slice(0, 16);
}
// Stateless challenges: nonce || time || MAC, valid for five minutes. They are
// not single-use: a captured response could be sent again within those five
// minutes. That is acceptable for a demo without accounts; a real server keeps
// each challenge server-side and deletes it on first use.
async function newChallenge(env, purpose) {
  const nonce = crypto.getRandomValues(new Uint8Array(16));
  const t = new Uint8Array(8); new DataView(t.buffer).setBigUint64(0, BigInt(Date.now()));
  return concat(nonce, t, await mac(env, enc.encode(purpose), nonce, t));
}
async function challengeOk(env, purpose, response) {
  try {
    const cd = JSON.parse(new TextDecoder().decode(unb64url(response.response.clientDataJSON)));
    const c = unb64url(cd.challenge);
    if (c.length !== 40) return null;
    const age = Date.now() - Number(new DataView(c.buffer, c.byteOffset + 16, 8).getBigUint64(0));
    if (age < 0 || age > 5 * 60_000) return null;
    return equal(await mac(env, enc.encode(purpose), c.subarray(0, 24)), c.subarray(24)) ? cd.challenge : null;
  } catch {
    return null;
  }
}

function device(ua = "") {
  const os = /iPhone/.test(ua) ? "iPhone" : /iPad/.test(ua) ? "iPad" : /Android/.test(ua) ? "Android" : /Mac OS X/.test(ua) ? "Mac" : /Windows/.test(ua) ? "Windows" : /Linux/.test(ua) ? "Linux" : "unknown";
  const br = /Edg\//.test(ua) ? "Edge" : /Firefox\//.test(ua) ? "Firefox" : /CriOS|Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : "Browser";
  return `${os}, ${br}`;
}
const ALG = { "-7": "ES256", "-8": "EdDSA", "-257": "RS256" };

// A step list that stops at the first failure: never green over a failed step.
class Steps {
  constructor() { this.list = []; this.failed = false; }
  ok(label, detail) { this.list.push({ state: "ok", label, detail }); }
  warn(label, detail) { this.list.push({ state: "warn", label, detail }); }
  fail(label, detail) { this.list.push({ state: "fail", label, detail }); this.failed = true; }
}

const PQ_REASON = {
  "pq-missing": "No ML-DSA proof: this browser or passkey gave no PRF output.",
  "pq-wrong-key": "A different ML-DSA key than at setup: this passkey gives a different PRF output here. That would lock the user out.",
  "pq-invalid": "The ML-DSA-44 signature is invalid.",
  "prf-output-sent": "The secret PRF output was sent to the server (must never happen).",
  "user-verification-required": "No user verification (Face ID, fingerprint or PIN).",
};

async function registerVerify(env, request, body) {
  const s = new Steps();
  const origin = new URL(request.url).origin, rpID = new URL(request.url).hostname;
  const challenge = await challengeOk(env, "register", body);
  if (!challenge) { s.fail("Challenge", "Expired or unknown. Reload the page and try again."); return s; }
  let v;
  try {
    v = await verifyRegistrationResponse({ response: body, expectedChallenge: challenge, expectedOrigin: origin, expectedRPID: rpID, requireUserVerification: true });
  } catch (e) { s.fail("WebAuthn check (SimpleWebAuthn)", String(e.message || e)); return s; }
  if (!v.verified) { s.fail("WebAuthn check (SimpleWebAuthn)", "not verified"); return s; }
  const { credential, userVerified, credentialDeviceType, credentialBackedUp } = v.registrationInfo;
  s.ok("WebAuthn check (SimpleWebAuthn)", `Origin, challenge and user verification hold. ${credentialBackedUp ? "Synced passkey" : credentialDeviceType === "singleDevice" ? "Device-bound passkey or security key" : "Passkey"}.`);
  let record;
  try { record = await protect(credential.publicKey, { secret: unb64url(env.SEAL) }); }
  catch (e) { s.fail("Protect the key", String(e.message || e)); return s; }
  s.ok("No public key in the database", record.commitment ? `${ALG[record.alg]}: only a hash is stored.` : `${ALG[record.alg]}: stored encrypted (cannot be recovered from a signature).`);
  const pq = await pqEnroll(record, body, { userVerified });
  if (pq.ok) { record = pq.record; s.ok("ML-DSA-44 key enrolled", "Derived in the browser from the PRF output. The server keeps only its hash."); }
  else if (pq.reason === "pq-missing") s.warn("No ML-DSA-44 key yet", "This passkey gives its PRF output only at login (normal on some devices). The key is enrolled at the first login.");
  else { s.fail("ML-DSA-44 key", PQ_REASON[pq.reason] ?? pq.reason); return s; }
  // Never let a registration replace a stored passkey. The credential ID comes
  // from the authenticator, and anyone who knows an ID could register their
  // own keys under it. (KV has no conditional write; a real database uses a
  // unique key or INSERT ... ON CONFLICT DO NOTHING.)
  let taken;
  try { taken = await env.DB.get(`cred:${credential.id}`); }
  catch (e) { if (!isLimit(e)) throw e; s.fail("Saved on the server", `${LIMIT} Your new passkey was not stored here, so delete it in your password settings.`); s.limit = true; return s; }
  if (taken !== null) { s.fail("Saved on the server", "A passkey with this ID is already set up here, and a setup never replaces one."); return s; }
  const ua = request.headers.get("user-agent") ?? "";
  try {
    await env.DB.put(`cred:${credential.id}`, JSON.stringify({ record, counter: credential.counter, created: new Date().toISOString(), history: [{ at: new Date().toISOString(), kind: "Setup", device: device(ua), attachment: body.authenticatorAttachment ?? null, ok: true, quantumSafe: !!record.pq }] }), { expirationTtl: 60 * 60 * 24 * 30 });
  } catch (e) {
    if (!isLimit(e)) throw e;
    s.fail("Saved on the server", `${LIMIT} Your new passkey was not stored here, so delete it in your password settings.`);
    s.limit = true;
    return s;
  }
  s.id = credential.id;
  return s;
}

async function loginVerify(env, request, body) {
  const s = new Steps();
  const origin = new URL(request.url).origin, rpID = new URL(request.url).hostname;
  const challenge = await challengeOk(env, "login", body);
  if (!challenge) { s.fail("Challenge", "Expired or unknown. Reload the page and try again."); return s; }
  const key = `cred:${body.id}`;
  let row;
  try { row = await env.DB.get(key, "json"); }
  catch (e) { if (!isLimit(e)) throw e; s.fail("Known passkey", LIMIT); s.limit = true; return s; }
  if (!row) { s.fail("Known passkey", "This passkey is not set up here. If you just created it on another device, wait a minute and try again."); return s; }
  s.ok("Known passkey", "Found. The checks below decide.");
  const ua = request.headers.get("user-agent") ?? "";
  const entry = { at: new Date().toISOString(), kind: "Login", device: device(ua), attachment: body.authenticatorAttachment ?? null, ok: false, quantumSafe: false };
  // Only a login that passed every check writes the row back. A refused one
  // writes nothing: writing back the copy it read could undo an enrollment
  // that happened in between, or a newer counter. (A real server would also
  // store the ML-DSA key with a conditional update, set once; KV cannot.)
  const finish = async () => {
    // A refused login sees only its own attempt, never the stored history.
    s.history = entry.ok ? [entry, ...row.history].slice(0, 30) : [entry];
    s.id = body.id;
    if (!entry.ok) return s;
    row.history = s.history;
    try { await env.DB.put(key, JSON.stringify(row), { expirationTtl: 60 * 60 * 24 * 30 }); }
    catch (e) {
      if (!isLimit(e)) throw e;
      s.warn("History not saved", `${LIMIT} The checks above still ran in full.`);
    }
    return s;
  };
  let publicKey;
  try { publicKey = await reveal(row.record, body.response, { secret: unb64url(env.SEAL) }); }
  catch (e) { s.fail("Key from the signature", String(e.message || e)); return finish(); }
  if (!publicKey) { s.fail("Key from the signature", "The signature does not match the stored hash."); return finish(); }
  s.ok("Key from the signature", row.record.commitment ? "ES256 key recomputed from the signature, matches the stored hash." : "Encrypted key opened, signature holds.");
  let v;
  try {
    v = await verifyAuthenticationResponse({ response: body, expectedChallenge: challenge, expectedOrigin: origin, expectedRPID: rpID, requireUserVerification: true, credential: { id: body.id, publicKey, counter: row.counter } });
  } catch (e) { s.fail("WebAuthn check (SimpleWebAuthn)", String(e.message || e)); return finish(); }
  if (!v.verified) { s.fail("WebAuthn check (SimpleWebAuthn)", "not verified"); return finish(); }
  s.ok("WebAuthn check (SimpleWebAuthn)", "Origin, challenge, signature and user verification hold.");
  row.counter = v.authenticationInfo.newCounter;
  const userVerified = v.authenticationInfo.userVerified;
  if (row.record.pq === undefined) {
    const pq = await pqEnroll(row.record, body, { userVerified });
    if (!pq.ok) { s.fail("ML-DSA-44", PQ_REASON[pq.reason] ?? pq.reason); return finish(); }
    row.record = pq.record;
    s.ok("ML-DSA-44 key enrolled", "At the first login, because setup gave no PRF output. Every login from now on must match it.");
  } else {
    const q = await pqVerify(row.record, body, { userVerified });
    if (!q.ok) { s.fail("ML-DSA-44 signature", PQ_REASON[q.reason] ?? q.reason); return finish(); }
    s.ok("ML-DSA-44 signature", "Valid, and the same key as at setup. The PRF output is stable.");
  }
  entry.ok = true;
  entry.quantumSafe = true;
  return finish();
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    // Practise what the README says: logins only over TLS 1.3, where the
    // post-quantum key exchange lives. The zone's minimum TLS setting does not
    // reach a Worker custom domain, so the Worker refuses the rest itself.
    const tls = request.cf?.tlsVersion;
    if (tls && tls !== "TLSv1.3") {
      const text = `This demo needs TLS 1.3 (post-quantum key exchange); this connection uses ${tls}. Update your browser.`;
      return url.pathname.startsWith("/api/") ? json({ error: text }, 426) : new Response(text, { status: 426, headers: { "content-type": "text/plain; charset=utf-8" } });
    }
    if (request.method === "GET" && url.pathname === "/") return new Response(PAGE, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "content-security-policy": "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'", "referrer-policy": "no-referrer" } });
    if (request.method !== "POST" || !url.pathname.startsWith("/api/")) return json({ error: "not found" }, 404);
    try {
      const body = await request.json().catch(() => ({}));
      const rpID = url.hostname;
      switch (url.pathname) {
        case "/api/register/options": {
          const options = await generateRegistrationOptions({ rpName: "PQ Passkey Test", rpID, userName: `test-${new Date().toISOString().slice(0, 16).replace("T", " ")}`, userDisplayName: "PQ Passkey Test", challenge: await newChallenge(env, "register"), supportedAlgorithmIDs: [-7, -8, -257], attestationType: "none", authenticatorSelection: { residentKey: "required", userVerification: "required" } });
          options.extensions = { ...options.extensions, ...PQ_EXTENSION };
          return json(options);
        }
        case "/api/login/options": {
          const options = await generateAuthenticationOptions({ rpID, challenge: await newChallenge(env, "login"), userVerification: "required" });
          options.extensions = PQ_EXTENSION;
          return json(options);
        }
        case "/api/register/verify": {
          const s = await registerVerify(env, request, body);
          return json({ steps: s.list, ok: !s.failed, id: s.id, limit: !!s.limit });
        }
        case "/api/login/verify": {
          const s = await loginVerify(env, request, body);
          return json({ steps: s.list, ok: !s.failed, history: s.history ?? [], limit: !!s.limit });
        }
        default:
          return json({ error: "not found" }, 404);
      }
    } catch (e) {
      if (isLimit(e)) return json({ error: LIMIT }, 503);
      return json({ error: `Server error: ${String(e?.message || e)}` }, 500);
    }
  },
};
