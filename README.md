<p align="center"><img src="assets/logo.svg" alt="" height="128"></p>

<h1 align="center">post-quantum-passkeys</h1>

<p align="center">
  <a href="https://www.npmjs.com/package/post-quantum-passkeys"><img src="https://img.shields.io/npm/v/post-quantum-passkeys" alt="npm version"></a>
  <a href="https://github.com/chriszemmel/post-quantum-passkeys/actions/workflows/ci.yml"><img src="https://github.com/chriszemmel/post-quantum-passkeys/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/chriszemmel/post-quantum-passkeys/blob/main/LICENSE"><img src="https://img.shields.io/npm/l/post-quantum-passkeys" alt="MIT license"></a>
</p>

**A post-quantum signature on every passkey login, with the passkeys people already have.**
Today every passkey signs with ES256, which a large quantum computer will break. This
library adds a second signature with **ML-DSA-44** (NIST FIPS 204) and hides the ES256 key
from your database. It runs next to your WebAuthn library; users see no difference.

> **Status: 0.1, early.** Tested end to end in Chromium with a virtual passkey, against
> OpenSSL, and by hand on iPhone, Android and Windows ([results](#on-real-devices)).
> Reports from other devices are welcome in the issues.

**Try it live: [passkeys.zyric.de](https://passkeys.zyric.de)** (create a passkey, sign in, watch
every check, including ML-DSA-44). Source in [`demo/`](demo/).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.png">
  <img src="assets/hero-light.png" alt="ES256 + ML-DSA-44: the passkey signs as always and answers a PRF secret, the browser turns it into an ML-DSA-44 key and signs the same login, the server checks both signatures and stores only hashes">
</picture>

## Who should use it

- **Sites whose accounts must stay safe for years:** banking, health, government, legal,
  crypto exchanges and wallets, password managers, admin consoles. Passkeys live for years,
  and a database leaked today can be cracked later.
- **Teams that must show a post-quantum plan:** NIST deprecates ECDSA (the math behind ES256)
  in 2030 and disallows it in 2035; the EU wants critical systems moved by 2030. This
  protects passkey logins now, with the passkeys users already have.
- **Anyone already on passkeys** with a JavaScript server (SimpleWebAuthn or any other
  WebAuthn library). It adds a few lines next to the code you have.

Not for you, or not yet:

- **If your users' accounts are worth little or short-lived**, plain passkeys are enough
  today; no quantum computer can break them yet.
- **If you need a certified solution** (FIPS validation, an external audit): this is
  version 0.1 and has neither.
- **If many of your users' browsers lack the PRF extension** (see [What it does not do](#what-it-does-not-do)),
  their existing passkeys log in as before, but without the post-quantum signature. Once you
  stop enrolling at login, a new passkey that gives no PRF at creation can no longer be
  registered.

## How it works, in two layers

**1. Hide the key.** A quantum computer can forge an ES256 signature only if it knows the
public key, and today every website keeps those keys in its database. This library stores
only a **hash** of each ES256 key. At login it recomputes the key from the signature (standard
ECDSA public key recovery, SEC 1 section 4.1.6, like Ethereum's `ecrecover`), checks
it against the hash and throws it away. A stolen database gives an attacker nothing to
compute a private key from.

**2. Sign twice.** Most current passkeys have a second function, **PRF**: given a value, it
returns a secret answer computed inside the passkey. In the browser, that answer becomes the
seed of an ML-DSA-44 key, which signs the same login data the passkey signs with ES256. The
server keeps a hash of the ML-DSA public key and checks both signatures. Someone who has
computed the passkey's ES256 private key still cannot produce the ML-DSA signature: that
needs the PRF answer. This holds only if the passkey provider keeps a PRF secret that is
independent of the signing key, and not every provider does for every passkey (see
[What it does not do](#what-it-does-not-do)). The PRF answer itself is never sent to the
server.

```mermaid
sequenceDiagram
    participant P as Passkey
    participant B as Browser
    participant S as Server
    S->>B: login options: challenge + fixed PRF salt
    B->>P: sign the challenge, answer the salt
    P-->>B: ES256 signature + PRF answer
    Note over B: PRF answer becomes an ML-DSA-44 key,<br/>which signs the same login data.<br/>The PRF answer is dropped.
    B->>S: ES256 signature + ML-DSA-44 signature
    Note over S: 1. recover the ES256 key, compare with its stored hash<br/>2. verify ES256 (your WebAuthn library)<br/>3. verify ML-DSA-44, compare with its stored key hash
    S-->>B: logged in only if all three hold
```

What an attacker gets:

| The attacker has | Plain passkeys | With this |
|---|---|---|
| Your database, and later a quantum computer | Computes every private key, logs in as anyone | Only hashes: nothing to compute from |
| A passkey's ES256 private key | Logs in | Refused: no ML-DSA signature, if the provider's PRF secret is independent of the key ([not always](#what-it-does-not-do)) |
| That key plus a recorded real login | Logs in | Refused: the ML-DSA signature fits only that one login |
| Their own script running in your login page | Can act in the page, not take the passkey | Can also steal the PRF answer, and with it the ML-DSA key |

The test suite runs that attack in a real browser: it takes the passkey's actual ES256
private key, signs a login with it, and the login is refused. It is also refused with the
attacker's own ML-DSA key, with a replayed real ML-DSA signature, and when the attacker
tries to enroll a new ML-DSA key.

## Use it

```bash
npm install post-quantum-passkeys
```

Server, with [SimpleWebAuthn](https://simplewebauthn.dev) (other WebAuthn libraries work
the same way):

```js
import { protect, reveal, PQ_EXTENSION, pqEnroll, pqVerify } from "post-quantum-passkeys";

// One setting for whether logins may still enroll: true now, later false or a cut-off date.
const ENROLL_AT_LOGIN = true;
const loginsEnroll = () => ENROLL_AT_LOGIN === true || (ENROLL_AT_LOGIN instanceof Date && Date.now() < ENROLL_AT_LOGIN);

// Registration
const regOptions = await generateRegistrationOptions({ ...,
  supportedAlgorithmIDs: [-7, -8, -257], authenticatorSelection: { userVerification: "required" } });
regOptions.extensions = { ...regOptions.extensions, ...PQ_EXTENSION };
// ...the browser answers (see below), you verify it as usual, then:
const { credential, userVerified } = verification.registrationInfo;
let record = await protect(credential.publicKey, { secret: SEAL_SECRET });
const pq = await pqEnroll(record, response, { userVerified });
if (pq.ok) record = pq.record;
else if (pq.reason !== "pq-missing" || !loginsEnroll()) throw new Error(`registration refused: ${pq.reason}`);
// pq-missing: some passkeys give PRF only at login, so they enroll there. Once logins no
// longer enroll, such a passkey could never enroll, so it is not registered.
// The insert must fail if the credential ID exists: a registration never replaces a passkey.
await db.insertCredential({ id: credential.id, userId, counter: credential.counter, record });

// Login
const authOptions = await generateAuthenticationOptions({ ..., userVerification: "required" });
authOptions.extensions = PQ_EXTENSION;
// ...the browser answers, then:
const row = await db.getCredential(response.id); // and check it belongs to the user, if one was named
const publicKey = await reveal(row.record, response.response, { secret: SEAL_SECRET });
if (!publicKey) throw new Error("login refused");
const { verified, authenticationInfo } = await verifyAuthenticationResponse({ response, ...,
  requireUserVerification: true, credential: { id: row.id, publicKey, counter: row.counter } });
if (!verified) throw new Error("login refused");
const { userVerified: uv } = authenticationInfo;
if (row.record.pq === undefined) {
  const pq = await pqEnroll(row.record, response, { userVerified: uv, atLogin: ENROLL_AT_LOGIN });
  if (pq.ok) {
    // UPDATE ... SET pq = $1 WHERE id = $2 AND pq IS NULL, returns the rows it changed
    if (!(await db.setPqOnce(row.id, pq.record.pq))) throw new Error("login refused");
  } else if (pq.reason !== "pq-missing" && pq.reason !== "login-enroll-closed") {
    throw new Error(`login refused: ${pq.reason}`);
  } // else no ML-DSA key on this passkey: an ES256-only login, not quantum-safe
} else {
  const check = await pqVerify(row.record, response, { userVerified: uv });
  if (!check.ok) throw new Error(`login refused: ${check.reason}`); // never fall back to ES256 alone
}
await db.setCounter(row.id, authenticationInfo.newCounter);
```

Browser: send `withPqProof(credential)` instead of `credential.toJSON()`. It adds the ML-DSA
signature and removes the PRF answer.

```js
import { withPqProof } from "post-quantum-passkeys/browser";

const credential = await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options) });
await fetch("/login", { method: "POST", body: JSON.stringify(await withPqProof(credential)) });
```

It also accepts the JSON from `@simplewebauthn/browser` (tested with 14.0). That library
passes `extensions` to the browser unchanged, so turn the PRF salt into bytes first, or the
browser rejects the request:

```js
import { startAuthentication } from "@simplewebauthn/browser";

const salt = options.extensions.prf.eval.first.replace(/-/g, "+").replace(/_/g, "/");
options.extensions.prf.eval.first = Uint8Array.from(atob(salt), (c) => c.charCodeAt(0));
const response = await withPqProof(await startAuthentication({ optionsJSON: options }));
```

What the results mean:

| `pqVerify` returns | Meaning |
|---|---|
| `{ ok: true, quantumSafe: true }` | Both signatures hold. |
| `{ ok: true, quantumSafe: false }` | This passkey has no ML-DSA key yet (no PRF, or not enrolled). The example handles that case before `pqVerify`, as the ES256-only login. |
| `{ ok: false, reason }` | Refuse the login. `pq-missing`, `pq-wrong-key`, `pq-invalid`, `prf-output-sent`, `user-verification-required`, `pq-not-enrolled`. |

- **Enroll everyone now.** `pqEnroll` at a login trusts that login, which is safe only while
  nobody can forge ES256. A key, once enrolled, is never replaced (`already-enrolled`): to
  start over, the user registers a new passkey. Once your users have had time to enroll, set
  `ENROLL_AT_LOGIN` to `false` or a cut-off date (`new Date("2027-06-30")`): logins then no
  longer enroll (`login-enroll-closed`), passkeys without a key keep logging in without the
  ML-DSA signature, and a new passkey that gives no PRF at creation is no longer registered.
- **`record.pq.via`** says how the key was enrolled: `"registration"` or `"login"` (records
  from before 0.1.4 have none). A key enrolled at a login may come from a provider that
  derives its PRF secret from the ES256 key (see [What it does not do](#what-it-does-not-do)),
  so a site can ask those users to create a new passkey. Even `"registration"` is only as good
  as the provider.
- **Challenges are single-use**, as WebAuthn expects: keep each one on the server and delete
  it at its first use. The ML-DSA signature covers the ceremony, so it is only as fresh as
  the challenge. Synced passkeys always report a counter of 0, so the counter cannot catch a
  replay.
- **A registration never replaces a passkey.** Refuse a credential ID you already store (a
  unique key, or `INSERT ... ON CONFLICT DO NOTHING`). The ID comes from the authenticator,
  so anyone who knows it could otherwise register their own keys under it.
- **Store the ML-DSA key once, on its own.** Write `record.pq` with a conditional update
  (`UPDATE ... SET pq = $1 WHERE id = $2 AND pq IS NULL`), and refuse the login when it changes
  no row: the record you read may be stale (a replica, a cache, a snapshot), and `pqEnroll`
  accepts any ML-DSA key on a record without one, so someone holding the ES256 key could
  otherwise log in with a key of their own. Never write a whole record back from a refused
  login: a copy read before an enrollment would undo it. Keep `pq` absent until
  it is enrolled (map an empty column to a missing field): any other value, `null` included,
  counts as enrolled, so a damaged record is refused rather than read as empty.
- **An account is as strong as its weakest passkey.** Once all of a user's passkeys are
  enrolled, refuse a passkey without ML-DSA: in the example, throw instead of the ES256-only
  login (`pqVerify` does the same with `require: true`).
- **User verification is required.** A passkey's PRF gives a different answer without it.
- **ES256 keys** are stored as a hash. **EdDSA and RS256** keys cannot be recomputed from a
  signature, so they are encrypted (AES-256-GCM) with `SEAL_SECRET`: 32 random bytes kept
  outside the database. Rotate with `reseal(record, { secret, newSecret })`.
- **Migrating:** run `protect()` over your existing public key column, store the records,
  drop the column. Old backups still hold the keys; let them expire.

## Close the other doors

- **Serve logins over post-quantum TLS** and refuse the rest. Current Chrome, Edge, Firefox
  and Safari already support it.
  - Caddy: `tls { curves x25519mlkem768 }`.
  - Node: `https.createServer({ ...POST_QUANTUM_TLS, key, cert })` (Node 22.20+).
  - nginx: `ssl_ecdh_curve X25519MLKEM768;` (OpenSSL 3.5).
  - If a CDN or load balancer ends TLS, set it there.
- **Never log or keep registration or login bodies.** A registration carries the public key,
  and every login signature lets anyone recompute it.
- **Rate-limit logins.** Recomputing the ES256 key costs 2 to 3 ms of CPU, well above a
  plain signature check.
- **Keep the login page free of foreign scripts** (strict Content Security Policy, few
  dependencies). Code running in the page sees the PRF answer.
- **Where you can still choose, use the exact login host as the rpId** (`login.example.com`,
  not `example.com`). Every origin that may use passkeys for the rpId, subdomains included,
  can ask for the same PRF answer.

## What it does not do

Be clear about this before you rely on it:

- **The passkey itself stays ES256.** This adds an ML-DSA signature computed in the browser,
  not in the passkey hardware. Passkeys with ML-DSA built in (1Password has started; Apple,
  Google and Microsoft have not shipped it yet) are the real fix, and this package is the
  bridge until then. `protect()` takes ES256, EdDSA and RS256 keys. SimpleWebAuthn 14 offers
  ML-DSA first when you leave out `supportedAlgorithmIDs`; if you accept ML-DSA passkeys too,
  store those keys as they are (they need no hiding) and skip this package for them.
- **The PRF answer is visible to the page's JavaScript.** A script injected into the login
  page (XSS, a hostile extension or dependency) can take it once, and then that passkey's
  ML-DSA key is lost for good. Retire the passkey if that happens.
- **Security keys over USB, NFC or Bluetooth** protect the PRF answer on the cable with
  classical cryptography. Someone who records that exchange and later has a quantum computer
  learns the answer. Passkeys in iCloud Keychain, Google Password Manager or Windows Hello do
  not have that cable.
- **An attacker who can impersonate your site** (for example by breaking its classical TLS
  certificate with a quantum computer) can serve a fake login page and read the PRF answer.
  Post-quantum certificates are not deployed on the web yet.
- **Lockout risk.** Once enrolled, a passkey that cannot give the same PRF answer cannot log
  in. Known cases: a browser without PRF support, Safari with some security keys (WebKit bug
  311099, fixed in newer versions), early iOS 18 builds over the QR flow, and passkeys moved
  between password managers that drop the PRF secret. Keep a second way in, and know that it
  is then the weakest door.
- **The PRF secret is not always independent of the ES256 key.** The second signature only
  helps if the provider keeps a PRF secret of its own. Google Password Manager's enclave in
  Chromium does not, for passkeys stored without one: it derives the PRF secret from the
  passkey's private key (HKDF-SHA256 over its PKCS#8 encoding, "derived PRF HMAC secret", in
  `third_party/cloud_authenticator/processor/src/passkeys.rs`), so whoever computes the ES256
  key also gets the PRF answer and the ML-DSA key. That covers Google Password Manager passkeys
  created before the site asked for PRF, which is exactly the passkeys that enroll at login.
  Passkeys the enclave creates itself get a random secret. What is known: confirmed against the
  Chromium source and its own test vector, and the tests here simulate it; not run on a real
  device. Android is closed source; a synced passkey must give the same PRF answer there, so it
  likely does the same. Apple, Microsoft and other providers are unknown. `record.pq.via` tells
  you which keys were enrolled at a login.
- **A stolen or compromised passkey provider** (sync account, device) has the PRF secret
  too. This protects against computing the key, not against stealing the passkey.
- **Someone with write access to your database** can add their own passkey to any account.
- The ML-DSA code is [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum),
  a widely used pure JavaScript implementation that is self-audited, not independently
  audited, and not FIPS-validated. The tests check it against OpenSSL 3.5.

## Is this new?

The pieces are not. Recomputing a key from an ECDSA signature is in the standard, and
Bitcoin stores key hashes for the same reason. Deriving an ML-DSA key from a passkey's PRF
is what [viem does for Ethereum accounts](https://v3.viem.sh/docs/guides/post-quantum/passkeys).
What this package adds: both, as a second signature on ordinary website logins next to
existing WebAuthn libraries, with the ES256 key hidden from the database. We did not find
that combination elsewhere.

## How it is tested

```bash
npm test               # 48 tests, a few seconds
npm run test:browser   # Chromium + virtual passkey with PRF + SimpleWebAuthn
npm run test:mutants   # 62 planted bugs, about a minute
```

- **The quantum attack, simulated** in Chromium with the passkey's real ES256 private key:
  SimpleWebAuthn accepts the forged ES256 signature, as it must; the ML-DSA layer refuses it
  with no proof, with the attacker's own key, with a replayed real proof, and refuses to
  enroll the attacker's key. The real passkey keeps working, including usernameless login.
- **ML-DSA against a second implementation:** on Node 24, the same seeds give the same keys
  in noble and OpenSSL 3.5, and each verifies the other's signatures.
- **Google's Wycheproof vectors** for ECDSA P-256: all 174 valid signatures recover their
  key, all 310 invalid ones are refused. Plus 200 fresh key pairs, strict DER and CBOR
  parsing, and random garbage that must never crash.
- **Real Ed25519 and RSA keys:** sealed, signatures checked, a wrong secret, a swapped
  algorithm and a damaged record refused.
- **The tests are tested:** `npm run test:mutants` plants 62 deliberate bugs in the code, one
  at a time (a wrong curve formula, a skipped hash or signature check, a byte comparison that
  looks at one byte only, an ML-DSA key that can be replaced, a PRF answer sent to the server,
  a login without user verification, and more). Each one turns the suite red.

### On real devices

Tested by hand on 2026-12-03 with the [live demo](https://passkeys.zyric.de), which runs this
package next to SimpleWebAuthn on a real server. Each passkey was created and then used to log in; every login passed both
the ES256 and the ML-DSA-44 check, with the same ML-DSA key as at creation.

| Device | Browser | Passkey stored in | Result |
|---|---|---|---|
| iPhone, iOS 27.2.1 | Safari | iCloud Keychain | ✓ PRF at creation and at every login |
| Windows PC | Edge, with the iPhone's passkey over a QR code | iCloud Keychain, cross-device | ✓ same ML-DSA key as on the iPhone |
| Windows PC | Brave | Windows Hello | ✓ |
| Xiaomi 21091116UG, Android 13 | Chrome | Google Password Manager | ✓ |

Not tested yet: a Mac with a passkey synced over iCloud, Firefox, and hardware security keys
(USB, NFC).

Node 22+, browsers with WebAuthn PRF. Two tests need a newer runtime and are skipped
below it: the post-quantum TLS test (Node 22.20+) and the OpenSSL cross-check (Node 24.7+).
CI runs Node 22 and 24; on 24 nothing is skipped. One dependency: `@noble/post-quantum`.

MIT. Test vectors in `test/vectors/` are from [Wycheproof](https://github.com/C2SP/wycheproof)
(Apache-2.0).
