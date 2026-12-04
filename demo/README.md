# Live demo

The page at **https://passkeys.zyric.de**: create a passkey, sign in, and see every check
pass or fail, including the ML-DSA-44 signature. It runs this package next to
SimpleWebAuthn on a Cloudflare Worker, with Workers KV as the database, so one passkey can
be tested from several devices.

- `page.html` and `app.js`: the page. It uses `withPqProof` from `../src/browser.js`.
- `worker.js`: the server. It uses `protect`, `reveal`, `pqEnroll` and `pqVerify` from
  `../src/index.js`, with the same functions the main README uses.

Run your own:

```bash
cd demo
npm install
npx wrangler kv namespace create DB       # put the id into wrangler.toml
npx wrangler secret put SEAL              # 32 random bytes, base64url
npm run deploy
```

It stores a hash of each passkey's public key, a hash of its ML-DSA-44 key, and the device
type and time of each sign-in, and deletes them 30 days after the last sign-in.

## What the demo does differently

The demo is a test page, not a template. Three things differ from the main README's
example; do not copy them:

- **Challenges are not single-use.** They are stateless (a nonce, a time and a MAC) and
  valid for five minutes, so a captured login could be sent again within that time. A real
  server keeps each challenge and deletes it at its first use.
- **Writes are not conditional.** Workers KV has no conditional update, so the demo cannot
  store the ML-DSA key only once, or refuse an existing credential ID, in one step. A real
  database uses `UPDATE ... WHERE pq IS NULL`, checks that a row changed, and puts a unique
  key on the credential ID.
- **A login without an ML-DSA signature is refused.** The page exists to show that
  signature, so a passkey without PRF fails here. The main README's example lets such a
  passkey log in with ES256 alone.
