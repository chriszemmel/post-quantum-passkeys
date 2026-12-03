# Live demo

The page at **https://passkeys.zyric.de**: create a passkey, sign in, and see every check
pass or fail, including the ML-DSA-44 signature. It runs this package next to
SimpleWebAuthn on a Cloudflare Worker, with Workers KV as the database, so one passkey can
be tested from several devices.

- `page.html` and `app.js`: the page. It uses `withPqProof` from `../src/browser.js`.
- `worker.js`: the server. It uses `protect`, `reveal`, `pqEnroll` and `pqVerify` from
  `../src/index.js`, exactly as the main README shows.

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
