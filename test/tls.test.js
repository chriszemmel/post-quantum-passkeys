// POST_QUANTUM_TLS really refuses classic key exchange and admits hybrid ML-KEM.
import { test } from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import { readFileSync } from "node:fs";
import { POST_QUANTUM_TLS } from "../src/index.js";

const fx = (f) => readFileSync(new URL(`./fixtures/${f}`, import.meta.url));
const [maj, min] = process.versions.openssl.split(".").map(Number);
const hasMlkem = maj > 3 || (maj === 3 && min >= 5);

function get(port, ecdhCurve) {
  return new Promise((resolve) => {
    const req = https.get({ host: "127.0.0.1", port, path: "/", ca: fx("localhost.crt"), servername: "localhost", ecdhCurve, agent: false }, (res) => { res.resume(); res.on("end", () => resolve(res.statusCode)); });
    req.on("error", (e) => resolve(e.code || e.message));
  });
}

test("a POST_QUANTUM_TLS server admits ML-KEM clients and refuses classic ones", { skip: !hasMlkem && `OpenSSL ${process.versions.openssl} has no ML-KEM (Node 22.20+ or 24 ship 3.5)` }, async () => {
  const server = https.createServer({ key: fx("localhost.key"), cert: fx("localhost.crt"), ...POST_QUANTUM_TLS }, (_q, r) => r.end("ok"));
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();
  try {
    assert.equal(await get(port, "X25519MLKEM768"), 200);
    assert.equal(await get(port, undefined), 200, "a current Node client offers ML-KEM by default");
    for (const classic of ["X25519", "P-256", "X25519:P-256:P-384"]) assert.notEqual(await get(port, classic), 200, classic);
  } finally {
    server.close();
  }
});
