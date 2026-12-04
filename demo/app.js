// The page's own code: talk to the passkey, add the ML-DSA proof with the
// library's browser half, show every check green or red.
import { withPqProof } from "../src/browser.js";
import { b64url, unb64url } from "../src/util.js";

const $ = (s) => document.querySelector(s);
const buf = (s) => unb64url(s).buffer;
const out = (b) => b64url(new Uint8Array(b));

async function api(path, body) {
  const r = await fetch(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body ?? {}) });
  const text = await r.text();
  let data;
  try { data = JSON.parse(text); } catch { throw new Error(`${r.status}: ${text.slice(0, 200)}`); }
  if (!r.ok || data.error) throw new Error(data.error ?? `${r.status}`);
  return data;
}

// JSON options to WebAuthn arguments, done by hand so older Safari works too.
const prfIn = (ext) => ({ ...ext, prf: { eval: { first: buf(ext.prf.eval.first) } } });
function creationOptions(o) {
  return { ...o, challenge: buf(o.challenge), user: { ...o.user, id: buf(o.user.id) }, excludeCredentials: (o.excludeCredentials ?? []).map((c) => ({ ...c, id: buf(c.id) })), extensions: prfIn(o.extensions) };
}
function requestOptions(o) {
  return { ...o, challenge: buf(o.challenge), allowCredentials: (o.allowCredentials ?? []).map((c) => ({ ...c, id: buf(c.id) })), extensions: prfIn(o.extensions) };
}
// The credential as JSON, the way WebAuthn libraries send it; PRF output still in it.
function toJSON(c) {
  const r = c.response, ext = c.getClientExtensionResults();
  const response = { clientDataJSON: out(r.clientDataJSON) };
  if (r.attestationObject) {
    response.attestationObject = out(r.attestationObject);
    response.transports = r.getTransports?.() ?? [];
  } else {
    response.authenticatorData = out(r.authenticatorData);
    response.signature = out(r.signature);
    if (r.userHandle) response.userHandle = out(r.userHandle);
  }
  return { id: c.id, rawId: out(c.rawId), type: c.type, authenticatorAttachment: c.authenticatorAttachment ?? undefined, response, clientExtensionResults: ext };
}

function render(target, steps) {
  const icon = { ok: "✓", warn: "!", fail: "✕", wait: "…" };
  target.innerHTML = "";
  for (const s of steps) {
    const li = document.createElement("li");
    li.className = s.state;
    li.innerHTML = `<span class="i">${icon[s.state]}</span><div><b></b><p></p></div>`;
    li.querySelector("b").textContent = s.label;
    li.querySelector("p").textContent = s.detail ?? "";
    target.append(li);
  }
}
function verdict(state, title, text) {
  const v = $("#verdict");
  v.className = `verdict ${state}`;
  v.hidden = false;
  v.querySelector("b").textContent = title;
  v.querySelector("p").textContent = text;
}
function history(rows) {
  const t = $("#history");
  if (!rows?.length) { t.hidden = true; return; }
  t.hidden = false;
  const tb = t.querySelector("tbody");
  tb.innerHTML = "";
  for (const h of rows) {
    const tr = document.createElement("tr");
    const where = h.attachment === "cross-platform" ? "another device (QR or key)" : h.attachment === "platform" ? "this device" : "";
    for (const v of [new Date(h.at).toLocaleString("en-GB", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" }), h.kind === "Einrichtung" ? "Setup" : h.kind, `${h.device}${where ? `, ${where}` : ""}`, h.ok ? (h.quantumSafe ? "✓ quantum-safe" : "✓ without ML-DSA") : "✕ refused"]) {
      const td = document.createElement("td");
      td.textContent = v;
      tr.append(td);
    }
    tr.className = h.ok && h.quantumSafe ? "ok" : h.ok ? "warn" : "fail";
    tb.append(tr);
  }
}

// In-app browsers (X, Instagram, Facebook, LinkedIn, TikTok...) are web views
// without passkey support: WebAuthn fails at once with NotAllowedError.
const ua = navigator.userAgent;
const inApp = /Twitter|FBAN|FBAV|FB_IAB|Instagram|LinkedInApp|\bLine\/|TikTok|musical_ly|Bytedance|Snapchat|Barcelona|Threads|GSA\/|; wv\)/i.test(ua)
  || (/iPhone|iPad|iPod/.test(ua) && !/Safari\//.test(ua));
function openInBrowser() {
  $("#inapp").hidden = false;
  $("#copy").onclick = async () => {
    try { await navigator.clipboard.writeText(location.href); $("#copy").textContent = "Copied"; }
    catch { $("#copy").textContent = location.host; }
  };
}
if (inApp) openInBrowser();

async function run(kind) {
  const steps = [];
  const list = $("#steps");
  const show = () => render(list, steps);
  $("#verdict").hidden = true;
  for (const b of document.querySelectorAll("button")) b.disabled = true;
  try {
    if (!window.PublicKeyCredential) {
      steps.push({ state: "fail", label: "Passkeys in this browser", detail: "This browser cannot use passkeys." });
      return show(), verdict("fail", "Not possible", "This browser does not support passkeys.");
    }
    steps.push({ state: "wait", label: kind === "register" ? "Create passkey" : "Sign in with passkey", detail: "Confirm on your device (Face ID, fingerprint or PIN)." });
    show();
    const options = await api(`/api/${kind}/options`);
    let cred;
    const asked = Date.now();
    try {
      cred = kind === "register" ? await navigator.credentials.create({ publicKey: creationOptions(options) }) : await navigator.credentials.get({ publicKey: requestOptions(options) });
    } catch (e) {
      steps[0] = { state: "fail", label: steps[0].label, detail: `Cancelled or refused: ${e.name}` };
      // No sheet ever showed: refused in under a second, or a known in-app browser.
      if (e.name === "NotAllowedError" && (inApp || Date.now() - asked < 1000)) {
        openInBrowser();
        return show(), verdict("fail", "This browser blocked the passkey", "No passkey prompt appeared? You are probably in an app's built-in browser. Open the page in Safari or Chrome.");
      }
      return show(), verdict("fail", "Cancelled", "The passkey did not answer. Try again.");
    }
    steps[0] = { state: "ok", label: steps[0].label, detail: cred.authenticatorAttachment === "cross-platform" ? "Answered by another device (QR code or security key)." : "Answered by this device." };
    const json = toJSON(cred);
    const prf = json.clientExtensionResults?.prf;
    if (prf?.results?.first) steps.push({ state: "ok", label: "PRF output from the passkey", detail: "The passkey gave the secret for its ML-DSA-44 key." });
    else if (kind === "register" && prf?.enabled) steps.push({ state: "warn", label: "PRF output from the passkey", detail: "PRF is supported; the output comes at login (normal on some devices)." });
    else steps.push({ state: "fail", label: "PRF output from the passkey", detail: prf ? "No PRF output received." : "This browser or passkey does not support PRF." });
    show();
    const sent = await withPqProof(json);
    if (sent.clientExtensionResults?.prf?.results) {
      steps.push({ state: "fail", label: "PRF output stays in the browser", detail: "It would have reached the server, so nothing was sent." });
      return show(), verdict("fail", "Stopped in the browser", "See the red step above.");
    }
    else if (sent.pq) steps.push({ state: "ok", label: "ML-DSA-44 signature in the browser", detail: "Key derived from the PRF output, login signed. Only the signature is sent, never the PRF output." });
    show();
    const r = await api(`/api/${kind}/verify`, sent);
    steps.push(...r.steps);
    show();
    if (r.history) history(r.history);
    const failed = steps.some((s) => s.state === "fail"), warned = steps.some((s) => s.state === "warn");
    if (r.limit) verdict("warn", "Demo limit reached", "Cloudflare's free tier for this demo ran out for today. Try again tomorrow.");
    else if (kind === "register") {
      if (failed) verdict("fail", "Setup failed", "See the red step above.");
      else verdict(warned ? "warn" : "ok", "Passkey set up", warned ? "Sign in once to enroll the ML-DSA-44 key." : "Now sign in, also from your other devices.");
      if (r.ok) localStorage.setItem("pqp-test-registered", "1");
    } else if (failed) verdict("fail", "Not quantum-safe", "See the red step above.");
    else verdict("ok", "Quantum-safe login", "ES256 and ML-DSA-44 verified, the same key as at setup.");
  } catch (e) {
    steps.push({ state: "fail", label: "Error", detail: String(e.message || e) });
    show();
    verdict("fail", "Error", "See the red step above.");
  } finally {
    for (const b of document.querySelectorAll("button")) b.disabled = false;
  }
}

$("#register").onclick = () => run("register");
$("#login").onclick = () => run("login");
window.ready = true;
