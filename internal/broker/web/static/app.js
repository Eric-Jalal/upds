"use strict";

// base64url <-> ArrayBuffer, for the WebAuthn JSON the broker speaks.
function fromB64url(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

function toB64url(buf) {
  const bytes = new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function post(url, body) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    credentials: "same-origin",
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || "HTTP " + res.status);
  return data;
}

function say(id, text, bad) {
  const el = document.getElementById(id);
  if (!el) return;
  el.textContent = text;
  el.classList.toggle("bad", !!bad);
}

function supported() {
  return window.PublicKeyCredential && navigator.credentials;
}

// Approve or deny with a passkey. The challenge the phone signs is derived from the request's
// digest and the decision, so the signature records exactly what was approved.
async function decide(main, decision, buttons) {
  if (!supported()) {
    say("passkey-msg", "This browser has no passkeys. Use a one-time code instead.", true);
    return;
  }
  buttons.forEach((b) => (b.disabled = true));
  say("passkey-msg", decision === "approve" ? "Confirm on the phone…" : "Confirm the denial on the phone…");
  try {
    const id = main.dataset.request;
    const begin = await post("/r/" + id + "/begin", { decision, hash: main.dataset.hash });
    const pk = begin.publicKey;
    pk.challenge = fromB64url(pk.challenge);
    (pk.allowCredentials || []).forEach((c) => (c.id = fromB64url(c.id)));
    const cred = await navigator.credentials.get({ publicKey: pk });
    const r = cred.response;
    const body = {
      id: cred.id,
      rawId: toB64url(cred.rawId),
      type: cred.type,
      response: {
        authenticatorData: toB64url(r.authenticatorData),
        clientDataJSON: toB64url(r.clientDataJSON),
        signature: toB64url(r.signature),
        userHandle: r.userHandle ? toB64url(r.userHandle) : "",
      },
    };
    const done = await post("/r/" + id + "/finish?session=" + encodeURIComponent(begin.session), body);
    say("passkey-msg", "Recorded: " + done.status + ".");
    setTimeout(() => location.reload(), 600);
  } catch (e) {
    say("passkey-msg", e.name === "NotAllowedError" ? "Cancelled on the phone." : String(e.message || e), true);
    buttons.forEach((b) => (b.disabled = false));
  }
}

async function enrollPasskey(main) {
  if (!supported()) {
    say("enroll-msg", "This browser has no passkeys.", true);
    return;
  }
  try {
    const begin = await post("/enroll/begin", { token: main.dataset.enroll });
    const pk = begin.publicKey;
    pk.challenge = fromB64url(pk.challenge);
    pk.user.id = fromB64url(pk.user.id);
    (pk.excludeCredentials || []).forEach((c) => (c.id = fromB64url(c.id)));
    const cred = await navigator.credentials.create({ publicKey: pk });
    const r = cred.response;
    const body = {
      id: cred.id,
      rawId: toB64url(cred.rawId),
      type: cred.type,
      response: {
        attestationObject: toB64url(r.attestationObject),
        clientDataJSON: toB64url(r.clientDataJSON),
        transports: r.getTransports ? r.getTransports() : [],
      },
    };
    await post("/enroll/finish?session=" + encodeURIComponent(begin.session), body);
    say("enroll-msg", "Passkey added. You can close this page.");
    document.getElementById("enroll-passkey").disabled = true;
  } catch (e) {
    say("enroll-msg", e.name === "NotAllowedError" ? "Cancelled." : String(e.message || e), true);
  }
}

async function enrollTotp(main) {
  try {
    const begin = await post("/enroll/begin", { token: main.dataset.enroll });
    document.getElementById("totp-secret").textContent = begin.secret;
    document.getElementById("totp-link").href = begin.uri;
    document.getElementById("totp-step").hidden = false;
    document.getElementById("enroll-totp").disabled = true;
    document.getElementById("totp-confirm").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        await post("/enroll/finish?session=" + encodeURIComponent(begin.session), { code: ev.target.code.value });
        say("enroll-msg", "One-time code added. You can close this page.");
        ev.target.querySelector("button").disabled = true;
      } catch (e) {
        say("enroll-msg", String(e.message || e), true);
      }
    });
  } catch (e) {
    say("enroll-msg", String(e.message || e), true);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  const main = document.querySelector("main");
  if (!main) return;
  const buttons = Array.from(document.querySelectorAll("#decide > button[data-decision]"));
  buttons.forEach((b) => b.addEventListener("click", () => decide(main, b.dataset.decision, buttons)));
  const ep = document.getElementById("enroll-passkey");
  if (ep) ep.addEventListener("click", () => enrollPasskey(main));
  const et = document.getElementById("enroll-totp");
  if (et) et.addEventListener("click", () => enrollTotp(main));
  // A pending request page refreshes itself, so a second approver sees the first one's decision.
  if (main.dataset.request && document.getElementById("decide")) {
    setInterval(async () => {
      if (document.activeElement && document.activeElement.tagName === "INPUT") return;
      const res = await fetch(location.href, { credentials: "same-origin" }).catch(() => null);
      if (!res || !res.ok) return;
      const html = await res.text();
      if (!html.includes('id="decide"')) location.reload();
    }, 15000);
  }
});
