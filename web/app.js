"use strict";

const $ = (id) => document.getElementById(id);

// Call a wasm-exported function; the Go side reports errors via
// window.ankLastError, which this turns into a thrown Error.
function go(name, ...args) {
  window.ankLastError = null;
  const r = window[name](...args);
  if (window.ankLastError) {
    const m = window.ankLastError;
    window.ankLastError = null;
    throw new Error(m);
  }
  return r;
}

const domainOf = (email) => (email.split("@")[1] || "").toLowerCase();

let session = null; // { email, cfg } — cfg is null until registered

function loadCfg(email) {
  try {
    return JSON.parse(localStorage.getItem("ank:" + email));
  } catch {
    return null;
  }
}

function saveCfg(email, cfg) {
  localStorage.setItem("ank:" + email, JSON.stringify(cfg));
}

function status(msg, isError) {
  const el = $("status");
  el.textContent = msg || "";
  el.className = isError ? "error" : "ok";
}

function origin(email) {
  const entry = ANK_DOMAINS[domainOf(email)];
  if (!entry) throw new Error("no config for domain " + domainOf(email));
  return entry.origin;
}

// Same-origin calls carry the Authelia session cookie; a proxy 302 (or 401)
// means the session is gone. Cross-origin calls are credentials-free by
// fetch default and only ever hit public endpoints.
async function api(method, url, body) {
  const init = { method, credentials: "same-origin", redirect: "manual" };
  if (body !== undefined) {
    init.headers = { "Content-Type": "application/json" };
    init.body = JSON.stringify(body);
  }
  const r = await fetch(url, init);
  if (r.type === "opaqueredirect" || r.status === 401) {
    throw new Error("not logged in — sign in again");
  }
  return r;
}

async function doLogin(email, password, totp) {
  const username = email.split("@")[0];
  const r = await fetch("/authelia/api/firstfactor", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password, keepMeSignedIn: true }),
  });
  const j = await r.json().catch(() => ({}));
  if (r.status !== 200 || j.status !== "OK") {
    throw new Error("login failed — check the password");
  }
  const probe = await fetch("/authelia/api/secondfactor/totp");
  if (probe.status === 404) return;
  if (probe.status !== 200) throw new Error("second-factor check failed (" + probe.status + ")");
  if (!totp) {
    $("totp-row").hidden = false;
    throw new Error("enter your TOTP code and log in again");
  }
  const r2 = await fetch("/authelia/api/secondfactor/totp", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token: totp }),
  });
  if (r2.status !== 200) {
    throw new Error("TOTP rejected — codes rotate every 30s and cannot be reused");
  }
}

async function enterApp(email) {
  session = { email, cfg: loadCfg(email) };
  await refreshInbox();
  localStorage.setItem("ank:last-email", email);
  $("login").hidden = true;
  $("app").hidden = false;
  $("logout").hidden = false;
  $("who").textContent = email;
  const entry = ANK_DOMAINS[domainOf(email)];
  if (entry) {
    $("portal-link").href = entry.portal;
    $("portal-link").hidden = false;
  }
  renderIdentity();
}

function renderIdentity() {
  const has = !!session.cfg;
  $("register").hidden = has;
  $("rotate").hidden = !has;
  $("pubkey").textContent = has ? session.cfg.public_key : "no key yet — register to get one";
}

// publishKey runs the KT two-step proof-of-possession flow against the
// account's own domain (same origin as the app).
async function publishKey(cfg) {
  const r = await api("POST", origin(cfg.email) + "/keys", {
    email: cfg.email,
    public_key: cfg.public_key,
  });
  if (r.status !== 200) throw new Error("key transparency registration failed: " + r.status);
  const { challenge } = await r.json();
  const proof = go("ankOpenChallenge", cfg.private_key, challenge);
  const r2 = await api("POST", origin(cfg.email) + "/keys/confirm", {
    email: cfg.email,
    public_key: cfg.public_key,
    proof,
  });
  if (r2.status !== 200) throw new Error("proof-of-possession rejected: " + r2.status);
}

async function register() {
  const keys = JSON.parse(go("ankGenerateKey"));
  const cfg = { email: session.email, private_key: keys.private_key, public_key: keys.public_key, keyring: [] };
  await publishKey(cfg);
  const r = await api("POST", origin(cfg.email) + "/users", { email_hash: go("ankEmailHash", cfg.email) });
  if (r.status !== 201 && r.status !== 409) throw new Error("server registration failed: " + r.status);
  session.cfg = cfg;
  saveCfg(cfg.email, cfg);
}

async function rotate() {
  const keys = JSON.parse(go("ankGenerateKey"));
  const next = {
    ...session.cfg,
    public_key: keys.public_key,
    private_key: keys.private_key,
    keyring: [
      ...(session.cfg.keyring || []),
      { public_key: session.cfg.public_key, private_key: session.cfg.private_key, rotated_at: new Date().toISOString() },
    ],
  };
  await publishKey(next);
  session.cfg = next;
  saveCfg(next.email, next);
}

async function lookupKey(email, hash) {
  const r = await fetch(origin(email) + "/keys/" + hash);
  if (r.status !== 200) return null;
  return r.json();
}

async function send(to, body, replyToKey) {
  const toHash = go("ankEmailHash", to);
  const entry = await lookupKey(to, toHash);
  if (!entry) throw new Error("no public key for " + to);
  if (entry.revoked_at) throw new Error("recipient key for " + to + " is revoked");
  const envelope = { from: session.email, sender_pub: session.cfg.public_key, body };
  if (replyToKey) envelope.reply_to = replyToKey;
  const payload = JSON.stringify(envelope);
  const ciphertext = go("ankSeal", entry.public_key, toHash, payload);
  const r = await api("POST", origin(to) + "/messages", { recipient_hash: toHash, ciphertext });
  if (r.status !== 201) throw new Error("send failed: " + r.status);
}

function decryptWithKeyring(ciphertextB64, info) {
  try {
    return go("ankOpen", session.cfg.private_key, info, ciphertextB64);
  } catch {}
  for (const k of session.cfg.keyring || []) {
    try {
      return go("ankOpen", k.private_key, info, ciphertextB64);
    } catch {}
  }
  throw new Error("decryption failed");
}

// verifySender mirrors the CLI: KT entry must be current, unrevoked, match
// the envelope's sender key, and carry a valid KT signature. The pin comes
// from the KT's own GET /key (same-origin proxy serves both), so this is
// trust-on-first-use rather than the CLI's out-of-band domains.json pin.
async function verifySender(from, senderPub) {
  try {
    const fromHash = go("ankEmailHash", from);
    const entry = await lookupKey(from, fromHash);
    if (!entry || entry.revoked_at || entry.email_hash !== fromHash || entry.public_key !== senderPub) {
      return "unverified";
    }
    const pinR = await fetch(origin(from) + "/key");
    if (pinR.status !== 200) return "unverified";
    const { public_key: pin } = await pinR.json();
    return go("ankVerifyStatement", pin, entry.email_hash, entry.public_key, entry.issued_at, entry.signature)
      ? "verified"
      : "unverified";
  } catch {
    return "unverified";
  }
}

let messages = [];
let selected = null; // ciphertext of the message open in the detail pane
let replyTo = null; // ciphertext key of the message being replied to, if any

async function refreshInbox() {
  const hash = go("ankEmailHash", session.email);
  const r = await api("GET", origin(session.email) + "/messages/" + hash);
  if (!r.ok) throw new Error("inbox fetch failed: " + r.status);
  const rows = (await r.json()).reverse();
  messages = rows.map((m) => {
    try {
      const env = JSON.parse(decryptWithKeyring(m.ciphertext, hash));
      return {
        key: m.ciphertext,
        created_at: m.created_at,
        from: env.from,
        pub: env.sender_pub,
        body: env.body,
        replyTo: env.reply_to || null,
        verified: undefined,
      };
    } catch {
      return { key: m.ciphertext, created_at: m.created_at, from: "<undecryptable>", pub: null, body: null, replyTo: null, verified: undefined };
    }
  });
  renderList();
  renderDetail();
}

function renderList() {
  const ul = $("msgs");
  ul.innerHTML = "";
  if (!messages.length) {
    const li = document.createElement("li");
    li.className = "empty";
    li.textContent = "no messages";
    ul.appendChild(li);
    return;
  }
  for (const m of messages) {
    const li = document.createElement("li");
    if (m.key === selected) li.className = "sel";
    const from = document.createElement("span");
    from.className = "from";
    from.textContent = m.from;
    const dt = document.createElement("span");
    dt.className = "date";
    dt.textContent = m.created_at;
    const snip = document.createElement("span");
    snip.className = "snippet";
    snip.textContent = m.body || "(undecryptable)";
    li.append(from, dt, snip);
    li.addEventListener("click", () => {
      selected = m.key;
      renderList();
      renderDetail();
    });
    ul.appendChild(li);
  }
}

function resetCompose() {
  $("cm-to").value = "";
  $("cm-body").value = "";
  $("chain").innerHTML = "";
  replyTo = null;
}

function closeCompose() {
  $("compose-form").hidden = true;
  resetCompose();
}

// renderChain stacks the replied-to message and its ancestors below the
// draft or message body, walking reply_to links, so it reads as a thread.
function renderChain(el, m, includeSelf) {
  const blocks = [];
  let cur = includeSelf ? m : m.replyTo ? messages.find((x) => x.key === m.replyTo) : null;
  for (let depth = 0; cur && depth < 20; depth++) {
    blocks.push(cur);
    cur = cur.replyTo ? messages.find((x) => x.key === cur.replyTo) : null;
  }
  for (const b of blocks) {
    const div = document.createElement("div");
    div.className = "chain-block";
    const head = document.createElement("div");
    head.className = "chain-head";
    const from = document.createElement("strong");
    from.textContent = b.from;
    const dt = document.createElement("span");
    dt.className = "date";
    dt.textContent = b.created_at;
    head.append(from, dt);
    const body = document.createElement("p");
    body.className = "chain-body";
    body.textContent = b.body === null ? "(undecryptable)" : b.body;
    div.append(head, body);
    el.appendChild(div);
  }
}

function prefillCompose(m, reply) {
  $("compose-form").hidden = false;
  if (reply) {
    $("cm-to").value = m.from;
    $("cm-body").value = "";
    replyTo = m.key;
    $("chain").innerHTML = "";
    renderChain($("chain"), m, true);
    $("cm-body").focus();
  } else {
    $("cm-to").value = "";
    $("cm-body").value =
      "---------- Forwarded message ----------\nFrom: " + m.from + "\nDate: " + m.created_at + "\n\n" + (m.body || "");
    replyTo = null;
    $("chain").innerHTML = "";
    $("cm-to").focus();
  }
}

async function renderDetail() {
  const v = $("msg-view");
  const m = messages.find((x) => x.key === selected);
  v.innerHTML = "";
  if (!m) {
    const p = document.createElement("p");
    p.className = "hint";
    p.textContent = "Select a message.";
    v.appendChild(p);
    return;
  }
  const h = document.createElement("header");
  const from = document.createElement("strong");
  from.textContent = m.from;
  const badge = document.createElement("span");
  badge.className = "badge";
  const dt = document.createElement("span");
  dt.className = "date";
  dt.textContent = m.created_at;
  h.append(from, badge, dt);
  if (m.body !== null) {
    const spacer = document.createElement("span");
    spacer.className = "spacer";
    const reply = document.createElement("button");
    reply.type = "button";
    reply.textContent = "Reply";
    reply.addEventListener("click", () => prefillCompose(m, true));
    const fwd = document.createElement("button");
    fwd.type = "button";
    fwd.textContent = "Forward";
    fwd.addEventListener("click", () => prefillCompose(m, false));
    h.append(spacer, reply, fwd);
  }
  const p = document.createElement("p");
  p.className = "body";
  p.textContent = m.body === null ? "(undecryptable)" : m.body;
  v.append(h, p);
  if (m.replyTo) renderChain(v, m, false);
  if (m.body === null) {
    badge.textContent = "undecryptable";
    badge.classList.add("bad");
    return;
  }
  if (m.verified === undefined) {
    badge.textContent = "checking…";
    m.verified = await verifySender(m.from, m.pub);
  }
  if (m.key !== selected) return;
  badge.textContent = m.verified;
  badge.classList.add(m.verified === "verified" ? "ok" : "bad");
}

async function initWasm() {
  const loader = new Go();
  const resp = await fetch("ank.wasm");
  let mod;
  try {
    mod = await WebAssembly.instantiateStreaming(resp, loader.importObject);
  } catch {
    mod = await WebAssembly.instantiate(await resp.arrayBuffer(), loader.importObject);
  }
  loader.run(mod.instance);
}

window.addEventListener("DOMContentLoaded", async () => {
  try {
    await initWasm();
  } catch (e) {
    status("failed to load crypto module: " + e.message, true);
    return;
  }

  const last = localStorage.getItem("ank:last-email");
  if (last) {
    try {
      await enterApp(last);
    } catch (e) {
      if (/not logged in/.test(e.message)) localStorage.removeItem("ank:last-email");
      status(e.message, true);
    }
  }

  $("login-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const email = $("li-email").value.trim().toLowerCase();
    try {
      await doLogin(email, $("li-password").value, $("li-totp").value.trim());
      await enterApp(email);
      status("logged in");
    } catch (e) {
      status(e.message, true);
    }
  });

  $("register").addEventListener("click", async () => {
    try {
      await register();
      status("registered " + session.email);
      renderIdentity();
    } catch (e) {
      status(e.message, true);
    }
  });

  $("rotate").addEventListener("click", async () => {
    try {
      await rotate();
      status("rotated key; messages sent before rotation stay readable from the keyring");
      renderIdentity();
    } catch (e) {
      status(e.message, true);
    }
  });

  $("compose-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    try {
      await send($("cm-to").value.trim().toLowerCase(), $("cm-body").value, replyTo);
      status("sent");
      closeCompose();
    } catch (e) {
      status(e.message, true);
    }
  });

  $("compose-open").addEventListener("click", () => {
    resetCompose();
    $("compose-form").hidden = false;
    $("cm-to").focus();
  });

  $("compose-cancel").addEventListener("click", closeCompose);

  $("refresh").addEventListener("click", async () => {
    try {
      await refreshInbox();
      status("");
    } catch (e) {
      status(e.message, true);
    }
  });

  $("logout").addEventListener("click", async () => {
    localStorage.removeItem("ank:last-email");
    try {
      await fetch("/authelia/api/logout", { redirect: "manual" });
    } catch {}
    location.reload();
  });
});