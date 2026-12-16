import { calculateJwkThumbprint, decodeProtectedHeader, exportJWK, generateKeyPair, importJWK, SignJWT } from "jose";
import { createAuthClient } from "/dist/index.js";

const ISSUER = location.origin;
const REDIRECT = `${location.origin}/harness/harness.html`;
const CLIENT_ID = "browser-harness";

let current;

function sharedCache() {
  return {
    read() {
      const raw = localStorage.getItem("vx-session");
      return raw === null ? null : JSON.parse(raw);
    },
    write(session) {
      localStorage.setItem("vx-session", JSON.stringify(session));
    },
    clear() {
      localStorage.removeItem("vx-session");
    },
  };
}

async function signingKey() {
  const saved = localStorage.getItem("vx-issuer-key");
  if (saved !== null) return importJWK(JSON.parse(saved), "ES256");
  const { privateKey, publicKey } = await generateKeyPair("ES256", { extractable: true });
  const privateJwk = { ...(await exportJWK(privateKey)), alg: "ES256", kid: "browser-key" };
  const publicJwk = { ...(await exportJWK(publicKey)), alg: "ES256", kid: "browser-key", use: "sig" };
  localStorage.setItem("vx-issuer-key", JSON.stringify(privateJwk));
  localStorage.setItem("vx-issuer-pub", JSON.stringify(publicJwk));
  return privateKey;
}

function mockFetch(privateKey) {
  return async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    if (url === `${ISSUER}/.well-known/openid-configuration`) {
      return Response.json({
        issuer: ISSUER,
        authorization_endpoint: `${ISSUER}/authorize`,
        token_endpoint: `${ISSUER}/token`,
        jwks_uri: `${ISSUER}/jwks`,
        end_session_endpoint: `${ISSUER}/logout`,
        revocation_endpoint: `${ISSUER}/revoke`,
        code_challenge_methods_supported: ["S256"],
        grant_types_supported: ["authorization_code", "refresh_token"],
        authorization_response_iss_parameter_supported: true,
        dpop_signing_alg_values_supported: ["ES256"],
      });
    }
    if (url === `${ISSUER}/jwks`) return Response.json({ keys: [JSON.parse(localStorage.getItem("vx-issuer-pub") ?? "null")] });
    if (url === `${ISSUER}/token`) {
      const proof = new Headers(init?.headers).get("dpop");
      if (proof !== null) sessionStorage.setItem("vx-proof", proof);
      const authorize = new URL(sessionStorage.getItem("vx-authorize") ?? REDIRECT);
      const id = await new SignJWT({ nonce: authorize.searchParams.get("nonce") ?? "", name: "Ada Lovelace" })
        .setProtectedHeader({ alg: "ES256", typ: "JWT", kid: "browser-key" })
        .setIssuer(ISSUER)
        .setSubject("user-1")
        .setAudience(CLIENT_ID)
        .setIssuedAt()
        .setExpirationTime("1h")
        .sign(privateKey);
      return Response.json({
        access_token: `access-${crypto.randomUUID()}`,
        token_type: proof === null ? "Bearer" : "DPoP",
        expires_in: 3600,
        scope: "openid profile email",
        refresh_token: "rt-browser",
        id_token: id,
      });
    }
    if (url === `${ISSUER}/revoke` || url === `${ISSUER}/logout`) return new Response(null, { status: 200 });
    return new Response("not found", { status: 404 });
  };
}

async function open(dpop, tokenCache) {
  const privateKey = await signingKey();
  current = createAuthClient({
    issuer: ISSUER,
    clientId: CLIENT_ID,
    redirectUri: REDIRECT,
    scope: "openid profile email",
    dpop,
    fetch: mockFetch(privateKey),
    navigate(url) {
      sessionStorage.setItem("vx-authorize", url);
    },
    ...(tokenCache !== undefined ? { tokenCache } : {}),
    refreshOnWake: false,
  });
  return current;
}

async function finish(client) {
  const state = new URL(sessionStorage.getItem("vx-authorize") ?? REDIRECT).searchParams.get("state") ?? "";
  const callback = `${REDIRECT}?code=from-browser&state=${encodeURIComponent(state)}&iss=${encodeURIComponent(ISSUER)}`;
  history.replaceState(null, "", callback);
  await client.finishLogin();
  return location.href;
}

async function stripCode() {
  const client = await open(false);
  await client.startLogin();
  return finish(client);
}

async function signIn() {
  const client = await open(false, sharedCache());
  await client.startLogin();
  await finish(client);
  return client.getSnapshot().status;
}

async function restore() {
  const client = await open(false, sharedCache());
  await client.whenReady();
  return client.getSnapshot().status;
}

function status() {
  return current === undefined ? "missing" : current.getSnapshot().status;
}

async function logout() {
  if (current === undefined) throw new Error("No client");
  await current.logout();
}

async function dpopThumbprint() {
  let proof = "";
  const privateKey = await signingKey();
  const client = createAuthClient({
    issuer: ISSUER,
    clientId: CLIENT_ID,
    redirectUri: REDIRECT,
    scope: "openid profile email",
    dpop: true,
    fetch: async (input, init) => {
      const value = new Headers(init?.headers).get("dpop");
      if (value !== null) proof = value;
      return mockFetch(privateKey)(input, init);
    },
    navigate(url) {
      sessionStorage.setItem("vx-authorize", url);
    },
    refreshOnWake: false,
  });
  await client.startLogin();
  await finish(client);
  const jwk = decodeProtectedHeader(proof).jwk;
  if (jwk === undefined) throw new Error("The DPoP proof had no public key");
  return calculateJwkThumbprint(jwk, "sha256");
}

async function privateKeyStaysHidden() {
  const db = await new Promise((resolve, reject) => {
    const request = indexedDB.open("sigilen-dpop", 1);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error("indexedDB failed"));
  });
  const pair = await new Promise((resolve, reject) => {
    const tx = db.transaction("keys", "readonly");
    const request = tx.objectStore("keys").get(CLIENT_ID);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error("read failed"));
  });
  db.close();
  try {
    await crypto.subtle.exportKey("jwk", pair.privateKey);
    return false;
  } catch {
    return true;
  }
}

window.vx = { stripCode, signIn, restore, logout, status };

const params = new URLSearchParams(location.search);
if (params.get("case") === "dpop") {
  const jkt = await dpopThumbprint();
  const previous = sessionStorage.getItem("vx-jkt");
  if (previous === null) {
    sessionStorage.setItem("vx-jkt", jkt);
    location.replace(`${location.pathname}?case=dpop&step=2`);
  } else {
    document.body.dataset.match = String(previous === jkt);
    document.body.dataset.hidden = String(await privateKeyStaysHidden());
  }
}
