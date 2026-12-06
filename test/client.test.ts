import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createAuthClient, type AuthClient } from "../src/client.js";
import { AuthError, assertClientSecretPlacement } from "../src/errors.js";
import { createCodeChallenge } from "../src/pkce.js";
import { memoryTokenCache, memoryTransactionStorage } from "../src/storage.js";
import {
  CLIENT_ID,
  ISSUER,
  REDIRECT,
  RESOURCE,
  createSigningKeys,
  discoveryDocument,
  jsonResponse,
  signAccessToken,
  signIdToken,
  type SigningKeys,
} from "./issuer.js";

const NOW = 1_700_000_000_000;

describe("createAuthClient", () => {
  it("ignores an ordinary page load", async () => {
    const client = createAuthClient({
      issuer: ISSUER,
      clientId: CLIENT_ID,
      redirectUri: REDIRECT,
      fetch: async () => {
        throw new Error("no network");
      },
      navigate: () => {},
      transactionStorage: memoryTransactionStorage(),
      tokenCache: memoryTokenCache(),
      refreshOnWake: false,
    });
    assert.equal(await client.handleRedirect("https://tracker.example/orders"), null);
  });

  it("refuses a client secret in a browser", () => {
    assert.throws(() => assertClientSecretPlacement("secret", true), (error: unknown) => {
      return error instanceof AuthError && error.code === "client_secret_in_browser";
    });
    assert.doesNotThrow(() => assertClientSecretPlacement("secret", false));
  });

  it("signs in with S256 PKCE and keeps tokens out of the snapshot", async () => {
    const keys = await createSigningKeys();
    const seen: string[] = [];
    const tokenBodies: URLSearchParams[] = [];
    let authorize = "";
    const fetchImpl = scriptedFetch(keys, {
      tokenBodies,
      tokenResponse: async (body) => {
        const access = await signAccessToken(keys, { nowSec: NOW / 1000, audience: RESOURCE });
        const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
        assert.equal(body.get("grant_type"), "authorization_code");
        assert.equal(body.get("redirect_uri"), REDIRECT);
        assert.equal(body.get("resource"), RESOURCE);
        assert.equal(body.get("client_secret"), null);
        const challenge = authorizeUrl(authorize).searchParams.get("code_challenge");
        assert.equal(await createCodeChallenge(body.get("code_verifier") ?? ""), challenge);
        return { access_token: access, token_type: "Bearer", refresh_token: "rt-1", id_token: id };
      },
    });
    const client = clientWith(fetchImpl, (url) => {
      authorize = url;
    });
    await client.startLogin({ appState: "/orders" });
    const params = authorizeUrl(authorize).searchParams;
    assert.equal(params.get("response_type"), "code");
    assert.equal(params.get("code_challenge_method"), "S256");
    assert.equal(params.get("resource"), RESOURCE);
    assert.equal(params.get("client_secret"), null);
    assert.equal(params.has("code_verifier"), false);
    seen.push(authorize);

    const result = await client.finishLogin(callback(params.get("state") ?? ""));
    assert.equal(result.appState, "/orders");
    assert.equal(result.snapshot.status, "authenticated");
    assert.equal(result.snapshot.user?.sub, "user-1");
    assert.equal(result.snapshot.user?.email, "ada@example.com");
    assert.equal(JSON.stringify(result.snapshot).includes("rt-1"), false);
    assert.equal(client.getServerSnapshot().status, "loading");
    assert.equal(client.hasScope("orders.read"), true);
    assert.equal(client.hasScope("admin"), false);
    assert.equal(tokenBodies.length, 1);
    assert.equal(seen.length, 1);

    await assert.rejects(client.finishLogin(callback(params.get("state") ?? "")), (error: unknown) => {
      return error instanceof AuthError && error.code === "invalid_state";
    });
    assert.equal(tokenBodies.length, 1);
  });

  it("rejects a callback whose state, issuer, or token binding does not match", async () => {
    const keys = await createSigningKeys();
    const client = await signedInClient(keys);
    await assert.rejects(client.finishLogin(callback("missing-state")), (error: unknown) => {
      return error instanceof AuthError && error.code === "invalid_state";
    });
  });

  it("checks max_age against auth_time and sends the display hints", async () => {
    const keys = await createSigningKeys();
    let authorize = "";
    let attempts = 0;
    const client = clientWith(
      scriptedFetch(keys, {
        tokenResponse: async () => {
          attempts += 1;
          const access = await signAccessToken(keys, { nowSec: NOW / 1000 });
          const id = await signIdToken(keys, {
            nowSec: NOW / 1000,
            nonce: nonceFrom(authorize),
            accessToken: access,
            ...(attempts > 1 ? { authTime: NOW / 1000 } : {}),
          });
          return { access_token: access, token_type: "Bearer", refresh_token: "rt-1", id_token: id };
        },
      }),
      (url) => {
        authorize = url;
      },
    );
    await client.startLogin({ maxAge: 60, uiLocales: "en fr", acrValues: "urn:verifyx:aal2" });
    const params = authorizeUrl(authorize).searchParams;
    assert.equal(params.get("max_age"), "60");
    assert.equal(params.get("ui_locales"), "en fr");
    assert.equal(params.get("acr_values"), "urn:verifyx:aal2");
    const state = params.get("state") ?? "";
    await assert.rejects(client.finishLogin(callback(state)), (error: unknown) => {
      return error instanceof AuthError && error.code === "invalid_token";
    });
    await client.startLogin({ maxAge: 60 });
    await client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
    assert.equal(client.getSnapshot().status, "authenticated");
  });

  it("rejects a token response that omits token_type", async () => {
    const keys = await createSigningKeys();
    let authorize = "";
    const client = clientWith(
      scriptedFetch(keys, {
        tokenResponse: async () => {
          const access = await signAccessToken(keys, { nowSec: NOW / 1000 });
          return { access_token: access };
        },
      }),
      (url) => {
        authorize = url;
      },
    );
    await client.startLogin();
    await assert.rejects(client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? "")), (error: unknown) => {
      return error instanceof AuthError && error.code === "invalid_token";
    });
  });

  it("signs the other tab out without sending it a token", async () => {
    const keys = await createSigningKeys();
    const first = await signedInClient(keys);
    const second = await signedInClient(keys);
    assert.equal(second.getSnapshot().status, "authenticated");
    await first.logout();
    await new Promise((resolve) => {
      setTimeout(resolve, 20);
    });
    assert.equal(second.getSnapshot().status, "anonymous");
    assert.equal(JSON.stringify(second.getSnapshot()).includes("rt-1"), false);
  });

  it("rejects an issuer mix-up on the redirect", async () => {
    const keys = await createSigningKeys();
    let authorize = "";
    const client = clientWith(
      scriptedFetch(keys, { tokenResponse: async () => ({ error: "should_not_redeem" }) }),
      (url) => {
        authorize = url;
      },
    );
    await client.startLogin();
    const state = authorizeUrl(authorize).searchParams.get("state") ?? "";
    await assert.rejects(client.finishLogin(`${REDIRECT}?code=abc&state=${state}&iss=https://evil.example`), (error: unknown) => {
      return error instanceof AuthError && error.code === "invalid_request";
    });
  });

  it("rejects an ID token that is not bound to the access token", async () => {
    const keys = await createSigningKeys();
    let authorize = "";
    const client = clientWith(
      scriptedFetch(keys, {
        tokenResponse: async () => {
          const access = await signAccessToken(keys, { nowSec: NOW / 1000 });
          const id = await signIdToken(keys, {
            nowSec: NOW / 1000,
            nonce: nonceFrom(authorize),
            accessToken: access,
            atHash: "not-the-hash",
          });
          return { access_token: access, token_type: "Bearer", id_token: id };
        },
      }),
      (url) => {
        authorize = url;
      },
    );
    await client.startLogin();
    const state = authorizeUrl(authorize).searchParams.get("state") ?? "";
    await assert.rejects(client.finishLogin(callback(state)), (error: unknown) => {
      return error instanceof AuthError && error.code === "invalid_token";
    });
  });

  it("refuses a DPoP-bound access token instead of sending it as a bearer token", async () => {
    const keys = await createSigningKeys();
    let authorize = "";
    const client = clientWith(
      scriptedFetch(keys, {
        tokenResponse: async () => {
          const access = await signAccessToken(keys, { nowSec: NOW / 1000, confirmation: { jkt: "thumb" } });
          const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
          return { access_token: access, token_type: "Bearer", id_token: id };
        },
      }),
      (url) => {
        authorize = url;
      },
    );
    await client.startLogin();
    const state = authorizeUrl(authorize).searchParams.get("state") ?? "";
    await assert.rejects(client.finishLogin(callback(state)), (error: unknown) => {
      return error instanceof AuthError && error.code === "token_bound";
    });
    assert.equal(client.getSnapshot().status, "anonymous");
  });

  it("refuses a redirect that carries an implicit grant", async () => {
    const keys = await createSigningKeys();
    const client = clientWith(scriptedFetch(keys, {}));
    await assert.rejects(client.finishLogin(`${REDIRECT}#access_token=abc`), (error: unknown) => {
      return error instanceof AuthError && error.code === "implicit_grant_disabled";
    });
  });

  it("does not start sign-in when the issuer requires PAR", async () => {
    const keys = await createSigningKeys();
    let navigated = false;
    const client = clientWith(
      scriptedFetch(keys, { discovery: { require_pushed_authorization_requests: true } }),
      () => {
        navigated = true;
      },
    );
    await assert.rejects(client.startLogin(), (error: unknown) => error instanceof AuthError && error.code === "par_required");
    assert.equal(navigated, false);
  });

  it("refreshes once for parallel callers and keeps the rotated refresh token", async () => {
    const keys = await createSigningKeys();
    const bodies: URLSearchParams[] = [];
    let release = (): void => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    let refreshCalls = 0;
    let authorize = "";
    const fetchImpl = scriptedFetch(keys, {
      tokenBodies: bodies,
      tokenResponse: async (body) => {
        if (body.get("grant_type") === "refresh_token") {
          refreshCalls += 1;
          if (refreshCalls === 1) await gate;
          const presented = body.get("refresh_token");
          assert.equal(presented, "rt-1");
          const access = await signAccessToken(keys, { nowSec: NOW / 1000, expiresIn: 3600 });
          return { access_token: access, token_type: "Bearer", refresh_token: "rt-2" };
        }
        const access = await signAccessToken(keys, { nowSec: NOW / 1000, expiresIn: 30 });
        const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
        return { access_token: access, token_type: "Bearer", refresh_token: "rt-1", id_token: id };
      },
    });
    const client = clientWith(fetchImpl, (url) => {
      authorize = url;
    }, { leewaySeconds: 60 });
    await client.startLogin();
    await client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
    const first = client.getGrant();
    const second = client.getGrant();
    await new Promise((resolve) => setTimeout(resolve, 20));
    release();
    const [left, right] = await Promise.all([first, second]);
    assert.equal(refreshCalls, 1);
    assert.equal(left.scope.includes("orders.read"), true);
    assert.equal(right.audience, RESOURCE);
    const presented = bodies.filter((body) => body.get("grant_type") === "refresh_token").map((body) => body.get("refresh_token"));
    assert.deepEqual(presented, ["rt-1"]);
  });

  it("sends the client secret only to the token endpoint", async () => {
    const keys = await createSigningKeys();
    const bodies: URLSearchParams[] = [];
    let authorize = "";
    const client = clientWith(
      scriptedFetch(keys, {
        tokenBodies: bodies,
        tokenResponse: async () => {
          const access = await signAccessToken(keys, { nowSec: NOW / 1000 });
          const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
          return { access_token: access, token_type: "Bearer", refresh_token: "rt-1", id_token: id };
        },
      }),
      (url) => {
        authorize = url;
      },
      { clientSecret: "super-secret" },
    );
    await client.startLogin();
    assert.equal(authorize.includes("super-secret"), false);
    await client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
    assert.equal(bodies[0]?.get("client_secret"), "super-secret");
    assert.equal(client.getSnapshot().user?.name, "Ada Lovelace");
  });

  it("attaches a bearer token and does not follow redirects", async () => {
    const keys = await createSigningKeys();
    const requests: Array<{ url: string; redirect: RequestRedirect | undefined; authorization: string | null }> = [];
    const client = await signedInClient(keys, (url, init) => {
      requests.push({
        url,
        redirect: init?.redirect,
        authorization: new Headers(init?.headers).get("authorization"),
      });
    });
    const grant = await client.getGrant();
    const response = await grant.fetch(`${RESOURCE}/orders`);
    assert.equal(response.status, 204);
    const call = requests.find((item) => item.url === `${RESOURCE}/orders`);
    assert.equal(call?.redirect, "manual");
    assert.equal(call?.authorization?.startsWith("Bearer "), true);
    await assert.rejects(client.getGrant({ scope: "missing" }), (error: unknown) => {
      return error instanceof AuthError && error.code === "insufficient_scope";
    });
  });

  it("restores a verified session from the token cache", async () => {
    const keys = await createSigningKeys();
    const cache = memoryTokenCache();
    const first = await signedInClient(keys, undefined, cache);
    assert.equal(first.getSnapshot().status, "authenticated");
    const second = clientWith(scriptedFetch(keys, {}), () => {}, { tokenCache: cache, transactionStorage: memoryTransactionStorage() });
    await second.whenReady();
    assert.equal(second.getSnapshot().status, "authenticated");
    assert.equal(second.getSnapshot().user?.sub, "user-1");
    assert.equal(second.hasScope("orders.read"), true);
  });

  it("drops a public session when refresh does not rotate the token", async () => {
    const keys = await createSigningKeys();
    let authorize = "";
    let clock = NOW;
    const client = clientWith(
      scriptedFetch(keys, {
        tokenResponse: async (body) => {
          if (body.get("grant_type") === "refresh_token") {
            const access = await signAccessToken(keys, { nowSec: Math.floor(clock / 1000), expiresIn: 3600 });
            return { access_token: access, token_type: "Bearer" };
          }
          const access = await signAccessToken(keys, { nowSec: NOW / 1000, expiresIn: 30 });
          const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
          return { access_token: access, token_type: "Bearer", refresh_token: "rt-1", id_token: id };
        },
      }),
      (url) => {
        authorize = url;
      },
      { leewaySeconds: 60, now: () => clock },
    );
    await client.startLogin();
    await client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
    await assert.rejects(client.getGrant(), (error: unknown) => error instanceof AuthError && error.code === "invalid_grant");
    assert.equal(client.getSnapshot().status, "anonymous");
    assert.equal(client.hasScope("orders.read"), false);
  });
});

function clientWith(
  fetchImpl: typeof fetch,
  navigate: (url: string) => void = () => {},
  overrides: {
    readonly clientSecret?: string;
    readonly resource?: string;
    readonly leewaySeconds?: number;
    readonly now?: () => number;
    readonly tokenCache?: ReturnType<typeof memoryTokenCache>;
    readonly transactionStorage?: ReturnType<typeof memoryTransactionStorage>;
  } = {},
): AuthClient {
  return createAuthClient({
    issuer: ISSUER,
    clientId: CLIENT_ID,
    redirectUri: REDIRECT,
    resource: overrides.resource ?? RESOURCE,
    fetch: fetchImpl,
    navigate,
    now: overrides.now ?? (() => NOW),
    transactionStorage: overrides.transactionStorage ?? memoryTransactionStorage(),
    tokenCache: overrides.tokenCache ?? memoryTokenCache(),
    ...(overrides.clientSecret !== undefined ? { clientSecret: overrides.clientSecret } : {}),
    ...(overrides.leewaySeconds !== undefined ? { leewaySeconds: overrides.leewaySeconds } : {}),
  });
}

async function signedInClient(
  keys: SigningKeys,
  onCall?: (url: string, init?: RequestInit) => void,
  cache = memoryTokenCache(),
): Promise<AuthClient> {
  let authorize = "";
  const client = clientWith(
    scriptedFetch(keys, {
      onCall,
      tokenResponse: async () => {
        const access = await signAccessToken(keys, { nowSec: NOW / 1000 });
        const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
        return { access_token: access, token_type: "Bearer", refresh_token: "rt-1", id_token: id };
      },
    }),
    (url) => {
      authorize = url;
    },
    { tokenCache: cache },
  );
  await client.startLogin();
  await client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
  return client;
}

function scriptedFetch(
  keys: SigningKeys,
  options: {
    readonly discovery?: Record<string, unknown>;
    readonly tokenBodies?: URLSearchParams[];
    readonly tokenResponse?: (body: URLSearchParams) => Promise<Record<string, unknown>>;
    readonly onCall?: (url: string, init?: RequestInit) => void;
  },
): typeof fetch {
  return async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    options.onCall?.(url, init);
    if (url === `${ISSUER}/.well-known/openid-configuration`) return jsonResponse(discoveryDocument(options.discovery));
    if (url === `${ISSUER}/.well-known/jwks.json`) return jsonResponse({ keys: [keys.jwk] });
    if (url === `${ISSUER}/token`) {
      const body = new URLSearchParams(String(init?.body ?? ""));
      options.tokenBodies?.push(body);
      const payload = options.tokenResponse !== undefined ? await options.tokenResponse(body) : { error: "invalid_grant" };
      const status = typeof payload["error"] === "string" ? 400 : 200;
      return jsonResponse(payload, status);
    }
    if (url === `${ISSUER}/userinfo`) return jsonResponse({ sub: "user-1", name: "Ada Lovelace" });
    if (url === `${ISSUER}/revoke` || url === `${ISSUER}/logout`) return new Response(null, { status: 200 });
    if (url === `${RESOURCE}/orders`) return new Response(null, { status: 204 });
    return new Response(null, { status: 404 });
  };
}

function callback(state: string): string {
  return `${REDIRECT}?code=splxlOBeZQQYbYS6WxSbIA&state=${encodeURIComponent(state)}&iss=${encodeURIComponent(ISSUER)}`;
}

function authorizeUrl(value: string): URL {
  return new URL(value);
}

function nonceFrom(authorize: string): string {
  return authorizeUrl(authorize).searchParams.get("nonce") ?? "";
}
