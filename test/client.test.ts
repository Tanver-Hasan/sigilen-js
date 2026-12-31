import assert from "node:assert/strict";
import { afterEach, describe, it } from "node:test";
import { calculateJwkThumbprint, decodeJwt, decodeProtectedHeader, exportJWK, generateKeyPair, importJWK, jwtVerify, SignJWT } from "jose";
import { createAuthClient, safeReturnTo, type AuthClient, type AuthClientOptions } from "../src/client.js";
import { AuthError } from "../src/errors.js";
import { loadOrCreateDpopKey, publicKeyThumbprint } from "../src/dpop.js";
import type { RefreshLock } from "../src/lock.js";
import { createCodeChallenge } from "../src/pkce.js";
import { memoryTokenCache, memoryTransactionStorage } from "../src/storage.js";
import type { LoginOptions } from "../src/types.js";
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
  // Node 26 shares the tab's cooldown between tests that use this client ID and clock.
  afterEach(() => globalThis.sessionStorage?.removeItem(`sigilen.silent.${CLIENT_ID}`));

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

  it("C-43 hasScope is false before sign-in and does not call the network", () => {
    let calls = 0;
    const client = clientWith(async () => {
      calls += 1;
      return new Response(null, { status: 500 });
    });
    assert.equal(client.hasScope("openid"), false);
    assert.equal(calls, 0);
  });

  it("C-61 refuses a client secret", () => {
    assert.throws(
      () =>
        createAuthClient({
          issuer: ISSUER,
          clientId: CLIENT_ID,
          redirectUri: REDIRECT,
          ...({ clientSecret: "secret" } as object),
        } as AuthClientOptions),
      (error: unknown) => error instanceof AuthError && error.code === "client_secret_unsupported",
    );
  });

  it("C-01 signs in with S256 PKCE and keeps tokens out of the snapshot", async () => {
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

  it("C-02 rejects a callback whose state does not match", async () => {
    const keys = await createSigningKeys();
    const client = await signedInClient(keys);
    await assert.rejects(client.finishLogin(callback("missing-state")), (error: unknown) => {
      return error instanceof AuthError && error.code === "invalid_state";
    });
  });

  it("C-02 concurrent handleRedirect calls for one callback URL redeem the code once", async () => {
    const keys = await createSigningKeys();
    const tokenBodies: URLSearchParams[] = [];
    let authorize = "";
    const client = clientWith(
      scriptedFetch(keys, {
        tokenBodies,
        tokenResponse: async () => {
          const access = await signAccessToken(keys, { nowSec: NOW / 1000 });
          const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
          return { access_token: access, token_type: "Bearer", refresh_token: "rt-1", id_token: id };
        },
      }),
      (url) => {
        authorize = url;
      },
    );
    await client.startLogin();
    const returned = callback(authorizeUrl(authorize).searchParams.get("state") ?? "");
    const [first, second] = await Promise.all([client.handleRedirect(returned), client.handleRedirect(returned)]);
    assert.equal(tokenBodies.length, 1);
    assert.equal(first?.snapshot.status, "authenticated");
    assert.equal(first, second);
  });

  it("C-02 the same callback URL after the first redemption settles fails with invalid_state", async () => {
    const keys = await createSigningKeys();
    const tokenBodies: URLSearchParams[] = [];
    let authorize = "";
    const client = clientWith(
      scriptedFetch(keys, {
        tokenBodies,
        tokenResponse: async () => {
          const access = await signAccessToken(keys, { nowSec: NOW / 1000 });
          const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
          return { access_token: access, token_type: "Bearer", refresh_token: "rt-1", id_token: id };
        },
      }),
      (url) => {
        authorize = url;
      },
    );
    await client.startLogin();
    const returned = callback(authorizeUrl(authorize).searchParams.get("state") ?? "");
    await client.handleRedirect(returned);
    await assert.rejects(client.handleRedirect(returned), (error: unknown) => {
      return error instanceof AuthError && error.code === "invalid_state";
    });
    assert.equal(tokenBodies.length, 1);
  });

  it("C-12 checks max_age against auth_time and sends the display hints", async () => {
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
    await client.startLogin({ maxAge: 60, uiLocales: "en fr", acrValues: "urn:sigilen:aal2" });
    const params = authorizeUrl(authorize).searchParams;
    assert.equal(params.get("max_age"), "60");
    assert.equal(params.get("ui_locales"), "en fr");
    assert.equal(params.get("acr_values"), "urn:sigilen:aal2");
    const state = params.get("state") ?? "";
    await assert.rejects(client.finishLogin(callback(state)), (error: unknown) => {
      return error instanceof AuthError && error.code === "invalid_token";
    });
    await client.startLogin({ maxAge: 60 });
    await client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
    assert.equal(client.getSnapshot().status, "authenticated");
  });

  it("C-09 sends organization and the other authorize fields and keeps response_type", async () => {
    const keys = await createSigningKeys();
    let authorize = "";
    const client = clientWith(scriptedFetch(keys, {}), (url) => {
      authorize = url;
    });
    await assert.rejects(client.startLogin({ organization: "" }), (error: unknown) => error instanceof AuthError && error.code === "invalid_request");
    await assert.rejects(
      client.startLogin({ organization: "x".repeat(129) }),
      (error: unknown) => error instanceof AuthError && error.code === "invalid_request",
    );
    await assert.rejects(client.startLogin({ database: "Shop" }), (error: unknown) => error instanceof AuthError && error.code === "invalid_request");
    await assert.rejects(client.startLogin({ claims: "[]" }), (error: unknown) => error instanceof AuthError && error.code === "invalid_request");
    await assert.rejects(client.startLogin({ idTokenHint: "not-a-jwt" }), (error: unknown) => error instanceof AuthError && error.code === "invalid_request");
    const nativeDisplay: LoginOptions = { display: "page" };
    Reflect.set(nativeDisplay, "display", "native");
    await assert.rejects(client.startLogin(nativeDisplay), (error: unknown) => error instanceof AuthError && error.code === "invalid_request");

    const claims = JSON.stringify({ id_token: { acr: { essential: true, values: ["urn:sigilen:aal:2"] } } });
    const hint = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1c2VyLTEifQ.signature";
    const login: LoginOptions = {
      organization: "acme",
      connection: "google-oidc",
      database: "shop1",
      display: "page",
      idTokenHint: hint,
      claims,
    };
    Reflect.set(login, "response_type", "token");
    await client.startLogin(login);
    const params = authorizeUrl(authorize).searchParams;
    assert.deepEqual(params.getAll("response_type"), ["code"]);
    assert.equal(params.get("organization"), "acme");
    assert.equal(params.get("connection"), "google-oidc");
    assert.equal(params.get("database"), "shop1");
    assert.equal(params.get("display"), "page");
    assert.equal(params.get("id_token_hint"), hint);
    assert.equal(params.get("claims"), claims);
    assert.equal(params.get("audience"), null);
    assert.equal(params.get("invitation"), null);
    assert.equal(params.get("screen_hint"), null);

    await client.stepUp({ organization: "globex", connection: "okta", database: "default", claims, acrValues: "phr" });
    const step = authorizeUrl(authorize).searchParams;
    assert.equal(step.get("prompt"), "login");
    assert.equal(step.get("organization"), "globex");
    assert.equal(step.get("connection"), "okta");
    assert.equal(step.get("database"), "default");
    assert.equal(step.get("claims"), claims);
    assert.equal(step.get("acr_values"), "phr");
    assert.equal(step.get("id_token_hint"), null);
  });

  it("C-09 sends the same fields on a pushed authorization request", async () => {
    const keys = await createSigningKeys();
    const parBodies: URLSearchParams[] = [];
    let navigated = "";
    const client = clientWith(
      scriptedFetch(keys, {
        parBodies,
        discovery: { pushed_authorization_request_endpoint: `${ISSUER}/oauth/par` },
      }),
      (url) => {
        navigated = url;
      },
      { par: true },
    );
    const claims = JSON.stringify({ id_token: { acr: { essential: true, values: ["phr"] } } });
    const hint = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1c2VyLTEifQ.signature";
    await client.startLogin({
      organization: "acme",
      connection: "google-oidc",
      database: "shop1",
      display: "popup",
      idTokenHint: hint,
      claims,
    });
    const pushed = parBodies[0];
    assert.equal(pushed?.get("organization"), "acme");
    assert.equal(pushed?.get("connection"), "google-oidc");
    assert.equal(pushed?.get("database"), "shop1");
    assert.equal(pushed?.get("display"), "popup");
    assert.equal(pushed?.get("id_token_hint"), hint);
    assert.equal(pushed?.get("claims"), claims);
    assert.equal(pushed?.get("response_type"), "code");
    const url = authorizeUrl(navigated);
    assert.equal(url.searchParams.get("request_uri"), "urn:ietf:params:oauth:request_uri:test");
    assert.equal(url.searchParams.get("organization"), null);
  });

  it("C-16 keeps organization off refresh and off userinfo", async () => {
    const keys = await createSigningKeys();
    const org = { org_id: "org_acme", org_name: "acme", org_roles: ["owner"] };
    const bodies: URLSearchParams[] = [];
    let authorize = "";
    const client = clientWith(
      scriptedFetch(keys, {
        tokenBodies: bodies,
        userinfo: { sub: "user-1", name: "Ada Lovelace", org_id: "org_acme", org_name: "acme", org_roles: ["owner"] },
        tokenResponse: async (body) => {
          const refresh = body.get("grant_type") === "refresh_token";
          const access = await signAccessToken(keys, { nowSec: NOW / 1000, expiresIn: refresh ? 3600 : 30, extra: org });
          const id = await signIdToken(keys, {
            nowSec: NOW / 1000,
            nonce: refresh ? "refresh-nonce" : nonceFrom(authorize),
            accessToken: access,
            authTime: NOW / 1000,
            extra: org,
          });
          return {
            access_token: access,
            token_type: "Bearer",
            refresh_token: refresh ? "rt-2" : "rt-1",
            id_token: id,
            expires_in: refresh ? 3600 : 30,
          };
        },
      }),
      (url) => {
        authorize = url;
      },
      { leewaySeconds: 60 },
    );
    await client.startLogin({ organization: "acme" });
    await client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
    assert.equal(bodies[0]?.get("grant_type"), "authorization_code");
    assert.equal(bodies[0]?.get("organization"), null);
    const tokens = await client.getTokens();
    assert.equal(bodies[1]?.get("grant_type"), "refresh_token");
    assert.equal(bodies[1]?.get("organization"), null);
    assert.equal(bodies[1]?.get("connection"), null);
    assert.equal(bodies[1]?.get("database"), null);
    assert.equal(bodies[1]?.get("display"), null);
    assert.equal(bodies[1]?.get("id_token_hint"), null);
    assert.equal(bodies[1]?.get("claims"), null);
    assert.equal(tokens.idClaims["org_id"], "org_acme");
    assert.equal(tokens.idClaims["org_name"], "acme");
    assert.deepEqual(tokens.idClaims["org_roles"], ["owner"]);
    assert.equal(tokens.accessClaims["org_id"], "org_acme");
    assert.deepEqual(tokens.organization, { id: "org_acme", name: "acme", roles: ["owner"] });
    const user = await client.fetchUser();
    assert.equal(Object.hasOwn(user, "org_id"), false);
    assert.equal(Object.hasOwn(user, "orgId"), false);
    assert.equal(user.sub, "user-1");
    assert.equal(Object.hasOwn(client.getSnapshot().user ?? {}, "org_id"), false);
  });

  it("C-17 surfaces organization_required from the authorize error", async () => {
    const keys = await createSigningKeys();
    let authorize = "";
    const client = clientWith(scriptedFetch(keys, {}), (url) => {
      authorize = url;
    });
    await client.startLogin();
    const state = authorizeUrl(authorize).searchParams.get("state") ?? "";
    const returned = `${REDIRECT}?error=invalid_request&error_description=organization_required&state=${encodeURIComponent(state)}&iss=${encodeURIComponent(ISSUER)}`;
    await assert.rejects(client.finishLogin(returned), (error: unknown) => {
      return error instanceof AuthError && error.code === "invalid_request" && error.description === "organization_required";
    });
    assert.equal(client.getSnapshot().status, "anonymous");
    assert.equal(client.getSnapshot().error?.code, "invalid_request");
    assert.equal(client.getSnapshot().error?.description, "organization_required");
  });

  it("C-20 rejects a token response that omits token_type", async () => {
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

  it("C-50 signs the other tab out without sending it a token", async () => {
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

  it("C-03 rejects an issuer mix-up on the redirect", async () => {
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

  it("C-13 rejects an ID token that is not bound to the access token", async () => {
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

  it("C-20 refuses a DPoP token type when DPoP is off", async () => {
    const keys = await createSigningKeys();
    let authorize = "";
    const client = clientWith(
      scriptedFetch(keys, {
        tokenResponse: async () => {
          const access = await signAccessToken(keys, { nowSec: NOW / 1000 });
          const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
          return { access_token: access, token_type: "DPoP", id_token: id };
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

  it("C-04 refuses a redirect that carries an implicit grant", async () => {
    const keys = await createSigningKeys();
    const client = clientWith(scriptedFetch(keys, {}));
    await assert.rejects(client.finishLogin(`${REDIRECT}#access_token=abc`), (error: unknown) => {
      return error instanceof AuthError && error.code === "implicit_grant_disabled";
    });
  });

  it("C-06 pushes the authorize request when the issuer requires PAR", async () => {
    const keys = await createSigningKeys();
    const parBodies: URLSearchParams[] = [];
    let navigated = "";
    const client = clientWith(
      scriptedFetch(keys, {
        parBodies,
        discovery: {
          require_pushed_authorization_requests: true,
          pushed_authorization_request_endpoint: `${ISSUER}/oauth/par`,
        },
      }),
      (url) => {
        navigated = url;
      },
    );
    await client.startLogin();
    const url = authorizeUrl(navigated);
    assert.equal(url.origin, new URL(ISSUER).origin);
    assert.equal(url.searchParams.get("client_id"), CLIENT_ID);
    assert.equal(url.searchParams.get("request_uri"), "urn:ietf:params:oauth:request_uri:test");
    assert.equal(url.searchParams.has("code_challenge"), false);
    assert.equal(parBodies[0]?.get("code_challenge_method"), "S256");
    assert.equal(parBodies[0]?.get("client_secret"), null);
    assert.equal(parBodies[0]?.has("code_verifier"), false);
  });

  it("does not navigate when PAR is required and discovery has no endpoint", async () => {
    const keys = await createSigningKeys();
    let navigated = false;
    const client = clientWith(scriptedFetch(keys, { discovery: { require_pushed_authorization_requests: true } }), () => {
      navigated = true;
    });
    await assert.rejects(client.startLogin(), (error: unknown) => error instanceof AuthError && error.code === "par_required");
    assert.equal(navigated, false);
  });

  it("C-30 refreshes once for parallel callers and keeps the rotated refresh token", async () => {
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

  it("C-34 keeps the session when refresh fails for a reason other than the grant", async () => {
    const keys = await createSigningKeys();
    let authorize = "";
    const client = clientWith(
      scriptedFetch(keys, {
        tokenResponse: async (body) => {
          if (body.get("grant_type") === "refresh_token") return { error: "invalid_target", error_description: "audience\u0000 rejected" };
          const access = await signAccessToken(keys, { nowSec: NOW / 1000, expiresIn: 30 });
          const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
          return { access_token: access, token_type: "Bearer", refresh_token: "rt-1", id_token: id };
        },
      }),
      (url) => {
        authorize = url;
      },
      { leewaySeconds: 60 },
    );
    await client.startLogin();
    await client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
    await assert.rejects(client.getGrant(), (error: unknown) => {
      return error instanceof AuthError && error.code === "invalid_target" && error.description === "audience rejected";
    });
    assert.equal(client.getSnapshot().status, "authenticated");
    assert.equal(client.getSnapshot().user?.sub, "user-1");
  });

  it("C-33 clears the session when refresh returns invalid_grant", async () => {
    const keys = await createSigningKeys();
    const cache = memoryTokenCache();
    let authorize = "";
    const client = clientWith(
      scriptedFetch(keys, {
        tokenResponse: async (body) => {
          if (body.get("grant_type") === "refresh_token") return { error: "invalid_grant" };
          const access = await signAccessToken(keys, { nowSec: NOW / 1000, expiresIn: 30 });
          const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
          return { access_token: access, token_type: "Bearer", refresh_token: "rt-1", id_token: id };
        },
      }),
      (url) => {
        authorize = url;
      },
      { leewaySeconds: 60, tokenCache: cache },
    );
    await client.startLogin();
    await client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
    await assert.rejects(client.getGrant(), (error: unknown) => error instanceof AuthError && error.code === "invalid_grant");
    assert.equal(client.getSnapshot().status, "anonymous");
    assert.equal(client.getSnapshot().error?.code, "invalid_grant");
    assert.equal(await cache.read(), null);
  });

  it("C-60 returns issued tokens and claims without putting them on the snapshot", async () => {
    const keys = await createSigningKeys();
    const client = await signedInClient(keys);
    const tokens = await client.getTokens();
    assert.equal(tokens.accessClaims["sub"], "user-1");
    assert.equal(tokens.idClaims["name"], "Ada Lovelace");
    assert.equal(tokens.refreshToken, "rt-1");
    assert.equal(typeof tokens.idToken, "string");
    const snapshot = JSON.stringify(client.getSnapshot());
    assert.equal(snapshot.includes(tokens.accessToken), false);
    assert.equal(snapshot.includes("rt-1"), false);
    if (tokens.idToken !== undefined) assert.equal(snapshot.includes(tokens.idToken), false);
  });

  it("C-42 attaches a bearer token and does not follow redirects", async () => {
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

  it("C-41 calls an API on the resource origin and retries once after 401", async () => {
    const keys = await createSigningKeys();
    let authorize = "";
    let apiCalls = 0;
    let refreshes = 0;
    const seen: string[] = [];
    const client = clientWith(
      scriptedFetch(keys, {
        onCall: (url) => {
          seen.push(url);
        },
        tokenResponse: async (body) => {
          if (body.get("grant_type") === "refresh_token") {
            refreshes += 1;
            const access = await signAccessToken(keys, { nowSec: NOW / 1000 });
            return { access_token: access, token_type: "Bearer", refresh_token: "rt-2" };
          }
          const access = await signAccessToken(keys, { nowSec: NOW / 1000 });
          const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
          return { access_token: access, token_type: "Bearer", refresh_token: "rt-1", id_token: id };
        },
        api: () => {
          apiCalls += 1;
          if (apiCalls === 1) return new Response("expired", { status: 401 });
          return jsonResponse({ orders: ["one"] });
        },
      }),
      (url) => {
        authorize = url;
      },
    );
    await client.startLogin();
    await client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
    const response = await client.fetch(`${RESOURCE}/orders`);
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { orders: ["one"] });
    assert.equal(apiCalls, 2);
    assert.equal(refreshes, 1);
    await assert.rejects(client.fetch("https://evil.example/orders"), (error: unknown) => {
      return error instanceof AuthError && error.code === "invalid_target";
    });
    assert.equal(seen.includes("https://evil.example/orders"), false);
  });

  it("does not refresh again when the retried API call is still unauthorized", async () => {
    const keys = await createSigningKeys();
    let authorize = "";
    let apiCalls = 0;
    let refreshes = 0;
    const client = clientWith(
      scriptedFetch(keys, {
        tokenResponse: async (body) => {
          if (body.get("grant_type") === "refresh_token") {
            refreshes += 1;
            const access = await signAccessToken(keys, { nowSec: NOW / 1000 });
            return { access_token: access, token_type: "Bearer", refresh_token: `rt-${refreshes + 1}` };
          }
          const access = await signAccessToken(keys, { nowSec: NOW / 1000 });
          const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
          return { access_token: access, token_type: "Bearer", refresh_token: "rt-1", id_token: id };
        },
        api: () => {
          apiCalls += 1;
          return new Response("no", { status: 401 });
        },
      }),
      (url) => {
        authorize = url;
      },
    );
    await client.startLogin();
    await client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
    const response = await client.fetch(`${RESOURCE}/orders`);
    assert.equal(response.status, 401);
    assert.equal(apiCalls, 2);
    assert.equal(refreshes, 1);
  });

  it("calls the issuer when no resource is configured", async () => {
    const keys = await createSigningKeys();
    let authorize = "";
    const client = clientWith(
      scriptedFetch(keys, {
        tokenResponse: async () => {
          const access = await signAccessToken(keys, { nowSec: NOW / 1000, audience: ISSUER });
          const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
          return { access_token: access, token_type: "Bearer", refresh_token: "rt-1", id_token: id };
        },
      }),
      (url) => {
        authorize = url;
      },
      { noResource: true },
    );
    await client.startLogin();
    await client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
    const response = await client.fetch(`${ISSUER}/userinfo`);
    assert.equal(response.status, 200);
    await assert.rejects(client.fetch(`${RESOURCE}/orders`), (error: unknown) => {
      return error instanceof AuthError && error.code === "invalid_target";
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

  it("C-32 drops a public session when refresh does not rotate the token", async () => {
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

  it("C-21 accepts an opaque access token from expires_in and the returned scope", async () => {
    const keys = await createSigningKeys();
    let authorize = "";
    const client = clientWith(
      scriptedFetch(keys, {
        tokenResponse: async () => ({
          access_token: "opaque-token",
          token_type: "Bearer",
          expires_in: 1200,
          scope: "orders.read",
          refresh_token: "rt-1",
        }),
      }),
      (url) => {
        authorize = url;
      },
    );
    await client.startLogin({ scope: "orders.read" });
    await client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
    assert.equal(client.hasScope("orders.read"), true);
    assert.equal(client.hasScope("admin"), false);
    const grant = await client.getGrant();
    assert.equal(await grant.accessToken(), "opaque-token");
    assert.deepEqual((await client.getTokens()).accessClaims, {});
    assert.equal(JSON.stringify(client.getSnapshot()).includes("opaque-token"), false);
  });

  it("C-21 does not refresh or reject an ID token when the client clock is ahead", async () => {
    const keys = await createSigningKeys();
    let authorize = "";
    let tokenCalls = 0;
    const client = clientWith(
      scriptedFetch(keys, {
        tokenResponse: async () => {
          tokenCalls += 1;
          const access = await signAccessToken(keys, { nowSec: NOW / 1000 });
          const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
          return { access_token: access, token_type: "Bearer", expires_in: 3600, refresh_token: "rt-1", id_token: id };
        },
      }),
      (url) => {
        authorize = url;
      },
      { now: () => NOW + 10 * 60 * 1000 },
    );
    await client.startLogin();
    await client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
    await client.getGrant();
    await client.getGrant();
    assert.equal(tokenCalls, 1);
    assert.equal(client.getSnapshot().status, "authenticated");
  });

  it("C-35 leaves the cache in place when restore cannot reach the issuer", async () => {
    const cache = memoryTokenCache();
    await cache.write({ refreshToken: "rt-1", accessToken: "opaque-token", resource: RESOURCE, scope: "orders.read", expiresAt: NOW + 3_600_000 });
    const cause = new Error("offline");
    const client = clientWith(
      async () => {
        throw cause;
      },
      () => {},
      { tokenCache: cache },
    );
    await client.whenReady();
    assert.equal(client.getSnapshot().status, "anonymous");
    assert.equal(client.getSnapshot().error?.code, "network_error");
    const error = await client.getGrant().catch((caught: unknown) => caught);
    assert.ok(error instanceof AuthError && error.cause === cause);
    assert.equal((await cache.read())?.refreshToken, "rt-1");
  });

  it("C-31 refreshes a shared expired session once inside the lock", async () => {
    const keys = await createSigningKeys();
    const cache = memoryTokenCache();
    const lock = queueLock();
    let authorize = "";
    let refreshes = 0;
    const fetchImpl = scriptedFetch(keys, {
      tokenResponse: async (body) => {
        if (body.get("grant_type") === "refresh_token") {
          refreshes += 1;
          const access = await signAccessToken(keys, { nowSec: NOW / 1000, expiresIn: 3600 });
          return { access_token: access, token_type: "Bearer", refresh_token: "rt-2" };
        }
        const access = await signAccessToken(keys, { nowSec: NOW / 1000, expiresIn: 30 });
        const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
        return { access_token: access, token_type: "Bearer", refresh_token: "rt-1", id_token: id };
      },
    });
    const first = clientWith(fetchImpl, (url) => {
      authorize = url;
    }, { tokenCache: cache, leewaySeconds: 60, refreshLock: lock });
    await first.startLogin();
    await first.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
    const second = clientWith(fetchImpl, () => {}, { tokenCache: cache, leewaySeconds: 60, refreshLock: lock });
    await Promise.all([first.getGrant(), second.whenReady()]);
    assert.equal(refreshes, 1);
    assert.equal(second.getSnapshot().status, "authenticated");
  });

  it("C-36 refreshes an expired stored session under the lock at startup", async () => {
    const keys = await createSigningKeys();
    const cache = memoryTokenCache();
    await cache.write({ refreshToken: "rt-1", accessToken: "old", resource: RESOURCE, scope: "orders.read", expiresAt: NOW - 1000 });
    let refreshes = 0;
    const client = clientWith(
      scriptedFetch(keys, {
        tokenResponse: async (body) => {
          refreshes += 1;
          assert.equal(body.get("grant_type"), "refresh_token");
          const access = await signAccessToken(keys, { nowSec: NOW / 1000, expiresIn: 3600 });
          return { access_token: access, token_type: "Bearer", refresh_token: "rt-2" };
        },
      }),
      () => {},
      { tokenCache: cache },
    );
    await client.whenReady();
    assert.equal(refreshes, 1);
    assert.equal(client.getSnapshot().status, "authenticated");
  });

  it("C-15 keeps the current user when a refreshed ID token names someone else", async () => {
    const keys = await createSigningKeys();
    const cache = memoryTokenCache();
    let authorize = "";
    let original = "";
    const client = clientWith(
      scriptedFetch(keys, {
        tokenResponse: async (body) => {
          if (body.get("grant_type") === "refresh_token") {
            const access = await signAccessToken(keys, { nowSec: NOW / 1000, subject: "user-2" });
            const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: "ignored", accessToken: access, subject: "user-2" });
            return { access_token: access, token_type: "Bearer", refresh_token: "rt-2", id_token: id };
          }
          const access = await signAccessToken(keys, { nowSec: NOW / 1000, expiresIn: 30 });
          original = access;
          const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
          return { access_token: access, token_type: "Bearer", refresh_token: "rt-1", id_token: id };
        },
      }),
      (url) => {
        authorize = url;
      },
      { tokenCache: cache, leewaySeconds: 60 },
    );
    await client.startLogin();
    await client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
    await assert.rejects(client.getGrant(), (error: unknown) => error instanceof AuthError && error.code === "invalid_token");
    assert.equal(client.getSnapshot().user?.sub, "user-1");
    const stored = await cache.read();
    assert.equal(stored?.refreshToken, "rt-2");
    assert.equal(stored?.accessToken, original);
  });

  it("C-07 accepts only a same-origin appState and drops a tampered one", async () => {
    const keys = await createSigningKeys();
    const storage = memoryTransactionStorage();
    let authorize = "";
    const client = clientWith(scriptedFetch(keys, {
      tokenResponse: async () => {
        const access = await signAccessToken(keys, { nowSec: NOW / 1000 });
        const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
        return { access_token: access, token_type: "Bearer", refresh_token: "rt-1", id_token: id };
      },
    }), (url) => {
      authorize = url;
    }, { transactionStorage: storage });
    await assert.rejects(client.startLogin({ appState: "https://evil.example" }), (error: unknown) => error instanceof AuthError && error.code === "invalid_request");
    await assert.rejects(client.startLogin({ appState: "//evil.example" }), (error: unknown) => error instanceof AuthError && error.code === "invalid_request");
    await assert.rejects(client.startLogin({ appState: "/\\evil" }), (error: unknown) => error instanceof AuthError && error.code === "invalid_request");
    assert.equal(safeReturnTo("https://evil.example", "/home"), "/home");
    assert.equal(safeReturnTo("//evil.example", "/home"), "/home");
    assert.equal(safeReturnTo("/\\evil", "/home"), "/home");
    assert.equal(safeReturnTo("/orders"), "/orders");
    await client.startLogin({ appState: "/orders" });
    const raw = await storage.get(`sigilen.tx.${CLIENT_ID}`);
    const parsed = JSON.parse(String(raw)) as Array<{ appState?: string }>;
    const first = parsed[0];
    assert.ok(first);
    first.appState = "https://evil.example";
    await storage.set(`sigilen.tx.${CLIENT_ID}`, JSON.stringify(parsed));
    const result = await client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
    assert.equal(result.appState, undefined);
    assert.equal(result.snapshot.status, "authenticated");
  });

  it("C-37 stores one code-exchange token for every requested audience", async () => {
    const keys = await createSigningKeys();
    const other = "https://billing.tracker.example";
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
    );
    await client.startLogin({ resource: [RESOURCE, other] });
    assert.deepEqual(authorizeUrl(authorize).searchParams.getAll("resource"), [RESOURCE, other]);
    await client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
    await client.getGrant({ resource: RESOURCE });
    await client.getGrant({ resource: other });
    await client.getGrant({ resource: RESOURCE });
    await assert.rejects(client.getGrant({ resource: "https://evil.example" }), (error: unknown) => error instanceof AuthError && error.code === "invalid_target");
    assert.equal(bodies.filter((body) => body.get("grant_type") === "refresh_token").length, 0);
    assert.equal(bodies.length, 1);
  });

  it("sends and returns authorization details", async () => {
    const keys = await createSigningKeys();
    let authorize = "";
    const details = [{ type: "payment", actions: ["read"] }];
    const client = clientWith(
      scriptedFetch(keys, {
        tokenResponse: async (body) => {
          assert.equal(body.get("authorization_details"), null);
          const access = await signAccessToken(keys, { nowSec: NOW / 1000 });
          const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
          return { access_token: access, token_type: "Bearer", refresh_token: "rt-1", id_token: id, authorization_details: details };
        },
      }),
      (url) => {
        authorize = url;
      },
    );
    await assert.rejects(client.startLogin({ authorizationDetails: [{ actions: ["read"] }] }), (error: unknown) => error instanceof AuthError && error.code === "invalid_request");
    await client.startLogin({ authorizationDetails: details });
    assert.deepEqual(JSON.parse(authorizeUrl(authorize).searchParams.get("authorization_details") ?? ""), details);
    const result = await client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
    assert.deepEqual(result.authorizationDetails, details);
  });

  it("reads a signed authorization response", async () => {
    const keys = await createSigningKeys();
    let authorize = "";
    const client = clientWith(
      scriptedFetch(keys, {
        tokenResponse: async (body) => {
          assert.equal(body.get("code"), "from-jarm");
          const access = await signAccessToken(keys, { nowSec: NOW / 1000 });
          const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
          return { access_token: access, token_type: "Bearer", refresh_token: "rt-1", id_token: id };
        },
      }),
      (url) => {
        authorize = url;
      },
    );
    await client.startLogin({ responseMode: "query.jwt" });
    const state = authorizeUrl(authorize).searchParams.get("state") ?? "";
    const response = await new SignJWT({ code: "from-jarm", state, iss: ISSUER })
      .setProtectedHeader({ alg: "ES256", typ: "oauth-authz-res+jwt", kid: "test-key" })
      .setIssuer(ISSUER)
      .setAudience(CLIENT_ID)
      .setIssuedAt(NOW / 1000)
      .setExpirationTime(NOW / 1000 + 600)
      .sign(keys.privateKey);
    const result = await client.finishLogin(`${REDIRECT}?response=${encodeURIComponent(response)}`);
    assert.equal(result.snapshot.status, "authenticated");
    const wrong = await new SignJWT({ code: "from-jarm", state: "other", iss: ISSUER })
      .setProtectedHeader({ alg: "ES256", typ: "not-jarm", kid: "test-key" })
      .setIssuer(ISSUER)
      .setAudience(CLIENT_ID)
      .setIssuedAt(NOW / 1000)
      .setExpirationTime(NOW / 1000 + 600)
      .sign(keys.privateKey);
    await client.startLogin({ responseMode: "query.jwt" });
    await assert.rejects(client.finishLogin(`${REDIRECT}?response=${encodeURIComponent(wrong)}`), (error: unknown) => error instanceof AuthError && error.code === "invalid_token");
  });

  it("C-40 merges request headers and refuses a different origin", async () => {
    const keys = await createSigningKeys();
    const seen: Array<{ url: string; headers: Headers }> = [];
    const client = await signedInClient(keys, (url, init) => {
      seen.push({ url, headers: new Headers(init?.headers) });
    });
    const grant = await client.getGrant({ allowedOrigins: ["https://cdn.tracker.example"] });
    const input = new Request(`${RESOURCE}/orders`, { headers: { "x-request": "from-request" } });
    await grant.fetch(input, { headers: { "x-init": "from-init" } });
    const call = seen.find((item) => item.url === `${RESOURCE}/orders`);
    assert.equal(call?.headers.get("x-request"), "from-request");
    assert.equal(call?.headers.get("x-init"), "from-init");
    assert.equal(call?.headers.get("authorization")?.startsWith("Bearer "), true);
    const user = await client.fetchUser();
    assert.equal(user.name, "Ada Lovelace");
    assert.equal(user.nickname, "Ada");
    await grant.fetch("https://cdn.tracker.example/asset");
    await assert.rejects(grant.fetch("https://evil.example/orders"), (error: unknown) => error instanceof AuthError && error.code === "invalid_target");
    assert.equal(seen.some((item) => item.url.startsWith("https://evil.example")), false);
  });

  it("C-70 sends a DPoP proof, retries one nonce, and keeps the same key", async () => {
    const keys = await createSigningKeys();
    let authorize = "";
    let tokenHits = 0;
    const proofs: string[] = [];
    const client = clientWith(
      scriptedFetch(keys, {
        tokenResponse: async (body, init) => {
          tokenHits += 1;
          const proof = new Headers(init?.headers).get("dpop") ?? "";
          proofs.push(proof);
          if (tokenHits === 1) return { error: "use_dpop_nonce", dpop_nonce_header: "nonce-1" };
          const access = await signAccessToken(keys, { nowSec: NOW / 1000, expiresIn: 30 });
          const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
          if (body.get("grant_type") === "refresh_token") {
            const refreshed = await signAccessToken(keys, { nowSec: NOW / 1000, expiresIn: 3600 });
            return { access_token: refreshed, token_type: "DPoP", refresh_token: "rt-2" };
          }
          return { access_token: access, token_type: "DPoP", refresh_token: "rt-1", id_token: id };
        },
      }),
      (url) => {
        authorize = url;
      },
      { dpop: true, leewaySeconds: 60 },
    );
    await client.startLogin();
    assert.ok(authorizeUrl(authorize).searchParams.get("dpop_jkt"));
    await client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
    const grant = await client.getGrant();
    assert.equal(tokenHits, 3);
    const first = proofs[1] ?? "";
    const header = decodeProtectedHeader(first);
    assert.equal(header.typ, "dpop+jwt");
    assert.equal(header.alg, "ES256");
    assert.ok(header.jwk);
    await jwtVerify(first, await importJWK(header.jwk, "ES256"));
    assert.equal(decodeJwt(first).nonce, "nonce-1");
    assert.equal(decodeJwt(first).htm, "POST");
    assert.equal(decodeJwt(first).htu, `${ISSUER}/token`);
    const refreshProof = proofs[2] ?? "";
    assert.equal(JSON.stringify(decodeProtectedHeader(refreshProof).jwk), JSON.stringify(header.jwk));
    let apiProof = "";
    let apiToken = "";
    const fetched = clientWith(
      scriptedFetch(keys, {
        onCall: (url, init) => {
          if (url.startsWith(RESOURCE)) {
            apiProof = new Headers(init?.headers).get("dpop") ?? "";
            apiToken = new Headers(init?.headers).get("authorization") ?? "";
          }
        },
        tokenResponse: async () => {
          const access = await signAccessToken(keys, { nowSec: NOW / 1000 });
          const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
          return { access_token: access, token_type: "DPoP", refresh_token: "rt-9", id_token: id };
        },
      }),
      (url) => {
        authorize = url;
      },
      { dpop: true },
    );
    await fetched.startLogin();
    await fetched.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
    const apiGrant = await fetched.getGrant();
    await apiGrant.fetch(`${RESOURCE}/orders`);
    assert.equal(apiToken.startsWith("DPoP "), true);
    const access = apiToken.slice("DPoP ".length);
    const digest = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(access))).toString("base64url");
    assert.equal(decodeJwt(apiProof).ath, digest);
    assert.equal(decodeJwt(apiProof).htm, "GET");
    const pair = await loadOrCreateDpopKey(CLIENT_ID);
    await assert.rejects(crypto.subtle.exportKey("jwk", pair.privateKey));
    assert.equal((await loadOrCreateDpopKey(CLIENT_ID)).privateKey, pair.privateKey);
  });

  it("C-14 refetches a signing key once and then stops", async () => {
    const keys = await createSigningKeys();
    const other = await createSigningKeys();
    let jwksCalls = 0;
    let authorize = "";
    let kid = "test-key";
    const client = clientWith(
      scriptedFetch(keys, {
        jwks: () => {
          jwksCalls += 1;
          if (jwksCalls === 1) return { keys: [{ ...other.jwk, kid: "other-key" }] };
          return { keys: [keys.jwk] };
        },
        tokenResponse: async () => {
          const access = await signAccessToken(keys, { nowSec: NOW / 1000 });
          const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access, kid });
          return { access_token: access, token_type: "Bearer", refresh_token: "rt-1", id_token: id };
        },
      }),
      (url) => {
        authorize = url;
      },
    );
    await client.startLogin();
    await client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
    assert.equal(jwksCalls, 2);
    kid = "missing";
    await client.startLogin();
    await assert.rejects(client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? "")), (error: unknown) => {
      return error instanceof AuthError && error.code === "invalid_token";
    });
    assert.equal(jwksCalls, 2);
  });

  it("C-11 requires azp when the ID token has several audiences", async () => {
    const keys = await createSigningKeys();
    let authorize = "";
    let azp = "someone-else";
    const client = clientWith(
      scriptedFetch(keys, {
        tokenResponse: async () => {
          const access = await signAccessToken(keys, { nowSec: NOW / 1000 });
          const id = await signIdToken(keys, {
            nowSec: NOW / 1000,
            nonce: nonceFrom(authorize),
            accessToken: access,
            audience: [CLIENT_ID, "https://other.example"],
            extra: { azp },
          });
          return { access_token: access, token_type: "Bearer", refresh_token: "rt-1", id_token: id };
        },
      }),
      (url) => {
        authorize = url;
      },
    );
    await client.startLogin();
    await assert.rejects(client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? "")), (error: unknown) => error instanceof AuthError && error.code === "invalid_token");
    azp = CLIENT_ID;
    await client.startLogin();
    await client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
    assert.equal(client.getSnapshot().status, "authenticated");
  });

  it("C-10 rejects signing algorithms this client cannot verify", async () => {
    const keys = await createSigningKeys();
    let authorize = "";
    const client = clientWith(
      scriptedFetch(keys, {
        discovery: { id_token_signing_alg_values_supported: ["HS256"] },
        tokenResponse: async () => {
          const access = await signAccessToken(keys, { nowSec: NOW / 1000 });
          const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
          return { access_token: access, token_type: "Bearer", id_token: id };
        },
      }),
      (url) => {
        authorize = url;
      },
    );
    await client.startLogin();
    await assert.rejects(client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? "")), (error: unknown) => error instanceof AuthError && error.code === "unsupported_alg");
  });

  it("C-13 tells a browser to use ES256 or RS256 when ML-DSA is unavailable", async () => {
    let supported = true;
    try {
      await crypto.subtle.generateKey({ name: "ML-DSA-65" } as AlgorithmIdentifier, false, ["sign", "verify"]);
    } catch {
      supported = false;
    }
    const keys = await createSigningKeys();
    let authorize = "";
    const header = Buffer.from(JSON.stringify({ alg: "ML-DSA-65", typ: "JWT" })).toString("base64url");
    const payload = Buffer.from(JSON.stringify({ sub: "user-1" })).toString("base64url");
    const client = clientWith(
      scriptedFetch(keys, {
        tokenResponse: async () => ({
          access_token: "opaque-token",
          token_type: "Bearer",
          expires_in: 600,
          scope: "openid",
          id_token: `${header}.${payload}.sig`,
        }),
      }),
      (url) => {
        authorize = url;
      },
    );
    await client.startLogin();
    await assert.rejects(client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? "")), (error: unknown) => {
      if (!(error instanceof AuthError)) return false;
      if (!supported) return error.code === "unsupported_alg" && /ES256 or RS256/.test(error.message);
      return error.code === "invalid_token";
    });
  });

  it("rejects a resource fragment and an off-origin discovery endpoint", async () => {
    assert.throws(
      () =>
        createAuthClient({
          issuer: ISSUER,
          clientId: CLIENT_ID,
          redirectUri: REDIRECT,
          resource: `${RESOURCE}#fragment`,
          fetch: async () => {
            throw new Error("no");
          },
          navigate: () => {},
          tokenCache: memoryTokenCache(),
          transactionStorage: memoryTransactionStorage(),
          refreshOnWake: false,
        }),
      (error: unknown) => error instanceof AuthError && error.code === "invalid_request",
    );
    const keys = await createSigningKeys();
    let navigated = false;
    const client = clientWith(scriptedFetch(keys, { discovery: { token_endpoint: "https://evil.example/token" } }), () => {
      navigated = true;
    });
    await assert.rejects(client.startLogin(), (error: unknown) => error instanceof AuthError && error.code === "discovery_failed");
    assert.equal(navigated, false);
    assert.doesNotThrow(() =>
      createAuthClient({
        issuer: "http://[::1]:9",
        clientId: CLIENT_ID,
        redirectUri: "http://[::1]:9/callback",
        fetch: async () => {
          throw new Error("no");
        },
        navigate: () => {},
        tokenCache: memoryTokenCache(),
        transactionStorage: memoryTransactionStorage(),
        refreshOnWake: false,
      }),
    );
  });

  it("rejects a pushed authorization response with a bad request URI", async () => {
    const keys = await createSigningKeys();
    let navigated = false;
    const client = clientWith(
      scriptedFetch(keys, {
        discovery: {
          require_pushed_authorization_requests: true,
          pushed_authorization_request_endpoint: `${ISSUER}/oauth/par`,
        },
        parResponse: () => ({ request_uri: "https://evil.example/request", expires_in: 30 }),
      }),
      () => {
        navigated = true;
      },
    );
    await assert.rejects(client.startLogin(), (error: unknown) => error instanceof AuthError && error.code === "invalid_request");
    assert.equal(navigated, false);
  });

  it("checks a session without an iframe and ignores a popup message from another origin", async () => {
    const keys = await createSigningKeys();
    let authorize = "";
    const client = clientWith(
      scriptedFetch(keys, {
        tokenResponse: async () => {
          const access = await signAccessToken(keys, { nowSec: NOW / 1000 });
          const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
          return { access_token: access, token_type: "Bearer", refresh_token: "rt-1", id_token: id };
        },
      }),
      (url) => {
        authorize = url;
      },
    );
    await client.checkSession();
    assert.equal(authorizeUrl(authorize).searchParams.get("prompt"), "none");
    await assert.rejects(client.checkSession(), (error: unknown) => error instanceof AuthError && error.code === "invalid_request" && error.message === "A silent session check already ran.");
    const silent = await client.finishLogin(`${REDIRECT}?error=login_required&state=${encodeURIComponent(authorizeUrl(authorize).searchParams.get("state") ?? "")}`);
    assert.equal(silent.silent, true);
    assert.equal(silent.snapshot.status, "anonymous");

    const target = new EventTarget();
    let opened = "";
    const popup = clientWith(
      scriptedFetch(keys, {
        tokenResponse: async () => {
          const access = await signAccessToken(keys, { nowSec: NOW / 1000 });
          const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(opened), accessToken: access });
          return { access_token: access, token_type: "Bearer", refresh_token: "rt-1", id_token: id };
        },
      }),
      () => {},
      {
        openWindow: (url) => {
          opened = url;
        },
        messageTarget: target,
      },
    );
    const pending = popup.startLoginPopup();
    for (let attempt = 0; opened.length === 0 && attempt < 20; attempt += 1) {
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
    let settled = false;
    pending.then(
      () => {
        settled = true;
      },
      () => {
        settled = true;
      },
    );
    const state = authorizeUrl(opened).searchParams.get("state") ?? "";
    target.dispatchEvent(new MessageEvent("message", { origin: "https://evil.example", data: { type: "authorization_response", url: callback(state) } }));
    await new Promise((resolve) => setTimeout(resolve, 20));
    assert.equal(settled, false);
    target.dispatchEvent(new MessageEvent("message", { origin: new URL(REDIRECT).origin, data: { type: "authorization_response", url: callback(state) } }));
    assert.equal((await pending).snapshot.status, "authenticated");
  });

  it("C-51 stops delivering events after destroy", async () => {
    const keys = await createSigningKeys();
    const first = await signedInClient(keys);
    const second = await signedInClient(keys);
    second.destroy();
    assert.throws(() => second.getSnapshot(), (error: unknown) => error instanceof AuthError && error.code === "client_destroyed");
    await assert.rejects(second.getGrant(), (error: unknown) => error instanceof AuthError && error.code === "client_destroyed");
    await first.logout();
    await new Promise((resolve) => setTimeout(resolve, 20));
    assert.throws(() => second.getSnapshot(), (error: unknown) => error instanceof AuthError && error.code === "client_destroyed");
  });

  it("keeps the refresh token out of the page when memory is the default cache", async () => {
    const keys = await createSigningKeys();
    const bodies: URLSearchParams[] = [];
    let authorize = "";
    const client = clientWith(
      scriptedFetch(keys, {
        tokenBodies: bodies,
        tokenResponse: async (body) => {
          if (body.get("grant_type") === "refresh_token") {
            const access = await signAccessToken(keys, { nowSec: NOW / 1000, expiresIn: 3600 });
            return { access_token: access, token_type: "Bearer", refresh_token: "rt-2" };
          }
          const access = await signAccessToken(keys, { nowSec: NOW / 1000, expiresIn: 30 });
          const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
          return { access_token: access, token_type: "Bearer", refresh_token: "rt-1", id_token: id };
        },
      }),
      (url) => {
        authorize = url;
      },
      { noCache: true, leewaySeconds: 60 },
    );
    await client.startLogin();
    await client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
    const first = await client.getTokens();
    assert.equal(first.refreshToken, undefined);
    assert.equal(JSON.stringify(client.getSnapshot()).includes("rt-1"), false);
    await client.getGrant();
    const refresh = bodies.find((body) => body.get("grant_type") === "refresh_token");
    assert.equal(refresh?.get("refresh_token"), "rt-1");
    const second = await client.getTokens();
    assert.equal(second.refreshToken, undefined);
    assert.equal(JSON.stringify(second).includes("rt-2"), false);
  });

  it("step-up asks the user to sign in again for the new scope", async () => {
    const keys = await createSigningKeys();
    let authorize = "";
    const client = clientWith(scriptedFetch(keys, {}), (url) => {
      authorize = url;
    });
    await client.stepUp({ scope: "openid orders.read", acrValues: "phr", appState: "/orders" });
    const params = authorizeUrl(authorize).searchParams;
    assert.equal(params.get("prompt"), "login");
    assert.equal(params.get("scope"), "openid orders.read");
    assert.equal(params.get("acr_values"), "phr");
  });

  it("keeps the session anonymous when logout happens during an in-flight refresh", async () => {
    const keys = await createSigningKeys();
    const cache = memoryTokenCache();
    let authorize = "";
    let releaseRefresh!: () => void;
    const refreshGate = new Promise<void>((resolve) => {
      releaseRefresh = resolve;
    });
    let callCount = 0;
    const client = clientWith(
      scriptedFetch(keys, {
        tokenResponse: async () => {
          callCount += 1;
          if (callCount === 1) {
            const access = await signAccessToken(keys, { nowSec: NOW / 1000, expiresIn: 30 });
            const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
            return { access_token: access, token_type: "Bearer", refresh_token: "rt-1", id_token: id };
          }
          await refreshGate;
          const access = await signAccessToken(keys, { nowSec: NOW / 1000, expiresIn: 3600 });
          return { access_token: access, token_type: "Bearer", refresh_token: "rt-2" };
        },
      }),
      (url) => {
        authorize = url;
      },
      { tokenCache: cache, leewaySeconds: 60 },
    );
    await client.startLogin();
    await client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
    const pendingGrant = client.getGrant();
    await new Promise((resolve) => setTimeout(resolve, 10));
    await client.logout();
    releaseRefresh();
    await assert.rejects(pendingGrant, (error: unknown) => error instanceof AuthError && error.code === "interaction_required");
    assert.equal(client.getSnapshot().status, "anonymous");
    assert.equal(cache.read(), null);
  });

  for (const [where, tokenCache] of [["the page", memoryTokenCache()], ["the worker", undefined]] as const) {
    it(`C-50 revokes a refresh token that arrives after the sign-out, held by ${where}`, async () => {
      const keys = await createSigningKeys();
      let authorize = "";
      let release = (): void => {};
      const gate = new Promise<void>((resolve) => (release = resolve));
      const revoked: (string | null)[] = [];
      const scripted = scriptedFetch(keys, {
        tokenResponse: async (body) => {
          const nowSec = NOW / 1000;
          if (body.get("grant_type") === "refresh_token") {
            await gate;
            return { access_token: await signAccessToken(keys, { nowSec, expiresIn: 3600 }), token_type: "Bearer", refresh_token: "rt-2" };
          }
          const access = await signAccessToken(keys, { nowSec, expiresIn: 30 });
          const id = await signIdToken(keys, { nowSec, nonce: nonceFrom(authorize), accessToken: access });
          return { access_token: access, token_type: "Bearer", refresh_token: "rt-1", id_token: id };
        },
      });
      const fetchImpl: typeof fetch = async (input, init) => {
        if (!String(input).endsWith("/revoke")) return scripted(input, init);
        revoked.push(new URLSearchParams(String(init?.body)).get("token"));
        return new Response(null, { status: 200 });
      };
      const client = clientWith(fetchImpl, (url) => (authorize = url), { leewaySeconds: 60, ...(tokenCache !== undefined ? { tokenCache } : {}) });
      await client.startLogin();
      await client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
      const pending = client.getGrant();
      await new Promise((resolve) => setTimeout(resolve, 10));
      await client.logout();
      release();
      await assert.rejects(pending, (error: unknown) => error instanceof AuthError && error.code === "interaction_required");
      assert.equal(revoked.at(-1), "rt-2");
      assert.equal(client.getSnapshot().status, "anonymous");
    });
  }

  it("awaits startup restore before validating API targets in fetch", async () => {
    const keys = await createSigningKeys();
    const cache = memoryTokenCache();
    const access = await signAccessToken(keys, { nowSec: NOW / 1000, expiresIn: 3600 });
    const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: "n-1", accessToken: access });
    await cache.write({
      refreshToken: "rt-1",
      idToken: id,
      resources: [RESOURCE],
      tokens: [{ audience: RESOURCE, token: access, scope: "openid profile", expiresAt: NOW + 3_600_000 }],
    });
    let apiCalls = 0;
    const client = clientWith(
      async (input) => {
        const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
        if (url === `${ISSUER}/.well-known/openid-configuration`) {
          await new Promise((resolve) => setTimeout(resolve, 20));
          return jsonResponse(discoveryDocument());
        }
        if (url === `${ISSUER}/.well-known/jwks.json`) return jsonResponse({ keys: [keys.jwk] });
        if (url === `${RESOURCE}/orders`) {
          apiCalls += 1;
          return jsonResponse([{ id: "1" }]);
        }
        return new Response(null, { status: 404 });
      },
      () => {},
      { noResource: true, tokenCache: cache },
    );
    const response = await client.fetch(`${RESOURCE}/orders`);
    assert.equal(response.status, 200);
    assert.equal(apiCalls, 1);
  });

  it("C-31 keeps snapshot.user populated when another tab rotates the ID token", async () => {
    const keys = await createSigningKeys();
    const shared = memoryTokenCache();
    const lock = queueLock();
    let clock = NOW;
    const initialAccess = await signAccessToken(keys, { nowSec: NOW / 1000, expiresIn: 120 });
    const initialId = await signIdToken(keys, { nowSec: NOW / 1000, nonce: "n-1", accessToken: initialAccess, authTime: 1000 });
    await shared.write({
      refreshToken: "rt-1",
      idToken: initialId,
      authTime: 1000,
      resources: [RESOURCE],
      tokens: [{ audience: RESOURCE, token: initialAccess, scope: "openid profile", expiresAt: NOW + 120_000 }],
    });
    const fetchImpl = scriptedFetch(keys, {
      tokenResponse: async () => {
        const nextAccess = await signAccessToken(keys, { nowSec: Math.floor(clock / 1000), expiresIn: 3600 });
        const nextId = await signIdToken(keys, {
          nowSec: Math.floor(clock / 1000),
          nonce: "n-2",
          accessToken: nextAccess,
          authTime: 1000,
          extra: { name: "Ada Byron" },
        });
        return { access_token: nextAccess, token_type: "Bearer", refresh_token: "rt-2", id_token: nextId };
      },
    });
    const first = clientWith(fetchImpl, () => {}, { tokenCache: shared, refreshLock: lock, leewaySeconds: 60, now: () => clock });
    const second = clientWith(fetchImpl, () => {}, { tokenCache: shared, refreshLock: lock, leewaySeconds: 60, now: () => clock });
    await Promise.all([first.whenReady(), second.whenReady()]);
    assert.equal(second.getSnapshot().user?.name, "Ada Lovelace");
    clock += 70_000;
    await first.getGrant();
    await second.getGrant();
    assert.equal(second.getSnapshot().status, "authenticated");
    assert.equal(second.getSnapshot().user?.name, "Ada Byron");
  });

  it("wraps malformed ID tokens as AuthError invalid_token", async () => {
    const keys = await createSigningKeys();
    let authorize = "";
    const client = clientWith(
      scriptedFetch(keys, {
        tokenResponse: async () => {
          const access = await signAccessToken(keys, { nowSec: NOW / 1000 });
          return { access_token: access, token_type: "Bearer", refresh_token: "rt-1", id_token: "not-a-jwt" };
        },
      }),
      (url) => {
        authorize = url;
      },
    );
    await client.startLogin();
    await assert.rejects(
      client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? "")),
      (error: unknown) => error instanceof AuthError && error.code === "invalid_token",
    );
  });

  it("C-17 surfaces error_description from a JARM authorization error", async () => {
    const keys = await createSigningKeys();
    let authorize = "";
    const client = clientWith(scriptedFetch(keys, {}), (url) => {
      authorize = url;
    });
    await client.startLogin({ responseMode: "query.jwt" });
    const state = authorizeUrl(authorize).searchParams.get("state") ?? "";
    const response = await new SignJWT({ error: "access_denied", error_description: "organization_required", state })
      .setProtectedHeader({ alg: "ES256", typ: "oauth-authz-res+jwt", kid: "test-key" })
      .setIssuer(ISSUER)
      .setAudience(CLIENT_ID)
      .setIssuedAt(NOW / 1000)
      .setExpirationTime(NOW / 1000 + 600)
      .sign(keys.privateKey);
    await assert.rejects(
      client.finishLogin(`${REDIRECT}?response=${encodeURIComponent(response)}`),
      (error: unknown) => error instanceof AuthError && error.code === "access_denied" && error.description === "organization_required",
    );
    assert.equal(client.getSnapshot().error?.description, "organization_required");
  });

  it("preserves appState in checkSession and does not burn cooldown when discovery fails", async () => {
    const keys = await createSigningKeys();
    let failDiscovery = true;
    let authorize = "";
    const client = clientWith(
      async (input, init) => {
        const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
        if (url === `${ISSUER}/.well-known/openid-configuration` && failDiscovery) {
          throw new Error("offline");
        }
        return scriptedFetch(keys, {
          tokenResponse: async () => {
            const access = await signAccessToken(keys, { nowSec: NOW / 1000 });
            const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
            return { access_token: access, token_type: "Bearer", refresh_token: "rt-1", id_token: id };
          },
        })(input, init);
      },
      (url) => {
        authorize = url;
      },
    );
    await assert.rejects(client.checkSession({ appState: "/#orders" }), (error: unknown) => error instanceof AuthError && error.code === "network_error");
    failDiscovery = false;
    await client.checkSession({ appState: "/#orders" });
    assert.equal(authorizeUrl(authorize).searchParams.get("prompt"), "none");
    const result = await client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
    assert.equal(result.appState, "/#orders");
  });

  it("C-50 deletes the DPoP key on logout even after reload before any token request", async () => {
    const keys = await createSigningKeys();
    const cache = memoryTokenCache();
    const initialPair = await loadOrCreateDpopKey(CLIENT_ID);
    const access = await signAccessToken(keys, { nowSec: NOW / 1000, expiresIn: 3600 });
    const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: "n-1", accessToken: access });
    await cache.write({
      refreshToken: "rt-1",
      idToken: id,
      resources: [RESOURCE],
      tokens: [{ audience: RESOURCE, token: access, scope: "openid profile", expiresAt: NOW + 3_600_000, tokenType: "DPoP" }],
    });
    const client = clientWith(scriptedFetch(keys, {}), () => {}, { tokenCache: cache });
    await client.whenReady();
    await client.logout();
    const nextPair = await loadOrCreateDpopKey(CLIENT_ID);
    assert.notEqual(nextPair.privateKey, initialPair.privateKey);
  });

  it("does not append bare issuer as a resource and uses openid token in fetchUser", async () => {
    const keys = await createSigningKeys();
    const myAccount = `${ISSUER}/me/`;
    let authorize = "";
    const authHeaders: string[] = [];
    const client = clientWith(
      scriptedFetch(keys, {
        userinfo: { sub: "user-1", name: "Ada Lovelace" },
        onCall: (url, init) => {
          if (url === `${ISSUER}/userinfo`) {
            authHeaders.push(new Headers(init?.headers).get("authorization") ?? "");
          }
        },
        tokenResponse: async () => {
          const access = await signAccessToken(keys, {
            nowSec: NOW / 1000,
            scope: "openid profile account:profile:read",
          });
          const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
          return {
            access_token: access,
            token_type: "Bearer",
            refresh_token: "rt-1",
            id_token: id,
            scope: "openid profile account:profile:read",
          };
        },
      }),
      (url) => {
        authorize = url;
      },
      { noResource: true },
    );

    await client.startLogin({ resource: myAccount, scope: "openid profile account:profile:read" });
    assert.deepEqual(authorizeUrl(authorize).searchParams.getAll("resource"), [myAccount]);
    await client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
    const user = await client.fetchUser();
    assert.equal(user.sub, "user-1");
    assert.equal(authHeaders.length, 1);
    assert.equal(authHeaders[0]?.startsWith("Bearer "), true);

    const noOpenidClient = clientWith(
      scriptedFetch(keys, {
        tokenResponse: async () => {
          const access = await signAccessToken(keys, { nowSec: NOW / 1000, scope: "profile" });
          return { access_token: access, token_type: "Bearer", refresh_token: "rt-2", scope: "profile" };
        },
      }),
      (url) => {
        authorize = url;
      },
      { resource: myAccount },
    );
    await noOpenidClient.startLogin({ scope: "profile" });
    await noOpenidClient.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
    await assert.rejects(
      noOpenidClient.fetchUser(),
      (error: unknown) => error instanceof AuthError && error.code === "insufficient_scope",
    );
  });

  it("reports tokenType in getTokens and omits DPoP header on Bearer responses even when dpop is true", async () => {
    const keys = await createSigningKeys();
    let authorize = "";
    const dpopClient = clientWith(
      scriptedFetch(keys, {
        tokenResponse: async () => {
          const access = await signAccessToken(keys, { nowSec: NOW / 1000 });
          const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
          return { access_token: access, token_type: "DPoP", refresh_token: "rt-dpop", id_token: id };
        },
      }),
      (url) => {
        authorize = url;
      },
      { dpop: true },
    );
    await dpopClient.startLogin();
    await dpopClient.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
    assert.equal((await dpopClient.getTokens()).tokenType, "DPoP");

    let apiAuth = "";
    let apiDpop: string | null = "unexpected";
    const bearerFallback = clientWith(
      scriptedFetch(keys, {
        onCall: (url, init) => {
          if (url.startsWith(RESOURCE)) {
            const headers = new Headers(init?.headers);
            apiAuth = headers.get("authorization") ?? "";
            apiDpop = headers.get("dpop");
          }
        },
        tokenResponse: async () => {
          const access = await signAccessToken(keys, { nowSec: NOW / 1000 });
          const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
          return { access_token: access, token_type: "Bearer", refresh_token: "rt-bearer", id_token: id };
        },
      }),
      (url) => {
        authorize = url;
      },
      { dpop: true },
    );
    await bearerFallback.startLogin();
    await bearerFallback.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
    assert.equal((await bearerFallback.getTokens()).tokenType, "Bearer");
    const grant = await bearerFallback.getGrant();
    await grant.fetch(`${RESOURCE}/orders`);
    assert.equal(apiAuth.startsWith("Bearer "), true);
    assert.equal(apiDpop, null);
  });

  it("enforces popup source matching, close detection, AbortSignal, timeout, and destroy", async (t) => {
    // The client unrefs its popup timers so a pending sign-in cannot pin a
    // process; this handle keeps Node 22's event loop alive while they fire.
    const keepAlive = setInterval(() => {}, 100);
    t.after(() => clearInterval(keepAlive));
    const keys = await createSigningKeys();
    const target = new EventTarget();
    let opened = "";
    let popupClosed = false;
    const fakePopup = {
      get closed() {
        return popupClosed;
      },
      close() {
        popupClosed = true;
      },
    };
    const otherPopup = { closed: false, close() {} };

    const client = clientWith(
      scriptedFetch(keys, {
        tokenResponse: async () => {
          const access = await signAccessToken(keys, { nowSec: NOW / 1000 });
          const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(opened), accessToken: access });
          return { access_token: access, token_type: "Bearer", refresh_token: "rt-1", id_token: id };
        },
      }),
      () => {},
      {
        openWindow: (url) => {
          opened = url;
          return fakePopup;
        },
        messageTarget: target,
        popupTimeoutMs: 1_000,
      },
    );

    const pending = client.startLoginPopup();
    for (let attempt = 0; opened.length === 0 && attempt < 20; attempt += 1) {
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
    const state = authorizeUrl(opened).searchParams.get("state") ?? "";
    let settled = false;
    pending.then(() => { settled = true; }, () => { settled = true; });

    // Same-origin message from a different source must be ignored
    const spoofed = new MessageEvent("message", { origin: new URL(REDIRECT).origin, data: { type: "authorization_response", url: callback(state) } });
    Object.defineProperty(spoofed, "source", { value: otherPopup });
    target.dispatchEvent(spoofed);
    await new Promise((resolve) => setTimeout(resolve, 20));
    assert.equal(settled, false);

    // Matching source resolves
    const legitimate = new MessageEvent("message", { origin: new URL(REDIRECT).origin, data: { type: "authorization_response", url: callback(state) } });
    Object.defineProperty(legitimate, "source", { value: fakePopup });
    target.dispatchEvent(legitimate);
    assert.equal((await pending).snapshot.status, "authenticated");

    // Closing popup rejects with access_denied
    popupClosed = false;
    const closedPromise = client.startLoginPopup();
    setTimeout(() => { popupClosed = true; }, 20);
    await assert.rejects(closedPromise, (error: unknown) => error instanceof AuthError && error.code === "access_denied");

    // AbortSignal closes popup and rejects with access_denied
    popupClosed = false;
    const controller = new AbortController();
    const abortedPromise = client.startLoginPopup({ signal: controller.signal });
    setTimeout(() => controller.abort(), 15);
    await assert.rejects(abortedPromise, (error: unknown) => error instanceof AuthError && error.code === "access_denied");
    assert.equal(popupClosed, true);

    // Destroy rejects pending popup with client_destroyed
    popupClosed = false;
    const destroyedPromise = client.startLoginPopup();
    await new Promise((resolve) => setTimeout(resolve, 20));
    client.destroy();
    await assert.rejects(destroyedPromise, (error: unknown) => error instanceof AuthError && error.code === "client_destroyed");

    // Timeout rejects with interaction_required
    const timeoutPopup = { closed: false, close() {} };
    const timeoutClient = clientWith(scriptedFetch(keys, {}), () => {}, {
      openWindow: () => timeoutPopup,
      messageTarget: new EventTarget(),
      popupTimeoutMs: 1_000,
    });
    await assert.rejects(
      timeoutClient.startLoginPopup(),
      (error: unknown) => error instanceof AuthError && error.code === "interaction_required",
    );
  });

  it("ignores unauthenticated callback error responses with unknown state", async () => {
    const keys = await createSigningKeys();
    const client = clientWith(scriptedFetch(keys, {}), () => {});
    await client.whenReady();
    await assert.rejects(
      client.finishLogin(`${REDIRECT}?error=access_denied&error_description=Fake+phishing+message&state=unknown`),
      (error: unknown) => error instanceof AuthError && error.code === "invalid_state",
    );
    assert.equal(client.getSnapshot().error, null);
  });

  it("refuses sending an API resource grant token to the issuer when not explicitly allowed", async () => {
    const keys = await createSigningKeys();
    const client = await signedInClient(keys);
    const grant = await client.getGrant();
    await assert.rejects(
      grant.fetch(`${ISSUER}/me/v1/profile`),
      (error: unknown) => error instanceof AuthError && error.code === "invalid_target",
    );
  });

  it("enforces dpop required, verifies cnf.jkt, and clears other-tab DPoP cache on logout", async () => {
    const keys = await createSigningKeys();
    let authorize = "";
    const strictBearer = clientWith(
      scriptedFetch(keys, {
        tokenResponse: async () => {
          const access = await signAccessToken(keys, { nowSec: NOW / 1000 });
          const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
          return { access_token: access, token_type: "Bearer", refresh_token: "rt-1", id_token: id };
        },
      }),
      (url) => { authorize = url; },
      { dpop: "required" },
    );
    await strictBearer.startLogin();
    await assert.rejects(
      strictBearer.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? "")),
      (error: unknown) => error instanceof AuthError && error.code === "token_bound",
    );

    const wrongKey = await generateKeyPair("ES256");
    const wrongJkt = await calculateJwkThumbprint(await exportJWK(wrongKey.publicKey), "sha256");
    const mismatchClient = clientWith(
      scriptedFetch(keys, {
        tokenResponse: async () => {
          const access = await signAccessToken(keys, { nowSec: NOW / 1000, extra: { cnf: { jkt: wrongJkt } } });
          const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
          return { access_token: access, token_type: "DPoP", refresh_token: "rt-2", id_token: id };
        },
      }),
      (url) => { authorize = url; },
      { dpop: "required" },
    );
    await mismatchClient.startLogin();
    await assert.rejects(
      mismatchClient.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? "")),
      (error: unknown) => error instanceof AuthError && error.code === "token_bound",
    );

    const tab1 = await signedInClient(keys, undefined, memoryTokenCache());
    const tab2 = await signedInClient(keys, undefined, memoryTokenCache());
    const initialPair = await loadOrCreateDpopKey(CLIENT_ID);
    await tab1.logout();
    await new Promise((resolve) => setTimeout(resolve, 25));
    const afterPair = await loadOrCreateDpopKey(CLIENT_ID);
    assert.notEqual(afterPair.privateKey, initialPair.privateKey);
    assert.equal(tab2.getSnapshot().status, "anonymous");
    tab1.destroy();
    tab2.destroy();
  });

  it("uses authorization_signing_alg_values_supported for JARM verification", async () => {
    const keys = await createSigningKeys();
    const rsaKeys = await generateKeyPair("RS256");
    let authorize = "";
    const client = clientWith(
      scriptedFetch(keys, {
        discovery: {
          id_token_signing_alg_values_supported: ["ES256", "RS256"],
          authorization_signing_alg_values_supported: ["ES256"],
        },
      }),
      (url) => { authorize = url; },
    );
    await client.startLogin({ responseMode: "query.jwt" });
    const state = authorizeUrl(authorize).searchParams.get("state") ?? "";
    const rsJarm = await new SignJWT({ code: "code-1", state })
      .setProtectedHeader({ alg: "RS256", typ: "oauth-authz-res+jwt", kid: "test-key" })
      .setIssuer(ISSUER)
      .setAudience(CLIENT_ID)
      .setIssuedAt(NOW / 1000)
      .setExpirationTime(NOW / 1000 + 600)
      .sign(rsaKeys.privateKey);
    await assert.rejects(
      client.finishLogin(`${REDIRECT}?response=${encodeURIComponent(rsJarm)}`),
      (error: unknown) => error instanceof AuthError && error.code === "invalid_token",
    );
  });

  it("rotates refresh token immediately when getGrant({ forceRefresh: true }) is called", async () => {
    const keys = await createSigningKeys();
    let authorize = "";
    const bodies: URLSearchParams[] = [];
    let count = 0;
    const client = clientWith(
      scriptedFetch(keys, {
        tokenBodies: bodies,
        tokenResponse: async () => {
          count += 1;
          const access = await signAccessToken(keys, { nowSec: NOW / 1000, expiresIn: 3600 });
          const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: nonceFrom(authorize), accessToken: access });
          return { access_token: access, token_type: "Bearer", refresh_token: `rt-${count}`, id_token: id };
        },
      }),
      (url) => { authorize = url; },
    );
    await client.startLogin();
    await client.finishLogin(callback(authorizeUrl(authorize).searchParams.get("state") ?? ""));
    const grant = await client.getGrant({ forceRefresh: true });
    assert.equal(bodies.filter((b) => b.get("grant_type") === "refresh_token").length, 1);
    assert.equal(grant.audience, RESOURCE);
    const pair = await publicKeyThumbprint(await loadOrCreateDpopKey(CLIENT_ID));
    assert.ok(pair.length > 0);
  });
});

function clientWith(
  fetchImpl: typeof fetch,
  navigate: (url: string) => void = () => {},
  overrides: {
    readonly resource?: string | readonly string[];
    readonly noResource?: boolean;
    readonly leewaySeconds?: number;
    readonly now?: () => number;
    readonly tokenCache?: ReturnType<typeof memoryTokenCache>;
    readonly noCache?: boolean;
    readonly transactionStorage?: ReturnType<typeof memoryTransactionStorage>;
    readonly refreshLock?: RefreshLock;
    readonly dpop?: boolean | "required";
    readonly par?: boolean;
    readonly openWindow?: (url: string) => { readonly closed: boolean; close(): void } | null | void;
    readonly popupTimeoutMs?: number;
    readonly messageTarget?: EventTarget;
  } = {},
): AuthClient {
  return createAuthClient({
    issuer: ISSUER,
    clientId: CLIENT_ID,
    redirectUri: REDIRECT,
    ...(overrides.noResource === true ? {} : { resource: overrides.resource ?? RESOURCE }),
    fetch: fetchImpl,
    navigate,
    now: overrides.now ?? (() => NOW),
    transactionStorage: overrides.transactionStorage ?? memoryTransactionStorage(),
    ...(overrides.noCache === true ? {} : { tokenCache: overrides.tokenCache ?? memoryTokenCache() }),
    ...(overrides.leewaySeconds !== undefined ? { leewaySeconds: overrides.leewaySeconds } : {}),
    ...(overrides.refreshLock !== undefined ? { refreshLock: overrides.refreshLock } : {}),
    ...(overrides.dpop !== undefined ? { dpop: overrides.dpop } : {}),
    ...(overrides.par !== undefined ? { par: overrides.par } : {}),
    ...(overrides.openWindow !== undefined ? { openWindow: overrides.openWindow } : {}),
    ...(overrides.popupTimeoutMs !== undefined ? { popupTimeoutMs: overrides.popupTimeoutMs } : {}),
    ...(overrides.messageTarget !== undefined ? { messageTarget: overrides.messageTarget } : {}),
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
    readonly parBodies?: URLSearchParams[];
    readonly parResponse?: (body: URLSearchParams) => Record<string, unknown>;
    readonly tokenResponse?: (body: URLSearchParams, init?: RequestInit) => Promise<Record<string, unknown>>;
    readonly userinfo?: Record<string, unknown>;
    readonly onCall?: (url: string, init?: RequestInit) => void;
    readonly api?: (url: string, init?: RequestInit) => Response | Promise<Response>;
    readonly jwks?: () => Record<string, unknown>;
  },
): typeof fetch {
  return async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    options.onCall?.(url, init);
    if (url === `${ISSUER}/.well-known/openid-configuration`) return jsonResponse(discoveryDocument(options.discovery));
    if (url === `${ISSUER}/.well-known/jwks.json`) return jsonResponse(options.jwks !== undefined ? options.jwks() : { keys: [keys.jwk] });
    if (url === `${ISSUER}/oauth/par`) {
      const body = new URLSearchParams(String(init?.body ?? ""));
      options.parBodies?.push(body);
      const payload = options.parResponse !== undefined ? options.parResponse(body) : { request_uri: "urn:ietf:params:oauth:request_uri:test", expires_in: 90 };
      const status = typeof payload["error"] === "string" ? 400 : 201;
      return jsonResponse(payload, status);
    }
    if (url === `${ISSUER}/token`) {
      const body = new URLSearchParams(String(init?.body ?? ""));
      options.tokenBodies?.push(body);
      const payload = options.tokenResponse !== undefined ? await options.tokenResponse(body, init) : { error: "invalid_grant" };
      const status = typeof payload["error"] === "string" ? 400 : 200;
      const nonce = typeof payload["dpop_nonce_header"] === "string" ? payload["dpop_nonce_header"] : undefined;
      delete payload["dpop_nonce_header"];
      return jsonResponse(issuedScope(payload), status, nonce !== undefined ? { "dpop-nonce": nonce } : {});
    }
    if (url === `${ISSUER}/userinfo`) return jsonResponse(options.userinfo ?? { sub: "user-1", name: "Ada Lovelace", nickname: "Ada" });
    if (url === `${ISSUER}/revoke` || url === `${ISSUER}/logout`) return new Response(null, { status: 200 });
    if (url.startsWith(RESOURCE)) {
      if (options.api !== undefined) return options.api(url, init);
      return new Response(null, { status: 204 });
    }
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

/** The fake issuer returns the scope it put in the access token, as Sigilen does. The client must not read that claim itself. */
function issuedScope(payload: Record<string, unknown>): Record<string, unknown> {
  if (typeof payload["access_token"] !== "string" || payload["scope"] !== undefined || typeof payload["error"] === "string") return payload;
  try {
    const scope = decodeJwt(payload["access_token"]).scope;
    if (typeof scope !== "string") return payload;
    return { ...payload, scope };
  } catch {
    return payload;
  }
}

function queueLock(): RefreshLock {
  let tail: Promise<unknown> = Promise.resolve();
  return {
    request(_name, callback) {
      const run = tail.then(
        () => callback(),
        () => callback(),
      );
      tail = run.then(
        () => undefined,
        () => undefined,
      );
      return run;
    },
  };
}
