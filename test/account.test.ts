import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  accountReturnHint,
  createAccount,
  hostedAccountUrl,
  myAccountAudience,
  stepUpChallenge,
  withoutAccountResult,
  type AccountDeps,
  type StepUpChallenge,
} from "../src/account.js";
import { createAuthClient } from "../src/client.js";
import { loadOrCreateDpopKey } from "../src/dpop.js";
import { AuthError } from "../src/errors.js";
import { memoryTokenCache } from "../src/storage.js";
import { createSigningKeys, discoveryDocument, ISSUER, jsonResponse, REDIRECT, signAccessToken, signIdToken } from "./issuer.js";

const NOW = 1_700_000_000_000;
const AUDIENCE = `${ISSUER}/me/`;

const profile = {
  sub: "user-1",
  username: "ada",
  updated_at: 20,
  attributes: [
    {
      name: "given_name",
      display_name: "Given name",
      type: "string",
      value: "Ada",
      policy: "read_write",
      read_only_reason: null,
      source: "user",
      required: false,
      sensitive: false,
      validation: { max_length: 64 },
    },
  ],
};

describe("my account", () => {
  it("C-80 reads the profile with the my-account audience and its read scope", async () => {
    const calls: { readonly url: string; readonly authorization: string | null; readonly scope: string | undefined }[] = [];
    const account = createAccount(deps(async (url, scope) => {
      calls.push({ url, authorization: "Bearer access-1", scope });
      return jsonResponse(profile);
    }));
    const read = await account.getProfile();
    assert.equal(account.audience, AUDIENCE);
    assert.equal(calls[0]?.url, `${ISSUER}/me/v1/profile`);
    assert.equal(calls[0]?.scope, "account:profile:read");
    assert.equal(read.attributes[0]?.value, "Ada");
    assert.equal(read.attributes[0]?.policy, "read_write");
    assert.equal(read.attributes[0]?.validation.maxLength, 64);
  });

  it("C-81 steps up once and does not retry a second challenge", async () => {
    let calls = 0;
    const challenges: StepUpChallenge[] = [];
    const account = createAccount({
      ...deps(async () => {
        calls += 1;
        return new Response(JSON.stringify({ error: "insufficient_user_authentication" }), {
          status: 401,
          headers: {
            "content-type": "application/json",
            "www-authenticate": 'DPoP error="insufficient_user_authentication", acr_values="phr", max_age="0"',
          },
        });
      }),
      stepUp: async (challenge) => {
        challenges.push(challenge);
      },
    });
    await assert.rejects(account.getProfile(), (error: unknown) => error instanceof AuthError && error.code === "insufficient_user_authentication");
    assert.equal(calls, 2);
    assert.equal(challenges.length, 1);
    assert.equal(challenges[0]?.acrValues, "phr");
    assert.equal(challenges[0]?.maxAge, 0);
  });

  it("C-82 builds the hosted profile link and treats result as a hint", () => {
    const url = new URL(hostedAccountUrl(ISSUER, "passkey", "tracker", REDIRECT));
    assert.equal(url.origin, ISSUER);
    assert.equal(url.pathname, "/account/security/passkey");
    assert.equal(url.searchParams.get("client_id"), "tracker");
    assert.equal(url.searchParams.get("redirect_uri"), REDIRECT);
    assert.equal(new URL(hostedAccountUrl(ISSUER, "home", "tracker", REDIRECT)).pathname, "/account");
    assert.equal(new URL(hostedAccountUrl(ISSUER, "delete", "tracker", REDIRECT)).pathname, "/account/delete");
    assert.equal(accountReturnHint(`${REDIRECT}?result=profile_updated`), "profile_updated");
    assert.equal(accountReturnHint(`${REDIRECT}?result=not-a-result`), null);
    const cleaned = new URL(withoutAccountResult(`${REDIRECT}?keep=1&result=done`));
    assert.equal(cleaned.searchParams.get("result"), null);
    assert.equal(cleaned.searchParams.get("keep"), "1");
    assert.throws(() => hostedAccountUrl("javascript:alert(1)", "profile", "tracker", REDIRECT));
  });

  it("C-83 encodes a consent client id once, including a URL client id", async () => {
    const paths: string[] = [];
    const account = createAccount(deps(async (url) => {
      paths.push(new URL(url).pathname);
      return new Response(null, { status: 204 });
    }));
    await account.revokeConsent("https://client.example/app");
    assert.equal(paths[0], `/me/v1/consents/${encodeURIComponent("https://client.example/app")}`);
    assert.equal(paths[0]?.includes("/app"), false);
  });

  it("C-84 drops the local session after a password change", async () => {
    let ended = 0;
    const account = createAccount({
      ...deps(async () => jsonResponse({ changed: true })),
      sessionEnded: () => {
        ended += 1;
      },
    });
    assert.deepEqual(await account.changePassword("current-secret", "next-secret"), { changed: true });
    assert.equal(ended, 1);
  });

  it("refuses a direct email patch and sends a merge patch for a name", async () => {
    const bodies: { readonly type: string | null; readonly body: string | null }[] = [];
    const account = createAccount(deps(async (_url, _scope, init) => {
      bodies.push({ type: new Headers(init?.headers).get("content-type"), body: typeof init?.body === "string" ? init.body : null });
      return jsonResponse(profile);
    }));
    await assert.rejects(account.patchProfile({ email: "ada@example.com" }), (error: unknown) => error instanceof AuthError && error.code === "invalid_request");
    assert.equal(bodies.length, 0);
    await account.patchProfile({ given_name: "Augusta" });
    assert.equal(bodies[0]?.type, "application/merge-patch+json");
    assert.equal(bodies[0]?.body, JSON.stringify({ given_name: "Augusta" }));
  });

  it("C-80 the client account handle calls the issuer profile with the cached my-account token", async () => {
    const cache = memoryTokenCache();
    cache.write({
      accessToken: "access-1",
      resource: AUDIENCE,
      scope: "account:profile:read",
      expiresAt: NOW + 3_600_000,
    });
    const seen: { readonly url: string; readonly authorization: string | null }[] = [];
    const client = createAuthClient({
      issuer: ISSUER,
      clientId: "tracker",
      redirectUri: REDIRECT,
      resource: AUDIENCE,
      scope: "openid account:profile:read",
      dpop: false,
      tokenCache: cache,
      now: () => NOW,
      refreshOnWake: false,
      navigate: () => {},
      fetch: async (input, init) => {
        const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
        if (url.endsWith("/.well-known/openid-configuration")) return jsonResponse(discoveryDocument());
        seen.push({ url, authorization: new Headers(init?.headers).get("authorization") });
        return jsonResponse(profile);
      },
    });
    await client.whenReady();
    const read = await client.account.getProfile();
    assert.equal(client.account.audience, myAccountAudience(ISSUER));
    assert.equal(seen[0]?.url, `${ISSUER}/me/v1/profile`);
    assert.equal(seen[0]?.authorization, "Bearer access-1");
    assert.equal(read.username, "ada");
    assert.equal(client.getSnapshot().status, "authenticated");
  });

  it("C-85 reads passkey discovery and refuses an enroll URL off the issuer", async () => {
    const seen: string[] = [];
    const account = createAccount({
      ...deps(async () => {
        throw new Error("discovery does not use a grant");
      }),
      fetch: async (input) => {
        seen.push(String(input));
        return jsonResponse({
          enroll: `${ISSUER}/account/security/passkey`,
          manage: `${ISSUER}/account/security`,
        });
      },
    });
    const found = await account.passkeyEndpoints();
    assert.equal(seen[0], `${ISSUER}/.well-known/passkey-endpoints`);
    assert.equal(found.enroll, `${ISSUER}/account/security/passkey`);
    assert.equal(found.manage, `${ISSUER}/account/security`);

    const offIssuer = createAccount({
      ...deps(async () => {
        throw new Error("discovery does not use a grant");
      }),
      fetch: async () => jsonResponse({ enroll: "https://evil.example/account/security/passkey", manage: `${ISSUER}/account/security` }),
    });
    await assert.rejects(offIssuer.passkeyEndpoints(), (error: unknown) => error instanceof AuthError && error.code === "invalid_request");
  });

  it("C-86 keeps the passkey view and the export timestamp", async () => {
    const passkey = {
      id: "pk-1",
      type: "passkey",
      name: "Phone",
      aaguid: "aaguid-1",
      device_type: "multi_device",
      backed_up: true,
      discoverable: true,
      transports: ["internal", "hybrid"],
      attestation_trusted: false,
      certification_level: null,
      usage: ["sign-in"],
      created_at: 1,
      last_used_at: null,
      bound_at_aal: 2,
    };
    const bodies: string[] = [];
    const account = createAccount(deps(async (url, _scope, init) => {
      if (typeof init?.body === "string") bodies.push(init.body);
      if (url.endsWith("/passkeys/verify")) return jsonResponse({ authentication_method: passkey }, 201);
      if (url.endsWith("/export")) {
        return jsonResponse({
          exported_at: "2026-12-07T00:00:00.000Z",
          profile: { id: "user-1", username: "ada", custom_attributes: {}, created_at: 1, updated_at: 9 },
          authentication_methods: [],
          identities: [],
          consents: [],
          sessions: [],
        });
      }
      return jsonResponse({ authentication_methods: [passkey] });
    }));
    const method = (await account.listAuthenticationMethods())[0];
    assert.equal(method?.type, "passkey");
    if (method?.type !== "passkey") return;
    assert.equal(method.aaguid, "aaguid-1");
    assert.equal(method.deviceType, "multi_device");
    assert.equal(method.backedUp, true);
    assert.deepEqual(method.transports, ["internal", "hybrid"]);
    assert.equal(method.attestationTrusted, false);
    assert.equal(method.certificationLevel, null);
    assert.deepEqual(method.usage, ["sign-in"]);
    await account.verifyPasskey({ challengeId: "ch-1", attestationResponse: { id: "cred" }, name: "Phone" });
    assert.equal(bodies[0], JSON.stringify({ challenge_id: "ch-1", attestationResponse: { id: "cred" }, name: "Phone" }));
    assert.equal((await account.exportData()).profile.updatedAt, 9);
    await assert.rejects(
      createAccount(deps(async () => jsonResponse({ authentication_methods: [{ ...passkey, type: "push" }] }))).listAuthenticationMethods(),
      (error: unknown) => error instanceof AuthError && error.code === "invalid_request",
    );
  });

  it("C-87 keeps a same-issuer hosted URL and profile field errors", async () => {
    const account = createAccount(deps(async () => jsonResponse({
      error: "web_origin_not_supported",
      error_description: "Use the hosted page.",
      hosted_url: `${ISSUER}/account/security`,
      errors: [{ attribute: "given_name", code: "too_long", message: "Too long" }],
    }, 403)));
    await assert.rejects(account.startPasskey(), (error: unknown) => {
      return error instanceof AuthError
        && error.code === "web_origin_not_supported"
        && error.hostedUrl === `${ISSUER}/account/security`
        && error.fields?.[0]?.attribute === "given_name"
        && error.fields[0]?.code === "too_long";
    });
    const foreign = createAccount(deps(async () => jsonResponse({
      error: "web_origin_not_supported",
      hosted_url: "https://evil.example/account/security",
    }, 403)));
    await assert.rejects(foreign.startPasskey(), (error: unknown) => error instanceof AuthError && error.hostedUrl === undefined);
  });

  it("wraps passkeyEndpoints network errors as AuthError network_error", async () => {
    const account = createAccount({
      ...deps(async () => jsonResponse({})),
      fetch: async () => {
        throw new Error("offline");
      },
    });
    await assert.rejects(account.passkeyEndpoints(), (error: unknown) => error instanceof AuthError && error.code === "network_error");
  });

  it("C-51 fails client.account calls with client_destroyed after destroy()", async () => {
    const client = createAuthClient({
      issuer: ISSUER,
      clientId: "tracker",
      redirectUri: REDIRECT,
      navigate: () => {},
      refreshOnWake: false,
      fetch: async () => jsonResponse(discoveryDocument()),
    });
    await client.whenReady();
    client.destroy();
    assert.throws(() => client.account.hostedUrl("profile"), (error: unknown) => error instanceof AuthError && error.code === "client_destroyed");
    await assert.rejects(client.account.getProfile(), (error: unknown) => error instanceof AuthError && error.code === "client_destroyed");
  });

  it("C-84 broadcasts logout to other tabs and removes the DPoP key on password change", async () => {
    const keys = await createSigningKeys();
    const initialPair = await loadOrCreateDpopKey("tracker-c84");
    const makeCache = async () => {
      const cache = memoryTokenCache();
      const access = await signAccessToken(keys, { nowSec: NOW / 1000, expiresIn: 3600, audience: `${ISSUER}/me/`, clientId: "tracker-c84" });
      const id = await signIdToken(keys, { nowSec: NOW / 1000, nonce: "n-1", accessToken: access, audience: "tracker-c84" });
      await cache.write({
        refreshToken: "rt-1",
        idToken: id,
        resources: [`${ISSUER}/me/`],
        tokens: [{ audience: `${ISSUER}/me/`, token: access, scope: "openid account:authenticators:manage", expiresAt: NOW + 3_600_000 }],
      });
      return cache;
    };
    const fetchImpl: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (url.endsWith("/.well-known/openid-configuration")) return jsonResponse(discoveryDocument());
      if (url.endsWith("/.well-known/jwks.json")) return jsonResponse({ keys: [keys.jwk] });
      if (url.endsWith("/me/v1/password")) return jsonResponse({ changed: true });
      return new Response(null, { status: 404 });
    };
    const first = createAuthClient({
      issuer: ISSUER,
      clientId: "tracker-c84",
      redirectUri: REDIRECT,
      resource: `${ISSUER}/me/`,
      scope: "openid account:authenticators:manage",
      tokenCache: await makeCache(),
      now: () => NOW,
      refreshOnWake: false,
      navigate: () => {},
      fetch: fetchImpl,
    });
    const second = createAuthClient({
      issuer: ISSUER,
      clientId: "tracker-c84",
      redirectUri: REDIRECT,
      resource: `${ISSUER}/me/`,
      scope: "openid account:authenticators:manage",
      tokenCache: await makeCache(),
      now: () => NOW,
      refreshOnWake: false,
      navigate: () => {},
      fetch: fetchImpl,
    });
    await Promise.all([first.whenReady(), second.whenReady()]);
    assert.equal(second.getSnapshot().status, "authenticated");
    await first.account.changePassword("old-pass", "new-pass");
    await new Promise((resolve) => setTimeout(resolve, 25));
    assert.equal(first.getSnapshot().status, "anonymous");
    assert.equal(second.getSnapshot().status, "anonymous");
    const nextPair = await loadOrCreateDpopKey("tracker-c84");
    assert.notEqual(nextPair.privateKey, initialPair.privateKey);
    first.destroy();
    second.destroy();
  });

  it("refreshes once and retries once when /me/v1 returns 401 without step-up", async () => {
    let calls = 0;
    const grants: boolean[] = [];
    const api = createAccount({
      issuer: ISSUER,
      clientId: "tracker",
      redirectUri: REDIRECT,
      navigate: () => {},
      sessionEnded: () => {},
      stepUp: async () => {
        throw new Error("step-up should not run for plain 401");
      },
      async getGrant(request) {
        grants.push(request.forceRefresh === true);
        return {
          audience: String(request.resource),
          scope: request.scope ?? "",
          expiresAt: NOW + 3_600_000,
          accessToken: async () => (request.forceRefresh ? "access-2" : "access-1"),
          fetch: async () => {
            calls += 1;
            if (calls === 1) {
              return new Response(JSON.stringify({ error: "invalid_token" }), {
                status: 401,
                headers: { "www-authenticate": 'Bearer error="invalid_token"' },
              });
            }
            return jsonResponse({ sub: "user-1", username: "ada", updated_at: null, attributes: [] });
          },
        };
      },
    });
    const profile = await api.getProfile();
    assert.equal(profile.sub, "user-1");
    assert.deepEqual(grants, [false, true]);
    assert.equal(calls, 2);
  });
});

function deps(
  fetch: (url: string, scope: string, init: RequestInit | undefined) => Promise<Response>,
): AccountDeps {
  return {
    issuer: ISSUER,
    clientId: "tracker",
    redirectUri: REDIRECT,
    navigate: () => {},
    sessionEnded: () => {},
    stepUp: async () => {},
    async getGrant(request) {
      return {
        audience: String(request.resource),
        scope: request.scope ?? "",
        expiresAt: NOW + 3_600_000,
        accessToken: async () => "access-1",
        fetch: (input, init) => fetch(String(input), request.scope ?? "", init),
      };
    },
  };
}

describe("step-up challenge", () => {
  it("ignores a token 401 that is not a step-up", () => {
    const response = new Response(null, { status: 401, headers: { "www-authenticate": 'Bearer error="invalid_token"' } });
    assert.equal(stepUpChallenge(response), null);
  });

  it("ignores non-Bearer/DPoP schemes and parses Bearer and DPoP step-up challenges", () => {
    const basic = new Response(null, { status: 401, headers: { "www-authenticate": 'Basic error="insufficient_user_authentication"' } });
    assert.equal(stepUpChallenge(basic), null);

    const bearer = new Response(null, {
      status: 401,
      headers: { "www-authenticate": 'Bearer error="insufficient_user_authentication", acr_values="aal2", max_age=300' },
    });
    assert.deepEqual(stepUpChallenge(bearer), { acrValues: "aal2", maxAge: 300 });
  });
});
