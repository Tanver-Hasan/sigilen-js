import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { calculateJwkThumbprint, decodeProtectedHeader, jwtVerify, importJWK } from "jose";
import { AuthError } from "../src/errors.js";
import { createOrganizationApiProxy, type OrganizationApiProxyOptions, type OrganizationApiSession } from "../src/organization-proxy.js";
import { createOrganizationApi, ORGANIZATION_ID_HEADER, ORGANIZATION_PROXY_HEADER } from "../src/organization.js";
import { HOSTED_ROUTES } from "../src/organization-routes.js";
import { createServerAuthClient, type ServerAuthClientOptions } from "../src/server-client.js";
import type { RefreshLock } from "../src/lock.js";
import { memoryTokenCache, memoryTransactionStorage } from "../src/storage.js";
import { CLIENT_ID, createSigningKeys, discoveryDocument, ISSUER, jsonResponse, REDIRECT, signAccessToken, signIdToken } from "./issuer.js";
import { EVERY_CALL } from "./organization.fixtures.js";
import * as wire from "./organization.fixtures.js";

const APP = "https://tracker.example";
const BASE = "/api/organization";
const AUDIENCE = `${ISSUER}/org/`;

interface Sent {
  readonly url: string;
  readonly init: RequestInit;
  readonly headers: Headers;
}

/** A session whose token is `AT-MARKER`. */
function sessionWith(answer: (sent: Sent) => Response | Promise<Response>, organization = "org_1") {
  const sent: Sent[] = [];
  const session: OrganizationApiSession = {
    getGrant: async (request) => ({
      audience: request?.resource ?? "",
      scope: request?.scope ?? "",
      expiresAt: 0,
      organization: { id: organization },
      accessToken: async () => "AT-MARKER",
      fetch: async (input, init = {}) => {
        const call = { url: String(input), init, headers: new Headers(init.headers) };
        sent.push(call);
        return answer(call);
      },
    }),
  };
  return { session, sent };
}

function proxyWith(answer: (sent: Sent) => Response | Promise<Response>, options: Partial<OrganizationApiProxyOptions> = {}) {
  const { session, sent } = sessionWith(answer);
  const logged: string[] = [];
  const proxy = createOrganizationApiProxy({
    issuer: ISSUER,
    basePath: BASE,
    session: () => session,
    log: ({ code }) => logged.push(code),
    ...options,
  });
  return { proxy, sent, logged };
}

const request = (path: string, { headers, ...init }: RequestInit & { readonly duplex?: "half" } = {}) =>
  new Request(`${APP}${path}`, { ...init, headers: { [ORGANIZATION_PROXY_HEADER]: "1", [ORGANIZATION_ID_HEADER]: "org_1", ...plain(new Headers(headers)) } });

const json = (body: unknown, method = "POST"): RequestInit => ({
  method,
  headers: { "content-type": "application/json" },
  body: JSON.stringify(body),
});

const code = async (response: Response): Promise<unknown> => ((await response.json()) as { error?: unknown }).error;

describe("organization api proxy", () => {
  for (const [name, [run, , answer]] of Object.entries(EVERY_CALL)) {
    it(`forwards ${name} of the client`, async () => {
      const { proxy, sent } = proxyWith(() => jsonResponse(answer));
      const client = createOrganizationApi({ apiBase: BASE, fetch: (input, init) => proxy(new Request(`${APP}${String(input)}`, init)) });
      await run(client.forOrganization("org_1"));
      assert.equal(sent.length, 1);
      assert.ok(sent[0]?.url === `${ISSUER}/org/v1` || sent[0]?.url.startsWith(`${ISSUER}/org/v1/`));
      assert.equal(sent[0]?.init.redirect, "manual");
    });
  }

  it("OP-01 refuses an address outside the organization api without calling anyone", async () => {
    let sessions = 0;
    const { proxy, sent } = proxyWith(() => jsonResponse({}), {
      session: () => {
        sessions += 1;
        return null;
      },
    });
    const paths = [
      `${BASE}/../management/users`,
      `${BASE}/%2e%2e/management/users`,
      `${BASE}/members/..%2f..%2fme%2fv1`,
      `${BASE}/members/%2e%2e%2fx`,
      `${BASE}/members/a%5c..%5cb`,
      `${BASE}/members/%252e%252e`,
      `${BASE}/members/a%252fb`,
      `${BASE}/members/a%00b`,
      `${BASE}/members/%ff`,
      `${BASE}/members/a%3Fb`,
      `${BASE}/members/`,
      `${BASE}/`,
      `${BASE}//members`,
      `${BASE}//evil.example/members`,
      `${BASE}/https://evil.example/members`,
      `${BASE}/https:%2f%2fevil.example`,
      `${BASE}/@evil.example/members`,
      `${BASE}x/members`,
      `${BASE}/org/v1/members`,
      `${BASE}/unknown`,
      `${BASE}/members/u1/extra/deep`,
      "/api/other/members",
    ];
    for (const path of paths) {
      const response = await proxy(request(path));
      assert.equal(response.status, 404, path);
    }
    assert.equal(sent.length, 0);
    assert.equal(sessions, 0);
  });

  it("OP-01 keeps one id one segment", async () => {
    const { proxy, sent } = proxyWith(() => jsonResponse(wire.member));
    await proxy(request(`${BASE}/members/user%7C1%3Aa%40b`));
    assert.equal(sent[0]?.url, `${ISSUER}/org/v1/members/user%7C1%3Aa%40b`);
  });

  it("OP-01 refuses a method and a query parameter the route does not take", async () => {
    const { proxy, sent } = proxyWith(() => jsonResponse({}));
    for (const method of ["PUT", "OPTIONS", "HEAD"]) assert.equal((await proxy(request(`${BASE}/members`, { method }))).status, 405, method);
    for (const query of ["access_token=x", "cursor=a&cursor=b", `search=${"a".repeat(513)}`, "client_id=other"]) {
      assert.equal((await proxy(request(`${BASE}/members?${query}`))).status, 400, query);
    }
    assert.equal(sent.length, 0);
  });

  it("OP-02 refuses a call that another site made the browser send", async () => {
    const { proxy, sent } = proxyWith(() => jsonResponse({}));
    const url = `${APP}${BASE}/members/u1`;
    const attempts: RequestInit[] = [
      { method: "DELETE" },
      { method: "DELETE", headers: { [ORGANIZATION_PROXY_HEADER]: "0" } },
      { method: "DELETE", headers: { [ORGANIZATION_PROXY_HEADER]: "1", "sec-fetch-site": "cross-site" } },
      { method: "DELETE", headers: { [ORGANIZATION_PROXY_HEADER]: "1", "sec-fetch-site": "same-site" } },
      { method: "GET" },
    ];
    for (const init of attempts) assert.equal((await proxy(new Request(url, init))).status, 403);
    assert.equal(sent.length, 0);
    assert.equal((await proxy(request(`${BASE}/members`, { headers: { "sec-fetch-site": "same-origin" } }))).status, 200);
  });

  it("OP-08 answers 409 when the session is for another organization than the page, and calls nobody", async () => {
    const { session, sent } = sessionWith(() => jsonResponse({}), "org_2");
    const { proxy, logged } = proxyWith(() => jsonResponse({}), { session: () => session });
    for (const [path, method] of [["/members/u1", "DELETE"], ["/members", "GET"], ["", "GET"]] as const) {
      const response = await proxy(request(`${BASE}${path}`, { method }));
      assert.equal(response.status, 409, path);
      assert.equal(await code(response), "organization_changed");
    }
    assert.equal(sent.length, 0);
    assert.deepEqual(new Set(logged), new Set(["organization_changed"]));
  });

  it("OP-08 refuses a call that names no organization, and one whose session cannot say which it is", async () => {
    const { proxy, sent } = proxyWith(() => jsonResponse(wire.overview));
    const unnamed = (path: string) => new Request(`${APP}${BASE}${path}`, { headers: { [ORGANIZATION_PROXY_HEADER]: "1" } });
    assert.equal((await proxy(unnamed("/members"))).status, 400);
    assert.equal(sent.length, 0);
    assert.equal((await proxy(unnamed(""))).status, 200);

    const { session, sent: never } = sessionWith(() => jsonResponse({}));
    const nameless: OrganizationApiSession = {
      getGrant: async (asked) => {
        const { organization: _, ...grant } = await session.getGrant(asked);
        return grant;
      },
    };
    const silent = proxyWith(() => jsonResponse({}), { session: () => nameless });
    assert.equal((await silent.proxy(request(`${BASE}/members`))).status, 409);
    assert.equal(never.length, 0);
  });

  it("tells the page what the token allows when the profile is hidden", async () => {
    const held = "org:members:manage org:approvals:decide";
    const session: OrganizationApiSession = {
      getGrant: async ({ scope, resource = "" } = {}) => {
        if (scope !== undefined && !held.includes(scope)) throw new AuthError("insufficient_scope", "x");
        const never = () => Promise.reject(new Error("no call"));
        return { audience: resource, scope: held, expiresAt: 0, organization: { id: "org_1", name: "acme" }, accessToken: never, fetch: never };
      },
    };
    const { proxy } = proxyWith(() => jsonResponse({}), { session: () => session });
    const response = await proxy(request(BASE));
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), {
      id: "org_1",
      name: "acme",
      display_name: "acme",
      contacts: [],
      access: { members: "manage" },
      full_admin: false,
      may_decide_approvals: true,
    });
    assert.equal((await proxy(request(`${BASE}/domains`))).status, 403);
  });

  it("OP-03 sends only the request headers on its list", async () => {
    const { proxy, sent } = proxyWith(() => jsonResponse(wire.role, 201));
    await proxy(
      request(`${BASE}/roles`, {
        ...json({ slug: "org-a", name: "A" }),
        headers: {
          "content-type": "application/json; charset=utf-8",
          "accept-language": "de",
          accept: "text/html",
          authorization: "Bearer attacker",
          dpop: "attacker",
          cookie: "app_session=secret",
          forwarded: "for=1.2.3.4",
          "x-forwarded-for": "1.2.3.4",
          "x-forwarded-host": "evil.example",
          origin: APP,
          "x-http-method-override": "DELETE",
        },
      }),
    );
    assert.deepEqual(plain(sent[0]?.headers ?? new Headers()), {
      accept: "application/json",
      "accept-language": "de",
      "content-type": "application/json",
    });
  });

  it("OP-03 C-60 hands on only the response headers on its list", async () => {
    const { proxy } = proxyWith(() =>
      jsonResponse(wire.member, 200, {
        "set-cookie": "sid=1",
        "dpop-nonce": "n",
        "cache-control": "public",
        "access-control-allow-origin": "*",
        "x-internal": "1",
        "retry-after": "5",
        link: "<https://evil.example>",
      }),
    );
    const response = await proxy(request(`${BASE}/members/u1`));
    assert.deepEqual(plain(response.headers), {
      "cache-control": "no-store",
      "content-type": "application/json",
      "retry-after": "5",
      "x-content-type-options": "nosniff",
    });
  });

  it("OP-04 refuses a body that is no JSON object, or too large, whatever length it states", async () => {
    const { proxy, sent } = proxyWith(() => jsonResponse({}), { maxRequestBytes: 64 });
    const attempts: [RequestInit & { duplex?: "half" }, number][] = [
      [{ method: "POST", body: "a=b", headers: { "content-type": "application/x-www-form-urlencoded" } }, 415],
      [{ method: "POST", body: "{}", headers: { "content-type": "text/plain" } }, 415],
      [{ method: "POST", body: "{", headers: { "content-type": "application/json" } }, 400],
      [{ method: "POST", body: "[1]", headers: { "content-type": "application/json" } }, 400],
      [{ method: "POST", body: new Uint8Array([0x22, 0xff, 0x22]), headers: { "content-type": "application/json" } }, 400],
      [json({ name: "a".repeat(100) }), 413],
      [{ method: "POST", body: endless(), duplex: "half", headers: { "content-type": "application/json", "content-length": "2" } }, 413],
    ];
    for (const [init, status] of attempts) assert.equal((await proxy(request(`${BASE}/roles`, init))).status, status);
    assert.equal((await proxy(request(`${BASE}/roles/r1`, json({ a: 1 }, "DELETE")))).status, 400);
    assert.equal(sent.length, 0);
  });

  it("OP-04 C-42 refuses a redirect, a page, an answer that is no JSON object and one that is too large", async () => {
    const answers: (() => Response)[] = [
      () => new Response(null, { status: 302, headers: { location: "https://evil.example/" } }),
      () => new Response("<h1>hi</h1>", { headers: { "content-type": "text/html" } }),
      () => new Response("oops", { headers: { "content-type": "application/json" } }),
      () => jsonResponse(["a"]),
      () => jsonResponse({ a: "b".repeat(300) }),
      () => new Response(endless(), { headers: { "content-type": "application/json", "content-length": "2" } }),
      () => jsonResponse({ error: "server_error" }, 500),
      () => new Response("x", { status: 206, headers: { "content-type": "application/json" } }),
    ];
    for (const answer of answers) {
      const { proxy } = proxyWith(answer, { maxResponseBytes: 256 });
      const response = await proxy(request(`${BASE}/members`));
      assert.equal(response.status, 502);
      assert.equal(response.headers.has("location"), false);
      assert.equal(await code(response), "network_error");
    }
  });

  it("OP-04 gives up after its time, whoever is slow", async () => {
    const never = () => new Promise<never>(() => undefined);
    const slow = [
      proxyWith(never, { timeoutMs: 20 }),
      proxyWith(() => jsonResponse({}), { timeoutMs: 20, session: never }),
      proxyWith(() => new Response(new ReadableStream({ pull: never }), { headers: { "content-type": "application/json" } }), { timeoutMs: 20 }),
    ];
    // Keeps the process alive: the timer of the signal does not.
    const alive = setInterval(() => undefined, 10);
    for (const { proxy } of slow) assert.equal((await proxy(request(`${BASE}/members`))).status, 504);
    clearInterval(alive);
  });

  it("OP-05 passes the step-up challenge on, and says no more than sign in for any other 401", async () => {
    const challenge = 'DPoP error="insufficient_user_authentication", acr_values="phr", max_age="600"';
    const stepUp = proxyWith(() => jsonResponse({ error: "insufficient_user_authentication" }, 401, { "www-authenticate": challenge }));
    const asked = await stepUp.proxy(request(`${BASE}/members/u1`, { method: "DELETE" }));
    assert.equal(asked.status, 401);
    assert.equal(asked.headers.get("www-authenticate"), challenge);
    assert.equal(stepUp.sent.length, 1);

    const ended = proxyWith(() => jsonResponse({ error: "invalid_token" }, 401, { "www-authenticate": 'DPoP error="invalid_token"' }));
    const response = await ended.proxy(request(`${BASE}/members`));
    assert.equal(response.headers.has("www-authenticate"), false);
    assert.equal(await code(response), "login_required");
    assert.equal(ended.sent.length, 2);
  });

  it("OP-05 passes a held change and a refusal on as they are", async () => {
    const held = await proxyWith(() => jsonResponse({ approval_id: "oca_1" }, 202)).proxy(request(`${BASE}/domains/d1`, { method: "DELETE" }));
    assert.deepEqual([held.status, await held.json()], [202, { approval_id: "oca_1" }]);
    const refused = await proxyWith(() => jsonResponse({ error: "last_admin", request_id: "r" }, 409)).proxy(request(`${BASE}/members/u1`, { method: "DELETE" }));
    assert.deepEqual([refused.status, await refused.json()], [409, { error: "last_admin", request_id: "r" }]);
    const empty = await proxyWith(() => new Response(null, { status: 204 })).proxy(request(`${BASE}/members/u1`, { method: "DELETE" }));
    assert.equal(empty.status, 204);
  });

  it("OP-06 never lets a one-time secret through: those routes hand off", async () => {
    const { proxy, sent } = proxyWith(() => jsonResponse({ token: "one-time" }, 201));
    for (const { method, path, section } of HOSTED_ROUTES) {
      const response = await proxy(request(`${BASE}${path.replace("{step}", "switch").replace(/\{\w+\}/g, "x1")}`, json({}, method)));
      assert.equal(response.status, 403, path);
      const body = (await response.json()) as { error: string; handoff: { section: string } };
      assert.deepEqual([body.error, body.handoff.section], ["hosted_handoff_required", section]);
    }
    assert.equal(sent.length, 0);

    const invited = proxyWith(() => jsonResponse({ ...wire.invitation, email_sent: false, accept_url: "https://x.example/one-time" }, 201));
    const response = await invited.proxy(request(`${BASE}/invitations`, json({ email: "bo@acme.example" })));
    assert.equal((await response.text()).includes("one-time"), false);
  });

  it("OP-06 refuses a hand-off address that is not on the issuer", async () => {
    const { proxy } = proxyWith(() => jsonResponse({ url: "https://evil.example/org-portal/go?handoff=x", expires_in: 120 }));
    assert.equal((await proxy(request(`${BASE}/handoffs`, json({ section: "sso", return_url: `${APP}/` })))).status, 502);
  });

  it("OP-05 says who has to act when there is no token, and nothing more", async () => {
    const cases: [string | null, number, string][] = [
      [null, 401, "login_required"],
      ["invalid_grant", 401, "login_required"],
      ["interaction_required", 401, "login_required"],
      ["insufficient_scope", 403, "insufficient_scope"],
      ["invalid_target", 403, "access_denied"],
      ["network_error", 503, "network_error"],
      ["surprise", 503, "network_error"],
    ];
    for (const [thrown, status, expected] of cases) {
      const { proxy, logged } = proxyWith(() => jsonResponse({}), {
        session: () => (thrown === null ? null : { getGrant: () => Promise.reject(new AuthError(thrown, "RT-MARKER", { description: "RT-MARKER" })) }),
      });
      const response = await proxy(request(`${BASE}/members`));
      const text = await response.text();
      assert.equal(response.status, status, String(thrown));
      assert.ok(text.includes(`"${expected}"`));
      assert.equal(`${text}${logged}`.includes("MARKER"), false);
    }
  });

  it("refuses options it cannot keep", () => {
    const make = (options: Partial<OrganizationApiProxyOptions>) => () =>
      createOrganizationApiProxy({ issuer: ISSUER, basePath: BASE, session: () => null, ...options });
    for (const basePath of ["", "/", "api", "/a/../b", "/a%2fb", "https://x.example/a"]) assert.throws(make({ basePath }), AuthError, basePath);
    assert.throws(make({ issuer: "http://acme.sigilen.example" }), AuthError);
    assert.throws(make({ timeoutMs: 0 }), AuthError);
    assert.throws(make({ maxResponseBytes: Number.POSITIVE_INFINITY }), AuthError);
  });
});

function plain(headers: Headers): Record<string, string> {
  const all: Record<string, string> = {};
  headers.forEach((value, name) => {
    all[name] = value;
  });
  return all;
}

/** Sends for ever. */
function endless(): ReadableStream<Uint8Array> {
  return new ReadableStream({ pull: (controller) => controller.enqueue(new TextEncoder().encode(" ".repeat(64))) });
}

/** Sigilen as far as a confidential client needs it. Every DPoP proof is checked against the key it names. */
async function fakeSigilen({ expiresIn = 600, refreshToken = true }: { expiresIn?: number; refreshToken?: boolean } = {}) {
  const keys = await createSigningKeys();
  const forms: { readonly url: string; readonly authorization: string | null; readonly body: URLSearchParams; readonly jkt: string }[] = [];
  const calls: { readonly url: string; readonly authorization: string; readonly jkt: string }[] = [];
  /** Still good for one refresh. */
  const live = new Set<string>();
  let nonce = "";
  let issued = 0;
  let organization = "org_1";
  let withRefreshToken = refreshToken;
  let lifetime = expiresIn;
  /** What a refresh waits for before it is answered. */
  let gate: Promise<void> = Promise.resolve();
  let refuseAll = false;

  async function thumbprintOf(proof: string | null, method: string, url: string): Promise<string> {
    assert.ok(proof !== null);
    const { jwk } = decodeProtectedHeader(proof);
    assert.ok(jwk !== undefined);
    assert.equal("d" in jwk, false);
    const { payload } = await jwtVerify(proof, await importJWK(jwk, "ES256"));
    assert.deepEqual([payload["htm"], payload["htu"]], [method, url]);
    return calculateJwkThumbprint(jwk);
  }

  const fetchImpl: typeof fetch = async (input, init = {}) => {
    const url = String(input);
    const headers = new Headers(init.headers);
    if (url.endsWith("/.well-known/openid-configuration")) return jsonResponse(discoveryDocument({ dpop_signing_alg_values_supported: ["ES256"] }));
    if (url.endsWith("/jwks.json")) return jsonResponse({ keys: [keys.jwk] });
    const jkt = await thumbprintOf(headers.get("dpop"), init.method ?? "GET", url.split("?")[0] ?? "");
    if (url === `${ISSUER}/token` || url === `${ISSUER}/revoke`) {
      const body = new URLSearchParams(String(init.body));
      forms.push({ url, authorization: headers.get("authorization"), body, jkt });
      if (url.endsWith("/revoke")) {
        live.delete(body.get("token") ?? "");
        return new Response(null, { status: 200 });
      }
      if (body.get("grant_type") === "refresh_token") {
        const wasLive = live.delete(body.get("refresh_token") ?? "");
        await gate;
        if (!wasLive) {
          live.clear();
          return jsonResponse({ error: "invalid_grant" }, 400);
        }
      }
      const nowSec = Math.floor(Date.now() / 1000);
      issued += 1;
      const accessToken = await signAccessToken(keys, {
        nowSec,
        expiresIn: lifetime,
        audience: AUDIENCE,
        scope: "org:members:read",
        confirmation: { jkt },
        extra: { org_id: organization, n: issued },
      });
      if (withRefreshToken) live.add(`RT-${issued}`);
      return jsonResponse({
        access_token: accessToken,
        token_type: "DPoP",
        expires_in: lifetime,
        scope: "openid org:members:read",
        ...(withRefreshToken ? { refresh_token: `RT-${issued}` } : {}),
        ...(body.get("grant_type") === "authorization_code" ? { id_token: await signIdToken(keys, { nowSec, nonce, accessToken }) } : {}),
      });
    }
    calls.push({ url, authorization: headers.get("authorization") ?? "", jkt });
    if (refuseAll) return jsonResponse({ error: "invalid_token" }, 401);
    return calls.length === 1 ? jsonResponse({ error: "invalid_token" }, 401) : jsonResponse(wire.member);
  };
  const refreshes = () => forms.filter(({ body }) => body.get("grant_type") === "refresh_token").map(({ body }) => body.get("refresh_token"));
  return {
    fetchImpl,
    forms,
    calls,
    live,
    refreshes,
    expect: (value: string) => (nonce = value),
    set: (next: { organization?: string; refreshToken?: boolean; expiresIn?: number; gate?: Promise<void>; refuseAll?: boolean }) => {
      organization = next.organization ?? organization;
      withRefreshToken = next.refreshToken ?? withRefreshToken;
      lifetime = next.expiresIn ?? lifetime;
      gate = next.gate ?? gate;
      refuseAll = next.refuseAll ?? refuseAll;
    },
  };
}

const serverKey = () => crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);

async function clientFor(fetchImpl: typeof fetch, options: Partial<ServerAuthClientOptions> = {}) {
  return createServerAuthClient({
    issuer: ISSUER,
    clientId: CLIENT_ID,
    redirectUri: REDIRECT,
    clientAuthentication: { method: "client_secret_basic", clientSecret: "s:e c/ret" },
    dpopKey: await serverKey(),
    tokenCache: memoryTokenCache(),
    transactionStorage: memoryTransactionStorage(),
    scope: "openid org:members:read",
    sessionKey: crypto.randomUUID(),
    fetch: fetchImpl,
    ...options,
  });
}

async function signIn(sigilen: Awaited<ReturnType<typeof fakeSigilen>>, client: Awaited<ReturnType<typeof clientFor>>): Promise<URL> {
  const url = new URL(await client.loginUrl({ organization: "acme" }));
  sigilen.expect(url.searchParams.get("nonce") ?? "");
  await client.finishLogin(`${REDIRECT}?code=c1&state=${url.searchParams.get("state")}&iss=${encodeURIComponent(ISSUER)}`);
  return url;
}

describe("server auth client behind the proxy", () => {
  it("OP-07 signs in, calls with the server's key, refreshes a refused token once and shows the page no token", async () => {
    const sigilen = await fakeSigilen();
    const client = await clientFor(sigilen.fetchImpl);
    const url = await signIn(sigilen, client);
    assert.equal(url.searchParams.get("resource"), AUDIENCE);
    assert.equal(url.searchParams.get("organization"), "acme");
    assert.equal(client.getSnapshot().user?.sub, "user-1");

    const proxy = createOrganizationApiProxy({ issuer: ISSUER, basePath: BASE, session: () => client });
    const response = await proxy(request(`${BASE}/members/u1`));
    assert.equal(response.status, 200);
    const shown = `${await response.text()}${JSON.stringify(plain(response.headers))}`;

    const basic = `Basic ${btoa(`${CLIENT_ID}:s%3Ae+c%2Fret`)}`;
    assert.deepEqual(sigilen.forms.map(({ body, authorization }) => [body.get("grant_type"), authorization]), [
      ["authorization_code", basic],
      ["refresh_token", basic],
    ]);
    assert.equal(sigilen.calls.length, 2);
    assert.equal(new Set([...sigilen.forms, ...sigilen.calls].map(({ jkt }) => jkt)).size, 1);
    assert.equal(url.searchParams.get("dpop_jkt"), sigilen.calls[0]?.jkt);
    for (const { authorization } of sigilen.calls) {
      assert.match(authorization, /^DPoP /);
      assert.equal(shown.includes(authorization.slice(5)), false);
    }
    assert.equal(shown.includes("RT-"), false);
  });

  it("OP-07 keeps the session of everyone else, and the server's key, when one person signs out", async () => {
    const sigilen = await fakeSigilen();
    const dpopKey = await serverKey();
    const [ada, bo] = [await clientFor(sigilen.fetchImpl, { dpopKey }), await clientFor(sigilen.fetchImpl, { dpopKey })];
    await signIn(sigilen, ada);
    await signIn(sigilen, bo);
    const end = await ada.logout({ returnTo: `${APP}/` });
    assert.ok(end?.startsWith(`${ISSUER}/logout?`));
    await new Promise((resolve) => setTimeout(resolve, 20));
    assert.equal(ada.getSnapshot().status, "anonymous");
    assert.equal(bo.getSnapshot().status, "authenticated");
    await signIn(sigilen, ada);
    assert.equal(new Set(sigilen.forms.map(({ jkt }) => jkt)).size, 1);
  });

  it("SV-02 sends a new client assertion with every request, for the issuer as it names itself", async () => {
    const sigilen = await fakeSigilen();
    let made = 0;
    const client = await clientFor(sigilen.fetchImpl, {
      issuer: `${ISSUER}/`,
      clientAuthentication: { method: "private_key_jwt", createAssertion: async (issuer) => `assertion-${(made += 1)}-for-${issuer}` },
    });
    await signIn(sigilen, client);
    await client.getGrant({ resource: AUDIENCE, forceRefresh: true });
    assert.deepEqual(sigilen.forms.map(({ body }) => body.get("client_assertion")), [`assertion-1-for-${ISSUER}`, `assertion-2-for-${ISSUER}`]);
    assert.equal(sigilen.forms[0]?.authorization, null);
  });

  it("SV-01 pushes the sign-in whenever the issuer takes that, and the browser sees no part of it", async () => {
    const sigilen = await fakeSigilen();
    const pushed: { readonly authorization: string | null; readonly body: URLSearchParams }[] = [];
    const client = await clientFor(async (input, init) => {
      const url = String(input);
      if (url.endsWith("/.well-known/openid-configuration")) {
        return jsonResponse(discoveryDocument({ dpop_signing_alg_values_supported: ["ES256"], pushed_authorization_request_endpoint: `${ISSUER}/par` }));
      }
      if (url !== `${ISSUER}/par`) return sigilen.fetchImpl(input, init);
      pushed.push({ authorization: new Headers(init?.headers).get("authorization"), body: new URLSearchParams(String(init?.body)) });
      return jsonResponse({ request_uri: "urn:ietf:params:oauth:request_uri:r1", expires_in: 60 }, 201);
    });
    const url = new URL(await client.loginUrl({ organization: "acme" }));
    assert.deepEqual([...url.searchParams.keys()], ["client_id", "request_uri"]);
    assert.match(pushed[0]?.authorization ?? "", /^Basic /);
    assert.equal(pushed[0]?.body.get("organization"), "acme");
    assert.equal(pushed[0]?.body.get("code_challenge_method"), "S256");
  });

  it("gives every caller its own sign-in address", async () => {
    const sigilen = await fakeSigilen();
    const client = await clientFor(sigilen.fetchImpl);
    const urls = await Promise.all([client.loginUrl({ organization: "a" }), client.loginUrl({ organization: "b" })]);
    assert.deepEqual(urls.map((url) => new URL(url).searchParams.get("organization")), ["a", "b"]);
  });

  it("OP-07 refuses a bearer token and a key that could leave the server", async () => {
    const sigilen = await fakeSigilen();
    const bearer: typeof fetch = async (input, init) => {
      const response = await sigilen.fetchImpl(input, init);
      return String(input).endsWith("/token") ? jsonResponse({ ...((await response.json()) as object), token_type: "Bearer" }) : response;
    };
    await assert.rejects(signIn(sigilen, await clientFor(bearer)), (error: unknown) => error instanceof AuthError && error.code === "token_bound");
    const extractable = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    await assert.rejects(clientFor(sigilen.fetchImpl, { dpopKey: extractable }), AuthError);
    const wrong = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, false, ["sign", "verify"]);
    await assert.rejects(clientFor(sigilen.fetchImpl, { dpopKey: wrong }), AuthError);
  });

  /** What a server keeps for one session, and a new client for it, as one for each request would be. */
  async function sharedSession(sigilen: Awaited<ReturnType<typeof fakeSigilen>>, options: Partial<ServerAuthClientOptions> = {}) {
    const tokenCache = memoryTokenCache();
    const shared = { tokenCache, transactionStorage: memoryTransactionStorage(), dpopKey: await serverKey(), sessionKey: crypto.randomUUID(), ...options };
    return { tokenCache, client: (more: Partial<ServerAuthClientOptions> = {}) => clientFor(sigilen.fetchImpl, { ...shared, ...more }) };
  }
  const tick = (ms = 20) => new Promise((resolve) => setTimeout(resolve, ms));
  function gated() {
    let open = () => {};
    const gate = new Promise<void>((resolve) => (open = resolve));
    return { gate, open: () => open() };
  }

  it("SV-10 clients of one session, one for each request, send a refresh token once", async () => {
    const sigilen = await fakeSigilen({ expiresIn: 30 });
    const { client } = await sharedSession(sigilen);
    await signIn(sigilen, await client());
    sigilen.set({ expiresIn: 600 });
    const grants = await Promise.all([1, 2, 3].map(async () => (await client()).getGrant({ resource: AUDIENCE })));
    assert.equal(grants.length, 3);
    assert.deepEqual(sigilen.refreshes(), ["RT-1"]);
    assert.deepEqual([...sigilen.live], ["RT-2"]);
  });

  it("SV-10 names the lock after the session without telling its key, and nobody waits for a stranger", async () => {
    const sigilen = await fakeSigilen({ expiresIn: 30 });
    const names: string[] = [];
    const held = new Map<string, Promise<unknown>>();
    const refreshLock: RefreshLock = {
      request: async (name, callback) => {
        names.push(name);
        const run = (held.get(name) ?? Promise.resolve()).then(callback);
        held.set(name, run.catch(() => undefined));
        return run;
      },
    };
    const ada = await (await sharedSession(sigilen, { refreshLock, sessionKey: "SESSION-KEY-ada" })).client();
    const bo = await (await sharedSession(sigilen, { refreshLock, sessionKey: "SESSION-KEY-bo" })).client();
    await signIn(sigilen, ada);
    await signIn(sigilen, bo);
    assert.equal(new Set(names).size, 2);
    assert.equal(names.some((name) => /SESSION-KEY|RT-/.test(name)), false);
    const { gate, open } = gated();
    sigilen.set({ expiresIn: 600 });
    await bo.getGrant({ resource: AUDIENCE });
    sigilen.set({ gate });
    const slow = ada.getGrant({ resource: AUDIENCE });
    await tick();
    await bo.getGrant({ resource: AUDIENCE });
    open();
    await slow;
    await assert.rejects(clientFor(sigilen.fetchImpl, { sessionKey: " " }), AuthError);
  });

  it("SV-10 reads a fresh token without the lock, also in a new client", async () => {
    const sigilen = await fakeSigilen();
    let locked = 0;
    const refreshLock: RefreshLock = {
      request: async (_name, callback) => {
        locked += 1;
        return callback();
      },
    };
    const { client } = await sharedSession(sigilen, { refreshLock });
    await signIn(sigilen, await client());
    locked = 0;
    const grant = await (await client()).getGrant({ resource: AUDIENCE });
    await grant.fetch(`${ISSUER}/org/v1/members`);
    assert.equal(locked, 0);
  });

  it("SV-10 stores a refresh that ends after the client of its request was destroyed", async () => {
    const sigilen = await fakeSigilen({ expiresIn: 30 });
    const { client, tokenCache } = await sharedSession(sigilen);
    const first = await client();
    await signIn(sigilen, first);
    const { gate, open } = gated();
    sigilen.set({ gate, expiresIn: 600 });
    const pending = first.getGrant({ resource: AUDIENCE });
    await tick();
    first.destroy();
    open();
    await assert.rejects(pending, (error: unknown) => error instanceof AuthError && error.code === "client_destroyed");
    assert.equal((await tokenCache.read())?.refreshToken, "RT-2");
  });

  it("SV-12 a sign-out during the refresh of another client is final, and no refresh token stays usable", async () => {
    const sigilen = await fakeSigilen({ expiresIn: 30 });
    const { client, tokenCache } = await sharedSession(sigilen);
    const one = await client();
    await signIn(sigilen, one);
    const { gate, open } = gated();
    sigilen.set({ gate });
    const two = client();
    await tick();
    const out = one.logout();
    await tick();
    open();
    await out;
    await (await two).whenReady();
    assert.equal(await tokenCache.read(), null);
    assert.deepEqual([...sigilen.live], []);
    assert.equal((await two).getSnapshot().status, "anonymous");
  });

  it("SV-12 a sign-out wins over a client that does not share the lock", async () => {
    const sigilen = await fakeSigilen({ expiresIn: 30 });
    const { client, tokenCache } = await sharedSession(sigilen);
    const one = await client();
    await signIn(sigilen, one);
    const { gate, open } = gated();
    sigilen.set({ gate });
    const elsewhere = await client({ sessionKey: "another process" });
    await tick();
    await one.logout();
    open();
    await elsewhere.whenReady();
    assert.equal(await tokenCache.read(), null);
    assert.deepEqual([...sigilen.live], []);
  });

  it("SV-12 signs out when the lock fails", async () => {
    const sigilen = await fakeSigilen();
    let broken = false;
    const refreshLock: RefreshLock = { request: async (_name, callback) => (broken ? Promise.reject(new Error("lock store is down")) : callback()) };
    const { client, tokenCache } = await sharedSession(sigilen, { refreshLock });
    const one = await client();
    await signIn(sigilen, one);
    broken = true;
    assert.ok((await one.logout())?.startsWith(`${ISSUER}/logout?`));
    assert.equal(await tokenCache.read(), null);
    assert.deepEqual([...sigilen.live], []);
  });

  it("SV-08 a new sign-in keeps nothing of the one before", async () => {
    const sigilen = await fakeSigilen();
    const { client, tokenCache } = await sharedSession(sigilen);
    const one = await client();
    await signIn(sigilen, one);
    assert.equal((await tokenCache.read())?.refreshToken, "RT-1");
    sigilen.set({ refreshToken: false, organization: "org_2" });
    await signIn(sigilen, one);
    assert.equal((await tokenCache.read())?.refreshToken, undefined);
    assert.equal((await one.getGrant({ resource: AUDIENCE })).organization?.id, "org_2");
  });

  it("OP-08 a handle for one organization sends nothing after a sign-in to another one", async () => {
    const sigilen = await fakeSigilen();
    const client = await clientFor(sigilen.fetchImpl);
    await signIn(sigilen, client);
    const grant = await client.getGrant({ resource: AUDIENCE, organization: "org_1" });
    sigilen.set({ organization: "org_2" });
    await signIn(sigilen, client);
    const changed = (error: unknown) => error instanceof AuthError && error.code === "organization_changed";
    await assert.rejects(grant.fetch(`${ISSUER}/org/v1/members/u1`, { method: "DELETE" }), changed);
    await assert.rejects(client.getGrant({ resource: AUDIENCE, organization: "org_1" }), changed);
    assert.equal(sigilen.calls.length, 0);
  });

  it("refreshes once when many calls are refused together", async () => {
    const sigilen = await fakeSigilen();
    const client = await clientFor(sigilen.fetchImpl);
    await signIn(sigilen, client);
    sigilen.set({ refuseAll: true });
    const proxy = createOrganizationApiProxy({ issuer: ISSUER, basePath: BASE, session: () => client });
    const answers = await Promise.all(Array.from({ length: 12 }, () => proxy(request(`${BASE}/members`))));
    assert.deepEqual(new Set(answers.map(({ status }) => status)), new Set([401]));
    assert.deepEqual(sigilen.refreshes(), ["RT-1"]);
  });
});
