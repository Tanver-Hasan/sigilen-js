import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { AuthError } from "../src/errors.js";
import {
  createOrganizationApi,
  ORGANIZATION_ID_HEADER,
  ORGANIZATION_PROXY_HEADER,
  OrganizationApiError,
  organizationApiAudience,
} from "../src/organization.js";
import { ORGANIZATION_ROUTES, type OrganizationCall } from "../src/organization-routes.js";
import type { GrantRequest } from "../src/types.js";
import { ISSUER, jsonResponse } from "./issuer.js";
import { EVERY_CALL } from "./organization.fixtures.js";
import * as wire from "./organization.fixtures.js";

interface Seen {
  readonly method: string;
  readonly url: string;
  readonly body: unknown;
  readonly headers: Headers;
  readonly init: RequestInit;
}

function through(answer: (seen: Seen) => Response | Promise<Response>) {
  const seen: Seen[] = [];
  const client = createOrganizationApi({
    apiBase: "/api/organization",
    fetch: async (input, init = {}) => {
      const call = {
        method: init.method ?? "GET",
        url: String(input),
        body: typeof init.body === "string" ? JSON.parse(init.body) : undefined,
        headers: new Headers(init.headers),
        init,
      };
      seen.push(call);
      return answer(call);
    },
  });
  return { client, api: client.forOrganization("org_1"), seen };
}

const refusedWith = (code: string, more: Partial<OrganizationApiError> = {}) => (error: unknown) => {
  assert.ok(error instanceof OrganizationApiError);
  assert.equal(error.code, code);
  for (const [key, value] of Object.entries(more)) assert.deepEqual(error[key as keyof OrganizationApiError], value);
  return true;
};

describe("organization api through the proxy", () => {
  for (const [name, [run, sent, answer]] of Object.entries(EVERY_CALL)) {
    it(`sends ${name} to its route and reads the answer`, async () => {
      const { api, seen } = through(() => jsonResponse(answer));
      const result = await run(api);
      assert.equal(`${seen[0]?.method} ${seen[0]?.url.replace("/api/organization", "")}`, sent);
      assert.equal(seen[0]?.headers.get(ORGANIZATION_PROXY_HEADER), "1");
      assert.equal(seen[0]?.headers.get(ORGANIZATION_ID_HEADER), "org_1");
      assert.equal(seen[0]?.headers.has("authorization"), false);
      assert.equal(seen[0]?.init.redirect, "error");
      assert.equal(JSON.stringify(result ?? null).includes("one-time"), false);
      if (ORGANIZATION_ROUTES[name as OrganizationCall].method === "GET") assert.notEqual(result, undefined);
    });
  }

  it("sends the fields the server names", async () => {
    const { api, seen } = through(() => jsonResponse({}));
    await api.updateSecurityPolicy({ allowedMethods: ["passkey"], ssoEnforced: true, excludedUserIds: [], withoutExclusions: true });
    await api.updateProfile({ displayName: "Acme" });
    assert.deepEqual(seen[0]?.body, { allowed_methods: ["passkey"], sso_enforced: true, excluded_user_ids: [], without_exclusions: true });
    assert.deepEqual(seen[1]?.body, { display_name: "Acme" });
  });

  it("leaves out a section it does not know and refuses an access level it does not know", async () => {
    const known = await through(() => jsonResponse(wire.overview)).api.getOverview();
    assert.deepEqual(known.sections, { profile: "manage", members: "manage", audit: "view" });
    const odd = through(() => jsonResponse({ ...wire.overview, access: { profile: "own" } }));
    await assert.rejects(odd.api.getOverview(), (error: unknown) => error instanceof AuthError && error.code === "invalid_request");
  });

  it("reads what was made, which is told with 201", async () => {
    const made = through(() => jsonResponse(wire.role, 201));
    assert.equal((await made.api.createRole({ slug: "org-editor", name: "Editor" })).status, "done");
    const url = `${ISSUER}/org-portal/go?handoff=orgph_x`;
    const handedOff = through(() => jsonResponse({ url, expires_in: 120 }, 201));
    assert.deepEqual(await handedOff.api.createHandoff({ section: "sso", returnUrl: "https://app.example/" }), { url, expiresIn: 120 });
  });

  it("never reports a held change as done", async () => {
    const { api } = through(() => jsonResponse({ approval_id: "oca_1" }, 202));
    assert.deepEqual(await api.removeMember("u1"), { status: "approval_required", approvalId: "oca_1" });
    assert.deepEqual(await api.claimDomain("acme.example"), { status: "approval_required", approvalId: "oca_1" });
    assert.deepEqual(await api.verifyDomain("dom_1"), { status: "approval_required", approvalId: "oca_1" });
  });

  it("gives a step-up its challenge and does not repeat the call", async () => {
    const { api, seen } = through(() =>
      jsonResponse({ error: "insufficient_user_authentication" }, 401, {
        "www-authenticate": 'DPoP error="insufficient_user_authentication", acr_values="phr", max_age="600"',
      }),
    );
    await assert.rejects(api.removeMember("u1"), refusedWith("insufficient_user_authentication", { status: 401, challenge: { acrValues: "phr", maxAge: 600 } }));
    assert.equal(seen.length, 1);
  });

  it("reads the refusal, its reason and the section of a hand-off", async () => {
    const limited = through(() =>
      jsonResponse({ error: "policy_limit", error_description: "No.\u0007", request_id: "req-1", detail: { reason: "role_limit" } }, 409),
    );
    await assert.rejects(
      limited.api.createRole({ slug: "org-a", name: "A" }),
      refusedWith("policy_limit", { status: 409, reason: "role_limit", requestId: "req-1", description: "No." }),
    );
    const hosted = through(() => jsonResponse({ error: "hosted_handoff_required", handoff: { section: "members" } }, 403));
    await assert.rejects(hosted.api.grantRole("u1", "r1"), refusedWith("hosted_handoff_required", { handoffSection: "members" }));
    const odd = through(() => jsonResponse({ error: "<b>", handoff: { section: "../x" } }, 403));
    await assert.rejects(odd.api.grantRole("u1", "r1"), refusedWith("access_denied", {}));
  });

  it("refuses ids that would change the address, before the network", async () => {
    const { api, seen } = through(() => jsonResponse({}));
    for (const id of ["", ".", "..", " a", "a\nb"]) {
      await assert.rejects(async () => api.removeMember(id), (error: unknown) => error instanceof AuthError && error.code === "invalid_request", id);
    }
    assert.equal(seen.length, 0);
  });

  it("sends the person to the hosted portal for an id that no address can carry", async () => {
    const { api, seen } = through(() => jsonResponse({}));
    for (const id of ["a/b", "a\\b", "%2e%2e", "a?b", "a#b"]) {
      await assert.rejects(api.removeMember(id), refusedWith("hosted_handoff_required", { handoffSection: "members" }), id);
    }
    assert.equal(seen.length, 0);
  });

  it("OP-08 asks which organization it is, and names it in every other call", async () => {
    const { client, seen } = through(() => jsonResponse(wire.overview));
    const { id } = await client.getOverview();
    assert.equal(seen[0]?.headers.has(ORGANIZATION_ID_HEADER), false);
    await client.forOrganization(id).getOverview();
    assert.equal(seen[1]?.headers.get(ORGANIZATION_ID_HEADER), "org_1");
    for (const odd of ["", "a b", "a\nb", "a".repeat(257), "\u00e9"]) assert.throws(() => client.forOrganization(odd), AuthError);
  });

  it("tells a search that stopped early from one that found nobody", async () => {
    const { api } = through(() => jsonResponse({ members: [], next_cursor: "c2", unfinished: true, unread: 2 }));
    assert.deepEqual(await api.listMembers({ search: "x" }), { members: [], nextCursor: "c2", unfinished: true, unread: 2 });
  });

  it("keeps who and what kind of event it was", async () => {
    const { api } = through(() => jsonResponse({ events: [wire.auditEvent], next_cursor: null }));
    const [event] = (await api.listAuditEvents()).events;
    assert.deepEqual([event?.actorType, event?.category, event?.webhookEvent], ["user", "organization", "organization.updated"]);
  });

  it("reads both kinds of connection", async () => {
    const saml = await through(() => jsonResponse(wire.samlConnection)).api.getConnection("con_2");
    assert.ok(saml.kind === "saml");
    assert.deepEqual(saml.certificates, [{ fingerprint: "ab:cd", validUntil: 1_800_000_000 }]);
    const oidc = await through(() => jsonResponse(wire.connection)).api.getConnection("con_1");
    assert.ok(oidc.kind === "oidc");
    assert.equal(oidc.clientId, "abc");
  });

  it("takes the server's word on who decides approvals", async () => {
    assert.equal((await through(() => jsonResponse(wire.overview)).client.getOverview()).mayDecideApprovals, false);
    const { client } = through(() => jsonResponse({ ...wire.overview, may_decide_approvals: true }));
    assert.equal((await client.getOverview()).mayDecideApprovals, true);
  });

  it("refuses an apiBase on another origin", () => {
    for (const apiBase of ["https://evil.example/api", "//evil.example", "/\\evil.example", "api", "/", "", "/a/../b", "/a?b"]) {
      assert.throws(() => createOrganizationApi({ apiBase }), AuthError, apiBase);
    }
  });

  it("refuses a hand-off address that is not the hosted portal", async () => {
    for (const url of ["https://evil.example/x", "javascript:alert(1)", "http://acme.sigilen.example/org-portal/go?handoff=x", "https://a:b@acme.sigilen.example/org-portal/go"]) {
      const { api } = through(() => jsonResponse({ url, expires_in: 120 }));
      await assert.rejects(api.createHandoff({ section: "sso", returnUrl: "https://app.example/" }), AuthError, url);
    }
  });

  it("answers null when a connection has no staged change", async () => {
    const { api } = through(() => jsonResponse({ error: "not_found" }, 404));
    assert.equal(await api.getConnectionChange({ id: "con_1" }), null);
  });

  it("C-60 reports an outage without the cause in the message", async () => {
    const { api } = through(() => Promise.reject(new TypeError("fetch failed")));
    await assert.rejects(api.getOverview(), (error: unknown) => error instanceof AuthError && error.code === "network_error");
  });
});

describe("organization api with the page's own token", () => {
  function withGrant(answers: readonly Response[], { held = "org:profile:read", organization = "org_1" } = {}) {
    const asked: (GrantRequest | undefined)[] = [];
    const urls: string[] = [];
    const left = [...answers];
    const client = createOrganizationApi({
      issuer: ISSUER,
      auth: {
        getGrant: async (request) => {
          asked.push(request);
          if (request?.scope !== undefined && !held.split(" ").includes(request.scope)) throw new AuthError("insufficient_scope", "x");
          return {
            audience: request?.resource ?? "",
            scope: held,
            expiresAt: 0,
            organization: { id: organization, name: "acme" },
            accessToken: async () => "token",
            fetch: async (input) => {
              urls.push(String(input));
              return left.shift() ?? jsonResponse({}, 500);
            },
          };
        },
      },
    });
    return { client, api: client.forOrganization("org_1"), asked, urls };
  }

  it("C-40 asks for the organization audience and the scope of the call", async () => {
    const { client, asked, urls } = withGrant([jsonResponse(wire.overview)]);
    await client.getOverview();
    assert.deepEqual(asked, [{ resource: `${ISSUER}/org/`, scope: "org:profile:read" }]);
    assert.deepEqual(urls, [`${ISSUER}/org/v1`]);
    assert.equal(organizationApiAudience(`${ISSUER}/`), `${ISSUER}/org/`);
  });

  it("refreshes a token that is no longer taken once", async () => {
    const { api, asked } = withGrant([jsonResponse({ error: "invalid_token" }, 401), jsonResponse({ error: "invalid_token" }, 401)]);
    await assert.rejects(api.getOverview(), refusedWith("invalid_token", { status: 401 }));
    assert.equal(asked.length, 2);
    assert.equal(asked[1]?.forceRefresh, true);
  });

  it("OP-08 refuses a call when the token is for another organization, before the network", async () => {
    const { api, asked, urls } = withGrant([jsonResponse({})], { held: "org:members:manage", organization: "org_2" });
    await assert.rejects(api.removeMember("u1"), (error: unknown) => error instanceof AuthError && error.code === "organization_changed");
    assert.equal(asked[0]?.organization, "org_1");
    assert.deepEqual(urls, []);
  });

  it("tells what the sign-in allows when the profile is hidden", async () => {
    const { client, urls } = withGrant([], { held: "openid org:members:manage org:audit:read org:approvals:decide" });
    assert.deepEqual(await client.getOverview(), {
      id: "org_1",
      name: "acme",
      displayName: "acme",
      contacts: [],
      sections: { members: "manage", audit: "view" },
      fullAdmin: false,
      mayDecideApprovals: true,
    });
    assert.deepEqual(urls, []);
  });

  it("knows from the token who decides approvals, also without full access", async () => {
    const { client } = withGrant([jsonResponse(wire.overview)], { held: "org:profile:read org:approvals:decide" });
    const { fullAdmin, mayDecideApprovals } = await client.getOverview();
    assert.deepEqual([fullAdmin, mayDecideApprovals], [false, true]);
  });

  it("refuses a hand-off address of another issuer", async () => {
    const { api } = withGrant([jsonResponse({ url: "https://other.sigilen.example/org-portal/go?handoff=x", expires_in: 120 })]);
    await assert.rejects(api.createHandoff({ section: "sso", returnUrl: "https://app.example/" }), AuthError);
  });
});
